"""DHCP for IPv6: addresses from a server, whole networks for home and branch routers, and the relay between.

It works beside what routers advertise. A router sets the "managed" flag when devices should ask for an address
here, and the "other" flag when they should only ask for things such as DNS servers. The default route always comes
from the router itself.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from ipaddress import IPv6Address, IPv6Network
from typing import TYPE_CHECKING, Any, Callable

from ..clock import Timer
from ..errors import DhcpTimeoutError, NetworkError, PacketError, SpectreError
from ..packets.dhcp6 import (ADVERTISE, CONFIRM, DECLINE, INFORMATION_REQUEST, NO_ADDRESSES, NO_BINDING,
                             NO_PREFIXES, NOT_ON_LINK, OK, REBIND, RELAY_FORWARD, RELAY_REPLY, RELEASE, RENEW, REPLY,
                             REQUEST, SOLICIT, Association, Dhcp6Message, Grant, Relayed6, duid_of)
from ..routing import Route
from ..stack6 import Address

if TYPE_CHECKING:
    from ..devices import Device
    from ..interfaces import Interface

CLIENT_PORT6, SERVER_PORT6 = 546, 547
ALL_SERVERS = IPv6Address("ff02::1:2")  # every DHCPv6 server and relay on a link
MONTH, WEEK = 2_592_000, 604_800  # how long a lease is valid, and for how long new connections should use it


@dataclass
class Dhcp6Pool:
    """Addresses of one network, networks to give away, and what else clients should know."""

    name: str
    network: IPv6Network | None = None
    dns: tuple[IPv6Address, ...] = ()
    domain: str = ""
    valid: int = MONTH
    preferred: int = WEEK
    delegate: str = ""  # the name of the local pool that networks for other routers come from
    tftp: tuple[IPv6Address, ...] = ()  # where phones fetch their settings


@dataclass
class Binding6:
    """An address or a network that was given to a client."""

    what: "IPv6Address | IPv6Network"
    client: bytes
    number: int
    expires: float
    pool: str
    offered: bool = False
    at: IPv6Address | None = None  # the client's link-local address


class Dhcp6Server:
    def __init__(self, device: "Device") -> None:
        self.device = device
        self.pools: dict[str, Dhcp6Pool] = {}
        self.interfaces: dict[str, str] = {}  # where it answers, and with which pool. "" finds the one that fits
        self.rapid: set[str] = set()  # where two messages are enough, when the client wants that too
        self.everywhere = False  # answer on every interface
        self.bindings: dict[Any, Binding6] = {}
        open_ports(device)

    @property
    def duid(self) -> bytes:
        return duid_of(self.device.base_mac)

    def active(self) -> list[Binding6]:
        now = self.device.clock.now
        return [b for b in self.bindings.values() if not b.offered and b.expires > now]

    def reset(self) -> None:
        self.bindings.clear()

    def _pool(self, iface: "Interface", link: IPv6Address | None) -> Dhcp6Pool | None:
        if link is not None:  # a relay says where the client is
            return next((p for p in self.pools.values() if p.network and link in p.network), None)
        name = self.interfaces.get(iface.name)
        if name:
            return self.pools.get(name)
        if name is None and not self.everywhere:
            return None
        here = [a.network for a in iface.v6.addresses]
        pools = list(self.pools.values())
        return next((p for p in pools if p.network in here), None) or next(
            (p for p in pools if p.network is None), None)

    def receive(self, data: bytes, src: IPv6Address, sport: int, iface: "Interface") -> None:
        """Answer a client, or a relay that speaks for one."""
        layers: list[Relayed6] = []
        try:
            while data[:1] == bytes([RELAY_FORWARD]):
                layers.append(Relayed6.decode(data))
                data = layers[-1].inside
            message = Dhcp6Message.decode(data)
        except PacketError:
            return
        link = next((layer.link for layer in reversed(layers) if not layer.link.is_unspecified), None)
        pool = self._pool(iface, link)
        if not pool or not message.client and message.kind != INFORMATION_REQUEST:
            return
        answer = self._answer(message, pool, layers[-1].peer if layers else src, iface, bool(layers))
        if answer is None:
            return
        out = answer.encode()
        for layer in reversed(layers):
            out = Relayed6(RELAY_REPLY, layer.hops, layer.link, layer.peer, out, layer.interface).encode()
        _send(self.device, out, src, SERVER_PORT6 if layers else CLIENT_PORT6, SERVER_PORT6, iface)

    def _answer(self, m: Dhcp6Message, pool: Dhcp6Pool, at: IPv6Address, iface: "Interface",
                relayed: bool) -> Dhcp6Message | None:
        if m.server and m.server != self.duid:
            if m.kind == REQUEST:  # the client chose another server
                self.bindings = {k: b for k, b in self.bindings.items() if not (b.client == m.client and b.offered)}
            return None
        if m.kind in (REQUEST, RENEW, RELEASE, DECLINE) and not m.server:
            return None
        common: dict[str, Any] = dict(client=m.client, server=self.duid, dns=pool.dns, domain=pool.domain, tftp=pool.tftp)
        if m.kind == INFORMATION_REQUEST:
            return Dhcp6Message(REPLY, m.xid, **common)
        if m.kind == CONFIRM:
            asked = [g.what for a in m.associations for g in a.grants if not a.prefixes]
            fine = pool.network is not None and all(ip in pool.network for ip in asked)
            return Dhcp6Message(REPLY, m.xid, **common, status=OK if fine else NOT_ON_LINK,
                                reason="All addresses still on link" if fine else "Some addresses are not on link")
        if m.kind in (RELEASE, DECLINE):
            for a in m.associations:
                for g in a.grants:
                    held = self.bindings.get(g.what)
                    if not held or held.client != m.client:
                        continue
                    del self.bindings[g.what]
                    self._point(held, iface, False)
                    if m.kind == RELEASE:
                        self.device.emit("dhcp6.released", what=g.what, client=m.client.hex())
                    else:  # somebody else has it, so keep it aside for an hour
                        self.bindings[g.what] = Binding6(g.what, b"", 0, self.device.clock.now + 3600, pool.name)
            return Dhcp6Message(REPLY, m.xid, client=m.client, server=self.duid, status=OK, reason="Success")
        if m.kind not in (SOLICIT, REQUEST, RENEW, REBIND):
            return None
        quick = m.kind == SOLICIT and m.rapid and (self.everywhere or iface.name in self.rapid)
        offer = m.kind == SOLICIT and not quick
        found = tuple(self._associate(a, m, pool, at, iface, offer, relayed) for a in m.associations)
        if m.kind == REBIND and not any(a.grants for a in found):
            return None
        return Dhcp6Message(ADVERTISE if offer else REPLY, m.xid, associations=found, rapid=quick,
                            **common)

    def _associate(self, a: Association, m: Dhcp6Message, pool: Dhcp6Pool, at: IPv6Address, iface: "Interface",
                   offer: bool, relayed: bool) -> Association:
        now = self.device.clock.now
        held = [b for b in self.bindings.values() if (b.client, b.number, isinstance(b.what, IPv6Network))
                == (m.client, a.number, a.prefixes) and b.pool == pool.name]
        if m.kind in (RENEW, REBIND) and not any(b.expires > now for b in held):
            return Association(a.number, a.prefixes, status=NO_BINDING, reason="Nothing is known of this lease")
        what = held[0].what if held else self._choose(a, m.client, pool)
        if what is None:
            self.device.emit("dhcp6.exhausted", pool=pool.name, client=m.client.hex())
            return Association(a.number, a.prefixes, status=NO_PREFIXES if a.prefixes else NO_ADDRESSES,
                               reason="No prefixes are available" if a.prefixes else "No addresses are available")
        known = self.bindings.get(what)
        if not offer:
            self.bindings[what] = Binding6(what, m.client, a.number, now + pool.valid, pool.name, False, at)
            if not relayed:
                self._point(self.bindings[what], iface, True)
            self.device.emit("dhcp6.leased", what=what, client=m.client.hex(), pool=pool.name)
        elif not known or known.expires <= now or known.offered:
            self.bindings[what] = Binding6(what, m.client, a.number, now + 60, pool.name, True, at)
        return Association(a.number, a.prefixes, (Grant(what, pool.preferred, pool.valid),),
                           pool.preferred // 2, pool.preferred * 4 // 5)

    def _choose(self, a: Association, client: bytes, pool: Dhcp6Pool) -> "IPv6Address | IPv6Network | None":
        """Addresses come from all over a network, so that nobody can guess them by counting."""
        now = self.device.clock.now

        def free(what: Any) -> bool:
            held = self.bindings.get(what)
            return not held or held.expires <= now
        if a.prefixes:
            whole, size = self.device.local_pools6.get(pool.delegate, (None, 0))
            if whole is None:
                return None
            step, count = 1 << (128 - size), 1 << (size - whole.prefixlen)
            nets = (IPv6Network((int(whole[0]) + n * step, size)) for n in range(min(count, 65536)))
            return next((net for net in nets if free(net)), None)
        if pool.network is None:
            return None
        room = (1 << (128 - pool.network.prefixlen)) - 2
        for attempt in range(1000):
            seed = hashlib.sha256(client + a.number.to_bytes(4, "big") + bytes([attempt & 255, attempt >> 8])).digest()
            ip = pool.network[1 + int.from_bytes(seed[:16], "big") % room] if room > 1 else pool.network[attempt & 1]
            if free(ip) and not self.device.stack.v6.is_local(ip):
                return ip
        return None

    def _point(self, binding: Binding6, iface: "Interface", on: bool) -> None:
        """A network that was given away is reached through whoever got it."""
        if isinstance(binding.what, IPv6Network) and binding.at is not None:
            point(self.device, binding.what, binding.at if on else None, iface)


def point(device: "Device", network: IPv6Network, via: IPv6Address | None, iface: "Interface") -> None:
    """Make or remove the route to a network that DHCPv6 gave away."""
    table = device.stack.v6
    if via is None:
        table.delegated.pop(network, None)
    else:
        table.delegated[network] = Route(network, "S", via, iface, 1)
    device.routes_changed()


def _send(device: "Device", data: bytes, dst: IPv6Address, dport: int, sport: int, iface: "Interface | None") -> None:
    near = dst.is_link_local or dst.is_multicast
    try:
        device.stack.send_udp(sport, data, dst, dport, interface=iface if near else None)
    except NetworkError as exc:
        device.stack.drop(str(exc), dst=dst)


def open_ports(device: "Device") -> None:
    """Listen as a server or relay."""
    def receive(data: bytes, src: IPv6Address, sport: int, iface: "Interface | None") -> None:
        if iface is None or src.version != 6:
            return
        if data[:1] == bytes([RELAY_REPLY]):
            _back(device, data)
        elif iface.v6.relays and not (data[:1] == bytes([RELAY_FORWARD]) and device.dhcp6_server):
            _onward(device, data, src, iface)
        elif device.dhcp6_server:
            device.dhcp6_server.receive(data, src, sport, iface)
    if SERVER_PORT6 not in device.stack.udp_sockets:
        device.stack.udp_open(SERVER_PORT6, receive)


def _onward(device: "Device", data: bytes, src: IPv6Address, iface: "Interface") -> None:
    """A relay wraps what it heard, so that the server knows which network it came from."""
    hops = 0
    if data[:1] == bytes([RELAY_FORWARD]):
        hops = data[1] + 1 if len(data) > 1 else 9
        if hops > 8:
            return
    link = next((a.ip for a in iface.v6.addresses if a.state == "preferred"), IPv6Address(0))
    wrapped = Relayed6(RELAY_FORWARD, hops, link, src, data, iface.name.encode()).encode()
    for server, out in iface.v6.relays:
        device.emit("dhcp6.relayed", interface=iface.name, kind=data[0], dst=server)
        _send(device, wrapped, server, SERVER_PORT6, SERVER_PORT6, device.interface(out) if out else None)


def _back(device: "Device", data: bytes) -> None:
    """An answer comes back to the relay, which unpacks it for its own client."""
    try:
        layer = Relayed6.decode(data)
    except PacketError:
        return
    iface = device.interfaces.get(layer.interface.decode("utf-8", "replace")) or next(
        (i for i in device.stack.v6.interfaces if any(a.ip == layer.link for a in i.v6.addresses)), None)
    if iface is None:
        return
    device.emit("dhcp6.relayed", interface=iface.name, kind=layer.inside[0] if layer.inside else 0, dst=layer.peer)
    if layer.inside[:1] == bytes([RELAY_REPLY]):
        _send(device, layer.inside, layer.peer, SERVER_PORT6, SERVER_PORT6, iface)
        return
    try:
        message = Dhcp6Message.decode(layer.inside)
    except PacketError:
        return
    if message.kind == REPLY:
        for a in message.associations:
            for g in a.grants if a.prefixes else ():
                point(device, g.what, layer.peer if g.valid else None, iface)
    _send(device, layer.inside, layer.peer, CLIENT_PORT6, SERVER_PORT6, iface)


class Dhcp6Client:
    """Keeps what one interface got from a DHCPv6 server.

    ``address`` asks for an address of its own, and ``prefix`` names a network to ask for and split up among the
    other interfaces. With neither it only asks for DNS servers and the like.
    """

    def __init__(self, device: "Device", iface: "Interface") -> None:
        self.device, self.iface = device, iface
        self.address = False
        self.prefix = ""
        self.rapid = False
        self.hinted = False  # asks because a router said so, and not because somebody set it up
        self.state = "INIT"
        self.lease: Dhcp6Message | None = None
        self.server = b""
        self.reached: IPv6Address | None = None  # the address the server answered from
        self.obtained = 0.0
        self.error: SpectreError | None = None
        self._xid = 0
        self._wait = self._began = 0.0
        self._offers: list[Dhcp6Message] = []
        self._kind = SOLICIT
        self._timers: list[Timer] = []
        self._waiting: list[Callable[[SpectreError | None], None]] = []
        if CLIENT_PORT6 not in device.stack.udp_sockets:
            device.stack.udp_open(CLIENT_PORT6, self._heard)

    def _heard(self, data: bytes, src: IPv6Address, sport: int, iface: "Interface | None") -> None:
        client = iface and self.device.dhcp6_clients.get(iface.name)
        try:
            message = Dhcp6Message.decode(data)
        except PacketError:
            return
        if client:
            client.reached = src
            client.receive(message)

    # --- what it holds -----------------------------------------------------
    @property
    def duid(self) -> bytes:
        return duid_of(self.device.base_mac)

    @property
    def number(self) -> int:
        """What it calls its lease: another one for each interface."""
        return 1 + list(self.device.interfaces).index(self.iface.name)

    def granted(self, prefixes: bool) -> "list[Grant]":
        return [g for a in self.lease.associations if a.prefixes == prefixes for g in a.grants if g.valid] \
            if self.lease else []

    @property
    def dns(self) -> tuple[IPv6Address, ...]:
        return self.lease.dns if self.lease else ()

    def expires(self) -> float:
        return self.obtained + max([g.valid for p in (False, True) for g in self.granted(p)] or [0])

    def _times(self) -> tuple[int, int]:
        """When to ask the same server again, and when to ask any."""
        mine = [a for a in self.lease.associations if a.grants] if self.lease else []
        shortest = min((g.preferred for a in mine for g in a.grants), default=0)
        first = min((a.renew for a in mine if a.renew), default=shortest // 2)
        second = min((a.rebind for a in mine if a.rebind), default=shortest * 4 // 5)
        return max(first, 1), max(second, first, 1)

    # --- starting and stopping ---------------------------------------------
    def start(self, done: Callable[[SpectreError | None], None] | None = None) -> None:
        """Ask from the beginning. ``done(error)`` runs once there is an answer."""
        if done:
            self._waiting.append(done)
        link = self.device.stack.v6.links.get(self.iface)
        if not link or link.state != "preferred":
            return  # it starts once the interface can talk
        if self._timers and self._wait and self._began == self.device.clock.now and not self.lease:
            return  # it has only just asked
        self._cancel()
        self.state = "SOLICIT" if self.address or self.prefix else "INFORMATION"
        self._ask(SOLICIT if self.address or self.prefix else INFORMATION_REQUEST)

    def stop(self, release: bool = True) -> None:
        if release and self.lease and self.server and self.iface.is_up and (self.granted(False) or self.granted(True)):
            self._kind, self._began, self._xid = RELEASE, self.device.clock.now, self._new_xid()
            self._send()
        self.ended()

    def ended(self) -> None:
        """The interface went down, or the lease is over."""
        self._cancel()
        self._apply(None)
        self.state, self.server = "INIT", b""

    def _cancel(self) -> None:
        for timer in self._timers:
            timer.cancel()
        self._timers.clear()

    def _after(self, seconds: float, callback: Callable, *args: Any, background: bool = False) -> None:
        self._timers.append(self.device.clock.after(seconds, callback, *args, background=background))

    def _new_xid(self) -> int:
        return self.device.clock.random.randrange(1 << 24)

    # --- asking ------------------------------------------------------------
    def _ask(self, kind: int) -> None:
        self._cancel()
        self._kind, self._xid, self._offers = kind, self._new_xid(), []
        self._began, self._wait = self.device.clock.now, 0.0
        self._again()

    def _again(self) -> None:
        """RFC 8415, 15: send, and send again after twice as long each time."""
        if self._offers:
            self._accept()
            return
        now = self.device.clock.now
        if self._kind == RENEW and now - self.obtained >= self._times()[1]:
            self._ask(REBIND)
            return
        if self._kind == REQUEST and self._wait >= 30:  # the server that offered something has gone
            self.start()
            return
        if self._waiting and now - self._began > 60:
            self._finish(DhcpTimeoutError(f"{self.iface.name}: no DHCPv6 server answered"))
        if self._kind in (SOLICIT, INFORMATION_REQUEST) and self._wait and self._wait <= 64 < 2.2 * self._wait:
            self.device.emit("dhcp6.failed", interface=self.iface.name)
        first, most = {RENEW: (10.0, 600.0), REBIND: (10.0, 600.0), REQUEST: (1.0, 30.0)}.get(self._kind, (1.0, 3600.0))
        sway = 1 + (self.device.clock.random.random() - (0 if self._kind == SOLICIT and not self._wait else 0.5)) / 5
        self._wait = min((2 * self._wait or first), most) * sway
        self._send()
        self._after(self._wait, self._again, background=self._wait > 60 or self._kind in (RENEW, REBIND))

    def _send(self) -> None:
        kind, lease = self._kind, self.lease
        asked = []
        for on, prefixes in ((self.address, False), (bool(self.prefix), True)):
            if not on or kind == INFORMATION_REQUEST:
                continue
            source = self._offers[0] if kind == REQUEST and self._offers else lease if kind not in (SOLICIT, REQUEST) else None
            grants = tuple(Grant(g.what) for a in (source.associations if source else ()) if a.prefixes == prefixes
                           for g in a.grants)
            asked.append(Association(self.number, prefixes, grants))
        server = self.server if kind in (REQUEST, RENEW, RELEASE, DECLINE) else b""
        message = Dhcp6Message(kind, self._xid, self.duid, server, tuple(asked), wishes=(23, 24, 17),
                               elapsed=min(65535, round((self.device.clock.now - self._began) * 100)),
                               rapid=self.rapid and kind == SOLICIT)
        _send(self.device, message.encode(), ALL_SERVERS, SERVER_PORT6, CLIENT_PORT6, self.iface)

    def _useful(self, message: Dhcp6Message) -> bool:
        return any(a.grants for a in message.associations)

    def receive(self, message: Dhcp6Message) -> None:
        if message.xid != self._xid or message.client != self.duid:
            return
        if message.kind == ADVERTISE and self._kind == SOLICIT:
            if not self._useful(message):
                return
            self._offers.append(message)
            if message.preference == 255 or self._wait > 1.2:  # the first second is for comparing offers
                self._accept()
        elif message.kind == REPLY and self._kind == INFORMATION_REQUEST:
            self._cancel()
            self.state, self.server = "BOUND", message.server
            self._apply(message)
            self.device.dhcp6_bound(self.iface, message)
            self._after(86400, self._ask, INFORMATION_REQUEST, background=True)
            self._finish(None)
        elif message.kind == REPLY and (self._kind in (REQUEST, RENEW, REBIND) or self._kind == SOLICIT and message.rapid):
            if self._useful(message):
                self._bind(message)
            elif self._kind != SOLICIT:  # the server knows nothing of it any more
                self.device.emit("dhcp6.refused", interface=self.iface.name)
                self._apply(None)
                self.start()

    def _accept(self) -> None:
        best = max(self._offers, key=lambda m: (m.preference, sum(bool(a.grants) for a in m.associations)))
        self._cancel()
        self.state, self.server = "REQUEST", best.server
        self._kind, self._xid, self._wait, self._began = REQUEST, self._new_xid(), 1.0, self.device.clock.now
        self._offers = [best]
        self._send()
        self._offers = []
        self._after(1.0, self._again)

    def _bind(self, message: Dhcp6Message) -> None:
        self._cancel()
        fresh = self.lease is None or [a.grants for a in self.lease.associations] != [a.grants for a in message.associations]
        self.server, self.state = message.server, "BOUND"
        self._apply(message)
        first, second = self._times()
        self._after(first, self._ask, RENEW, background=True)
        self._after(max(g.valid for a in message.associations for g in a.grants), self._expired, background=True)
        if fresh:
            self.device.emit("dhcp6.bound", interface=self.iface.name,
                             what=[g.what for p in (False, True) for g in self.granted(p)])
        self.device.dhcp6_bound(self.iface, message)
        self._finish(None)

    def _expired(self) -> None:
        self.device.emit("dhcp6.expired", interface=self.iface.name)
        self._apply(None)
        self.start()

    def declined(self, ip: IPv6Address) -> None:
        """Somebody else turned out to have the address that the server gave."""
        if any(g.what == ip for g in self.granted(False)):
            self._kind, self._began, self._xid = DECLINE, self.device.clock.now, self._new_xid()
            self._send()
            self._apply(None)
            self.start()

    def _finish(self, error: SpectreError | None) -> None:
        self.error = error
        waiting, self._waiting = self._waiting, []
        for done in waiting:
            done(error)

    # --- using it ----------------------------------------------------------
    def _apply(self, message: Dhcp6Message | None) -> None:
        """Put the addresses, networks and DNS servers of a lease to use, or stop using them."""
        before = self.lease
        if message is None and before is None:
            return
        v6, now = self.device.stack.v6, self.device.clock.now
        old = {g.what for g in self.granted(False)}, {g.what for g in self.granted(True)}
        self.lease, self.obtained = message, now
        for g in self.granted(False):
            held = next((a for a in self.iface.v6.addresses if a.ip == g.what), None)
            if held is None:
                held = Address(g.what, 128, "dhcp")
                self.iface.v6.addresses.append(held)
            if held.origin == "dhcp":
                held.valid_until, held.preferred_until = now + g.valid, now + g.preferred
        for ip in old[0] - {g.what for g in self.granted(False)}:
            v6.forget_address(self.iface, ip)
        networks = {g.what for g in self.granted(True)}
        for net in old[1] - networks:
            v6.delegated.pop(net, None)
        for net in networks:  # what nobody here uses goes nowhere, and not back to the provider
            v6.delegated[net] = Route(net, "S", None, v6.void, 1)
        if self.prefix:
            v6.set_prefix(self.prefix, min(networks, default=None))
        if before and not message or message and (before is None or before.dns != message.dns):
            gone = set(before.dns if before else ()) - {ip for c in self.device.dhcp6_clients.values() for ip in c.dns}
            v6.dns = [*self.dns, *(ip for ip in v6.dns if ip not in gone and ip not in self.dns)]
        if message and message.domain and not self.device.resolver.domain:
            self.device.resolver.domain = message.domain
        if self.iface.is_up:
            v6.settle(self.iface)
        self.device.addresses_changed()
