"""Layer 3 for IPv6: addresses that devices give themselves, neighbour discovery, forwarding and ICMPv6.

UDP, TCP and the ping tools live in ``stack``, which passes IPv6 packets on to
this half and gets them back once they have arrived.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from ipaddress import IPv6Address, IPv6Interface, IPv6Network
from typing import TYPE_CHECKING, Any

from .addresses import (ALL_NODES, ALL_ROUTERS, BROADCAST_MAC, UNSPECIFIED6, Mac, from_mac, group_mac,
                        solicited_node, to_host_interface6, without_zone)
from .clock import Timer
from .errors import (AddressOverlapError, ConfigurationError, MessageTooLongError, NetworkError, NoRouteError,
                     NoSourceAddressError, PacketDecodeError, PacketError)
from .packets import ETH_IPV6, ICMP6, Icmp6, IPv6
from .packets.ipv6 import NeighborMessage, Prefix, RouterAdvert, router_solicitation
from .routing import Route, RoutingTable

if TYPE_CHECKING:
    from .interfaces import Interface
    from .stack import IPStack

ALL_DHCP6 = IPv6Address("ff02::1:2")
LINK_LOCAL = IPv6Network("fe80::/64")
DEFAULT = IPv6Network("::/0")
DAD_SECONDS = 1.0  # how long to ask whether anyone else has an address before using it
TRIES, INTERVAL = 3, 1.0
REACHABLE, DELAY = 30.0, 5.0  # how long an answer is good for, and how long to wait before checking
FOREVER = 0xFFFFFFFF


@dataclass
class Address:
    """``origin`` is "manual", "eui-64", "auto", "dhcp" or "prefix"; ``state`` is "tentative", "preferred" or "duplicate"."""

    ip: IPv6Address
    prefix: int
    origin: str = "manual"
    state: str = "tentative"
    valid_until: float | None = None
    preferred_until: float | None = None

    @property
    def network(self) -> IPv6Network:
        return IPv6Network((self.ip, self.prefix), strict=False)

    def __str__(self) -> str:
        return f"{self.ip}/{self.prefix}"


@dataclass
class Settings:
    """The IPv6 side of one interface."""

    enabled: bool = False  # on even without an address of its own
    autoconf: bool = False  # follow what routers advertise
    addresses: list[Address] = field(default_factory=list)
    link_local: IPv6Address | None = None  # when it was chosen by hand
    suppress: bool = False  # do not advertise this router
    interval: int = 200  # seconds between advertisements
    lifetime: int = 1800
    dns: tuple[IPv6Address, ...] = ()  # for the devices here
    managed: bool = False
    other: bool = False
    hop_limit: int | None = None  # what a router asked for
    relays: list[tuple[IPv6Address, str]] = field(default_factory=list)  # DHCPv6 servers elsewhere, and the way out
    from_prefix: list[tuple[str, IPv6Interface]] = field(default_factory=list)  # addresses in a network we are given

    @property
    def active(self) -> bool:
        return self.enabled or self.autoconf or bool(self.addresses) or bool(self.from_prefix)


@dataclass
class Neighbour:
    """``confirmed`` is when it last answered us. ``probes`` counts questions it has not answered since."""

    mac: Mac
    confirmed: float
    router: bool = False
    static: bool = False
    probes: int = 0
    timer: Timer | None = None


@dataclass
class _Waiting:
    packets: list[IPv6] = field(default_factory=list)
    timer: Timer | None = None
    tries: int = 1


class IPv6Stack(RoutingTable):
    def __init__(self, partner: "IPStack") -> None:
        super().__init__(partner.device)
        self.partner = partner
        self.forwarding = False
        self.links: dict["Interface", Address] = {}  # each interface's link-local address, while it is up
        self.neighbours: dict[tuple["Interface", IPv6Address], Neighbour] = {}
        self.routers: dict[tuple["Interface", IPv6Address], float] = {}  # until when each may be used
        self.on_link: dict[tuple["Interface", IPv6Network], float] = {}
        self.dns: list[IPv6Address] = []
        self.protocols: dict[int, Any] = {}  # besides ICMPv6, TCP and UDP
        self.path_mtu: dict[IPv6Address, int] = {}
        self._waiting: dict[tuple["Interface", IPv6Address], _Waiting] = {}
        self._timers: dict[tuple, Timer] = {}
        self._heard: dict[IPv6Address, "Interface"] = {}  # where each link-local neighbour lives
        self._ident = 0
        self.delegated: dict[IPv6Network, Route] = {}  # networks that DHCPv6 gave away, or gave us
        self.prefixes: dict[str, IPv6Network] = {}  # the same by name, for the interfaces that take a part

    @property
    def void(self) -> "Interface":
        """Where packets go that nobody wants."""
        from .interfaces import Null
        known = self.device.interfaces.get("Null0")
        if known is None:
            known = self._void = getattr(self, "_void", None) or Null(self.device, "Null0")
        return known

    # --- timers ------------------------------------------------------------
    def _later(self, key: tuple, seconds: float, action: Any, *args: Any, background: bool = True) -> None:
        self._stop(key)
        self._timers[key] = self.device.clock.after(seconds, action, *args, background=background)

    def _stop(self, key: tuple) -> None:
        timer = self._timers.pop(key, None)
        if timer:
            timer.cancel()

    # --- addresses ---------------------------------------------------------
    @property
    def interfaces(self) -> "list[Interface]":
        return [i for i in self.device.interfaces.values() if i.v6.active]

    def usable(self, iface: "Interface") -> list[Address]:
        """The interface's addresses that passed the check for duplicates, link-local last."""
        now = self.device.clock.now if self.device.network else 0.0
        found = [a for a in iface.v6.addresses if a.state == "preferred"
                 and (a.valid_until is None or a.valid_until > now)]
        link = self.links.get(iface)
        return found + [link] if link and link.state == "preferred" else found

    def is_local(self, ip: IPv6Address) -> bool:
        ip = without_zone(ip)
        return ip.is_loopback or any(a.ip == ip for i in self.interfaces if i.is_up for a in self.usable(i))

    @property
    def is_global(self) -> bool:
        """Whether this device could talk to the IPv6 internet."""
        return any(not a.ip.is_link_local for i in self.interfaces if i.is_up for a in self.usable(i)) \
            and any(r.network == DEFAULT for r in self.routes())

    @property
    def settling(self) -> bool:
        """True while some address is still being checked for duplicates."""
        return any(a.state == "tentative" for i in self.interfaces if i.is_up
                   for a in [*i.v6.addresses, *([self.links[i]] if i in self.links else [])])

    def add_address(self, iface: "Interface", address: "IPv6Interface | str", *, eui64: bool = False) -> None:
        new = to_host_interface6(address)
        if eui64:
            if new.network.prefixlen > 64:
                raise ConfigurationError("An EUI-64 address needs a prefix of 64 bits or fewer")
            new = IPv6Interface((from_mac(new.network, iface.mac), new.network.prefixlen))
        if new.ip.is_link_local:
            iface.v6.link_local = new.ip
            self.links.pop(iface, None)
            self._begin(iface)
            return
        if new.network.prefixlen < 127 and new.ip == new.network.network_address:
            raise ConfigurationError(f"{new.ip} is the address that every router on {new.network} answers to")
        for other in self.interfaces:
            for a in other.v6.addresses:
                if other is not iface and a.network.overlaps(new.network):
                    raise AddressOverlapError(f"{new.network} overlaps with {other.name}", network=new.network,
                                              interface=other.name)
        if any(a.ip == new.ip for a in iface.v6.addresses):
            self._drop_address(iface, new.ip)
        iface.v6.addresses.append(Address(new.ip, new.network.prefixlen, "eui-64" if eui64 else "manual"))
        self._begin(iface)

    def remove_address(self, iface: "Interface", address: "IPv6Interface | str | None" = None) -> None:
        """One address, or all of them."""
        ip = to_host_interface6(address).ip if address else None
        if ip is not None and ip != iface.v6.link_local and all(a.ip != ip for a in iface.v6.addresses):
            raise ConfigurationError(f"{iface.name} does not have {ip}")
        if ip is None or ip == iface.v6.link_local:
            iface.v6.link_local = None
            self.links.pop(iface, None)
        for a in [a for a in iface.v6.addresses if ip in (None, a.ip)]:
            self._drop_address(iface, a.ip)
        self._begin(iface) if iface.v6.active else self._end(iface)
        self.device.addresses_changed()

    def _drop_address(self, iface: "Interface", ip: IPv6Address) -> None:
        iface.v6.addresses = [a for a in iface.v6.addresses if a.ip != ip]
        self._stop(("dad", iface, ip))

    def forget_address(self, iface: "Interface", ip: IPv6Address) -> None:
        """Stop using an address that somebody else gave out."""
        self._drop_address(iface, ip)

    def settle(self, iface: "Interface") -> None:
        """Check addresses that were just added, and start to use them."""
        self._begin(iface) if iface.v6.active else self._end(iface)

    def set_prefix(self, name: str, network: IPv6Network | None) -> None:
        """A network to split up arrived under this name, or went away."""
        if network is None:
            self.prefixes.pop(name, None)
        else:
            self.prefixes[name] = network
        for iface in self.interfaces:
            if any(n == name for n, _ in iface.v6.from_prefix):
                self.split_prefixes(iface)

    def split_prefixes(self, iface: "Interface") -> None:
        """Give an interface its addresses in the networks we were given."""
        wanted = {}
        for name, rest in iface.v6.from_prefix:
            whole = self.prefixes.get(name)
            if whole:
                keep = (1 << (128 - whole.prefixlen)) - 1
                wanted[IPv6Address(int(whole[0]) | int(rest.ip) & keep)] = rest.network.prefixlen
        for a in [a for a in iface.v6.addresses if a.origin == "prefix" and a.ip not in wanted]:
            self._drop_address(iface, a.ip)
        have = {a.ip for a in iface.v6.addresses}
        iface.v6.addresses += [Address(ip, size, "prefix") for ip, size in wanted.items() if ip not in have]
        self._begin(iface) if iface.v6.active else self._end(iface)
        self.device.addresses_changed()

    def set_enabled(self, iface: "Interface", on: bool) -> None:
        iface.v6.enabled = on
        self._begin(iface) if iface.v6.active else self._end(iface)

    def set_autoconf(self, iface: "Interface", on: bool) -> None:
        iface.v6.autoconf = on
        if not on:
            for a in [a for a in iface.v6.addresses if a.origin == "auto"]:
                self._drop_address(iface, a.ip)
            self.routers = {k: v for k, v in self.routers.items() if k[0] is not iface}
            self.on_link = {k: v for k, v in self.on_link.items() if k[0] is not iface}
            self._stop(("solicit", iface))
        self.interface_changed(iface)

    def set_forwarding(self, on: bool) -> None:
        for iface in self.interfaces if on != self.forwarding else []:
            self._advertise(iface, last=not on) if not on else \
                self._later(("advertise", iface), 0.05, self._advertise, iface) if self.device.network else None
        self.forwarding = on

    # --- coming up and going down ------------------------------------------
    def interface_changed(self, iface: "Interface") -> None:
        if iface.is_up and iface.v6.active:
            for a in iface.v6.addresses:
                a.state = "tentative"
                self._stop(("dad", iface, a.ip))
            old = self.links.pop(iface, None)
            if old:
                self._stop(("dad", iface, old.ip))
            self._begin(iface)
        else:
            self._end(iface)

    def _begin(self, iface: "Interface") -> None:
        """Check any new address for duplicates, and start using those that pass."""
        if not self.device.network or not iface.is_up:
            return
        for a in iface.v6.addresses:
            if a.origin == "eui-64":  # the MAC address may only be known now
                a.ip = from_mac(a.network, iface.mac)
        if iface not in self.links:
            own = iface.v6.link_local or from_mac(LINK_LOCAL, iface.mac)
            self.links[iface] = Address(own, 64, "manual" if iface.v6.link_local else "eui-64")
        for a in [self.links[iface], *iface.v6.addresses]:
            if a.state != "tentative" or ("dad", iface, a.ip) in self._timers:
                continue
            if not iface.has_neighbours:
                a.state = "preferred"
                continue
            self._later(("dad", iface, a.ip), DAD_SECONDS, self._unique, iface, a, background=False)
            self._solicit(iface, a.ip, UNSPECIFIED6)
        if not iface.has_neighbours:
            self.device.addresses_changed()

    def _unique(self, iface: "Interface", address: Address) -> None:
        self._timers.pop(("dad", iface, address.ip), None)
        address.state = "preferred"
        self.device.emit("ipv6.address", interface=iface.name, ip=address.ip)
        if address is self.links.get(iface):
            if iface.v6.autoconf:
                self._ask_routers(iface, 4.0)
            if iface.name in self.device.dhcp6_clients:
                self.device.dhcp6_clients[iface.name].start()
        if self.forwarding:
            self._later(("advertise", iface), 0.05, self._advertise, iface)
        self.device.addresses_changed()

    def _duplicate(self, iface: "Interface", ip: IPv6Address, mac: Mac | None) -> None:
        self._stop(("dad", iface, ip))
        for a in [self.links.get(iface), *iface.v6.addresses]:
            if a and a.ip == ip:
                a.state = "duplicate"
        self.device.emit("ipv6.duplicate", interface=iface.name, ip=ip, mac=mac)
        if iface.name in self.device.dhcp6_clients:
            self.device.dhcp6_clients[iface.name].declined(ip)

    def _end(self, iface: "Interface") -> None:
        self.links.pop(iface, None)
        iface.v6.addresses = [a for a in iface.v6.addresses if a.origin != "auto"]
        if iface.name in self.device.dhcp6_clients:
            self.device.dhcp6_clients[iface.name].ended()
        for key in [k for k in self._timers if iface in k]:
            self._stop(key)
        for key in [k for k in self._waiting if k[0] is iface]:
            self._give_up(key, "interface changed while waiting for a neighbour", tell=False)
        for key in [k for k in self.neighbours if k[0] is iface]:
            self._forget(key)
        self.routers = {k: v for k, v in self.routers.items() if k[0] is not iface}
        self.on_link = {k: v for k, v in self.on_link.items() if k[0] is not iface}
        self._heard = {ip: i for ip, i in self._heard.items() if i is not iface}
        if not self.routers:
            self.dns = []

    def reset(self) -> None:
        """Lose everything a power cut would lose."""
        for iface in list(self.device.interfaces.values()):
            self._end(iface)
        self.path_mtu.clear()

    def _forget(self, key: "tuple[Interface, IPv6Address]") -> None:
        gone = self.neighbours.pop(key, None)
        if gone and gone.timer:
            gone.timer.cancel()

    def clear_neighbours(self) -> None:
        for key in [k for k, n in self.neighbours.items() if not n.static]:
            self._forget(key)

    # --- routes ------------------------------------------------------------
    def connected(self) -> list[Route]:
        now = self.device.clock.now if self.device.network else 0.0
        out = [Route(a.network, "C", None, i) for i in self.interfaces if i.is_up
               for a in i.v6.addresses if a.state != "duplicate" and a.origin not in ("auto", "dhcp")]
        return out + [r for r in (Route(net, "C", None, i) for (i, net), until in self.on_link.items()
                                  if until > now and i.is_up) if r not in out]

    def _extra(self) -> list[Route]:
        now = self.device.clock.now if self.device.network else 0.0
        ways = [Route(DEFAULT, "RA", ip, i, 2) for (i, ip), until in self.routers.items() if until > now]
        # A router that stopped answering is only tried again when there is no other
        answering = [r for r in ways if (r.interface, r.next_hop) in self.neighbours]
        return super()._extra() + list(self.delegated.values()) + (answering or ways)

    def _interface_for(self, dst: IPv6Address) -> "Interface":
        """Link-local addresses exist on every interface, so the zone (%eth0) or experience has to say which."""
        if dst.scope_id:
            return self.device.interface(dst.scope_id)
        if dst in self._heard:
            return self._heard[dst]
        up = [i for i in self.interfaces if i.is_up]
        if len(up) == 1:
            return up[0]
        raise NoRouteError(f"{dst} could be on any interface", device=self.device.name, dst=dst,
                           hint=f"Name one, such as {dst}%{up[0].name}." if up else None)

    def lookup(self, dst: IPv6Address, avoid: "Interface | None" = None) -> "tuple[Interface, IPv6Address]":
        if dst.is_link_local or dst.is_multicast:
            return self._interface_for(dst), without_zone(dst)
        return super().lookup(dst, avoid)

    def mtu_to(self, dst: IPv6Address) -> int:
        mtu = 1500 if self.is_local(dst) else self.lookup(dst)[0].mtu
        return min(mtu, self.path_mtu.get(without_zone(dst), 65535))

    # --- sending -----------------------------------------------------------
    def source_for(self, dst: IPv6Address, iface: "Interface | None" = None) -> IPv6Address:
        """RFC 6724 in short: the same scope as the destination, then the longest common start."""
        if iface is None:
            if self.is_local(dst):
                return without_zone(dst)
            iface = self.lookup(dst)[0]
        here = self.usable(iface)
        if dst.is_link_local or dst.is_multicast and int(dst) >> 112 & 15 == 2:
            here = [a for a in here if a.ip.is_link_local]
        else:
            here = [a for a in here if not a.ip.is_link_local] or [
                a for i in self.interfaces if i.is_up for a in self.usable(i) if not a.ip.is_link_local]
        if not here:
            raise NoSourceAddressError(f"{iface.name} has no IPv6 address to reach {dst} from")
        now = self.device.clock.now
        return max(here, key=lambda a: (a.preferred_until is None or a.preferred_until > now,
                                        128 - (int(a.ip) ^ int(dst)).bit_length())).ip

    def send(self, proto: int, payload: bytes, dst: IPv6Address, *, src: IPv6Address | None = None,
             ttl: int | None = None, interface: "Interface | None" = None, dscp: int = 0,
             avoid: "Interface | None" = None) -> None:
        """Send from this device. Raises NetworkError when it cannot leave at all."""
        if len(payload) > 65535:
            raise MessageTooLongError(f"{len(payload)} bytes do not fit in one IPv6 packet")
        self._ident = (self._ident + 1) & 0xFFFFFFFF
        plain = without_zone(dst)
        hop = plain
        if interface is None and not self.is_local(dst):
            interface, hop = self.lookup(dst, avoid)
        src = src or (without_zone(dst) if interface is None else self.source_for(plain, interface))
        limit = ttl if ttl is not None else (interface.v6.hop_limit if interface else None) or self.partner.ttl
        packet = IPv6(src, plain, proto, payload, limit, self._ident, dscp=dscp)
        if interface is None:
            self.device.clock.after(0.00001, self._deliver, packet, None)
            return
        for part in packet.fragments(min(interface.mtu, self.path_mtu.get(plain, 65535))):
            self._transmit(part, interface, hop)

    def _reply(self, proto: int, payload: bytes, dst: IPv6Address, src: IPv6Address | None,
               iface: "Interface | None" = None) -> None:
        try:
            self.send(proto, payload, dst, src=src, interface=iface if dst.is_link_local else None)
        except NetworkError as exc:
            self.partner.drop(str(exc), dst=dst)

    def _transmit(self, packet: IPv6, iface: "Interface", hop: IPv6Address) -> None:
        if iface.name == "Null0":
            self.partner.drop("routed to Null0", packet)
            self.send_error(packet, Icmp6(Icmp6.UNREACHABLE, 0))
        elif iface.point_to_point:
            iface.send(BROADCAST_MAC, ETH_IPV6, packet.encode())
        elif hop.is_multicast:
            iface.send(group_mac(hop), ETH_IPV6, packet.encode())
        else:
            known = self.neighbours.get((iface, hop))
            if known:
                iface.send(known.mac, ETH_IPV6, packet.encode())
                self._maybe_check((iface, hop), known)
            else:
                self._ask((iface, hop), packet)

    # --- neighbours --------------------------------------------------------
    def _solicit(self, iface: "Interface", target: IPv6Address, src: IPv6Address | None = None,
                 to: IPv6Address | None = None) -> None:
        """Ask who has an address. ``src`` is :: when checking for duplicates."""
        if src is None:
            try:
                src = self.source_for(target, iface)
            except NoSourceAddressError:
                return
        dst = to or solicited_node(target)
        message = NeighborMessage(target, None if src == UNSPECIFIED6 else iface.mac)
        packet = IPv6(src, dst, ICMP6, message.icmp().encode(src, dst), 255)
        known = self.neighbours.get((iface, to)) if to else None
        iface.send(known.mac if known else group_mac(dst), ETH_IPV6, packet.encode())

    def _ask(self, key: "tuple[Interface, IPv6Address]", packet: IPv6) -> None:
        if key not in self._waiting:
            self._waiting[key] = _Waiting(timer=self.device.clock.after(INTERVAL, self._ask_again, key))
            self._solicit(*key)
        waiting = self._waiting[key].packets
        if len(waiting) >= 256:
            self.partner.drop("neighbour queue is full", packet)
        else:
            waiting.append(packet)

    def _ask_again(self, key: "tuple[Interface, IPv6Address]") -> None:
        entry = self._waiting[key]
        if entry.tries < TRIES:
            entry.tries += 1
            entry.timer = self.device.clock.after(INTERVAL, self._ask_again, key)
            self._solicit(*key)
        else:
            self.device.emit("ndp.failed", interface=key[0].name, ip=key[1])
            self._give_up(key, f"no answer from {key[1]}")

    def _give_up(self, key: "tuple[Interface, IPv6Address]", reason: str, tell: bool = True) -> None:
        entry = self._waiting.pop(key)
        entry.timer.cancel()
        for packet in entry.packets:
            self.partner.drop(reason, packet)
            if tell:
                self.send_error(packet, Icmp6(Icmp6.UNREACHABLE, Icmp6.HOST))

    def _maybe_check(self, key: "tuple[Interface, IPv6Address]", known: Neighbour) -> None:
        """Unlike ARP, IPv6 notices when a neighbour in use has gone (RFC 4861, 7.3)."""
        if not known.static and not known.timer and self.device.clock.now - known.confirmed > REACHABLE:
            known.timer = self.device.clock.after(DELAY, self._check, key, background=True)

    def _check(self, key: "tuple[Interface, IPv6Address]") -> None:
        known = self.neighbours.get(key)
        if known is None:
            return
        if known.probes >= TRIES:
            self._forget(key)
            self.device.emit("ndp.lost", interface=key[0].name, ip=key[1])
            return
        known.probes += 1
        known.timer = self.device.clock.after(INTERVAL, self._check, key, background=True)
        self._solicit(key[0], key[1], to=key[1])

    def _learn(self, iface: "Interface", ip: IPv6Address, mac: Mac, *, confirmed: bool = False,
               router: bool | None = None) -> None:
        key = iface, ip
        known = self.neighbours.get(key)
        now = self.device.clock.now
        if known is None:
            known = self.neighbours[key] = Neighbour(mac, now if confirmed else now - REACHABLE - 1)
            self.device.emit("ndp.learned", interface=iface.name, ip=ip, mac=mac)
        elif known.static:
            return
        if known.mac != mac:
            known.mac, known.confirmed = mac, now - REACHABLE - 1
        if confirmed:
            known.confirmed, known.probes = now, 0
            if known.timer:
                known.timer.cancel()
                known.timer = None
        if router is not None:
            known.router = router
        waiting = self._waiting.pop(key, None)
        if waiting:
            waiting.timer.cancel()
            for packet in waiting.packets:
                iface.send(known.mac, ETH_IPV6, packet.encode())

    def _neighbour_message(self, packet: IPv6, icmp: Icmp6, iface: "Interface") -> None:
        message = NeighborMessage.read(icmp)
        target = message.target
        mine = next((a for a in [self.links.get(iface), *iface.v6.addresses] if a and a.ip == target), None)
        if message.advert:
            if mine and mine.state == "tentative":
                self._duplicate(iface, target, message.mac)
            elif mine and mine.state != "duplicate":
                self.device.emit("ipv6.conflict", interface=iface.name, ip=target, mac=message.mac)
            elif message.mac and ((iface, target) in self.neighbours or (iface, target) in self._waiting):
                self._learn(iface, target, message.mac, confirmed=message.solicited, router=message.router)
            return
        if packet.src != UNSPECIFIED6 and message.mac:
            self._learn(iface, packet.src, message.mac)
        if not mine or mine.state == "duplicate":
            return
        if mine.state == "tentative":
            if packet.src == UNSPECIFIED6:  # someone else is checking the same address
                self._duplicate(iface, target, None)
            return
        asked = packet.src != UNSPECIFIED6
        dst = packet.src if asked else ALL_NODES
        answer = NeighborMessage(target, iface.mac, True, self.forwarding, asked, True)
        known = self.neighbours.get((iface, dst))
        iface.send(known.mac if known else group_mac(ALL_NODES if not asked else solicited_node(dst)), ETH_IPV6,
                   IPv6(target, dst, ICMP6, answer.icmp().encode(target, dst), 255).encode())

    # --- routers and the devices that follow them --------------------------
    def _ask_routers(self, iface: "Interface", wait: float) -> None:
        """RFC 7559: keep asking, less and less often, until a router speaks up."""
        link = self.links.get(iface)
        if not link or link.state != "preferred" or any(i is iface for i, _ in self.routers):
            return
        icmp = router_solicitation(iface.mac)
        iface.send(group_mac(ALL_ROUTERS), ETH_IPV6, IPv6(
            link.ip, ALL_ROUTERS, ICMP6, icmp.encode(link.ip, ALL_ROUTERS), 255).encode())
        # up to a tenth sooner or later, different for each device, so that a building full of PCs does not ask at once
        own = (iface.mac.value * 2_654_435_761 & 0xFFFFFFFF) / 0xFFFFFFFF
        self._later(("solicit", iface), wait * (0.9 + own / 5), self._ask_routers, iface, min(wait * 2, 3600.0))

    def _advertise(self, iface: "Interface", last: bool = False) -> None:
        """Tell everyone here that this is a router. ``last`` says goodbye."""
        self._stop(("advertise", iface))
        link, settings = self.links.get(iface), iface.v6
        if not self.forwarding and not last or settings.suppress or not iface.has_neighbours \
                or not link or link.state != "preferred" or not iface.is_up:
            return
        prefixes = tuple(Prefix(net) for net in dict.fromkeys(
            a.network for a in settings.addresses if a.state == "preferred") if net.prefixlen < 128)
        icmp = RouterAdvert(iface.mac, prefixes, 0 if last else settings.lifetime, 64, settings.managed,
                            settings.other, iface.mtu, settings.dns, 3 * settings.interval).icmp()
        iface.send(group_mac(ALL_NODES), ETH_IPV6, IPv6(
            link.ip, ALL_NODES, ICMP6, icmp.encode(link.ip, ALL_NODES), 255).encode())
        if not last:
            self._later(("advertise", iface), settings.interval, self._advertise, iface)

    def advertise_soon(self) -> None:
        """An address or a setting changed, so what was advertised is out of date."""
        for iface in self.interfaces:
            if self.forwarding and ("advertise", iface) in self._timers:
                self._later(("advertise", iface), 0.05, self._advertise, iface)

    def _follow(self, packet: IPv6, icmp: Icmp6, iface: "Interface") -> None:
        """A router introduced itself."""
        if not packet.src.is_link_local or not iface.v6.autoconf:
            return
        advert, now = RouterAdvert.read(icmp), self.device.clock.now
        if advert.mac:
            self._learn(iface, packet.src, advert.mac, router=True)
        key = iface, packet.src
        if advert.lifetime:
            if key not in self.routers:
                self.device.emit("router.found", interface=iface.name, ip=packet.src)
            self.routers[key] = now + advert.lifetime
            self._stop(("solicit", iface))
        elif self.routers.pop(key, None):
            self.device.emit("router.lost", interface=iface.name, ip=packet.src)
        iface.v6.hop_limit = advert.hop_limit or None
        for p in advert.prefixes:
            if p.network.is_link_local or p.preferred > p.valid:
                continue
            if p.on_link:
                self.on_link[iface, p.network] = now + p.valid
            if p.autonomous and p.network.prefixlen == 64:
                self._name_self(iface, p, now)
        self.device.router_advised(iface, advert.managed, advert.other)
        if advert.dns:
            others = [ip for ip in self.dns if ip not in advert.dns]
            self.dns = [*(advert.dns if advert.dns_lifetime else ()), *others]

    def _name_self(self, iface: "Interface", prefix: Prefix, now: float) -> None:
        ip = from_mac(prefix.network, iface.mac)
        held = next((a for a in iface.v6.addresses if a.ip == ip), None)
        if held is None:
            if not prefix.valid:
                return
            held = Address(ip, 64, "auto")
            iface.v6.addresses.append(held)
        if held.origin == "auto":
            held.valid_until = None if prefix.valid == FOREVER else now + prefix.valid
            held.preferred_until = None if prefix.preferred == FOREVER else now + prefix.preferred
        self._begin(iface)

    # --- receiving ---------------------------------------------------------
    def _wanted(self, dst: IPv6Address, iface: "Interface") -> bool:
        """Whether this interface listens to a multicast group."""
        if dst == ALL_NODES or dst == ALL_ROUTERS and self.forwarding:
            return True
        if dst in self.partner.groups or dst == ALL_DHCP6 and self.device.hears_dhcp6(iface):
            return True
        return any(solicited_node(a.ip) == dst for a in [self.links.get(iface), *iface.v6.addresses] if a)

    def receive(self, iface: "Interface", packet: IPv6) -> None:
        if not iface.v6.active:
            self.partner.drop("IPv6 is off here", packet)
            return
        if packet.dst.is_loopback or packet.src.is_loopback or packet.src.is_multicast:
            self.partner.drop("impossible address", packet)
            return
        if packet.src.is_link_local:
            self._heard[packet.src] = iface
        gate, split = self.partner.gate, packet.is_fragment
        if gate and gate.both:
            packet = gate.arriving(packet, iface)
            if packet is None:
                return
            split = split and not packet.is_fragment  # the gate put it together, and it has to leave in pieces again
        if packet.dst.is_multicast:
            if self._wanted(packet.dst, iface):
                self._deliver(packet, iface)
        elif packet.dst.is_link_local:
            if any(a.ip == packet.dst for a in self.usable(iface)):
                self._deliver(packet, iface)
        elif self.is_local(packet.dst):
            self._deliver(packet, iface)
        elif not self.forwarding:
            self.partner.drop("not a router", packet)
        else:
            self._forward(packet, iface, split)

    def _forward(self, packet: IPv6, came_in: "Interface", split: bool = False) -> None:
        if packet.src.is_link_local or packet.src == UNSPECIFIED6:
            self.partner.drop("link-local addresses stay on their link", packet)
            return
        lower = self.partner.decrement_ttl
        if lower and packet.ttl <= 1:
            self.partner.drop("hop limit reached", packet)
            self.send_error(packet, Icmp6(Icmp6.TIME_EXCEEDED), iface=came_in)
            return
        try:
            iface, hop = self.lookup(packet.dst)
        except NoRouteError:
            self.partner.drop("no route", packet)
            self.send_error(packet, Icmp6(Icmp6.UNREACHABLE, Icmp6.NET), iface=came_in)
            return
        gate = self.partner.gate
        if gate and gate.both:
            packet = gate.leaving(packet, came_in, iface)
            if packet is None:
                return
        if packet.size > iface.mtu and not split:
            self.partner.drop("too big, and IPv6 routers do not fragment", packet)
            self.send_error(packet, Icmp6(Icmp6.TOO_BIG, 0, iface.mtu >> 16, iface.mtu & 0xFFFF), iface=came_in)
            return
        packet = replace(packet, ttl=packet.ttl - lower)
        self.device.emit("packet.forwarded", src=packet.src, dst=packet.dst, ttl=packet.ttl,
                         in_interface=came_in.name, out_interface=iface.name)
        for part in packet.fragments(min(iface.mtu, 1280)) if split else [packet]:
            self._transmit(part, iface, hop)

    def _deliver(self, packet: IPv6, iface: "Interface | None") -> None:
        if packet.proto in self.protocols:
            whole = self.partner.whole(packet) if self.device.powered else None
            if whole:
                self.protocols[packet.proto](whole, iface)
            return
        if packet.proto != ICMP6:
            self.partner._deliver(packet, iface)
            return
        whole = self.partner.whole(packet) if self.device.powered else None
        if whole is None:
            return
        try:
            self._receive_icmp(whole, Icmp6.decode(whole.payload, whole.src, whole.dst), iface)
        except PacketDecodeError as exc:
            self.partner.drop(str(exc), packet)

    # --- ICMPv6 ------------------------------------------------------------
    def send_error(self, about: IPv6, error: Icmp6, src: IPv6Address | None = None,
                   iface: "Interface | None" = None) -> None:
        """RFC 4443: never answer errors, or anything sent to or from a group."""
        if about.offset or about.src == UNSPECIFIED6 or about.src.is_multicast \
                or about.dst.is_multicast and error.type != Icmp6.TOO_BIG:
            return
        if about.proto == ICMP6 and about.payload[:1] and (about.payload[0] < 128 or about.payload[0] > 132):
            return
        if src is None and iface is not None:
            try:
                src = self.source_for(about.src, iface)
            except NoSourceAddressError:
                pass
        try:
            src = src or self.source_for(about.src)
        except NetworkError as exc:
            self.partner.drop(str(exc), dst=about.src)
            return
        quoted = about.encode()[:1232]
        self._reply(ICMP6, replace(error, payload=quoted).encode(src, about.src), about.src, src, iface)

    def _receive_icmp(self, packet: IPv6, icmp: Icmp6, iface: "Interface | None") -> None:
        if icmp.type in (Icmp6.NEIGHBOR_SOLICIT, Icmp6.NEIGHBOR_ADVERT, Icmp6.ROUTER_SOLICIT, Icmp6.ROUTER_ADVERT):
            if packet.ttl != 255 or iface is None:  # it must come from a neighbour
                return
            if icmp.type == Icmp6.ROUTER_ADVERT:
                self._follow(packet, icmp, iface)
            elif icmp.type == Icmp6.ROUTER_SOLICIT:
                if self.forwarding and ("advertise", iface) in self._timers:
                    self._later(("advertise", iface), 0.05, self._advertise, iface)
            else:
                self._neighbour_message(packet, icmp, iface)
            return
        if icmp.type == Icmp6.ECHO_REQUEST:
            self.device.emit("icmp.echo", src=packet.src, dst=packet.dst, seq=icmp.seq)
            try:
                src = packet.dst if not packet.dst.is_multicast else self.source_for(packet.src, iface)
            except NetworkError as exc:
                self.partner.drop(str(exc), packet)
                return
            self._reply(ICMP6, replace(icmp, type=Icmp6.ECHO_REPLY).encode(src, packet.src), packet.src, src, iface)
            return
        original = None
        if icmp.is_error:
            try:
                original = IPv6.decode(icmp.payload, quoted=True)
            except PacketError:
                return
            if icmp.type == Icmp6.TOO_BIG and icmp.mtu >= 1280:
                self.path_mtu[original.dst] = min(icmp.mtu, self.path_mtu.get(original.dst, 65535))
        for listener in list(self.partner.icmp_listeners):
            listener(icmp, packet)
        if original:
            self.partner.error_for(icmp, original, packet.src)
