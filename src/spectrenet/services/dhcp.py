"""DHCP: the server with its address pools, and the client."""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from typing import TYPE_CHECKING, Callable

from ..addresses import LIMITED_BROADCAST, UNSPECIFIED, Mac, to_ip, to_network
from ..clock import Timer
from ..errors import (SpectreError, ConfigurationError, DhcpTimeoutError, NetworkError, PacketError)
from ..packets.dhcp import (ACK, DISCOVER, NAK, OFFER, RELEASE, REQUEST, DhcpMessage, agent_switch)

if TYPE_CHECKING:
    from ..devices import Device
    from ..interfaces import Interface

SERVER_PORT, CLIENT_PORT = 67, 68


@dataclass
class DhcpPool:
    name: str
    network: IPv4Network | None = None
    router: IPv4Address | None = None
    dns: tuple[IPv4Address, ...] = ()
    domain: str = ""
    lease: int = 86400
    tftp: tuple[IPv4Address, ...] = ()  # option 150, for phones

    @classmethod
    def make(cls, name: str, network: str, router: str | None = None, dns: "str | list[str] | None" = None,
             domain: str = "", lease: int = 86400,
             tftp: "str | list[str] | None" = None) -> "DhcpPool":
        servers = [dns] if isinstance(dns, str) else dns or []
        phones = [tftp] if isinstance(tftp, str) else tftp or []
        return cls(name, to_network(network), to_ip(router) if router else None,
                   tuple(map(to_ip, servers)), domain, lease, tuple(map(to_ip, phones)))


@dataclass
class Binding:
    ip: IPv4Address
    mac: Mac
    expires: float
    offered: bool = False
    hostname: str = ""


@dataclass
class DhcpServer:
    device: "Device"
    pools: dict[str, DhcpPool] = field(default_factory=dict)
    excluded: list[tuple[IPv4Address, IPv4Address]] = field(default_factory=list)
    bindings: dict[IPv4Address, Binding] = field(default_factory=dict)

    fixed: "dict[Mac, IPv4Address]" = field(default_factory=dict)  # those who always get the same one
    trust_agents: bool = True  # answer requests that a switch marked with option 82 but no relay sent on

    running: bool = False

    def __post_init__(self) -> None:
        self.start()

    def start(self) -> None:
        if not self.running:
            self.socket = self.device.stack.udp_open(SERVER_PORT, self._receive)
            self.running = True

    def add_pool(self, pool: DhcpPool) -> DhcpPool:
        self.pools[pool.name] = pool
        return pool

    def only(self, network: IPv4Network, ranges: "list[tuple[IPv4Address, IPv4Address]]") -> None:
        """Hand out nothing but these addresses of a network. This replaces what was excluded there before."""
        self.excluded = [(low, high) for low, high in self.excluded if low not in network]
        first, last = int(network[0]), int(network[-1])
        for low, high in sorted(ranges):
            if int(low) > first:
                self.excluded.append((IPv4Address(first), low - 1))
            first = max(first, int(high) + 1)
        if first <= last:
            self.excluded.append((IPv4Address(first), IPv4Address(last)))

    def ranges(self, network: IPv4Network) -> "list[tuple[IPv4Address, IPv4Address]]":
        """What is left to hand out, as runs of addresses."""
        out, start = [], int(network[0])
        for low, high in sorted(e for e in self.excluded if e[0] in network):
            if int(low) > start:
                out.append((IPv4Address(start), low - 1))
            start = max(start, int(high) + 1)
        return out + [(IPv4Address(start), network[-1])] * (start <= int(network[-1]))

    def exclude(self, first: str, last: str | None = None) -> None:
        low, high = to_ip(first), to_ip(last or first)
        if low > high:
            raise ConfigurationError(f"The range {low} to {high} is backwards")
        self.excluded.append((low, high))

    def close(self) -> None:
        if self.running:
            self.socket.close()
            self.running = False

    def active(self) -> list[Binding]:
        now = self.device.clock.now
        return sorted((b for b in self.bindings.values() if not b.offered and b.expires > now),
                      key=lambda b: b.ip)

    def _pool_for(self, iface: "Interface | None", message: DhcpMessage) -> DhcpPool | None:
        """By the relay that passed it on, the address being renewed, or the interface it came in on."""
        places = [message.relay_ip] if message.relay_ip != UNSPECIFIED else [message.client_ip, iface and iface.ip]
        return next((p for near in places for p in self.pools.values()
                     if p.network and near and near in p.network), None)

    def _free(self, ip: IPv4Address, pool: DhcpPool, mac: Mac) -> bool:
        if mac in self.fixed or ip in self.fixed.values():
            return self.fixed.get(mac) == ip and ip in pool.network
        held = self.bindings.get(ip)
        return (ip in pool.network and ip not in (pool.network.network_address, pool.network.broadcast_address)
                and ip != pool.router and not self.device.stack.is_local(ip)
                and not any(low <= ip <= high for low, high in self.excluded)
                and (not held or held.mac == mac or held.expires <= self.device.clock.now))

    def _choose(self, pool: DhcpPool, message: DhcpMessage) -> IPv4Address | None:
        mine = [b.ip for b in self.bindings.values() if b.mac == message.client_mac]
        if message.client_mac in self.fixed:
            mine = [self.fixed[message.client_mac]]
        for ip in mine + ([message.requested_ip] if message.requested_ip else []):
            if self._free(ip, pool, message.client_mac):
                return ip
        return next((ip for ip in pool.network.hosts() if self._free(ip, pool, message.client_mac)), None)

    def _receive(self, data: bytes, src: IPv4Address, sport: int, iface: "Interface | None") -> None:
        try:
            message = DhcpMessage.decode(data)
        except PacketError:
            return
        mac, now = message.client_mac, self.device.clock.now
        if message.agent and message.relay_ip == UNSPECIFIED and not self.trust_agents \
                and agent_switch(message.agent) != self.device.base_mac:
            self.device.emit("dhcp.untrusted_relay", mac=mac, kind=message.kind)
            return
        if message.kind == RELEASE:
            if message.client_ip in self.bindings and self.bindings[message.client_ip].mac == mac:
                del self.bindings[message.client_ip]
                self.device.emit("dhcp.released", ip=message.client_ip, mac=mac)
            return
        pool = self._pool_for(iface, message)
        if not pool or iface is None or iface.ip is None:
            return
        if message.kind == DISCOVER:
            ip = self._choose(pool, message)
            if ip is None:
                self.device.emit("dhcp.exhausted", pool=pool.name, mac=mac)
                return
            for old in [b for b in self.bindings.values() if b.mac == mac and b.ip != ip and b.offered]:
                del self.bindings[old.ip]
            if ip not in self.bindings or self.bindings[ip].offered or self.bindings[ip].mac != mac:
                self.bindings[ip] = Binding(ip, mac, now + 60, True, message.hostname)
            self._reply(OFFER, message, pool, iface, ip)
        elif message.kind == REQUEST:
            if message.server_id and not self.device.stack.is_local(
                message.server_id
            ):  # the client chose another server
                for old in [b for b in self.bindings.values() if b.mac == mac and b.offered]:
                    del self.bindings[old.ip]
                return
            ip = message.requested_ip or message.client_ip
            if not self._free(ip, pool, mac):
                self._reply(NAK, message, pool, iface, UNSPECIFIED)
                return
            self.bindings[ip] = Binding(ip, mac, now + pool.lease, False, message.hostname)
            self.device.emit("dhcp.leased", ip=ip, mac=mac, pool=pool.name)
            self._reply(ACK, message, pool, iface, ip)

    def _reply(self, kind: int, to: DhcpMessage, pool: DhcpPool, iface: "Interface", ip: IPv4Address) -> None:
        reply = DhcpMessage(kind, to.xid, to.client_mac, server_id=iface.ip, agent=to.agent, relay_ip=to.relay_ip)
        if kind != NAK:
            reply = DhcpMessage(kind, to.xid, to.client_mac, your_ip=ip, server_id=iface.ip,
                                netmask=pool.network.netmask, router=pool.router, dns=pool.dns,
                                lease=pool.lease, domain=pool.domain, tftp=pool.tftp, agent=to.agent,
                                relay_ip=to.relay_ip)
        try:
            if to.relay_ip != UNSPECIFIED:
                self.socket.send(reply.encode(), to.relay_ip, SERVER_PORT)
            elif to.client_ip != UNSPECIFIED and kind != NAK:  # it can already be reached
                self.socket.send(reply.encode(), to.client_ip, CLIENT_PORT)
            else:
                self.socket.send(reply.encode(), LIMITED_BROADCAST, CLIENT_PORT, interface=iface)
        except NetworkError as exc:
            self.device.stack.drop(str(exc), dst=to.relay_ip)


def relay(device: "Device", data: bytes, iface: "Interface | None") -> bool:
    """Carry DHCP messages between a network without a server and a server elsewhere ("ip helper-address").

    True when the message was an answer for us to hand on, so nobody else needs to see it.
    """
    try:
        message = DhcpMessage.decode(data)
    except PacketError:
        return False
    stack = device.stack
    if message.kind in (OFFER, ACK, NAK):
        out = next((i for i in stack.interfaces if i.has_ip(message.relay_ip)), None)
        if not out:
            return False
        device.emit(
            "dhcp.relayed", interface=out.name, mac=message.client_mac, kind=message.kind, dst=LIMITED_BROADCAST
        )
        stack.send_udp(SERVER_PORT, data, LIMITED_BROADCAST, CLIENT_PORT, interface=out)
        return True
    if iface is None or iface.ip is None or message.relay_ip != UNSPECIFIED or message.client_ip != UNSPECIFIED:
        return False
    for server in iface.helpers:
        device.emit("dhcp.relayed", interface=iface.name, mac=message.client_mac, kind=message.kind, dst=server)
        try:
            stack.send_udp(SERVER_PORT, replace(message, relay_ip=iface.ip).encode(), server, SERVER_PORT, src=iface.ip)
        except NetworkError as exc:
            stack.drop(str(exc), dst=server)
    return False


class DhcpClient:
    """Keeps one interface's lease. Restarts whenever the interface comes up."""

    RETRIES = (4, 8, 12, 12, 12, 12)  # a minute in all, enough to outlast spanning tree

    def __init__(self, device: "Device", iface: "Interface") -> None:
        self.device, self.iface = device, iface
        self.state = "INIT"
        self.xid = 0
        self.server: IPv4Address | None = None
        self.offer: DhcpMessage | None = None
        self.lease: DhcpMessage | None = None
        self.obtained = 0.0
        self.error: SpectreError | None = None
        self._tries = 0
        self._timers: list[Timer] = []
        self._socket = None
        self._waiting: list[Callable[[SpectreError | None], None]] = []
        self.default_route = True  # whether to use the gateway the server offers

    @property
    def expires(self) -> float:
        return self.obtained + (self.lease.lease or 0) if self.lease else 0.0

    def start(self, done: Callable[[SpectreError | None], None] | None = None) -> None:
        """Get a new lease. ``done(error)`` runs once it is bound or has given up."""
        if done:
            self._waiting.append(done)
        self._cancel()
        self._drop_address()
        self.error, self._tries = None, 0
        self.xid = self.device.clock.random.randrange(1 << 32)
        if self._socket is None:
            self._socket = self.device.dhcp_socket()
        self.state = "SELECTING"
        self._discover()

    def stop(self, release: bool = True) -> None:
        if release and self.state in ("BOUND", "RENEWING") and self.lease and self.iface.is_up:
            try:
                self._send(DhcpMessage(RELEASE, self.xid, self.iface.mac, client_ip=self.lease.your_ip,
                                       server_id=self.server), self.server)
            except NetworkError:
                pass
        self._cancel()
        self._drop_address()
        self.state = "INIT"

    def interface_changed(self) -> None:
        self._cancel()
        if not self.iface.is_up:
            self.state = "INIT"
        elif self.device.dhcp_wait:
            self._after(self.device.dhcp_wait, self.start)
        else:
            self.start()

    def _cancel(self) -> None:
        for timer in self._timers:
            timer.cancel()
        self._timers.clear()

    def _after(self, seconds: float, callback: Callable, background: bool = False) -> None:
        self._timers.append(self.device.clock.after(seconds, callback, background=background))

    def _drop_address(self) -> None:
        if self.lease:
            self.lease = None
            self.device.stack.set_address(self.iface, None)
            self.device.stack.static_routes = [
                r for r in self.device.stack.static_routes
                if r.source != "D" or r.interface not in (None, self.iface)]
            if self.device.resolver.from_dhcp:
                others = [c.lease.dns for c in self.device.dhcp_clients.values() if c.lease and c.lease.dns]
                self.device.resolver.servers = list(others[0]) if others else []
                self.device.resolver.from_dhcp = bool(others)

    def _send(self, message: DhcpMessage, dst: IPv4Address | None = None) -> None:
        if dst is None:
            self._socket.send(message.encode(), LIMITED_BROADCAST, SERVER_PORT, interface=self.iface)
        else:
            self._socket.send(message.encode(), dst, SERVER_PORT)

    def _discover(self) -> None:
        self._cancel()
        if self._tries >= len(self.RETRIES):
            self._finish(DhcpTimeoutError(f"{self.iface.name}: no DHCP server answered"))
            self.device.emit("dhcp.failed", interface=self.iface.name)
            self._after(60, self._restart, background=True)
            return
        self.state = "SELECTING"
        self._send(DhcpMessage(DISCOVER, self.xid, self.iface.mac, hostname=self.device.hostname))
        self._after(self.RETRIES[self._tries], self._discover)
        self._tries += 1

    def _restart(self) -> None:
        if self.iface.is_up:
            self.start()

    def receive(self, message: DhcpMessage) -> None:
        if message.xid != self.xid or message.client_mac != self.iface.mac:
            return
        if message.kind == OFFER and self.state == "SELECTING" and message.server_id:
            self._cancel()
            self.offer, self.server, self.state = message, message.server_id, "REQUESTING"
            self._send(DhcpMessage(REQUEST, self.xid, self.iface.mac, requested_ip=message.your_ip,
                                   server_id=message.server_id, hostname=self.device.hostname))
            self._after(4, self._discover)
        elif message.kind == ACK and self.state in ("REQUESTING", "RENEWING"):
            self._bind(message)
        elif message.kind == NAK and self.state in ("REQUESTING", "RENEWING"):
            self.device.emit("dhcp.refused", interface=self.iface.name)
            self.start()

    def _bind(self, message: DhcpMessage) -> None:
        self._cancel()
        fresh = self.lease is None or self.lease.your_ip != message.your_ip
        self.lease, self.obtained, self.state = message, self.device.clock.now, "BOUND"
        stack = self.device.stack
        try:
            if fresh:
                stack.set_address(self.iface, IPv4Interface((message.your_ip, str(message.netmask))))
            if message.router and fresh and self.default_route:
                stack.add_route(IPv4Network("0.0.0.0/0"), message.router,
                                self.iface if len(self.device.dhcp_clients) > 1 else None, 254, "D")
        except SpectreError as exc:
            self.state = "INIT"
            self._finish(exc)
            return
        resolver = self.device.resolver
        if message.dns and (resolver.from_dhcp or not resolver.servers):
            resolver.servers, resolver.from_dhcp = list(message.dns), True
        if message.domain:
            resolver.domain = message.domain
        lease = message.lease or 86400
        self._after(lease / 2, self._renew, background=True)
        self._after(lease, self._expired, background=True)
        self.device.emit("dhcp.bound", interface=self.iface.name, ip=message.your_ip, server=self.server)
        self._finish(None)
        self.device.address_bound(self.iface, message)

    def _renew(self) -> None:
        self.state = "RENEWING"
        try:
            self._send(DhcpMessage(REQUEST, self.xid, self.iface.mac, client_ip=self.lease.your_ip,
                                   hostname=self.device.hostname), self.server)
        except NetworkError:
            pass
        left = self.expires - self.device.clock.now
        if left > 60:
            self._after(left / 2, self._renew, background=True)

    def renew(self) -> None:
        """Ask to extend the current lease now, or start over without one."""
        self._renew() if self.lease else self.start()

    def _expired(self) -> None:
        self.device.emit("dhcp.expired", interface=self.iface.name)
        self.start()

    def _finish(self, error: SpectreError | None) -> None:
        self.error = error
        waiting, self._waiting = self._waiting, []
        for done in waiting:
            done(error)
