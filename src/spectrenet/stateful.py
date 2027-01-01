"""Rules that remember conversations, as on MikroTik routers and Juniper firewalls.

The gate here follows each conversation and changes its addresses. What is allowed, and which addresses to use,
is decided by the device's own configuration (its ``front``), which knows the vendor's kind of rules.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field, replace
from ipaddress import IPv4Address, IPv4Network
from typing import TYPE_CHECKING, Iterable

from .addresses import LIMITED_BROADCAST
from .connections import Connections
from .errors import NoRouteError
from .flows import ACK, PROTOCOLS, RST, SYN, Endpoint, Flow, flow_of, is_error, is_request, tcp_flags
from .nat import RouterGate
from .packets import ICMP, TCP, UDP, Icmp, IPv4, TcpSegment

if TYPE_CHECKING:
    from .devices import Device
    from .interfaces import Interface

TIMEOUTS = {"conn": 86400.0, "half-closed": 60.0, "embryonic": 20.0, "udp": 60.0, "icmp": 30.0}
NUMBERS = {name: number for number, name in PROTOCOLS.items()} | {"vrrp": 112, "igmp": 2, "ospf": 89, "ipip": 4,
                                                                  "ipsec-esp": 50, "ipsec-ah": 51, "ah": 51}


@dataclass
class Match:
    """What a rule looks at in a packet. Something left empty matches everything."""

    src: list[IPv4Network] = field(default_factory=list)
    dst: list[IPv4Network] = field(default_factory=list)
    protocols: list[int] = field(default_factory=list)
    sports: list[tuple[int, int]] = field(default_factory=list)
    dports: list[tuple[int, int]] = field(default_factory=list)
    ports: list[tuple[int, int]] = field(default_factory=list)  # either end
    icmp: list[tuple[int, int | None]] = field(default_factory=list)  # type, and code if it matters
    flags: str = ""  # "established" (an answer) or "initial" (a new TCP connection)
    inverted: frozenset[str] = frozenset()  # names of the fields that must not match
    hits: int = field(default=0, compare=False)
    bytes: int = field(default=0, compare=False)

    def covers(self, packet: IPv4) -> bool:
        return all(self._one(name, packet) != (name in self.inverted) for name in (
            "src", "dst", "protocols", "sports", "dports", "ports", "icmp", "flags") if getattr(self, name))

    def _one(self, name: str, packet: IPv4) -> bool:
        if name in ("src", "dst"):
            return any(getattr(packet, name) in network for network in getattr(self, name))
        if name == "protocols":
            return packet.proto in self.protocols
        data = packet.payload
        if packet.offset or len(data) < 4:
            return False
        if name == "icmp":
            return packet.proto == ICMP and any(data[0] == t and c in (None, data[1]) for t, c in self.icmp)
        if name == "flags":
            seen = tcp_flags(packet)
            return packet.proto == TCP and (bool(seen & (ACK | RST)) if self.flags == "established"
                                            else seen & (SYN | ACK) == SYN)
        if packet.proto not in (TCP, UDP):
            return False
        ends = struct.unpack("!HH", data[:4])
        return any(low <= port <= high for port in (
            ends if name == "ports" else ends[name == "dports":][:1]) for low, high in getattr(self, name))

    def count(self, packet: IPv4) -> None:
        self.hits += 1
        self.bytes += packet.size


class Rulebook:
    """What the gate asks. A vendor's configuration overrides what it has rules for."""

    @property
    def tracking(self) -> bool:
        """Whether conversations are followed at all."""
        return False

    def filter(self, packet: IPv4, iface: "Interface", way: str) -> str:
        """Rules without a memory, for one interface: "accept", "drop" or "reject"."""
        return "accept"

    def redirected(self, flow: Flow, packet: IPv4, iface: "Interface") -> Endpoint | None:
        """Where a new conversation should really go ("destination NAT")."""
        return None

    def input(self, packet: IPv4, iface: "Interface", state: str) -> str:
        """For the device itself. ``state`` is new, established, related or invalid."""
        return "accept"

    def forward(self, packet: IPv4, came_in: "Interface", out: "Interface", state: str, redirected: bool) -> str:
        return "accept"

    def disguised(self, flow: Flow, packet: IPv4, came_in: "Interface",
                  out: "Interface") -> "tuple[Iterable[IPv4Address], bool] | None":
        """The addresses a new conversation may go out with ("source NAT"), and whether ports may change."""
        return None

    def claims(self, ip: IPv4Address, iface: "Interface") -> bool:
        """Addresses to answer for with ARP."""
        return False


class FlowGate(RouterGate):
    """Follows conversations through a router whose vendor writes its rules that way."""

    both = False  # these vendors' rules for IPv6 are not simulated

    def __init__(self, device: "Device") -> None:
        super().__init__(device)
        self.connections = Connections(device, dict(TIMEOUTS))

    @property
    def book(self) -> Rulebook:
        return self.device.front

    # --- the rest of the device asks ------------------------------------------
    def answers_for(self, ip: IPv4Address, iface: "Interface") -> bool:
        return super().answers_for(ip, iface) or self.book.claims(ip, iface)

    def port_in_use(self, port: int) -> bool:
        return super().port_in_use(port) or self.connections.uses_port(port)

    def address_gone(self, ip: IPv4Address) -> None:
        super().address_gone(ip)
        self.connections.address_gone(ip)

    def reset(self) -> None:
        super().reset()
        self.connections.clear("power off")

    # --- packets ---------------------------------------------------------------
    def leaving(self, packet: IPv4, came_in: "Interface", iface: "Interface") -> IPv4 | None:
        passed = super().leaving(packet, came_in, iface)
        if passed is None or not self._settled(self.book.filter(passed, iface, "output"), passed, came_in,
                                               f"filter on {iface.name}"):
            return None
        return passed

    def arriving(self, packet: IPv4, iface: "Interface") -> IPv4 | None:
        passed = super().arriving(packet, iface)
        if passed is None or not self._settled(self.book.filter(passed, iface, "input"), passed, iface,
                                               f"filter on {iface.name}"):
            return None
        if not self.book.tracking:
            return passed
        network = iface.address.network if iface.address else None
        to_all = network and network.prefixlen < 31 and passed.dst == network.broadcast_address
        if passed.dst == LIMITED_BROADCAST or passed.dst.is_multicast or to_all:
            return passed if self._settled(self.book.input(passed, iface, "new"), passed, iface, "input") else None
        whole = self.device.stack.whole(passed)
        return self._follow(whole, iface) if whole else None

    def _follow(self, packet: IPv4, iface: "Interface") -> IPv4 | None:
        if is_error(packet):
            found = self.connections.find_error(packet)
            if found:
                out = self.connections.carry_error(found[0], packet, found[1])
                return out if self._judge(out, iface, "related", False) else None
            return packet if self._judge(packet, iface, "related" if self._is_ours(packet) else "invalid",
                                         False) else None
        found = self.connections.find(packet)
        if found:
            conn, forward = found
            if forward and not conn.goes_out and conn.state == "new":
                conn.state = "open"  # with the device itself, whose answers do not come through here
            state = "new" if forward and conn.state == "new" else "established"
            moved = conn.server != conn.server_out
            seen = replace(packet, dst=conn.server_out[0]) if forward and moved else packet
            seen = seen if forward else replace(packet, dst=conn.client[0])
            if moved and forward:  # the rules see where it is really going
                seen = self._towards(packet, conn.server_out)
            if not self._judge(seen, iface, state, moved):
                return None
            return self.connections.carry(conn, packet, forward)
        return self._start(packet, iface)

    @staticmethod
    def _towards(packet: IPv4, to: Endpoint) -> IPv4:
        data = packet.payload
        if packet.proto in (TCP, UDP):
            data = data[:2] + to[1].to_bytes(2, "big") + data[4:]
        return replace(packet, dst=to[0], payload=data)  # only for looking at, so checksums do not matter

    def _is_ours(self, packet: IPv4) -> bool:
        """An answer to something this device asked by itself."""
        stack, flow = self.device.stack, flow_of(packet)
        if not stack.is_local(packet.dst):
            return False
        if packet.proto == ICMP:
            return not is_request(packet)
        if packet.proto == UDP:
            return flow.dst[1] >= 1024 and flow.dst[1] in stack.udp_sockets
        return packet.proto == TCP and (flow.dst, flow.src) in stack.tcp.connections

    def _start(self, packet: IPv4, iface: "Interface") -> IPv4 | None:
        stack, flow = self.device.stack, flow_of(packet)
        if self._is_ours(packet):
            return packet if self._judge(packet, iface, "established", False) else None
        if packet.proto == TCP and tcp_flags(packet) & (SYN | ACK) != SYN or \
                packet.proto == ICMP and not is_request(packet):
            return packet if self._judge(packet, iface, "invalid", False) else None
        target = self.book.redirected(flow, packet, iface)
        seen = self._towards(packet, target) if target else packet
        if not self._judge(seen, iface, "new", target is not None):
            return None
        if stack.is_local(seen.dst):
            if packet.proto in (TCP, UDP, ICMP):
                conn = self.connections.add(flow, flow.src, target or flow.dst, iface.name, "")
                return self.connections.carry(conn, packet, True)
            return packet
        try:
            out = stack.lookup(seen.dst)[0]
        except NoRouteError:
            return packet  # the router will say so itself
        if packet.ttl <= 1:
            return packet
        client_out: Endpoint | None = flow.src
        choice = self.book.disguised(flow_of(seen), seen, iface, out)
        if choice:
            addresses, share = choice
            ways = [(ip, flow.src[1]) if not share else self.connections.borrow(flow, ip) for ip in addresses]
            client_out = next((way for way in ways if way), None)
            if client_out is None:
                stack.drop("no port left to share the address", packet)
                return None
        if packet.proto not in (TCP, UDP, ICMP) and client_out == flow.src and not target:
            return packet
        conn = self.connections.add(flow, client_out, target or flow.dst, iface.name, out.name)
        return self.connections.carry(conn, packet, True)

    # --- the rules ---------------------------------------------------------------
    def _judge(self, packet: IPv4, iface: "Interface", state: str, redirected: bool) -> bool:
        if self.device.stack.is_local(packet.dst):
            return self._settled(self.book.input(packet, iface, state), packet, iface, "input")
        try:
            out = self.device.stack.lookup(packet.dst)[0]
        except NoRouteError:
            return True
        return self._settled(self.book.forward(packet, iface, out, state, redirected), packet, iface, "forward")

    def _settled(self, verdict: str, packet: IPv4, came_in: "Interface", where: str) -> bool:
        if verdict == "accept":
            return True
        flow = flow_of(packet)
        self.device.emit("firewall.denied", interface=came_in.name, zone=where, reason="denied by a rule",
                         proto=PROTOCOLS.get(packet.proto, str(packet.proto)), src=flow.src, dst=flow.dst)
        self.device.stack.drop(f"denied by the {where} rules", packet)
        if verdict == "reset" and packet.proto == TCP and not tcp_flags(packet) & RST:
            segment = TcpSegment.decode(packet.payload, packet.src, packet.dst)
            self.device.stack.tcp.transmit(packet.dst, packet.src, TcpSegment(
                segment.dport, segment.sport, 0, (segment.seq + segment.length) % 2 ** 32, RST | ACK, 0))
        elif verdict in ("reject", "reset"):
            self.device.stack.send_icmp_error(packet, Icmp(Icmp.UNREACHABLE, Icmp.PROHIBITED), came_in.ip)
        return False
