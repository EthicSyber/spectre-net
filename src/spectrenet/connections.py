"""A table of the conversations passing through, as kept by firewalls and home routers.

The first packet of a conversation is judged. The rest, in both directions,
follow what was decided for it, including any change of address.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from ipaddress import IPv4Address
from typing import TYPE_CHECKING, Iterator

from .flows import ACK, ECHOES, FIN, RST, SYN, Endpoint, Flow, flow_of, is_request, pick_port, quoted_flow, rewrite, \
    rewrite_error, tcp_flags
from .packets import ICMP, TCP, UDP, IPv4

if TYPE_CHECKING:
    from .devices import Device

GRACE = 5.0  # a closed connection is remembered this long, for a repeated last packet


@dataclass(eq=False)
class Connection:
    """``client`` opened it. The ``_out`` addresses are how each end looks from the other side."""

    number: int
    proto: int
    client: Endpoint
    server: Endpoint  # the address the client used
    client_out: Endpoint  # the address the server sees
    server_out: Endpoint  # where the server really is
    came_in: str
    goes_out: str
    started: float
    seen: float = 0.0
    timeout: float = 0.0
    state: str = "new"  # new, open, closing, closed
    bytes: int = 0
    finished: set[str] = field(default_factory=set)
    note: str = ""  # why it ended

    @property
    def translated(self) -> bool:
        return self.client != self.client_out or self.server != self.server_out


class Connections:
    def __init__(self, device: "Device", timeouts: dict[str, float]) -> None:
        self.device, self.timeouts = device, timeouts
        self.peak = self._number = 0
        self._forward: dict[tuple, Connection] = {}
        self._backward: dict[tuple, Connection] = {}

    def __iter__(self) -> Iterator[Connection]:
        now = self.device.clock.now
        for conn in [c for c in self._forward.values() if c.seen + c.timeout <= now]:
            self.forget(conn, "timed out")
        return iter([c for c in self._forward.values() if c.state != "closed"])

    def _keys(self, c: Connection) -> tuple[tuple, tuple]:
        return (c.proto, c.client, c.server), (c.proto, c.server_out, c.client_out)

    def add(self, flow: Flow, client_out: Endpoint, server_out: Endpoint, came_in: str, goes_out: str) -> Connection:
        if flow.proto in ECHOES:  # an echo has one identifier for both ends
            server_out = server_out[0], client_out[1]
        self._number += 1
        if self._number % 256 == 0:
            iter(self)  # sweep out what has timed out
        now = self.device.clock.now
        conn = Connection(self._number, flow.proto, flow.src, flow.dst, client_out, server_out, came_in, goes_out,
                          now, now)
        forward, backward = self._keys(conn)
        for table, key in ((self._forward, forward), (self._backward, backward)):
            if key in table:
                self.forget(table[key], "replaced")
        self._forward[forward] = self._backward[backward] = conn
        self.peak = max(self.peak, len(self._forward))
        self.device.emit("connection.opened", number=conn.number, proto=conn.proto, client=conn.client,
                         server=conn.server, client_out=conn.client_out, server_out=conn.server_out,
                         in_interface=came_in, out_interface=goes_out)
        return conn

    def forget(self, conn: Connection, why: str) -> None:
        forward, backward = self._keys(conn)
        if self._forward.get(forward) is conn:
            del self._forward[forward]
        if self._backward.get(backward) is conn:
            del self._backward[backward]
        self._closed(conn, why)

    def _closed(self, conn: Connection, why: str) -> None:
        if conn.note:
            return
        conn.note = why
        self.device.emit("connection.closed", number=conn.number, proto=conn.proto, client=conn.client,
                         server=conn.server, client_out=conn.client_out, server_out=conn.server_out,
                         in_interface=conn.came_in, out_interface=conn.goes_out, bytes=conn.bytes,
                         seconds=self.device.clock.now - conn.started, reason=why)

    def clear(self, why: str = "cleared") -> None:
        for conn in list(self._forward.values()):
            self.forget(conn, why)

    def _live(self, conn: Connection | None) -> Connection | None:
        if conn and conn.seen + conn.timeout <= self.device.clock.now:
            self.forget(conn, "timed out")
            return None
        return conn

    def find(self, packet: IPv4) -> tuple[Connection, bool] | None:
        """The conversation a packet belongs to, and whether it comes from the client."""
        flow = flow_of(packet)
        for table, forward in ((self._forward, True), (self._backward, False)):
            if packet.proto in ECHOES and is_request(packet) != forward:
                continue  # both ends may use the same number, but only the client's end asks
            conn = self._live(table.get(tuple(flow)))
            if conn and conn.state == "closed" and tcp_flags(packet) & (SYN | ACK) == SYN:
                self.forget(conn, "replaced")
                return None
            if conn:
                return conn, forward
        return None

    def find_error(self, packet: IPv4) -> tuple[Connection, bool] | None:
        """The same for an ICMP error, which travels against the packet it is about."""
        about = quoted_flow(packet).back
        for table, forward in ((self._forward, True), (self._backward, False)):
            conn = self._live(table.get(tuple(about)))
            if conn:
                return conn, forward
        return None

    def carry(self, conn: Connection, packet: IPv4, forward: bool) -> IPv4:
        """Note one more packet, and give it the addresses for the other side."""
        conn.seen = self.device.clock.now
        conn.bytes += len(packet.payload)
        flags, side = tcp_flags(packet), "client" if forward else "server"
        if conn.proto == TCP:
            if flags & RST:
                conn.state = "closed"
            elif conn.state == "new" and not forward:
                conn.state = "open"
            elif len(conn.finished) == 2 and flags & ACK and not flags & FIN and conn.state == "closing":
                conn.state = "closed"
            if flags & FIN:
                conn.finished.add(side)
                conn.state = "closing" if conn.state != "closed" else conn.state
        elif not forward:
            conn.state = "open"
        if conn.state == "closed":
            self._closed(conn, f"reset by {side}" if flags & RST else "finished")
        conn.timeout = self._timeout(conn)
        if forward:
            return rewrite(packet, src=conn.client_out, dst=conn.server_out)
        return rewrite(packet, src=conn.server, dst=conn.client)

    def _timeout(self, conn: Connection) -> float:
        if conn.proto == TCP:
            return GRACE if conn.state == "closed" else self.timeouts[
                {"new": "embryonic", "open": "conn", "closing": "half-closed"}[conn.state]]
        return self.timeouts["icmp" if conn.proto in ECHOES else "udp"]

    def carry_error(self, conn: Connection, packet: IPv4, forward: bool) -> IPv4:
        if forward:  # the client complains about something the server sent
            return rewrite_error(packet, src=conn.client_out[0] if packet.src == conn.client[0] else None,
                                 dst=conn.server_out[0], about_src=conn.server_out, about_dst=conn.client_out)
        return rewrite_error(packet, src=conn.server[0] if packet.src == conn.server_out[0] else None,
                             dst=conn.client[0], about_src=conn.client, about_dst=conn.server)

    def borrow(self, flow: Flow, ip: IPv4Address,
               reserved: "set[int] | frozenset[int]" = frozenset()) -> Endpoint | None:
        """A port on a shared address for a new conversation. None when they are all taken."""
        if flow.proto not in (TCP, UDP, ICMP):
            return ip, 0
        taken = {c.client_out[1] for c in self if c.proto == flow.proto and c.client_out[0] == ip
                 and c.client != flow.src}
        same = next((c.client_out for c in self._forward.values() if c.proto == flow.proto
                     and c.client == flow.src and c.client_out[0] == ip), None)
        if same:
            return same
        stack = self.device.stack
        taken |= reserved | (stack.ports_in_use(flow.proto) if stack.is_local(ip) else set())
        port = pick_port(flow.src[1], taken.__contains__)
        return None if port is None else (ip, port)

    def uses_port(self, port: int) -> bool:
        stack = self.device.stack
        return any(c.client_out[1] == port and c.client != c.client_out and stack.is_local(c.client_out[0])
                   for c in self._forward.values())

    def address_gone(self, ip: IPv4Address) -> None:
        for conn in list(self._forward.values()):
            if ip in (conn.client_out[0], conn.server[0]):
                self.forget(conn, "address changed")
