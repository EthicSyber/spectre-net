"""Looking for computers and open ports the way nmap does: with half-open TCP connections, UDP and a few pings."""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Callable, Iterable

from .addresses import IP, Mac
from .errors import ConfigurationError, NetworkError, SpectreError, TcpRefusedError
from .packets import DnsMessage, DnsQuestion, Icmp, Icmp6, TcpSegment
from .packets.ntp import CLIENT, Ntp
from .packets.snmp import GET, Snmp, Value
from .port_names import TCP_NAMES, UDP_NAMES

if TYPE_CHECKING:
    from .devices import Device

AT_ONCE, TRIES = 64, 2
SLOWEST, FASTEST = 1.25, 0.1  # seconds to wait for an answer


def usual_ports(proto: str = "tcp", count: int = 1000) -> "list[int]":
    """The ports to try when nobody says which: those with a name first, and then the lowest."""
    names = TCP_NAMES if proto == "tcp" else UDP_NAMES
    return sorted((sorted(names) + [p for p in range(1, 2000) if p not in names])[:count])


@dataclass
class ScanResult:
    """What a scan found out about one address. ``ports`` maps each port to open, closed, filtered or open|filtered."""

    target: IP
    up: bool = False
    why: str = ""  # what showed that it is there: "arp-response", "echo-reply", "syn-ack", "reset"
    rtt: "float | None" = None
    mac: "Mac | None" = None
    ports: "dict[int, str]" = field(default_factory=dict)
    reasons: "dict[int, str]" = field(default_factory=dict)

    @property
    def open(self) -> "list[int]":
        return sorted(p for p, state in self.ports.items() if state == "open")


def _udp_question(port: int) -> bytes:
    """Most services only answer a question that makes sense to them."""
    if port == 53:
        return DnsMessage(1, question=DnsQuestion("version.bind", "TXT")).encode()
    if port == 123:
        return Ntp(CLIENT).encode()
    if port == 161:
        from .services.snmp import number
        return Snmp("public", GET, 1, ((number("sysName.0"), Value(5, None)),)).encode()
    return b""


class Scan:
    """Tries the ports of one address. ``kind`` is "syn", "connect" or "udp". Without ports it only looks who is there."""

    def __init__(self, device: "Device", target: IP, ports: "Iterable[int]" = (), kind: str = "syn", *, look: bool = True,
                 on_done: "Callable[[ScanResult], None] | None" = None) -> None:
        if kind not in ("syn", "connect", "udp"):
            raise ConfigurationError("A scan is 'syn', 'connect' or 'udp'")
        self.device, self.kind, self.on_done = device, kind, on_done
        self.stack, self.clock = device.stack, device.clock
        self.result = ScanResult(target)
        self.done = False
        self._left = deque((port, 1) for port in ports)
        self._waiting: "dict[int, tuple[float, Any, int]]" = {}
        self._tcp = self.stack.ephemeral_port(lambda p: p in self.stack.ports_in_use(6))
        self._udp: Any = None
        self._near = None
        if look:
            self._look()
        else:
            self.result.up, self.result.why = True, "user-set"
            self._begin()

    # --- is anybody there? -----------------------------------------------------------------------
    def _look(self) -> None:
        target = self.result.target
        self._began, self._sign = self.clock.now, False
        if self.stack.is_local(target):
            self._there("localhost-response")
            return
        self.stack.icmp_listeners.append(self._heard_icmp)
        self.stack.tcp.probes[self._tcp] = self._heard_look
        try:
            iface, hop = self.stack.lookup(target)
        except NetworkError:
            self._gone()
            return
        self._near = iface if hop == target and iface.has_neighbours else None
        self._ident = self.device.next_ping_id()
        self._ask(1)

    def _ask(self, turn: int) -> None:
        if self._sign:
            return
        if turn > (2 if self._near else 4):
            self._gone()
            return
        self._began = self.clock.now
        target = self.result.target
        v6 = target.version == 6
        echo = (Icmp6(Icmp6.ECHO_REQUEST, ident=self._ident, seq=turn) if v6 else
                Icmp(Icmp.ECHO_REQUEST, ident=self._ident, seq=turn))
        try:
            src = self.stack.source_for(target)
            self.stack.send(58 if v6 else 1, echo.encode(src, target) if v6 else echo.encode(), target, src=src)
            if not self._near:
                for port, flags in ((443, TcpSegment.SYN), (80, TcpSegment.ACK)):
                    self._send(port, flags)
        except NetworkError:
            pass
        self._watch(turn)

    def _watch(self, turn: int) -> None:
        """On the same cable, an answer to ARP or a neighbour question is enough."""
        end = self.clock.now + 0.5

        def look() -> None:
            if self._sign or self.done:
                return
            if self._near and self._mac():
                self._there("arp-response" if self.result.target.version == 4 else "nd-response")
            elif self.clock.now >= end:
                self._ask(turn + 1)
            else:
                self.clock.after(0.002 if self.clock.now < end - 0.45 else 0.05, look)
        self.clock.after(0.0005, look)

    def _mac(self) -> "Mac | None":
        target = self.result.target
        if target.version == 6:
            entry = self.stack.v6.neighbours.get((self._near, target))
            return getattr(entry, "mac", None)
        entry = self.stack.arp_table.get((self._near, target))
        return entry.mac if entry else None

    def _heard_icmp(self, icmp: Any, packet: Any) -> None:
        if icmp.type == type(icmp).ECHO_REPLY and packet.src == self.result.target and icmp.ident == self._ident and not self._near:
            self._there("echo-reply")

    def _heard_look(self, src: IP, seg: "TcpSegment | None", icmp: Any) -> None:
        if src == self.result.target and seg and not self._near:
            self._there("reset" if seg.flags & seg.RST else "syn-ack")

    def _there(self, why: str) -> None:
        if self._sign:
            return
        self._sign = True
        self.result.up, self.result.why, self.result.rtt = True, why, max(self.clock.now - self._began, 1e-6)
        self.result.mac = self._mac() if self._near else None
        self._forget()
        self._begin()

    def _gone(self) -> None:
        self._sign = True
        self._forget()
        self._finish()

    def _forget(self) -> None:
        if self._heard_icmp in self.stack.icmp_listeners:
            self.stack.icmp_listeners.remove(self._heard_icmp)
        self.stack.tcp.probes.pop(self._tcp, None)

    # --- the ports --------------------------------------------------------------------------------
    def _begin(self) -> None:
        if self.kind == "udp" and self._left:
            self._udp = self.stack.udp_open(0, self._heard_udp, self._udp_error)
        elif self.kind == "syn":
            self.stack.tcp.probes[self._tcp] = self._heard
        self._more()

    @property
    def _patience(self) -> float:
        rtt = self.result.rtt
        return SLOWEST if rtt is None else min(max(rtt * 5, FASTEST), SLOWEST)

    def _more(self) -> None:
        while self._left and len(self._waiting) < AT_ONCE and not self.done:
            port, tries = self._left.popleft()
            self._waiting[port] = (self.clock.now, self.clock.after(self._patience * tries, self._silent, port, tries), tries)
            try:
                if self.kind == "udp":
                    self._udp.send(_udp_question(port), self.result.target, port)
                elif self.kind == "syn":
                    self._send(port, TcpSegment.SYN)
                else:
                    self._connect(port)
            except NetworkError:
                self._settle(port, "filtered", "host-unreach")
        if not self._left and not self._waiting:
            self._finish()

    def _send(self, port: int, flags: int) -> None:
        target = self.result.target
        src = self.stack.source_for(target)
        number = self.clock.random.getrandbits(32)
        segment = TcpSegment(self._tcp, port, number, number if flags & TcpSegment.ACK else 0, flags, 1024,
                             mss=1460 if flags & TcpSegment.SYN else None)
        self.stack.send(6, segment.encode(src, target), target, src=src)

    def _connect(self, port: int) -> None:
        conn = self.stack.tcp.connect(self.result.target, port)

        def opened(c: Any) -> None:
            self._settle(port, "open", "syn-ack")
            c.abort()

        def closed(c: Any) -> None:
            self._settle(port, "closed" if isinstance(c.error, TcpRefusedError) else "filtered",
                         "conn-refused" if isinstance(c.error, TcpRefusedError) else "host-unreach")
        conn.on_connect, conn.on_close = opened, closed

    def _heard(self, src: IP, seg: "TcpSegment | None", icmp: Any) -> None:
        if src != self.result.target:
            return
        if seg is None:
            self._settle(icmp[1], "filtered", "admin-prohibited")
        elif seg.flags & seg.SYN:
            self._settle(seg.sport, "open", "syn-ack")
        elif seg.flags & seg.RST:
            self._settle(seg.sport, "closed", "reset")

    def _heard_udp(self, data: bytes, src: IP, sport: int, *_: Any) -> None:
        if src == self.result.target:
            self._settle(sport, "open", "udp-response")

    def _udp_error(self, icmp: Any, who: IP) -> None:
        from .tools import _original
        original = _original(icmp)
        if original and original.dst == self.result.target:
            closed = icmp.code == (4 if icmp.type == 1 else 3)
            self._settle(int.from_bytes(original.payload[2:4], "big"), "closed" if closed else "filtered",
                         "port-unreach" if closed else "admin-prohibited")

    def _silent(self, port: int, tries: int) -> None:
        if tries < TRIES and self.kind != "connect":
            self._waiting.pop(port, None)
            self._left.append((port, tries + 1))
            self._more()
        else:
            self._settle(port, "open|filtered" if self.kind == "udp" else "filtered", "no-response")

    def _settle(self, port: int, state: str, reason: str) -> None:
        waiting = self._waiting.pop(port, None)
        if not waiting or self.done:
            return
        waiting[1].cancel()
        if state in ("open", "closed") and self.result.rtt is None:
            self.result.rtt = self.clock.now - waiting[0]
        self.result.ports[port], self.result.reasons[port] = state, reason
        self._more()

    def _finish(self) -> None:
        if self.done:
            return
        self.done = True
        self.stack.tcp.probes.pop(self._tcp, None)
        if self._udp:
            self._udp.close()
        if self.on_done:
            self.on_done(self.result)


def scan(device: "Device", target: IP, ports: "Iterable[int] | None" = None, kind: str = "syn", **options: Any) -> ScanResult:
    """Run a scan and wait for it."""
    chosen = usual_ports("udp" if kind == "udp" else "tcp") if ports is None else list(ports)

    def start(done: "Callable[[ScanResult, SpectreError | None], None]") -> None:
        Scan(device, target, chosen, kind, on_done=lambda result: done(result, None), **options)
    return device._wait(start)
