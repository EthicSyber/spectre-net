"""Network tools: ping and traceroute. Both read real replies, nothing is scripted."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Callable

from .addresses import IP, without_zone
from .errors import ConfigurationError, NetworkError, PacketError
from .packets import ICMP, ICMP6, UDP, Icmp, Icmp6, IPv4, IPv6

if TYPE_CHECKING:
    from .clock import Timer
    from .devices import Device


def _original(icmp: Any) -> Any:
    """The packet an ICMP error is about."""
    try:
        return (IPv6 if isinstance(icmp, Icmp6) else IPv4).decode(icmp.payload, quoted=True)
    except PacketError:
        return None


def _send_echo(device: "Device", ident: int, seq: int, payload: bytes, dst: IP, **options: Any) -> None:
    if dst.version == 6:
        options.pop("dont_fragment", None)
        src = options.pop("src", None) or device.stack.source_for(dst)
        echo = Icmp6(Icmp6.ECHO_REQUEST, 0, ident, seq, payload).encode(src, without_zone(dst))
        device.stack.send(ICMP6, echo, dst, src=src, **options)
    else:
        device.stack.send(ICMP, Icmp(Icmp.ECHO_REQUEST, 0, ident, seq, payload).encode(), dst, **options)


@dataclass
class PingReply:
    seq: int
    status: str  # ok, timeout, unreachable, ttl_expired, too_big, no_route
    source: IP | None = None
    rtt: float | None = None  # seconds
    ttl: int | None = None
    text: str = ""

    @property
    def ok(self) -> bool:
        return self.status == "ok"


@dataclass
class PingResult:
    target: IP
    size: int
    replies: list[PingReply] = field(default_factory=list)
    duration: float = 0.0  # from the first request to the last thing sent or heard
    pipe: int = 1  # the most requests that were on their way at once

    @property
    def sent(self) -> int:
        return len(self.replies)

    @property
    def received(self) -> int:
        return sum(r.ok for r in self.replies)

    @property
    def loss(self) -> float:
        return 1 - self.received / self.sent if self.sent else 0.0

    @property
    def rtts(self) -> list[float]:
        return [r.rtt for r in self.replies if r.ok and r.rtt is not None]

    def __bool__(self) -> bool:
        """True when at least one reply came back."""
        return self.received > 0

    def __str__(self) -> str:
        return f"{self.target}: {self.received}/{self.sent} replies, {self.loss:.0%} loss"


class Ping:
    """Echo requests to one address.

    With ``interval`` set, requests go out on a fixed beat, as on a PC. With
    ``None``, each waits for the one before, as on Cisco gear.
    """

    def __init__(self, device: "Device", target: IP, *, count: int = 4, size: int = 56,
                 timeout: float = 4.0, interval: float | None = 1.0, ttl: int | None = None,
                 dont_fragment: bool = False, src: IP | None = None,
                 on_done: Callable[[PingResult], None] | None = None, background: bool = False) -> None:
        if count < 1 or timeout <= 0 or not 0 <= size <= 65507 or (interval is not None and interval < 0):
            raise ConfigurationError("ping: count, size, timeout and interval must be sensible numbers")
        if ttl is not None and not 1 <= ttl <= 255:
            raise ConfigurationError("ping: TTL must be between 1 and 255")
        self.device, self.count, self.size = device, count, size
        self.timeout, self.interval, self.ttl, self.dont_fragment = timeout, interval, ttl, dont_fragment
        self.on_done, self.src, self.background = on_done, src, background
        self.result = PingResult(target, size)
        self.ident = device.next_ping_id()
        self.done = False
        self._waiting: dict[int, tuple[float, "Timer"]] = {}
        self._found: dict[int, PingReply] = {}
        self._start = device.clock.now
        device.stack.icmp_listeners.append(self._receive)
        self._send(1)

    def _send(self, seq: int) -> None:
        clock = self.device.clock
        self.result.duration = clock.now - self._start
        self._waiting[seq] = (clock.now, clock.after(
            self.timeout, self._settle, PingReply(seq, "timeout"), background=self.background))
        if self.interval is not None and seq < self.count:
            clock.after(self.interval, self._send, seq + 1, background=self.background)
        payload = bytes(i & 0xFF for i in range(self.size))
        try:
            _send_echo(self.device, self.ident, seq, payload, self.result.target, ttl=self.ttl, src=self.src,
                       dont_fragment=self.dont_fragment)
        except NetworkError as exc:
            if self.interval is None:  # keep the waiting rhythm of a sequential ping
                return
            self._settle(PingReply(seq, "no_route", text=str(exc)))

    def _receive(self, icmp: Any, packet: Any) -> None:
        v6 = self.result.target.version == 6
        if isinstance(icmp, Icmp6) != v6:
            return
        if icmp.type == type(icmp).ECHO_REPLY and icmp.ident == self.ident and icmp.seq in self._waiting:
            rtt = self.device.clock.now - self._waiting[icmp.seq][0]
            self._settle(PingReply(icmp.seq, "ok", packet.src, rtt, packet.ttl))
        elif icmp.is_error:
            original = _original(icmp)
            if not original or original.proto != (ICMP6 if v6 else ICMP) or len(original.payload) < 8:
                return
            ident, seq = (int.from_bytes(original.payload[i:i + 2], "big") for i in (4, 6))
            if ident == self.ident and seq in self._waiting:
                big = icmp.type == Icmp6.TOO_BIG if v6 else icmp.code == Icmp.FRAG_NEEDED
                status = ("ttl_expired" if icmp.type == type(icmp).TIME_EXCEEDED
                          else "too_big" if big else "unreachable")
                text = icmp.text + (f" (mtu = {icmp.mtu if v6 else icmp.seq})" if status == "too_big" else "")
                self._settle(PingReply(seq, status, packet.src, None, packet.ttl, text))

    def _settle(self, reply: PingReply) -> None:
        if reply.seq not in self._waiting:
            return
        if reply.status != "timeout":
            self.result.duration = self.device.clock.now - self._start
            self.result.pipe = max(self.result.pipe, max(self._waiting) - reply.seq + 1)
        self._waiting.pop(reply.seq)[1].cancel()
        self._found[reply.seq] = reply
        if len(self._found) == self.count:
            self.done = True
            self.device.stack.icmp_listeners.remove(self._receive)
            self.result.replies = [self._found[s] for s in sorted(self._found)]
            if self.on_done:
                self.on_done(self.result)
        elif self.interval is None:
            self._send(reply.seq + 1)


@dataclass
class Probe:
    source: IP | None = None  # None: no answer
    rtt: float | None = None
    flag: str = ""  # !H host, !N network unreachable


@dataclass
class Hop:
    ttl: int
    probes: list[Probe] = field(default_factory=list)

    @property
    def address(self) -> IP | None:
        return next((p.source for p in self.probes if p.source), None)


@dataclass
class TraceResult:
    target: IP
    hops: list[Hop] = field(default_factory=list)
    reached: bool = False

    @property
    def path(self) -> list[IP | None]:
        return [h.address for h in self.hops]

    def __str__(self) -> str:
        return " > ".join(str(a or "*") for a in self.path)


class Traceroute:
    """Raises the TTL one hop at a time. UDP probes like Linux and Cisco, or ICMP like Windows."""

    BASE_PORT = 33434

    def __init__(self, device: "Device", target: IP, *, max_hops: int = 30, probes: int = 3,
                 timeout: float = 5.0, method: str = "udp",
                 on_done: Callable[[TraceResult], None] | None = None) -> None:
        if method not in ("udp", "icmp") or not 1 <= max_hops <= 255 or probes < 1 or timeout <= 0:
            raise ConfigurationError("traceroute: options must be sensible")
        self.device, self.max_hops, self.probes = device, max_hops, probes
        self.timeout, self.method, self.on_done = timeout, method, on_done
        self.result = TraceResult(target)
        self.done = False
        self.ident = device.next_ping_id()
        self._number = 0
        self._sent_at = 0.0
        self._timer: "Timer | None" = None
        self._socket = device.stack.udp_open(0, lambda *_: None) if method == "udp" else None
        device.stack.icmp_listeners.append(self._receive)
        try:
            self._next()
        except NetworkError:
            self._stop()
            raise

    def _next(self) -> None:
        hops = self.result.hops
        if not hops or len(hops[-1].probes) == self.probes:
            stopped = hops and all(p.flag for p in hops[-1].probes)
            if self.result.reached or stopped or len(hops) == self.max_hops:
                self._stop()
                return
            hops.append(Hop(len(hops) + 1))
        self._number += 1
        clock, target, ttl = self.device.clock, self.result.target, hops[-1].ttl
        self._sent_at = clock.now
        self._timer = clock.after(self.timeout, self._settle, Probe())
        try:
            if self._socket:
                self._socket.send(bytes(32), target, self.BASE_PORT + self._number, ttl=ttl)
            else:
                _send_echo(self.device, self.ident, self._number, bytes(64), target, ttl=ttl)
        except NetworkError:
            self._timer.cancel()
            raise

    def _receive(self, icmp: Any, packet: Any) -> None:
        rtt, v6 = self.device.clock.now - self._sent_at, self.result.target.version == 6
        if isinstance(icmp, Icmp6) != v6:
            return
        if icmp.type == type(icmp).ECHO_REPLY:
            if self.method == "icmp" and (icmp.ident, icmp.seq) == (self.ident, self._number):
                self.result.reached = True
                self._settle(Probe(packet.src, rtt))
            return
        original = _original(icmp) if icmp.is_error else None
        if not original or len(original.payload) < 8:
            return
        words = [int.from_bytes(original.payload[i:i + 2], "big") for i in range(0, 8, 2)]
        if self._socket:
            ours = original.proto == UDP and words[:2] == [self._socket.port, self.BASE_PORT + self._number]
        else:
            ours = original.proto == (ICMP6 if v6 else ICMP) and words[2:] == [self.ident, self._number]
        if not ours:
            return
        flag = ""
        kind = type(icmp)
        if icmp.type == kind.UNREACHABLE:
            if icmp.code == kind.PORT:
                self.result.reached = True
            else:
                flag = {kind.NET: "!N", kind.HOST: "!H", kind.PROHIBITED: "!X"}.get(icmp.code, f"!{icmp.code}")
        self._settle(Probe(packet.src, rtt, flag))

    def _settle(self, probe: Probe) -> None:
        self._timer.cancel()
        self.result.hops[-1].probes.append(probe)
        try:
            self._next()
        except NetworkError:
            self._stop()

    def _stop(self) -> None:
        self.done = True
        if self._receive in self.device.stack.icmp_listeners:
            self.device.stack.icmp_listeners.remove(self._receive)
        if self._socket:
            self._socket.close()
        if self.on_done and self.result.hops and self.result.hops[0].probes:  # not when it could not even start
            self.on_done(self.result)
