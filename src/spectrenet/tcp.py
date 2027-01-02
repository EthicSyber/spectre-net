"""Layer 4: TCP connections with real handshakes, retransmission and teardown.

Received data is handed over at once, so the receive window never closes.
When frames get lost, the sender slows down (see ``congestion``) and repeats only
what is missing, because the other side says what it has (RFC 2018 and 6675).
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Callable

from .addresses import IP, endpoint, without_zone
from .congestion import Cubic
from .errors import (SpectreError, NetworkError, PortInUseError, TcpRefusedError, TcpResetError,
                     TcpStateError, TcpTimeoutError, TcpUnreachableError)
from .packets import TCP, Icmp, Icmp6, IPv4, IPv6, TcpSegment

if TYPE_CHECKING:
    from .clock import Timer
    from .stack import IPStack

FIN, SYN, RST, PSH, ACK = TcpSegment.FIN, TcpSegment.SYN, TcpSegment.RST, TcpSegment.PSH, TcpSegment.ACK
WINDOW = 65535  # as much as fits in the header
SCALE = 7  # both sides shift it by so many bits, when both can
BUFFER = 4 << 20  # bytes we are willing to keep
MAX_TRIES = 6
PATIENCE = 60.0  # seconds without an answer, after which a connection is given up
FIRST_WAIT, LEAST_WAIT, LONGEST_WAIT = 1.0, 0.2, 60.0  # seconds until something is sent again
GAPS = 3  # segments that arrived later, before one counts as lost
TIME_WAIT_SECONDS = 60.0
_MOD = 1 << 32


def _diff(a: int, b: int) -> int:
    """a - b for sequence numbers, which wrap at 2**32."""
    return (a - b + (_MOD >> 1)) % _MOD - (_MOD >> 1)


@dataclass
class _Sent:
    segment: TcpSegment
    when: float
    tries: int = 1
    first: float = 0.0  # when it was sent for the first time
    here: bool = False  # it arrived, beyond a gap
    flying: bool = True  # on its way, as far as we know


class TcpConnection:
    """One end of a connection.

    Set ``on_connect(conn)``, ``on_data(conn, data)`` and ``on_close(conn)`` to
    react to events. Without ``on_data``, bytes collect in ``received``.
    """

    def __init__(self, layer: "TcpLayer", local: tuple[IP, int],
                 remote: tuple[IP, int], state: str, ttl: int | None = None, background: bool = False) -> None:
        self.layer, self.local, self.remote = layer, local, remote
        self.state, self.ttl, self.background = state, ttl, background
        self.error: SpectreError | None = None
        self.received = bytearray()
        self.peer_closed = False
        self.on_connect: Callable[[TcpConnection], None] | None = None
        self.on_data: Callable[[TcpConnection, bytes], None] | None = None
        self.on_close: Callable[[TcpConnection], None] | None = None
        self.retransmissions = 0
        self.snd_una = self.snd_nxt = layer.clock.random.randrange(_MOD)
        self.first, self.their_first = self.snd_una, -1  # the numbers both sides started with
        self.rcv_nxt = 0
        self.snd_wnd = WINDOW
        self.mss = 536
        self._out = bytearray()
        self._unacked: deque[_Sent] = deque()
        self._sent: dict[int, _Sent] = {}  # the same by sequence number
        self._lost: deque[_Sent] = deque()  # to be sent again
        self._again: deque[tuple[_Sent, float]] = deque()  # what was sent again, and when
        self._newest = 0.0  # when the latest one that arrived had been sent
        self._flight = self._delivered = 0  # bytes on their way, and bytes that arrived
        self._congestion = Cubic(self.mss)
        self._recover: int | None = None  # repairing a loss until this number is acknowledged
        self._looked = self._furthest = self.snd_una  # how far losses were looked for, and what arrived furthest out
        self._known: dict[int, int] = {}  # where each block that arrived ended when we last looked
        self._scales: tuple[int, int] = (0, 0)  # theirs and ours
        self._sack = False  # both sides can say what arrived beyond a gap
        self._early: dict[int, TcpSegment] = {}
        self._blocks: list[tuple[int, int]] = []  # the same as ranges, the newest first
        self._backoff, self._spread, self._last_sent = 0, 0.0, 0.0
        self._closing = self._fin_sent = False
        self._srtt = 0.0
        self._timer: "Timer | None" = None
        self._dup_acks = 0
        self._close_told = False

    # --- for applications --------------------------------------------------
    def send(self, data: bytes) -> None:
        if self.error:
            raise self.error
        if self._closing or self.state not in ("SYN_SENT", "SYN_RCVD", "ESTABLISHED", "CLOSE_WAIT"):
            raise TcpStateError(f"Cannot send in state {self.state}")
        self._out += data
        self._pump()

    def close(self) -> None:
        """Finish sending what is queued, then close our side."""
        if self.state == "SYN_SENT":
            self._finish()
        elif not self._closing and self.state != "CLOSED":
            self._closing = True
            self._pump()

    def abort(self) -> None:
        if self.state not in ("CLOSED", "TIME_WAIT", "SYN_SENT"):
            self._emit(RST | ACK, self.snd_nxt)
        self._finish()

    # --- sending -----------------------------------------------------------
    def _set_state(self, state: str) -> None:
        if state != self.state:
            old, self.state = self.state, state
            self.layer.stack.device.emit("tcp.state", local=endpoint(*self.local),
                                         remote=endpoint(*self.remote), old=old, new=state)

    @property
    def window(self) -> int:
        """Bytes that may be on their way at once, which shrinks when a line is full."""
        return int(self._congestion.window)

    @property
    def rtt(self) -> float:
        """Seconds there and back, averaged. 0 until something was measured."""
        return self._srtt

    @property
    def unsent(self) -> int:
        """Bytes that wait for their turn or have not been acknowledged yet."""
        return len(self._out) + _diff(self.snd_nxt, self.snd_una)

    @property
    def _rto(self) -> float:
        if not self._srtt:
            wait = FIRST_WAIT
        else:
            wait = self._srtt + max(LEAST_WAIT, 4 * self._spread)
        return min(wait * 2 ** self._backoff, LONGEST_WAIT)

    def _agree(self, syn: TcpSegment) -> None:
        """What the other side can do, which its first segment says."""
        self.mss = min(self.layer.mss_for(self.remote[0]), syn.mss or 536)
        self._congestion = Cubic(self.mss)
        self._scales = (syn.scale, SCALE) if syn.scale is not None else (0, 0)
        self._sack = syn.sack_ok

    def _emit(self, flags: int, seq: int, data: bytes = b"", first: "tuple[bool, bool] | None" = None) -> TcpSegment:
        """``first`` says whether to offer larger windows and SACK, with a SYN."""
        window = WINDOW if flags & SYN else min(WINDOW, BUFFER >> self._scales[1])
        segment = TcpSegment(self.local[1], self.remote[1], seq, self.rcv_nxt if flags & ACK else 0, flags, window, data,
                             self.layer.mss_for(self.remote[0]) if first else None,
                             SCALE if first and first[0] else None, bool(first and first[1]),
                             tuple(self._blocks[:4]) if self._blocks and self._sack and not data else ())
        self.layer.transmit(self.local[0], self.remote[0], segment, self.ttl)
        return segment

    def _send_tracked(self, flags: int, data: bytes = b"", first: "tuple[bool, bool] | None" = None) -> None:
        segment = self._emit(flags, self.snd_nxt, data, first)
        self._last_sent = now = self.layer.clock.now
        self._sent[segment.seq] = sent = _Sent(segment, now, first=now)
        self._unacked.append(sent)
        self._flight += segment.length
        self.snd_nxt = (self.snd_nxt + segment.length) % _MOD
        if not self._timer or not self._timer.active:
            self._arm()

    def _pump(self) -> None:
        """Send as much as the other side and the way there can take."""
        while self._lost and (self._flight + self.mss <= self._congestion.window or not self._flight):
            self._repeat(self._lost.popleft())
        if self.state not in ("ESTABLISHED", "CLOSE_WAIT"):
            return
        if self._out and not self._unacked and self.layer.clock.now - self._last_sent > self._rto:
            self._congestion.rested()
        while self._out and not self._lost:
            size = min(self.mss, len(self._out), self.snd_wnd - _diff(self.snd_nxt, self.snd_una))
            if size <= 0:
                if not self._unacked:  # their window is shut: ask now and then whether it still is
                    self._arm(True)
                return
            if self._flight + size > self._congestion.window and self._flight:
                return
            chunk = bytes(self._out[:size])
            del self._out[:size]
            self._send_tracked(ACK if self._out else ACK | PSH, chunk)
        if self._closing and not self._fin_sent and not self._out:
            self._fin_sent = True
            self._set_state("FIN_WAIT_1" if self.state == "ESTABLISHED" else "LAST_ACK")
            self._send_tracked(FIN | ACK)

    def _arm(self, probe: bool = False) -> None:
        if self._timer:
            self._timer.cancel()
        self._timer = self.layer.clock.after(
            self._rto, self._timeout, background=self.background) if self._unacked or probe else None

    def _timeout(self) -> None:
        if not self._unacked:
            if self._out and self.state in ("ESTABLISHED", "CLOSE_WAIT"):
                chunk = bytes(self._out[:1])
                del self._out[:1]
                self._send_tracked(ACK | PSH, chunk)
            return
        oldest = self._unacked[0]
        if oldest.tries >= MAX_TRIES and (oldest.segment.flags & SYN
                                          or self.layer.clock.now - oldest.first >= PATIENCE):
            self._finish(TcpTimeoutError(f"{endpoint(*self.remote)} stopped answering"))
            return
        if not oldest.segment.flags & SYN and not self._backoff:
            self._congestion.silent(_diff(self.snd_nxt, self.snd_una))
        self._backoff += 1
        self._recover = self.snd_nxt
        self._looked = self.snd_nxt
        self._lost.clear()
        self._again.clear()
        for sent in self._unacked:
            if not sent.here:
                sent.flying = False
                self._lost.append(sent)
        self._flight = 0
        if not self._lost:  # they said that all of it arrived, and then thought better of it
            oldest.here = False
            self._lost.append(oldest)
        self._repeat(self._lost.popleft())
        self._arm()

    def _repeat(self, sent: _Sent) -> None:
        if sent.here or sent.segment.seq not in self._sent:
            return
        if not sent.flying:
            sent.flying = True
            self._flight += sent.segment.length
        sent.tries += 1
        sent.when = self._last_sent = self.layer.clock.now
        self._again.append((sent, sent.when))
        self.retransmissions += 1
        self.layer.stack.device.emit("tcp.retransmit", remote=endpoint(*self.remote),
                                     seq=sent.segment.seq, attempt=sent.tries)
        ack = self.rcv_nxt if sent.segment.flags & ACK else 0
        self.layer.transmit(self.local[0], self.remote[0], replace(sent.segment, ack=ack), self.ttl)

    def _resplit(self, mss: int) -> None:
        """The way turned out to be narrower than we thought: cut what is on its way into smaller pieces."""
        self.mss = mss
        self._congestion.mss = mss
        pieces: deque[_Sent] = deque()
        for sent in self._unacked:
            seg, data = sent.segment, sent.segment.payload
            if len(data) <= mss or sent.here:
                pieces.append(sent)
                continue
            for at in range(0, len(data), mss):
                last = at + mss >= len(data)
                pieces.append(_Sent(replace(seg, seq=(seg.seq + at) % _MOD, payload=data[at:at + mss],
                                            flags=seg.flags if last else seg.flags & ~(FIN | PSH)),
                                    sent.when, sent.tries, sent.first, flying=False))
        self._unacked = pieces
        self._sent = {sent.segment.seq: sent for sent in pieces}
        self._lost = deque(sent for sent in pieces if not sent.here)
        for sent in self._lost:
            sent.flying = False
        self._flight = 0
        self._pump()

    # --- receiving ---------------------------------------------------------
    def handle(self, seg: TcpSegment) -> None:
        if self.state == "SYN_SENT":
            self._handle_syn_sent(seg)
            return
        offset = _diff(seg.seq, self.rcv_nxt)
        if seg.flags & RST:
            # RFC 1337: a late reset must not cut TIME_WAIT short
            if 0 <= offset < BUFFER and self.state != "TIME_WAIT":
                self._finish(TcpResetError(f"Connection reset by {self.remote[0]}"))
            return
        if seg.flags & SYN:  # a repeated SYN: our answer was lost
            if self.state == "SYN_RCVD" and self._unacked:
                self._repeat(self._unacked[0])
            else:
                self._emit(ACK, self.snd_nxt)
            return
        if not seg.flags & ACK or not self._handle_ack(seg):
            return
        if self.state != "CLOSED" and (seg.payload or seg.flags & FIN):
            self._handle_data(seg)

    def _handle_syn_sent(self, seg: TcpSegment) -> None:
        good_ack = bool(seg.flags & ACK) and seg.ack == self.snd_nxt
        if seg.flags & RST:
            if good_ack:
                self._finish(TcpRefusedError(f"{self.remote[0]} refused port {self.remote[1]}"))
        elif seg.flags & ACK and not good_ack:
            self._emit(RST, seg.ack)
        elif seg.flags & SYN and good_ack:
            self.their_first, self.rcv_nxt = seg.seq, (seg.seq + 1) % _MOD
            self._agree(seg)
            self._handle_ack(seg)
            self._set_state("ESTABLISHED")
            self._emit(ACK, self.snd_nxt)
            self._connected()

    def _connected(self) -> None:
        if self.on_connect:
            self.on_connect(self)
        self._pump()

    def _handle_ack(self, seg: TcpSegment) -> bool:
        before, self.snd_wnd = self.snd_wnd, seg.window << (0 if seg.flags & SYN else self._scales[0])
        if _diff(seg.ack, self.snd_nxt) > 0:  # acknowledges something never sent
            self._emit(ACK, self.snd_nxt)
            return False
        full, before_that = self._full, self._delivered
        if seg.sacks and self._sack:
            self._hear_blocks(seg.sacks)
        if _diff(seg.ack, self.snd_una) <= 0:
            if self._unacked and seg.ack == self.snd_una and not seg.payload and not seg.flags & FIN \
                    and self.snd_wnd == before and not self._sack:
                self._dup_acks += 1
                self._flight = max(0, self._flight - self.mss)  # something arrived, though we do not know what
                if self._dup_acks == GAPS:
                    self._missing(self._unacked[0])
            if not self.snd_wnd and self._unacked:
                self._unacked[0].tries, self._unacked[0].first = 1, self.layer.clock.now  # alive, only full
            self._grow(full, before_that)
            self._pump()
            return True
        self.snd_una, self._dup_acks, self._backoff = seg.ack, 0, 0
        while self._unacked:
            first = self._unacked[0]
            if _diff(first.segment.seq + first.segment.length, seg.ack) > 0:
                break
            self._arrived(first)
            self._unacked.popleft()
            del self._sent[first.segment.seq]
        if self._known:
            self._known = {left: right for left, right in self._known.items() if _diff(right, seg.ack) > 0}
        if not self._unacked:
            self._flight = 0
        if self._recover is not None:
            if _diff(seg.ack, self._recover) >= 0:
                self._recover = None
            elif not self._sack and self._unacked and self._unacked[0].tries == 1:
                self._missing(self._unacked[0])  # RFC 6582: the next gap begins where this one ended
        self._grow(full, before_that)
        self._arm()
        if self.state == "SYN_RCVD":
            self._set_state("ESTABLISHED")
            self.layer.accepted(self)
            self._connected()
        elif self._fin_sent and not self._unacked:
            if self.state == "FIN_WAIT_1":
                self._set_state("FIN_WAIT_2")
            elif self.state == "CLOSING":
                self._time_wait()
            elif self.state == "LAST_ACK":
                self._finish()
        self._pump()
        return True

    def _grow(self, full: bool, before: int) -> None:
        """Look for repeats that got lost as well (RFC 8985), and send more when all is well."""
        while self._again and self._again[0][1] < self._newest - self._srtt / 4:
            sent, when = self._again.popleft()
            if sent.when == when and sent.flying and sent.segment.seq in self._sent:
                self._missing(sent)
        if full and self._delivered > before and (self._recover is None or self._congestion.slow_start):
            self._congestion.acknowledged(self._delivered - before, self.layer.clock.now, self._srtt)

    @property
    def _full(self) -> bool:
        """Is the congestion window what holds us back? One that is not in use says nothing, so it does not grow."""
        used = _diff(self.snd_nxt, self.snd_una)
        return bool(self._lost) or used + self.mss > self._congestion.window \
            or self._congestion.slow_start and 2 * used > self._congestion.window

    def _arrived(self, sent: _Sent) -> None:
        """The other side has this one."""
        if sent.flying:
            sent.flying = False
            self._flight -= sent.segment.length
        if not sent.here:
            self._delivered += sent.segment.length
            self._newest = max(self._newest, sent.when)
        if sent.tries == 1 and not sent.here:  # Karn: only time segments that were sent once
            rtt = self.layer.clock.now - sent.when
            if self._srtt:
                self._spread += (abs(self._srtt - rtt) - self._spread) / 4
                self._srtt += (rtt - self._srtt) / 8
            else:
                self._srtt, self._spread = rtt, rtt / 2
        sent.here = True

    def _hear_blocks(self, blocks: "tuple[tuple[int, int], ...]") -> None:
        """Note what arrived beyond a gap. What is missing although later segments are there, is lost."""
        for left, right in blocks:
            if _diff(left, self.snd_una) < 0 or _diff(right, self.snd_nxt) > 0 or _diff(right, left) <= 0:
                continue  # old news, or about something that arrived twice
            at = self._known.get(left, left)
            while _diff(at, right) < 0 and at in self._sent:
                sent = self._sent[at]
                if not sent.here:
                    self._arrived(sent)
                at = (at + sent.segment.length) % _MOD
            self._known[left] = at
            if _diff(at, self._furthest) > 0 or _diff(self._furthest, self.snd_una) < 0:
                self._furthest = at
        if _diff(self._looked, self.snd_una) < 0:
            self._looked = self.snd_una
        edge = self._furthest - GAPS * self.mss
        while _diff(self._looked, edge) < 0 and self._looked in self._sent:
            sent = self._sent[self._looked]
            if not sent.here:
                self._missing(sent)
            self._looked = (self._looked + sent.segment.length) % _MOD

    def _missing(self, sent: _Sent) -> None:
        """One segment got lost. The first one of a round trip also means that we send too much."""
        if sent.flying:
            sent.flying = False
            self._flight = max(0, self._flight - sent.segment.length)
        if self._recover is None:
            self._recover = self.snd_nxt
            self._congestion.lost()
            self._repeat(sent)
        else:
            self._lost.append(sent)

    def _handle_data(self, seg: TcpSegment) -> None:
        if self.peer_closed:
            self._emit(ACK, self.snd_nxt)
            return
        offset = _diff(seg.seq, self.rcv_nxt)
        if offset > 0:
            if offset < BUFFER:
                self._early[seg.seq] = seg
                self._note(seg.seq, (seg.seq + seg.length) % _MOD)
        else:
            self._accept(seg)
            while self._early and not self.peer_closed:
                following = self._early.pop(self.rcv_nxt, None)
                if following:
                    self._accept(following)
                    continue
                ready = [s for s in self._early if _diff(s, self.rcv_nxt) <= 0] \
                    if any(_diff(left, self.rcv_nxt) < 0 for left, _ in self._blocks) else []
                if not ready:
                    break
                for seq in ready:
                    self._accept(self._early.pop(seq))
                self._trim()
            self._trim()
        if self.state != "CLOSED":
            self._emit(ACK, self.snd_nxt)
        if self.peer_closed and not self._close_told:
            self._tell_closed()

    def _note(self, left: int, right: int) -> None:
        """Another piece beyond a gap: join it with its neighbours, and put it first."""
        rest = []
        for block in self._blocks:
            if _diff(block[0], right) > 0 or _diff(left, block[1]) > 0:
                rest.append(block)
            else:
                left = block[0] if _diff(block[0], left) < 0 else left
                right = block[1] if _diff(block[1], right) > 0 else right
        self._blocks = [(left, right), *rest]

    def _trim(self) -> None:
        if self._blocks:
            self._blocks = [(left if _diff(left, self.rcv_nxt) > 0 else self.rcv_nxt, right)
                            for left, right in self._blocks if _diff(right, self.rcv_nxt) > 0]

    def _accept(self, seg: TcpSegment) -> None:
        skip = -_diff(seg.seq, self.rcv_nxt)
        if skip >= seg.length:
            return
        data = seg.payload[skip:]
        self.rcv_nxt = (self.rcv_nxt + len(data)) % _MOD
        if seg.flags & FIN:
            self.rcv_nxt = (self.rcv_nxt + 1) % _MOD
            self.peer_closed = True
            if self.state == "ESTABLISHED":
                self._set_state("CLOSE_WAIT")
            elif self.state == "FIN_WAIT_1":
                self._set_state("CLOSING")
            elif self.state == "FIN_WAIT_2":
                self._time_wait()
        if data:
            if self.on_data:
                self.on_data(self, data)
            else:
                self.received += data

    def _time_wait(self) -> None:
        self._set_state("TIME_WAIT")
        self.layer.clock.after(TIME_WAIT_SECONDS, self._finish, background=True)

    def _tell_closed(self) -> None:
        self._close_told = True
        if self.on_close:
            self.on_close(self)

    def _finish(self, error: SpectreError | None = None) -> None:
        if self.state == "CLOSED":
            return
        self.error = error
        if self._timer:
            self._timer.cancel()
        self._unacked.clear()
        self._sent.clear()
        self._lost.clear()
        self._out.clear()
        self._set_state("CLOSED")
        self.layer.connections.pop((self.local, self.remote), None)
        if not self._close_told:
            self._tell_closed()

    def __repr__(self) -> str:
        return f"<TcpConnection {endpoint(*self.local)} > {endpoint(*self.remote)} {self.state}>"


class TcpLayer:
    def __init__(self, stack: "IPStack") -> None:
        self.stack = stack
        self.listeners: dict[int, Callable[[TcpConnection], None]] = {}
        self.probes: "dict[int, Callable]" = {}  # ports that a scan asks from, and who wants the answers
        self.guards: dict[int, Callable[[IP], bool]] = {}  # who may use a port, if not everybody
        self.places: dict[int, Callable[[IP], bool]] = {}  # on which of our addresses a port listens, if not on all
        self.connections: dict[tuple, TcpConnection] = {}

    @property
    def clock(self):  # noqa: ANN201 - Clock
        return self.stack.device.clock

    def listen(self, port: int, on_accept: Callable[[TcpConnection], None]) -> None:
        if not 1 <= port <= 65535:
            raise PortInUseError(f"{port} is not a usable TCP port")
        if port in self.listeners:
            raise PortInUseError(f"TCP port {port} is already in use", port=port)
        self.listeners[port] = on_accept

    def unlisten(self, port: int) -> None:
        self.listeners.pop(port, None)
        self.guards.pop(port, None)
        self.places.pop(port, None)

    def connect(self, dst: IP, port: int, *, src: IP | None = None, ttl: int | None = None,
                background: bool = False) -> TcpConnection:
        """Start connecting and return at once. Raises NetworkError if there is no route."""
        src = src or self.stack.source_for(dst)
        used = {local[1] for local, _ in self.connections} | set(self.listeners)
        local = (src, self.stack.ephemeral_port(used.__contains__))
        conn = TcpConnection(self, local, (without_zone(dst), port), "SYN_SENT", ttl, background)
        self.connections[local, conn.remote] = conn
        conn._send_tracked(SYN, first=(True, True))
        return conn

    def mss_for(self, dst: IP) -> int:
        try:
            if dst.version == 6:
                return self.stack.v6.mtu_to(dst) - 60
            return 1460 if self.stack.is_local(dst) else self.stack.lookup(dst)[0].mtu - 40
        except NetworkError:
            return 536

    def transmit(self, src: IP, dst: IP, segment: TcpSegment, ttl: int | None = None) -> None:
        try:
            self.stack.send(TCP, segment.encode(src, dst), dst, src=src, ttl=ttl)
        except NetworkError as exc:  # the route went away; retransmission may still save us
            self.stack.drop(str(exc), dst=dst)

    def receive(self, packet: "IPv4 | IPv6", seg: TcpSegment) -> None:
        local, remote = (packet.dst, seg.dport), (packet.src, seg.sport)
        if seg.dport in self.probes:
            self.probes[seg.dport](packet.src, seg, None)
        conn = self.connections.get((local, remote))
        if conn and conn.state == "TIME_WAIT" and seg.flags & SYN:
            conn._finish()
            conn = None
        if conn:
            conn.handle(seg)
        elif seg.flags & RST:
            return
        elif seg.flags & SYN and not seg.flags & ACK and seg.dport in self.listeners \
                and (seg.dport not in self.guards or self.guards[seg.dport](packet.src)) \
                and (seg.dport not in self.places or self.places[seg.dport](packet.dst)):
            conn = TcpConnection(self, local, remote, "SYN_RCVD")
            conn.their_first, conn.rcv_nxt = seg.seq, (seg.seq + 1) % _MOD
            conn._agree(seg)
            self.connections[local, remote] = conn
            conn._send_tracked(SYN | ACK, first=(seg.scale is not None, seg.sack_ok))
        else:
            flags, seq, ack = (RST, seg.ack, 0) if seg.flags & ACK else (
                RST | ACK, 0, (seg.seq + seg.length) % _MOD)
            self.transmit(local[0], remote[0], TcpSegment(seg.dport, seg.sport, seq, ack, flags, 0))

    def accepted(self, conn: TcpConnection) -> None:
        handler = self.listeners.get(conn.local[1])
        if handler:
            handler(conn)

    def receive_error(self, icmp: "Icmp | Icmp6", original: "IPv4 | IPv6") -> None:
        ports = original.payload
        if len(ports) < 4:
            return
        key = ((original.src, int.from_bytes(ports[:2], "big")),
               (original.dst, int.from_bytes(ports[2:4], "big")))
        if key[0][1] in self.probes:
            self.probes[key[0][1]](original.dst, None, (icmp, key[1][1]))
        conn = self.connections.get(key)
        if conn and isinstance(icmp, Icmp6) and icmp.type == Icmp6.TOO_BIG:
            mss = max(icmp.mtu, 1280) - 60
            if mss < conn.mss:
                conn._resplit(mss)
        elif conn and conn.state == "SYN_SENT" and icmp.type == type(icmp).UNREACHABLE:
            refused = isinstance(icmp, Icmp6) and icmp.code == Icmp6.PROHIBITED
            conn._finish(TcpUnreachableError(f"{original.dst}: {icmp.text}", prohibited=refused))

    def reset(self) -> None:
        for conn in list(self.connections.values()):
            conn._finish(TcpResetError("The device lost power"))
