"""Layer 4: TCP connections with real handshakes, retransmission and teardown.

Received data is handed over at once, so the receive window never closes.
Congestion control is not modelled, because links queue without limit.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Callable

from .addresses import IP, endpoint, without_zone
from .errors import (SpectreError, NetworkError, PortInUseError, TcpRefusedError, TcpResetError,
                     TcpStateError, TcpTimeoutError, TcpUnreachableError)
from .packets import TCP, Icmp, Icmp6, IPv4, IPv6, TcpSegment

if TYPE_CHECKING:
    from .clock import Timer
    from .stack import IPStack

FIN, SYN, RST, PSH, ACK = TcpSegment.FIN, TcpSegment.SYN, TcpSegment.RST, TcpSegment.PSH, TcpSegment.ACK
WINDOW = 65535
MAX_TRIES = 6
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
        self._early: dict[int, TcpSegment] = {}
        self._closing = self._fin_sent = False
        self._rto, self._srtt = 1.0, 0.0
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

    def _emit(self, flags: int, seq: int, data: bytes = b"", mss: int | None = None) -> TcpSegment:
        segment = TcpSegment(self.local[1], self.remote[1], seq, self.rcv_nxt if flags & ACK else 0,
                             flags, WINDOW, data, mss)
        self.layer.transmit(self.local[0], self.remote[0], segment, self.ttl)
        return segment

    def _send_tracked(self, flags: int, data: bytes = b"", mss: int | None = None) -> None:
        segment = self._emit(flags, self.snd_nxt, data, mss)
        self.snd_nxt = (self.snd_nxt + segment.length) % _MOD
        self._unacked.append(_Sent(segment, self.layer.clock.now))
        if not self._timer or not self._timer.active:
            self._arm()

    def _pump(self) -> None:
        if self.state not in ("ESTABLISHED", "CLOSE_WAIT"):
            return
        while self._out:
            room = self.snd_wnd - _diff(self.snd_nxt, self.snd_una)
            size = min(self.mss, len(self._out), room)
            if size <= 0:
                return
            chunk = bytes(self._out[:size])
            del self._out[:size]
            self._send_tracked(ACK if self._out else ACK | PSH, chunk)
        if self._closing and not self._fin_sent:
            self._fin_sent = True
            self._set_state("FIN_WAIT_1" if self.state == "ESTABLISHED" else "LAST_ACK")
            self._send_tracked(FIN | ACK)

    def _arm(self) -> None:
        if self._timer:
            self._timer.cancel()
        self._timer = self.layer.clock.after(
            self._rto, self._timeout, background=self.background) if self._unacked else None

    def _timeout(self) -> None:
        if not self._unacked:
            return
        if self._unacked[0].tries >= MAX_TRIES:
            self._finish(TcpTimeoutError(f"{endpoint(*self.remote)} stopped answering"))
            return
        self._rto = min(self._rto * 2, 60.0)
        self._resend()
        self._arm()

    def _resend(self) -> None:
        sent = self._unacked[0]
        sent.tries += 1
        self.retransmissions += 1
        self.layer.stack.device.emit("tcp.retransmit", remote=endpoint(*self.remote),
                                     seq=sent.segment.seq, attempt=sent.tries)
        ack = self.rcv_nxt if sent.segment.flags & ACK else 0
        self.layer.transmit(self.local[0], self.remote[0], replace(sent.segment, ack=ack), self.ttl)

    # --- receiving ---------------------------------------------------------
    def handle(self, seg: TcpSegment) -> None:
        if self.state == "SYN_SENT":
            self._handle_syn_sent(seg)
            return
        offset = _diff(seg.seq, self.rcv_nxt)
        if seg.flags & RST:
            # RFC 1337: a late reset must not cut TIME_WAIT short
            if 0 <= offset < WINDOW and self.state != "TIME_WAIT":
                self._finish(TcpResetError(f"Connection reset by {self.remote[0]}"))
            return
        if seg.flags & SYN:  # a repeated SYN: our answer was lost
            if self.state == "SYN_RCVD" and self._unacked:
                self._resend()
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
            self.mss = min(self.layer.mss_for(self.remote[0]), seg.mss or 536)
            self._handle_ack(seg)
            self._set_state("ESTABLISHED")
            self._emit(ACK, self.snd_nxt)
            self._connected()

    def _connected(self) -> None:
        if self.on_connect:
            self.on_connect(self)
        self._pump()

    def _handle_ack(self, seg: TcpSegment) -> bool:
        self.snd_wnd = seg.window
        if _diff(seg.ack, self.snd_nxt) > 0:  # acknowledges something never sent
            self._emit(ACK, self.snd_nxt)
            return False
        if _diff(seg.ack, self.snd_una) <= 0:
            if self._unacked and seg.ack == self.snd_una and not seg.payload and not seg.flags & FIN:
                self._dup_acks += 1
                if self._dup_acks == 3:
                    self._resend()
            return True
        self.snd_una, self._dup_acks = seg.ack, 0
        while self._unacked:
            first = self._unacked[0]
            if _diff(first.segment.seq + first.segment.length, seg.ack) > 0:
                break
            if first.tries == 1:  # Karn: only time segments that were sent once
                rtt = self.layer.clock.now - first.when
                self._srtt = rtt if not self._srtt else 0.875 * self._srtt + 0.125 * rtt
                self._rto = max(1.0, 3 * self._srtt)
            self._unacked.popleft()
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

    def _handle_data(self, seg: TcpSegment) -> None:
        if self.peer_closed:
            self._emit(ACK, self.snd_nxt)
            return
        offset = _diff(seg.seq, self.rcv_nxt)
        if offset > 0:
            if offset < WINDOW:
                self._early[seg.seq] = seg
        else:
            self._accept(seg)
            while self._early and not self.peer_closed:
                ready = [s for s in self._early if _diff(s, self.rcv_nxt) <= 0]
                if not ready:
                    break
                for seq in ready:
                    self._accept(self._early.pop(seq))
        if self.state != "CLOSED":
            self._emit(ACK, self.snd_nxt)
        if self.peer_closed and not self._close_told:
            self._tell_closed()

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
        self.guards: dict[int, Callable[[IP], bool]] = {}  # who may use a port, if not everybody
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

    def connect(self, dst: IP, port: int, *, src: IP | None = None, ttl: int | None = None,
                background: bool = False) -> TcpConnection:
        """Start connecting and return at once. Raises NetworkError if there is no route."""
        src = src or self.stack.source_for(dst)
        used = {local[1] for local, _ in self.connections} | set(self.listeners)
        local = (src, self.stack.ephemeral_port(used.__contains__))
        conn = TcpConnection(self, local, (without_zone(dst), port), "SYN_SENT", ttl, background)
        self.connections[local, conn.remote] = conn
        conn._send_tracked(SYN, mss=self.mss_for(dst))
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
        conn = self.connections.get((local, remote))
        if conn and conn.state == "TIME_WAIT" and seg.flags & SYN:
            conn._finish()
            conn = None
        if conn:
            conn.handle(seg)
        elif seg.flags & RST:
            return
        elif seg.flags & SYN and not seg.flags & ACK and seg.dport in self.listeners \
                and (seg.dport not in self.guards or self.guards[seg.dport](packet.src)):
            conn = TcpConnection(self, local, remote, "SYN_RCVD")
            conn.their_first, conn.rcv_nxt = seg.seq, (seg.seq + 1) % _MOD
            conn.mss = min(self.mss_for(remote[0]), seg.mss or 536)
            self.connections[local, remote] = conn
            conn._send_tracked(SYN | ACK, mss=self.mss_for(remote[0]))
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
        conn = self.connections.get(key)
        if conn and isinstance(icmp, Icmp6) and icmp.type == Icmp6.TOO_BIG:
            conn.mss = min(conn.mss, max(icmp.mtu, 1280) - 60)
            if conn._unacked:
                conn._resend()
        elif conn and conn.state == "SYN_SENT" and icmp.type == type(icmp).UNREACHABLE:
            refused = isinstance(icmp, Icmp6) and icmp.code == Icmp6.PROHIBITED
            conn._finish(TcpUnreachableError(f"{original.dst}: {icmp.text}", prohibited=refused))

    def reset(self) -> None:
        for conn in list(self.connections.values()):
            conn._finish(TcpResetError("The device lost power"))
