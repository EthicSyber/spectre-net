"""Measuring how fast a connection is, with the protocol of iperf3, so that real ones can take part.

A fast line would carry more in ten seconds than a simulation can send in a sensible time. After ``LIMIT`` bytes the
sender stops, and the rest of the report goes on at the speed that was reached.
"""
from __future__ import annotations

import json
import struct
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Callable

from .addresses import IP
from .errors import ConfigurationError, NetworkError, ServiceError, SpectreError, TcpResetError

if TYPE_CHECKING:
    from .devices import Device

PORT = 5201
START, RUNNING, END, PARAMETERS, STREAMS, RESULTS, SHOW, DONE, DENIED = 1, 2, 4, 9, 10, 13, 14, 16, 255
COOKIE = 37
LIMIT = 8_000_000  # bytes that one test really sends
HELLO_UDP, REPLY_UDP = b"9876", b"6789"
PATIENCE = 150.0  # seconds to wait for the other side, on top of the test
TICKS = ((0.02, 0.0002), (0.3, 0.001), (1e9, 0.005))  # look after the connections less often as time goes by


@dataclass
class Stream:
    """One of the flows of a test, as one side saw it."""

    number: int
    local: "tuple[Any, int]" = (None, 0)
    remote: "tuple[Any, int]" = (None, 0)
    marks: "list[tuple[float, int]]" = field(default_factory=list)  # seconds into the test, and bytes until then
    bytes: int = 0
    packets: int = 0
    lost: int = 0
    highest: int = 0
    jitter: float = 0.0
    retransmits: "list[tuple[float, int, int]]" = field(default_factory=list)  # seconds, in all so far, window
    conn: Any = None
    transit: "float | None" = None

    def add(self, when: float, size: int) -> None:
        self.bytes += size
        self.marks.append((when, self.bytes))

    def speed(self, last: float) -> float:
        """Bytes in a second, shortly before ``last``."""
        start, end = last * 0.3, last * 0.97
        return (self.until(end) - self.until(start)) / max(end - start, 1e-9)

    def until(self, when: float) -> float:
        """Bytes up to this moment."""
        low, high = 0, len(self.marks)
        while low < high:
            middle = (low + high) // 2
            low, high = (middle + 1, high) if self.marks[middle][0] <= when else (low, middle)
        if not low or low == len(self.marks):
            return self.marks[low - 1][1] if low else 0
        (early, less), (late, more) = self.marks[low - 1], self.marks[low]
        return less + (more - less) * (when - early) / (late - early) if late > early else less

    def stretch(self, last: float, seconds: float, rate: float) -> None:
        """Go on from ``last`` at the speed that was reached until then, up to the end of the test."""
        total = self.until(last)
        self.marks = [m for m in self.marks if m[0] <= last]
        when = last
        while when < seconds:
            step = min(0.1, seconds - when)
            when += step
            total += round(rate * step)
            self.marks.append((when, total))
        self.bytes = total


@dataclass
class Report:
    """The result of a test. Speeds are in bits per second."""

    target: IP
    seconds: float
    udp: bool
    reverse: bool
    streams: "list[Stream]"
    far: "list[dict[str, Any]]"  # what the other side counted

    @property
    def sent(self) -> float:
        return sum(s.bytes for s in self.streams) if not self.reverse else sum(f["bytes"] for f in self.far)

    @property
    def received(self) -> float:
        return sum(s.bytes for s in self.streams) if self.reverse else sum(f["bytes"] for f in self.far)

    @property
    def speed(self) -> float:
        """What arrived, in bits per second."""
        return self.received * 8 / self.took

    @property
    def took(self) -> float:
        """Until when something arrived. On a slow line the last data is still on its way when the sender stops."""
        return self.seconds if self.reverse else max([self.seconds, *(f.get("end_time", 0) for f in self.far)])

    @property
    def retransmits(self) -> int:
        if self.reverse:
            return sum(max(f.get("retransmits", 0), 0) for f in self.far)
        return sum(s.retransmits[-1][1] if s.retransmits else 0 for s in self.streams)


def _limit(parallel: int) -> int:
    return LIMIT * (1 if parallel < 4 else 2)  # many streams take longer to settle


class _Sender:
    """Keeps the connections of one side busy."""

    def __init__(self, test: Any, rate: float, size: int, limit: int) -> None:
        self.test, self.rate, self.size, self.limit = test, rate, size, max(limit, 1)
        self.stopped = False
        self.begun = test.clock.now
        self.spent = 0
        self.timer: Any = None
        self._tick()

    def _tick(self) -> None:
        streams, t = self.test.streams, self.test.clock.now - self.begun
        for s in streams:
            if self.test.udp:
                due = int(t * self.rate / 8 / self.size) + 1
                while s.packets < due and self.spent < self.limit:
                    s.packets += 1
                    now = self.test.clock.now
                    head = struct.pack("!III", int(now), int(now % 1 * 1e6), s.packets)
                    try:
                        s.conn(head.ljust(self.size, b"\0"))
                    except SpectreError:
                        pass
                    s.add(t, self.size)
                    self.spent += self.size
            else:
                conn = s.conn
                gone = conn.sent_bytes - conn.unsent
                if gone > s.bytes:
                    s.add(t, gone - s.bytes)
                s.retransmits.append((t, conn.retransmissions, conn.window))
                room = 1 << 19
                if self.rate:
                    room = min(room, int(t * self.rate / 8) + self.size - conn.sent_bytes)
                more = min(room - (conn.unsent if not self.rate else 0), self.limit - self.spent)
                if more > 0 and conn.state in ("ESTABLISHED", "CLOSE_WAIT"):
                    conn.send(bytes(more))
                    conn.sent_bytes += more
                    self.spent += more
        if self.spent >= self.limit and (self.test.udp or all(not s.conn.unsent for s in streams)):
            self.stopped = True
            return
        self.timer = self.test.clock.after(next(tick for until, tick in TICKS if t < until), self._tick)

    def stop(self) -> None:
        if self.timer:
            self.timer.cancel()


def _receive_udp(s: Stream, data: bytes, now: float, begun: float) -> None:
    if len(data) < 12:
        return
    seconds, micro, number = struct.unpack("!III", data[:12])
    if number > s.highest:
        s.lost += number - s.highest - 1
        s.highest = number
    elif s.lost:
        s.lost -= 1  # it only came late
    s.packets += 1
    s.add(now - begun, len(data))
    transit = now - seconds - micro / 1e6
    if s.transit is not None:
        s.jitter += (abs(transit - s.transit) - s.jitter) / 16
    s.transit = transit


def _common(streams: "list[Stream]") -> float:
    """Until when all of them were busy."""
    return min((s.marks[-1][0] for s in streams if s.marks), default=0.0)


def _speeds(test: Any, last: float, sending: bool) -> "list[float]":
    """How fast each stream is. Bytes that waited for a gap to close come all at once, which must not look like more
    than the card can do."""
    found = [s.speed(last) for s in test.streams]
    ip = test.streams[0].local[0] if test.streams else None
    card = next((i for i in test.device.stack.interfaces if ip is not None and i.has_ip(ip)), None)
    most = card.bandwidth / 8 * (0.9495 if not test.udp else 1.0) if card and not (test.udp and sending) else float("inf")
    return [rate * min(1.0, most / max(sum(found), 1.0)) for rate in found]


def _results(test: Any, sending: bool) -> bytes:
    rates = _speeds(test, _common(test.streams), sending)
    seconds, last = test.clock.now - test.begun, _common(test.streams)
    return json.dumps({
        "cpu_util_total": 0, "cpu_util_user": 0, "cpu_util_system": 0, "sender_has_retransmits": int(sending and not test.udp),
        "congestion_used": "cubic",
        "streams": [{"id": s.number, "bytes": s.bytes, "retransmits": (s.conn.retransmissions if sending and not test.udp else -1),
                     "jitter": s.jitter, "errors": s.lost, "omitted_errors": 0, "packets": s.packets if sending else s.highest,
                     "omitted_packets": 0, "start_time": 0, "end_time": seconds, "steady": [last, s.until(last), rate]} for s, rate in zip(test.streams, rates)]}).encode()


class _Side:
    """What both ends of the control connection have in common."""

    def _listen(self, conn: Any) -> None:
        self._data, self._size, self._next = bytearray(), 0, None
        conn.on_data = self._heard

    def _expect(self, then: "Callable[[bytes], None]") -> None:
        """A text comes next, with its length in front."""
        self._next = then

    def _heard(self, _: Any, data: bytes) -> None:
        self._data += data
        while self._data:
            if self._next:
                if len(self._data) < 4:
                    return
                size = 4 + int.from_bytes(self._data[:4], "big")
                if len(self._data) < size:
                    return
                text, then = bytes(self._data[4:size]), self._next
                del self._data[:size]
                self._next = None
                then(text)
            else:
                state = self._data.pop(0)
                self._state(state)

    def _state(self, state: int) -> None:
        raise NotImplementedError


def _sized(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


class IperfServer(_Side):
    """Waits for tests, one at a time. ``on_done(server)`` is told after each, and ``streams`` holds what was seen."""

    def __init__(self, device: "Device", port: int = PORT, on_done: "Callable[[IperfServer], None] | None" = None,
                 on_start: "Callable[[IperfServer], None] | None" = None) -> None:
        self.device, self.clock, self.port = device, device.clock, port
        self.on_done, self.on_start, self.tests = on_done, on_start, 0
        self.control: Any = None
        self.sender: "_Sender | None" = None
        self.socket: Any = None
        self._clear()
        device.stack.tcp.listen(port, self._accept)

    def _clear(self) -> None:
        self.control, self.cookie, self.streams = None, b"", []
        self.udp = self.reverse = self.running = False
        self.options: "dict[str, Any]" = {}
        self.begun = self.seconds = 0.0
        if self.sender:
            self.sender.stop()
        if self.socket:
            self.socket.close()
        self.sender = self.socket = None

    def close(self) -> None:
        self.device.stack.tcp.unlisten(self.port)
        if self.control:
            self.control.abort()
        self._clear()

    def _accept(self, conn: Any) -> None:
        got = bytearray()

        def first(_: Any, data: bytes) -> None:
            got.extend(data)
            if len(got) < COOKIE:
                return
            cookie, rest = bytes(got[:COOKIE]), bytes(got[COOKIE:])
            if not self.control:
                self.control, self.cookie = conn, cookie
                self._listen(conn)
                conn.on_close = self._left
                conn.send(bytes([PARAMETERS]))
                self._expect(self._parameters)
            elif cookie == self.cookie and len(self.streams) < self.options.get("parallel", 1):
                s = Stream(_number(len(self.streams)), conn.local, conn.remote, conn=conn)
                conn.sent_bytes = 0
                self.streams.append(s)
                conn.on_data = lambda _, data: s.add(self.clock.now - self.begun, len(data))
                conn.on_close = lambda c: c.close()
                if rest:
                    conn.on_data(conn, rest)
                self._ready()
            else:
                conn.send(bytes([DENIED]))
                conn.close()
        conn.on_data, conn.on_close = first, lambda c: c.close()

    def _parameters(self, text: bytes) -> None:
        try:
            self.options = json.loads(text)
        except ValueError:
            self.control.abort()
            self._clear()
            return
        self.udp, self.reverse = bool(self.options.get("udp")), bool(self.options.get("reverse"))
        if self.udp:
            self.socket = self.device.stack.udp_open(self.port, self._datagram)
        self.control.send(bytes([STREAMS]))

    def _datagram(self, data: bytes, src: IP, sport: int, *_: Any) -> None:
        s = next((s for s in self.streams if s.remote == (src, sport)), None)
        if s is None and len(data) == 4:
            socket = self.socket
            s = Stream(_number(len(self.streams)), (None, self.port), (src, sport),
                       conn=lambda d: socket.answer(d, src, sport))
            self.streams.append(s)
            self.socket.answer(REPLY_UDP, src, sport)
            self._ready()
        elif s and self.running:
            _receive_udp(s, data, self.clock.now, self.begun)

    def _ready(self) -> None:
        if len(self.streams) < self.options.get("parallel", 1):
            return
        self.begun, self.running = self.clock.now, True
        if self.on_start:
            self.on_start(self)
        self.control.send(bytes([START, RUNNING]))
        if self.reverse:
            o = self.options
            self.sender = _Sender(self, o.get("bandwidth", 0) or (1_048_576 if self.udp else 0), o.get("len", 1460) if self.udp else
                                  131072, _limit(len(self.streams)))

    def _state(self, state: int) -> None:
        if state == END:
            self.seconds = self.clock.now - self.begun
            if self.sender:
                self.sender.stop()
            self.control.send(bytes([RESULTS]))
            self._expect(self._exchange)
        elif state == DONE:
            self._over()

    def _exchange(self, text: bytes) -> None:
        self.control.send(_sized(_results(self, self.reverse)))
        self.control.send(bytes([SHOW]))

    def _over(self) -> None:
        self.tests += 1
        end = _common(self.streams)
        if end < self.seconds - 0.05 and sum(s.bytes for s in self.streams) >= _limit(len(self.streams)) * (0.1 if self.udp else 0.8):
            for s, rate in zip(self.streams, _speeds(self, end, self.reverse)):
                s.stretch(end, self.seconds, rate)
        self.control.on_close = lambda c: c.close()
        self.control.close()
        if self.on_done:
            self.on_done(self)
        self._clear()

    def _left(self, conn: Any) -> None:
        conn.close()
        if conn is self.control:
            self._clear()


class IperfTest(_Side):
    """One test, from the side that asks for it. ``rate`` is in bits per second, and 0 means as fast as it goes."""

    def __init__(self, device: "Device", target: IP, on_done: "Callable[[Report | None, SpectreError | None], None]", *,
                 port: int = PORT, seconds: float = 10.0, parallel: int = 1, udp: bool = False, reverse: bool = False,
                 rate: float = 0.0, size: int = 0) -> None:
        if not 0 < seconds <= 86400 or not 1 <= parallel <= 128 or rate < 0:
            raise ConfigurationError("A test needs 1 to 128 streams, and up to a day")
        self.device, self.clock, self.target, self.on_done = device, device.clock, target, on_done
        self.port, self.seconds, self.parallel, self.udp, self.reverse = port, seconds, parallel, udp, reverse
        self.rate = rate or (1_048_576.0 if udp else 0.0)
        self.size = size or (1460 if udp else 131072)
        self.streams: "list[Stream]" = []
        self.sender: "_Sender | None" = None
        self.over, self.ended, self.begun = False, False, 0.0
        self.cookie = bytes(device.clock.random.choice(b"abcdefghijklmnopqrstuvwxyz234567") for _ in range(COOKIE - 1)) + b"\0"
        self.patience = device.clock.after(seconds + PATIENCE, lambda: self._finish(None, TcpResetError(
            "control socket has closed unexpectedly")))
        self.control = device.stack.tcp.connect(target, port)
        self._listen(self.control)
        self.control.on_connect = lambda c: c.send(self.cookie)
        self.control.on_close = self._left

    def _left(self, conn: Any) -> None:
        conn.close()
        self._finish(None, conn.error or TcpResetError("control socket has closed unexpectedly"))

    def _finish(self, report: "Report | None", error: "SpectreError | None") -> None:
        if self.over:
            return
        self.over = True
        self.patience.cancel()
        if self.sender:
            self.sender.stop()
        for s in self.streams:
            if not self.udp:
                s.conn.close()
            elif hasattr(s, "socket"):
                s.socket.close()  # type: ignore[attr-defined]
        self.on_done(report, error)

    def _state(self, state: int) -> None:
        if state == PARAMETERS:
            options = {"udp" if self.udp else "tcp": True, "omit": 0, "time": max(round(self.seconds), 1), "num": 0, "blockcount": 0,
                       "parallel": self.parallel, "len": self.size, "pacing_timer": 1000, "client_version": "3.16"}
            if self.reverse:
                options["reverse"] = True
            if self.rate:
                options["bandwidth"] = round(self.rate)
            self.control.send(_sized(json.dumps(options).encode()))
        elif state == STREAMS:
            try:
                for n in range(self.parallel):
                    self._open(n)
            except NetworkError as exc:
                self._finish(None, exc)
        elif state == RUNNING:
            self.begun = self.clock.now
            if not self.reverse:
                self.sender = _Sender(self, self.rate, self.size, _limit(self.parallel))
            self.clock.after(self.seconds, self._end)
        elif state == RESULTS:
            self.control.send(_sized(_results(self, not self.reverse)))
            self._expect(self._far)
        elif state == SHOW:
            self.control.send(bytes([DONE]))
            self.control.on_close = lambda c: c.close()
            self.control.close()
            self._tell()
        elif state == DENIED:
            self._finish(None, ServiceError("the server is busy running a test. try again later"))

    def _open(self, n: int) -> None:
        stack = self.device.stack
        if self.udp:
            s = Stream(_number(n), remote=(self.target, self.port))

            def heard(data: bytes, src: IP, sport: int, *_: Any) -> None:
                if self.begun and self.reverse and not self.ended:
                    _receive_udp(s, data, self.clock.now, self.begun)
            socket = stack.udp_open(0, heard)
            s.socket, s.local = socket, (stack.source_for(self.target), socket.port)  # type: ignore[attr-defined]
            s.conn = lambda data: socket.send(data, self.target, self.port)
            self.streams.append(s)
            s.conn(HELLO_UDP)
            return
        conn = stack.tcp.connect(self.target, self.port)
        conn.sent_bytes = 0
        s = Stream(_number(n), conn.local, conn.remote, conn=conn)
        self.streams.append(s)
        conn.on_connect = lambda c: c.send(self.cookie)
        conn.on_data = lambda _, data: s.add(self.clock.now - self.begun, len(data)) if self.begun and not self.ended else None
        conn.on_close = lambda c: c.close()

    def _end(self) -> None:
        if self.over:
            return
        self.ended = True
        if self.sender:
            self.sender.stop()
            self.stopped = self.sender.stopped
        else:
            self.stopped = sum(s.bytes for s in self.streams) >= _limit(self.parallel) * 0.8
        self.control.send(bytes([END]))

    def _far(self, text: bytes) -> None:
        try:
            self.far = sorted(json.loads(text)["streams"], key=lambda s: s["id"])
        except (ValueError, KeyError):
            self._finish(None, ServiceError("unable to receive results"))

    def _tell(self) -> None:
        end = _common(self.streams)
        for s, far, own in zip(self.streams, self.far, _speeds(self, end, not self.reverse)):
            last, before, rate = far.get("steady", (0.0, 0, 0.0))
            if not self.stopped or not last or max(end, last) > self.seconds - 0.05 or len(s.marks) < 10:
                continue
            s.stretch(end, self.seconds, own)
            far["end_time"] = self.seconds
            far["bytes"] = round(before + rate * (self.seconds - last))
            if self.udp:
                went = far
                packets = round((went["bytes"] if self.reverse else s.bytes) / self.size)
                lost = max(packets - round((s.bytes if self.reverse else far["bytes"]) / self.size), 0)
                far["packets"], far["errors"], s.packets, s.lost = packets, lost, packets, lost
        self._finish(Report(self.target, self.seconds, self.udp, self.reverse, self.streams, self.far), None)


def _number(n: int) -> int:
    return 1 if n == 0 else n + 2
