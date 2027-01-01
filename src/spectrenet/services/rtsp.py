"""Live video: RTSP (RFC 2326) to ask for it and RTP (RFC 3550) over UDP to carry it."""
from __future__ import annotations

import re
import struct
from dataclasses import dataclass
from typing import TYPE_CHECKING

from ..addresses import IP
from ..clock import Timer
from ..errors import SpectreError, ConfigurationError, TcpTimeoutError
from ..tcp import TcpConnection

if TYPE_CHECKING:
    from ..devices import Device

PORT, PAYLOAD, KEEPALIVE = 554, 1200, 60.0


class _Session:
    def __init__(self, conn: TcpConnection, number: int) -> None:
        self.conn, self.number = conn, number
        self.buffer = b""
        self.client_port = 0
        self.seq = 0
        self.playing = False
        self.timer: Timer | None = None
        self.last_heard = 0.0


class RtspServer:
    """Sends made-up video at a steady rate to everyone who presses play."""

    def __init__(self, device: "Device", bitrate: int) -> None:
        self.device, self.bitrate = device, bitrate
        self.sessions: dict[TcpConnection, _Session] = {}
        self._number = 0
        self._socket = device.stack.udp_open(5000, lambda *_: None)
        device.stack.tcp.listen(PORT, self._accept)

    @property
    def viewers(self) -> list[IP]:
        return [s.conn.remote[0] for s in self.sessions.values() if s.playing]

    def _accept(self, conn: TcpConnection) -> None:
        self._number += 1
        self.sessions[conn] = _Session(conn, self._number)
        conn.on_data, conn.on_close = self._data, self._closed

    def _closed(self, conn: TcpConnection) -> None:
        self._stop(conn)
        conn.close()

    def _stop(self, conn: TcpConnection) -> None:
        session = self.sessions.pop(conn, None)
        if session:
            if session.timer:
                session.timer.cancel()
            if session.playing:
                session.playing = False
                self.device.emit("camera.stopped", client=conn.remote[0], packets=session.seq)

    def stop_all(self) -> None:
        for conn in list(self.sessions):
            self._stop(conn)

    def _data(self, conn: TcpConnection, data: bytes) -> None:
        session = self.sessions.get(conn)
        if not session:
            return
        session.buffer += data
        while b"\r\n\r\n" in session.buffer and conn in self.sessions:
            request, _, session.buffer = session.buffer.partition(b"\r\n\r\n")
            self._answer(session, request.decode("latin-1"))

    def _answer(self, session: _Session, request: str) -> None:
        session.last_heard = self.device.clock.now
        method = request.split(" ", 1)[0]
        cseq = re.search(r"(?mi)^CSeq:\s*(\d+)", request)
        status, extra, body = "200 OK", "", ""
        if method == "DESCRIBE":
            body = (f"v=0\r\no=- 0 0 IN IP4 {session.conn.local[0]}\r\ns={self.device.name}\r\nt=0 0\r\n"
                    f"m=video 0 RTP/AVP 96\r\nb=AS:{self.bitrate // 1000}\r\na=rtpmap:96 H264/90000\r\n")
            extra = f"Content-Type: application/sdp\r\nContent-Length: {len(body)}\r\n"
        elif method == "SETUP":
            found = re.search(r"client_port=(\d{1,5})", request)
            if found and 0 < int(found.group(1)) < 65536:
                session.client_port = int(found.group(1))
                extra = (f"Transport: RTP/AVP;unicast;client_port={session.client_port};server_port=5000\r\n"
                         f"Session: {session.number};timeout={KEEPALIVE:.0f}\r\n")
            else:
                status = "461 Unsupported Transport"
        elif method == "PLAY":
            if not session.client_port:
                status = "455 Method Not Valid in This State"
            elif not session.playing:
                session.playing = True
                self.device.emit("camera.playing", client=session.conn.remote[0])
                session.timer = self.device.clock.after(0.001, self._stream, session, background=True)
        elif method == "OPTIONS":
            extra = "Public: OPTIONS, DESCRIBE, SETUP, PLAY, TEARDOWN\r\n"
        elif method != "TEARDOWN":
            status = "501 Not Implemented"
        session.conn.send(f"RTSP/1.0 {status}\r\nCSeq: {cseq.group(1) if cseq else 0}\r\n{extra}\r\n{body}".encode())
        if method == "TEARDOWN":
            self._stop(session.conn)

    def _stream(self, session: _Session) -> None:
        clock = self.device.clock
        if clock.now - session.last_heard > KEEPALIVE:  # the viewer vanished without saying so
            self._stop(session.conn)
            session.conn.abort()
            return
        session.timer = clock.after(PAYLOAD * 8 / self.bitrate, self._stream, session, background=True)
        stamp = int(clock.now * 90_000) & 0xFFFFFFFF
        packet = struct.pack("!BBHII", 0x80, 96, session.seq & 0xFFFF, stamp, session.number) + bytes(PAYLOAD)
        session.seq += 1
        try:
            self._socket.send(packet, session.conn.remote[0], session.client_port)
        except SpectreError:
            pass  # no way out just now; live video does not wait


@dataclass(frozen=True)
class StreamResult:
    """What a viewer saw. ``bool(result)`` is True when any video arrived."""
    seconds: float
    received: int
    lost: int
    jitter: float
    bits_per_second: float

    @property
    def loss(self) -> float:
        return self.lost / (self.received + self.lost) if self.received + self.lost else 1.0

    def __bool__(self) -> bool:
        return self.received > 0

    def __str__(self) -> str:
        return (f"{self.received} packets in {self.seconds:g} s, {self.loss:.0%} lost, "
                f"{self.bits_per_second / 1000:.0f} kbit/s, jitter {self.jitter * 1000:.2f} ms")


def watch(device: "Device", url: str, seconds: float) -> StreamResult:
    """Play a camera's stream for some simulated seconds."""
    match = re.fullmatch(r"(?:rtsp://)?([^/:\[\]]+|\[[^/\[\]]+\])(?::(\d{1,5}))?(/.*)?", url)
    if not match:
        raise ConfigurationError(f"{url!r} is not an rtsp:// address")
    if not 0 < seconds <= 3600:
        raise ConfigurationError("Watch for more than 0 and at most 3600 seconds")
    clock, seen, state = device.clock, set(), {"high": -1, "transit": None, "jitter": 0.0, "bytes": 0}

    def arrived(data: bytes, *_: object) -> None:
        if len(data) < 12:
            return
        seq, stamp = struct.unpack("!HI", data[2:8])
        high = state["high"]
        full = seq if high < 0 else high + ((seq - high + 0x8000) & 0xFFFF) - 0x8000
        seen.add(full)
        state["high"], state["bytes"] = max(high, full), state["bytes"] + len(data)
        transit = clock.now - stamp / 90_000
        if state["transit"] is not None:
            state["jitter"] += (abs(transit - state["transit"]) - state["jitter"]) / 16
        state["transit"] = transit

    conn = device.tcp_connect(match.group(1).strip("[]"), int(match.group(2) or PORT))
    socket = device.stack.udp_open(0, arrived)
    cseq = 0

    def ask(method: str, extra: str = "") -> str:
        nonlocal cseq
        cseq += 1
        conn.received.clear()
        conn.send(f"{method} rtsp://{match.group(1)}/live RTSP/1.0\r\nCSeq: {cseq}\r\n{extra}\r\n".encode())
        clock.run(20, until=lambda: b"\r\n\r\n" in conn.received or conn.state == "CLOSED")
        if conn.error:
            raise conn.error
        reply = bytes(conn.received).decode("latin-1")
        if not reply.startswith("RTSP/1.0 200"):
            raise TcpTimeoutError(f"{match.group(1)} did not answer the {method} request")
        return reply

    try:
        ask("DESCRIBE")
        ask("SETUP", f"Transport: RTP/AVP;unicast;client_port={socket.port}\r\n")
        ask("PLAY")
        left = seconds
        while left > 0:
            clock.run(min(left, KEEPALIVE / 2))
            left -= KEEPALIVE / 2
            if left > 0:
                ask("OPTIONS")
        # counting from 0 catches packets lost before the first one that got through
        received, lost = len(seen), max(0, state["high"] + 1 - len(seen))
        if conn.state == "ESTABLISHED":
            try:
                ask("TEARDOWN")
            except SpectreError:
                pass
        return StreamResult(seconds, received, lost, state["jitter"], state["bytes"] * 8 / seconds)
    finally:
        socket.close()
        conn.close()
