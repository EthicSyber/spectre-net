"""TFTP (RFC 1350): the tiny file transfer that phones use to fetch their settings."""
from __future__ import annotations

import struct
from ipaddress import IPv4Address
from typing import TYPE_CHECKING, Callable

from ..clock import Timer
from ..errors import SpectreError

if TYPE_CHECKING:
    from ..devices import Device

PORT, BLOCK, TRIES, WAIT = 69, 512, 5, 1.0
READ, DATA, ACK, ERROR = 1, 3, 4, 5


class TftpServer:
    """Read only. ``find(name)`` gives a file's bytes, or None when there is no such file."""

    def __init__(self, device: "Device", find: "Callable[[str], bytes | None]") -> None:
        self.device, self.find = device, find
        self._socket = device.stack.udp_open(PORT, self._asked)

    def close(self) -> None:
        self._socket.close()

    def _asked(self, data: bytes, src: IPv4Address, sport: int, _iface: object) -> None:
        parts = data[2:].split(b"\0")
        if data[:2] != b"\0\1" or len(parts) < 2:
            return
        name = parts[0].decode("latin-1")
        found = self.find(name)
        self.device.emit("tftp.request", name=name, client=src, found=found is not None)
        _Sender(self.device, src, sport, found)


class _Sender:
    """One transfer: a block at a time, repeated until the other side confirms it."""

    def __init__(self, device: "Device", to: IPv4Address, port: int, content: bytes | None) -> None:
        self.device, self.to, self.port, self.content = device, to, port, content
        self.block, self.tries = 1, 0
        self.timer: Timer | None = None
        self.socket = device.stack.udp_open(0, self._confirmed)
        if content is None:
            self._out(struct.pack("!HH", ERROR, 1) + b"File not found\0")
            self.socket.close()
        else:
            self._send()

    def _out(self, data: bytes) -> None:
        try:
            self.socket.send(data, self.to, self.port)
        except SpectreError:
            pass  # tried again when the timer runs out

    def _send(self) -> None:
        if self.tries >= TRIES:
            self.socket.close()
            return
        self.tries += 1
        start = (self.block - 1) * BLOCK
        self.timer = self.device.clock.after(WAIT, self._send)
        self._out(struct.pack("!HH", DATA, self.block) + self.content[start:start + BLOCK])

    def _confirmed(self, data: bytes, src: IPv4Address, sport: int, _iface: object) -> None:
        if (src, sport) != (self.to, self.port) or data[:4] != struct.pack("!HH", ACK, self.block):
            return
        self.timer.cancel()
        if self.block * BLOCK > len(self.content):  # that was the last block, the one that was not full
            self.socket.close()
            return
        self.block, self.tries = self.block + 1, 0
        self._send()


class Fetch:
    """Get one file. ``done(content)`` gets None when nobody answered, and no bytes when there is no such file."""

    def __init__(self, device: "Device", server: IPv4Address, name: str,
                 done: "Callable[[bytes | None], None]") -> None:
        self.device, self.server, self.done = device, server, done
        self.port: int | None = None  # the server answers from a fresh port
        self.content, self.block, self.tries = b"", 0, 0
        self.last = struct.pack("!H", READ) + name.encode() + b"\0octet\0"
        self.timer: Timer | None = None
        self.socket = device.stack.udp_open(0, self._receive)
        self._send()

    def _send(self) -> None:
        if self.tries >= TRIES:
            self._finish(None)
            return
        self.tries += 1
        self.timer = self.device.clock.after(WAIT, self._send)
        self._out()

    def _out(self) -> None:
        try:
            self.socket.send(self.last, self.server, self.port or PORT)
        except SpectreError:
            pass  # tried again when the timer runs out

    def _receive(self, data: bytes, src: IPv4Address, sport: int, _iface: object) -> None:
        if src != self.server or self.port not in (None, sport) or len(data) < 4:
            return
        kind, block = struct.unpack("!HH", data[:4])
        if kind == ERROR:
            self._finish(b"")
        elif kind == DATA and block == self.block:
            self._out()  # our ACK got lost
        elif kind == DATA and block == self.block + 1:
            self.port, self.block, self.tries = sport, block, 0
            self.content += data[4:]
            self.last = struct.pack("!HH", ACK, block)
            self.timer.cancel()
            if len(data) - 4 < BLOCK:
                self._out()
                self._finish(self.content)
            else:
                self._send()

    def cancel(self) -> None:
        if self.timer:
            self.timer.cancel()
        self.socket.close()

    def _finish(self, content: bytes | None) -> None:
        self.cancel()
        self.done(content)
