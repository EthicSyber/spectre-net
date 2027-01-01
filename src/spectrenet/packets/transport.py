"""Layer 4: UDP (RFC 768) and TCP (RFC 9293) segments."""
from __future__ import annotations

import struct
from dataclasses import dataclass

from ..addresses import IP
from ..errors import ChecksumError, MalformedPacketError
from ._util import need, pack
from .internet import TCP, UDP, checksum


def _pseudo(src: IP, dst: IP, proto: int, size: int) -> bytes:
    if src.version == 6:
        return src.packed + dst.packed + pack("IPv6", "!II", size, proto)
    return src.packed + dst.packed + pack("IPv4", "!BBH", 0, proto, size)


@dataclass(frozen=True)
class UdpDatagram:
    sport: int
    dport: int
    payload: bytes

    def encode(self, src: IP, dst: IP) -> bytes:
        size = 8 + len(self.payload)
        head = pack("UDP", "!HHHH", self.sport, self.dport, size, 0)
        total = checksum(_pseudo(src, dst, UDP, size) + head + self.payload) or 0xFFFF
        return head[:6] + struct.pack("!H", total) + self.payload

    @classmethod
    def decode(cls, data: bytes, src: IP, dst: IP) -> "UdpDatagram":
        need("UDP", data, 8)
        sport, dport, size, total = struct.unpack("!HHHH", data[:8])
        if size < 8:
            raise MalformedPacketError("UDP: impossible length")
        need("UDP", data, size)
        data = data[:size]
        if total and checksum(_pseudo(src, dst, UDP, size) + data):
            raise ChecksumError("UDP: checksum mismatch")
        return cls(sport, dport, data[8:])


@dataclass(frozen=True)
class TcpSegment:
    sport: int
    dport: int
    seq: int
    ack: int
    flags: int
    window: int = 65535
    payload: bytes = b""
    mss: int | None = None
    scale: int | None = None  # how many bits the sender shifts its windows by (RFC 7323), only with SYN
    sack_ok: bool = False  # it understands the next one, only with SYN
    sacks: "tuple[tuple[int, int], ...]" = ()  # what arrived beyond a gap (RFC 2018)
    timestamps: "tuple[int, int] | None" = None  # read, but never sent by our own devices

    FIN, SYN, RST, PSH, ACK = 1, 2, 4, 8, 16

    @property
    def length(self) -> int:
        """Sequence numbers used: SYN and FIN count as one each."""
        return len(self.payload) + bool(self.flags & self.SYN) + bool(self.flags & self.FIN)

    @property
    def flag_text(self) -> str:
        names = ((2, "S"), (1, "F"), (4, "R"), (8, "P"), (16, "."))
        return "".join(letter for bit, letter in names if self.flags & bit)

    def encode(self, src: IP, dst: IP) -> bytes:
        options = self._options()
        head = pack("TCP", "!HHIIBBHHH", self.sport, self.dport, self.seq, self.ack,
                    (20 + len(options)) // 4 << 4, self.flags, self.window, 0, 0) + options
        data = head + self.payload
        total = checksum(_pseudo(src, dst, TCP, len(data)) + data)
        return data[:16] + struct.pack("!H", total) + data[18:]

    @classmethod
    def decode(cls, data: bytes, src: IP, dst: IP) -> "TcpSegment":
        need("TCP", data, 20)
        sport, dport, seq, ack, offset, flags, window = struct.unpack("!HHIIBBH", data[:16])
        header = (offset >> 4) * 4
        if header < 20:
            raise MalformedPacketError("TCP: impossible header length")
        need("TCP", data, header)
        if checksum(_pseudo(src, dst, TCP, len(data)) + data):
            raise ChecksumError("TCP: checksum mismatch")
        return cls(sport, dport, seq, ack, flags & 0x3F, window, data[header:],
                   **cls._read_options(data[20:header]))

    def _options(self) -> bytes:
        out = b"" if self.mss is None else pack("TCP", "!BBH", 2, 4, self.mss)
        if self.scale is not None:
            out += bytes([1, 3, 3, self.scale])
        if self.sack_ok:
            out += b"\1\1\4\2"
        if self.timestamps:
            out += b"\1\1" + pack("TCP", "!BBII", 8, 10, *self.timestamps)
        if self.sacks:
            out += bytes([1, 1, 5, 2 + 8 * len(self.sacks)]) + b"".join(struct.pack("!II", *s) for s in self.sacks)
        return out

    @staticmethod
    def _read_options(options: bytes) -> dict:
        i, found = 0, {}
        while i < len(options) and options[i] != 0:
            if options[i] == 1:
                i += 1
                continue
            if i + 1 >= len(options) or options[i + 1] < 2 or i + options[i + 1] > len(options):
                raise MalformedPacketError("TCP: broken options")
            kind, size, data = options[i], options[i + 1], options[i + 2:i + options[i + 1]]
            if kind == 2 and size == 4:
                found.setdefault("mss", struct.unpack("!H", data)[0])
            elif kind == 3 and size == 3:
                found["scale"] = min(data[0], 14)
            elif kind == 4 and size == 2:
                found["sack_ok"] = True
            elif kind == 5 and size % 8 == 2:
                found["sacks"] = tuple((a, b) for a, b in struct.iter_unpack("!II", data))
            elif kind == 8 and size == 10:
                found["timestamps"] = struct.unpack("!II", data)
            i += size
        return found
