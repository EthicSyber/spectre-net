"""Layer 3: IPv4 (RFC 791) and ICMP (RFC 792)."""
from __future__ import annotations

import struct
from dataclasses import dataclass, field, replace
from ipaddress import IPv4Address

from ..errors import ChecksumError, MalformedPacketError, PacketEncodeError
from ._util import need, pack

ICMP, TCP, UDP = 1, 6, 17


def checksum(data: bytes) -> int:
    """The Internet checksum (RFC 1071)."""
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


@dataclass(frozen=True)
class IPv4:
    src: IPv4Address
    dst: IPv4Address
    proto: int
    payload: bytes
    ttl: int = 64
    ident: int = 0
    dont_fragment: bool = False
    more_fragments: bool = False
    offset: int = 0  # in bytes
    dscp: int = 0  # how urgent it is, 0 to 63 (RFC 2474): 46 for voice, 24 for call signalling
    # Never on the wire: how the packet looked before the device handling it now translated its addresses.
    came_as: "IPv4 | None" = field(default=None, compare=False, repr=False)

    HEADER = 20

    @property
    def size(self) -> int:
        return self.HEADER + len(self.payload)

    @property
    def is_fragment(self) -> bool:
        return self.more_fragments or self.offset > 0

    def encode(self) -> bytes:
        if self.offset % 8:
            raise PacketEncodeError("IPv4: fragment offsets must be multiples of 8")
        flags = self.dont_fragment << 14 | self.more_fragments << 13 | self.offset // 8
        head = pack("IPv4", "!BBHHHBBH", 0x45, self.dscp << 2, self.size, self.ident, flags,
                    self.ttl, self.proto, 0) + self.src.packed + self.dst.packed
        return head[:10] + struct.pack("!H", checksum(head)) + head[12:] + self.payload

    @classmethod
    def decode(cls, data: bytes, *, quoted: bool = False) -> "IPv4":
        """``quoted`` allows the shortened packets found inside ICMP errors."""
        need("IPv4", data, 20)
        vihl, tos, length, ident, flags, ttl, proto, _ = struct.unpack("!BBHHHBBH", data[:12])
        header = (vihl & 15) * 4
        if vihl >> 4 != 4 or header < 20 or length < header:
            raise MalformedPacketError("IPv4: bad version or header length")
        need("IPv4", data, header if quoted else length)
        if checksum(data[:header]):
            raise ChecksumError("IPv4: header checksum mismatch")
        return cls(IPv4Address(data[12:16]), IPv4Address(data[16:20]), proto, data[header:length],
                   ttl, ident, bool(flags & 0x4000), bool(flags & 0x2000), (flags & 0x1FFF) * 8, tos >> 2)

    def fragments(self, mtu: int) -> list["IPv4"]:
        """Split to fit ``mtu``. Offsets stay relative to the original packet."""
        if self.size <= mtu:
            return [self]
        step = (mtu - self.HEADER) // 8 * 8
        if step < 8:
            raise PacketEncodeError(f"IPv4: an MTU of {mtu} is too small to fragment into")
        parts = []
        for start in range(0, len(self.payload), step):
            chunk = self.payload[start:start + step]
            last = start + step >= len(self.payload)
            parts.append(replace(self, payload=chunk, offset=self.offset + start,
                                 more_fragments=self.more_fragments or not last))
        return parts


@dataclass(frozen=True)
class Icmp:
    type: int
    code: int = 0
    ident: int = 0  # for echo; unused by errors
    seq: int = 0  # for echo; next-hop MTU in "fragmentation needed"
    payload: bytes = b""

    ECHO_REPLY, UNREACHABLE, ECHO_REQUEST, TIME_EXCEEDED = 0, 3, 8, 11
    NET, HOST, PORT, FRAG_NEEDED, PROHIBITED = 0, 1, 3, 4, 13  # UNREACHABLE codes

    @property
    def is_error(self) -> bool:
        return self.type in (self.UNREACHABLE, self.TIME_EXCEEDED)

    @property
    def text(self) -> str:
        if self.type == self.UNREACHABLE:
            return {0: "Destination Net Unreachable", 1: "Destination Host Unreachable",
                    3: "Destination Port Unreachable", 4: "Frag needed and DF set", 13: "Packet filtered",
                    }.get(self.code, f"Destination Unreachable, code {self.code}")
        return {0: "Echo reply", 8: "Echo request", 11: "Time to live exceeded",
                }.get(self.type, f"ICMP type {self.type}")

    def encode(self) -> bytes:
        data = pack("ICMP", "!BBHHH", self.type, self.code, 0, self.ident, self.seq) + self.payload
        return data[:2] + struct.pack("!H", checksum(data)) + data[4:]

    @classmethod
    def decode(cls, data: bytes) -> "Icmp":
        need("ICMP", data, 8)
        if checksum(data):
            raise ChecksumError("ICMP: checksum mismatch")
        kind, code, _, ident, seq = struct.unpack("!BBHHH", data[:8])
        return cls(kind, code, ident, seq, data[8:])
