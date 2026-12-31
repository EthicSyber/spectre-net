"""DNS messages (RFC 1035): A, AAAA, CNAME, PTR, NS, MX and TXT records."""
from __future__ import annotations

import struct
from dataclasses import dataclass
from ipaddress import IPv6Address

from ..addresses import to_ip, to_ip6
from ..errors import MalformedPacketError, PacketEncodeError
from ._util import need, pack

TYPES = {"A": 1, "NS": 2, "CNAME": 5, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28}
TYPE_NAMES = {number: name for name, number in TYPES.items()}
NOERROR, FORMERR, SERVFAIL, NXDOMAIN, REFUSED = 0, 1, 2, 3, 5


def _encode_name(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split(".") if name.rstrip(".") else ():
        try:
            raw = label.encode("ascii")
        except UnicodeEncodeError:
            raise PacketEncodeError(f"DNS: {name!r} is not ASCII") from None
        if not 1 <= len(raw) <= 63:
            raise PacketEncodeError(f"DNS: bad label in {name!r}")
        out += bytes([len(raw)]) + raw
    if len(out) > 254:
        raise PacketEncodeError("DNS: the name is longer than 255 bytes")
    return out + b"\0"


def _decode_name(data: bytes, pos: int) -> tuple[str, int]:
    labels: list[str] = []
    end, lowest = None, pos
    while True:
        need("DNS", data, pos + 1)
        size = data[pos]
        if size >= 0xC0:  # compression pointer: must point backwards, so it cannot loop
            need("DNS", data, pos + 2)
            target = (size & 0x3F) << 8 | data[pos + 1]
            end = pos + 2 if end is None else end
            if target >= lowest:
                raise MalformedPacketError("DNS: compression pointer loops")
            pos = lowest = target
        elif size > 63:
            raise MalformedPacketError("DNS: bad label length")
        elif size == 0:
            return ".".join(labels), pos + 1 if end is None else end
        else:
            need("DNS", data, pos + 1 + size)
            labels.append(data[pos + 1:pos + 1 + size].decode("ascii", "replace").lower())
            pos += 1 + size


@dataclass(frozen=True)
class DnsQuestion:
    name: str
    type: str = "A"


@dataclass(frozen=True)
class DnsRecord:
    """``value`` is text: an address for A, a name for CNAME/PTR/NS, "10 mail.x" for MX."""
    name: str
    type: str
    value: str
    ttl: int = 300

    def _rdata(self) -> bytes:
        if self.type == "A":
            return to_ip(self.value).packed
        if self.type == "AAAA":
            return to_ip6(self.value).packed
        if self.type == "TXT":
            raw = self.value.encode()
            return b"".join(bytes([len(raw[i:i + 255])]) + raw[i:i + 255]
                            for i in range(0, max(len(raw), 1), 255))
        if self.type == "MX":
            preference, _, host = self.value.partition(" ")
            if not preference.isdigit() or not host:
                raise PacketEncodeError("DNS: MX values look like '10 mail.example.com'")
            return pack("DNS", "!H", int(preference)) + _encode_name(host)
        return _encode_name(self.value)

    def encode(self) -> bytes:
        rdata = self._rdata()
        return (_encode_name(self.name)
                + pack("DNS", "!HHIH", _type(self.type), 1, self.ttl, len(rdata)) + rdata)


def _type(name: str) -> int:
    if name.startswith("TYPE") and name[4:].isdigit() and int(name[4:]) < 65536:
        return int(name[4:])  # one we do not know, but others may ask for it
    if name not in TYPES:
        raise PacketEncodeError(f"DNS: record type {name!r} is not supported")
    return TYPES[name]


@dataclass(frozen=True)
class DnsMessage:
    ident: int
    question: DnsQuestion
    answers: tuple[DnsRecord, ...] = ()
    response: bool = False
    rcode: int = NOERROR
    authoritative: bool = False
    truncated: bool = False  # there is more, which only fits over TCP

    def encode(self) -> bytes:
        flags = (self.response << 15 | self.authoritative << 10 | self.truncated << 9 | 1 << 8 | self.response << 7
                 | self.rcode)
        return (pack("DNS", "!HHHHHH", self.ident, flags, 1, len(self.answers), 0, 0)
                + _encode_name(self.question.name) + pack("DNS", "!HH", _type(self.question.type), 1)
                + b"".join(a.encode() for a in self.answers))

    @classmethod
    def decode(cls, data: bytes) -> "DnsMessage":
        need("DNS", data, 12)
        ident, flags, questions, answers, _, _ = struct.unpack("!HHHHHH", data[:12])
        if questions != 1:
            raise MalformedPacketError("DNS: expected exactly one question")
        name, pos = _decode_name(data, 12)
        need("DNS", data, pos + 4)
        qtype = struct.unpack("!H", data[pos:pos + 2])[0]
        pos += 4
        records = []
        for _ in range(answers):
            owner, pos = _decode_name(data, pos)
            need("DNS", data, pos + 10)
            kind, _, ttl, size = struct.unpack("!HHIH", data[pos:pos + 10])
            pos += 10
            need("DNS", data, pos + size)
            records.append(DnsRecord(owner, TYPE_NAMES.get(kind, f"TYPE{kind}"),
                                     cls._value(data, kind, pos, size), ttl))
            pos += size
        return cls(ident, DnsQuestion(name, TYPE_NAMES.get(qtype, f"TYPE{qtype}")), tuple(records),
                   bool(flags & 0x8000), flags & 15, bool(flags & 0x400), bool(flags & 0x200))

    @staticmethod
    def _value(data: bytes, kind: int, pos: int, size: int) -> str:
        if kind == 1:
            if size != 4:
                raise MalformedPacketError("DNS: an A record must hold 4 bytes")
            return ".".join(map(str, data[pos:pos + 4]))
        if kind == 28:
            if size != 16:
                raise MalformedPacketError("DNS: an AAAA record must hold 16 bytes")
            return str(IPv6Address(data[pos:pos + 16]))
        if kind in (2, 5, 12):
            return _decode_name(data, pos)[0]
        if kind == 15:
            need("DNS", data[pos:pos + size], 3)
            return f"{struct.unpack('!H', data[pos:pos + 2])[0]} {_decode_name(data, pos + 2)[0]}"
        if kind == 16:
            text, i = b"", pos
            while i < pos + size:
                text += data[i + 1:i + 1 + data[i]]
                i += 1 + data[i]
            return text.decode("utf-8", "replace")
        return data[pos:pos + size].hex()
