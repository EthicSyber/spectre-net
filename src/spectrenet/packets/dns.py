"""DNS messages (RFC 1035): A, AAAA, CNAME, PTR, NS, MX, TXT, SOA, SRV and CAA records, whole zones, and EDNS (RFC 6891)."""
from __future__ import annotations

import re
import struct
from dataclasses import dataclass
from ipaddress import IPv6Address

from ..addresses import to_ip, to_ip6
from ..errors import MalformedPacketError, PacketEncodeError
from ._util import need, pack

TYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28, "SRV": 33, "CAA": 257}
QUESTIONS = {**TYPES, "HINFO": 13, "NAPTR": 35, "DNAME": 39, "DS": 43, "SSHFP": 44, "RRSIG": 46, "NSEC": 47, "DNSKEY": 48, "TLSA": 52, "SVCB": 64, "HTTPS": 65,
             "AXFR": 252, "ANY": 255}  # what can be asked for, which is more than what there are records of
TYPE_NAMES = {number: name for name, number in QUESTIONS.items()}
OPT, COOKIE = 41, 10
NOERROR, FORMERR, SERVFAIL, NXDOMAIN, NOTIMP, REFUSED, NOTAUTH = 0, 1, 2, 3, 4, 5, 9
QUERY, NOTIFY = 0, 4  # what a message is for


def _encode_name(name: str, places: "dict[str, int] | None" = None, at: int = 0) -> bytes:
    """``places`` knows where names stand in the message already: the rest of a name can point there."""
    if places is None:
        return _whole_name(name)
    out, labels = b"", name.rstrip(".").lower().split(".") if name.rstrip(".") else []
    _whole_name(name)
    for n in range(len(labels)):
        rest = ".".join(labels[n:])
        if rest in places:
            return out + (0xC000 | places[rest]).to_bytes(2, "big")
        if at + len(out) < 0x4000:
            places[rest] = at + len(out)
        out += bytes([len(labels[n])]) + labels[n].encode("ascii")
    return out + b"\0"


def _whole_name(name: str) -> bytes:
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


def quoted(value: str) -> str:
    """The value of a TXT record as it stands in a zone file: pieces of at most 255 bytes, in quotes."""
    return " ".join('"' + piece.decode("utf-8", "replace").replace("\\", "\\\\").replace('"', '\\"') + '"' for piece in pieces(value))


def pieces(value: str) -> "list[bytes]":
    """A TXT value is one text, or several that are written in quotes: ``"one" "two"``."""
    if re.fullmatch(r'\s*"(?:[^"\\]|\\.)*"(?:\s+"(?:[^"\\]|\\.)*")*\s*', value, re.S):
        return [re.sub(r"\\(.)", r"\1", text, flags=re.S).encode() for text in re.findall(r'"((?:[^"\\]|\\.)*)"', value, re.S)]
    raw = value.encode()
    return [raw[i:i + 255] for i in range(0, max(len(raw), 1), 255)]


@dataclass(frozen=True)
class DnsRecord:
    """``value`` is text: an address for A, a name for CNAME/PTR/NS, "10 mail.x" for MX, "1 5 443 web.x" for SRV,
    '0 issue "ca.x"' for CAA, and "ns1.x admin.x 7 3600 900 604800 300" for SOA."""
    name: str
    type: str
    value: str
    ttl: int = 300

    @property
    def text(self) -> str:
        """The value the way zone files and DNS programs write it: whole names end in a dot, text stands in quotes."""
        if self.type == "TXT":
            return quoted(self.value)
        if self.type in ("NS", "CNAME", "PTR"):
            return dotted(self.value)
        words = self.value.split()
        if self.type in ("MX", "SRV") and words:
            return " ".join([*words[:-1], dotted(words[-1])])
        if self.type == "SOA" and len(words) > 1:
            return " ".join([dotted(words[0]), dotted(words[1]), *words[2:]])
        return self.value

    def _rdata(self, places: "dict[str, int] | None" = None, at: int = 0) -> bytes:
        if self.type == "A":
            return to_ip(self.value).packed
        if self.type == "AAAA":
            return to_ip6(self.value).packed
        if self.type == "TXT":
            found = pieces(self.value)
            if any(len(raw) > 255 for raw in found):
                raise PacketEncodeError("DNS: one piece of text can hold 255 bytes")
            return b"".join(bytes([len(raw)]) + raw for raw in found)
        if self.type == "MX":
            preference, _, host = self.value.partition(" ")
            if not preference.isdigit() or not host:
                raise PacketEncodeError("DNS: MX values look like '10 mail.example.com'")
            return pack("DNS", "!H", int(preference)) + _encode_name(host, places, at + 2)
        if self.type == "SRV":
            words = self.value.split()
            if len(words) != 4 or not all(w.isdigit() for w in words[:3]):
                raise PacketEncodeError("DNS: SRV values look like '1 5 443 web.example.com'")
            if places is not None:  # written out in full, but others may point at it
                _encode_name(words[3], places, at + 6)
            return pack("DNS", "!HHH", *map(int, words[:3])) + _encode_name(words[3].lower())
        if self.type == "CAA":
            found_ = re.fullmatch(r'(\d+)\s+(\w+)\s+"?([^"]*)"?', self.value)
            if not found_ or int(found_[1]) > 255:
                raise PacketEncodeError("DNS: CAA values look like '0 issue \"ca.example.com\"'")
            return bytes([int(found_[1]), len(found_[2])]) + found_[2].encode() + found_[3].encode()
        if self.type == "SOA":
            words = self.value.split()
            if len(words) != 7 or not all(w.isdigit() for w in words[2:]):
                raise PacketEncodeError("DNS: SOA values look like 'ns1.x admin.x SERIAL REFRESH RETRY EXPIRE MINIMUM'")
            first = _encode_name(words[0], places, at)
            return first + _encode_name(words[1], places, at + len(first)) + pack("DNS", "!IIIII", *map(int, words[2:]))
        if self.type not in TYPES and re.fullmatch(r"(?:[0-9a-f]{2})*", self.value):
            return bytes.fromhex(self.value)
        return _encode_name(self.value, places, at)

    def encode(self, places: "dict[str, int] | None" = None, at: int = 0) -> bytes:
        name = _encode_name(self.name, places, at)
        rdata = self._rdata(places, at + len(name) + 10)
        return name + pack("DNS", "!HHIH", _type(self.type), 1, self.ttl, len(rdata)) + rdata


def dotted(name: str) -> str:
    return name if name.endswith(".") else name + "."


def _type(name: str) -> int:
    if name.startswith("TYPE") and name[4:].isdigit() and int(name[4:]) < 65536:
        return int(name[4:])  # one we do not know, but others may ask for it
    if name not in QUESTIONS:
        raise PacketEncodeError(f"DNS: record type {name!r} is not supported")
    return QUESTIONS[name]


@dataclass(frozen=True)
class DnsMessage:
    """One question, or an answer to it. ``edns`` is how many bytes the sender takes over UDP, and 0 without EDNS."""

    ident: int
    question: DnsQuestion
    answers: tuple[DnsRecord, ...] = ()
    response: bool = False
    rcode: int = NOERROR
    authoritative: bool = False
    truncated: bool = False  # there is more, which only fits over TCP
    authority: tuple[DnsRecord, ...] = ()
    additional: tuple[DnsRecord, ...] = ()
    recurse: bool = True  # the one who asks wants the whole answer
    available: bool = True  # the server goes and finds out, in an answer
    opcode: int = QUERY
    edns: int = 0
    cookie: bytes = b""

    def encode(self) -> bytes:
        flags = (self.response << 15 | self.opcode << 11 | self.authoritative << 10 | self.truncated << 9 | self.recurse << 8
                 | (self.response and self.available) << 7 | self.rcode)
        places: dict[str, int] = {}
        out = bytearray(pack("DNS", "!HHHHHH", self.ident, flags, 1, len(self.answers), len(self.authority),
                             len(self.additional) + bool(self.edns)))
        out += _encode_name(self.question.name, places, 12) + pack("DNS", "!HH", _type(self.question.type), 1)
        for record in (*self.answers, *self.authority, *self.additional):
            out += record.encode(places, len(out))
        if self.edns:
            option = pack("DNS", "!HH", COOKIE, len(self.cookie)) + self.cookie if self.cookie else b""
            out += b"\0" + pack("DNS", "!HHIH", OPT, self.edns, 0, len(option)) + option
        return bytes(out)

    @classmethod
    def decode(cls, data: bytes) -> "DnsMessage":
        need("DNS", data, 12)
        ident, flags, questions, *counts = struct.unpack("!HHHHHH", data[:12])
        if questions != 1:
            raise MalformedPacketError("DNS: expected exactly one question")
        name, pos = _decode_name(data, 12)
        need("DNS", data, pos + 4)
        qtype = struct.unpack("!H", data[pos:pos + 2])[0]
        pos += 4
        sections: list[list[DnsRecord]] = []
        edns, cookie = 0, b""
        for count in counts:
            records: list[DnsRecord] = []
            sections.append(records)
            for _ in range(count):
                owner, pos = _decode_name(data, pos)
                need("DNS", data, pos + 10)
                kind, sort, ttl, size = struct.unpack("!HHIH", data[pos:pos + 10])
                pos += 10
                need("DNS", data, pos + size)
                if kind == OPT:
                    edns, options = max(sort, 512), data[pos:pos + size]
                    while len(options) >= 4:
                        code, much = struct.unpack("!HH", options[:4])
                        if code == COOKIE:
                            cookie = options[4:4 + much]
                        options = options[4 + much:]
                else:
                    records.append(DnsRecord(owner, TYPE_NAMES.get(kind, f"TYPE{kind}"), cls._value(data, kind, pos, size), ttl))
                pos += size
        response = bool(flags & 0x8000)
        return cls(ident, DnsQuestion(name, TYPE_NAMES.get(qtype, f"TYPE{qtype}")), tuple(sections[0]),
                   response, flags & 15, bool(flags & 0x400), bool(flags & 0x200), tuple(sections[1]), tuple(sections[2]),
                   bool(flags & 0x100), bool(flags & 0x80) or not response, flags >> 11 & 15, edns, cookie)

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
            found, i = [], pos
            while i < pos + size:
                found.append(data[i + 1:i + 1 + data[i]])
                i += 1 + data[i]
            if all(len(piece) == 255 for piece in found[:-1]) and (len(found) < 2 or found[-1]):
                return b"".join(found).decode("utf-8", "replace")
            return " ".join('"' + piece.decode("utf-8", "replace").replace("\\", "\\\\").replace('"', '\\"') + '"' for piece in found)
        if kind == 6:
            first, at = _decode_name(data, pos)
            second, at = _decode_name(data, at)
            need("DNS", data, at + 20)
            return " ".join(map(str, (first or ".", second or ".", *struct.unpack("!IIIII", data[at:at + 20]))))
        if kind == 33:
            need("DNS", data[pos:pos + size], 7)
            return " ".join(map(str, (*struct.unpack("!HHH", data[pos:pos + 6]), _decode_name(data, pos + 6)[0] or ".")))
        if kind == 257:
            need("DNS", data[pos:pos + size], 2)
            tag = data[pos + 2:pos + 2 + data[pos + 1]].decode("ascii", "replace")
            return f'{data[pos]} {tag} "{data[pos + 2 + data[pos + 1]:pos + size].decode("utf-8", "replace")}"'
        return data[pos:pos + size].hex()
