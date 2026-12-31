"""OSPF version 2 (RFC 2328): its five packets and the link-state advertisements they carry."""
from __future__ import annotations

import struct
from dataclasses import dataclass, replace
from ipaddress import IPv4Address, IPv4Network
from typing import ClassVar, Union

from ..addresses import UNSPECIFIED
from ..errors import ChecksumError, MalformedPacketError
from ._util import need, pack
from .internet import checksum

OSPF = 89
ALL_SPF, ALL_DR = IPv4Address("224.0.0.5"), IPv4Address("224.0.0.6")
ROUTER, NETWORK, SUMMARY, ASBR, EXTERNAL = 1, 2, 3, 4, 5
LSA_NAMES = {1: "router", 2: "network", 3: "summary", 4: "border router", 5: "external"}
P2P, TRANSIT, STUB = 1, 2, 3  # kinds of link in a router's advertisement
OPTION_E = 2  # this area carries external routes
FIRST_SEQ, MAX_AGE, INFINITY = -0x7FFFFFFF, 3600, 0xFFFFFF


def _fletcher(data: bytes, at: int) -> int:
    """The LSA checksum (RFC 905, annex B). ``at`` is where the checksum itself lives."""
    a = b = 0
    for byte in data[:at] + b"\0\0" + data[at + 2:]:
        a = (a + byte) % 255
        b = (b + a) % 255
    x = ((len(data) - at - 1) * a - b) % 255 or 255
    y = (510 - a - x) % 255 or 255
    return x << 8 | y


@dataclass(frozen=True)
class RouterLink:
    """``id`` and ``data`` depend on the kind: a neighbour, a designated router or a network."""

    kind: int
    id: IPv4Address
    data: IPv4Address
    cost: int


@dataclass(frozen=True)
class RouterBody:
    links: tuple[RouterLink, ...]
    border: bool = False  # joins several areas
    external: bool = False  # brings in routes from elsewhere

    def encode(self) -> bytes:
        return pack("OSPF", "!BBH", self.external << 1 | self.border, 0, len(self.links)) + b"".join(
            k.id.packed + k.data.packed + pack("OSPF", "!BBH", k.kind, 0, k.cost) for k in self.links)

    @classmethod
    def decode(cls, data: bytes) -> "RouterBody":
        need("OSPF", data, 4)
        flags, _, count = struct.unpack("!BBH", data[:4])
        links, at = [], 4
        for _ in range(count):
            need("OSPF", data, at + 12)
            kind, tos, cost = struct.unpack("!BBH", data[at + 8:at + 12])
            links.append(RouterLink(kind, IPv4Address(data[at:at + 4]), IPv4Address(data[at + 4:at + 8]), cost))
            at += 12 + 4 * tos
        return cls(tuple(links), bool(flags & 1), bool(flags & 2))


@dataclass(frozen=True)
class NetworkBody:
    prefix: int
    routers: tuple[IPv4Address, ...]

    def encode(self) -> bytes:
        return _mask(self.prefix) + b"".join(r.packed for r in self.routers)

    @classmethod
    def decode(cls, data: bytes) -> "NetworkBody":
        need("OSPF", data, 4)
        return cls(_prefix(data[:4]), _addresses(data[4:]))


@dataclass(frozen=True)
class SummaryBody:
    prefix: int
    cost: int

    def encode(self) -> bytes:
        return _mask(self.prefix) + pack("OSPF", "!I", self.cost)

    @classmethod
    def decode(cls, data: bytes) -> "SummaryBody":
        need("OSPF", data, 8)
        return cls(_prefix(data[:4]), int.from_bytes(data[4:8], "big") & INFINITY)


@dataclass(frozen=True)
class ExternalBody:
    prefix: int
    cost: int
    type2: bool = True
    forward: IPv4Address = UNSPECIFIED
    tag: int = 0

    def encode(self) -> bytes:
        return (_mask(self.prefix) + pack("OSPF", "!I", self.type2 << 31 | self.cost) + self.forward.packed
                + pack("OSPF", "!I", self.tag))

    @classmethod
    def decode(cls, data: bytes) -> "ExternalBody":
        need("OSPF", data, 16)
        metric, = struct.unpack("!I", data[4:8])
        return cls(_prefix(data[:4]), metric & INFINITY, bool(metric >> 31), IPv4Address(data[8:12]),
                   int.from_bytes(data[12:16], "big"))


Body = Union[RouterBody, NetworkBody, SummaryBody, ExternalBody]
_BODIES = {ROUTER: RouterBody, NETWORK: NetworkBody, SUMMARY: SummaryBody, ASBR: SummaryBody, EXTERNAL: ExternalBody}


def _mask(prefix: int) -> bytes:
    return IPv4Network((0, prefix)).netmask.packed


def _prefix(mask: bytes) -> int:
    bits = f"{int.from_bytes(mask, 'big'):032b}"
    if "01" in bits:
        raise MalformedPacketError("OSPF: impossible network mask")
    return bits.count("1")


def _addresses(data: bytes) -> tuple[IPv4Address, ...]:
    return tuple(IPv4Address(data[i:i + 4]) for i in range(0, len(data) - 3, 4))


Key = tuple[int, IPv4Address, IPv4Address]


@dataclass(frozen=True)
class LsaHeader:
    age: int
    kind: int
    id: IPv4Address
    router: IPv4Address
    seq: int
    checksum: int
    size: int
    options: int = OPTION_E

    SIZE: ClassVar[int] = 20

    @property
    def key(self) -> Key:
        return self.kind, self.id, self.router

    def encode(self) -> bytes:
        return pack("OSPF", "!HBB", self.age, self.options, self.kind) + self.id.packed + self.router.packed \
            + pack("OSPF", "!iHH", self.seq, self.checksum, self.size)

    @classmethod
    def decode(cls, data: bytes) -> "LsaHeader":
        need("OSPF", data, 20)
        age, options, kind = struct.unpack("!HBB", data[:4])
        seq, total, size = struct.unpack("!iHH", data[12:20])
        return cls(age, kind, IPv4Address(data[4:8]), IPv4Address(data[8:12]), seq, total, size, options)

    def newer_than(self, other: "LsaHeader") -> int:
        """1, 0 or -1: RFC 2328, 13.1."""
        for mine, theirs in ((self.seq, other.seq), (self.checksum, other.checksum),
                             (self.age >= MAX_AGE, other.age >= MAX_AGE)):
            if mine != theirs:
                return 1 if mine > theirs else -1
        if abs(self.age - other.age) > 900:
            return 1 if self.age < other.age else -1
        return 0


@dataclass(frozen=True)
class Lsa:
    kind: int
    id: IPv4Address
    router: IPv4Address
    body: Body
    seq: int = FIRST_SEQ
    age: int = 0
    options: int = OPTION_E

    @property
    def key(self) -> Key:
        return self.kind, self.id, self.router

    @property
    def header(self) -> LsaHeader:
        return LsaHeader.decode(self.encode())

    @property
    def network(self) -> IPv4Network:
        """What a network, summary or external advertisement is about."""
        return IPv4Network((self.id, self.body.prefix), strict=False)

    def encode(self) -> bytes:
        body = self.body.encode()
        head = LsaHeader(self.age, self.kind, self.id, self.router, self.seq, 0, 20 + len(body), self.options)
        data = head.encode() + body
        return replace(head, checksum=_fletcher(data[2:], 14)).encode() + body

    @classmethod
    def decode(cls, data: bytes) -> "Lsa":
        head = LsaHeader.decode(data)
        need("OSPF", data, max(head.size, 20))
        data = data[:head.size]
        if _fletcher(data[2:], 14) != head.checksum:
            raise ChecksumError("OSPF: a link-state advertisement was damaged")
        if head.kind not in _BODIES:
            raise MalformedPacketError(f"OSPF: advertisement type {head.kind} is not supported")
        return cls(head.kind, head.id, head.router, _BODIES[head.kind].decode(data[20:]), head.seq, head.age,
                   head.options)


# --- the packets -----------------------------------------------------------
@dataclass(frozen=True)
class Hello:
    prefix: int
    interval: int
    dead: int
    priority: int
    dr: IPv4Address = UNSPECIFIED
    bdr: IPv4Address = UNSPECIFIED
    neighbors: tuple[IPv4Address, ...] = ()
    options: int = OPTION_E

    TYPE: ClassVar[int] = 1

    def encode(self) -> bytes:
        return (_mask(self.prefix) + pack("OSPF", "!HBBI", self.interval, self.options, self.priority, self.dead)
                + self.dr.packed + self.bdr.packed + b"".join(n.packed for n in self.neighbors))

    @classmethod
    def decode(cls, data: bytes) -> "Hello":
        need("OSPF", data, 20)
        interval, options, priority, dead = struct.unpack("!HBBI", data[4:12])
        return cls(_prefix(data[:4]), interval, dead, priority, IPv4Address(data[12:16]), IPv4Address(data[16:20]),
                   _addresses(data[20:]), options)


@dataclass(frozen=True)
class Description:
    """A list of what is in the database. The two sides take turns; ``master`` sets the pace."""

    mtu: int
    seq: int
    init: bool = False
    more: bool = False
    master: bool = False
    headers: tuple[LsaHeader, ...] = ()
    options: int = OPTION_E

    TYPE: ClassVar[int] = 2

    def encode(self) -> bytes:
        return pack("OSPF", "!HBBI", self.mtu, self.options, self.init << 2 | self.more << 1 | self.master,
                    self.seq) + b"".join(h.encode() for h in self.headers)

    @classmethod
    def decode(cls, data: bytes) -> "Description":
        need("OSPF", data, 8)
        mtu, options, flags, seq = struct.unpack("!HBBI", data[:8])
        return cls(mtu, seq, bool(flags & 4), bool(flags & 2), bool(flags & 1), _headers(data[8:]), options)


@dataclass(frozen=True)
class Request:
    keys: tuple[Key, ...]

    TYPE: ClassVar[int] = 3

    def encode(self) -> bytes:
        return b"".join(pack("OSPF", "!I", kind) + ident.packed + router.packed for kind, ident, router in self.keys)

    @classmethod
    def decode(cls, data: bytes) -> "Request":
        return cls(tuple((int.from_bytes(data[i:i + 4], "big"), IPv4Address(data[i + 4:i + 8]),
                          IPv4Address(data[i + 8:i + 12])) for i in range(0, len(data) - 11, 12)))


@dataclass(frozen=True)
class Update:
    lsas: tuple[Lsa, ...]

    TYPE: ClassVar[int] = 4

    def encode(self) -> bytes:
        return pack("OSPF", "!I", len(self.lsas)) + b"".join(lsa.encode() for lsa in self.lsas)

    @classmethod
    def decode(cls, data: bytes) -> "Update":
        need("OSPF", data, 4)
        lsas, at = [], 4
        for _ in range(int.from_bytes(data[:4], "big")):
            lsa = Lsa.decode(data[at:])
            at += int.from_bytes(data[at + 18:at + 20], "big")
            lsas.append(lsa)
        return cls(tuple(lsas))


@dataclass(frozen=True)
class Ack:
    headers: tuple[LsaHeader, ...]

    TYPE: ClassVar[int] = 5

    def encode(self) -> bytes:
        return b"".join(h.encode() for h in self.headers)

    @classmethod
    def decode(cls, data: bytes) -> "Ack":
        return cls(_headers(data))


def _headers(data: bytes) -> tuple[LsaHeader, ...]:
    return tuple(LsaHeader.decode(data[i:i + 20]) for i in range(0, len(data) - 19, 20))


Message = Union[Hello, Description, Request, Update, Ack]
_TYPES = {m.TYPE: m for m in (Hello, Description, Request, Update, Ack)}


@dataclass(frozen=True)
class OspfPacket:
    router: IPv4Address
    area: IPv4Address
    message: Message

    def encode(self) -> bytes:
        body = self.message.encode()
        data = pack("OSPF", "!BBH", 2, self.message.TYPE, 24 + len(body)) + self.router.packed + self.area.packed \
            + bytes(12) + body
        return data[:12] + struct.pack("!H", checksum(data)) + data[14:]

    @classmethod
    def decode(cls, data: bytes) -> "OspfPacket":
        need("OSPF", data, 24)
        version, kind, size = struct.unpack("!BBH", data[:4])
        if version != 2 or kind not in _TYPES or size < 24:
            raise MalformedPacketError("OSPF: not a version 2 packet")
        need("OSPF", data, size)
        if checksum(data[:16] + data[24:size]):
            raise ChecksumError("OSPF: checksum mismatch")
        return cls(IPv4Address(data[4:8]), IPv4Address(data[8:12]), _TYPES[kind].decode(data[24:size]))
