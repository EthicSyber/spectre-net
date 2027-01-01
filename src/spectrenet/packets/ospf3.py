"""OSPF version 3 (RFC 5340): version 2's ideas with room for IPv6.

Routers and the links between them are described apart from the networks they
hold, which travel in advertisements of their own.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, replace
from ipaddress import IPv4Address, IPv6Address, IPv6Network
from typing import Any, ClassVar

from ..addresses import UNSPECIFIED, UNSPECIFIED6
from ..errors import ChecksumError, MalformedPacketError
from ._util import need, pack
from .internet import checksum
from .ipv6 import pseudo_header
from .ospf import OPTION_E, OSPF, Ack, Key, LsaHeader, _addresses, _fletcher

ALL_SPF6, ALL_DR6 = IPv6Address("ff02::5"), IPv6Address("ff02::6")
LINK, ROUTER, NETWORK, SUMMARY, ASBR, EXTERNAL, PREFIXES = 0x0008, 0x2001, 0x2002, 0x2003, 0x2004, 0x4005, 0x2009
LSA_NAMES = {LINK: "link", ROUTER: "router", NETWORK: "network", SUMMARY: "inter-area prefix",
             ASBR: "inter-area router", EXTERNAL: "external", PREFIXES: "intra-area prefix"}
OPTIONS = 0x11  # IPv6 routing, by a router that passes traffic on
LOCAL = 2  # a prefix that is the router's own address


def prefix_bytes(network: IPv6Network, options: int, extra: int = 0) -> bytes:
    return pack("OSPF", "!BBH", network.prefixlen, options, extra) \
        + network.network_address.packed[:(network.prefixlen + 31) // 32 * 4]


def read_prefix(data: bytes, at: int) -> tuple[IPv6Network, int, int, int]:
    """A prefix, its options, the two bytes beside it, and where the next one starts."""
    need("OSPF", data, at + 4)
    length, options, extra = struct.unpack("!BBH", data[at:at + 4])
    size = (length + 31) // 32 * 4
    need("OSPF", data, at + 4 + size)
    if length > 128:
        raise MalformedPacketError("OSPF: impossible prefix length")
    raw = data[at + 4:at + 4 + size].ljust(16, b"\0")
    return IPv6Network((raw, length), strict=False), options, extra, at + 4 + size


@dataclass(frozen=True)
class RouterLink:
    """A way to another router. The numbers are those the two ends gave their interfaces."""

    kind: int
    cost: int
    number: int
    other: int
    id: IPv4Address


@dataclass(frozen=True)
class RouterBody:
    links: tuple[RouterLink, ...]
    border: bool = False
    external: bool = False
    options: int = OPTIONS | OPTION_E

    def encode(self) -> bytes:
        return pack("OSPF", "!I", (self.external << 1 | self.border) << 24 | self.options) + b"".join(
            pack("OSPF", "!BBHII", k.kind, 0, k.cost, k.number, k.other) + k.id.packed for k in self.links)

    @classmethod
    def decode(cls, data: bytes) -> "RouterBody":
        need("OSPF", data, 4)
        links = []
        for at in range(4, len(data) - 15, 16):
            kind, _, cost, number, other = struct.unpack("!BBHII", data[at:at + 12])
            links.append(RouterLink(kind, cost, number, other, IPv4Address(data[at + 12:at + 16])))
        return cls(tuple(links), bool(data[0] & 1), bool(data[0] & 2), int.from_bytes(data[1:4], "big"))


@dataclass(frozen=True)
class NetworkBody:
    routers: tuple[IPv4Address, ...]
    options: int = OPTIONS | OPTION_E

    def encode(self) -> bytes:
        return pack("OSPF", "!I", self.options) + b"".join(r.packed for r in self.routers)

    @classmethod
    def decode(cls, data: bytes) -> "NetworkBody":
        need("OSPF", data, 4)
        return cls(_addresses(data[4:]), int.from_bytes(data[1:4], "big"))


@dataclass(frozen=True)
class SummaryBody:
    network: IPv6Network
    cost: int

    def encode(self) -> bytes:
        return pack("OSPF", "!I", self.cost) + prefix_bytes(self.network, 0)

    @classmethod
    def decode(cls, data: bytes) -> "SummaryBody":
        need("OSPF", data, 8)
        return cls(read_prefix(data, 4)[0], int.from_bytes(data[1:4], "big"))


@dataclass(frozen=True)
class AsbrBody:
    router: IPv4Address
    cost: int
    options: int = OPTIONS | OPTION_E

    def encode(self) -> bytes:
        return pack("OSPF", "!II", self.options, self.cost) + self.router.packed

    @classmethod
    def decode(cls, data: bytes) -> "AsbrBody":
        need("OSPF", data, 12)
        return cls(IPv4Address(data[8:12]), int.from_bytes(data[5:8], "big"), int.from_bytes(data[1:4], "big"))


@dataclass(frozen=True)
class ExternalBody:
    network: IPv6Network
    cost: int
    type2: bool = True
    forward: IPv6Address = UNSPECIFIED6
    tag: int = 0

    def encode(self) -> bytes:
        flags = self.type2 << 2 | (self.forward != UNSPECIFIED6) << 1 | bool(self.tag)
        return pack("OSPF", "!I", flags << 24 | self.cost) + prefix_bytes(self.network, 0) \
            + (self.forward.packed if flags & 2 else b"") + (pack("OSPF", "!I", self.tag) if flags & 1 else b"")

    @classmethod
    def decode(cls, data: bytes) -> "ExternalBody":
        need("OSPF", data, 8)
        network, _, _, at = read_prefix(data, 4)
        forward, tag = UNSPECIFIED6, 0
        if data[0] & 2:
            need("OSPF", data, at + 16)
            forward, at = IPv6Address(data[at:at + 16]), at + 16
        if data[0] & 1:
            need("OSPF", data, at + 4)
            tag = int.from_bytes(data[at:at + 4], "big")
        return cls(network, int.from_bytes(data[1:4], "big"), bool(data[0] & 4), forward, tag)


@dataclass(frozen=True)
class LinkBody:
    """What one router tells the others on its link: its link-local address and the networks it has there."""

    priority: int
    ip: IPv6Address
    networks: tuple[IPv6Network, ...] = ()
    options: int = OPTIONS | OPTION_E

    def encode(self) -> bytes:
        return pack("OSPF", "!I", self.priority << 24 | self.options) + self.ip.packed \
            + pack("OSPF", "!I", len(self.networks)) + b"".join(prefix_bytes(n, 0) for n in self.networks)

    @classmethod
    def decode(cls, data: bytes) -> "LinkBody":
        need("OSPF", data, 24)
        found, at = [], 24
        for _ in range(int.from_bytes(data[20:24], "big")):
            network, _, _, at = read_prefix(data, at)
            found.append(network)
        return cls(data[0], IPv6Address(data[4:20]), tuple(found), int.from_bytes(data[1:4], "big"))


@dataclass(frozen=True)
class PrefixesBody:
    """The networks that hang on a router or a shared network, each with what it adds to the cost."""

    about: Key
    networks: tuple[tuple[IPv6Network, int], ...]

    def encode(self) -> bytes:
        kind, ident, router = self.about
        return pack("OSPF", "!HH", len(self.networks), kind) + ident.packed + router.packed + b"".join(
            prefix_bytes(n, LOCAL if n.prefixlen == 128 else 0, cost) for n, cost in self.networks)

    @classmethod
    def decode(cls, data: bytes) -> "PrefixesBody":
        need("OSPF", data, 12)
        count, kind = struct.unpack("!HH", data[:4])
        found, at = [], 12
        for _ in range(count):
            network, _, cost, at = read_prefix(data, at)
            found.append((network, cost))
        return cls((kind, IPv4Address(data[4:8]), IPv4Address(data[8:12])), tuple(found))


@dataclass(frozen=True)
class OtherBody:
    """An advertisement this router has no use for, but passes on."""

    data: bytes

    def encode(self) -> bytes:
        return self.data

    @classmethod
    def decode(cls, data: bytes) -> "OtherBody":
        return cls(data)


_BODIES: dict[int, Any] = {LINK: LinkBody, ROUTER: RouterBody, NETWORK: NetworkBody, SUMMARY: SummaryBody,
                           ASBR: AsbrBody, EXTERNAL: ExternalBody, PREFIXES: PrefixesBody}


@dataclass(frozen=True)
class LsaHeader3(LsaHeader):
    """As in version 2, but the kind takes two bytes and the options moved into the body."""

    def encode(self) -> bytes:
        return pack("OSPF", "!HH", self.age, self.kind) + self.id.packed + self.router.packed \
            + pack("OSPF", "!iHH", self.seq, self.checksum, self.size)

    @classmethod
    def decode(cls, data: bytes) -> "LsaHeader3":
        need("OSPF", data, 20)
        age, kind = struct.unpack("!HH", data[:4])
        seq, total, size = struct.unpack("!iHH", data[12:20])
        return cls(age, kind, IPv4Address(data[4:8]), IPv4Address(data[8:12]), seq, total, size)


@dataclass(frozen=True)
class Lsa3:
    kind: int
    id: IPv4Address
    router: IPv4Address
    body: Any
    seq: int
    age: int = 0

    @property
    def key(self) -> Key:
        return self.kind, self.id, self.router

    @property
    def header(self) -> LsaHeader3:
        return LsaHeader3.decode(self.encode())

    @property
    def network(self) -> IPv6Network:
        """What an inter-area or external advertisement is about."""
        return self.body.network

    def encode(self) -> bytes:
        body = self.body.encode()
        head = LsaHeader3(self.age, self.kind, self.id, self.router, self.seq, 0, 20 + len(body))
        data = head.encode() + body
        return replace(head, checksum=_fletcher(data[2:], 14)).encode() + body

    @classmethod
    def decode(cls, data: bytes) -> "Lsa3":
        head = LsaHeader3.decode(data)
        need("OSPF", data, max(head.size, 20))
        data = data[:head.size]
        if _fletcher(data[2:], 14) != head.checksum:
            raise ChecksumError("OSPF: a link-state advertisement was damaged")
        return cls(head.kind, head.id, head.router, _BODIES.get(head.kind, OtherBody).decode(data[20:]), head.seq,
                   head.age)


# --- the packets -----------------------------------------------------------
@dataclass(frozen=True)
class Hello3:
    """Routers are named by their IDs here, and nothing says which networks are on the link."""

    number: int  # the sender's own number for its interface
    interval: int
    dead: int
    priority: int
    dr: IPv4Address = UNSPECIFIED
    bdr: IPv4Address = UNSPECIFIED
    neighbors: tuple[IPv4Address, ...] = ()
    options: int = OPTIONS | OPTION_E

    TYPE: ClassVar[int] = 1

    def encode(self) -> bytes:
        return pack("OSPF", "!IIHH", self.number, self.priority << 24 | self.options, self.interval, self.dead) \
            + self.dr.packed + self.bdr.packed + b"".join(n.packed for n in self.neighbors)

    @classmethod
    def decode(cls, data: bytes) -> "Hello3":
        need("OSPF", data, 20)
        number, both, interval, dead = struct.unpack("!IIHH", data[:12])
        return cls(number, interval, dead, both >> 24, IPv4Address(data[12:16]), IPv4Address(data[16:20]),
                   _addresses(data[20:]), both & 0xFFFFFF)


@dataclass(frozen=True)
class Description3:
    """A list of what is in the database."""

    mtu: int
    seq: int
    init: bool = False
    more: bool = False
    master: bool = False
    headers: tuple[LsaHeader3, ...] = ()
    options: int = OPTIONS | OPTION_E

    TYPE: ClassVar[int] = 2

    def encode(self) -> bytes:
        return pack("OSPF", "!IHHI", self.options, self.mtu, self.init << 2 | self.more << 1 | self.master,
                    self.seq) + b"".join(h.encode() for h in self.headers)

    @classmethod
    def decode(cls, data: bytes) -> "Description3":
        need("OSPF", data, 12)
        options, mtu, flags, seq = struct.unpack("!IHHI", data[:12])
        return cls(mtu, seq, bool(flags & 4), bool(flags & 2), bool(flags & 1), _headers(data[12:]),
                   options & 0xFFFFFF)


@dataclass(frozen=True)
class Request3:
    keys: tuple[Key, ...]

    TYPE: ClassVar[int] = 3

    def encode(self) -> bytes:
        return b"".join(pack("OSPF", "!HH", 0, kind) + ident.packed + router.packed
                        for kind, ident, router in self.keys)

    @classmethod
    def decode(cls, data: bytes) -> "Request3":
        return cls(tuple((int.from_bytes(data[i + 2:i + 4], "big"), IPv4Address(data[i + 4:i + 8]),
                          IPv4Address(data[i + 8:i + 12])) for i in range(0, len(data) - 11, 12)))


@dataclass(frozen=True)
class Update3:
    lsas: tuple[Lsa3, ...]

    TYPE: ClassVar[int] = 4

    def encode(self) -> bytes:
        return pack("OSPF", "!I", len(self.lsas)) + b"".join(lsa.encode() for lsa in self.lsas)

    @classmethod
    def decode(cls, data: bytes) -> "Update3":
        need("OSPF", data, 4)
        lsas, at = [], 4
        for _ in range(int.from_bytes(data[:4], "big")):
            lsas.append(Lsa3.decode(data[at:]))
            at += int.from_bytes(data[at + 18:at + 20], "big")
        return cls(tuple(lsas))


@dataclass(frozen=True)
class Ack3(Ack):
    @classmethod
    def decode(cls, data: bytes) -> "Ack3":
        return cls(_headers(data))


def _headers(data: bytes) -> tuple[LsaHeader3, ...]:
    return tuple(LsaHeader3.decode(data[i:i + 20]) for i in range(0, len(data) - 19, 20))


_TYPES: dict[int, Any] = {m.TYPE: m for m in (Hello3, Description3, Request3, Update3, Ack3)}


@dataclass(frozen=True)
class OspfPacket3:
    router: IPv4Address
    area: IPv4Address
    message: Any
    instance: int = 0

    def encode(self, src: IPv6Address, dst: IPv6Address) -> bytes:
        body = self.message.encode()
        data = pack("OSPF", "!BBH", 3, self.message.TYPE, 16 + len(body)) + self.router.packed + self.area.packed \
            + pack("OSPF", "!HBB", 0, self.instance, 0) + body
        return data[:12] + struct.pack("!H", checksum(pseudo_header(src, dst, len(data), OSPF) + data)) + data[14:]

    @classmethod
    def decode(cls, data: bytes, src: IPv6Address, dst: IPv6Address) -> "OspfPacket3":
        need("OSPF", data, 16)
        version, kind, size = struct.unpack("!BBH", data[:4])
        if version != 3 or kind not in _TYPES or size < 16:
            raise MalformedPacketError("OSPF: not a version 3 packet")
        need("OSPF", data, size)
        if checksum(pseudo_header(src, dst, size, OSPF) + data[:size]):
            raise ChecksumError("OSPF: checksum mismatch")
        return cls(IPv4Address(data[4:8]), IPv4Address(data[8:12]), _TYPES[kind].decode(data[16:size]), data[14])
