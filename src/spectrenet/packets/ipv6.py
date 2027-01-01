"""IPv6 (RFC 8200), ICMPv6 (RFC 4443) and neighbour discovery (RFC 4861, with DNS from RFC 8106)."""
from __future__ import annotations

import struct
from dataclasses import dataclass, replace
from functools import lru_cache
from ipaddress import IPv6Address, IPv6Network

from ..addresses import Mac
from ..errors import ChecksumError, MalformedPacketError, PacketEncodeError
from ._util import need, pack
from .internet import checksum

ETH_IPV6, ICMP6 = 0x86DD, 58
HOP_BY_HOP, ROUTING, FRAGMENT, DESTINATION = 0, 43, 44, 60


@dataclass(frozen=True)
class IPv6:
    """The same field names as ``IPv4``, so the layers above need not care which they carry."""

    src: IPv6Address
    dst: IPv6Address
    proto: int
    payload: bytes
    ttl: int = 64  # the hop limit
    ident: int = 0  # of a fragment
    more_fragments: bool = False
    offset: int = 0  # in bytes
    dscp: int = 0

    HEADER = 40
    came_as = None

    @property
    def is_fragment(self) -> bool:
        return self.more_fragments or self.offset > 0

    @property
    def size(self) -> int:
        return self.HEADER + 8 * self.is_fragment + len(self.payload)

    def encode(self) -> bytes:
        body, proto = self.payload, self.proto
        if self.is_fragment:
            if self.offset % 8:
                raise PacketEncodeError("IPv6: fragment offsets must be multiples of 8")
            body = pack("IPv6", "!BBHI", proto, 0, self.offset | self.more_fragments, self.ident) + body
            proto = FRAGMENT
        return (pack("IPv6", "!IHBB", 6 << 28 | self.dscp << 22, len(body), proto, self.ttl)
                + self.src.packed + self.dst.packed + body)

    @classmethod
    @lru_cache(256)
    def decode(cls, data: bytes, *, quoted: bool = False) -> "IPv6":
        """``quoted`` allows the shortened packets found inside ICMP errors."""
        need("IPv6", data, 40)
        first, length, proto, ttl = struct.unpack("!IHBB", data[:8])
        if first >> 28 != 6:
            raise MalformedPacketError("IPv6: bad version")
        need("IPv6", data, 40 if quoted else 40 + length)
        body, ident, more, offset = data[40:40 + length], 0, False, 0
        while proto in (HOP_BY_HOP, ROUTING, DESTINATION, FRAGMENT):
            need("IPv6", body, 8)
            if proto == FRAGMENT:
                proto, _, where, ident = struct.unpack("!BBHI", body[:8])
                more, offset, body = bool(where & 1), where & 0xFFF8, body[8:]
                if offset:
                    break  # what follows is the middle of something
            else:
                size = 8 + 8 * body[1]
                need("IPv6", body, size)
                proto, body = body[0], body[size:]
        return cls(IPv6Address(data[8:24]), IPv6Address(data[24:40]), proto, body, ttl, ident, more, offset,
                   first >> 22 & 63)

    def fragments(self, mtu: int) -> list["IPv6"]:
        """Split to fit ``mtu``. Only the sender may do this; routers never do."""
        if self.size <= mtu:
            return [self]
        step = (mtu - self.HEADER - 8) // 8 * 8
        if step < 8:
            raise PacketEncodeError(f"IPv6: an MTU of {mtu} is too small to fragment into")
        return [replace(self, payload=self.payload[start:start + step], offset=start,
                        more_fragments=start + step < len(self.payload))
                for start in range(0, len(self.payload), step)]


def pseudo_header(src: IPv6Address, dst: IPv6Address, size: int, proto: int = ICMP6) -> bytes:
    return src.packed + dst.packed + struct.pack("!II", size, proto)


@dataclass(frozen=True)
class Icmp6:
    """``ident`` and ``seq`` are the four bytes after the checksum, which mean something else in each type."""

    type: int
    code: int = 0
    ident: int = 0
    seq: int = 0
    payload: bytes = b""

    UNREACHABLE, TOO_BIG, TIME_EXCEEDED, ECHO_REQUEST, ECHO_REPLY = 1, 2, 3, 128, 129
    ROUTER_SOLICIT, ROUTER_ADVERT, NEIGHBOR_SOLICIT, NEIGHBOR_ADVERT = 133, 134, 135, 136
    NET, PROHIBITED, HOST, PORT = 0, 1, 3, 4  # UNREACHABLE codes

    @property
    def is_error(self) -> bool:
        return self.type < 128

    @property
    def mtu(self) -> int:
        return self.ident << 16 | self.seq

    @property
    def text(self) -> str:
        if self.type == self.UNREACHABLE:
            return {0: "Destination unreachable: No route", 1: "Destination unreachable: Administratively prohibited",
                    3: "Destination unreachable: Address unreachable", 4: "Destination unreachable: Port unreachable",
                    }.get(self.code, f"Destination unreachable: Unknown code {self.code}")
        return {2: "Packet too big", 3: "Time exceeded: Hop limit", 128: "Echo request", 129: "Echo reply",
                133: "Router solicitation", 134: "Router advertisement", 135: "Neighbor solicitation",
                136: "Neighbor advertisement"}.get(self.type, f"ICMPv6 type {self.type}")

    def encode(self, src: IPv6Address, dst: IPv6Address) -> bytes:
        data = pack("ICMPv6", "!BBHHH", self.type, self.code, 0, self.ident, self.seq) + self.payload
        return data[:2] + struct.pack("!H", checksum(pseudo_header(src, dst, len(data)) + data)) + data[4:]

    @classmethod
    def decode(cls, data: bytes, src: IPv6Address, dst: IPv6Address) -> "Icmp6":
        need("ICMPv6", data, 8)
        if checksum(pseudo_header(src, dst, len(data)) + data):
            raise ChecksumError("ICMPv6: checksum mismatch")
        kind, code, _, ident, seq = struct.unpack("!BBHHH", data[:8])
        return cls(kind, code, ident, seq, data[8:])


# --- neighbour discovery ---------------------------------------------------
_SOURCE, _TARGET, _PREFIX, _MTU, _DNS, _SEARCH = 1, 2, 3, 5, 25, 31


def _option(kind: int, body: bytes) -> bytes:
    size = (len(body) + 2 + 7) // 8
    return pack("ND", "!BB", kind, size) + body.ljust(size * 8 - 2, b"\0")


def _options(data: bytes) -> list[tuple[int, bytes]]:
    out, i = [], 0
    while i < len(data):
        need("ND", data, i + 2)
        size = data[i + 1] * 8
        if not size:
            raise MalformedPacketError("ND: an option without a length")
        need("ND", data, i + size)
        out.append((data[i], data[i + 2:i + size]))
        i += size
    return out


@dataclass(frozen=True)
class NeighborMessage:
    """"Who has this address?" (a solicitation) and "I do" (an advertisement)."""

    target: IPv6Address
    mac: Mac | None = None
    advert: bool = False
    router: bool = False
    solicited: bool = False
    override: bool = False

    def icmp(self) -> Icmp6:
        flags = self.router << 15 | self.solicited << 14 | self.override << 13
        option = _option(_TARGET if self.advert else _SOURCE, self.mac.packed) if self.mac else b""
        return Icmp6(Icmp6.NEIGHBOR_ADVERT if self.advert else Icmp6.NEIGHBOR_SOLICIT, 0, flags, 0,
                     self.target.packed + option)

    @classmethod
    def read(cls, icmp: Icmp6) -> "NeighborMessage":
        need("ND", icmp.payload, 16)
        advert = icmp.type == Icmp6.NEIGHBOR_ADVERT
        mac = next((Mac(body[:6]) for kind, body in _options(icmp.payload[16:])
                    if kind == (_TARGET if advert else _SOURCE)), None)
        return cls(IPv6Address(icmp.payload[:16]), mac, advert, bool(icmp.ident >> 15),
                   bool(icmp.ident >> 14 & 1), bool(icmp.ident >> 13 & 1))


def router_solicitation(mac: Mac | None) -> Icmp6:
    return Icmp6(Icmp6.ROUTER_SOLICIT, 0, 0, 0, _option(_SOURCE, mac.packed) if mac else b"")


@dataclass(frozen=True)
class Prefix:
    network: IPv6Network
    valid: int = 2592000
    preferred: int = 604800
    on_link: bool = True
    autonomous: bool = True


@dataclass(frozen=True)
class RouterAdvert:
    """What a router tells the devices around it: that it is there, and which addresses to use."""

    mac: Mac | None
    prefixes: tuple[Prefix, ...] = ()
    lifetime: int = 1800  # 0: do not use me as a default router
    hop_limit: int = 64
    managed: bool = False
    other: bool = False
    mtu: int | None = None
    dns: tuple[IPv6Address, ...] = ()
    dns_lifetime: int = 600

    def icmp(self) -> Icmp6:
        body = bytes(8) + (_option(_SOURCE, self.mac.packed) if self.mac else b"")
        if self.mtu:
            body += _option(_MTU, pack("ND", "!HI", 0, self.mtu))
        for p in self.prefixes:
            body += _option(_PREFIX, pack("ND", "!BBIII", p.network.prefixlen, p.on_link << 7 | p.autonomous << 6,
                                          p.valid, p.preferred, 0) + p.network.network_address.packed)
        if self.dns:
            body += _option(_DNS, pack("ND", "!HI", 0, self.dns_lifetime) + b"".join(a.packed for a in self.dns))
        return Icmp6(Icmp6.ROUTER_ADVERT, 0, self.hop_limit << 8 | self.managed << 7 | self.other << 6,
                     self.lifetime, body)

    @classmethod
    def read(cls, icmp: Icmp6) -> "RouterAdvert":
        need("ND", icmp.payload, 8)
        mac, mtu, prefixes, dns, dns_lifetime = None, None, [], (), 0
        for kind, body in _options(icmp.payload[8:]):
            if kind == _SOURCE:
                mac = Mac(body[:6])
            elif kind == _MTU:
                mtu = int.from_bytes(body[2:6], "big")
            elif kind == _PREFIX:
                need("ND", body, 30)
                size, flags, valid, preferred, _ = struct.unpack("!BBIII", body[:14])
                if size > 128:
                    raise MalformedPacketError("ND: impossible prefix length")
                prefixes.append(Prefix(IPv6Network((body[14:30], size), strict=False), valid, preferred,
                                       bool(flags & 128), bool(flags & 64)))
            elif kind == _DNS:
                dns_lifetime = int.from_bytes(body[2:6], "big")
                dns = tuple(IPv6Address(body[i:i + 16]) for i in range(6, len(body) - 15, 16))
        return cls(mac, tuple(prefixes), icmp.seq, icmp.ident >> 8, bool(icmp.ident & 128), bool(icmp.ident & 64),
                   mtu, dns, dns_lifetime)
