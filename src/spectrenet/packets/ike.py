"""IKEv2 (RFC 7296), with which two VPN gateways agree on keys, and ESP (RFC 4303), which uses them."""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from ipaddress import IPv4Address

from ..errors import MalformedPacketError
from ._util import need, pack

IKE_PORT, NAT_PORT, ESP = 500, 4500, 50
INIT, AUTHENTICATE, CHILD, INFORM = 34, 35, 36, 37
EXCHANGES = {INIT: "ikev2_init", AUTHENTICATE: "ikev2_auth", CHILD: "child_sa", INFORM: "inf2"}
SA, KE, ID_I, ID_R, AUTH, NONCE, NOTIFY, DELETE, TS_I, TS_R, SK = 33, 34, 35, 36, 39, 40, 41, 42, 44, 45, 46
PAYLOADS = {SA: "sa", KE: "ke", ID_I: "idi", ID_R: "idr", AUTH: "auth", NONCE: "nonce", NOTIFY: "n", DELETE: "d",
            TS_I: "tsi", TS_R: "tsr", SK: "e"}
FROM_FIRST, ANSWER = 0x08, 0x20  # flags: sent by whoever began, and an answer

NO_PROPOSAL, WRONG_GROUP, FAILED, NO_TRAFFIC = 14, 17, 24, 38
FIRST_CONTACT, NAT_SOURCE, NAT_DESTINATION, TRANSPORT, REKEY = 16384, 16388, 16389, 16391, 16393
ENCRYPTION, RANDOM, INTEGRITY, GROUP, SEQUENCE = range(1, 6)  # kinds of transform
AES_CBC = 12


@dataclass(frozen=True)
class Offer:
    """One combination that would do. ``transforms`` are kind, number, and key length in bits or 0."""

    protocol: int  # 1 is IKE, 3 is ESP
    transforms: "tuple[tuple[int, int, int], ...]"
    spi: bytes = b""
    number: int = 1


@dataclass(frozen=True)
class IkeMessage:
    first: bytes  # the number of whoever began, then of the other end
    second: bytes
    exchange: int
    flags: int
    ident: int
    payloads: "tuple[tuple[int, bytes], ...]" = ()
    raw: bytes = field(default=b"", compare=False)

    def get(self, kind: int) -> bytes | None:
        return next((body for k, body in self.payloads if k == kind), None)

    def notices(self) -> "dict[int, bytes]":
        out = {}
        for kind, body in self.payloads:
            if kind == NOTIFY and len(body) >= 4:
                out[int.from_bytes(body[2:4], "big")] = body[4 + body[1]:]
        return out

    def encode(self) -> bytes:
        body = chain(self.payloads)
        return self.head(self.payloads[0][0] if self.payloads else 0, len(body)) + body

    def head(self, following: int, size: int) -> bytes:
        return self.first + self.second + pack("IKE", "!BBBBII", following, 0x20, self.exchange, self.flags, self.ident,
                                              28 + size)

    @classmethod
    def decode(cls, data: bytes) -> "IkeMessage":
        need("IKE", data, 28)
        following, version, exchange, flags, ident, length = struct.unpack_from("!BBBBII", data, 16)
        if version >> 4 != 2 or length != len(data):
            raise MalformedPacketError("IKE: another version, or an impossible length")
        return cls(data[:8], data[8:16], exchange, flags, ident, tuple(unchain(following, data[28:])), data)


def chain(payloads: "tuple[tuple[int, bytes], ...]") -> bytes:
    out = b""
    for n, (_, body) in enumerate(payloads):
        out += pack("IKE", "!BBH", payloads[n + 1][0] if n + 1 < len(payloads) else 0, 0, len(body) + 4) + body
    return out


def unchain(kind: int, data: bytes) -> "list[tuple[int, bytes]]":
    out, at = [], 0
    while kind:
        need("IKE payload", data, at + 4)
        following, _, length = struct.unpack_from("!BBH", data, at)
        if length < 4:
            raise MalformedPacketError("IKE: impossible payload length")
        need("IKE payload", data, at + length)
        out.append((kind, data[at + 4:at + length]))
        if kind == SK:  # what follows is inside
            out[-1] = kind, bytes([following]) + out[-1][1]
            break
        kind, at = following, at + length
    return out


def write_offers(offers: "tuple[Offer, ...]") -> bytes:
    out = b""
    for n, offer in enumerate(offers):
        body = b""
        for i, (kind, number, bits) in enumerate(offer.transforms):
            extra = struct.pack("!HH", 0x800E, bits) if bits else b""
            body += struct.pack("!BBHBBH", 3 * (i + 1 < len(offer.transforms)), 0, 8 + len(extra), kind, 0, number) + extra
        out += struct.pack("!BBHBBBB", 2 * (n + 1 < len(offers)), 0, 8 + len(offer.spi) + len(body), offer.number,
                           offer.protocol, len(offer.spi), len(offer.transforms)) + offer.spi + body
    return out


def read_offers(data: bytes) -> "tuple[Offer, ...]":
    out, at = [], 0
    while at < len(data):
        need("IKE proposal", data, at + 8)
        _, _, length, number, protocol, spi_size, count = struct.unpack_from("!BBHBBBB", data, at)
        if length < 8 + spi_size:
            raise MalformedPacketError("IKE: impossible proposal length")
        need("IKE proposal", data, at + length)
        spi, spot, transforms = data[at + 8:at + 8 + spi_size], at + 8 + spi_size, []
        for _ in range(count):
            need("IKE transform", data, spot + 8)
            _, _, size, kind, _, what = struct.unpack_from("!BBHBBH", data, spot)
            if size < 8:
                raise MalformedPacketError("IKE: impossible transform length")
            bits = int.from_bytes(data[spot + 10:spot + 12], "big") if size >= 12 else 0
            transforms.append((kind, what, bits))
            spot += size
        out.append(Offer(protocol, tuple(transforms), spi, number))
        at += length
    return tuple(out)


def notice(kind: int, data: bytes = b"", protocol: int = 0, spi: bytes = b"") -> tuple[int, bytes]:
    return NOTIFY, struct.pack("!BBH", protocol, len(spi), kind) + spi + data


def identity(ip: IPv4Address) -> bytes:
    return b"\x01\0\0\0" + ip.packed


def read_identity(data: bytes) -> str:
    need("IKE identity", data, 5)
    if data[0] == 1 and len(data) == 8:
        return str(IPv4Address(data[4:]))
    return data[4:].decode("latin-1")


def selector(low: IPv4Address, high: IPv4Address, protocol: int = 0) -> bytes:
    """Which traffic goes in: a range of addresses."""
    return b"\x01\0\0\0" + struct.pack("!BBHHH", 7, protocol, 16, 0, 65535) + low.packed + high.packed


ANYTHING = selector(IPv4Address(0), IPv4Address("255.255.255.255"))


@dataclass(frozen=True)
class EspPacket:
    spi: int
    seq: int
    body: bytes  # the start value, what is hidden, and the signature

    def encode(self) -> bytes:
        return struct.pack("!II", self.spi, self.seq) + self.body

    @classmethod
    def decode(cls, data: bytes) -> "EspPacket":
        need("ESP", data, 8)
        return cls(*struct.unpack_from("!II", data), data[8:])
