"""BGP version 4 messages (RFC 4271), which travel over TCP. AS numbers have four bytes (RFC 6793)."""
from __future__ import annotations

import struct
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network
from typing import Iterable, Union

from ..errors import MalformedPacketError, TruncatedPacketError

BGP_PORT = 179
AS_TRANS = 23456  # stands in for an AS number that does not fit in two bytes
IGP, EGP, INCOMPLETE = range(3)
MARKER = b"\xff" * 16
MAX_MESSAGE = 4096

ERRORS = {
    (1, 2): "bad message length", (1, 3): "bad message type",
    (2, 2): "peer in wrong AS", (2, 3): "BGP identifier wrong", (2, 6): "unacceptable hold time",
    (3, 1): "malformed attribute list", (3, 3): "missing well-known attribute", (4, 0): "hold time expired",
    (5, 0): "FSM error",
    (6, 2): "Administrative Shutdown", (6, 3): "peer de-configured", (6, 4): "Administrative Reset",
    (6, 7): "Connection Collision Resolution",
}


@dataclass(frozen=True)
class Open:
    asn: int
    hold: int
    id: IPv4Address


@dataclass(frozen=True)
class Attributes:
    """What a router knows about the way to a network."""

    origin: int = IGP
    path: tuple[int, ...] = ()
    next_hop: IPv4Address = IPv4Address(0)
    med: int | None = None
    local_pref: int | None = None
    originator: IPv4Address | None = None
    clusters: tuple[IPv4Address, ...] = ()
    atomic: bool = False


@dataclass(frozen=True)
class Update:
    withdrawn: tuple[IPv4Network, ...] = ()
    attributes: Attributes | None = None
    networks: tuple[IPv4Network, ...] = ()


@dataclass(frozen=True)
class Keepalive:
    pass


@dataclass(frozen=True)
class Notification:
    code: int
    subcode: int = 0
    data: bytes = b""

    @property
    def text(self) -> str:
        return ERRORS.get((self.code, self.subcode), "unknown error")


Message = Union[Open, Update, Keepalive, Notification]


def prefix_bytes(network: IPv4Network) -> bytes:
    return bytes([network.prefixlen]) + network.network_address.packed[:(network.prefixlen + 7) // 8]


def _prefixes(data: bytes) -> tuple[IPv4Network, ...]:
    out, at = [], 0
    while at < len(data):
        length, size = data[at], (data[at] + 7) // 8
        raw = data[at + 1:at + 1 + size]
        if length > 32 or len(raw) < size:
            raise MalformedPacketError("BGP update with an invalid network")
        out.append(IPv4Network((raw.ljust(4, b"\0"), length), strict=False))
        at += 1 + size
    return tuple(out)


def _attribute(flags: int, kind: int, value: bytes) -> bytes:
    if len(value) > 255:
        return struct.pack("!BBH", flags | 0x10, kind, len(value)) + value
    return struct.pack("!BBB", flags, kind, len(value)) + value


def _encode_attributes(a: Attributes) -> bytes:
    path = b""
    for start in range(0, len(a.path), 255):
        part = a.path[start:start + 255]
        path += struct.pack(f"!BB{len(part)}I", 2, len(part), *part)
    out = _attribute(0x40, 1, bytes([a.origin])) + _attribute(0x40, 2, path) + _attribute(0x40, 3, a.next_hop.packed)
    if a.med is not None:
        out += _attribute(0x80, 4, struct.pack("!I", a.med))
    if a.local_pref is not None:
        out += _attribute(0x40, 5, struct.pack("!I", a.local_pref))
    if a.atomic:
        out += _attribute(0x40, 6, b"")
    if a.originator is not None:
        out += _attribute(0x80, 9, a.originator.packed)
    if a.clusters:
        out += _attribute(0x80, 10, b"".join(c.packed for c in a.clusters))
    return out


def _decode_attributes(data: bytes) -> Attributes | None:
    found: dict[int, bytes] = {}
    at = 0
    while at < len(data):
        head = 4 if data[at] & 0x10 else 3
        if at + head > len(data):
            raise TruncatedPacketError("BGP attribute header cut short")
        size = int.from_bytes(data[at + 2:at + head], "big")
        value = data[at + head:at + head + size]
        if len(value) < size:
            raise TruncatedPacketError("BGP attribute cut short")
        found[data[at + 1]] = value
        at += head + size
    if not found:
        return None
    sizes = {1: 1, 3: 4, 4: 4, 5: 4, 9: 4}
    if not {1, 2, 3} <= set(found) or any(k in found and len(found[k]) != n for k, n in sizes.items()) \
            or len(found.get(10, b"")) % 4:
        raise MalformedPacketError("BGP update without its required attributes")
    path: tuple[int, ...] = ()
    raw = found[2]
    while raw:
        if len(raw) < 2 or len(raw) < 2 + 4 * raw[1]:
            raise TruncatedPacketError("BGP path cut short")
        path += struct.unpack_from(f"!{raw[1]}I", raw, 2)
        raw = raw[2 + 4 * raw[1]:]

    def number(kind: int) -> int | None:
        return int.from_bytes(found[kind], "big") if kind in found else None

    clusters = found.get(10, b"")
    return Attributes(found[1][0], path, IPv4Address(found[3]), number(4), number(5),
                      IPv4Address(found[9]) if 9 in found else None,
                      tuple(IPv4Address(clusters[i:i + 4]) for i in range(0, len(clusters), 4)), 6 in found)


def encode(message: Message) -> bytes:
    if isinstance(message, Open):
        capability = struct.pack("!BBI", 65, 4, message.asn)
        options = bytes([2, len(capability)]) + capability
        kind, body = 1, struct.pack("!BHH4sB", 4, message.asn if message.asn < 65536 else AS_TRANS, message.hold,
                                    message.id.packed, len(options)) + options
    elif isinstance(message, Update):
        gone = b"".join(map(prefix_bytes, message.withdrawn))
        attributes = _encode_attributes(message.attributes) if message.attributes else b""
        kind, body = 2, struct.pack("!H", len(gone)) + gone + struct.pack("!H", len(attributes)) + attributes \
            + b"".join(map(prefix_bytes, message.networks))
    elif isinstance(message, Notification):
        kind, body = 3, bytes([message.code, message.subcode]) + message.data
    else:
        kind, body = 4, b""
    return MARKER + struct.pack("!HB", 19 + len(body), kind) + body


def split(buffer: bytearray) -> bytes | None:
    """Take one whole message off the front of a stream, or None while it is incomplete."""
    if len(buffer) < 19:
        return None
    size = int.from_bytes(buffer[16:18], "big")
    if bytes(buffer[:16]) != MARKER or not 19 <= size <= MAX_MESSAGE:
        raise MalformedPacketError("not a BGP message")
    if len(buffer) < size:
        return None
    message = bytes(buffer[:size])
    del buffer[:size]
    return message


def decode(data: bytes) -> Message:
    if len(data) < 19 or data[:16] != MARKER:
        raise MalformedPacketError("not a BGP message")
    kind, body = data[18], data[19:]
    try:
        if kind == 1:
            _, asn, hold, ident, size = struct.unpack_from("!BHH4sB", body)
            options = body[10:10 + size]
            while len(options) >= 2:
                value, options = options[2:2 + options[1]], options[2 + options[1]:]
                while len(value) >= 2:
                    if value[0] == 65 and value[1] == 4 and len(value) >= 6:
                        asn = int.from_bytes(value[2:6], "big")
                    value = value[2 + value[1]:]
            return Open(asn, hold, IPv4Address(ident))
        if kind == 2:
            size, = struct.unpack_from("!H", body)
            gone, rest = body[2:2 + size], body[2 + size:]
            length, = struct.unpack_from("!H", rest)
            networks = _prefixes(rest[2 + length:])
            attributes = _decode_attributes(rest[2:2 + length])
            if networks and not attributes:
                raise MalformedPacketError("BGP update without attributes")
            return Update(_prefixes(gone), attributes, networks)
        if kind == 3:
            return Notification(body[0], body[1], body[2:])
        if kind == 4:
            return Keepalive()
    except (struct.error, IndexError):
        raise TruncatedPacketError("BGP message cut short") from None
    raise MalformedPacketError(f"BGP has no message type {kind}")


def chunks(networks: Iterable[IPv4Network], size: int = 700) -> Iterable[tuple[IPv4Network, ...]]:
    """Enough networks for one message at a time."""
    rest = list(networks)
    for start in range(0, len(rest), size):
        yield tuple(rest[start:start + size])
