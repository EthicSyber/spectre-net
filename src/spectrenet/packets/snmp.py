"""SNMP versions 1 and 2c (RFC 1157 and 3416) in its own encoding, BER: everything is a type, a length and a value."""
from __future__ import annotations

from dataclasses import dataclass
from ipaddress import IPv4Address
from typing import Any

from ..errors import MalformedPacketError, PacketEncodeError, TruncatedPacketError

SNMP_PORT, TRAP_PORT = 161, 162
GET, GET_NEXT, RESPONSE, SET, GET_BULK, TRAP = 0xA0, 0xA1, 0xA2, 0xA3, 0xA5, 0xA7
PDUS = {GET: "GetRequest", GET_NEXT: "GetNextRequest", RESPONSE: "GetResponse", SET: "SetRequest",
        GET_BULK: "GetBulkRequest", TRAP: "V2Trap"}
ERRORS = {0: "noError", 1: "tooBig", 2: "noSuchName", 3: "badValue", 5: "genErr", 6: "noAccess",
          7: "wrongType", 10: "wrongValue", 17: "notWritable"}
INTEGER, OCTETS, NULL, OID, ADDRESS = 0x02, 0x04, 0x05, 0x06, 0x40
COUNTER, GAUGE, TICKS, COUNTER64 = 0x41, 0x42, 0x43, 0x46
NO_OBJECT, NO_INSTANCE, END_OF_MIB = 0x80, 0x81, 0x82
Name = tuple[int, ...]


@dataclass(frozen=True)
class Value:
    kind: int
    value: Any = None

    @property
    def missing(self) -> bool:
        return self.kind in (NO_OBJECT, NO_INSTANCE, END_OF_MIB)


def oid(text: str) -> Name:
    """"1.3.6.1.2.1.1.5.0" as numbers."""
    try:
        parts = tuple(int(p) for p in text.strip(".").split("."))
    except ValueError:
        raise PacketEncodeError(f"SNMP: {text!r} is not an object identifier") from None
    if len(parts) < 2 or parts[0] > 2 or parts[1] > 39 or min(parts) < 0:
        raise PacketEncodeError(f"SNMP: {text!r} is not an object identifier")
    return parts


def dotted(name: Name) -> str:
    return ".".join(map(str, name))


def _wrap(kind: int, body: bytes) -> bytes:
    size = len(body)
    if size < 128:
        return bytes([kind, size]) + body
    length = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([kind, 0x80 | len(length)]) + length + body


def _integer(value: int, kind: int = INTEGER) -> bytes:
    return _wrap(kind, value.to_bytes(max(1, value.bit_length() // 8 + 1), "big", signed=True))


def _name(name: Name) -> bytes:
    out = bytearray([name[0] * 40 + name[1]])
    for part in name[2:]:
        chunk = [part & 0x7F]
        while part := part >> 7:
            chunk.append(part & 0x7F | 0x80)
        out += bytes(reversed(chunk))
    return _wrap(OID, bytes(out))


def _value(v: Value) -> bytes:
    if v.kind in (INTEGER, COUNTER, GAUGE, TICKS, COUNTER64):
        return _integer(v.value, v.kind)
    if v.kind == OCTETS:
        return _wrap(OCTETS, v.value if isinstance(v.value, bytes) else str(v.value).encode())
    if v.kind == OID:
        return _name(v.value)
    if v.kind == ADDRESS:
        return _wrap(ADDRESS, IPv4Address(v.value).packed)
    return bytes([v.kind, 0])


class _Reader:
    def __init__(self, data: bytes) -> None:
        self.data, self.at = data, 0

    def next(self, *kinds: int) -> tuple[int, bytes]:
        data, at = self.data, self.at
        if at + 2 > len(data):
            raise TruncatedPacketError("SNMP: the message ends too early")
        kind, size = data[at], data[at + 1]
        at += 2
        if size & 0x80:
            more = size & 0x7F
            if not 1 <= more <= 4 or at + more > len(data):
                raise MalformedPacketError("SNMP: impossible length")
            size, at = int.from_bytes(data[at:at + more], "big"), at + more
        if at + size > len(data):
            raise TruncatedPacketError("SNMP: the message ends too early")
        if kinds and kind not in kinds:
            raise MalformedPacketError(f"SNMP: unexpected type 0x{kind:02x}")
        self.at = at + size
        return kind, data[at:at + size]

    def integer(self) -> int:
        return int.from_bytes(self.next(INTEGER)[1], "big", signed=True)

    @property
    def more(self) -> bool:
        return self.at < len(self.data)


def _read_name(body: bytes) -> Name:
    if not body or body[-1] & 0x80:
        raise MalformedPacketError("SNMP: a broken object identifier")
    out, part = [min(body[0] // 40, 2)], 0
    out.append(body[0] - out[0] * 40)
    for byte in body[1:]:
        part = part << 7 | byte & 0x7F
        if not byte & 0x80:
            out.append(part)
            part = 0
    return tuple(out)


def _read_value(kind: int, body: bytes) -> Value:
    if kind == INTEGER:
        return Value(kind, int.from_bytes(body, "big", signed=True))
    if kind in (COUNTER, GAUGE, TICKS, COUNTER64):
        return Value(kind, int.from_bytes(body, "big"))
    if kind == OCTETS:
        return Value(kind, body)
    if kind == OID:
        return Value(kind, _read_name(body))
    if kind == ADDRESS and len(body) == 4:
        return Value(kind, IPv4Address(body))
    if kind in (NULL, NO_OBJECT, NO_INSTANCE, END_OF_MIB):
        return Value(kind)
    raise MalformedPacketError(f"SNMP: unknown type 0x{kind:02x}")


@dataclass(frozen=True)
class Snmp:
    """For a bulk request ``error`` is the number of plain names and ``index`` how many rows it wants."""

    community: str
    pdu: int
    ident: int
    bindings: tuple[tuple[Name, Value], ...] = ()
    error: int = 0
    index: int = 0
    version: int = 1  # as it is written in the message: 0 for version 1, 1 for version 2c

    def encode(self) -> bytes:
        pairs = b"".join(_wrap(0x30, _name(name) + _value(value)) for name, value in self.bindings)
        body = _integer(self.ident) + _integer(self.error) + _integer(self.index) + _wrap(0x30, pairs)
        return _wrap(0x30, _integer(self.version) + _wrap(OCTETS, self.community.encode()) + _wrap(self.pdu, body))

    @classmethod
    def decode(cls, data: bytes) -> "Snmp":
        outer = _Reader(_Reader(data).next(0x30)[1])
        version = outer.integer()
        if version not in (0, 1):
            raise MalformedPacketError("SNMP: only versions 1 and 2c are spoken here")
        community = outer.next(OCTETS)[1].decode("utf-8", "replace")
        pdu, body = outer.next(*PDUS)
        inner = _Reader(body)
        ident, error, index = inner.integer(), inner.integer(), inner.integer()
        pairs, bindings = _Reader(inner.next(0x30)[1]), []
        while pairs.more:
            pair = _Reader(pairs.next(0x30)[1])
            bindings.append((_read_name(pair.next(OID)[1]), _read_value(*pair.next())))
        return cls(community, pdu, ident, tuple(bindings), error, index, version)
