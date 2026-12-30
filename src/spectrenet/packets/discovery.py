"""How devices introduce themselves to the next one: CDP (Cisco's) and LLDP (IEEE 802.1AB)."""
from __future__ import annotations

import struct
from dataclasses import dataclass
from ipaddress import IPv4Address
from typing import Iterator

from ..addresses import Mac
from ..errors import ChecksumError, MalformedPacketError
from ._util import need, pack
from .internet import checksum

CDP_MAC, LLDP_MAC = Mac("01:00:0c:cc:cc:cc"), Mac("01:80:c2:00:00:0e")
ETH_LLDP = 0x88CC
_CDP_LLC = b"\xaa\xaa\x03\x00\x00\x0c\x20\x00"
# capability: (IOS letter, CDP bit, LLDP letter, LLDP bit)
CAPABILITIES = {"router": ("R", 0x01, "R", 0x10), "switch": ("S", 0x08, "B", 0x04), "igmp": ("I", 0x20, "", 0),
                "host": ("H", 0x10, "S", 0x80)}


@dataclass(frozen=True)
class Introduction:
    """What a neighbour says about itself, whichever protocol it used."""
    protocol: str  # "CDP" or "LLDP"
    device: str
    port: str
    platform: str = ""
    description: str = ""
    capabilities: tuple[str, ...] = ()
    address: IPv4Address | None = None
    vlan: int | None = None
    ttl: int = 180
    chassis: Mac = Mac(0)  # LLDP only
    half_duplex: bool = False  # CDP only

    def encode(self) -> bytes:
        return self._encode_cdp() if self.protocol == "CDP" else self._encode_lldp()

    def _encode_cdp(self) -> bytes:
        bits = sum(CAPABILITIES[c][1] for c in self.capabilities)
        fields = [(1, self.device.encode())]
        if self.address:
            fields.append((2, pack("CDP", "!IBBBH", 1, 1, 1, 0xCC, 4) + self.address.packed))
        fields += [(3, self.port.encode()), (4, pack("CDP", "!I", bits)), (6, self.platform.encode())]
        if self.vlan is not None:
            fields.append((10, pack("CDP", "!H", self.vlan)))
        fields += [(11, b"\0" if self.half_duplex else b"\1"), (5, self.description.encode())]
        body = b"".join(pack("CDP", "!HH", kind, len(value) + 4) + value for kind, value in fields)
        if len(body) % 2:  # an even length avoids CDP's own rule for odd checksums
            kind, value = fields[-1]
            body = body[:-len(value) - 4] + pack("CDP", "!HH", kind, len(value) + 5) + value + b" "
        head = pack("CDP", "!BB", 2, self.ttl)
        return _CDP_LLC + head + pack("CDP", "!H", checksum(head + b"\0\0" + body)) + body

    def _encode_lldp(self) -> bytes:
        fields = [(1, b"\4" + self.chassis.packed), (2, b"\5" + self.port.encode()), (3, pack("LLDP", "!H", self.ttl))]
        if self.ttl:
            bits = sum(CAPABILITIES[c][3] for c in self.capabilities)
            fields += [(5, self.device.encode()), (6, self.description.encode()), (7, pack("LLDP", "!HH", bits, bits))]
            if self.address:
                fields.append((8, b"\5\1" + self.address.packed + b"\2\0\0\0\1\0"))
            if self.vlan is not None:
                fields.append((127, b"\x00\x80\xc2\x01" + pack("LLDP", "!H", self.vlan)))
        return b"".join(pack("LLDP", "!H", kind << 9 | len(value)) + value for kind, value in fields) + b"\0\0"


def decode_cdp(data: bytes, length: int) -> Introduction:
    need("CDP", data, length)
    data = data[:length]
    if not data.startswith(_CDP_LLC) or len(data) < 12:
        raise MalformedPacketError("CDP: not a CDP frame")
    body = data[8:]
    if checksum(body) != 0:
        raise ChecksumError("CDP: bad checksum")
    found: dict[int, bytes] = {}
    at = 4
    while at < len(body):
        need("CDP", body, at + 4)
        kind, size = struct.unpack("!HH", body[at:at + 4])
        if size < 4:
            raise MalformedPacketError("CDP: a field is too short")
        need("CDP", body, at + size)
        found[kind] = body[at + 4:at + size]
        at += size
    addresses, bits = found.get(2, b""), int.from_bytes(found.get(4, b""), "big")
    return Introduction(
        "CDP", _text(found, 1), _text(found, 3), _text(found, 6), _text(found, 5).rstrip(),
        tuple(name for name, c in CAPABILITIES.items() if bits & c[1]),
        IPv4Address(addresses[9:13]) if len(addresses) >= 13 else None,
        int.from_bytes(found[10], "big") if 10 in found else None, body[1], half_duplex=found.get(11) == b"\0")


def decode_lldp(data: bytes) -> Introduction:
    found: dict[int, bytes] = {}
    for kind, value in _lldp_fields(data):
        found.setdefault(kind, value)
    if not {1, 2, 3} <= found.keys() or len(found[1]) != 7 or len(found[3]) != 2:
        raise MalformedPacketError("LLDP: a required field is missing")
    address, extra = found.get(8, b""), found.get(127, b"")
    bits = int.from_bytes(found.get(7, b"")[2:4], "big")
    return Introduction(
        "LLDP", _text(found, 5), found[2][1:].decode("utf-8", "replace"), "", _text(found, 6),
        tuple(name for name, c in CAPABILITIES.items() if bits & c[3]),
        IPv4Address(address[2:6]) if address[:2] == b"\5\1" and len(address) >= 6 else None,
        int.from_bytes(extra[4:6], "big") if extra[:4] == b"\x00\x80\xc2\x01" else None,
        int.from_bytes(found[3], "big"), Mac(found[1][1:]))


def _text(found: dict[int, bytes], kind: int) -> str:
    return found.get(kind, b"").decode("utf-8", "replace")


def _lldp_fields(data: bytes) -> Iterator[tuple[int, bytes]]:
    at = 0
    while True:
        need("LLDP", data, at + 2)
        head = struct.unpack("!H", data[at:at + 2])[0]
        kind, size = head >> 9, head & 0x1FF
        if kind == 0:
            return
        need("LLDP", data, at + 2 + size)
        yield kind, data[at + 2:at + 2 + size]
        at += 2 + size
