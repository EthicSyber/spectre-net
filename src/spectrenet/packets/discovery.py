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
_MED = b"\x00\x12\xbb"  # LLDP-MED: the additions for phones (ANSI/TIA-1057)
_CDP_LLC = b"\xaa\xaa\x03\x00\x00\x0c\x20\x00"
# capability: (IOS letter, CDP bit, LLDP letter, LLDP bit)
CAPABILITIES = {"router": ("R", 0x01, "R", 0x10), "switch": ("S", 0x08, "B", 0x04), "igmp": ("I", 0x20, "", 0),
                "host": ("H", 0x10, "S", 0x80), "phone": ("P", 0x80, "T", 0x20)}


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
    chassis: Mac | str = Mac(0)  # LLDP only. Not everybody uses a MAC address here
    half_duplex: bool = False  # CDP only
    voice_vlan: int | None = None  # where a switch wants phones to put their calls
    watts: float | None = None  # what a device that runs on power from the cable asks for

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
        if self.voice_vlan is not None:
            fields.insert(-1, (14, pack("CDP", "!BH", 1, self.voice_vlan)))
        if self.watts is not None:
            fields.insert(-1, (16, pack("CDP", "!H", round(self.watts * 1000))))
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
            if self.voice_vlan is not None or self.watts is not None:
                fields.append((127, _MED + b"\1" + (b"\0\x13\3" if "phone" in self.capabilities else b"\0\x0b\4")))
            if self.voice_vlan is not None:  # for voice, tagged, with priority 5 and DSCP 46
                policy = 1 << 24 | 1 << 22 | self.voice_vlan << 9 | 5 << 6 | 46
                fields.append((127, _MED + b"\2" + pack("LLDP", "!I", policy)))
            if self.watts is not None:
                fields.append((127, _MED + b"\4\x53" + pack("LLDP", "!H", round(self.watts * 10))))
        return b"".join(pack("LLDP", "!H", kind << 9 | len(value)) + value for kind, value in fields) + b"\0\0"


def _cdp_checksum(body: bytes) -> int:
    """The Internet checksum, but CDP has its own way with an odd last byte: it counts as the low half of a word
    instead of the high half, and as a negative number from 128 on, less one."""
    if len(body) % 2:
        last = body[-1]
        body = body[:-1] + (last if last < 128 else 0xFF00 + last - 1).to_bytes(2, "big")
    return checksum(body)


def decode_cdp(data: bytes, length: int) -> Introduction:
    need("CDP", data, length)
    data = data[:length]
    if not data.startswith(_CDP_LLC) or len(data) < 12:
        raise MalformedPacketError("CDP: not a CDP frame")
    body = data[8:]
    if _cdp_checksum(body) != 0:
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
        int.from_bytes(found[10], "big") if 10 in found else None, body[1], half_duplex=found.get(11) == b"\0",
        voice_vlan=int.from_bytes(found[14][1:3], "big") if len(found.get(14, b"")) >= 3 else None,
        watts=int.from_bytes(found[16][:2], "big") / 1000 if len(found.get(16, b"")) >= 2 else None)


def decode_lldp(data: bytes) -> Introduction:
    found: dict[int, bytes] = {}
    extra: dict[bytes, bytes] = {}  # fields that belong to one organisation or another
    for kind, value in _lldp_fields(data):
        if kind == 127:
            extra.setdefault(value[:4], value[4:])
        else:
            found.setdefault(kind, value)
    if not {1, 2, 3} <= found.keys() or min(len(found[1]), len(found[2])) < 2 or len(found[3]) != 2:
        raise MalformedPacketError("LLDP: a required field is missing")
    address, vlan = found.get(8, b""), extra.get(b"\x00\x80\xc2\x01", b"")
    policy, power = extra.get(_MED + b"\2", b""), extra.get(_MED + b"\4", b"")
    bits = int.from_bytes(found.get(7, b"")[2:4], "big")
    return Introduction(
        "LLDP", _text(found, 5), str(_lldp_id(found[2], 3)), "", _text(found, 6),
        tuple(name for name, c in CAPABILITIES.items() if bits & c[3]),
        IPv4Address(address[2:6]) if address[:2] == b"\5\1" and len(address) >= 6 else None,
        int.from_bytes(vlan[:2], "big") if len(vlan) >= 2 else None,
        int.from_bytes(found[3], "big"), _lldp_id(found[1], 4),
        voice_vlan=int.from_bytes(policy, "big") >> 9 & 0xFFF if len(policy) == 4 and policy[0] == 1 else None,
        watts=int.from_bytes(power[1:3], "big") / 10 if len(power) == 3 else None)


def _lldp_id(value: bytes, mac_kind: int) -> "Mac | str":
    """Who or which port it is: a MAC address, an IPv4 address or a name. The first byte says what follows."""
    kind, rest = value[0], value[1:]
    if kind == mac_kind and len(rest) == 6:
        return Mac(rest)
    if kind == mac_kind + 1 and rest[:1] == b"\1" and len(rest) == 5:
        return str(IPv4Address(rest[1:]))
    return rest.decode("utf-8", "replace")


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
