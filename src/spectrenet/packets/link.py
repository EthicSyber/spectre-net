"""Layer 2: Ethernet II with 802.1Q tags, and ARP (RFC 826)."""
from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass
from functools import lru_cache
from ipaddress import IPv4Address

from ..addresses import Mac
from ..errors import ChecksumError, MalformedPacketError, PacketEncodeError
from ._util import need, pack

ETH_IPV4, ETH_ARP, ETH_VLAN = 0x0800, 0x0806, 0x8100
ARP_REQUEST, ARP_REPLY = 1, 2


@dataclass(frozen=True)
class Ethernet:
    dst: Mac
    src: Mac
    ethertype: int
    payload: bytes
    vlan: int | None = None
    priority: int = 0  # 802.1p, 0 to 7. It travels in the VLAN tag, so an untagged frame loses it.

    def encode(self) -> bytes:
        """Wire bytes, padded to the 60-byte minimum and ending in the CRC."""
        done = self.__dict__.get("_wire")  # a switch sends the same frame out of many ports
        if done is None:
            done = self._encode()
            object.__setattr__(self, "_wire", done)
        return done

    def _encode(self) -> bytes:
        head = self.dst.packed + self.src.packed
        if self.vlan is not None:
            if not 1 <= self.vlan <= 4094:
                raise PacketEncodeError(f"Ethernet: VLAN {self.vlan} is out of range")
            head += pack("Ethernet", "!HH", ETH_VLAN, (self.priority & 7) << 13 | self.vlan)
        body = (head + pack("Ethernet", "!H", self.ethertype) + self.payload).ljust(60, b"\0")
        return body + struct.pack("<I", zlib.crc32(body))

    @classmethod
    @lru_cache(256)  # everybody who hears a broadcast reads the same bytes
    def decode(cls, data: bytes) -> "Ethernet":
        need("Ethernet", data, 64)
        body, crc = data[:-4], struct.unpack("<I", data[-4:])[0]
        if zlib.crc32(body) != crc:
            raise ChecksumError("Ethernet: CRC mismatch, the frame was damaged on the wire")
        kind, start, vlan, priority = struct.unpack("!H", body[12:14])[0], 14, None, 0
        if kind == ETH_VLAN:
            tag, kind = struct.unpack("!HH", body[14:18])
            vlan, priority, start = tag & 0x0FFF, tag >> 13, 18
            if vlan == 0:
                vlan = None  # only there for its priority, so this is an untagged frame (IEEE 802.1Q, 9.6)
            elif vlan == 4095:
                raise MalformedPacketError(f"Ethernet: VLAN {vlan} is out of range")
        return cls(Mac(body[:6]), Mac(body[6:12]), kind, body[start:], vlan, priority)


@dataclass(frozen=True)
class Arp:
    op: int
    sender_mac: Mac
    sender_ip: IPv4Address
    target_mac: Mac
    target_ip: IPv4Address

    def encode(self) -> bytes:
        return (pack("ARP", "!HHBBH", 1, ETH_IPV4, 6, 4, self.op)
                + self.sender_mac.packed + self.sender_ip.packed
                + self.target_mac.packed + self.target_ip.packed)

    @classmethod
    def decode(cls, data: bytes) -> "Arp":
        need("ARP", data, 28)
        hw, proto, hlen, plen, op = struct.unpack("!HHBBH", data[:8])
        if (hw, proto, hlen, plen) != (1, ETH_IPV4, 6, 4) or op not in (ARP_REQUEST, ARP_REPLY):
            raise MalformedPacketError("ARP: not an Ethernet/IPv4 request or reply")
        return cls(op, Mac(data[8:14]), IPv4Address(data[14:18]),
                   Mac(data[18:24]), IPv4Address(data[24:28]))
