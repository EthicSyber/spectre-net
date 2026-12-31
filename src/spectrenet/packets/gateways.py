"""HSRP (RFC 2281) and VRRP version 2 (RFC 3768): routers agreeing on who answers for a shared address."""
from __future__ import annotations

import struct
from dataclasses import dataclass
from ipaddress import IPv4Address

from ..errors import ChecksumError, MalformedPacketError, TruncatedPacketError
from .internet import checksum

HSRP_PORT, HSRP_GROUP = 1985, IPv4Address("224.0.0.2")
VRRP, VRRP_GROUP = 112, IPv4Address("224.0.0.18")


@dataclass(frozen=True)
class HsrpMessage:
    HELLO, COUP, RESIGN = range(3)
    STATES = {0: "Init", 1: "Learn", 2: "Listen", 4: "Speak", 8: "Standby", 16: "Active"}

    op: int
    state: str
    hello: int
    hold: int
    priority: int
    group: int
    ip: IPv4Address

    def encode(self) -> bytes:
        state = next(n for n, name in self.STATES.items() if name == self.state)
        return struct.pack("!8B8s4s", 0, self.op, state, self.hello, self.hold, self.priority, self.group, 0,
                           b"cisco", self.ip.packed)

    @classmethod
    def decode(cls, data: bytes) -> "HsrpMessage":
        if len(data) < 20:
            raise TruncatedPacketError("HSRP message cut short")
        version, op, state, hello, hold, priority, group, _, _, ip = struct.unpack_from("!8B8s4s", data)
        if version or op > 2 or state not in cls.STATES:
            raise MalformedPacketError("not an HSRP version 1 message")
        return cls(op, cls.STATES[state], hello, hold, priority, group, IPv4Address(ip))


@dataclass(frozen=True)
class VrrpMessage:
    group: int
    priority: int
    interval: int
    ip: IPv4Address

    def encode(self) -> bytes:
        body = struct.pack("!6BH4s8s", 0x21, self.group, self.priority, 1, 0, self.interval, 0, self.ip.packed, b"")
        return body[:6] + struct.pack("!H", checksum(body)) + body[8:]

    @classmethod
    def decode(cls, data: bytes) -> "VrrpMessage":
        if len(data) < 12:
            raise TruncatedPacketError("VRRP message cut short")
        if data[0] != 0x21 or not data[3]:
            raise MalformedPacketError("not a VRRP version 2 advertisement")
        if checksum(data):
            raise ChecksumError("VRRP checksum is wrong")
        return cls(data[1], data[2], data[5], IPv4Address(data[8:12]))
