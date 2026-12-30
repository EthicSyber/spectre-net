"""Link Aggregation Control Protocol frames (IEEE 802.3ad)."""
from __future__ import annotations

import struct
from dataclasses import dataclass

from ..addresses import Mac
from ..errors import MalformedPacketError
from ._util import need, pack

SLOW_MAC = Mac("01:80:c2:00:00:02")
ETH_SLOW = 0x8809
ACTIVE, SHORT_TIMEOUT, AGGREGATE, SYNC, COLLECTING, DISTRIBUTING, DEFAULTED, EXPIRED = (1 << n for n in range(8))


@dataclass(frozen=True)
class LacpInfo:
    """One end of a cable, as that end or its neighbour describes it."""
    system_priority: int = 0
    system: int = 0  # MAC address as a number
    key: int = 0
    port_priority: int = 0
    port: int = 0
    flags: int = 0

    @property
    def system_id(self) -> tuple[int, int]:
        return self.system_priority, self.system

    @property
    def port_id(self) -> tuple[int, int]:
        return self.port_priority, self.port

    @property
    def flag_text(self) -> str:
        """The two letters IOS shows: slow or fast, active or passive."""
        return ("F" if self.flags & SHORT_TIMEOUT else "S") + ("A" if self.flags & ACTIVE else "P")

    def encode(self) -> bytes:
        return pack("LACP", "!H6sHHHB3x", self.system_priority, Mac(self.system).packed, self.key,
                    self.port_priority, self.port, self.flags)

    @classmethod
    def decode(cls, data: bytes) -> "LacpInfo":
        priority, system, key, port_priority, port, flags = struct.unpack("!H6sHHHB3x", data)
        return cls(priority, Mac(system).value, key, port_priority, port, flags)


@dataclass(frozen=True)
class Lacpdu:
    actor: LacpInfo
    partner: LacpInfo = LacpInfo()

    def encode(self) -> bytes:
        return (b"\x01\x01" + b"\x01\x14" + self.actor.encode() + b"\x02\x14" + self.partner.encode()
                + b"\x03\x10" + bytes(14) + bytes(52))

    @classmethod
    def decode(cls, data: bytes) -> "Lacpdu":
        need("LACP", data, 110)
        if data[0] != 1 or data[2:4] != b"\x01\x14" or data[22:24] != b"\x02\x14":
            raise MalformedPacketError("LACP: not a LACP frame")
        return cls(LacpInfo.decode(data[4:22]), LacpInfo.decode(data[24:42]))
