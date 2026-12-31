"""NTP version 4 (RFC 5905): the 48 bytes that carry the time."""
from __future__ import annotations

import struct
from dataclasses import dataclass

from ._util import need

NTP_PORT = 123
CLIENT, SERVER = 3, 4
ERA = 2_208_988_800  # seconds from 1900, where NTP starts counting, to 1970


def _stamp(seconds: float) -> int:
    return round((seconds + ERA) * (1 << 32)) & 0xFFFFFFFFFFFFFFFF if seconds else 0


def _seconds(stamp: int) -> float:
    return stamp / (1 << 32) - ERA if stamp else 0.0


@dataclass(frozen=True)
class Ntp:
    """Times are seconds since 1970. ``leap`` is 3 when the sender does not know the time itself."""

    mode: int
    stratum: int = 0
    reference: bytes = bytes(4)  # who the sender learnt the time from
    origin: float = 0.0  # when the question left, by the asker's clock
    received: float = 0.0
    sent: float = 0.0
    set_at: float = 0.0
    leap: int = 0
    poll: int = 6
    delay: float = 0.0
    dispersion: float = 0.0

    def encode(self) -> bytes:
        return struct.pack("!BBbb2I4s4Q", self.leap << 6 | 4 << 3 | self.mode, self.stratum, self.poll, -20,
                           round(self.delay * 65536), round(self.dispersion * 65536), self.reference,
                           _stamp(self.set_at), _stamp(self.origin), _stamp(self.received), _stamp(self.sent))

    @classmethod
    def decode(cls, data: bytes) -> "Ntp":
        need("NTP", data, 48)
        first, stratum, poll, _, delay, spread, who, *times = struct.unpack("!BBbb2I4s4Q", data[:48])
        set_at, origin, received, sent = map(_seconds, times)
        return cls(first & 7, stratum, who, origin, received, sent, set_at, first >> 6, poll, delay / 65536,
                   spread / 65536)
