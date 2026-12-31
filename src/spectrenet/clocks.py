"""The clock on the wall of every device. It is never quite right, until somebody tells it the time."""
from __future__ import annotations

import zlib
from datetime import datetime, timezone
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .devices import Device

EPOCH = 1_767_225_600.0  # simulated time 0 is midnight on 1 January 2026, UTC
FACTORY = 730_944_000.0  # a Cisco device that does not know the time starts at 1 March 1993


class WallClock:
    """What a device believes the time to be.

    Computers have a battery, so they are off by some seconds and drift by a few more every week.
    Network gear without one starts in 1993 at every power-up.
    """

    def __init__(self, device: "Device", battery: bool = True) -> None:
        self.device, self.battery = device, battery
        odd = zlib.crc32(device.name.encode())  # every device is wrong in a way of its own, the same in every run
        self.drift = (odd % 101 - 50) / 1e6  # of a second, per second
        self.start = EPOCH + (odd // 101 % 8001 - 4000) / 1000 if battery else FACTORY
        self.offset, self.since = self.start, 0.0
        self.source = "battery" if battery else ""  # "ntp" or "user" once it was set

    @property
    def known(self) -> bool:
        """Whether it was ever set to a real time."""
        return bool(self.source)

    def at(self, now: float) -> float:
        """Its idea of the time, in seconds since 1970, at a moment of simulated time."""
        return self.offset + (now - self.since) * (1 + (self.drift if self.source else 0))

    @property
    def time(self) -> float:
        return self.at(self.device.clock.now)

    @property
    def error(self) -> float:
        """How far off it is, in seconds. Nobody inside the simulation can know this."""
        return self.time - EPOCH - self.device.clock.now

    def set(self, time: float, source: str = "user") -> None:
        self.offset, self.since, self.source = time, self.device.clock.now, source

    def shift(self, seconds: float) -> None:
        self.set(self.time + seconds, "ntp")

    def power_lost(self) -> None:
        if not self.battery:
            self.offset, self.since, self.source = self.start, self.device.clock.now, ""

    def date(self, now: float | None = None) -> datetime:
        return datetime.fromtimestamp(self.at(self.device.clock.now if now is None else now), timezone.utc)
