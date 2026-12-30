"""Port security: limit how many devices, and which ones, may use a switch port."""
from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from .addresses import Mac
from .errors import ConfigurationError

if TYPE_CHECKING:
    from .interfaces import Port

VIOLATIONS = ("shutdown", "restrict", "protect")


@dataclass
class SecureMac:
    kind: str  # "configured", "sticky" or "dynamic"
    learned: float = 0.0
    seen: float = 0.0
    voice: bool = False  # heard in the voice VLAN rather than the access VLAN


class PortSecurity:
    """Settings and learned addresses for one port. A phone in the voice VLAN counts like any other device."""

    def __init__(self, port: "Port") -> None:
        self.port = port
        self.enabled = False
        self.maximum = 1
        self.violation = "shutdown"
        self.sticky = False
        self.aging_minutes = 0  # 0 means never; only dynamic addresses age
        self.aging_type = "absolute"
        self.addresses: dict[Mac, SecureMac] = {}
        self.violations = 0
        self.last_source: Mac | None = None

    # --- settings ----------------------------------------------------------
    def set_enabled(self, on: bool) -> None:
        if on and self.port.mode == "trunk":
            raise ConfigurationError(f"Command rejected: {self.port.name} is a trunk port.")
        if on and (self.port.member or not self.port.physical):
            raise ConfigurationError(f"Command rejected: {self.port.name} is part of an EtherChannel.")
        self.enabled = on
        if not on:
            self.violations, self.last_source = 0, None
        self.clear("dynamic")
        self.port.device.bridge.flush(port=self.port)

    def set_maximum(self, count: int) -> None:
        if count < 1:
            raise ConfigurationError("The maximum must be at least 1")
        if count < len(self.addresses):
            raise ConfigurationError("Maximum is less than number of currently secured mac-addresses.")
        self.maximum = count

    def set_violation(self, mode: str) -> None:
        if mode not in VIOLATIONS:
            raise ConfigurationError(f"The violation mode must be one of {', '.join(VIOLATIONS)}")
        self.violation = mode

    def set_sticky(self, on: bool) -> None:
        self.sticky = on
        old, new = ("dynamic", "sticky") if on else ("sticky", "dynamic")
        for entry in self.addresses.values():
            if entry.kind == old:
                entry.kind = new

    def allow(self, mac: "Mac | str", kind: str = "configured", voice: bool = False) -> None:
        mac = Mac(mac)
        if mac.is_group:
            raise ConfigurationError(f"{mac} is a multicast address")
        if kind == "sticky" and not self.sticky:
            raise ConfigurationError("Command rejected: sticky learning is not enabled on this port.")
        if mac not in self.addresses and len(self.addresses) >= self.maximum:
            raise ConfigurationError("Total secure mac-addresses on interface has reached maximum limit.")
        if self._elsewhere(mac):
            raise ConfigurationError(f"Found duplicate mac-address {mac.cisco}.")
        now = self._now
        self.addresses[mac] = SecureMac(kind, now, now, voice)
        self.port.device.bridge.flush(mac=mac)

    def forget(self, mac: "Mac | str") -> None:
        self.addresses.pop(Mac(mac), None)

    def clear(self, *kinds: str) -> None:
        for mac in [m for m, e in self.addresses.items() if e.kind in kinds]:
            del self.addresses[mac]

    @property
    def is_default(self) -> bool:
        fresh = PortSecurity(self.port)
        return not self.addresses and all(getattr(self, n) == getattr(fresh, n) for n in (
            "enabled", "maximum", "violation", "sticky", "aging_minutes", "aging_type"))

    # --- traffic -----------------------------------------------------------
    @property
    def _now(self) -> float:
        network = self.port.device.network
        return network.clock.now if network else 0.0

    @property
    def active(self) -> bool:
        return self.enabled and self.port.is_up

    def vlan(self, entry: SecureMac) -> int:
        return entry.voice and self.port.voice_vlan or self.port.access_vlan

    def holds(self, mac: Mac, vlan: int) -> bool:
        return mac in self.addresses and self.vlan(self.addresses[mac]) == vlan

    def _elsewhere(self, mac: Mac) -> bool:
        return any(p is not self.port and p.security.enabled and p.access_vlan == self.port.access_vlan
                   and mac in p.security.addresses for p in self.port.device.bridge.ports)

    def expire(self) -> None:
        if self.aging_minutes:
            for mac, entry in list(self.addresses.items()):
                since = entry.learned if self.aging_type == "absolute" else entry.seen
                if entry.kind == "dynamic" and self._now - since >= self.aging_minutes * 60:
                    del self.addresses[mac]

    def admit(self, mac: Mac, vlan: int) -> bool:
        """Check a frame's sender, learning it if there is room. False means drop the frame."""
        self.expire()
        self.last_source = mac
        entry = self.addresses.get(mac)
        if entry:
            entry.seen = self._now
            if entry.kind != "configured":
                entry.voice = vlan != self.port.access_vlan
            return True
        if len(self.addresses) < self.maximum and not self._elsewhere(mac):
            self.addresses[mac] = SecureMac("sticky" if self.sticky else "dynamic", self._now, self._now,
                                            vlan != self.port.access_vlan)
            self.port.device.bridge.flush(mac=mac)
            self.port.device.emit("mac.learned", vlan=vlan, mac=mac, interface=self.port.name)
            return True
        if self.violation != "protect":
            self.violations += 1
            self.port.device.emit("security.violation", interface=self.port.name, mac=mac, action=self.violation)
        if self.violation == "shutdown":
            self.port.err_disable("psecure-violation")
        return False
