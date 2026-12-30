"""Power over Ethernet (IEEE 802.3af and 802.3at): electricity for phones and cameras, over the network cable."""
from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from .clock import Timer
from .errors import ConfigurationError

if TYPE_CHECKING:
    from .devices import Device
    from .interfaces import Port
    from .packets.discovery import Introduction

CLASSES = (15.4, 4.0, 7.0, 15.4, 30.0)  # the watts set aside for a device of each class
MODES = ("auto", "static", "never")
MOST = 30.0  # what one port can give
DETECTION = 0.5  # seconds it takes to notice a device and read its class


@dataclass
class Outlet:
    """The electrical side of one port."""

    mode: str = "auto"
    maximum: float = MOST
    state: str = "off"  # "off", "on" or "denied"
    watts: float = 0.0  # set aside for the device
    load: "Device | None" = None
    timer: Timer | None = None

    @property
    def reserved(self) -> float:
        return self.maximum if self.mode == "static" else self.watts


class PowerSupply:
    """Shares a budget of ``watts`` between ports, first come, first served."""

    def __init__(self, device: "Device", watts: float, outlets: "list[Port] | None" = None) -> None:
        if isinstance(watts, bool) or not isinstance(watts, (int, float)) or not 0 < watts <= 10_000:
            raise ConfigurationError(f"A power budget must be more than 0 and at most 10,000 watts, not {watts!r}")
        self.device, self.budget = device, float(watts)
        self._only = outlets
        self._outlets: dict[Port, Outlet] = {}

    @property
    def ports(self) -> "list[Port]":
        return self.device.ports if self._only is None else self._only

    def outlet(self, port: "Port") -> Outlet:
        return self._outlets.setdefault(port, Outlet())

    @property
    def used(self) -> float:
        return round(sum(self.outlet(p).reserved for p in self.ports), 1)

    @property
    def remaining(self) -> float:
        return round(self.budget - self.used, 1)

    # --- settings ----------------------------------------------------------
    def set_mode(self, port: "Port", mode: str, maximum: float = MOST) -> None:
        """"auto" powers what it finds, "static" also keeps the power aside, "never" gives none."""
        if mode not in MODES:
            raise ConfigurationError(f"The power mode must be one of {', '.join(MODES)}")
        if port not in self.ports:
            raise ConfigurationError(f"{port.name} cannot supply power")
        if not 4 <= maximum <= MOST:
            raise ConfigurationError(f"A port's limit must be from 4 to {MOST:g} watts")
        outlet = self.outlet(port)
        if mode == "static" and maximum - outlet.reserved > self.remaining:
            raise ConfigurationError(f"Command rejected: {self.remaining} W are left, not {maximum:g} W.")
        if outlet.state == "on" and (mode != outlet.mode or maximum < outlet.watts):
            self._cut(port)
        outlet.mode, outlet.maximum, outlet.state = mode, maximum, "on" if outlet.state == "on" else "off"
        self.check(port)
        self._retry()

    # --- giving and taking away --------------------------------------------
    def _load(self, port: "Port") -> "Device | None":
        """The device at the other end, if it runs on power from this cable and may have it."""
        link = port.link
        if not (self.device.powered and port.admin_up and not port.err_disabled and link and link.plugged) \
                or self.outlet(port).mode == "never" or port not in self.ports:
            return None
        far = link.other(port)
        device = far.device
        wants = device.power_class and not device.adapter and device.switched_on and far is device.ports[0]
        return device if wants else None

    def check(self, port: "Port") -> None:
        """Something about this port or its cable changed."""
        if not self.device.network or port not in self.ports:
            return
        outlet, load = self.outlet(port), self._load(port)
        if outlet.state == "on" and load is not outlet.load:
            self._cut(port)
        if load is None:
            outlet.state = "off"
            if outlet.timer:
                outlet.timer.cancel()
        elif outlet.state == "off" and not (outlet.timer and outlet.timer.active):
            outlet.timer = self.device.clock.after(DETECTION, self._grant, port)

    def _grant(self, port: "Port") -> None:
        outlet, load = self.outlet(port), self._load(port)
        if load is None or outlet.state == "on":
            return
        need = CLASSES[load.power_class]
        why = "it needs more than this port allows" if need > outlet.maximum else \
            "insufficient power" if outlet.mode == "auto" and need > self.remaining else ""
        if why:
            if outlet.state != "denied":
                outlet.state = "denied"
                self.device.emit("power.denied", interface=port.name, to=load.name, watts=need, reason=why)
            return
        outlet.state, outlet.watts, outlet.load = "on", need, load
        self.device.emit("power.granted", interface=port.name, to=load.name, watts=need)
        load.cable_power(port)

    def _cut(self, port: "Port") -> None:
        outlet = self.outlet(port)
        load, outlet.load, outlet.state, outlet.watts = outlet.load, None, "off", 0.0
        self.device.emit("power.removed", interface=port.name, to=load.name if load else "")
        if load:
            load.cable_power(None)
        self._retry()

    def _retry(self) -> None:
        """Some power may be free again: look at the ports that went without."""
        if self.device.network:
            for port in self.ports:
                outlet = self.outlet(port)
                if outlet.state == "denied" and not (outlet.timer and outlet.timer.active):
                    outlet.timer = self.device.clock.after(DETECTION, self._grant, port)

    def heard(self, port: "Port", info: "Introduction") -> None:
        """A powered device said how much it really needs, which frees the rest of its class's share."""
        if port in self._outlets and info.watts:
            outlet = self._outlets[port]
            if outlet.state == "on" and info.watts <= outlet.maximum and info.watts - outlet.watts <= self.remaining \
                    and info.watts != outlet.watts:
                outlet.watts = info.watts
                self._retry()
