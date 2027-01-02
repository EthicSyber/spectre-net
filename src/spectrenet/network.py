"""The network: devices, the cables between them, the clock and the events."""
from __future__ import annotations

from collections import deque
from pathlib import Path
from typing import Any, Callable, TypeVar

from .addresses import Mac
from .air import Air, Wall
from .air_capture import AirCapture
from .capture import Capture
from .clock import Clock
from .devices import Device
from .errors import (DeviceError, DuplicateDeviceError, InterfaceError, InterfaceInUseError, LinkError,
                     UnknownDeviceError)
from .events import Event, EventBus
from .faults import Faults
from .interfaces import Port
from .link import Link
from .names import Names

D = TypeVar("D", bound=Device)
End = "Device | Port | str"


class Network:
    """Everything starts here. The same ``seed`` always gives the same run.

    ``names`` gives things other names, for a world of your own (see ``Names``).
    """

    def __init__(self, seed: int = 0, event_limit: int = 200_000, *, names: Names | None = None) -> None:
        self.seed = seed
        self.clock = Clock(seed, event_limit)
        self.events = EventBus()
        self.devices: dict[str, Device] = {}
        self.links: list[Link] = []
        self.faults = Faults(self)
        self.air = Air(self)
        self.names = Names(**names.to_dict()) if names else Names()
        self.names._keep = self.devices
        self._next_mac = 1
        self.jobs: "deque[Any]" = deque()  # commands that somebody gave over the network, waiting for their turn

    # --- building ----------------------------------------------------------
    def add(self, device: D, *, mac: "Mac | str | None" = None) -> D:
        if device.name in self.devices:
            raise DuplicateDeviceError(f"There is already a device called {device.name}", name=device.name)
        if device.network is not None:
            raise DeviceError(f"{device.name} already belongs to a network")
        used = {d.base_mac.value >> 8 for d in self.devices.values()}
        if mac is None:
            while (0x02CF00000000 + (self._next_mac << 8)) >> 8 in used:
                self._next_mac += 1
            base = Mac(0x02CF00000000 + (self._next_mac << 8))
        else:
            base = Mac(mac)
            if base.is_group or base.value & 0xFF or base.value >> 8 in used:
                raise DeviceError(f"{base} cannot be a device's base MAC address",
                                  hint="It must be unique, end in 00 and not be a multicast address.")
        device.base_mac, device.network = base, self
        self.devices[device.name] = device
        device.attached()
        return device

    def create(self, kind: str, name: str, *args: Any, **options: Any) -> Device:
        """Make a device from the name of its kind and add it: ``net.create("switch", "sw1", 24)``.

        ``kind`` may be the name it has in ``net.names``. The rest goes to the device's class.
        """
        from .lab import KINDS
        return self.add(KINDS[self.names.kind(kind)](name, *args, **options))

    def remove(self, device: "Device | str") -> None:
        found = self[device if isinstance(device, str) else device.name]
        found.leaving()
        for port in found.ports:
            if port.link:
                self.disconnect(port.link)
        found.power_off()
        self.air.remove(found)
        del self.devices[found.name]
        found.network = None

    def __getitem__(self, name: str) -> Device:
        if name not in self.devices:
            raise UnknownDeviceError(f"There is no device called {name!r}", name=name,
                                     hint=f"There are: {', '.join(self.devices) or 'none yet'}")
        return self.devices[name]

    def __contains__(self, name: str) -> bool:
        return name in self.devices

    def _port(self, end: End) -> Port:
        if isinstance(end, str):
            name, colon, interface = end.partition(":")
            device = self[name]
            end = device.interface(interface) if colon else device
        port = end.free_port() if isinstance(end, Device) else end
        if isinstance(port, Port) and port.wireless:
            raise InterfaceError(f"{port} is a radio, so it cannot take a cable",
                                 hint="Devices join a wireless network by name: laptop.join(\"Office\", \"password\").")
        if not isinstance(port, Port) or not port.physical:
            raise InterfaceError(f"{port} is not a physical port, so it cannot take a cable")
        if port.device.network is not self:
            raise DeviceError(f"{port.device.name} is not part of this network")
        return port

    def connect(self, a: End, b: End, **settings: float) -> Link:
        """Cable two ends: a device (its first free port), a port, or "sw1:g0/1".

        ``settings`` are latency, jitter, loss, corrupt and duplicate.
        """
        first = self._port(a)
        if first.link:
            raise InterfaceInUseError(f"{first} already has a cable")
        second = self._port(b)
        if second is first:
            raise LinkError("A cable needs two different ports")
        if second.link:
            raise InterfaceInUseError(f"{second} already has a cable")
        if first.medium != second.medium:
            both = {first.medium, second.medium} == {"copper", "fibre"}
            raise LinkError(f"{first} is {first.medium} and {second} is {second.medium}",
                            hint="Put a media converter between them." if both else
                            "A modem's line goes to the provider's equipment, and a serial port to another one.")
        if first.device is second.device and isinstance(b, Device):
            second = next((p for p in first.device.ports if not p.link and p is not first), second)
        link = Link(self, first, second, **settings)
        first.link = second.link = link
        self.links.append(link)
        first.refresh()
        second.refresh()
        return link

    def disconnect(self, link: Link) -> None:
        if link not in self.links:
            raise LinkError("That cable is not part of this network")
        link.unplug()
        link.a.link = link.b.link = None
        self.links.remove(link)

    def link(self, a: End, b: End) -> Link:
        """Find the cable between two ends."""
        def matches(port: Port, end: End) -> bool:
            if isinstance(end, Port):
                return port is end
            if isinstance(end, Device):
                return port.device is end
            name, colon, interface = end.partition(":")
            return port.device is self[name] and (not colon or port is self[name].interface(interface))

        found = [c for c in self.links if (matches(c.a, a) and matches(c.b, b))
                 or (matches(c.a, b) and matches(c.b, a))]
        if not found:
            raise LinkError(f"There is no cable between {a} and {b}")
        if len(found) > 1:
            raise LinkError(f"There are {len(found)} cables between {a} and {b}",
                            hint='Name the port, such as "sw1:g0/1".')
        return found[0]

    # --- where things are, which matters for wireless ----------------------
    def place(self, device: "Device | str", x: float, y: float) -> None:
        """Put a device somewhere, in metres. Everything starts at (0, 0)."""
        self.air.place(self[device] if isinstance(device, str) else device, x, y)

    def walk(self, device: "Device | str", x: float, y: float, speed: float = 1.4) -> float:
        """Carry a device to another place while the clock runs. Returns how many seconds that takes."""
        return self.air.walk(self[device] if isinstance(device, str) else device, x, y, speed)

    def wall(self, x1: float, y1: float, x2: float, y2: float, material: str = "brick") -> Wall:
        """Build a wall that weakens radio signals: plasterboard, wood, glass, brick, concrete or metal."""
        return self.air.wall(x1, y1, x2, y2, material)

    # --- running -----------------------------------------------------------
    @property
    def now(self) -> float:
        return self.clock.now

    def run(self, seconds: float | None = None, **options: Any) -> None:
        """Run for some simulated seconds, or until nothing is left to do."""
        until, end = options.pop("until", None), None if seconds is None else self.now + seconds
        while True:
            self.clock.run(None if end is None else max(0.0, end - self.now),
                           until=(lambda: self.jobs or until()) if until else lambda: self.jobs, **options)
            if not self.jobs or until and until():
                return
            self.jobs.popleft().work()

    def step(self) -> bool:
        return self.clock.step()

    def converge(self, seconds: float = 60.0) -> None:
        """Let spanning tree settle and DHCP finish, as you would after switching a lab on."""
        self.run(seconds)

    def on(self, pattern: str, handler: Callable[[Event], None]) -> Callable[[], None]:
        return self.events.on(pattern, handler)

    def capture(self, where: "Device | Port | str | None" = None, only: Any = None) -> Capture:
        """Start recording. ``only`` filters by protocol, such as "ARP,ICMP", or with a function."""
        if where is None:
            return Capture(self, only=only)
        if isinstance(where, str):
            name, colon, interface = where.partition(":")
            where = self[name].interface(interface) if colon else self[name]
        if isinstance(where, Device):
            return Capture(self, where.name, only=only)
        if not isinstance(where, Port) or not (where.physical or where.wireless):
            raise InterfaceError(f"{where} is virtual; capture on a physical port instead")
        return Capture(self, where.device.name, where.name, only)

    def capture_air(self, channel: int | None = None, at: "Device | str | None" = None, only: Any = None) -> AirCapture:
        """Record what is sent by radio, as a Wi-Fi card in monitor mode would.

        ``at`` keeps only what one device could hear, and ``channel`` only one channel.
        """
        return AirCapture(self, channel, self[at] if isinstance(at, str) else at, only)

    # --- saving ------------------------------------------------------------
    def to_dict(self) -> dict[str, Any]:
        from .lab import network_to_dict
        return network_to_dict(self)

    def save(self, path: "str | Path") -> Path:
        """Write the whole lab to one JSON file."""
        from .lab import save
        return save(self, path)

    @staticmethod
    def load(path: "str | Path") -> "Network":
        from .lab import load
        return load(path)

    def __repr__(self) -> str:
        return f"<Network {len(self.devices)} devices, {len(self.links)} cables, t={self.now:.3f}s>"
