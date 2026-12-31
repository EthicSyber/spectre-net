"""Break the network on purpose.

    net.faults.unplug("pc1", "sw1")
    net.faults.loss("sw1", "r1", 0.2)
    net.faults.clear()
"""
from __future__ import annotations

from typing import TYPE_CHECKING

from .errors import ConfigurationError
from .internet import Internet
from .link import Link

if TYPE_CHECKING:
    from .devices import Device
    from .network import Network

NO_FAULTS = {"jitter": 0.0, "loss": 0.0, "corrupt": 0.0, "duplicate": 0.0}


class Faults:
    """Every cable fault takes the two ends, as "pc1" or "sw1:g0/1"."""

    def __init__(self, network: "Network") -> None:
        self.network = network
        self._latency: dict[Link, float] = {}
        self._addresses: dict[tuple[str, str], str | None] = {}

    def _set(self, a: str, b: str, **settings: float) -> Link:
        link = self.network.link(a, b)
        link.configure(**settings)
        self._tell("changed", link, **settings)
        return link

    def _tell(self, what: str, link: Link, **data: float) -> None:
        self.network.events.emit("fault." + what, self.network.clock.now, link.a.device.name,
                                 {"link": f"{link.a} - {link.b}", **data})

    def unplug(self, a: str, b: str) -> Link:
        link = self.network.link(a, b)
        link.unplug()
        self._tell("unplugged", link)
        return link

    def plug(self, a: str, b: str) -> Link:
        link = self.network.link(a, b)
        link.plug()
        self._tell("plugged", link)
        return link

    def loss(self, a: str, b: str, rate: float) -> Link:
        """Lose this share of frames, from 0 to 1."""
        return self._set(a, b, loss=rate)

    def corrupt(self, a: str, b: str, rate: float) -> Link:
        """Damage this share of frames. Receivers notice the bad CRC and drop them."""
        return self._set(a, b, corrupt=rate)

    def duplicate(self, a: str, b: str, rate: float) -> Link:
        return self._set(a, b, duplicate=rate)

    def delay(self, a: str, b: str, seconds: float, jitter: float = 0.0) -> Link:
        """Set the one-way delay. Jitter can also put frames out of order."""
        link = self.network.link(a, b)
        old = link.latency
        self._set(a, b, latency=seconds, jitter=jitter)
        self._latency.setdefault(link, old)
        return link

    def duplicate_ip(self, victim: str, impostor: str, interface: str = "eth0") -> None:
        """Give ``impostor`` the address ``victim`` already uses."""
        addresses = self.network[victim].stack.interfaces
        if not addresses:
            raise ConfigurationError(f"{victim} has no address to copy")
        other = self.network[impostor]
        iface = other.interface(interface)
        old = str(iface.address) if iface.address else None
        if iface.name in other.dhcp_clients:
            old = "dhcp"
        other.set_ip(iface.name, str(addresses[0].address))
        self._addresses.setdefault((impostor, iface.name), old)

    def power_off(self, device: str) -> "Device":
        self.network[device].power_off()
        return self.network[device]

    def power_on(self, device: str) -> "Device":
        self.network[device].power_on()
        return self.network[device]

    def clear(self) -> None:
        """Undo everything: cables back in, clean and at normal speed, devices on, addresses restored."""
        for link in self.network.links:
            link.configure(**NO_FAULTS)
            if link in self._latency:
                link.configure(latency=self._latency[link])
            if not link.plugged:
                link.plug()
        for (device, interface), address in self._addresses.items():
            if device in self.network.devices:
                self.network[device].set_ip(interface, address)
        for device in self.network.devices.values():
            device.power_on()
            if isinstance(device, Internet):
                device.mend_all()
        self._latency.clear()
        self._addresses.clear()
