"""The network inside one computer: switches that only exist in software, and the cables of virtual machines.

A virtual switch either shares the computer's own address with its machines (NAT, as libvirt's "default" network does),
or joins them to the network that the computer itself is on ("bridged").
"""
from __future__ import annotations

import re
from ipaddress import IPv4Address, IPv4Interface
from typing import TYPE_CHECKING, Any

from .addresses import Mac, to_host_interface
from .errors import ConfigurationError, InterfaceError, NoRouteError
from .flows import is_error
from .interfaces import Interface, Port
from .link import Link
from .packets import ETH_ARP, ETH_IPV4, TCP, UDP, Ethernet, Icmp, IPv4
from .services import DhcpPool, DnsServer
from .services.dhcp import DhcpServer

if TYPE_CHECKING:
    from .devices import PC, Device

AGE = 300.0  # seconds that a switch remembers where somebody is


class Tap(Port):
    """Where the cable of one virtual machine ends, in the computer that it runs on ("vnet0")."""

    physical = lasting = False

    def __init__(self, device: "Device", name: str, mac: "Mac | None" = None) -> None:
        super().__init__(device, name, 0)
        self._mac = mac or device.base_mac
        self.v6.autoconf = self.v6.enabled = False
        self.silent = False  # while the machine is paused

    @property
    def mac(self) -> Mac:
        return self._mac


class SwitchPort(Interface):
    """The computer's own place on a virtual switch ("virbr0")."""

    lasting = False
    sharing = False  # whether the machines go out with the computer's own address

    def __init__(self, switch: "VirtualSwitch", name: str, mac: Mac) -> None:
        super().__init__(switch.device, name)
        self.switch, self._mac = switch, mac
        self.v6.autoconf = self.v6.enabled = False

    @property
    def mac(self) -> Mac:
        return self._mac

    def send(self, dst: Mac, ethertype: int, payload: bytes, src: "Mac | None" = None) -> None:
        self.counters["tx_packets"] += 1
        self.counters["tx_bytes"] += len(payload) + 14
        self.switch.forward(None, Ethernet(dst, src or self.mac, ethertype, payload))


class VirtualSwitch:
    """A switch in software. ``uplink`` is the computer's card that leads outside, when there is one."""

    def __init__(self, device: "Device", name: str, uplink: "Port | None" = None) -> None:
        if uplink is not None and uplink.wireless:
            raise InterfaceError(f"{uplink.name} is wireless, and an access point only takes frames from the computer itself",
                                 hint="Use a NAT network there.")
        self.device, self.name, self.uplink = device, name, uplink
        self.taps: "list[Tap]" = []
        self.own: "SwitchPort | None" = None
        self.services: "Services | None" = None
        self.takes_all = False  # the card belongs to the switch, as with a bridge, and not to both
        self._seen: "dict[Mac, tuple[Port | None, float]]" = {}

    # --- frames ------------------------------------------------------------------------------
    def heard(self, port: Port, frame: Ethernet) -> bool:
        """A frame came in. Returns whether the computer itself should not look at it any more."""
        if isinstance(port, Tap) and port.silent:
            return True
        if not frame.src.is_group:
            self._seen[frame.src] = port, self.device.clock.now
        own = self.own
        if own and own.is_up and frame.vlan is None and (frame.dst == own.mac or frame.dst.is_group):
            own.counters["rx_packets"] += 1
            own.counters["rx_bytes"] += len(frame.payload) + 14
            if not (self.services and self.services.take(frame)):
                self.device.stack.receive(own, frame.ethertype, frame.payload, broadcast=frame.dst.is_group)
        if not own or frame.dst != own.mac:
            self.forward(port, frame)
        return port is not self.uplink or self.takes_all

    def forward(self, came_in: "Port | None", frame: Ethernet) -> None:
        ports = [*self.taps, *([self.uplink] if self.uplink else [])]
        known, when = self._seen.get(frame.dst, (None, -AGE))
        if not frame.dst.is_group and known in ports and self.device.clock.now - when < AGE:
            ports = [known]
        for port in ports:
            if port is not came_in and port.is_up and not (isinstance(port, Tap) and port.silent):
                port.send_frame(frame)

    def where(self, mac: Mac) -> "Port | None":
        return self._seen.get(mac, (None, 0.0))[0]

    # --- cables ---------------------------------------------------------------------------------
    def plug(self, port: Port, name: str, mac: "Mac | None" = None) -> Tap:
        """Connect a machine's network card. The cable is not one of the network's own, and nobody can pull it."""
        device = self.device
        if name in device.interfaces:
            raise ConfigurationError(f"{device.name} already has {name}")
        tap = Tap(device, name, mac)
        device.interfaces[name] = tap
        self.taps.append(tap)
        link = Link(device.network, tap, port, latency=0.00002)  # type: ignore[arg-type]
        tap.link = port.link = link
        tap.refresh()
        port.refresh()
        return tap

    def unplug(self, tap: Tap) -> None:
        if tap in self.taps:
            self.taps.remove(tap)
        link = tap.link
        if link:
            other = link.other(tap)
            link.unplug()
            tap.link = other.link = None
        self.device.interfaces.pop(tap.name, None)
        for mac in [m for m, (port, _) in self._seen.items() if port is tap]:
            del self._seen[mac]

    def close(self) -> None:
        for tap in list(self.taps):
            self.unplug(tap)
        if self.services:
            self.services.close()
            self.services = None
        if self.own:
            self.device.stack.set_address(self.own, None)
            self.own.set_admin(False)
            self.device.interfaces.pop(self.own.name, None)
            self.own = None


class _Names(DnsServer):
    """Knows the machines by the names they gave, and asks the computer's own DNS servers about the rest."""

    cookies, follows = False, True

    def __init__(self, services: "Services") -> None:
        self.services = services
        super().__init__(services.part)

    @property
    def asker(self) -> "Device":
        return self.services.host

    @property
    def forwarder(self) -> Any:
        return next(iter(self.services.host.resolver.in_use), None)

    @forwarder.setter
    def forwarder(self, _: Any) -> None:
        """It always follows the computer that it runs on."""

    def _upstreams(self) -> "list[Any]":
        return [ip for ip in self.services.host.resolver.in_use if not self.device.stack.is_local(ip)]

    def _find(self, name: str, type: str) -> "list[Any]":
        from .packets import DnsRecord
        found = super()._find(name, type)
        if type == "A" and not found:
            domain = self.services.domain
            found = [DnsRecord(name, "A", str(b.ip), 0) for b in self.services.dhcp.active()
                     if b.hostname and name in (b.hostname.lower(), f"{b.hostname.lower()}.{domain}")]
        return found


class Services:
    """DHCP and DNS for one virtual network, as dnsmasq gives them. They share the address of the switch's own port,
    but not the ports that the computer uses itself."""

    def __init__(self, host: "Device", switch: VirtualSwitch, address: IPv4Interface, first: "IPv4Address | None",
                 last: "IPv4Address | None", domain: str = "") -> None:
        from .devices import Device
        self.host, self.domain = host, domain
        part = self.part = Device(re.sub(r"[^\w-]+", "-", f"{host.name}-{switch.name}").strip("-")[:63])
        part.network, part.base_mac = host.network, host.base_mac
        iface = part.interfaces[switch.name] = SwitchPort(switch, switch.name, switch.own.mac)  # type: ignore[union-attr]
        part.stack.set_address(iface, address)
        self.iface = iface
        self.dhcp = DhcpServer(part)
        if first and last:
            pool = self.dhcp.add_pool(DhcpPool("default", address.network, address.ip, (address.ip,), domain, lease=3600))
            self.dhcp.only(pool.network, [(first, last)])  # type: ignore[arg-type]
        self.names = _Names(self)

    def reserve(self, mac: Mac, ip: IPv4Address) -> None:
        """Always the same address for one card."""
        self.dhcp.fixed[mac] = ip

    def take(self, frame: Ethernet) -> bool:
        """Whether a frame for the switch's own port is for DHCP or DNS, and not for the computer."""
        if frame.ethertype != ETH_IPV4:
            if not frame.dst.is_group or frame.ethertype == ETH_ARP:
                self._arp(frame)
            return False
        data = frame.payload
        at = (data[0] & 15) * 4
        if len(data) < at + 4:
            return False
        port = int.from_bytes(data[at + 2:at + 4], "big")
        ours = data[9] == UDP and port in (53, 67) or data[9] == TCP and port == 53
        if ours and (data[16:20] in (self.iface.ip.packed, b"\xff" * 4)):  # type: ignore[union-attr]
            self.part.stack.receive(self.iface, frame.ethertype, data, broadcast=frame.dst.is_group)
            return True
        return False

    def _arp(self, frame: Ethernet) -> None:
        """Both want to know who is there, but only the computer answers."""
        if frame.ethertype == ETH_ARP and frame.payload[6:8] == b"\0\2":
            self.part.stack.receive(self.iface, frame.ethertype, frame.payload, broadcast=frame.dst.is_group)

    def close(self) -> None:
        self.dhcp.close()
        self.names.close()
        self.part.powered = False
        self.part.network = None


def blocked(gate: Any, packet: IPv4, iface: Interface) -> bool:
    """A NAT network lets nobody in who was not asked, as libvirt's rules say."""
    stack = gate.device.stack
    if stack.is_local(packet.dst) or packet.dst.is_multicast or is_error(packet):
        return False
    try:
        out = stack.lookup(packet.dst)[0]
    except NoRouteError:
        return False
    if out is iface or not isinstance(out, SwitchPort) or not out.sharing:
        return False
    stack.drop("this virtual network only takes answers", packet)
    stack.send_icmp_error(packet, Icmp(Icmp.UNREACHABLE, Icmp.PORT), iface.ip)
    return True


def nat_switch(device: "PC", name: str, address: "str | None", first: "IPv4Address | None" = None, last: "IPv4Address | None" = None,
               *, mac: Mac, sharing: bool = True, domain: str = "") -> VirtualSwitch:
    """A switch of its own network, with the computer as the router of that."""
    from .wireguard import share
    inner = to_host_interface(address) if address else None
    if name in device.interfaces:
        raise ConfigurationError(f"{device.name} already has {name}")
    for other in device.interfaces.values():
        if inner and any(a.network.overlaps(inner.network) for a in other.addresses):
            raise ConfigurationError(f"Network is already in use by interface {other.name}")
    switch = VirtualSwitch(device, name)
    own = switch.own = SwitchPort(switch, name, mac)
    own.sharing = sharing
    device.interfaces[name] = own
    device.stack.set_address(own, inner)
    own.refresh()
    if inner and (first or not name.startswith("vEthernet")):  # Windows only gives out addresses on its own switch
        switch.services = Services(device, switch, inner, first, last, domain)
    if sharing:
        device.stack.forwarding = True
        share(device)
    return switch


__all__ = ["Services", "SwitchPort", "Tap", "VirtualSwitch", "blocked", "nat_switch"]
