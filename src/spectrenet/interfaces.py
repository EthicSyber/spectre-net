"""Interfaces: physical ports, VLAN interfaces, subinterfaces and loopbacks."""
from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Interface
from typing import TYPE_CHECKING, Iterable

from .addresses import Mac
from .errors import InterfaceError, VlanError
from .packets import ETH_IPV4, Ethernet
from .port_access import PortAccess
from .port_security import PortSecurity
from .snooping import PortGuard
from .stack6 import Settings

if TYPE_CHECKING:
    from .dot1x import Supplicant
    from .channels import Member
    from .devices import Device
    from .gateways import SharedGateway
    from .link import Link

KINDS = {  # full name: (short name, bits per second, spanning tree cost)
    "TenGigabitEthernet": ("Te", 10_000_000_000, 2),
    "GigabitEthernet": ("Gi", 1_000_000_000, 4),
    "FastEthernet": ("Fa", 100_000_000, 19),
    "Ethernet": ("Et", 10_000_000, 100),
    "Dot11Radio": ("Do", 286_800_000, 4),
    "BVI": ("BV", 1_000_000_000, 4),
    "Port-channel": ("Po", 1_000_000_000, 4),
    "Vlan": ("Vl", 1_000_000_000, 4),
    "Serial": ("Se", 1_544_000, 647),
    "Dialer": ("Di", 100_000_000, 19),
    "Virtual-Template": ("Vt", 100_000_000, 19),
    "Virtual-Access": ("Vi", 100_000_000, 19),
    "Loopback": ("Lo", 8_000_000_000, 4),
    "Tunnel": ("Tu", 100_000, 4),
    "Null": ("Nu", 8_000_000_000, 4),
}
_NAME = re.compile(r"([A-Za-z-]+|[Dd]ot11[A-Za-z]*)\s*(\d+(?:/\d+)*(?:\.\d+)?)")


def full_name(name: str) -> str:
    """Expand "g0/1" or "gig 0/1" to "GigabitEthernet0/1". Host names like eth0 stay put."""
    match = _NAME.fullmatch(name.strip())
    if not match or re.fullmatch(r"(eth|lo)\d+", name):
        return name.strip()
    word, number = match.group(1).lower(), match.group(2)
    for kind in sorted(KINDS, key=lambda k: (k.startswith(("Virtual", "Dialer")), k)):  # "v10" is a VLAN
        if kind.lower().startswith(word) and word != "p":  # "p1" stays a plain name
            return kind + number
    return name.strip()


def short_name(name: str) -> str:
    match = _NAME.fullmatch(name)
    return KINDS[match.group(1)][0] + match.group(2) if match and match.group(1) in KINDS else name


def speed(os: str, name: str) -> int | None:
    from .styles import speed as by_style  # which needs the names above
    return by_style(os, name)


def check_vlan(vlan: int) -> int:
    if isinstance(vlan, bool) or not isinstance(vlan, int) or not 1 <= vlan <= 4094:
        raise VlanError(f"VLAN {vlan!r} is not between 1 and 4094")
    return vlan


@dataclass
class OspfSettings:
    """What is configured under one interface for OSPF. None means the usual value."""

    area: "IPv4Address | None" = None  # "ip ospf 1 area 0"
    cost: int | None = None
    priority: int = 1
    hello: int | None = None
    dead: int | None = None
    network: str = ""  # "broadcast" or "point-to-point"
    mtu_ignore: bool = False


class Interface:
    """Anything that can hold an IP address."""

    lasting = True  # False for those that a program on the device makes, which are gone when it is
    physical = False
    point_to_point = False  # True when there is only one possible receiver, so nobody asks for MAC addresses
    wireless = False  # a radio, or a way to one
    has_neighbours = True  # False when nobody else could have the same address

    def __init__(self, device: "Device", name: str) -> None:
        self.device, self.name = device, name
        self.admin_up = True
        self.description = ""
        self.address: IPv4Interface | None = None
        self.secondary: list[IPv4Interface] = []  # more of them on the same cable
        self.mtu = 1500
        self.v6 = Settings()
        self.virtual: dict[Mac, IPv4Address] = {}  # shared gateway addresses this device answers for now
        self.gateways: "dict[tuple[str, int], SharedGateway]" = {}  # HSRP and VRRP groups
        self.helpers: list[IPv4Address] = []  # where to pass on DHCP requests
        self.ospf = OspfSettings()
        self.ospf6 = OspfSettings()  # the same for version 3, which carries IPv6
        self.access_in = self.access_out = ""  # access list names
        self.access_in6 = self.access_out6 = ""  # and of the lists for IPv6
        self.nat = ""  # "inside" or "outside"
        self.zone, self.level = "", 0  # its name and trust level on a firewall
        self.adjust_mss = 0  # "ip tcp adjust-mss": how big TCP may make its segments through here
        self.dial_pool = 0  # the number of the dialer that logs in through here
        self.proxy_neighbours = False  # "ip local-proxy-arp": answer for others on the same network
        self.peer: IPv4Address | None = None  # who is at the other end, when that was agreed on
        self.counters: Counter[str] = Counter()
        self.was_up = False

    @property
    def mac(self) -> Mac:
        return self.device.base_mac

    @property
    def bandwidth(self) -> int:
        known = speed(getattr(self.device, "os", ""), self.name)
        if known:
            return known
        match = _NAME.fullmatch(self.name)
        return KINDS.get(match.group(1) if match else "", ("", 1_000_000_000, 4))[1]

    @property
    def ip(self) -> IPv4Address | None:
        return self.address.ip if self.address else None

    @property
    def addresses(self) -> list[IPv4Interface]:
        """Its address, followed by the others it has."""
        return [self.address, *self.secondary] if self.address else []

    def ip_near(self, ip: IPv4Address) -> IPv4Address | None:
        """Which of its own addresses to use towards a neighbour."""
        return next((a.ip for a in self.addresses if ip in a.network), self.ip)

    def has_ip(self, ip: object) -> bool:
        return any(a.ip == ip for a in self.addresses)

    def reaches(self, ip: IPv4Address) -> bool:
        """Is that a neighbour, as far as its addresses say?"""
        return any(ip in a.network for a in self.addresses)

    def is_broadcast(self, ip: IPv4Address) -> bool:
        """Does a packet to this address go to everybody on the cable?"""
        return any(a.network.prefixlen < 31 and ip == a.network.broadcast_address for a in self.addresses)

    @property
    def shared(self) -> Iterable[IPv4Address]:
        return self.virtual.values()

    @property
    def short(self) -> str:
        return short_name(self.name)

    @property
    def is_up(self) -> bool:
        return self.admin_up and self.device.powered

    def set_admin(self, up: bool) -> None:
        self.admin_up = up
        self.refresh()

    def refresh(self) -> None:
        """Notice a change of state and tell the device about it once."""
        if self.is_up != self.was_up:
            self.was_up = self.is_up
            self.device.interface_changed(self)

    def send(self, dst: Mac, ethertype: int, payload: bytes, src: Mac | None = None) -> None:
        """``src`` is for shared gateway addresses, which have a MAC address of their own."""
        raise InterfaceError(f"{self.name} cannot send frames")

    def __str__(self) -> str:
        return f"{self.device.name}:{self.short}"

    def __repr__(self) -> str:
        return f"<{type(self).__name__} {self}>"


class Port(Interface):
    """A physical socket that takes a cable."""

    physical = True

    def __init__(self, device: "Device", name: str, index: int, *, switched: bool = False) -> None:
        super().__init__(device, name)
        self.index = index
        self.given_mac: "Mac | None" = None  # instead of the one it was built with
        self.link: "Link | None" = None
        self.switched = switched
        self.mode = "access"
        self.written_vlan = 1  # the VLAN of an access port, as configured
        self.lent_vlan: int | None = None  # the one that a login gave it instead
        self.voice_vlan: int | None = None  # a second, tagged VLAN on an access port, for a phone
        self.native_vlan = 1
        self.allowed_vlans: frozenset[int] | None = None  # None means all
        self.portfast = False
        self.portfast_trunk = False  # also while the port is a trunk
        self.bpduguard = False
        self.stp_cost: int | None = None
        self.stp_priority = 128
        self.err_disabled = False
        self.err_reason = ""
        self.was_wired = False
        self.security = PortSecurity(self)
        self.access = PortAccess(self)  # who has to sign in here, see dot1x.py
        self.member: "Member | None" = None  # its place in an EtherChannel
        self.lacp_priority = 32768
        self.medium = "copper"
        self.fixed_speed: int | None = None  # bits per second, when somebody chose it ("speed 100")
        self.own_vlan: int | None = None  # the VLAN a phone tags its own traffic with
        self.guard = PortGuard()
        self.protected = False  # hears nothing from other protected ports on the same switch
        self.monitoring = False  # only sends copies of other ports' traffic
        self.trust, self.trust_phone, self.priority_queue = "", False, False  # see qos.py
        self.supplicant: "Supplicant | None" = None  # signs this computer in on a switch port
        self.cdp = self.lldp_transmit = self.lldp_receive = True

    @property
    def mac(self) -> Mac:
        return self.given_mac or Mac(self.device.base_mac.value + 1 + self.index)

    @property
    def bandwidth(self) -> int:
        return self.fixed_speed or self.rated

    @property
    def access_vlan(self) -> int:
        return self.lent_vlan or self.written_vlan

    @access_vlan.setter
    def access_vlan(self, vlan: int) -> None:
        self.written_vlan = vlan

    @property
    def rated(self) -> int:
        """Bits per second that it could do."""
        return super().bandwidth

    @property
    def carrier(self) -> bool:
        """The cable is in, and both ends are switched on."""
        if not self.ready or not self.link or not self.link.plugged:
            return False
        return self.link.other(self).ready

    @property
    def is_up(self) -> bool:
        return self.carrier

    @property
    def speed(self) -> int:
        """What the two ends agreed on: the slower one's best."""
        return min(self.bandwidth, self.link.other(self).bandwidth) if self.link else self.bandwidth

    @property
    def half_duplex(self) -> bool:
        """On a hub, a port cannot send and receive at once."""
        return self.link is not None and self.link.other(self).device.shared

    @property
    def ready(self) -> bool:
        return self.admin_up and self.device.powered and not self.err_disabled

    def set_admin(self, up: bool) -> None:
        if not up:
            self.err_disabled, self.err_reason = False, ""  # shutdown then no shutdown clears it, as on real gear
        super().set_admin(up)

    def err_disable(self, reason: str) -> None:
        """Shut the port because something is wrong, until someone resets it."""
        self.err_disabled, self.err_reason = True, reason
        self.refresh()
        self.device.port_shut(self)

    def refresh(self) -> None:
        if self.device.supply:
            self.device.supply.check(self)
        self.was_wired = self.carrier
        super().refresh()
        if self.link:
            peer = self.link.other(self)
            if peer.carrier != peer.was_wired:
                peer.refresh()

    def carries(self, vlan: int) -> bool:
        if self.mode == "access":
            return vlan in (self.access_vlan, self.voice_vlan)
        return self.allowed_vlans is None or vlan in self.allowed_vlans

    def send(self, dst: Mac, ethertype: int, payload: bytes, src: Mac | None = None) -> None:
        priority = payload[1] >> 5 if self.own_vlan and ethertype == ETH_IPV4 else 0
        self.send_frame(Ethernet(dst, src or self.mac, ethertype, payload, self.own_vlan, priority))

    def send_frame(self, frame: Ethernet) -> None:
        self.device.sending(self, frame)
        self.send_raw(frame.encode(), self.device.urgent(self, frame))

    def send_raw(self, raw: bytes, urgent: bool = False) -> None:
        """``urgent`` frames overtake the others that are waiting for the cable."""
        if not self.carrier or self.link is None:
            self.device.emit("frame.dropped", interface=self.name, reason="interface is down", raw=raw)
            return
        self.counters["tx_packets"] += 1
        self.counters["tx_bytes"] += len(raw)
        self.device.emit("frame.sent", interface=self.name, raw=raw)
        self.link.transmit(self, raw, urgent)


class PortChannel(Port):
    """Several bundled ports acting as one ("interface port-channel 1")."""

    physical = False

    def __init__(self, device: "Device", number: int) -> None:
        # Indexes past 255 use the port number bits that spanning tree borrows from the priority.
        super().__init__(device, f"Port-channel{number}", 255 + number, switched=True)
        self.number = number

    @property
    def members(self) -> "list[Member]":
        return [p.member for p in self.device.ports if p.member and p.member.channel is self]

    @property
    def bundled(self) -> "list[Member]":
        return [m for m in self.members if m.state == "bundled"]

    @property
    def mac(self) -> Mac:
        members = self.members
        return members[0].port.mac if members else self.device.base_mac

    @property
    def bandwidth(self) -> int:
        return sum(m.port.speed for m in self.bundled) or 1_000_000_000

    @property
    def is_up(self) -> bool:
        return self.ready and bool(self.bundled)

    def set_admin(self, up: bool) -> None:
        super().set_admin(up)
        for member in self.members:
            member.port.set_admin(up)

    def err_disable(self, reason: str) -> None:
        super().err_disable(reason)
        for member in self.members:
            member.port.err_disable(reason)

    def pick(self, frame: Ethernet) -> Port:
        """Choose a cable. One conversation always uses the same one, so frames stay in order."""
        method, bundled = self.device.bridge.channels.balance, self.bundled
        src, dst = frame.src.packed, frame.dst.packed
        if method.endswith("ip") and frame.ethertype == ETH_IPV4 and len(frame.payload) >= 20:
            src, dst = frame.payload[12:16], frame.payload[16:20]
        value = 0
        for byte in (src if "src" in method else b"") + (dst if "dst" in method else b""):
            value ^= byte
        return bundled[value % len(bundled)].port

    def send_frame(self, frame: Ethernet) -> None:
        if not self.is_up:
            self.device.emit("frame.dropped", interface=self.name, reason="interface is down", raw=frame.encode())
            return
        port = self.pick(frame)
        self.counters["tx_packets"] += 1
        self.counters["tx_bytes"] += len(frame.encode())
        port.send_frame(frame)


class Svi(Interface):
    """A switch's own interface in a VLAN ("interface vlan 10")."""

    def __init__(self, device: "Device", vlan: int) -> None:
        super().__init__(device, f"Vlan{check_vlan(vlan)}")
        self.vlan = vlan

    @property
    def is_up(self) -> bool:
        return super().is_up and self.device.bridge.vlan_active(self.vlan)

    def send(self, dst: Mac, ethertype: int, payload: bytes, src: Mac | None = None) -> None:
        self.counters["tx_packets"] += 1
        frame = self.device.bridge.qos.mark(Ethernet(dst, src or self.mac, ethertype, payload))
        self.device.bridge.forward(None, self.vlan, frame)


class SubInterface(Interface):
    """One VLAN on a router port ("interface g0/0.10")."""

    def __init__(self, parent: Port, number: int) -> None:
        super().__init__(parent.device, f"{parent.name}.{number}")
        self.parent = parent
        self.vlan: int | None = None

    @property
    def mac(self) -> Mac:
        return self.parent.mac

    @property
    def is_up(self) -> bool:
        return super().is_up and self.parent.is_up and self.vlan is not None

    def send(self, dst: Mac, ethertype: int, payload: bytes, src: Mac | None = None) -> None:
        self.counters["tx_packets"] += 1
        self.parent.send_frame(Ethernet(dst, src or self.mac, ethertype, payload, self.vlan))


class Loopback(Interface):
    """Always up, connected to nothing."""

    has_neighbours = False

    def send(self, dst: Mac, ethertype: int, payload: bytes, src: Mac | None = None) -> None:
        self.device.emit("frame.dropped", interface=self.name, reason="loopback discards frames", raw=b"")


class Null(Interface):
    """Null0: a route to nowhere. Whatever is sent here is thrown away."""

    point_to_point = True
    has_neighbours = False

    def send(self, dst: Mac, ethertype: int, payload: bytes, src: Mac | None = None) -> None:
        self.counters["tx_discarded"] += 1
