"""Guarding a switch's ports: DHCP snooping, ARP inspection and IP source guard.

DHCP snooping lets only trusted ports answer DHCP requests, and writes down
which address each device was given and where. ARP inspection and source guard
then use that table to catch devices that claim an address they were not given.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field, replace
from ipaddress import IPv4Address
from typing import TYPE_CHECKING, Callable

from .addresses import UNSPECIFIED, Mac
from .errors import ConfigurationError, PacketDecodeError
from .packets import ARP_REQUEST, ETH_ARP, ETH_IPV4, UDP, Arp, DhcpMessage, Ethernet, IPv4, UdpDatagram
from .packets.dhcp import ACK, DECLINE, KINDS, NAK, OFFER, RELEASE, agent_information, agent_switch
from .storm import Level

if TYPE_CHECKING:
    from .bridge import Bridge
    from .interfaces import Port

ARP_RATE = 15  # requests and replies a second that an untrusted port may send
Allowed = Callable[["Port"], bool]


@dataclass
class PortGuard:
    """The security settings of one port."""

    dhcp_trust: bool = False
    dhcp_rate: int | None = None  # messages a second
    arp_trust: bool = False
    arp_rate: int | None = ARP_RATE  # for untrusted ports; None is no limit
    verify_source: bool = False
    storm: dict[str, Level] = field(default_factory=dict)
    storm_action: str = "filter"


@dataclass(frozen=True)
class Binding:
    """One device, its address and its place. Configured ones never expire."""

    mac: Mac
    ip: IPv4Address
    vlan: int
    port: "Port"
    expires: float | None = None


@dataclass
class ArpList:
    """"arp access-list": pairs of addresses that are right, for devices that do not use DHCP."""

    name: str
    rules: list[tuple[bool, IPv4Address | None, Mac | None]] = field(default_factory=list)

    def check(self, ip: IPv4Address, mac: Mac) -> bool | None:
        """True or False from the first rule that fits, None when none does."""
        return next((allow for allow, a, m in self.rules if a in (None, ip) and m in (None, mac)), None)


class _Rate:
    """Counts what a port sent in the current second."""

    def __init__(self) -> None:
        self.second, self.count = -1, 0

    def over(self, now: float, limit: int | None) -> bool:
        if int(now) != self.second:
            self.second, self.count = int(now), 0
        self.count += 1
        return limit is not None and self.count > limit


class Snooping:
    def __init__(self, bridge: "Bridge") -> None:
        self.bridge = bridge
        self.enabled = False
        self.vlans: set[int] = set()
        self.agent = True  # add option 82 to requests
        self.verify_mac = True
        self.leases: dict[tuple[int, Mac], Binding] = {}
        self.configured: dict[tuple[int, Mac], Binding] = {}
        self.inspected: set[int] = set()  # the VLANs with ARP inspection
        self.arp_lists: dict[str, ArpList] = {}
        self.arp_filters: dict[int, str] = {}
        self.counters: Counter[str] = Counter()
        self.arp_counters: Counter[tuple[int, str]] = Counter()
        self._asked: dict[tuple[int, Mac], Port] = {}
        self._rates: dict[tuple[Port, str], _Rate] = {}

    # --- the table ---------------------------------------------------------
    def bindings(self) -> list[Binding]:
        """What DHCP handed out through this switch and is still good."""
        now = self.bridge.device.clock.now
        self.leases = {k: b for k, b in self.leases.items() if b.expires is None or b.expires > now}
        return sorted(self.leases.values(), key=lambda b: (b.vlan, b.ip))

    def bind(self, mac: "Mac | str", vlan: int, ip: "IPv4Address | str", port: "Port") -> None:
        """"ip source binding": vouch for a device that does not use DHCP."""
        mac, ip = Mac(mac), IPv4Address(ip)
        if mac.is_group:
            raise ConfigurationError(f"{mac} is a multicast address")
        self.configured[vlan, mac] = Binding(mac, ip, vlan, port)

    def unbind(self, mac: "Mac | str", vlan: int) -> None:
        if self.configured.pop((vlan, Mac(mac)), None) is None:
            raise ConfigurationError("There is no such binding")

    def forget(self, port: "Port") -> None:
        """A port-channel is gone."""
        for table in (self.leases, self.configured, self._asked):
            for key in [k for k, v in table.items() if port in (v, getattr(v, "port", None))]:
                del table[key]

    def known(self, vlan: int, mac: Mac | None = None, ip: IPv4Address | None = None,
              port: "Port | None" = None) -> bool:
        return any(b.vlan == vlan and mac in (None, b.mac) and ip in (None, b.ip) and port in (None, b.port)
                   for b in (*self.bindings(), *self.configured.values()))

    def reset(self) -> None:
        self.leases.clear()
        self._asked.clear()
        self._rates.clear()

    # --- traffic -----------------------------------------------------------
    def admit(self, port: "Port | None", vlan: int, frame: Ethernet) -> tuple[Ethernet, Allowed | None] | None:
        """Check a frame. The answer is the frame to send on and which ports may have it, or None to drop it.

        ``port`` is None for a frame from the switch itself.
        """
        if frame.ethertype == ETH_ARP:
            return (frame, None) if port is None or self._arp_ok(port, vlan, frame) else None
        if frame.ethertype != ETH_IPV4:
            return frame, None
        if self.enabled and vlan in self.vlans:
            found = _dhcp(frame)
            if found:
                return self._dhcp(port, vlan, frame, *found)
        if port is not None and port.guard.verify_source and not self._source_ok(port, vlan, frame):
            return None
        return frame, None

    def _limit(self, port: "Port", what: str, limit: int | None, reason: str) -> bool:
        """True when the port sent too much, which shuts it."""
        now = self.bridge.device.clock.now
        rate = self._rates.setdefault((port, what), _Rate())
        if not rate.over(now, limit):
            return False
        self.bridge.device.emit("guard.rate", interface=port.name, what=what, count=rate.count, limit=limit)
        port.err_disable(reason)
        return True

    # --- DHCP snooping -----------------------------------------------------
    def _refuse(self, port: "Port", message: DhcpMessage, frame: Ethernet, why: str) -> None:
        self.counters["dropped"] += 1
        self.bridge.device.emit("snooping.dropped", interface=port.name, kind=KINDS[message.kind], mac=frame.src,
                                client=message.client_mac, reason=why)

    def _dhcp(self, port: "Port | None", vlan: int, frame: Ethernet, packet: IPv4, udp: UdpDatagram,
              message: DhcpMessage) -> tuple[Ethernet, Allowed | None] | None:
        key = vlan, message.client_mac
        if port and self._limit(port, "DHCP", port.guard.dhcp_rate, "dhcp-rate-limit"):
            return None
        from_server = message.kind in (OFFER, ACK, NAK)
        if port and not port.guard.dhcp_trust:
            why = "untrusted server" if from_server else \
                "relay information" if message.agent or message.relay_ip != UNSPECIFIED else \
                "address mismatch" if self.verify_mac and frame.src != message.client_mac else ""
            held = self.leases.get(key)
            if not why and message.kind in (RELEASE, DECLINE) and held and held.port is not port:
                why = "another port's address"
            if why:
                self._refuse(port, message, frame, why)
                return None
        self.counters["forwarded"] += 1
        if not from_server:
            if port:
                self._asked[key] = port
                if message.kind == RELEASE and not port.guard.dhcp_trust:
                    self.leases.pop(key, None)
                if self.agent and not port.guard.dhcp_trust:
                    message = replace(message, agent=agent_information(vlan, port.index, self.bridge.device.base_mac))
                    frame = _rebuild(frame, packet, udp, message)
            return frame, lambda p: p.guard.dhcp_trust
        client = self._asked.get(key)
        if message.kind == ACK and client and not client.guard.dhcp_trust and message.lease:
            self.leases[key] = Binding(message.client_mac, message.your_ip, vlan, client,
                                       self.bridge.device.clock.now + message.lease)
        if agent_switch(message.agent) == self.bridge.device.base_mac:
            frame = _rebuild(frame, packet, udp, replace(message, agent=b""))
        return frame, (lambda p: p is client) if client and client.is_up else None

    # --- ARP inspection and source guard -----------------------------------
    def _arp_ok(self, port: "Port", vlan: int, frame: Ethernet) -> bool:
        if vlan not in self.inspected or port.guard.arp_trust:
            return True
        if self._limit(port, "ARP", port.guard.arp_rate, "arp-inspection"):
            return False
        try:
            arp = Arp.decode(frame.payload)
        except PacketDecodeError:
            return False
        rules = self.arp_lists.get(self.arp_filters.get(vlan, ""))
        ruled = rules.check(arp.sender_ip, arp.sender_mac) if rules else None
        good = ruled if ruled is not None else self.known(vlan, arp.sender_mac, arp.sender_ip)
        self.arp_counters[vlan, "forwarded" if good else "dropped"] += 1
        if not good:
            self.bridge.device.emit(
                "arp.refused", interface=port.name, vlan=vlan, request=arp.op == ARP_REQUEST, mac=arp.sender_mac,
                ip=arp.sender_ip, target_mac=arp.target_mac, target_ip=arp.target_ip, by_list=ruled is False)
        return good

    def _source_ok(self, port: "Port", vlan: int, frame: Ethernet) -> bool:
        if _dhcp(frame):
            return True  # a device without an address yet has to be able to ask for one
        try:
            src = IPv4.decode(frame.payload).src
        except PacketDecodeError:
            return False
        return self.known(vlan, ip=src, port=port)


def _dhcp(frame: Ethernet) -> tuple[IPv4, UdpDatagram, DhcpMessage] | None:
    data = frame.payload
    if frame.ethertype != ETH_IPV4 or len(data) < 28 or data[9] != UDP:
        return None
    start = (data[0] & 15) * 4
    if data[start:start + 2] not in (b"\0\x43", b"\0\x44") or data[start + 2:start + 4] not in (b"\0\x43", b"\0\x44"):
        return None
    try:
        packet = IPv4.decode(data)
        if packet.is_fragment:
            return None
        udp = UdpDatagram.decode(packet.payload, packet.src, packet.dst)
        return packet, udp, DhcpMessage.decode(udp.payload)
    except PacketDecodeError:
        return None


def _rebuild(frame: Ethernet, packet: IPv4, udp: UdpDatagram, message: DhcpMessage) -> Ethernet:
    data = replace(udp, payload=message.encode()).encode(packet.src, packet.dst)
    return replace(frame, payload=replace(packet, payload=data).encode())
