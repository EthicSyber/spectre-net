"""Gateway failover: several routers share one address, and another takes over when the one in charge fails.

HSRP is Cisco's own protocol and VRRP the open standard. Computers keep the
same gateway, because its MAC address moves along with the IP address.
"""
from __future__ import annotations

from ipaddress import IPv4Address
from typing import TYPE_CHECKING, Any

from .addresses import BROADCAST_MAC, UNSPECIFIED, Mac
from .clock import Timer
from .errors import ConfigurationError, NetworkError, PacketError
from .packets import ARP_REQUEST, ETH_ARP, Arp, IPv4
from .packets.gateways import HSRP_GROUP, HSRP_PORT, VRRP, VRRP_GROUP, HsrpMessage, VrrpMessage

if TYPE_CHECKING:
    from .devices import CiscoDevice
    from .interfaces import Interface


class SharedGateway:
    """One group on one interface, as this router sees it."""

    protocol = ""
    idle, leading = "", ""  # the names of its first and last state

    def __init__(self, iface: "Interface", number: int) -> None:
        self.iface, self.number = iface, number
        self.device = iface.device
        self.ip: IPv4Address | None = None
        self.priority = 100
        self.preempt = False
        self.tracks: dict[str, int] = {}  # interface name or track number: how much priority its failure costs
        self.name = ""
        self.state = self.idle
        self.since = 0.0
        self.changes = 0
        self._timers: dict[str, Timer] = {}

    @property
    def mac(self) -> Mac:
        raise NotImplementedError

    @property
    def base(self) -> int:
        return self.priority

    @property
    def current(self) -> int:
        """The priority after taking off what failed."""
        lost = sum(cost for what, cost in self.tracks.items() if not self.device.gateways.working(what))
        return max(0 if self.protocol == "HSRP" else 1, self.base - lost)

    @property
    def rank(self) -> tuple[int, IPv4Address]:
        return self.current, self.iface.ip or UNSPECIFIED

    @property
    def ready(self) -> bool:
        return self.ip is not None and self.iface.is_up and self.iface.ip is not None

    def _after(self, name: str, seconds: float, action: Any) -> None:
        self._cancel(name)
        self._timers[name] = self.device.clock.after(seconds, action, background=True)

    def _cancel(self, *names: str) -> None:
        for name in names or tuple(self._timers):
            timer = self._timers.pop(name, None)
            if timer:
                timer.cancel()

    def left(self, name: str) -> float:
        """Seconds until a timer fires."""
        timer = self._timers.get(name)
        return max(0.0, timer.when / 1e9 - self.device.clock.now) if timer and timer.active else 0.0

    def _enter(self, state: str) -> None:
        if state == self.state:
            return
        old, self.state, self.since = self.state, state, self.device.clock.now
        self.changes += 1
        if state == self.leading:
            self.iface.virtual[self.mac] = self.ip
            # a gratuitous ARP from the shared MAC address shows every switch where it lives now
            self.iface.send(BROADCAST_MAC, ETH_ARP,
                            Arp(ARP_REQUEST, self.mac, self.ip, Mac(0), self.ip).encode(), self.mac)
        elif old == self.leading:
            self.iface.virtual.pop(self.mac, None)
        self.device.emit("gateway.state", interface=self.iface.name, protocol=self.protocol, group=self.number,
                         old=old, new=state)

    def sync(self) -> None:
        """Call after any change of interfaces or settings."""
        if self.ready and self.state == self.idle:
            self.start()
        elif not self.ready and self.state != self.idle:
            self.stop()
        elif self.state == self.leading and self.iface.virtual.get(self.mac) != self.ip:
            self.iface.virtual[self.mac] = self.ip

    def start(self) -> None:
        raise NotImplementedError

    def stop(self) -> None:
        self._cancel()
        self._enter(self.idle)


class Hsrp(SharedGateway):
    protocol, idle, leading = "HSRP", "Init", "Active"

    def __init__(self, iface: "Interface", number: int) -> None:
        super().__init__(iface, number)
        self.hello, self.hold = 3, 10
        self.active: tuple[int, IPv4Address] | None = None  # priority and address of the other routers
        self.standby: tuple[int, IPv4Address] | None = None

    @property
    def mac(self) -> Mac:
        return Mac(0x00000C07AC00 + self.number)

    def start(self) -> None:
        self._enter("Listen")
        self._after("active", self.hold, self._active_gone)
        self._after("standby", self.hold, self._standby_gone)

    def stop(self) -> None:
        if self.state == "Active" and self.iface.is_up:
            self._send(HsrpMessage.RESIGN)
        self.active = self.standby = None
        super().stop()

    def _send(self, op: int = HsrpMessage.HELLO) -> None:
        message = HsrpMessage(op, self.state, self.hello, self.hold, self.current, self.number, self.ip)
        try:
            self.device.stack.send_udp(HSRP_PORT, message.encode(), HSRP_GROUP, HSRP_PORT, src=self.iface.ip,
                                       interface=self.iface, ttl=1, dscp=48,
                                       mac=self.mac if self.state == "Active" else None)
        except NetworkError as exc:
            self.device.stack.drop(str(exc), dst=HSRP_GROUP)

    def _hello(self) -> None:
        self._send()
        self._after("hello", self.hello, self._hello)

    def _become(self, state: str) -> None:
        self._enter(state)
        if state in ("Speak", "Standby", "Active"):
            self._hello()
        else:
            self._cancel("hello")
        if state == "Active":
            self.active = None
            self._cancel("active")
        if state == "Standby":
            self.standby = None
            self._cancel("standby")
            if self.active is None:
                self._become("Active")
                self._after("standby", self.hold, self._standby_gone)

    def _active_gone(self) -> None:
        self.active = None
        self._cancel("active")
        if self.state == "Listen":
            self._after("standby", self.hold, self._standby_gone)
            self._become("Speak")
        elif self.state == "Standby":
            self._become("Active")
            self._after("standby", self.hold, self._standby_gone)

    def _standby_gone(self) -> None:
        self.standby = None
        self._cancel("standby")
        if self.state == "Listen":
            self._after("standby", self.hold, self._standby_gone)
            self._become("Speak")
        elif self.state == "Speak":
            self._become("Standby")

    def _take_over(self) -> None:
        self._send(HsrpMessage.COUP)
        self._become("Active")
        self._after("standby", self.hold, self._standby_gone)

    def heard(self, message: HsrpMessage, ip: IPv4Address) -> None:
        if message.ip != self.ip and message.ip != UNSPECIFIED:
            self.device.emit("gateway.mismatch", interface=self.iface.name, protocol="HSRP", group=self.number, ip=ip,
                             theirs=message.ip, ours=self.ip)
        them = message.priority, ip
        if message.op == HsrpMessage.RESIGN:
            if self.active and self.active[1] == ip:
                self._active_gone()
        elif message.op == HsrpMessage.COUP:
            if self.state == "Active" and them > self.rank:
                self._send(HsrpMessage.RESIGN)
                self.active = them
                self._after("active", message.hold, self._active_gone)
                self._after("standby", self.hold, self._standby_gone)
                self._become("Speak")
        elif message.state == "Active":
            self._heard_active(message, them)
        elif message.state in ("Standby", "Speak"):
            self._heard_other(message, them)

    def _heard_active(self, message: HsrpMessage, them: tuple[int, IPv4Address]) -> None:
        if self.state == "Active":
            if them < self.rank:
                self._send()  # two in charge at once: the better one stays
                return
            self._after("standby", self.hold, self._standby_gone)
            self._become("Speak")
        elif self.preempt and them[0] < self.current and self.state != "Init":
            self._take_over()
            return
        if self.standby and self.standby[1] == them[1]:
            self.standby = None
        self.active = them
        self._after("active", message.hold, self._active_gone)

    def _heard_other(self, message: HsrpMessage, them: tuple[int, IPv4Address]) -> None:
        if self.active and self.active[1] == them[1]:  # it stepped down
            self._active_gone()
        if them < self.rank:
            if message.state == "Standby" and self.state == "Active":
                self.standby = them
                self._after("standby", message.hold, self._standby_gone)
            elif message.state == "Standby" and self.state == "Listen":
                self._become("Speak")
                self._after("standby", self.hold, self._standby_gone)
            return
        if self.state in ("Speak", "Standby"):
            self._become("Listen")
        if message.state == "Standby" or self.state == "Listen":
            self.standby = them if message.state == "Standby" else self.standby
            self._after("standby", message.hold, self._standby_gone)


class Vrrp(SharedGateway):
    protocol, idle, leading = "VRRP", "Init", "Master"

    def __init__(self, iface: "Interface", number: int) -> None:
        super().__init__(iface, number)
        self.preempt = True
        self.interval = 1
        self.master: tuple[int, IPv4Address] | None = None

    @property
    def mac(self) -> Mac:
        return Mac(0x00005E000100 + self.number)

    @property
    def base(self) -> int:
        return 255 if self.ip is not None and self.ip == self.iface.ip else self.priority

    @property
    def skew(self) -> float:
        return (256 - self.current) / 256

    @property
    def down_after(self) -> float:
        return 3 * self.interval + self.skew

    def start(self) -> None:
        if self.base == 255:
            self._lead()
        else:
            self._follow()

    def stop(self) -> None:
        if self.state == "Master" and self.iface.is_up:
            self._send(0)
        self.master = None
        super().stop()

    def _follow(self) -> None:
        self._cancel("advert")
        self._enter("Backup")
        self._after("down", self.down_after, self._lead)

    def _lead(self) -> None:
        self._cancel("down")
        self.master = None
        self._enter("Master")
        self._advertise()

    def _advertise(self) -> None:
        self._send(self.current)
        self._after("advert", self.interval, self._advertise)

    def _send(self, priority: int) -> None:
        message = VrrpMessage(self.number, priority, self.interval, self.ip)
        try:
            self.device.stack.send(VRRP, message.encode(), VRRP_GROUP, src=self.iface.ip, interface=self.iface,
                                   ttl=255, dscp=48, mac=self.mac)
        except NetworkError as exc:
            self.device.stack.drop(str(exc), dst=VRRP_GROUP)

    def heard(self, message: VrrpMessage, ip: IPv4Address) -> None:
        if message.interval != self.interval or message.ip != self.ip:
            self.device.emit("gateway.mismatch", interface=self.iface.name, protocol="VRRP", group=self.number, ip=ip,
                             theirs=message.ip, ours=self.ip)
            if message.interval != self.interval:
                return
        them = message.priority, ip
        if message.priority == 0:  # the master is leaving
            if self.state == "Master":
                self._advertise()
            else:
                self._after("down", self.skew, self._lead)
        elif self.state == "Master":
            if them > self.rank:
                self.master = them
                self._follow()
        elif not self.preempt or message.priority >= self.current:
            self.master = them
            self._after("down", self.down_after, self._lead)


KINDS = {"HSRP": Hsrp, "VRRP": Vrrp}


class Gateways:
    """All shared gateways of one device, and the interfaces they keep an eye on."""

    def __init__(self, device: "CiscoDevice") -> None:
        self.device = device
        self.tracked: dict[int, str] = {}  # "track 1 interface g0/1 line-protocol"
        self._socket: Any = None

    @property
    def all(self) -> list[SharedGateway]:
        return [g for iface in self.device.interfaces.values() for _, g in sorted(iface.gateways.items())]

    def group(self, iface: "Interface", protocol: str, number: int) -> Any:
        """Find a group, or start one."""
        key = protocol, number
        if key not in iface.gateways:
            low, high = (0, 255) if protocol == "HSRP" else (1, 255)
            if not low <= number <= high:
                raise ConfigurationError(f"{protocol} groups go from {low} to {high}")
            iface.gateways[key] = KINDS[protocol](iface, number)
            self._listen()
        return iface.gateways[key]

    def _listen(self) -> None:
        stack = self.device.stack
        if self._socket is None:
            self._socket = stack.udp_open(HSRP_PORT, self._hsrp)
            stack.protocols[VRRP] = self._vrrp
            stack.groups |= {HSRP_GROUP, VRRP_GROUP}

    def set_ip(self, group: SharedGateway, ip: IPv4Address | None) -> None:
        iface = group.iface
        if ip is not None:
            if iface.address and ip not in iface.address.network:
                raise ConfigurationError("Address is not within a subnet on this interface")
            if group.protocol == "HSRP" and ip == iface.ip:
                raise ConfigurationError("Address already assigned to this interface")
        if group.ip != ip:
            if group.state == group.leading:
                group.stop()
            group.ip = ip
        group.sync()

    def remove(self, group: SharedGateway) -> None:
        if group.state != group.idle:
            group.stop()
        group.iface.gateways.pop((group.protocol, group.number), None)

    def working(self, what: str) -> bool:
        """Whether something tracked is up."""
        name = self.tracked.get(int(what), "") if what.isdigit() else what
        iface = self.device.interfaces.get(name)
        return iface is not None and iface.is_up

    def sync(self) -> None:
        if self.device.network:
            for group in self.all:
                group.sync()

    def reset(self) -> None:
        for group in self.all:
            group._cancel()
            group.iface.virtual.pop(group.mac, None)
            group.state = group.idle

    def _hsrp(self, data: bytes, src: IPv4Address, sport: int, iface: "Interface | None") -> None:
        try:
            message = HsrpMessage.decode(data)
        except PacketError:
            return
        group = iface and iface.gateways.get(("HSRP", message.group))
        if group and group.state != group.idle and src != iface.ip:
            group.heard(message, src)

    def _vrrp(self, packet: IPv4, iface: "Interface | None") -> None:
        message = VrrpMessage.decode(packet.payload)
        group = iface and iface.gateways.get(("VRRP", message.group))
        if group and group.state != group.idle and packet.ttl == 255 and packet.src != iface.ip:
            group.heard(message, packet.src)
