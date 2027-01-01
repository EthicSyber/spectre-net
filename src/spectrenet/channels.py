"""EtherChannel: several cables between two switches acting as one, set up by LACP.

Each bundled port is a ``Member`` of a ``PortChannel``. In "active" and "passive"
mode the two ends agree with LACP frames; in "on" mode they simply assume it.
"""
from __future__ import annotations

from typing import TYPE_CHECKING

from .addresses import Mac
from .clock import Timer
from .errors import ConfigurationError, InterfaceError, PacketDecodeError
from .interfaces import Port, PortChannel
from .packets import Ethernet
from .packets.lacp import (ACTIVE, AGGREGATE, COLLECTING, DEFAULTED, DISTRIBUTING, ETH_SLOW, SLOW_MAC, SYNC,
                           LacpInfo, Lacpdu)

if TYPE_CHECKING:
    from .bridge import Bridge

SLOW, FAST = 30.0, 1.0  # seconds between LACP frames when settled, and while negotiating
WAIT = 3.0  # how long a new port waits for a neighbour before giving up on LACP
LIFETIME = 90.0  # how long a silent neighbour is remembered
MAX_BUNDLED, MAX_MEMBERS, MAX_CHANNELS = 8, 16, 48
MODES = ("active", "passive", "on")
BALANCE = ("src-mac", "dst-mac", "src-dst-mac", "src-ip", "dst-ip", "src-dst-ip")
MUST_MATCH = {"switched": "layer 2 or routed", "mode": "trunk or access mode", "access_vlan": "access vlan",
              "native_vlan": "native vlan", "allowed_vlans": "trunk allowed vlans"}
GUARD_AGE, GUARD_PATIENCE = 5.0, 4.0


class Member:
    """One port's part in a channel.

    state: down, waiting (negotiating), standalone (no LACP neighbour, so an
    ordinary port), suspended (cannot join), standby (spare) or bundled.
    """

    def __init__(self, port: Port, channel: PortChannel, mode: str) -> None:
        self.port, self.channel, self.mode = port, channel, mode
        self.state = "down"
        self.reason = ""
        self.selected = False
        self.partner: LacpInfo | None = None
        self.view: LacpInfo = LacpInfo()  # what the neighbour believes about us
        self.sent: LacpInfo | None = None
        self.heard: tuple[Mac, float] | None = None  # the last BPDU sender, for the misconfiguration guard
        self.wait: Timer | None = None
        self.lifetime: Timer | None = None
        self.periodic: Timer | None = None

    @property
    def lacp(self) -> bool:
        return self.mode != "on"

    @property
    def waiting(self) -> bool:
        return self.wait is not None and self.wait.active

    def stop(self) -> None:
        for timer in (self.wait, self.lifetime, self.periodic):
            if timer:
                timer.cancel()
        self.partner, self.view, self.sent, self.heard = None, LacpInfo(), None, None
        self.selected = False


class Channels:
    """Every EtherChannel on one switch."""

    def __init__(self, bridge: "Bridge") -> None:
        self.bridge, self.device = bridge, bridge.device
        self.system_priority = 32768
        self.balance = "src-mac"
        self._mismatch: dict[PortChannel, float] = {}

    @property
    def all(self) -> list[PortChannel]:
        found = [i for i in self.device.interfaces.values() if isinstance(i, PortChannel)]
        return sorted(found, key=lambda c: c.number)

    # --- configuration -----------------------------------------------------
    def set_balance(self, method: str) -> None:
        if method not in BALANCE:
            raise ConfigurationError(f"Load balancing must be one of {', '.join(BALANCE)}")
        self.balance = method

    def set_system_priority(self, priority: int) -> None:
        self.system_priority = priority
        self.refresh()

    def set_port_priority(self, port: Port, priority: int) -> None:
        port.lacp_priority = priority
        self.refresh()

    def join(self, port: Port, number: int, mode: str) -> PortChannel:
        """Put a port in a channel, creating the channel with the port's settings if it is new."""
        if mode not in MODES:
            raise ConfigurationError(f"The channel mode must be one of {', '.join(MODES)}")
        if not port.physical:
            raise InterfaceError(f"{port.name} is itself a port-channel")
        if port.access.control != "force-authorized":
            raise ConfigurationError(f"Command rejected: {port.name} asks for logins (802.1X).")
        if port.security.enabled:
            raise ConfigurationError(f"Command rejected: port security is enabled on {port.name}.")
        if port.address or port.name in self.device.dhcp_clients:
            raise InterfaceError(f"Command rejected: {port.name} has an IP address.")
        name = f"Port-channel{number}"
        channel = self.device.interfaces.get(name)
        if channel is not None:
            others = [m for m in channel.members if m.port is not port]
            if any(m.lacp != (mode != "on") for m in others):
                raise InterfaceError("Command rejected: the interface can not be added to the channel group, "
                                     "because its members use another protocol.")
            if len(others) >= (MAX_MEMBERS if mode != "on" else MAX_BUNDLED):
                raise InterfaceError("Command rejected: the channel group is full.")
            if channel.switched != port.switched:
                raise InterfaceError(f"Command rejected ({channel.name}, {port.short}): Either port is L2 and "
                                     "port-channel is L3, or vice-versa")
        else:
            channel = self.device.create_interface(name)
            for setting in MUST_MATCH:
                setattr(channel, setting, getattr(port, setting))
        if port.member and port.member.channel is channel and port.member.mode == mode:
            return channel
        self.leave(port)
        port.member = Member(port, channel, mode)
        self.bridge.flush(port=port)
        if port.is_up:
            self._start(port.member)
        self.bridge.changed()
        return channel

    def leave(self, port: Port) -> None:
        member, port.member = port.member, None
        if member:
            member.stop()
            if member.state == "bundled":
                self._tell(member, "left")
            self._settle(member.channel)

    # --- keeping track -----------------------------------------------------
    def interface_changed(self, port: Port) -> None:
        member = port.member
        if member:
            if port.is_up:
                self._start(member)
            else:
                member.stop()
            self.evaluate(member.channel)

    def _start(self, member: Member) -> None:
        member.stop()
        if member.lacp:
            member.wait = self.device.clock.after(WAIT, self._gave_up, member)
            self._transmit(member)
            self._schedule(member)

    def _gave_up(self, member: Member) -> None:
        self.evaluate(member.channel)

    def _forget(self, member: Member) -> None:
        """The neighbour has gone quiet although the cable is still up."""
        self._start(member)
        self.evaluate(member.channel)

    def refresh(self) -> None:
        for channel in self.all:
            self.evaluate(channel)

    def evaluate(self, channel: PortChannel) -> None:
        """Decide what every member should be doing, and act on what changed."""
        before = {m: m.state for m in channel.members}
        self._select(channel)
        changed = [m for m, old in before.items() if m.state != old]
        for member in before:
            if member.lacp and member.port.is_up and member.sent and self._info(member) != member.sent:
                self._transmit(member)
        for member in changed:
            if member.state == "bundled":
                self._tell(member, "joined")
            elif before[member] == "bundled":
                self._tell(member, "left")
            if member.state == "suspended":
                self._tell(member, "suspended")
            self.bridge.flush(port=member.port)
        if changed:
            self._settle(channel)

    def _settle(self, channel: PortChannel) -> None:
        channel.refresh()
        self.bridge.changed()

    def _tell(self, member: Member, what: str) -> None:
        self.device.emit("channel." + what, interface=member.port.name, channel=member.channel.short,
                         reason=member.reason)

    def _select(self, channel: PortChannel) -> None:
        candidates = []
        own = (self.system_priority, self.device.base_mac.value)
        speed = next((m.port.speed for m in channel.members if m.port.is_up), 0)
        for member in channel.members:
            port, member.selected, member.reason = member.port, False, ""
            clash = next((text for name, text in MUST_MATCH.items()
                          if getattr(port, name) != getattr(channel, name)), None)
            if not port.is_up:
                member.state = "down"
            elif clash or port.speed != speed:
                member.state, member.reason = "suspended", f"{clash or 'speed'} mismatch"
            elif port.half_duplex:
                member.state, member.reason = "suspended", "half duplex"
            elif not member.lacp:
                member.state = "bundled"
            elif member.partner is None:
                member.state = "waiting" if member.waiting else "standalone" if port.switched else "suspended"
                member.reason = "" if port.switched else "no LACP neighbour"
            elif not member.partner.flags & AGGREGATE or member.partner.system_id == own:
                member.state, member.reason = "suspended", "the neighbour cannot aggregate"
            else:
                candidates.append(member)
        if not candidates:
            return
        # every cable must lead to the same channel on the same neighbour
        lead = next((m for m in candidates if m.state == "bundled"), candidates[0]).partner
        group = [m for m in candidates if (m.partner.system_id, m.partner.key) == (lead.system_id, lead.key)]
        for member in candidates:
            if member not in group:
                member.state, member.reason = "suspended", "it leads to a different neighbour"
        ours = own < lead.system_id  # the better system chooses which ports are spare
        group.sort(key=lambda m: (m.port.lacp_priority, m.port.index + 1) if ours else m.partner.port_id)
        for place, member in enumerate(group):
            if place >= MAX_BUNDLED:
                member.state = "standby"
                continue
            member.selected = True
            sees_us = (member.view.system_id, member.view.port, member.view.key) == \
                (own, member.port.index + 1, channel.number)
            member.state = "bundled" if member.partner.flags & SYNC and sees_us else "waiting"

    # --- LACP frames -------------------------------------------------------
    def _info(self, member: Member) -> LacpInfo:
        flags = AGGREGATE | (ACTIVE if member.mode == "active" else 0)
        if member.selected:
            flags |= SYNC
        if member.state == "bundled":
            flags |= COLLECTING | DISTRIBUTING
        if member.partner is None:
            flags |= DEFAULTED
        return LacpInfo(self.system_priority, self.device.base_mac.value, member.channel.number,
                        member.port.lacp_priority, member.port.index + 1, flags)

    def _transmit(self, member: Member) -> None:
        """Passive ports speak only to an active neighbour."""
        if member.mode == "passive" and not (member.partner and member.partner.flags & ACTIVE):
            return
        member.sent = self._info(member)
        payload = Lacpdu(member.sent, member.partner or LacpInfo()).encode()
        member.port.send_frame(Ethernet(SLOW_MAC, member.port.mac, ETH_SLOW, payload))

    def _schedule(self, member: Member) -> None:
        if member.periodic:
            member.periodic.cancel()
        pause = FAST if member.state == "waiting" or member.waiting else SLOW
        member.periodic = self.device.clock.after(pause, self._tick, member, background=True)

    def _tick(self, member: Member) -> None:
        self._transmit(member)
        self._schedule(member)

    def receive(self, port: Port, frame: Ethernet) -> None:
        member = port.member
        if not member or not member.lacp:
            return
        try:
            pdu = Lacpdu.decode(frame.payload)
        except PacketDecodeError as exc:
            self.device.emit("frame.dropped", interface=port.name, reason=str(exc), raw=b"")
            return
        if member.mode == "passive" and not pdu.actor.flags & ACTIVE:
            return
        first = member.partner is None
        member.partner, member.view = pdu.actor, pdu.partner
        if member.wait:
            member.wait.cancel()
        if member.lifetime:
            member.lifetime.cancel()
        member.lifetime = self.device.clock.after(LIFETIME, self._forget, member, background=True)
        count = member.port.counters["tx_packets"]
        self.evaluate(member.channel)
        if port.member is member and port.counters["tx_packets"] == count:
            mine, seen = self._info(member), member.view
            if first or (mine.system_id, mine.port, mine.key, mine.flags & SYNC) != \
                    (seen.system_id, seen.port, seen.key, seen.flags & SYNC):
                self._transmit(member)  # put the neighbour right about us
        self._schedule(member)

    # --- "on" mode has no handshake, so watch for a neighbour that is not bundling ---
    def guard(self, member: Member, frame: Ethernet) -> bool:
        """Note who sent this BPDU. False once the channel has been shut down."""
        now, channel = self.device.clock.now, member.channel
        member.heard = frame.src, now
        senders = {m.heard[0] for m in channel.bundled if m.heard and now - m.heard[1] <= GUARD_AGE}
        if len(senders) < 2:
            self._mismatch.pop(channel, None)
        elif now - self._mismatch.setdefault(channel, now) >= GUARD_PATIENCE:
            del self._mismatch[channel]
            self.device.emit("channel.misconfig", interface=channel.name)
            channel.err_disable("channel-misconfig")
            return False
        return True
