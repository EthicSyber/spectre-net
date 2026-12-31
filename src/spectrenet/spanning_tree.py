"""Per-VLAN spanning tree (PVST+), following the 802.1D-1998 rules and timers.

A port takes 30 seconds (listening, then learning) to start forwarding, unless
it is an edge port with PortFast. Losing a neighbour's hellos takes 20 seconds
to notice. ``rapid`` holds the faster 802.1w version, "rapid-pvst".
"""
from __future__ import annotations

from dataclasses import replace
from typing import TYPE_CHECKING

from .clock import Timer
from .errors import ConfigurationError
from .interfaces import Port
from .packets import Ethernet
from .packets.stp import IEEE_MAC, PVST_MAC, Bpdu, BridgeId

if TYPE_CHECKING:
    from .bridge import Bridge

MODES = ("pvst", "rapid-pvst")
COSTS = ((20_000, 1), (10_000, 2), (2_000, 3), (1_000, 4), (800, 5), (600, 6), (500, 7), (400, 8), (300, 9),
         (200, 12), (100, 19))  # megabits per second, short path cost
HELLO, FORWARD_DELAY, MAX_AGE = 2.0, 15.0, 20.0
HOLD = 1.0


APPLY_ORDER = {"alternate": 0, "backup": 0, "root": 1, "designated": 2}  # block before opening


class StpPort:
    def __init__(self, port: Port) -> None:
        self.port = port
        self.role = "designated"
        self.state = "blocking"
        self.edge = port.portfast and (port.mode == "access" or port.portfast_trunk)
        self.info: Bpdu | None = None  # the better BPDU heard here, if any
        self.corrected: tuple | None = None  # what we last answered worse news with, and when
        self.heard_at = 0.0
        self.age_timer: Timer | None = None
        self.state_timer: Timer | None = None

    @property
    def cost(self) -> int:
        if self.port.stp_cost is not None:
            return self.port.stp_cost
        return next((cost for speed, cost in COSTS if self.port.speed >= speed * 1_000_000), 100)

    @property
    def id(self) -> int:
        return self.port.stp_priority << 8 | self.port.index + 1

    def stop(self) -> None:
        for timer in (self.age_timer, self.state_timer):
            if timer:
                timer.cancel()


class Instance:
    """The spanning tree for one VLAN on one switch."""

    protocol = "ieee"
    port_type = StpPort

    def __init__(self, tree: "SpanningTree", vlan: int) -> None:
        self.tree, self.vlan = tree, vlan
        self.device = tree.bridge.device
        self.ports: dict[Port, StpPort] = {}
        self.root: BridgeId = self.id
        self.root_cost = 0
        self.root_port: StpPort | None = None
        self.tc_until = -1.0
        self.tcn_pending = False
        self.timer = self.device.clock.after(HELLO, self._tick, background=True)

    @property
    def priority(self) -> int:
        return self.tree.priorities.get(self.vlan, 32768)

    @property
    def id(self) -> BridgeId:
        return self.priority + self.vlan, self.device.base_mac.value

    @property
    def is_root(self) -> bool:
        return self.root_port is None

    # --- which ports take part ---------------------------------------------
    def sync(self, wanted: list[Port]) -> None:
        for port in [p for p in self.ports if p not in wanted]:
            gone = self.ports.pop(port)
            gone.stop()
            if gone.state == "forwarding" and not gone.edge:
                self._topology_changed()
        added = [port for port in wanted if port not in self.ports]
        for port in added:
            self.ports[port] = self.port_type(port)
        self.recompute(added)

    def stop(self) -> None:
        self.timer.cancel()
        for entry in self.ports.values():
            entry.stop()

    # --- the algorithm -----------------------------------------------------
    def _mine(self, entry: StpPort) -> tuple:
        """What we would announce on this port."""
        return self.root, self.root_cost, self.id, entry.id

    def recompute(self, added: "list[Port] | tuple" = ()) -> None:
        before = (self.root, self.root_cost)
        was_root = self.root_port is None
        options = [((e.info.root, e.info.cost + e.cost, e.info.bridge, e.info.port, e.id), e)
                   for e in self.ports.values() if e.info and e.info.root < self.id]
        if options:
            best, self.root_port = min(options, key=lambda o: o[0])
            self.root, self.root_cost = best[0], best[1]
        else:
            self.root, self.root_cost, self.root_port = self.id, 0, None
        if self.is_root:
            if self.tcn_pending:
                self.tcn_pending, self.tc_until = False, self.device.clock.now + MAX_AGE + FORWARD_DELAY
            if not was_root:
                self.device.emit("stp.root", vlan=self.vlan, root="this bridge")
        elif was_root or before[0] != self.root:
            self.device.emit("stp.root", vlan=self.vlan, root=f"{self.root[0]}.{self.root[1]:012x}")
        announce = []
        for entry in self.ports.values():
            old = entry.role
            if entry is self.root_port:
                entry.role = "root"
            elif entry.info and entry.info.vector < self._mine(entry):
                entry.role = self._blocked_role(entry)
            else:
                entry.role, entry.info = "designated", None
                if entry.age_timer:
                    entry.age_timer.cancel()
                if old != "designated" or entry.port in added or before != (self.root, self.root_cost):
                    announce.append(entry)
        for entry in sorted(self.ports.values(), key=lambda e: APPLY_ORDER[e.role]):
            self._apply(entry)
        for entry in announce:
            self._announce(entry)

    def _blocked_role(self, entry: StpPort) -> str:
        return "alternate"

    def _apply(self, entry: StpPort) -> None:
        if entry.role == "alternate":
            if entry.state != "blocking":
                self._set_state(entry, "blocking")
        elif entry.state == "blocking":
            if entry.edge and entry.role == "designated":
                self._set_state(entry, "forwarding")
            else:
                self._set_state(entry, "listening")

    def _set_state(self, entry: StpPort, state: str) -> None:
        old, entry.state = entry.state, state
        if entry.state_timer:
            entry.state_timer.cancel()
        if state in ("listening", "learning"):
            following = {"listening": "learning", "learning": "forwarding"}[state]
            entry.state_timer = self.device.clock.after(
                FORWARD_DELAY, self._set_state, entry, following)
        if state == "blocking":
            self.tree.bridge.flush(vlan=self.vlan, port=entry.port)
        self.device.emit("stp.state", vlan=self.vlan, interface=entry.port.name, role=entry.role, state=state)
        if "forwarding" in (old, state):
            if not entry.edge:
                self._topology_changed(entry)
            svi = self.device.interfaces.get(f"Vlan{self.vlan}")
            if svi:
                svi.refresh()

    # --- topology changes --------------------------------------------------
    @property
    def changing(self) -> bool:
        return self.device.clock.now < self.tc_until

    def _topology_changed(self, entry: StpPort | None = None) -> None:
        self.device.emit("stp.topology_change", vlan=self.vlan)
        if self.is_root:
            self.tc_until = self.device.clock.now + MAX_AGE + FORWARD_DELAY
        elif not self.tcn_pending:  # once is enough; the hello timer repeats it until it is acknowledged
            self.tcn_pending = True
            self._send(self.root_port, Bpdu(tcn=True))

    def _tick(self) -> None:
        self.timer = self.device.clock.after(HELLO, self._tick, background=True)
        if self.changing:
            self.tree.bridge.flush(vlan=self.vlan, older_than=FORWARD_DELAY)
        if self.is_root:
            self._announce_all()
        elif self.tcn_pending:
            self._send(self.root_port, Bpdu(tcn=True))

    # --- BPDUs -------------------------------------------------------------
    def _announce_all(self) -> None:
        for entry in list(self.ports.values()):
            if entry.role == "designated":
                self._announce(entry)

    def _announce(self, entry: StpPort, ack: bool = False) -> None:
        age = 0.0
        if self.root_port and self.root_port.info:
            # the time we have held the news counts, or a dead root would live on by hearsay
            age = self.root_port.info.age + self.device.clock.now - self.root_port.heard_at + 1
            if age >= MAX_AGE:
                return
        self._send(entry, Bpdu(self.root, self.root_cost, self.id, entry.id, age,
                               topology_change=self.changing, change_ack=ack))

    def _send(self, entry: StpPort | None, bpdu: Bpdu) -> None:
        if entry is None or not entry.port.is_up:
            return
        port, tag = entry.port, None
        if port.mode == "trunk" or self.vlan != port.access_vlan:
            bpdu = replace(bpdu, vlan=self.vlan)
            tag = None if port.mode == "trunk" and self.vlan == port.native_vlan else self.vlan
        payload = bpdu.encode()
        port.send_frame(Ethernet(IEEE_MAC if bpdu.vlan is None else PVST_MAC, port.mac,
                                 len(payload), payload, tag))

    def receive(self, entry: StpPort, bpdu: Bpdu) -> None:
        if bpdu.rapid:
            return  # an 802.1D switch does not understand these; the neighbour falls back to ours
        entry.edge = False  # a switch is attached, so this is not an edge port after all
        if bpdu.tcn:
            if entry.role == "designated":
                self._topology_changed()
                self._announce(entry, ack=True)
            return
        held = entry.info.vector if entry.info else self._mine(entry)
        if bpdu.vector > held:
            if entry.role == "designated":
                self._correct(entry)
            return
        if bpdu.vector == held and entry.info is None:
            return
        if bpdu.age >= bpdu.max_age:
            return
        entry.info, entry.heard_at = bpdu, self.device.clock.now
        if entry.age_timer:
            entry.age_timer.cancel()
        entry.age_timer = self.device.clock.after(
            bpdu.max_age - bpdu.age, self._aged_out, entry, background=True)
        if bpdu.vector != held:
            self.recompute()
        if entry is self.root_port:
            if bpdu.change_ack:
                self.tcn_pending = False
            if bpdu.topology_change:
                self.tc_until = self.device.clock.now + 2 * HELLO
                self.tree.bridge.flush(vlan=self.vlan, older_than=FORWARD_DELAY)
            else:
                self.tc_until = -1.0
            self._announce_all()

    def _correct(self, entry: StpPort) -> None:
        """Answer worse news with ours, but not over and over: real switches hold back for a second too."""
        now, news = self.device.clock.now, self._mine(entry)
        if entry.corrected is None or entry.corrected[0] != news or now - entry.corrected[1] >= HOLD:
            entry.corrected = news, now
            self._announce(entry)

    def _aged_out(self, entry: StpPort) -> None:
        entry.info = None
        self.recompute()


class SpanningTree:
    def __init__(self, bridge: "Bridge") -> None:
        self.bridge = bridge
        self.mode = "pvst"
        self.priorities: dict[int, int] = {}
        self.disabled: set[int] = set()
        self.instances: dict[int, Instance] = {}

    def set_priority(self, vlan: int, priority: int) -> None:
        if priority % 4096 or not 0 <= priority <= 61440:
            raise ConfigurationError("Bridge priority must be a multiple of 4096, from 0 to 61440")
        self.priorities[vlan] = priority
        if priority == 32768:  # nothing special
            del self.priorities[vlan]
        if vlan in self.instances:
            instance = self.instances[vlan]
            if instance.is_root:
                instance.root = instance.id
            instance.recompute()
            instance._announce_all()

    def set_mode(self, mode: str) -> None:
        """Switch between "pvst" and "rapid-pvst". Every port starts again."""
        if mode not in MODES:
            raise ConfigurationError(f"The spanning tree mode must be one of {', '.join(MODES)}")
        if mode != self.mode:
            self.mode = mode
            self.reset()
            self.bridge.flush()
            self.bridge.changed()

    def set_enabled(self, vlan: int, enabled: bool) -> None:
        (self.disabled.discard if enabled else self.disabled.add)(vlan)
        self.bridge.changed()

    def sync(self) -> None:
        from .rapid import RapidInstance
        bridge = self.bridge
        kind = RapidInstance if self.mode == "rapid-pvst" else Instance
        wanted = {v for v in bridge.vlans if bridge.usable(v) and v not in self.disabled
                  } if bridge.device.powered else set()
        for vlan in [v for v in self.instances if v not in wanted]:
            self.instances.pop(vlan).stop()
        for vlan in sorted(wanted):
            if vlan not in self.instances:
                self.instances[vlan] = kind(self, vlan)
            self.instances[vlan].sync([p for p in bridge.ports if p.is_up and p.carries(vlan)
                                       and not p.wireless])

    def reset(self) -> None:
        for instance in self.instances.values():
            instance.stop()
        self.instances.clear()

    def state(self, port: Port, vlan: int) -> str:
        if vlan in self.disabled or port.wireless:  # nothing beyond the radio can make a loop
            return "forwarding"
        instance = self.instances.get(vlan)
        entry = instance.ports.get(port) if instance else None
        return entry.state if entry else "blocking"

    def forwarding(self, port: Port, vlan: int) -> bool:
        return self.state(port, vlan) == "forwarding"

    def receive(self, port: Port, bpdu: Bpdu, tag: int | None) -> None:
        if port.bpduguard:
            self.bridge.device.emit("stp.bpduguard", interface=port.name)
            port.err_disable("bpduguard")
            return
        if port.mode == "access":
            vlan = tag if tag is not None and port.carries(tag) else port.access_vlan
        else:
            vlan = tag or port.native_vlan
            if bpdu.vlan not in (None, vlan):
                self.bridge.device.emit("stp.native_mismatch", interface=port.name,
                                        local=vlan, remote=bpdu.vlan)
                return
        instance = self.instances.get(vlan)
        if instance and port in instance.ports:
            instance.receive(instance.ports[port], bpdu)
