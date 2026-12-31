"""Rapid spanning tree per VLAN (Rapid PVST+), following 802.1w.

Two switches agree on a new cable with a proposal and an agreement instead of
waiting out timers, a spare port takes over at once when the path to the root is
lost, and a silent neighbour is noticed after 3 missed hellos (6 seconds). Next
to an 802.1D switch, a port falls back to the old frames and timers.
"""
from __future__ import annotations

from dataclasses import replace

from .packets.stp import Bpdu
from .spanning_tree import FORWARD_DELAY, HELLO, MAX_AGE, Instance, StpPort

MIGRATE = 3.0  # how long a port listens before it takes the other end for a computer


class RapidPort(StpPort):
    def __init__(self, port) -> None:  # noqa: ANN001 - Port
        super().__init__(port)
        self.agreed = False  # the neighbour below says it is safe to forward
        self.agreeing = False  # we have told the neighbour above the same
        self.legacy = False  # an 802.1D switch is attached
        self.was_root_until = -1.0
        self.tc_until = -1.0
        self.since = port.device.clock.now  # when it came up, or last heard another switch


class RapidInstance(Instance):
    protocol = "rstp"
    port_type = RapidPort
    _previous_root: "StpPort | None" = None

    @property
    def _vector(self) -> tuple:
        return self.root, self.root_cost

    # --- roles and states --------------------------------------------------
    def _blocked_role(self, entry: StpPort) -> str:
        return "backup" if entry.info.bridge == self.id else "alternate"

    def recompute(self, added=()) -> None:  # noqa: ANN001 - list[Port]
        old_root = self._previous_root = self.root_port
        before = self._vector
        super().recompute(added)
        self._previous_root = None
        if self._vector > before:  # agreements were about better news than we now have
            for entry in self.ports.values():
                entry.agreed = False
        if old_root and old_root is not self.root_port:
            old_root.was_root_until = self.device.clock.now + FORWARD_DELAY

    def _apply(self, entry: StpPort) -> None:
        now = self.device.clock.now
        if entry.role in ("alternate", "backup"):
            entry.agreed = False
            if entry.state_timer:
                entry.state_timer.cancel()
            if entry.state != "blocking":
                self._set_state(entry, "blocking")
        elif entry.role == "root":
            entry.agreed = False
            if entry.state != "forwarding":
                for other in self.ports.values():  # the previous root port must close first
                    if other is not entry and (other.was_root_until > now or other is self._previous_root) \
                            and other.state != "blocking" and not other.edge:
                        self._set_state(other, "blocking")
                self._set_state(entry, "forwarding")
        else:
            entry.agreeing = False
            if entry.state != "forwarding" and (entry.edge or entry.agreed):
                self._set_state(entry, "forwarding")
            elif entry.state == "blocking" and not (entry.state_timer and entry.state_timer.active):
                entry.state_timer = self.device.clock.after(FORWARD_DELAY, self._set_state, entry, "learning")

    # --- topology changes --------------------------------------------------
    def _topology_changed(self, entry: StpPort | None = None) -> None:
        """Only a port that starts forwarding counts; losing one does not."""
        if entry is not None and entry.state == "forwarding":
            self.device.emit("stp.topology_change", vlan=self.vlan)
            self._spread_change(None)
            self._start_change(entry)

    def _spread_change(self, source: StpPort | None) -> None:
        self.tc_until = self.device.clock.now + 2 * HELLO
        for entry in self.ports.values():
            if entry is not source and not entry.edge:
                self.tree.bridge.flush(vlan=self.vlan, port=entry.port)
                if entry.role in ("root", "designated"):
                    self._start_change(entry)

    def _start_change(self, entry: StpPort) -> None:
        now = self.device.clock.now
        fresh = entry.tc_until <= now
        if fresh:
            entry.tc_until = now + 2 * HELLO
            self._announce(entry)

    # --- BPDUs -------------------------------------------------------------
    def _tick(self) -> None:
        self.timer = self.device.clock.after(HELLO, self._tick, background=True)
        now = self.device.clock.now
        for entry in list(self.ports.values()):
            if self.device.style.rapid and entry.role == "designated" and entry.state == "blocking" \
                    and not (entry.edge or entry.port.half_duplex) and now - entry.since >= MIGRATE:
                entry.edge = True  # nobody there speaks spanning tree, so it must be a computer
                self._apply(entry)
            if entry.role == "designated" or entry.role == "root" and entry.tc_until > now:
                self._announce(entry)

    def _announce(self, entry: StpPort, ack: bool = False, agreement: bool = False) -> None:
        age = 0.0
        if self.root_port and self.root_port.info:
            held = self.device.clock.now - self.root_port.heard_at
            age = self.root_port.info.age + held + 1
        if age >= MAX_AGE:
            return
        changing = entry.tc_until > self.device.clock.now
        bpdu = Bpdu(self.root, self.root_cost, self.id, entry.id, age, topology_change=changing, change_ack=ack)
        if entry.legacy:
            if entry.role == "root":
                if changing:
                    self._send(entry, Bpdu(tcn=True))
                return
        else:
            # a hub may hide several switches, and one agreement cannot speak for all of them
            waiting = (entry.role == "designated" and entry.state != "forwarding" and not entry.edge
                       and not entry.port.half_duplex)
            bpdu = replace(bpdu, rapid=True, role="alternate" if entry.role == "backup" else entry.role,
                           proposal=waiting, agreement=agreement, learning=entry.state != "blocking",
                           forwarding=entry.state == "forwarding")
        self._send(entry, bpdu)

    def receive(self, entry: StpPort, bpdu: Bpdu) -> None:
        entry.edge, entry.since = False, self.device.clock.now
        entry.legacy = not bpdu.rapid
        if bpdu.tcn:
            if entry.role == "designated":
                self._spread_change(entry)
                self._announce(entry, ack=True)
            return
        if bpdu.rapid and bpdu.role != "designated":
            self._neighbour_below(entry, bpdu)
        else:
            self._neighbour_above(entry, bpdu)
        # blocked ports ignore this, or the news would circle a ring for ever
        if bpdu.topology_change and entry.state != "blocking" and self.ports.get(entry.port) is entry:
            self._spread_change(entry)

    def _neighbour_below(self, entry: StpPort, bpdu: Bpdu) -> None:
        if entry.role == "designated" and bpdu.agreement and bpdu.root == self.root \
                and not entry.port.half_duplex \
                and bpdu.vector > self._mine(entry):
            entry.agreed = True
            self._apply(entry)

    def _neighbour_above(self, entry: StpPort, bpdu: Bpdu) -> None:
        held = entry.info.vector if entry.info else self._mine(entry)
        # unlike 802.1D, worse news from the same neighbour replaces what it said before
        same_sender = entry.info is not None and entry.info.vector[2:] == bpdu.vector[2:]
        if bpdu.vector >= held and not same_sender:
            if entry.role == "designated" and bpdu.vector > held:
                if bpdu.learning and entry.state != "blocking":
                    # it does not hear us, so close our side rather than risk a loop
                    self.device.emit("stp.dispute", vlan=self.vlan, interface=entry.port.name)
                    entry.agreed = False
                    self._set_state(entry, "blocking")
                    self._apply(entry)
                self._correct(entry)
            return
        if bpdu.age >= bpdu.max_age:
            return
        entry.info, entry.heard_at = bpdu, self.device.clock.now
        if entry.age_timer:
            entry.age_timer.cancel()
        entry.age_timer = self.device.clock.after(3 * HELLO, self._aged_out, entry, background=True)
        if bpdu.vector != held:
            entry.agreeing = False
            self.recompute()
        if bpdu.proposal and entry.role != "designated":
            if entry.role == "root" and not entry.agreeing:
                self._close_below(entry)
            entry.agreeing = True
            self._announce(entry, agreement=True)

    def _close_below(self, root: StpPort) -> None:
        """Before agreeing, stop forwarding towards switches that have not agreed with us."""
        for entry in list(self.ports.values()):
            if entry is not root and entry.role == "designated" and not entry.edge and not entry.agreed \
                    and entry.state != "blocking":
                self._set_state(entry, "blocking")
                self._apply(entry)
                self._announce(entry)
