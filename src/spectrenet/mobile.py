"""Mobile internet: towers, and modems that hold on to the strongest one while they move."""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any

from .addresses import BROADCAST_MAC, Mac
from .air import MATERIALS
from .clock import Timer
from .errors import ConfigurationError, InterfaceError
from .interfaces import Interface, Port
from .modems import Shaper
from .packets import Ethernet
from .plain import Learner, PlainDevice
from .wifi import XID

LOOK_EVERY = 1.0  # seconds
CLEARLY_BETTER = 3.0  # decibels, before a modem changes to another tower
SIGN_IN = 2.0  # seconds
BEST = -80.0  # dBm: closer to the tower does not make it any faster


@dataclass(frozen=True)
class Generation:
    down: float  # Mbit/s that one tower has for everybody
    up: float
    delay: float  # seconds each way
    jitter: float
    strength: float  # dBm at 100 metres
    limit: float  # dBm where it stops


GENERATIONS = {"4g": Generation(150.0, 50.0, 0.018, 0.008, -72.0, -120.0),
               "5g": Generation(900.0, 100.0, 0.007, 0.003, -78.0, -115.0)}


def generation(name: str) -> Generation:
    if name not in GENERATIONS:
        raise ConfigurationError(f"There is {' and '.join(GENERATIONS)}, not {name!r}")
    return GENERATIONS[name]


class CellTower(Learner, PlainDevice):
    """A mobile phone mast. ``uplink`` leads to the provider. Give it a place with ``net.place``."""

    kind = "tower"

    def __init__(self, name: str, kind: str = "4g") -> None:
        super().__init__(name)
        self.type, self.about = kind, generation(kind)
        self.uplink = self.add_port("uplink")
        self.members: "list[MobileModem]" = []
        self.down: Shaper | None = None
        self.up: Shaper | None = None

    @property
    def options(self) -> dict[str, Any]:
        return {"kind": self.type}

    @property
    def working(self) -> bool:
        return self.powered and self.uplink.is_up

    def attached(self) -> None:
        self.down = Shaper(self.clock, self.about.down, 1_000_000)
        self.up = Shaper(self.clock, self.about.up, 1_000_000)
        super().attached()

    def handle_frame(self, port: Port, frame: Ethernet) -> None:
        for modem in list(self.members):
            if frame.dst.is_group or frame.dst in modem.behind:
                modem.carry(frame, True)

    def status(self) -> str:
        out = [f"{self.type.upper()} tower, uplink {'up' if self.uplink.is_up else 'down'}, "
               f"{len(self.members)} connected"]
        return "\n".join([*out, *(f"{m.name:<12}{m.signal:.0f} dBm" for m in self.members)])


class MobileModem(PlainDevice):
    """Internet by mobile phone network. A router or one computer goes in ``lan``.

    It finds the strongest tower of its kind by itself, and changes to a better one on the way. How fast it
    is depends on the distance, on walls, and on who else uses the tower. A "5g" modem also takes 4G.
    """

    kind = "mobilemodem"

    def __init__(self, name: str, kind: str = "4g") -> None:
        super().__init__(name)
        self.type = kind
        generation(kind)
        self.lan = self.add_port("lan")
        self.tower: CellTower | None = None
        self.state = "no signal"
        self.signal = -math.inf
        self.moves = 0  # how often it changed tower
        self.behind: set[Mac] = set()  # whose traffic this is
        self._ready_at = 0.0
        self._timer: Timer | None = None
        self._last = {True: 0.0, False: 0.0}  # frames must not overtake each other

    @property
    def options(self) -> dict[str, Any]:
        return {"kind": self.type}

    @property
    def online(self) -> bool:
        return self.tower is not None and self.clock.now >= self._ready_at

    def attached(self) -> None:
        super().attached()
        self._look()

    def hears(self, tower: CellTower) -> float:
        """How strong a tower is here, in dBm."""
        air = self.network.air
        here, there = air.where(self), air.where(tower)
        metres = max(10.0, math.hypot(here[0] - there[0], here[1] - there[1]))
        walls = sum(MATERIALS[w.material][0] for w in air.walls if w.crosses(here, there))
        return tower.about.strength - 35 * math.log10(metres / 100) - walls

    def _look(self) -> None:
        if self._timer:
            self._timer.cancel()
        self._timer = None
        if not self.network:
            return
        self._timer = self.clock.after(LOOK_EVERY, self._look, background=True)
        if not self.powered:
            return
        kinds = ("4g", "5g") if self.type == "5g" else ("4g",)
        found = [(t.type == "5g", self.hears(t), t) for t in self.network.devices.values()
                 if isinstance(t, CellTower) and t.working and t.type in kinds]
        found = [f for f in found if f[1] >= f[2].about.limit]
        best = max(found, key=lambda f: f[:2], default=None)
        now = next((f for f in found if f[2] is self.tower), None)
        if best is None or now is None or best[0] > now[0] and best[1] > best[2].about.limit + CLEARLY_BETTER \
                or best[0] == now[0] and best[1] > now[1] + CLEARLY_BETTER:
            self._join(best[2] if best else None)
        self.signal = self.hears(self.tower) if self.tower else -math.inf

    def _join(self, tower: CellTower | None) -> None:
        old, self.tower = self.tower, tower
        if old is tower:
            return
        if old:
            old.members.remove(self)
            for mac in self.behind:
                old.mac_table.pop(mac, None)
        if not tower:
            self.state = "no signal"
            self.emit("mobile.lost", tower=old.name)
            return
        tower.members.append(self)
        self.state = f"connected to {tower.name}"
        if old:
            self.moves += 1
            self._ready_at = self.clock.now + 0.05  # the towers arrange it between them
            self.emit("mobile.moved", tower=tower.name, old=old.name)
        else:
            self._ready_at = self.clock.now + SIGN_IN
            self.emit("mobile.connected", tower=tower.name)
        for mac in self.behind:  # tell the provider's switches where we are now
            if tower.uplink.is_up:
                tower.uplink.send_frame(Ethernet(BROADCAST_MAC, mac, len(XID), XID))

    def rates(self) -> tuple[float, float]:
        """What is possible here right now, in Mbit/s, if nobody else uses the tower."""
        if not self.tower:
            return 0.0, 0.0
        about = self.tower.about
        part = max(0.02, min(1.0, (self.signal - about.limit) / (BEST - about.limit)))
        return about.down * part, about.up * part

    def carry(self, frame: Ethernet, down: bool) -> None:
        """Through the air, one way or the other."""
        tower, now = self.tower, self.clock.now
        if not tower or not self.online:
            self.emit("frame.dropped", interface=self.lan.name, reason="no mobile connection", raw=b"")
            return
        # a weak signal needs more of the tower's time for the same frame
        size, rate = len(frame.payload) + 18, self.rates()[0 if down else 1]
        shaper = tower.down if down else tower.up
        wait = shaper.take(round(size * shaper.rate / rate))
        if wait is None:
            self.emit("frame.dropped", interface=self.lan.name, reason="the tower is too busy", raw=b"")
            return
        wait += tower.about.delay + self.clock.random.random() * tower.about.jitter
        self._last[down] = arrives = max(now + wait, self._last[down])
        self.clock.after(arrives - now, self._arrived, frame, down, tower)

    def _arrived(self, frame: Ethernet, down: bool, tower: CellTower) -> None:
        if down and self.powered:
            self.lan.send_frame(frame)
        elif not down and tower.uplink.is_up:
            tower.uplink.send_frame(frame)

    def handle_frame(self, port: Port, frame: Ethernet) -> None:
        if not frame.src.is_group:
            self.behind.add(frame.src)
        self.carry(frame, False)

    def interface_changed(self, iface: Interface) -> None:
        super().interface_changed(iface)
        if not iface.is_up:
            self.behind.clear()

    def free_port(self) -> Port:
        if self.lan.link is None:
            return self.lan
        raise InterfaceError(f"{self.name} has one network socket, and it is taken")

    def power_off(self) -> None:
        self._join(None)
        super().power_off()
        self.behind.clear()

    def status(self) -> str:
        out = [f"{self.type.upper()} modem", f"Internet  {self.state}"]
        if self.tower:
            down, up = self.rates()
            out += [f"Signal    {self.signal:.0f} dBm from {self.tower.name} ({self.tower.type.upper()})",
                    f"Speed     up to {down:.0f} Mbit/s down, {up:.0f} up"]
        out.append(f"Socket    {'connected' if self.lan.is_up else 'nothing connected'}")
        return "\n".join(out)
