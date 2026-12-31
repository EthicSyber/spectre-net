"""Modems, and the provider's box at the other end of the line: cable, DSL and fibre."""
from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from .clock import NS, Timer
from .errors import ConfigurationError, InterfaceError
from .interfaces import Interface, Port
from .packets import Ethernet
from .plain import Learner, PlainDevice

if TYPE_CHECKING:
    from .clock import Clock

MBIT = 1_000_000


@dataclass(frozen=True)
class Kind:
    """What one sort of line is like."""

    modem: str  # what people call the box at home, and the provider's
    head: str
    medium: str
    steps: tuple[tuple[str, float], ...]  # what happens before it is online, and how many seconds that takes
    delay_down: float  # seconds that the line adds on the way
    delay_up: float
    waiting: int  # bytes that the modem holds when more is sent than fits
    down: float  # an ordinary subscription, in Mbit/s
    up: float
    shared: tuple[float, float] | None = None  # what all homes on one head end share


LINES = {
    "cable": Kind("cable modem", "CMTS", "coax", (("searching for a channel", 6.0), ("ranging", 3.0),
                                                 ("getting its settings", 4.0)), 0.002, 0.006, 256_000, 250.0, 25.0,
                  (1000.0, 100.0)),
    "dsl": Kind("DSL modem", "DSLAM", "phone wire", (("handshake", 5.0), ("training", 15.0)), 0.006, 0.006, 128_000,
                50.0, 10.0),
    "fibre": Kind("fibre modem (ONT)", "OLT", "passive fibre", (("ranging", 2.0), ("registering", 1.0)), 0.0005,
                  0.0008, 512_000, 500.0, 500.0, (2488.0, 1244.0)),
}
# How fast DSL can be at some distance: metres of wire, then Mbit/s down and up. VDSL2 near by, ADSL2+ further out.
REACH = ((0, 100.0, 40.0), (300, 100.0, 40.0), (1000, 50.0, 10.0), (1500, 24.0, 3.0), (2500, 16.0, 1.0),
         (4000, 7.0, 0.8), (5500, 2.0, 0.4), (6500, 0.5, 0.1))


def reach(metres: float) -> tuple[float, float]:
    """The best DSL can do over a wire this long. (0, 0) means that the modems cannot hear each other."""
    for (near, down, up), (far, down2, up2) in zip(REACH, REACH[1:]):
        if near <= metres <= far:
            part = (metres - near) / (far - near)
            return down + (down2 - down) * part, up + (up2 - up) * part
    return 0.0, 0.0


class Shaper:
    """Lets bytes through at a steady rate, and holds a limited number that came too early."""

    def __init__(self, clock: "Clock", rate: float, holds: int) -> None:
        self.clock, self.rate, self.holds = clock, rate, holds  # Mbit/s and bytes
        self.free = 0  # nanoseconds
        self.dropped = 0

    def take(self, size: int, line: "Shaper | None" = None) -> float | None:
        """How many seconds until this frame is through, or None when there is no room for it.

        ``line`` is something slower or busier that it also has to get through.
        """
        now = self.clock.now_ns
        if max(0, self.free - now) * self.rate * MBIT / 8 / NS > self.holds:
            self.dropped += 1
            return None
        self.free = max(now, self.free) + round(size * 8 * NS / (self.rate * MBIT))
        done = self.free
        if line:
            line.free = max(now, line.free) + round(size * 8 * NS / (line.rate * MBIT))
            done = max(done, line.free)
        return (done - now) / NS


def check_kind(kind: str) -> Kind:
    if kind not in LINES:
        raise ConfigurationError(f"There are {', '.join(LINES)} lines, not {kind!r}")
    return LINES[kind]


class Modem(PlainDevice):
    """Joins a home or office to its provider's line. ``kind`` is "cable", "dsl" or "fibre".

    The provider's line goes in ``line`` and the router, or one PC, in ``lan``. It takes a while to get
    online, during which the router sees a working cable but no internet.
    """

    kind = "modem"

    def __init__(self, name: str, kind: str = "cable") -> None:
        super().__init__(name)
        self.type, self.about = kind, check_kind(kind)
        self.line, self.lan = self.add_port("line"), self.add_port("lan")
        self.line.medium = self.about.medium
        self.state = "no signal"
        self.online = False
        self.drops = 0  # times it fell off the line
        self._timer: Timer | None = None
        self._up: Shaper | None = None

    @property
    def options(self) -> dict[str, Any]:
        return {"kind": self.type}

    def free_port(self) -> Port:
        if self.lan.link is None:
            return self.lan
        raise InterfaceError(f"{self.name} has one network socket, and it is taken",
                             hint=f'The provider\'s line goes in "{self.name}:line".')

    @property
    def head(self) -> "HeadEnd | None":
        link = self.line.link
        far = link.other(self.line).device if link else None
        return far if isinstance(far, HeadEnd) else None

    def interface_changed(self, iface: Interface) -> None:
        super().interface_changed(iface)
        if iface is self.line:
            self.restart()

    def restart(self) -> None:
        """Start again from nothing, as after a power cut or when the provider changes something."""
        if self._timer:
            self._timer.cancel()
            self._timer = None
        if self.online:
            self.online = False
            self.drops += 1
            self.emit("modem.offline", reason="the line went away" if not self.line.is_up else "restarted")
        self.state = "no signal"
        head = self.head
        if self.powered and self.line.is_up and head and head.type == self.type:
            if not all(head.rates(self._far)):
                self.state = "the wire is too long"
                return
            self._step(0)

    @property
    def _far(self) -> Port:
        return self.line.link.other(self.line)  # type: ignore[union-attr,return-value]

    def _step(self, number: int) -> None:
        self._timer = None
        if number < len(self.about.steps):
            self.state, seconds = self.about.steps[number]
            self._timer = self.clock.after(seconds, self._step, number + 1, background=True)
            return
        down, up = self.head.rates(self._far)
        self._up = Shaper(self.clock, up, self.about.waiting)
        self.state, self.online = "online", True
        self.emit("modem.online", down=round(down, 1), up=round(up, 1))

    def handle_frame(self, port: Port, frame: Ethernet) -> None:
        if not self.online:
            self.emit("frame.dropped", interface=port.name, reason="the modem is not online", raw=b"")
        elif port is self.line:
            self.lan.send_frame(frame)
        else:
            wait = self._up.take(len(frame.payload) + 18, self.head.up)
            if wait is None:
                port.counters["output_drops"] += 1
                self.emit("frame.dropped", interface=port.name, reason="the modem's queue is full", raw=b"")
            else:
                self.clock.after(wait + self.about.delay_up, self._sent, frame)

    def _sent(self, frame: Ethernet) -> None:
        if self.online:
            self.line.send_frame(frame)

    def power_off(self) -> None:
        super().power_off()
        self.restart()

    def status(self) -> str:
        out = [self.about.modem, f"Power     {'on' if self.powered else 'off'}", f"Internet  {self.state}"]
        if self.online:
            down, up = self.head.rates(self._far)
            out += [f"Speed     {down:g} Mbit/s down, {up:g} up"]
        out.append(f"Socket    {'connected' if self.lan.is_up else 'nothing connected'}")
        if self._up and self._up.dropped:
            out.append(f"Dropped   {self._up.dropped} frames, because more was sent than fits")
        return "\n".join(out)


@dataclass
class Plan:
    """What one home pays for, in Mbit/s, and how much wire leads there."""

    down: float
    up: float
    metres: float = 300.0


class HeadEnd(Learner, PlainDevice):
    """The provider's end of many lines: a CMTS for cable, a DSLAM for DSL or an OLT for fibre.

    Homes go in ``line1``, ``line2`` and so on, and the provider's router in ``uplink``. A home only hears
    from the uplink, never from its neighbours.
    """

    kind = "headend"

    def __init__(self, name: str, kind: str = "cable", lines: "int | list[str]" = 4,
                 plans: "dict[str, list[float]] | None" = None) -> None:
        super().__init__(name)
        self.type, self.about = kind, check_kind(kind)
        self.uplink = self.add_port("uplink")
        self.plans: dict[str, Plan] = {}
        self._down: dict[Port, Shaper] = {}
        for port_name in [f"line{n}" for n in range(1, lines + 1)] if isinstance(lines, int) else lines:
            self.add_port(port_name).medium = self.about.medium
            self.plans[port_name] = Plan(self.about.down, self.about.up)
        self.up: Shaper | None = None  # shared by all homes, in both directions
        self.down: Shaper | None = None
        for port_name, numbers in (plans or {}).items():
            self.plan(port_name, *numbers)

    @property
    def options(self) -> dict[str, Any]:
        return {"kind": self.type, "lines": [p.name for p in self.ports[1:]],
                "plans": {name: [p.down, p.up, p.metres] for name, p in self.plans.items()}}

    def attached(self) -> None:
        if self.about.shared:
            down, up = self.about.shared
            self.down, self.up = Shaper(self.clock, down, 0), Shaper(self.clock, up, 0)
        super().attached()

    def free_port(self) -> Port:
        """A cable without a named port goes to a home if it can."""
        for port in self.ports[1:]:
            if port.link is None:
                return port
        raise InterfaceError(f"Every line of {self.name} is taken", hint=f'The other side is "{self.name}:uplink".')

    def plan(self, line: str, down: float, up: float, metres: float | None = None) -> None:
        """Set the speed of one line in Mbit/s. ``metres`` is the length of the wire, which limits DSL."""
        port = self.interface(line)
        if port.name not in self.plans:
            raise InterfaceError(f"{port.name} is not a line to a home")
        old = self.plans[port.name]
        metres = old.metres if metres is None else metres
        for number in (down, up, metres):
            if isinstance(number, bool) or not isinstance(number, (int, float)) or not 0 < number <= 100_000:
                raise ConfigurationError(f"{number!r} is not a usable speed or length")
        self.plans[port.name] = Plan(down, up, metres)
        self._down.pop(port, None)
        modem = self._modem(port)
        if modem:
            modem.restart()

    def rates(self, port: Port) -> tuple[float, float]:
        """What a line really gets: what is paid for, or what the wire can do."""
        plan = self.plans[port.name]
        if self.type != "dsl":
            return plan.down, plan.up
        down, up = reach(plan.metres)
        return round(min(plan.down, down), 2), round(min(plan.up, up), 2)

    @staticmethod
    def _modem(port: Port) -> Modem | None:
        far = port.link.other(port).device if port.link else None
        return far if isinstance(far, Modem) else None

    def handle_frame(self, port: Port, frame: Ethernet) -> None:
        if not self.learn(port, frame):
            return
        if port is not self.uplink:
            if self.uplink.is_up:
                self.uplink.send_frame(frame)
            return
        known = None if frame.dst.is_group else self.lookup(frame.dst)
        for out in [known] if known else self.ports[1:]:
            modem = self._modem(out)
            if out is self.uplink or not modem or not modem.online:
                continue
            if out not in self._down:
                self._down[out] = Shaper(self.clock, self.rates(out)[0], 512_000)
            wait = self._down[out].take(len(frame.payload) + 18, self.down)
            if wait is None:
                out.counters["output_drops"] += 1
                self.emit("frame.dropped", interface=out.name, reason="the line is full", raw=b"")
            else:
                self.clock.after(wait + self.about.delay_down, self._sent, out, frame)

    def _sent(self, port: Port, frame: Ethernet) -> None:
        if port.is_up:
            port.send_frame(frame)

    def interface_changed(self, iface: Interface) -> None:
        super().interface_changed(iface)
        self._down.pop(iface, None)  # type: ignore[call-overload]

    def power_off(self) -> None:
        super().power_off()
        self.mac_table.clear()
        self._down.clear()

    def status(self) -> str:
        out = [f"{self.about.head}, uplink {'up' if self.uplink.is_up else 'down'}"]
        for port in self.ports[1:]:
            modem = self._modem(port)
            if not modem:
                out.append(f"{port.name:<9}{'no modem' if port.link else 'free'}")
                continue
            down, up = self.rates(port)
            wire = f", {self.plans[port.name].metres:g} m of wire" if self.type == "dsl" else ""
            out.append(f"{port.name:<9}{modem.name:<12}{modem.state}, {down:g}/{up:g} Mbit/s{wire}")
        return "\n".join(out)
