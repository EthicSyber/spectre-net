"""Storm control: hold back broadcasts, multicasts or unicasts that go over a limit."""
from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from .addresses import BROADCAST_MAC
from .errors import ConfigurationError

if TYPE_CHECKING:
    from .bridge import Bridge
    from .interfaces import Port
    from .packets import Ethernet

TRAFFIC = ("broadcast", "multicast", "unicast")
ACTIONS = ("filter", "shutdown", "trap")


@dataclass(frozen=True)
class Level:
    """Traffic is held back above ``rising`` and let through again below ``falling``."""

    rising: float
    falling: float
    unit: str = "percent"  # of the port's speed, or "pps" for frames per second

    def __post_init__(self) -> None:
        top = 100 if self.unit == "percent" else 10_000_000_000
        if not 0 <= self.falling <= self.rising <= top:
            raise ConfigurationError("The falling level must not be above the rising one, and percentages end at 100")


@dataclass
class _Meter:
    second: int = -1
    amount: float = 0.0
    last: float = 0.0  # what the second before this one carried
    blocking: bool = False


class StormControl:
    """Measures each second on its own, like many real switches."""

    def __init__(self, bridge: "Bridge") -> None:
        self.bridge = bridge
        self.meters: dict[tuple[Port, str], _Meter] = {}

    def set_level(self, port: "Port", traffic: str, level: Level | None) -> None:
        self.meters.pop((port, traffic), None)
        if level is None:
            port.guard.storm.pop(traffic, None)
        else:
            port.guard.storm[traffic] = level

    def meter(self, port: "Port", traffic: str) -> _Meter:
        """Up to date: a storm ends once a whole second stayed below the falling level."""
        meter = self.meters.setdefault((port, traffic), _Meter())
        level, now = port.guard.storm.get(traffic), int(self.bridge.device.clock.now)
        if meter.second != now:
            meter.last = meter.amount if meter.second == now - 1 else 0.0
            meter.second, meter.amount = now, 0.0
            if meter.blocking and (level is None or meter.last < level.falling or not meter.last):
                meter.blocking = False
        return meter

    def admit(self, port: "Port", frame: "Ethernet") -> bool:
        traffic = "broadcast" if frame.dst == BROADCAST_MAC else "multicast" if frame.dst.is_group else "unicast"
        level = port.guard.storm.get(traffic)
        if level is None:
            return True
        meter = self.meter(port, traffic)
        size = max(len(frame.payload) + 18, 64) + 20
        meter.amount += 1 if level.unit == "pps" else size * 8 * 100 / port.speed
        over = meter.amount > level.rising
        if over and not meter.blocking:
            meter.blocking = True
            action = port.guard.storm_action
            self.bridge.device.emit("storm.detected", interface=port.name, traffic=traffic, action=action)
            if action == "shutdown":
                port.err_disable("storm-control")
                return False
        return not meter.blocking or port.guard.storm_action == "trap"

    def reset(self) -> None:
        self.meters.clear()
