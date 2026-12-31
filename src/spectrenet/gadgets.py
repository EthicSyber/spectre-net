"""Things around the house that use the air: smartphones, and the microwave oven that spoils it for them."""
from __future__ import annotations

from typing import TYPE_CHECKING, Any

from .air import frequency
from .clock import NS, Timer
from .devices import PC
from .errors import ConfigurationError
from .packets.dot11 import center
from .plain import PlainDevice

if TYPE_CHECKING:
    from .air import Radio

CYCLE = 20_000_000  # nanoseconds: an oven radiates during one half of each wave of the mains, here 50 Hz
LEAK = 12.0  # dBm that get out through the door, at 2450 MHz


class Smartphone(PC):
    """Joins wireless networks like a laptop, but has no command line. ``look`` shows its screen."""

    kind = "smartphone"

    def __init__(self, name: str, ssid: str | None = None, password: str = "", *, user: str = "",
                 ip: str | None = None) -> None:
        super().__init__(name, ip, ports=0, wifi=True)
        if ssid:
            self.join(ssid, password, user=user)

    def terminal(self) -> Any:
        raise ConfigurationError(f"{self.name} has no command line",
                                 hint=f'From lab>, "look {self.name}" shows its screen, and "join" connects it.')

    def status(self) -> str:
        card = self.wifi
        if not self.powered:
            return "The screen is dark."
        if card.network:
            bars = "▂▄▆█"[:1 + sum(card.signal >= level for level in (-75, -67, -58))]
            out = [f"Wi-Fi     {card.network.ssid.name}  {bars}", f"Address   {card.address or 'none yet'}"]
        else:
            out = ["Wi-Fi     " + {"scanning": "looking around", "joining": "joining"}.get(card.state, "not connected")]
        if card.error:
            out.append(f"Problem   {card.error.message}")
        return "\n".join([*out, *(f"Knows     {p.ssid}" for p in card.profiles)])


class Microwave(PlainDevice):
    """While it heats something, it drowns out most of the 2.4 GHz band half of the time."""

    kind = "microwave"

    def __init__(self, name: str, ports: "list[str] | None" = None) -> None:
        super().__init__(name)
        self._until = 0
        self._timer: Timer | None = None

    @property
    def options(self) -> dict[str, Any]:
        return {}

    @property
    def running(self) -> bool:
        return self.powered and self.network is not None and self.clock.now_ns < self._until

    def start(self, seconds: float = 120.0) -> None:
        if not 0 < seconds <= 3600:
            raise ConfigurationError("An oven runs for up to an hour")
        if not self.powered:
            raise ConfigurationError(f"{self.name} is switched off")
        self._until = self.clock.now_ns + round(seconds * NS)
        if self._timer:
            self._timer.cancel()
        self._timer = self.clock.after(seconds, self.stop, background=True)
        air = self.network.air
        if self not in air.noises:
            air.noises.append(self)
        self.emit("microwave.power", on=True)

    def stop(self) -> None:
        if self._timer:
            self._timer.cancel()
            self._timer = None
        if self.network and self in self.network.air.noises:
            self.network.air.noises.remove(self)
            self.emit("microwave.power", on=False)
        self._until = 0

    def power_off(self) -> None:
        self.stop()
        super().power_off()

    def status(self) -> str:
        return f"Heating, {(self._until - self.clock.now_ns) / NS:.0f} seconds left" if self.running else "Idle"

    # --- what radios notice ------------------------------------------------------
    def _strength(self, radio: "Radio") -> float:
        if radio.band != 2.4:
            return -200.0
        away = abs(frequency(center(radio.channel, radio.width)) - 2450)
        return LEAK - self.network.air.fading(self, radio.device, 2.4) - max(0.0, away - 10) * 0.6

    def level(self, radio: "Radio", start: int, end: int) -> float:
        """How loud it was at a radio at any moment between two times, in dBm."""
        on = start % CYCLE < CYCLE // 2 or start // CYCLE != end // CYCLE
        return self._strength(radio) if on else -200.0

    def busy_until(self, radio: "Radio", now: int) -> int:
        """When a radio that holds back because of the noise can go on."""
        phase = now % CYCLE
        return now - phase + CYCLE // 2 if phase < CYCLE // 2 and self._strength(radio) >= -62 else 0
