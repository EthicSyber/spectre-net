"""The space radio shares: where things stand, what is in the way, and who talks at the same time.

Signals fade with distance (free space for 5 metres, faster beyond, after the
IEEE 802.11 TGn model) and in walls. Everybody on a channel takes turns: a
radio listens first, waits a random moment, and tries again when nothing
confirms its frame. Two that cannot hear each other talk at once, and the one
in the middle understands neither.

Beacons are not simulated one by one. Clients simply know what they would have
heard, and recordings of the air put the beacons back in.
"""
from __future__ import annotations

import math
from collections import deque
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any, Callable, Iterable

from .clock import NS, Timer
from .errors import ConfigurationError
from .packets.dot11 import DATA, Dot11, center

if TYPE_CHECKING:
    from .devices import Device
    from .network import Network

CHANNELS = {2.4: tuple(range(1, 14)), 5: (36, 40, 44, 48, 52, 56, 60, 64, *range(100, 145, 4), 149, 153, 157, 161, 165)}
# What each material takes away, in decibels at 2.4 and 5 GHz. Round figures: real walls vary a lot.
MATERIALS = {"plasterboard": (3.0, 4.0), "wood": (4.0, 6.0), "glass": (2.0, 4.0), "brick": (8.0, 14.0),
             "concrete": (15.0, 25.0), "metal": (30.0, 40.0)}
QUEUE = 500  # frames a radio holds for each priority
TRIES = 7
BATCH, BATCH_TIME = 32, 3_000_000  # frames and nanoseconds in one go
HEAR, LOUD = -82.0, -62.0  # dBm: when a radio waits for its own channel, and for anything at all
MARGIN = 3.0  # how much better than strictly needed the signal has to be before a radio picks a speed
# decibels above the noise that each step (MCS 0 to 11) needs
NEEDS = (2, 5, 9, 11, 15, 18, 20, 25, 29, 31, 34, 37)
_BASE = {  # megabits per second for one stream, by Wi-Fi generation and channel width
    3: {20: (6, 9, 12, 18, 24, 36, 48, 54)},
    4: {20: (7.2, 14.4, 21.7, 28.9, 43.3, 57.8, 65, 72.2), 40: (15, 30, 45, 60, 90, 120, 135, 150)},
    5: {20: (7.2, 14.4, 21.7, 28.9, 43.3, 57.8, 65, 72.2, 86.7),
        40: (15, 30, 45, 60, 90, 120, 135, 150, 180, 200),
        80: (32.5, 65, 97.5, 130, 195, 260, 292.5, 325, 390, 433.3)},
    6: {20: (8.6, 17.2, 25.8, 34.4, 51.6, 68.8, 77.4, 86, 103.2, 114.7, 129, 143.4),
        40: (17.2, 34.4, 51.6, 68.8, 103.2, 137.6, 154.9, 172.1, 206.5, 229.4, 258.1, 286.8),
        80: (36, 72.1, 108.1, 144.1, 216.2, 288.2, 324.3, 360.3, 432.4, 480.4, 540.4, 600.5)}}


def frequency(channel: int) -> int:
    """The middle of a channel in megahertz."""
    return (5000 if channel > 14 else 2407) + 5 * channel


def noise(width: int) -> float:
    """The hiss every receiver hears, in dBm. A wider channel lets in more."""
    return -174 + 10 * math.log10(width * 1e6) + 7


@dataclass
class Spot:
    """Where a device is, or its walk from one place to another."""

    x: float = 0.0
    y: float = 0.0
    to: tuple[float, float] | None = None
    left: float = 0.0  # when it set off
    arrives: float = 0.0

    def at(self, now: float) -> tuple[float, float]:
        if self.to is None:
            return self.x, self.y
        if now >= self.arrives:
            return self.to
        part = (now - self.left) / (self.arrives - self.left)
        return self.x + (self.to[0] - self.x) * part, self.y + (self.to[1] - self.y) * part


@dataclass(frozen=True)
class Wall:
    x1: float
    y1: float
    x2: float
    y2: float
    material: str = "brick"

    def crosses(self, a: tuple[float, float], b: tuple[float, float]) -> bool:
        def side(px: float, py: float, qx: float, qy: float, r: tuple[float, float]) -> float:
            return (qx - px) * (r[1] - py) - (qy - py) * (r[0] - px)

        one, two = side(self.x1, self.y1, self.x2, self.y2, a), side(self.x1, self.y1, self.x2, self.y2, b)
        three, four = side(*a, *b, (self.x1, self.y1)), side(*a, *b, (self.x2, self.y2))
        return one * two < 0 and (three <= 0 <= four or four <= 0 <= three) and three != four


@dataclass(frozen=True)
class Speed:
    """How a frame is sent. ``need`` is in decibels above the noise."""

    megabits: float
    need: float
    step: int = 0
    streams: int = 1
    width: int = 20


@dataclass
class Letter:
    """A frame waiting to go out, to one radio or (``to`` None) to everyone who cares."""

    frame: Dot11
    to: "Radio | None" = None
    basic: bool = False  # at the slow speed everybody understands
    done: "Callable[[bool], None] | None" = None
    retry: bool = False
    urgent: bool = False


@dataclass(eq=False)
class Burst:
    sender: "Radio"
    letters: list[Letter]
    speed: Speed
    start: int
    end: int
    clashes: "list[Burst]" = field(default_factory=list)


class Radio:
    """One transmitter and receiver: a client's card, or one band of an access point."""

    def __init__(self, device: "Device", name: str, *, band: float = 2.4, channel: int = 1, width: int = 20,
                 power: float = 15.0, gain: float = 0.0, standard: int = 6, streams: int = 2) -> None:
        self.device, self.name = device, name
        self.band, self.channel, self.width = band, channel, width
        self.power, self.gain, self.standard, self.streams = power, gain, standard, streams
        self.on = False
        self.hears: Callable[[Dot11, "Radio", float], None] = lambda *_: None
        self.wants: Callable[[Dot11], bool] = lambda _: False  # which frames for everyone it listens to
        self.seal: Callable[[Dot11], bytes] = lambda frame: frame.encode()  # encrypts, for recordings
        self.queues: tuple[deque[Letter], deque[Letter]] = deque(), deque()  # urgent, normal
        self.penalty: dict[Radio, float] = {}  # caution learnt from losses
        self.sent = self.retries = self.lost = 0
        self._tries = 0
        self._slots: int | None = None
        self._counting = 0  # when the countdown began
        self._timer: Timer | None = None
        self._talking = False
        self._busy: deque[tuple[int, int]] = deque()

    @property
    def air(self) -> "Air":
        return self.device.network.air

    # --- the queue ----------------------------------------------------------
    def send(self, letter: Letter) -> None:
        if not self.on:
            self._fail(letter, "the radio is off")
            return
        queue = self.queues[0 if letter.urgent else 1]
        if len(queue) >= QUEUE:
            self._fail(letter, "the output queue is full")
            return
        idle = not any(self.queues) and not self._talking
        queue.append(letter)
        if idle:
            if self._slots is None and not self.air.heard_by(self):
                self._slots = 0  # nobody is talking, so there is no need to draw lots
            self._arm()

    def _fail(self, letter: Letter, reason: str) -> None:
        self.lost += 1
        if letter.frame.type == DATA:
            self.device.emit("frame.dropped", interface=self.name, reason=reason, raw=b"")
        if letter.done:
            letter.done(False)

    def forget(self, radio: "Radio | None" = None, reason: str = "the station has gone") -> None:
        """Throw away what waits for one receiver, or everything."""
        for queue in self.queues:
            gone = [entry for entry in queue if radio is None or entry.to is radio]
            kept = [entry for entry in queue if not (radio is None or entry.to is radio)]
            queue.clear()
            queue.extend(kept)
            for letter in gone:
                self._fail(letter, reason)
        self.penalty.pop(radio, None) if radio else self.penalty.clear()

    def switch(self, on: bool) -> None:
        self.on = on
        if not on:
            if self._timer:
                self._timer.cancel()
                self._timer = None
            self._slots, self._tries = None, 0
            self.forget(None, "the radio is off")
        self.air.changed()

    @property
    def _slot(self) -> int:
        return 9000

    @property
    def _gap(self) -> int:
        return (16000 if self.band == 5 else 10000) + (2 if self.queues[0] else 3) * self._slot

    def _arm(self) -> None:
        """Start, or go on with, the countdown to our turn."""
        if self._timer or self._talking or not any(self.queues) or not self.on:
            return
        air = self.air
        now = air.clock.now_ns
        if self._slots is None:
            window = (3 if self.queues[0] else 15) + 1 << self._tries
            self._slots = air.clock.random.randrange(min(window, 1024))
        if air.heard_by(self):
            return  # carry on when it falls silent
        self._counting = max(now, air.noise_until(self, now)) + self._gap
        self._timer = air.clock.after((self._counting + self._slots * self._slot - now) / NS, self._talk)

    def hold(self, now: int) -> None:
        """Somebody else began. Whoever is due at this very moment did not notice, and they collide."""
        if self._timer and self._timer.when > now + 4000:
            self._slots = max(0, self._slots - max(0, now - self._counting) // self._slot)
            self._timer.cancel()
            self._timer = None

    def _talk(self) -> None:
        self._timer, self._slots = None, None
        air = self.air
        if not any(self.queues):
            return  # what we meant to say was thrown away meanwhile
        if air.noise_until(self, air.clock.now_ns) > air.clock.now_ns:
            self._arm()
            return
        queue = self.queues[0] or self.queues[1]
        first = queue.popleft()
        speed = self.speed_to(first.to) if first.to and not first.basic else self.basic
        letters = [first]
        length = self.airtime(first.frame.size, speed)
        if first.to and not first.basic and not first.urgent and min(self.standard, first.to.standard) >= 4:
            while queue and queue[0].to is first.to and not queue[0].basic and len(letters) < BATCH:
                more = round(queue[0].frame.size * 8000 / speed.megabits)
                if length + more > BATCH_TIME:
                    break
                length += more
                letters.append(queue.popleft())
        if first.to:
            length += 60_000 if self.band == 5 else 54_000  # a pause, and the receiver's confirmation
        self._talking = True
        air.begin(Burst(self, letters, speed, air.clock.now_ns, air.clock.now_ns + length))

    def finished(self, burst: Burst, results: list[bool]) -> None:
        self._talking = False
        failed = [entry for entry, good in zip(burst.letters, results) if not good]
        self.sent += len(results) - len(failed)
        to = burst.letters[0].to
        if to:
            caution = self.penalty.get(to, 0.0)
            self.penalty[to] = min(12.0, caution + 1.5) if len(failed) * 2 > len(results) else max(0.0, caution - 0.2)
        self._tries = self._tries + 1 if len(failed) == len(results) else 0
        for letter in reversed(failed):
            if not self.on or self._tries >= TRIES:
                self._fail(letter, "nobody confirmed it")
            else:
                letter.retry = True
                self.retries += 1
                self.queues[0 if letter.urgent else 1].appendleft(letter)
        if self._tries >= TRIES:
            self._tries = 0
        for letter, good in zip(burst.letters, results):
            if good and letter.done:
                letter.done(True)
        if self.on:
            self._arm()

    # --- speeds ---------------------------------------------------------------
    @property
    def basic(self) -> Speed:
        return Speed(6, 2) if self.band == 5 else Speed(1, -2)

    def airtime(self, size: int, speed: Speed) -> int:
        """Nanoseconds for a frame of so many bytes."""
        return (192_000 if speed.megabits == 1 else 40_000) + round(size * 8000 / speed.megabits)

    def speed_to(self, other: "Radio") -> Speed:
        """The fastest way that should still be understood."""
        standard = min(self.standard, other.standard, 4 if self.band == 2.4 and min(
            self.standard, other.standard) == 5 else 6)
        signal = self.air.signal(self, other) - self.penalty.get(other, 0.0) - MARGIN
        width = min(self.width, other.width)
        best = self.basic
        while width >= 20:
            for streams in range(1, min(self.streams, other.streams) + 1 if standard >= 4 else 2):
                for step, base in enumerate(_BASE[standard].get(width, ())):
                    need = NEEDS[step] + 3 * (streams - 1)
                    if signal - noise(width) >= need and base * streams > best.megabits:
                        best = Speed(base * streams, need, step, streams, width)
            width //= 2
        return best

    @property
    def load(self) -> float:
        """The share of the last seconds that somebody was talking, from 0 to 1."""
        now = self.air.clock.now_ns
        since = max(0, now - 5 * NS)
        while self._busy and self._busy[0][1] < since:
            self._busy.popleft()
        talk = sum(min(end, now) - max(start, since) for start, end in self._busy if start < now)
        quiet = self.air.beacon_load(self)
        return min(1.0, talk / max(1, now - since) + quiet) if now else quiet

    def note_busy(self, burst: Burst) -> None:
        self._busy.append((burst.start, burst.end))
        while self._busy[0][1] < burst.start - 5 * NS:
            self._busy.popleft()

    def __repr__(self) -> str:
        return f"<Radio {self.device.name}:{self.name} channel {self.channel}>"


class Air:
    """Everything wireless in one network."""

    def __init__(self, network: "Network") -> None:
        self.network, self.clock = network, network.clock
        self.radios: list[Radio] = []
        self.walls: list[Wall] = []
        self.spots: dict[str, Spot] = {}
        self.noises: list[Any] = []  # microwave ovens and the like
        self.monitors: list[Any] = []
        self.bursts: list[Burst] = []
        self.listeners: list[Callable[[], None]] = []  # clients that want to know when something changed
        self._told = False

    def remove(self, device: "Device") -> None:
        """Forget a device that left the network."""
        self.radios = [r for r in self.radios if r.device is not device]
        self.listeners = [entry for entry in self.listeners if entry.__self__.device is not device]
        self.noises = [n for n in self.noises if n is not device]
        self.spots.pop(device.name, None)
        self.changed()

    # --- places -----------------------------------------------------------------
    def spot(self, device: "Device | str") -> Spot:
        return self.spots.setdefault(device if isinstance(device, str) else device.name, Spot())

    def where(self, device: "Device | str") -> tuple[float, float]:
        return self.spot(device).at(self.clock.now)

    def place(self, device: "Device | str", x: float, y: float) -> None:
        name = device if isinstance(device, str) else device.name
        self.spots[name] = Spot(*self._point(x, y))
        self.changed()

    @staticmethod
    def _point(x: float, y: float) -> tuple[float, float]:
        for value in (x, y):
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not abs(value) <= 100_000:
                raise ConfigurationError(f"{value!r} is not a distance in metres")
        return float(x), float(y)

    def walk(self, device: "Device | str", x: float, y: float, speed: float = 1.4) -> float:
        """Set off for another place, and return how many seconds it takes."""
        if not 0 < speed <= 100:
            raise ConfigurationError(f"{speed!r} is not a speed in metres per second")
        name = device if isinstance(device, str) else device.name
        (sx, sy), (tx, ty) = self.where(name), self._point(x, y)
        seconds = math.hypot(tx - sx, ty - sy) / speed
        spot = self.spots[name] = Spot(sx, sy, (tx, ty), self.clock.now, self.clock.now + seconds)
        self.clock.after(0, self._step, name, spot)
        return seconds

    def _step(self, name: str, spot: Spot) -> None:
        if self.spots.get(name) is not spot:
            return  # it was sent somewhere else meanwhile
        left = spot.arrives - self.clock.now
        if left <= 1e-6:
            self.place(name, *spot.to)
            return
        self.changed()
        self.clock.after(min(0.5, left), self._step, name, spot)

    def wall(self, x1: float, y1: float, x2: float, y2: float, material: str = "brick") -> Wall:
        if material not in MATERIALS:
            raise ConfigurationError(f"{material!r} is not a wall", hint=f"Choose from {', '.join(MATERIALS)}.")
        wall = Wall(*self._point(x1, y1), *self._point(x2, y2), material)
        self.walls.append(wall)
        self.changed()
        return wall

    # --- signals ----------------------------------------------------------------
    def fading(self, a: "Device", b: "Device", band: float) -> float:
        """Decibels lost between two devices."""
        here, there = self.where(a), self.where(b)
        distance = max(1.0, math.hypot(here[0] - there[0], here[1] - there[1]))
        loss = 20 * math.log10(2440 if band == 2.4 else 5500) - 27.55 + 20 * math.log10(min(distance, 5.0))
        if distance > 5:
            loss += 35 * math.log10(distance / 5)
        return loss + sum(MATERIALS[w.material][band == 5] for w in self.walls if w.crosses(here, there))

    def signal(self, sender: Radio, receiver: Radio) -> float:
        """How strongly one radio hears another, in dBm."""
        return sender.power + sender.gain + receiver.gain - self.fading(sender.device, receiver.device, sender.band)

    def _shared(self, a: Radio, b: Radio) -> float:
        """The part of a's signal that falls into b's channel, from 0 to 1."""
        if a.band != b.band:
            return 0.0
        half = [max(r.width, 22 if r.band == 2.4 else 20) / 2 for r in (a, b)]
        middle = [frequency(center(r.channel, r.width)) for r in (a, b)]
        both = min(middle[0] + half[0], middle[1] + half[1]) - max(middle[0] - half[0], middle[1] - half[1])
        return max(0.0, both) / (2 * half[0])

    def disturbance(self, sender: Radio, receiver: Radio) -> float:
        """What a transmission that was not meant for it adds at a receiver, in dBm."""
        share = self._shared(sender, receiver)
        return self.signal(sender, receiver) + 10 * math.log10(share) if share else -math.inf

    def notices(self, radio: Radio, burst: Burst) -> bool:
        """Whether a radio holds back because of somebody else."""
        if burst.sender is radio or not radio.on:
            return False
        level = self.disturbance(burst.sender, radio)
        return level >= (HEAR if burst.sender.channel == radio.channel else LOUD)

    def heard_by(self, radio: Radio) -> bool:
        return any(self.notices(radio, burst) for burst in self.bursts)

    def noise_until(self, radio: Radio, now: int) -> int:
        return max((n.busy_until(radio, now) for n in self.noises), default=0)

    # --- talking ------------------------------------------------------------------
    def begin(self, burst: Burst) -> None:
        for other in self.bursts:
            other.clashes.append(burst)
            burst.clashes.append(other)
        self.bursts.append(burst)
        for radio in self.radios:
            if radio is burst.sender or self.notices(radio, burst):
                radio.note_busy(burst)
                if radio is not burst.sender:
                    radio.hold(burst.start)
        for monitor in self.monitors:
            monitor.record(burst)
        self.clock.after((burst.end - self.clock.now_ns) / NS, self._end, burst)

    def _chance(self, burst: Burst, receiver: Radio) -> tuple[float, float]:
        """How likely a receiver understands a frame, and how strong it is."""
        level = self.signal(burst.sender, receiver)
        if not burst.sender.on or not receiver.on or receiver.channel != burst.sender.channel \
                or receiver.band != burst.sender.band or any(c.sender is receiver for c in burst.clashes):
            return 0.0, level
        power = 10 ** (noise(burst.speed.width) / 10)
        for other in burst.clashes:
            power += 10 ** (self.disturbance(other.sender, receiver) / 10)
        for source in self.noises:
            power += 10 ** (source.level(receiver, burst.start, burst.end) / 10)
        spare = level - 10 * math.log10(power) - burst.speed.need
        return 1 / (1 + math.exp(-1.6 * max(-30.0, min(30.0, spare)))), level

    def _end(self, burst: Burst) -> None:
        self.bursts.remove(burst)
        rng, results = self.clock.random, []
        to = burst.letters[0].to
        if to:
            chance, level = self._chance(burst, to)
            results = [rng.random() < chance for _ in burst.letters]
            for letter, good in zip(burst.letters, results):
                if good:
                    to.hears(letter.frame, burst.sender, level)
        else:
            frame = burst.letters[0].frame
            for radio in list(self.radios):
                if radio is not burst.sender and radio.on and radio.wants(frame):
                    chance, level = self._chance(burst, radio)
                    if rng.random() < chance:
                        radio.hears(frame, burst.sender, level)
            results = [True]
        burst.sender.finished(burst, results)
        for radio in self.radios:
            if any(radio.queues):
                radio._arm()

    # --- news -----------------------------------------------------------------------
    def changed(self) -> None:
        """Something moved, or a radio went on, off or to another channel. Tell the clients once."""
        if not self._told and self.listeners:
            self._told = True
            self.clock.after(0, self._tell)

    def _tell(self) -> None:
        self._told = False
        for listener in list(self.listeners):
            listener()

    # --- beacons ---------------------------------------------------------------------
    def stations(self) -> "Iterable[Any]":
        """Every network that is on the air: one for each name on each radio."""
        for radio in self.radios:
            if radio.on:
                yield from getattr(radio, "networks", ())

    def beacon_load(self, radio: Radio) -> float:
        """The part of the time that beacons take: more networks, less room for everybody."""
        heard = sum(1 for n in self.stations() if n.radio.channel == radio.channel and n.radio.band == radio.band and (
            n.radio is radio or self.signal(n.radio, radio) >= HEAR))
        return heard * radio.airtime(250, radio.basic) / 102_400_000

    def watch(self, monitor: Any) -> None:
        self.monitors.append(monitor)
        if len(self.monitors) == 1:
            self.clock.after(0, self._beacons, background=True)

    def _beacons(self) -> None:
        if not self.monitors:
            return
        for network in list(self.stations()):
            burst = Burst(network.radio, [Letter(network.beacon())], network.radio.basic, self.clock.now_ns,
                          self.clock.now_ns)
            for monitor in self.monitors:
                monitor.record(burst)
        self.clock.after(0.1024, self._beacons, background=True)


def marked(letter: Letter) -> Dot11:
    return replace(letter.frame, retry=True) if letter.retry else letter.frame
