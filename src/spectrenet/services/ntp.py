"""NTP: asking others for the time, and passing it on."""
from __future__ import annotations

from dataclasses import dataclass
from ipaddress import IPv4Address
from typing import TYPE_CHECKING, Any

from ..clock import Timer
from ..errors import NetworkError, PacketError, SpectreError
from ..packets.ntp import CLIENT, NTP_PORT, SERVER, Ntp

if TYPE_CHECKING:
    from ..devices import Device

POLL, BURST, ANSWER_TIME = 64.0, 2.0, 2.0
UNKNOWN = 16  # the stratum of somebody who does not know the time
STEP = 0.128  # smaller errors are worked off slowly, larger ones corrected at once


@dataclass
class Source:
    """One server that we ask."""

    name: str
    ip: Any = None
    stratum: int = UNKNOWN
    reference: str = ".INIT."
    offset: float = 0.0  # how far we were behind it, in seconds
    delay: float = 0.0
    reach: int = 0  # one bit for each of the last eight questions
    asked: float = -1.0
    heard: float = -1.0
    burst: int = 0
    origin: float = 0.0

    @property
    def usable(self) -> bool:
        return bool(self.reach) and self.stratum < UNKNOWN - 1


class TimeService:
    """Both halves of NTP on one device. ``master`` is the stratum it claims when it has nobody to ask."""

    def __init__(self, device: "Device") -> None:
        self.device = device
        self.sources: dict[str, Source] = {}
        self.master: int | None = None
        self.serving = False
        self.chosen: Source | None = None
        self.set_at = 0.0
        self._timers: dict[str, Timer] = {}
        self._socket: Any = None

    # --- what is configured ----------------------------------------------------
    def listen(self) -> None:
        if not self._socket:
            self._socket = self.device.stack.udp_open(NTP_PORT, self._receive)

    def serve(self, master: int | None = None) -> None:
        """Answer questions. With ``master``, stand by our own clock when there is nobody better."""
        self.serving, self.master = True, master if master is not None else self.master
        self.listen()

    def add(self, name: str) -> None:
        self.listen()
        if name not in self.sources:
            self.sources[name] = Source(name)
            self.start()

    def remove(self, name: str) -> None:
        source = self.sources.pop(name, None)
        timer = self._timers.pop(name, None)
        if timer:
            timer.cancel()
        if source is self.chosen:
            self.chosen = None
            self._choose()

    @property
    def stratum(self) -> int:
        """How many steps we are from a real clock."""
        if self.chosen:
            return self.chosen.stratum + 1
        return self.master if self.master is not None else UNKNOWN

    @property
    def synchronized(self) -> bool:
        return self.stratum < UNKNOWN

    @property
    def reference(self) -> str:
        if self.chosen:
            return str(self.chosen.ip)
        return ".LOCL." if self.master is not None else ".INIT."

    # --- running -----------------------------------------------------------------
    def start(self) -> None:
        """Begin asking. Called when the device starts, and for every new server."""
        if self.device.network and self.device.powered:
            for name, source in self.sources.items():
                if name not in self._timers:
                    source.burst = 4
                    self._later(source, 1.0)

    def reset(self) -> None:
        for timer in self._timers.values():
            timer.cancel()
        self._timers.clear()
        self.chosen = None
        for name in self.sources:
            self.sources[name] = Source(name)

    def _later(self, source: Source, seconds: float) -> None:
        self._timers[source.name] = self.device.clock.after(seconds, self._ask, source, background=True)

    def _ask(self, source: Source) -> None:
        if self.sources.get(source.name) is not source:
            return
        source.burst -= source.burst > 0
        source.reach = source.reach << 1 & 0xFF
        if not source.reach and source is self.chosen:
            self.chosen = None
            self._choose()
        self._later(source, BURST if source.burst else POLL)

        def found(ips: list, error: SpectreError | None) -> None:
            if error or self.sources.get(source.name) is not source:
                return
            source.ip, source.asked, source.origin = ips[0], self.device.clock.now, self.device.wall.time
            question = Ntp(CLIENT, self.stratum if self.synchronized else 0, sent=source.origin,
                           leap=0 if self.synchronized else 3)
            try:
                self._socket.send(question.encode(), source.ip, NTP_PORT)
            except NetworkError as exc:
                self.device.stack.drop(str(exc), dst=source.ip)
        self.device.resolver.resolve(source.name, found)

    def _receive(self, data: bytes, src: Any, sport: int, _iface: Any) -> None:
        now = self.device.wall.time
        try:
            message = Ntp.decode(data)
        except PacketError:
            return
        if message.mode == CLIENT:
            if self.serving or self.sources or self.master is not None:
                who = IPv4Address(self.chosen.ip).packed if self.chosen and self.chosen.ip.version == 4 else \
                    b"LOCL" if self.stratum == 1 else b"\x7f\x7f\x01\x01"
                known = self.synchronized
                reply = Ntp(SERVER, self.stratum if known else 0, who if known else b"INIT", message.sent, now, now,
                            self.set_at, 0 if known else 3, message.poll, self.chosen.delay if self.chosen else 0.0)
                try:
                    self._socket.answer(reply.encode(), src, sport)
                except NetworkError as exc:
                    self.device.stack.drop(str(exc), dst=src)
        elif message.mode == SERVER:
            source = next((s for s in self.sources.values() if s.ip == src), None)
            # an answer to a question we did not ask, or asked long ago, proves nothing
            if source and abs(message.origin - source.origin) < 1e-6 and source.origin:
                self._answer(source, message, now)

    def _answer(self, source: Source, message: Ntp, now: float) -> None:
        source.origin, source.heard = 0.0, self.device.clock.now
        source.delay = max(0.0, (now - message.origin) - (message.sent - message.received))
        # half of the way there and back: if one way is slower than the other, this is wrong and nobody can tell
        source.offset = ((message.received - message.origin) + (message.sent - now)) / 2
        if message.leap == 3 or not message.stratum:
            source.stratum, source.reference = UNKNOWN, ".INIT."
            return
        source.reach |= 1
        source.stratum = message.stratum
        source.reference = str(IPv4Address(message.reference)) if message.stratum > 1 else \
            f".{message.reference.rstrip(bytes(1)).decode('ascii', 'replace')}."
        if not source.burst or self.chosen:
            self._choose()
            if source is self.chosen:
                self._correct(source)

    def _choose(self) -> None:
        good = [s for s in self.sources.values() if s.usable]
        best = min(good, key=lambda s: (s.stratum, s.delay), default=None)
        if self.master is not None and best and best.stratum >= self.master:
            best = None
        if best is not self.chosen:
            was, self.chosen = self.chosen, best
            if best:
                self.device.emit("ntp.synchronized", server=best.ip, stratum=best.stratum + 1)
            elif was:
                self.device.emit("ntp.lost", server=was.ip)

    def _correct(self, source: Source) -> None:
        self.device.wall.shift(source.offset)
        self.set_at = self.device.wall.time
        if abs(source.offset) >= STEP:
            self.device.emit("ntp.stepped", server=source.ip, offset=source.offset)
