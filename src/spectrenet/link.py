"""A cable between two ports, including everything that can go wrong with it."""
from __future__ import annotations

from collections import deque
from typing import TYPE_CHECKING

from .errors import LinkError

if TYPE_CHECKING:
    from .interfaces import Port
    from .network import Network


QUEUE = 500  # frames that can wait for each direction of a cable, for each priority


class _Line:
    """One direction of a cable: when it is free again, and what waits for that."""

    def __init__(self) -> None:
        self.busy = 0  # nanoseconds
        self.urgent: deque[bytes] = deque()
        self.normal: deque[bytes] = deque()

    @property
    def waiting(self) -> bool:
        return bool(self.urgent or self.normal)


class Link:
    """Carries encoded frames. Change the fault settings at any time.

    latency, jitter    seconds of delay, and extra random delay up to ``jitter``
    loss, corrupt, duplicate   chance per frame, from 0 to 1
    """

    def __init__(self, network: "Network", a: "Port", b: "Port", *, latency: float = 0.0001,
                 jitter: float = 0.0, loss: float = 0.0, corrupt: float = 0.0,
                 duplicate: float = 0.0) -> None:
        self.network, self.a, self.b = network, a, b
        self.plugged = True
        self._lines = {a: _Line(), b: _Line()}
        self.configure(latency=latency, jitter=jitter, loss=loss, corrupt=corrupt, duplicate=duplicate)

    SETTINGS = ("latency", "jitter", "loss", "corrupt", "duplicate")

    def configure(self, **settings: float) -> None:
        for name, value in settings.items():
            if name not in self.SETTINGS:
                raise LinkError(f"A cable has no setting called {name!r}")
            limit = 60 if name in ("latency", "jitter") else 1
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 <= value <= limit:
                raise LinkError(f"{name} must be between 0 and {limit}, not {value!r}")
        for name, value in settings.items():
            setattr(self, name, value)

    @property
    def settings(self) -> dict[str, float]:
        return {name: getattr(self, name) for name in self.SETTINGS}

    def other(self, port: "Port") -> "Port":
        return self.b if port is self.a else self.a

    def swap(self, old: "Port", new: "Port") -> None:
        """The port at one end was made again, after a restart."""
        self.a, self.b = (new, self.b) if old is self.a else (self.a, new)
        self._lines = {self.a: _Line(), self.b: _Line()}

    def unplug(self) -> None:
        self.plugged = False
        self._refresh()

    def plug(self) -> None:
        self.plugged = True
        self._refresh()

    def _refresh(self) -> None:
        self.a.refresh()
        self.b.refresh()

    def transmit(self, sender: "Port", raw: bytes, urgent: bool = False) -> None:
        receiver = self.other(sender)
        if receiver.device.shared:
            receiver.device.segment.transmit(sender, raw)  # a hub: take turns
            return
        line = self._lines[sender]
        if not line.waiting and self.network.clock.now_ns >= line.busy:
            self._put(sender, line, raw)
            return
        queue = line.urgent if urgent else line.normal
        if len(queue) >= QUEUE:
            sender.counters["output_drops"] += 1
            sender.device.emit("frame.dropped", interface=sender.name, reason="the output queue is full", raw=raw)
            return
        if not line.waiting:
            self._soon(sender, line)
        queue.append(raw)

    def _soon(self, sender: "Port", line: _Line) -> None:
        clock = self.network.clock
        clock.after((line.busy - clock.now_ns) / 1e9, self._next, sender, line)

    def _next(self, sender: "Port", line: _Line) -> None:
        """The cable is free: send what waited longest, urgent frames first."""
        self._put(sender, line, (line.urgent or line.normal).popleft())
        if line.waiting:
            self._soon(sender, line)

    def _put(self, sender: "Port", line: _Line, raw: bytes) -> None:
        clock, receiver = self.network.clock, self.other(sender)
        speed = min(sender.bandwidth, receiver.bandwidth)
        # 20 extra bytes: preamble and the gap between frames
        line.busy = done = max(clock.now_ns, line.busy) + (len(raw) + 20) * 8 * 1_000_000_000 // speed
        for delay, copy in self.impair(sender, raw):
            clock.after((done - clock.now_ns) / 1e9 + delay, self.deliver, receiver, copy)

    def impair(self, sender: "Port", raw: bytes) -> "list[tuple[float, bytes]]":
        """What this cable does to a frame: the copies that get through, and how late each one is."""
        rng = self.network.clock.random
        if self.loss and rng.random() < self.loss:
            sender.device.emit("frame.dropped", interface=sender.name, reason="lost on the wire", raw=raw)
            return []
        if self.corrupt and rng.random() < self.corrupt:
            spot = rng.randrange(len(raw))
            raw = raw[:spot] + bytes([raw[spot] ^ 0xFF]) + raw[spot + 1:]
        copies = 2 if self.duplicate and rng.random() < self.duplicate else 1
        return [(self.latency + (rng.random() * self.jitter if self.jitter else 0.0), raw) for _ in range(copies)]

    def deliver(self, port: "Port", raw: bytes) -> None:
        if port.link is self and port.carrier:
            port.device.receive(port, raw)
        else:
            port.device.emit("frame.dropped", interface=port.name, reason="link went down", raw=raw)

    def __repr__(self) -> str:
        return f"<Link {self.a} <-> {self.b}{'' if self.plugged else ' unplugged'}>"
