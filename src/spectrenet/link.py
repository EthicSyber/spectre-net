"""A cable between two ports, including everything that can go wrong with it."""
from __future__ import annotations

from typing import TYPE_CHECKING

from .errors import LinkError

if TYPE_CHECKING:
    from .interfaces import Port
    from .network import Network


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
        self._busy = {a: 0, b: 0}  # when each direction finishes sending, in ns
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

    def unplug(self) -> None:
        self.plugged = False
        self._refresh()

    def plug(self) -> None:
        self.plugged = True
        self._refresh()

    def _refresh(self) -> None:
        self.a.refresh()
        self.b.refresh()

    def transmit(self, sender: "Port", raw: bytes) -> None:
        clock, receiver = self.network.clock, self.other(sender)
        if receiver.device.shared:
            receiver.device.segment.transmit(sender, raw)  # a hub: take turns
            return
        speed = min(sender.bandwidth, receiver.bandwidth)
        start = max(clock.now_ns, self._busy[sender])
        # 20 extra bytes: preamble and the gap between frames
        self._busy[sender] = done = start + (len(raw) + 20) * 8 * 1_000_000_000 // speed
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
        if port.link is self and port.is_up:
            port.device.receive(port, raw)
        else:
            port.device.emit("frame.dropped", interface=port.name, reason="link went down", raw=raw)

    def __repr__(self) -> str:
        return f"<Link {self.a} <-> {self.b}{'' if self.plugged else ' unplugged'}>"


