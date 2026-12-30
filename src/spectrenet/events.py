"""Events are how the engine tells the outside world what happened.

The engine never prints or draws. A game, a lesson or a log subscribes with
``network.on("packet.dropped", handler)``; ``"packet.*"`` and ``"*"`` also work.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable


@dataclass(frozen=True)
class Event:
    name: str
    time: float
    device: str
    data: dict[str, Any] = field(default_factory=dict)

    def __getattr__(self, key: str) -> Any:
        if key.startswith("__"):
            raise AttributeError(key)
        try:
            return self.__dict__["data"][key]
        except KeyError:
            raise AttributeError(f"{self.__dict__.get('name')} event has no {key!r}") from None

    def __str__(self) -> str:
        extra = " ".join(f"{k}={v}" for k, v in self.data.items() if k != "raw")
        return f"{self.time:.6f} {self.device} {self.name} {extra}".rstrip()


Handler = Callable[[Event], None]


class EventBus:
    def __init__(self) -> None:
        self._handlers: dict[str, list[Handler]] = {}

    def on(self, pattern: str, handler: Handler) -> Callable[[], None]:
        """Subscribe. Returns a function that unsubscribes."""
        self._handlers.setdefault(pattern, []).append(handler)

        def off() -> None:
            if handler in self._handlers.get(pattern, []):
                self._handlers[pattern].remove(handler)
        return off

    def emit(self, name: str, time: float, device: str, data: dict[str, Any]) -> None:
        if not self._handlers:
            return
        found: list[Handler] = []
        for pattern in (name, name.split(".")[0] + ".*", "*"):
            found.extend(self._handlers.get(pattern, ()))
        if found:
            event = Event(name, time, device, data)
            for handler in found:
                handler(event)
