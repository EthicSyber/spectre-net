"""Events are how the engine tells the outside world what happened.

The engine never prints or draws. A game, a lesson or a log subscribes with
``network.on("packet.dropped", handler)``; ``"packet.*"`` and ``"*"`` also work.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

from .renamed import EVENTS, FIELDS, PATTERNS, OldFields, warn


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


def _with_old_name(handler: Handler) -> Handler:
    """For a handler from before 0.12, which may look at the event's name."""
    old = {new: old for old, new in EVENTS.items()}
    return lambda event: handler(Event(old.get(event.name, event.name), event.time, event.device, event.data))


class EventBus:
    def __init__(self) -> None:
        self._handlers: dict[str, list[Handler]] = {}

    def on(self, pattern: str, handler: Handler) -> Callable[[], None]:
        """Subscribe. Returns a function that unsubscribes."""
        if pattern in PATTERNS:
            warn(f"The event {pattern!r}", repr(PATTERNS[pattern]))
            pattern, handler = PATTERNS[pattern], _with_old_name(handler)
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
            event = Event(name, time, device, OldFields(data, FIELDS[name]) if name in FIELDS else data)
            for handler in found:
                handler(event)
