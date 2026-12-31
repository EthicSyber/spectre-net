"""Names from before 0.12. They still work, give a DeprecationWarning, and go away in 2.0."""
from __future__ import annotations

import functools
import warnings
from typing import Any, Callable, Mapping, TypeVar

F = TypeVar("F", bound=Callable[..., Any])

# events
EVENTS = {"neighbour.learned": "ndp.learned", "neighbour.failed": "ndp.failed", "neighbour.lost": "ndp.lost",
          "firewall.logged": "firewall.rule", "oven": "microwave.power"}
PATTERNS = {**EVENTS, "neighbour.*": "ndp.*", "oven.*": "microwave.*"}

# fields of events: the name now, then the one from before
_WAYS = {"came_in": "in_interface", "goes_out": "out_interface"}
FIELDS: dict[str, dict[str, str]] = {
    "connection.opened": _WAYS, "connection.closed": _WAYS, "firewall.rule": _WAYS,
    "printer.job": {"name": "document"}, "printer.printed": {"name": "document"}, "tftp.request": {"name": "file"},
    "neighbor.found": {"name": "neighbor"}, "monitor.alert": {"name": "watch"}, "monitor.recovered": {"name": "watch"},
}


def warn(old: str, new: str, depth: int = 3) -> None:
    warnings.warn(f"{old} is now called {new}", DeprecationWarning, stacklevel=depth)


class OldFields(dict):
    """The fields of an event that also answers to the names some of them had before."""

    def __init__(self, data: Mapping[str, Any], old: Mapping[str, str]) -> None:
        super().__init__(data)
        self._old = old

    def __missing__(self, key: str) -> Any:
        if key not in self._old:
            raise KeyError(key)
        warn(f"The event field {key!r}", repr(self._old[key]))
        return self[self._old[key]]

    def get(self, key: str, default: Any = None) -> Any:
        return self[key] if key in self or key in self._old else default


def settings(**names: str) -> Callable[[F], F]:
    """Let a function also take keyword arguments by their old names: ``settings(old="new")``."""
    def around(function: F) -> F:
        @functools.wraps(function)
        def call(*args: Any, **options: Any) -> Any:
            for old in names.keys() & options.keys():
                new = names[old]
                if new in options:
                    raise TypeError(f"{old!r} is the old name of {new!r}, so give only one of them")
                warn(f"The setting {old!r}", repr(new))
                options[new] = options.pop(old)
            return function(*args, **options)
        return call  # type: ignore[return-value]
    return around
