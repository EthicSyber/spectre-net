"""Things that a Linux computer or a Mac does at set times."""
from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING

from .errors import ConfigurationError

if TYPE_CHECKING:
    from .computer import System

RANGES = (("minute", 0, 59), ("hour", 0, 23), ("day-of-month", 1, 31), ("month", 1, 12), ("day-of-week", 0, 7))
SHORT = {"@hourly": "0 * * * *", "@daily": "0 0 * * *", "@midnight": "0 0 * * *", "@weekly": "0 0 * * 0", "@monthly": "0 0 1 * *",
         "@yearly": "0 0 1 1 *", "@annually": "0 0 1 1 *"}
NAMES = {**{n: i for i, n in enumerate("jan feb mar apr may jun jul aug sep oct nov dec".split(), 1)},
         **{n: i for i, n in enumerate("sun mon tue wed thu fri sat".split())}}


def _field(text: str, low: int, high: int) -> "set[int]":
    out: "set[int]" = set()
    for part in text.split(","):
        span, _, step = part.partition("/")
        first, dash, last = span.partition("-")
        if span == "*":
            a, b = low, high
        else:
            a = NAMES[first.lower()] if first.lower() in NAMES else int(first)
            b = (NAMES[last.lower()] if last.lower() in NAMES else int(last)) if dash else high if step else a
        if not low <= a <= b <= high or step and int(step) < 1:
            raise ValueError(part)
        out |= set(range(a, b + 1, int(step) if step else 1))
    return out


def read_table(text: str) -> "list[tuple[list[set[int]], tuple[bool, bool], str]]":
    """Each line's times, whether its two kinds of day were given, and its command."""
    out = []
    for number, line in enumerate(text.splitlines()):
        line = line.strip()
        if not line or line.startswith("#") or "=" in line.split()[0]:
            continue
        word, _, rest = line.partition(" ")
        if word == "@reboot":
            continue
        if word in SHORT:
            line = f"{SHORT[word]} {rest.strip()}"
        parts = line.split(None, 5)
        if len(parts) < 6:
            raise ConfigurationError(f"\"-\":{number}: bad command\nerrors in crontab file, can't install.")
        times = []
        for (name, low, high), part in zip(RANGES, parts):
            try:
                times.append(_field(part, low, high))
            except ValueError:
                raise ConfigurationError(f"\"-\":{number}: bad {name}\nerrors in crontab file, can't install.") from None
        out.append((times, (parts[2][0] != "*", parts[4][0] != "*"), parts[5]))
    return out


def due(text: str, when: datetime) -> "list[str]":
    """The commands for this minute. When both kinds of day are given, either will do."""
    out = []
    for (minutes, hours, days, months, weekdays), (by_day, by_weekday), command in read_table(text):
        day, weekday = when.day in days, when.isoweekday() % 7 in weekdays or when.isoweekday() in weekdays
        right = day or weekday if by_day and by_weekday else day and weekday
        if when.minute in minutes and when.hour in hours and when.month in months and right:
            out.append(command)
    return out


class CronJob:
    """One command to do. It waits in ``network.jobs`` until the clock stands still, as it may take time itself."""

    def __init__(self, system: "System", user: str, command: str) -> None:
        self.system, self.user, self.command = system, user, command

    def work(self) -> None:
        d = self.system.device
        if not d.powered:
            return
        self.system.note("CRON", f"({self.user}) CMD ({self.command})")
        terminal = d.terminal()
        terminal.become(self.user)  # type: ignore[attr-defined]
        terminal.execute(self.command)
        terminal.close()
