"""The simulated clock: a queue of events in virtual time.

Nothing sleeps and there are no threads. Time is kept in whole nanoseconds so
that the same network always produces the same run.
"""
from __future__ import annotations

import heapq
import random
from typing import Any, Callable

from .errors import EventLimitError, ReentrantRunError, SchedulingError

NS = 1_000_000_000


class Timer:
    """A scheduled call. ``cancel()`` is safe at any time, even after firing."""

    __slots__ = ("when", "callback", "args", "background", "_clock", "active")

    def __init__(self, clock: "Clock", when: int, callback: Callable, args: tuple, background: bool):
        self._clock, self.when, self.callback = clock, when, callback
        self.args, self.background, self.active = args, background, True

    def cancel(self) -> None:
        if self.active:
            self.active = False
            if not self.background:
                self._clock._foreground -= 1


class Clock:
    def __init__(self, seed: int = 0, event_limit: int = 200_000) -> None:
        self.now_ns = 0
        self.random = random.Random(seed)
        self.event_limit = event_limit
        self.events_run = 0
        self._queue: list[tuple[int, int, Timer]] = []
        self._order = 0
        self._foreground = 0
        self._running = False

    @property
    def now(self) -> float:
        """Simulated seconds since the start."""
        return self.now_ns / NS

    @property
    def idle(self) -> bool:
        """True when only background work (such as lease renewals) is left."""
        return self._foreground == 0

    def after(self, seconds: float, callback: Callable, *args: Any, background: bool = False) -> Timer:
        """Call ``callback`` later. Background timers do not keep ``run()`` going."""
        if not 0 <= seconds < float("inf"):
            raise SchedulingError(f"Cannot schedule an event {seconds} seconds from now")
        timer = Timer(self, self.now_ns + round(seconds * NS), callback, args, background)
        self._order += 1
        heapq.heappush(self._queue, (timer.when, self._order, timer))
        if not background:
            self._foreground += 1
        return timer

    def drop(self, device: Any) -> None:
        """Cancel everything that a device had planned."""
        for _, _, timer in list(self._queue):
            owner = getattr(timer.callback, "__self__", None)
            if timer.active and (owner is device or getattr(owner, "device", None) is device):
                timer.cancel()

    def step(self) -> bool:
        """Run the single next event. Returns False when nothing is queued."""
        self._enter()
        try:
            return self._next(None)
        finally:
            self._running = False

    def run(self, seconds: float | None = None, *, until: Callable[[], bool] | None = None) -> None:
        """Run until idle, until ``seconds`` have passed, or until ``until()`` is true.

        With ``seconds`` alone the clock always advances by exactly that much. ``event_limit`` stops a runaway
        network: it counts the events of one simulated minute, or of the whole run when ``seconds`` is not given.
        """
        if seconds is not None and not 0 <= seconds < float("inf"):
            raise SchedulingError(f"Cannot run for {seconds} seconds")
        self._enter()
        try:
            deadline = None if seconds is None else self.now_ns + round(seconds * NS)
            count, minute = 0, self.now_ns + 60 * NS
            while not (until and until()):
                if deadline is None and self.idle:
                    return
                if not self._next(deadline):
                    if deadline is not None:
                        self.now_ns = max(self.now_ns, deadline)
                    return
                if deadline is not None and self.now_ns >= minute:
                    count, minute = 0, self.now_ns + 60 * NS
                count += 1
                if count >= self.event_limit:
                    raise EventLimitError(
                        f"Stopped after {count:,} events at t={self.now:.6f}s", events=count)
        finally:
            self._running = False

    @property
    def running(self) -> bool:
        return self._running

    def _enter(self) -> None:
        if self._running:
            raise ReentrantRunError()
        self._running = True

    def _next(self, deadline: int | None) -> bool:
        while self._queue:
            when, _, timer = self._queue[0]
            if not timer.active:
                heapq.heappop(self._queue)
                continue
            if deadline is not None and when > deadline:
                return False
            heapq.heappop(self._queue)
            timer.cancel()
            self.now_ns = when
            self.events_run += 1
            timer.callback(*timer.args)
            return True
        return False
