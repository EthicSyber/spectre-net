"""One side of the talk between an access point and its controller: one request at a time, until it is answered."""
from __future__ import annotations

from collections import deque
from typing import Any, Callable

from ..clock import Clock, Timer
from ..packets.capwap import Capwap

RESEND, SENDS = 2.0, 5


class Courier:
    """``out`` puts a message on the network. ``failed`` is called when nobody answers any more."""

    def __init__(self, clock: Clock, name: str, out: Callable[[bytes], None], failed: Callable[[], None]) -> None:
        self.clock, self.name, self.out, self.failed = clock, name, out, failed
        self._waiting: deque[tuple[int, dict[str, Any]]] = deque()
        self._seq = 0
        self._tries = 0
        self._timer: Timer | None = None

    def send(self, kind: int, details: dict[str, Any]) -> None:
        self._waiting.append((kind, details))
        if len(self._waiting) == 1:
            self._start()

    def _start(self) -> None:
        self._seq, self._tries = (self._seq + 1) % 256, 0
        self._try()

    def _try(self) -> None:
        self._stop()
        if self._tries >= SENDS:
            self.close()
            self.failed()
            return
        self._tries += 1
        kind, details = self._waiting[0]
        self._timer = self.clock.after(RESEND, self._try)
        self.out(Capwap(kind, self._seq, self.name, details).encode())

    def answered(self, seq: int) -> None:
        if self._waiting and seq == self._seq:
            self._stop()
            self._waiting.popleft()
            if self._waiting:
                self._start()

    def _stop(self) -> None:
        if self._timer:
            self._timer.cancel()
            self._timer = None

    def close(self) -> None:
        self._stop()
        self._waiting.clear()
