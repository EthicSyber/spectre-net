"""How fast TCP may send: CUBIC (RFC 9438), which Linux, Windows and macOS use.

It starts slowly, doubles until something gets lost, then backs off by three tenths and feels its way up again.
"""
from __future__ import annotations

FIRST = 10  # segments in the first burst (RFC 6928)
BACK_OFF = 0.7
STEEP = 0.4  # how fast the curve climbs, in segments per second cubed
FRIENDLY = 3 * (1 - BACK_OFF) / (1 + BACK_OFF)


class Cubic:
    """``window`` is how many bytes may be on their way at once."""

    def __init__(self, mss: int) -> None:
        self.mss = mss
        self.window = float(FIRST * mss)
        self.threshold = float("inf")  # below it the window doubles every round trip
        self._top = 0.0  # the window when something was lost last, in segments
        self._began: float | None = None  # when the present climb began
        self._wait = 0.0
        self._plain = 0.0  # what the older rules (Reno) would allow, in segments

    @property
    def slow_start(self) -> bool:
        return self.window < self.threshold

    def acknowledged(self, size: int, now: float, rtt: float) -> None:
        """``size`` bytes arrived, and the window was in full use."""
        if self.slow_start:
            self.window += size
            return
        window, segments = self.window / self.mss, size / self.mss
        if self._began is None:
            self._began, self._plain = now, window
            self._top = max(self._top, window)
            self._wait = ((self._top - window) / STEEP) ** (1 / 3)
        target = self._curve(now - self._began + rtt)
        self._plain += (FRIENDLY if self._plain < self._top else 1.0) * segments / window
        grown = window + (min(max(target, window), 1.5 * window) - window) * segments / window
        self.window = max(grown, self._plain) * self.mss

    def _curve(self, t: float) -> float:
        return STEEP * (t - self._wait) ** 3 + self._top

    def lost(self) -> None:
        """Something did not arrive: send less from now on."""
        window = self.window / self.mss
        # coming down twice in a row means somebody new wants a share, so leave some room
        self._top = window * (1 + BACK_OFF) / 2 if window < self._top else window
        self.window = self.threshold = max(self.window * BACK_OFF, 2.0 * self.mss)
        self._began = None

    def silent(self, flight: int) -> None:
        """Nothing came back at all: start again with one segment."""
        window = self.window / self.mss
        self._top = window * (1 + BACK_OFF) / 2 if window < self._top else window
        self.threshold = max(min(self.window, flight) * BACK_OFF, 2.0 * self.mss)
        self.window, self._began = float(self.mss), None

    def rested(self) -> None:
        """After a pause nobody knows how busy the way is now."""
        self.window, self._began = min(self.window, float(FIRST * self.mss)), None
