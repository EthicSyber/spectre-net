"""Copies of the configuration that a router keeps by itself ("archive" on IOS), to go back to one or to see what changed."""
from __future__ import annotations

from typing import TYPE_CHECKING, Any

from .errors import ConfigurationError, SpectreError

if TYPE_CHECKING:
    from .devices import CiscoDevice


class Archive:
    def __init__(self, device: "CiscoDevice") -> None:
        self.device = device
        self.path = ""  # such as flash:backup or tftp://10.0.0.5/r1, and every copy gets a number behind it
        self.most = 10
        self.on_save = False  # "write-memory": another one at every save
        self.every = 0  # minutes, 0 for never
        self.last = 0
        self.names: "list[str]" = []
        self._timer: Any = None

    @property
    def used(self) -> bool:
        return bool(self.path or self.on_save or self.every or self.most != 10)

    def name(self, number: int) -> str:
        """$h in the path is the name of the device, and $t the time."""
        d = self.device
        path = self.path.replace("$h", d.hostname)
        if "$t" in path:
            path = path.replace("$t", f"{d.wall.date():%b-%d-%H-%M-%S}")
        return f"{path}-{number}"

    def keep(self) -> str:
        """Make a copy now. Returns its name."""
        from .terminal.copying import send_copy
        if not self.path:
            raise ConfigurationError("The archive has no path yet", hint="Set one with archive, path flash:backup.")
        self.last = self.last % self.most + 1 if self.last >= self.most and not self.names else self.last + 1
        name = self.name(self.last)
        send_copy(self.device, name, self.device.shelf.get("/system/running-config"))
        self.names.append(name)
        while len(self.names) > self.most:
            old = self.names.pop(0)
            try:
                self.device.shelf.delete(self.device.shelf.at(old))
            except SpectreError:
                pass  # on a server, or deleted by hand
        return name

    def saved(self) -> None:
        """The configuration was just saved."""
        if self.on_save and self.path:
            try:
                self.keep()
            except SpectreError as exc:
                self.device.journal.add(f"Could not archive the configuration: {exc.message}", 3, "ARCHIVE-3-ARCHIVE_CONFIG_FAILED")

    def repeat(self, minutes: int) -> None:
        self.every = minutes
        if self._timer:
            self._timer.cancel()
            self._timer = None
        if minutes and self.device.network:
            self._timer = self.device.clock.after(minutes * 60, self._again, background=True)

    def _again(self) -> None:
        if self.device.powered and self.path:
            try:
                self.keep()
            except SpectreError:
                pass
        self.repeat(self.every)

    def started(self) -> None:
        """The device was put into a network, or switched on."""
        if self.every and not (self._timer and self._timer.active):
            self.repeat(self.every)

    def running(self) -> "list[str]":
        """Its part of the configuration."""
        if not self.used:
            return []
        return ["archive", *([f" path {self.path}"] if self.path else []), *([f" maximum {self.most}"] if self.most != 10 else []),
                *([" write-memory"] if self.on_save else []), *([f" time-period {self.every}"] if self.every else []), "!"]


__all__ = ["Archive"]
