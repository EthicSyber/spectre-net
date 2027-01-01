"""Bringing back ports that a switch shut because something was wrong ("errdisable recovery")."""
from __future__ import annotations

from typing import TYPE_CHECKING

from .clock import Timer
from .errors import ConfigurationError

if TYPE_CHECKING:
    from .devices import Device
    from .interfaces import Port

CAUSES = ("arp-inspection", "bpduguard", "channel-misconfig", "dhcp-rate-limit", "psecure-violation", "security-violation",
          "storm-control")


class Recovery:
    """Off for every cause until asked. The port tries again after ``interval`` seconds."""

    def __init__(self, device: "Device") -> None:
        self.device = device
        self.causes: set[str] = set()
        self.interval = 300
        self.waiting: dict[Port, Timer] = {}

    def set(self, cause: str, on: bool = True) -> None:
        if cause != "all" and cause not in CAUSES:
            raise ConfigurationError(f"The cause must be one of {', '.join(CAUSES)}, or all")
        chosen = set(CAUSES) if cause == "all" else {cause}
        self.causes = self.causes | chosen if on else self.causes - chosen
        for port in self.device.ports:
            if port not in self.waiting:
                self.shut(port)

    def shut(self, port: "Port") -> None:
        """A port is shut. Start counting, if its cause is one to recover from."""
        old = self.waiting.pop(port, None)
        if old:
            old.cancel()
        if port.err_disabled and port.err_reason in self.causes and self.device.network:
            self.waiting[port] = self.device.clock.after(self.interval, self._again, port, background=True)

    def _again(self, port: "Port") -> None:
        self.waiting.pop(port, None)
        if not (port.err_disabled and port.err_reason in self.causes):
            return
        self.device.emit("port.recovering", interface=port.name, reason=port.err_reason)
        port.err_disabled, port.err_reason = False, ""
        port.refresh()
