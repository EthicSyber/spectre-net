"""What a vendor's configuration holds beyond the machine underneath: names, comments and rules of its own kind."""
from __future__ import annotations

from typing import TYPE_CHECKING, Any

from .stateful import Rulebook

if TYPE_CHECKING:
    from .devices import CiscoDevice


class Front(Rulebook):
    """Nothing of its own: Cisco's and Arista's settings are all in the common configuration."""

    def __init__(self, device: "CiscoDevice") -> None:
        self.device = device

    def saved(self) -> dict[str, Any]:
        """For the lab file."""
        return {}

    def load(self, data: dict[str, Any]) -> None:
        """Take back what ``saved`` gave."""


def front_for(device: "CiscoDevice") -> Front:
    if device.os == "junos":
        from .junos import JunosFront
        return JunosFront(device)
    if device.os == "routeros":
        from .routeros import RouterOsFront
        return RouterOsFront(device)
    return Front(device)
