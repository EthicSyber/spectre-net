"""Command lines: those of four network vendors for routers and switches, Linux and Windows for PCs."""
from __future__ import annotations

from typing import TYPE_CHECKING, Any

from .arista import AristaTerminal
from .base import Terminal
from .cisco import CiscoTerminal
from .firewall import FirewallTerminal
from .host import HostTerminal
from .junos import JunosTerminal
from .routeros import RouterOsTerminal

if TYPE_CHECKING:
    from ..devices import CiscoDevice


def terminal_for(device: "CiscoDevice") -> Any:
    """The command line that goes with a router's or switch's operating system."""
    if device.os == "junos":
        return JunosTerminal(device)
    if device.os == "routeros":
        return RouterOsTerminal(device)
    return (AristaTerminal if device.os == "eos" else CiscoTerminal)(device)


def configuration_of(device: "CiscoDevice") -> str:
    if device.os in ("junos", "routeros"):
        return device.front.text()
    if device.os == "eos":
        from .arista_show import running_config
        return running_config(device)
    return device.running_config


__all__ = ["Terminal", "AristaTerminal", "CiscoTerminal", "FirewallTerminal", "HostTerminal", "JunosTerminal",
           "RouterOsTerminal"]
