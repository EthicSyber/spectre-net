"""Command lines: Cisco-style for network gear, Linux and Windows style for PCs."""
from .base import Terminal
from .cisco import CiscoTerminal
from .firewall import FirewallTerminal
from .host import HostTerminal

__all__ = ["Terminal", "CiscoTerminal", "FirewallTerminal", "HostTerminal"]
