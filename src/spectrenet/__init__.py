"""spectre-net: simulate realistic networks and devices in pure Python, for any project."""
from .appliances import Camera, Printer
from .capture import Capture
from .devices import PC, Device, Layer3Switch, Router, Switch
from .errors import SpectreError
from .events import Event
from .firewall import Firewall
from .home import HomeRouter
from .network import Network
from .phones import Phone
from .plain import Hub, MediaConverter, PowerInjector, UnmanagedSwitch

__version__ = "0.6.0"
__all__ = ["Camera", "Capture", "Hub", "MediaConverter", "PC", "Phone", "PowerInjector",
           "Printer", "Device", "Layer3Switch", "Router", "Switch", "UnmanagedSwitch", "SpectreError", "Event",
           "Firewall", "HomeRouter", "Network", "__version__"]
