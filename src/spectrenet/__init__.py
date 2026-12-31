"""spectre-net: simulate realistic networks and devices in pure Python, for any project."""
from .access_point import AccessPoint
from .appliances import Camera, Printer
from .capture import Capture
from .controller import WirelessController
from .devices import PC, Device, Laptop, Layer3Switch, Router, Switch
from .errors import SpectreError
from .events import Event
from .firewall import Firewall
from .gadgets import Microwave, Smartphone
from .home import HomeRouter
from .network import Network
from .phones import Phone
from .plain import Hub, MediaConverter, PowerInjector, UnmanagedSwitch

__version__ = "0.7.0"
__all__ = ["AccessPoint", "Camera", "Capture", "Hub", "Laptop", "Microwave", "Smartphone", "WirelessController",
           "MediaConverter", "PC", "Phone", "PowerInjector",
           "Printer", "Device", "Layer3Switch", "Router", "Switch", "UnmanagedSwitch", "SpectreError", "Event",
           "Firewall", "HomeRouter", "Network", "__version__"]
