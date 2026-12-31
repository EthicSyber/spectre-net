"""Whose command line a router or switch has: Cisco IOS, Arista EOS, Juniper Junos or MikroTik RouterOS.

Underneath, all of them are the same simulated machine. A style decides what the ports are called, a few
habits of the operating system, and which terminal answers. Virtual interfaces go by their IOS names inside
(``Vlan10``, ``Loopback0``) and are shown the way the vendor writes them (``irb.10``, ``lo0.0``).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from typing import TYPE_CHECKING

from .errors import ConfigurationError
from .interfaces import full_name

if TYPE_CHECKING:
    from .devices import CiscoDevice


@dataclass(frozen=True)
class Style:
    """The habits of one operating system."""

    name: str
    platform: str
    version: str
    port: str  # what the ports are called, with their number at {}
    first: int  # the number of the first one
    ttl: int = 64
    patient: bool = True  # keeps a packet while it asks for the MAC address, instead of dropping it
    arp_timeout: float = 1200.0
    ports_up: bool = True  # ports work without being switched on first
    rapid: bool = True  # switches come with rapid spanning tree, and find out by themselves where PCs are
    cdp: bool = False
    lldp: bool = True
    static: int = 1  # how far away a route seems, by where it comes from; the lowest wins
    ospf: int = 110
    ospf_external: int = 110
    bgp: tuple[int, int] = (20, 200)  # learned from outside, and from inside the AS


STYLES = {
    "ios": Style("IOS", "SIM", "15.2", "GigabitEthernet0/{}", 0, 255, False, 14400.0, False, False, True, False),
    "eos": Style("EOS", "SIM-EOS", "4.32.0F", "Ethernet{}", 1, arp_timeout=14400.0, bgp=(200, 200)),
    "junos": Style("Junos", "SIM-JUNOS", "23.4R1", "ge-0/0/{}", 0, static=5, ospf=10, ospf_external=150,
                   bgp=(170, 170)),
    "routeros": Style("RouterOS", "SIM-ROS", "7.16", "ether{}", 1, arp_timeout=300.0, cdp=True),
}
_SPEEDS = (("xe-", 10), ("et-", 100), ("sfp-sfpplus", 10), ("qsfp", 40))  # in Gbit/s


def style_of(os: str) -> Style:
    if os not in STYLES:
        raise ConfigurationError(f"Unknown operating system {os!r}", hint=f"Choose from: {', '.join(STYLES)}")
    return STYLES[os]


def port_names(os: str, count: int, switch: bool = False) -> list[str]:
    """The names of ``count`` new ports."""
    style = STYLES[os]
    first = 1 if switch and os == "ios" else style.first
    return [style.port.format(n) for n in range(first, first + count)]


@lru_cache(4096)
def speed(os: str, name: str) -> int | None:
    """Bits per second, for ports whose name says more than their kind does."""
    if os == "eos" and name.startswith("Ethernet"):
        return 10_000_000_000
    return next((gigabits * 1_000_000_000 for start, gigabits in _SPEEDS if name.startswith(start)), None)


# --- names -------------------------------------------------------------------
def _arista(name: str) -> str:
    found = re.fullmatch(r"([A-Za-z-]+)\s*(\d+(?:/\d+)*(?:\.\d+)?)", name)
    if found:
        word, number = found.group(1).lower(), found.group(2)
        for kind in ("Ethernet", "Port-channel", "Vlan", "Loopback", "Tunnel", "Null"):
            if kind.lower().startswith(word) and (len(word) > 1 or word in "ev"):
                return kind + number
    return name


def _juniper(name: str) -> str:
    found = re.fullmatch(r"(irb|vlan|lo0|gr-0/0/0|(?:ge|xe|et|fe|mge)-\d+/\d+/\d+|ae\d+)(?:\.(\d+))?", name)
    if not found:
        return name
    base, unit = found.group(1), found.group(2) or "0"
    if base in ("irb", "vlan"):
        return f"Vlan{unit}"
    if base == "lo0":
        return f"Loopback{unit}"
    if base == "gr-0/0/0":
        return f"Tunnel{unit}"
    if base.startswith("ae"):
        base = f"Port-channel{int(base[2:]) + 1}"  # Junos counts from 0
    return base if unit == "0" else f"{base}.{unit}"


def engine_name(device: "CiscoDevice", name: str) -> str:
    """The name inside for whatever somebody called an interface."""
    text = name.strip()
    if text in device.interfaces:
        return text
    if device.os == "eos":
        return _arista(text)
    if device.os == "junos":
        text = _juniper(text)
        return text if "-" in text and text[0].islower() else full_name(text)
    if device.os == "routeros":
        found = device.front.real_name(text)
        if found:
            return found
        renamed = re.fullmatch(r"[Ee]ther(?:net)?(\d+(?:\.\d+)?)", text)
        if renamed:
            return f"ether{renamed.group(1)}"
        return text if text.startswith(("sfp", "qsfp", "combo")) else full_name(text)
    return full_name(text)


def shown_name(device: "CiscoDevice", name: str, unit: bool = True) -> str:
    """How the vendor writes it. On Junos, addresses belong to a unit: ge-0/0/0.0 on port ge-0/0/0."""
    if device.os == "routeros":
        return device.front.shown_name(name)
    if device.os == "eos":
        return name.replace("Port-channel", "Port-Channel")
    if device.os != "junos":
        return name
    for inside, outside in (("Vlan", "irb."), ("Loopback", "lo0."), ("Tunnel", "gr-0/0/0.")):
        if name.startswith(inside):
            return outside + name[len(inside):]
    name = re.sub(r"^Port-channel(\d+)", lambda m: f"ae{int(m[1]) - 1}", name)
    return f"{name}.0" if unit and "." not in name else name
