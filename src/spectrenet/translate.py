"""Makes the machine underneath follow a vendor's configuration, by changing only the lines that differ.

Junos and RouterOS configurations are translated into items: (where, line), each a line in IOS words, below
another line or on its own.
"""
from __future__ import annotations

import re
from ipaddress import IPv4Address, IPv4Network
from typing import TYPE_CHECKING

from .errors import ConfigurationError, IncompleteCommandError, InvalidInputError, SpectreError

if TYPE_CHECKING:
    from .devices import CiscoDevice

UNDO = {"transport input": "@ways", "banner motd": "no banner motd", "ip mtu": "ip mtu 1500", "hostname": "", "encapsulation": "", "switchport trunk encapsulation": "",
        "switchport mode trunk": "switchport mode access", "shutdown": "no shutdown", "lldp run": "no lldp run",
        "no spanning-tree vlan": None, "ip name-server": "no ip name-server",
        "channel-group": "no channel-group", "no switchport": "switchport", "spanning-tree mode": "",
        "switchport trunk allowed vlan": "no switchport trunk allowed vlan",
        "switchport trunk native vlan": "no switchport trunk native vlan",
        "switchport access vlan": "no switchport access vlan"}


def undo(line: str) -> str:
    """The line that takes this one back, or nothing if there is no need."""
    if " priority " in line and line.startswith("spanning-tree vlan"):
        return f"{line.rpartition(' ')[0]} 32768"
    if line.startswith("redistribute"):
        words = line.split()
        return "no " + " ".join(words[:3 if words[1] in ("ospf", "bgp") else 2])
    if line.startswith("username "):
        return "no " + " ".join(line.split()[:2])
    for start, answer in UNDO.items():
        if line.startswith(start):
            return line[3:] if answer is None else answer
    return line[3:] if line.startswith("no ") else f"no {line}"


def apply(device: "CiscoDevice", old: "list[tuple[str, str]]", new: "list[tuple[str, str]]",
          careful: bool = True) -> None:
    """From one list of items to another. A line that does not work is an error, unless not ``careful``."""
    from .terminal.cisco import CiscoTerminal
    powered, device.powered = device.powered, True
    terminal = CiscoTerminal(device)

    def run(where: str, line: str) -> None:
        if line.startswith("@"):
            special(line)
            return
        terminal.mode = "config"
        for text in ([where] if where else []) + line.split("\n"):
            out = terminal._run(text)
            if "clear ip ospf process" in out:
                device.ospf.restart()
            elif out.startswith("%") and "Warning" not in out and "Creating" not in out:
                raise ConfigurationError(out.lstrip("% "))

    def special(line: str) -> None:
        """What IOS has no words for."""
        word, *rest = line.split()
        if word == "@ways":  # back to what a new device has
            usual = type(device.logins)(device).lines["vty0"].transport
            for vty in device.logins.lines.values():
                vty.transport = usual if vty.remote else vty.transport
            device.doors.sync()
            return
        if word == "@only":
            ranges = [r.split("-") for r in rest[1:]]
            device.dhcp_server.only(IPv4Network(rest[0]), [(IPv4Address(low), IPv4Address(high)) for low, high in ranges])
        else:
            device.front.special(word, rest)
    try:
        gone, added = set(old) - set(new), set(new) - set(old)
        for where, line in reversed([i for i in old if i in gone]):
            if line.startswith("@only"):
                network = IPv4Network(line.split()[1])
                device.dhcp_server.only(network, [(network[0], network[-1])])
                continue
            if line.startswith("@"):
                special("@no" + line[1:])
                continue
            words = undo(line.split("\n")[0])
            if not words or where.startswith("interface") and where[10:] not in device.interfaces:
                continue
            least = 4 if re.match(r"no (neighbor|vrrp|area|spanning-tree vlan) ", words) else 2  # never undo more than that
            while words:
                try:
                    run(where, words)
                except (InvalidInputError, IncompleteCommandError):
                    words = words.rpartition(" ")[0]  # many settings are taken back without their value
                    if len(words.split()) < least:
                        break
                except SpectreError:
                    break  # it went away together with something else
                else:
                    break
        for where, line in [i for i in new if i in added]:
            try:
                run(where, line)
            except SpectreError:
                if careful:
                    raise
    finally:
        device.powered = powered
        terminal.close()
