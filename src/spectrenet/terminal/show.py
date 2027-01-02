"""Output of the "show" commands, laid out like IOS."""
from __future__ import annotations

import re
from datetime import datetime, timezone
from ipaddress import IPv4Network
from typing import TYPE_CHECKING

from ..addresses import Mac
from ..errors import TerminalError
from ..packets.discovery import CAPABILITIES
from ..flows import PROTOCOLS, Endpoint
from ..interfaces import Interface, Loopback, Null, Port, PortChannel, SubInterface, Svi
from ..pppoe import Dialer, VirtualTemplate
from ..serial_line import SerialPort
from ..tunnels import Tunnel
from .base import table
from .running_config import vlan_ranges
from .show_routing import tunnel_lines
from .wan import interface_lines

if TYPE_CHECKING:
    from ..devices import CiscoDevice, Device


def clock_text(d: "Device", seconds: float) -> str:
    """A moment of simulated time the way the device's own clock shows it: Mar  1 00:00:12.345."""
    date = datetime.fromtimestamp(round(d.wall.at(seconds), 3), timezone.utc)
    return f"{date:%b} {date.day:>2} {date:%H:%M:%S}.{round(date.microsecond / 1000) % 1000:03d}"


def stamp(d: "Device", seconds: float) -> str:
    """The same, with a star for a clock that nobody set."""
    return "*" * (not d.wall.known) + "." * (d.wall.source == "ntp" and not d.time_service.synchronized) \
        + clock_text(d, seconds)


def clock(d: "CiscoDevice") -> str:
    date = d.wall.date()
    mark, text = stamp(d, d.clock.now)[:1], clock_text(d, d.clock.now).rsplit(" ", 1)[1]
    return f"{mark if mark in '*.' else ''}{text} UTC {date:%a %b} {date.day} {date.year}"


def _uptime(d: "CiscoDevice") -> str:
    minutes = int(d.clock.now // 60)
    parts = [(minutes // 1440, "day"), (minutes // 60 % 24, "hour"), (minutes % 60, "minute")]
    return ", ".join(f"{n} {word}{'' if n == 1 else 's'}" for n, word in parts if n or word == "minute")


def version(d: "CiscoDevice") -> str:
    model = {"router": "router", "switch": "layer 2 switch", "layer3switch": "layer 3 switch",
             "firewall": "firewall", "ap": "access point", "wlc": "wireless controller",
             "internet": "internet"}[d.kind]
    style = "ASA-style command line" if d.kind == "firewall" else "IOS-style command line, Version 15.2"
    return (f"spectre-net simulated {model}, {style}\n"
            f"This is a simulation. It contains no Cisco software.\n\n"
            f"{d.hostname} uptime is {_uptime(d)}\n\n"
            f"{len(d.ports)} Gigabit Ethernet interfaces\nBase ethernet MAC Address       : {d.base_mac}\n\n"
            "Configuration register is 0x2102")


def _status(iface: Interface) -> tuple[str, str]:
    if not iface.admin_up:
        return "administratively down", "down"
    if isinstance(iface, Port) and iface.err_disabled:
        return "down", "down (err-disabled)"
    if isinstance(iface, SerialPort) and iface.carrier:
        return "up", "up" if iface.is_up else "down"
    if isinstance(iface, (Svi, Loopback, Tunnel, Dialer)):
        return "up", "up" if iface.is_up else "down"
    return ("up", "up") if iface.is_up else ("down", "down")


def _ordered(d: "CiscoDevice") -> list[Interface]:
    return sorted((i for i in d.interfaces.values() if not isinstance(i, Null)), key=lambda i: not isinstance(i, Svi))


def _some(d: "CiscoDevice", name: str | None) -> list[Interface]:
    return [d.interface(name)] if name else _ordered(d)


def ip_interface_brief(d: "CiscoDevice") -> str:
    rows = [("Interface", "IP-Address", "OK?", "Method", "Status", "Protocol")]
    for i in _ordered(d):
        status, protocol = _status(i)
        method = "DHCP" if i.name in d.dhcp_clients else "IPCP" if getattr(i, "negotiated", False) else "manual" if i.address else "unset"
        rows.append((i.name, i.ip or "unassigned", "YES", method, status, protocol.split()[0]))
    return table(rows, (23, 16, 4, 7, 22, 8))


def ip_interface(d: "CiscoDevice", name: str | None = None) -> str:
    out = []
    for i in _some(d, name):
        status, protocol = _status(i)
        out.append(f"{i.name} is {status}, line protocol is {protocol}")
        if i.address:
            out += [f"  Internet address is {i.address}", "  Broadcast address is 255.255.255.255",
                    f"  MTU is {i.mtu} bytes"]
            extra = [f"  Secondary address {a}" for a in i.secondary]
            if len(i.helpers) > 1:
                out += [
                    "  Helper addresses are " + str(i.helpers[0]),
                    *(f"                       {h}" for h in i.helpers[1:]),
                ]
            else:
                out.append(f"  Helper address is {i.helpers[0] if i.helpers else 'not set'}")
            if d.like != "switch":
                out += [f"  Outgoing access list is {i.access_out or 'not set'}",
                        f"  Inbound  access list is {i.access_in or 'not set'}"]
            out += extra
        else:
            out.append("  Internet protocol processing disabled")
    return "\n".join(out)


def _hardware(i: Interface) -> str:
    if isinstance(i, SerialPort):
        return "simulated serial"
    if isinstance(i, (Dialer, VirtualTemplate)) or i.name.startswith("Virtual-Access"):
        return "Unknown" if isinstance(i, Dialer) else "Virtual Access interface" if "Access" in i.name else \
            "Virtual Template interface"
    if isinstance(i, (Loopback, Null, Tunnel)):
        return "Unknown" if isinstance(i, Null) else type(i).__name__
    if i.name.startswith("Dot11Radio"):
        return "802.11 Radio"
    return "EtherSVI" if isinstance(i, Svi) else "EtherChannel" if isinstance(i, PortChannel) else "Gigabit Ethernet"


def interfaces(d: "CiscoDevice", name: str | None = None) -> str:
    out = []
    for i in _some(d, name):
        status, protocol = _status(i)
        if isinstance(i, Port) and not isinstance(i, SubInterface):
            protocol += "" if i.err_disabled else " (connected)" if i.is_up and i.switched else \
                " (notconnect)" if i.admin_up and i.switched else " (disabled)" if i.switched else ""
            protocol = "down (monitoring)" if i.monitoring and i.is_up else protocol
        out.append(f"{i.name} is {status}, line protocol is {protocol}")
        out.append(f"  Hardware is {_hardware(i)}"
                   + (f", address is {i.mac.cisco} (bia {i.mac.cisco})" if i.has_neighbours else ""))
        if i.description:
            out.append(f"  Description: {i.description}")
        if i.address:
            out.append(f"  Internet address is {i.address}")
        out.append(f"  MTU {i.mtu} bytes, BW {i.bandwidth // 1000} Kbit/sec")
        if isinstance(i, Tunnel):
            out += tunnel_lines(i)
        out += interface_lines(i)
        if isinstance(i, PortChannel) and i.bundled:
            out.append("  Members in this channel: " + " ".join(m.port.short for m in i.bundled))
        if isinstance(i, SubInterface) and i.vlan:
            out.append(f"  Encapsulation 802.1Q Virtual LAN, Vlan ID  {i.vlan}.")
        c = i.counters
        crc = c["crc_errors"]
        out += [f"     {c['rx_packets']} packets input, {c['rx_bytes']} bytes",
                f"     {crc} input errors, {crc} CRC, 0 frame, 0 overrun, 0 ignored",
                f"     {c['tx_packets']} packets output, {c['tx_bytes']} bytes",
                f"     0 output errors, {c['collisions']} collisions, {c['output_drops']} output drops"]
    return "\n".join(out)


def interfaces_status(d: "CiscoDevice") -> str:
    rows = [("Port", "Name", "Status", "Vlan", "Duplex", "Speed", "Type")]
    for p in [*d.ports, *d.bridge.channels.all]:
        state = (
            "monitoring"
            if p.monitoring and p.is_up
            else (
                "err-disabled"
                if p.err_disabled
                else "disabled" if not p.admin_up else "connected" if p.is_up else "notconnect"
            )
        )
        vlan = "routed" if not p.switched else "trunk" if p.mode == "trunk" else p.access_vlan
        speed = str(p.speed // 1_000_000)
        rows.append(
            (
                p.short,
                p.description[:18],
                state,
                vlan,
                "a-half" if p.is_up and p.half_duplex else "a-full" if p.is_up else "auto",
                speed if p.fixed_speed else f"a-{speed}" if p.is_up else "auto",
                "10/100/1000BaseTX" if p.physical else "",
            )
        )
    return table(rows, (10, 19, 13, 11, 7, 7, 18))


def interfaces_trunk(d: "CiscoDevice") -> str:
    trunks = [p for p in d.bridge.ports if p.mode == "trunk" and p.is_up]
    if not trunks:
        return ""
    active = {v for v in d.bridge.vlans if d.bridge.usable(v)}
    widths = (12, 13, 15, 14, 12)
    out = [table([("Port", "Mode", "Encapsulation", "Status", "Native vlan"),
                  *((p.short, "on", "802.1q", "trunking", p.native_vlan) for p in trunks)], widths)]
    sections = (
        ("Vlans allowed on trunk", lambda p: "1-4094" if p.allowed_vlans is None else vlan_ranges(p.allowed_vlans)),
        ("Vlans allowed and active in management domain",
         lambda p: vlan_ranges(v for v in active if p.carries(v))),
        ("Vlans in spanning tree forwarding state and not pruned",
         lambda p: vlan_ranges(v for v in active if p.carries(v) and d.bridge.stp.forwarding(p, v))))
    for title, value in sections:
        out.append(table([("Port", title), *((p.short, value(p)) for p in trunks)], (12, 40)))
    return "\n\n".join(out)


def vlan(d: "CiscoDevice") -> str:
    rows = [("VLAN", "Name", "Status", "Ports"), ("-" * 4, "-" * 32, "-" * 9, "-" * 31)]
    for v in sorted(d.bridge.vlans.values(), key=lambda v: v.id):
        ports = [p.short for p in d.bridge.ports if v.id in (p.access_vlan, p.voice_vlan)
                 and not (p.mode == "trunk" and p.is_up)]
        lines = [", ".join(ports[i:i + 4]) for i in range(0, len(ports), 4)] or [""]
        rows.append((v.id, v.name, "act/lshut" if v.shutdown else "active", lines[0]))
        rows += [("", "", "", line) for line in lines[1:]]
    for number, name in ((1002, "fddi-default"), (1003, "token-ring-default"), (1004, "fddinet-default"),
                         (1005, "trnet-default")):
        rows.append((number, name, "act/unsup", ""))
    return table(rows, (5, 33, 10, 32))


def mac_table(d: "CiscoDevice") -> str:
    entries = d.bridge.entries()
    rows = [("Vlan", "Mac Address", "Type", "Ports"), ("----", "-----------", "--------", "-----")]
    rows += [(f"{v:>4}", m.cisco, "STATIC" if d.bridge.secured(v, m) else "DYNAMIC", p.short) for v, m, p in entries]
    line = "-" * 43
    return (f"          Mac Address Table\n{line}\n\n{table(rows, (8, 18, 12, 10))}\n"
            f"Total Mac Addresses for this criterion: {len(entries)}")


def arp(d: "CiscoDevice") -> str:
    rows = [("Protocol", "Address", "Age (min)", "Hardware Addr", "Type", "Interface")]
    entries = [(a.ip, "-", i.mac, i.name) for i in d.stack.interfaces if i.is_up and i.has_neighbours for a in i.addresses]
    entries += [(ip, "-", mac, i.name) for i in d.stack.interfaces for mac, ip in i.virtual.items()]
    entries += [(ip, int((d.clock.now - e.updated) // 60), e.mac, i.name)
                for (i, ip), e in d.stack.arp_table.items() if d.clock.now - e.updated <= d.arp_timeout]
    rows += [("Internet", ip, f"{age:>9}", mac.cisco, "ARPA", name)
             for ip, age, mac, name in sorted(entries, key=lambda e: e[0])]
    return table(rows, (10, 16, 12, 16, 7, 20))


def hosts(d: "CiscoDevice") -> str:
    r = d.resolver
    servers = ", ".join(map(str, r.servers)) or "255.255.255.255"
    out = [f"Default domain is {r.domain or 'not set'}", f"Name servers are {servers}", "",
           "Host                      Flags      Age Type   Address(es)"]
    out += [f"{name:<26}(perm, OK)  0   IP    {ip}" for name, ip in r.hosts.items()]
    out += [f"{name:<26}(perm, OK)  0   IPv6  {str(ip).upper()}" for name, ip in r.hosts6.items()]
    if d.dns_server:
        cache, now = d.dns_server.recursor.cache, d.clock.now
        out += [f"{name:<26}(temp, OK)  0   {'IP  ' if row.type == 'A' else 'IPv6'}  {row.value.upper()}" for (name, _), known in cache.items() if known.until > now
                for row in known.records if row.type in ("A", "AAAA")]
    return "\n".join(out)


def dhcp_binding(d: "CiscoDevice") -> str:
    out = ["Bindings from all pools not associated with VRF:",
           "IP address          Client-ID/              Lease expiration        Type",
           "                    Hardware address"]
    for b in d.dhcp_server.active() if d.dhcp_server else []:
        client = f"01{b.mac.value:012x}"
        dotted = ".".join(client[i:i + 4] for i in range(0, len(client), 4))
        out.append(f"{b.ip!s:<20}{dotted:<24}{clock_text(d, b.expires).rsplit('.', 1)[0]:<24}Automatic")
    return "\n".join(out)


def dhcp_pool(d: "CiscoDevice") -> str:
    out = []
    for pool in d.dhcp_server.pools.values() if d.dhcp_server else []:
        out.append(f"Pool {pool.name} :")
        if pool.network:
            used = sum(b.ip in pool.network for b in d.dhcp_server.active())
            out += [f" Network                        : {pool.network}",
                    f" Total addresses                : {max(pool.network.num_addresses - 2, 0)}",
                    f" Leased addresses               : {used}"]
    return "\n".join(out)


def spanning_tree(d: "CiscoDevice", only: int | None = None) -> str:
    instances = [i for v, i in sorted(d.bridge.stp.instances.items()) if only in (None, v) and i.ports]
    if not instances:
        if only:
            raise TerminalError(f"Spanning tree instance(s) for vlan {only} does not exist.")
        return "No spanning tree instance exists."
    return "\n\n".join(map(_instance, instances))


def _instance(i) -> str:  # noqa: ANN001 - spanning_tree.Instance
    timers = "             Hello Time   2 sec  Max Age 20 sec  Forward Delay 15 sec"
    out = [f"VLAN{i.vlan:04d}", f"  Spanning tree enabled protocol {i.protocol}",
           f"  Root ID    Priority    {i.root[0]}", f"             Address     {Mac(i.root[1]).cisco}"]
    if i.is_root:
        out.append("             This bridge is the root")
    else:
        out += [f"             Cost        {i.root_cost}",
                f"             Port        {i.root_port.port.index + 1} ({i.root_port.port.name})"]
    out += [timers, "", f"  Bridge ID  Priority    {i.id[0]}  (priority {i.priority} sys-id-ext {i.vlan})",
            f"             Address     {Mac(i.id[1]).cisco}", timers, "             Aging Time  "
            + ("15 " if i.changing else "300") + " sec", ""]
    roles = {"root": "Root", "designated": "Desg", "alternate": "Altn", "backup": "Back"}
    states = {"blocking": "BLK", "listening": "LIS", "learning": "LRN", "forwarding": "FWD"}
    rows = [("Interface", "Role", "Sts", "Cost", "Prio.Nbr", "Type"),
            ("-" * 19, "-" * 4, "-" * 3, "-" * 9, "-" * 8, "-" * 32)]
    for e in i.ports.values():
        number = f"{e.port.stp_priority:>4}.{e.port.index + 1}"
        kind = ("Shr" if e.port.half_duplex else "P2p") + (
            " Edge" if e.edge else " Peer(STP)" if getattr(e, "legacy", False) else "")
        rows.append((e.port.short, roles[e.role], states[e.state], e.cost, number, kind))
    return "\n".join(out) + "\n" + table(rows, (20, 5, 4, 10, 9, 32))


def spanning_tree_summary(d: "CiscoDevice") -> str:
    instances = [i for _, i in sorted(d.bridge.stp.instances.items()) if i.ports]
    roots = ", ".join(f"VLAN{i.vlan:04d}" for i in instances if i.is_root) or "none"
    names = ("Blocking", "Listening", "Learning", "Forwarding")
    rows = [("Name", *names, "STP Active"), ("-" * 22, "-" * 8, "-" * 9, "-" * 8, "-" * 10, "-" * 10)]
    counts = [[sum(e.state == n.lower() for e in i.ports.values()) for n in names] for i in instances]
    rows += [(f"VLAN{i.vlan:04d}", *c, sum(c)) for i, c in zip(instances, counts)]
    total = [sum(column) for column in zip(*counts)] or [0] * 4
    rows.append((f"{len(instances)} vlan{'' if len(instances) == 1 else 's'}", *total, sum(total)))
    return f"Switch is in {d.bridge.stp.mode} mode\nRoot bridge for: {roots}\n\n" + table(rows, (23, 9, 10, 9, 11, 10))


def etherchannel_summary(d: "CiscoDevice") -> str:
    marks = {"down": "D", "waiting": "w", "standalone": "I", "suspended": "s", "standby": "H", "bundled": "P"}
    channels = d.bridge.channels.all
    out = ["Flags:  D - down        P - bundled in port-channel", "        I - stand-alone s - suspended",
           "        H - Hot-standby (LACP only)", "        R - Layer3      S - Layer2", "        U - in use",
           "        w - waiting to be aggregated", "", f"Number of channel-groups in use: {len(channels)}",
           f"Number of aggregators:           {len(channels)}", "",
           "Group  Port-channel  Protocol    Ports", "------+-------------+-----------+" + "-" * 47]
    for c in channels:
        name = f"{c.short}({'S' if c.switched else 'R'}{'U' if c.is_up else 'D'})"
        protocol = "-" if not c.members or not c.members[0].lacp else "LACP"
        ports = [f"{m.port.short}({marks[m.state]})" for m in c.members]
        lines = ["  ".join(ports[i:i + 4]) for i in range(0, len(ports), 4)] or [""]
        out.append(f"{c.number:<7}{name:<14}{protocol:<12}{lines[0]}".rstrip())
        out += [" " * 33 + line for line in lines[1:]]
    return "\n".join(out)


def load_balance(d: "CiscoDevice") -> str:
    return f"EtherChannel Load-Balancing Configuration:\n        {d.bridge.channels.balance}"


def lacp_neighbor(d: "CiscoDevice") -> str:
    out = ["Flags:  S - Device is requesting Slow LACPDUs", "        F - Device is requesting Fast LACPDUs",
           "        A - Device is in Active mode       P - Device is in Passive mode"]
    for c in d.bridge.channels.all:
        known = [(m.port, m.partner) for m in c.members if m.partner]
        if not known:
            continue
        rows = [("Port", "Flags", "Priority", "Dev ID", "Key", "Port Number", "State")]
        rows += [(port.short, n.flag_text, n.port_priority, Mac(n.system).cisco, f"0x{n.key:X}", f"0x{n.port:X}",
                  f"0x{n.flags:X}") for port, n in known]
        out += ["", f"Channel group {c.number} neighbors", "", table(rows, (10, 7, 10, 16, 6, 13, 6))]
    return "\n".join(out)


def _secure_ports(d: "CiscoDevice") -> list[Port]:
    ports = [p for p in d.ports if p.security.enabled]
    for p in ports:
        p.security.expire()
    return ports


def port_security(d: "CiscoDevice") -> str:
    widths = (13, 15, 13, 20, 16)
    rows = [("Secure Port", "MaxSecureAddr", "CurrentAddr", "SecurityViolation", "Security Action"),
            ("", "(Count)", "(Count)", "(Count)", "")]
    body = [(p.short, p.security.maximum, len(p.security.addresses), p.security.violations,
             p.security.violation.title()) for p in _secure_ports(d)]
    line = "-" * 77
    return "\n".join([table(rows, widths), line, *([table(body, widths)] if body else []), line])


def port_security_address(d: "CiscoDevice") -> str:
    kinds = {"configured": "SecureConfigured", "sticky": "SecureSticky", "dynamic": "SecureDynamic"}
    rows = [("Vlan", "Mac Address", "Type", "Ports", "Remaining Age"), ("", "", "", "", "(mins)"),
            ("----", "-----------", "----", "-----", "-------------")]
    for p in _secure_ports(d):
        s = p.security
        for mac, e in s.addresses.items():
            since = e.learned if s.aging_type == "absolute" else e.seen
            ages = s.aging_minutes and e.kind == "dynamic"
            left = f"{s.aging_minutes - (d.clock.now - since) / 60:.0f}" if ages else "-"
            rows.append((s.vlan(e), mac.cisco, kinds[e.kind], p.short, left))
    line = "-" * 77
    return f"               Secure Mac Address Table\n{line}\n{table(rows, (7, 17, 19, 10, 14))}\n{line}"


def port_security_interface(d: "CiscoDevice", name: str) -> str:
    port = d.interface(name)
    if not isinstance(port, Port) or not port.physical:
        raise TerminalError("Command rejected: this needs a physical port.")
    s = port.security
    s.expire()
    status = "Disabled" if not s.enabled else "Secure-shutdown" if port.err_reason == "psecure-violation" \
        else "Secure-up" if port.is_up else "Secure-down"
    count = {kind: sum(e.kind == kind for e in s.addresses.values()) for kind in ("configured", "sticky")}
    last = f"{s.last_source.cisco}:{port.access_vlan}" if s.last_source else "0000.0000.0000:0"
    rows = (("Port Security", "Enabled" if s.enabled else "Disabled"), ("Port Status", status),
            ("Violation Mode", s.violation.title()), ("Aging Time", f"{s.aging_minutes} mins"),
            ("Aging Type", s.aging_type.title()), ("Maximum MAC Addresses", s.maximum),
            ("Total MAC Addresses", len(s.addresses)), ("Configured MAC Addresses", count["configured"]),
            ("Sticky MAC Addresses", count["sticky"]), ("Last Source Address:Vlan", last),
            ("Security Violation Count", s.violations))
    return "\n".join(f"{label:<27}: {value}" for label, value in rows)


def discovery(d: "CiscoDevice", protocol: str) -> str:
    if not d.discovery.running[protocol]:
        return f"% {protocol} is not enabled"
    every = d.discovery.every[protocol]
    return (f"Global {protocol} information:\n        Sending {protocol} packets every {every} seconds\n"
            f"        Sending a holdtime value of {d.discovery.hold[protocol]} seconds")


def _spaced(name: str) -> str:
    """GigabitEthernet0/1 as IOS writes it in neighbour tables: Gig 0/1."""
    number = next((i for i, c in enumerate(name) if c.isdigit()), 0)
    return f"{name[:3]} {name[number:]}" if number and name[0].isupper() else name


def cdp_neighbors(d: "CiscoDevice") -> str:
    if not d.discovery.running["CDP"]:
        return "% CDP is not enabled"
    found = d.discovery.neighbors("CDP")
    rows = [("Device ID", "Local Intrfce", "Holdtme", "Capability", "Platform", "Port ID")]
    rows += [(n.info.device, _spaced(n.port.name), f"{n.expires - d.clock.now:.0f}",
              " ".join(CAPABILITIES[c][0] for c in n.info.capabilities), n.info.platform, _spaced(n.info.port))
             for n in found]
    return ("Capability Codes: R - Router, S - Switch, H - Host, I - IGMP, P - Phone\n\n"
            + table(rows, (17, 18, 11, 12, 12, 12)) + f"\n\nTotal cdp entries displayed : {len(found)}")


def lldp_neighbors(d: "CiscoDevice") -> str:
    if not d.discovery.running["LLDP"]:
        return "% LLDP is not enabled"
    found = d.discovery.neighbors("LLDP")
    rows = [("Device ID", "Local Intf", "Hold-time", "Capability", "Port ID")]
    rows += [(n.info.device, n.port.short, n.info.ttl,
              ",".join(CAPABILITIES[c][2] for c in n.info.capabilities if CAPABILITIES[c][2]), _dotted(n.info.port))
             for n in found]
    return ("Capability codes:\n    (R) Router, (B) Bridge, (S) Station, (T) Telephone\n\n"
            + table(rows, (20, 15, 11, 16, 12)) + f"\n\nTotal entries displayed: {len(found)}")


def _dotted(name: object) -> str:
    """Many computers call their port by its MAC address, which Cisco gear shows its own way."""
    return Mac(str(name)).cisco if re.fullmatch("([0-9a-f]{2}:){5}[0-9a-f]{2}", str(name)) else str(name)


def neighbor_detail(d: "CiscoDevice", protocol: str, only: str | None = None) -> str:
    if not d.discovery.running[protocol]:
        return f"% {protocol} is not enabled"
    out = []
    for n in d.discovery.neighbors(protocol):
        i = n.info
        if only not in (None, "*", i.device):
            continue
        out += ["-" * 25, f"Device ID: {i.device}"]
        if protocol == "LLDP":
            out.append(f"Chassis id: {_dotted(i.chassis)}")
        if i.address:
            out += ["Entry address(es):", f"  IP address: {i.address}"]
        names = " ".join(c.upper() if c == "igmp" else c.title() for c in i.capabilities)
        out += [f"Platform: {i.platform},  Capabilities: {names}" if protocol == "CDP" else f"Capabilities: {names}",
                f"Interface: {n.port.name},  Port ID (outgoing port): {_dotted(i.port)}",
                f"Holdtime : {n.expires - d.clock.now:.0f} sec", "", "Version :", i.description, ""]
        if i.vlan is not None:
            out.append(f"Native VLAN: {i.vlan}" if protocol == "CDP" else f"Vlan ID: {i.vlan}")
        if i.voice_vlan is not None:
            out.append(f"Voice VLAN: {i.voice_vlan}")
        if i.watts is not None:
            out.append(f"Power drawn: {i.watts:.3f} Watts")
        if protocol == "CDP":
            out.append(f"Duplex: {'half' if i.half_duplex else 'full'}")
    return "\n".join(out)


def access_lists(d: "CiscoDevice", name: str | None = None) -> str:
    out = []
    for access_list in d.access_lists.values():
        if name not in (None, access_list.name):
            continue
        out.append(f"{'Extended' if access_list.extended else 'Standard'} IP access list {access_list.name}")
        for number, rule in access_list:
            text = rule.text(access_list.extended)
            if not access_list.extended and rule.src.wildcard and "any" not in text:
                text = " wildcard bits ".join(text.replace(" log", "").rsplit(" ", 1)).replace(" wild", ", wild", 1) \
                    + " log" * rule.log
            hits = f" ({rule.hits} match{'es' if rule.hits != 1 else ''})" if rule.hits else ""
            out.append(f"    {number} {text}{hits}")
    return "\n".join([*out, *access_lists6(d, name).splitlines()])


def access_lists6(d: "CiscoDevice", name: str | None = None) -> str:
    out = []
    for access_list in d.access_lists6.values():
        if name in (None, access_list.name):
            out.append(f"IPv6 access list {access_list.name}")
            for number, rule in access_list:
                hits = f" ({rule.hits} match{'es' if rule.hits != 1 else ''})" if rule.hits else ""
                out.append(f"    {rule.text(six=True)}{hits} sequence {number}")
    return "\n".join(out)


def _end(end: Endpoint | None, ports: bool) -> str:
    return "---" if end is None else f"{end[0]}:{end[1]}" if ports else str(end[0])


def nat_translations(d: "CiscoDevice") -> str:
    nat = d.stack.gate.nat
    rows = [("Pro", "Inside global", "Inside local", "Outside local", "Outside global")]
    for t in sorted(nat.active(), key=lambda t: (t.proto or 999, t.shown, t.local)):
        ports = t.proto is not None
        rows.append((PROTOCOLS.get(t.proto, t.proto) if ports else "---", _end(t.shown, ports), _end(t.local, ports),
                     _end(t.remote, ports), _end(t.remote, ports)))
    for s in nat.statics:
        shown, ports = nat._shown(s), s.proto is not None
        if shown:
            rows.append((PROTOCOLS[s.proto] if ports else "---", _end((shown, s.shown_port), ports),
                         _end((s.local, s.local_port), ports), "---", "---"))
    return table(rows, (5, 23, 23, 23, 23)) if len(rows) > 1 else ""


def nat_statistics(d: "CiscoDevice") -> str:
    nat = d.stack.gate.nat
    active, count = nat.active(), nat.counters
    extended = sum(t.remote is not None for t in active)
    total = len(active) + len(nat.statics)
    out = [f"Total active translations: {total} ({len(nat.statics)} static, {len(active)} dynamic; "
           f"{extended + sum(s.proto is not None for s in nat.statics)} extended)",
           f"Peak translations: {count['peak']}"]
    for side in ("outside", "inside"):
        out += [f"{side.capitalize()} interfaces:",
                "  " + ", ".join(i.name for i in d.interfaces.values() if i.nat == side)]
    out += [f"Hits: {count['hits']}  Misses: {count['misses']}", f"Expired translations: {count['expired']}",
            "Dynamic mappings:", "-- Inside Source"]
    for rule in nat.dynamics:
        if rule.interface:
            iface = d.interfaces.get(rule.interface)
            used = [t for t in active if iface and t.shown[0] == iface.ip]
            out.append(f"access-list {rule.access_list} interface {rule.interface} refcount {len(used)}")
        elif rule.pool in nat.pools:
            pool = nat.pools[rule.pool]
            used = [t for t in active if t.shown[0] in pool]
            size, taken = int(pool.last) - int(pool.first) + 1, len({t.shown[0] for t in used})
            out += [f"access-list {rule.access_list} pool {pool.name} refcount {len(used)}",
                    f" pool {pool.name}: netmask {IPv4Network((0, pool.prefix)).netmask}",
                    f"    start {pool.first} end {pool.last}",
                    f"    type generic, total addresses {size}, allocated {taken} ({100 * taken // size}%), misses 0"]
    return "\n".join(out)
