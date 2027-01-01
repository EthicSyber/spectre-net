"""What EOS prints: its "show" commands and its running configuration."""
from __future__ import annotations

import re
from datetime import timezone
from ipaddress import IPv4Network
from typing import TYPE_CHECKING

from ..access_lists import Where
from ..errors import TerminalError
from ..flows import PROTOCOLS
from ..interfaces import Interface, Port, SubInterface, Svi
from ..ospf import STATES
from . import show as ios
from . import show_routing
from .base import table
from .show_routing import ago

if TYPE_CHECKING:
    from ..devices import CiscoDevice


def version(d: "CiscoDevice") -> str:
    kind = {"router": "router", "switch": "layer 2 switch", "layer3switch": "layer 3 switch"}[d.kind]
    minutes = int(d.clock.now // 60)
    parts = [(minutes // 1440, "day"), (minutes // 60 % 24, "hour"), (minutes % 60, "minute")]
    text = ", ".join(f"{n} {word}{'' if n == 1 else 's'}" for n, word in parts if n or word == "minute")
    return (f"spectre-net simulated {kind}, EOS-style command line\nThis is a simulation. It contains no Arista "
            f"software.\nSystem MAC address: {d.base_mac.cisco}\n\nSoftware image version: {d.style.version}\n"
            f"Architecture: simulated\n\nUptime: {text}")


def clock(d: "CiscoDevice") -> str:
    date = d.wall.date().astimezone(timezone.utc)
    source = "NTP server" if d.wall.source == "ntp" else "local"
    return f"{date:%a %b} {date.day:>2} {date:%H:%M:%S %Y}\nTimezone: UTC\nClock source: {source}"


def _name(d: "CiscoDevice", iface: Interface) -> str:
    return d.shown_name(iface.name)


def _status(i: Interface) -> tuple[str, str]:
    if not i.admin_up:
        return "admin down", "down"
    if isinstance(i, Port) and not isinstance(i, SubInterface):
        return ("up", "up") if i.is_up else ("down", "down" if not i.link else "lowerlayerdown")
    return ("up", "up") if i.is_up else ("down", "lowerlayerdown" if isinstance(i, (Svi, SubInterface)) else "down")


def _addressed(d: "CiscoDevice") -> list[Interface]:
    return sorted((i for i in d.interfaces.values() if i.address or i.name in d.dhcp_clients), key=lambda i: (
        re.sub(r"[\d./]+$", "", i.name), [int(n) for n in re.findall(r"\d+", i.name)]))


def ip_interface_brief(d: "CiscoDevice") -> str:
    rows = [("", "", "", "", "", "Address"), ("Interface", "IP Address", "Status", "Protocol", "MTU", "Owner"),
            ("-" * 17, "-" * 21, "-" * 11, "-" * 14, "-" * 9, "-" * 7)]
    for i in _addressed(d):
        status, protocol = _status(i)
        rows.append((_name(d, i), i.address or "unassigned", status, protocol, f"{i.mtu:>8}", ""))
    return table(rows, (18, 22, 12, 15, 10, 7))


def ip_interface(d: "CiscoDevice", name: str | None = None) -> str:
    out = []
    for i in [d.interface(name)] if name else _addressed(d):
        status, protocol = _status(i)
        up = f"{'administratively down' if status == 'admin down' else status}, line protocol is {protocol}"
        out.append(f"{_name(d, i)} is {up}" + (" (connected)" if i.is_up else ""))
        out += [f"  Internet address is {i.address}", *(f"  Secondary address is {a}" for a in i.secondary),
                "  Broadcast address is 255.255.255.255"] if i.address else \
            ["  Internet protocol processing disabled"]
        out += [f"  IP MTU {i.mtu} bytes"] if i.address else []
    return "\n".join(out)


def interfaces_status(d: "CiscoDevice") -> str:
    rows = [("Port", "Name", "Status", "Vlan", "Duplex", "Speed", "Type", "Flags Encapsulation")]
    channels = d.bridge.channels.all if hasattr(d, "bridge") else []
    for p in [*d.ports, *channels]:
        state = "errdisabled" if p.err_disabled else "disabled" if not p.admin_up else \
            "connected" if p.is_up else "notconnect"
        vlan = f"in {p.member.channel.short}" if p.member else "routed" if not p.switched else \
            "trunk" if p.mode == "trunk" else p.access_vlan
        speed = p.speed // 1_000_000
        rows.append((p.short, p.description[:14], state, vlan, "half" if p.half_duplex else "full",
                     f"{speed // 1000}G" if speed >= 1000 else f"{speed}M", "simulated" if p.physical else "N/A", ""))
    return table(rows, (10, 15, 13, 9, 7, 7, 13, 20))


def descriptions(d: "CiscoDevice") -> str:
    rows = [("Interface", "Status", "Protocol", "Description")]
    rows += [(i.short, *_status(i), i.description) for i in d.interfaces.values()]
    return table(rows, (31, 15, 19, 30))


def trunks(d: "CiscoDevice") -> str:
    return ios.interfaces_trunk(d)


def vlan(d: "CiscoDevice") -> str:
    rows = [("VLAN", "Name", "Status", "Ports"), ("-" * 5, "-" * 32, "-" * 9, "-" * 31)]
    for v in sorted(d.bridge.vlans.values(), key=lambda v: v.id):
        ports = [p.short for p in d.bridge.ports if p.is_up and p.carries(v.id)]
        cpu = d.interfaces.get(f"Vlan{v.id}")
        ports = ["Cpu"] * bool(cpu and cpu.is_up) + ports
        lines = [", ".join(ports[i:i + 5]) for i in range(0, len(ports), 5)] or [""]
        name = "default" if v.id == 1 else v.name
        rows.append((v.id, name, "suspended" if v.shutdown else "active", lines[0]))
        rows += [("", "", "", line) for line in lines[1:]]
    return table(rows, (6, 33, 10, 32))


def mac_table(d: "CiscoDevice") -> str:
    rows = [("Vlan", "Mac Address", "Type", "Ports", "Moves", "Last Move"),
            ("----", "-----------", "----", "-----", "-----", "---------")]
    entries = d.bridge.entries()
    rows += [(f"{v:>4}", m.cisco, "STATIC" if d.bridge.secured(v, m) else "DYNAMIC", p.short, "", "")
             for v, m, p in entries]
    line = "-" * 66
    return (f"          Mac Address Table\n{line}\n\n{table(rows, (8, 18, 12, 11, 8, 12))}\n"
            f"Total Mac Addresses for this criterion: {len(entries)}")


def arp(d: "CiscoDevice") -> str:
    rows = [("Address", "Age (sec)", "Hardware Addr", "Interface")]
    for (i, ip), e in sorted(d.stack.arp_table.items(), key=lambda item: item[0][1]):
        age = int(d.clock.now - e.updated)
        if age > d.arp_timeout:
            continue
        port = d.bridge.lookup(i.vlan, e.mac) if isinstance(i, Svi) else None
        rows.append((ip, "N/A" if e.static else str(timedelta_text(age)), e.mac.cisco,
                     _name(d, i) + (f", {_name(d, port)}" if port else "")))
    return table(rows, (16, 11, 16, 30))


def timedelta_text(seconds: int) -> str:
    return f"{seconds // 3600}:{seconds // 60 % 60:02d}:{seconds % 60:02d}"


def ip_route(d: "CiscoDevice") -> str:
    out = ["", "VRF: default", "Codes: C - connected, S - static, K - kernel, ",
           "       O - OSPF, IA - OSPF inter area, E1 - OSPF external type 1,", "       E2 - OSPF external type 2, "
           "B I - iBGP, B E - eBGP, A B - BGP Aggregate", ""]
    if not d.stack.forwarding:
        out.append("! IP routing not enabled")
    routes = d.stack.routes()
    default = [r for r in routes if not r.network.prefixlen]
    out.append("Gateway of last resort:" if default else "Gateway of last resort is not set")
    last = None
    for r in default + [r for r in routes if r.network.prefixlen]:
        code = {"C": "C", "S": "S", "D": "S", "O": "O", "O IA": "O IA", "O E1": "O E1", "O E2": "O E2"}.get(r.source)
        if r.source == "B":
            path = d.bgp.best(r.network) if d.bgp else None
            code = "A B" if r.next_hop is None else "B I" if path and path.peer and path.peer.asn == d.bgp.asn else "B E"
        found = d.stack._resolve(r)
        iface = _name(d, r.interface or found[0]) if r.interface or found else ""
        if r.next_hop is None:
            how = "directly connected, " + iface
        else:
            how = f"[{r.distance}/{r.metric}] via {r.next_hop}, {iface}"
        if r.network == last and r.next_hop:
            out.append(" " * (len(code or "") + 1 + 27) + f"via {r.next_hop}, {iface}")
        else:
            out.append(f" {code:<8} {r.network!s} {how}")
        last = r.network
        if not r.network.prefixlen and r is default[-1]:
            out.append("")
    return "\n".join(out)


def ospf_neighbor(d: "CiscoDevice") -> str:
    rows = [("Neighbor ID", "Instance", "VRF", "Pri", "State", "Dead Time", "Address", "Interface")]
    for link in show_routing._ospf(d).links.values():
        for n in link.neighbors.values():
            role = show_routing._role(link, n).strip()
            rows.append((n.id, d.ospf.number, "default", n.priority, f"{STATES[n.state]}{'/' * (role != '-')}"
                         f"{role if role != '-' else ''}", ago(max(0.0, n.expires - d.clock.now)), n.ip,
                         _name(d, link.iface)))
    return table(rows, (16, 9, 9, 4, 23, 12, 16, 20))


def bgp_summary(d: "CiscoDevice") -> str:
    b = show_routing._bgp(d)
    rows = [("Neighbor", "V", "AS", "MsgRcvd", "MsgSent", "InQ", "OutQ", "Up/Down", "State", "PfxRcd", "PfxAcc")]
    for p in b.peers.values():
        when = ago(d.clock.now - p.since) if p.session or p.resets else "never"
        state = "Estab" if p.session else "Idle(Admin)" if p.shutdown else p.state
        counts = (len(p.heard), len(p.kept)) if p.session else ("", "")
        rows.append((p.ip, 4, p.asn, f"{p.received:>7}", f"{p.sent:>8}", f"{0:>4}", f"{0:>4}", f"{when:>8}", state,
                     *counts))
    return (f"BGP summary information for VRF default\nRouter identifier {b.id or '0.0.0.0'}, local AS number {b.asn}\n"
            "Neighbor Status Codes: m - Under maintenance\n"
            + "\n".join("  " + line for line in table(rows, (17, 2, 11, 9, 9, 5, 5, 9, 7, 7, 6)).splitlines()))


def lldp_neighbors(d: "CiscoDevice") -> str:
    if not d.discovery.running["LLDP"]:
        return "% LLDP is not enabled"
    found = d.discovery.neighbors("LLDP")
    rows = [("Port", "Neighbor Device ID", "Neighbor Port ID", "TTL"), ("-" * 10, "-" * 24, "-" * 22, "-" * 3)]
    rows += [(n.port.short, n.info.device, n.info.port, n.info.ttl) for n in found]
    return (f"Last table change time   : {'-' if not found else ago(d.clock.now) + ' ago'}\nNumber of table entries : "
            f"{len(found)}\n\n" + table(rows, (14, 28, 26, 3))) if found else "\n".join(
        ["Number of table entries : 0", "", table(rows, (14, 28, 26, 3))])


def port_channels(d: "CiscoDevice") -> str:
    return ios.etherchannel_summary(d)


def dhcp_leases(d: "CiscoDevice") -> str:
    out = []
    for b in d.dhcp_server.active() if d.dhcp_server else []:
        out += [f"{b.ip}", f"End: {ios.clock_text(d, b.expires).rsplit('.', 1)[0]}", f"MAC address: {b.mac.cisco}",
                *([f"Hostname: {b.hostname}"] if b.hostname else []), ""]
    return "\n".join(out).rstrip() or "No leases"


def nat(d: "CiscoDevice") -> str:
    rows = [("Source IP", "Destination IP", "Translated IP", "TGT", "Type")]
    rows += [(f"{t.local[0]}:{t.local[1]}", f"{t.remote[0]}:{t.remote[1]}" if t.remote else "-",
              f"{t.shown[0]}:{t.shown[1]}", "SRC", PROTOCOLS.get(t.proto, "IP").upper())
             for t in d.stack.gate.nat.active()]
    return table(rows, (22, 22, 22, 5, 6))


def _where(where: Where) -> str:
    bits = f"{where.wildcard:032b}"
    if where.wildcard in (0, 0xFFFFFFFF) or "10" in bits:
        return where.text()
    return str(IPv4Network((where.value & ~where.wildcard & 0xFFFFFFFF, 32 - bits.count("1"))))


def _rule(rule, extended: bool) -> str:  # noqa: ANN001 - access_lists.Rule
    text = rule.text(extended)
    for where in (rule.src, rule.dst):
        text = text.replace(where.text(), _where(where)) if _where(where) != where.text() else text
    return text


def access_lists(d: "CiscoDevice", name: str | None = None) -> str:
    out = []
    for a in d.access_lists.values():
        if name in (None, a.name):
            out.append(f"{'' if a.extended else 'Standard '}IP Access List {a.name}")
            out += [f"        {n} {_rule(rule, a.extended)}" + (f" [match {rule.hits} packets]" if rule.hits else "")
                    for n, rule in a]
    return "\n".join(out)


# --- the running configuration -------------------------------------------------
def _prefix(address: str, mask: str) -> str:
    return str(IPv4Network(f"{address}/{mask}", strict=False).with_prefixlen).split("/")[1]


def _translate(d: "CiscoDevice", line: str, mode: str) -> "str | None":
    """One line of the common configuration the way EOS has it. None when it has no use for it."""
    text = line.strip()
    if text in ("no ip address", "no shutdown", "ip routing", "no ip routing", "exit") or text.startswith(
            ("version", "ip nat", "ip dhcp", "access-list", "ip domain-name")) and mode == "":
        return None
    found = re.fullmatch(r"ip address (\S+) ([\d.]+)( secondary)?", text)
    if found:
        return f"ip address {found.group(1)}/{_prefix(*found.group(1, 2))}{found.group(3) or ''}"
    found = re.fullmatch(r"ip route (\S+) (\S+) (.+)", text)
    if found:
        return f"ip route {found.group(1)}/{_prefix(*found.group(1, 2))} {found.group(3)}"
    found = re.fullmatch(r"network (\S+) (\S+) area (\S+)", text)
    if found:
        mask = ".".join(str(255 - int(part)) for part in found.group(2).split("."))
        return f"network {found.group(1)}/{_prefix(found.group(1), mask)} area {_area(found.group(3))}"
    found = re.fullmatch(r"(network|aggregate-address) (\S+) (?:mask )?(\S+)( summary-only)?", text)
    if found and mode == "bgp":
        return f"{found.group(1)} {found.group(2)}/{_prefix(*found.group(2, 3))}{found.group(4) or ''}"
    text = re.sub(r"^ip ospf \d+ area (\S+)$", lambda m: f"ip ospf area {_area(m.group(1))}", text)
    text = re.sub(r"^redistribute (static|connected|ospf|bgp)( \d+)?( subnets)?", r"redistribute \1", text)
    text = re.sub(r"^vrrp (\d+) (ip|priority|timers advertise|description) ", lambda m: f"vrrp {m.group(1)} " + {
        "ip": "ipv4", "priority": "priority-level", "timers advertise": "advertisement interval",
        "description": "session description"}[m.group(2)] + " ", text)
    text = re.sub(r"^encapsulation dot1Q (\d+)$", r"encapsulation dot1q vlan \1", text)
    if re.match(r"(bgp log-neighbor|no switchport trunk|track )", text) or mode == "if" and text.startswith("ip nat"):
        return None
    return text.replace("Port-channel", "Port-Channel")


def _area(text: str) -> str:
    n = int(text) if text.isdigit() else None
    return text if n is None else ".".join(str(n >> s & 255) for s in (24, 16, 8, 0))


def _nat_of(d: "CiscoDevice", name: str) -> list[str]:
    if d.like != "router":
        return []
    nat = d.stack.gate.nat
    out = [f"ip nat source dynamic access-list {rule.access_list} overload" for rule in nat.dynamics
           if rule.interface == name]
    if d.interfaces[name].nat == "outside":
        out += [f"ip nat source static {s.local} {s.shown}" for s in nat.statics if s.proto is None]
    return out


def running_config(d: "CiscoDevice", only: str | None = None) -> str:
    """Made from the common configuration line by line, so that nothing in it can be forgotten."""
    from .running_config import running_config as common
    head = ["! Command: show running-config", f"! device: {d.hostname} (SIM, EOS-{d.style.version})", "!"]
    out, block, mode, name = [], [], "", ""
    lines = common(d, access=False).splitlines()

    def close() -> None:
        nonlocal block
        if block and mode == "if":
            block += [f"   {line}" for line in _nat_of(d, name)]
            if d.like == "router" and name.startswith("Ethernet") and "." not in name:
                block.insert(1, "   no switchport")
        if len(block) == 1 and name == "Vlan1":
            block = []  # not there until somebody configures it
        if block and (only is None or mode == "if" and name == only):
            out.extend([*block, "!"])
        block = []

    for line in lines:
        if not line.startswith(" ") and line != "!":
            starts = re.match(r"(interface|router ospf|router bgp|vlan|route-map|ip dhcp pool|ip access-list) ?(\S*)", line)
            if starts or mode or line == "end":
                close()
                mode = ""
            if starts:
                mode = {"interface": "if", "router ospf": "ospf", "router bgp": "bgp"}.get(starts.group(1),
                                                                                           starts.group(1))
                name = starts.group(2)
                block = [] if mode in ("ip dhcp pool", "ip access-list") else [line.replace("Port-channel", "Port-Channel")]
                continue
        if line in ("!", "end") or mode in ("ip dhcp pool", "ip access-list"):
            continue
        text = _translate(d, line, mode)
        if text is None:
            continue
        if mode:
            block.append(f"   {text}")
        elif only is None:
            out += [text, "!"]
    if only is not None:
        if not out:
            raise TerminalError("Interface does not exist")
        return "\n".join(out).removesuffix("\n!")
    out += _access(d)
    if d.resolver.domain:
        out += [f"dns domain {d.resolver.domain}", "!"]
    out += [*_dhcp(d)]
    for a in d.access_lists.values():
        out += [f"ip access-list {'' if a.extended else 'standard '}{a.name}"]
        for n, rule in a:
            out += [f"   remark {text}" for text in rule.remarks] + [f"   {n} {_rule(rule, a.extended)}"]
        out.append("!")
    if d.like != "switch":
        out += [f"{'' if d.stack.forwarding else 'no '}ip routing", "!"]
    return "\n".join([*head, *out, "end"])


def _access(d: "CiscoDevice") -> list[str]:
    """Accounts and the ways in."""
    logins, out = d.logins, []

    def kept(secret: str) -> str:
        return f"{'sha512' if secret.startswith('$6$') else '5'} {secret}"

    if logins.secret:
        out += [f"enable password {kept(logins.secret)}", "!"]
    for key, methods in logins.lists.items():
        what, _, name = key.partition(" ")
        out.append(f"aaa {'authorization exec' if what == 'exec' else f'authentication {what}'} {name} {' '.join(methods)}")
    for kind in ("radius", "tacacs"):
        out += [f"{kind}-server host {s.address} key {s.secret}" for s in getattr(logins, kind).values() if s.address]
    for name in logins.names:
        level = logins.privileges.get(name, 1)
        out.append(f"username {name} privilege {level} " + (f"secret {kept(logins.secrets[name])}" if name in logins.secrets
                                                            else "nopassword"))
    out += ["!"] * bool(logins.names)
    if "motd" in logins.banners:
        out += ["banner motd", *logins.banners["motd"].split("\n"), "EOF", "!"]
    ways = logins.lines["vty0"].transport
    out += [] if "ssh" in ways else ["management ssh", "   shutdown", "!"]
    return out + (["management telnet", "   no shutdown", "!"] if "telnet" in ways else [])


def _dhcp(d: "CiscoDevice") -> list[str]:
    if not d.dhcp_server or not d.dhcp_server.pools:
        return []
    out = ["dhcp server"]
    for pool in d.dhcp_server.pools.values():
        if not pool.network:
            continue
        out.append(f"   subnet {pool.network}")
        ranges = d.dhcp_server.ranges(pool.network)
        if ranges != [(pool.network[0], pool.network[-1])]:
            out += [f"      range {low} {high}" for low, high in ranges]
        out += [f"      dns server {' '.join(map(str, pool.dns))}"] if pool.dns else []
        out += [f"      default-gateway {pool.router}"] if pool.router else []
        if pool.lease != 86400:
            days, rest = divmod(pool.lease, 86400)
            out.append(f"      lease time {days} days {rest // 3600} hours {rest % 3600 // 60} minutes")
    return [*out, "!"]
