"""What Junos prints for its operational "show" commands."""
from __future__ import annotations

from ipaddress import IPv4Address, IPv4Network
from typing import TYPE_CHECKING, Any, Iterable

from ..errors import TerminalError
from ..flows import PROTOCOLS
from ..interfaces import Interface, Null, Port, SubInterface, Svi
from ..ospf import STATES
from ..packets import IPv4
from ..packets.bgp import INCOMPLETE
from ..packets.ospf import ASBR, EXTERNAL, NETWORK, ROUTER, SUMMARY
from .base import table

if TYPE_CHECKING:
    from ..devices import CiscoDevice

OSPF_STATES = {"DOWN": "Down", "INIT": "Init", "2WAY": "2Way", "EXSTART": "ExStart", "EXCHANGE": "Exchange",
               "LOADING": "Loading", "FULL": "Full"}


def ago(seconds: float) -> str:
    """Junos counts 0:05, 12:34, 1:02:03, then 2d 03:04 and 1w2d 03:04."""
    s = int(seconds)
    days, hours, minutes = s // 86400, s // 3600 % 24, s // 60 % 60
    if days:
        weeks, days = divmod(days, 7)
        return (f"{weeks}w{days}d" if weeks else f"{days}d") + f" {hours:02d}:{minutes:02d}"
    return f"{hours}:{minutes:02d}:{s % 60:02d}" if hours else f"{minutes}:{s % 60:02d}"


def _age(seconds: float) -> str:
    """In routing tables: 00:01:23."""
    s = int(seconds)
    return ago(s) + f":{s % 60:02d}" if s >= 86400 else f"{s // 3600:02d}:{s // 60 % 60:02d}:{s % 60:02d}"


def version(d: "CiscoDevice") -> str:
    kind = {"router": "router", "switch": "layer 2 switch", "layer3switch": "layer 3 switch"}[d.kind]
    return (f"Hostname: {d.hostname}\nModel: spectre-net simulated {kind}, Junos-style command line\n"
            f"Junos: {d.style.version}\nThis is a simulation. It contains no Juniper software.")


def uptime(d: "CiscoDevice") -> str:
    now = d.wall.date()
    return f"Current time: {now:%Y-%m-%d %H:%M:%S} UTC\nSystem booted: {ago(d.clock.now)} ago"


# --- interfaces ----------------------------------------------------------------------
def _units(d: "CiscoDevice", port: Interface) -> "list[Interface]":
    subs = [i for i in d.interfaces.values() if isinstance(i, SubInterface) and i.parent is port]
    return ([port] if port.address or port.name in d.dhcp_clients or getattr(port, "switched", False) or not subs else []) + subs


def _grouped(d: "CiscoDevice", only: str | None = None) -> "Iterable[tuple[str, Interface | None, list[Interface]]]":
    """Each physical interface with its units."""
    out: dict[str, tuple[Interface | None, list[Interface]]] = {}
    for iface in d.interfaces.values():
        if isinstance(iface, (Null, SubInterface)) or iface.name == "Vlan1" and not iface.address:
            continue
        base = d.shown_name(iface.name).partition(".")[0]
        if isinstance(iface, Port):
            out[base] = iface, _units(d, iface)
        else:
            out.setdefault(base, (None, []))[1].append(iface)
    if only:
        base = only.partition(".")[0]
        if base not in out:
            raise TerminalError(f"error: device {base} not found")
        out = {base: out[base]}
    for base, (port, units) in sorted(out.items(), key=lambda item: (item[1][0] is None, item[0] if item[1][0] is None else "")):
        yield base, port, [u for u in units if not only or "." not in only or d.shown_name(u.name) == only]


def _up(flag: bool) -> str:
    return "up" if flag else "down"


def terse(d: "CiscoDevice", only: str | None = None) -> str:
    rows = [("Interface", "Admin", "Link", "Proto", "Local", "Remote")]
    for base, port, units in _grouped(d, only):
        if not only or "." not in only:
            rows.append((base, _up(port is None or port.admin_up), _up(port is None or port.is_up), "", "", ""))
        for unit in units:
            switched = getattr(unit, "switched", False)
            member = getattr(unit, "member", None)
            proto = "aenet" if member else "eth-switch" if switched else "inet" if unit.address or unit.name in d.dhcp_clients else ""
            remote = f"--> ae{member.channel.number - 1}.0" if member else ""
            if unit is port and not proto:
                continue
            rows.append((d.shown_name(unit.name), _up(unit.admin_up), _up(unit.is_up), proto, remote or unit.address or "", ""))
            rows += [("", "", "", "", a, "") for a in unit.secondary]
    return table(rows, (24, 6, 5, 9, 22, 10))


def descriptions(d: "CiscoDevice") -> str:
    rows = [("Interface", "Admin", "Link", "Description")]
    for base, port, units in _grouped(d):
        rows += [(base, _up(port.admin_up), _up(port.is_up), port.description)] if port and port.description else []
        rows += [(d.shown_name(u.name), _up(u.admin_up), _up(u.is_up), u.description) for u in units
                 if u is not port and u.description]
    return table(rows, (16, 6, 5, 40)) if len(rows) > 1 else ""


def interfaces(d: "CiscoDevice", only: str | None = None) -> str:
    out = []
    for n, (base, port, units) in enumerate(_grouped(d, only)):
        if port:
            speed = port.speed // 1_000_000
            out += [f"Physical interface: {base}, {'Enabled' if port.admin_up else 'Administratively down'}, "
                    f"Physical link is {_up(port.is_up).title()}"]
            out += [f"  Description: {port.description}"] if port.description else []
            out += [f"  Link-level type: Ethernet, MTU: 1514, Speed: {speed}mbps, Link-mode: "
                    f"{'Half' if port.half_duplex else 'Full'}-duplex", f"  Current address: {port.mac}, Hardware address: {port.mac}"]
            c = port.counters
            out += [f"  Input  packets: {c['rx_packets']}, bytes: {c['rx_bytes']}, errors: {c['crc_errors']}",
                    f"  Output packets: {c['tx_packets']}, bytes: {c['tx_bytes']}, drops: {c['output_drops']}"]
        else:
            out += [f"Physical interface: {base}, Enabled, Physical link is Up"]
        for unit in units:
            tag = getattr(unit, "vlan", None) if isinstance(unit, SubInterface) else None
            out += ["", f"  Logical interface {d.shown_name(unit.name)} (Index {70 + n}) (SNMP ifIndex {500 + n})"]
            out += [f"    Description: {unit.description}"] if unit is not port and unit.description else []
            out += [f"    Flags: {'Up' if unit.is_up else 'Down'}" + (f" VLAN-Tag [ 0x8100.{tag} ]" if tag else "")
                    + "  Encapsulation: ENET2"]
            if getattr(unit, "switched", False):
                out += [f"    Protocol eth-switch, MTU: 1514, {'Trunk' if unit.mode == 'trunk' else 'Access'}-Mode"]
            elif unit.address:
                out += [f"    Protocol inet, MTU: {unit.mtu}"]
                for a in unit.addresses:
                    net = a.network
                    out += ["      Addresses, Flags: Is-Preferred Is-Primary" if a is unit.address else "      Addresses, Flags: Is-Preferred",
                            f"        Destination: {net}, Local: {a.ip}" + (f", Broadcast: {net.broadcast_address}"
                                                                            if net.prefixlen < 31 else "")]
        out.append("")
    return "\n".join(out).rstrip()


# --- routes ------------------------------------------------------------------------------
def _entries(d: "CiscoDevice") -> "dict[IPv4Network, list[tuple[bool, str, int, str, float, list[str]]]]":
    """Every route known, the active one of each network first: (active, protocol, preference, details, since, ways)."""
    out: dict[IPv4Network, list[tuple[bool, str, int, str, float, list[str]]]] = {}
    stack, style = d.stack, d.style

    def via(iface: "Interface | None", hop: Any) -> str:
        name = d.shown_name(iface.name) if iface else ""
        return f"to {hop} via {name}" if hop else f"via {name}"
    for iface in d.interfaces.values():
        if iface.address and iface.is_up:
            out.setdefault(iface.address.network, []).append((True, "Direct", 0, "", 0.0, [f"via {d.shown_name(iface.name)}"]))
            if iface.address.network.prefixlen < 32:
                out.setdefault(IPv4Network(iface.ip), []).append(
                    (True, "Local", 0, "", 0.0, [f"Local via {d.shown_name(iface.name)}"]))
    used = {(r.network, r.source, r.next_hop, r.interface) for r in stack.routes()}
    grouped: dict[tuple, list[Any]] = {}
    for r in stack._extra():
        if stack._resolve(r) or isinstance(r.interface, Null):
            grouped.setdefault((r.network, r.source, r.distance), []).append(r)
    for (network, source, distance), routes in grouped.items():
        first = routes[0]
        active = any((r.network, r.source, r.next_hop, r.interface) in used for r in routes)
        if source == "B":
            path = d.bgp.best(network) if d.bgp else None
            if path is None:
                continue
            if path.peer is None:
                out.setdefault(network, []).append((active, "Aggregate", 130, "", first.since, ["Reject"]))
                continue
            for p in [q for q in d.bgp.paths[network] if q and q.peer]:
                a = p.attributes
                words = ([f"MED {a.med}"] if a.med is not None else []) + [f"localpref {p.local_pref}", f"from {p.peer.ip}"]
                lines = ", ".join(words) + "\nAS path: " + " ".join([*map(str, a.path), "?" if a.origin == INCOMPLETE else "I"])
                way = stack._resolve(first) if p is path else None
                iface = way[0] if way else next((i for i in stack.interfaces if a.next_hop in i.address.network), None)
                out.setdefault(network, []).append((active and p is path, "BGP", style.bgp[0], lines, p.at,
                                                    [via(iface, way[1] if way else a.next_hop)]))
            continue
        name = "OSPF" if source[0] == "O" else "Access-internal" if source == "D" else "Static"
        ways = []
        for r in routes:
            found = stack._resolve(r)
            ways.append("Discard" if isinstance(r.interface, Null) else via(*found) if found else "")
        out.setdefault(network, []).append((active, name, 12 if source == "D" else distance, f"metric {first.metric}" +
                                            (", tag 0" if source[2:3] == "E" else "") if name == "OSPF" else "",
                                            first.since, ways))
    if d.ospf and d.ospf.id:
        out.setdefault(IPv4Network("224.0.0.5/32"), []).append((True, "OSPF", 10, "metric 1", 0.0, ["MultiRecv"]))
    for ways in out.values():
        ways.sort(key=lambda w: (not w[0], w[2]))
    return out


def route(d: "CiscoDevice", *, target: str = "", protocol: str = "", exact: bool = False, brief: bool = False) -> str:
    entries = _entries(d)
    total, active = len(entries), len(entries)
    count = sum(map(len, entries.values()))
    if target:
        wanted = IPv4Network(target, strict=False)
        if "/" in target:
            entries = {n: e for n, e in entries.items() if (n == wanted if exact else n.subnet_of(wanted))}
        else:
            found = [n for n in entries if wanted.subnet_of(n)]
            best = max(found, key=lambda n: n.prefixlen, default=None)
            entries = {best: entries[best]} if best else {}
    if protocol:
        entries = {n: [w for w in ways if w[1].lower() == protocol] for n, ways in entries.items()}
        entries = {n: ways for n, ways in entries.items() if ways}
    if not entries:
        return f"\ninet.0: {total} destinations, {count} routes ({active} active, 0 holddown, 0 hidden)" if protocol else ""
    out = ["", f"inet.0: {total} destinations, {count} routes ({active} active, 0 holddown, 0 hidden)"]
    if brief:
        out.append("+ = Active Route, - = Last Active, * = Both\n")
        out.append("A V Destination        P Prf   Metric 1   Metric 2  Next hop        AS path")
        for network, ways in sorted(entries.items()):
            for is_active, name, distance, details, _, hops in ways:
                metric = details.partition("metric ")[2].split(",")[0]
                path = details.partition("AS path: ")[2]
                mark = "*" if is_active else " "
                out.append(f"{mark} ? {str(network):<18} {name[0]} {distance:>3} {metric:>10}            "
                           f"{'>' if hops else ''}{hops[0].replace('to ', '').split(' via ')[0] if hops else '':<14} {path}".rstrip())
        return "\n".join(out)
    out += ["+ = Active Route, - = Last Active, * = Both", ""]
    for network, ways in sorted(entries.items()):
        name = str(network)
        for is_active, kind, distance, details, since, hops in ways:
            first, *more = details.split("\n")
            head = f"{'*' if is_active else ' '}[{kind}/{distance}] {_age(d.clock.now - since)}" + (f", {first}" if first else "")
            out.append(f"{name:<18} {head}" if len(name) < 19 else f"{name}\n{'':<19}{head}")
            out += [f"{'':<21}  {line}" for line in more]
            chosen = ">" if hops and hops[0].startswith(("to", "via")) else " "
            out += [f"{'':<20} {chosen if n == 0 else ' '} {hop}" if hop[:1].islower() else f"{'':<23}{hop}" for n, hop in enumerate(hops)]
            name = ""
    return "\n".join(out)


# --- neighbours and switching ----------------------------------------------------------------
def arp(d: "CiscoDevice") -> str:
    rows = [("MAC Address", "Address", "Name", "Interface", "Flags")]
    for (i, ip), e in sorted(d.stack.arp_table.items(), key=lambda item: item[0][1]):
        if d.clock.now - e.updated > d.arp_timeout:
            continue
        port = d.bridge.lookup(i.vlan, e.mac) if isinstance(i, Svi) else None
        rows.append((e.mac, ip, ip, d.shown_name(i.name) + (f" [{d.shown_name(port.name)}]" if port else ""), "none"))
    return table(rows, (18, 16, 26, 24, 6)) + f"\nTotal entries: {len(rows) - 1}"


def lldp(d: "CiscoDevice") -> str:
    rows = [("Local Interface", "Parent Interface", "Chassis Id", "Port info", "System Name")]
    for n in d.discovery.neighbors("LLDP"):
        member = n.port.member
        rows.append((d.shown_name(n.port.name, False), f"ae{member.channel.number - 1}" if member else "-", n.info.chassis,
                     n.info.port, n.info.device))
    return table(rows, (19, 20, 20, 20, 20))


def vlans(d: "CiscoDevice") -> str:
    from ..junos import leaf
    names = {leaf(v, "vlan-id"): name for (name,), v in (leaf(d.front.current(), "vlans") or {}).items()}
    out = [f"{'Routing instance':<24}{'VLAN name':<22}{'Tag':<14}Interfaces"]
    for vlan in sorted(d.bridge.vlans.values(), key=lambda v: v.id):
        out.append(f"{'default-switch':<24}{names.get(str(vlan.id), vlan.name):<22}{vlan.id}")
        out += [f"{'':<60}{d.shown_name(p.name)}{'*' if p.is_up else ''}" for p in d.bridge.ports if p.carries(vlan.id)]
    return "\n".join(out)


def switching_table(d: "CiscoDevice") -> str:
    from ..junos import leaf
    names = {leaf(v, "vlan-id"): name for (name,), v in (leaf(d.front.current(), "vlans") or {}).items()}
    entries = d.bridge.entries()
    rows = [("   Vlan", "MAC", "MAC", "Age", "Logical"), ("   name", "address", "flags", "", "interface")]
    rows += [(f"   {names.get(str(v), v)}", m, "S" if d.bridge.secured(v, m) else "D", "-", d.shown_name(p.name))
             for v, m, p in entries]
    return ("\nMAC flags (S - static MAC, D - dynamic MAC, L - locally learned, P - Persistent static)\n\n"
            f"Ethernet switching table : {len(entries)} entries, {len(entries)} learned\nRouting instance : default-switch\n"
            + table(rows, (23, 20, 10, 9, 20)))


def spanning_tree(d: "CiscoDevice") -> str:
    out = []
    roles = {"root": "ROOT", "designated": "DESG", "alternate": "ALT", "backup": "BKUP"}
    for number, i in sorted(d.bridge.stp.instances.items()):
        if not i.ports:
            continue
        rows = [("Interface", "Port ID", "Designated", "Designated", "Port", "State", "Role"),
                ("", "", "port ID", "bridge ID", "Cost", "", "")]
        for e in i.ports.values():
            port = f"{e.port.stp_priority}:{e.port.index + 1}"
            bridge = e.info.bridge if e.info else i.id
            far = f"{e.info.port >> 8}:{e.info.port & 0xFF}" if e.info else port
            rows.append((d.shown_name(e.port.name, False), port, far, f"{bridge[0]}.{bridge[1]:012x}", e.cost,
                         {"forwarding": "FWD", "learning": "LRN"}.get(e.state, "BLK"), roles[e.role]))
        out += [f"Spanning tree interface parameters for VLAN {number}", "", table(rows, (15, 10, 12, 20, 7, 7, 5)), ""]
    return "\n".join(out).rstrip() or "Spanning tree is not enabled"


def lacp(d: "CiscoDevice") -> str:
    out = []
    for channel in d.bridge.channels.all:
        rows = [("LACP protocol:", "Receive State", "Transmit State", "Mux State")]
        for m in channel.members:
            good = m.state == "bundled"
            rows.append((f"  {d.shown_name(m.port.name, False)}", "Current" if good else "Defaulted", "Fast periodic",
                         "Collecting distributing" if good else "Detached"))
        out += [f"Aggregated interface: ae{channel.number - 1}", table(rows, (23, 15, 17, 24)), ""]
    return "\n".join(out).rstrip()


# --- OSPF -----------------------------------------------------------------------------------
def _ospf(d: "CiscoDevice") -> Any:
    if not d.ospf:
        raise TerminalError("OSPF instance is not running")
    return d.ospf


def ospf_neighbor(d: "CiscoDevice") -> str:
    rows = [("Address", "Interface", "State", "ID", "Pri", "Dead")]
    for link in _ospf(d).links.values():
        for n in link.neighbors.values():
            rows.append((n.ip, d.shown_name(link.iface.name), OSPF_STATES.get(STATES[n.state], STATES[n.state]),
                         n.id, f"{n.priority:>3}", f"{max(0, n.expires - d.clock.now):>4.0f}"))
    return table(rows, (17, 23, 10, 16, 4, 5)) if len(rows) > 1 else ""


def ospf_interface(d: "CiscoDevice") -> str:
    o = _ospf(d)
    rows = [("Interface", "State", "Area", "DR ID", "BDR ID", "Nbrs")]
    names = {"P2P": "PtToPt", "Waiting": "Waiting", "DROther": "DRother", "Loopback": "DRother"}
    for link in o.links.values():
        ids = {link.ip: o.id, **{n.ip: n.id for n in link.neighbors.values()}}
        rows.append((d.shown_name(link.iface.name), names.get(link.state, link.state), link.area,
                     ids.get(link.dr, "0.0.0.0"), ids.get(link.bdr, "0.0.0.0"), f"{len(link.neighbors):>4}"))
    return table(rows, (20, 8, 16, 16, 16, 5))


def ospf_overview(d: "CiscoDevice") -> str:
    o = _ospf(d)
    out = ["Instance: master", f"  Router ID: {o.id}", "  Route table index: 0"]
    out += ["  Area border router"] if o.is_border else []
    out += ["  AS boundary router"] if o.is_asbr else []
    for area, db in sorted(o.areas.items()):
        up = sum(len(k.full) for k in o.links.values() if k.area == area)
        out += [f"  Area: {area}", f"    Stub type: {'Stub' if area in o.stubs else 'Not Stub'}",
                "    Authentication Type: None", "    Neighbors", f"      Up (in full state): {up}"]
    return "\n".join([*out, "  Topology: default (ID 0)", f"    Prefix export count: {len(o._externals())}",
                      f"    Full SPF runs: {o.spf_runs}"])


def ospf_database(d: "CiscoDevice") -> str:
    o, out = _ospf(d), []
    kinds = {ROUTER: "Router", NETWORK: "Network", SUMMARY: "Summary", ASBR: "ASBRSum"}

    def rows(entries: Any, name: str) -> str:
        body = [(" Type", "     ID", "             Adv Rtr", "         Seq", "    Age", "Opt", "Cksum", "Len")]
        for e in entries:
            mine = "*" if e.lsa.router == o.id else " "
            body.append((f"{name if name else kinds[e.lsa.kind]:<8}", f"{mine}{e.lsa.id}", f"   {e.lsa.router}",
                         f"0x{e.header.seq & 0xFFFFFFFF:08x}", f"{o.age(e):>5}", " 0x22", f"0x{e.header.checksum:04x}", f"{e.header.length:>3}"
                         if hasattr(e.header, "length") else ""))
        body[0] = (" Type", " ID", "   Adv Rtr", "  Seq", "  Age", " Opt", "Cksum", "Len")
        return table(body, (9, 18, 19, 13, 7, 6, 8, 4))
    for area, db in sorted(o.areas.items()):
        entries = [e for k, e in sorted(db.items(), key=lambda item: (item[0][0], item[1].lsa.id)) if k[0] in kinds]
        out += ["", f"    OSPF database, Area {area}", rows(entries, "")]
    if o.external:
        out += ["    OSPF AS SCOPE link state database", rows([e for k, e in o.external.items() if k[0] == EXTERNAL], "Extern")]
    return "\n".join(out)


# --- BGP --------------------------------------------------------------------------------------
def _bgp(d: "CiscoDevice") -> Any:
    if not d.bgp:
        raise TerminalError("BGP is not running")
    return d.bgp


def bgp_summary(d: "CiscoDevice") -> str:
    b = _bgp(d)
    total = sum(len(p.heard) for p in b.peers.values())
    active = sum(1 for best, *_ in b.paths.values() if best and best.peer)
    down = sum(p.session is None for p in b.peers.values())
    out = ["Threading mode: BGP I/O", f"Groups: {max(1, len({p.asn for p in b.peers.values()}))} Peers: {len(b.peers)} Down peers: {down}",
           "Table          Tot Paths  Act Paths Suppressed    History Damp State    Pending", "inet.0",
           f"{total:>24}{active:>11}{0:>11}{0:>11}{0:>11}{0:>11}",
           "Peer                     AS      InPkt     OutPkt    OutQ   Flaps Last Up/Dwn State|#Active/Received/Accepted/Damped..."]
    for p in b.peers.values():
        used = sum(1 for best, *_ in b.paths.values() if best and best.peer is p)
        state = "Establ" if p.session else {"CONNECT": "Connect", "ACTIVE": "Active"}.get(p.state.upper(), p.state.title())
        out.append(f"{str(p.ip):<20}{p.asn:>7}{p.received:>11}{p.sent:>11}{0:>8}{p.resets:>8}{ago(d.clock.now - p.since):>12} {state}")
        if p.session:
            out.append(f"  inet.0: {used}/{len(p.heard)}/{len(p.kept)}/0")
    return "\n".join(out)


def bgp_neighbor(d: "CiscoDevice", ip: IPv4Address | None = None) -> str:
    b, out = _bgp(d), []
    for p in b.peers.values():
        if ip not in (None, p.ip):
            continue
        s = p.session
        local = s.conn.local if s else ("", 0)
        remote = s.conn.remote if s else (p.ip, 179)
        out += [f"Peer: {remote[0]}+{remote[1]} AS {p.asn:<6} Local: {local[0]}+{local[1]} AS {b.asn}" if s else
                f"Peer: {p.ip} AS {p.asn} Local: unspecified AS {b.asn}"]
        out += [f"  Description: {p.description}"] if p.description else []
        out += [f"  Type: {'Internal' if p.asn == b.asn else 'External'}    State: {'Established' if s else p.state.title()}"
                f"    Flags: <{'Sync' if s else ''}>", f"  Last State: {'OpenConfirm' if s else 'Active'}      Last Event: "
                f"{'RecvKeepAlive' if s else 'ConnectRetry'}", f"  Last Error: {p.last_reset or 'None'}"]
        for way, name in (("Export", p.map_out), ("Import", p.map_in)):
            out += [f"  {way}: [ {name.replace('+', ' ')} ]"] if name and name != "bgp-only" else []
        out += [f"  Holdtime: {p.hold or b.hold} Preference: {d.style.bgp[0]}", f"  Number of flaps: {p.resets}"]
        if s:
            out += [f"  Peer ID: {s.open.id if s.open else ''}      Local ID: {b.id}           Active Holdtime: {s.hold}",
                    f"  Keepalive Interval: {s.hold // 3}", "  Table inet.0", "    RIB State: BGP restart is complete",
                    f"    Received prefixes:            {len(p.heard)}", f"    Accepted prefixes:            {len(p.kept)}",
                    f"    Advertised prefixes:          {len(p.told)}"]
        out.append("")
    if not out:
        raise TerminalError("No such neighbor")
    return "\n".join(out).rstrip()


def bgp_routes(d: "CiscoDevice", ip: IPv4Address, received: bool) -> str:
    """What a neighbour sent us before our rules, or what we send it."""
    b = _bgp(d)
    if ip not in b.peers:
        raise TerminalError("No such neighbor")
    peer = b.peers[ip]
    entries = _entries(d)
    head = f"\ninet.0: {len(entries)} destinations, {sum(map(len, entries.values()))} routes ({len(entries)} active, 0 holddown, 0 hidden)"
    rows = [("  Prefix", "Nexthop", "MED", "Lclpref", "AS path")]
    for network, a in sorted((peer.heard if received else peer.told).items()):
        best = b.best(network)
        active = "*" if not received or best and best.peer is peer else " "
        path = " ".join(map(str, a.path if received or peer.asn == b.asn else a.path[1:]))
        rows.append((f"{active} {network}", a.next_hop if received else "Self" if peer.asn != b.asn or a.next_hop == peer.ip else a.next_hop,
                     "" if a.med is None else a.med, "" if a.local_pref is None else a.local_pref,
                     f"{path} {'?' if a.origin == INCOMPLETE else 'I'}".strip()))
    return head + "\n" + table(rows, (26, 21, 9, 11, 20))


# --- the rest -------------------------------------------------------------------------------------
def vrrp(d: "CiscoDevice") -> str:
    rows = [("Interface", "State", "Group", "VR state", "VR Mode", "Timer", "Type", "Address")]
    for g in d.gateways.all:
        name = d.shown_name(g.iface.name)
        state = {"Master": "master", "Backup": "backup"}.get(g.state, "init")
        rows.append((name, _up(g.iface.is_up), f"{g.number:>4}", state, "Active", "", "lcl", g.iface.ip or ""))
        rows.append(("", "", "", "", "", "", "vip", g.ip or ""))
    return table(rows, (13, 12, 8, 14, 10, 8, 6, 16)) if len(rows) > 1 else "vrrp: no groups are configured"


def dhcp_binding(d: "CiscoDevice") -> str:
    rows = [("IP address", "Session Id", "Hardware address", "Expires", "State", "Interface")]
    for n, b in enumerate(d.dhcp_server.active() if d.dhcp_server else [], 1):
        iface = next((i for i in d.interfaces.values() if i.address and b.ip in i.address.network), None)
        rows.append((b.ip, n, b.mac, round(b.expires - d.clock.now), "BOUND", d.shown_name(iface.name) if iface else ""))
    return table(rows, (18, 12, 19, 12, 11, 20))


def firewall(d: "CiscoDevice", only: str | None = None) -> str:
    rules, out = d.front.rules, []
    for name, terms in rules.filters.items():
        if only not in (None, name):
            continue
        out += [f"\nFilter: {name}", f"Counters:\n{'Name':<49}{'Bytes':>14}{'Packets':>21}"]
        for counter in dict.fromkeys(c for _, _, _, c in terms if c):
            out.append(f"{counter:<49}{rules.counters[f'{name}/{counter}/bytes']:>14}{rules.counters[f'{name}/{counter}']:>21}")
    if only and not out:
        raise TerminalError(f"error: filter {only} not found")
    return "\n".join(out)


def _first_packet(c: Any) -> IPv4:
    """What the conversation began with, as the policies saw it."""
    ports = c.client[1].to_bytes(2, "big") + c.server_out[1].to_bytes(2, "big") if c.proto in (6, 17) else b"\x08\0\0\0"
    return IPv4(c.client[0], c.server_out[0], c.proto, ports)


def sessions(d: "CiscoDevice", summary: bool = False) -> str:
    found = list(d.stack.gate.connections)
    if summary:
        return (f"Unicast-sessions: {len(found)}\nMulticast-sessions: 0\nFailed-sessions: 0\n"
                f"Sessions-in-use: {len(found)}")
    out, rules = [], d.front.rules
    numbers = {(ends, name): n for n, (ends, name) in enumerate(((e, p[0]) for e, group in rules.policies.items() for p in group), 4)}
    for c in found:
        source, target = rules.zones.get(c.came_in, ""), rules.zones.get(c.goes_out, "junos-host")
        policy = "self-traffic-policy/1" if not c.goes_out else "default-policy/2"
        for name, match, applications, _ in rules.policies.get((source, target), []) if c.goes_out else []:
            packet = _first_packet(c)
            if match.covers(packet) and (not applications or any(m.covers(packet) for m in applications)):
                policy = f"{name}/{numbers[(source, target), name]}"
                break
        name = PROTOCOLS.get(c.proto, str(c.proto))
        first, back = d.shown_name(c.came_in), d.shown_name(c.goes_out) if c.goes_out else ".local..0"
        state = "Valid" if c.state != "new" else "Pending"
        out += [f"Session ID: {c.number}, Policy name: {policy}, Timeout: {max(0, round(c.timeout - (d.clock.now - c.seen)))}, {state}",
                f"  In: {c.client[0]}/{c.client[1]} --> {c.server[0]}/{c.server[1]};{name}, If: {first}",
                f"  Out: {c.server_out[0]}/{c.server_out[1]} --> {c.client_out[0]}/{c.client_out[1]};{name}, If: {back}", ""]
    return "\n".join([*out, f"Total sessions: {len(found)}"])


def policies(d: "CiscoDevice") -> str:
    from ..junos import has, leaf
    rules = d.front.rules
    out = [f"Default policy: {'permit' if has(rules.security, 'policies', 'default-policy', 'permit-all') else 'deny'}-all"]
    n = 4
    for (source, target), listed in rules.policies.items():
        out.append(f"From zone: {source}, To zone: {target}")
        group = leaf(rules.security, "policies")["from-zone", source, "to-zone", target]
        for at, (name, match, _, action) in enumerate(listed, 1):
            words = leaf(group["policy", name], "match")
            out += [f"  Policy: {name}, State: enabled, Index: {n}, Scope Policy: 0, Sequence number: {at}",
                    f"    Source addresses: {', '.join(leaf(words, 'source-address'))}",
                    f"    Destination addresses: {', '.join(leaf(words, 'destination-address'))}",
                    f"    Applications: {', '.join(leaf(words, 'application'))}", f"    Action: {action}"]
            n += 1
    return "\n".join(out)


def zones(d: "CiscoDevice") -> str:
    rules, out = d.front.rules, []
    for zone in dict.fromkeys(rules.zones.values()):
        names = [name for name, z in rules.zones.items() if z == zone]
        out += [f"Security zone: {zone}", "  Policy configurable: Yes", f"  Interfaces bound: {len(names)}", "  Interfaces:",
                *(f"    {d.shown_name(name)}" for name in names), ""]
    return "\n".join(out).rstrip()


def nat_rules(d: "CiscoDevice", kind: str) -> str:
    found = d.front.rules.nat[kind]
    out = [f"Total {'static-nat ' if kind == 'static' else ''}rules: {len(found)}"]
    for n, entry in enumerate(found, 1):
        title, rule = entry[0].split("/", 1)
        out += [f"{kind.title()} NAT rule: {rule:<20} Rule-set: {title}", f"  Rule-Id                    : {n}"]
        if kind == "static":
            out += [f"  Destination addresses      : {entry[2]}", f"  Host addresses             : {entry[3]}"]
        else:
            how = entry[3]
            out += [f"  Action                     : {how if isinstance(how, str) else 'pool'}",
                    f"  Translation hits           : {entry[2].hits}"]
    return "\n".join(out)
