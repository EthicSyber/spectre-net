"""Output of the "show" commands for routes, OSPF, BGP, shared gateways and tunnels, laid out like IOS."""
from __future__ import annotations

import re
from ipaddress import IPv4Address, IPv4Network
from typing import TYPE_CHECKING, Any, Iterable

from ..errors import TerminalError
from ..interfaces import Interface
from ..ospf import FULL, STATES
from ..packets.bgp import INCOMPLETE
from ..packets.ospf import ASBR, EXTERNAL, NETWORK, ROUTER, SUMMARY
from .base import table
from .vpn import protection_text, tunnel_text

if TYPE_CHECKING:
    from ..bgp import Bgp, BgpPath, Peer
    from ..devices import CiscoDevice
    from ..gateways import SharedGateway
    from ..ospf import Link, Neighbor, Ospf
    from ..policy import Step
    from ..routing import Route


def ago(seconds: float) -> str:
    """How long something has lasted: 00:04:10, then 1d02h, then 3w2d."""
    whole = int(seconds)
    if whole < 86400:
        return f"{whole // 3600:02d}:{whole // 60 % 60:02d}:{whole % 60:02d}"
    if whole < 7 * 86400:
        return f"{whole // 86400}d{whole // 3600 % 24:02d}h"
    return f"{whole // 604800}w{whole // 86400 % 7}d"


def upper(what: Any) -> str:
    """IOS prints IPv6 addresses in capitals."""
    text = str(what)
    return re.sub(r"[0-9a-f]*:[0-9a-f:.]*", lambda m: m.group().upper(), text) if ":" in text else text


def area_text(area: IPv4Address) -> str:
    return str(int(area)) if int(area) < 65536 else str(area)


# --- the routing table ---------------------------------------------------------
def _how(d: "CiscoDevice", r: "Route") -> str:
    if not r.next_hop:
        return f"is directly connected, {r.interface.name}"
    age = f", {ago(d.clock.now - r.since)}" if r.source[0] in "OB" else ""
    return f"[{r.distance}/{r.metric}] via {r.next_hop}{age}" + (f", {r.interface.name}" if r.interface else "")


def _code(r: "Route") -> str:
    source = "S" if r.source == "D" else r.source
    if r.network.prefixlen:
        return source
    return f"{source}*" if len(source) == 1 else f"O*{source[2:]}"


def major(network: IPv4Network) -> IPv4Network | None:
    """The classful network a route is listed under, or None when it is not a subnet of one."""
    first = int(network.network_address) >> 24
    size = 8 if first < 128 else 16 if first < 192 else 24
    return network.supernet(new_prefix=size) if network.prefixlen >= size and network.prefixlen else None


def ip_route(d: "CiscoDevice", only: tuple[str, ...] | None = None) -> str:
    if not d.stack.forwarding:
        return "\n".join([f"Default gateway is {d.gateway or 'not set'}", "",
                          "Host               Gateway           Last Use    Total Uses  Interface",
                          "ICMP redirect cache is empty"])
    routes = [r for r in d.stack.routes() if only is None or r.source in only]
    default = next((r for r in d.stack.routes() if r.network.prefixlen == 0), None)
    out = ["Codes: L - local, C - connected, S - static, R - RIP, M - mobile, B - BGP",
           "       D - EIGRP, EX - EIGRP external, O - OSPF, IA - OSPF inter area",
           "       N1 - OSPF NSSA external type 1, N2 - OSPF NSSA external type 2",
           "       E1 - OSPF external type 1, E2 - OSPF external type 2",
           "       * - candidate default", "",
           f"Gateway of last resort is {default.next_hop or '0.0.0.0'} to network 0.0.0.0" if default
           else "Gateway of last resort is not set", ""]
    groups: dict[Any, list[tuple[IPv4Network, list[str]]]] = {}
    for r in routes:
        group = groups.setdefault(major(r.network), [])
        if group and group[-1][0] == r.network:  # another way to the same place
            group[-1][1].append(" " * 21 + _how(d, r))
            continue
        plain = group == [] and r.source != "C" and major(r.network) in (None, r.network)
        code = _code(r)
        group.append((r.network, [f"{code:<{6 if plain else 9}}{r.network} {_how(d, r)}"]))
        if r.source == "C" and r.network.prefixlen < 32:
            group.append((IPv4Network(r.interface.ip),
                          [f"L        {r.interface.ip}/32 is directly connected, {r.interface.name}"]))
    for top, group in groups.items():
        if top is None or len(group) == 1 and group[0][0] == top:
            out += [line for _, lines in group for line in lines]
            continue
        sizes = {network.prefixlen for network, _ in group}
        many = f"{len(group)} subnets"
        out.append(f"      {top.network_address}/{top.prefixlen if len(sizes) > 1 else min(sizes)} is "
                   + (f"variably subnetted, {many}, {len(sizes)} masks" if len(sizes) > 1 else f"subnetted, {many}"))
        for network, lines in group:
            if len(lines[0]) > 6 and lines[0][6] != " " and lines[0][:2] != "O ":
                lines[0] = lines[0][:6] + "   " + lines[0][6:]
            out += lines
    return "\n".join(out)


def route_entry(d: "CiscoDevice", ip: IPv4Address) -> str:
    found = d.stack._matching(ip)
    if not found:
        return "% Network not in table"
    r = found[0]
    known = {"C": "connected", "S": "static", "D": "static", "B": f"bgp {d.bgp.asn if d.bgp else ''}"}
    via = known.get(r.source, f"ospf {d.ospf.number if d.ospf else ''}").strip()
    kind = {"O": ", type intra area", "O IA": ", type inter area", "O E1": ", type extern 1",
            "O E2": ", type extern 2", "C": " (connected, via interface)"}.get(r.source, "")
    out = [f"Routing entry for {r.network}",
           f'  Known via "{via}", distance {r.distance}, metric {r.metric}{kind}', "  Routing Descriptor Blocks:"]
    for n, way in enumerate(found):
        place = str(way.next_hop) if way.next_hop else "directly connected"
        if way.source[0] in "OB":
            place += f", {ago(d.clock.now - way.since)} ago"
        out += [f"  {'*' if n == 0 else ' '} {place}" + (f", via {way.interface.name}" if way.interface else ""),
                f"      Route metric is {way.metric}, traffic share count is 1"]
    return "\n".join(out)


# --- OSPF --------------------------------------------------------------------
def _ospf(d: "CiscoDevice") -> "Ospf":
    if not d.ospf:
        raise TerminalError("OSPF: No router process is configured")
    return d.ospf


def _role(link: "Link", n: "Neighbor") -> str:
    if link.kind != "broadcast":
        return "  -"
    return "DR" if n.ip == link.dr else "BDR" if n.ip == link.bdr else "DROTHER"


def ospf_neighbor(d: "CiscoDevice") -> str:
    rows = [("Neighbor ID", "Pri", "State", "Dead Time", "Address", "Interface")]
    for link in _ospf(d).links.values():
        for n in link.neighbors.values():
            state = f"{STATES[n.state]}/{_role(link, n)}"
            priority = n.priority if link.kind == "broadcast" else 0
            rows.append((n.id, f"{priority:>3}", state, ago(max(0.0, n.expires - d.clock.now)), n.ip, link.iface.name))
    return "" if len(rows) == 1 else "\n" + table(rows, (16, 6, 16, 12, 16, 20))


def ospf_neighbor_detail(d: "CiscoDevice") -> str:
    out = []
    for link in _ospf(d).links.values():
        for n in link.neighbors.values():
            out += [f" Neighbor {n.id}, interface address {n.ip}",
                    f"    In the area {area_text(link.area)} via interface {link.iface.name}",
                    f"    Neighbor priority is {n.priority}, State is {STATES[n.state]}",
                    f"    DR is {n.dr} BDR is {n.bdr}",
                    f"    Dead timer due in {ago(max(0.0, n.expires - d.clock.now))}",
                    f"    Neighbor is up for {ago(d.clock.now - n.since)}" if n.state == FULL else "",
                    f"    Link State retransmission queue length is {len(n.unacked)}"]
    return "\n".join(line for line in out if line)


def ospf_interface_brief(d: "CiscoDevice") -> str:
    o = _ospf(d)
    states = {"Loopback": "LOOP", "Waiting": "WAIT", "DROther": "DROTH"}
    rows = [("Interface", "PID", "Area", "IP Address/Mask", "Cost", "State", "Nbrs F/C")]
    for link in o.links.values():
        rows.append(
            (
                link.iface.short,
                o.number,
                area_text(link.area),
                f"{link.ip}/{link.network.prefixlen}",
                o.cost_of(link.iface),
                states.get(link.state, link.state),
                f"{_adjacent(link)}/{len(link.neighbors)}",
            )
        )
    return table(rows, (13, 6, 16, 19, 6, 6, 8))


def _adjacent(link: "Link") -> int:
    return len(link.full)


def ospf_interface(d: "CiscoDevice", name: str | None = None) -> str:
    o, out = _ospf(d), []
    links = [k for k in o.links.values() if name is None or k.iface is d.interface(name)]
    if name and not links:
        return f"%OSPF: OSPF not enabled on {d.interface(name).name}"
    for link in links:
        i = link.iface
        kind = {"loopback": "LOOPBACK", "point-to-point": "POINT_TO_POINT", "broadcast": "BROADCAST"}[link.kind]
        out += [f"{i.name} is up, line protocol is up",
                f"  Internet Address {link.ip}/{link.network.prefixlen}, Area {area_text(link.area)}",
                f"  Process ID {o.number}, Router ID {o.id}, Network Type {kind}, Cost: {o.cost_of(i)}"]
        if link.kind == "loopback":
            out.append("  Loopback interface is treated as a stub Host")
            continue
        state = {"P2P": "POINT_TO_POINT", "Waiting": "WAITING", "DROther": "DROTHER"}.get(link.state, link.state)
        out.append(f"  Transmit Delay is 1 sec, State {state}"
                   + (f", Priority {i.ospf.priority}" if link.kind == "broadcast" else ""))
        ids = {link.ip: o.id, **{n.ip: n.id for n in link.neighbors.values()}}
        for title, ip in (("Designated Router", link.dr), ("Backup Designated router", link.bdr)):
            if link.kind == "broadcast":
                out.append(f"  {title} (ID) {ids.get(ip, ip)}, Interface address {ip}" if int(ip)
                           else f"  No {title.lower()} on this network")
        out.append(f"  Timer intervals configured, Hello {link.hello}, Dead {link.dead}, Wait {link.dead}, "
                   "Retransmit 5")
        out.append("    No Hellos (Passive interface)" if link.passive else
                   f"  Neighbor Count is {len(link.neighbors)}, Adjacent neighbor count is {_adjacent(link)}")
        for n in link.neighbors.values():
            role = {"DR": "  (Designated Router)", "BDR": "  (Backup Designated Router)"}.get(_role(link, n), "")
            if n.state == FULL:
                out.append(f"    Adjacent with neighbor {n.id}{role}")
    return "\n".join(out)


def ospf(d: "CiscoDevice") -> str:
    o = _ospf(d)
    out = [f' Routing Process "ospf {o.number}" with ID {o.id or "0.0.0.0"}']
    if o.is_border:
        out.append(" It is an area border router")
    if o.is_asbr:
        out += [" It is an autonomous system boundary router", " Redistributing External Routes from,"]
        out += [f"    {source}" for source in o.redistribute]
    out += [" Initial SPF schedule delay 5000 msecs", " Minimum LSA interval 5 secs", " Minimum LSA arrival 1000 msecs",
            f" Number of external LSA {len(o.external)}",
            f" Number of areas in this router is {len(o.areas)}. {sum(a not in o.stubs for a in o.areas)} normal "
            f"{sum(a in o.stubs for a in o.areas)} stub 0 nssa",
            f" Reference bandwidth unit is {o.reference} mbps"]
    for area, db in sorted(o.areas.items()):
        links = [k for k in o.links.values() if k.area == area]
        out += [f"    Area {'BACKBONE(0)' if not int(area) else area_text(area)}",
                f"        Number of interfaces in this area is {len(links)}"
                + (f" ({n} loopback)" if (n := sum(k.kind == "loopback" for k in links)) else "")]
        if area in o.stubs:
            out.append("        It is a stub area" + (", no summary LSA in this area" if o.stubs[area] else ""))
        out += ["        Area has no authentication", f"        SPF algorithm executed {o.spf_runs} times",
                f"        Number of LSA {len(db)}"]
    return "\n".join(out)


def ospf_database(d: "CiscoDevice") -> str:
    o = _ospf(d)
    out = ["", f"            OSPF Router with ID ({o.id or '0.0.0.0'}) (Process ID {o.number})"]
    titles = ((ROUTER, "Router Link States"), (NETWORK, "Net Link States"), (SUMMARY, "Summary Net Link States"),
              (ASBR, "Summary ASB Link States"))

    def section(title: str, entries: list, last: str = "") -> None:
        rows = [("Link ID", "ADV Router", "Age", "Seq#", "Checksum" + f" {last}" * bool(last))]
        for e in entries:
            extra = f" {len(e.lsa.body.links)}" if last == "Link count" else f" {e.lsa.body.tag}" if last else ""
            rows.append((e.lsa.id, e.lsa.router, o.age(e), f"0x{e.header.seq & 0xFFFFFFFF:08X}",
                         f"0x{e.header.checksum:06X}{extra}"))
        out.extend(["", f"                {title}", "", table(rows, (16, 16, 12, 11, 20))])

    for area, db in sorted(o.areas.items()):
        for kind, title in titles:
            entries = sorted((e for k, e in db.items() if k[0] == kind), key=lambda e: (e.lsa.id, e.lsa.router))
            if entries:
                section(f"{title} (Area {area_text(area)})", entries, "Link count" if kind == ROUTER else "")
    if o.external:
        section("Type-5 AS External Link States", sorted((e for k, e in o.external.items() if k[0] == EXTERNAL),
                                                         key=lambda e: (e.lsa.id, e.lsa.router)), "Tag")
    return "\n".join(out)


def ospf_border_routers(d: "CiscoDevice", o: "Ospf | None" = None) -> str:
    o = o or _ospf(d)
    out = ["", f"            OSPF{'v3' * (o.protocol == 'ospf3')} Router with ID ({o.id}) (Process ID {o.number})", "",
           "                Base Topology (MTID 0)", "", "Internal Router Routing Table",
           "Codes: i - Intra-area route, I - Inter-area route", ""]
    found = {(router, path.area): (path, "ABR") for (_, router), path in o.borders.items()}
    for router, path in o.asbrs.items():
        both = (router, path.area) in found
        found[router, path.area] = path, "ABR/ASBR" if both else "ASBR"
    for (router, area), (path, role) in sorted(found.items(), key=lambda e: (e[0][0], str(e[0][1]))):
        for iface, hop in sorted(path.hops, key=lambda h: (h[0].name, str(h[1]))):
            out.append(f"{'i' if path.kind == 'O' else 'I'} {router} [{path.cost}] via {upper(hop)}, {iface.name}, {role}, "
                       f"Area {area_text(area)}")
    return "\n".join(out)


def protocols(d: "CiscoDevice") -> str:
    out = ["*** IP Routing is NSF aware ***", ""]
    if d.ospf:
        o = d.ospf
        stubs = sum(a in o.stubs for a in o.areas)
        out += [f'Routing Protocol is "ospf {o.number}"', "  Outgoing update filter list for all interfaces is not set",
                "  Incoming update filter list for all interfaces is not set", f"  Router ID {o.id or '0.0.0.0'}"]
        if o.is_border or o.is_asbr:
            out.append("  It is an " + " and ".join(["area border"] * o.is_border + ["autonomous system boundary"]
                                                    * o.is_asbr) + " router")
        out += [
            f"  Number of areas in this router is {len(o.areas)}. {len(o.areas) - stubs} normal {stubs} stub 0 nssa",
            "  Maximum path: 4",
            "  Routing for Networks:",
        ]
        out += [f"    {n.network_address} {n.hostmask} area {area_text(a)}" for n, a in o.networks]
        direct = [k.iface.name for k in o.links.values() if k.iface.ospf.area is not None]
        out += ["  Routing on Interfaces Configured Explicitly:", *(f"    {name}" for name in direct)] if direct else []
        quiet = [k.iface.name for k in o.links.values() if k.passive]
        out += ["  Passive Interface(s):", *(f"    {name}" for name in quiet)] if quiet else []
        out += ["  Routing Information Sources:", "    Gateway         Distance      Last Update"]
        for router in sorted({e.lsa.router for db in (*o.areas.values(), o.external) for e in db.values()} - {o.id}):
            newest = max((e.at for db in (*o.areas.values(), o.external) for e in db.values()
                          if e.lsa.router == router), default=0.0)
            out.append(f"    {router!s:<16}{o.distance:>8}      {ago(d.clock.now - newest)}")
        out += [f"  Distance: (default is {o.distance})", ""]
    if d.bgp:
        b = d.bgp
        out += [f'Routing Protocol is "bgp {b.asn}"', "  IGP synchronization is disabled",
                "  Automatic route summarization is disabled", f"  Maximum path: {b.maximum_paths}",
                "  Neighbor(s):", *(f"    {ip}" for ip in b.peers), "  Routing Information Sources:",
                "    Gateway         Distance      Last Update"]
        out += [f"    {p.ip!s:<16}{200 if p.asn == b.asn else 20:>8}      {ago(d.clock.now - p.since)}"
                for p in b.peers.values() if p.session]
        out += ["  Distance: external 20 internal 200 local 200", ""]
    return "\n".join(out).rstrip()


# --- BGP ---------------------------------------------------------------------
def _bgp(d: "CiscoDevice") -> "Bgp":
    if not d.bgp:
        raise TerminalError("BGP not active")
    return d.bgp


def _origin(path: "BgpPath") -> str:
    a = path.attributes
    return " ".join([*map(str, a.path), "?" if a.origin == INCOMPLETE else "i"])


def _bgp_head(b: "Bgp") -> list[str]:
    return [f"BGP table version is {b.version}, local router ID is {b.id or '0.0.0.0'}",
            "Status codes: s suppressed, d damped, h history, * valid, > best, i - internal,",
            "              r RIB-failure, S Stale, m multipath, b backup-path, f RT-Filter",
            "Origin codes: i - IGP, e - EGP, ? - incomplete", "",
            "     Network          Next Hop            Metric LocPrf Weight Path"]


def _bgp_row(name: str, marks: str, hop: Any, metric: Any, pref: Any, weight: int, rest: str) -> list[str]:
    lines = []
    if len(name) > 16:
        lines, name = [f"{marks}{name}"], ""
        marks = "     "
    if len(str(hop)) > 15:
        lines.append(f"{marks}{name:<17}{hop}")
        marks, name, hop = " " * 5, "", ""
    text = f"{marks}{name:<17}{hop!s:<16}{metric:>10}{pref:>7}{weight:>7} {rest}"
    return [*lines, text]


def bgp(d: "CiscoDevice", only: Any = None, version: int = 4) -> str:
    b, rows = _bgp(d), []
    if only is not None and only not in b.peers:
        raise TerminalError("No such neighbor or address family")
    table_now = {(r.network, r.next_hop) for r in (d.stack if version == 4 else d.stack.v6).routes() if r.source == "B"}
    hidden = [n for n, summary in b.aggregates.items() if summary and n in b.paths and n.version == version]
    for network in sorted(n for n in b.paths if n.version == version):
        best, *rest = b.paths[network]
        name = upper(network)
        if version == 4 and (major(network) == network or not network.prefixlen):
            name = str(network.network_address) if network.prefixlen else "0.0.0.0"
        used = b.used(network)
        for path in [best, *rest]:
            if path is None or only is not None and (path.peer is None or path.peer.ip != only):
                continue
            a = path.attributes
            suppressed = any(network != n and network.subnet_of(n) for n in hidden)
            first = "s" if suppressed else "r" if path is best and path.peer and \
                (network, a.next_hop) not in table_now else "*" if path.metric is not None else " "
            second = ">" if path is best else "m" if path in used else " "
            inside = "i" if path.peer and path.peer.asn == b.asn else " "
            pref = "" if path.peer is None or path.peer.asn != b.asn and path.local_pref == b.default_local_pref \
                else path.local_pref
            rows += _bgp_row(name, f" {first}{second}{inside} ", upper(a.next_hop), "" if a.med is None else a.med, pref,
                             path.weight, _origin(path))
            name = "" if only is None else name
    return "\n".join([*_bgp_head(b), *rows]) if rows else ""


def bgp_advertised(d: "CiscoDevice", ip: Any, version: int = 4) -> str:
    b = _bgp(d)
    if ip not in b.peers:
        raise TerminalError("No such neighbor or address family")
    rows = []
    told = {n: a for n, a in b.peers[ip].told.items() if n.version == version}
    for network in sorted(told):
        a = told[network]
        best = b.best(network)
        shown = best.attributes if best else a
        weight = best.weight if best else 0
        path = " ".join([*map(str, shown.path), "?" if shown.origin == INCOMPLETE else "i"])
        rows += _bgp_row(upper(network), " *>  ", upper(shown.next_hop), "" if a.med is None else a.med, "", weight, path)
    return "\n".join([*_bgp_head(b), *rows, "", f"Total number of prefixes {len(told)}"])


def bgp_summary(d: "CiscoDevice", version: int = 4) -> str:
    b = _bgp(d)
    known = [options for network, options in b.paths.items() if network.version == version]
    paths = sum(sum(p is not None for p in options) for options in known)
    out = [f"BGP router identifier {b.id or '0.0.0.0'}, local AS number {b.asn}",
           f"BGP table version is {b.version}, main routing table version {b.version}"]
    if known:
        out.append(f"{len(known)} network entries, {paths} path entries")
    rows = [("Neighbor", "V", "AS MsgRcvd MsgSent   TblVer  InQ OutQ Up/Down ", "State/PfxRcd")]
    for p in b.peers.values():
        if version not in p.families:
            continue
        when = ago(d.clock.now - p.since) if p.session or p.resets else "never"
        state = sum(n.version == version for n in p.kept) if p.session else "Idle (Admin)" if p.shutdown else p.state
        rows.append((upper(p.ip), 4, f"{p.asn:>12}{p.received:>8}{p.sent:>8}{b.version if p.session else 1:>9}{0:>5}{0:>5} "
                              f"{when:<8}", f"{state:>9}" if p.session else state))
    head = f"{'Neighbor':<16}V{'AS':>13} MsgRcvd MsgSent   TblVer  InQ OutQ Up/Down  State/PfxRcd"
    return "\n".join([*out, "", head, *((f"{ip:<16}" if len(ip) < 16 else f"{ip}\n{'':<16}") + f"{v} {rest} {state}" for ip, v, rest, state in rows[1:])])


def bgp_entry(d: "CiscoDevice", ip: Any, prefix: int | None = None) -> str:
    b = _bgp(d)
    found = [n for n in b.paths if (ip in n if prefix is None else (n.network_address, n.prefixlen) == (ip, prefix))]
    if not found:
        return "% Network not in table"
    network = max(found, key=lambda n: n.prefixlen)
    best, *rest = b.paths[network]
    paths = [p for p in (best, *rest) if p]
    told = [upper(p.ip) for p in b.peers.values() if network in p.told]
    out = [
        f"BGP routing table entry for {upper(network)}, version {b.version}",
        f"Paths: ({len(paths)} available, "
        + (f"best #{paths.index(best) + 1}, table default)" if best else "no best path)"),
        f"  Advertised to {', '.join(told)}" if told else "  Not advertised to any peer",
    ]
    for p in paths:
        a = p.attributes
        out.append("  " + (" ".join(map(str, a.path)) or "Local"))
        if p.peer:
            reach = f" (metric {p.metric})" if p.metric else "" if p.metric is not None else " (inaccessible)"
            out.append(f"    {upper(a.next_hop)}{reach} from {upper(p.peer.ip)} ({p.router})")
        else:
            out.append(f"    {upper(a.next_hop)} from 0.0.0.0 ({b.id})")
        words = [f"Origin {'incomplete' if a.origin == INCOMPLETE else 'IGP'}"]
        words += [f"metric {a.med}"] if a.med is not None else []
        words += [f"localpref {p.local_pref}"] + ([f"weight {p.weight}"] if p.weight else []) + ["valid"]
        words += ["sourced, local" if not p.peer else "internal" if p.peer.asn == b.asn else "external"]
        words += ["atomic-aggregate"] * a.atomic + ["best"] * (p is best)
        out.append("      " + ", ".join(words))
        if a.originator:
            out.append(f"      Originator: {a.originator}, Cluster list: {', '.join(map(str, a.clusters))}")
    return "\n".join(out)


def bgp_neighbors(d: "CiscoDevice", ip: Any = None, version: int = 4) -> str:
    b = _bgp(d)
    if ip is not None and ip not in b.peers:
        raise TerminalError("No such neighbor or address family")
    return "\n\n".join(_peer(d, b, p, version) for p in b.peers.values()
                       if ip == p.ip or ip is None and version in p.families)


def _peer(d: "CiscoDevice", b: "Bgp", p: "Peer", version: int = 4) -> str:
    session, rules = p.session, p.rules(version)
    out = [f"BGP neighbor is {upper(p.ip)},  remote AS {p.asn}, {'internal' if p.asn == b.asn else 'external'} link"]
    if p.description:
        out.append(f" Description: {p.description}")
    if p.shutdown:
        out.append(" Administratively shut down")
    other = session.open.id if session and session.open else "0.0.0.0"
    out.append(f"  BGP version 4, remote router ID {other}")
    out.append(f"  BGP state = {p.state}" + (f", up for {ago(d.clock.now - p.since)}" if session else ""))
    if session:
        mine = b.keepalive if p.keepalive is None else p.keepalive
        out.append(f"  Hold time is {session.hold}, keepalive interval is {min(mine, session.hold // 3)} seconds")
    out += [f"  Message statistics: {p.received} received, {p.sent} sent",
            f"  For address family: IPv{version} Unicast" + ("" if not session or p.talks(version) else " (not negotiated)"),
            f"  Prefixes: {sum(n.version == version for n in p.kept)} received and accepted, "
            f"{sum(n.version == version for n in p.told)} advertised"]
    for way, name in (("incoming", rules.list_in), ("outgoing", rules.list_out)):
        out += [f"  {way.capitalize()} update prefix filter list is {name}"] if name else []
    for way, name in (("incoming", rules.map_in), ("outgoing", rules.map_out)):
        out += [f"  Route map for {way} advertisements is {name}"] if name else []
    if p.asn != b.asn:
        out.append(f"  External BGP neighbor may be up to {p.multihop} hop{'s' * (p.multihop > 1)} away.")
    out.append(f"  Connections dropped {p.resets}")
    out.append(f"  Last reset {ago(d.clock.now - p.since) if not session else 'before this session'}, due to "
               f"{p.last_reset}" if p.last_reset else "  Last reset never")
    if session:
        local, remote = session.conn.local, session.conn.remote
        out += [
            f"Local host: {upper(local[0])}, Local port: {local[1]}",
            f"Foreign host: {upper(remote[0])}, Foreign port: {remote[1]}",
        ]
    else:
        out.append("  No active TCP connection")
    return "\n".join(out)


# --- rules about routes ------------------------------------------------------
def prefix_lists(d: "CiscoDevice", only: str | None = None, version: int = 4) -> str:
    out = []
    for name, entries in (d.policy.prefix_lists if version == 4 else d.policy.prefix_lists6).items():
        if only in (None, name):
            out += [f"{'ip' if version == 4 else 'ipv6'} prefix-list {name}: {len(entries.rules)} entries"]
            out += [f"   seq {seq} {upper(rule)}" for seq, rule in sorted(entries.rules.items())]
    return "\n".join(out)


def step_lines(step: "Step", start: str) -> list[str]:
    out = [f"{start}match ip address prefix-list {' '.join(step.prefix_lists)}"] if step.prefix_lists else []
    if step.prefix_lists6:
        out.append(f"{start}match ipv6 address prefix-list {' '.join(step.prefix_lists6)}")
    if step.source:
        out.append(f"{start}match source-protocol {step.source}")
    out += [f"{start}set {words} {value}" for words, value in (
        ("local-preference", step.local_pref), ("metric", step.med), ("weight", step.weight)) if value is not None]
    if step.prepend:
        out.append(f"{start}set as-path prepend {' '.join(map(str, step.prepend))}")
    return out


def route_maps(d: "CiscoDevice", only: str | None = None) -> str:
    out = []
    for name, steps in d.policy.route_maps.items():
        for seq, step in sorted(steps.items()) if only in (None, name) else ():
            lines = step_lines(step, "")
            out += [f"route-map {name}, {'permit' if step.permit else 'deny'}, sequence {seq}", "  Match clauses:",
                    *(f"    {line[6:]}" for line in lines if line.startswith("match")), "  Set clauses:",
                    *(f"    {line[4:]}" for line in lines if line.startswith("set"))]
    return "\n".join(out)


# --- shared gateways -----------------------------------------------------------
def _groups(d: "CiscoDevice", protocol: str, name: str | None = None) -> "Iterable[SharedGateway]":
    wanted = d.interface(name) if name else None
    return [g for g in d.gateways.all if g.protocol == protocol and wanted in (None, g.iface)]


def _track_lines(g: "SharedGateway", start: str = "    ") -> list[str]:
    out = []
    for what, cost in g.tracks.items():
        state = "Up" if g.device.gateways.working(what) else "Down"
        label = f"Track object {what}" if what.isdigit() else f"Track interface {what}"
        out.append(f"{start}{label} state {state} decrement {cost}")
    return out


def standby(d: "CiscoDevice", name: str | None = None) -> str:
    out = []
    for g in _groups(d, "HSRP", name):
        now = d.clock.now
        out += [f"{g.iface.name} - Group {g.number}", f"  State is {g.state}"]
        if g.changes:
            out.append(f"    {g.changes} state changes, last state change {ago(now - g.since)}")
        out += [f"  Virtual IP address is {g.ip or 'unknown'}",
                f"  Active virtual MAC address is {g.mac.cisco if g.state == 'Active' or g.active else 'unknown'}"
                + (" (MAC In Use)" if g.state == "Active" else ""),
                f"    Local virtual MAC address is {g.mac.cisco} (v1 default)",
                f"  Hello time {g.hello} sec, hold time {g.hold} sec"]
        if g.state in ("Speak", "Standby", "Active"):
            out.append(f"    Next hello sent in {g.left('hello'):.3f} secs")
        out.append(f"  Preemption {'enabled' if g.preempt else 'disabled'}")
        for title, state, other in (("Active", "Active", g.active), ("Standby", "Standby", g.standby)):
            if g.state == state:
                out.append(f"  {title} router is local")
            elif other:
                out.append(f"  {title} router is {other[1]}, priority {other[0]} "
                           f"(expires in {g.left(title.lower()):.3f} sec)")
            else:
                out.append(f"  {title} router is unknown")
        out.append(f"  Priority {g.current} ({'default ' if g.priority == 100 else 'configured '}{g.priority})")
        out += _track_lines(g)
        out.append(
            f'  Group name is "{g.name or f"hsrp-{g.iface.short}-{g.number}"}" ({"cfgd" if g.name else "default"})'
        )
    return "\n".join(out)


def standby_brief(d: "CiscoDevice") -> str:
    rows = [("Interface", "Grp", "Pri P State", "Active", "Standby", "Virtual IP")]
    for g in _groups(d, "HSRP"):
        active = "local" if g.state == "Active" else g.active[1] if g.active else "unknown"
        other = "local" if g.state == "Standby" else g.standby[1] if g.standby else "unknown"
        rows.append((g.iface.short, g.number, f"{g.current:<3} {'P' if g.preempt else ' '} {g.state}", active, other,
                     g.ip or "unknown"))
    return "                     P indicates configured to preempt.\n                     |\n" \
        + table(rows, (12, 5, 14, 16, 16, 16))


def vrrp(d: "CiscoDevice") -> str:
    out = []
    for g in _groups(d, "VRRP"):
        out += [f"{g.iface.name} - Group {g.number}"] + [f"{g.name}"] * bool(g.name)
        out += [f"  State is {g.state}", f"  Virtual IP address is {g.ip or 'not set'}",
                f"  Virtual MAC address is {g.mac.cisco}", f"  Advertisement interval is {g.interval:.3f} sec",
                f"  Preemption {'enabled' if g.preempt else 'disabled'}", f"  Priority is {g.current}"
                + (f" (cfgd {g.priority})" if g.current != g.priority else ""), *_track_lines(g)]
        if g.state == "Master":
            out.append(f"  Master Router is {g.iface.ip} (local), priority is {g.current}")
        elif g.master:
            out.append(f"  Master Router is {g.master[1]}, priority is {g.master[0]}")
        else:
            out.append("  Master Router is unknown")
        out += [f"  Master Advertisement interval is {g.interval:.3f} sec",
                f"  Master Down interval is {g.down_after:.3f} sec"]
    return "\n".join(out)


def vrrp_brief(d: "CiscoDevice") -> str:
    rows = [("Interface", "Grp", "Pri", "Time", "Own", "Pre", "State", "Master addr", "Group addr")]
    for g in _groups(d, "VRRP"):
        master = g.iface.ip if g.state == "Master" else g.master[1] if g.master else "0.0.0.0"
        rows.append((g.iface.short, g.number, g.current, int(g.down_after * 1000), "Y" if g.base == 255 else "",
                     "Y" if g.preempt else "", g.state, master, g.ip or "0.0.0.0"))
    return table(rows, (19, 5, 4, 6, 4, 4, 8, 16, 16))


def tracks(d: "CiscoDevice") -> str:
    out = []
    for number, name in sorted(d.gateways.tracked.items()):
        users = [g for g in d.gateways.all if str(number) in g.tracks]
        out += [f"Track {number}", f"  Interface {name} line-protocol",
                f"  Line protocol is {'Up' if d.gateways.working(str(number)) else 'Down'}"]
        out += ["  Tracked by:", *(f"    {g.protocol} {g.iface.name} {g.number}" for g in users)] if users else []
    return "\n".join(out)


def tunnel_lines(iface: Interface) -> list[str]:
    """What "show interfaces" adds for a tunnel."""
    source = iface.source
    text = f"{iface.source_ip} ({source.name})" if isinstance(source, Interface) else str(source or "UNKNOWN")
    beat = f"set ({iface.keepalive[0]} sec), retries {iface.keepalive[1]}" if iface.keepalive else "not set"
    return [
        f"  Keepalive {beat}",
        f"  Tunnel source {text}, destination {iface.destination or 'UNKNOWN'}",
        *tunnel_text(iface),
        f"    Key {'disabled' if iface.key is None else hex(iface.key)}, sequencing disabled",
        f"  Tunnel transport MTU {iface.mtu} bytes",
        *protection_text(iface),
    ]
