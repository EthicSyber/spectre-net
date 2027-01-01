"""Commands for OSPF version 3, which carries IPv6, and what they show and save. BGP's are with those for IPv4."""
from __future__ import annotations

from ipaddress import IPv4Address
from typing import TYPE_CHECKING, Any, Callable

from ..errors import TerminalError
from ..interfaces import Interface
from ..ospf import FULL, STATES, Imported
from ..ospf3 import Ospf3
from ..packets.ospf3 import ASBR, LINK, LSA_NAMES, NETWORK, PREFIXES, ROUTER, SUMMARY
from . import show_routing as show
from .base import table
from .parser import Command
from .show_routing import ago, area_text, upper

if TYPE_CHECKING:
    from ..bgp import Bgp
    from ..devices import CiscoDevice
    from ..ospf3 import Link3
    from .cisco import CiscoTerminal

SOURCES = ("connected", "static", "bgp <asn>")


def commands(t: "CiscoTerminal") -> dict[str, list[Command]]:
    from .routing import _both_ways, _options
    d = t.device

    def process() -> Ospf3:
        if not d.ospf6:
            raise TerminalError("OSPFv3 is no longer running")
        return d.ospf6

    def start(number: int) -> str | None:
        if not d.stack.v6.forwarding:
            raise TerminalError("OSPFv3: IPv6 routing not enabled")
        if d.ospf6 and d.ospf6.number != number:
            raise TerminalError(f"OSPFv3 process {d.ospf6.number} is running, and only one is simulated")
        if not d.ospf6:
            d.ospf6 = Ospf3(d, number)
            d.ospf6.sync()
        if d.network and not d.ospf6.id and not t._starting:
            return f"%OSPFv3-4-NORTRID: Process OSPFv3-{number}-IPv6 could not pick a router-id, please configure manually"
        return None

    def enter(number: int) -> str | None:
        note = start(number)
        t.mode = "ospf6"
        return note

    def leave(number: int) -> None:
        if not d.ospf6 or d.ospf6.number != number:
            raise TerminalError(f"There is no OSPFv3 process {number}")
        d.ospf6.close()
        d.ospf6 = None

    def router_id(ip: IPv4Address | None) -> str | None:
        o = process()
        o.configured_id = ip
        if any(link.neighbors for link in o.links.values()):
            return '% OSPFv3: Reload or use "clear ipv6 ospf process" command, for this to take effect'
        o.restart()
        return None

    def passive(name: str | None, on: bool) -> None:
        o = process()
        if name is None:
            o.passive_default, o.passive = on, set()
        else:
            (o.passive.add if on != o.passive_default else o.passive.discard)(d.interface(name).name)
        o.sync()

    def read(text: str, *flags: str) -> tuple[Imported, dict[str, Any]]:
        words = text.split()
        chosen = ""
        if "route-map" in words[:-1]:
            at = words.index("route-map")
            chosen, words = words[at + 1], words[:at] + words[at + 2:]
        found = _options(" ".join(words), flags, {"metric": (0, 16777214), "metric-type": (1, 2)})
        return Imported(found.get("metric"), found.get("metric-type", 2) == 2, True, chosen), found

    def redistribute(source: str, text: str = "") -> None:
        process().redistribute[source] = read(text)[0]
        process().sync()

    def stop(source: str) -> None:
        process().redistribute.pop(source, None)
        process().sync()

    def default(text: str = "") -> None:
        process().default, found = read(text, "always")
        process().default_always = "always" in found
        process().sync()

    def no_default() -> None:
        process().default = None
        process().sync()

    def reference(new: int) -> None:
        process().reference = new
        process().sync()

    def distance(new: int | None) -> None:
        o = process()
        o.distance = new or d.style.ospf
        o.external_distance = new or d.style.ospf_external
        o._spf()

    def setting(name: str) -> Callable[[Any], None]:
        def change(new: Any) -> None:
            t._each(lambda i: setattr(t._routed(i).ospf6, name, new))
            if d.ospf6:
                d.ospf6.sync()
        return change

    def on_interface(number: int, area: "IPv4Address | None") -> str | None:
        for iface in t.targets:
            if area is not None and not t._routed(iface).v6.active:
                raise TerminalError("OSPFv3: IPV6 is not enabled on this interface")
        note = start(number)
        setting("area")(area)
        return note

    def restart() -> None:
        if d.ospf6:
            d.ospf6.restart()

    router = [
        *_both_ways("router-id <ip>", router_id, None),
        *(Command(f"{no}passive-interface <iface>", lambda n, on=not no: passive(n, on)) for no in ("", "no ")),
        *(Command(f"{no}passive-interface default", lambda on=not no: passive(None, on)) for no in ("", "no ")),
        *_both_ways("auto-cost reference-bandwidth <mbits>", reference, 100),
        *_both_ways("distance <distance>", distance, None),
        Command("area <area> stub", lambda a: process().set_stub(a, True)),
        Command("area <area> stub no-summary", lambda a: process().set_stub(a, True, True)),
        Command("no area <area> stub", lambda a: process().set_stub(a, False)),
        Command("default-information originate", default), Command("default-information originate <line>", default),
        Command("no default-information originate", no_default),
        *(Command(f"{no}log-adjacency-changes", lambda: None) for no in ("", "no ")),
    ]
    for source in SOURCES:
        name = source.split()[0]
        router += [Command(f"redistribute {source}", lambda *_, name=name: redistribute(name)),
                   Command(f"redistribute {source} <line>", lambda *a, name=name: redistribute(name, a[-1])),
                   Command(f"no redistribute {source}", lambda *_, name=name: stop(name))]
    interface = [
        Command("ipv6 ospf <process> area <area>", on_interface),
        Command("no ipv6 ospf <process> area <area>", lambda n, _: setting("area")(None)),
        *_both_ways("ipv6 ospf cost <ospfcost>", setting("cost"), None),
        *_both_ways("ipv6 ospf priority <byte>", setting("priority"), 1),
        *_both_ways("ipv6 ospf hello-interval <process>", setting("hello"), None),
        *_both_ways("ipv6 ospf dead-interval <process>", setting("dead"), None),
        *(Command(f"ipv6 ospf network {kind}", lambda kind=kind: setting("network")(kind))
          for kind in ("broadcast", "point-to-point")),
        Command("no ipv6 ospf network", lambda: setting("network")("")),
        Command("ipv6 ospf mtu-ignore", lambda: setting("mtu_ignore")(True)),
        Command("no ipv6 ospf mtu-ignore", lambda: setting("mtu_ignore")(False)),
    ]
    both = [
        Command("show ipv6 ospf", lambda: ospf(d)), Command("show ipv6 ospf <process>", lambda _: ospf(d)),
        Command("show ipv6 ospf neighbor", lambda: neighbor(d)),
        Command("show ipv6 ospf neighbor detail", lambda: neighbor_detail(d)),
        Command("show ipv6 ospf interface", lambda: interfaces(d)),
        Command("show ipv6 ospf interface brief", lambda: interface_brief(d)),
        Command("show ipv6 ospf interface <iface>", lambda name: interfaces(d, name)),
        Command("show ipv6 ospf database", lambda: database(d)),
        Command("show ipv6 ospf border-routers", lambda: show.ospf_border_routers(d, _ospf(d))),
        Command("show ipv6 protocols", lambda: protocols(d)),
    ]
    privileged = [
        Command("clear ipv6 ospf process", restart), Command("clear ipv6 ospf <process> process", lambda _: restart()),
        *(Command(f"debug ipv6 ospf {word}", lambda: t.debug("ospf", True)) for word in ("adj", "hello", "events")),
        *(Command(f"no debug ipv6 ospf {word}", lambda: t.debug("ospf", False)) for word in ("adj", "hello", "events")),
    ]
    return {"config": [Command("ipv6 router ospf <process>", enter), Command("no ipv6 router ospf <process>", leave)],
            "ospf6": router, "anyif": interface, "user": both, "exec": privileged}


# --- showing -----------------------------------------------------------------
def _ospf(d: "CiscoDevice") -> Ospf3:
    if not d.ospf6:
        raise TerminalError("OSPFv3: No router process is configured")
    return d.ospf6


def _head(o: Ospf3) -> list[str]:
    return ["", f"            OSPFv3 Router with ID ({o.id or '0.0.0.0'}) (Process ID {o.number})"]


def _role(link: "Link3", n: Any) -> str:
    if link.kind != "broadcast":
        return "  -"
    return "DR" if n.id == link.dr else "BDR" if n.id == link.bdr else "DROTHER"


def ospf(d: "CiscoDevice") -> str:
    o = _ospf(d)
    out = [f' Routing Process "ospfv3 {o.number}" with ID {o.id or "0.0.0.0"}']
    if o.is_border:
        out.append(" It is an area border router")
    if o.is_asbr:
        out += [" It is an autonomous system boundary router", " Redistributing External Routes from,"]
        out += [f"    {source}" for source in o.redistribute]
    stubs = sum(a in o.stubs for a in o.areas)
    out += [" SPF schedule delay 5 secs, Hold time between two SPFs 10 secs",
            " Minimum LSA interval 5 secs. Minimum LSA arrival 1 secs", f" Number of external LSA {len(o.external)}.",
            f" Number of areas in this router is {len(o.areas)}. {len(o.areas) - stubs} normal {stubs} stub 0 nssa",
            f" Reference bandwidth unit is {o.reference} mbps"]
    for area, db in sorted(o.areas.items()):
        out += [f"    Area {'BACKBONE(0)' if not int(area) else area_text(area)}",
                f"        Number of interfaces in this area is {sum(k.area == area for k in o.links.values())}"]
        if area in o.stubs:
            out.append("        It is a stub area" + (", no summary LSA in this area" if o.stubs[area] else ""))
        out += [f"        SPF algorithm executed {o.spf_runs} times", f"        Number of LSA {len(db)}"]
    return "\n".join(out)


def neighbor(d: "CiscoDevice") -> str:
    o = _ospf(d)
    rows = [("Neighbor ID", "Pri", "State", "Dead Time", "Interface ID", "Interface")]
    for link in o.links.values():
        for n in link.neighbors.values():
            rows.append((n.id, f"{n.priority if link.kind == 'broadcast' else 0:>3}",
                         f"{STATES[n.state]}/{_role(link, n)}", ago(max(0.0, n.expires - d.clock.now)), n.number,
                         link.iface.name))
    return "\n".join([*_head(o), "", table(rows, (16, 6, 16, 12, 16, 20))]) if len(rows) > 1 else ""


def neighbor_detail(d: "CiscoDevice") -> str:
    o = _ospf(d)
    out = _head(o)
    for link in o.links.values():
        for n in link.neighbors.values():
            out += ["", f" Neighbor {n.id}",
                    f"    In the area {area_text(link.area)} via interface {link.iface.name}",
                    f"    Neighbor: interface-id {n.number}, link-local address {upper(n.ip)}",
                    f"    Neighbor priority is {n.priority}, State is {STATES[n.state]}",
                    f"    DR is {n.dr} BDR is {n.bdr}",
                    f"    Dead timer due in {ago(max(0.0, n.expires - d.clock.now))}"]
            out += [f"    Neighbor is up for {ago(d.clock.now - n.since)}"] if n.state == FULL else []
            out.append(f"    Index 1/1/1, retransmission queue length {len(n.unacked)}")
    return "\n".join(out)


def interface_brief(d: "CiscoDevice") -> str:
    o = _ospf(d)
    states = {"Loopback": "LOOP", "Waiting": "WAIT", "DROther": "DROTH"}
    rows = [("Interface", "PID", "Area", "Intf ID", "Cost", "State", "Nbrs F/C")]
    rows += [(k.iface.short, o.number, area_text(k.area), k.number, o.cost_of(k.iface), states.get(k.state, k.state),
              f"{len(k.full)}/{len(k.neighbors)}") for k in o.links.values()]
    return table(rows, (13, 6, 16, 11, 6, 6, 8))


def interfaces(d: "CiscoDevice", name: str | None = None) -> str:
    o, out = _ospf(d), []
    links = [k for k in o.links.values() if name is None or k.iface is d.interface(name)]
    if name and not links:
        return f"%OSPFv3: OSPFv3 not enabled on {d.interface(name).name}"
    for link in links:
        i = link.iface
        kind = {"loopback": "LOOPBACK", "point-to-point": "POINT_TO_POINT", "broadcast": "BROADCAST"}[link.kind]
        out += [f"{i.name} is up, line protocol is up",
                f"  Link Local Address {upper(link.ip)}, Interface ID {link.number}",
                f"  Area {area_text(link.area)}, Process ID {o.number}, Instance ID 0, Router ID {o.id}",
                f"  Network Type {kind}, Cost: {o.cost_of(i)}"]
        if link.kind == "loopback":
            out.append("  Loopback interface is treated as a stub Host")
            continue
        state = {"P2P": "POINT_TO_POINT", "Waiting": "WAITING", "DROther": "DROTHER"}.get(link.state, link.state)
        out.append(f"  Transmit Delay is 1 sec, State {state}"
                   + (f", Priority {i.ospf6.priority}" if link.kind == "broadcast" else ""))
        places = {o.id: link.ip, **{n.id: n.ip for n in link.neighbors.values()}}
        for title, ident in (("Designated Router", link.dr), ("Backup Designated router", link.bdr)):
            if link.kind == "broadcast":
                out.append(f"  {title} (ID) {ident}, local address {upper(places.get(ident, '::'))}" if int(ident)
                           else f"  No {title.lower()} on this link")
        out.append(f"  Timer intervals configured, Hello {link.hello}, Dead {link.dead}, Wait {link.dead}, Retransmit 5")
        out.append("    No Hellos (Passive interface)" if link.passive else
                   f"  Neighbor Count is {len(link.neighbors)}, Adjacent neighbor count is {len(link.full)}")
        for n in link.full:
            role = {"DR": "  (Designated Router)", "BDR": "  (Backup Designated Router)"}.get(_role(link, n), "")
            out.append(f"    Adjacent with neighbor {n.id}{role}")
    return "\n".join(out)


def database(d: "CiscoDevice") -> str:
    o = _ospf(d)
    out = _head(o)

    def section(title: str, heads: tuple, entries: list, more: Callable[[Any], tuple]) -> None:
        if not entries:
            return
        rows = [("ADV Router", "Age", "Seq#", *heads)]
        rows += [(f" {e.lsa.router}", o.age(e), f"0x{e.header.seq & 0xFFFFFFFF:08X}", *more(e.lsa)) for e in sorted(
            entries, key=lambda e: (e.lsa.router, e.lsa.id))]
        out.extend(["", f"                {title}", "", table(rows, (17, 12, 12, 13, 12, 12)[:len(rows[0])])])

    def bits(lsa: Any) -> str:
        return " ".join(["B"] * lsa.body.border + ["E"] * lsa.body.external) or "None"

    for area, db in sorted(o.areas.items()):
        where = f"(Area {area_text(area)})"

        def kind(number: int) -> list:
            return [e for k, e in db.items() if k[0] == number]
        section(f"Router Link States {where}", ("Fragment ID", "Link count", "Bits"), kind(ROUTER),
                lambda x: (int(x.id), len(x.body.links), bits(x)))
        section(f"Net Link States {where}", ("Link ID", "Rtr count"), kind(NETWORK),
                lambda x: (int(x.id), len(x.body.routers)))
        section(f"Inter Area Prefix Link States {where}", ("Prefix",), kind(SUMMARY), lambda x: (upper(x.network),))
        section(f"Inter Area Router Link States {where}", ("Link ID", "Dest RtrID"), kind(ASBR),
                lambda x: (int(x.id), x.body.router))
        for link in [k for k in o.links.values() if k.area == area]:
            section(f"Link (Type-8) Link States {where}", ("Link ID", "Interface"),
                    [e for k, e in link.db.items() if k[0] == LINK], lambda x, i=link.iface: (int(x.id), i.short))
        section(f"Intra Area Prefix Link States {where}", ("Link ID", "Ref-lstype", "Ref-LSID"), kind(PREFIXES),
                lambda x: (int(x.id), f"0x{x.body.about[0]:04X}", int(x.body.about[1])))
    section("Type-5 AS External Link States", ("Prefix",),
            [e for e in o.external.values() if e.lsa.kind in LSA_NAMES], lambda x: (upper(x.network),))
    return "\n".join(out)


def protocols(d: "CiscoDevice") -> str:
    out = ['IPv6 Routing Protocol is "connected"', 'IPv6 Routing Protocol is "ND"']
    if d.stack.v6.static_routes:
        out.append('IPv6 Routing Protocol is "static"')
    if d.bgp and (d.bgp.redistribute6 or any(6 in p.families for p in d.bgp.peers.values())):
        out += [f'IPv6 Routing Protocol is "bgp {d.bgp.asn}"', "  Neighbor(s):",
                *(f"    {upper(p.ip)}" for p in d.bgp.peers.values() if 6 in p.families)]
    o = d.ospf6
    if o:
        stubs = sum(a in o.stubs for a in o.areas)
        out += [f'IPv6 Routing Protocol is "ospf {o.number}"', f"  Router ID {o.id or '0.0.0.0'}",
                f"  Number of areas: {len(o.areas) - stubs} normal, {stubs} stub, 0 nssa"]
        for area in sorted(o.areas):
            out += [f"  Interfaces (Area {area_text(area)}):",
                    *(f"    {k.iface.name}" for k in o.links.values() if k.area == area)]
        out += ["  Redistribution:", *(f"    Redistributing protocol {s}" for s in o.redistribute)]
        out += [] if o.redistribute else ["    None"]
    return "\n".join(out)


# --- saving ------------------------------------------------------------------
def running_interface(iface: Interface) -> list[str]:
    o, device = iface.ospf6, iface.device
    out = []
    if o.area is not None and device.ospf6:
        out.append(f"ipv6 ospf {device.ospf6.number} area {area_text(o.area)}")
    if o.network:
        out.append(f"ipv6 ospf network {o.network}")
    for words, value, usual in (("cost", o.cost, None), ("priority", o.priority, 1), ("hello-interval", o.hello, None),
                                ("dead-interval", o.dead, None)):
        if value != usual:
            out.append(f"ipv6 ospf {words} {value}")
    return [*out, "ipv6 ospf mtu-ignore"] if o.mtu_ignore else out


def running(d: "CiscoDevice") -> list[str]:
    from .routing import _redistributed
    o = d.ospf6
    if not o:
        return []

    def words(how: Imported) -> str:
        return _redistributed(how).replace(" subnets", "")
    out = ["!", f"ipv6 router ospf {o.number}"]
    if o.configured_id:
        out.append(f" router-id {o.configured_id}")
    if o.reference != 100:
        out.append(f" auto-cost reference-bandwidth {o.reference}")
    if o.distance != d.style.ospf:
        out.append(f" distance {o.distance}")
    out += [f" area {area_text(a)} stub{' no-summary' if total else ''}" for a, total in o.stubs.items()]
    if o.default:
        out.append(" default-information originate" + " always" * o.default_always + words(o.default))
    if o.passive_default:
        out.append(" passive-interface default")
    out += [f" {'no ' if o.passive_default else ''}passive-interface {name}" for name in sorted(o.passive)]
    return out + [f" redistribute {source}{f' {d.bgp.asn if d.bgp else 1}' if source == 'bgp' else ''}" + words(how)
                  for source, how in o.redistribute.items()]


def running_bgp(d: "CiscoDevice", b: "Bgp") -> list[str]:
    """BGP's networks for IPv6."""
    out = [f" network {upper(n)}" for n in b.networks if n.version == 6]
    out += [f" aggregate-address {upper(n)}{' summary-only' if only else ''}"
            for n, only in b.aggregates.items() if n.version == 6]
    return out + [f" redistribute {s}{f' {d.ospf6.number if d.ospf6 else 1}' if s == 'ospf' else ''}"
                  + (f" metric {m}" if m is not None else "") + " include-connected" * include
                  for s, (m, include) in b.redistribute6.items()]
