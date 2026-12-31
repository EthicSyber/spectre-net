"""What RouterOS prints: lists of items with flags and columns, and the menus that can only be looked at."""
from __future__ import annotations

from dataclasses import dataclass, field
from ipaddress import IPv4Interface
from typing import TYPE_CHECKING, Any, Callable

from ..flows import PROTOCOLS
from ..interfaces import Port, Svi
from ..ospf import STATES
from ..routeros import BOND, BRIDGE_VLAN, ETHERNET, KINDS, PORT, VLAN, Entry, RouterOsFront, quoted
from ..routeros_menus import MENUS, span, vlans
from .junos_show import _entries

if TYPE_CHECKING:
    from ..devices import CiscoDevice

LETTERS = {"X": "DISABLED", "I": "INVALID", "D": "DYNAMIC", "R": "RUNNING", "S": "SLAVE", "A": "ACTIVE", "c": "CONNECT",
           "s": "STATIC", "b": "BGP", "o": "OSPF", "H": "HW-OFFLOAD", "C": "COMPLETE", "E": "ESTABLISHED", "M": "MASTER",
           "B": "BACKUP", "L": "LOCAL", "N": "SRCNAT", "d": "DSTNAT"}
RIGHT = {"mtu", "actual-mtu", "distance", "vlan-id", "vrid", "priority", "bytes", "packets", "vid", "pvid"}


@dataclass
class Row:
    """One line of a list. Those without an entry are not configured: the router made them itself."""

    values: "dict[str, Any]"
    flags: str = ""
    entry: "Entry | None" = None
    comment: str = ""
    extra: "dict[str, Any]" = field(default_factory=dict)  # only shown by "print detail"


def running(d: "CiscoDevice", name: "str | None") -> bool:
    return bool(name and name in d.interfaces and d.interfaces[name].is_up)


def ago(value: float) -> str:
    """1w2d3h4m5s"""
    return span(max(0, int(value)))


# --- lists -----------------------------------------------------------------------------
def rows(d: "CiscoDevice", path: str) -> "list[Row]":
    front: RouterOsFront = d.front  # type: ignore[assignment]
    if path in VIEWS:
        return VIEWS[path](d)
    out = []
    for entry in front.entries(path):
        values = {name: front.get(path, entry, name) for name in MENUS[path].props if name not in ("comment", "disabled")}
        if MENUS[path].detail:  # there, what nobody has set stays away
            values = {name: v for name, v in values.items() if v or name in ("log-prefix",)}
        if values.get("action") != "reject":
            values.pop("reject-with", None)
        out.append(Row(values, "" if entry.on else "X", entry, entry["comment"]))
        MORE.get(path, lambda *_: None)(d, out[-1])
    if path == "/ip/address":
        out += _dynamic_addresses(d)
    if path == BRIDGE_VLAN:
        out += _dynamic_vlans(d)
    return out


def _interface(d: "CiscoDevice", row: Row, path: str) -> None:
    front: Any = d.front
    name = front.inside(path, row.entry)
    iface = d.interfaces.get(name)
    port = isinstance(iface, Port)
    slaves = {front.real_name(n) for e in front.entries(BOND) for n in e["slaves"].split(",")}
    bridged = {front.real_name(e["interface"]) for e in front.entries(PORT) if e.on}
    up = _vrrp_up(d, row.entry) if path == "/interface/vrrp" else running(d, name) or path == VLAN and front.sleeping(name) \
        and running(d, "Vlan1")
    if name == "Vlan1" and front.entries(PORT):
        up = any(running(d, n) for n in bridged)
    row.flags += "R" * bool(up and row.entry.on) + "S" * bool(name and name in slaves | bridged)
    if path == ETHERNET and port:
        row.values["mac-address"] = str(iface.mac).upper()
        row.extra["speed"] = f"{iface.speed // 1_000_000_000}Gbps" if iface.speed >= 1_000_000_000 else f"{iface.speed // 1_000_000}Mbps"
    if path == "/interface/gre":
        row.values["actual-mtu"] = iface.mtu if iface else 1476
    if path == "/interface/vrrp" and up:
        group = _group(d, row.entry)
        row.flags = row.flags + ("M" if group and group.state == "Master" else "B")


def _group(d: "CiscoDevice", entry: Entry) -> Any:
    front: Any = d.front
    return next((g for g in d.gateways.all if g.iface.name == front.real_name(entry["interface"])
                 and g.number == int(entry["vrid"] or 1)), None)


def _vrrp_up(d: "CiscoDevice", entry: Entry) -> bool:
    group = _group(d, entry)
    return bool(group and group.ip and group.state in ("Master", "Backup"))


def _address(d: "CiscoDevice", row: Row) -> None:
    front: Any = d.front
    row.values["network"] = str(IPv4Interface(row.values["address"]).network.network_address)
    if front.find(row.values["interface"]) is None:
        row.flags += "I"


def _dynamic_addresses(d: "CiscoDevice") -> "list[Row]":
    return [Row({"address": str(i.address), "network": str(i.address.network.network_address), "interface": d.shown_name(i.name)}, "D")
            for i in d.interfaces.values() if i.address and (i.name in d.dhcp_clients or getattr(i, "negotiated", False))]


def _bridge_vlan(d: "CiscoDevice", row: Row) -> None:
    front: Any = d.front
    numbers = vlans(row.entry["vlan-ids"])
    row.values["current-tagged"] = row.entry["tagged"]
    loose = [e["interface"] for e in front.entries(PORT) if e.on and int(e["pvid"] or 1) in numbers]
    row.values["current-untagged"] = ",".join(loose)


def _dynamic_vlans(d: "CiscoDevice") -> "list[Row]":
    """VLANs that are there because they are the pvid of a port."""
    front: Any = d.front
    bridge = front.bridge
    if bridge is None or bridge["vlan-filtering"] != "yes":
        return []
    known = {v for e in front.entries(BRIDGE_VLAN) for v in vlans(e["vlan-ids"])}
    natives: dict[int, list[str]] = {1: [bridge["name"]]}
    for entry in front.entries(PORT):
        natives.setdefault(int(entry["pvid"] or 1), []).append(entry["interface"])
    return [Row({"bridge": bridge["name"], "vlan-ids": str(v), "current-tagged": "", "current-untagged": ",".join(names)}, "D")
            for v, names in sorted(natives.items()) if v not in known]


def _bridge_port(d: "CiscoDevice", row: Row) -> None:
    front: Any = d.front
    name = front.real_name(row.entry["interface"])
    if not running(d, name):
        row.flags += "I"
    instance = next((i for i in d.bridge.stp.instances.values() if any(p.name == name for p in i.ports)), None)
    if instance:
        port = next(p for p in instance.ports.values() if p.port.name == name)
        row.extra["role"] = {"root": "root-port", "designated": "designated-port", "alternate": "alternate-port",
                             "backup": "backup-port"}.get(port.role, port.role)
        row.extra["forwarding"] = "yes" if port.state == "forwarding" else "no"


def _client(d: "CiscoDevice", row: Row) -> None:
    front: Any = d.front
    name = front.real_name(row.entry["interface"])
    iface = d.interfaces.get(name)
    row.values["status"] = "" if not row.entry.on else "bound" if iface and iface.address else "searching..."
    row.values["address"] = str(iface.address) if iface and iface.address else ""


def _template(d: "CiscoDevice", row: Row) -> None:
    if row.entry["passive"] != "yes":
        row.values.pop("passive", None)


def _bgp(d: "CiscoDevice", row: Row) -> None:
    peer = d.bgp.peers.get(_ip(row.entry["remote.address"])) if d.bgp else None
    row.flags += "E" if peer and peer.session else ""


def _counted(d: "CiscoDevice", row: Row) -> None:
    front: Any = d.front
    packets, size = front.rules.counters.get(row.entry.id, (0, 0))
    row.extra.update(bytes=size, packets=packets)


def _ip(text: str) -> Any:
    from ipaddress import IPv4Address
    return IPv4Address(text)


MORE: "dict[str, Callable[[Any, Row], None]]" = {
    **{path: (lambda d, row, path=path: _interface(d, row, path)) for path in KINDS},
    "/ip/address": _address, BRIDGE_VLAN: _bridge_vlan, PORT: _bridge_port, "/ip/dhcp-client": _client,
    "/routing/ospf/interface-template": _template, "/routing/bgp/connection": _bgp, "/ip/firewall/filter": _counted,
    "/ip/firewall/nat": _counted}


# --- things that can only be looked at ------------------------------------------------------
def _interfaces(d: "CiscoDevice") -> "list[Row]":
    front: Any = d.front
    out = []
    for name, path, entry in front.named():
        if entry is None:
            out.append(Row({"name": "lo", "type": "loopback", "actual-mtu": 65536, "mac-address": "00:00:00:00:00:00"}, "R"))
            continue
        row = Row({"name": name, "type": KINDS[path]}, "" if entry.on else "X", entry, entry["comment"])
        _interface(d, row, path)
        iface = d.interfaces.get(front.inside(path, entry))
        row.values.update({"actual-mtu": iface.mtu if iface else 1500, "mac-address": str(getattr(iface, "mac", "") or "").upper()})
        if path in ("/interface/pppoe-client", "/interface/gre"):
            row.values["mac-address"] = ""
        out.append(row)
    return out


def _routes(d: "CiscoDevice") -> "list[Row]":
    front: Any = d.front
    out, held = [], list(front.entries("/ip/route"))
    kinds = {"Static": "s", "OSPF": "o", "BGP": "b", "Aggregate": "b", "Access-internal": "d"}
    for network, ways in sorted(_entries(d).items(), key=lambda item: item[0]):
        for active, kind, distance, _, _, hops in ways:
            if kind == "Local" or str(network) == "224.0.0.5/32":
                continue
            for hop in hops:
                way = hop.removeprefix("to ").removeprefix("via ")
                ip, _, name = way.partition(" via ")
                name = name or ip
                if kind == "Direct":
                    out.append(Row({"dst-address": str(network), "gateway": name, "distance": 0}, "DAc"))
                    continue
                gateway = "" if hop in ("Discard", "Reject") else ip
                entry = next((e for e in held if e.on and kind == "Static" and front.get("/ip/route", e, "dst-address") == str(network)
                              and (e["gateway"].partition("%")[0] == gateway or e["blackhole"] == "yes" and not gateway)), None)
                if entry:
                    held.remove(entry)
                flags = ("" if entry else "D") + "A" * active + kinds.get(kind, "")
                values = {"dst-address": str(network), "gateway": gateway, "distance": distance}
                extra = {"blackhole": "yes"} if not gateway else {"immediate-gw": f"{ip}%{name}" if ip != name else name}
                out.append(Row(values, flags, entry, entry["comment"] if entry else "", extra))
    for entry in held:
        out.append(Row({"dst-address": front.get("/ip/route", entry, "dst-address"), "gateway": entry["gateway"],
                        "distance": int(entry["distance"] or 1)}, "s" if entry.on else "Xs", entry, entry["comment"]))
    order = {e.id: n for n, e in enumerate(front.entries("/ip/route"))}
    return sorted(out, key=lambda r: (r.entry is None, order.get(r.entry.id, 0) if r.entry else 0))


def _arp(d: "CiscoDevice") -> "list[Row]":
    return [Row({"address": str(ip), "mac-address": str(e.mac).upper(), "interface": d.shown_name(i.name)}, "DC")
            for (i, ip), e in sorted(d.stack.arp_table.items(), key=lambda item: item[0][1])
            if d.clock.now - e.updated <= d.arp_timeout]


def _neighbors(d: "CiscoDevice") -> "list[Row]":
    return [Row({"interface": d.shown_name(n.port.name), "address": str(n.info.address or ""),
                 "mac-address": str(n.info.chassis).upper() if n.info.protocol == "LLDP" else "", "identity": n.info.device},
                extra={"platform": n.info.platform or n.info.description, "interface-name": n.info.port,
                       "discovered-by": n.info.protocol.lower()})
            for protocol in ("CDP", "LLDP") for n in d.discovery.neighbors(protocol)]


def _leases(d: "CiscoDevice") -> "list[Row]":
    front: Any = d.front
    out = []
    for b in d.dhcp_server.active() if d.dhcp_server else []:
        iface = next((i for i in d.interfaces.values() if i.address and b.ip in i.address.network), None)
        server = next((e["name"] for e in front.entries("/ip/dhcp-server")
                       if iface and front.real_name(e["interface"]) == iface.name), "")
        out.append(Row({"address": str(b.ip), "mac-address": str(b.mac).upper(), "host-name": b.hostname, "server": server,
                        "status": "bound", "expires-after": ago(b.expires - d.clock.now)}, "D"))
    return out


def _connections(d: "CiscoDevice") -> "list[Row]":
    if not d.stack.gate:
        return []
    out = []
    for c in d.stack.gate.connections:
        def end(point: Any, proto: int = c.proto) -> str:
            return str(point[0]) + (f":{point[1]}" if proto in (6, 17) else "")
        flags = "E" * (c.state != "new") + "C" * (c.state != "new") + "N" * _moved(c.client, c.client_out, c.proto) + "d" * _moved(
            c.server, c.server_out, c.proto)
        out.append(Row({"protocol": PROTOCOLS.get(c.proto, str(c.proto)), "src-address": end(c.client), "dst-address": end(c.server),
                        "reply-src-address": end(c.server_out), "reply-dst-address": end(c.client_out),
                        "timeout": ago(c.timeout - (d.clock.now - c.seen))}, flags))
    return out


def _moved(before: Any, after: Any, proto: int) -> bool:
    return before != after if proto in (6, 17) else before[0] != after[0]


def _hosts(d: "CiscoDevice") -> "list[Row]":
    if d.kind == "router":
        return []
    bridge = d.front.shown_name("Vlan1")
    out = [Row({"mac-address": str(mac).upper(), "vid": vlan, "on-interface": d.shown_name(port.name), "bridge": bridge}, "D")
           for vlan, mac, port in d.bridge.entries()]
    return out + [Row({"mac-address": str(i.mac).upper(), "vid": i.vlan, "on-interface": bridge, "bridge": bridge}, "DL")
                  for i in d.interfaces.values() if isinstance(i, Svi)]


def _instance(d: "CiscoDevice") -> str:
    front: Any = d.front
    return next((e["name"] for e in front.entries("/routing/ospf/instance") if e.on), "")


def _area(d: "CiscoDevice", area: Any) -> str:
    front: Any = d.front
    return next((e["name"] for e in front.entries("/routing/ospf/area")
                 if front.get("/routing/ospf/area", e, "area-id") == str(area)), str(area))


def _ospf_neighbors(d: "CiscoDevice") -> "list[Row]":
    names = {"FULL": "Full", "2WAY": "TwoWay", "INIT": "Init", "DOWN": "Down", "EXSTART": "ExStart", "EXCHANGE": "Exchange",
             "LOADING": "Loading"}
    out = []
    for link in d.ospf.links.values() if d.ospf else []:
        for n in link.neighbors.values():
            values = {"instance": _instance(d), "area": _area(d, link.area), "address": n.ip, "priority": n.priority,
                      "router-id": n.id, "dr": link.dr, "bdr": link.bdr, "state": names[STATES[n.state]]}
            if n in link.full:
                values["adjacency"] = ago(d.clock.now - n.since)
            values["timeout"] = ago(n.expires - d.clock.now)
            out.append(Row(values, "D"))
    return out


def _ospf_interfaces(d: "CiscoDevice") -> "list[Row]":
    names = {"DR": "dr", "BDR": "bdr", "DROther": "dr-other", "P2P": "ptp", "Waiting": "waiting", "Loopback": "passive"}
    return [Row({"address": f"{link.ip}%{d.shown_name(link.iface.name)}", "area": _area(d, link.area),
                 "state": names.get(link.state, link.state.lower()), "network-type": "ptp" if link.state == "P2P" else "broadcast",
                 "cost": d.ospf.cost_of(link.iface), "dr": link.dr, "bdr": link.bdr}, "D") for link in (d.ospf.links.values() if d.ospf else [])]


def _lsas(d: "CiscoDevice") -> "list[Row]":
    if not d.ospf:
        return []
    kinds = {1: "router", 2: "network", 3: "inter-area-prefix", 4: "inter-area-router", 5: "external"}
    found = [(area, e) for area, db in sorted(d.ospf.areas.items()) for e in db.values()]
    return [Row({"instance": _instance(d), **({"area": _area(d, area)} if area is not None else {}),
                 "type": kinds.get(e.lsa.kind, e.lsa.kind), "originator": e.lsa.router, "id": e.lsa.id,
                 "sequence": f"0x{e.header.seq & 0xFFFFFFFF:08X}", "age": d.ospf.age(e), "checksum": f"0x{e.header.checksum:04X}"},
                "D") for area, e in found + [(None, e) for e in d.ospf.external.values()]]


def _sessions(d: "CiscoDevice") -> "list[Row]":
    front: Any = d.front
    out = []
    for p in d.bgp.peers.values() if d.bgp else []:
        name = next((e["name"] for e in front.entries("/routing/bgp/connection") if e["remote.address"] == str(p.ip)), str(p.ip))
        s = p.session
        if not s:
            continue  # only what is connected, or was tried, is a session
        out.append(Row({"name": f"{name}-1", "remote.address": p.ip, ".as": p.asn, ".id": s.open.id if s.open else "",
                        ".messages": p.received, "local.address": s.conn.local[0], "local.as": d.bgp.asn, "local.id": d.bgp.id,
                        "local.messages": p.sent, "output.procid": 20, "hold-time": ago(s.hold), "keepalive-time": ago(s.hold // 3),
                        "uptime": ago(d.clock.now - p.since), "prefix-count": len(p.kept)}, "E"))
    return out


VIEWS: "dict[str, Callable[[Any], list[Row]]]" = {
    "/interface": _interfaces, "/ip/route": _routes, "/routing/route": _routes, "/ip/arp": _arp, "/ip/neighbor": _neighbors,
    "/ip/dhcp-server/lease": _leases, "/ip/firewall/connection": _connections, "/interface/bridge/host": _hosts,
    "/routing/ospf/neighbor": _ospf_neighbors, "/routing/ospf/interface": _ospf_interfaces, "/routing/ospf/lsa": _lsas,
    "/routing/bgp/session": _sessions}
COLUMNS = {
    "/interface": ("name", "type", "actual-mtu", "mac-address"), "/routing/route": ("dst-address", "gateway", "distance"),
    "/ip/arp": ("address", "mac-address", "interface"), "/ip/neighbor": ("interface", "address", "mac-address", "identity"),
    "/ip/dhcp-server/lease": ("address", "mac-address", "host-name", "server", "status", "expires-after"),
    "/ip/firewall/connection": ("protocol", "src-address", "dst-address", "reply-src-address", "reply-dst-address", "timeout"),
    "/interface/bridge/host": ("mac-address", "vid", "on-interface", "bridge")}
DETAILED = {"/routing/ospf/neighbor", "/routing/ospf/interface", "/routing/ospf/lsa", "/routing/bgp/session"}
WORDS = {"/ip/route": {"d": "DHCP"}, "/routing/route": {"d": "DHCP"}, "/interface/vrrp": {}, "/interface/bridge/port": {"I": "INACTIVE"}}


# --- printing ------------------------------------------------------------------------------
def _legend(path: str, found: "list[Row]") -> str:
    words = {**LETTERS, **WORDS.get(path, {})}
    seen = dict.fromkeys(f for row in found for f in row.flags)
    return "Flags: " + ", ".join(f"{f} - {words[f]}" for f in words if f in seen) if seen else ""


def _numbers(path: str, found: "list[Row]") -> "list[str]":
    """In the list of routes only those that somebody configured have a number."""
    if path == "/ip/route":
        count = iter(range(len(found)))
        return [str(next(count)) if row.entry else "" for row in found]
    return [str(n) for n in range(len(found))]


def listing(path: str, found: "list[Row]", numbers: "list[str]", *, detail: bool = False, stats: bool = False) -> str:
    if not found:
        return ""
    legend = _legend(path, found)
    menu = MENUS.get(path)
    width, flag_width = max(1, *(len(n) for n in numbers)), max(len(row.flags) for row in found)
    space = " " * (width + flag_width + 1 + (flag_width > 0))
    if (detail or path in DETAILED or menu and menu.detail) and not stats:
        out = [legend or "Flags: X - DISABLED, I - INVALID; D - DYNAMIC"]
        for number, row in zip(numbers, found, strict=True):
            start = f"{number:>{width}} {row.flags:<{flag_width}} "
            extra = row.extra if detail else {}
            words = [f"{k}={_shown(v)}" for k, v in {**row.values, **extra}.items() if v not in ("", None) or k == "log-prefix"]
            lines = _wrapped(words, 110)
            if row.comment:
                out.append(f"{start} ;;; {row.comment}")
                start = " " * len(start)
            out += [f"{start} {lines[0]}", *(" " * len(start) + f" {line}" for line in lines[1:]), ""]
        return "\n".join(out).rstrip()
    columns = ("chain", "action", "bytes", "packets") if stats else COLUMNS.get(path) or (menu.columns if menu else ())
    cells = [[str({**row.values, **row.extra}.get(c, "")) for c in columns] for row in found]
    used = [n for n, c in enumerate(columns) if any(line[n] for line in cells)]
    widths = {n: max(len(columns[n]), *(len(line[n]) for line in cells)) for n in used}

    def line(texts: "list[str]") -> str:
        return "  ".join(f"{texts[n]:>{widths[n]}}" if columns[n] in RIGHT else f"{texts[n]:<{widths[n]}}" for n in used).rstrip()
    out = ([legend] if legend else []) + ["Columns: " + ", ".join(columns[n].upper() for n in used),
                                          f"{'#':<{len(space)}}" + line([c.upper() for c in columns])]
    for number, row, texts in zip(numbers, found, cells, strict=True):
        if row.comment:
            out.append(f"{space};;; {row.comment}")
        out.append(f"{number:>{width}} " + (f"{row.flags:<{flag_width}} " if flag_width else "") + line(texts))
    return "\n".join(out)


def _shown(value: Any) -> str:
    text = str(value)
    return text if text and all(c.isalnum() or c in ".:/%,-!_" for c in text) and not text[0].isalpha() or \
        text in ("yes", "no") else quoted(text) if text.replace("-", "").replace(",", "").isalnum() else f'"{text}"' if text else '""'


def _wrapped(words: "list[str]", width: int) -> "list[str]":
    out = [""]
    for word in words:
        if out[-1] and len(out[-1]) + len(word) >= width:
            out.append("")
        out[-1] += " " * bool(out[-1]) + word
    return out


def settings(d: "CiscoDevice", path: str) -> str:
    """A menu with one set of values: "/ip dns print"."""
    front: Any = d.front
    values: dict[str, Any] = {name: front.setting(path, name) for name in MENUS[path].props}
    if path == "/ip/dns":
        learned = ",".join(str(s) for s in d.resolver.servers) if d.resolver.from_dhcp else ""
        values = {"servers": values["servers"], "dynamic-servers": learned, "allow-remote-requests": values["allow-remote-requests"]}
    if path == "/system/ntp/client":
        values["status"] = "stopped" if values["enabled"] != "yes" else "synchronized" if d.time_service.synchronized else "waiting"
    return keyed(values)


def keyed(values: "dict[str, Any]") -> str:
    width = max(map(len, values)) + 2
    return "\n".join(f"{name:>{width}}: {value}".rstrip() for name, value in values.items())


def resource(d: "CiscoDevice") -> str:
    return keyed({"uptime": ago(d.clock.now), "version": f"{d.style.version} (simulated)", "architecture-name": "python",
                  "board-name": f"spectre-net {d.kind}", "platform": "simulation, contains no MikroTik software"})


def clock(d: "CiscoDevice") -> str:
    now = d.wall.date()
    return keyed({"time": f"{now:%H:%M:%S}", "date": f"{now:%Y-%m-%d}", "time-zone-name": "UTC", "gmt-offset": "+00:00"})


# --- tools ------------------------------------------------------------------------------------
def _short(rtt: float) -> str:
    """202us, 1ms202us"""
    micro = round(rtt * 1_000_000)
    return f"{micro // 1000}ms" * (micro >= 1000) + (f"{micro % 1000}us" if micro < 1000 or micro % 1000 else "")


def ping(result: Any, target: Any, size: int) -> str:
    out = [f"  {'SEQ':>3} {'HOST':<40} {'SIZE':>4} {'TTL':>3} {'TIME':<10} STATUS"]
    for n, r in enumerate(result.replies):
        if r.ok:
            out.append(f"  {n:>3} {str(r.source):<40} {size:>4} {r.ttl:>3} {_short(r.rtt or 0):<10}".rstrip())
        else:
            status = "no route to host" if r.status == "no_route" else "timeout" if not r.source else {
                "Destination Host Unreachable": "host unreachable", "Destination Net Unreachable": "net unreachable",
                "Time to live exceeded": "TTL exceeded"}.get(r.text, r.text.lower())
            out.append(f"  {n:>3} {str(r.source or target):<40} {'':>4} {'':>3} {'':<10} {status}")
    lost = round(100 * (1 - result.received / result.sent)) if result.sent else 100
    rtts = result.rtts
    times = f" min-rtt={_short(min(rtts))} avg-rtt={_short(sum(rtts) / len(rtts))} max-rtt={_short(max(rtts))}" if rtts else ""
    return "\n".join([*out, f"    sent={result.sent} received={result.received} packet-loss={lost}%{times}"])


def traceroute(result: Any) -> str:
    out = ["#  ADDRESS                            LOSS  SENT  LAST       AVG   BEST  WORST  STD-DEV  STATUS"]
    for hop in result.hops:
        good = [p for p in hop.probes if p.source is not None]
        ms = [(p.rtt or 0) * 1000 for p in good]
        lost = round(100 * (1 - len(good) / len(hop.probes)))
        if not good:
            out.append(f"{hop.ttl:<2} {'':<33} {lost:>4}%  {len(hop.probes):>4}  timeout")
            continue
        mean = sum(ms) / len(ms)
        spread = max(0.0, sum(m * m for m in ms) / len(ms) - mean * mean) ** 0.5
        mark = {"!H": "host unreachable", "!N": "net unreachable", "!X": "admin prohibited"}.get(good[-1].flag or "", "")
        last = f"{ms[-1]:.1f}ms"
        out.append(f"{hop.ttl:<2} {str(good[-1].source):<33} {lost:>4}%  {len(hop.probes):>4}  {last:<7} {mean:>6.1f} "
                   f"{min(ms):>6.1f} {max(ms):>6.1f} {spread:>8.1f}  {mark}".rstrip())
    return "\n".join(out)
