"""MikroTik's way to configure a device: menus with lists of items, where every change takes effect at once.

The lists are translated into settings of the machine underneath, and after each change only what differs is
applied. An item that lacks something it needs just does nothing yet, as on a real router.
"""
from __future__ import annotations

import re
from copy import deepcopy
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from typing import TYPE_CHECKING, Any, Callable, Iterator

from .errors import ConfigurationError, SpectreError
from .fronts import Front
from .interfaces import Loopback, Null, Port, PortChannel, SubInterface, Svi
from .pppoe import Dialer
from .routeros_menus import MENUS, NAMES, checked, seconds, spans, vlans
from .routeros_rules import Rules
from .services import DnsServer
from .translate import apply

if TYPE_CHECKING:
    from .devices import CiscoDevice

BRIDGE, PORT, BRIDGE_VLAN = "/interface/bridge", "/interface/bridge/port", "/interface/bridge/vlan"
ETHERNET, VLAN, BOND = "/interface/ethernet", "/interface/vlan", "/interface/bonding"
KINDS = {ETHERNET: "ether", BRIDGE: "bridge", VLAN: "vlan", BOND: "bond", "/interface/gre": "gre-tunnel",
         "/interface/vrrp": "vrrp", "/interface/pppoe-client": "pppoe-out"}  # as "/interface print" calls them
NUMBERED = {BRIDGE: ("Loopback", 0), BOND: ("Port-channel", 1), "/interface/gre": ("Tunnel", 1),
            "/interface/pppoe-client": ("Dialer", 1)}


@dataclass
class Entry:
    """One item of a list. ``number`` tells apart the tunnels and such of the machine underneath."""

    values: dict[str, str]
    id: int = 0
    number: int = 0

    @property
    def on(self) -> bool:
        return self.values.get("disabled") != "yes"

    def __getitem__(self, name: str) -> str:
        return self.values.get(name, "")


class RouterDns(DnsServer):
    """Answers from the static entries, and asks whichever servers the router uses itself about the rest."""

    cookies, follows = False, True

    @property
    def forwarder(self) -> Any:
        return next((s for s in self.device.resolver.servers if s.version == 4), None)

    @forwarder.setter
    def forwarder(self, _: Any) -> None:
        """It follows the router's own."""


@dataclass
class State:
    """Everything that is configured."""

    items: dict[str, list[Entry]] = field(default_factory=lambda: {p: [] for p, m in MENUS.items() if not m.single})
    settings: dict[str, dict[str, str]] = field(default_factory=lambda: {p: {} for p, m in MENUS.items() if m.single})
    last: int = 0  # the highest id given out


class RouterOsFront(Front):
    def __init__(self, device: "CiscoDevice") -> None:
        super().__init__(device)
        self.state = State()
        self.rules = Rules(self)
        self.made: set[str] = set()  # interfaces that are there because of an item
        self.fresh = True

    # --- items ---------------------------------------------------------------------
    def entries(self, path: str) -> "list[Entry]":
        return self.state.items[path]

    def get(self, path: str, entry: Entry, name: str) -> str:
        """The value, or what it is when nobody chose one."""
        return entry.values.get(name, MENUS[path].props[name].default)

    def setting(self, path: str, name: str) -> str:
        return self.state.settings[path].get(name, MENUS[path].props[name].default)

    def new(self, path: str, values: "dict[str, str]") -> Entry:
        """Add an item, without applying anything."""
        self.state.last += 1
        entry = Entry(dict(values), self.state.last)
        if path in NUMBERED and not (path == BRIDGE and self.device.kind != "router" and not self.entries(BRIDGE)):
            kind, first = NUMBERED[path]
            used = {e.number for e in self.entries(path)}
            entry.number = next(n for n in range(max(1, first), 9999) if n not in used)
        menu = MENUS[path]
        if menu.prefix and "name" not in entry.values:
            taken = {e["name"] for e in self.entries(path)} | ({n for n, *_ in self.named()} if path in KINDS else set())
            entry.values = {"name": next(n for n in (f"{menu.prefix}{i}" for i in range(1, 9999)) if n not in taken),
                            **entry.values}
        self.entries(path).append(entry)
        return entry

    # --- names ----------------------------------------------------------------------
    @property
    def bridge(self) -> "Entry | None":
        """The bridge that is the switch itself. Others only serve as loopback interfaces."""
        return next((e for e in self.entries(BRIDGE) if e.number == 0), None) if self.device.kind != "router" else None

    def inside(self, path: str, entry: Entry) -> str:
        """The interface underneath, or "" while there is none."""
        if path == ETHERNET:
            return entry["default-name"]
        if path in NUMBERED:
            if path == BRIDGE and entry.number == 0:
                return "Vlan1"
            return f"{NUMBERED[path][0]}{entry.number}"
        if path == VLAN:
            parent = self.real_name(entry["interface"])
            if parent == "Vlan1":
                return f"Vlan{entry['vlan-id']}"
            return f"{parent}.{entry['vlan-id']}" if parent and parent in self.device.interfaces else ""
        return ""

    def named(self) -> "Iterator[tuple[str, str, Entry | None]]":
        """Every interface: its name, its menu and its item."""
        for path in KINDS:
            for entry in self.entries(path):
                yield entry["name"], path, entry
        yield "lo", "", None

    def find(self, name: str) -> "tuple[str, Entry | None] | None":
        return next(((path, entry) for n, path, entry in self.named() if n == name), None)

    def real_name(self, text: str) -> "str | None":
        if text == "lo":
            return "Loopback0"
        found = self.find(text)
        return self.inside(found[0], found[1]) or None if found and found[1] else None

    def shown_name(self, name: str) -> str:
        if name == "Loopback0":
            return "lo"
        for shown, path, entry in self.named():
            if entry and path != "/interface/vrrp" and self.inside(path, entry) == name:
                return shown
        return "bridge" if name == "Vlan1" else name

    def renamed(self, old: str, new: str) -> None:
        """RouterOS follows a new name wherever the interface is mentioned."""
        for path, entries in self.state.items.items():
            for entry in entries:
                for prop, value in entry.values.items():
                    kind = MENUS[path].props[prop].kind
                    if kind in NAMES and prop != "name" and not (path == ETHERNET and prop == "default-name"):
                        no = value[:1] == "!"
                        parts = [new if p == old else p for p in value.lstrip("!").split(",")]
                        entry.values[prop] = "!" * no + ",".join(parts)

    def listed(self, name: str) -> "set[str]":
        """The interfaces (underneath) in an interface list."""
        if name in ("all", "static"):
            return set(self.device.interfaces)
        return {self.real_name(e["interface"]) or "" for e in self.entries("/interface/list/member")
                if e.on and e["list"] == name}

    # --- what is configured by other means --------------------------------------------
    def refresh(self) -> State:
        """Take over whatever was changed on the device without this command line."""
        d, state = self.device, self.state
        if self.fresh:
            self.fresh = False
            if d.kind != "router":
                self.new(BRIDGE, {"name": "bridge"})
            for port in d.ports:
                self.new(ETHERNET, {"default-name": port.name, "name": port.name})
                if d.kind != "router" and port.switched:
                    self.new(PORT, {"bridge": "bridge", "interface": port.name})
            self.new("/snmp/community", {"name": "public"})
        self._read_people()
        known = {e["default-name"] for e in self.entries(ETHERNET)}
        for port in d.ports:
            if port.name not in known:
                self.new(ETHERNET, {"default-name": port.name, "name": port.name})
                if d.kind != "router" and port.switched:
                    self.new(PORT, {"bridge": self.bridge["name"], "interface": port.name})
        if d.hostname != self.setting("/system/identity", "name"):
            state.settings["/system/identity"]["name"] = d.hostname
        servers = [] if d.resolver.from_dhcp else [str(s) for s in d.resolver.servers if s.version == 4]
        if servers != self.setting("/ip/dns", "servers").split(",") and (servers or self.setting("/ip/dns", "servers")):
            state.settings["/ip/dns"]["servers"] = ",".join(servers)
        self._read_interfaces()
        if d.kind != "router":
            self._read_ports()
        self._read_addresses()
        self._read_routes()
        self._read_dns()
        return state

    def _read_interfaces(self) -> None:
        d = self.device
        for path in KINDS:
            for entry in list(self.entries(path)):
                name = self.inside(path, entry)
                if name in self.made and name not in d.interfaces:
                    self.entries(path).remove(entry)
                    self.made.discard(name)
        there = {self.inside(p, e): e for _, p, e in self.named() if e}
        for iface in list(d.interfaces.values()):
            name = iface.name
            if name not in there and not isinstance(iface, Null) and name not in ("Loopback0", "Vlan1"):
                made = self._adopt(iface)
                if not made:
                    continue
                there[name] = made
            entry = there.get(name)
            if entry is None:
                continue
            if iface.description != entry["comment"] and (iface.description or name in self.commented):
                entry.values["comment"] = iface.description
            if iface.admin_up != entry.on and not self.sleeping(name):
                entry.values["disabled"] = "no" if iface.admin_up else "yes"

    @property
    def commented(self) -> "set[str]":
        return {self.inside(p, e) for _, p, e in self.named() if e and e["comment"]}

    def _adopt(self, iface: Any) -> "Entry | None":
        """An item for an interface that was made from Python."""
        name = iface.name
        self.made.add(name)
        if isinstance(iface, Loopback):
            entry = self.new(BRIDGE, {"name": name.lower()})
            entry.number = int(name[8:])
        elif isinstance(iface, Svi):
            entry = self.new(VLAN, {"name": name.lower(), "interface": self.shown_name("Vlan1"), "vlan-id": str(iface.vlan)})
        elif isinstance(iface, SubInterface) and iface.vlan:
            entry = self.new(VLAN, {"name": name.lower(), "interface": self.shown_name(iface.parent.name),
                                    "vlan-id": str(iface.vlan)})
        elif isinstance(iface, PortChannel):
            slaves = [m.port.name for m in iface.members]
            entry = self.new(BOND, {"name": f"bonding{name[12:]}", "slaves": ",".join(map(self.shown_name, slaves)), "mode":
                                    "802.3ad" if any(m.lacp for m in iface.members) else "balance-rr"})
            entry.number = int(name[12:])
            for port in list(self.entries(PORT)):
                if self.real_name(port["interface"]) in slaves:
                    self.entries(PORT).remove(port)
            if iface.switched:
                self.new(PORT, {"bridge": self.bridge["name"], "interface": entry["name"]})
        elif isinstance(iface, Dialer):
            lines = [c for c in d.clients if c.iface is iface] if (d := self.device.pppoe) else []
            if not lines:
                self.made.discard(name)
                return None
            entry = self.new("/interface/pppoe-client", {
                "name": f"pppoe-out{name[6:]}", "interface": self.shown_name(lines[0].port.name), "user": iface.user,
                "password": iface.password, **({"add-default-route": "yes"} if iface.default_route else {}),
                **({"use-peer-dns": "yes"} if iface.want_dns else {})})
            entry.number = int(name[6:])
        else:
            self.made.discard(name)
            return None
        return entry

    def _read_ports(self) -> None:
        """The VLANs of each switch port."""
        d, bridge = self.device, self.bridge
        if bridge is None:
            return
        switched = [p for p in d.bridge.ports if p.switched]
        now = {p.name: ("access", p.access_vlan, None) if p.mode == "access" else
               ("trunk", p.native_vlan, p.allowed_vlans) for p in switched}
        names = {self.real_name(e["interface"]): e for e in self.entries(PORT)}
        everything = set(d.bridge.vlans)
        for port in switched:
            if port.name not in names and not port.member and (port.admin_up or not self.sleeping(port.name)):
                names[port.name] = self.new(PORT, {"bridge": bridge["name"], "interface": self.shown_name(port.name)})
        for name, entry in list(names.items()):
            if name in d.interfaces and name not in now and entry.on and not getattr(d.interfaces[name], "switched", True):
                self.entries(PORT).remove(entry)
        wanted = self.port_vlans()

        def same(name: str) -> bool:
            mode, native, allowed = now[name]
            other = wanted.get(name)
            if other is None:
                return True
            return other[0] == mode and other[1] == native and (
                mode == "access" or (set(allowed) if allowed is not None else everything) == set(other[2]))
        known = {v for e in self.entries(BRIDGE_VLAN) for v in vlans(e["vlan-ids"])} | {1} | {
            int(e["vlan-id"]) for e in self.entries(VLAN)} | {int(e["pvid"] or 1) for e in self.entries(PORT)}
        if all(map(same, now)):
            for number in sorted(everything - known):
                self.new(BRIDGE_VLAN, {"bridge": bridge["name"], "vlan-ids": str(number)})
            return
        bridge.values["vlan-filtering"] = "yes"
        self.entries(BRIDGE_VLAN).clear()
        for name, (_, native, _) in now.items():
            if name in names:
                names[name].values["pvid"] = str(native)
        for number in sorted(everything):
            tagged = [self.shown_name(name) for name, (mode, native, allowed) in now.items()
                      if mode == "trunk" and native != number and (allowed is None or number in allowed)]
            if number != 1 and f"Vlan{number}" in d.interfaces:
                tagged.insert(0, bridge["name"])
            if tagged or number != 1:
                self.new(BRIDGE_VLAN, {"bridge": bridge["name"], "vlan-ids": str(number),
                                       **({"tagged": ",".join(tagged)} if tagged else {})})

    def port_vlans(self) -> "dict[str, tuple[str, int, set[int]]]":
        """By port: "access" or "trunk", the VLAN without a tag, and those with one."""
        out: dict[str, tuple[str, int, set[int]]] = {}
        bridge = self.bridge
        if bridge is None:
            return out
        filtering = bridge["vlan-filtering"] == "yes"
        above = {int(e["vlan-id"]) for e in self.entries(VLAN) if e["interface"] == bridge["name"]}
        for entry in self.entries(PORT):
            name = self.real_name(entry["interface"])
            if not name or entry["bridge"] != bridge["name"]:
                continue
            if not filtering:  # every tag goes through as it is
                out[name] = ("trunk", 1, above | {1}) if above else ("access", 1, set())
                continue
            native = int(self.get(PORT, entry, "pvid"))
            tagged = {v for e in self.entries(BRIDGE_VLAN) if e.on and entry["interface"] in e["tagged"].split(",")
                      for v in vlans(e["vlan-ids"])} - {native}
            loose = set() if entry["frame-types"] == "admit-only-vlan-tagged" else {native}
            out[name] = ("trunk", native, tagged | loose) if tagged or not loose else ("access", native, set())
        return out

    def sleeping(self, name: str) -> bool:
        """Down for a reason other than "disabled".

        A VLAN interface on the bridge hears nothing until the bridge itself is a tagged member of that VLAN. And
        without routing, a port outside the bridge leads nowhere.
        """
        bridge = self.bridge
        if self.device.kind == "switch" and any(
                self.inside(path, e) == name for path in (ETHERNET, BOND) for e in self.entries(path)):
            used = [e["interface"] for e in self.entries(PORT) if e.on]
            used += [n for e in self.entries(BOND) for n in e["slaves"].split(",")]
            return all(self.real_name(n) != name for n in used)
        if not re.fullmatch(r"Vlan\d+", name) or name == "Vlan1" or bridge is None or bridge["vlan-filtering"] != "yes":
            return False
        return not any(e.on and bridge["name"] in e["tagged"].split(",") and int(name[4:]) in vlans(e["vlan-ids"])
                       for e in self.entries(BRIDGE_VLAN))

    def _read_addresses(self) -> None:
        d = self.device
        held: "dict[str, list[Entry]]" = {}
        for entry in self.entries("/ip/address"):
            if entry.on and (self.find(entry["interface"]) or ("",))[0] != "/interface/vrrp":
                held.setdefault(self.real_name(entry["interface"]), []).append(entry)
        for iface in list(d.interfaces.values()):
            if getattr(iface, "negotiated", False):
                continue
            now = [str(a) for a in iface.addresses] if iface.name not in d.dhcp_clients else []
            here = held.get(iface.name, [])
            new = [a for a in now if all(e["address"] != a for e in here)]
            for old in [e for e in here if e["address"] not in now]:
                if new:
                    old.values["address"] = new.pop(0)
                else:
                    self.entries("/ip/address").remove(old)
            for address in new:
                self.new("/ip/address", {"address": address, "interface": self.shown_name(iface.name)})
        clients = {self.real_name(e["interface"]): e for e in self.entries("/ip/dhcp-client") if e.on}
        for name in d.dhcp_clients.keys() - clients.keys():
            self.new("/ip/dhcp-client", {"interface": self.shown_name(name)})
        for name in clients.keys() - d.dhcp_clients.keys():
            if name in d.interfaces:
                self.entries("/ip/dhcp-client").remove(clients[name])

    def _way(self, route: Any) -> str:
        if isinstance(route.interface, Null):
            return "blackhole"
        name = self.shown_name(route.interface.name) if route.interface else ""
        return f"{route.next_hop}%{name}" if route.next_hop and name else str(route.next_hop or name)

    def _read_routes(self) -> None:
        d = self.device
        far = (lambda text: "1") if d.kind == "switch" else str
        now = {(str(r.network), self._way(r), far(r.distance)) for r in d.stack.static_routes if r.source == "S"}
        held = {(self.get("/ip/route", e, "dst-address"), "blackhole" if e["blackhole"] == "yes" else e["gateway"],
                 far(self.get("/ip/route", e, "distance"))): e for e in self.entries("/ip/route") if e.on}
        for key in held.keys() - now:
            if key[1] == "blackhole" or self.usable_route(held[key]):
                self.entries("/ip/route").remove(held[key])
        for network, way, distance in sorted(now - held.keys()):
            self.new("/ip/route", {"dst-address": network, **({"blackhole": "yes"} if way == "blackhole" else {"gateway": way}),
                                   **({"distance": distance} if distance != "1" else {})})

    def usable_route(self, entry: Entry) -> bool:
        """Whether its way out exists at all."""
        way = entry["gateway"].partition("%")
        name = way[2] or ("" if re.fullmatch(r"[\d.]+", way[0]) else way[0])
        return bool(way[0]) and (not name or self.real_name(name) in self.device.interfaces)

    def _read_people(self) -> None:
        """Accounts and services, with what was changed from Python."""
        d, logins = self.device, self.device.logins
        ways = logins.lines["vty0"].transport
        for name, port in (("telnet", 23), ("ssh", 22)):
            entry = next((e for e in self.entries("/ip/service") if e["name"] == name), None) \
                or self.new("/ip/service", {"name": name, "port": str(port)})
            entry.values["disabled"] = "no" if name in ways else "yes"
        if not self.entries("/user"):
            self.new("/user", {"name": "admin", "group": "full"})
        for name in logins.names:
            entry = next((e for e in self.entries("/user") if e["name"] == name), None) or self.new("/user", {"name": name})
            entry.values.setdefault("group", "full" if logins.privileges.get(name) == 15 else "read")
            if name in logins.secrets:  # only its scrambled form is known
                entry.values.pop("password", None)
            elif name in d.users:
                entry.values["password"] = d.users[name]

    def _read_dns(self) -> None:
        server = self.device.dns_server
        if server and not isinstance(server, RouterDns):  # serve_dns() from Python
            server.close()
            self.state.settings["/ip/dns"]["allow-remote-requests"] = "yes"
            if server.forwarder and not self.device.resolver.servers:
                self.device.set_dns(str(server.forwarder))
                self.state.settings["/ip/dns"]["servers"] = str(server.forwarder)
            for record in server.records:
                if record.type == "A":
                    self.new("/ip/dns/static", {"name": record.name, "address": record.value})
            self.device.dns_server = None
            self._serve_names()

    # --- changing it -------------------------------------------------------------------
    def change(self, action: "Callable[[], Any]") -> Any:
        """Do something to the lists, and make the machine follow. All of it is undone if that does not work."""
        self.refresh()
        d = self.device
        before, old = deepcopy(self.state), Translation(self).items
        old = [(where, line) for where, line in old if not (  # a trunk that carries whatever there is
            line.startswith("switchport trunk allowed") and d.interfaces[where[10:]].allowed_vlans is None)]
        try:
            result = action()
            self._tidy()
            new = Translation(self).items
            apply(d, old, new)
        except SpectreError:
            wrong, self.state = self.state, before
            try:
                items = Translation(self).items
                self.state = wrong
                apply(d, Translation(self).items, items, careful=False)
            except SpectreError:
                pass
            self.state = before
            raise
        self.made = {line[10:] for where, line in new if not where and line.startswith("interface ")}
        self.rules = Rules(self, self.rules)
        self._serve_names()
        if d.ospf:
            d.ospf.sync()
            d.ospf.routes_changed()
        return result

    def _tidy(self) -> None:
        """What belonged to something that is gone goes too, and rules about it, which can never match again."""
        links = (("/interface/list/member", "list", "/interface/list"), ("/routing/ospf/area", "instance", "/routing/ospf/instance"),
                 ("/routing/ospf/interface-template", "area", "/routing/ospf/area"),
                 ("/system/logging", "action", "/system/logging/action"))
        before = -1
        while before != (before := sum(map(len, self.state.items.values()))):
            for path, prop, other in links:
                known = {e["name"] for e in self.entries(other)}
                self.state.items[path] = [e for e in self.entries(path) if e[prop] in known]
            pools = {e["name"] for e in self.entries("/ip/pool")}
            for entry in self.entries("/ip/dhcp-server"):
                if entry["address-pool"] not in pools:
                    entry.values.pop("address-pool", None)
            names, lists = {n for n, *_ in self.named()} | {"all"}, {e["name"] for e in self.entries("/interface/list")}
            for path, entries in self.state.items.items():
                self.state.items[path] = [e for e in entries if self._stands(path, e, names, lists | {"all", "static"})]

    @staticmethod
    def _stands(path: str, entry: Entry, names: "set[str]", lists: "set[str]") -> bool:
        for prop, value in list(entry.values.items()):
            kind = MENUS[path].props[prop].kind
            if not value or kind not in NAMES or kind == "maybe" and "interface" not in prop:
                continue
            known = lists if prop.endswith("-list") else names
            left = [n for n in value.lstrip("!").split(",") if n in known]
            if left:
                entry.values[prop] = "!" * (value[0] == "!") + ",".join(left)
            elif value[0] == "!" or prop in ("tagged", "untagged"):
                del entry.values[prop]
            else:
                return False
        return True

    def _serve_names(self) -> None:
        d = self.device
        static = [(e["name"].lower(), e["address"], int(seconds(self.get("/ip/dns/static", e, "ttl"))))
                  for e in self.entries("/ip/dns/static") if e.on]
        d.resolver.hosts = {name: IPv4Address(ip) for name, ip, _ in static}
        wanted = self.setting("/ip/dns", "allow-remote-requests") == "yes"
        if d.dns_server and not wanted:
            d.dns_server.close()
            d.dns_server = None
        elif wanted and not d.dns_server:
            d.dns_server = RouterDns(d)
        if d.dns_server:
            d.dns_server.records.clear()
            for name, ip, ttl in static:
                d.dns_server.add(name, ip, "A", ttl)

    # --- for the rest of the program ------------------------------------------------------
    def text(self) -> str:
        return self.export(sensitive=True)

    def export(self, under: str = "", sensitive: bool = False) -> str:
        """The commands that would set all of this up again."""
        self.refresh()
        d, out = self.device, []
        out.append(f"# {d.wall.date():%Y-%m-%d %H:%M:%S} by RouterOS {d.style.version}\n#" if d.network else
                   f"# by RouterOS {d.style.version}\n#")
        for path, menu in MENUS.items():
            if under and path != under and not path.startswith(under + "/"):
                continue
            lines = []
            if menu.single:
                changed = {k: v for k, v in self.state.settings[path].items() if v != menu.props[k].default}
                lines = [f"set {_pairs(path, changed, sensitive)}"] if changed else []
            for entry in self.state.items.get(path, []):
                values = {k: v for k, v in entry.values.items() if v != menu.props[k].default or k in menu.need}
                if path == ETHERNET:
                    default = values.pop("default-name")
                    if values.get("name") == default:
                        del values["name"]
                    if values:
                        lines.append(f"set [ find default-name={default} ] {_pairs(path, values, sensitive)}")
                elif path == "/ip/service":
                    if not entry.on:
                        lines.append(f"set {entry['name']} disabled=yes")
                elif path == "/user":
                    if sensitive and entry["name"] in self.device.logins.names:
                        lines.append(f"{'set' if entry['name'] == 'admin' else 'add'} {_pairs(path, values, sensitive)}".replace(
                            "set name=admin", "set admin"))
                elif path == "/snmp/community" and entry["name"] == "public":
                    del values["name"]
                    if values:
                        lines.append(f"set [ find name=public ] {_pairs(path, values, sensitive)}")
                else:
                    if path == "/ip/address":
                        values["network"] = str(IPv4Interface(values["address"]).network.network_address)
                    lines.append(f"add {_pairs(path, values, sensitive)}")
            if path == "/snmp/community" and not any(e["name"] == "public" for e in self.entries(path)):
                lines.insert(0, "remove [ find name=public ]")
            if path == BRIDGE and self.device.kind != "router":
                lines = lines or ["remove [ find ]"]
            if lines:
                out += [path.replace("/", " ").replace(" ", "/", 1), *lines]
        return "\n".join(out)

    def saved(self) -> "dict[str, Any]":
        self.refresh()
        return {"settings": {k: v for k, v in self.state.settings.items() if v},
                "items": {k: [[e.id, e.number, e.values] for e in v] for k, v in self.state.items.items() if v},
                "made": sorted(self.made)}

    def load(self, data: "dict[str, Any]") -> None:
        self.state, self.fresh = State(), False
        for path, values in data["settings"].items():
            self.state.settings[path] = {k: checked(MENUS[path].props[k], v) for k, v in values.items()}
        for path, entries in data["items"].items():
            self.state.items[path] = [Entry({k: checked(MENUS[path].props[k], v) for k, v in values.items()}, id, number)
                                      for id, number, values in entries]
        self.state.last = max((e.id for entries in self.state.items.values() for e in entries), default=0)
        self.made = set(data["made"])
        self.rules = Rules(self)
        self._serve_names()

    # --- the gate asks --------------------------------------------------------------------
    @property
    def tracking(self) -> bool:
        return self.rules.tracking

    def redirected(self, flow: Any, packet: Any, iface: Any) -> Any:
        return self.rules.redirected(flow, packet, iface)

    def input(self, packet: Any, iface: Any, state: str) -> str:
        return self.rules.judge("input", packet, iface, None, state, False)

    def forward(self, packet: Any, came_in: Any, out: Any, state: str, redirected: bool) -> str:
        return self.rules.judge("forward", packet, came_in, out, state, redirected)

    def disguised(self, flow: Any, packet: Any, came_in: Any, out: Any) -> Any:
        return self.rules.disguised(flow, packet, came_in, out)


def quoted(value: str) -> str:
    return value if re.fullmatch(r"[^\s\"\[\];={}$?~]+", value) else '"' + value.replace('"', '\\"') + '"'


def _pairs(path: str, values: "dict[str, str]", sensitive: bool) -> str:
    """The settings of an item in alphabetical order, as an export has them."""
    props, out = MENUS[path].props, []
    for name, value in sorted(values.items()):
        if props[name].hidden and not sensitive:
            continue
        out.append(name if props[name].kind == "flag" and value == "yes" else f"{name}={quoted(value)}")
    return " ".join(out)


class Translation:
    """Turns the lists into items for the machine underneath, complaining about what it cannot do."""

    def __init__(self, front: RouterOsFront) -> None:
        self.front, self.device = front, front.device
        self.items: list[tuple[str, str]] = []
        self.addresses: dict[str, IPv4Interface] = {}  # by the name of the interface inside
        self.networks: list[tuple[str, IPv4Interface]] = []  # every address, with where it is
        self.switch, self.router = self.device.kind != "router", self.device.kind != "switch"
        self._all()

    def add(self, line: str, where: str = "") -> None:
        if (where, line) not in self.items:
            self.items.append((where, line))

    @staticmethod
    def fail(text: str) -> None:
        raise ConfigurationError(f"failure: {text}")

    def on(self, path: str) -> "list[Entry]":
        return [e for e in self.front.entries(path) if e.on]

    def _all(self) -> None:
        front = self.front
        name = front.setting("/system/identity", "name")
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,62}", name):
            self.fail("in this simulation, names of devices need letters, digits, - and _")
        self.add(f"hostname {name}")
        servers = front.setting("/ip/dns", "servers")
        if servers:
            self.add("ip name-server " + servers.replace(",", " "))
        if front.setting("/system/ntp/client", "enabled") == "yes":
            for server in filter(None, front.setting("/system/ntp/client", "servers").split(",")):
                self.add(f"ntp server {server}")
        if front.setting("/snmp", "enabled") == "yes":
            for entry in self.on("/snmp/community"):
                if entry["read-access"] != "no":
                    self.add(f"snmp-server community {entry['name']} {'rw' if entry['write-access'] == 'yes' else 'ro'}")
            for word in ("location", "contact"):
                if front.setting("/snmp", word):
                    self.add(f"snmp-server {word} {front.setting('/snmp', word)}")
        for entry in self.on("/user"):
            level, logins = {"full": 15}.get(entry["group"] or "full", 1), self.device.logins
            if entry["password"]:
                self.add(f"username {entry['name']} privilege {level} password 0 {entry['password']}")
            elif entry["name"] in logins.secrets:
                self.add(f"username {entry['name']} privilege {level} secret 5 {logins.secrets[entry['name']]}")
            elif entry["name"] != "admin" or level != 15:
                self.add(f"username {entry['name']} privilege {level}")
        services = {e["name"] for e in self.on("/ip/service")}
        if services != {"ssh", "telnet"}:
            self.add(f"transport input {' '.join(sorted(services)) or 'none'}", "line vty 0 4")
        actions = {e["name"]: e["remote"] for e in self.on("/system/logging/action")}
        for entry in self.on("/system/logging"):
            if entry["action"] in actions:
                self.add(f"logging host {actions[entry['action']]}")
        if self.switch:
            self._bridge()
        elif self.on(PORT):
            self.fail("this router has no switch chip in the simulation. A Layer3Switch(os=\"routeros\") can bridge ports")
        self._interfaces()
        self._addresses()
        self._routes()
        self._dhcp()
        self._ospf()
        self._bgp()

    # --- switching -----------------------------------------------------------------------
    def _bridge(self) -> None:
        front, bridge = self.front, self.front.bridge
        if bridge is None:
            self.fail("the bridge is the switch itself in this simulation, and cannot go")
        numbers = {1} | {v for e in self.on(BRIDGE_VLAN) for v in vlans(e["vlan-ids"])}
        numbers |= {int(e["vlan-id"]) for e in front.entries(VLAN) if e["interface"] == bridge["name"]}
        numbers |= {native for _, native, _ in front.port_vlans().values()}
        for number in sorted(numbers - {1}):
            self.add(f"vlan {number}")
        mode = front.get(BRIDGE, bridge, "protocol-mode")
        self.add(f"spanning-tree mode {'pvst' if mode == 'stp' else 'rapid-pvst'}")
        for number in sorted(numbers):
            if mode == "none":
                self.add(f"no spanning-tree vlan {number}")
            elif bridge["priority"] and bridge["priority"] != "0x8000":
                self.add(f"spanning-tree vlan {number} priority {int(bridge['priority'], 16)}")

    def _vlans(self, name: str, state: "tuple[str, int, set[int]]") -> None:
        where, (mode, native, tagged) = f"interface {name}", state
        if mode == "trunk":
            from .terminal.running_config import vlan_ranges
            self.add("switchport mode trunk", where)
            self.add(f"switchport trunk allowed vlan {vlan_ranges(tagged)}", where)
            if native != 1:
                self.add(f"switchport trunk native vlan {native}", where)
        elif native != 1:
            self.add(f"switchport access vlan {native}", where)

    def _port(self, name: str, entry: Entry, state: "tuple[str, int, set[int]]") -> None:
        where = f"interface {name}"
        self._vlans(name, state)
        if entry["path-cost"]:
            self.add(f"spanning-tree cost {entry['path-cost']}", where)
        if entry["priority"] not in ("", "0x80"):
            self.add(f"spanning-tree port-priority {int(entry['priority'], 16)}", where)
        if entry["edge"] in ("yes", "yes-discover"):
            self.add("spanning-tree portfast", where)
        if entry["bpdu-guard"] == "yes":
            self.add("spanning-tree bpduguard enable", where)
        if entry["horizon"] not in ("", "none"):
            self.add("switchport protected", where)

    # --- interfaces --------------------------------------------------------------------------
    def _interfaces(self) -> None:
        front, d = self.front, self.device
        if front.bridge and not front.bridge.on:
            self.add("shutdown", "interface Vlan1")
        seen: set[str] = set()
        for name, *_ in front.named():
            if name in seen:
                self.fail("already have interface with such name")
            seen.add(name)
        members = {}
        for entry in front.entries(PORT):
            if front.real_name(entry["interface"]) in members:
                self.fail("device already added as bridge port")
            if entry.on:
                members[front.real_name(entry["interface"])] = entry
        bundles = []
        for bond in front.entries(BOND):
            if not self.switch:
                self.fail("routers have no bonding in this simulation. A Layer3Switch(os=\"routeros\") has")
            if bond.number > 48:
                self.fail("there can be 48 bonds in this simulation")
            how = "active" if front.get(BOND, bond, "mode") == "802.3ad" else "on"
            for slave in filter(None, bond["slaves"].split(",")):
                name = front.real_name(slave)
                if name not in d.interfaces or not isinstance(d.interfaces[name], Port):
                    self.fail(f"{slave} cannot be a slave")
                if name in members:
                    self.fail(f"{slave} is a bridge port, so it cannot be a slave")
                if any(name == n for n, _ in bundles):
                    self.fail(f"{slave} is already a slave of another bond")
                bundles.append((name, f"channel-group {bond.number} mode {how}"))
        bridged = {b.number for b in front.entries(BOND) if front.inside(BOND, b) in members}
        bonds = {name: int(line.split()[1]) for name, line in bundles}
        slaves, port_state = {n for n, number in bonds.items() if number in bridged}, front.port_vlans()
        for entry in front.entries(BOND) + front.entries(ETHERNET):
            path = BOND if entry in front.entries(BOND) else ETHERNET
            name = front.inside(path, entry)
            if path == BOND:
                self.add(f"interface {name}")
            if name in port_state and name in members:
                self._port(name, members[name], port_state[name])
            elif name in slaves:  # the cables of a bond have its VLANs
                self._vlans(name, port_state.get(f"Port-channel{bonds[name]}", ("access", 1, set())))
            elif self.switch:
                if d.kind != "switch":
                    self.add("no switchport", f"interface {name}")
            self._common(entry, name)
            if entry["mtu"] not in ("", "1500"):
                self.add(f"ip mtu {entry['mtu']}", f"interface {name}")
        for path in (BRIDGE, VLAN, "/interface/gre"):
            for entry in front.entries(path):
                name = front.inside(path, entry)
                if name == "Vlan1" and path == BRIDGE:
                    if entry["comment"]:
                        self.add(f"description {entry['comment']}", "interface Vlan1")
                    continue
                if not name:
                    if front.find(entry["interface"]) is None:
                        self.fail(f"there is no interface {entry['interface']}")
                    continue
                if path == VLAN and self.switch and not name.startswith("Vlan"):
                    self.fail("on a switch, VLAN interfaces belong on the bridge in this simulation")
                if path == "/interface/gre" and not self.router:
                    self.fail("this switch does not route")
                self.add(f"interface {name}")
                if path == VLAN and not name.startswith("Vlan"):
                    self.add(f"encapsulation dot1q {entry['vlan-id']}", f"interface {name}")
                if path == "/interface/gre":
                    self._tunnel(entry, name)
                self._common(entry, name)
        for where, line in bundles:
            self.add(line, f"interface {where}")
        for entry in front.entries("/interface/pppoe-client"):
            if self.device.kind != "router":
                self.fail("switches have no PPPoE client in this simulation")
            self._pppoe(entry, front.inside("/interface/pppoe-client", entry))

    def _common(self, entry: Entry, name: str) -> None:
        if entry["comment"]:
            self.add(f"description {entry['comment']}", f"interface {name}")
        if not entry.on or self.front.sleeping(name):
            self.add("shutdown", f"interface {name}")

    def _tunnel(self, entry: Entry, name: str) -> None:
        where, local, remote = f"interface {name}", entry["local-address"], entry["remote-address"]
        known = {str(e["address"]).partition("/")[0]: e["interface"] for e in self.on("/ip/address")}
        if local in ("", "0.0.0.0"):
            target = IPv4Address(remote)
            near = [e for e in self.on("/ip/address") if target in IPv4Interface(e["address"]).network]
            gateways = [r["gateway"] for r in self.on("/ip/route") if r["gateway"]]
            near = near or [e for e in self.on("/ip/address") for g in gateways if re.fullmatch(r"[\d.]+", g)
                            and IPv4Address(g) in IPv4Interface(e["address"]).network]
            source = self.front.real_name(near[0]["interface"]) if near else None
        else:
            source = self.front.real_name(known[local]) if local in known else None
        if source:
            self.add(f"tunnel source {source}", where)
        self.add(f"tunnel destination {remote}", where)

    def _pppoe(self, entry: Entry, name: str) -> None:
        where, number = f"interface {name}", entry.number
        self.add(where)
        for line in ("ip address negotiated", "encapsulation ppp", f"dialer pool {number}",
                     f"ppp chap hostname {entry['user']}", f"ppp chap password 0 {entry['password']}",
                     f"ppp pap sent-username {entry['user']} password 0 {entry['password']}"):
            if entry["password"] or "password" not in line:
                self.add(line, where)
        if entry["use-peer-dns"] == "yes":
            self.add("ppp ipcp dns request", where)
        if entry["add-default-route"] == "yes":
            self.add("ppp ipcp route default", where)
        self.add("ip tcp adjust-mss 1452", where)
        self._common(entry, name)
        parent = self.front.real_name(entry["interface"])
        if parent:
            self.add(f"pppoe-client dial-pool-number {number}", f"interface {parent}")

    # --- addresses ------------------------------------------------------------------------------
    def _addresses(self) -> None:
        front = self.front
        shared = []
        members = {front.real_name(e["interface"]) for e in self.on(PORT)}
        for entry in self.on("/ip/address"):
            address, found = IPv4Interface(entry["address"]), front.find(entry["interface"])
            if found is None:
                continue
            if found[0] == "/interface/vrrp":
                shared.append((address, found[1]))
                continue
            name = front.real_name(entry["interface"])
            if not name:
                continue
            if name in members:
                self.fail(f"{entry['interface']} is in a bridge. Put the address on the bridge")
            if any(address.network.overlaps(other.network) for where, other in self.networks if where != name):
                self.fail("the network of this address is already on another interface")
            self.networks.append((name, address))
            more = " secondary" * (name in self.addresses)
            self.addresses.setdefault(name, address)
            if name == "Loopback0":
                self.add("interface Loopback0")
            self.add(f"ip address {address.ip} {address.netmask}{more}", f"interface {name}")
        for entry in self.on("/ip/dhcp-client"):
            name = front.real_name(entry["interface"])
            if name in self.addresses:
                self.fail(f"{entry['interface']} has an address already, and only one is simulated")
            if name in members:
                self.fail("can not run on slave interface")
            if name:
                self.add("ip address dhcp", f"interface {name}")
        for address, group in shared:
            self._vrrp(address, group)

    def _vrrp(self, address: IPv4Interface, group: Any) -> None:
        name = self.front.real_name(group["interface"])
        if not self.router:
            self.fail("this switch does not route")
        if name not in self.addresses or address.ip not in self.addresses[name].network or not group.on:
            return
        where, start = f"interface {name}", f"vrrp {self.front.get('/interface/vrrp', group, 'vrid')}"
        self.add(f"{start} ip {address.ip}", where)
        if group["priority"] not in ("", "100"):
            self.add(f"{start} priority {group['priority']}", where)
        if group["interval"] not in ("", "1s"):
            self.add(f"{start} timers advertise {max(1, int(seconds(group['interval'])))}", where)
        if group["preemption-mode"] == "no":
            self.add(f"no {start} preempt", where)

    def _routes(self) -> None:
        for entry in self.on("/ip/route"):
            network = IPv4Network(self.front.get("/ip/route", entry, "dst-address"))
            start, far = f"ip route {network.network_address} {network.netmask}", self.front.get("/ip/route", entry, "distance")
            if entry["blackhole"] == "yes":
                if self.router:
                    self.add(f"{start} Null0 {far}")
                continue
            if not self.front.usable_route(entry):
                continue
            hop, _, name = entry["gateway"].partition("%")
            if self.device.kind == "switch":
                if network.prefixlen or not re.fullmatch(r"[\d.]+", hop):
                    self.fail("this switch does not route. It can only have a default route")
                self.add(f"ip default-gateway {hop}")
                continue
            if any(str(a.ip) == hop for a in self.addresses.values()):
                self.fail("the gateway is an address of this device")
            ways = [self.front.real_name(name) if name else "", hop if re.fullmatch(r"[\d.]+", hop) else self.front.real_name(hop)]
            self.add(f"{start} {' '.join(filter(None, ways))} {far}")

    # --- DHCP ---------------------------------------------------------------------------------------
    def _dhcp(self) -> None:
        front = self.front
        pools = {e["name"]: spans(e["ranges"]) for e in self.on("/ip/pool")}
        for entry in self.on("/ip/dhcp-server"):
            if not self.router:
                self.fail("this switch does not hand out addresses")
            own = self.addresses.get(front.real_name(entry["interface"]) or "")
            ranges = pools.get(entry["address-pool"])
            if own is None or not ranges:
                continue
            network = own.network
            ranges = [(low, high) for low, high in ranges if low in network and high in network]
            if not ranges:
                continue
            more = next((e for e in self.on("/ip/dhcp-server/network") if own.ip in IPv4Network(e["address"])), None)
            lines = [f"ip dhcp pool {entry['name']}", f"network {network.network_address} {network.netmask}"]
            if more:
                lines += [f"default-router {more['gateway']}"] if more["gateway"] else []
                lines += [f"dns-server {more['dns-server'].replace(',', ' ')}"] if more["dns-server"] else []
                lines += [f"domain-name {more['domain']}"] if more["domain"] else []
            time = max(60, int(seconds(front.get("/ip/dhcp-server", entry, "lease-time"))))
            lines.append(f"lease {time // 86400} {time % 86400 // 3600} {time % 3600 // 60}")
            self.add("\n".join(lines))
            self.add(f"@only {network} " + " ".join(f"{low}-{high}" for low, high in ranges))
        for entry in self.on("/ip/dhcp-relay"):
            name = front.real_name(entry["interface"])
            for server in entry["dhcp-server"].split(",") if name and self.router else []:
                self.add(f"ip helper-address {server}", f"interface {name}")

    # --- routing protocols ----------------------------------------------------------------------------
    def _ospf(self) -> None:
        front = self.front
        instances = self.on("/routing/ospf/instance")
        if not instances:
            return
        if not self.router:
            self.fail("this switch does not route")
        if len(instances) > 1:
            self.fail("only one OSPF instance is simulated")
        instance, where = instances[0], "router ospf 1"
        areas = {e["name"]: e for e in self.on("/routing/ospf/area") if e["instance"] == instance["name"]}
        self.add(where)
        if instance["router-id"] not in ("", "main"):
            self.add(f"router-id {instance['router-id']}", where)
        for source in filter(None, instance["redistribute"].split(",")):
            word = f"bgp {self._as()}" if source == "bgp" else source
            if source != "bgp" or self._as():
                self.add(f"redistribute {word} metric 20 subnets", where)
        if instance["originate-default"] not in ("", "never"):
            self.add("default-information originate" + " always" * (instance["originate-default"] == "always"), where)
        for area in areas.values():
            if front.get("/routing/ospf/area", area, "type") == "stub":
                self.add(f"area {front.get('/routing/ospf/area', area, 'area-id')} stub"
                         f"{' no-summary' * (area['no-summaries'] == 'yes')}", where)
        taken: set[str] = set()
        for entry in self.on("/routing/ospf/interface-template"):
            area = areas.get(entry["area"])
            if area is None:
                continue
            wanted = [front.real_name(n) for n in filter(None, entry["interfaces"].split(","))]
            everywhere = not wanted or "all" in entry["interfaces"].split(",")
            networks = [IPv4Network(n) for n in filter(None, entry["networks"].split(","))]
            for name in [*self.addresses, *(n for _, n in self._leased())]:
                if name in taken or not everywhere and name not in wanted:
                    continue
                if networks and not (name in self.addresses and any(self.addresses[name].ip in n for n in networks)):
                    continue
                taken.add(name)
                self._ospf_interface(entry, name, front.get("/routing/ospf/area", area, "area-id"), where)

    def _leased(self) -> "list[tuple[Entry, str]]":
        found = [(e, self.front.real_name(e["interface"])) for e in self.on("/ip/dhcp-client")]
        return [(e, name) for e, name in found if name]

    def _ospf_interface(self, entry: Entry, name: str, area: str, process: str) -> None:
        where = f"interface {name}"
        self.add(f"ip ospf 1 area {area}", where)
        self.add(f"ip ospf cost {entry['cost'] or 1}", where)
        if entry["priority"] not in ("", "1"):
            self.add(f"ip ospf priority {entry['priority']}", where)
        elif not entry["priority"]:
            self.add("ip ospf priority 128", where)
        if entry["type"] == "ptp":
            self.add("ip ospf network point-to-point", where)
        for word in ("hello-interval", "dead-interval"):
            if entry[word]:
                self.add(f"ip ospf {word} {int(seconds(entry[word]))}", where)
        if entry["passive"] == "yes":
            self.add(f"passive-interface {name}", process)

    def _as(self) -> str:
        return next((e["as"] for e in self.on("/routing/bgp/connection")), "")

    def _bgp(self) -> None:
        connections = self.on("/routing/bgp/connection")
        if not connections:
            return
        if not self.router:
            self.fail("this switch does not route")
        asn, where = self._as(), f"router bgp {self._as()}"
        if any(e["as"] != asn for e in connections):
            self.fail("all connections need the same AS number in this simulation")
        self.add(where)
        router_id = next((e["router-id"] for e in connections if e["router-id"]), "")
        if router_id:
            self.add(f"bgp router-id {router_id}", where)
        for entry in connections:
            start, inside = f"neighbor {entry['remote.address']}", entry["local.role"].startswith("ibgp")
            peer = entry["remote.as"] or (asn if inside else "")
            if not peer:
                self.fail("remote.as is needed for a neighbour in another AS")
            if (peer == asn) != inside:
                self.fail(f"local.role={entry['local.role']} does not fit remote.as={peer}")
            self.add(f"{start} remote-as {peer}", where)
            if entry["comment"]:
                self.add(f"{start} description {entry['comment']}", where)
            source = next((n for n, a in self.addresses.items() if str(a.ip) == entry["local.address"]), "")
            if source:
                self.add(f"{start} update-source {source}", where)
            if entry["multihop"] == "yes" and not inside:
                self.add(f"{start} ebgp-multihop 255", where)
            if entry["hold-time"]:
                hold = int(seconds(entry["hold-time"]))
                self.add(f"{start} timers {hold // 3} {hold}", where)
            if entry["local.role"] == "ibgp-rr":
                self.add(f"{start} route-reflector-client", where)
            if entry["nexthop-choice"] == "force-self":
                self.add(f"{start} next-hop-self", where)
            if entry["output.default-originate"] not in ("", "never"):
                self.add(f"{start} default-originate", where)
            for source in filter(None, entry["output.redistribute"].split(",")):
                if source != "ospf" or self.on("/routing/ospf/instance"):
                    self.add(f"redistribute {source}{' 1' if source == 'ospf' else ''}", where)
            for listed in self.on("/ip/firewall/address-list"):
                if listed["list"] == entry["output.network"] and "-" not in listed["address"]:
                    network = IPv4Interface(listed["address"]).network
                    self.add(f"network {network.network_address} mask {network.netmask}", where)
