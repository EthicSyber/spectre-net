"""Juniper's way to configure a device: a tree of statements that only takes effect at "commit".

The tree is translated into settings of the machine underneath. At a commit, only what differs between the old
and the new translation is applied, so everything that stays the same keeps running.
"""
from __future__ import annotations

import re
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from typing import TYPE_CHECKING, Any, Iterable, Iterator

from .errors import ConfigurationError, SpectreError
from .fronts import Front
from .interfaces import Null, Port, PortChannel, SubInterface, Svi
from .junos_schema import SCHEMA, Leaf, Many, StatementError, walk
from .styles import engine_name
from .translate import apply

if TYPE_CHECKING:
    from .devices import CiscoDevice

Key = tuple[str, ...]
Tree = dict[Key, Any]  # a statement holds a dict (more statements), a str, a list of them, or None
KEPT = 10  # older configurations in a lab file
SOURCES = {"direct": "connected", "static": "static", "ospf": "ospf", "bgp": "bgp", "aggregate": "aggregate"}


# --- trees ---------------------------------------------------------------------
def quoted(word: str) -> str:
    return word if re.fullmatch(r"[^\s\"{};\[\]#]+", word) else f'"{word}"'


def put(tree: Tree, words: "list[str]") -> None:
    """"set": add the statements that ``words`` spell out."""
    for path, kind, value in walk(words):
        here = tree
        for key in path[:-1]:
            here = here.setdefault(key, {})
        last = path[-1]
        if isinstance(kind, Leaf):
            here[last] = value
        elif isinstance(kind, Many):
            held = here.setdefault(last, [])
            if value not in held:
                held.append(value)
        else:
            here.setdefault(last, {} if isinstance(kind, dict) else None)


def find(tree: Tree, path: Iterable[Key]) -> Any:
    """What a path leads to, or KeyError."""
    here: Any = tree
    for key in path:
        if not isinstance(here, dict):
            raise KeyError(key)
        here = here[key]
    return here


def drop(tree: Tree, words: "list[str]") -> None:
    """"delete": take away a statement and all below it, and the empty shells around it."""
    path, value = locate(words)
    try:
        parents = [tree]
        for key in path[:-1]:
            parents.append(parents[-1][key])
        held = parents[-1][path[-1]]
        if value is not None and isinstance(held, list):
            held.remove(value)
            if held:
                return
        elif value is not None and held != value:
            raise KeyError(value)
        del parents[-1][path[-1]]
    except (KeyError, ValueError, TypeError):
        raise StatementError("statement not found") from None


def locate(words: "list[str]") -> "tuple[list[Key], str | None]":
    """The path to one statement, for commands that point at something."""
    if not words:
        return [], None
    path, _, value = walk(words, partly=True)[-1]
    return path, value


def as_sets(tree: Tree, start: str = "set", path: Key = ()) -> list[str]:
    out = []
    for key, value in tree.items():
        words = (*path, *map(quoted, key))
        if isinstance(value, dict) and value:
            out += as_sets(value, start, words)
        elif isinstance(value, list):
            out += [" ".join((start, *words, quoted(v))) for v in value]
        else:
            out.append(" ".join((start, *words) + ((quoted(value),) if isinstance(value, str) else ())))
    return out


def as_text(tree: Tree, depth: int = 0) -> list[str]:
    """The same with braces, as "show" has it."""
    pad, out = "    " * depth, []
    for key, value in tree.items():
        name = " ".join(map(quoted, key))
        if isinstance(value, dict) and value:
            out += [f"{pad}{name} {{", *as_text(value, depth + 1), f"{pad}}}"]
        elif isinstance(value, list):
            text = quoted(value[0]) if len(value) == 1 else f"[ {' '.join(map(quoted, value))} ]"
            out.append(f"{pad}{name} {text};")
        else:
            out.append(f"{pad}{name}{' ' + quoted(value) if isinstance(value, str) else ''};")
    return out


def compare(old: Tree, new: Tree, path: Key = ()) -> list[str]:
    """"show | compare": what a commit would change, with + and - in front."""
    here: list[str] = []
    out: list[str] = []
    for key in [*old, *(k for k in new if k not in old)]:
        a, b = old.get(key), new.get(key)
        name = " ".join(map(quoted, key))
        if key in old and key in new and isinstance(a, dict) and isinstance(b, dict) and a and b:
            out += compare(a, b, (*path, name))
            if list(a) != list(b) and sorted(a) == sorted(b):
                out += [f"[edit {' '.join((*path, name))}]", *(f"!    {' '.join(k)} {{ ... }}" for k in b)]
            continue
        if key in old and key in new and a == b:
            continue
        here += [f"-   {line}" for line in as_text({key: a})] if key in old else []
        here += [f"+   {line}" for line in as_text({key: b})] if key in new else []
    return ([f"[edit{''.join(' ' + p for p in path)}]", *here] if here else []) + out


def copy(tree: Any) -> Any:
    return {k: copy(v) for k, v in tree.items()} if isinstance(tree, dict) else list(tree) if isinstance(tree, list) \
        else tree


def named(tree: "Tree | None", word: str) -> Iterator[tuple[str, Any]]:
    """The statements that start with a word and have a name: unit 0, unit 10, …"""
    for key, value in (tree or {}).items():
        if key[0] == word and len(key) > 1:
            yield key[1], value


def leaf(tree: "Tree | None", *words: str) -> Any:
    """What a statement below holds, or None. ``words`` are keys of one word each."""
    here: Any = tree
    for word in words:
        if not isinstance(here, dict) or (word,) not in here:
            return None
        here = here[word,]
    return here


def has(tree: "Tree | None", *words: str) -> bool:
    here: Any = tree
    for word in words:
        if not isinstance(here, dict) or (word,) not in here:
            return False
        here = here[word,]
    return True


# --- the translation -------------------------------------------------------------
class Translation:
    """Turns a tree into items, complaining about what cannot work."""

    def __init__(self, device: "CiscoDevice", tree: Tree) -> None:
        self.device, self.tree = device, tree
        self.items: list[tuple[str, str]] = []
        self.addresses: dict[IPv4Interface, str] = {}  # with the interface that has it
        self.chains: list[list[str]] = []
        self.switch, self.router = device.kind != "router", device.kind != "switch"
        self.vlans: dict[str, int] = {}
        self._all()

    def add(self, line: str, where: str = "") -> None:
        if (where, line) not in self.items:
            self.items.append((where, line))

    def fail(self, path: str, text: str) -> None:
        raise ConfigurationError(f"[edit {path}]\n  {text}")

    def _all(self) -> None:
        tree = self.tree
        system = leaf(tree, "system")
        self.add(f"hostname {leaf(system, 'host-name') or self.device.name}")
        if leaf(system, "domain-name"):
            self.add(f"ip domain-name {leaf(system, 'domain-name')}")
        servers = [k[0] for k in leaf(system, "name-server") or {}]
        if servers:
            self.add("ip name-server " + " ".join(servers))
        self._people(system)
        for name, _ in named(leaf(system, "syslog"), "host"):
            self.add(f"logging host {name}")
        for name, _ in named(leaf(system, "ntp"), "server"):
            self.add(f"ntp server {name}")
        for name, how in named(leaf(tree, "snmp"), "community"):
            self.add(f"snmp-server community {name} {'rw' if leaf(how, 'authorization') == 'read-write' else 'ro'}")
        for word in ("location", "contact"):
            if leaf(tree, "snmp", word):
                self.add(f"snmp-server {word} {leaf(tree, 'snmp', word)}")
        if has(tree, "protocols", "lldp") and not has(tree, "protocols", "lldp", "disable"):
            self.add("lldp run")
        if self.switch:
            self._vlans()
        self._interfaces()
        self._routes()
        if self.switch:
            self._spanning_tree()
        self._dhcp()
        self._policies()
        self._ospf()
        self._bgp()

    def _people(self, system: "Tree | None") -> None:
        """Accounts, and the ways to come in over the network."""
        root = leaf(system, "root-authentication", "encrypted-password")
        if root:
            self.add(f"username root privilege 15 secret 5 {root}")
        for name, how in named(leaf(system, "login"), "user"):
            level = 15 if leaf(how, "class") == "super-user" else 1
            secret = leaf(how, "authentication", "encrypted-password")
            if not leaf(how, "class"):
                self.fail(f"system login user {name}", "Missing mandatory statement: 'class'")
            self.add(f"username {name} privilege {level}" + (f" secret 5 {secret}" if secret else ""))
        if leaf(system, "login", "message"):
            said = str(leaf(system, "login", "message")).replace("\\n", " ")
            self.add(f"banner login ^C{said}^C")
        ways = [way for way in ("ssh", "telnet") if has(system, "services", way)]
        if ways:
            self.add(f"transport input {' '.join(ways)}", "line vty 0 4")

    # --- switching -------------------------------------------------------------
    def _vlans(self) -> None:
        for (name,), vlan in (leaf(self.tree, "vlans") or {}).items():
            number = leaf(vlan, "vlan-id")
            if number is None:
                self.fail(f"vlans {name}", "a VLAN needs a vlan-id here")
            if int(number) in self.vlans.values():
                self.fail(f"vlans {name}", f"vlan-id {number} is already in use")
            self.vlans[name] = int(number)
            wanted = leaf(vlan, "l3-interface")
            if wanted and wanted != f"irb.{number}":
                self.fail(f"vlans {name}", f"in this simulation VLAN {number} can only use irb.{number}")
            if number != "1":
                self.add(f"vlan {number}")
                if name != f"VLAN{int(number):04d}":
                    self.add(f"name {name}", f"vlan {number}")

    def _members(self, base: str, listed: "list[str]") -> "list[int]":
        out: set[int] = set()
        for word in listed:
            found = re.fullmatch(r"(\d+)(?:-(\d+))?", word)
            if word == "all":
                return []
            if found:
                low, high = int(found.group(1)), int(found.group(2) or found.group(1))
                out.update(range(low, high + 1))
            elif word in self.vlans or word == "default":
                out.add(self.vlans.get(word, 1))
            else:
                self.fail(f"interfaces {base} unit 0 family ethernet-switching vlan", f"no such VLAN: {word}")
        return sorted(out)

    def _switching(self, base: str, name: str, port: Tree, family: Tree) -> None:
        where = f"interface {name}"
        members = self._members(base, leaf(family, "vlan", "members") or [])
        if leaf(family, "interface-mode") == "trunk":
            from .terminal.running_config import vlan_ranges
            self.add("switchport mode trunk", where)
            if members:
                self.add(f"switchport trunk allowed vlan {vlan_ranges(members)}", where)
            native = leaf(port, "native-vlan-id")
            if native:
                self.add(f"switchport trunk native vlan {native}", where)
            return
        if len(members) > 1:
            self.fail(f"interfaces {base} unit 0 family ethernet-switching", "Access interface can be part of only one vlan")
        if members and members != [1]:
            if members[0] not in self.vlans.values():
                self.fail(f"interfaces {base} unit 0 family ethernet-switching", f"no VLAN has vlan-id {members[0]}")
            self.add(f"switchport access vlan {members[0]}", where)

    def _spanning_tree(self) -> None:
        protocols = leaf(self.tree, "protocols")
        rstp, vstp = leaf(protocols, "rstp"), leaf(protocols, "vstp")
        numbers = sorted({1, *self.vlans.values()})
        if not has(protocols, "rstp") and not has(protocols, "vstp"):
            for number in numbers:
                self.add(f"no spanning-tree vlan {number}")
            return
        priority = leaf(rstp, "bridge-priority")
        own = {number for number, how in named(vstp, "vlan") if leaf(how, "bridge-priority")}
        for number in numbers:
            if priority and str(number) not in own:
                self.add(f"spanning-tree vlan {number} priority {_kilo(priority)}")
        for number, how in named(vstp, "vlan"):
            if leaf(how, "bridge-priority"):
                self.add(f"spanning-tree vlan {number} priority {_kilo(leaf(how, 'bridge-priority'))}")
        for name, how in named(rstp, "interface"):
            if name == "all":
                continue
            where = f"interface {self._port(name, 'protocols rstp')}"
            if has(how, "edge"):
                self.add("spanning-tree portfast", where)
            if leaf(how, "cost"):
                self.add(f"spanning-tree cost {leaf(how, 'cost')}", where)
            if leaf(how, "priority"):
                self.add(f"spanning-tree port-priority {leaf(how, 'priority')}", where)

    # --- interfaces -----------------------------------------------------------------
    def _port(self, name: str, place: str) -> str:
        """The name inside of an interface that the configuration mentions."""
        inside = engine_name(self.device, name)
        base = name.partition(".")[0]
        known = inside in self.device.interfaces or inside.startswith(("Loopback", "Vlan", "Tunnel", "Port-channel")) \
            or inside.partition(".")[0] in self.device.interfaces
        if not known:
            self.fail(place, f"there is no interface {base} in this device")
        return inside

    def _interfaces(self) -> None:
        bundles = []
        found = leaf(self.tree, "interfaces") or {}
        for (base,), port in sorted(found.items(), key=lambda item: not item[0][0].startswith("ae")):
            place = f"interfaces {base}"
            if base.startswith("ae") and not self.switch:
                self.fail(place, "routers have no aggregated interfaces in this simulation")
            if base.startswith("ae") and int(base[2:]) > 47:
                self.fail(place, "the bundles here are ae0 to ae47")
            physical = base not in ("irb", "lo0", "gr-0/0/0")
            if base == "irb" and not self.switch:
                self.fail(place, "irb is for switches")
            name = self._port(base, place) if physical else ""
            where = f"interface {name}"
            if base.startswith("ae"):
                self.add(where)
            units = dict(named(port, "unit"))
            if physical:
                plain = units.get("0", {})
                switched = ("family", "ethernet-switching") in plain
                if switched and not self.switch:
                    self.fail(f"{place} unit 0", "family ethernet-switching is for switches")
                if switched and ("family", "inet") in plain:
                    self.fail(f"{place} unit 0", "family inet and family ethernet-switching cannot be together")
                bundle = leaf(port, "gigether-options", "802.3ad") or leaf(port, "ether-options", "802.3ad")
                above = dict(named(found.get((bundle,)), "unit")).get("0") if bundle else None
                if self.device.kind == "layer3switch" and not switched and ("family", "ethernet-switching") not in (above or {}):
                    self.add("no switchport", where)
                elif ("family", "inet") in plain and self.device.kind == "switch":
                    self.fail(f"{place} unit 0", "this switch has no routed ports. Put the address on irb")
                shared = (above or {}).get(("family", "ethernet-switching"))
                if ("family", "ethernet-switching") in (above or {}):  # the cables of a bundle have its VLANs
                    self._switching(bundle, name, found[bundle,], shared or {})
                elif switched:
                    self._switching(base, name, port, plain["family", "ethernet-switching"] or {})
                if leaf(port, "description"):
                    self.add(f"description {leaf(port, 'description')}", where)
                if has(port, "disable"):
                    self.add("shutdown", where)
                if leaf(port, "mtu"):
                    self.add(f"ip mtu {min(1500, max(68, int(leaf(port, 'mtu')) - 14))}", where)
                if bundle:
                    if (bundle,) not in found:
                        self.fail(place, f"{bundle} is not configured")
                    lacp = leaf(found[bundle,], "aggregated-ether-options", "lacp")
                    how = "active" if has(lacp, "active") else "passive" if has(lacp, "passive") else "on"
                    bundles.append((where, f"channel-group {int(bundle[2:]) + 1} mode {how}"))
            for number, unit in units.items():
                self._unit(base, port, number, unit or {})
        for where, line in bundles:
            self.add(line, where)

    def _unit(self, base: str, port: Tree, number: str, unit: Tree) -> None:
        place, inside = f"interfaces {base} unit {number}", engine_name(self.device, f"{base}.{number}")
        where = f"interface {inside}"
        if inside.startswith(("Loopback", "Vlan", "Tunnel")):
            if base == "irb" and int(number) not in self.vlans.values():
                return  # it stays down until a VLAN uses it
            if base == "irb" and not any(leaf(v, "l3-interface") == f"irb.{number}"
                                         for v in (leaf(self.tree, "vlans") or {}).values()):
                return
            if base == "irb" and not 1 <= int(number) <= 4094:
                self.fail(place, "irb units go from 1 to 4094 here")
            self.add(where)
        elif number != "0":
            if not has(port, "vlan-tagging") and not has(port, "flexible-vlan-tagging"):
                self.fail(place, f"unit {number} needs vlan-tagging on {base}")
            if self.switch:
                self.fail(place, "ports of a switch have only unit 0 here")
            if not leaf(unit, "vlan-id"):
                self.fail(place, "Logical unit is missing a vlan-id")
            self.add(where)
            self.add(f"encapsulation dot1q {leaf(unit, 'vlan-id')}", where)
        elif leaf(unit, "vlan-id"):
            self.fail(place, "a tagged unit needs another number than 0 here")
        virtual = number != "0" or base in ("lo0", "irb", "gr-0/0/0")
        if virtual and leaf(unit, "description"):
            self.add(f"description {leaf(unit, 'description')}", where)
        if virtual and has(unit, "disable"):
            self.add("shutdown", where)
        if base == "gr-0/0/0":
            for word in ("source", "destination"):
                if leaf(unit, "tunnel", word):
                    self.add(f"tunnel {word} {leaf(unit, 'tunnel', word)}", where)
        inet = unit.get(("family", "inet"))
        if not inet:
            return
        addresses = list(named(inet, "address"))
        if has(inet, "dhcp"):
            self.add("ip address dhcp", where)
        for text, more in addresses:
            address = IPv4Interface(text)
            clash = next((i for a, i in self.addresses.items() if i != inside and a.network.overlaps(address.network)), None)
            if clash:
                self.fail(f"{place} family inet", f"address {text} is in the same network as {self.device.shown_name(clash)}")
            self.addresses[address] = inside
            self.add(f"ip address {address.ip} {address.netmask}" + " secondary" * (text != addresses[0][0]), where)
            for group, how in named(more, "vrrp-group"):
                self._vrrp(f"{place} family inet address {text} vrrp-group {group}", where, group, how or {})

    def _vrrp(self, place: str, where: str, group: str, how: Tree) -> None:
        if not self.router:
            self.fail(place, "this switch does not route")
        address = leaf(how, "virtual-address")
        if not address:
            self.fail(place, "a group needs a virtual-address")
        start = f"vrrp {group}"
        self.add(f"{start} ip {address[0]}", where)
        if leaf(how, "priority"):
            self.add(f"{start} priority {leaf(how, 'priority')}", where)
        if leaf(how, "advertise-interval"):
            self.add(f"{start} timers advertise {leaf(how, 'advertise-interval')}", where)
        if has(how, "no-preempt"):
            self.add(f"no {start} preempt", where)
        for name, cost in named(leaf(how, "track"), "interface"):
            self.add(f"{start} track {self._port(name, place)} {leaf(cost, 'priority-cost') or 10}", where)

    def _by_address(self, address: str, place: str) -> str:
        for known, name in self.addresses.items():
            if str(known.ip) == address:
                return name
        self.fail(place, f"no interface has the address {address}")
        raise AssertionError

    # --- routes ----------------------------------------------------------------------------
    def _routes(self) -> None:
        usual = self.device.style.static
        for text, how in named(leaf(self.tree, "routing-options", "static"), "route"):
            network, place = IPv4Network(text), f"routing-options static route {text}"
            start = f"ip route {network.network_address} {network.netmask}"
            distance = leaf(how, "preference") or usual
            ways = [(hop, distance) for hop in leaf(how, "next-hop") or []]
            ways += [(hop, leaf(more, "preference") or distance) for hop, more in named(how, "qualified-next-hop")]
            if has(how, "discard") or has(how, "reject"):
                if ways:
                    self.fail(place, "a route cannot have a next-hop and throw packets away as well")
                self.add(f"{start} Null0 {distance}")
            elif not ways:
                self.fail(place, "a route needs a next-hop, discard or reject")
            for hop, far in ways:
                if not re.fullmatch(r"[\d.]+", hop):
                    self.add(f"{start} {self._port(hop, place)} {far}")
                elif self.device.kind == "switch":
                    if network.prefixlen:
                        self.fail(place, "this switch does not route. It can only have a default route")
                    self.add(f"ip default-gateway {hop}")
                else:
                    if any(str(a.ip) == hop for a in self.addresses):
                        self.fail(place, f"next-hop {hop} is an address of this device")
                    self.add(f"{start} {hop} {far}")

    # --- DHCP ---------------------------------------------------------------------------------
    def _dhcp(self) -> None:
        served = [IPv4Network(a.network) for a, name in self.addresses.items() for _, group in named(
            leaf(self.tree, "system", "services", "dhcp-local-server"), "group") for i, _ in named(group, "interface")
            if engine_name(self.device, i) == name]
        pools = list(named(leaf(self.tree, "access", "address-assignment"), "pool"))
        if pools and not self.router:
            self.fail("access address-assignment", "this switch does not hand out addresses")
        for name, pool in pools:
            inet = (pool or {}).get(("family", "inet"))
            text = leaf(inet, "network")
            if not text:
                self.fail(f"access address-assignment pool {name} family inet", "a pool needs a network")
            network = IPv4Network(text)
            here = [a.network for a in self.addresses if a.network.overlaps(network)]
            if not served or here and not any(n.overlaps(network) for n in served):
                continue
            lines, attributes = [f"network {network.network_address} {network.netmask}"], leaf(inet, "dhcp-attributes")
            if leaf(attributes, "router"):
                lines.append(f"default-router {next(iter(leaf(attributes, 'router')))[0]}")
            servers = [k[0] for k in leaf(attributes, "name-server") or {}]
            lines += [f"dns-server {' '.join(servers)}"] if servers else []
            if leaf(attributes, "domain-name"):
                lines.append(f"domain-name {leaf(attributes, 'domain-name')}")
            if leaf(attributes, "maximum-lease-time"):
                days, rest = divmod(max(60, int(leaf(attributes, "maximum-lease-time"))), 86400)
                lines.append(f"lease {days} {rest // 3600} {rest % 3600 // 60}")
            self.add("\n".join([f"ip dhcp pool {name}", *lines]))
            ranges = [(leaf(r, "low"), leaf(r, "high")) for _, r in named(inet, "range")]
            if ranges:
                for low, high in ranges:
                    if not low or not high or IPv4Address(low) not in network or IPv4Address(high) not in network \
                            or IPv4Address(low) > IPv4Address(high):
                        self.fail(f"access address-assignment pool {name} family inet range",
                                  f"a range needs a low and a high address inside {network}")
                self.add(f"@only {network} " + " ".join(f"{low}-{high}" for low, high in ranges))
        relay = leaf(self.tree, "forwarding-options", "dhcp-relay")
        groups = {name: [k[0] for k in servers or {}] for name, servers in named(relay, "server-group")}
        for _, group in named(relay, "group"):
            active = leaf(group, "active-server-group") or leaf(relay, "active-server-group")
            for name, _ in named(group, "interface"):
                for server in groups.get(active or "", []):
                    self.add(f"ip helper-address {server}", f"interface {self._port(name, 'forwarding-options')}")

    # --- rules about routes ---------------------------------------------------------------------
    def chain(self, names: "list[str]", place: str) -> str:
        """A route map for policies that are asked one after the other."""
        known = dict(named(leaf(self.tree, "policy-options"), "policy-statement"))
        for name in names:
            if name not in known:
                self.fail(place, f"Policy error: Policy {name} referenced but not defined")
        if names not in self.chains:
            self.chains.append(names)
        return "+".join(names)

    def _terms(self, name: str) -> "list[tuple[str, Tree]]":
        statement = dict(named(leaf(self.tree, "policy-options"), "policy-statement"))[name] or {}
        terms = [(t, how or {}) for t, how in named(statement, "term")]
        loose = {k: v for k, v in statement.items() if k in (("from",), ("then",))}
        return terms + ([("-", loose)] if loose else [])

    def sources(self, names: "list[str]") -> "list[str]":
        """Which kinds of route the policies could let through."""
        out: list[str] = []
        for name in names:
            for _, how in self._terms(name):
                if has(how, "then", "reject"):
                    continue
                for word in leaf(how, "from", "protocol") or ["direct", "static", "ospf", "bgp", "aggregate"]:
                    out += [SOURCES[word]] if SOURCES.get(word) not in (None, *out) else []
        return out

    def _policies(self) -> None:
        self._place = len(self.items)  # they are written once it is known which are used

    def _write_chains(self) -> None:
        before, self.items = self.items, []
        lists = {name: [k[0] for k in nets or {}] for name, nets in named(leaf(self.tree, "policy-options"), "prefix-list")}
        for names in self.chains:
            title, step = "+".join(names), 10
            for name in names:
                for term, how in self._terms(name):
                    self._term(f"{title}", name, term, how, step, lists)
                    step += 10
            self._only_bgp(title)
        self.items = before[:self._place] + self.items + before[self._place:]

    def _only_bgp(self, title: str) -> None:
        """How every policy ends: routes from BGP go on, others do not."""
        self.add(f"route-map {title} permit 65000")
        self.add("match source-protocol bgp", f"route-map {title} permit 65000")

    def _term(self, title: str, name: str, term: str, how: Tree, step: int, lists: "dict[str, list[str]]") -> None:
        source, then, place = leaf(how, "from"), leaf(how, "then"), f"policy-options policy-statement {name} term {term}"
        rules = []
        for key in source or {}:
            if key[0] == "route-filter":
                network, kind = IPv4Network(key[1]), key[2].split()
                size = network.prefixlen
                rules.append(f"{network}" + {
                    "exact": "", "orlonger": " le 32" * (size < 32), "longer": f" ge {size + 1}" * (size < 32),
                    "upto": f" le {kind[-1].strip('/')}" * (kind[-1].strip("/") != str(size)),
                    "prefix-length-range": " ge {} le {}".format(*re.findall(r"\d+", kind[-1])[:2])
                    if kind[0] == "prefix-length-range" else ""}[kind[0]])
            elif key[0] in ("prefix-list", "prefix-list-filter"):
                if key[1] not in lists:
                    self.fail(place, f"prefix-list {key[1]} is not defined")
                longer = len(key) > 2 and key[2] == "orlonger"
                rules += [f"{n}{' le 32' if longer and not n.endswith('/32') else ''}" for n in lists[key[1]]]
        filtered = any(key[0] in ("route-filter", "prefix-list", "prefix-list-filter") for key in source or {})
        verdict = "deny" if has(then, "reject") else "permit"
        for offset, word in enumerate(leaf(source, "protocol") or [""]):
            where = f"route-map {title} {verdict} {step + offset}"
            self.add(where)
            if filtered:
                listed = f"{name}:{term}"
                for n, rule in enumerate(rules):
                    self.add(f"ip prefix-list {listed} seq {5 * n + 5} permit {rule}")
                self.add(f"match ip address prefix-list {listed}", where)
            if word in SOURCES:
                self.add(f"match source-protocol {SOURCES[word]}", where)
            for words, line in (("local-preference", "local-preference"), ("metric", "metric")):
                if leaf(then, words):
                    self.add(f"set {line} {leaf(then, words)}", where)
            if leaf(then, "as-path-prepend"):
                self.add(f"set as-path prepend {leaf(then, 'as-path-prepend')}", where)

    # --- routing protocols ----------------------------------------------------------------------
    def _ospf(self) -> None:
        ospf = leaf(self.tree, "protocols", "ospf")
        areas = [(a, how or {}) for a, how in named(ospf, "area")]
        if not areas or has(ospf, "disable"):
            return
        if not self.router:
            self.fail("protocols ospf", "this switch does not route")
        where = "router ospf 1"
        self.add(where)
        if leaf(self.tree, "routing-options", "router-id"):
            self.add(f"router-id {leaf(self.tree, 'routing-options', 'router-id')}", where)
        if leaf(ospf, "reference-bandwidth"):
            self.add(f"auto-cost reference-bandwidth {_mega(leaf(ospf, 'reference-bandwidth'))}", where)
        if leaf(ospf, "preference"):
            self.add(f"distance {leaf(ospf, 'preference')}", where)
        if leaf(ospf, "external-preference") or leaf(ospf, "preference"):
            self.add(f"distance ospf external {leaf(ospf, 'external-preference') or 150}", where)
        exported = leaf(ospf, "export") or []
        if exported:
            title = self.chain(exported, "protocols ospf export")
            asn = leaf(self.tree, "routing-options", "autonomous-system")
            for source in self.sources(exported):
                words = {"connected": source, "static": source, "bgp": f"bgp {asn}" if asn else ""}.get(source)
                if words:
                    self.add(f"redistribute {words} metric 0 subnets route-map {title}", where)
        placed: dict[str, str] = {}
        for area, how in areas:
            stub = has(how, "stub")
            if stub:
                self.add(f"area {area} stub{' no-summary' * has(how, 'stub', 'no-summaries')}", where)
            for name, settings in named(how, "interface"):
                names = [i for i in self.addresses.values()] if name == "all" else [
                    self._port(name, f"protocols ospf area {area}")]
                for inside in names:
                    if name == "all" and inside in placed:
                        continue
                    if placed.setdefault(inside, area) != area:
                        self.fail(f"protocols ospf area {area}", f"interface {name} is already in area {placed[inside]}")
                    self._ospf_interface(area, inside, settings or {}, where)

    def _ospf_interface(self, area: str, name: str, how: Tree, process: str) -> None:
        if name not in self.addresses.values() and name not in self.device.dhcp_clients:
            return  # OSPF waits until there is an address
        if has(how, "disable"):
            return
        where = f"interface {name}"
        self.add(f"ip ospf 1 area {area}", where)
        if has(how, "passive"):
            self.add(f"passive-interface {name}", process)
        if leaf(how, "interface-type") == "p2p":
            self.add("ip ospf network point-to-point", where)
        for word, line in (("metric", "cost"), ("priority", "priority"), ("hello-interval", "hello-interval"),
                           ("dead-interval", "dead-interval")):
            if leaf(how, word) is not None:
                self.add(f"ip ospf {line} {leaf(how, word)}", where)

    def _bgp(self) -> None:
        bgp, options = leaf(self.tree, "protocols", "bgp"), leaf(self.tree, "routing-options")
        groups = [(g, how or {}) for g, how in named(bgp, "group")]
        asn = leaf(options, "autonomous-system")
        if groups and not has(bgp, "disable"):
            if not self.router:
                self.fail("protocols bgp", "this switch does not route")
            if not asn:
                self.fail("protocols bgp", "Error in neighbor: Local AS must be configured "
                                           "(routing-options autonomous-system)")
            where = f"router bgp {asn}"
            self.add(where)
            if leaf(options, "router-id"):
                self.add(f"bgp router-id {leaf(options, 'router-id')}", where)
            sources: list[str] = []
            for group, how in groups:
                for ip, own in named(how, "neighbor"):
                    self._neighbor(group, ip, {**(bgp or {}), **how, **(own or {})}, where, asn, sources)
            for source in sources:
                if source in ("connected", "static"):
                    self.add(f"redistribute {source}", where)
                elif source == "ospf" and has(self.tree, "protocols", "ospf"):
                    self.add("redistribute ospf 1", where)
            for text, _ in named(leaf(options, "aggregate"), "route"):
                network = IPv4Network(text)
                self.add(f"aggregate-address {network.network_address} {network.netmask}", where)
        self._write_chains()

    def _neighbor(self, group: str, ip: str, how: Tree, where: str, asn: str, sources: "list[str]") -> None:
        place = f"protocols bgp group {group} neighbor {ip}"
        inside = leaf(how, "type") == "internal"
        peer = asn if inside else leaf(how, "peer-as")
        if not peer:
            self.fail(place, "Error in neighbor: peer AS number must be configured for an external peer")
        if not inside and leaf(how, "type") == "external" and peer == asn:
            self.fail(place, "Error in neighbor: peer AS number must not be the local AS for an external peer")
        start = f"neighbor {ip}"
        self.add(f"{start} remote-as {peer}", where)
        if leaf(how, "description"):
            self.add(f"{start} description {leaf(how, 'description')}", where)
        if leaf(how, "local-address"):
            self.add(f"{start} update-source {self._by_address(leaf(how, 'local-address'), place)}", where)
        if has(how, "multihop") and peer != asn:
            self.add(f"{start} ebgp-multihop {leaf(how, 'multihop', 'ttl') or 64}", where)
        hold = int(leaf(how, "hold-time") or 90)
        self.add(f"{start} timers {hold // 3} {hold}", where)
        if leaf(how, "cluster"):
            self.add(f"{start} route-reflector-client", where)
        for way, line in (("import", "in"), ("export", "out")):
            names = leaf(how, way)
            if not names:
                if way == "export":
                    self.add(f"{start} route-map bgp-only out", where)
                    self._only_bgp("bgp-only")
                continue
            title = self.chain(names, f"{place} {way}")
            self.add(f"{start} route-map {title} {line}", where)
            if way == "export":
                sources += [s for s in self.sources(names) if s not in sources]
                if any(leaf(t, "then", "next-hop") == "self" for n in names for _, t in self._terms(n)):
                    self.add(f"{start} next-hop-self", where)


def _kilo(text: str) -> int:
    return int(text[:-1]) * 1024 if text.endswith("k") else int(text)


def _mega(text: str) -> int:
    number, unit = re.fullmatch(r"(\d+)([kmg]?)", text).groups()  # type: ignore[union-attr]
    return max(1, int(number) * {"k": 1_000, "m": 1_000_000, "g": 1_000_000_000, "": 1}[unit] // 1_000_000)


# --- the device's side ---------------------------------------------------------------
from .junos_rules import Rules  # noqa: E402 - it builds on the trees above


class JunosFront(Front):
    """The committed configuration, the ones before it, and the rules that the machine underneath has no words for."""

    def __init__(self, device: "CiscoDevice") -> None:
        super().__init__(device)
        self.tree: Tree = {}
        self.history: list[tuple[float, Tree]] = []  # the newest first, for "rollback"
        self.candidate: Tree | None = None  # what somebody is working on, shared by all who configure
        self.rules = Rules(device, {})
        self.deadline: Any = None  # of a "commit confirmed"
        self.tree_since = 0.0  # when it was committed
        self.rescue: "tuple[float, Tree] | None" = None
        self.fresh = True

    # --- what is configured ------------------------------------------------------
    def current(self) -> Tree:
        """The committed tree, with whatever was changed on the device by other means since."""
        tree, d = self.tree, self.device
        if self.fresh:  # what a new device comes with
            self.fresh = False
            put(tree, ["system", "host-name", d.hostname])
            put(tree, "protocols lldp interface all".split())
            if d.kind != "router":
                put(tree, "vlans default vlan-id 1".split())
                put(tree, "protocols rstp interface all".split())
        self._one(tree, "system host-name", d.hostname if d.hostname != d.name or has(tree, "system", "host-name") else None)
        self._one(tree, "system domain-name", d.resolver.domain or None)
        servers = [] if d.resolver.from_dhcp else [str(s) for s in d.resolver.servers if s.version == 4]
        if servers != [k[0] for k in leaf(tree, "system", "name-server") or {}]:
            _discard(tree, "system name-server")
            for server in servers:
                put(tree, ["system", "name-server", server])
        self._read_people(tree)
        if d.kind != "router":
            self._read_vlans(tree)
        for iface in list(d.interfaces.values()):
            self._read_interface(tree, iface)
        self._read_routes(tree)
        order = {key: n for n, key in enumerate(SCHEMA)}
        for key in sorted(tree, key=lambda k: order.get(k[0], 99)):
            tree[key] = tree.pop(key)
        return tree

    @staticmethod
    def _one(tree: Tree, path: str, value: "str | None") -> None:
        words = path.split()
        if leaf(tree, *words) == value:
            return
        _discard(tree, path)
        if value is not None:
            put(tree, [*words, value])

    def _read_people(self, tree: Tree) -> None:
        logins = self.device.logins
        ways = logins.lines["vty0"].transport
        for way in ("ssh", "telnet"):
            if (way in ways) != has(tree, "system", "services", way):
                put(tree, ["system", "services", way]) if way in ways else _discard(tree, f"system services {way}")
        for name in logins.names:
            secret = logins.secrets.get(name) or (logins.salted(self.device.users[name]) if name in self.device.users else "")
            start = ["system", "root-authentication"] if name == "root" else ["system", "login", "user", name]
            if secret and leaf(tree, *(start if name == "root" else [*start, "authentication"]), "encrypted-password") != secret:
                put(tree, [*start, *([] if name == "root" else ["authentication"]), "encrypted-password", secret])
            if name != "root" and not leaf(tree, *start, "class"):
                put(tree, [*start, "class", "super-user" if logins.privileges.get(name) == 15 else "read-only"])

    def _read_vlans(self, tree: Tree) -> None:
        known = {leaf(v, "vlan-id"): name for (name,), v in (leaf(tree, "vlans") or {}).items()}
        for number, vlan in sorted(self.device.bridge.vlans.items()):
            if str(number) not in known:
                name = "default" if number == 1 else vlan.name
                put(tree, ["vlans", name, "vlan-id", str(number)])
                if f"Vlan{number}" in self.device.interfaces and number != 1:
                    put(tree, ["vlans", name, "l3-interface", f"irb.{number}"])
        for number, name in known.items():
            if number and int(number) not in self.device.bridge.vlans:
                _discard(tree, f"vlans {name}")

    def _read_interface(self, tree: Tree, iface: Any) -> None:
        d = self.device
        base, _, unit = d.shown_name(iface.name).partition(".")
        if isinstance(iface, Null) or iface.name == "Vlan1" and not iface.address and not has(tree, "interfaces", "irb"):
            return
        port = isinstance(iface, Port) and not isinstance(iface, SubInterface)
        node: Tree = tree.setdefault(("interfaces",), {}).get((base,)) or {}
        inner: Tree = node.get(("unit", unit)) or {}
        inet = inner.get(("family", "inet"))
        start, at = ["interfaces", base], ["interfaces", base, "unit", unit]
        top = start if port else at
        if (leaf(node if port else inner, "description") or "") != iface.description:
            _discard(tree, " ".join([*top, "description"]))
            put(tree, [*top, "description", iface.description]) if iface.description else None
        if has(node if port else inner, "disable") == iface.admin_up:
            put(tree, [*top, "disable"]) if not iface.admin_up else _discard(tree, " ".join([*top, "disable"]))
        if isinstance(iface, SubInterface) and iface.vlan and leaf(inner, "vlan-id") != str(iface.vlan):
            put(tree, [*start, "vlan-tagging"])
            put(tree, [*at, "vlan-id", str(iface.vlan)])
        if isinstance(iface, Port) and iface.switched and not iface.member:
            self._read_switching(tree, iface, start, at, inner)
            return
        if ("family", "ethernet-switching") in inner:
            _discard(tree, " ".join([*at, "family ethernet-switching"]))
        held = [key[1] for key in inet or {} if key[0] == "address"]
        now = [str(a) for a in iface.addresses] if iface.name not in d.dhcp_clients else []
        if sorted(held) != sorted(now):
            for text in held:
                _discard(tree, " ".join([*at, "family inet address", text]))
            for text in now:
                put(tree, [*at, "family", "inet", "address", text])
        if (iface.name in d.dhcp_clients) != has(inet, "dhcp"):
            if iface.name in d.dhcp_clients:
                put(tree, [*at, "family", "inet", "dhcp"])
            else:
                _discard(tree, " ".join([*at, "family inet dhcp"]))
        if (base,) not in tree["interfaces",] and isinstance(iface, (PortChannel, Svi)):
            put(tree, at)
        if not tree["interfaces",]:
            del tree["interfaces",]

    def _read_switching(self, tree: Tree, port: Any, start: "list[str]", at: "list[str]", inner: Tree) -> None:
        family = [*at, "family", "ethernet-switching"]
        held = inner.get(("family", "ethernet-switching"))
        names = {leaf(v, "vlan-id"): name for (name,), v in (leaf(tree, "vlans") or {}).items()}
        numbers = {name: int(n) for n, name in names.items() if n}
        listed: set[int] = set()
        for word in leaf(held, "vlan", "members") or []:
            low, _, high = word.partition("-")
            listed.update([numbers[word]] if word in numbers else range(1, 4095) if word == "all" else
                          range(int(low), int(high or low) + 1) if low.isdigit() else [])
        trunk = leaf(held, "interface-mode") == "trunk"
        if port.mode == "access":
            same = held is not None and not trunk and (listed or {1}) == {port.access_vlan}
        else:
            wanted = set(range(1, 4095)) if port.allowed_vlans is None else set(port.allowed_vlans)
            same = trunk and (listed or set(range(1, 4095))) == wanted \
                and (leaf(tree, *start, "native-vlan-id") or "1") == str(port.native_vlan)
        if same:
            return
        _discard(tree, " ".join(family))
        put(tree, family)
        if port.mode == "access":
            if port.access_vlan != 1:
                put(tree, [*family, "vlan", "members", names.get(str(port.access_vlan), str(port.access_vlan))])
            return
        from .terminal.running_config import vlan_ranges
        put(tree, [*family, "interface-mode", "trunk"])
        for word in ["all"] if port.allowed_vlans is None else vlan_ranges(port.allowed_vlans).split(","):
            put(tree, [*family, "vlan", "members", names.get(word, word)])
        _discard(tree, " ".join([*start, "native-vlan-id"]))
        if port.native_vlan != 1:
            put(tree, [*start, "native-vlan-id", str(port.native_vlan)])

    def _read_routes(self, tree: Tree) -> None:
        d, usual = self.device, str(self.device.style.static)
        now = {(str(r.network), str(r.next_hop) if r.next_hop else "discard" if isinstance(r.interface, Null) else
                d.shown_name(r.interface.name), str(r.distance)) for r in d.stack.static_routes if r.source == "S"}
        held = set()
        for text, how in named(leaf(tree, "routing-options", "static"), "route"):
            distance = leaf(how, "preference") or usual
            held |= {(text, hop, distance) for hop in leaf(how, "next-hop") or []}
            held |= {(text, hop, leaf(m, "preference") or distance) for hop, m in named(how, "qualified-next-hop")}
            held |= {(text, "discard", distance)} if has(how, "discard") or has(how, "reject") else set()
        if d.kind == "switch":  # there, the distance does not matter
            now, held = {(n, h, usual) for n, h, _ in now}, {(n, h, usual) for n, h, _ in held}
        for text in {n for n, _, _ in now ^ held}:
            _discard(tree, f"routing-options static route {text}")
            for network, hop, distance in sorted(now):
                if network != text:
                    continue
                start = ["routing-options", "static", "route", network]
                if hop == "discard":
                    put(tree, [*start, "discard"])
                elif distance == usual:
                    put(tree, [*start, "next-hop", hop])
                else:
                    put(tree, [*start, "qualified-next-hop", hop, "preference", distance])

    # --- changing it -----------------------------------------------------------------
    def check(self, tree: Tree) -> "Translation":
        found = Translation(self.device, tree)
        Rules(self.device, tree).check()
        return found

    def commit(self, tree: Tree) -> None:
        """Make a tree the configuration of the device. Nothing changes when something is wrong with it."""
        new, old = self.check(tree), Translation(self.device, self.current())
        try:
            apply(self.device, old.items, new.items)
        except SpectreError:
            try:
                apply(self.device, new.items, old.items, careful=False)
            except SpectreError:
                pass
            raise
        now = self.device.clock.now if self.device.network else 0.0
        self.history.insert(0, (self.tree_since, copy(self.tree)))
        self.tree_since = now
        del self.history[49:]
        self.tree = copy(tree)
        self.fresh = False
        self.set_rules()
        d = self.device
        if d.bgp and [i for i in old.items if "-map" in i[0] or "prefix-list" in i[1]] != [
                i for i in new.items if "-map" in i[0] or "prefix-list" in i[1]]:
            d.bgp.clear([p for p in d.bgp.peers.values() if p.session], soft=True)
        if d.ospf:
            d.ospf.sync()
            d.ospf.routes_changed()

    def set_rules(self) -> None:
        kept = self.rules.sessions_matter
        self.rules = Rules(self.device, self.tree)
        gate = self.device.stack.gate
        if gate and kept and not self.rules.tracking:
            gate.connections.clear("configuration changed")

    # --- for the rest of the program ----------------------------------------------------
    def text(self) -> str:
        return "\n".join(as_text(self.current()))

    def saved(self) -> "dict[str, Any]":
        now = self.device.clock.now if self.device.network else 0.0
        return {"config": as_sets(self.current()), "since": self.tree_since - now, "older": [[when - now, as_sets(tree)] for when, tree in self.history[:KEPT]],
                **({"rescue": [self.rescue[0] - now, as_sets(self.rescue[1])]} if self.rescue else {})}

    def load(self, data: "dict[str, Any]") -> None:
        def read(lines: "list[str]") -> Tree:
            tree: Tree = {}
            for line in lines:
                put(tree, split(line)[1:])
            return tree
        self.tree, self.fresh, self.tree_since = read(data["config"]), False, data.get("since", 0.0)
        self.history = [(when, read(lines)) for when, lines in data.get("older", [])]
        self.rescue = (data["rescue"][0], read(data["rescue"][1])) if "rescue" in data else None
        self.set_rules()

    # --- the gate asks --------------------------------------------------------------------
    @property
    def tracking(self) -> bool:
        return self.rules.tracking

    def filter(self, packet: Any, iface: Any, way: str) -> str:
        return self.rules.filter(packet, iface, way)

    def redirected(self, flow: Any, packet: Any, iface: Any) -> Any:
        return self.rules.redirected(flow, packet, iface)

    def input(self, packet: Any, iface: Any, state: str) -> str:
        return self.rules.input(packet, iface, state)

    def forward(self, packet: Any, came_in: Any, out: Any, state: str, redirected: bool) -> str:
        return self.rules.forward(packet, came_in, out, state)

    def disguised(self, flow: Any, packet: Any, came_in: Any, out: Any) -> Any:
        return self.rules.disguised(flow, packet, came_in, out)

    def claims(self, ip: Any, iface: Any) -> bool:
        return self.rules.claims(ip, iface)


def split(line: str) -> "list[str]":
    """Words, with "quoted text" as one of them."""
    return [w[1:-1] if len(w) > 1 and w[0] == w[-1] == '"' else w
            for w in re.findall(r'"[^"]*"|[\[\]]|[^\s\[\]]+', line)]


def _discard(tree: Tree, path: str) -> None:
    try:
        drop(tree, path.split())
    except StatementError:
        pass
