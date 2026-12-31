"""What a Junos configuration says about packets: firewall filters, security zones, policies and NAT."""
from __future__ import annotations

from collections import Counter
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from typing import TYPE_CHECKING, Any

from .access_lists import ICMP_TYPES
from .errors import ConfigurationError
from .flows import Endpoint, Flow, flow_of, is_request
from .junos_schema import PORTS
from .packets import ICMP, TCP, UDP, IPv4
from .stateful import NUMBERS, Match
from .styles import engine_name

if TYPE_CHECKING:
    from .devices import CiscoDevice
    from .interfaces import Interface

APPLICATIONS = {  # what Junos knows without being told
    "junos-http": (TCP, 80), "junos-https": (TCP, 443), "junos-ssh": (TCP, 22), "junos-telnet": (TCP, 23),
    "junos-dns-udp": (UDP, 53), "junos-dns-tcp": (TCP, 53), "junos-ntp": (UDP, 123), "junos-ftp": (TCP, 21),
    "junos-smtp": (TCP, 25), "junos-bgp": (TCP, 179), "junos-dhcp-server": (UDP, 67), "junos-snmp-agentx": (TCP, 705),
    "junos-icmp-all": (ICMP, 0), "junos-ping": (ICMP, 0), "junos-gre": (47, 0), "junos-ospf": (89, 0)}
SERVICES = {"ssh": (TCP, 22), "telnet": (TCP, 23), "http": (TCP, 80), "https": (TCP, 443), "dhcp": (UDP, 67),
            "dns": (UDP, 53), "ntp": (UDP, 123), "snmp": (UDP, 161), "ike": (UDP, 500)}
SYSTEM = {"ospf": (89, 0), "bgp": (TCP, 179), "vrrp": (112, 0)}


def _range(text: str) -> tuple[int, int]:
    if text in PORTS:
        return PORTS[text], PORTS[text]
    low, _, high = text.partition("-")
    return int(low), int(high or low)


def _proto(text: str) -> int:
    return NUMBERS[text] if text in NUMBERS else int(text)


def _nets(texts: "list[str]") -> "list[IPv4Network]":
    return [IPv4Interface(t).network for t in texts]


class Rules:
    """Made afresh from the tree at every commit."""

    def __init__(self, device: "CiscoDevice", tree: "dict[Any, Any]") -> None:
        from .junos import leaf, named
        self.device, self.tree = device, tree
        self.counters: Counter[str] = Counter()  # packets, by "filter/counter"
        self.security = leaf(tree, "security") or {}
        self.filters = {name: [(term, self._match(leaf(how, "from") or {}), list(leaf(how, "then") or {}), leaf(how, "then", "count"))
                               for term, how in named(f, "term")]
                        for name, f in named((leaf(tree, "firewall") or {}).get(("family", "inet")), "filter")}
        self.applied: dict[tuple[str, str], str] = {}
        for (base,), port in (leaf(tree, "interfaces") or {}).items():
            for number, unit in named(port, "unit"):
                for way in ("input", "output"):
                    name = leaf((unit or {}).get(("family", "inet")), "filter", way)
                    if name:
                        self.applied[engine_name(device, f"{base}.{number}"), way] = name
        self.zones: dict[str, str] = {}  # which zone each interface is in
        self.inbound: dict[str, tuple[list[str], list[str]]] = {}
        for zone, how in named(leaf(self.security, "zones"), "security-zone"):
            for (name,), own in (leaf(how, "interfaces") or {}).items():
                inside = engine_name(device, name)
                self.zones[inside] = zone
                chosen = leaf(own, "host-inbound-traffic") or leaf(how, "host-inbound-traffic") or {}
                self.inbound[inside] = leaf(chosen, "system-services") or [], leaf(chosen, "protocols") or []
        book = self.security.get(("address-book", "global"))
        self.book = {name: _nets([k[0] for k in nets or {}]) for name, nets in named(book, "address")}
        for name, members in named(book, "address-set"):
            self.book[name] = [n for word, _ in named(members, "address") for n in self.book.get(word, [])]
        self.policies: dict[tuple[str, str], list[tuple[str, Match, list[Match], str]]] = {}
        for key, group in (leaf(self.security, "policies") or {}).items():
            if key[0] == "from-zone":
                self.policies[key[1], key[3]] = [(name, *self._policy(name, how or {})) for name, how in named(group, "policy")]
        self.nat = self._nat()

    @property
    def tracking(self) -> bool:
        return bool(self.zones or any(self.nat.values()))

    @property
    def sessions_matter(self) -> bool:
        return self.tracking

    def check(self) -> None:
        """Complain about names that lead nowhere, as a commit does."""
        from .junos import leaf, named

        def fail(path: str, text: str) -> None:
            raise ConfigurationError(f"[edit {path}]\n  {text}")
        for (name, way), wanted in self.applied.items():
            if wanted not in self.filters:
                fail(f"interfaces {self.device.shown_name(name, False)}", f"Referenced filter '{wanted}' is not defined")
        known = {z for z, _ in named(leaf(self.security, "zones"), "security-zone")}
        for source, target in self.policies:
            for zone in (source, target):
                if zone not in known | {"junos-host"}:
                    fail(f"security policies from-zone {source} to-zone {target}", f"Zone {zone} is not defined")
        seen: dict[str, str] = {}
        for zone, how in named(leaf(self.security, "zones"), "security-zone"):
            for (name,) in leaf(how, "interfaces") or {}:
                if seen.setdefault(name, zone) != zone:
                    fail(f"security zones security-zone {zone}", f"Interface {name} already assigned to zone {seen[name]}")
        for kind in ("source", "destination"):
            pools = {p for p, _ in named(leaf(self.security, "nat", kind), "pool")}
            for title, how in named(leaf(self.security, "nat", kind), "rule-set"):
                for rule, r in named(how, "rule"):
                    wanted = leaf(r, "then", f"{kind}-nat", "pool")
                    if wanted and wanted not in pools:
                        fail(f"security nat {kind} rule-set {title} rule {rule}", f"pool {wanted} is not defined")

    # --- reading -----------------------------------------------------------------------
    @staticmethod
    def _match(source: "dict[Any, Any]") -> Match:
        from .junos import leaf
        nets: dict[str, list[IPv4Network]] = {"source-address": [], "destination-address": [], "address": []}
        for key in source:
            if key[0] in nets:
                nets[key[0]].append(IPv4Interface(key[1]).network)
        icmp = [ICMP_TYPES.get({"echo-request": "echo"}.get(t, t), (int(t) if t.isdigit() else 255, None))
                for t in leaf(source, "icmp-type") or []]
        return Match(nets["source-address"], nets["destination-address"],
                     [_proto(p) for p in leaf(source, "protocol") or []],
                     [_range(p) for p in leaf(source, "source-port") or []],
                     [_range(p) for p in leaf(source, "destination-port") or []],
                     [_range(p) for p in leaf(source, "port") or []], icmp,
                     "established" if ("tcp-established",) in source else "initial" if ("tcp-initial",) in source else "")

    def _application(self, name: str, place: str) -> "list[Match]":
        from .junos import leaf, named
        if name == "any":
            return []
        proto, port = APPLICATIONS.get(name, (0, 0))
        own = dict(named(leaf(self.tree, "applications"), "application")).get(name)
        if own is not None:
            return [Match(protocols=[_proto(leaf(own, "protocol"))] if leaf(own, "protocol") else [],
                          dports=[_range(leaf(own, "destination-port"))] if leaf(own, "destination-port") else [],
                          sports=[_range(leaf(own, "source-port"))] if leaf(own, "source-port") else [])]
        if name not in APPLICATIONS:
            raise ConfigurationError(f"[edit security policies]\n  policy {place}: application {name} is not defined")
        return [Match(protocols=[proto], dports=[(port, port)] if port else [])]

    def _policy(self, name: str, how: "dict[Any, Any]") -> "tuple[Match, list[Match], str]":
        from .junos import has, leaf
        match, sides = leaf(how, "match") or {}, []
        for word in ("source-address", "destination-address", "application"):
            if not leaf(match, word):
                raise ConfigurationError(f"[edit security policies]\n  policy {name}: Missing mandatory statement: '{word}'")
        for word in ("source-address", "destination-address"):
            nets: list[IPv4Network] = []
            for wanted in leaf(match, word):
                if wanted == "any":
                    nets = [IPv4Network("0.0.0.0/0")]
                    break
                if wanted not in self.book:
                    raise ConfigurationError(f"[edit security policies]\n  policy {name}: address {wanted} is not in the "
                                             "address book")
                nets += self.book[wanted]
            sides.append(nets)
        action = next((w for w in ("permit", "deny", "reject") if has(how, "then", w)), "")
        if not action:
            raise ConfigurationError(f"[edit security policies]\n  policy {name}: Missing mandatory statement: 'then'")
        applications = [m for word in leaf(match, "application") for m in self._application(word, name)]
        if "any" in leaf(match, "application"):
            applications = []
        return Match(*sides), applications, action

    def _nat(self) -> "dict[str, list[Any]]":
        from .junos import leaf, named
        nat, out = leaf(self.security, "nat"), {"source": [], "destination": [], "static": []}
        for kind in ("source", "destination"):
            pools = {name: (_nets([k[1] for k in p or {} if k[0] == "address"]),
                            next((leaf(v, "port") for k, v in (p or {}).items() if k[0] == "address"), None))
                     for name, p in named(leaf(nat, kind), "pool")}
            for title, group in named(leaf(nat, kind), "rule-set"):
                ends = [[leaf(group, side, "zone") or [], [engine_name(self.device, i) for i in leaf(group, side, "interface") or []]]
                        for side in ("from", "to")]
                for name, rule in named(group, "rule"):
                    match, then = leaf(rule, "match") or {}, leaf(rule, "then", f"{kind}-nat") or {}
                    what = Match(_nets(leaf(match, "source-address") or []), _nets(leaf(match, "destination-address") or []),
                                 [_proto(p) for p in leaf(match, "protocol") or []],
                                 dports=[_range(p) for p in leaf(match, "destination-port") or []])
                    out[kind].append((f"{title}/{name}", ends, what, "interface" if ("interface",) in then else "off"
                                      if ("off",) in then else pools.get(leaf(then, "pool"))))
        for title, group in named(leaf(nat, "static"), "rule-set"):
            ends = [[leaf(group, "from", "zone") or [],
                     [engine_name(self.device, i) for i in leaf(group, "from", "interface") or []]], [[], []]]
            for name, rule in named(group, "rule"):
                shown, real = leaf(rule, "match", "destination-address"), leaf(rule, "then", "static-nat", "prefix")
                if shown and real:
                    out["static"].append((f"{title}/{name}", ends, IPv4Interface(shown).network, IPv4Interface(real).network))
        self.proxies = {engine_name(self.device, name): _nets([k[1] for k in how or {}])
                        for name, how in named(leaf(nat, "proxy-arp"), "interface")}
        return out

    # --- judging ---------------------------------------------------------------------------
    def filter(self, packet: IPv4, iface: "Interface", way: str) -> str:
        name = self.applied.get((iface.name, way))
        if name is None:
            return "accept"
        for term, match, then, counter in self.filters.get(name, []):
            if not match.covers(packet):
                continue
            match.count(packet)
            if counter:
                self.counters[f"{name}/{counter}"] += 1
                self.counters[f"{name}/{counter}/bytes"] += packet.size
            action = next((k[0] for k in then if k[0] in ("accept", "discard", "reject")), "accept")
            if ("log",) in then or ("syslog",) in then:
                flow = flow_of(packet)
                self.device.emit("filter.logged", interface=iface.name, filter=name, term=term, action=action,
                                 proto=packet.proto, src=flow.src, dst=flow.dst)
            return "drop" if action == "discard" else action
        return "drop"  # the hidden discard at the end

    def _side(self, ends: "list[Any]", iface: "Interface") -> bool:
        zones, names = ends
        return not zones and not names or self.zones.get(iface.name) in zones or iface.name in names

    def redirected(self, flow: Flow, packet: IPv4, iface: "Interface") -> Endpoint | None:
        for _, ends, shown, real in self.nat["static"]:
            if packet.dst in shown and self._side(ends[0], iface):
                return real[int(packet.dst) - int(shown[0])], flow.dst[1]
        for _, ends, match, pool in self.nat["destination"]:
            if self._side(ends[0], iface) and match.covers(packet):
                match.count(packet)
                if not isinstance(pool, tuple) or not pool[0]:
                    return None
                return pool[0][0][0], _range(pool[1])[0] if pool[1] else flow.dst[1]
        return None

    def disguised(self, flow: Flow, packet: IPv4, came_in: "Interface", out: "Interface") -> Any:
        for _, ends, shown, real in self.nat["static"]:
            if packet.src in real and self._side(ends[0], out):
                return [shown[int(packet.src) - int(real[0])]], False
        for _, ends, match, how in self.nat["source"]:
            if self._side(ends[0], came_in) and self._side(ends[1], out) and match.covers(packet):
                match.count(packet)
                if how == "interface":
                    return [out.ip], True
                return None if how in ("off", None) else ([ip for net in how[0] for ip in net], True)
        return None

    def claims(self, ip: IPv4Address, iface: "Interface") -> bool:
        return any(ip in net for net in self.proxies.get(iface.name, []))

    def input(self, packet: IPv4, iface: "Interface", state: str) -> str:
        if not self.zones or state in ("established", "related"):
            return "accept"
        if iface.name not in self.zones:
            return "drop"  # an interface without a zone takes nothing
        services, protocols = self.inbound[iface.name]
        if "all" in services and packet.proto in (TCP, UDP, ICMP) and not (packet.proto == TCP and flow_of(packet).dst[1] == 179):
            return "accept"
        if packet.proto == ICMP and is_request(packet):
            return "accept" if "ping" in services else "drop"
        if packet.proto == NUMBERS["gre"]:  # from the other end of one of our tunnels
            return "accept" if any(getattr(i, "destination", None) == packet.src for i in self.device.interfaces.values()) else "drop"
        port = flow_of(packet).dst[1]
        if "traceroute" in services and packet.proto == UDP and 33434 <= port <= 33534:
            return "accept"
        for names, table in ((services, SERVICES), (protocols, SYSTEM)):
            for name in table if "all" in names else names:
                if table.get(name) in ((packet.proto, port), (packet.proto, 0)):
                    return "accept"
        return "drop"

    def policy(self, packet: IPv4, source: str, target: str) -> "tuple[str, str]":
        """The name of the policy that decides, and what it says."""
        from .junos import has
        for name, match, applications, action in self.policies.get((source, target), []):
            if match.covers(packet) and (not applications or any(m.covers(packet) for m in applications)):
                match.count(packet)
                return name, {"permit": "accept", "deny": "drop", "reject": "reset"}[action]
        return "default-policy", "accept" if has(self.security, "policies", "default-policy", "permit-all") else "drop"

    def forward(self, packet: IPv4, came_in: "Interface", out: "Interface", state: str) -> str:
        if not self.zones or state in ("established", "related"):
            return "accept"
        source, target = self.zones.get(came_in.name), self.zones.get(out.name)
        if source is None or target is None or state == "invalid":
            return "drop"
        return self.policy(packet, source, target)[1]
