"""The network settings of a PC: what runs now, what is on disk, and the netplan file that holds them on Linux."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from ipaddress import ip_interface
from typing import TYPE_CHECKING, Any

from .addresses import to_any, to_any_network
from .errors import ConfigurationError, SpectreError

if TYPE_CHECKING:
    from .devices import PC


@dataclass
class Card:
    """One network card. ``addresses`` are IPv4 and IPv6, in order."""

    dhcp: bool = False
    addresses: "list[str]" = field(default_factory=list)
    up: bool = True
    auto6: bool = True
    wireless: bool = False
    ports: "list[str] | None" = None  # the cards in it, when it is a bridge


@dataclass
class NetSettings:
    cards: "dict[str, Card]" = field(default_factory=dict)
    routes: "list[tuple[str, str, int]]" = field(default_factory=list)  # network, next hop, distance
    dns: "list[str]" = field(default_factory=list)
    domain: str = ""


def _cards(d: "PC") -> "list[Any]":
    bridges = d._vms.bridges if d._vms else {}
    return [i for i in d.interfaces.values() if not i.point_to_point and (i.lasting or i.name in bridges)]


def take(d: "PC") -> NetSettings:
    """The settings as they are now, without what was learned from the network."""
    out = NetSettings(dns=[] if d.resolver.from_dhcp else [str(s) for s in d.resolver.servers],
                      domain="" if d.resolver.from_dhcp else d.resolver.domain)
    for i in _cards(d):
        dhcp = i.name in d.dhcp_clients
        four = [] if dhcp else [str(a) for a in i.addresses]
        six = [str(a) for a in i.v6.addresses if a.origin not in ("auto", "dhcp", "prefix")]
        out.cards[i.name] = Card(dhcp, [*four, *six], i.admin_up, i.v6.autoconf, i.wireless)
        if not i.lasting:
            uplink = d.vms.bridges[i.name].uplink
            out.cards[i.name].ports = [uplink.name] if uplink else []
    out.routes = [(str(r.network), str(r.next_hop), r.distance) for r in d.stack.static_routes if r.source == "S" and r.next_hop]
    out.routes += [(str(r.network), str(r.next_hop) + (f"%{r.interface.name}" if r.interface else ""), r.distance)
                   for r in d.stack.v6.static_routes if r.next_hop]
    return out


def give(d: "PC", new: NetSettings) -> None:
    """Make the running settings like these. What is right already is left alone."""
    old = take(d)
    for name in [n for n, c in old.cards.items() if c.ports is not None and n not in new.cards]:
        d.vms.drop_bridge(name)
    for name, card in new.cards.items():
        if card.ports is None or name in old.cards and card.ports == old.cards[name].ports:
            continue
        if name not in old.cards:
            d.vms.add_bridge(name)
        if d.vms.bridges[name].uplink:
            d.vms.enslave("", d.vms.bridges[name].uplink.name)  # type: ignore[union-attr]
        for port in card.ports:
            d.vms.enslave(name, port)
    old = take(d)
    for name, card in new.cards.items():
        if name not in old.cards or card == old.cards[name]:
            continue
        iface, before = d.interface(name), old.cards[name]
        four = [a for a in card.addresses if ":" not in a]
        if card.dhcp != before.dhcp or four != [a for a in before.addresses if ":" not in a]:
            for extra in [a for a in before.addresses if ":" not in a][1:]:
                d.remove_ip(name, extra)
            d.set_ip(name, "dhcp" if card.dhcp else four[0] if four else None)
            for address in four[1:] if not card.dhcp else ():
                d.add_ip(name, address)
        for address in (a for a in before.addresses if ":" in a and a not in card.addresses):
            d.remove_ip6(name, address.partition("/")[0])
        for address in (a for a in card.addresses if ":" in a and a not in before.addresses):
            d.add_ip6(name, address)
        if card.auto6 != before.auto6:
            iface.v6.autoconf = card.auto6
        if card.up != iface.admin_up:
            iface.set_admin(card.up)
    now = take(d).routes
    for network, via, _ in (r for r in now if r not in new.routes):
        try:
            d.remove_route(network, via.partition("%")[0] if "%" not in via else via)
        except SpectreError:
            pass
    for network, via, distance in (r for r in new.routes if r not in now):
        try:
            d.add_route(network, via, distance)
        except SpectreError:
            pass  # the way there is down
    if new.dns or not d.resolver.from_dhcp:
        if [str(s) for s in d.resolver.servers] != new.dns:
            d.set_dns(*new.dns)
        d.resolver.domain = new.domain
    if not new.dns and not d.resolver.servers:
        for client in d.dhcp_clients.values():  # they say which servers to use again
            if client.lease and client.lease.dns:
                d.set_dns(*map(str, client.lease.dns))
                d.resolver.from_dhcp = True


# --- netplan ------------------------------------------------------------------------------------
def write_netplan(s: NetSettings) -> str:
    """The settings as netplan writes them."""
    out = ["network:", "  version: 2"]
    inside = {p for c in s.cards.values() for p in c.ports or ()}
    free = [n for n, c in s.cards.items() if n not in inside]
    first = next((n for n in free if not s.cards[n].wireless), (free or [""])[0])  # gets what belongs to no card
    for kind, wireless in (("ethernets", False), ("wifis", True), ("bridges", False)):
        cards = {n: c for n, c in s.cards.items() if c.wireless == wireless and (c.ports is not None) == (kind == "bridges")}
        if cards:
            out.append(f"  {kind}:")
        for name, card in cards.items():
            out.append(f"    {name}:")
            if card.ports is not None:
                out.append(f"      interfaces: [{', '.join(card.ports)}]")
            out.append(f"      dhcp4: {'true' if card.dhcp else 'false'}")
            if not card.auto6:
                out.append("      accept-ra: false")
            if card.addresses:
                out += ["      addresses:", *(f"        - {_quoted(a)}" for a in card.addresses)]
            mine = [r for r in s.routes if _leads(r[1], card, name == first)]
            if mine:
                out.append("      routes:")
                for network, via, distance in mine:
                    to = "default" if network in ("0.0.0.0/0", "::/0") else _quoted(network)
                    out += [f"        - to: {to}", f"          via: {_quoted(via.partition('%')[0])}"]
                    if distance != 1:
                        out.append(f"          metric: {distance}")
            if (s.dns or s.domain) and name == first:
                out.append("      nameservers:")
                if s.dns:
                    out.append(f"        addresses: [{', '.join(map(_quoted, s.dns))}]")
                if s.domain:
                    out.append(f"        search: [{s.domain}]")
    return "\n".join(out) + "\n"


def _quoted(text: str) -> str:
    return f'"{text}"' if ":" in text else text


def _leads(via: str, card: Card, first: bool) -> bool:
    """Whether a next hop is behind this card. Those that are behind none go with the first."""
    ip = to_any(via.partition("%")[0])
    near = any(ip in ip_interface(a).network for a in card.addresses)
    return near or first and not near


class _Lines:
    """Just enough YAML for settings: maps, lists, [short, lists], quotes and comments."""

    def __init__(self, text: str) -> None:
        self.rows: "list[tuple[int, int, str]]" = []
        for number, line in enumerate(text.splitlines(), 1):
            body = re.sub(r"(^|\s)#.*$", "", line).rstrip()
            if not body.strip() or body.strip() == "---":
                continue
            if "\t" in body[:len(body) - len(body.lstrip())]:
                raise self.wrong(number, "tabs are not allowed for indentation")
            self.rows.append((number, len(body) - len(body.lstrip()), body.strip()))
        self.at = 0

    @staticmethod
    def wrong(number: int, why: str) -> ConfigurationError:
        return ConfigurationError(f"/etc/netplan/50-cloud-init.yaml:{number}:1: Invalid YAML: {why}", line=number)

    def scalar(self, text: str) -> Any:
        text = text.strip()
        if text.startswith("[") and text.endswith("]"):
            return [self.scalar(p) for p in re.findall(r'"[^"]*"|\'[^\']*\'|[^,\s][^,]*', text[1:-1])]
        if text == "{}":
            return {}
        if text[:1] in "\"'" and text[-1:] == text[:1] and len(text) > 1:
            return text[1:-1]
        return {"true": True, "yes": True, "on": True, "false": False, "no": False, "off": False}.get(text.lower(), text)

    def block(self, indent: int) -> Any:
        """Everything from here on that is at least this deep."""
        number, deep, text = self.rows[self.at]
        if text.startswith("- ") or text == "-":
            items = []
            while self.at < len(self.rows) and self.rows[self.at][1] == deep and self.rows[self.at][2].startswith("-"):
                number, _, text = self.rows[self.at]
                rest = text[1:].strip()
                if re.match(r"""[\w-]+:(\s|$)""", rest):  # a map that begins on the same line
                    self.rows[self.at] = (number, deep + len(text) - len(text[1:].lstrip()), rest)
                    items.append(self.block(deep + 1))
                else:
                    self.at += 1
                    items.append(self.scalar(rest))
            return items
        out: "dict[str, Any]" = {}
        while self.at < len(self.rows) and self.rows[self.at][1] >= indent:
            number, here, text = self.rows[self.at]
            if here != deep:
                raise self.wrong(number, "inconsistent indentation")
            found = re.fullmatch(r"""("[^"]*"|'[^']*'|[^\s:"'][^:]*):(?:\s+(.*))?""", text)
            if not found:
                raise self.wrong(number, "expected a name and a colon")
            key = found[1].strip("\"'")
            self.at += 1
            if found[2]:
                out[key] = self.scalar(found[2])
            elif self.at < len(self.rows) and (self.rows[self.at][1] > deep or self.rows[self.at][1] == deep
                                               and self.rows[self.at][2].startswith("-")):
                out[key] = self.block(deep + (self.rows[self.at][1] > deep))
            else:
                out[key] = None
        return out


def read_netplan(text: str, now: NetSettings) -> NetSettings:
    """The settings in a file. Cards that it leaves out get no address. Raises ConfigurationError with the line."""
    lines = _Lines(text)
    found = lines.block(0) if lines.rows else {}
    if lines.at < len(lines.rows):
        raise lines.wrong(lines.rows[lines.at][0], "inconsistent indentation")
    net = found.get("network") if isinstance(found, dict) else None
    if not isinstance(net, dict):
        raise lines.wrong(1, "the file must start with \"network:\"")
    out = NetSettings(cards={name: Card(up=card.up, auto6=card.auto6, wireless=card.wireless) for name, card in now.cards.items() if card.ports is None})
    for name, wanted in (net.get("bridges") or {}).items():
        ports = [str(p) for p in (wanted or {}).get("interfaces") or []]
        out.cards[name] = Card(ports=[p for p in ports if p in out.cards])
    for kind in ("ethernets", "wifis", "bridges"):
        for name, wanted in (net.get(kind) or {}).items():
            if name not in out.cards:
                continue  # netplan waits for a card of that name to turn up
            card, wanted = out.cards[name], wanted or {}
            unknown = next((k for k in wanted if k not in KNOWN), None)
            if unknown:
                number = next(n for n, _, t in _Lines(text).rows if t.lstrip("- ").startswith(unknown))
                raise ConfigurationError(f"/etc/netplan/50-cloud-init.yaml:{number}:7: Error in network definition: unknown key "
                                         f"'{unknown}'", line=number)
            card.dhcp, card.auto6 = wanted.get("dhcp4") is True, wanted.get("accept-ra") is not False
            try:
                card.addresses = [str(ip_interface(str(a))) for a in wanted.get("addresses") or []]
                if any("/" not in str(a) for a in wanted.get("addresses") or []):
                    raise ValueError("address is missing /prefixlength")
                if card.dhcp:
                    card.addresses = [a for a in card.addresses if ":" in a]
                routes = [(str(r["to"]), str(r["via"]), int(r.get("metric", 1))) for r in wanted.get("routes") or []]
                if wanted.get("gateway4"):
                    routes.append(("0.0.0.0/0", str(wanted["gateway4"]), 1))
                for to, via, metric in routes:
                    hop = to_any(via)
                    to = ("0.0.0.0/0" if hop.version == 4 else "::/0") if to == "default" else str(to_any_network(to))
                    out.routes.append((to, f"{hop}%{name}" if hop.version == 6 and hop.is_link_local else str(hop), metric))
                names = wanted.get("nameservers") or {}
                out.dns += [str(to_any(str(s))) for s in names.get("addresses") or []]
                out.domain = out.domain or str((names.get("search") or [""])[0])
            except (ValueError, KeyError, TypeError, AttributeError, SpectreError) as exc:
                raise ConfigurationError(f"/etc/netplan/50-cloud-init.yaml: Error in network definition: {name}: "
                                         f"{getattr(exc, 'message', exc)}") from None
    return out


KNOWN = ("dhcp4", "interfaces", "parameters", "dhcp6", "accept-ra", "addresses", "routes", "gateway4", "gateway6", "nameservers", "match", "set-name",
         "optional", "access-points", "mtu", "macaddress", "link-local", "dhcp-identifier", "wakeonlan")
