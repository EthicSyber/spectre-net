"""Which statements Junos knows here, and what may follow each of them.

A key is a word, with a "*kind" for every name that belongs to it: "unit *number". Below it stands another
dictionary, a ``Leaf`` or ``Many`` with a value, or None for a statement that is just there.
"""
from __future__ import annotations

import re
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from typing import Any, Callable

from .errors import ConfigurationError


class StatementError(ConfigurationError):
    """A statement Junos would not take. ``at`` is the number of the word it stumbled over."""

    def __init__(self, message: str, at: int = 0) -> None:
        super().__init__(message, at=at)
        self.at = at


class Leaf(str):
    """A statement with one value of this kind, replaced by the next "set"."""


class Many(str):
    """A statement that collects values of this kind."""


# --- kinds of value --------------------------------------------------------------
def _ip(text: str) -> str:
    return str(IPv4Address(text))


def _prefix(text: str) -> str:
    address = IPv4Interface(text if "/" in text else f"{text}/32")
    return str(address)


def _network(text: str) -> str:
    if text == "default":
        return "0.0.0.0/0"
    return str(IPv4Network(text, strict=True))


def _number(low: int, high: int) -> Callable[[str], str]:
    def parse(text: str) -> str:
        if not text.isdigit() or not low <= int(text) <= high:
            raise ValueError
        return str(int(text))
    return parse


def _like(pattern: str) -> Callable[[str], str]:
    def parse(text: str) -> str:
        if not re.fullmatch(pattern, text):
            raise ValueError
        return text
    return parse


def _area(text: str) -> str:
    return str(IPv4Address(int(text))) if text.isdigit() else _ip(text)


def _hop(text: str) -> str:
    try:
        return _ip(text)
    except ValueError:
        return KINDS["logical"][0](text)


def _ports(text: str) -> str:
    low, _, high = text.partition("-")
    if text in PORTS:
        return text
    if not low.isdigit() or high and not high.isdigit() or not 0 <= int(low) <= int(high or low) <= 65535:
        raise ValueError
    return text


def _interface(text: str) -> str:
    return _like(r"(ge|xe|et|fe|mge)-\d+/\d+/\d+|ae\d+|irb|lo0|gr-0/0/0")(text)


def _logical(text: str) -> str:
    if text == "all":
        return text
    base, dot, unit = text.partition(".")
    _interface(base)
    if dot and not unit.isdigit():
        raise ValueError
    return f"{base}.{unit or 0}"


PORTS = {"ssh": 22, "telnet": 23, "smtp": 25, "domain": 53, "dhcp": 67, "bootps": 67, "bootpc": 68, "tftp": 69, "http": 80,
         "ntp": 123, "snmp": 161, "bgp": 179, "https": 443, "ftp": 21}
PROTOCOLS = ("icmp", "tcp", "udp", "gre", "ospf", "esp", "vrrp")
WORD = r"[A-Za-z0-9_.:+@/-]+"
KINDS: "dict[str, tuple[Callable[[str], str], str]]" = {
    "word": (_like(WORD), "<name>"), "text": (str, "<text>"), "ip": (_ip, "<address>"),
    "prefix": (_prefix, "<address/prefix>"), "network": (_network, "<destination>"),
    "number": (_number(0, 4294967295), "<number>"), "unit": (_number(0, 16385), "<interface-unit-number>"),
    "vlan": (_number(1, 4094), "<vlan-id>"), "mtu": (_number(256, 9192), "<bytes>"),
    "members": (_like(r"[A-Za-z][\w.-]*|\d+(-\d+)?"), "<vlan-name or vlan-id>"), "interface": (_interface, "<interface-name>"),
    "logical": (_logical, "<interface-name>"), "area": (_area, "<area-id>"), "asn": (_number(1, 4294967295), "<as-number>"),
    "hop": (_hop, "<next-hop>"), "byte": (_number(0, 255), "<0..255>"), "rank": (_number(1, 254), "<1..254>"),
    "group": (_number(1, 255), "<group-id>"), "metric": (_number(1, 65535), "<metric>"),
    "seconds": (_number(1, 65535), "<seconds>"), "hold": (_number(3, 65535), "<3..65535>"),
    "kilo": (_like(r"\d+k|0"), "<0k..60k>"), "cost": (_number(1, 200000000), "<cost>"), "ports": (_ports, "<port>"),
    "bandwidth": (_like(r"\d+[kmg]?"), "<bits per second>"), "path": (_like(r"\d+( \d+)*"), "<as-path>"),
    "address": (lambda t: t if t == "any" else _like(WORD)(t), "<address-name>"),
    "protocol": (_like("|".join(PROTOCOLS) + r"|\d{1,3}"), "<protocol>"), "upto": (_like(r"/\d{1,2}(-/\d{1,2})?"), "</length>"),
}


def _one_of(*words: str) -> Leaf:
    return Leaf("|".join(words))


# --- the statements ----------------------------------------------------------------
_SWITCHING = {"interface-mode": _one_of("access", "trunk"), "vlan": {"members": Many("members")},
              "storm-control": Leaf("word")}
_VRRP = {"virtual-address": Many("ip"), "priority": Leaf("rank"), "preempt": None, "no-preempt": None, "accept-data": None,
         "advertise-interval": Leaf("rank"), "track": {"interface *logical": {"priority-cost": Leaf("rank")}}}
_UNIT = {
    "description": Leaf("text"), "disable": None, "vlan-id": Leaf("vlan"),
    "tunnel": {"source": Leaf("ip"), "destination": Leaf("ip")},
    "family *family": {
        "address *prefix": {"vrrp-group *group": _VRRP, "primary": None, "preferred": None}, "dhcp": None,
        "filter": {"input": Leaf("word"), "output": Leaf("word")}, **_SWITCHING}}
_ETHERNET = {"802.3ad": Leaf("interface")}
_FILTER_FROM = {
    "source-address *prefix": None, "destination-address *prefix": None, "address *prefix": None,
    "protocol": Many("protocol"), "source-port": Many("ports"), "destination-port": Many("ports"), "port": Many("ports"),
    "icmp-type": Many("word"), "tcp-established": None, "tcp-initial": None}
_THEN = {"accept": None, "discard": None, "reject": None, "count": Leaf("word"), "log": None, "syslog": None}
_FILTER = {"filter *word": {"term *word": {"from": _FILTER_FROM, "then": _THEN}, "interface-specific": None}}
_BGP = {"description": Leaf("text"), "type": _one_of("internal", "external"), "peer-as": Leaf("asn"),
        "local-address": Leaf("ip"), "export": Many("word"), "import": Many("word"), "hold-time": Leaf("hold"),
        "multihop": {"ttl": Leaf("rank")}, "cluster": Leaf("ip"), "family inet": {"unicast": None}}
_POLICY = {
    "from": {"protocol": Many("direct|static|ospf|bgp|aggregate|local"), "route-filter *network *filter": None,
             "prefix-list *word": None, "prefix-list-filter *word *exactness": None, "neighbor": Leaf("ip")},
    "then": {"accept": None, "reject": None, "local-preference": Leaf("number"), "metric": Leaf("number"),
             "as-path-prepend": Leaf("path"), "next-hop": _one_of("self")}}
_SERVICES = Many("all|ping|ssh|telnet|http|https|dhcp|dns|ntp|snmp|traceroute|ike")
_SYSTEM = Many("all|ospf|bgp|vrrp")
_NAT_MATCH = {"source-address": Many("prefix"), "destination-address": Many("prefix"), "destination-port": Many("ports"),
              "protocol": Many("protocol")}
_SIDE = {"zone": Many("word"), "interface": Many("logical")}
SCHEMA: "dict[str, Any]" = {
    "system": {
        "host-name": Leaf("word"), "domain-name": Leaf("word"), "name-server": {"*ip": None}, "time-zone": Leaf("word"),
        "root-authentication": {"encrypted-password": Leaf("text"), "plain-text-password": None},
        "login": {"message": Leaf("text"), "user *word": {
            "class": _one_of("super-user", "operator", "read-only"), "uid": Leaf("number"),
            "authentication": {"encrypted-password": Leaf("text"), "plain-text-password": None}}},
        "services": {"ssh": {"root-login": _one_of("allow", "deny"), "protocol-version": _one_of("v2")}, "netconf": {"ssh": None}, "telnet": None,
                     "dhcp-local-server": {"group *word": {"interface *logical": None}}},
        "syslog": {"host *ip": {"any": _one_of("any", "info", "notice", "warning", "error")},
                   "file *word": {"any": _one_of("any", "info", "notice", "warning", "error")}},
        "ntp": {"server *ip": None}},
    "interfaces": {"*interface": {
        "description": Leaf("text"), "disable": None, "mtu": Leaf("mtu"), "vlan-tagging": None,
        "flexible-vlan-tagging": None, "native-vlan-id": Leaf("vlan"), "gigether-options": _ETHERNET,
        "ether-options": _ETHERNET, "aggregated-ether-options": {"lacp": {
            "active": None, "passive": None, "periodic": _one_of("fast", "slow")}},
        "unit *unit": _UNIT}},
    "snmp": {"location": Leaf("text"), "contact": Leaf("text"),
             "community *word": {"authorization": _one_of("read-only", "read-write")}},
    "forwarding-options": {"dhcp-relay": {
        "server-group *word": {"*ip": None}, "active-server-group": Leaf("word"),
        "group *word": {"active-server-group": Leaf("word"), "interface *logical": None}}},
    "routing-options": {
        "router-id": Leaf("ip"), "autonomous-system": Leaf("asn"),
        "static": {"route *network": {"next-hop": Many("hop"), "preference": Leaf("number"), "discard": None, "reject": None,
                                      "qualified-next-hop *hop": {"preference": Leaf("number")}}},
        "aggregate": {"route *network": None}},
    "protocols": {
        "ospf": {"disable": None, "export": Many("word"), "reference-bandwidth": Leaf("bandwidth"),
                 "preference": Leaf("byte"), "external-preference": Leaf("byte"), "area *area": {
                     "stub": {"no-summaries": None}, "interface *logical": {
                         "passive": None, "disable": None, "metric": Leaf("metric"), "priority": Leaf("byte"),
                         "interface-type": _one_of("p2p"), "hello-interval": Leaf("seconds"),
                         "dead-interval": Leaf("seconds")}}},
        "bgp": {"disable": None, **_BGP, "group *word": {**_BGP, "neighbor *ip": _BGP}},
        "lldp": {"disable": None, "interface *logical": None},
        "rstp": {"bridge-priority": Leaf("kilo"), "interface *logical": {
            "edge": None, "cost": Leaf("cost"), "priority": Leaf("byte")}},
        "vstp": {"vlan *vlan": {"bridge-priority": Leaf("kilo")}, "interface *logical": {"edge": None}}},
    "policy-options": {"prefix-list *word": {"*network": None},
                       "policy-statement *word": {"term *word": _POLICY, **_POLICY}},
    "firewall": {"family inet": _FILTER},
    "security": {
        "address-book global": {"address *word": {"*prefix": None}, "address-set *word": {"address *word": None}},
        "nat": {
            "source": {"pool *word": {"address *prefix": None}, "rule-set *word": {
                "from": _SIDE, "to": _SIDE, "rule *word": {"match": _NAT_MATCH, "then": {"source-nat": {
                    "interface": None, "off": None, "pool": Leaf("word")}}}}},
            "destination": {"pool *word": {"address *prefix": {"port": Leaf("ports")}}, "rule-set *word": {
                "from": _SIDE, "rule *word": {"match": _NAT_MATCH, "then": {"destination-nat": {
                    "off": None, "pool": Leaf("word")}}}}},
            "static": {"rule-set *word": {"from": _SIDE, "rule *word": {
                "match": {"destination-address": Leaf("prefix")}, "then": {"static-nat": {"prefix": Leaf("prefix")}}}}},
            "proxy-arp": {"interface *logical": {"address *prefix": None}}},
        "policies": {
            "from-zone *word to-zone *word": {"policy *word": {
                "match": {"source-address": Many("address"), "destination-address": Many("address"),
                          "application": Many("word")},
                "then": {"permit": None, "deny": None, "reject": None, "count": None,
                         "log": {"session-init": None, "session-close": None}}}},
            "default-policy": {"permit-all": None, "deny-all": None}},
        "zones": {"security-zone *word": {
            "host-inbound-traffic": {"system-services": _SERVICES, "protocols": _SYSTEM},
            "interfaces": {"*logical": {"host-inbound-traffic": {"system-services": _SERVICES, "protocols": _SYSTEM}}}}}},
    "access": {"address-assignment": {"pool *word": {"family inet": {
        "network": Leaf("network"), "range *word": {"low": Leaf("ip"), "high": Leaf("ip")},
        "dhcp-attributes": {"router": {"*ip": None}, "name-server": {"*ip": None}, "domain-name": Leaf("word"),
                            "maximum-lease-time": Leaf("number")}}}}},
    "applications": {"application *word": {"protocol": Leaf("protocol"), "destination-port": Leaf("ports"),
                                           "source-port": Leaf("ports")}},
    "vlans": {"*word": {"vlan-id": Leaf("vlan"), "l3-interface": Leaf("logical"), "description": Leaf("text")}},
}


# --- reading statements ---------------------------------------------------------------
def _choices(kind: str) -> "list[str] | None":
    return kind.split("|") if "|" in kind or kind in ("p2p", "self") else None


def _value(kind: str, word: str, at: int) -> str:
    words = _choices(kind)
    if words:
        found = [w for w in words if w == word] or [w for w in words if w.startswith(word)]
        if len(found) != 1:
            raise StatementError(f"syntax error, expecting one of: {', '.join(words)}", at)
        return found[0]
    try:
        return KINDS[kind][0](word)
    except ValueError:
        raise StatementError(f"invalid value '{word}', expecting {KINDS[kind][1]}", at) from None


def _named(kind: str, words: "list[str]", at: int) -> str:
    """A name that takes part in a key. Some take several words."""
    if at >= len(words):
        raise StatementError("missing argument", at)
    if kind == "family":
        return _value("inet|ethernet-switching", words.pop(at), at)
    if kind == "exactness":
        return _value("exact|orlonger|longer", words.pop(at), at)
    if kind == "filter":
        how = _value("exact|orlonger|longer|upto|prefix-length-range", words.pop(at), at)
        if how in ("upto", "prefix-length-range"):
            if at >= len(words):
                raise StatementError("missing argument", at)
            how += " " + _value("upto", words.pop(at), at)
        return how
    return _value(kind, words.pop(at), at)


def _pick(level: "dict[str, Any]", words: "list[str]", at: int) -> "tuple[str, tuple[str, ...], Any]":
    """The key that the word at ``at`` starts. Words that belong to it are taken out of the list."""
    word = words[at]
    plain = {k: k.split(" ")[0] for k in level if not k.startswith("*")}
    found = [k for k, first in plain.items() if first == word] or [k for k, first in plain.items() if first.startswith(word)]
    if len({plain[k] for k in found}) > 1:
        raise StatementError(f"'{word}' is ambiguous. Possible completions: {', '.join(sorted(set(plain[k] for k in found)))}", at)
    if not found:
        found = [k for k in level if k.startswith("*")]
        if not found:
            raise StatementError("syntax error", at)
        return found[0], (_named(found[0][1:], words, at),), level[found[0]]
    parts, key = found[0].split(" "), []
    for part in parts:
        if part.startswith("*"):
            key.append(_named(part[1:], words, at))
            continue
        if at >= len(words):
            raise StatementError(f"missing argument, expecting {part}", at)
        if not part.startswith(words[at]):
            raise StatementError(f"syntax error, expecting {part}", at)
        words.pop(at)
        key.append(part)
    return found[0], tuple(key), level[found[0]]


def walk(words: "list[str]", partly: bool = False) -> "list[tuple[list[tuple[str, ...]], Any, str | None]]":
    """Every statement on one line, as (path, kind, value). ``partly`` allows stopping anywhere, for "delete"."""
    todo, total = list(words), len(words)
    path: "list[tuple[str, ...]]" = []
    level: Any = SCHEMA
    out: "list[tuple[list[tuple[str, ...]], Any, str | None]]" = []
    if not todo:
        raise StatementError("missing argument")
    while todo:
        at = total - len(todo)
        try:
            _, key, below = _pick(level, todo, 0)
        except StatementError as exc:
            raise StatementError(exc.message, at if todo else total) from None
        path = [*path, key]
        if isinstance(below, dict):
            level = below
            if not todo:
                out.append((path, below, None))
            continue
        if isinstance(below, (Leaf, Many)):
            if not todo:
                if not partly:
                    raise StatementError("missing argument", total)
                out.append((path, below, None))
                break
            at = total - len(todo)
            if todo[0] == "[" and isinstance(below, Many):
                if "]" not in todo:
                    raise StatementError("missing ]", total)
                end = todo.index("]")
                out += [(path, below, _value(str(below), word, at)) for word in todo[1:end]]
                todo = todo[end + 1:]
            else:
                out.append((path, below, _value(str(below), todo.pop(0), at)))
        else:
            out.append((path, below, None))
        path = path[:-1]  # more statements may follow at the same place
    return out


def completions(words: "list[str]", last: str) -> "list[str]":
    """What "?" shows after ``words``, for a line that ends in the unfinished word ``last``."""
    todo: "list[str]" = list(words)
    level: Any = SCHEMA
    while todo:
        try:
            _, _, below = _pick(level, todo, 0)
        except StatementError as exc:
            return [exc.message.removeprefix("missing argument, expecting ")] if "expecting" in exc.message else ["<name>"] \
                if exc.message == "missing argument" else []
        if isinstance(below, (Leaf, Many)):
            if not todo:
                known = _choices(str(below))
                return [w for w in known if w.startswith(last)] if known else [KINDS[str(below)][1]]
            todo.pop(0)
        elif isinstance(below, dict):
            level = below
    out = []
    for key in level:
        first = key.split(" ")[0]
        if first.startswith("*"):
            out.append(KINDS[first[1:]][1])
        elif first.startswith(last) and first not in out:
            out.append(first)
    return sorted(out)
