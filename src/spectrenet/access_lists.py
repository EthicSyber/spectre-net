"""Access lists: ordered permit and deny rules, with a hidden "deny everything" at the end."""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network
from typing import Any, Callable, Iterator

from .errors import ConfigurationError
from .flows import ACK, ECHOES, PROTOCOLS, RST, is_discovery, tcp_flags
from .packets import ICMP6, TCP, UDP, IPv4, IPv6

EVERYTHING = 0xFFFFFFFF
TCP_PORTS = {"ftp-data": 20, "ftp": 21, "telnet": 23, "smtp": 25, "domain": 53, "www": 80, "pop3": 110, "bgp": 179}
UDP_PORTS = {"domain": 53, "bootps": 67, "bootpc": 68, "tftp": 69, "ntp": 123, "snmp": 161, "syslog": 514}
FIREWALL_TCP_PORTS = {**TCP_PORTS, "ssh": 22, "https": 443}
ICMP_TYPES = {"echo-reply": (0, None), "unreachable": (3, None), "net-unreachable": (3, 0),
              "host-unreachable": (3, 1), "port-unreachable": (3, 3), "packet-too-big": (3, 4),
              "administratively-prohibited": (3, 13), "echo": (8, None), "time-exceeded": (11, None),
              "ttl-exceeded": (11, 0)}

ICMP6_TYPES = {"echo-reply": (129, None), "echo-request": (128, None), "destination-unreachable": (1, None),
               "unreachable": (1, None), "no-route": (1, 0), "no-admin": (1, 1), "port-unreachable": (1, 4),
               "packet-too-big": (2, None), "time-exceeded": (3, None), "hop-limit": (3, 0), "nd-na": (136, None),
               "nd-ns": (135, None), "router-advertisement": (134, None), "router-solicitation": (133, None)}

Lookup = Callable[[str], "IPv4Network | None"]


def port_names(proto: int | None, firewall: bool = False) -> dict[str, int]:
    return UDP_PORTS if proto == UDP else FIREWALL_TCP_PORTS if firewall else TCP_PORTS


def port_text(port: int, proto: int | None, firewall: bool = False) -> str:
    return next((name for name, number in port_names(proto, firewall).items() if number == port), str(port))


@dataclass(frozen=True)
class Where:
    """Addresses that match ``value`` wherever ``wildcard`` has a 0 bit, or a named object."""

    value: int = 0
    wildcard: int = EVERYTHING
    object: str = ""

    @classmethod
    def network(cls, network: IPv4Network) -> "Where":
        return cls(int(network.network_address), int(network.hostmask))

    def covers(self, ip: IPv4Address, lookup: Lookup | None = None) -> bool:
        if self.object:
            network = lookup(self.object) if lookup else None
            return network is not None and ip in network
        if self.wildcard == EVERYTHING:
            return True
        return ip.version == 4 and not (int(ip) ^ self.value) & ~self.wildcard & EVERYTHING

    def text(self, firewall: bool = False) -> str:
        if self.object:
            return f"object {self.object}"
        if self.wildcard == EVERYTHING:
            return "any"
        if self.wildcard == 0:
            return f"host {IPv4Address(self.value)}"
        return f"{IPv4Address(self.value)} {IPv4Address(self.wildcard ^ (EVERYTHING if firewall else 0))}"


@dataclass(frozen=True)
class Where6(Where):
    """An IPv6 network."""

    within: IPv6Network = IPv6Network("::/0")

    def covers(self, ip: Any, lookup: Lookup | None = None) -> bool:
        return ip.version == 6 and ip in self.within

    def text(self, firewall: bool = False) -> str:
        if not self.within.prefixlen:
            return "any6" if firewall else "any"
        if self.within.prefixlen == 128:
            return f"host {self._show(self.within.network_address, firewall)}"
        return self._show(self.within, firewall)

    @staticmethod
    def _show(what: "IPv6Address | IPv6Network", firewall: bool) -> str:
        return str(what) if firewall else str(what).upper()


@dataclass(frozen=True)
class Any4(Where):
    """"any4" on a firewall, whose lists hold rules for both kinds of address."""

    def covers(self, ip: Any, lookup: Lookup | None = None) -> bool:
        return ip.version == 4

    def text(self, firewall: bool = False) -> str:
        return "any4"


@dataclass(frozen=True)
class Ports:
    how: str  # eq, neq, gt, lt or range
    first: int
    last: int = 0

    def covers(self, port: int) -> bool:
        return {"eq": port == self.first, "neq": port != self.first, "gt": port > self.first,
                "lt": port < self.first, "range": self.first <= port <= self.last}[self.how]

    def text(self, proto: int | None, firewall: bool = False) -> str:
        out = f"{self.how} {port_text(self.first, proto, firewall)}"
        return out + (f" {port_text(self.last, proto, firewall)}" if self.how == "range" else "")


@dataclass
class Rule:
    permit: bool
    proto: int | None = None  # None means any protocol
    src: Where = Where()
    dst: Where = Where()
    sport: Ports | None = None
    dport: Ports | None = None
    icmp: tuple[int, int | None] | None = None  # type, and code if it matters
    established: bool = False
    log: bool = field(default=False, compare=False)
    remarks: list[str] = field(default_factory=list, compare=False)
    hits: int = field(default=0, compare=False)

    def matches(self, packet: IPv4, lookup: Lookup | None = None) -> bool:
        if self.proto is not None and packet.proto != self.proto \
                or not self.src.covers(packet.src, lookup) or not self.dst.covers(packet.dst, lookup):
            return False
        if not (self.sport or self.dport or self.icmp or self.established):
            return True
        if packet.offset:
            # Later fragments carry no ports. As on IOS, a permit lets them by and a deny leaves them to
            # the next rule: they are useless without the first one.
            return self.permit
        data = packet.payload
        if len(data) < 4:
            return False
        if self.icmp:
            return data[0] == self.icmp[0] and self.icmp[1] in (None, data[1])
        sport, dport = struct.unpack("!HH", data[:4])
        return (not self.sport or self.sport.covers(sport)) and (not self.dport or self.dport.covers(dport)) \
            and (not self.established or bool(tcp_flags(packet) & (ACK | RST)))

    def text(self, extended: bool = True, firewall: bool = False, six: bool = False) -> str:
        """The rule as it is typed. ``six`` is for a router's IPv6 lists, which have their own words."""
        action = "permit" if self.permit else "deny"
        if not extended:
            words = [action, self.src.text().removeprefix("host ")]
        else:
            names = {**PROTOCOLS, None: "ipv6" if six else "ip", **({ICMP6: "icmp"} if six else {})}
            words = [action, names.get(self.proto, str(self.proto)),
                     self.src.text(firewall)]
            if self.sport:
                words.append(self.sport.text(self.proto, firewall))
            words.append(self.dst.text(firewall))
            if self.dport:
                words.append(self.dport.text(self.proto, firewall))
            if self.icmp:
                number, code = self.icmp
                types = ICMP6_TYPES if self.proto == ICMP6 else ICMP_TYPES
                name = next((n for n, known in types.items() if known == self.icmp), None)
                words.append(name or f"{number}" + ("" if code is None else f" {code}"))
            if self.established:
                words.append("established")
        return " ".join(words + ["log"] * self.log)


class AccessList:
    """Rules are tried in order, and the first match decides. No match means no."""

    def __init__(self, name: str, extended: bool = True) -> None:
        self.name, self.extended = name, extended
        self.rules: dict[int, Rule] = {}
        self.remarks: list[str] = []  # waiting for the rule they describe

    def __iter__(self) -> Iterator[tuple[int, Rule]]:
        return iter(sorted(self.rules.items()))

    @property
    def empty(self) -> bool:
        return not self.rules and not self.remarks

    def add(self, rule: Rule, number: int | None = None) -> None:
        if rule in self.rules.values():
            return
        if number is None:
            number = max(self.rules, default=0) + 10
        elif number in self.rules:
            raise ConfigurationError("Duplicate sequence number")
        rule.remarks, self.remarks = self.remarks, []
        self.rules[number] = rule

    def remove(self, what: "Rule | int") -> None:
        found = [n for n, r in self.rules.items() if what in (n, r)]
        if not found:
            raise ConfigurationError("There is no such rule in the access list")
        for number in found:
            del self.rules[number]

    def find(self, packet: IPv4, lookup: Lookup | None = None) -> Rule | None:
        """The rule that decides, counting it. None means the hidden deny at the end."""
        for _, rule in self:
            if rule.matches(packet, lookup):
                rule.hits += 1
                return rule
        return None

    def permits(self, packet: IPv4, lookup: Lookup | None = None) -> bool:
        rule = self.find(packet, lookup)
        return rule is not None and rule.permit


class AccessList6(AccessList):
    """For IPv6 on a router. Neighbour discovery gets through unless a rule refuses it."""

    def decide(self, packet: IPv6) -> tuple[bool, Rule | None]:
        rule = self.find(packet)
        return (rule.permit if rule else is_discovery(packet) and packet.payload[0] in (135, 136)), rule

    def lines(self) -> list[str]:
        """The rules as they are typed, with their numbers where those are not the usual ones."""
        out, usual = [], 10
        for number, rule in self:
            out += [f"remark {text}" for text in rule.remarks]
            out.append(rule.text(six=True) + (f" sequence {number}" if number != usual else ""))
            usual = number + 10
        return out + [f"remark {text}" for text in self.remarks]


def is_number(name: str) -> bool | None:
    """For a numbered list: is it an extended one? None when the number is out of range or not a number."""
    number = int(name) if name.isdigit() else 0
    if 1 <= number <= 99 or 1300 <= number <= 1999:
        return False
    return True if 100 <= number <= 199 or 2000 <= number <= 2699 else None


def describe(packet: IPv4) -> dict[str, Any]:
    """What a log message says about a packet."""
    data = packet.payload
    ports = struct.unpack("!HH", data[:4]) if packet.proto in (TCP, UDP) and len(data) >= 4 \
        and not packet.offset else (0, 0)
    kind = tuple(data[:2]) if packet.proto in ECHOES and len(data) >= 2 and not packet.offset else (0, 0)
    return {"proto": PROTOCOLS.get(packet.proto, str(packet.proto)), "src": packet.src, "dst": packet.dst,
            "sport": ports[0], "dport": ports[1], "icmp": kind}
