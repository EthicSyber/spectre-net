"""RouterOS firewall rules: chains that are read from the top, address lists and NAT."""
from __future__ import annotations

from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network
from typing import TYPE_CHECKING, Any

from .errors import ConfigurationError
from .flows import Endpoint, Flow, flow_of
from .packets import IPv4
from .routeros_menus import nets, ports, proto, seconds, spans
from .stateful import Match

if TYPE_CHECKING:
    from .interfaces import Interface
    from .routeros import Entry, RouterOsFront

FILTER, NAT = "/ip/firewall/filter", "/ip/firewall/nat"
DEEPEST = 16  # jumps


@dataclass
class Rule:
    entry: "Entry"
    match: Match
    action: str
    came_in: "tuple[bool, set[str]] | None"  # whether these are the ones not meant, and their names
    goes_out: "tuple[bool, set[str]] | None"
    states: "tuple[bool, set[str]] | None"
    moved: "tuple[bool, set[str]] | None"
    lists: "list[tuple[str, bool, str]]"  # "src" or "dst", whether it is turned around, and the list


def _turned(text: str) -> "tuple[bool, str]":
    return text[:1] == "!", text.lstrip("!")


class Rules:
    """Made afresh from the lists after every change. The counters and the learned addresses are kept."""

    def __init__(self, front: "RouterOsFront", before: "Rules | None" = None) -> None:
        self.front = front
        self.counters: dict[int, list[int]] = before.counters if before else {}  # packets and bytes, by item
        self.learned: dict[tuple[str, IPv4Address], float] = before.learned if before else {}  # until when
        self.lists: dict[str, list[IPv4Network]] = {}
        for entry in front.entries("/ip/firewall/address-list"):
            if entry.on:
                self.lists.setdefault(entry["list"], []).extend(n for part in entry["address"].split(",") for n in nets(part))
        self.chains: dict[tuple[str, str], list[Rule]] = {}
        for path in (FILTER, NAT):
            for entry in front.entries(path):
                if entry.on:
                    self.chains.setdefault((path, entry["chain"]), []).append(self._rule(path, entry))
        names = {(path, r.entry["jump-target"]) for (path, _), rules in self.chains.items() for r in rules if r.action == "jump"}
        for path, chain in self.chains:
            allowed = ("input", "forward") if path == FILTER else ("srcnat", "dstnat")
            if chain not in allowed and (path, chain) not in names and chain in ("output", "prerouting", "postrouting"):
                raise ConfigurationError(f"failure: the {chain} chain is not simulated")

    @property
    def tracking(self) -> bool:
        return bool(self.chains)

    def _rule(self, path: str, entry: "Entry") -> Rule:
        inverted, match = set(), Match()
        for prop, field, read in (("src-address", "src", nets), ("dst-address", "dst", nets), ("src-port", "sports", None),
                                  ("dst-port", "dports", None)):
            if entry[prop]:
                no, text = _turned(entry[prop])
                setattr(match, field, [n for part in text.split(",") for n in read(part)] if read else ports(text))
                inverted |= {field} if no else set()
        if entry["protocol"]:
            no, text = _turned(entry["protocol"])
            match.protocols = [proto(text)]
            inverted |= {"protocols"} if no else set()
        if entry["icmp-options"]:
            kind, _, code = entry["icmp-options"].partition(":")
            low, _, high = code.partition("-")
            match.icmp = [(int(kind), int(low) if low and low == (high or low) else None)]
        match.inverted = frozenset(inverted)
        ends: list[Any] = []
        for way in ("in", "out"):
            one, listed = entry[f"{way}-interface"], entry[f"{way}-interface-list"]
            if one:
                no, text = _turned(one)
                ends.append((no, {self.front.real_name(text) or text}))
            elif listed:
                no, text = _turned(listed)
                ends.append((no, self.front.listed(text)))
            else:
                ends.append(None)
        sets = []
        for prop in ("connection-state", "connection-nat-state"):
            no, text = _turned(entry[prop])
            sets.append((no, set(text.split(","))) if text else None)
        lists = [(way, *_turned(entry[f"{way}-address-list"])) for way in ("src", "dst") if entry[f"{way}-address-list"]]
        return Rule(entry, match, self.front.get(path, entry, "action"), ends[0], ends[1], sets[0], sets[1], lists)

    # --- judging -------------------------------------------------------------------------
    def in_list(self, name: str, ip: IPv4Address) -> bool:
        return any(ip in n for n in self.lists.get(name, [])) or \
            self.learned.get((name, ip), 0) > self.front.device.clock.now

    def _covers(self, rule: Rule, packet: IPv4, came_in: "Interface | None", out: "Interface | None", state: str,
                moved: bool) -> bool:
        for wanted, iface in ((rule.came_in, came_in), (rule.goes_out, out)):
            if wanted and (iface is not None and iface.name in wanted[1]) == wanted[0]:
                return False
        if rule.states and (state in rule.states[1]) == rule.states[0]:
            return False
        if rule.moved and (moved and "dstnat" in rule.moved[1]) == rule.moved[0]:
            return False
        for way, no, name in rule.lists:
            if self.in_list(name, getattr(packet, way)) == no:
                return False
        kind = rule.entry["dst-address-type"]
        if kind and self.front.device.stack.is_local(packet.dst) == (kind == "!local"):
            return False
        return rule.match.covers(packet)

    def _walk(self, path: str, chain: str, packet: IPv4, came_in: "Interface | None", out: "Interface | None", state: str,
              moved: bool, depth: int = 0) -> "Rule | None":
        """The rule that decides, if any does."""
        for rule in self.chains.get((path, chain), []) if depth < DEEPEST else []:
            if not self._covers(rule, packet, came_in, out, state, moved):
                continue
            count = self.counters.setdefault(rule.entry.id, [0, 0])
            count[0] += 1
            count[1] += packet.size
            if rule.entry["log"] == "yes" or rule.action == "log":
                self._log(rule, chain, packet, came_in, out)
            if rule.action == "jump":
                found = self._walk(path, rule.entry["jump-target"], packet, came_in, out, state, moved, depth + 1)
                if found:
                    return found
            elif rule.action == "return":
                return None
            elif rule.action.startswith("add-"):
                time, now = rule.entry["address-list-timeout"], self.front.device.clock.now
                ip = packet.src if rule.action.startswith("add-src") else packet.dst
                self.learned[rule.entry["address-list"], ip] = now + (seconds(time) if time and time != "0s" else 1e12)
            elif rule.action not in ("log", "passthrough"):
                return rule
        return None

    def _log(self, rule: Rule, chain: str, packet: IPv4, came_in: "Interface | None", out: "Interface | None") -> None:
        flow, shown = flow_of(packet), self.front.shown_name
        self.front.device.emit("firewall.rule", chain=chain, prefix=rule.entry["log-prefix"],
                               in_interface=shown(came_in.name) if came_in else "(unknown 0)",
                               out_interface=shown(out.name) if out else "(unknown 0)", proto=packet.proto, src=flow.src,
                               dst=flow.dst, length=packet.size)

    def judge(self, chain: str, packet: IPv4, came_in: "Interface", out: "Interface | None", state: str, moved: bool) -> str:
        rule = self._walk(FILTER, chain, packet, came_in, out, state, moved)
        if rule is None or rule.action in ("accept", "fasttrack-connection"):
            return "accept"
        if rule.action == "drop":
            return "drop"
        return "reset" if rule.entry["reject-with"] == "tcp-reset" else "reject"

    def redirected(self, flow: Flow, packet: IPv4, iface: "Interface") -> "Endpoint | None":
        rule = self._walk(NAT, "dstnat", packet, iface, None, "new", False)
        if rule is None or rule.action != "dst-nat":
            return None
        entry = rule.entry
        ip = spans(entry["to-addresses"])[0][0] if entry["to-addresses"] else packet.dst
        return ip, int(entry["to-ports"]) if entry["to-ports"] else flow.dst[1]

    def disguised(self, flow: Flow, packet: IPv4, came_in: "Interface", out: "Interface") -> Any:
        rule = self._walk(NAT, "srcnat", packet, None, out, "new", False)
        if rule is None or rule.action == "accept":
            return None
        if rule.action == "masquerade":
            return ([out.ip], True) if out.ip else None
        if rule.action != "src-nat" or not rule.entry["to-addresses"]:
            return None
        return [IPv4Address(n) for low, high in spans(rule.entry["to-addresses"]) for n in range(int(low), int(high) + 1)], True
