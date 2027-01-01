"""Rules about routes: prefix lists choose them, route maps also change them on their way through BGP."""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Mapping

from .errors import ConfigurationError

if TYPE_CHECKING:
    from .packets.bgp import Attributes, Net


@dataclass(frozen=True)
class PrefixRule:
    """"permit 10.0.0.0/8 le 24": the network, and which mask lengths inside it count."""

    permit: bool
    network: Net
    ge: int | None = None
    le: int | None = None

    def matches(self, network: Net) -> bool:
        if network.version != self.network.version or not network.subnet_of(self.network):
            return False
        if self.ge is None and self.le is None:
            return network == self.network
        return (self.ge or self.network.prefixlen) <= network.prefixlen <= (self.le or self.network.max_prefixlen)

    def __str__(self) -> str:
        return ("permit " if self.permit else "deny ") + str(self.network) + (
            f" ge {self.ge}" if self.ge else "") + (f" le {self.le}" if self.le else "")


class PrefixList:
    def __init__(self) -> None:
        self.rules: dict[int, PrefixRule] = {}
        self.hits: dict[int, int] = {}

    def add(self, rule: PrefixRule, seq: int | None = None) -> None:
        length = rule.network.prefixlen
        most = rule.network.max_prefixlen
        low, high = rule.ge or length, rule.le or most
        if rule.ge is not None and not length < rule.ge <= most or rule.le is not None and not length < rule.le <= most \
                or low > high:
            raise ConfigurationError(f"Invalid prefix range for {rule.network}, make sure: len < ge-value <= le-value")
        if seq is None:
            if rule in self.rules.values():
                return
            seq = max(self.rules, default=0) // 5 * 5 + 5
        self.rules[seq] = rule

    def remove(self, rule: PrefixRule | None = None, seq: int | None = None) -> None:
        gone = [s for s, r in self.rules.items() if (seq is None or s == seq) and (rule is None or r == rule)]
        if not gone:
            raise ConfigurationError("There is no such prefix-list entry")
        for s in gone:
            del self.rules[s]

    def permits(self, network: Net) -> bool:
        for seq in sorted(self.rules):
            if self.rules[seq].matches(network):
                self.hits[seq] = self.hits.get(seq, 0) + 1
                return self.rules[seq].permit
        return not self.rules  # an empty list allows everything


@dataclass
class Step:
    """One numbered part of a route map: what it matches and what it sets."""

    permit: bool = True
    prefix_lists: list[str] = field(default_factory=list)
    prefix_lists6: list[str] = field(default_factory=list)
    local_pref: int | None = None
    med: int | None = None
    weight: int | None = None
    prepend: tuple[int, ...] = ()
    source: str = ""  # "match source-protocol": only routes that came from "connected", "static", "ospf" or "bgp"


    def chooses(self, policy: "Policy", network: Net) -> bool:
        """Whether its prefix lists let it look at this network. Lists for one IP version never match the other."""
        names = self.prefix_lists if network.version == 4 else self.prefix_lists6
        if not names:
            return not self.prefix_lists and not self.prefix_lists6
        return any(policy.listed(name, network) for name in names)


class Policy:
    """All prefix lists and route maps of one router."""

    def __init__(self) -> None:
        self.prefix_lists: dict[str, PrefixList] = {}
        self.prefix_lists6: dict[str, PrefixList] = {}
        self.route_maps: dict[str, dict[int, Step]] = {}

    def listed(self, name: str, network: Net) -> bool:
        """A list that does not exist allows everything."""
        lists = self.prefix_lists if network.version == 4 else self.prefix_lists6
        return name not in lists or lists[name].permits(network)

    def allows(self, name: str, network: Net, source: str) -> bool:
        """Whether a route map would let a route through, for protocols that cannot carry the changes."""
        for _, step in sorted(self.route_maps.get(name, {}).items()):
            if step.source in ("", source) and step.chooses(self, network):
                return step.permit
        return False

    def apply(self, name: str, network: Net, attributes: "Attributes",
              weight: int = 0, source: str = "bgp") -> "tuple[Attributes, int] | None":
        """Run a route map. None means the route is refused; so is every route when the map does not exist."""
        steps: Mapping[int, Step] = self.route_maps.get(name, {})
        for seq in sorted(steps):
            step = steps[seq]
            if not step.chooses(self, network):
                continue
            if step.source and step.source != source:
                continue
            if not step.permit:
                return None
            changes = {"local_pref": step.local_pref, "med": step.med}
            attributes = replace(attributes, path=step.prepend + attributes.path,
                                 **{k: v for k, v in changes.items() if v is not None})
            return attributes, weight if step.weight is None else step.weight
        return None
