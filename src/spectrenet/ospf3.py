"""OSPF version 3 (RFC 5340): the same process as version 2, carrying IPv6 networks.

Routers speak from their link-local addresses and are always named by their
IDs. Everything about hellos, databases and shortest paths is in ``ospf``;
here is only what differs.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv6Address, IPv6Network
from typing import TYPE_CHECKING, Any, Iterable

from .addresses import UNSPECIFIED, UNSPECIFIED6
from .ospf import Entry, Link, Neighbor, Ospf
from .packets.ospf import MAX_AGE, OSPF, P2P, TRANSIT, Key
from .packets.ospf3 import (ALL_DR6, ALL_SPF6, ASBR, EXTERNAL, LINK, NETWORK, OPTIONS, PREFIXES, ROUTER, SUMMARY, Ack3,
                            AsbrBody, Description3, ExternalBody, Hello3, LinkBody, Lsa3, NetworkBody, OspfPacket3,
                            PrefixesBody, Request3, RouterBody, RouterLink, SummaryBody, Update3)

if TYPE_CHECKING:
    from .interfaces import Interface, OspfSettings


@dataclass
class Link3(Link):
    number: int = 0  # this router's own number for the interface
    own: IPv4Address = UNSPECIFIED  # this router's ID
    db: dict[Key, Entry] = field(default_factory=dict)  # advertisements that stay on this link

    by_id = True

    @property
    def name(self) -> IPv4Address:
        return self.own

    @property
    def settings(self) -> "OspfSettings":
        return self.iface.ospf6

    @property
    def networks(self) -> list[IPv6Network]:
        """The networks on this link that others should hear about."""
        alone = self.kind == "loopback"
        return list(dict.fromkeys(IPv6Network(a.ip) if alone else a.network for a in self.iface.v6.addresses
                                  if a.state == "preferred" and a.origin not in ("auto", "dhcp")))

    @property
    def chief(self) -> tuple[IPv4Address, int] | None:
        """The designated router and its number for this link, once we share a database with it."""
        if self.state == "DR":
            return (self.own, self.number) if self.full else None
        return next(((n.id, n.number) for n in self.full if n.id == self.dr), None)


class Ospf3(Ospf):
    """One router's OSPF process for IPv6."""

    protocol = "ospf3"
    groups = (ALL_SPF6, ALL_DR6)
    room = 60, 68
    ROUTER, NETWORK, SUMMARY, ASBR, EXTERNAL = ROUTER, NETWORK, SUMMARY, ASBR, EXTERNAL
    Hello, Description, Request, Update, Ack = Hello3, Description3, Request3, Update3, Ack3
    everywhere = IPv6Network("::/0")

    def __init__(self, device: Any, number: int = 1) -> None:
        self._numbers: "dict[Interface, int]" = {}
        self._ids: dict[tuple[int, Any], IPv4Address] = {}  # names we gave our advertisements
        super().__init__(device, number)

    # --- how it speaks -----------------------------------------------------
    @property
    def routing(self) -> Any:
        return self.device.stack.v6

    @staticmethod
    def settings(iface: "Interface") -> "OspfSettings":
        return iface.ospf6

    def _listen(self, on: bool) -> None:
        stack = self.device.stack
        if on:
            stack.v6.protocols[OSPF] = self._receive
            stack.groups |= set(self.groups)
        else:
            stack.v6.protocols.pop(OSPF, None)
            stack.groups -= set(self.groups)

    def area_of(self, iface: "Interface") -> IPv4Address | None:
        return iface.ospf6.area if iface.v6.active else None

    def _link(self, iface: "Interface", area: IPv4Address) -> Link3 | None:
        own = self.routing.links.get(iface)
        if own is None or own.state != "preferred":
            return None
        number = self._numbers.setdefault(iface, max(self._numbers.values(), default=0) + 1)
        return Link3(iface, area, self.kind_of(iface), own.ip, None, self.is_passive(iface), number=number, own=self.id)

    def _packet(self, link: Link, message: Any, dst: IPv6Address) -> bytes:
        return OspfPacket3(self.id, link.area, message).encode(link.ip, dst)

    def _read(self, packet: Any) -> OspfPacket3:
        return OspfPacket3.decode(packet.payload, packet.src, packet.dst)

    def _stranger(self, packet: Any, link: Link) -> bool:
        return not packet.src.is_link_local

    def _agree(self, link: Link, hello: Any) -> Iterable[tuple[str, int, int]]:
        return ()

    def _options(self, area: IPv4Address) -> int:
        return OPTIONS | super()._options(area)

    def _make_hello(self, link: Link3) -> Hello3:
        return Hello3(link.number, link.hello, link.dead, link.settings.priority, link.dr, link.bdr,
                      tuple(link.neighbors), self._options(link.area))

    # --- the database ------------------------------------------------------
    def _place(self, link: Link, kind: int) -> Any:
        """The kind itself says how far an advertisement travels: its link, its area or everywhere."""
        return (link.iface, link.area, None, None)[kind >> 13 & 3]

    def _reaches(self, link: Link, place: Any) -> bool:
        return link.iface is place or super()._reaches(link, place)

    def _stores(self) -> list[tuple[Any, dict[Key, Entry]]]:
        return [*super()._stores(), *((iface, link.db) for iface, link in self.links.items())]

    def _db(self, place: Any) -> dict[Key, Entry]:
        return self.links[place].db if place in self.links else super()._db(place)

    def _make(self, key: Key, body: Any, seq: int, place: Any) -> Lsa3:
        return Lsa3(key[0], key[1], self.id, body, seq)

    def _ident(self, kind: int, what: Any) -> IPv4Address:
        """Advertisements about networks are simply numbered, as an IPv6 network does not fit in their names."""
        if (kind, what) not in self._ids:
            used = [int(i) for (k, _), i in self._ids.items() if k == kind]
            self._ids[kind, what] = IPv4Address(max(used, default=0) + 1)
        return self._ids[kind, what]

    # --- our own advertisements --------------------------------------------
    def _wanted(self) -> dict[tuple[Any, Key], Any]:
        out: dict[tuple[Any, Key], Any] = {}
        zero = UNSPECIFIED
        for area in self.areas:
            ways: list[RouterLink] = []
            here: dict[IPv6Network, int] = {}  # what hangs on this router itself
            options = self._options(area)
            for link in self.links.values():
                if link.area != area:
                    continue
                cost, ident, chief = self.cost_of(link.iface), IPv4Address(link.number), link.chief
                if link.kind != "loopback":
                    out[link.iface, (LINK, ident, self.id)] = LinkBody(
                        link.settings.priority, link.ip, tuple(link.networks), options)
                if link.kind == "point-to-point":
                    ways += [RouterLink(P2P, cost, link.number, n.number, n.id) for n in link.full]
                elif chief and link.kind == "broadcast":
                    ways.append(RouterLink(TRANSIT, cost, link.number, chief[1], chief[0]))
                    if link.state == "DR":
                        full = {n.id for n in link.full}
                        about = NETWORK, ident, self.id
                        out[area, about] = NetworkBody((self.id, *sorted(full)), options)
                        shared = dict.fromkeys([*link.networks, *(
                            n for e in link.db.values() if e.lsa.kind == LINK and e.lsa.router in full
                            and self.age(e) < MAX_AGE for n in e.lsa.body.networks if not n.is_link_local)], 0)
                        if shared:
                            out[area, (PREFIXES, ident, self.id)] = PrefixesBody(about, tuple(shared.items()))
                    continue
                for network in link.networks:
                    here.setdefault(network, 0 if network.prefixlen == 128 else cost)
            me = ROUTER, zero, self.id
            out[area, me] = RouterBody(tuple(ways), self.is_border, self.is_asbr, options)
            if here:
                out[area, (PREFIXES, zero, self.id)] = PrefixesBody(me, tuple(here.items()))
            if self.is_border:
                out.update({(area, key): body for key, body in self._summaries(area)})
        for network, facts in self._externals().items():
            key, body = self._external(network, set(), *facts)
            out[None, key] = body
        return out

    def _summary(self, network: IPv6Network, cost: int, used: set) -> tuple[Key, Any]:
        return (SUMMARY, self._ident(SUMMARY, network), self.id), SummaryBody(network, cost)

    def _asbr_summary(self, router: IPv4Address, cost: int) -> tuple[Key, Any]:
        return (ASBR, self._ident(ASBR, router), self.id), AsbrBody(router, cost)

    @staticmethod
    def _asbr_in(lsa: Lsa3) -> IPv4Address:
        return lsa.body.router

    def _external(self, network: IPv6Network, used: set, cost: int, type2: bool, forward: Any = None,
                  tag: int = 0) -> tuple[Key, Any]:
        return (EXTERNAL, self._ident(EXTERNAL, network), self.id), ExternalBody(network, cost, type2, UNSPECIFIED6, tag)

    def _ours(self) -> set:
        return {a.network for link in self.links.values() for a in link.iface.v6.addresses if a.state == "preferred"}

    # --- shortest paths ----------------------------------------------------
    def _leaves(self, live: dict[Key, Lsa3], tree: dict[Key, tuple[int, frozenset]]) -> Iterable[tuple]:
        for lsa in live.values():
            if lsa.kind != PREFIXES or lsa.body.about not in tree or lsa.body.about[2] != lsa.router:
                continue
            dist, hops = tree[lsa.body.about]
            for network, cost in lsa.body.networks:
                yield network, dist + cost, hops

    def _ways(self, live: dict[Key, Lsa3], shared: dict, key: Key) -> Iterable[tuple[Key, int, Any]]:
        body = live[key].body
        if key[0] == NETWORK:
            yield from (((ROUTER, UNSPECIFIED, r), 0, None) for r in body.routers)
            return
        for k in body.links:
            if k.kind in (P2P, TRANSIT):
                yield ((ROUTER, UNSPECIFIED, k.id) if k.kind == P2P else (NETWORK, IPv4Address(k.other), k.id)), k.cost, k

    def _start(self, link: RouterLink) -> tuple[Link | None, Neighbor | None]:
        own = next((mine for mine in self.links.values() if mine.number == link.number), None)
        return own, own.neighbors.get(link.id) if own and link.kind == P2P else None

    def _there(self, live: dict[Key, Lsa3], shared: dict, key: Key, to: Key, iface: "Interface") -> list[Any]:
        link = self.links.get(iface)
        if link is None:
            return []
        n = link.neighbors.get(to[2])
        return [n.ip] if n else [e.lsa.body.ip for e in link.db.values() if e.lsa.kind == LINK and e.lsa.router == to[2]]
