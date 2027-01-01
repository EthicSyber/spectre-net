"""OSPF version 2 (RFC 2328): routers tell each other about their links and each works out the shortest paths.

``Ospf`` is one router's process. It finds neighbours with hellos, copies the
link-state database from them, floods every change and turns the database into
routes with Dijkstra's algorithm.
"""
from __future__ import annotations

import heapq
from dataclasses import dataclass, field, replace
from ipaddress import IPv4Address, IPv4Network
from typing import TYPE_CHECKING, Any, Iterable

from .addresses import UNSPECIFIED
from .clock import Timer
from .errors import ConfigurationError, NetworkError, PacketDecodeError
from .interfaces import Loopback
from .packets import IPv4
from .packets.ospf import (ALL_DR, ALL_SPF, ASBR, EXTERNAL, FIRST_SEQ, INFINITY, MAX_AGE, NETWORK, OPTION_E, OSPF, P2P,
                           ROUTER, STUB, SUMMARY, TRANSIT, Ack, Description, ExternalBody, Hello, Key, Lsa, LsaHeader,
                           NetworkBody, OspfPacket, Request, RouterBody, RouterLink, SummaryBody, Update)
from .routing import Route

if TYPE_CHECKING:
    from .devices import CiscoDevice
    from .interfaces import Interface, OspfSettings

BACKBONE = IPv4Address("0.0.0.0")
DOWN, INIT, TWO_WAY, EX_START, EXCHANGE, LOADING, FULL = range(7)
STATES = ("DOWN", "INIT", "2WAY", "EXSTART", "EXCHANGE", "LOADING", "FULL")
RETRANSMIT, REFRESH = 5.0, 1800
MIN_INTERVAL, MIN_ARRIVAL = 5.0, 1.0  # how often one advertisement may change
SPF_DELAY = 5.0  # as on classic IOS: wait a little, since bad news rarely comes alone
PACING, ACK_DELAY = 0.033, 1.0
SOURCES = {"connected": "C", "static": "S", "bgp": "B"}


@dataclass
class Neighbor:
    link: "Link"
    id: IPv4Address
    ip: IPv4Address
    priority: int = 1
    dr: IPv4Address = UNSPECIFIED
    bdr: IPv4Address = UNSPECIFIED
    state: int = DOWN
    expires: float = 0.0
    since: float = 0.0
    leading: bool = False  # this router sets the pace of the exchange
    dd_seq: int = 0
    summary: list[LsaHeader] = field(default_factory=list)
    sent: Description | None = None
    received: Description | None = None
    requests: dict[Key, LsaHeader] = field(default_factory=dict)
    unacked: dict[Key, LsaHeader] = field(default_factory=dict)
    timers: dict[str, Timer] = field(default_factory=dict)
    number: int = 0  # the neighbour's own number for its interface, in version 3

    @property
    def name(self) -> IPv4Address:
        """How a network's designated router is named: by its address, or by its router ID in version 3."""
        return self.id if self.link.by_id else self.ip

    def stop(self, *names: str) -> None:
        for name in names or tuple(self.timers):
            timer = self.timers.pop(name, None)
            if timer:
                timer.cancel()

    def clear(self) -> None:
        """Forget the exchange, not the neighbour."""
        self.stop("exchange", "request", "retransmit")
        self.summary, self.sent, self.received = [], None, None
        self.requests.clear()
        self.unacked.clear()


@dataclass
class Link:
    """One interface that takes part. ``state`` is Loopback, P2P, Waiting, DROther, BDR or DR."""

    iface: "Interface"
    area: IPv4Address
    kind: str  # "loopback", "point-to-point" or "broadcast"
    ip: IPv4Address
    network: IPv4Network
    passive: bool = False
    state: str = "Waiting"
    dr: IPv4Address = UNSPECIFIED
    bdr: IPv4Address = UNSPECIFIED
    neighbors: dict[IPv4Address, Neighbor] = field(default_factory=dict)
    queue: dict[Key, None] = field(default_factory=dict)
    acks: dict[Key, LsaHeader] = field(default_factory=dict)
    timers: dict[str, Timer] = field(default_factory=dict)

    by_id = False

    @property
    def name(self) -> IPv4Address:
        return self.ip

    @property
    def settings(self) -> "OspfSettings":
        return self.iface.ospf

    @property
    def hello(self) -> int:
        return self.settings.hello or 10

    @property
    def dead(self) -> int:
        return self.settings.dead or 4 * self.hello

    @property
    def full(self) -> list[Neighbor]:
        return [n for n in self.neighbors.values() if n.state == FULL]

    def close_to(self, n: Neighbor) -> bool:
        """Whether to swap databases with this neighbour, or only know of it."""
        return self.kind == "point-to-point" or self.state in ("DR", "BDR") or n.name in (self.dr, self.bdr)


@dataclass
class Entry:
    lsa: Lsa
    header: LsaHeader
    at: float


@dataclass(frozen=True)
class Path:
    """``hops`` are the ways out: an interface and the next router, or None on a network we are on ourselves."""

    kind: str  # "O", "O IA", "O E1" or "O E2"
    cost: int
    hops: frozenset
    area: IPv4Address | None = None
    inner: int = 0  # the cost to the router that brought in an E2 route


@dataclass
class Imported:
    """"redistribute": routes to bring in from elsewhere."""

    metric: int | None = None
    type2: bool = True
    subnets: bool = False
    route_map: str = ""  # chooses among them


def classful(network: IPv4Network) -> bool:
    first = int(network.network_address) >> 24
    return network.prefixlen == (8 if first < 128 else 16 if first < 192 else 24)


class Ospf:
    """One router's process. Version 3 (``ospf3``) changes what the methods under "what version 3 does differently" do."""

    protocol = "ospf"  # its name in the routing table
    groups: tuple = (ALL_SPF, ALL_DR)
    room = 48, 52  # what the headers take from an update and from a description
    ROUTER, NETWORK, SUMMARY, ASBR, EXTERNAL = ROUTER, NETWORK, SUMMARY, ASBR, EXTERNAL
    Hello, Description, Request, Update, Ack = Hello, Description, Request, Update, Ack
    everywhere: Any = IPv4Network("0.0.0.0/0")

    def __init__(self, device: "CiscoDevice", number: int = 1) -> None:
        self.device, self.number = device, number
        self.configured_id: IPv4Address | None = None
        self.id: IPv4Address | None = None
        self.networks: list[tuple[IPv4Network, IPv4Address]] = []
        self.stubs: dict[IPv4Address, bool] = {}  # stub areas; True when they get no summaries either
        self.passive: set[str] = set()
        self.passive_default = False
        self.reference = 100  # the bandwidth in Mbit/s that costs 1
        self.distance, self.external_distance = device.style.ospf, device.style.ospf_external
        self.redistribute: dict[str, Imported] = {}
        self.default: Imported | None = None  # "default-information originate"
        self.default_always = False
        self.links: dict["Interface", Link] = {}
        self.areas: dict[IPv4Address, dict[Key, Entry]] = {}
        self.external: dict[Key, Entry] = {}
        self.table: dict[IPv4Network, Path] = {}
        self.borders: dict[tuple[IPv4Address, IPv4Address], Path] = {}  # by area and router
        self.asbrs: dict[IPv4Address, Path] = {}
        self.spf_runs = 0
        self._changed: dict[tuple[IPv4Address | None, Key], float] = {}  # when we last changed each of our own
        self._force: set[tuple[IPv4Address | None, Key]] = set()
        self._timers: dict[str, Timer] = {}
        self._sequence = 0
        self._listen(True)

    # --- running -----------------------------------------------------------
    @property
    def now(self) -> float:
        return self.device.clock.now

    def _later(self, name: str, seconds: float, action: Any) -> None:
        if name not in self._timers or not self._timers[name].active:
            self._timers[name] = self.device.clock.after(seconds, action, background=True)

    def area_of(self, iface: "Interface") -> IPv4Address | None:
        if iface.ip is None:
            return None
        if iface.ospf.area is not None:
            return iface.ospf.area
        found = [(n, a) for n, a in self.networks if iface.ip in n]
        return max(found, key=lambda f: f[0].prefixlen)[1] if found else None

    def _others(self, link: "Link") -> "set[Any]":
        """The networks of more addresses on the same interface. Nobody is looked for there, but others hear of them."""
        every = link.iface.ospf.area is not None
        return {a.network for a in link.iface.secondary if every or any(a.ip in n for n, _ in self.networks)} - {link.network}

    def is_passive(self, iface: "Interface") -> bool:
        return (iface.name in self.passive) != self.passive_default

    def kind_of(self, iface: "Interface") -> str:
        chosen = self.settings(iface).network
        if isinstance(iface, Loopback) and chosen != "point-to-point":
            return "loopback"
        return chosen or ("point-to-point" if iface.point_to_point else "broadcast")

    def cost_of(self, iface: "Interface") -> int:
        if self.settings(iface).cost:
            return self.settings(iface).cost
        if isinstance(iface, Loopback):
            return 1
        return min(65535, max(1, self.reference * 1_000_000 // getattr(iface, "speed", iface.bandwidth)))

    def sync(self) -> None:
        """Call after any change of addresses, interfaces or settings."""
        if not self.device.network:
            return
        if self.id is None:
            self.id = self.configured_id or self._pick_id()
        wanted: "dict[Interface, Link]" = {}
        for iface in self.device.interfaces.values():
            area = self.area_of(iface)
            if self.id and iface.is_up and area is not None:
                link = self._link(iface, area)
                if link:
                    wanted[iface] = link
        for iface, link in list(self.links.items()):
            new = wanted.get(iface)
            if not new or (new.area, new.kind, new.ip, new.network, new.passive) != (
                    link.area, link.kind, link.ip, link.network, link.passive):
                self._close(link, "Interface down or detached")
        for iface, link in wanted.items():
            if iface not in self.links:
                self._open(link)
        areas = {link.area for link in self.links.values()}
        for area in [a for a in self.areas if a not in areas]:
            del self.areas[area]
        if self.links:
            self._later("age", 60.0, self._tick)
            self.refresh()
        elif self.routing.learned.get(self.protocol):
            self._spf()

    def _pick_id(self) -> IPv4Address | None:
        up = [i for i in self.device.stack.interfaces if i.is_up]
        ips = [i.ip for i in up if isinstance(i, Loopback)] or [i.ip for i in up]
        return max(ips, default=None)

    def reset(self) -> None:
        """Lose everything a power cut would lose."""
        for link in list(self.links.values()):
            self._close(link, "", quiet=True)
        for timer in self._timers.values():
            timer.cancel()
        self._timers.clear()
        self.areas.clear()
        self.external.clear()
        self._changed.clear()
        self._force.clear()
        self.table, self.borders, self.asbrs = {}, {}, {}
        self.id = None
        self.routing.learn(self.protocol, [])

    def restart(self) -> None:
        """"clear ip ospf process"."""
        self._goodbye()
        self.reset()
        self.sync()

    def close(self) -> None:
        self._goodbye()
        self.reset()
        self._listen(False)

    def _goodbye(self) -> None:
        for link in self.links.values():
            link.neighbors, known = {}, link.neighbors
            self._send_hello(link)
            link.neighbors = known

    def _open(self, link: Link) -> None:
        self.links[link.iface] = link
        self.areas.setdefault(link.area, {})
        link.state = {"loopback": "Loopback", "point-to-point": "P2P"}.get(link.kind, "Waiting")
        if link.kind == "loopback":
            return
        if link.passive:
            self._elect(link)
            return
        if link.kind == "broadcast":
            link.timers["wait"] = self.device.clock.after(link.dead, self._elect, link, background=True)
        self._hello_round(link)

    def _close(self, link: Link, reason: str, quiet: bool = False) -> None:
        for n in list(link.neighbors.values()):
            self._lose(n, reason, quiet, elect=False)
        for timer in link.timers.values():
            timer.cancel()
        del self.links[link.iface]

    # --- what version 3 does differently -----------------------------------
    @property
    def routing(self) -> Any:
        """The routing table it fills."""
        return self.device.stack

    @staticmethod
    def settings(iface: "Interface") -> "OspfSettings":
        return iface.ospf

    def _listen(self, on: bool) -> None:
        stack = self.device.stack
        if on:
            stack.protocols[OSPF] = self._receive
            stack.groups |= set(self.groups)
        else:
            stack.protocols.pop(OSPF, None)
            stack.groups -= set(self.groups)

    def _link(self, iface: "Interface", area: IPv4Address) -> Link | None:
        return Link(iface, area, self.kind_of(iface), iface.ip, iface.address.network, self.is_passive(iface))

    def _packet(self, link: Link, message: Any, dst: Any) -> bytes:
        return OspfPacket(self.id, link.area, message).encode()

    def _read(self, packet: Any) -> OspfPacket:
        return OspfPacket.decode(packet.payload)

    def _stranger(self, packet: Any, link: Link) -> bool:
        """A sender that does not belong on this link."""
        return link.kind != "point-to-point" and packet.src not in link.network

    def _agree(self, link: Link, hello: Any) -> Iterable[tuple[str, int, int]]:
        """What both ends have to set alike: its name, here and there."""
        if link.kind != "point-to-point":
            yield "mask", link.network.prefixlen, hello.prefix

    def _make_hello(self, link: Link) -> Any:
        return Hello(link.network.prefixlen, link.hello, link.dead, link.settings.priority, link.dr, link.bdr,
                     tuple(link.neighbors), self._options(link.area))

    def _place(self, link: Link, kind: int) -> Any:
        """How far an advertisement of this kind travels: None for everywhere, or the area."""
        return None if kind == self.EXTERNAL else link.area

    def _reaches(self, link: Link, place: Any) -> bool:
        return link.area == place if place is not None else link.area not in self.stubs

    def _stores(self) -> list[tuple[Any, dict[Key, Entry]]]:
        """Every part of the database, by how far it travels."""
        return [*self.areas.items(), (None, self.external)]

    def _make(self, key: Key, body: Any, seq: int, place: Any) -> Lsa:
        return Lsa(key[0], key[1], self.id, body, seq, 0, OPTION_E if place is None else self._options(place))

    def _summary(self, network: Any, cost: int, used: set) -> tuple[Key, Any]:
        return (SUMMARY, self._name(network, used), self.id), SummaryBody(network.prefixlen, cost)

    def _asbr_summary(self, router: IPv4Address, cost: int) -> tuple[Key, Any]:
        return (ASBR, router, self.id), SummaryBody(0, cost)

    @staticmethod
    def _asbr_in(lsa: Lsa) -> IPv4Address:
        """The router that an advertisement about a distant border router is about."""
        return lsa.id

    def _external(self, network: Any, used: set, *body: Any) -> tuple[Key, Any]:
        return (EXTERNAL, self._name(network, used), self.id), ExternalBody(network.prefixlen, *body)

    def _ours(self) -> set:
        """The networks this router is on itself."""
        return {link.network for link in self.links.values()}

    def _leaves(self, live: dict[Key, Lsa], tree: dict[Key, tuple[int, frozenset]]) -> Iterable[tuple]:
        """The networks that hang on each router and shared network of the tree: network, cost, ways there."""
        for vertex, (dist, hops) in tree.items():
            lsa = live[vertex]
            if lsa.kind == NETWORK:
                yield lsa.network, dist, hops
                continue
            for k in lsa.body.links:
                if k.kind == STUB:
                    yield IPv4Network((k.id, str(k.data)), strict=False), dist + k.cost, hops

    def _ways(self, live: dict[Key, Lsa], shared: dict, key: Key) -> Iterable[tuple[Key, int, Any]]:
        """Where one can go from a router or a shared network, at what cost, and over which link."""
        lsa = live[key]
        if lsa.kind == self.NETWORK:
            yield from (((self.ROUTER, r, r), 0, None) for r in lsa.body.routers)
            return
        for k in lsa.body.links:
            to = (self.ROUTER, k.id, k.id) if k.kind == P2P else shared.get(k.id) if k.kind == TRANSIT else None
            if to:
                yield to, k.cost, k

    def _start(self, link: Any) -> tuple[Link | None, Neighbor | None]:
        """For one of our own links in the database: what it is here, and who is at the other end."""
        own = next((mine for mine in self.links.values() if mine.ip == link.data), None)
        return own, own.neighbors.get(link.id) if own and link.kind == P2P else None

    def _there(self, live: dict[Key, Lsa], shared: dict, key: Key, to: Key, iface: "Interface") -> list[Any]:
        """The addresses of a router on a shared network."""
        return [k.data for k in live[to].body.links if k.kind == TRANSIT and shared.get(k.id) == key]

    # --- sending -----------------------------------------------------------
    def _send(self, link: Link, message: Any, dst: Any) -> None:
        try:
            self.device.stack.send(OSPF, self._packet(link, message, dst), dst, src=link.ip, ttl=1, interface=link.iface, dscp=48)
        except NetworkError as exc:
            self.device.stack.drop(str(exc), dst=dst)

    def _to(self, n: Neighbor) -> IPv4Address:
        return self.groups[0] if n.link.kind == "point-to-point" else n.ip

    def _group(self, link: Link) -> IPv4Address:
        return self.groups[link.state not in ("P2P", "DR", "BDR")]

    def _options(self, area: IPv4Address) -> int:
        return 0 if area in self.stubs else OPTION_E

    def _hello_round(self, link: Link) -> None:
        self._send_hello(link)
        link.timers["hello"] = self.device.clock.after(link.hello, self._hello_round, link, background=True)

    def _send_hello(self, link: Link) -> None:
        if link.passive or link.kind == "loopback" or not link.iface.is_up:
            return
        self._send(link, self._make_hello(link), self.groups[0])

    def _updates(self, link: Link, keys: Iterable[Key], dst: IPv4Address) -> None:
        """Send advertisements from the database, as many packets as it takes."""
        batch, size = [], 0
        for key in keys:
            entry = self._find(link, key)
            if entry is None:
                continue
            lsa = replace(entry.lsa, age=min(self.age(entry) + 1, MAX_AGE))
            if batch and size + entry.header.size > link.iface.mtu - self.room[0]:
                self._send(link, self.Update(tuple(batch)), dst)
                batch, size = [], 0
            batch.append(lsa)
            size += entry.header.size
        if batch:
            self._send(link, self.Update(tuple(batch)), dst)

    # --- receiving ---------------------------------------------------------
    def _receive(self, packet: IPv4, iface: "Interface | None") -> None:
        link = self.links.get(iface)
        if not link or link.passive or link.kind == "loopback" or packet.src == link.ip:
            return
        if packet.dst == self.groups[1] and link.state not in ("DR", "BDR"):
            return
        try:
            ospf = self._read(packet)
        except PacketDecodeError as exc:
            self.device.stack.drop(str(exc), packet)
            return
        if self._stranger(packet, link):
            return
        if ospf.area != link.area:
            self._mismatch(link, packet.src, f"area {ospf.area} there, {link.area} here")
            return
        if ospf.router == self.id:
            self.device.emit("ospf.duplicate_id", interface=iface.name, ip=packet.src, id=self.id)
            return
        message = ospf.message
        if isinstance(message, self.Hello):
            self._hello(link, ospf.router, packet.src, message)
            return
        n = link.neighbors.get(ospf.router)
        if not n:
            return
        if isinstance(message, self.Description):
            self._description(n, message)
        elif n.state < EXCHANGE:
            return
        elif isinstance(message, self.Request):
            keys = [k for k in message.keys if self._find(link, k)]
            if len(keys) < len(message.keys):
                self._start_over(n)
            else:
                self._updates(link, keys, self._to(n))
        elif isinstance(message, self.Update):
            for lsa in message.lsas:
                self._advertisement(n, lsa)
            self._requested(n)
        else:
            for header in message.headers:
                held = n.unacked.get(header.key)
                if held and header.newer_than(held) == 0:
                    del n.unacked[header.key]
            self._reap()

    def _mismatch(self, link: Link, ip: IPv4Address, why: str) -> None:
        self.device.emit("ospf.mismatch", interface=link.iface.name, ip=ip, reason=why)

    # --- hellos and neighbours ---------------------------------------------
    def _hello(self, link: Link, router: IPv4Address, ip: IPv4Address, hello: Hello) -> None:
        for name, mine, theirs in (
            ("hello interval", link.hello, hello.interval),
            ("dead interval", link.dead, hello.dead),
            *self._agree(link, hello),
            ("stub area setting", self._options(link.area) & OPTION_E, hello.options & OPTION_E),
        ):
            if mine != theirs:
                self._mismatch(link, ip, f"{name} {theirs} there, {mine} here")
                return
        n = link.neighbors.get(router)
        fresh = n is None
        if fresh:
            n = link.neighbors[router] = Neighbor(link, router, ip, hello.priority, hello.dr, hello.bdr)
            self._state(n, INIT, "Hello")
        n.stop("dead")
        n.expires = self.now + link.dead
        n.timers["dead"] = self.device.clock.after(link.dead, self._lose, n, "Dead timer expired", background=True)
        before = (n.priority, n.dr == n.name, n.bdr == n.name)
        n.ip, n.priority, n.dr, n.bdr = ip, hello.priority, hello.dr, hello.bdr
        n.number = getattr(hello, "number", 0)
        if self.id not in hello.neighbors:
            if n.state >= TWO_WAY:
                n.clear()
                self._state(n, INIT, "1-Way")
                self._neighbors_changed(link)
                self.refresh()
            return
        arrived = n.state == INIT
        if arrived:
            self._state(n, TWO_WAY, "2-Way Received")
        if link.state == "Waiting":
            if n.bdr == n.name or n.dr == n.name and n.bdr == UNSPECIFIED:
                self._elect(link)  # somebody already holds the posts, so there is nothing to wait for
        elif arrived or before != (n.priority, n.dr == n.name, n.bdr == n.name):
            self._neighbors_changed(link)
        self._consider(n)

    def _neighbors_changed(self, link: Link) -> None:
        if link.kind == "broadcast" and link.state != "Waiting" and link.iface in self.links:
            self._elect(link)

    def _state(self, n: Neighbor, state: int, reason: str) -> None:
        if state != n.state:
            old, n.state, n.since = n.state, state, self.now
            self.device.emit("ospf.neighbor", interface=n.link.iface.name, id=n.id, ip=n.ip, old=STATES[old],
                             new=STATES[state], reason=reason, process=self.number)

    def _lose(self, n: Neighbor, reason: str, quiet: bool = False, elect: bool = True) -> None:
        n.clear()
        n.stop()
        if n.link.neighbors.get(n.id) is n:
            del n.link.neighbors[n.id]
        was = n.state
        if quiet:
            return
        self._state(n, DOWN, reason)
        if elect:
            if was >= TWO_WAY:
                self._neighbors_changed(n.link)
            self.refresh()
            self._reap()

    def _elect(self, link: Link) -> None:
        """Choose who speaks for a shared network: the designated router and its backup (RFC 2328, 9.4)."""
        if link.kind != "broadcast":
            return
        timer = link.timers.pop("wait", None)
        if timer:
            timer.cancel()
        mine, others = link.settings.priority, [n for n in link.neighbors.values()
                                                  if n.state >= TWO_WAY and n.priority > 0]
        before = link.dr, link.bdr, link.state

        def choose(dr: IPv4Address, bdr: IPv4Address) -> tuple[IPv4Address, IPv4Address]:
            routers = [(n.priority, int(n.id), n.name, n.dr == n.name, n.bdr == n.name) for n in others]
            if mine > 0:
                routers.append((mine, int(self.id), link.name, dr == link.name, bdr == link.name))
            rest = [r for r in routers if not r[3]]
            backup = max([r for r in rest if r[4]] or rest, default=None)
            chief = max([r for r in routers if r[3]], default=None) or backup
            return chief[2] if chief else UNSPECIFIED, backup[2] if backup else UNSPECIFIED

        dr, bdr = choose(link.dr, link.bdr)
        roles = (link.dr == link.name, link.bdr == link.name)
        if (dr == link.name, bdr == link.name) != roles:
            dr, bdr = choose(dr, bdr if bdr != dr else UNSPECIFIED)
        if bdr == dr:
            bdr = UNSPECIFIED
        link.dr, link.bdr = dr, bdr
        link.state = "DR" if dr == link.name else "BDR" if bdr == link.name else "DROther"
        if before != (link.dr, link.bdr, link.state):
            self.device.emit("ospf.elected", interface=link.iface.name, dr=dr, bdr=bdr, state=link.state)
            for n in list(link.neighbors.values()):
                self._consider(n)
            self.refresh()

    def _consider(self, n: Neighbor) -> None:
        """Start or stop swapping databases with a neighbour."""
        close = n.link.close_to(n) and n.link.state != "Waiting"
        if n.state == TWO_WAY and close:
            self._begin_exchange(n, "AdjOK?")
        elif n.state > TWO_WAY and not close:
            n.clear()
            self._state(n, TWO_WAY, "AdjOK?")

    # --- the database exchange ---------------------------------------------
    def _begin_exchange(self, n: Neighbor, reason: str) -> None:
        n.clear()
        self._state(n, EX_START, reason)
        self._sequence += 1
        n.leading, n.dd_seq = True, int(self.now) * 16 + self._sequence
        n.sent = self.Description(n.link.iface.mtu, n.dd_seq, True, True, True, (), self._options(n.link.area))
        self._repeat_description(n)

    def _start_over(self, n: Neighbor) -> None:
        self._begin_exchange(n, "SeqNumberMismatch")
        self.refresh()

    def _repeat_description(self, n: Neighbor) -> None:
        self._send(n.link, n.sent, self._to(n))
        n.stop("exchange")
        if n.leading:
            n.timers["exchange"] = self.device.clock.after(RETRANSMIT, self._repeat_description, n, background=True)

    def _describe(self, n: Neighbor) -> None:
        """Send the next part of the list of what is in the database."""
        room = max(1, (n.link.iface.mtu - self.room[1]) // 20)
        part, n.summary = n.summary[:room], n.summary[room:]
        n.sent = self.Description(n.link.iface.mtu, n.dd_seq, False, bool(n.summary), n.leading, tuple(part),
                             self._options(n.link.area))
        self._repeat_description(n)

    def _negotiated(self, n: Neighbor) -> None:
        self._state(n, EXCHANGE, "NegotiationDone")
        entries = [entry for place, db in self._stores() if self._reaches(n.link, place) for entry in db.values()]
        for entry in entries:
            if self.age(entry) >= MAX_AGE:
                self._owe(n, entry.header)
            else:
                n.summary.append(replace(entry.header, age=self.age(entry)))

    def _description(self, n: Neighbor, m: Description) -> None:
        if m.mtu > n.link.iface.mtu and not n.link.settings.mtu_ignore:
            self._mismatch(n.link, n.ip, f"MTU {m.mtu} there, {n.link.iface.mtu} here")
            return
        if n.state == INIT:
            self._state(n, TWO_WAY, "2-Way Received")
            self._neighbors_changed(n.link)
            self._consider(n)
        if n.state < EX_START:
            return
        if n.state == EX_START:
            if m.init and m.more and m.master and not m.headers and n.id > self.id:
                n.leading, n.dd_seq = False, m.seq
                n.stop("exchange")
                self._negotiated(n)
                n.received = m
                self._describe(n)
            elif not m.init and not m.master and m.seq == n.dd_seq and n.id < self.id:
                self._negotiated(n)
                self._next_part(n, m)
            return
        old = n.received
        if old and (old.init, old.more, old.master, old.seq) == (m.init, m.more, m.master, m.seq):
            if not n.leading:
                self._send(n.link, n.sent, self._to(n))  # our answer was lost
            return
        right = n.dd_seq if n.leading else n.dd_seq + 1
        if n.state != EXCHANGE or m.init or m.master == n.leading or m.seq != right:
            self._start_over(n)
            return
        self._next_part(n, m)

    def _next_part(self, n: Neighbor, m: Description) -> None:
        n.received = m
        for header in m.headers:
            held = self._find(n.link, header.key)
            if not held or header.newer_than(replace(held.header, age=self.age(held))) > 0:
                n.requests[header.key] = header
        if n.leading:
            n.dd_seq += 1
            if not m.more and not n.sent.more and not n.sent.init:
                self._exchanged(n)
            else:
                self._describe(n)
        else:
            n.dd_seq = m.seq
            self._describe(n)
            if not m.more and not n.sent.more:
                self._exchanged(n)

    def _exchanged(self, n: Neighbor) -> None:
        n.stop("exchange")
        self._state(n, LOADING, "Exchange Done")
        self._ask(n)
        self._requested(n)

    def _ask(self, n: Neighbor) -> None:
        """Ask for the advertisements we lack, until we have them all."""
        n.stop("request")
        if n.requests:
            self._send(n.link, self.Request(tuple(list(n.requests)[:100])), self._to(n))
            n.timers["request"] = self.device.clock.after(RETRANSMIT, self._ask, n, background=True)
        else:  # another neighbour may have told us meanwhile
            self._requested(n)

    def _requested(self, n: Neighbor) -> None:
        if n.state == LOADING and not n.requests:
            n.stop("request")
            self._state(n, FULL, "Loading Done")
            self.refresh()

    # --- the database ------------------------------------------------------
    def _db(self, place: Any) -> dict[Key, Entry]:
        return self.external if place is None else self.areas.setdefault(place, {})

    def _find(self, link: Link, key: Key) -> Entry | None:
        return self._db(self._place(link, key[0])).get(key)

    def age(self, entry: Entry) -> int:
        return min(MAX_AGE, entry.lsa.age + int(self.now - entry.at)) if entry.lsa.age < MAX_AGE else MAX_AGE

    def _install(self, area: IPv4Address | None, lsa: Lsa) -> Entry:
        db = self._db(area)
        old = db.get(lsa.key)
        db[lsa.key] = entry = Entry(lsa, lsa.header, self.now)
        if not old or old.lsa.body != lsa.body or (old.lsa.age >= MAX_AGE) != (lsa.age >= MAX_AGE):
            self._later("spf", SPF_DELAY, self._spf)
        return entry

    def _owe(self, n: Neighbor, header: LsaHeader) -> None:
        """Remember that a neighbour has not confirmed an advertisement yet."""
        n.unacked[header.key] = header
        if "retransmit" not in n.timers:
            n.timers["retransmit"] = self.device.clock.after(RETRANSMIT, self._resend, n, background=True)

    def _resend(self, n: Neighbor) -> None:
        n.timers.pop("retransmit", None)
        if n.unacked:
            self._updates(n.link, list(n.unacked), self._to(n))
            n.timers["retransmit"] = self.device.clock.after(RETRANSMIT, self._resend, n, background=True)

    def _flood(self, area: IPv4Address | None, entry: Entry, source: Neighbor | None = None) -> bool:
        """Pass news on to everyone but its source. True when it also went back where it came from."""
        back, key = False, entry.header.key
        for link in self.links.values():
            if not self._reaches(link, area):
                continue
            told = False
            for n in link.neighbors.values():
                if n.state < EXCHANGE:
                    continue
                wanted = n.requests.get(key)
                if wanted:
                    order = entry.header.newer_than(wanted)
                    if order < 0:
                        continue
                    del n.requests[key]
                    if order == 0:
                        continue
                if n is not source:
                    self._owe(n, entry.header)
                    told = True
            if not told:
                continue
            if source and source.link is link:
                if source.name in (link.dr, link.bdr) or link.state == "BDR":
                    continue
                back = True
            link.queue[key] = None
            if "flood" not in link.timers:
                link.timers["flood"] = self.device.clock.after(PACING, self._send_queue, link, background=True)
        return back

    def _send_queue(self, link: Link) -> None:
        link.timers.pop("flood", None)
        keys, link.queue = list(link.queue), {}
        self._updates(link, keys, self._group(link))

    def _confirm(self, n: Neighbor, header: LsaHeader, now: bool = False) -> None:
        if now:
            self._send(n.link, self.Ack((header,)), self._to(n))
            return
        n.link.acks[header.key] = header
        if "ack" not in n.link.timers:
            n.link.timers["ack"] = self.device.clock.after(ACK_DELAY, self._send_acks, n.link, background=True)

    def _send_acks(self, link: Link) -> None:
        link.timers.pop("ack", None)
        headers, link.acks = list(link.acks.values()), {}
        for start in range(0, len(headers), 70):
            self._send(link, self.Ack(tuple(headers[start:start + 70])), self._group(link))

    def _advertisement(self, n: Neighbor, lsa: Lsa) -> None:
        """RFC 2328, 13: decide whether a received advertisement is news."""
        area, key = self._place(n.link, lsa.kind), lsa.key
        if not self._reaches(n.link, area):
            return
        header, held = lsa.header, self._find(n.link, key)
        if lsa.age >= MAX_AGE and not held and not any(
                m.state in (EXCHANGE, LOADING) for link in self.links.values() for m in link.neighbors.values()):
            self._confirm(n, header, now=True)
            return
        order = header.newer_than(replace(held.header, age=self.age(held))) if held else 1
        if order > 0:
            if held and lsa.router != self.id and self.now - held.at < MIN_ARRIVAL:
                return  # too soon; it will be sent again
            entry = self._install(area, lsa)
            for link in self.links.values():
                if area is None or self._reaches(link, area):  # a border router's own key is the same in every area
                    for m in link.neighbors.values():
                        m.unacked.pop(key, None)
            n.requests.pop(key, None)
            back = self._flood(area, entry, n)
            if not back and (n.link.state != "BDR" or n.name == n.link.dr):
                self._confirm(n, header)
            if lsa.router == self.id:  # an echo from before a restart, or somebody aged it out
                self._force.add((area, key))
                self.refresh()
            self._reap()
        elif key in n.requests:
            self._start_over(n)
        elif order == 0:
            if key in n.unacked:
                del n.unacked[key]
                if n.link.state == "BDR" and n.name == n.link.dr:
                    self._confirm(n, header)
            else:
                self._confirm(n, header, now=True)
        elif self.age(held) < MAX_AGE:
            self._updates(n.link, [key], self._to(n))

    def _reap(self) -> None:
        """Drop withdrawn advertisements once every neighbour knows."""
        neighbors = [n for link in self.links.values() for n in link.neighbors.values()]
        if any(n.state in (EXCHANGE, LOADING) for n in neighbors):
            return
        owed = {(self._place(n.link, key[0]), key) for n in neighbors for key in n.unacked}
        for area, db in self._stores():
            for key in [k for k, e in db.items() if e.lsa.age >= MAX_AGE and (area, k) not in owed]:
                del db[key]

    def _tick(self) -> None:
        """Once a minute: renew our own advertisements and let abandoned ones go."""
        for area, db in self._stores():
            for key, entry in list(db.items()):
                if key[2] != self.id and entry.lsa.age < MAX_AGE <= self.age(entry):
                    self._flood(area, self._install(area, replace(entry.lsa, age=MAX_AGE)))
        self._reap()
        if self.links:
            self.refresh()
            self._timers["age"] = self.device.clock.after(60.0, self._tick, background=True)

    # --- our own advertisements --------------------------------------------
    def refresh(self) -> None:
        """Bring what we advertise in line with how things are."""
        if self.id is None or not self.device.powered:
            return
        wanted = self._wanted()
        for (area, key), body in wanted.items():
            self._originate(area, key, body)
        for area, db in self._stores():
            for key, entry in list(db.items()):
                if key[2] == self.id and (area, key) not in wanted and entry.lsa.age < MAX_AGE:
                    self._force.discard((area, key))
                    self._flood(area, self._install(area, replace(entry.lsa, age=MAX_AGE)))
        self._reap()

    def _originate(self, area: IPv4Address | None, key: Key, body: Any) -> None:
        place, old = (area, key), self._db(area).get(key)
        if old and old.lsa.body == body and self.age(old) < REFRESH and place not in self._force:
            return
        wait = self._changed.get(place, -MIN_INTERVAL) + MIN_INTERVAL - self.now
        if wait > 1e-6 and place not in self._force:
            self._later("originate", wait, self.refresh)
            return
        self._force.discard(place)
        self._changed[place] = self.now
        lsa = self._make(key, body, old.lsa.seq + 1 if old else FIRST_SEQ, area)
        for link in self.links.values():
            for n in link.neighbors.values():
                n.unacked.pop(key, None) if area is None or self._reaches(link, area) else None
        self._flood(area, self._install(area, lsa))

    @property
    def is_border(self) -> bool:
        return len(self.areas) > 1 and BACKBONE in self.areas

    @property
    def is_asbr(self) -> bool:
        return bool(self.redistribute or self.default)

    def _wanted(self) -> dict[tuple[IPv4Address | None, Key], Any]:
        out: dict[tuple[IPv4Address | None, Key], Any] = {}
        for area in self.areas:
            links: list[RouterLink] = []
            for link in self.links.values():
                if link.area != area:
                    continue
                cost, stub = self.cost_of(link.iface), True
                if link.kind == "loopback":
                    links.append(RouterLink(STUB, link.ip, IPv4Address("255.255.255.255"), cost))
                    others = self._others(link)
                    links += [RouterLink(STUB, more.ip, IPv4Address("255.255.255.255"), cost)
                              for more in link.iface.secondary if more.network in others]
                    continue
                if link.kind == "point-to-point":
                    links += [RouterLink(P2P, n.id, link.ip, cost) for n in link.full]
                elif link.state == "DR" and link.full or any(n.ip == link.dr for n in link.full):
                    links.append(RouterLink(TRANSIT, link.dr, link.ip, cost))
                    stub = False
                if stub:
                    links.append(RouterLink(STUB, link.network.network_address, link.network.netmask, cost))
                links += [RouterLink(STUB, net.network_address, net.netmask, cost) for net in self._others(link)]
                if link.state == "DR" and link.full:
                    out[area, (NETWORK, link.ip, self.id)] = NetworkBody(
                        link.network.prefixlen, (self.id, *sorted(n.id for n in link.full)))
            out[area, (ROUTER, self.id, self.id)] = RouterBody(tuple(links), self.is_border, self.is_asbr)
            if self.is_border:
                out.update({(area, key): body for key, body in self._summaries(area)})
        used: set[IPv4Address] = set()
        for network, facts in sorted(self._externals().items(), key=lambda e: e[0].prefixlen):
            key, body = self._external(network, used, *facts)
            out[None, key] = body
        return out

    @staticmethod
    def _name(network: IPv4Network, used: set[IPv4Address]) -> IPv4Address:
        """An ID for an advertisement: the network's address, or its last one if that is taken (RFC 2328, E)."""
        ident = network.network_address if network.network_address not in used else network.broadcast_address
        used.add(ident)
        return ident

    def _summaries(self, area: IPv4Address) -> Iterable[tuple[Key, SummaryBody]]:
        """What a border router tells one area about the others."""
        used: set[IPv4Address] = set()
        if area in self.stubs:
            yield self._summary(self.everywhere, 1, used)
            if self.stubs[area]:
                return
        for network, path in sorted(self.table.items(), key=lambda e: e[0].prefixlen):
            if path.area != area and (path.kind == "O" or path.kind == "O IA" and area != BACKBONE) \
                    and path.cost < INFINITY:
                yield self._summary(network, path.cost, used)
        if area not in self.stubs:
            for router, path in self.asbrs.items():
                if path.area != area and (path.kind == "O" or area != BACKBONE) and router != self.id:
                    yield self._asbr_summary(router, path.cost)

    def _externals(self) -> dict[Any, tuple]:
        """What to bring in from elsewhere: cost, kind, and the address and mark that go with it."""
        out: dict[Any, tuple] = {}
        if not self.is_asbr or all(area in self.stubs for area in self.areas):
            return out
        inside = self._ours()
        routes = self.routing.routes()
        for source, how in self.redistribute.items():
            metric = how.metric if how.metric is not None else 1 if source == "bgp" else 20
            for route in routes:
                if (
                    route.source == SOURCES[source]
                    and route.distance != 200
                    and route.network not in inside
                    and (route.network.prefixlen or self.device.os == "junos")  # elsewhere, the default route is separate
                    and (how.subnets or classful(route.network))
                    and (not how.route_map or self.device.policy.allows(how.route_map, route.network, source))
                ):
                    out[route.network] = metric, how.type2
        if self.default and (self.default_always or any(
                not r.network.prefixlen and not r.source.startswith("O") for r in routes)):
            out[self.everywhere] = (1 if self.default.metric is None else self.default.metric, self.default.type2,
                                    UNSPECIFIED, self.number)
        return out

    def routes_changed(self) -> None:
        if self.is_asbr and self.links:
            self._later("import", 0.1, self.refresh)

    # --- shortest paths ----------------------------------------------------
    def _spf(self) -> None:
        """Work out the routes again from the whole database (RFC 2328, 16)."""
        self.spf_runs += 1
        table: dict[IPv4Network, Path] = {}
        self.borders, self.asbrs = {}, {}

        def offer(where: dict, what: Any, new: Path) -> None:
            old = where.get(what)
            ranks = ("O", "O IA", "O E1", "O E2")
            if old:
                a, b = ((ranks.index(p.kind), p.cost, p.inner) for p in (old, new))
                if a < b:
                    return
                if a == b:
                    new = replace(old, hops=old.hops | new.hops)
            where[what] = new

        for area, db in self.areas.items():
            live = {k: e.lsa for k, e in db.items() if self.age(e) < MAX_AGE}
            tree = self._tree(live)
            for network, cost, hops in self._leaves(live, tree):
                offer(table, network, Path("O", cost, hops, area))
            for vertex, (dist, hops) in tree.items():
                lsa = live[vertex]
                if lsa.kind == self.NETWORK or lsa.router == self.id:
                    continue
                if lsa.body.border:
                    self.borders[area, lsa.router] = Path("O", dist, hops, area)
                if lsa.body.external:
                    offer(self.asbrs, lsa.router, Path("O", dist, hops, area))
        for area in [BACKBONE] if self.is_border else list(self.areas):
            for entry in self.areas[area].values():
                lsa, border = entry.lsa, self.borders.get((area, entry.lsa.router))
                if lsa.kind not in (self.SUMMARY, self.ASBR) or not border or self.age(entry) >= MAX_AGE \
                        or lsa.body.cost >= INFINITY:
                    continue
                path = Path("O IA", border.cost + lsa.body.cost, border.hops, area)
                if lsa.kind == self.SUMMARY:
                    offer(table, lsa.network, path)
                elif self._asbr_in(lsa) != self.id:
                    offer(self.asbrs, self._asbr_in(lsa), path)
        for entry in self.external.values():
            lsa = entry.lsa
            via = self.asbrs.get(lsa.router)
            if int(lsa.body.forward):
                inside = [n for n in table if lsa.body.forward in n and table[n].kind in ("O", "O IA")]
                via = table[max(inside, key=lambda n: n.prefixlen)] if inside else None
            if lsa.router == self.id or not via or self.age(entry) >= MAX_AGE or lsa.body.cost >= INFINITY:
                continue
            offer(table, lsa.network, Path("O E2", lsa.body.cost, via.hops, None, via.cost) if lsa.body.type2 else
                  Path("O E1", via.cost + lsa.body.cost, via.hops))
        self.table = table
        ours = self._ours()
        self.routing.learn(self.protocol, [
            Route(network, path.kind, hop, iface, self.external_distance if path.kind[2:3] == "E" else self.distance,
                  path.cost, self.now)
            for network, path in table.items() for iface, hop in sorted(path.hops, key=lambda h: (h[0].name, str(h[1])))
            if hop is not None and network not in ours])
        self.device.emit("ospf.routes", count=len(table))
        self.refresh()

    def _tree(self, live: dict[Key, Lsa]) -> dict[Key, tuple[int, frozenset]]:
        """Dijkstra's algorithm over one area's routers and shared networks."""
        root = next((key for key in live if key[0] == self.ROUTER and key[2] == self.id), None)
        if root is None:
            return {}
        shared = {lsa.id: key for key, lsa in live.items() if lsa.kind == self.NETWORK}

        def ways(key: Key) -> Iterable[tuple[Key, int, Any]]:
            return ((to, cost, link) for to, cost, link in self._ways(live, shared, key) if to in live)

        done: dict[Key, tuple[int, frozenset]] = {}
        best: dict[Key, tuple[int, frozenset]] = {root: (0, frozenset())}
        heap: list[tuple[int, int, Key]] = [(0, 1, root)]
        while heap:
            dist, _, key = heapq.heappop(heap)
            if key in done:
                continue
            done[key] = best[key]
            hops = best[key][1]
            for to, cost, link in ways(key):
                if to in done or not any(back == key for back, _, _ in ways(to)):
                    continue
                if key == root:
                    own, n = self._start(link)
                    if own is None:
                        continue
                    step = frozenset({(own.iface, n.ip if n else None)})
                elif live[key].kind == self.NETWORK and any(hop is None for _, hop in hops):
                    step = frozenset((iface, ip) for iface, hop in hops if hop is None
                                     for ip in self._there(live, shared, key, to, iface)) \
                        | frozenset(h for h in hops if h[1] is not None)
                else:
                    step = hops
                total = dist + cost
                old = best.get(to)
                if old is None or total < old[0]:
                    best[to] = total, step
                    heapq.heappush(heap, (total, to[0] != self.NETWORK, to))
                elif total == old[0]:
                    best[to] = total, old[1] | step
        return done

    # --- settings ----------------------------------------------------------
    def add_network(self, network: IPv4Network, area: IPv4Address) -> None:
        self.networks = [n for n in self.networks if n[0] != network] + [(network, area)]
        self.sync()

    def remove_network(self, network: IPv4Network, area: IPv4Address) -> None:
        if (network, area) not in self.networks:
            raise ConfigurationError("There is no such network statement")
        self.networks.remove((network, area))
        self.sync()

    def set_stub(self, area: IPv4Address, stub: bool, no_summary: bool = False) -> None:
        if area == BACKBONE:
            raise ConfigurationError("OSPF: Backbone can not be configured as stub area")
        before = area in self.stubs
        if stub:
            self.stubs[area] = no_summary
        else:
            self.stubs.pop(area, None)
        for link in [k for k in self.links.values() if k.area == area and before != stub]:
            self._close(link, "Interface down or detached")
        self.sync()
