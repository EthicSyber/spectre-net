"""BGP: how companies and internet providers tell each other which networks they can reach.

``Bgp`` is one router's process. Each ``Peer`` is a configured neighbour, spoken
to over a TCP connection (``Session``). The best way to each network is chosen
in the order real routers use, installed as a route and passed on.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network
from typing import TYPE_CHECKING, Any

from .addresses import IP, UNSPECIFIED, UNSPECIFIED6
from .clock import Timer
from .errors import ConfigurationError, NetworkError, PacketDecodeError, SpectreError
from .interfaces import Loopback
from .packets.bgp import (BGP_PORT, IGP, INCOMPLETE, Attributes, Keepalive, Net, Notification, Open, Update, chunks,
                          decode, encode, split)
from .routing import Route

if TYPE_CHECKING:
    from .devices import CiscoDevice
    from .interfaces import Interface
    from .tcp import TcpConnection

IDLE, CONNECT, ACTIVE, OPEN_SENT, OPEN_CONFIRM, ESTABLISHED = (
    "Idle", "Connect", "Active", "OpenSent", "OpenConfirm", "Established")
RETRY = 10.0
SCAN_DELAY = 5.0  # how long after a change in the routing table BGP looks at it again
SOURCES = {"connected": ("C",), "static": ("S",), "ospf": ("O", "O IA")}  # others from OSPF need more words


@dataclass(eq=False)
class Session:
    """One TCP connection to a peer. For a moment there can be two, when both sides call."""

    conn: "TcpConnection"
    called: bool  # we opened it
    state: str = OPEN_SENT
    buffer: bytearray = field(default_factory=bytearray)
    open: Open | None = None
    mine: frozenset[int] = frozenset()  # the IP versions we asked for
    hold: int = 0
    timers: dict[str, Timer] = field(default_factory=dict)

    def stop(self, *names: str) -> None:
        for name in names or tuple(self.timers):
            if name in self.timers:
                self.timers.pop(name).cancel()


@dataclass(eq=False, kw_only=True)
class Rules:
    """How routes of one IP version are treated on their way from and to a neighbour."""

    next_hop_self: bool = False
    client: bool = False  # "route-reflector-client"
    weight: int = 0
    default_originate: bool = False
    list_in: str = ""
    list_out: str = ""
    map_in: str = ""
    map_out: str = ""


@dataclass(eq=False)
class Peer(Rules):
    """A neighbour. Its own rules are those for IPv4, and ``six`` has those for IPv6."""

    ip: IP
    asn: int
    description: str = ""
    shutdown: bool = False
    source: "Interface | None" = None  # "update-source"
    multihop: int = 1
    families: set[int] = field(default_factory=lambda: {4})  # "activate": the IP versions to talk about
    six: Rules = field(default_factory=Rules)
    keepalive: int | None = None
    hold: int | None = None
    # running state
    state: str = IDLE
    since: float = 0.0
    sessions: list[Session] = field(default_factory=list)
    heard: dict[Net, Attributes] = field(default_factory=dict)  # as it arrived
    kept: dict[Net, tuple[Attributes, int]] = field(default_factory=dict)  # after our rules, with the weight
    told: dict[Net, Attributes] = field(default_factory=dict)
    retry: Timer | None = None
    waiting: Timer | None = None  # until we may send news again
    last_news: float = -1e9
    sent: int = 0
    received: int = 0
    resets: int = 0
    last_reset: str = ""

    @property
    def session(self) -> Session | None:
        return next((s for s in self.sessions if s.state == ESTABLISHED), None)

    def rules(self, version: int) -> Rules:
        return self if version == 4 else self.six

    def talks(self, version: int) -> bool:
        """Whether both sides agreed to talk about this IP version."""
        session = self.session
        return bool(session and session.open and version in session.mine & session.open.families)


@dataclass(frozen=True)
class BgpPath:
    """One way to a network. ``peer`` is None for our own."""

    network: Net
    attributes: Attributes
    peer: Peer | None = None
    weight: int = 0
    metric: int | None = 0  # the cost to the next hop; None when we cannot reach it
    router: IPv4Address = UNSPECIFIED  # the neighbour's ID, or that of whoever brought it into the AS
    at: float = field(default=0.0, compare=False)

    @property
    def local_pref(self) -> int:
        return 100 if self.attributes.local_pref is None else self.attributes.local_pref


def inside(small: Net, big: Net) -> bool:
    return small.version == big.version and small.subnet_of(big)


class Bgp:
    def __init__(self, device: "CiscoDevice", asn: int) -> None:
        self.device, self.asn = device, asn
        self.configured_id: IPv4Address | None = None
        self.id: IPv4Address | None = None
        self.peers: dict[IP, Peer] = {}
        self.networks: list[Net] = []
        self.aggregates: dict[Net, bool] = {}  # True for "summary-only"
        self.redistribute: dict[str, int | None] = {}  # with the metric
        self.redistribute6: dict[str, tuple[int | None, bool]] = {}  # also whether connected networks come along
        self.keepalive, self.hold = 60, 180
        self.default_local_pref = 100
        self.maximum_paths = 1
        self.log_changes = True
        self.paths: dict[Net, list[BgpPath]] = {}  # the best one first
        self.version = 1
        self._arrived: dict[tuple[Peer, Net], tuple[Any, float]] = {}
        self._timers: dict[str, Timer] = {}
        self.sync()

    # --- running -----------------------------------------------------------
    @property
    def _tables(self) -> tuple[Any, Any]:
        return self.device.stack, self.device.stack.v6

    def _table(self, version: int) -> Any:
        return self._tables[version == 6]

    @property
    def now(self) -> float:
        return self.device.clock.now

    def _later(self, name: str, seconds: float, action: Any) -> None:
        if not self.device.network:
            return  # still on the workbench: everything is looked at when it is plugged in
        if name not in self._timers or not self._timers[name].active:
            self._timers[name] = self.device.clock.after(seconds, action, background=True)

    def close(self) -> None:
        for peer in list(self.peers.values()):
            self.drop(peer, Notification(6, 3), "Neighbor deleted")
        self.reset()
        self.device.stack.tcp.unlisten(BGP_PORT)

    def reset(self) -> None:
        """Lose everything a power cut would lose."""
        for peer in self.peers.values():
            self._forget(peer)
            peer.state = IDLE
        for timer in self._timers.values():
            timer.cancel()
        self._timers.clear()
        self.paths.clear()
        self._arrived.clear()
        self.id = None
        for table in self._tables:
            table.learn("bgp", [])

    def sync(self) -> None:
        """Call after any change of addresses, interfaces or settings."""
        if not self.device.network or not self.device.powered:
            return
        tcp = self.device.stack.tcp
        if BGP_PORT not in tcp.listeners:
            tcp.listen(BGP_PORT, self._accepted)
        wanted = self.configured_id or self.id or self._pick_id()
        if wanted != self.id:
            old, self.id = self.id, wanted
            if old:
                for peer in self.peers.values():
                    self.drop(peer, Notification(6, 4), "Router ID changed")
        for peer in self.peers.values():
            if peer.asn != self.asn and peer.multihop == 1 and peer.sessions and not self._direct(peer):
                self.drop(peer, None, "Interface flap")  # noticed at once, without waiting for the hold time
            self._plan(peer, 1.0 + self.device.clock.random.random() * 4)
        self.scan()

    def _pick_id(self) -> IPv4Address | None:
        up = [i for i in self.device.stack.interfaces if i.is_up]
        ips = [i.ip for i in up if isinstance(i, Loopback)] or [i.ip for i in up]
        return max(ips, default=None)

    def routes_changed(self) -> None:
        self._later("scan", SCAN_DELAY, self.scan)

    # --- settings ----------------------------------------------------------
    def add_peer(self, ip: IP, asn: int) -> Peer:
        if self.device.stack.is_local(ip):
            raise ConfigurationError("Cannot configure the local system as neighbor")
        peer = self.peers.get(ip)
        if peer and peer.asn != asn:
            self.drop(peer, Notification(6, 4), "Remote AS changed")
            peer.asn = asn
        elif not peer:
            peer = self.peers[ip] = Peer(ip, asn, since=self.now if self.device.network else 0.0)
        self.sync()
        return peer

    def add_aggregate(self, network: Net, only: bool) -> None:
        self.device.create_interface("Null0")
        self.aggregates[network] = only
        self.scan()

    def remove_peer(self, ip: IP) -> None:
        if ip not in self.peers:
            raise ConfigurationError(f"There is no neighbor {ip}")
        self.drop(self.peers[ip], Notification(6, 3), "Neighbor deleted")
        self._forget(self.peers.pop(ip))
        self.scan()

    def activate(self, peer: Peer, version: int, on: bool = True) -> None:
        """Talk with a neighbour about networks of this IP version, or stop doing so."""
        if on == (version in peer.families):
            return
        (peer.families.add if on else peer.families.discard)(version)
        self.drop(peer, Notification(6, 4), "Address Family activated" if on else "Address Family deactivated")
        self.sync()

    def set_shutdown(self, peer: Peer, down: bool) -> None:
        peer.shutdown = down
        if down:
            self.drop(peer, Notification(6, 2), "Admin. shutdown")
        self.sync()

    def clear(self, peers: list[Peer], soft: bool = False) -> None:
        """"clear ip bgp": soft only applies the rules about routes again."""
        for peer in peers:
            if soft:
                for network in peer.heard:
                    self._judge(peer, network)
            else:
                self.drop(peer, Notification(6, 4), "User reset")
                self._plan(peer, 1.0 + self.device.clock.random.random() * 4)
        self.scan()
        if soft:
            for peer in peers:
                self._tell(peer, now=True)

    # --- connecting --------------------------------------------------------
    def _source(self, peer: Peer) -> IP:
        if peer.source and peer.ip.version == 6:
            found = self._addresses6(peer.source)
            if not found or not peer.source.is_up:
                raise NetworkError(f"{peer.source.name} has no usable address")
            return found[0]
        if peer.source:
            if not peer.source.ip or not peer.source.is_up:
                raise NetworkError(f"{peer.source.name} has no usable address")
            return peer.source.ip
        return self.device.stack.source_for(peer.ip)

    def _direct(self, peer: Peer) -> bool:
        return self._near(peer) is not None

    def _addresses6(self, iface: "Interface") -> list[IPv6Address]:
        return [a.ip for a in self.device.stack.v6.usable(iface) if not a.ip.is_link_local]

    def _near(self, peer: Peer) -> "Interface | None":
        """The interface whose network the neighbour is on, if it is next to us."""
        if peer.ip.version == 4:
            return next((i for i in self.device.stack.interfaces if i.is_up and peer.ip in i.address.network), None)
        return next((r.interface for r in self.device.stack.v6.connected() if peer.ip in r.network), None)

    def _plan(self, peer: Peer, seconds: float) -> None:
        if peer.shutdown or peer.sessions or (peer.retry and peer.retry.active):
            return
        peer.retry = self.device.clock.after(seconds, self._call, peer, background=True)

    def _call(self, peer: Peer) -> None:
        if peer.sessions or peer.shutdown or not self.id or self.peers.get(peer.ip) is not peer:
            return
        self._plan(peer, RETRY + self.device.clock.random.random() * 5)
        external = peer.asn != self.asn
        if external and peer.multihop == 1 and not self._direct(peer):
            self._state(peer, IDLE)
            return
        try:
            conn = self.device.stack.tcp.connect(peer.ip, BGP_PORT, src=self._source(peer),
                                                 ttl=peer.multihop if external else None, background=True)
        except NetworkError:
            self._state(peer, ACTIVE)
            return
        session = Session(conn, True, CONNECT)
        peer.sessions.append(session)
        self._state(peer, ACTIVE)
        conn.on_connect = lambda _: self._opened(peer, session)
        conn.on_data = lambda _, data: self._data(peer, session, data)
        conn.on_close = lambda c: self._closed(peer, session, c)

    def _accepted(self, conn: "TcpConnection") -> None:
        peer = self.peers.get(conn.remote[0])
        try:
            known = peer and not peer.shutdown and self.id and conn.local[0] == self._source(peer)
        except NetworkError:
            known = False
        if not peer or not known:
            conn.abort()
            return
        conn.background = True
        if peer.asn != self.asn:
            conn.ttl = peer.multihop
        session = Session(conn, False)
        peer.sessions.append(session)
        conn.on_data = lambda _, data: self._data(peer, session, data)
        conn.on_close = lambda c: self._closed(peer, session, c)
        self._opened(peer, session)

    def _opened(self, peer: Peer, session: Session) -> None:
        session.state = OPEN_SENT
        session.mine = frozenset(peer.families)
        self._send(peer, session, Open(self.asn, self.hold if peer.hold is None else peer.hold, self.id, session.mine))
        session.timers["hold"] = self.device.clock.after(240.0, self._expired, peer, session, background=True)
        if not peer.session:
            self._state(peer, OPEN_SENT)

    def _state(self, peer: Peer, state: str) -> None:
        if peer.state != state:
            old, peer.state = peer.state, state
            self.device.emit("bgp.state", neighbor=peer.ip, old=old, new=state)

    def _send(self, peer: Peer, session: Session, message: Any) -> None:
        try:
            session.conn.send(encode(message))
            peer.sent += 1
        except SpectreError:
            pass  # the connection is closing, and _closed will hear of it

    def _closed(self, peer: Peer, session: Session, conn: "TcpConnection") -> None:
        if session in peer.sessions:
            self._end(peer, session, None, "Peer closed the session")

    def _end(self, peer: Peer, session: Session, notice: Notification | None, reason: str) -> None:
        """Close one connection, and the whole relationship when it was the one in use."""
        peer.sessions.remove(session)
        session.stop()
        if notice and session.state not in (CONNECT, IDLE):
            self._send(peer, session, notice)
            self.device.emit("bgp.notification", neighbor=peer.ip, sent=True, code=notice.code, subcode=notice.subcode,
                             text=notice.text)
        if session.conn.state != "CLOSED":
            session.conn.close()
            if session.conn.state != "CLOSED":  # do not wait for ever on a silent peer
                self.device.clock.after(5.0, session.conn.abort, background=True)
        was = session.state
        session.state = IDLE
        if was == ESTABLISHED:
            peer.heard.clear()
            peer.kept.clear()
            peer.told.clear()
            peer.resets += 1
            peer.last_reset = reason
            peer.since = self.now
            if peer.waiting:
                peer.waiting.cancel()
            self._state(peer, IDLE)
            self.device.emit("bgp.neighbor", neighbor=peer.ip, up=False, reason=reason)
            self.scan()
        elif not peer.sessions:
            self._state(peer, IDLE if notice else ACTIVE)
        self._plan(peer, RETRY + self.device.clock.random.random() * 5)

    def drop(self, peer: Peer, notice: Notification | None, reason: str) -> None:
        for session in list(peer.sessions):
            if session in peer.sessions:
                self._end(peer, session, notice, reason)
        if peer.shutdown:
            self._state(peer, IDLE)

    def _forget(self, peer: Peer) -> None:
        for session in peer.sessions:
            session.stop()
        for timer in (peer.retry, peer.waiting):
            if timer:
                timer.cancel()
        peer.sessions = []
        peer.heard, peer.kept, peer.told = {}, {}, {}
        peer.last_news = -1e9

    # --- messages ----------------------------------------------------------
    def _data(self, peer: Peer, session: Session, data: bytes) -> None:
        session.buffer += data
        while session in peer.sessions:
            try:
                raw = split(session.buffer)
                if raw is None:
                    return
                message = decode(raw)
            except PacketDecodeError:
                self._end(peer, session, Notification(3, 1), "BGP Notification sent")
                return
            peer.received += 1
            self._message(peer, session, message)

    def _message(self, peer: Peer, session: Session, message: Any) -> None:
        if isinstance(message, Notification):
            self.device.emit("bgp.notification", neighbor=peer.ip, sent=False, code=message.code,
                             subcode=message.subcode, text=message.text)
            self._end(peer, session, None, "BGP Notification received")
            return
        if isinstance(message, Open) and session.state == OPEN_SENT:
            self._open(peer, session, message)
            return
        if isinstance(message, Open) or session.state == OPEN_SENT or \
                isinstance(message, Update) and session.state != ESTABLISHED:
            self._end(peer, session, Notification(5), "BGP Notification sent")
            return
        self._still_there(peer, session)
        if session.state == OPEN_CONFIRM:
            session.state = ESTABLISHED
            peer.since = self.now
            peer.last_news = -1e9
            self._state(peer, ESTABLISHED)
            self.device.emit("bgp.neighbor", neighbor=peer.ip, up=True, reason="")
            self.scan()
            self._tell(peer)
        if isinstance(message, Update):
            self._update(peer, message)

    def _open(self, peer: Peer, session: Session, message: Open) -> None:
        for wrong, notice in (
            (message.asn != peer.asn, Notification(2, 2, message.asn.to_bytes(4, "big"))),
            (message.id == self.id, Notification(2, 3)),
            (message.hold in (1, 2), Notification(2, 6)),
        ):
            if wrong:
                self._end(peer, session, notice, "BGP Notification sent")
                return
        session.open = message
        for other in [s for s in peer.sessions if s is not session and s.state in (OPEN_CONFIRM, ESTABLISHED)]:
            # RFC 4271, 6.8: both called each other, and the call from the higher ID stays
            keep = other if other.state == ESTABLISHED or other.called == (self.id > message.id) else session
            self._end(peer, session if keep is other else other, Notification(6, 7), "Collision")
            if keep is other:
                return
        session.state = OPEN_CONFIRM
        mine = self.hold if peer.hold is None else peer.hold
        session.hold = min(mine, message.hold)
        session.stop()
        self._send(peer, session, Keepalive())
        self._state(peer, OPEN_CONFIRM)
        if session.hold:
            self._still_there(peer, session)
            self._keep_alive(peer, session, first=True)

    def _still_there(self, peer: Peer, session: Session) -> None:
        if session.hold:
            session.stop("hold")
            session.timers["hold"] = self.device.clock.after(
                session.hold, self._expired, peer, session, background=True
            )

    def _keep_alive(self, peer: Peer, session: Session, first: bool = False) -> None:
        if not first:
            self._send(peer, session, Keepalive())
        mine = self.keepalive if peer.keepalive is None else peer.keepalive
        wait = max(1, min(mine or 1, session.hold // 3))
        session.timers["keepalive"] = self.device.clock.after(wait, self._keep_alive, peer, session, background=True)

    def _expired(self, peer: Peer, session: Session) -> None:
        if session in peer.sessions:
            self._end(peer, session, Notification(4), "BGP Notification sent")

    def _update(self, peer: Peer, message: Update) -> None:
        for network in message.withdrawn:
            peer.heard.pop(network, None)
            peer.kept.pop(network, None)
        for network in message.networks:
            a = message.attributes if network.version == 4 else replace(message.attributes, next_hop=message.next_hop6)
            if not peer.talks(network.version):
                continue
            looped = self.asn in a.path or a.originator == self.id or self.id in a.clusters
            wrong = peer.asn != self.asn and a.path[:1] != (peer.asn,)
            if looped or wrong or self.device.stack.is_local(a.next_hop):
                peer.heard.pop(network, None)
                peer.kept.pop(network, None)
            else:
                peer.heard[network] = replace(a, local_pref=None) if peer.asn != self.asn else a
                self._judge(peer, network)
        self._later("decide", 0.01, self.scan)

    def _judge(self, peer: Peer, network: Net) -> None:
        """Apply the rules for what comes in. Changed rules count for new arrivals and after a (soft) clear."""
        peer.kept.pop(network, None)
        rules = peer.rules(network.version)
        if rules.list_in and not self.device.policy.listed(rules.list_in, network):
            return
        kept: "tuple[Attributes, int] | None" = peer.heard[network], rules.weight
        if rules.map_in:
            kept = self.device.policy.apply(rules.map_in, network, *kept)
        if kept:
            peer.kept[network] = kept

    # --- choosing ----------------------------------------------------------
    def _reach(self, ip: IP, network: Net) -> int | None:
        """What it costs to get to a next hop, not counting on the very route it would make."""
        table = self._table(ip.version)
        found = [r for r in table.routes() if ip in r.network and not (r.source == "B" and r.network == network)]
        best = max(found, key=lambda r: r.network.prefixlen, default=None)
        if best is None or not table._resolve(best):
            return None
        return best.metric

    def _own(self) -> dict[Net, BgpPath]:
        """What this router brings into BGP itself."""
        out: dict[Net, BgpPath] = {}

        def add(route: Route, origin: int, metric: int | None = None) -> None:
            # to others on the same network, the real next hop is better than a detour through us
            hop = route.next_hop or (UNSPECIFIED if route.network.version == 4 else UNSPECIFIED6)
            out[route.network] = BgpPath(route.network, Attributes(
                origin, (), hop, route.metric if metric is None else metric), None, 32768, 0, self.id)

        routes = [r for r in self.device.stack.routes() if r.source != "B"]
        for kind, metric in self.redistribute.items():
            for route in routes:
                if route.source in SOURCES[kind] and route.network.prefixlen:
                    add(route, INCOMPLETE, metric)
                elif kind == "ospf" and route.source == "C" and self.device.ospf \
                        and route.interface in self.device.ospf.links:
                    add(route, INCOMPLETE, metric)
        routes6 = [r for r in self.device.stack.v6.routes() if r.source != "B"]
        for kind, (metric, include) in self.redistribute6.items():
            for route in routes6:
                ours = route.source == "C" and include and self.device.ospf6 and route.interface in self.device.ospf6.links
                if route.network.prefixlen and (route.source in SOURCES[kind] or kind == "ospf" and ours):
                    add(route, INCOMPLETE, metric)
        for route in routes + routes6:
            if route.network in self.networks:
                add(route, IGP)
        return out

    def _better(self, a: BgpPath, b: BgpPath, tie: bool = True) -> bool:
        """Whether ``a`` beats ``b``. Without ``tie``, equal means they could share the traffic."""
        x, y = a.attributes, b.attributes
        for one, two in ((b.weight, a.weight), (b.local_pref, a.local_pref), (a.peer is not None, b.peer is not None),
                         (len(x.path), len(y.path)), (x.origin, y.origin)):
            if one != two:
                return one < two
        if x.path[:1] == y.path[:1] and (x.med or 0) != (y.med or 0):
            return (x.med or 0) < (y.med or 0)
        inside = [p.peer is not None and p.peer.asn == self.asn for p in (a, b)]
        for one, two in (inside, (a.metric or 0, b.metric or 0)):
            if one != two:
                return one < two
        if not tie:
            return False
        if not inside[0] and a.peer and b.peer and a.at != b.at:
            return a.at < b.at  # the oldest outside path, so that routes do not keep changing
        ends = [(p.router, len(p.attributes.clusters), (p.peer.ip.version, int(p.peer.ip)) if p.peer else (0, 0)) for p in (a, b)]
        return ends[0] < ends[1]

    def scan(self) -> None:
        """Look at every path again, install the best and tell the neighbours."""
        if self.id is None or not self.device.powered:
            return
        found: dict[Net, list[BgpPath]] = {n: [p] for n, p in self._own().items()}
        reach: dict[tuple[IP, Net], int | None] = {}
        for peer in self.peers.values():
            session = peer.session
            for network, (attributes, weight) in peer.kept.items():
                key = (attributes.next_hop, network)
                if key not in reach:
                    reach[key] = self._reach(*key)
                if attributes.local_pref is None:
                    attributes = replace(attributes, local_pref=self.default_local_pref)
                router = attributes.originator or (session.open.id if session and session.open else peer.ip)
                old = self._arrived.get((peer, network))
                at = old[1] if old and old[0] == attributes else self.now
                self._arrived[peer, network] = attributes, at
                found.setdefault(network, []).append(
                    BgpPath(network, attributes, peer, weight, reach[key], router, at))
        for key in [k for k in self._arrived if k[1] not in k[0].kept]:
            del self._arrived[key]
        for network in self.aggregates:
            if any(n != network and inside(n, network) for n in found):
                found.setdefault(network, []).insert(0, BgpPath(
                    network, Attributes(IGP, (), UNSPECIFIED if network.version == 4 else UNSPECIFIED6, atomic=True), None, 32768, 0, self.id))
        paths = {}
        for network, options in found.items():
            best = None
            for path in options:
                if path.metric is not None and (best is None or self._better(path, best)):
                    best = path
            rest = [p for p in options if p is not best]
            paths[network] = [best, *rest] if best else [None, *rest]
        if paths != self.paths:
            self.version += 1
            self.paths = paths
            self._install()
        for peer in self.peers.values():
            self._tell(peer)

    def best(self, network: Net) -> BgpPath | None:
        return self.paths[network][0] if network in self.paths else None

    def used(self, network: Net) -> list[BgpPath]:
        """The paths that carry traffic: the best, and equals of it when "maximum-paths" allows."""
        best, *rest = self.paths[network]
        if best is None or best.peer is None:
            return []
        same = [] if best.peer.asn == self.asn else [
            p for p in rest if p.peer and p.metric is not None and p.peer.asn == best.peer.asn and not self._better(
                p, best, tie=False) and not self._better(best, p, tie=False)]
        return [best, *same][:self.maximum_paths]

    def _install(self) -> None:
        routes: list[Route] = []
        for network in self.paths:
            for path in self.used(network):
                routes.append(Route(network, "B", path.attributes.next_hop, None,
                                    self.device.style.bgp[path.peer.asn == self.asn], path.attributes.med or 0, self.now))
            best = self.best(network)
            if best and best.peer is None and network in self.aggregates and best.attributes.atomic:
                # traffic for the gaps in a summary is dropped here instead of going round in circles
                routes.append(Route(network, "B", None, self.device.interfaces["Null0"], self.device.style.bgp[1], 0, self.now))
        for version, table in zip((4, 6), self._tables):
            table.learn("bgp", [r for r in routes if r.network.version == version])

    # --- passing it on -----------------------------------------------------
    def _export(self, peer: Peer, path: BgpPath, mine: IP) -> Attributes | None:
        a, external, version = path.attributes, peer.asn != self.asn, path.network.version
        rules = peer.rules(version)
        if path.peer is peer:
            return None
        if any(only and path.network != n and inside(path.network, n) and n in self.paths
               for n, only in self.aggregates.items()):
            return None
        learned_inside = path.peer is not None and path.peer.asn == self.asn
        if external:
            near = self._near(peer)
            nets = [] if not near else [near.address.network] if version == 4 and near.address else \
                [x.network for x in near.v6.addresses] if version == 6 else []
            keep = any(a.next_hop in n for n in nets) and not near.point_to_point and not rules.next_hop_self \
                and a.next_hop != peer.ip
            return replace(a, path=(self.asn, *a.path), next_hop=a.next_hop if keep else mine, local_pref=None,
                           med=None if a.path else a.med, originator=None, clusters=())
        if learned_inside:
            if not rules.client and not path.peer.rules(version).client:
                return None  # everyone inside talks to everyone, so they know already
            a = replace(a, originator=a.originator or path.router, clusters=(self.id, *a.clusters))
        elif rules.next_hop_self or not int(a.next_hop):
            a = replace(a, next_hop=mine)
        return replace(a, local_pref=self.default_local_pref if a.local_pref is None else a.local_pref)

    def source_of(self, path: BgpPath) -> str:
        """Which kind of route became this path: "bgp" when a neighbour told us."""
        if path.peer or path.attributes.atomic:
            return "bgp" if path.peer else "aggregate"
        source = next((r.source for r in self._table(path.network.version).routes() if r.network == path.network), "")
        return next((name for name, codes in SOURCES.items() if source in codes), "")

    def _address_for(self, peer: Peer, version: int) -> IP | None:
        """Our own address as the next hop for a neighbour. On a session of the other IP version, the one beside it."""
        local = peer.session.conn.local[0]
        if local.version == version:
            return local
        iface = peer.source or self._near(peer)
        if iface is None:
            return None
        return iface.ip if version == 4 else next(iter(self._addresses6(iface)), None)

    def _news(self, peer: Peer) -> dict[Net, Attributes]:
        out: dict[Net, Attributes] = {}
        mine = {version: self._address_for(peer, version) for version in (4, 6) if peer.talks(version)}
        for network, (best, *_) in self.paths.items():
            here = mine.get(network.version)
            if here is None:
                continue
            rules = peer.rules(network.version)
            a = self._export(peer, best, here) if best else None
            if a and rules.list_out and not self.device.policy.listed(rules.list_out, network):
                continue
            if a and rules.map_out:
                changed = self.device.policy.apply(rules.map_out, network, a, source=self.source_of(best))
                if changed is None:
                    continue
                a = changed[0]
            if a:
                out[network] = replace(a, local_pref=None) if peer.asn != self.asn else a
        for version, here in mine.items():
            if here is not None and peer.rules(version).default_originate:
                inner = peer.asn == self.asn
                out[IPv4Network("0.0.0.0/0") if version == 4 else IPv6Network("::/0")] = Attributes(
                    IGP, () if inner else (self.asn,), here, 0, self.default_local_pref if inner else None)
        return out

    def _tell(self, peer: Peer, now: bool = False) -> None:
        """Send what changed. Outside neighbours get news every 30 seconds at most, but hear at once what is gone."""
        session = peer.session
        if not session:
            return
        news = self._news(peer)
        gone = [n for n in peer.told if n not in news]
        for version in (4, 6):
            for part in chunks(n for n in gone if n.version == version):
                self._send(peer, session, Update(part))
        for network in gone:
            del peer.told[network]
        fresh = {n: a for n, a in news.items() if peer.told.get(n) != a}
        if not fresh:
            return
        wait = peer.last_news + (30.0 if peer.asn != self.asn else 0.0) - self.now
        if wait > 1e-6 and not now:
            if not peer.waiting or not peer.waiting.active:
                peer.waiting = self.device.clock.after(wait, self._tell, peer, background=True)
            return
        peer.last_news = self.now
        groups: dict[Attributes, list[Net]] = {}
        for network, attributes in fresh.items():
            groups.setdefault(attributes, []).append(network)
        for attributes, networks in groups.items():
            for part in chunks(networks):
                self._send(peer, session, Update((), attributes, part))
        peer.told.update(fresh)
