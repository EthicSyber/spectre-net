"""Finding names on other servers: one question and its answer, and following a name from the root servers down."""
from __future__ import annotations

from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Any, Callable, Iterable

from ..addresses import IP, to_any
from ..errors import NetworkError, PacketError, SpectreError, TcpRefusedError, TcpUnreachableError
from ..packets.dns import NOERROR, NXDOMAIN, SERVFAIL, DnsMessage, DnsQuestion, DnsRecord
from ..tcp import TcpConnection
from .zones import Zone, below, parents

if TYPE_CHECKING:
    from ..devices import Device
    from .dns import DnsServer

PORT, EDNS = 53, 1232
PATIENCE = 10.0  # seconds for finding one name
WAITS = (0.8, 1.6, 3.2)  # for one answer, before somebody else is asked
HOPS = 16  # aliases in a row
CODES = {1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED", 9: "NOTAUTH"}


@dataclass
class Reply:
    """What came back. ``why`` says what went wrong when nothing did."""

    message: "DnsMessage | None"
    why: str = ""
    size: int = 0
    tcp: bool = False


class Exchange:
    """One question to one server. ``done(reply)`` runs once. An answer that is too long comes again over TCP."""

    def __init__(self, device: "Device", message: DnsMessage, server: IP, done: "Callable[[Reply], None]", *, wait: float = 5.0,
                 tcp: bool = False, again: bool = True, src: "IP | None" = None, background: bool = False) -> None:
        self.device, self.message, self.server, self.done, self.again = device, message, server, done, again
        self.wait, self.src, self.background = wait, src, background
        self.conn: "TcpConnection | None" = None
        self.socket: Any = None
        self.over = False
        self.timer = device.clock.after(wait, self._late, background=background)
        self._call() if tcp else self._ask()

    def cancel(self) -> None:
        if not self.over:
            self.over = True
            self.timer.cancel()
            if self.socket:
                self.socket.close()
            if self.conn:
                self.conn.on_close = self.conn.on_data = None
                self.conn.close()

    def _finish(self, reply: Reply) -> None:
        if not self.over:
            self.cancel()
            self.done(reply)

    def _late(self) -> None:
        self._finish(Reply(None, "timed out"))

    def _soon(self, why: str) -> None:
        """Nobody expects to be called back before they are done asking."""
        self.timer.cancel()
        self.timer = self.device.clock.after(0, self._finish, Reply(None, why))

    def _ask(self) -> None:
        self.socket = self.device.stack.udp_open(0, self._hear, self._refused)
        try:
            self.socket.send(self.message.encode(), self.server, PORT, **({"src": self.src} if self.src else {}))
        except NetworkError:
            self._soon("network unreachable")

    def _refused(self, icmp: Any, _: IP) -> None:
        """A router or the other computer says that it does not work."""
        kind = type(icmp)
        self._finish(Reply(None, "connection refused" if icmp.type == kind.UNREACHABLE and icmp.code == kind.PORT else "host unreachable"))

    def _fits(self, message: DnsMessage) -> bool:
        return message.ident == self.message.ident and message.response and message.opcode == self.message.opcode

    def _hear(self, data: bytes, src: IP, *_: Any) -> None:
        try:
            message = DnsMessage.decode(data)
        except PacketError:
            return
        if src != self.server or not self._fits(message):
            return
        if message.truncated and self.again:
            self.socket.close()
            self.socket = None
            self._call()
        else:
            self._finish(Reply(message, "", len(data)))

    def _call(self) -> None:
        raw, buffer = self.message.encode(), bytearray()
        try:
            conn = self.conn = self.device.stack.tcp.connect(self.server, PORT, src=self.src, background=self.background)
        except NetworkError:
            self._soon("network unreachable")
            return

        def data(_: TcpConnection, chunk: bytes) -> None:
            buffer.extend(chunk)
            if len(buffer) >= 2 and len(buffer) >= 2 + int.from_bytes(buffer[:2], "big"):
                size = int.from_bytes(buffer[:2], "big")
                try:
                    message = DnsMessage.decode(bytes(buffer[2:2 + size]))
                except PacketError:
                    self._finish(Reply(None, "bad answer"))
                    return
                self._finish(Reply(message, "", size, True) if self._fits(message) else Reply(None, "bad answer"))

        conn.on_data = data
        conn.on_close = lambda c: self._finish(Reply(None, trouble(c.error), tcp=True))
        conn.send(len(raw).to_bytes(2, "big") + raw)


def trouble(error: "SpectreError | None") -> str:
    if isinstance(error, TcpRefusedError):
        return "connection refused"
    if isinstance(error, TcpUnreachableError):
        return "host unreachable"
    return "timed out" if error else "end of file"


class ZoneFetch:
    """Get a whole zone over TCP (RFC 5936). ``done(records, why, messages, bytes, seconds)`` runs once."""

    def __init__(self, device: "Device", zone: str, server: IP, done: "Callable[..., None]", *, edns: bool = True, cookie: bytes = b"", wait: float = 30.0,
                 src: "IP | None" = None) -> None:
        self.device, self.done, self.over = device, done, False
        self.records: "list[DnsRecord]" = []
        self.messages = self.bytes = 0
        self.began, self.buffer = device.clock.now, bytearray()
        question = DnsMessage(device.clock.random.randrange(65536), DnsQuestion(zone, "AXFR"), recurse=False, edns=EDNS if edns else 0,
                              cookie=cookie if edns else b"")
        self.asked = question
        raw = question.encode()
        self.timer = device.clock.after(wait, self._finish, "timed out", background=True)
        self.conn: "TcpConnection | None" = None
        try:
            self.conn = device.stack.tcp.connect(server, PORT, src=src)
        except NetworkError:
            self.timer.cancel()
            self.timer = device.clock.after(0, self._finish, "network unreachable")
            return
        self.conn.on_data = self._data
        self.conn.on_close = lambda c: self._finish(trouble(c.error))
        self.conn.send(len(raw).to_bytes(2, "big") + raw)

    def _data(self, _: TcpConnection, chunk: bytes) -> None:
        self.buffer.extend(chunk)
        while not self.over and len(self.buffer) >= 2 and len(self.buffer) >= 2 + (size := int.from_bytes(self.buffer[:2], "big")):
            raw = bytes(self.buffer[2:2 + size])
            del self.buffer[:2 + size]
            try:
                message = DnsMessage.decode(raw)
            except PacketError:
                self._finish("bad answer")
                return
            if message.rcode or message.ident != self.asked.ident:
                self._finish(CODES.get(message.rcode, "SERVFAIL"))
                return
            self.messages += 1
            self.bytes += size
            self.records += message.answers
            if not self.records or self.records[0].type != "SOA":
                self._finish("bad answer")
            elif len(self.records) > 1 and self.records[-1].type == "SOA":
                self._finish("")

    def _finish(self, why: str) -> None:
        if not self.over:
            self.over = True
            self.timer.cancel()
            if self.conn:
                self.conn.on_close = self.conn.on_data = None
                self.conn.close()
            self.done([] if why else self.records, why, self.messages, self.bytes, self.device.clock.now - self.began)


@dataclass
class Known:
    """One thing in the cache: records, or that there are none."""

    until: float
    records: "list[DnsRecord]"
    rcode: int = NOERROR
    soa: "list[DnsRecord]" = None  # type: ignore[assignment]  # with a "no"


class Recursor:
    """The part of a DNS server that goes and finds out. What it learned stays in ``cache`` for as long as its TTL says."""

    def __init__(self, server: "DnsServer") -> None:
        self.server = server
        self.cache: "dict[tuple[str, str], Known]" = {}
        self.glue: "dict[str, tuple[float, list[str]]]" = {}  # addresses of name servers that came with a referral
        self.speed: "dict[IP, float]" = {}  # how long each server took
        self.running: "set[Search]" = set()

    @property
    def now(self) -> float:
        return self.server.device.clock.now

    def reset(self) -> None:
        for search in list(self.running):
            search.stop()
        self.flush()

    def flush(self, name: "str | None" = None, tree: bool = False) -> None:
        """Forget everything, one name, or one name and all below it."""
        if name is None:
            self.cache.clear()
            self.glue.clear()
            self.speed.clear()
            return
        for key in [k for k in self.cache if k[0] == name or tree and below(k[0], name)]:
            del self.cache[key]
        for host in [h for h in self.glue if h == name or tree and below(h, name)]:
            del self.glue[host]

    def find(self, name: str, type: str, done: "Callable[[int, list[DnsRecord], list[DnsRecord]], None]") -> None:
        """Look a name up. ``done(code, answers, soa)`` runs once, maybe at once."""
        Search(self, name, type, done, 0, self.now + PATIENCE).go()

    # --- what is known already -----------------------------------------------------------------------
    def recall(self, name: str, type: str) -> "tuple[int, list[DnsRecord], list[DnsRecord]] | None":
        for key in ((name, type), (name, "*"), (name, "CNAME")):
            known = self.cache.get(key)
            if known and known.until <= self.now:
                del self.cache[key]
            elif known:
                left = max(int(known.until - self.now), 0)
                return (known.rcode, [replace(r, ttl=min(r.ttl, left)) for r in known.records],
                        [replace(r, ttl=min(r.ttl, left)) for r in known.soa or ()])
        return None

    def keep(self, name: str, type: str, records: "list[DnsRecord]", rcode: int = NOERROR, soa: "Iterable[DnsRecord]" = ()) -> None:
        rows = [*records, *soa]
        ttl = min((r.ttl for r in rows), default=0)
        if ttl > 0:
            self.cache[name, type] = Known(self.now + min(ttl, self.server.most_ttl if records else self.server.most_no), list(records), rcode, list(soa))

    def addresses(self, host: str) -> "list[IP]":
        """Where a name server is, as far as anybody said."""
        stack, found = self.server.device.stack, []
        for type in ("A", "AAAA"):
            if type == "AAAA" and not stack.v6.is_global:
                continue
            for zone in self.server.zones.values():
                if (zone.loaded or zone.kind == "hint") and below(host, zone.name):
                    found += [r.value for r in zone.at(host, type)]
            known = self.cache.get((host, type))
            if known and known.until > self.now:
                found += [r.value for r in known.records if r.type == type]
        until, glue = self.glue.get(host, (0.0, []))
        if until > self.now:
            found += [a for a in glue if ":" not in a or stack.v6.is_global]
        return [to_any(a) for a in dict.fromkeys(found)]

    def nearest(self, name: str) -> "tuple[str, list[str]]":
        """The closest zone to a name that is known, and its name servers."""
        for above in parents(name):
            known = self.cache.get((above, "NS"))
            if known and known.until > self.now and known.records:
                return above, [r.value for r in known.records]
            for zone in self.server.zones.values():
                if zone.kind in ("primary", "secondary") and zone.loaded and above != zone.name and below(above, zone.name) and zone.at(above, "NS"):
                    return above, [r.value for r in zone.at(above, "NS")]
        return "", []


class Search:
    """Finding one name."""

    def __init__(self, engine: Recursor, name: str, type: str, done: "Callable[[int, list[DnsRecord], list[DnsRecord]], None]",
                 deep: int, until: float) -> None:
        self.engine, self.server, self.name, self.type = engine, engine.server, name, type
        self.done, self.deep, self.until = done, deep, until
        self.found: "list[DnsRecord]" = []
        self.hops = self.steps = 0
        self.exchange: "Exchange | None" = None
        self.child: "Search | None" = None
        self.over = False
        self.first = name

    def stop(self) -> None:
        self.over = True
        self.engine.running.discard(self)
        if self.exchange:
            self.exchange.cancel()
        if self.child:
            self.child.stop()

    def _finish(self, code: int, soa: "list[DnsRecord]") -> None:
        if not self.over:
            self.stop()
            self.done(code, [] if code == SERVFAIL else self.found, soa)

    def go(self) -> None:
        """Follow what is known already, and ask about the rest."""
        self.engine.running.add(self)
        while not self.over:
            known = self._here() or self.engine.recall(self.name, self.type)
            if known is None:
                self._ask_others()
                return
            code, records, soa = known
            self.found += records
            if records and records[-1].type == "CNAME" and self.type not in ("CNAME", "ANY"):
                self.name, self.hops = records[-1].value, self.hops + 1
                if self.hops > HOPS:
                    self._finish(SERVFAIL, [])
                continue
            self._finish(code, soa)

    def _here(self) -> "tuple[int, list[DnsRecord], list[DnsRecord]] | None":
        """What this server's own zones say."""
        zone = self.server.zone_for(self.name)
        if not zone or zone.kind not in ("primary", "secondary"):
            return None
        if not zone.loaded:
            return SERVFAIL, [], []
        found = zone.find(self.name, self.type)
        if found.away:
            return None
        return found.rcode, found.answers, [] if found.answers and found.rcode == NOERROR else zone.soa_record()

    def _ask_others(self) -> None:
        self.steps += 1
        if self.steps > 30 or self.engine.now >= self.until:
            self._finish(SERVFAIL, [])
            return
        zone = self.server.zone_for(self.name, "forward")
        ahead, only = (zone.forwarders, zone.forward_only) if zone else (list(map(str, self.server.forwarders)), self.server.forward_only)
        if ahead and not (zone is None and self.server.zone_for(self.name)):
            self._try([to_any(s) for s in ahead], "", True, None if only else self._from_the_top)
        else:
            self._from_the_top()

    def _from_the_top(self) -> None:
        cut, names = self.engine.nearest(self.name)
        if not names:
            hints = self.server.zones.get("")
            if not hints or hints.kind != "hint":
                self._finish(SERVFAIL, [])
                return
            places = [to_any(r.value) for r in hints.records if r.type == "A" or r.type == "AAAA" and self.server.device.stack.v6.is_global]
            if self.name or self.type != "NS":  # the real list of root servers comes from the first one that answers
                self._prime(places)
            else:
                self._try(places, "", False, None)
            return
        self._through(cut, names, set())

    def _prime(self, places: "list[IP]") -> None:
        def ready(reply: "DnsMessage | None") -> None:
            if reply and [r for r in reply.answers if r.type == "NS" and not r.name]:
                self._learn(reply, "")
                self._ask_others()
            else:
                self._finish(SERVFAIL, [])
        self._rounds(places, DnsQuestion("", "NS"), False, ready)

    def _through(self, cut: str, names: "list[str]", tried: "set[str]") -> None:
        """Ask the servers of a zone. Those whose address nobody knows have to be looked up first."""
        places = [a for host in names for a in self.engine.addresses(host)]
        if places:
            self._try(places, cut, False, None)
            return
        host = next((h for h in names if h not in tried), None)
        if host is None or self.deep > 4:
            self._finish(SERVFAIL, [])
            return
        tried.add(host)

        def found(code: int, answers: "list[DnsRecord]", _: "list[DnsRecord]") -> None:
            self.child = None
            if code == NOERROR and any(r.type == "A" for r in answers):
                self.engine.glue[host] = (self.engine.now + max(min(r.ttl for r in answers), 1), [r.value for r in answers if r.type == "A"])
            self._through(cut, names, tried)
        self.child = Search(self.engine, host, "A", found, self.deep + 1, self.until)
        self.child.go()

    def _try(self, places: "list[IP]", cut: str, ahead: bool, otherwise: "Callable[[], None] | None") -> None:
        def ready(reply: "DnsMessage | None") -> None:
            if reply is None:
                otherwise() if otherwise else self._finish(SERVFAIL, [])
            else:
                before = self.engine.nearest(self.name)[0]
                self._learn(reply, cut)
                if self._here() is None and self.engine.recall(self.name, self.type) is None and self.engine.nearest(self.name)[0] == before:
                    self._without_keeping(reply)  # records with a TTL of 0 are good for this one answer only
                else:
                    self.go()
        self._rounds(places, DnsQuestion(self.name, self.type), ahead, ready, cut)

    def _without_keeping(self, reply: DnsMessage) -> None:
        self.found += reply.answers
        soa = [r for r in reply.authority if r.type == "SOA"]
        self._finish(reply.rcode, [] if reply.answers else soa)

    def _rounds(self, places: "list[IP]", question: DnsQuestion, ahead: bool, ready: "Callable[[DnsMessage | None], None]",
                cut: str = "") -> None:
        """Ask one server after the other, the quickest first, and go round up to three times."""
        device, bad = self.server.device, set()
        places = sorted(dict.fromkeys(p for p in places if not device.stack.is_local(p)), key=lambda p: self.engine.speed.get(p, 0.0))
        plan = iter([(wait, p) for wait in WAITS for p in places])
        label = f"{question.name or '.'}/{question.type}/IN"

        def following() -> None:
            if self.over:
                return
            for wait, place in plan:
                if place in bad:
                    continue
                left = self.until - self.engine.now
                if left <= 0:
                    break
                message = DnsMessage(device.clock.random.randrange(65536), question, recurse=ahead, edns=EDNS, cookie=self.server.cookie(place))
                began = self.engine.now

                def heard(reply: Reply, place: IP = place, began: float = began) -> None:
                    self.exchange = None
                    got = reply.message
                    if got is None:
                        self.engine.speed[place] = self.engine.speed.get(place, 0.0) + 1.0
                        if reply.why != "timed out":
                            bad.add(place)
                            self.server.say("lame-servers", "info", f"{reply.why} resolving '{label}': {place}#53")
                        following()
                        return
                    self.engine.speed[place] = self.engine.now - began
                    if got.rcode not in (NOERROR, NXDOMAIN):
                        bad.add(place)
                        self.server.say("lame-servers", "info", f"{CODES.get(got.rcode, got.rcode)} unexpected RCODE resolving '{label}': {place}#53")
                        following()
                    elif not ahead and not got.authoritative and not self._referral(got, cut, question.name) and not got.answers:
                        bad.add(place)
                        self.server.say("lame-servers", "info", f"lame server resolving '{question.name}' (in '{cut or '.'}'?): {place}#53")
                        following()
                    else:
                        ready(got)
                self.exchange = Exchange(device, message, place, heard, wait=min(wait, left))
                return
            ready(None)
        following()

    @staticmethod
    def _referral(message: DnsMessage, cut: str, name: str) -> bool:
        return any(r.type == "NS" and r.name != cut and below(r.name, cut) and below(name, r.name) for r in message.authority)

    def _learn(self, message: DnsMessage, cut: str) -> None:
        """Put in the cache what the servers of a zone may say: nothing about names that are not theirs."""
        groups: "dict[tuple[str, str], list[DnsRecord]]" = {}
        for record in message.answers:
            if below(record.name, cut):
                groups.setdefault((record.name, record.type), []).append(record)
        for (name, type), records in groups.items():
            self.engine.keep(name, type, records)
        if message.question.type == "ANY" and message.answers:
            self.engine.keep(message.question.name, "ANY", list(message.answers))
        name = message.question.name
        while (name, "CNAME") in groups and message.question.type != "CNAME":
            name = groups[name, "CNAME"][0].value
        soa = [r for r in message.authority if r.type == "SOA"]
        if (name, message.question.type) not in groups and message.question.type != "ANY" and soa:
            self.engine.keep(name, "*" if message.rcode == NXDOMAIN else message.question.type, [], message.rcode, soa)
        for record in message.authority:
            if record.type == "NS" and below(record.name, cut):
                groups.setdefault((record.name, "ns"), []).append(record)
        for (name, type), records in groups.items():
            if type == "ns" and (name, "NS") not in groups:
                self.engine.keep(name, "NS", records)
        hosts = {r.value for rows in groups.values() for r in rows if r.type == "NS"}
        glue: "dict[str, list[DnsRecord]]" = {}
        for record in message.additional:
            if record.type in ("A", "AAAA") and record.name in hosts and below(record.name, cut):
                glue.setdefault(record.name, []).append(record)
        for host, rows in glue.items():
            self.engine.glue[host] = (self.engine.now + max(min(r.ttl for r in rows), 1), [r.value for r in rows])


__all__ = ["Exchange", "Recursor", "Reply", "Zone", "ZoneFetch"]
