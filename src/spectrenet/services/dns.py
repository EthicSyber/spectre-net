"""DNS: a server that answers from records and zones, and the resolver every device uses."""
from __future__ import annotations

import hashlib
import zlib
from collections import deque
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Any, Callable, Iterable

from ..addresses import IP, is_any, to_any, to_ip, to_ip6
from ..errors import (SpectreError, ConfigurationError, DnsNotConfiguredError, DnsServerError,
                      DnsTimeoutError, NameNotFoundError, NetworkError, PacketError)
from ..packets.dns import (FORMERR, NOERROR, NOTAUTH, NOTIFY, NOTIMP, NXDOMAIN, QUERY, REFUSED, SERVFAIL, TYPES, DnsMessage,
                           DnsQuestion, DnsRecord)
from ..tcp import TcpConnection
from .recursion import EDNS, Exchange, Recursor, Reply, ZoneFetch
from .zones import Soa, Zone, below, clean, newer, parents, read_zone, check_zone, reverse_zone

if TYPE_CHECKING:
    from ..clock import Timer
    from ..devices import Device

PORT = 53
MOST = 1232  # bytes in one answer over UDP; most servers draw the line here, and longer ones need TCP
TIMEOUT, ATTEMPTS = 2.0, 4
FORWARD_TIMEOUT = 5.0
FORWARD_NEXT = 1.0  # seconds before the next server is asked as well
KEEP = 5000  # questions that a server remembers
NOTICE = 0.5  # seconds after a change before the copies hear of it
FIRST_RETRY = 15.0  # when a copy never got anything yet: twice, and then more and more slowly
SETTINGS = ("recursion", "forward_only", "allow_query", "allow_recursion", "allow_transfer", "also_notify", "notify", "listen_on", "most_ttl",
            "most_no")
ROOTS = tuple(zip("abcdefghijklm", (  # where the root servers of the real internet are
    "198.41.0.4", "170.247.170.2", "192.33.4.12", "199.7.91.13", "192.203.230.10", "192.5.5.241", "192.112.36.4", "198.97.190.53",
    "192.36.148.17", "192.58.128.30", "193.0.14.129", "199.7.83.42", "202.12.27.33")))


def reverse_name(ip: IP | str) -> str:
    return to_any(ip).reverse_pointer


@dataclass
class Asked:
    """One question that a server got, and how it ended."""

    time: float
    client: IP
    port: int
    query: str
    type: str
    tcp: bool = False
    recurse: bool = True
    edns: bool = False
    cookie: bool = False
    server: "IP | None" = None  # the address that was asked
    rcode: int = -1  # -1 while it is not answered
    answers: int = 0

    @property
    def flags(self) -> str:
        """As in BIND's log: + for "find it out for me", E(0) for EDNS, T for TCP, K for a cookie."""
        return f"{'+' if self.recurse else '-'}{'E(0)' * self.edns}{'T' * self.tcp}{'K' * self.cookie}"

    @property
    def handle(self) -> str:
        return f"client @0x7f{zlib.crc32(f'{self.client}{self.port}'.encode()) * 97 % 2 ** 40:010x} {self.client}#{self.port} ({self.query or '.'})"

    def __str__(self) -> str:
        return f"{self.handle}: query: {self.query or '.'} IN {self.type} {self.flags} ({self.server})"


def allowed(device: "Device", rules: "Iterable[str]", ip: IP) -> bool:
    """Whether an address is on a list such as ("!10.0.0.5", "10.0.0.0/24", "localhost"). The first thing that fits counts."""
    for rule in rules:
        wanted, text = not rule.startswith("!"), rule.lstrip("!").strip()
        if text == "any":
            fits = True
        elif text == "localhost":
            fits = device.stack.is_local(ip)
        elif text == "localnets":
            fits = device.stack.is_local(ip) or any(ip in a.network for i in device.stack.interfaces for a in i.addresses) if ip.version == 4 \
                else device.stack.is_local(ip) or ip.is_link_local
        elif "/" in text:
            import ipaddress
            fits = ip in ipaddress.ip_network(text, strict=False)
        else:
            fits = is_any(text) and to_any(text) == ip
        if fits:
            return wanted
    return False


class DnsServer:
    """Answers for its own records and zones, and can find out everything else.

    The simple way is a table of names and a ``forwarder`` that gets the other questions. ``add_zone`` makes it a server like
    those on the internet, with zones, and ``recursion=True`` lets it follow names down from the root servers.
    """

    cookies = True  # what answers look like, as from BIND
    follows = False  # its forwarder is always somebody else's choice

    def __init__(self, device: "Device", records: "dict[str, str | list[str]] | None" = None,
                 forwarder: str | None = None, *, recursion: "bool | None" = None) -> None:
        self.device = device
        self.records: list[DnsRecord] = []
        self._answered: IP | None = None
        self.zones: "dict[str, Zone]" = {}
        self.ahead: "dict[str, Zone]" = {}  # names that others are asked about, by the zone
        self.forwarders: "list[IP]" = []
        self._defaults()
        self.recursion = recursion
        self.questions: "deque[Asked]" = deque(maxlen=KEEP)
        self.listeners: "list[Callable[[str, str, str], None]]" = []  # told what goes in the log: category, severity, text
        self.watchers: "list[Callable[..., None]]" = []  # told about every message: message, address, port, tcp, sent
        self.recursor = Recursor(self)
        self.copies: "dict[str, Copy]" = {}
        self.on_zones: "Callable[[], None] | None" = None  # the zones are not the same ones any more
        self.on_copy: "Callable[[Zone], None] | None" = None  # a copy of a zone arrived
        self._telling: "dict[str, Timer]" = {}
        self._turn = 0
        self._groups: "set[str]" = set()
        if not self.follows:
            self.forwarder = to_any(forwarder) if forwarder else None
        for name, addresses in (records or {}).items():
            for address in [addresses] if isinstance(addresses, str) else addresses:
                self.add(name, address)
        self.running = False
        self.start()

    def _defaults(self) -> None:
        self.recursion: "bool | None" = None
        self.forward_only = False
        self.allow_query: "tuple[str, ...]" = ("any",)
        self.allow_recursion: "tuple[str, ...]" = ("any",)
        self.allow_transfer: "tuple[str, ...]" = ("any",)
        self.also_notify: "list[str]" = []
        self.notify = True
        self.listen_on: "tuple[str, ...] | None" = None
        self.most_ttl, self.most_no = 604800, 10800

    @property
    def forwarder(self) -> "IP | None":
        return self.forwarders[0] if self.forwarders else None

    @forwarder.setter
    def forwarder(self, ip: "IP | str | None") -> None:
        self.forwarders = [to_any(ip)] if ip else []

    @property
    def asker(self) -> "Device":
        """Whose connection is used for asking others."""
        return self.device

    @property
    def full(self) -> bool:
        """Whether it works like the servers of the internet, and not from one simple table."""
        return bool(self.zones or self.ahead) or self.recursion is not None

    @property
    def recursive(self) -> bool:
        """Whether it finds out what it does not know."""
        return bool(self.recursion if self.recursion is not None else self.forwarders)

    # --- its records and zones ----------------------------------------------------------------------
    def add(self, name: str, value: str, type: str = "A", ttl: int = 300, *, ptr: bool = True) -> None:
        """Add a record. An address also gets its reverse (PTR) record unless ``ptr=False``.

        An IPv6 address makes it an AAAA record. In a name of a zone that is here, the record goes into the zone.
        """
        zone = self.zone_for(clean(name))
        if zone and zone.kind == "primary":
            zone.add(clean(name) + ".", value if type.upper() in ("A", "AAAA", "TXT", "CAA") else clean(value) + ".", type, ttl)
            if ptr and type.upper() in ("A", "AAAA"):
                self.add_reverse(clean(name), value, ttl)
            return
        type = "AAAA" if type.upper() == "A" and ":" in value else type.upper()
        if type not in TYPES:
            raise ConfigurationError(f"DNS record type {type!r} is not supported")
        value = (
            str(to_ip(value))
            if type == "A"
            else str(to_ip6(value)) if type == "AAAA" else value if type in ("TXT", "CAA") else clean(value)
        )
        record = DnsRecord(clean(name), type, value, ttl)
        record.encode()  # fail now rather than when someone asks
        others = [r for r in self.records if r.name == record.name]
        if any("CNAME" in (type, r.type) and r != record for r in others):
            raise ConfigurationError(f"{name}: a CNAME cannot share a name with other records")
        if record not in self.records:
            self._put(record)
        if type in ("A", "AAAA") and ptr and not self._find(reverse_name(value), "PTR"):
            self._put(DnsRecord(reverse_name(value), "PTR", record.name, ttl))

    def _put(self, record: DnsRecord) -> None:
        self.records.append(record)
        group = home_of(record.name)
        if group not in self._groups:
            self._groups.add(group)
            if getattr(self, "on_zones", None):
                self.on_zones()  # type: ignore[misc]

    def add_reverse(self, name: str, ip: str, ttl: int = 3600) -> None:
        """The name of an address, if the zone for that is here."""
        zone = self.zone_for(reverse_name(ip))
        if zone and zone.kind == "primary" and not zone.at(reverse_name(ip), "PTR"):
            zone.add(reverse_name(ip) + ".", name + ".", "PTR", ttl)

    def remove(self, name: str, type: str | None = None) -> None:
        name = clean(name)
        zone = self.zone_for(name)
        if zone and zone.kind == "primary":
            zone.remove(name + ".", type)
        gone = [r for r in self.records if r.name == name and type in (None, r.type)]
        self.records = [r for r in self.records if r not in gone and not (
            r.type == "PTR" and r.value == name and any(reverse_name(g.value) == r.name
                                                       for g in gone if g.type in ("A", "AAAA")))]

    def add_zone(self, name: str, records: "dict[str, str | list[str]] | str | None" = None, *, ns: "str | Iterable[str]" = "ns1",
                 primaries: "str | Iterable[str]" = (), file: str = "", ttl: int = 3600, serial: int = 0,
                 refresh: int = 3600, retry: int = 900, expire: int = 604800, minimum: int = 300,
                 also_notify: "Iterable[str]" = (), allow_transfer: "Iterable[str] | None" = None,
                 allow_query: "Iterable[str] | None" = None) -> Zone:
        """Look after a zone such as "office.test", or "10.0.0.0/24" for the names of a network's addresses.

        ``records`` maps names in the zone to addresses ("www", or "@" for the zone itself), or is the text of a zone file.
        ``ns`` names the zone's servers; the first one is this server unless it has an address. With ``primaries`` this is a
        backup server, which copies the zone from there and keeps the copy up to date.
        """
        name = reverse_zone(name) if "/" in name else clean(name)
        if name in self.zones:
            raise ConfigurationError(f"{self.device.name} looks after {name or '.'} already")
        primaries = [primaries] if isinstance(primaries, str) else list(primaries)
        rules = {"also_notify": also_notify, "allow_transfer": None if allow_transfer is None else tuple(allow_transfer),
                 "allow_query": None if allow_query is None else tuple(allow_query)}
        if primaries:
            zone = Zone(name, "secondary", primaries=primaries, file=file, **rules)  # type: ignore[arg-type]
            self.put_zone(zone)
            return zone
        zone = Zone(name, file=file, **rules)  # type: ignore[arg-type]
        if isinstance(records, str):
            zone.records, _ = read_zone(records, name)
            check_zone(zone, "text")
            self.put_zone(zone)
            return zone
        servers = [zone._far(s) for s in ([ns] if isinstance(ns, str) else ns)]
        soa = Soa(servers[0], zone.whole("hostmaster"), serial or self._first_serial(), refresh, retry, expire, minimum)
        zone.records = [DnsRecord(name, "SOA", soa.value, ttl), *(DnsRecord(name, "NS", s, ttl) for s in servers)]
        rows = [(n, a) for n, some in (records or {}).items() for a in ([some] if isinstance(some, str) else some)]
        for label, address in rows:
            zone.add(label, address, ttl=ttl)
        if below(servers[0], name) and not zone.at(servers[0], "A") and not zone.at(servers[0], "AAAA"):
            own = next((a.ip for i in self.device.stack.interfaces for a in i.addresses), None)
            if own:
                zone.add(servers[0] + ".", str(own), ttl=ttl)
        zone.serial = soa.serial
        self.put_zone(zone)
        for label, address in rows:
            self.add_reverse(zone.whole(label), address, ttl)
        return zone

    def _first_serial(self) -> int:
        """The day and a number, as most people do it."""
        return int(f"{self.device.wall.date():%Y%m%d}01") if self.device.network else 1

    def put_zone(self, zone: Zone) -> None:
        """Start to look after a zone that is ready."""
        self.drop_zone(zone.name)
        zone.server = self
        if zone.kind == "forward":
            self.ahead[zone.name] = zone
        else:
            self.zones[zone.name] = zone
        if zone.kind == "secondary":
            self.copies[zone.name] = Copy(self, zone)
            if self.running:
                self.copies[zone.name].begin()
        elif zone.kind == "primary":
            zone.changed = self.device.clock.now if self.device.network else 0.0
            self._tell(zone)
        if self.on_zones:
            self.on_zones()

    def drop_zone(self, name: str) -> None:
        name = clean(name)
        self.zones.pop(name, None)
        self.ahead.pop(name, None)
        if name in self.copies:
            self.copies.pop(name).stop()
        if name in self._telling:
            self._telling.pop(name).cancel()

    def remove_zone(self, name: str) -> None:
        """Stop looking after a zone."""
        name = reverse_zone(name) if "/" in name else clean(name)
        if name not in self.zones and name not in self.ahead:
            raise ConfigurationError(f"{self.device.name} does not look after {name or '.'}")
        self.drop_zone(name)
        if self.on_zones:
            self.on_zones()

    def use_roots(self, servers: "dict[str, str] | None" = None) -> None:
        """Start from these root servers, given as names and addresses, to find names. Without any, from the addresses that the
        root servers of the real internet have."""
        zone = Zone("", "hint", file="/usr/share/dns/root.hints")
        rows = {clean(n): a for n, a in servers.items()} if servers else {f"{letter}.root-servers.net": ip for letter, ip in ROOTS}
        zone.records = [r for host, ip in rows.items() for r in (
            DnsRecord("", "NS", host, 3600000), DnsRecord(host, "AAAA" if ":" in ip else "A", ip, 3600000))]
        if self.recursion is None:
            self.recursion = True
        self.put_zone(zone)

    def zone_for(self, name: str, kind: str = "") -> "Zone | None":
        """The zone that a name is in, as far down as this server knows."""
        for above in parents(name):
            zone = self.ahead.get(above) if kind == "forward" else self.zones.get(above)
            if zone and zone.kind != "hint":
                return zone
        return None

    def zone_changed(self, zone: Zone) -> None:
        zone.changed = self.device.clock.now if self.device.network else 0.0
        if self.running:
            self._tell(zone)

    # --- running -----------------------------------------------------------------------------------------
    def start(self) -> None:
        if not self.running:
            self.socket = self.device.stack.udp_open(PORT, self._query)
            self.socket.only = self._listens
            self.device.stack.tcp.listen(PORT, self._accept)
            self.device.stack.tcp.places[PORT] = self._listens
            self.running = True
            for copy in self.copies.values():
                copy.begin()

    def close(self) -> None:
        if self.running:
            self.socket.close()
            self.device.stack.tcp.unlisten(PORT)
            self.running = False
            self.reset()

    def reset(self) -> None:
        """The power went off, or the program stopped: what was only in memory is gone."""
        self.recursor.reset()
        for copy in self.copies.values():
            copy.stop()
        for timer in self._telling.values():
            timer.cancel()
        self._telling.clear()

    def resume(self) -> None:
        """The power came back."""
        if self.running:
            for copy in self.copies.values():
                copy.begin()

    # --- in a lab file ------------------------------------------------------------------------------------
    def to_dict(self) -> "dict[str, Any]":
        """Its settings, records and zones, for a lab file."""
        def rows(records: "Iterable[DnsRecord]") -> "list[list[Any]]":
            return [[r.name, r.type, r.value, r.ttl] for r in records]
        out: "dict[str, Any]" = {"forwarder": str(self.forwarder) if self.forwarder else None, "records": rows(self.records)}
        if len(self.forwarders) > 1:
            out["forwarders"] = [str(ip) for ip in self.forwarders]
        if not self.running:
            out["running"] = False
        new = DnsServer.__new__(DnsServer)
        DnsServer._defaults(new)
        for name in SETTINGS:
            value = getattr(self, name)
            if value != getattr(new, name):
                out[name] = list(value) if isinstance(value, tuple) else value
        zones = []
        for zone in (*self.zones.values(), *self.ahead.values()):
            if zone.automatic:
                zones.append({"name": zone.name, "automatic": True})
                continue
            row: "dict[str, Any]" = {"name": zone.name, "kind": zone.kind, "file": zone.file, "records": rows(zone.records)}
            for name in ("primaries", "forwarders", "also_notify", "allow_transfer", "allow_query", "notify", "forward_only"):
                value = getattr(zone, name)
                if value not in (None, [], False) or name == "notify" and value is False:
                    row[name] = list(value) if isinstance(value, tuple) else value
            if not zone.loaded:
                row["loaded"] = False
            zones.append(row)
        if zones:
            out["zones"] = zones
        return out

    def load(self, saved: "dict[str, Any]") -> None:
        """Go on with what ``to_dict`` gave."""
        for name, type_, value, ttl in saved["records"]:
            self.add(name, value, type_, ttl, ptr=False)
        if "forwarders" in saved:
            self.forwarders = [to_any(ip) for ip in saved["forwarders"]]
        for name in SETTINGS:
            if name in saved:
                setattr(self, name, tuple(saved[name]) if isinstance(saved[name], list) and name != "also_notify" else saved[name])
        for row in saved.get("zones", ()):
            if row.get("automatic"):
                self.put_zone(empty_zone(row["name"]))
                continue
            rules = {k: tuple(v) if k.startswith("allow") else v for k, v in row.items() if k not in ("name", "kind", "records", "loaded")}
            zone = Zone(row["name"], row["kind"], **rules)
            zone.records = [DnsRecord(*r) for r in row["records"]]
            zone.loaded = row.get("loaded", True)
            self.put_zone(zone)
        if not saved.get("running", True):
            self.close()

    def _listens(self, ip: IP) -> bool:
        return self.listen_on is None or allowed(self.device, self.listen_on, ip)

    def say(self, category: str, severity: str, text: str) -> None:
        """Something for the log."""
        for listener in self.listeners:
            listener(category, severity, text)

    def cookie(self, other: IP, question: bytes = b"") -> bytes:
        """Shows that the one who asks is the one who gets the answer (RFC 7873)."""
        return hashlib.sha256(f"{self.device.name} {other}".encode() + question).digest()[:16 if question else 8]

    # --- answering ------------------------------------------------------------------------------------------
    def _find(self, name: str, type: str) -> list[DnsRecord]:
        return [r for r in self.records if r.name == name and r.type == type]

    def answer(self, question: DnsQuestion) -> tuple[int, list[DnsRecord]]:
        """What the simple table says."""
        name, found, seen = clean(question.name), [], set()
        while name not in seen:
            seen.add(name)
            exact = self._find(name, question.type) if question.type != "ANY" else [r for r in self.records if r.name == name]
            if exact:
                return NOERROR, found + exact
            alias = self._find(name, "CNAME")
            if not alias:
                break
            found += alias
            name = alias[0].value
        known = found or any(r.name == name or r.name.endswith("." + name) for r in self.records)
        return (NOERROR if known else NXDOMAIN), found

    def _accept(self, conn: TcpConnection) -> None:
        """The same over TCP, where every message starts with its length (RFC 7766)."""
        buffer = bytearray()

        def reply(message: DnsMessage) -> None:
            raw = message.encode()
            try:
                conn.send(len(raw).to_bytes(2, "big") + raw)
            except SpectreError:
                pass  # the client has gone

        def data(_: TcpConnection, chunk: bytes) -> None:
            buffer.extend(chunk)
            while len(buffer) >= 2 and len(buffer) >= 2 + (size := int.from_bytes(buffer[:2], "big")):
                raw = bytes(buffer[2:2 + size])
                del buffer[:2 + size]
                self._query(raw, conn.remote[0], conn.remote[1], None, reply, conn.local[0])
        conn.on_data, conn.on_close = data, lambda c: c.close()

    def _query(self, data: bytes, src: IP, sport: int, iface: Any,
               reply: "Callable[[DnsMessage], None] | None" = None, asked: "IP | None" = None) -> None:
        tcp = reply is not None
        asked = asked or self.socket.asked
        send = reply or (lambda message: self._send(message, src, sport, asked))
        try:
            query = DnsMessage.decode(data)
        except PacketError:
            return
        if query.response:
            return
        for watcher in self.watchers:
            watcher(query, src, sport, tcp, False)
        question = query.question
        entry = Asked(self.device.clock.now, src, sport, question.name, question.type, tcp, query.recurse, bool(query.edns),
                      bool(query.cookie), asked)

        def done(message: DnsMessage) -> None:
            entry.rcode, entry.answers = message.rcode, len(message.answers)
            if query.edns:
                message = replace(message, edns=EDNS, cookie=query.cookie[:8] + self.cookie(src, query.cookie[:8]) if query.cookie and self.cookies else b"")
            else:
                message = replace(message, edns=0, cookie=b"")
            for watcher in self.watchers:
                watcher(message, src, sport, tcp, True)
            send(message)
        if query.opcode == NOTIFY:
            done(replace(query, response=True, authoritative=True, answers=(), rcode=self._notified(query, src, sport)))
            return
        if query.opcode != QUERY:
            done(replace(query, response=True, rcode=NOTIMP, available=False))
            return
        self.questions.append(entry)
        self.say("queries", "info", str(entry))
        if self.full:
            self._reply(query, entry, src, done)
            return
        code, answers = self.answer(question)
        self.device.emit("dns.query", client=src, query=question.name, type=question.type, answers=len(answers))
        if question.type == "AXFR":
            code, answers = REFUSED, []
        if code == NXDOMAIN and self._upstreams():
            self._forward(query, done)
            return
        done(replace(query, response=True, rcode=code, answers=tuple(answers), authoritative=True))

    def _reply(self, query: DnsMessage, entry: Asked, src: IP, done: "Callable[[DnsMessage], None]") -> None:
        """Answer as a server with zones."""
        question = query.question
        name, type = clean(question.name), question.type
        may = self.recursive and allowed(self.device, self.allow_recursion, src)
        base = replace(query, response=True, available=may, answers=(), authority=(), additional=())

        def told(answers: int = 0) -> None:
            self.device.emit("dns.query", client=src, query=question.name, type=type, answers=answers)

        def no(code: int, why: str, line: int) -> None:
            told()
            self.say("query-errors", "info", f"{entry.handle}: query failed ({why}) for {name or '.'}/IN/{type} at query.c:{line}")
            done(replace(base, rcode=code))
        zone = self.zone_for(name)
        if type == "AXFR":
            told()
            self._hand_over(query, entry, src, done)
            return
        rules = zone.allow_query if zone and zone.allow_query is not None else self.allow_query
        if (zone or not self.recursive) and not allowed(self.device, rules, src):
            self.say("security", "info", f"{entry.handle}: query '{name or '.'}/{type}/IN' denied")
            no(REFUSED, "REFUSED", 5706)
            return
        if zone and not zone.loaded:
            no(SERVFAIL, "zone not loaded", 5808)
            return
        loose = None if zone or not self.records else self.answer(question)
        if loose and loose[0] == NOERROR:
            told(len(loose[1]))
            done(replace(base, authoritative=True, answers=tuple(loose[1])))
            return
        if zone:
            found = zone.find(name, type)
            last = found.answers[-1] if found.answers else None
            leaves = last is not None and last.type == "CNAME" and type not in ("CNAME", "ANY") and not below(last.value, zone.name)
            if not found.away and not (leaves and query.recurse and may):
                told(len(found.answers))
                authority: "list[DnsRecord]" = []
                if found.rcode == NXDOMAIN or not found.answers or last and last.type == "CNAME" and type not in ("CNAME", "ANY") and not leaves:
                    authority = zone.soa_record()
                elif not query.recurse and not leaves and not (name == zone.name and type == "NS"):
                    authority = zone.at(zone.name, "NS")
                done(replace(base, authoritative=True, rcode=found.rcode, answers=self._turned(found.answers), authority=self._turned(authority),
                             additional=self._extra([*found.answers, *authority])))
                return
            if found.away and not (query.recurse and may):
                told()
                done(replace(base, authoritative=bool(found.answers), answers=tuple(found.answers), authority=self._turned(found.away),
                             additional=self._extra(found.away)))
                return
        if not may or not allowed(self.device, self.allow_query, src):
            if self.recursive:
                self.say("security", "info", f"{entry.handle}: query (cache) '{name or '.'}/{type}/IN' denied (allow-query-cache did not match)")
            no(REFUSED, "REFUSED", 5706)
            return
        if not query.recurse:
            told()
            known = self.recursor.recall(name, type)
            if known:
                near = self.recursor.cache.get((self.recursor.nearest(name)[0], "NS"))
                authority = known[2] or (near.records if near and type != "NS" else [])
                done(replace(base, rcode=known[0], answers=self._turned(known[1]), authority=tuple(authority), additional=self._extra([*known[1], *authority])))
            else:
                cut, hosts = self.recursor.nearest(name)
                rows = [DnsRecord(cut, "NS", h, 86400) for h in hosts] or [r for r in (self.zones[""].records if "" in self.zones else ()) if r.type == "NS"]
                done(replace(base, authority=tuple(rows), additional=self._extra(rows)))
            return
        told()

        def ready(code: int, answers: "list[DnsRecord]", soa: "list[DnsRecord]") -> None:
            if code == SERVFAIL:
                self.say("query-errors", "info", f"{entry.handle}: query failed (failure) for {name or '.'}/IN/{type} at query.c:7922")
            done(replace(base, rcode=code, answers=self._turned(answers), authority=tuple(soa), additional=self._extra(answers)))
        self.recursor.find(name, type, ready)

    def _turned(self, records: "Iterable[DnsRecord]") -> "tuple[DnsRecord, ...]":
        """Several addresses of one name take turns in being the first."""
        groups: "dict[tuple[str, str], list[DnsRecord]]" = {}
        for record in records:
            groups.setdefault((record.name, record.type), []).append(record)
        if any(len(rows) > 1 for rows in groups.values()):
            self._turn += 1
        return tuple(r for rows in groups.values() for r in (*rows[(self._turn - 1) % len(rows):], *rows[:(self._turn - 1) % len(rows)]))

    def _extra(self, records: "Iterable[DnsRecord]") -> "tuple[DnsRecord, ...]":
        """The addresses of the computers that an answer mentions, when they are known anyway."""
        out: "list[DnsRecord]" = []
        for host in dict.fromkeys(r.value.split()[-1] for r in records if r.type in ("NS", "MX", "SRV") and r.value):
            zone = self.zone_for(host) or self.zones.get("")
            rows = [r for type in ("A", "AAAA") for r in zone.at(host, type)] if zone else []
            if not rows:
                rows = [r for type in ("A", "AAAA") for r in (self.recursor.recall(host, type) or (0, [], []))[1] if r.type == type]
            if not rows and self.recursive:
                until, glue = self.recursor.glue.get(host, (0.0, []))
                left = int(until - self.device.clock.now)
                rows = [DnsRecord(host, "AAAA" if ":" in a else "A", a, left) for a in glue if left > 0]
            out += rows
        return tuple(out)

    def _send(self, message: DnsMessage, dst: IP, port: int, asked: "IP | None") -> None:
        """Answer from the address that was asked, or the client would not believe it."""
        try:
            local = asked is not None and self.device.stack.is_local(asked)
            raw = message.encode()
            if len(raw) > MOST:
                raw = replace(message, answers=(), authority=(), additional=(), truncated=True).encode()
            self.socket.send(raw, dst, port, src=asked if local else None)
        except NetworkError as exc:
            self.device.emit("dns.failed", client=dst, reason=str(exc))

    def _upstreams(self) -> list[IP]:
        return list(self.forwarders) or ([self.forwarder] if self.forwarder else [])

    def _forward(self, query: DnsMessage, answer: "Callable[[DnsMessage], None]") -> None:
        """Ask the servers further on. When one stays silent or can't be reached, the next one is asked as well."""
        servers = self._upstreams()
        servers.sort(key=lambda s: s != self._answered)  # the one that answered last time goes first
        waiting = iter(list(servers))
        failed = replace(query, response=True, rcode=SERVFAIL)

        def finish(message: DnsMessage) -> None:
            giving_up.cancel()
            moving_on.cancel()
            upstream.close()
            answer(message)

        def reply(data: bytes, src: IP, *_: Any) -> None:
            try:
                message = DnsMessage.decode(data)
            except PacketError:
                return
            if src in servers and message.ident == query.ident and message.response:
                self._answered = src
                finish(replace(message, authoritative=False))

        def ask(silent: bool = False) -> None:
            nonlocal moving_on
            moving_on.cancel()
            for server in waiting:
                try:
                    upstream.send(query.encode(), server, PORT)
                except NetworkError:
                    continue
                moving_on = self.device.clock.after(FORWARD_NEXT, ask, True)
                return
            if not silent:  # nobody is left, and the last one can't be reached
                finish(failed)

        upstream = self.asker.stack.udp_open(0, reply, lambda *_: ask())
        giving_up = moving_on = self.device.clock.after(FORWARD_TIMEOUT, finish, failed)
        moving_on = self.device.clock.after(FORWARD_NEXT, ask, True)
        ask()

    # --- whole zones, to backup servers ------------------------------------------------------------------------
    def _hand_over(self, query: DnsMessage, entry: Asked, src: IP, done: "Callable[[DnsMessage], None]") -> None:
        name = clean(query.question.name)
        zone = self.zones.get(name)
        base = replace(query, response=True, available=False)
        if not entry.tcp:
            done(replace(base, rcode=FORMERR))
            return
        if not zone or zone.kind not in ("primary", "secondary") or not zone.loaded:
            self.say("xfer-out", "info", f"{entry.handle}: bad zone transfer request: '{name or '.'}/IN': non-authoritative zone (NOTAUTH)")
            done(replace(base, rcode=NOTAUTH))
            return
        rules = zone.allow_transfer if zone.allow_transfer is not None else self.allow_transfer
        if not allowed(self.device, rules, src):
            self.say("security", "error", f"{entry.handle}: zone transfer '{name or '.'}/AXFR/IN' denied")
            done(replace(base, rcode=REFUSED))
            return
        label = f"{entry.handle}: transfer of '{name or '.'}/IN': AXFR"
        self.say("xfer-out", "info", f"{label} started (serial {zone.serial})")
        rows = zone.records
        rows = [*rows, rows[0]]
        parts = [rows[i:i + 400] for i in range(0, len(rows), 400)]
        size = 0
        for part in parts:
            message = replace(base, authoritative=True, answers=tuple(part))
            size += len(message.encode())
            done(message)
        self.device.emit("dns.transfer", zone=name or ".", serial=zone.serial, client=src)
        self.say("xfer-out", "info", f"{label} ended: {len(parts)} messages, {len(rows)} records, {size} bytes, 0.001 secs "
                                     f"({size * 1000} bytes/sec) (serial {zone.serial})")

    def _tell(self, zone: Zone) -> None:
        """Tell the other servers of a zone that it changed (RFC 1996)."""
        if zone.name in self._telling:
            self._telling[zone.name].cancel()
        if self.device.network and (zone.notify if zone.notify is not None else self.notify) and not zone.automatic:
            self._telling[zone.name] = self.device.clock.after(NOTICE, self.send_notify, zone, background=True)

    def send_notify(self, zone: Zone) -> None:
        self._telling.pop(zone.name, None)
        soa = zone.soa
        if not soa or not self.running or self.zones.get(zone.name) is not zone:
            return
        places = list(dict.fromkeys(to_any(a) for a in (*zone.also_notify, *self.also_notify, *(
            a for r in zone.at(zone.name, "NS") if r.value != clean(soa.primary) for a in map(str, self.recursor.addresses(r.value))))))
        places = [p for p in places if not self.device.stack.is_local(p) and str(p) not in zone.primaries]
        if not places:
            return
        self.say("notify", "info", f"zone {zone.title}/IN: sending notifies (serial {zone.serial})")
        for place in places:
            self._notify(zone, place, 3)

    def _notify(self, zone: Zone, place: IP, tries: int) -> None:
        message = DnsMessage(self.device.clock.random.randrange(65536), DnsQuestion(zone.name, "SOA"), tuple(zone.at(zone.name, "SOA")),
                             authoritative=True, recurse=False, opcode=NOTIFY)

        def done(reply: Reply) -> None:
            if not reply.message and self.running:
                if tries > 1:
                    self._notify(zone, place, tries - 1)
                else:
                    self.say("notify", "info", f"zone {zone.title}/IN: notify to {place}#53: retries exceeded")
        Exchange(self.device, message, place, done, wait=15.0, background=True)

    def _notified(self, query: DnsMessage, src: IP, port: int) -> int:
        name = clean(query.question.name)
        zone, who = self.zones.get(name), Asked(0.0, src, port, query.question.name, "SOA").handle.rsplit(" (", 1)[0]
        if not zone or zone.kind not in ("primary", "secondary"):
            self.say("notify", "info", f"{who}: received notify for zone '{name or '.'}': not authoritative")
            return NOTAUTH
        self.say("notify", "info", f"{who}: received notify for zone '{name or '.'}'")
        if zone.kind == "secondary":
            if str(src) not in zone.primaries:
                self.say("general", "info", f"zone {zone.title}/IN: refused notify from non-primary: {src}#{port}")
                return REFUSED
            serial = Soa.read(query.answers[0].value).serial if query.answers and query.answers[0].type == "SOA" else None
            if zone.loaded and serial is not None and not newer(serial, zone.serial):
                self.say("general", "info", f"zone {zone.title}/IN: notify from {src}#{port}: zone is up to date")
            else:
                self.say("general", "info", f"zone {zone.title}/IN: notify from {src}#{port}: " + (f"serial {serial}" if serial is not None else "no serial"))
                self.device.clock.after(0, self.copies[name].look)
        return NOERROR


def home_of(name: str) -> str:
    """The zone that a name of the simple table would be in if somebody wrote zones for it."""
    labels = name.split(".")
    if name.endswith(".in-addr.arpa"):
        return ".".join(labels[-5:] if len(labels) > 5 else labels)
    if name.endswith(".ip6.arpa"):
        return ".".join(labels[-18:])
    return ".".join(labels[-2:])


def empty_zone(name: str) -> Zone:
    """One of the zones that BIND makes up, so that nobody asks the internet about private addresses."""
    zone = Zone(name)
    zone.records = [DnsRecord(name, "SOA", f"{name} . 0 28800 7200 604800 86400", 86400), DnsRecord(name, "NS", name, 86400)]
    zone.automatic = True
    return zone


class RouterNames(DnsServer):
    """"ip dns server": a router that answers from its "ip host" lines, asks its name servers about the rest, and remembers."""

    cookies, follows = False, True

    def __init__(self, device: "Device") -> None:
        super().__init__(device, recursion=True)
        self.forward_only = True

    @property
    def records(self) -> "list[DnsRecord]":
        hosts = self.device.resolver
        return [DnsRecord(clean(name), type, str(ip), 10) for type, known in (("A", hosts.hosts), ("AAAA", hosts.hosts6)) for name, ip in known.items()]

    @records.setter
    def records(self, _: Any) -> None:
        """They are the router's own."""

    @property
    def forwarders(self) -> "list[IP]":
        return list(self.device.resolver.servers)

    @forwarders.setter
    def forwarders(self, _: Any) -> None:
        """It follows the router."""


class Copy:
    """Keeps a backup server's copy of one zone up to date: asks the primary for its serial number, and fetches what is new."""

    def __init__(self, server: DnsServer, zone: Zone) -> None:
        self.server, self.zone, self.device = server, zone, server.device
        self.timer: "Timer | None" = None
        self.end: "Timer | None" = None
        self.busy: "Exchange | ZoneFetch | None" = None
        self.failed = 0

    def begin(self) -> None:
        self.stop()
        if self.device.network:
            self._expiry()
            self.timer = self.device.clock.after(0, self.look)

    def stop(self) -> None:
        for timer in (self.timer, self.end):
            if timer:
                timer.cancel()
        if isinstance(self.busy, Exchange):
            self.busy.cancel()
        elif self.busy:
            self.busy.done = lambda *_: None
        self.timer = self.end = self.busy = None

    def _expiry(self) -> None:
        """Without its primary, a copy is good until the zone says so, and not longer."""
        if self.end:
            self.end.cancel()
        soa = self.zone.soa
        if self.zone.loaded and soa:
            left = max(self.zone.refreshed + soa.expire - self.device.clock.now, 0.0)
            self.end = self.device.clock.after(left, self._expired, background=True)

    def _expired(self) -> None:
        self.zone.loaded = False
        self.server.say("general", "warning", f"zone {self.zone.title}/IN: expired")

    def _later(self, failed: bool) -> None:
        soa = self.zone.soa
        if self.timer:
            self.timer.cancel()
        if failed and not self.zone.loaded:
            wait = min(FIRST_RETRY * 2 ** max(self.failed - 1, 0), 21600.0)
            self.failed += 1
        else:
            wait, self.failed = float((soa.retry if failed else soa.refresh) if soa else FIRST_RETRY), 0
        self.zone.next_look = self.device.clock.now + wait
        self.timer = self.device.clock.after(wait, self.look, background=True)

    def look(self, places: "list[str] | None" = None, force: bool = False, tries: int = 3) -> None:
        """Ask the first primary that answers whether there is something new."""
        if self.busy or not self.server.running:
            return
        places = list(self.zone.primaries) if places is None else places
        if not places:
            self._later(True)
            return
        place = to_any(places[0])
        if force:
            self.fetch(place, places[1:])
            return
        name = self.zone.title
        query = DnsMessage(self.device.clock.random.randrange(65536), DnsQuestion(self.zone.name, "SOA"), recurse=False, edns=EDNS)

        def heard(reply: Reply) -> None:
            self.busy = None
            message = reply.message
            if message is None:
                if reply.why == "timed out" and tries > 1:
                    self.look(places, tries=tries - 1)
                    return
                self.server.say("general", "info", f"zone {name}/IN: refresh: failure trying primary {place}#53 (source 0.0.0.0#0): {reply.why}")
                self.look(places[1:])
                return
            soa = next((r for r in message.answers if r.type == "SOA"), None)
            if message.rcode or not message.authoritative or not soa:
                code = {NXDOMAIN: "NXDOMAIN", REFUSED: "REFUSED", SERVFAIL: "SERVFAIL"}.get(message.rcode, "NOERROR")
                self.server.say("general", "info", f"zone {name}/IN: refresh: unexpected rcode ({code}) from primary {place}#53 (source 0.0.0.0#0)"
                                if message.rcode else f"zone {name}/IN: refresh: non-authoritative answer from primary {place}#53 (source 0.0.0.0#0)")
                self.look(places[1:])
                return
            serial = Soa.read(soa.value).serial
            if self.zone.loaded and not newer(serial, self.zone.serial):
                if serial != self.zone.serial:
                    self.server.say("general", "info", f"zone {name}/IN: serial number ({serial}) received from primary {place}#53 < ours ({self.zone.serial})")
                self.zone.refreshed = self.device.clock.now
                self._expiry()
                self._later(False)
                return
            self.fetch(place, places[1:])
        self.busy = Exchange(self.device, query, place, heard, wait=15.0, background=True)

    def fetch(self, place: IP, others: "list[str]") -> None:
        """Copy the whole zone."""
        zone, name, say = self.zone, self.zone.title, self.server.say
        say("xfer-in", "info", f"zone {name}/IN: Transfer started.")
        head = f"transfer of '{name}/IN' from {place}#53"

        def arrived(records: "list[DnsRecord]", why: str, messages: int, size: int, took: float) -> None:
            self.busy = None
            if why:
                say("xfer-in", "error", f"{head}: failed while receiving responses: {why}")
                say("xfer-in", "info", f"{head}: Transfer status: {why}")
                say("xfer-in", "info", f"{head}: Transfer completed: {messages} messages, {len(records)} records, {size} bytes, {took:.3f} secs "
                                       f"({round(size / max(took, .001))} bytes/sec) (serial 0)")
                self.look(others) if others else self._later(True)
                return
            zone.records = records[:-1]
            zone.loaded, zone.changed = True, self.device.clock.now
            zone.refreshed = self.device.clock.now
            say("xfer-in", "info", f"zone {name}/IN: transferred serial {zone.serial}")
            say("xfer-in", "info", f"{head}: Transfer status: success")
            say("xfer-in", "info", f"{head}: Transfer completed: {messages} messages, {len(records)} records, {size} bytes, {took:.3f} secs "
                                   f"({round(size / max(took, .001))} bytes/sec) (serial {zone.serial})")
            self.device.emit("dns.copied", zone=name, serial=zone.serial, source=place)
            if self.server.on_copy:
                self.server.on_copy(zone)
            self._expiry()
            self._later(False)
            self.server._tell(zone)
        self.busy = ZoneFetch(self.device, zone.name, place, arrived)
        if not self.busy.over and self.busy.conn:
            say("xfer-in", "info", f"{head}: connected using {place}#53")


Callback = Callable[["DnsMessage | None", "SpectreError | None"], None]


class Resolver:
    """Looks names up in the hosts table, the cache, then the DNS servers."""

    def __init__(self, device: "Device") -> None:
        self.device = device
        self.servers: list[IP] = []
        self.from_dhcp = False
        self.stopped = False  # by "systemctl stop systemd-resolved": nothing is looked up any more
        self.inside: list[IP] = []  # those of a VPN, which take over while it is on
        self.domain = ""
        self.hosts: dict[str, IP] = {}
        self.hosts6: dict[str, IP] = {}
        self.cache: dict[tuple[str, str], tuple[float, DnsMessage]] = {}

    def add_host(self, name: str, ip: str) -> None:
        (self.hosts6 if ":" in ip else self.hosts)[clean(name)] = to_any(ip)

    @property
    def in_use(self) -> list[IP]:
        return [] if self.stopped else self.inside or self.servers + self.device.stack.v6.dns

    def query(self, name: str, type: str, callback: Callback, server: IP | None = None,
              avoid: Any = None) -> None:
        """Ask for one record type. ``callback(message, error)`` always runs, maybe at once.

        ``avoid`` is an interface that the question must not go through.
        """
        name, type = clean(name), type.upper()
        cached = self.cache.get((name, type))
        if cached and server is None:
            if cached[0] > self.device.clock.now:
                callback(cached[1], None)
                return
            del self.cache[name, type]
        servers = [server] if server else self.in_use
        if not servers:
            callback(None, DnsNotConfiguredError(f"Cannot look up {name}: no DNS server is configured"))
            return
        try:
            ident = self.device.clock.random.randrange(65536)
            wire = DnsMessage(ident, DnsQuestion(name, type)).encode()
        except PacketError as exc:
            callback(None, exc)
            return
        plan = servers * ATTEMPTS
        state: dict[str, Any] = {"turn": -1, "timer": None}

        def finish(message: DnsMessage | None, error: SpectreError | None) -> None:
            state["timer"] and state["timer"].cancel()
            socket.close()
            if message and message.answers and server is None:
                expires = self.device.clock.now + min(r.ttl for r in message.answers)
                self.cache[name, type] = (expires, message)
            callback(message, error)

        def attempt() -> None:
            state["timer"] and state["timer"].cancel()
            state["turn"] += 1
            if state["turn"] >= len(plan):
                finish(None, DnsTimeoutError(f"No DNS server answered for {name}", name=name))
                return
            state["timer"] = self.device.clock.after(TIMEOUT, attempt)
            try:
                socket.send(wire, plan[state["turn"]], PORT, avoid=avoid)
            except NetworkError:
                attempt()

        def reply(data: bytes, src: IP, *_: Any) -> None:
            try:
                message = DnsMessage.decode(data)
            except PacketError:
                return
            if message.ident != ident or not message.response or src != plan[state["turn"]]:
                return
            if message.truncated:  # the whole answer only fits over TCP
                state["timer"].cancel()
                state["timer"] = self.device.clock.after(0, lambda: None)
                Exchange(self.device, DnsMessage(ident, DnsQuestion(name, type)), src, lambda r: judge(r.message) if r.message else attempt(), tcp=True)
                return
            judge(message)

        def judge(message: DnsMessage) -> None:
            if message.rcode == NXDOMAIN:
                finish(message, NameNotFoundError(f"{name} does not exist", name=name))
            elif message.rcode != NOERROR:
                finish(message, DnsServerError(f"The DNS server could not look up {name}", name=name))
            else:
                finish(message, None)

        socket = self.device.stack.udp_open(0, reply, lambda *_: attempt())
        attempt()

    def resolve(self, name: str, callback: Callable[[list[IP], SpectreError | None], None],
                version: int | None = None) -> None:
        """Name to addresses, trying the search domain for short names.

        ``version`` asks for one kind of address. Without it, a device that can reach
        the IPv6 internet asks for both and puts IPv6 first.
        """
        if is_any(name):
            if version in (None, to_any(name).version):
                callback([to_any(name)], None)
            else:
                callback([], NameNotFoundError(f"{name} is not an IPv{version} address", name=name))
            return
        key = clean(name)
        known = [table[key] for v, table in ((6, self.hosts6), (4, self.hosts)) if key in table and version in (None, v)
                 and (v == 4 or version == 6 or key not in self.hosts or self.device.stack.v6.is_global)]
        if known:
            callback(known, None)
            return
        if key == "localhost" or key == self.device.hostname.lower():
            own: list[IP] = self.device.ip6() if version == 6 else [a.ip for i in self.device.stack.interfaces for a in i.addresses]
            home = to_any("::1" if version == 6 else "127.0.0.1")
            callback([home] if key == "localhost" or not own else own[:1], None)
            return
        if version is None and self.device.stack.v6.is_global:
            def both(first: list[IP], _: SpectreError | None) -> None:
                self._search(key, "A", lambda rest, error: callback(first + rest, None if first else error))
            self._search(key, "AAAA", both)
        else:
            self._search(key, "AAAA" if version == 6 else "A", callback)

    def _search(self, key: str, type: str, callback: Callable[[list[IP], SpectreError | None], None]) -> None:
        names = [f"{key}.{self.domain}", key] if self.domain and "." not in key else [key]

        def got(message: DnsMessage | None, error: SpectreError | None) -> None:
            found = [to_any(r.value) for r in message.answers if r.type == type] if message and not error else []
            if found:
                callback(found, None)
            elif names and (error is None or isinstance(error, NameNotFoundError)):
                self.query(names.pop(0), type, got)
            else:
                callback([], error or NameNotFoundError(f"{key} has no address", name=key))

        self.query(names.pop(0), type, got)
