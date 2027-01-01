"""DNS: a server that answers from records, and the resolver every device uses."""
from __future__ import annotations

from dataclasses import replace
from typing import TYPE_CHECKING, Any, Callable

from ..addresses import IP, is_any, to_any, to_ip, to_ip6
from ..errors import (SpectreError, ConfigurationError, DnsNotConfiguredError, DnsServerError,
                      DnsTimeoutError, NameNotFoundError, NetworkError, PacketError)
from ..packets.dns import NOERROR, NXDOMAIN, SERVFAIL, TYPES, DnsMessage, DnsQuestion, DnsRecord
from ..tcp import TcpConnection

if TYPE_CHECKING:
    from ..devices import Device

PORT = 53
MOST = 1232  # bytes in one answer over UDP; most servers draw the line here, and longer ones need TCP
TIMEOUT, ATTEMPTS = 2.0, 4
FORWARD_TIMEOUT = 5.0
FORWARD_NEXT = 1.0  # seconds before the next server is asked as well


def clean(name: str) -> str:
    return name.strip().rstrip(".").lower()


def reverse_name(ip: IP | str) -> str:
    return to_any(ip).reverse_pointer


class DnsServer:
    """Answers for its own records and can pass everything else to ``forwarder``."""

    def __init__(self, device: "Device", records: "dict[str, str | list[str]] | None" = None,
                 forwarder: str | None = None) -> None:
        self.device = device
        self.records: list[DnsRecord] = []
        self._answered: IP | None = None
        self.forwarder = to_any(forwarder) if forwarder else None
        for name, addresses in (records or {}).items():
            for address in [addresses] if isinstance(addresses, str) else addresses:
                self.add(name, address)
        self.running = False
        self.start()

    def add(self, name: str, value: str, type: str = "A", ttl: int = 300, *, ptr: bool = True) -> None:
        """Add a record. An address also gets its reverse (PTR) record unless ``ptr=False``.

        An IPv6 address makes it an AAAA record.
        """
        type = "AAAA" if type.upper() == "A" and ":" in value else type.upper()
        if type not in TYPES:
            raise ConfigurationError(f"DNS record type {type!r} is not supported")
        value = (
            str(to_ip(value))
            if type == "A"
            else str(to_ip6(value)) if type == "AAAA" else value if type == "TXT" else clean(value)
        )
        record = DnsRecord(clean(name), type, value, ttl)
        record.encode()  # fail now rather than when someone asks
        others = [r for r in self.records if r.name == record.name]
        if any("CNAME" in (type, r.type) and r != record for r in others):
            raise ConfigurationError(f"{name}: a CNAME cannot share a name with other records")
        if record not in self.records:
            self.records.append(record)
        if type in ("A", "AAAA") and ptr and not self._find(reverse_name(value), "PTR"):
            self.records.append(DnsRecord(reverse_name(value), "PTR", record.name, ttl))

    def remove(self, name: str, type: str | None = None) -> None:
        name = clean(name)
        gone = [r for r in self.records if r.name == name and type in (None, r.type)]
        self.records = [r for r in self.records if r not in gone and not (
            r.type == "PTR" and r.value == name and any(reverse_name(g.value) == r.name
                                                       for g in gone if g.type in ("A", "AAAA")))]

    def start(self) -> None:
        if not self.running:
            self.socket = self.device.stack.udp_open(PORT, self._query)
            self.device.stack.tcp.listen(PORT, self._accept)
            self.running = True

    def close(self) -> None:
        if self.running:
            self.socket.close()
            self.device.stack.tcp.unlisten(PORT)
            self.running = False

    def _find(self, name: str, type: str) -> list[DnsRecord]:
        return [r for r in self.records if r.name == name and r.type == type]

    def answer(self, question: DnsQuestion) -> tuple[int, list[DnsRecord]]:
        name, found, seen = clean(question.name), [], set()
        while name not in seen:
            seen.add(name)
            exact = self._find(name, question.type)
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
                self._query(raw, conn.remote[0], conn.remote[1], None, reply)
        conn.on_data, conn.on_close = data, lambda c: c.close()

    def _query(self, data: bytes, src: IP, sport: int, iface: Any,
               reply: "Callable[[DnsMessage], None] | None" = None) -> None:
        asked = self.socket.asked
        reply = reply or (lambda message: self._send(message, src, sport, asked))
        try:
            query = DnsMessage.decode(data)
        except PacketError:
            return
        if query.response:
            return
        code, answers = self.answer(query.question)
        self.device.emit("dns.query", client=src, query=query.question.name,
                         type=query.question.type, answers=len(answers))
        if code == NXDOMAIN and self._upstreams():
            self._forward(query, reply)
            return
        reply(replace(query, response=True, rcode=code, answers=tuple(answers), authoritative=True))

    def _send(self, message: DnsMessage, dst: IP, port: int, asked: "IP | None") -> None:
        """Answer from the address that was asked, or the client would not believe it."""
        try:
            local = asked is not None and self.device.stack.is_local(asked)
            raw = message.encode()
            if len(raw) > MOST:
                raw = replace(message, answers=(), truncated=True).encode()
            self.socket.send(raw, dst, port, src=asked if local else None)
        except NetworkError as exc:
            self.device.emit("dns.failed", client=dst, reason=str(exc))

    def _upstreams(self) -> list[IP]:
        return [self.forwarder] if self.forwarder else []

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

        upstream = self.device.stack.udp_open(0, reply, lambda *_: ask())
        giving_up = moving_on = self.device.clock.after(FORWARD_TIMEOUT, finish, failed)
        moving_on = self.device.clock.after(FORWARD_NEXT, ask, True)
        ask()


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
