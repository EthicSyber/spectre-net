"""DNS: a server that answers from records, and the resolver every device uses."""
from __future__ import annotations

from dataclasses import replace
from ipaddress import IPv4Address
from typing import TYPE_CHECKING, Any, Callable

from ..addresses import is_ip, to_ip
from ..errors import (SpectreError, ConfigurationError, DnsNotConfiguredError, DnsServerError,
                      DnsTimeoutError, NameNotFoundError, NetworkError, PacketError)
from ..packets.dns import NOERROR, NXDOMAIN, SERVFAIL, TYPES, DnsMessage, DnsQuestion, DnsRecord

if TYPE_CHECKING:
    from ..devices import Device

PORT = 53
TIMEOUT, ATTEMPTS = 2.0, 4
FORWARD_TIMEOUT = 5.0


def clean(name: str) -> str:
    return name.strip().rstrip(".").lower()


def reverse_name(ip: IPv4Address | str) -> str:
    return to_ip(ip).reverse_pointer


class DnsServer:
    """Answers for its own records and can pass everything else to ``forwarder``."""

    def __init__(self, device: "Device", records: dict[str, str] | None = None,
                 forwarder: str | None = None) -> None:
        self.device = device
        self.records: list[DnsRecord] = []
        self.forwarder = to_ip(forwarder) if forwarder else None
        for name, address in (records or {}).items():
            self.add(name, address)
        self.socket = device.stack.udp_open(PORT, self._query)

    def add(self, name: str, value: str, type: str = "A", ttl: int = 300, *, ptr: bool = True) -> None:
        """Add a record. An A record also gets its reverse (PTR) record unless ``ptr=False``."""
        type = type.upper()
        if type not in TYPES:
            raise ConfigurationError(f"DNS record type {type!r} is not supported")
        value = str(to_ip(value)) if type == "A" else value if type == "TXT" else clean(value)
        record = DnsRecord(clean(name), type, value, ttl)
        record.encode()  # fail now rather than when someone asks
        others = [r for r in self.records if r.name == record.name]
        if any("CNAME" in (type, r.type) and r != record for r in others):
            raise ConfigurationError(f"{name}: a CNAME cannot share a name with other records")
        if record not in self.records:
            self.records.append(record)
        if type == "A" and ptr and not self._find(reverse_name(value), "PTR"):
            self.records.append(DnsRecord(reverse_name(value), "PTR", record.name, ttl))

    def remove(self, name: str, type: str | None = None) -> None:
        name = clean(name)
        gone = [r for r in self.records if r.name == name and type in (None, r.type)]
        self.records = [r for r in self.records if r not in gone and not (
            r.type == "PTR" and r.value == name and any(reverse_name(g.value) == r.name
                                                       for g in gone if g.type == "A"))]

    def close(self) -> None:
        self.socket.close()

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

    def _query(self, data: bytes, src: IPv4Address, sport: int, iface: Any) -> None:
        try:
            query = DnsMessage.decode(data)
        except PacketError:
            return
        if query.response:
            return
        code, answers = self.answer(query.question)
        self.device.emit("dns.query", client=src, query=query.question.name,
                         type=query.question.type, answers=len(answers))
        if code == NXDOMAIN and self.forwarder:
            self._forward(query, src, sport)
            return
        self._send(replace(query, response=True, rcode=code, answers=tuple(answers),
                           authoritative=True), src, sport)

    def _send(self, message: DnsMessage, dst: IPv4Address, port: int) -> None:
        try:
            self.socket.send(message.encode(), dst, port)
        except NetworkError as exc:
            self.device.emit("dns.failed", client=dst, reason=str(exc))

    def _forward(self, query: DnsMessage, client: IPv4Address, port: int) -> None:
        def finish(message: DnsMessage) -> None:
            timer.cancel()
            upstream.close()
            self._send(message, client, port)

        def reply(data: bytes, src: IPv4Address, *_: Any) -> None:
            try:
                message = DnsMessage.decode(data)
            except PacketError:
                return
            if src == self.forwarder and message.ident == query.ident and message.response:
                finish(replace(message, authoritative=False))

        failed = replace(query, response=True, rcode=SERVFAIL)
        upstream = self.device.stack.udp_open(0, reply, lambda *_: finish(failed))
        timer = self.device.clock.after(FORWARD_TIMEOUT, finish, failed)
        try:
            upstream.send(query.encode(), self.forwarder, PORT)
        except NetworkError:
            finish(failed)


Callback = Callable[["DnsMessage | None", "SpectreError | None"], None]


class Resolver:
    """Looks names up in the hosts table, the cache, then the DNS servers."""

    def __init__(self, device: "Device") -> None:
        self.device = device
        self.servers: list[IPv4Address] = []
        self.from_dhcp = False
        self.domain = ""
        self.hosts: dict[str, IPv4Address] = {}
        self.cache: dict[tuple[str, str], tuple[float, DnsMessage]] = {}

    def add_host(self, name: str, ip: str) -> None:
        self.hosts[clean(name)] = to_ip(ip)

    def query(self, name: str, type: str, callback: Callback, server: IPv4Address | None = None) -> None:
        """Ask for one record type. ``callback(message, error)`` always runs, maybe at once."""
        name, type = clean(name), type.upper()
        cached = self.cache.get((name, type))
        if cached and server is None:
            if cached[0] > self.device.clock.now:
                callback(cached[1], None)
                return
            del self.cache[name, type]
        servers = [server] if server else list(self.servers)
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
                socket.send(wire, plan[state["turn"]], PORT)
            except NetworkError:
                attempt()

        def reply(data: bytes, src: IPv4Address, *_: Any) -> None:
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

    def resolve(self, name: str, callback: Callable[[list[IPv4Address], SpectreError | None], None]) -> None:
        """Name to addresses, trying the search domain for short names."""
        if is_ip(name):
            callback([to_ip(name)], None)
            return
        key = clean(name)
        if key in self.hosts:
            callback([self.hosts[key]], None)
            return
        if key == "localhost" or key == self.device.hostname.lower():
            own = [i.ip for i in self.device.stack.interfaces]
            callback([to_ip("127.0.0.1")] if key == "localhost" or not own else own[:1], None)
            return
        names = [f"{key}.{self.domain}", key] if self.domain and "." not in key else [key]

        def got(message: DnsMessage | None, error: SpectreError | None) -> None:
            found = [to_ip(r.value) for r in message.answers if r.type == "A"] if message and not error else []
            if found:
                callback(found, None)
            elif names and (error is None or isinstance(error, NameNotFoundError)):
                self.query(names.pop(0), "A", got)
            else:
                callback([], error or NameNotFoundError(f"{name} has no address", name=name))

        self.query(names.pop(0), "A", got)
