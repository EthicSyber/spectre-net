"""A monitoring station: it asks everybody how they are, all the time, and says so when somebody is not well."""
from __future__ import annotations

import html
from collections import deque
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Callable

from .devices import PC
from .errors import ConfigurationError, NetworkError, PacketError, SpectreError
from .packets.http import is_secure, request, split_url
from .packets.snmp import OCTETS, OID, TRAP, TRAP_PORT, Name, Snmp, Value
from .services.http import Fetch
from .services.snmp import fetch, label, number
from .tools import Ping, PingResult

if TYPE_CHECKING:
    from .addresses import IP

KINDS = ("ping", "http", "tcp", "snmp")
TRIES = 3  # bad answers in a row before it is called down
COLUMNS = ("ifName", "ifOperStatus", "ifHCInOctets", "ifHCOutOctets")


@dataclass
class Port:
    """What SNMP says about one interface of something watched."""

    name: str
    up: bool
    received: int = 0  # bytes so far
    sent: int = 0
    rate_in: float = 0.0  # bits a second, between the last two questions
    rate_out: float = 0.0


@dataclass
class Watch:
    """One thing that is checked. ``state`` is PENDING until the first answer, then UP or DOWN."""

    name: str
    target: str  # a host, or an address of a web page
    kind: str = "ping"
    every: float = 30.0
    community: str = "public"
    state: str = "PENDING"
    reason: str = ""
    since: float = 0.0
    took: float | None = None  # seconds for the last answer
    good: int = 0
    bad: int = 0
    streak: int = 0
    ports: dict[int, Port] = field(default_factory=dict)
    asked: float = -1.0
    timer: Any = field(default=None, repr=False)

    @property
    def health(self) -> float:
        """The part of all checks that went well."""
        return self.good / (self.good + self.bad) if self.good + self.bad else 0.0


@dataclass(frozen=True)
class Alert:
    time: float
    stamp: str
    name: str
    text: str
    solved: bool = False

    def __str__(self) -> str:
        return f"{self.stamp} {'OK     ' if self.solved else 'PROBLEM'} {self.name}: {self.text}"


@dataclass(frozen=True)
class Trap:
    """News that a device sent by itself."""

    time: float
    source: "IP"
    what: str
    facts: "tuple[tuple[Name, Value], ...]" = ()


class Monitor(PC):
    """Watches others with ping, web requests and SNMP, collects their logs and traps, and shows it on a web page."""

    kind = "monitor"

    def __init__(self, name: str, ip: str | None = None, gateway: str | None = None,
                 dns: "str | list[str] | None" = None, **options: Any) -> None:
        super().__init__(name, ip, gateway, dns, **options)
        self.watches: dict[str, Watch] = {}
        self.alerts: "deque[Alert]" = deque(maxlen=1000)
        self.traps: "deque[Trap]" = deque(maxlen=1000)
        self.serve_logs()
        self.stack.udp_open(TRAP_PORT, self._trap)
        self.serve_http({"/": self.page})

    def watch(self, target: str, kind: str = "ping", *, name: str = "", every: float = 30.0,
              community: str = "public") -> Watch:
        """Check something every so many seconds: ``ping``, a web page (``http``), a port (``tcp``, such as
        "10.0.0.5:3260"), or the ports and traffic of a device (``snmp``).
        """
        if kind not in KINDS:
            raise ConfigurationError(f"A check is one of {', '.join(KINDS)}, not {kind!r}")
        if every < 5:
            raise ConfigurationError("Checks need at least 5 seconds in between")
        if kind in ("http", "tcp") and not split_url(target, secure=kind == "http") or kind == "tcp" and ":" not in target:
            raise ConfigurationError(f"{target!r} is not a web address" if kind == "http" else
                                     f"{target!r} is not a host and port, such as 10.0.0.5:22")
        name = name or f"{target} {kind}"
        if name in self.watches:
            raise ConfigurationError(f"{self.name} already watches {name!r}")
        watch = self.watches[name] = Watch(name, target, kind, float(every), community)
        self._plan(watch, 1.0)
        return watch

    def unwatch(self, name: str) -> None:
        """Stop checking something, by the name it was given."""
        watch = self.watches.pop(name, None)
        if not watch:
            raise ConfigurationError(f"{self.name} does not watch {name!r}")
        if watch.timer:
            watch.timer.cancel()

    # --- running ---------------------------------------------------------------------------
    def _plan(self, watch: Watch, seconds: float) -> None:
        if self.network and self.powered:
            if watch.timer:
                watch.timer.cancel()
            watch.timer = self.clock.after(seconds, self._check, watch, background=True)

    def _duties_begin(self) -> None:
        super()._duties_begin()
        for turn, watch in enumerate(self.watches.values()):
            watch.asked = -1.0
            self._plan(watch, 1 + turn * 0.1)  # one after the other, not all at once

    def _duties_end(self) -> None:
        super()._duties_end()
        for watch in self.watches.values():
            if watch.timer:
                watch.timer.cancel()
            watch.timer = None

    def _check(self, watch: Watch) -> None:
        self._plan(watch, watch.every)
        begun = self.clock.now
        timer = watch.timer

        def result(problem: str) -> None:
            if watch.timer is timer:
                self._checked(watch, problem, self.clock.now - begun)
        parts = split_url(watch.target, secure=True) if watch.kind in ("http", "tcp") else (watch.target, 0, "/")
        host, port, path = parts

        def found(ips: "list[IP]", error: SpectreError | None) -> None:
            if error:
                result("the name cannot be found")
                return
            ip = ips[0]
            try:
                if watch.kind == "ping":
                    Ping(self, ip, count=1, timeout=4.0, background=True, on_done=lambda r: result(_pinged(r)))
                elif watch.kind == "http":
                    Fetch(self, ip, port, request("GET", path, host), lambda m, e: result(
                        e.message if e else "" if m.status < 400 else f"status {m.status}"), timeout=4.0, background=True,
                          trust=self._trust(host) if is_secure(watch.target) else None)
                elif watch.kind == "tcp":
                    self._knock(ip, port, result)
                else:
                    fetch(self, ip, watch.community, COLUMNS, lambda rows, e: result(
                        self._measured(watch, rows, e)), background=True, tries=4)
            except NetworkError as exc:
                result(exc.message)
        self.resolver.resolve(host.strip("[]"), found)

    def _knock(self, ip: "IP", port: int, result: Callable[[str], None]) -> None:
        conn = self.stack.tcp.connect(ip, port, background=True)
        told: "list[bool]" = []

        def tell(problem: str) -> None:
            if not told:
                told.append(True)
                timer.cancel()
                result(problem)
                conn.abort()
        timer = self.clock.after(4.0, tell, "no answer", background=True)
        conn.on_connect = lambda _: tell("")
        conn.on_close = lambda c: tell(c.error.message if c.error else "closed")

    def _measured(self, watch: Watch, rows: "dict[Name, Value]", error: SpectreError | None) -> str:
        if error:
            watch.asked = -1.0
            return error.message
        now, columns = self.clock.now, [number(c) for c in COLUMNS]
        old, watch.ports = watch.ports, {}
        for name, value in rows.items():
            if name[:-1] != columns[0]:
                continue
            index = name[-1]
            up, came, went = (rows[c + (index,)].value if c + (index,) in rows else 0 for c in columns[1:])
            port = watch.ports[index] = Port(value.value.decode("utf-8", "replace"), up == 1, came, went)
            was = old.get(index)
            if was and watch.asked >= 0 and now > watch.asked:
                # a device that restarted counts from zero again
                port.rate_in = max(0, came - was.received) * 8 / (now - watch.asked)
                port.rate_out = max(0, went - was.sent) * 8 / (now - watch.asked)
            if was and was.up != port.up:
                self._tell(watch.name, f"{port.name} is {'up again' if port.up else 'down'}", port.up)
        watch.asked = now
        return ""

    def _checked(self, watch: Watch, problem: str, took: float) -> None:
        watch.took = None if problem else took
        watch.good, watch.bad = watch.good + (not problem), watch.bad + bool(problem)
        if (watch.state == "DOWN") == bool(problem) and watch.state != "PENDING":
            watch.streak = 0
            watch.reason = problem
            return
        watch.streak += 1
        if problem and watch.streak < TRIES:
            return
        first, watch.state = watch.state == "PENDING", "DOWN" if problem else "UP"
        watch.streak, watch.since, watch.reason = 0, self.clock.now, problem
        if problem:
            self.emit("monitor.alert", watch=watch.name, reason=problem)
            self._tell(watch.name, problem, False)
        elif not first:
            self.emit("monitor.recovered", watch=watch.name)
            self._tell(watch.name, "works again", True)

    def _tell(self, name: str, text: str, solved: bool) -> None:
        self.alerts.append(Alert(self.clock.now, self.journal.stamp(), name, text, solved))

    def _trap(self, data: bytes, src: "IP", *_: Any) -> None:
        try:
            message = Snmp.decode(data)
        except PacketError:
            return
        what = next((v.value for n, v in message.bindings if v.kind == OID and n == number("snmpTrapOID.0")), None)
        if message.pdu != TRAP or what is None:
            return
        trap = Trap(self.clock.now, src, label(what), message.bindings[2:])
        self.traps.append(trap)
        self.emit("monitor.trap", source=src, what=trap.what)
        if trap.what in ("linkDown", "linkUp"):
            port = next((v.value.decode("utf-8", "replace") for _, v in trap.facts if v.kind == OCTETS), "a port")
            self._tell(str(src), f"{port} went {'up' if trap.what == 'linkUp' else 'down'}", trap.what == "linkUp")
        elif trap.what == "coldStart":
            self._tell(str(src), "started", True)

    # --- what it shows ---------------------------------------------------------------------------
    def status(self) -> str:
        """The dashboard as text."""
        down = sum(w.state == "DOWN" for w in self.watches.values())
        out = [f"{len(self.watches)} checks, {down} down"]
        names = [w.name for w in self.watches.values()] + [p.name for w in self.watches.values() for p in w.ports.values()]
        width = max(map(len, names), default=0) + 2
        for w in self.watches.values():
            detail = w.reason if w.state == "DOWN" else f"{w.took * 1000:.1f} ms" if w.took is not None else ""
            out.append(f"{w.state:<9}{w.name:<{width}}{w.health:>4.0%}  {detail}".rstrip())
            out += [f"         {p.name:<{width}}{'up' if p.up else 'down':<6}in {_rate(p.rate_in):<12}"
                    f"out {_rate(p.rate_out)}" for p in w.ports.values() if p.up or p.received]
        if self.alerts:
            out += ["", "Latest alerts:", *(f"  {a}" for a in list(self.alerts)[-8:])]
        return "\n".join(out)

    def page(self) -> str:
        return f"<h1>{html.escape(self.hostname)}</h1>\n<pre>\n{html.escape(self.status())}\n</pre>\n"


def _pinged(result: PingResult) -> str:
    reply = result.replies[0]
    return "" if reply.ok else "no answer" if reply.status == "timeout" else reply.text or reply.status


def _rate(bits: float) -> str:
    for size, unit in ((1e9, "Gbit/s"), (1e6, "Mbit/s"), (1e3, "kbit/s")):
        if bits >= size:
            return f"{bits / size:.1f} {unit}"
    return f"{bits:.0f} bit/s"
