"""A load balancer, in the style of HAProxy: one address for clients, and many servers behind it."""
from __future__ import annotations

import re
import zlib
from collections import deque
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Callable

from .errors import ConfigurationError, NetworkError, PacketError, SpectreError
from .packets.http import HttpMessage, HttpReader, request, response
from .services.http import Fetch
from .tcp import TcpConnection

if TYPE_CHECKING:
    from .addresses import IP
    from .clock import Timer
    from .devices import Device

METHODS = ("roundrobin", "leastconn", "source")
QUEUE_TIME = 5.0  # seconds a request waits for a free server
CONNECT_TIME = 5.0  # seconds before a server that does not answer is given up
ANSWER_TIME = 30.0
RETRIES = 3
NAME = re.compile(r"[A-Za-z0-9_.:-]+")


@dataclass
class Server:
    """One of the machines that do the work. ``state`` is UP, DOWN, DRAIN (no new clients) or MAINT."""

    name: str
    host: str
    port: int = 80
    weight: int = 1
    backup: bool = False  # only used when all others are down
    maxconn: int = 0  # 0 is no limit
    check: bool = True
    healthy: bool = True
    admin: str = ""  # "DRAIN" or "MAINT"
    reason: str = ""
    streak: int = 0  # checks in a row that disagree with the present state
    ip: Any = None
    current: int = 0
    total: int = 0
    failures: int = 0
    changed: float = 0.0
    credit: float = 0.0  # for taking turns by weight
    timer: "Timer | None" = field(default=None, repr=False)

    @property
    def state(self) -> str:
        return self.admin or ("UP" if self.healthy else "DOWN")

    @property
    def full(self) -> bool:
        return bool(self.maxconn) and self.current >= self.maxconn


@dataclass
class Backend:
    """A group of servers that all do the same."""

    name: str
    mode: str = "http"  # "tcp" passes bytes on without looking at them
    balance: str = "roundrobin"
    servers: "list[Server]" = field(default_factory=list)
    check: str = ""  # path to ask for; empty only tries to connect
    inter: float = 2.0  # seconds between checks
    rise: int = 2  # good checks before a server is used again
    fall: int = 3  # bad ones before it is not
    cookie: str = ""  # name of the cookie that brings a client back to the same server
    waiting: "deque[Any]" = field(default_factory=deque, repr=False)

    def server(self, name: str) -> Server:
        for server in self.servers:
            if server.name == name:
                return server
        raise ConfigurationError(f"{self.name} has no server {name!r}")

    @property
    def usable(self) -> "list[Server]":
        up = [s for s in self.servers if s.state == "UP"]
        return [s for s in up if not s.backup] or [s for s in up if s.backup][:1]

    def choose(self, client: "IP", tried: "tuple[Server, ...] | list[Server]" = ()) -> Server | None:
        """Whose turn it is. None when every server is down or full."""
        able = [s for s in self.usable if not s.full and s.weight > 0]
        able = [s for s in able if s not in tried] or able
        if not able:
            return None
        if self.balance == "source":  # the same client always ends up at the same server
            spots = [s for s in able for _ in range(s.weight)]
            return spots[zlib.crc32(client.packed) % len(spots)]
        if self.balance == "leastconn":
            least = min(s.current / s.weight for s in able)
            able = [s for s in able if s.current / s.weight == least]
        for s in able:  # the smooth way: everyone earns credit, and the richest pays for the turn
            s.credit += s.weight
        best = max(able, key=lambda s: s.credit)
        best.credit -= sum(s.weight for s in able)
        return best


@dataclass
class Frontend:
    """An address and port that clients see. ``rules`` send some requests elsewhere."""

    name: str
    port: int = 80
    ip: "IP | None" = None  # None is any address of this machine
    mode: str = "http"
    backend: str = ""
    rules: "list[tuple[str, str, str]]" = field(default_factory=list)  # ("path" or "host", what, backend)
    forwarded: bool = True  # tell the servers who the client is, in X-Forwarded-For
    current: int = 0
    total: int = 0

    def pick(self, message: HttpMessage | None) -> str:
        if message:
            host = message.get("Host").partition(":")[0].lower()
            for kind, what, backend in self.rules:
                if message.target.startswith(what) if kind == "path" else host == what.lower():
                    return backend
        return self.backend


class Balancer:
    """Frontends and backends on one device, with the health checks between them."""

    def __init__(self, device: "Device") -> None:
        self.device = device
        self.frontends: dict[str, Frontend] = {}
        self.backends: dict[str, Backend] = {}
        self.running = True
        self._ports: set[int] = set()

    # --- settings ------------------------------------------------------------------
    def set(self, frontends: "list[Frontend]", backends: "list[Backend]") -> None:
        """Replace everything, after checking that it fits together."""
        check(frontends, backends)
        taken = {f.port for f in frontends} - self._ports
        for port in taken:
            if port in self.device.stack.tcp.listeners:
                raise ConfigurationError(f"Port {port} is already in use on {self.device.name}")
        old = {(b.name, s.name): s for b in self.backends.values() for s in b.servers}
        self.stop()
        self.frontends = {f.name: f for f in frontends}
        self.backends = {b.name: b for b in backends}
        for b in backends:
            for s in b.servers:
                was = old.get((b.name, s.name))
                if was and (was.host, was.port) == (s.host, s.port):  # what was learned stays
                    s.healthy, s.reason, s.changed = was.healthy, was.reason, was.changed
        self.start()

    def start(self) -> None:
        self.running = True
        for port in {f.port for f in self.frontends.values()} - self._ports:
            self.device.stack.tcp.listen(port, self._accept)
            self._ports.add(port)
        if self.device.network and self.device.powered:
            for backend in self.backends.values():
                for number, server in enumerate(backend.servers):
                    if server.check and not server.timer:  # not all at the same moment
                        self._later(backend, server, backend.inter * (number + 1) / (len(backend.servers) + 1))

    def stop(self) -> None:
        self.running = False
        for port in self._ports:
            self.device.stack.tcp.unlisten(port)
        self._ports.clear()
        self.reset()

    def reset(self) -> None:
        for backend in self.backends.values():
            for server in backend.servers:
                if server.timer:
                    server.timer.cancel()
                server.timer, server.current, server.streak = None, 0, 0
            for job in list(backend.waiting):
                job.timer.cancel()
            backend.waiting.clear()
        for frontend in self.frontends.values():
            frontend.current = 0

    def set_state(self, backend: str, server: str, state: str = "ready") -> None:
        """Take a server out of use before working on it: "drain" lets clients finish, "maint" also stops checks."""
        if state not in ("ready", "drain", "maint"):
            raise ConfigurationError("The state of a server is 'ready', 'drain' or 'maint'")
        if backend not in self.backends:
            raise ConfigurationError(f"There is no backend {backend!r}")
        self.backends[backend].server(server).admin = "" if state == "ready" else state.upper()
        self._serve_waiting(self.backends[backend])

    # --- health ----------------------------------------------------------------------
    def _later(self, backend: Backend, server: Server, seconds: float) -> None:
        server.timer = self.device.clock.after(seconds, self._check, backend, server, background=True)

    def _check(self, backend: Backend, server: Server) -> None:
        self._later(backend, server, backend.inter)
        if server.admin == "MAINT":
            return
        limit = backend.inter

        def result(problem: str) -> None:
            if server.timer and self.backends.get(backend.name) is backend:
                self._checked(backend, server, problem)

        def found(ips: list, error: SpectreError | None) -> None:
            if error:
                result("cannot resolve the name")
                return
            server.ip = ips[0]
            if backend.check:
                Fetch(self.device, server.ip, server.port, request("GET", backend.check, server.host),
                      lambda m, e: result(_problem(e) if e else "" if 200 <= m.status < 400 else
                                          f"Layer7 wrong status, code: {m.status}"), timeout=limit, background=True)
            else:
                self._knock(server, limit, result)
        self.device.resolver.resolve(server.host, found)

    def _knock(self, server: Server, limit: float, result: Callable[[str], None]) -> None:
        """Only see whether somebody is at home."""
        try:
            conn = self.device.stack.tcp.connect(server.ip, server.port, background=True)
        except NetworkError as exc:
            result(_problem(exc))
            return
        told: list[bool] = []

        def tell(problem: str) -> None:
            if not told:
                told.append(True)
                timer.cancel()
                result(problem)
                conn.abort()
        timer = self.device.clock.after(limit, tell, "Layer4 timeout", background=True)
        conn.on_connect = lambda _: tell("")
        conn.on_close = lambda c: tell(_problem(c.error))

    def _checked(self, backend: Backend, server: Server, problem: str) -> None:
        if (not problem) == server.healthy:
            server.streak = 0
            return
        server.streak += 1
        if server.streak < (backend.fall if server.healthy else backend.rise):
            return
        self._turn(backend, server, problem)

    def _turn(self, backend: Backend, server: Server, problem: str) -> None:
        server.healthy, server.streak, server.changed = not problem, 0, self.device.clock.now
        server.reason = problem or "Layer7 check passed" if backend.check or problem else "Layer4 check passed"
        self.device.emit("balancer.server", backend=backend.name, server=server.name,
                         state=server.state, reason=server.reason, left=len(backend.usable))
        self._serve_waiting(backend)

    # --- clients -------------------------------------------------------------------------
    def _accept(self, conn: TcpConnection) -> None:
        there = [f for f in self.frontends.values() if f.port == conn.local[1]]
        frontend = next((f for f in there if f.ip == conn.local[0]), None) or next(
            (f for f in there if f.ip is None), None)
        if not frontend:
            conn.abort()
            return
        frontend.current += 1
        frontend.total += 1
        (_HttpJob if frontend.mode == "http" else _TcpJob)(self, frontend, conn)

    def _serve_waiting(self, backend: Backend) -> None:
        for _ in range(len(backend.waiting)):
            job = backend.waiting.popleft()
            job.timer.cancel()
            job.send_on()

    # --- a look at it ----------------------------------------------------------------------
    def stats(self) -> "list[tuple]":
        """Rows of name, server, state, sessions now, sessions in all, failures and waiting requests."""
        out: "list[tuple]" = [(f.name, "FRONTEND", "OPEN" if self.running else "STOP", f.current, f.total, 0, 0)
                              for f in self.frontends.values()]
        for b in self.backends.values():
            out += [(b.name, s.name, s.state, s.current, s.total, s.failures, 0) for s in b.servers]
            out.append((b.name, "BACKEND", "UP" if b.usable else "DOWN", sum(s.current for s in b.servers),
                        sum(s.total for s in b.servers), sum(s.failures for s in b.servers), len(b.waiting)))
        return out


class _Job:
    """One client, from the first byte to the last."""

    def __init__(self, balancer: Balancer, frontend: Frontend, conn: TcpConnection) -> None:
        self.balancer, self.frontend, self.conn = balancer, frontend, conn
        self.clock = balancer.device.clock
        self.backend: Backend | None = None
        self.server: Server | None = None
        self.tried: "list[Server]" = []
        self.wanted = ""  # the server named in the client's cookie
        self.waited = self.over = False
        self.timer: Any = None

    def begin(self, message: HttpMessage | None) -> None:
        self.backend = self.balancer.backends.get(self.frontend.pick(message))
        if self.backend and self.backend.cookie and message:
            self.wanted = message.cookies.get(self.backend.cookie, "")
        self.send_on()

    def send_on(self) -> None:
        """Find a server, or wait for one."""
        if self.over:
            return
        b = self.backend
        if not b or not self.balancer.running:
            self.refuse()
            return
        kept = next((s for s in b.servers if s.name == self.wanted and s.state in ("UP", "DRAIN")
                     and s not in self.tried and not s.full), None)
        server = kept or b.choose(self.conn.remote[0], self.tried)
        if server:
            self.server = server
            server.current += 1
            server.total += 1
            self._reach(server)
        elif b.usable and not self.waited and any(s.full for s in b.usable):
            self.timer = self.clock.after(QUEUE_TIME, self._waited)
            b.waiting.append(self)
        else:
            self.refuse()

    def _waited(self) -> None:
        self.waited = True
        if self in self.backend.waiting:
            self.backend.waiting.remove(self)
        self.refuse()

    def _reach(self, server: Server) -> None:
        if server.ip is not None:
            self.connect(server)
            return

        def found(ips: list, error: SpectreError | None) -> None:
            if error:
                self.failed()
            else:
                server.ip = ips[0]
                self.connect(server)
        self.balancer.device.resolver.resolve(server.host, found)

    def free(self) -> None:
        """The server is done with us."""
        server, self.server = self.server, None
        if server:
            server.current = max(0, server.current - 1)
            self.balancer._serve_waiting(self.backend)

    def failed(self) -> None:
        """No luck with this server. Try another."""
        self.server.failures += 1
        self.tried.append(self.server)
        self.free()
        if len(self.tried) <= RETRIES:
            self.send_on()
        else:
            self.refuse()

    def finish(self) -> None:
        if not self.over:
            self.over = True
            self.frontend.current = max(0, self.frontend.current - 1)
            self.free()

    def connect(self, server: Server) -> None:
        raise NotImplementedError

    def refuse(self) -> None:
        raise NotImplementedError


class _TcpJob(_Job):
    def __init__(self, balancer: Balancer, frontend: Frontend, conn: TcpConnection) -> None:
        super().__init__(balancer, frontend, conn)
        self.early = bytearray()  # what the client said before the server was there
        self.out: TcpConnection | None = None
        conn.on_data, conn.on_close = self._from_client, self._client_left
        self.begin(None)

    def _from_client(self, _: TcpConnection, data: bytes) -> None:
        if self.out and self.out.state != "SYN_SENT":
            _pass(self.out, data)
        else:
            self.early += data

    def _client_left(self, conn: TcpConnection) -> None:
        if self.out:
            self.out.abort() if conn.error else self.out.close()
        if conn.error or not self.out:
            self.finish()

    def connect(self, server: Server) -> None:
        try:
            out = self.balancer.device.stack.tcp.connect(server.ip, server.port)
        except NetworkError:
            self.failed()
            return

        def late() -> None:
            out.on_close = None
            out.abort()
            self.failed()

        def ready(_: TcpConnection) -> None:
            timer.cancel()
            self.out = out
            if self.early:
                _pass(out, bytes(self.early))
            if self.conn.peer_closed:
                out.close()

        def closed(_: TcpConnection) -> None:
            timer.cancel()
            if self.out is None:
                self.failed()
                return
            self.conn.abort() if out.error else self.conn.close()
            out.close()
            self.finish()
        timer = self.clock.after(CONNECT_TIME, late)
        out.on_connect, out.on_close = ready, closed
        out.on_data = lambda _, data: _pass(self.conn, data)

    def refuse(self) -> None:
        self.conn.on_close = None
        self.conn.abort()
        self.finish()


class _HttpJob(_Job):
    def __init__(self, balancer: Balancer, frontend: Frontend, conn: TcpConnection) -> None:
        super().__init__(balancer, frontend, conn)
        self.reader = HttpReader()
        self.message: HttpMessage | None = None
        conn.on_data, conn.on_close = self._from_client, self._client_left

    def _from_client(self, conn: TcpConnection, data: bytes) -> None:
        if self.message or self.over:
            return
        try:
            self.message = self.reader.feed(data)
        except PacketError:
            self._reply(response(400, "<h1>400 Bad request</h1>\n"))
            return
        if self.message:
            self.message.drop("Connection")
            self.message.set("Connection", "close")
            if self.frontend.forwarded:
                seen = self.message.get("X-Forwarded-For")
                self.message.set("X-Forwarded-For", f"{seen}, " * bool(seen) + str(conn.remote[0]))
            self.begin(self.message)

    def _client_left(self, conn: TcpConnection) -> None:
        if conn.error or not self.message:
            conn.close()
            self.finish()

    def connect(self, server: Server) -> None:
        begun = self.clock.now

        def answered(message: HttpMessage | None, error: SpectreError | None) -> None:
            if self.over:
                return
            if error:
                if fetch and fetch.sent:  # it may have done the work already, so nobody else is asked
                    server.failures += 1
                    late = self.clock.now - begun >= ANSWER_TIME - 1e-6
                    self._reply(response(504 if late else 502, "<h1>The server did not answer</h1>\n"))
                else:
                    self.failed()
                return
            if self.backend.cookie and self.wanted != server.name:
                message.headers.append(("Set-Cookie", f"{self.backend.cookie}={server.name}; path=/"))
                message.set("Cache-Control", "private")  # a proxy must not hand our cookie to others
            self._reply(message)
        fetch: Fetch | None = None
        fetch = Fetch(self.balancer.device, server.ip, server.port, self.message, answered, timeout=ANSWER_TIME,
                      connect_timeout=CONNECT_TIME)

    def refuse(self) -> None:
        self._reply(response(503, "<h1>503 Service Unavailable</h1>\nNo server is available to handle this request.\n"))

    def _reply(self, message: HttpMessage) -> None:
        _pass(self.conn, message.encode())
        self.conn.close()
        self.finish()


def _pass(conn: TcpConnection, data: bytes) -> None:
    try:
        conn.send(data)
    except SpectreError:
        pass  # that side has gone


def _problem(error: SpectreError | None) -> str:
    code = getattr(error, "code", "")
    if code == "tcp.refused":
        return "Layer4 connection problem: Connection refused"
    return "Layer4 timeout" if code == "tcp.timeout" else f"Layer4 connection problem: {getattr(error, 'message', '')}"


# --- the configuration file --------------------------------------------------------------
def check(frontends: "list[Frontend]", backends: "list[Backend]") -> None:
    names = [b.name for b in backends]
    if len(set(names)) < len(names) or len({f.name for f in frontends}) < len(frontends):
        raise ConfigurationError("Two sections have the same name")
    for name in [*names, *(f.name for f in frontends), *(s.name for b in backends for s in b.servers)]:
        if not NAME.fullmatch(name):
            raise ConfigurationError(f"{name!r} is not a usable name", hint="Use letters, digits, - _ . and :")
    places = [(f.ip, f.port) for f in frontends]
    if len(set(places)) < len(places):
        raise ConfigurationError("Two frontends use the same address and port")
    modes = {b.name: b.mode for b in backends}
    for f in frontends:
        if not 1 <= f.port <= 65535:
            raise ConfigurationError(f"{f.port} is not a port")
        for name in [f.backend] * bool(f.backend) + [rule[2] for rule in f.rules]:
            if name not in modes:
                raise ConfigurationError(f"frontend {f.name}: there is no backend {name!r}")
            if modes[name] != f.mode:
                raise ConfigurationError(f"frontend {f.name} and backend {name} have different modes")
    for b in backends:
        if b.balance not in METHODS or b.mode not in ("http", "tcp"):
            raise ConfigurationError(f"backend {b.name}: use balance {', '.join(METHODS)} and mode http or tcp")
        if b.inter < 0.1 or b.rise < 1 or b.fall < 1:
            raise ConfigurationError(f"backend {b.name}: checks need at least 0.1 seconds, rise 1 and fall 1")
        if len({s.name for s in b.servers}) < len(b.servers):
            raise ConfigurationError(f"backend {b.name}: two servers have the same name")
        for s in b.servers:
            if not 0 <= s.weight <= 256 or not 1 <= s.port <= 65535 or s.maxconn < 0:
                raise ConfigurationError(f"server {b.name}/{s.name}: weight goes from 0 to 256, ports from 1 to 65535")


def _seconds(text: str) -> float:
    found = re.fullmatch(r"(\d+)(ms|s|m)?", text)
    if not found:
        raise ValueError
    return int(found.group(1)) * {"ms": 0.001, None: 0.001, "s": 1, "m": 60}[found.group(2)]


def write_config(frontends: "list[Frontend]", backends: "list[Backend]") -> str:
    """The settings as haproxy.cfg."""
    out = ["defaults", "    timeout connect 5s", "    timeout server 30s"]
    for f in frontends:
        where = "*" if f.ip is None else f"[{f.ip}]" if f.ip.version == 6 else str(f.ip)
        out += ["", f"frontend {f.name}", f"    bind {where}:{f.port}", f"    mode {f.mode}"]
        if f.mode == "http" and f.forwarded:
            out.append("    option forwardfor")
        for n, (kind, what, backend) in enumerate(f.rules, 1):
            out += [f"    acl rule{n} {'path_beg' if kind == 'path' else 'hdr(host) -i'} {what}",
                    f"    use_backend {backend} if rule{n}"]
        if f.backend:
            out.append(f"    default_backend {f.backend}")
    for b in backends:
        out += ["", f"backend {b.name}", f"    mode {b.mode}", f"    balance {b.balance}"]
        if b.check:
            out.append(f"    option httpchk GET {b.check}")
        if b.cookie:
            out.append(f"    cookie {b.cookie} insert indirect nocache")
        out.append(f"    default-server inter {round(b.inter * 1000)}ms rise {b.rise} fall {b.fall}")
        for s in b.servers:
            host = f"[{s.host}]" if ":" in s.host else s.host
            out.append(f"    server {s.name} {host}:{s.port}" + " check" * s.check
                       + f" weight {s.weight}" * (s.weight != 1) + f" maxconn {s.maxconn}" * bool(s.maxconn)
                       + f" cookie {s.name}" * bool(b.cookie) + " backup" * s.backup)
    return "\n".join(out) + "\n"


def read_config(text: str) -> "tuple[list[Frontend], list[Backend]]":
    """Understands the part of haproxy.cfg that ``write_config`` writes, and "listen" sections."""
    from .addresses import to_any
    frontends: "list[Frontend]" = []
    backends: "list[Backend]" = []
    front: Frontend | None = None
    back: Backend | None = None
    section, acls, default_mode = "", {}, "tcp"

    def place(word: str) -> tuple[str, int]:
        found = re.fullmatch(r"(\[[^]]+\]|[^:\[\]]*):(\d{1,5})", word)
        if not found:
            raise ValueError
        return found.group(1).strip("[]"), int(found.group(2))

    for number, line in enumerate(text.splitlines(), 1):
        words = line.partition("#")[0].split()
        if not words:
            continue
        key, rest = words[0], words[1:]
        try:
            if key in ("global", "defaults"):
                section, front, back = key, None, None
            elif key in ("frontend", "backend", "listen"):
                section, front, back, acls = key, None, None, {}
                if key != "backend":
                    front = Frontend(rest[0], 0, mode=default_mode, forwarded=False)
                    frontends.append(front)
                if key != "frontend":
                    back = Backend(rest[0], default_mode)
                    backends.append(back)
                    if front:
                        front.backend = back.name
            elif section == "global" or key == "timeout" or key in ("log", "maxconn", "retries"):
                pass  # accepted, without effect here
            elif key == "mode" and rest[0] in ("http", "tcp"):
                for part in (front, back):
                    if part:
                        part.mode = rest[0]
                if section == "defaults":
                    default_mode = rest[0]
            elif key == "bind" and front:
                host, front.port = place(rest[0])
                front.ip = None if host in ("", "*") else to_any(host)
            elif key == "option" and rest[0] == "forwardfor" and (front or back):
                if front:
                    front.forwarded = True
            elif key == "option" and rest[0] == "httpchk" and back:
                back.check = rest[-1] if len(rest) > 1 else "/"
            elif key == "option":
                pass
            elif key == "acl" and front:
                flags = [w for w in rest[2:] if w != "-i"]
                kind = {"path_beg": "path", "hdr(host)": "host"}[rest[1]]
                acls[rest[0]] = kind, flags[0]
            elif key == "use_backend" and front and rest[1] == "if" and len(rest) == 3:
                front.rules.append((*acls[rest[2]], rest[0]))
            elif key == "default_backend" and front:
                front.backend = rest[0]
            elif key == "balance" and back:
                back.balance = rest[0]
            elif key == "cookie" and back:
                back.cookie = rest[0]
            elif key == "default-server" and back:
                _server_options(back, None, rest)
            elif key == "server" and back:
                host, port = place(rest[1]) if ":" in rest[1] else (rest[1], front.port if front else 80)
                server = Server(rest[0], host, port, check=False)
                _server_options(back, server, rest[2:])
                back.servers.append(server)
            else:
                raise ValueError
        except (ValueError, IndexError, KeyError, SpectreError):
            raise ConfigurationError(f"haproxy.cfg:{number}: cannot use {line.strip()!r} here", line=number) from None
    check(frontends, backends)
    return frontends, backends


def _server_options(back: Backend, server: Server | None, words: "list[str]") -> None:
    queue = list(words)
    while queue:
        word = queue.pop(0)
        if word in ("check", "backup") and server:
            setattr(server, word, True)
        elif word == "inter":
            back.inter = _seconds(queue.pop(0))
        elif word in ("rise", "fall"):
            setattr(back, word, int(queue.pop(0)))
        elif word in ("weight", "maxconn") and server:
            setattr(server, word, int(queue.pop(0)))
        elif word == "cookie":
            queue.pop(0)
        else:
            raise ValueError
