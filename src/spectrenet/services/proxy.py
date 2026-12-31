"""A web proxy, in the style of Squid: it fetches pages for others, keeps copies, and says no where it should."""
from __future__ import annotations

import re
from collections import OrderedDict, deque
from dataclasses import dataclass
from ipaddress import IPv4Network
from typing import TYPE_CHECKING, Any

from ..addresses import is_any, to_any
from ..errors import ConfigurationError, NetworkError, PacketError, SpectreError
from ..packets.http import PROXY_PORT, HttpMessage, HttpReader, request, response, split_url
from ..tcp import TcpConnection
from .http import Fetch

if TYPE_CHECKING:
    from ..devices import Device

ACLS = ("src", "dstdomain", "port", "method", "url_regex")
KEEP = 1000  # lines of the access log


@dataclass
class Copy:
    """A page in the cache."""

    message: HttpMessage
    since: float
    until: float


@dataclass
class ProxySettings:
    """``acls`` name things to look at; ``access`` is read from the top, and the first line that fits decides."""

    port: int = PROXY_PORT
    acls: "dict[str, tuple[str, list[str]]]"  = None  # type: ignore[assignment]
    access: "list[tuple[bool, list[str]]]" = None  # type: ignore[assignment]
    cache: bool = True
    memory: int = 256 * 2 ** 20
    largest: int = 512 * 1024  # bytes of the largest page worth keeping
    keep: float = 0.0  # seconds to keep pages that do not say how long they last

    def __post_init__(self) -> None:
        self.acls = {} if self.acls is None else self.acls
        self.access = [(True, ["all"])] if self.access is None else self.access


class WebProxy:
    def __init__(self, device: "Device", settings: ProxySettings | None = None) -> None:
        self.device = device
        self.settings = settings or ProxySettings()
        self.copies: "OrderedDict[str, Copy]" = OrderedDict()
        self.log: "deque[str]" = deque(maxlen=KEEP)
        self.hits = self.misses = self.denied = 0
        self.running = False

    def start(self) -> None:
        if not self.running:
            self.device.stack.tcp.listen(self.settings.port, self._accept)
            self.running = True

    def stop(self) -> None:
        if self.running:
            self.device.stack.tcp.unlisten(self.settings.port)
            self.running = False
            self.copies.clear()

    def use(self, settings: ProxySettings) -> None:
        running = self.running
        if running and settings.port != self.settings.port and settings.port in self.device.stack.tcp.listeners:
            raise ConfigurationError(f"Port {settings.port} is already in use on {self.device.name}")
        self.stop()
        self.settings = settings
        if running:
            self.start()

    # --- who may do what --------------------------------------------------------------
    def allows(self, client: Any, message: HttpMessage, host: str, port: int) -> bool:
        def fits(name: str) -> bool:
            if name.startswith("!"):
                return not fits(name[1:])
            if name == "all":
                return True
            kind, values = self.settings.acls[name]
            if kind == "src":
                return client.version == 4 and any(client in IPv4Network(v) for v in values)
            if kind == "dstdomain":
                low = host.lower()
                return any(low == v.lstrip(".") or v.startswith(".") and low.endswith(v) for v in values)
            if kind == "port":
                return str(port) in values
            if kind == "method":
                return message.method in values
            return any(re.search(v, message.target) for v in values)
        for allow, names in self.settings.access:
            if all(map(fits, names)):
                return allow
        return bool(self.settings.access) and not self.settings.access[-1][0]  # Squid turns the last line round

    # --- requests ---------------------------------------------------------------------------
    def _accept(self, conn: TcpConnection) -> None:
        reader = HttpReader()

        def data(_: TcpConnection, chunk: bytes) -> None:
            try:
                message = reader.feed(chunk)
            except PacketError:
                self._send(conn, None, _page(400, "ERR_INVALID_REQ", "The request makes no sense."), "NONE", "")
                return
            if message:
                conn.on_data = lambda *_: None
                self._asked(conn, message, bytes(reader.rest))
        conn.on_data, conn.on_close = data, lambda c: c.close()

    def _asked(self, conn: TcpConnection, message: HttpMessage, rest: bytes) -> None:
        tunnel = message.method == "CONNECT"
        parts = split_url(message.target)
        if not parts or not tunnel and not message.target.startswith("http://"):
            self._send(conn, message, _page(400, "ERR_INVALID_URL", "That is not a complete address."), "NONE", "")
            return
        host, port, path = parts
        if tunnel and ":" not in message.target.rpartition("]")[2]:
            port = 443
        begun = self.device.clock.now
        if not self.allows(conn.remote[0], message, host, port) or tunnel and port != 443 or self._me in message.get(
                "Via"):
            self.denied += 1
            self.device.emit("proxy.denied", client=conn.remote[0], url=message.target)
            self._send(conn, message, _page(403, "ERR_ACCESS_DENIED", "Access control configuration prevents your "
                                            "request from being allowed at this time."), "TCP_DENIED", "", begun)
            return
        copy = self.copies.get(message.target)
        fresh = copy and copy.until > begun and "no-cache" not in message.get("Cache-Control")
        if message.method in ("GET", "HEAD") and fresh:
            self.hits += 1
            self.copies.move_to_end(message.target)
            answer = HttpMessage(copy.message.start, list(copy.message.headers), copy.message.body)
            answer.set("Age", str(int(begun - copy.since)))
            answer.set("X-Cache", f"HIT from {self.device.hostname}")
            self._send(conn, message, answer, "TCP_MEM_HIT", "", begun)
            return
        self.misses += 1

        def found(ips: list, error: SpectreError | None) -> None:
            if error:
                self._send(conn, message, _page(503, "ERR_DNS_FAIL", f"Unable to determine IP address from host name "
                                                f"{host}."), "TCP_MISS", "", begun)
            elif tunnel:
                self._tunnel(conn, message, ips[0], port, rest, begun)
            else:
                self._fetch(conn, message, ips[0], (host, port, path), begun)
        self.device.resolver.resolve(host.strip("[]"), found)

    @property
    def _me(self) -> str:
        return f"1.1 {self.device.hostname} (squid)"

    def _fetch(self, conn: TcpConnection, message: HttpMessage, ip: Any, parts: "tuple[str, int, str]",
               begun: float) -> None:
        host, port, path = parts
        ask = request(message.method, path, host if port == 80 else f"{host}:{port}", message.body)
        for name, value in message.headers:
            if name.lower() not in ("host", "connection", "proxy-connection", "content-length", "via",
                                    "x-forwarded-for", "proxy-authorization"):
                ask.set(name, value)
        seen, via = message.get("X-Forwarded-For"), message.get("Via")
        ask.set("X-Forwarded-For", f"{seen}, " * bool(seen) + str(conn.remote[0]))
        ask.set("Via", f"{via}, " * bool(via) + self._me)

        def answered(answer: HttpMessage | None, error: SpectreError | None) -> None:
            if error:
                late = getattr(error, "code", "") == "tcp.timeout" and fetch and fetch.sent
                self._send(conn, message, _page(504 if late else 503, "ERR_READ_TIMEOUT" if late else
                                                "ERR_CONNECT_FAIL", f"Connection to {ip} failed: {error.message}"),
                           "TCP_MISS", f"HIER_DIRECT/{ip}", begun)
                return
            if message.method == "GET":
                self._remember(message.target, answer)
            elif message.method != "HEAD":
                self.copies.pop(message.target, None)  # it may have changed by this
            answer.set("X-Cache", f"MISS from {self.device.hostname}")
            answer.set("Via", self._me)
            self._send(conn, message, answer, "TCP_MISS", f"HIER_DIRECT/{ip}", begun)
        fetch: Fetch | None = None
        fetch = Fetch(self.device, ip, port, ask, answered, timeout=60.0, connect_timeout=20.0)

    def _remember(self, url: str, answer: HttpMessage) -> None:
        s = self.settings
        rules = answer.get("Cache-Control").lower()
        age = re.search(r"max-age=(\d+)", rules)
        seconds = float(age.group(1)) if age else s.keep
        self.copies.pop(url, None)
        if not s.cache or answer.status != 200 or not seconds or re.search("no-store|no-cache|private", rules) \
                or len(answer.body) > s.largest:
            return
        now = self.device.clock.now
        self.copies[url] = Copy(HttpMessage(answer.start, list(answer.headers), answer.body), now, now + seconds)
        while self.used > s.memory:
            self.copies.popitem(last=False)  # the one that nobody wanted for the longest time

    @property
    def used(self) -> int:
        """Bytes in the cache."""
        return sum(len(c.message.body) for c in self.copies.values())

    def _tunnel(self, conn: TcpConnection, message: HttpMessage, ip: Any, port: int, rest: bytes, begun: float) -> None:
        """CONNECT: pass on bytes in both directions, without looking at them."""
        def fail(text: str) -> None:
            self._send(conn, message, _page(503, "ERR_CONNECT_FAIL", f"Connection to {ip} failed: {text}"),
                       "TCP_TUNNEL", f"HIER_DIRECT/{ip}", begun)
        try:
            out = self.device.stack.tcp.connect(ip, port)
        except NetworkError as exc:
            fail(exc.message)
            return
        size = [0]

        def forward(to: TcpConnection, data: bytes) -> None:
            size[0] += len(data)
            try:
                to.send(data)
            except SpectreError:
                pass

        def ready(_: TcpConnection) -> None:
            forward(conn, b"HTTP/1.1 200 Connection established\r\n\r\n")
            if rest:
                forward(out, rest)
            conn.on_data = lambda _, data: forward(out, data)
            out.on_close = closed

        def closed(_: TcpConnection) -> None:
            conn.close()
            out.close()
            self._write(conn, message, 200, size[0], "TCP_TUNNEL", f"HIER_DIRECT/{ip}", begun, "-")
            out.on_close = None

        out.on_connect = ready
        out.on_data = lambda _, data: forward(conn, data)
        out.on_close = lambda c: fail(c.error.message if c.error else "closed")
        conn.on_close = lambda c: (c.close(), out.close())

    def _send(self, conn: TcpConnection, message: HttpMessage | None, answer: HttpMessage, result: str, way: str,
              begun: float | None = None) -> None:
        conn.on_data = lambda *_: None
        if message and message.method == "HEAD":
            answer.body = b""
        raw = answer.encode()
        self._write(conn, message, answer.status, len(raw), result, way, begun, answer.get("Content-Type") or "-")
        try:
            conn.send(raw)
        except SpectreError:
            return
        conn.close()

    def _write(self, conn: TcpConnection, message: HttpMessage | None, status: int, size: int, result: str, way: str,
               begun: float | None, kind: str) -> None:
        now = self.device.clock.now
        took = round((now - begun) * 1000) if begun is not None else 0
        self.log.append(f"{self.device.wall.time:.3f} {took:>6} {conn.remote[0]} {result}/{status} {size} "
                        f"{message.start.rpartition(' ')[0] if message else 'NONE error:invalid-request'} - "
                        f"{way or 'HIER_NONE/-'} {kind.partition(';')[0]}")
        self.device.emit("proxy.request", client=conn.remote[0], url=message.target if message else "",
                         result=result, status=status)


def _page(status: int, code: str, text: str) -> HttpMessage:
    body = f"<h1>ERROR</h1>\n<h2>The requested URL could not be retrieved</h2>\n<p>{text}</p>\n"
    return response(status, body, {"Server": "squid", "Content-Type": "text/html", "X-Squid-Error": f"{code} 0"})


# --- the configuration file --------------------------------------------------------------------
def write_config(s: ProxySettings) -> str:
    out = [f"http_port {s.port}", *(f"acl {name} {kind} {' '.join(values)}" for name, (kind, values) in s.acls.items()),
           *(f"http_access {'allow' if allow else 'deny'} {' '.join(names)}" for allow, names in s.access),
           f"cache_mem {s.memory // 2 ** 20} MB", f"maximum_object_size_in_memory {s.largest // 1024} KB"]
    if not s.cache:
        out.append("cache deny all")
    if s.keep:
        out.append(f"refresh_pattern . {round(s.keep / 60)} 20% 4320")
    return "\n".join(out) + "\n"


def read_config(text: str) -> ProxySettings:
    s = ProxySettings(access=[])
    for number, line in enumerate(text.splitlines(), 1):
        words = line.partition("#")[0].split()
        if not words:
            continue
        key, rest = words[0], words[1:]
        try:
            if key == "http_port":
                s.port = int(rest[0].rpartition(":")[2])
                if not 1 <= s.port <= 65535:
                    raise ValueError
            elif key == "acl":
                name, kind, *values = rest
                if kind not in ACLS or not values or name == "all":
                    raise ValueError
                for value in values:
                    if kind == "src":
                        IPv4Network(value)
                    elif kind == "url_regex":
                        re.compile(value)
                if s.acls.get(name, (kind,))[0] != kind:
                    raise ValueError
                s.acls.setdefault(name, (kind, []))[1].extend(v.lower() if kind == "dstdomain" else v for v in values)
            elif key == "http_access":
                if rest[0] not in ("allow", "deny") or len(rest) < 2 or any(
                        n.lstrip("!") not in (*s.acls, "all") for n in rest[1:]):
                    raise ValueError
                s.access.append((rest[0] == "allow", rest[1:]))
            elif key in ("cache_mem", "maximum_object_size_in_memory"):
                size = int(rest[0]) * {"KB": 1024, "MB": 2 ** 20, "GB": 2 ** 30}[rest[1].upper()]
                if key == "cache_mem":
                    s.memory = size
                else:
                    s.largest = size
            elif key == "cache":
                s.cache = {"deny": False, "allow": True}[rest[0]]
            elif key == "refresh_pattern" and rest[0] == ".":
                s.keep = int(rest[1]) * 60.0
            elif key not in ("visible_hostname", "cache_dir", "access_log", "coredump_dir", "refresh_pattern"):
                raise ValueError
        except (ValueError, IndexError, KeyError, re.error):
            raise ConfigurationError(f"squid.conf:{number}: cannot use {line.strip()!r}", line=number) from None
    return s


def domain(text: str) -> str:
    """games.example blocks the name and everything below it."""
    text = text.lower().strip()
    if is_any(text):
        return str(to_any(text))
    if not re.fullmatch(r"\.?[a-z0-9_-]+(\.[a-z0-9_-]+)*", text):
        raise ConfigurationError(f"{text!r} is not a domain")
    return "." + text.lstrip(".")
