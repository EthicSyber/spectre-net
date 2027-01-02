"""A small web server, and asking one for a page."""
from __future__ import annotations

import inspect
from collections import deque
from typing import TYPE_CHECKING, Any, Callable

from ..errors import ConfigurationError, NetworkError, PacketError, ProxyError, SpectreError, TcpResetError, TcpTimeoutError
from ..packets.http import HttpMessage, HttpReader, request, response
from ..tcp import TcpConnection
from ..tls import TlsConnection, Trust

if TYPE_CHECKING:
    from ..certificates import Certificate
    from ..clock import Timer
    from ..devices import Device

BACKLOG = 128  # requests that may wait for a free worker


class HttpServer:
    """``pages`` maps paths to text, to ``(status, text)``, or to a function that returns either.

    A function may take the request, an HttpMessage. ``root`` serves files from a folder of the device
    instead, which may well be on another machine. A page takes ``delay`` seconds of work, and only
    ``workers`` pages are worked on at a time; the others wait. With a ``certificate`` it speaks https.
    """

    def __init__(self, device: "Device", pages: "dict[str, Any] | None" = None, port: int = 80, *, delay: float = 0.0,
                 workers: int = 8, root: str = "", max_age: int | None = None,
                 certificate: "Certificate | None" = None) -> None:
        if delay < 0 or workers < 1:
            raise ConfigurationError("A web server needs at least one worker, and a delay of 0 or more")
        if certificate and not certificate.key:
            raise ConfigurationError("A web server needs the private key of its certificate too")
        self.device, self.port, self.certificate = device, port, certificate
        self.pages = pages if pages is not None else {} if root else {"/": f"<h1>{device.name}</h1>\n"}
        self.hidden: "dict[str, Any]" = {}  # pages that a part of the simulator adds, such as packages to install
        self.delay, self.workers, self.root, self.max_age = delay, workers, root, max_age
        self.requests = self.busy = 0
        self._waiting: deque[tuple[TcpConnection, HttpMessage]] = deque()
        self._timers: "set[Timer]" = set()
        self.running = False
        self.start()

    def start(self) -> None:
        if not self.running:
            self.device.stack.tcp.listen(self.port, self._accept)
            self.running = True

    def close(self) -> None:
        if self.running:
            self.device.stack.tcp.unlisten(self.port)
            self.running = False

    def reset(self) -> None:
        """The power went off in the middle of everything."""
        for timer in self._timers:
            timer.cancel()
        self._timers.clear()
        self._waiting.clear()
        self.busy = 0

    @property
    def load(self) -> int:
        """Requests in progress or waiting."""
        return self.busy + len(self._waiting)

    def _accept(self, conn: Any) -> None:
        if self.certificate:
            conn = TlsConnection(self.device, conn, certificate=self.certificate)
        reader = HttpReader()

        def data(_: TcpConnection, chunk: bytes) -> None:
            if not conn.on_data:
                return
            try:
                message = reader.feed(chunk)
            except PacketError:
                self._send(conn, None, response(400, "Bad request\n"))
                return
            if message:
                conn.on_data = lambda *_: None
                self._asked(conn, message)
        conn.on_data, conn.on_close = data, lambda c: c.close()

    def _asked(self, conn: TcpConnection, message: HttpMessage) -> None:
        self.requests += 1
        if self.busy >= self.workers:
            if len(self._waiting) >= BACKLOG:
                self._send(conn, message, response(503, "Too busy\n"))
            else:
                self._waiting.append((conn, message))
            return
        self.busy += 1
        if self.delay:
            timer = self.device.clock.after(self.delay, lambda: (self._timers.discard(timer), self._work(conn, message)))
            self._timers.add(timer)
        else:
            self._work(conn, message)

    def _work(self, conn: TcpConnection, message: HttpMessage) -> None:
        path = message.target.split("?")[0]
        if message.method not in ("GET", "HEAD", "POST"):
            self._done(conn, message, 405, "Not allowed\n")
        elif path in self.pages or path in self.hidden:
            page = self.pages[path] if path in self.pages else self.hidden[path]
            if callable(page):
                page = page(message) if inspect.signature(page).parameters else page()
            status, body = page if isinstance(page, (tuple, list)) else (200, page)
            self._done(conn, message, status, body)
        elif self.root:
            name = self.root.rstrip("/") + path + "index.html" * path.endswith("/")

            def read(data: "bytes | None", error: SpectreError | None) -> None:
                missing = getattr(error, "code", "") == "service.file.missing"
                self._done(conn, message, 200 if error is None else 404 if missing else 500,
                           data if error is None else "Not found\n" if missing else "The files cannot be reached\n")
            self.device.files.read(name, read)
        else:
            self._done(conn, message, 404, "Not found\n")

    def _done(self, conn: TcpConnection, message: HttpMessage, status: int, body: "bytes | str") -> None:
        path = message.target.partition("?")[0]
        headers = {"Server": "spectre-net", "Content-Type": "application/octet-stream" if path.endswith((".img", ".iso", ".qcow2", ".vhdx")) else "text/html"}
        if self.max_age is not None and status == 200:
            headers["Cache-Control"] = f"max-age={self.max_age}" if self.max_age else "no-store"
        self._finish(conn, message, response(status, body, headers))

    def _finish(self, conn: TcpConnection, message: HttpMessage, answer: HttpMessage) -> None:
        self._send(conn, message, answer)
        self.busy = max(0, self.busy - 1)
        if self._waiting:
            later = self._waiting.popleft()
            self.requests -= 1  # it was counted when it came
            self._asked(*later)

    def _send(self, conn: TcpConnection, message: HttpMessage | None, answer: HttpMessage) -> None:
        conn.on_data = lambda *_: None
        self.device.emit("http.request", client=conn.remote[0], path=message.target if message else "",
                         status=answer.status)
        if message and message.method == "HEAD":
            answer.body = b""
        try:
            conn.send(answer.encode())
        except SpectreError:
            return  # whoever asked has gone
        conn.close()


class HttpService(HttpServer):
    """A web server where a function answers everything. It gets the request and the address of whoever asks."""

    def __init__(self, device: "Device", answer: "Callable[[HttpMessage, Any], HttpMessage]", port: int = 80, **options: Any) -> None:
        self.answer = answer
        super().__init__(device, {}, port, **options)

    def _work(self, conn: TcpConnection, message: HttpMessage) -> None:
        self._finish(conn, message, self.answer(message, conn.remote[0]))


class Fetch:
    """One question to a web server. ``on_done(message, error)`` gets the answer.

    ``ip`` and ``port`` say where to connect, which is the proxy if one is used. With a ``trust`` the connection is
    encrypted, and ``tunnel`` is the host and port that a proxy must connect it to.
    """

    def __init__(self, device: "Device", ip: Any, port: int, message: HttpMessage, on_done: Callable, *,
                 timeout: float = 30.0, background: bool = False, src: Any = None,
                 connect_timeout: float | None = None, trust: Trust | None = None, tunnel: str = "") -> None:
        self.device, self.on_done, self.done = device, on_done, False
        self.sent = False  # whether the server was reached and got the question
        self.reader = HttpReader(response=True, head_only=message.method == "HEAD")
        self.timer = device.clock.after(timeout, self._late, timeout, background=background)
        self.conn: Any = None
        self.message, self.trust, self.tunnel = message, trust, tunnel
        self._impatient: Any = None
        try:
            self.conn = device.stack.tcp.connect(ip, port, src=src, background=background)
        except NetworkError as exc:
            self._finish(None, exc)
            return
        self._impatient = connect_timeout and device.clock.after(
            connect_timeout, self._unreached, connect_timeout, background=background)

        self.conn.on_connect = self._through if tunnel else self._secure if trust else self._ask
        self.conn.on_data, self.conn.on_close = self._data, self._closed

    def _ask(self, conn: Any) -> None:
        self.sent = True
        conn.send(self.message.encode())

    def _secure(self, conn: TcpConnection) -> None:
        self.conn = TlsConnection(self.device, conn, trust=self.trust)
        self.conn.on_connect, self.conn.on_data, self.conn.on_close = self._ask, self._data, self._closed

    def _through(self, conn: TcpConnection) -> None:
        """Ask the proxy for a way to the server, and then talk to the server through it."""
        reader = HttpReader(response=True, head_only=True)

        def answered(_: TcpConnection, data: bytes) -> None:
            try:
                answer = reader.feed(data)
            except PacketError as exc:
                self._finish(None, exc)
                conn.abort()
                return
            if answer and answer.status == 200:
                self._secure(conn)
            elif answer:
                self._finish(None, ProxyError(f"CONNECT tunnel failed, response {answer.status}", status=answer.status))
                conn.close()
        conn.on_data = answered
        conn.send(HttpMessage(f"CONNECT {self.tunnel} HTTP/1.1", [("Host", self.tunnel), ("User-Agent", "spectre-net")]
                              ).encode())

    def _unreached(self, timeout: float) -> None:
        if not self.sent:
            self._late(timeout)

    def _late(self, timeout: float) -> None:
        self._finish(None, TcpTimeoutError(f"No answer within {timeout:g} seconds"))
        self.conn.abort()

    def _data(self, conn: Any, data: bytes) -> None:
        if self.done:
            return
        try:
            message = self.reader.feed(data)
        except PacketError as exc:
            self._finish(None, exc)
            conn.abort()
            return
        if message:
            message.conn = conn
            self._finish(message, None)
            conn.close()

    def _closed(self, conn: Any) -> None:
        message = self.reader.end() if conn.peer_closed else None
        self._finish(message, None if message else conn.error or TcpResetError("The server closed the connection early"))
        conn.close()

    def _finish(self, message: HttpMessage | None, error: SpectreError | None) -> None:
        if self.done:
            return
        self.done = True
        self.timer.cancel()
        if self._impatient:
            self._impatient.cancel()
        self.on_done(message, error)


def get(device: "Device", host: str, port: int, path: str, on_done: Callable, **options: Any) -> None:
    """Look a name up and fetch a page, all in the background of whatever else happens."""
    def found(ips: list, error: SpectreError | None) -> None:
        if error:
            on_done(None, error)
        else:
            Fetch(device, ips[0], port, request("GET", path, host), on_done, **options)
    device.resolver.resolve(host.strip("[]"), found)
