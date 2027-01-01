"""HTTP/1.1 messages: a first line, headers and a body."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from ..errors import MalformedPacketError

HTTP_PORT, HTTPS_PORT, PROXY_PORT = 80, 443, 3128
MOST_HEAD = 65536
REASONS = {200: "OK", 204: "No Content", 301: "Moved Permanently", 302: "Found", 304: "Not Modified",
           400: "Bad Request", 403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed", 429: "Too Many Requests",
           500: "Internal Server Error", 502: "Bad Gateway", 503: "Service Unavailable", 504: "Gateway Timeout"}
URL = re.compile(r"(?i:(https?://))?(\[[^]/]+\]|[^/:@\s]+)(?::(\d{1,5}))?(/\S*)?")


def is_secure(url: str) -> bool:
    return url[:8].lower() == "https://"


def split_url(url: str, secure: bool = False) -> "tuple[str, int, str] | None":
    """The host, port and path of an http:// address, and of an https:// one where that is fine."""
    found = URL.fullmatch(url)
    if not found or found.group(3) and not 1 <= int(found.group(3)) <= 65535 or is_secure(url) and not secure:
        return None
    return found.group(2), int(found.group(3) or (HTTPS_PORT if is_secure(url) else HTTP_PORT)), found.group(4) or "/"


@dataclass
class HttpMessage:
    """A request ("GET / HTTP/1.1") or a response ("HTTP/1.1 200 OK"). Header names compare without case."""

    start: str
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytes = b""
    conn: Any = field(default=None, compare=False, repr=False)  # what an answer came through

    def get(self, name: str, default: str = "") -> str:
        return next((v for k, v in self.headers if k.lower() == name.lower()), default)

    def set(self, name: str, value: str) -> None:
        self.drop(name)
        self.headers.append((name, value))

    def drop(self, *names: str) -> None:
        lowered = {n.lower() for n in names}
        self.headers = [(k, v) for k, v in self.headers if k.lower() not in lowered]

    @property
    def method(self) -> str:
        return self.start.split(" ")[0]

    @property
    def target(self) -> str:
        return self.start.split(" ")[1]

    @property
    def status(self) -> int:
        return int(self.start.split(" ")[1])

    @property
    def cookies(self) -> dict[str, str]:
        pairs = (part.strip().partition("=") for part in self.get("Cookie").split(";"))
        return {name: value for name, _, value in pairs if name}

    def encode(self) -> bytes:
        head = "\r\n".join([self.start, *(f"{k}: {v}" for k, v in self.headers)])
        return head.encode("latin-1", "replace") + b"\r\n\r\n" + self.body


def request(method: str, target: str, host: str, body: bytes = b"", headers: "dict[str, str] | None" = None,
            ) -> HttpMessage:
    message = HttpMessage(f"{method} {target} HTTP/1.1", [("Host", host), ("User-Agent", "spectre-net")], body)
    for name, value in (headers or {}).items():
        message.set(name, value)
    if body:
        message.set("Content-Length", str(len(body)))
    message.set("Connection", "close")
    return message


def response(status: int, body: "bytes | str" = b"", headers: "dict[str, str] | None" = None) -> HttpMessage:
    raw = body.encode() if isinstance(body, str) else body
    message = HttpMessage(f"HTTP/1.1 {status} {REASONS.get(status, 'Unknown')}", list((headers or {}).items()), raw)
    message.set("Content-Length", str(len(raw)))
    message.set("Connection", "close")
    return message


class HttpReader:
    """Puts one message together from what arrives. ``feed`` returns it once it is whole.

    A response without a length goes on until the connection closes: call ``end`` then.
    """

    def __init__(self, response: bool = False, head_only: bool = False) -> None:
        self.response, self.head_only = response, head_only
        self.message: HttpMessage | None = None
        self.left: int | None = 0  # None until the connection closes
        self.rest = bytearray()

    def feed(self, data: bytes) -> HttpMessage | None:
        self.rest += data
        if self.message is None:
            if not self.response and not 65 <= self.rest[0] <= 90:
                raise MalformedPacketError("HTTP: that is something else")
            head, found, rest = bytes(self.rest).partition(b"\r\n\r\n")
            if not found:
                if len(self.rest) > MOST_HEAD:
                    raise MalformedPacketError("HTTP: the headers never end")
                return None
            self.message = self._head(head)
            self.rest = bytearray(rest)
        if self.left is not None and len(self.rest) >= self.left:
            self.message.body = bytes(self.rest[:self.left])
            del self.rest[:self.left]
            return self.message
        return None

    def end(self) -> HttpMessage | None:
        if self.message and self.left is None:
            self.message.body = bytes(self.rest)
            return self.message
        return None

    def _head(self, head: bytes) -> HttpMessage:
        start, *lines = head.decode("latin-1").split("\r\n")
        good = re.fullmatch(r"HTTP/1\.[01] \d{3}(?: .*)?" if self.response else r"[A-Z]+ \S+ HTTP/1\.[01]", start)
        if not good:
            raise MalformedPacketError("HTTP: the first line makes no sense")
        headers = []
        for line in lines:
            name, colon, value = line.partition(":")
            if not colon or not name.strip():
                raise MalformedPacketError("HTTP: a header without a name")
            headers.append((name.strip(), value.strip()))
        message = HttpMessage(start, headers)
        length = message.get("Content-Length")
        if length and not length.isdigit():
            raise MalformedPacketError("HTTP: the length is not a number")
        self.left = int(length) if length else None if self.response else 0
        if self.head_only or self.response and message.status in (204, 304):
            self.left = 0
        return message
