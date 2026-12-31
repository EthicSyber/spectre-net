"""TACACS+ (RFC 8907): asking a login server who somebody is, and what they may do."""
from __future__ import annotations

import struct
from dataclasses import dataclass
from hashlib import md5

from ..errors import MalformedPacketError
from ._util import need

TACACS_PORT = 49
AUTHENTICATE, AUTHORIZE, ACCOUNT = 1, 2, 3
PASS, FAIL, GET_DATA, GET_USER, GET_PASS, ERROR = 1, 2, 3, 4, 5, 7
LOGIN, ENABLE = 1, 2  # what the login is for
KINDS = {1: "Authentication", 2: "Authorization", 3: "Accounting"}


def _cover(data: bytes, session: int, secret: str, version: int, number: int) -> bytes:
    """Scramble or read a body: the same thing. The secret is on both sides."""
    start = session.to_bytes(4, "big") + secret.encode() + bytes([version, number])
    pad, last = b"", b""
    while len(pad) < len(data):
        last = md5(start + last).digest()
        pad += last
    return bytes(a ^ b for a, b in zip(data, pad))


@dataclass(frozen=True)
class Tacacs:
    kind: int
    number: int  # odd from the device, even from the server
    session: int
    body: bytes
    version: int = 0xC0

    def encode(self, secret: str) -> bytes:
        body = _cover(self.body, self.session, secret, self.version, self.number) if secret else self.body
        return struct.pack("!BBBBII", self.version, self.kind, self.number, 0 if secret else 1, self.session,
                           len(body)) + body

    @classmethod
    def decode(cls, data: bytes, secret: str) -> "Tacacs":
        need("TACACS+", data, 12)
        version, kind, number, flags, session, size = struct.unpack("!BBBBII", data[:12])
        need("TACACS+", data, 12 + size)
        body = data[12:12 + size]
        return cls(kind, number, session, body if flags & 1 else _cover(body, session, secret, version, number), version)

    @staticmethod
    def whole(data: bytes) -> int:
        """How long the message at the start of ``data`` is, or 0 when that is not clear yet."""
        return 12 + int.from_bytes(data[8:12], "big") if len(data) >= 12 else 0


# --- what is inside --------------------------------------------------------------------------
def start(user: str, line: str, source: str, what: int = LOGIN) -> bytes:
    parts = [user.encode(), line.encode(), source.encode(), b""]
    return bytes([1, 1 if what == LOGIN else 15, 1, what, *map(len, parts)]) + b"".join(parts)


def read_start(body: bytes) -> "tuple[str, str, str, int]":
    need("TACACS+ start", body, 8)
    a, b, c = body[4:7]
    need("TACACS+ start", body, 8 + a + b + c)
    return (body[8:8 + a].decode("utf-8", "replace"), body[8 + a:8 + a + b].decode("latin-1"),
            body[8 + a + b:8 + a + b + c].decode("latin-1"), body[3])


def reply(status: int, said: str = "") -> bytes:
    return bytes([status, 1 if status == GET_PASS else 0]) + struct.pack("!HH", len(said), 0) + said.encode()


def read_reply(body: bytes) -> "tuple[int, str]":
    need("TACACS+ reply", body, 6)
    size = int.from_bytes(body[2:4], "big")
    return body[0], body[6:6 + size].decode("utf-8", "replace")


def answer(text: str) -> bytes:
    return struct.pack("!HHB", len(text.encode()), 0, 0) + text.encode()


def read_answer(body: bytes) -> str:
    need("TACACS+ answer", body, 5)
    return body[5:5 + int.from_bytes(body[:2], "big")].decode("utf-8", "replace")


def wish(user: str, line: str, source: str, *words: str) -> bytes:
    """An authorization request, such as service=shell and cmd=."""
    parts = [user.encode(), line.encode(), source.encode()]
    if any(len(w) > 255 for w in words):
        raise MalformedPacketError("TACACS+: a request is too long")
    return (bytes([6, 1, 1, 1, *map(len, parts), len(words), *(len(w.encode()) for w in words)]) + b"".join(parts)
            + "".join(words).encode())


def read_wish(body: bytes) -> "tuple[str, list[str]]":
    need("TACACS+ request", body, 8)
    a, b, c, count = body[4:8]
    sizes, at = body[8:8 + count], 8 + count
    user, at = body[at:at + a].decode("utf-8", "replace"), at + a + b + c
    words = []
    for size in sizes:
        words.append(body[at:at + size].decode("utf-8", "replace"))
        at += size
    return user, words


def grant(status: int, *words: str) -> bytes:
    """1 is yes, with these additions. 16 is no."""
    return bytes([status, len(words), 0, 0, 0, 0, *(len(w) for w in words)]) + "".join(words).encode()


def read_grant(body: bytes) -> "tuple[int, list[str]]":
    need("TACACS+ grant", body, 6)
    sizes, at = body[6:6 + body[1]], 6 + body[1] + int.from_bytes(body[2:4], "big") + int.from_bytes(body[4:6], "big")
    words = []
    for size in sizes:
        words.append(body[at:at + size].decode("utf-8", "replace"))
        at += size
    return body[0], words
