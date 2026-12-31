"""RADIUS (RFC 2865, 2868, 2869 and 3579): asking a login server whether somebody may come in."""
from __future__ import annotations

import hmac
import struct
from dataclasses import dataclass
from hashlib import md5

from ..errors import MalformedPacketError
from ._util import need

RADIUS_PORT = 1812
ACCESS_REQUEST, ACCESS_ACCEPT, ACCESS_REJECT, ACCESS_CHALLENGE = 1, 2, 3, 11
CODES = {1: "Access-Request", 2: "Access-Accept", 3: "Access-Reject", 11: "Access-Challenge"}
USER, NAS_IP, REPLY, STATE, CALLED, CALLING, NAS_NAME = 1, 4, 18, 24, 30, 31, 32
PORT_TYPE, TUNNEL_TYPE, TUNNEL_MEDIUM, EAP, SIGNATURE, TUNNEL_GROUP, VENDOR = 61, 64, 65, 79, 80, 81, 26
_SEND_KEY, _RECEIVE_KEY = 16, 17


@dataclass(frozen=True)
class Radius:
    code: int
    ident: int
    authenticator: bytes
    attributes: tuple[tuple[int, bytes], ...] = ()

    def get(self, kind: int) -> bytes | None:
        """All of an attribute: long ones are split over several."""
        found = [value for k, value in self.attributes if k == kind]
        return b"".join(found) if found else None

    def _bytes(self, authenticator: bytes, signature: bytes) -> bytes:
        body = b""
        for kind, value in self.attributes:
            if kind == SIGNATURE:
                value = signature
            for i in range(0, max(1, len(value)), 253):
                part = value[i:i + 253]
                body += bytes([kind, len(part) + 2]) + part
        return struct.pack("!BBH", self.code, self.ident, 20 + len(body)) + authenticator + body

    def encode(self, secret: str, request: bytes = b"") -> bytes:
        """Signed with the secret both sides know. ``request`` is the authenticator an answer refers to."""
        key, first = secret.encode(), request or self.authenticator
        signature = hmac.digest(key, self._bytes(first, bytes(16)), "md5")
        out = self._bytes(first, signature)
        return out[:4] + md5(out + key).digest() + out[20:] if request else out

    @classmethod
    def decode(cls, data: bytes) -> "Radius":
        need("RADIUS", data, 20)
        code, ident, length = struct.unpack("!BBH", data[:4])
        need("RADIUS", data, length)
        attributes, rest = [], data[20:length]
        while rest:
            need("RADIUS attribute", rest, 2)
            if not 2 <= rest[1] <= len(rest):
                raise MalformedPacketError("RADIUS: an attribute has an impossible length")
            attributes.append((rest[0], rest[2:rest[1]]))
            rest = rest[rest[1]:]
        return cls(code, ident, data[4:20], tuple(attributes))

    def signed_with(self, secret: str, request: bytes = b"") -> bool:
        """Whether whoever sent this knows the secret."""
        first = request or self.authenticator
        given = self.get(SIGNATURE)
        if given is None or given != hmac.digest(secret.encode(), self._bytes(first, bytes(16)), "md5"):
            return False
        return not request or self.authenticator == md5(self._bytes(first, given) + secret.encode()).digest()


def _stream(data: bytes, secret: str, request: bytes, salt: bytes, hide: bool) -> bytes:
    out, last = b"", request + salt
    for i in range(0, len(data), 16):
        block = data[i:i + 16]
        done = bytes(a ^ b for a, b in zip(block, md5(secret.encode() + last).digest()))
        out, last = out + done, done if hide else block
    return out


def hide_keys(key: bytes, secret: str, request: bytes, salt: int) -> tuple[tuple[int, bytes], ...]:
    """A login's fresh key, in the two attributes access points expect it in (RFC 2548)."""
    out = []
    for n, (kind, half) in enumerate(((_RECEIVE_KEY, key[:32]), (_SEND_KEY, key[32:64]))):
        mark = (0x8000 | salt + n & 0x7FFF).to_bytes(2, "big")
        plain = (bytes([len(half)]) + half).ljust(48, b"\0")
        value = mark + _stream(plain, secret, request, mark, True)
        out.append((VENDOR, struct.pack("!IBB", 311, kind, len(value) + 2) + value))
    return tuple(out)


def find_key(message: Radius, secret: str, request: bytes) -> bytes:
    """The 32 bytes the access point needs."""
    for kind, value in message.attributes:
        if kind == VENDOR and value[:5] == struct.pack("!IB", 311, _RECEIVE_KEY):
            plain = _stream(value[8:], secret, request, value[6:8], False)
            return plain[1:1 + plain[0]]
    return b""
