"""The keys that devices prove themselves with: Ed25519 (RFC 8032) and RSA (RFC 8017), in plain Python.

Other programs accept them. They are made from the device's name and address, so that a lab always comes out the
same, and are therefore no secret: fine for a simulation, and not for protecting anything real.
"""
from __future__ import annotations

from base64 import b64encode
from functools import cached_property, lru_cache
from hashlib import sha256, sha512
from math import gcd
from random import Random
from typing import Protocol

from .errors import ConfigurationError, MalformedPacketError

# --- the way SSH writes things down (RFC 4251) --------------------------------------
def text(data: "bytes | str") -> bytes:
    data = data.encode() if isinstance(data, str) else data
    return len(data).to_bytes(4, "big") + data


def big(number: int) -> bytes:
    return text(number.to_bytes(number.bit_length() // 8 + 1, "big") if number else b"")


class Reader:
    """Takes a message apart, a field at a time."""

    def __init__(self, data: bytes) -> None:
        self.data, self.at = data, 0

    def take(self, size: int) -> bytes:
        part = self.data[self.at:self.at + size]
        if len(part) < size:
            raise MalformedPacketError("SSH: a message ends too early")
        self.at += size
        return part

    def byte(self) -> int:
        return self.take(1)[0]

    def number(self) -> int:
        return int.from_bytes(self.take(4), "big")

    def text(self) -> bytes:
        return self.take(self.number())

    def names(self) -> list[str]:
        return [n for n in self.text().decode("ascii", "replace").split(",") if n]


class HostKey(Protocol):
    """What both kinds of key can do. ``blob`` is the public half, as it is sent."""

    kind: str
    blob: bytes

    def sign(self, data: bytes) -> bytes: ...


def fingerprint(blob: bytes) -> str:
    return "SHA256:" + b64encode(sha256(blob).digest()).decode().rstrip("=")


def kind_of(blob: bytes) -> str:
    """ED25519 or RSA, as people call them."""
    return Reader(blob).text().decode("ascii", "replace").removeprefix("ssh-").upper()


# --- Ed25519 --------------------------------------------------------------------------
_P = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_HALF = pow(2, (_P - 1) // 4, _P)
_Point = tuple[int, int, int, int]


def _add(p: _Point, q: _Point) -> _Point:
    a, b = (p[1] - p[0]) * (q[1] - q[0]) % _P, (p[1] + p[0]) * (q[1] + q[0]) % _P
    c, d = 2 * p[3] * q[3] * _D % _P, 2 * p[2] * q[2] % _P
    e, f, g, h = b - a, d - c, d + c, b + a
    return e * f % _P, g * h % _P, f * g % _P, e * h % _P


def _times(p: _Point, n: int) -> _Point:
    out = (0, 1, 1, 0)
    while n:
        if n & 1:
            out = _add(out, p)
        p, n = _add(p, p), n >> 1
    return out


def _x_of(y: int, odd: int) -> int:
    square = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    x = pow(square, (_P + 3) // 8, _P)
    if (x * x - square) % _P:
        x = x * _HALF % _P
    if y >= _P or (x * x - square) % _P or not x and odd:
        raise MalformedPacketError("That is not a point on the curve")
    return _P - x if x & 1 != odd else x


def _point(data: bytes) -> _Point:
    number = int.from_bytes(data, "little")
    y = number & (1 << 255) - 1
    x = _x_of(y, number >> 255)
    return x, y, 1, x * y % _P


def _bytes(p: _Point) -> bytes:
    z = pow(p[2], _P - 2, _P)
    x, y = p[0] * z % _P, p[1] * z % _P
    return (y | (x & 1) << 255).to_bytes(32, "little")


_BASE = _point((4 * pow(5, _P - 2, _P) % _P).to_bytes(32, "little"))


def _hash(*parts: bytes) -> int:
    return int.from_bytes(sha512(b"".join(parts)).digest(), "little") % _L


class Ed25519:
    """``seed`` is 32 bytes, the private half."""

    kind = "ssh-ed25519"

    def __init__(self, seed: bytes) -> None:
        self.seed, wide = seed, sha512(seed).digest()
        self._secret = int.from_bytes(wide[:32], "little") & (1 << 254) - 8 | 1 << 254
        self._more = wide[32:]
        self.public = _bytes(_times(_BASE, self._secret))
        self.blob = text(self.kind) + text(self.public)

    def raw(self, data: bytes) -> bytes:
        nonce = _hash(self._more, data)
        first = _bytes(_times(_BASE, nonce))
        return first + ((nonce + _hash(first, self.public, data) * self._secret) % _L).to_bytes(32, "little")

    def sign(self, data: bytes) -> bytes:
        return text(self.kind) + text(self.raw(data))


def _ed25519_ok(public: bytes, data: bytes, signature: bytes) -> bool:
    if len(signature) != 64 or len(public) != 32:
        return False
    number = int.from_bytes(signature[32:], "little")
    if number >= _L:
        return False
    left = _times(_BASE, number)
    right = _add(_point(signature[:32]), _times(_point(public), _hash(signature[:32], public, data)))
    return _bytes(left) == _bytes(right)


# --- RSA --------------------------------------------------------------------------------
_START = bytes.fromhex("3031300d060960864801650304020105000420")  # says that a SHA-256 hash follows
_SMALL = [n for n in range(3, 2000, 2) if all(n % d for d in range(3, int(n ** 0.5) + 1, 2))]
_PRODUCT = 1
for _n in _SMALL:
    _PRODUCT *= _n


def _prime(bits: int, dice: Random) -> int:
    while True:
        n = dice.getrandbits(bits) | 3 << bits - 2 | 1
        if gcd(n, _PRODUCT) != 1 or n % 65537 == 1 or pow(2, n - 1, n) != 1:
            continue
        odd, twos = n - 1, 0
        while not odd & 1:
            odd, twos = odd >> 1, twos + 1
        for _ in range(4):
            x = pow(dice.randrange(2, n - 1), odd, n)
            if x not in (1, n - 1) and not any((x := x * x % n) == n - 1 for _ in range(twos - 1)):
                break
        else:
            return n


class Rsa:
    """An RSA key. The same ``seed`` makes the same key. Its primes are only looked for when somebody needs them."""

    kind = "ssh-rsa"

    def __init__(self, bits: int, seed: bytes) -> None:
        if not 360 <= bits <= 4096:
            raise ConfigurationError("An RSA key has from 360 to 4096 bits")
        self.bits, self.seed = bits, seed

    @cached_property
    def _numbers(self) -> "tuple[int, int, int, int, int]":
        p, q = _primes(self.bits, self.seed)
        d = pow(65537, -1, (p - 1) * (q - 1))
        return p, q, d % (p - 1), d % (q - 1), pow(q, -1, p)

    @cached_property
    def blob(self) -> bytes:
        return text(self.kind) + big(65537) + big(self._numbers[0] * self._numbers[1])

    def sign(self, data: bytes) -> bytes:
        size, (p, q, dp, dq, back) = (self.bits + 7) // 8, self._numbers
        m = int.from_bytes(_padded(data, size), "big")
        a, b = pow(m, dp, p), pow(m, dq, q)
        return text("rsa-sha2-256") + text((b + (a - b) * back % p * q).to_bytes(size, "big"))


@lru_cache(64)
def _primes(bits: int, seed: bytes) -> tuple[int, int]:
    dice = Random(seed)
    p = _prime(bits - bits // 2, dice)
    while True:
        q = _prime(bits // 2, dice)
        if p != q:
            return p, q


def _padded(data: bytes, size: int) -> bytes:
    end = _START + sha256(data).digest()
    if size < len(end) + 11:
        raise MalformedPacketError("The RSA key is too short to sign with")
    return b"\0\1" + b"\xff" * (size - len(end) - 3) + b"\0" + end


def signed_by(blob: bytes, data: bytes, signature: bytes) -> bool:
    """Whether the owner of this public key signed this."""
    key, sign = Reader(blob), Reader(signature)
    try:
        kind, how, value = key.text(), sign.text(), sign.text()
        if kind == how == b"ssh-ed25519":
            return _ed25519_ok(key.text(), data, value)
        if kind == b"ssh-rsa" and how == b"rsa-sha2-256":
            e, n = int.from_bytes(key.text(), "big"), int.from_bytes(key.text(), "big")
            size = (n.bit_length() + 7) // 8
            return pow(int.from_bytes(value, "big"), e, n).to_bytes(size, "big") == _padded(data, size)
    except (MalformedPacketError, ValueError, OverflowError):
        pass
    return False
