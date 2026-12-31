"""Proving that two sides know the same password without ever sending anything to guess from.

This one exchange is behind both WPA3 passwords (SAE, IEEE 802.11 12.4) and the
EAP-pwd company login (RFC 5931). It works with points on the curve P-256.
"""
from __future__ import annotations

from functools import lru_cache
from random import Random
from typing import Callable

from .ciphers import hash256, kdf, mac256
from .errors import SignInError

P = 2**256 - 2**224 + 2**192 + 2**96 - 1
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
GROUP = 19
Point = "tuple[int, int] | None"


def _double(p: tuple[int, int, int]) -> tuple[int, int, int]:
    x, y, z = p
    if not z or not y:
        return 0, 1, 0
    s, zz = 4 * x * y * y % P, z * z % P
    m = 3 * (x - zz) * (x + zz) % P
    out = (m * m - 2 * s) % P
    return out, (m * (s - out) - 8 * pow(y, 4, P)) % P, 2 * y * z % P


def _join(p: tuple[int, int, int], q: tuple[int, int, int]) -> tuple[int, int, int]:
    if not p[2]:
        return q
    if not q[2]:
        return p
    z1, z2 = p[2] * p[2] % P, q[2] * q[2] % P
    u1, u2 = p[0] * z2 % P, q[0] * z1 % P
    s1, s2 = p[1] * z2 * q[2] % P, q[1] * z1 * p[2] % P
    if u1 == u2:
        return _double(p) if s1 == s2 else (0, 1, 0)
    h, r = u2 - u1, s2 - s1
    h2 = h * h % P
    h3, v = h * h2 % P, u1 * h2 % P
    x = (r * r - h3 - 2 * v) % P
    return x, (r * (v - x) - s1 * h3) % P, h * p[2] * q[2] % P


def _flat(p: tuple[int, int, int]) -> Point:
    if not p[2]:
        return None
    inverse = pow(p[2], -1, P)
    return p[0] * inverse * inverse % P, p[1] * pow(inverse, 3, P) % P


def times(point: Point, scalar: int) -> Point:
    out, step = (0, 1, 0), (*point, 1) if point else (0, 1, 0)
    for bit in bin(scalar % N)[2:]:
        out = _double(out)
        if bit == "1":
            out = _join(out, step)
    return _flat(out)


def add(a: Point, b: Point) -> Point:
    return _flat(_join((*a, 1) if a else (0, 1, 0), (*b, 1) if b else (0, 1, 0)))


def _curve(x: int) -> int:
    return (x * x * x - 3 * x + B) % P


def _find(seed_of: Callable[[int], bytes], stretch: Callable[[bytes], bytes]) -> tuple[int, int]:
    """Hunting and pecking: hash until the result happens to be the x of a point."""
    for counter in range(1, 256):
        seed = seed_of(counter)
        x = int.from_bytes(stretch(seed), "big")
        if x < P:
            y = pow(_curve(x), (P + 1) // 4, P)
            if y * y % P == _curve(x):
                return x, y if y & 1 == seed[-1] & 1 else P - y
    raise SignInError("No point on the curve suits this password")


@lru_cache(256)
def wpa3_point(password: str, a: bytes, b: bytes) -> tuple[int, int]:
    """The secret point for a password and two MAC addresses."""
    key = max(a, b) + min(a, b)
    return _find(lambda n: mac256(key, password.encode(), bytes([n])),
                 lambda seed: kdf(seed, "SAE Hunting and Pecking", P.to_bytes(32, "big"), 256))


def _stretch(key: bytes, label: bytes, size: int) -> bytes:
    """RFC 5931, 2.5."""
    out, last, bits = b"", b"", (size * 8).to_bytes(2, "big")
    n = 1
    while len(out) < size:
        last = mac256(key, last, n.to_bytes(2, "big"), label, bits)
        out, n = out + last, n + 1
    return out[:size]


@lru_cache(256)
def login_point(password: str, user: bytes, server: bytes, token: bytes) -> tuple[int, int]:
    """The secret point for a company login."""
    return _find(lambda n: mac256(bytes(32), token, user, server, password.encode(), bytes([n])),
                 lambda seed: _stretch(seed, b"EAP-pwd Hunting And Pecking", 32))


class Dragonfly:
    """One side of the exchange. Send ``scalar`` and ``element``, then ``meet`` the other side's."""

    def __init__(self, point: tuple[int, int], rng: Random) -> None:
        self.point = point
        self.secret, mask = rng.randrange(2, N), rng.randrange(2, N)
        self.scalar = (self.secret + mask) % N
        x, y = times(point, mask)
        self.element = x, P - y

    @property
    def offer(self) -> tuple[bytes, bytes]:
        return self.scalar.to_bytes(32, "big"), b"".join(v.to_bytes(32, "big") for v in self.element)

    def meet(self, scalar: bytes, element: bytes) -> bytes:
        """The shared secret. It only matches the other side's if the passwords do."""
        s, x, y = (int.from_bytes(v, "big") for v in (scalar, element[:32], element[32:]))
        if not 1 < s < N or x >= P or y >= P or y * y % P != _curve(x):
            raise SignInError("The other side sent an impossible point")
        if (scalar, element) == self.offer:
            raise SignInError("The other side only repeated what it heard")
        shared = times(add(times(self.point, s), (x, y)), self.secret)
        if shared is None:
            raise SignInError("The other side sent an impossible point")
        return shared[0].to_bytes(32, "big")


class Sae(Dragonfly):
    """WPA3: 'commit', then 'confirm', and both have a fresh master key."""

    def __init__(self, password: str, me: bytes, other: bytes, rng: Random) -> None:
        super().__init__(wpa3_point(password, me, other), rng)
        self.confirm_key = self.pmk = self.pmkid = b""
        self._theirs = (b"", b"")

    def hear_commit(self, scalar: bytes, element: bytes) -> None:
        seed = mac256(bytes(32), self.meet(scalar, element))
        both = ((self.scalar + int.from_bytes(scalar, "big")) % N).to_bytes(32, "big")
        keys = kdf(seed, "SAE KCK and PMK", both, 512)
        self.confirm_key, self.pmk, self.pmkid, self._theirs = keys[:32], keys[32:], both[:16], (scalar, element)

    def confirm(self, count: int = 1) -> bytes:
        return mac256(self.confirm_key, count.to_bytes(2, "little"), *self.offer, *self._theirs)

    def check(self, count: int, confirm: bytes) -> bool:
        return confirm == mac256(self.confirm_key, count.to_bytes(2, "little"), *self._theirs, *self.offer)


class Login(Dragonfly):
    """EAP-pwd: the same idea between a person's device and the login server."""

    suite = GROUP.to_bytes(2, "big") + b"\1\1"  # curve, hash and key expander

    def __init__(self, password: str, user: bytes, server: bytes, token: bytes, rng: Random) -> None:
        super().__init__(login_point(password, user, server, token), rng)
        self.shared, self._theirs = b"", b""

    @property
    def commit(self) -> bytes:
        scalar, element = self.offer
        return element + scalar

    def hear_commit(self, data: bytes) -> None:
        if len(data) != 96:
            raise SignInError("The other side sent an impossible point")
        self.shared, self._theirs = self.meet(data[64:], data[:64]), data

    def confirm(self, mine: bool = True) -> bytes:
        first, second = (self.commit, self._theirs) if mine else (self._theirs, self.commit)
        return mac256(bytes(32), self.shared, first, second, self.suite)

    def session_key(self, client: bool) -> bytes:
        """64 bytes that both ends now share: the access point gets the first 32 from the server."""
        ours, theirs = self.confirm(), self.confirm(False)
        peer, server = (ours, theirs) if client else (theirs, ours)
        a, b = (self.commit, self._theirs) if client else (self._theirs, self.commit)
        session = b"\x34" + mac256(bytes(32), self.suite, a[64:], b[64:])
        return _stretch(mac256(bytes(32), self.shared, peer, server), session, 128)[:64]


__all__ = ["Dragonfly", "Login", "Sae", "add", "hash256", "times"]
