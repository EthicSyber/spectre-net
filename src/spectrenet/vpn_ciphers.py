"""The mathematics behind VPNs, in plain Python: shared secrets, hashes and ciphers.

Like ``ciphers``, this follows the published standards, so other programs can read what it makes when they
have the keys. It is slow and leaks timing: fine for a simulation, and not for protecting anything real.
"""
from __future__ import annotations

import hmac
import struct
from functools import lru_cache
from hashlib import blake2s

from .ciphers import _BACK, _UNMIX, Aes
from .dragonfly import B, N, times
from .dragonfly import P as P256
from .errors import MalformedPacketError

GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5

# --- Diffie-Hellman with big numbers (RFC 3526) ------------------------------------
_GROUPS = {5: (1536, 1406, 741804), 14: (2048, 1918, 124476), 15: (3072, 2942, 1690314), 16: (4096, 3966, 240904)}


def _pi(bits: int) -> int:
    """The first ``bits`` binary places of pi (Machin's formula)."""
    one = 1 << bits + 32

    def arctan(part: int) -> int:
        total, term, n = 0, one // part, 1
        while term:
            total += term // n if n % 4 == 1 else -(term // n)
            term //= part * part
            n += 2
        return total
    return 4 * (4 * arctan(5) - arctan(239)) >> 32


@lru_cache(None)
def prime(group: int) -> int:
    """These primes are made from the digits of pi, so that anyone can see there is no trick in them."""
    bits, places, extra = _GROUPS[group]
    return (1 << bits) - (1 << bits - 64) - 1 + (1 << 64) * (_pi(places) + extra)


class BigNumbers:
    """One side of a Diffie-Hellman exchange. ``secret`` is 32 random bytes."""

    def __init__(self, group: int, secret: bytes) -> None:
        self.group, self.secret, self.p = group, int.from_bytes(secret, "big") | 1 << 255, prime(group)
        self.size = _GROUPS[group][0] // 8
        self.public = pow(2, self.secret, self.p).to_bytes(self.size, "big")

    def shared(self, theirs: bytes) -> bytes:
        other = int.from_bytes(theirs, "big")
        if len(theirs) != self.size or not 1 < other < self.p - 1:
            raise MalformedPacketError("The other side's public number is not a sensible one")
        return pow(other, self.secret, self.p).to_bytes(self.size, "big")


class CurvePoint:
    """The same exchange on the curve P-256 (group 19, RFC 5903), with much shorter numbers."""

    group = 19

    def __init__(self, secret: bytes) -> None:
        self.secret = int.from_bytes(secret, "big") % (N - 1) + 1
        self.public = b"".join(n.to_bytes(32, "big") for n in times((GX, GY), self.secret))

    def shared(self, theirs: bytes) -> bytes:
        x, y = int.from_bytes(theirs[:32], "big"), int.from_bytes(theirs[32:], "big")
        if len(theirs) != 64 or max(x, y) >= P256 or (y * y - x * x * x + 3 * x - B) % P256:
            raise MalformedPacketError("The other side's public number is not on the curve")
        return times((x, y), self.secret)[0].to_bytes(32, "big")


GROUPS = (*_GROUPS, 19)


def exchange(group: int, secret: bytes) -> "BigNumbers | CurvePoint":
    return CurvePoint(secret) if group == 19 else BigNumbers(group, secret)


# --- Curve25519 (RFC 7748) ----------------------------------------------------------
_P = 2 ** 255 - 19


def x25519(secret: bytes, point: bytes = b"\x09" + bytes(31)) -> bytes:
    k = int.from_bytes(secret, "little") & ~7 & (1 << 255) - 1 | 1 << 254
    u = int.from_bytes(point, "little") & (1 << 255) - 1
    x2, z2, x3, z3, swapped = 1, 0, u, 1, 0
    for turn in range(254, -1, -1):
        bit = k >> turn & 1
        if bit != swapped:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swapped = bit
        a, b, c, d = x2 + z2, x2 - z2, x3 + z3, x3 - z3
        aa, bb, da, cb = a * a % _P, b * b % _P, d * a % _P, c * b % _P
        e = aa - bb
        x3, z3 = (da + cb) ** 2 % _P, u * (da - cb) ** 2 % _P
        x2, z2 = aa * bb % _P, e * (aa + 121665 * e) % _P
    if swapped:
        x2, z2 = x3, z3
    return (x2 * pow(z2, _P - 2, _P) % _P).to_bytes(32, "little")


def clamp(secret: bytes) -> bytes:
    """A private key in the form that tools show it."""
    return bytes([secret[0] & 248]) + secret[1:31] + bytes([secret[31] & 127 | 64])


# --- ChaCha20-Poly1305 (RFC 8439) ----------------------------------------------------
def _chacha(key: bytes, nonce: bytes, counter: int, blocks: int) -> bytes:
    start = struct.unpack("<8L", key)
    n = struct.unpack("<3L", nonce)
    out, m = [], 0xFFFFFFFF
    for number in range(counter, counter + blocks):
        first = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574, *start, number, *n)
        a0, a1, a2, a3, b0, b1, b2, b3, c0, c1, c2, c3, d0, d1, d2, d3 = first
        for _ in range(10):
            a0 = a0 + b0 & m; d0 ^= a0; d0 = d0 << 16 & m | d0 >> 16; c0 = c0 + d0 & m; b0 ^= c0; b0 = b0 << 12 & m | b0 >> 20  # noqa: E501, E702
            a0 = a0 + b0 & m; d0 ^= a0; d0 = d0 << 8 & m | d0 >> 24; c0 = c0 + d0 & m; b0 ^= c0; b0 = b0 << 7 & m | b0 >> 25  # noqa: E501, E702
            a1 = a1 + b1 & m; d1 ^= a1; d1 = d1 << 16 & m | d1 >> 16; c1 = c1 + d1 & m; b1 ^= c1; b1 = b1 << 12 & m | b1 >> 20  # noqa: E501, E702
            a1 = a1 + b1 & m; d1 ^= a1; d1 = d1 << 8 & m | d1 >> 24; c1 = c1 + d1 & m; b1 ^= c1; b1 = b1 << 7 & m | b1 >> 25  # noqa: E501, E702
            a2 = a2 + b2 & m; d2 ^= a2; d2 = d2 << 16 & m | d2 >> 16; c2 = c2 + d2 & m; b2 ^= c2; b2 = b2 << 12 & m | b2 >> 20  # noqa: E501, E702
            a2 = a2 + b2 & m; d2 ^= a2; d2 = d2 << 8 & m | d2 >> 24; c2 = c2 + d2 & m; b2 ^= c2; b2 = b2 << 7 & m | b2 >> 25  # noqa: E501, E702
            a3 = a3 + b3 & m; d3 ^= a3; d3 = d3 << 16 & m | d3 >> 16; c3 = c3 + d3 & m; b3 ^= c3; b3 = b3 << 12 & m | b3 >> 20  # noqa: E501, E702
            a3 = a3 + b3 & m; d3 ^= a3; d3 = d3 << 8 & m | d3 >> 24; c3 = c3 + d3 & m; b3 ^= c3; b3 = b3 << 7 & m | b3 >> 25  # noqa: E501, E702
            a0 = a0 + b1 & m; d3 ^= a0; d3 = d3 << 16 & m | d3 >> 16; c2 = c2 + d3 & m; b1 ^= c2; b1 = b1 << 12 & m | b1 >> 20  # noqa: E501, E702
            a0 = a0 + b1 & m; d3 ^= a0; d3 = d3 << 8 & m | d3 >> 24; c2 = c2 + d3 & m; b1 ^= c2; b1 = b1 << 7 & m | b1 >> 25  # noqa: E501, E702
            a1 = a1 + b2 & m; d0 ^= a1; d0 = d0 << 16 & m | d0 >> 16; c3 = c3 + d0 & m; b2 ^= c3; b2 = b2 << 12 & m | b2 >> 20  # noqa: E501, E702
            a1 = a1 + b2 & m; d0 ^= a1; d0 = d0 << 8 & m | d0 >> 24; c3 = c3 + d0 & m; b2 ^= c3; b2 = b2 << 7 & m | b2 >> 25  # noqa: E501, E702
            a2 = a2 + b3 & m; d1 ^= a2; d1 = d1 << 16 & m | d1 >> 16; c0 = c0 + d1 & m; b3 ^= c0; b3 = b3 << 12 & m | b3 >> 20  # noqa: E501, E702
            a2 = a2 + b3 & m; d1 ^= a2; d1 = d1 << 8 & m | d1 >> 24; c0 = c0 + d1 & m; b3 ^= c0; b3 = b3 << 7 & m | b3 >> 25  # noqa: E501, E702
            a3 = a3 + b0 & m; d2 ^= a3; d2 = d2 << 16 & m | d2 >> 16; c1 = c1 + d2 & m; b0 ^= c1; b0 = b0 << 12 & m | b0 >> 20  # noqa: E501, E702
            a3 = a3 + b0 & m; d2 ^= a3; d2 = d2 << 8 & m | d2 >> 24; c1 = c1 + d2 & m; b0 ^= c1; b0 = b0 << 7 & m | b0 >> 25  # noqa: E501, E702
        last = (a0, a1, a2, a3, b0, b1, b2, b3, c0, c1, c2, c3, d0, d1, d2, d3)
        out.append(struct.pack("<16L", *(x + y & m for x, y in zip(first, last))))
    return b"".join(out)


def _poly(key: bytes, extra: bytes, data: bytes) -> bytes:
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    total, p = 0, 2 ** 130 - 5
    padded = b"".join(part + bytes(-len(part) % 16) for part in (extra, data)) \
        + struct.pack("<QQ", len(extra), len(data))
    for i in range(0, len(padded), 16):
        total = (total + int.from_bytes(padded[i:i + 16], "little") + (1 << 128)) * r % p
    return (total + int.from_bytes(key[16:32], "little") & (1 << 128) - 1).to_bytes(16, "little")


def seal(key: bytes, nonce: bytes, data: bytes, extra: bytes = b"") -> bytes:
    """Encrypt ``data``, and sign both it and ``extra``."""
    stream = _chacha(key, nonce, 0, -(-len(data) // 64) + 1)
    hidden = _mix(data, stream[64:64 + len(data)])
    return hidden + _poly(stream[:32], extra, hidden)


def unseal(key: bytes, nonce: bytes, data: bytes, extra: bytes = b"") -> bytes | None:
    """None when it was made with another key or changed on the way."""
    if len(data) < 16:
        return None
    hidden, tag = data[:-16], data[-16:]
    stream = _chacha(key, nonce, 0, -(-len(hidden) // 64) + 1)
    if not hmac.compare_digest(_poly(stream[:32], extra, hidden), tag):
        return None
    return _mix(hidden, stream[64:64 + len(hidden)])


def _mix(a: bytes, b: bytes) -> bytes:
    return (int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).to_bytes(len(a), "big")


# --- the hash that WireGuard uses ------------------------------------------------------
def blake(*parts: bytes) -> bytes:
    return blake2s(b"".join(parts)).digest()


def blake_mac(key: bytes, data: bytes) -> bytes:
    return blake2s(data, digest_size=16, key=key).digest()


def stretch(key: bytes, data: bytes, count: int) -> list[bytes]:
    """HKDF with BLAKE2s: ``count`` new keys out of an old one and something new."""
    secret, out, last = hmac.new(key, data, blake2s).digest(), [], b""
    for n in range(1, count + 1):
        last = hmac.new(secret, last + bytes([n]), blake2s).digest()
        out.append(last)
    return out


# --- AES in the mode that IPsec uses -----------------------------------------------------
_R0 = [_UNMIX[14][b] << 24 | _UNMIX[9][b] << 16 | _UNMIX[13][b] << 8 | _UNMIX[11][b] for b in range(256)]
_R1, _R2, _R3 = ([(t >> n | t << 32 - n) & 0xFFFFFFFF for t in _R0] for n in (8, 16, 24))
_D0, _D1, _D2, _D3 = ([row[b] for b in _BACK] for row in (_R0, _R1, _R2, _R3))


class AesCbc:
    """AES with each block mixed into the next (RFC 3602). The data must fill whole blocks."""

    def __init__(self, key: bytes) -> None:
        self.aes = aes = Aes(key)
        last, w = 4 * aes.rounds, aes.words
        keys = [w[i:i + 4] for i in range(last, -1, -4)]
        self._back = [k if n in (0, aes.rounds) else [
            _R0[x >> 24] ^ _R1[x >> 16 & 255] ^ _R2[x >> 8 & 255] ^ _R3[x & 255] for x in k]
            for n, k in enumerate(keys)]

    def encrypt(self, start: bytes, data: bytes) -> bytes:
        out, block = [], int.from_bytes(start, "big")
        for i in range(0, len(data), 16):
            made = self.aes.encrypt((block ^ int.from_bytes(data[i:i + 16], "big")).to_bytes(16, "big"))
            out.append(made)
            block = int.from_bytes(made, "big")
        return b"".join(out)

    def decrypt(self, start: bytes, data: bytes) -> bytes:
        out, before = [], struct.unpack("!4L", start)
        (k0, k1, k2, k3), *middle, (e0, e1, e2, e3) = self._back
        for words in struct.iter_unpack("!4L", data):
            a, b, c, d = words[0] ^ k0, words[1] ^ k1, words[2] ^ k2, words[3] ^ k3
            for p, q, r, s in middle:
                a, b, c, d = (
                    _D0[a >> 24] ^ _D1[d >> 16 & 255] ^ _D2[c >> 8 & 255] ^ _D3[b & 255] ^ p,
                    _D0[b >> 24] ^ _D1[a >> 16 & 255] ^ _D2[d >> 8 & 255] ^ _D3[c & 255] ^ q,
                    _D0[c >> 24] ^ _D1[b >> 16 & 255] ^ _D2[a >> 8 & 255] ^ _D3[d & 255] ^ r,
                    _D0[d >> 24] ^ _D1[c >> 16 & 255] ^ _D2[b >> 8 & 255] ^ _D3[a & 255] ^ s)
            out.append(struct.pack("!4L", *(
                (_BACK[w >> 24] << 24 | _BACK[x >> 16 & 255] << 16 | _BACK[y >> 8 & 255] << 8 | _BACK[z & 255]) ^ k ^ v
                for w, x, y, z, k, v in ((a, d, c, b, e0, before[0]), (b, a, d, c, e1, before[1]),
                                         (c, b, a, d, e2, before[2]), (d, c, b, a, e3, before[3])))))
            before = words
        return b"".join(out)


def prf_plus(key: bytes, seed: bytes, size: int, name: str = "sha256") -> bytes:
    """As much key material as wanted (RFC 7296, 2.13)."""
    out, last, n = b"", b"", 1
    while len(out) < size:
        last = hmac.digest(key, last + seed + bytes([n]), name)
        out, n = out + last, n + 1
    return out[:size]


# --- telling damaged serial frames apart ----------------------------------------------------
def _crc_table() -> list[int]:
    out = []
    for n in range(256):
        for _ in range(8):
            n = n >> 1 ^ (0x8408 if n & 1 else 0)
        out.append(n)
    return out


_CRC = _crc_table()


def crc16(data: bytes) -> int:
    """The checksum at the end of HDLC and PPP frames (RFC 1662)."""
    value = 0xFFFF
    for byte in data:
        value = value >> 8 ^ _CRC[(value ^ byte) & 255]
    return value ^ 0xFFFF


__all__ = ["AesCbc", "BigNumbers", "CurvePoint", "GROUPS", "blake", "blake_mac", "clamp", "crc16", "exchange", "prf_plus", "prime", "seal", "stretch",
           "unseal", "x25519"]
