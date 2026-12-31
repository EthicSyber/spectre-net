"""The ciphers Wi-Fi sign-in needs, in plain Python.

They follow the published standards, so Wireshark can open a recorded sign-in
when it knows the password. They are slow and leak timing: fine for a
simulation, and not for protecting anything real.
"""
from __future__ import annotations

import hmac
from hashlib import pbkdf2_hmac, sha256

from .errors import SignInError


# --- AES-128 and AES-256 (FIPS 197) -----------------------------------------------
def _tables() -> tuple[bytes, bytes, list[int]]:
    box, value, inverse = bytearray(256), 1, 1
    while True:
        value ^= (value << 1) & 0xFF ^ (0x1B if value & 0x80 else 0)  # times 3
        for shift in (1, 2, 4):
            inverse ^= inverse << shift & 0xFF
        if inverse & 0x80:
            inverse ^= 0x09
        rotated = inverse
        for turn in range(1, 5):
            rotated ^= (inverse << turn | inverse >> 8 - turn) & 0xFF
        box[value] = rotated ^ 0x63
        if value == 1:
            break
    box[0] = 0x63
    back = bytearray(256)
    for n, b in enumerate(box):
        back[b] = n
    mix = []
    for b in box:
        double = b << 1 ^ (0x11B if b & 0x80 else 0)
        mix.append(double << 24 | b << 16 | b << 8 | double ^ b)
    return bytes(box), bytes(back), mix


_BOX, _BACK, _T0 = _tables()
_T1, _T2, _T3 = ([(t >> n | t << 32 - n) & 0xFFFFFFFF for t in _T0] for n in (8, 16, 24))


def _times(a: int, b: int) -> int:
    out = 0
    while b:
        if b & 1:
            out ^= a
        a, b = a << 1 ^ (0x11B if a & 0x80 else 0), b >> 1
    return out


_UNMIX = {n: bytes(_times(b, n) for b in range(256)) for n in (9, 11, 13, 14)}


class Aes:
    """One key, ready to use on 16-byte blocks."""

    def __init__(self, key: bytes) -> None:
        size = len(key) // 4
        words = [int.from_bytes(key[i:i + 4], "big") for i in range(0, len(key), 4)]
        self.rounds, constant = size + 6, 1
        for i in range(size, 4 * (self.rounds + 1)):
            word = words[-1]
            if i % size == 0:
                word = self._sub((word << 8 | word >> 24) & 0xFFFFFFFF) ^ constant << 24
                constant = constant << 1 ^ (0x11B if constant & 0x80 else 0)
            elif size > 6 and i % size == 4:
                word = self._sub(word)
            words.append(words[i - size] ^ word)
        self.words = words

    @staticmethod
    def _sub(word: int) -> int:
        return (_BOX[word >> 24] << 24 | _BOX[word >> 16 & 255] << 16 | _BOX[word >> 8 & 255] << 8 | _BOX[word & 255])

    def encrypt(self, block: bytes) -> bytes:
        w = self.words
        whole = int.from_bytes(block, "big")
        a, b, c, d = whole >> 96 ^ w[0], whole >> 64 & 0xFFFFFFFF ^ w[1], whole >> 32 & 0xFFFFFFFF ^ w[2], \
            whole & 0xFFFFFFFF ^ w[3]
        for i in range(4, 4 * self.rounds, 4):
            a, b, c, d = (
                _T0[a >> 24] ^ _T1[b >> 16 & 255] ^ _T2[c >> 8 & 255] ^ _T3[d & 255] ^ w[i],
                _T0[b >> 24] ^ _T1[c >> 16 & 255] ^ _T2[d >> 8 & 255] ^ _T3[a & 255] ^ w[i + 1],
                _T0[c >> 24] ^ _T1[d >> 16 & 255] ^ _T2[a >> 8 & 255] ^ _T3[b & 255] ^ w[i + 2],
                _T0[d >> 24] ^ _T1[a >> 16 & 255] ^ _T2[b >> 8 & 255] ^ _T3[c & 255] ^ w[i + 3])
        out, i = 0, 4 * self.rounds
        for n, (p, q, r, s) in enumerate(((a, b, c, d), (b, c, d, a), (c, d, a, b), (d, a, b, c))):
            word = _BOX[p >> 24] << 24 | _BOX[q >> 16 & 255] << 16 | _BOX[r >> 8 & 255] << 8 | _BOX[s & 255]
            out = out << 32 | word ^ w[i + n]
        return out.to_bytes(16, "big")

    def decrypt(self, block: bytes) -> bytes:
        def add(state: bytes, turn: int) -> bytes:
            key = b"".join(w.to_bytes(4, "big") for w in self.words[4 * turn:4 * turn + 4])
            return bytes(a ^ b for a, b in zip(state, key))

        state = add(block, self.rounds)
        for turn in range(self.rounds - 1, -1, -1):
            state = add(bytes(_BACK[state[(i - 4 * (i % 4)) % 16]] for i in range(16)), turn)
            if turn:
                e, b, d, n = _UNMIX[14], _UNMIX[11], _UNMIX[13], _UNMIX[9]
                state = bytes(x for i in range(0, 16, 4) for p, q, r, s in [state[i:i + 4]] for x in (
                    e[p] ^ b[q] ^ d[r] ^ n[s], n[p] ^ e[q] ^ b[r] ^ d[s],
                    d[p] ^ n[q] ^ e[r] ^ b[s], b[p] ^ d[q] ^ n[r] ^ e[s]))
        return state


def _xor(a: bytes, b: bytes) -> bytes:
    return (int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).to_bytes(len(a), "big")


def wrap(key: bytes, data: bytes) -> bytes:
    """AES key wrap (RFC 3394): how an access point hands over the key for broadcasts."""
    aes, check, parts = Aes(key), b"\xa6" * 8, [data[i:i + 8] for i in range(0, len(data), 8)]
    for turn in range(6 * len(parts)):
        i = turn % len(parts)
        block = aes.encrypt(check + parts[i])
        check, parts[i] = _xor(block[:8], (turn + 1).to_bytes(8, "big")), block[8:]
    return check + b"".join(parts)


def unwrap(key: bytes, data: bytes) -> bytes:
    if len(data) < 24 or len(data) % 8:
        raise SignInError("The wrapped key is damaged")
    aes, check, parts = Aes(key), data[:8], [data[i:i + 8] for i in range(8, len(data), 8)]
    for turn in range(6 * len(parts) - 1, -1, -1):
        i = turn % len(parts)
        block = aes.decrypt(_xor(check, (turn + 1).to_bytes(8, "big")) + parts[i])
        check, parts[i] = block[:8], block[8:]
    if check != b"\xa6" * 8:
        raise SignInError("The wrapped key was made with another password")
    return b"".join(parts)


def cmac(key: bytes, data: bytes) -> bytes:
    """AES-CMAC (RFC 4493), which signs WPA3 handshakes."""
    aes = Aes(key)

    def double(block: bytes) -> bytes:
        value = int.from_bytes(block, "big") << 1
        return (value & (1 << 128) - 1 ^ (0x87 if value >> 128 else 0)).to_bytes(16, "big")

    first = double(aes.encrypt(bytes(16)))
    blocks = [data[i:i + 16] for i in range(0, len(data), 16)] or [b""]
    last = blocks.pop()
    last = _xor(last, first) if len(last) == 16 else _xor((last + b"\x80").ljust(16, b"\0"), double(first))
    state = bytes(16)
    for block in (*blocks, last):
        state = aes.encrypt(_xor(state, block))
    return state


def ccm(key: bytes, nonce: bytes, data: bytes, extra: bytes, tag: int = 8) -> bytes:
    """AES-CCM (RFC 3610) with a 2-byte length, as CCMP uses for every Wi-Fi data frame."""
    aes = Aes(key)
    state = aes.encrypt(bytes([(0x40 if extra else 0) | (tag - 2) // 2 << 3 | 1]) + nonce
                        + len(data).to_bytes(2, "big"))
    signed = len(extra).to_bytes(2, "big") + extra if extra else b""
    signed = signed.ljust(-(-len(signed) // 16) * 16, b"\0") + data
    for i in range(0, len(signed), 16):
        state = aes.encrypt(_xor(state, signed[i:i + 16].ljust(16, b"\0")))
    stream = b"".join(aes.encrypt(b"\x01" + nonce + n.to_bytes(2, "big")) for n in range(-(-len(data) // 16) + 1))
    return (_xor(data, stream[16:16 + len(data)]) if data else b"") + _xor(state[:tag], stream[:tag])


# --- making keys -----------------------------------------------------------------
def passphrase_key(password: str, ssid: str) -> bytes:
    """The master key behind a WPA2 password: 4096 rounds, so that guessing is slow."""
    return pbkdf2_hmac("sha1", password.encode(), ssid.encode(), 4096, 32)


def prf(key: bytes, label: str, data: bytes, bits: int) -> bytes:
    """The WPA2 key expander (IEEE 802.11, 12.7.1.2)."""
    out = b""
    for n in range(-(-bits // 160)):
        out += hmac.digest(key, label.encode() + b"\0" + data + bytes([n]), "sha1")
    return out[:bits // 8]


def kdf(key: bytes, label: str, data: bytes, bits: int) -> bytes:
    """The newer one, with SHA-256 (IEEE 802.11, 12.7.1.7.2)."""
    out = b""
    for n in range(1, -(-bits // 256) + 1):
        out += hmac.digest(key, n.to_bytes(2, "little") + label.encode() + data + bits.to_bytes(2, "little"), "sha256")
    return out[:bits // 8]


def mac256(key: bytes, *parts: bytes) -> bytes:
    return hmac.digest(key, b"".join(parts), "sha256")


def hash256(*parts: bytes) -> bytes:
    return sha256(b"".join(parts)).digest()
