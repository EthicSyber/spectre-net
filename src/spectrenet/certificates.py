"""Certificates: how a web server proves who it is (X.509, RFC 5280), and who says so.

Other programs accept them. The keys are made from names, so that a lab always comes out the same, and are
therefore no secret: fine for a simulation, and not for protecting anything real.
"""
from __future__ import annotations

import re
from base64 import b64decode, b64encode
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import cached_property, lru_cache
from hashlib import sha1, sha256, sha384, sha512
from typing import Any, Callable, Iterable

from .addresses import is_any, to_any
from .clocks import EPOCH
from .dragonfly import N, add, times
from .dragonfly import B, P
from .errors import ConfigurationError, MalformedPacketError
from .keys import _ed25519_ok
from .vpn_ciphers import GX, GY

DAY = 86400.0

# --- DER, the way certificates are written down (X.690) ----------------------------------------------
INTEGER, BITS, OCTETS, NULL, OID, UTF8, SEQUENCE, SET = 2, 3, 4, 5, 6, 12, 0x30, 0x31


def der(tag: int, *parts: bytes) -> bytes:
    body = b"".join(parts)
    size = len(body)
    if size < 128:
        return bytes([tag, size]) + body
    raw = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(raw)]) + raw + body


def _integer(n: int) -> bytes:
    return der(INTEGER, n.to_bytes(n.bit_length() // 8 + 1, "big"))


def _oid(text: str) -> bytes:
    first, second, *rest = map(int, text.split("."))
    out = bytearray()
    for n in (first * 40 + second, *rest):
        groups = [n & 127]
        while n := n >> 7:
            groups.append(n & 127 | 128)
        out += bytes(reversed(groups))
    return der(OID, bytes(out))


def _time(when: float) -> bytes:
    date = datetime.fromtimestamp(round(when), timezone.utc)
    return der(0x17, f"{date:%y%m%d%H%M%SZ}".encode()) if date.year < 2050 else der(0x18, f"{date:%Y%m%d%H%M%SZ}".encode())


class _Der:
    """Reads DER from front to back."""

    def __init__(self, data: bytes) -> None:
        self.data, self.at = data, 0

    @property
    def more(self) -> bool:
        return self.at < len(self.data)

    @property
    def tag(self) -> int:
        return self.data[self.at] if self.more else -1

    def item(self, tag: int | None = None) -> "tuple[bytes, bytes]":
        """What is in the next piece, and the whole piece."""
        data, start = self.data, self.at
        if start + 2 > len(data) or tag is not None and data[start] != tag:
            raise MalformedPacketError("That is not a certificate")
        size, at = data[start + 1], start + 2
        if size & 0x80:
            count = size & 0x7F
            size, at = int.from_bytes(data[at:at + count], "big"), at + count
        if at + size > len(data):
            raise MalformedPacketError("A certificate ends too early")
        self.at = at + size
        return data[at:at + size], data[start:at + size]

    def inside(self, tag: int = SEQUENCE) -> "_Der":
        return _Der(self.item(tag)[0])

    def oid(self) -> str:
        raw, numbers, n = self.item(OID)[0], [], 0
        for byte in raw:
            n = n << 7 | byte & 127
            if not byte & 128:
                numbers.append(n)
                n = 0
        first = min(numbers[0] // 40, 2) if numbers else 0
        return ".".join(map(str, [first, numbers[0] - 40 * first, *numbers[1:]])) if numbers else ""

    def date(self) -> float:
        kind = self.tag
        text = self.item()[0].decode("ascii", "replace")
        try:
            if kind == 0x17:
                text = ("19" if text[:2] >= "50" else "20") + text
            return datetime.strptime(text, "%Y%m%d%H%M%SZ").replace(tzinfo=timezone.utc).timestamp()
        except ValueError:
            raise MalformedPacketError("A certificate has a date that makes no sense") from None


# --- keys and signatures -------------------------------------------------------------------------------
EC, P256, ECDSA = "1.2.840.10045.2.1", "1.2.840.10045.3.1.7", "1.2.840.10045.4.3.2"
HASHES: "dict[str, Callable]" = {"sha256": sha256, "sha384": sha384, "sha512": sha512}
SIGNATURES = {ECDSA: ("ecdsa", "sha256"), "1.2.840.10045.4.3.3": ("ecdsa", "sha384"), "1.3.101.112": ("ed25519", ""),
              "1.2.840.113549.1.1.11": ("rsa", "sha256"), "1.2.840.113549.1.1.12": ("rsa", "sha384"),
              "1.2.840.113549.1.1.13": ("rsa", "sha512")}
_PREFIX = {name: bytes.fromhex(f"30{size + 17:02x}300d0609608648016503040{n:03x}0500" .replace(" ", "") + f"04{size:02x}")
           for name, size, n in (("sha256", 32, 0x201), ("sha384", 48, 0x202), ("sha512", 64, 0x203))}


class EcKey:
    """A private key on the curve P-256. The same seed makes the same key."""

    def __init__(self, seed: bytes) -> None:
        self.secret = int.from_bytes(sha512(seed).digest(), "big") % (N - 1) + 1

    @classmethod
    def of(cls, secret: int) -> "EcKey":
        key = cls(b"")
        key.secret = secret
        return key

    @cached_property
    def public(self) -> bytes:
        x, y = _power(self.secret)
        return b"\4" + x.to_bytes(32, "big") + y.to_bytes(32, "big")

    def sign(self, data: bytes) -> bytes:
        digest = sha256(data).digest()
        secret = self.secret.to_bytes(32, "big")
        k = int.from_bytes(sha512(secret + digest).digest(), "big") % (N - 1) + 1  # never twice for different data
        r = _power(k)[0] % N
        s = pow(k, -1, N) * (int.from_bytes(digest, "big") + r * self.secret) % N
        return der(SEQUENCE, _integer(r), _integer(s))

    @property
    def info(self) -> bytes:
        return der(SEQUENCE, der(SEQUENCE, _oid(EC), _oid(P256)), der(BITS, b"\0" + self.public))

    @property
    def pem(self) -> str:
        inner = der(SEQUENCE, _integer(1), der(OCTETS, self.secret.to_bytes(32, "big")),
                    der(0xA1, der(BITS, b"\0" + self.public)))
        return _armour("PRIVATE KEY", der(SEQUENCE, _integer(0), der(SEQUENCE, _oid(EC), _oid(P256)), der(OCTETS, inner)))

    @classmethod
    def read(cls, raw: bytes) -> "EcKey":
        """From PKCS #8, or from the older form that only curves have."""
        whole = _Der(raw).inside()
        if whole.item(INTEGER)[0] == b"\0":
            if whole.inside().oid() != EC:
                raise ConfigurationError("Only keys on the curve P-256 can be used")
            whole = _Der(whole.item(OCTETS)[0]).inside()
            whole.item(INTEGER)
        return cls.of(int.from_bytes(whole.item(OCTETS)[0], "big"))


@lru_cache(256)
def _power(secret: int) -> "tuple[int, int]":
    return times((GX, GY), secret)  # type: ignore[return-value]


def _number(raw: bytes) -> int:
    return int.from_bytes(raw, "big")


@lru_cache(512)
def verify(info: bytes, how: str, hashed: str, data: bytes, signature: bytes) -> bool:
    """Whether the owner of a public key signed this. ``info`` is the key the way a certificate holds it."""
    try:
        whole = _Der(info).inside()
        kind = whole.inside().oid()
        public = whole.item(BITS)[0][1:]
        if how == "ed25519":
            return kind == "1.3.101.112" and _ed25519_ok(public, data, signature)
        digest = HASHES[hashed](data).digest()
        if how == "ecdsa":
            pair = _Der(signature).inside()
            r, s = _number(pair.item(INTEGER)[0]), _number(pair.item(INTEGER)[0])
            x, y = _number(public[1:33]), _number(public[33:])
            if kind != EC or len(public) != 65 or not (0 < r < N and 0 < s < N) or (y * y - x * x * x + 3 * x - B) % P:
                return False
            back = pow(s, -1, N)
            point = add(times((GX, GY), _number(digest[:32]) * back), times((x, y), r * back))
            return point is not None and point[0] % N == r
        numbers = _Der(public).inside()
        n, e = _number(numbers.item(INTEGER)[0]), _number(numbers.item(INTEGER)[0])
        size = (n.bit_length() + 7) // 8
        plain = pow(_number(signature), e, n).to_bytes(size, "big")
        if how == "rsa":
            end = _PREFIX[hashed] + digest
            return plain == b"\0\1" + b"\xff" * (size - len(end) - 3) + b"\0" + end
        return _pss(plain[-((n.bit_length() + 6) // 8):], digest, HASHES[hashed], (n.bit_length() - 1) % 8)
    except (MalformedPacketError, ValueError, OverflowError, KeyError):
        return False


def _pss(plain: bytes, digest: bytes, hashed: Callable, spare: int) -> bool:
    """RSASSA-PSS (RFC 8017, 9.1.2) with a salt as long as the hash, which TLS 1.3 wants."""
    size = len(digest)
    hidden, mark = plain[:-size - 1], plain[-size - 1:-1]
    if plain[-1:] != b"\xbc" or len(hidden) < size + 2:
        return False
    mask = b"".join(hashed(mark + n.to_bytes(4, "big")).digest() for n in range(len(hidden) // size + 1))[:len(hidden)]
    shown = bytearray((_number(hidden) ^ _number(mask)).to_bytes(len(hidden), "big"))
    if spare:
        shown[0] &= (1 << spare) - 1
    salt = bytes(shown[-size:])
    return shown[:-size] == bytes(len(hidden) - size - 1) + b"\1" and hashed(bytes(8) + digest + salt).digest() == mark


# --- certificates -------------------------------------------------------------------------------------------
COMMON_NAME = "2.5.4.3"
REASONS = {
    "self-signed": "self-signed certificate",
    "self-signed chain": "self-signed certificate in certificate chain",
    "unknown issuer": "unable to get local issuer certificate",
    "expired": "certificate has expired",
    "not yet valid": "certificate is not yet valid",
    "wrong signature": "certificate signature failure",
}


def _armour(kind: str, data: bytes) -> str:
    text = b64encode(data).decode()
    return f"-----BEGIN {kind}-----\n" + "".join(text[i:i + 64] + "\n" for i in range(0, len(text), 64)) \
        + f"-----END {kind}-----\n"


def _name(text: str) -> bytes:
    return der(SEQUENCE, der(SET, der(SEQUENCE, _oid(COMMON_NAME), der(UTF8, text.encode()))))


def _read_name(reader: _Der) -> str:
    """The common name, or the last thing that was said about somebody who has none."""
    found, parts = "", reader.inside()
    while parts.more:
        inner = parts.inside(SET).inside()
        kind, value = inner.oid(), inner.item()[0].decode("utf-8", "replace")
        if kind == COMMON_NAME:
            return value
        found = value
    return found


@dataclass(frozen=True)
class Certificate:
    """Says that a key belongs to somebody. ``key`` is the private half, which only the owner has.

    ``chain`` holds the certificates in between, when the one who signed it is not known to everybody.
    """

    der: bytes
    key: "EcKey | None" = field(default=None, compare=False, repr=False)
    chain: "tuple[Certificate, ...]" = field(default=(), compare=False, repr=False)

    def __post_init__(self) -> None:
        self._facts  # complain now rather than later

    @cached_property
    def _facts(self) -> "dict[str, Any]":
        whole = _Der(self.der).inside()
        inner, signed = whole.item(SEQUENCE)
        how = whole.inside().oid()
        facts: dict[str, Any] = {"signed": signed, "how": how, "signature": whole.item(BITS)[0][1:],
                                 "names": [], "authority": False}
        body = _Der(inner)
        if body.tag == 0xA0:
            body.item()
        facts["serial"] = _number(body.item(INTEGER)[0])
        body.item(SEQUENCE)
        facts["issuer_raw"] = body.data[body.at:]
        facts["issuer"] = _read_name(body)
        facts["issuer_raw"] = facts["issuer_raw"][:len(facts["issuer_raw"]) - (len(body.data) - body.at)]
        dates = body.inside()
        facts["begins"], facts["ends"] = dates.date(), dates.date()
        start = body.at
        facts["subject"] = _read_name(body)
        facts["subject_raw"] = body.data[start:body.at]
        facts["info"] = body.item(SEQUENCE)[1]
        while body.more:
            tag = body.tag
            piece = body.item()[0]
            if tag == 0xA3:
                self._extensions(_Der(piece).inside(), facts)
        return facts

    @staticmethod
    def _extensions(listed: _Der, facts: "dict[str, Any]") -> None:
        while listed.more:
            one = listed.inside()
            kind = one.oid()
            if one.tag == 1:
                one.item()
            value = _Der(one.item(OCTETS)[0])
            if kind == "2.5.29.17":
                names = value.inside()
                while names.more:
                    tag = names.tag
                    raw = names.item()[0]
                    if tag == 0x82:
                        facts["names"].append(raw.decode("ascii", "replace").lower())
                    elif tag == 0x87 and len(raw) in (4, 16):
                        facts["names"].append(str(to_any(".".join(map(str, raw)) if len(raw) == 4 else raw.hex(":", 2))))
            elif kind == "2.5.29.19":
                inner = value.inside()
                facts["authority"] = inner.tag == 1 and inner.item()[0] != b"\0"

    @property
    def subject(self) -> str:
        return self._facts["subject"]

    @property
    def issuer(self) -> str:
        return self._facts["issuer"]

    @property
    def names(self) -> list[str]:
        """The host names and addresses it is good for."""
        return list(self._facts["names"])

    @property
    def authority(self) -> bool:
        """May its owner sign certificates for others?"""
        return self._facts["authority"]

    @property
    def serial(self) -> int:
        return self._facts["serial"]

    @property
    def begins(self) -> float:
        """Seconds since 1970, like ``ends``."""
        return self._facts["begins"]

    @property
    def ends(self) -> float:
        return self._facts["ends"]

    @property
    def public(self) -> bytes:
        """The public key, the way other programs want it."""
        return self._facts["info"]

    @property
    def algorithm(self) -> str:
        return " with ".join(filter(None, SIGNATURES.get(self._facts["how"], (self._facts["how"], ""))))

    @property
    def fingerprint(self) -> str:
        return sha256(self.der).digest().hex(":").upper()

    @property
    def pem(self) -> str:
        """The text form, for a file. The private key is not in it: see ``key.pem``."""
        return _armour("CERTIFICATE", self.der)

    @classmethod
    def read(cls, text: str) -> "Certificate":
        """From the text form. It may hold the private key and the certificates in between too."""
        every = cls.read_all(text)
        if not every:
            raise ConfigurationError("There is no certificate in this text")
        key = re.search(r"-----BEGIN (?:EC )?PRIVATE KEY-----(.+?)-----END", text, re.S)
        first = every[0]
        try:
            return cls(first.der, EcKey.read(b64decode(key.group(1))) if key else None, tuple(every[1:]))
        except (ValueError, MalformedPacketError):
            raise ConfigurationError("The private key is damaged") from None

    @classmethod
    def read_all(cls, text: str) -> "list[Certificate]":
        try:
            return [cls(b64decode(part)) for part in re.findall(
                r"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", text, re.S)]
        except (ValueError, IndexError, MalformedPacketError):
            raise ConfigurationError("The certificate is damaged") from None

    def signed_by(self, other: "Certificate") -> bool:
        how, hashed = SIGNATURES.get(self._facts["how"], ("", ""))
        return self._facts["issuer_raw"] == other._facts["subject_raw"] and bool(how) and verify(
            other.public, how, hashed, self._facts["signed"], self._facts["signature"])

    def covers(self, host: str) -> bool:
        """Is it good for this host name or address? "*.example.net" covers one more word in front."""
        host = host.strip("[]").rstrip(".").lower()
        if is_any(host):
            return str(to_any(host)) in self.names
        return any(name == host or name.startswith("*.") and host.partition(".")[2] == name[2:] for name in self.names)

    def problem(self, now: float, roots: "Iterable[Certificate]") -> str:
        """Why not to trust it, as one of ``REASONS``, or nothing. ``roots`` are those who are trusted to sign."""
        known, here, path = list(roots), self, [self]
        while here not in known:
            above = next((c for c in known if here.signed_by(c)), None)
            if above:
                path.append(above)
                break
            if here.signed_by(here):
                return "self-signed" if here is self else "self-signed chain"
            above = next((c for c in self.chain if c not in path and c.authority and here.signed_by(c)), None)
            if not above:
                return "unknown issuer"
            here = above
            path.append(here)
        for one in reversed(path):
            if now > one.ends:
                return "expired"
            if now < one.begins:
                return "not yet valid"
        return ""

    def __repr__(self) -> str:
        return f"<Certificate {self.subject} from {self.issuer}, until {_day(self.ends)}>"


def _day(when: float) -> str:
    return f"{datetime.fromtimestamp(when, timezone.utc):%Y-%m-%d}"


def _make(subject: str, key: EcKey, issuer: str, signer: EcKey, begins: float, ends: float,
          names: "tuple[str, ...]" = (), authority: bool = False) -> bytes:
    def extension(kind: str, value: bytes, critical: bool = False) -> bytes:
        return der(SEQUENCE, _oid(kind), der(1, b"\xff") if critical else b"", der(OCTETS, value))

    def mark(k: EcKey) -> bytes:
        return sha1(k.public).digest()
    shown = [der(0x87, to_any(n).packed) if is_any(n) else der(0x82, n.encode()) for n in names]
    extensions = [
        extension("2.5.29.19", der(SEQUENCE, der(1, b"\xff") if authority else b""), True),
        extension("2.5.29.15", der(BITS, b"\1\6" if authority else b"\7\x80"), True),
        *([] if authority else [extension("2.5.29.37", der(SEQUENCE, _oid("1.3.6.1.5.5.7.3.1")))]),
        extension("2.5.29.14", der(OCTETS, mark(key))),
        *([] if key is signer else [extension("2.5.29.35", der(SEQUENCE, der(0x80, mark(signer))))]),
        *([extension("2.5.29.17", der(SEQUENCE, *shown))] if shown else [])]
    how = der(SEQUENCE, _oid(ECDSA))
    serial = int.from_bytes(sha256(repr((subject, names, issuer, begins, ends)).encode() + key.public).digest()[:16], "big")
    body = der(SEQUENCE, der(0xA0, _integer(2)), _integer(serial >> 1 | 1 << 120), how, _name(issuer),
               der(SEQUENCE, _time(begins), _time(ends)), _name(subject), key.info, der(0xA3, der(SEQUENCE, *extensions)))
    return der(SEQUENCE, body, how, der(BITS, b"\0" + signer.sign(body)))


def _names_of(names: "tuple[str, ...]") -> "tuple[str, ...]":
    out = tuple(str(to_any(n)) if is_any(n) else n.lower().rstrip(".") for n in names)
    for name in out:
        if not is_any(name) and not re.fullmatch(r"(\*\.)?[a-z0-9_-]+(\.[a-z0-9_-]+)*", name):
            raise ConfigurationError(f"{name!r} is not a host name or address")
    if not out:
        raise ConfigurationError("A certificate needs at least one host name or address")
    return out


def self_signed(*names: str, days: float = 365, begins: float = EPOCH - DAY) -> Certificate:
    """A certificate that a server made for itself. Nobody knows whether to believe it."""
    names = _names_of(names)
    key = EcKey(f"self-signed {' '.join(names)}".encode())
    return Certificate(_make(names[0], key, names[0], key, begins, begins + days * DAY, names), key)


class CertificateAuthority:
    """Signs certificates for others. Whoever trusts it believes them: see ``device.trust``.

    Times are in seconds since 1970. The simulation starts on 1 January 2026.
    """

    def __init__(self, name: str = "Lab CA", days: float = 3650, begins: float = EPOCH - DAY,
                 above: "CertificateAuthority | None" = None) -> None:
        self.name, self._key = name, EcKey(f"authority {name}".encode())
        signer = above or self
        raw = _make(name, self._key, signer.name, signer._key, begins, begins + days * DAY, authority=True)
        self._chain = (Certificate(raw), *above._chain) if above else ()  # what servers send along
        self.certificate = Certificate(raw, self._key, self._chain[1:])

    def issue(self, *names: str, days: float = 365, begins: float = EPOCH - DAY) -> Certificate:
        """A certificate, with its key, for a server that is reached by these names or addresses."""
        names, key = _names_of(names), EcKey(f"{self.name} issued {' '.join(names)}".encode())
        return Certificate(_make(names[0], key, self.name, self._key, begins, begins + days * DAY, names), key, self._chain)

    def sub(self, name: str, days: float = 1825, begins: float = EPOCH - DAY) -> "CertificateAuthority":
        """Another authority that this one vouches for. Its servers send its certificate along."""
        return CertificateAuthority(name, days, begins, self)

    def __repr__(self) -> str:
        return f"<CertificateAuthority {self.name}>"


@lru_cache(1)
def public_authority() -> CertificateAuthority:
    """The one that every simulated device trusts from the start, as real ones trust a hundred or so."""
    return CertificateAuthority("Simulated Root CA", 7300)
