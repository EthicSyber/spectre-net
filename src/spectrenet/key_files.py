"""Private keys in files: the way OpenSSH keeps them, and the older one for RSA keys (PKCS #1)."""
from __future__ import annotations

from base64 import b64decode, b64encode

from .certificates import SEQUENCE, _Der, _integer, der
from .errors import ConfigurationError, SpectreError
from .keys import Ed25519, Reader, Rsa, text

_MARK = b"openssh-key-v1\0"


def _armour(name: str, data: bytes, width: int) -> str:
    body = b64encode(data).decode()
    return "\n".join([f"-----BEGIN {name}-----", *(body[i:i + width] for i in range(0, len(body), width)), f"-----END {name}-----", ""])


def private_file(key: "Ed25519 | Rsa", note: str = "") -> str:
    """A private key without a passphrase."""
    if isinstance(key, Rsa):
        p, q, dp, dq, back = key._numbers
        d = pow(65537, -1, (p - 1) * (q - 1))
        return _armour("RSA PRIVATE KEY", der(SEQUENCE, *map(_integer, (0, p * q, 65537, d, p, q, dp, dq, back))), 64)
    check = key.public[:4] * 2
    inside = check + key.blob + text(key.seed + key.public) + text(note)
    inside += bytes(range(1, -len(inside) % 8 + 1))
    return _armour("OPENSSH PRIVATE KEY", _MARK + text("none") + text("none") + text("") + (1).to_bytes(4, "big")
                   + text(key.blob) + text(inside), 70)


def read_private(content: str) -> "Ed25519 | Rsa":
    try:
        kind, data = content.split("-----")[1], b64decode("".join(content.split("-----")[2].split()))
        if kind == "BEGIN RSA PRIVATE KEY":
            whole = _Der(data).inside()
            _, n, _, _, p, q, dp, dq, back = (int.from_bytes(whole.item(2)[0], "big") for _ in range(9))
            key = Rsa(n.bit_length(), b"")
            key.__dict__["_numbers"] = p, q, dp, dq, back
            return key
        read = Reader(data.removeprefix(_MARK))
        read.text(), read.text(), read.text(), read.number(), read.text()
        inside = Reader(read.text()[8:])
        inside.text(), inside.text()
        return Ed25519(inside.text()[:32])
    except (IndexError, ValueError, SpectreError):
        raise ConfigurationError("the key file is damaged") from None


def public_line(key: "Ed25519 | Rsa", note: str = "") -> str:
    """What goes into authorized_keys."""
    return f"{key.kind} {b64encode(key.blob).decode()} {note}".rstrip()


__all__ = ["private_file", "public_line", "read_private"]
