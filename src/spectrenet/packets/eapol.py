"""What travels right after joining a Wi-Fi network: logins (EAP over LAN, IEEE 802.1X) and key messages."""
from __future__ import annotations

import struct
from dataclasses import dataclass, replace

from ..errors import MalformedPacketError
from ._util import need

LOGIN, START, LOGOFF, KEY = 0, 1, 2, 3
REQUEST, RESPONSE, SUCCESS, FAILURE = 1, 2, 3, 4
IDENTITY, NAK, PWD = 1, 3, 52
PWD_ID, PWD_COMMIT, PWD_CONFIRM = 1, 2, 3
PAIRWISE, INSTALL, ACK, MIC, SECURE, ENCRYPTED = 0x0008, 0x0040, 0x0080, 0x0100, 0x0200, 0x1000


def eapol(kind: int, body: bytes = b"") -> bytes:
    return struct.pack("!BBH", 2, kind, len(body)) + body


def read_eapol(data: bytes) -> tuple[int, bytes]:
    need("EAPOL", data, 4)
    _, kind, length = struct.unpack("!BBH", data[:4])
    need("EAPOL", data, 4 + length)
    return kind, data[4:4 + length]


@dataclass(frozen=True)
class Eap:
    """The questions and answers of a login. The access point only passes them on."""

    code: int
    ident: int
    type: int = 0
    data: bytes = b""

    def encode(self) -> bytes:
        body = bytes([self.type]) + self.data if self.code in (REQUEST, RESPONSE) else b""
        return struct.pack("!BBH", self.code, self.ident, 4 + len(body)) + body

    @classmethod
    def decode(cls, data: bytes) -> "Eap":
        need("EAP", data, 4)
        code, ident, length = struct.unpack("!BBH", data[:4])
        need("EAP", data, max(length, 5 if code in (REQUEST, RESPONSE) else 4))
        return cls(code, ident, data[4], data[5:length]) if code in (REQUEST, RESPONSE) else cls(code, ident)

    @property
    def text(self) -> str:
        what = {IDENTITY: "Identity", NAK: "Nak", PWD: "PWD"}.get(self.type, f"type {self.type}")
        if self.type == PWD and self.data:
            what += {1: ", ID", 2: ", Commit", 3: ", Confirm"}.get(self.data[0] & 0x3F, "")
        name = {REQUEST: "Request", RESPONSE: "Response", SUCCESS: "Success", FAILURE: "Failure"}.get(self.code, "?")
        return f"{name}, {what}" if self.type else name


@dataclass(frozen=True)
class KeyMessage:
    """One step of the four-way handshake (IEEE 802.11, 12.7.2)."""

    info: int
    replay: int
    nonce: bytes = bytes(32)
    mic: bytes = bytes(16)
    data: bytes = b""
    counter: bytes = bytes(8)  # where the numbering of broadcasts stands

    def encode(self) -> bytes:
        body = struct.pack("!BHHQ", 2, self.info, 16 if self.info & ACK else 0, self.replay) + self.nonce \
            + bytes(16) + self.counter + bytes(8) + self.mic + struct.pack("!H", len(self.data)) + self.data
        return eapol(KEY, body)

    @classmethod
    def decode(cls, body: bytes) -> "KeyMessage":
        need("EAPOL-Key", body, 95)
        kind, info, _, replay = struct.unpack("!BHHQ", body[:13])
        length = struct.unpack("!H", body[93:95])[0]
        if kind != 2:
            raise MalformedPacketError(f"EAPOL-Key: descriptor {kind} is not RSN")
        need("EAPOL-Key", body, 95 + length)
        return cls(info, replay, body[13:45], body[77:93], body[95:95 + length], body[61:69])

    @property
    def blank(self) -> bytes:
        """The bytes the signature covers."""
        return replace(self, mic=bytes(16)).encode()

    @property
    def step(self) -> int:
        if self.info & ACK:
            return 3 if self.info & MIC else 1
        return 4 if self.info & SECURE else 2


def pack_group_key(security: bytes, key: bytes, number: int = 1) -> bytes:
    """What message 3 hands over, padded so that it can be wrapped."""
    out = bytes([48, len(security)]) + security + b"\xdd" + bytes([6 + len(key)]) + b"\x00\x0f\xac\x01" \
        + bytes([number, 0]) + key
    if len(out) % 8:
        out += b"\xdd"
        out = out.ljust(-(-len(out) // 8) * 8, b"\0")
    return out


def read_group_key(data: bytes) -> tuple[bytes, bytes]:
    """The security element and the key for broadcasts."""
    security = key = b""
    while len(data) >= 2 and data[1]:
        kind, value = data[0], data[2:2 + data[1]]
        if kind == 48:
            security = value
        elif kind == 0xDD and value[:4] == b"\x00\x0f\xac\x01":
            key = value[6:]
        data = data[2 + data[1]:]
    if not key:
        raise MalformedPacketError("EAPOL-Key: there is no key for broadcasts in it")
    return security, key
