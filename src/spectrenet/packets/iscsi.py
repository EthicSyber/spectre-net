"""iSCSI (RFC 7143): commands for a disk, sent over TCP."""
from __future__ import annotations

from dataclasses import dataclass

from ..errors import MalformedPacketError

ISCSI_PORT = 3260
COMMAND, LOGIN, TEXT, LOGOUT = 0x01, 0x03, 0x04, 0x06  # from the computer
RESPONSE, LOGIN_REPLY, TEXT_REPLY, DATA_IN, LOGOUT_REPLY = 0x21, 0x23, 0x24, 0x25, 0x26  # from the storage
IMMEDIATE = 0x40
NAMES = {COMMAND: "SCSI Command", LOGIN: "Login", TEXT: "Text", LOGOUT: "Logout", RESPONSE: "SCSI Response",
         LOGIN_REPLY: "Login Response", TEXT_REPLY: "Text Response", DATA_IN: "SCSI Data In",
         LOGOUT_REPLY: "Logout Response"}
CHUNK = 65536  # bytes of data in one message; both sides agree on it when they log in


@dataclass
class Pdu:
    """The 48 bytes at the start of every message, in parts, and the data behind them.

    ``words`` are the four-byte fields from byte 20 on, whose meaning depends on the opcode.
    """

    opcode: int
    flags: int = 0x80
    lun: bytes = bytes(8)  # or the session identifier while logging in
    tag: int = 0
    words: tuple[int, ...] = (0,) * 7
    data: bytes = b""
    extra: int = 0  # bytes 2 and 3: response and status

    def encode(self) -> bytes:
        head = bytes([self.opcode, self.flags]) + self.extra.to_bytes(2, "big") + len(self.data).to_bytes(4, "big")
        return head + self.lun + self.tag.to_bytes(4, "big") + b"".join(w.to_bytes(4, "big") for w in self.words) \
            + self.data + bytes(-len(self.data) % 4)

    @property
    def kind(self) -> int:
        return self.opcode & 0x3F


def split(buffer: bytearray) -> Pdu | None:
    """Take one whole message off the front of a buffer."""
    if len(buffer) < 48:
        return None
    size = int.from_bytes(buffer[5:8], "big")
    if size > 2 ** 20 or buffer[4] or buffer[0] & 0x3F not in NAMES:
        raise MalformedPacketError("iSCSI: the header makes no sense")
    whole = 48 + size + -size % 4
    if len(buffer) < whole:
        return None
    raw = bytes(buffer[:whole])
    del buffer[:whole]
    return Pdu(raw[0], raw[1], raw[8:16], int.from_bytes(raw[16:20], "big"),
               tuple(int.from_bytes(raw[n:n + 4], "big") for n in range(20, 48, 4)), raw[48:48 + size],
               int.from_bytes(raw[2:4], "big"))


def pairs(data: bytes) -> "list[tuple[str, str]]":
    """key=value texts, each with a zero byte at its end."""
    out = []
    for part in data.split(b"\0"):
        name, equals, value = part.decode("utf-8", "replace").partition("=")
        if equals:
            out.append((name, value))
    return out


def text(*items: "tuple[str, object]") -> bytes:
    return b"".join(f"{name}={value}\0".encode() for name, value in items)


def lun(number: int) -> bytes:
    return bytes([0, number]) + bytes(6)
