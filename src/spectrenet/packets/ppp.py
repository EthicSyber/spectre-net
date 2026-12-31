"""PPP (RFC 1661), its sign-in and address messages, and the two ways to carry it here: PPPoE and serial cables."""
from __future__ import annotations

import struct
from dataclasses import dataclass, field

from ..errors import ChecksumError, MalformedPacketError
from ..vpn_ciphers import crc16
from ._util import need, pack

ETH_PPPOE, ETH_PPPOE_DATA = 0x8863, 0x8864
PADI, PADO, PADR, PADS, PADT, DATA = 0x09, 0x07, 0x19, 0x65, 0xA7, 0x00
PPPOE_NAMES = {PADI: "PADI", PADO: "PADO", PADR: "PADR", PADS: "PADS", PADT: "PADT"}
SERVICE, AC_NAME, HOST_ID, COOKIE = 0x0101, 0x0102, 0x0103, 0x0104

IP, IPCP, LCP, PAP, CHAP = 0x0021, 0x8021, 0xC021, 0xC023, 0xC223
PROTOCOLS = {IP: "IP", IPCP: "IPCP", LCP: "LCP", PAP: "PAP", CHAP: "CHAP"}
REQUEST, ACK, NAK, REJECT, TERMINATE, TERMINATED, UNKNOWN_CODE, UNKNOWN_PROTOCOL, ECHO, ECHO_REPLY = range(1, 11)
CODES = {REQUEST: "Conf-Request", ACK: "Conf-Ack", NAK: "Conf-Nack", REJECT: "Conf-Reject", TERMINATE: "Term-Request",
         TERMINATED: "Term-Ack", UNKNOWN_CODE: "Code-Reject", UNKNOWN_PROTOCOL: "Prot-Reject", ECHO: "Echo-Request",
         ECHO_REPLY: "Echo-Reply"}
CHALLENGE, RESPONSE, SUCCESS, FAILURE = 1, 2, 3, 4
CHAP_CODES = {CHALLENGE: "Challenge", RESPONSE: "Response", SUCCESS: "Success", FAILURE: "Failure"}
PAP_REQUEST, PAP_ACK, PAP_NAK = 1, 2, 3
PAP_CODES = {PAP_REQUEST: "Auth-Request", PAP_ACK: "Auth-Ack", PAP_NAK: "Auth-Nack"}
MRU, AUTH, MAGIC = 1, 3, 5  # LCP options
ADDRESS, DNS1, DNS2 = 3, 129, 131  # IPCP options

HDLC_START, PPP_START = b"\x0f\x00", b"\xff\x03"  # how a frame on a serial cable begins
SLARP = 0x8035  # Cisco's keepalives


@dataclass(frozen=True)
class Pppoe:
    code: int
    session: int
    payload: bytes = b""  # a PPP message, for DATA
    tags: "dict[int, bytes]" = field(default_factory=dict)  # for everything else

    def encode(self) -> bytes:
        body = self.payload or b"".join(pack("PPPoE", "!HH", k, len(v)) + v for k, v in self.tags.items())
        return pack("PPPoE", "!BBHH", 0x11, self.code, self.session, len(body)) + body

    @classmethod
    def decode(cls, data: bytes) -> "Pppoe":
        need("PPPoE", data, 6)
        version, code, session, length = struct.unpack_from("!BBHH", data)
        if version != 0x11 or code != DATA and code not in PPPOE_NAMES:
            raise MalformedPacketError("PPPoE: unknown version or code")
        need("PPPoE", data, 6 + length)
        body = data[6:6 + length]
        if code == DATA:
            return cls(code, session, body)
        tags, at = {}, 0
        while at + 4 <= len(body):
            kind, size = struct.unpack_from("!HH", body, at)
            if kind == 0:
                break
            need("PPPoE", body, at + 4 + size)
            tags[kind] = body[at + 4:at + 4 + size]
            at += 4 + size
        return cls(code, session, b"", tags)


@dataclass(frozen=True)
class Control:
    """An LCP, IPCP, CHAP or PAP message: they all look alike."""

    code: int
    ident: int
    data: bytes = b""

    def encode(self) -> bytes:
        return pack("PPP", "!BBH", self.code, self.ident, len(self.data) + 4) + self.data

    @classmethod
    def decode(cls, data: bytes) -> "Control":
        need("PPP", data, 4)
        code, ident, length = struct.unpack_from("!BBH", data)
        if length < 4:
            raise MalformedPacketError("PPP: impossible length")
        need("PPP", data, length)
        return cls(code, ident, data[4:length])


def write_options(options: "dict[int, bytes]") -> bytes:
    return b"".join(bytes([kind, len(value) + 2]) + value for kind, value in options.items())


def read_options(data: bytes) -> "dict[int, bytes]":
    out, at = {}, 0
    while at < len(data):
        need("PPP option", data, at + 2)
        size = data[at + 1]
        if size < 2 or at + size > len(data):
            raise MalformedPacketError("PPP: an option has an impossible length")
        out[data[at]] = data[at + 2:at + size]
        at += size
    return out


def read_pair(data: bytes) -> tuple[bytes, bytes]:
    """A value and a name, as CHAP sends them, or a name and a password in PAP."""
    need("PPP", data, 1)
    need("PPP", data, 1 + data[0])
    return data[1:1 + data[0]], data[1 + data[0]:]


# --- serial cables ----------------------------------------------------------------------
def frame_serial(start: bytes, protocol: int, payload: bytes) -> bytes:
    body = start + pack("serial", "!H", protocol) + payload
    return body + struct.pack("<H", crc16(body))


def read_serial(raw: bytes) -> tuple[bytes, int, bytes]:
    """How it begins, the protocol, and what is inside."""
    need("serial", raw, 6)
    if crc16(raw[:-2]) != int.from_bytes(raw[-2:], "little"):
        raise ChecksumError("Serial: CRC mismatch, the frame was damaged on the wire")
    return raw[:2], int.from_bytes(raw[2:4], "big"), raw[4:-2]


def is_serial(raw: bytes) -> bool:
    """No Ethernet frame starts like this: these would be group addresses that nobody uses."""
    return raw[:2] in (HDLC_START, PPP_START)
