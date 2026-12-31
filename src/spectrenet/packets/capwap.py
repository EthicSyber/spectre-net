"""CAPWAP (RFC 5415): how access points talk to a wireless controller.

Real ones encrypt this conversation with DTLS. Here it travels in the open, so
a capture shows what is said.
"""
from __future__ import annotations

import json
import struct
from dataclasses import dataclass
from typing import Any

from ..errors import MalformedPacketError
from ._util import need

CONTROL_PORT, DATA_PORT = 5246, 5247
DISCOVERY, DISCOVERED, JOIN, JOINED = 1, 2, 3, 4
UPDATE, UPDATED, EVENT, EVENT_OK, ECHO, ECHOED = 7, 8, 9, 10, 13, 14
NAMES = {1: "Discovery Request", 2: "Discovery Response", 3: "Join Request", 4: "Join Response",
         7: "Configuration Update Request", 8: "Configuration Update Response", 9: "WTP Event Request",
         10: "WTP Event Response", 13: "Echo Request", 14: "Echo Response"}
_NAME, _SERIAL, _DETAILS = 45, 38, 37  # message elements: the sender's name, its address, and a vendor's own
_HEADER = bytes([0x00, 0x10, 0x02, 0x00]) + bytes(4)  # version 0, 8 bytes long, carrying 802.11


@dataclass(frozen=True)
class Capwap:
    """A control message. ``details`` is what the two have to say, in the space for vendors' own additions."""

    kind: int
    seq: int
    name: str = ""
    details: "dict[str, Any] | None" = None

    def encode(self) -> bytes:
        def element(kind: int, value: bytes) -> bytes:
            return struct.pack("!HH", kind, len(value)) + value

        body = element(_NAME, self.name.encode()) if self.name else b""
        if self.details is not None:
            body += element(_DETAILS, struct.pack("!IH", 0, 1) + json.dumps(self.details).encode())
        return _HEADER + struct.pack("!IBHB", self.kind, self.seq & 0xFF, len(body) + 3, 0) + body

    @classmethod
    def decode(cls, data: bytes) -> "Capwap":
        need("CAPWAP", data, 16)
        kind, seq, length, _ = struct.unpack("!IBHB", data[8:16])
        rest, found = data[16:13 + length], {}
        while rest:
            need("CAPWAP element", rest, 4)
            number, size = struct.unpack("!HH", rest[:4])
            need("CAPWAP element", rest, 4 + size)
            found[number], rest = rest[4:4 + size], rest[4 + size:]
        try:
            details = json.loads(found[_DETAILS][6:]) if _DETAILS in found else None
        except ValueError:
            raise MalformedPacketError("CAPWAP: damaged details") from None
        return cls(kind, seq, found.get(_NAME, b"").decode("utf-8", "replace"), details)


def carry(frame: bytes, wlan: int) -> bytes:
    """A client's Ethernet frame on its way through the tunnel. ``wlan`` says which network it belongs to."""
    return _HEADER[:7] + bytes([wlan]) + frame


def unload(data: bytes) -> tuple[bytes, int]:
    need("CAPWAP data", data, 8)
    return data[8:], data[7]
