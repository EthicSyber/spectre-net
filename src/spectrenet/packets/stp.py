"""Spanning tree BPDUs: IEEE 802.1D and 802.1w (rapid), and Cisco's per-VLAN (PVST+) wrapping."""
from __future__ import annotations

import struct
from dataclasses import dataclass

from ..addresses import Mac
from ..errors import MalformedPacketError
from ._util import need, pack

IEEE_MAC = Mac("01:80:c2:00:00:00")
PVST_MAC = Mac("01:00:0c:cc:cc:cd")
_IEEE_LLC = b"\x42\x42\x03"
_PVST_LLC = b"\xaa\xaa\x03\x00\x00\x0c\x01\x0b"
ROLES = ("unknown", "alternate", "root", "designated")  # as numbered in a rapid BPDU
BridgeId = tuple[int, int]  # (priority, MAC as a number); lower wins


@dataclass(frozen=True)
class Bpdu:
    """A configuration BPDU, or a topology change notice when ``tcn`` is set."""
    root: BridgeId = (0, 0)
    cost: int = 0
    bridge: BridgeId = (0, 0)
    port: int = 0
    age: float = 0
    max_age: float = 20
    hello: float = 2
    forward_delay: float = 15
    topology_change: bool = False
    change_ack: bool = False
    tcn: bool = False
    vlan: int | None = None  # set for PVST+
    rapid: bool = False  # the fields below exist only in rapid BPDUs
    role: str = "designated"
    proposal: bool = False
    agreement: bool = False
    learning: bool = False
    forwarding: bool = False

    @property
    def vector(self) -> tuple[BridgeId, int, BridgeId, int]:
        return self.root, self.cost, self.bridge, self.port

    def encode(self) -> bytes:
        if self.tcn:
            body = b"\0\0\0\x80"
        else:
            flags = self.topology_change | self.change_ack << 7
            if self.rapid:
                flags |= (self.proposal << 1 | ROLES.index(self.role) << 2 | self.learning << 4
                          | self.forwarding << 5 | self.agreement << 6)
            body = (b"\0\0\2\2" if self.rapid else b"\0\0\0\0") + bytes([flags])
            for (priority, mac), tail in ((self.root, pack("STP", "!I", self.cost)),
                                          (self.bridge, pack("STP", "!H", self.port))):
                body += pack("STP", "!H", priority) + Mac(mac).packed + tail
            body += pack("STP", "!HHHH", *(round(t * 256) for t in (
                self.age, self.max_age, self.hello, self.forward_delay)))
        if self.vlan is None:
            return _IEEE_LLC + body + (b"\0" if self.rapid else b"")
        return _PVST_LLC + body + pack("STP", "!BHHH", 0, 0, 2, self.vlan)

    @classmethod
    def decode(cls, data: bytes, length: int) -> "Bpdu":
        need("STP", data, length)
        data = data[:length]
        if data.startswith(_IEEE_LLC):
            body, vlan = data[3:], None
        elif data.startswith(_PVST_LLC) and len(data) >= 19:
            body, vlan = data[8:-7], struct.unpack("!H", data[-2:])[0]
        else:
            raise MalformedPacketError("STP: unknown BPDU wrapping")
        need("STP", body, 4)
        rapid = body[:4] == b"\0\0\2\2"
        if not rapid and (body[:3] != b"\0\0\0" or body[3] not in (0, 0x80)):
            raise MalformedPacketError("STP: unsupported BPDU version")
        if body[3] == 0x80:
            return cls(tcn=True, vlan=vlan)
        need("STP", body, 35)
        flags, rp, rm, cost, bp, bm, port, age, max_age, hello, delay = struct.unpack(
            "!BH6sIH6sHHHHH", body[4:35])
        return cls((rp, Mac(rm).value), cost, (bp, Mac(bm).value), port, age / 256, max_age / 256,
                   hello / 256, delay / 256, bool(flags & 1), bool(flags & 0x80), False, vlan,
                   *((True, ROLES[flags >> 2 & 3], bool(flags & 2), bool(flags & 64), bool(flags & 16),
                      bool(flags & 32)) if rapid else ()))
