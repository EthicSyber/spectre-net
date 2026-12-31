"""Wi-Fi on the air: IEEE 802.11 frames, and what access points say about themselves."""
from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass, field, replace
from typing import Iterable

from ..addresses import Mac
from ..errors import ChecksumError, MalformedPacketError
from ._util import need, pack

MANAGEMENT, CONTROL, DATA = 0, 1, 2
ASSOC_REQUEST, ASSOC_RESPONSE, REASSOC_REQUEST, REASSOC_RESPONSE, PROBE_REQUEST, PROBE_RESPONSE = range(6)
BEACON, DISASSOC, AUTH, DEAUTH = 8, 10, 11, 12
NAMES = {0: "Assoc Request", 1: "Assoc Response", 2: "ReAssoc Request", 3: "ReAssoc Response", 4: "Probe Request",
         5: "Probe Response", 8: "Beacon", 10: "Disassociation", 11: "Authentication", 12: "DeAuthentication"}
SNAP = b"\xaa\xaa\x03\x00\x00\x00"
ETH_EAPOL = 0x888E

REASONS = {1: "Unspecified", 2: "Previous authentication no longer valid", 3: "The station is leaving",
           4: "Inactivity", 5: "The access point has too many stations", 6: "Not authenticated",
           7: "Not associated", 8: "The station moved to another access point", 9: "Not authenticated",
           14: "MIC failure", 15: "4-way handshake timeout", 23: "802.1X authentication failed"}
STATUSES = {0: "Successful", 1: "Unspecified failure", 12: "Association denied", 13: "Algorithm not supported",
            15: "Challenge failure", 17: "The access point has too many stations", 30: "Try again later",
            31: "Management frame protection required", 40: "Invalid element", 43: "Invalid key management",
            53: "Invalid PMKID", 77: "Unsupported group"}

_OUI = b"\x00\x0f\xac"
AKMS = {"wpa2": 2, "wpa3": 8, "wpa2-enterprise": 1}  # how each kind of network makes its keys
RATES_24 = bytes([0x82, 0x84, 0x8B, 0x96, 0x0C, 0x12, 0x18, 0x24])  # 1, 2, 5.5 and 11 are a must
RATES_5 = bytes([0x8C, 0x12, 0x98, 0x24, 0xB0, 0x48, 0x60, 0x6C])


def rsn(akms: Iterable[str], pmkid: bytes = b"") -> bytes:
    """The security element: AES for the data, and one or more ways to sign in."""
    chosen = list(akms)
    if not chosen:
        return b""
    protect = 0x00C0 if chosen == ["wpa3"] else 0x0080 if "wpa3" in chosen else 0
    out = b"\1\0" + _OUI + b"\4" + b"\1\0" + _OUI + b"\4" + struct.pack("<H", len(chosen)) + b"".join(
        _OUI + bytes([AKMS[a]]) for a in chosen) + struct.pack("<H", protect)
    return out + (b"\1\0" + pmkid if pmkid else b"")


def read_rsn(data: bytes) -> tuple[tuple[str, ...], bytes]:
    """The ways to sign in, and the key a returning station says it still has."""
    try:
        pairs = struct.unpack_from("<H", data, 6)[0]
        start = 8 + 4 * pairs
        count = struct.unpack_from("<H", data, start)[0]
        names = {v: k for k, v in AKMS.items()}
        akms = tuple(names[data[start + 5 + 4 * n]] for n in range(count) if data[start + 5 + 4 * n] in names)
        rest = data[start + 2 + 4 * count + 2:]
    except (struct.error, IndexError):
        raise MalformedPacketError("802.11: damaged security element") from None
    return akms, rest[2:18] if rest[:2] == b"\1\0" else b""


@dataclass(frozen=True)
class Elements:
    """The list of facts in beacons, probes and associations."""

    ssid: str = ""
    channel: int = 0
    width: int = 20
    standard: int = 6  # Wi-Fi 3 (802.11g and a), 4 (n), 5 (ac) or 6 (ax)
    streams: int = 2
    security: bytes = b""  # the RSN element
    stations: int | None = None  # how busy the access point is, if it says
    load: int = 0  # out of 255
    band: float = 2.4

    def encode(self) -> bytes:
        def element(kind: int, data: bytes) -> bytes:
            return bytes([kind, len(data)]) + data

        out = element(0, self.ssid.encode()) + element(1, RATES_24 if self.band == 2.4 else RATES_5)
        if self.channel:
            out += element(3, bytes([self.channel]))
        if self.stations is not None:
            out += element(11, struct.pack("<HBH", self.stations, self.load, 0))
        if self.security:
            out += element(48, self.security)
        streams = b"\xff" * self.streams + b"\0" * (4 - self.streams)
        if self.standard >= 4:
            out += element(45, struct.pack("<HB", 0x0002 if self.width >= 40 else 0, 0x17) + streams + bytes(19))
            if self.channel:
                above = (1 if (self.channel // 4) % 2 else 3) if self.band == 5 else 1 if self.channel < 8 else 3
                out += element(61, bytes([self.channel, 4 | above if self.width >= 40 else 0]) + bytes(20))
        if self.standard >= 5 and self.band == 5:
            each = sum((2 if n < self.streams else 3) << 2 * n for n in range(8))
            out += element(191, bytes(4) + struct.pack("<HHHH", each, 0, each, 0))
            if self.channel:
                out += element(192, bytes([1 if self.width == 80 else 0, center(self.channel, self.width), 0])
                               + struct.pack("<H", each))
        if self.standard >= 6:
            each = sum((2 if n < self.streams else 3) << 2 * n for n in range(8))
            wide = 4 if self.band == 5 and self.width >= 80 else 2 if self.width >= 40 else 0
            out += element(255, b"\x23" + bytes(6) + bytes([wide]) + bytes(10) + struct.pack("<HH", each, each))
        return out

    @classmethod
    def decode(cls, data: bytes) -> "Elements":
        found: dict[int, bytes] = {}
        while data:
            need("802.11 element", data, 2)
            need("802.11 element", data, 2 + data[1])
            found.setdefault(data[0], data[2:2 + data[1]])
            data = data[2 + data[1]:]
        band = 5 if found.get(1) == RATES_5 else 2.4
        standard = 6 if 255 in found else 5 if 191 in found else 4 if 45 in found else 3
        width, caps = 20, found.get(45, b"")
        if caps[:1] and caps[0] & 2 and 61 not in found or 61 in found and found[61][1] & 4:
            width = 80 if band == 5 and standard >= 5 and found.get(192, b"\1")[0] else 40
        streams = sum(b != 0 for b in caps[3:7]) or 1
        busy = struct.unpack("<HBH", found[11]) if len(found.get(11, b"")) == 5 else (None, 0, 0)
        return cls(found.get(0, b"").decode("utf-8", "replace"), found.get(3, b"\0")[0], width, standard, streams,
                   found.get(48, b""), busy[0], busy[1], band)

    @property
    def signs(self) -> tuple[str, ...]:
        return read_rsn(self.security)[0] if self.security else ()


def center(channel: int, width: int) -> int:
    """The middle of a wide channel, as a channel number."""
    if channel < 36:
        return channel + (2 if channel < 8 else -2) * (width >= 40)
    first = 149 if channel >= 149 else 36
    step = width // 5
    return first + (channel - first) // step * step + (width // 20 - 1) * 2


@dataclass(frozen=True)
class Dot11:
    """One frame. ``a1`` receives it, ``a2`` sends it, and ``a3`` is the network or the far end."""

    type: int
    subtype: int
    a1: Mac
    a2: Mac
    a3: Mac
    body: bytes = b""
    seq: int = 0
    to_ap: bool = False
    from_ap: bool = False
    protected: bool = False
    retry: bool = False

    @property
    def header(self) -> bytes:
        control = self.type << 2 | self.subtype << 4 | (self.to_ap << 8 | self.from_ap << 9 | self.retry << 11
                                                        | self.protected << 14)
        head = struct.pack("<HH", control, 0 if self.a1.is_group else 44) + self.a1.packed + self.a2.packed \
            + self.a3.packed + struct.pack("<H", (self.seq & 0xFFF) << 4)
        return head + (b"\0\0" if self.type == DATA and self.subtype == 8 else b"")

    @property
    def size(self) -> int:
        return len(self.header) + len(self.body) + 4 + 16 * self.protected

    def encode(self) -> bytes:
        whole = self.header + self.body
        return whole + struct.pack("<I", zlib.crc32(whole))

    @classmethod
    def decode(cls, data: bytes) -> "Dot11":
        need("802.11", data, 28)
        body, crc = data[:-4], struct.unpack("<I", data[-4:])[0]
        if zlib.crc32(body) != crc:
            raise ChecksumError("802.11: the frame was damaged on the way")
        control, _ = struct.unpack("<HH", body[:4])
        type, subtype = control >> 2 & 3, control >> 4 & 15
        start = 26 if type == DATA and subtype == 8 else 24
        return cls(type, subtype, Mac(body[4:10]), Mac(body[10:16]), Mac(body[16:22]), body[start:],
                   struct.unpack("<H", body[22:24])[0] >> 4, bool(control >> 8 & 1), bool(control >> 9 & 1),
                   bool(control >> 14 & 1), bool(control >> 11 & 1))

    # Data frames carry an Ethernet frame's addresses in another order, and its type after eight fixed bytes.
    @property
    def ends(self) -> tuple[Mac, Mac]:
        """Where a data frame is going, and who wrote it."""
        return (self.a3, self.a2) if self.to_ap else (self.a1, self.a3)

    @property
    def payload(self) -> tuple[int, bytes]:
        need("802.11 data", self.body, 8)
        return struct.unpack("!H", self.body[6:8])[0], self.body[8:]

    @property
    def text(self) -> str:
        return NAMES.get(self.subtype, "") if self.type == MANAGEMENT else "Data"


def data_frame(dst: Mac, src: Mac, ethertype: int, payload: bytes, bssid: Mac, to_ap: bool,
               protected: bool = False) -> Dot11:
    first, last = (bssid, dst) if to_ap else (dst, src)
    return Dot11(DATA, 8, first, src if to_ap else bssid, last, SNAP + pack("802.11", "!H", ethertype) + payload,
                 to_ap=to_ap, from_ap=not to_ap, protected=protected)


def management(subtype: int, to: Mac, by: Mac, bssid: Mac, body: bytes) -> Dot11:
    return Dot11(MANAGEMENT, subtype, to, by, bssid, body)


# --- management bodies ------------------------------------------------------------
@dataclass(frozen=True)
class Announcement:
    """A beacon or a probe response."""

    elements: Elements
    timestamp: int = 0  # microseconds
    interval: int = 100

    def encode(self) -> bytes:
        capability = 0x0401 | (0x0010 if self.elements.security else 0)
        return struct.pack("<QHH", self.timestamp, self.interval, capability) + self.elements.encode()

    @classmethod
    def decode(cls, data: bytes) -> "Announcement":
        need("802.11 beacon", data, 12)
        stamp, interval, _ = struct.unpack("<QHH", data[:12])
        return cls(Elements.decode(data[12:]), stamp, interval)


@dataclass(frozen=True)
class Authentication:
    """Open (0) says nothing. SAE (3) carries the WPA3 exchange."""

    algorithm: int = 0
    step: int = 1
    status: int = 0
    data: bytes = b""

    def encode(self) -> bytes:
        return struct.pack("<HHH", self.algorithm, self.step, self.status) + self.data

    @classmethod
    def decode(cls, data: bytes) -> "Authentication":
        need("802.11 authentication", data, 6)
        return cls(*struct.unpack("<HHH", data[:6]), data[6:])


@dataclass(frozen=True)
class Association:
    """A request to join, or with ``old`` to move here from another access point."""

    elements: Elements
    old: Mac | None = None

    def encode(self) -> bytes:
        return struct.pack("<HH", 0x0431, 10) + (self.old.packed if self.old else b"") + self.elements.encode()

    @classmethod
    def decode(cls, data: bytes, again: bool) -> "Association":
        need("802.11 association", data, 10 if again else 4)
        return cls(Elements.decode(data[10 if again else 4:]), Mac(data[4:10]) if again else None)


@dataclass(frozen=True)
class AssociationReply:
    status: int
    number: int
    elements: Elements = field(default_factory=Elements)

    def encode(self) -> bytes:
        return struct.pack("<HHH", 0x0431, self.status, self.number | 0xC000 if self.number else 0) \
            + replace(self.elements, ssid="").encode()

    @classmethod
    def decode(cls, data: bytes) -> "AssociationReply":
        need("802.11 association", data, 6)
        _, status, number = struct.unpack("<HHH", data[:6])
        return cls(status, number & 0x3FFF, Elements.decode(data[6:]))
