"""DHCPv6 messages (RFC 8415), with the DNS options of RFC 3646."""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from ipaddress import IPv6Address, IPv6Network
from typing import Union

from ..addresses import Mac
from ..errors import MalformedPacketError
from ._util import need, pack

SOLICIT, ADVERTISE, REQUEST, CONFIRM, RENEW, REBIND, REPLY, RELEASE, DECLINE = range(1, 10)
INFORMATION_REQUEST, RELAY_FORWARD, RELAY_REPLY = 11, 12, 13
KINDS6 = {1: "SOLICIT", 2: "ADVERTISE", 3: "REQUEST", 4: "CONFIRM", 5: "RENEW", 6: "REBIND", 7: "REPLY", 8: "RELEASE",
          9: "DECLINE", 11: "INFORMATION-REQUEST", 12: "RELAY-FORW", 13: "RELAY-REPL"}
OK, NO_ADDRESSES, NO_BINDING, NOT_ON_LINK, NO_PREFIXES = 0, 2, 3, 4, 6  # status codes
_CLIENT, _SERVER, _ADDRESSES, _ADDRESS, _WISHES, _PREFERENCE, _ELAPSED, _INSIDE = 1, 2, 3, 5, 6, 7, 8, 9
_STATUS, _RAPID, _INTERFACE, _DNS, _DOMAINS, _PREFIXES, _PREFIX = 13, 14, 18, 23, 24, 25, 26
_VENDOR, _CISCO = 17, 9  # options of one maker, and the number of the one whose phones read them


def duid_of(mac: Mac) -> bytes:
    """The name a device gives itself: type 3, made of its MAC address."""
    return b"\0\x03\0\x01" + mac.packed


@dataclass(frozen=True)
class Grant:
    """One address, or one network to use and split up."""

    what: Union[IPv6Address, IPv6Network]
    preferred: int = 0
    valid: int = 0


@dataclass(frozen=True)
class Association:
    """What a client asks for or gets under one number of its own: addresses, or networks."""

    number: int
    prefixes: bool = False
    grants: tuple[Grant, ...] = ()
    renew: int = 0  # seconds until it asks the same server again (T1), and until it asks any (T2)
    rebind: int = 0
    status: int | None = None
    reason: str = ""


@dataclass(frozen=True)
class Dhcp6Message:
    kind: int
    xid: int
    client: bytes = b""
    server: bytes = b""
    associations: tuple[Association, ...] = ()
    dns: tuple[IPv6Address, ...] = ()
    domain: str = ""
    wishes: tuple[int, ...] = ()  # the options a client would like
    elapsed: int | None = None  # hundredths of a second since it first asked
    rapid: bool = False  # two messages instead of four
    preference: int = 0
    status: int | None = None
    reason: str = ""
    tftp: tuple[IPv6Address, ...] = ()  # where phones fetch their settings

    def encode(self) -> bytes:
        out = pack("DHCPv6", "!I", self.kind << 24 | self.xid)
        if self.client:
            out += _option(_CLIENT, self.client)
        if self.server:
            out += _option(_SERVER, self.server)
        for a in self.associations:
            inside = b"".join(
                _option(_PREFIX, pack("DHCPv6", "!IIB", g.preferred, g.valid, g.what.prefixlen)
                        + g.what.network_address.packed) if isinstance(g.what, IPv6Network) else
                _option(_ADDRESS, g.what.packed + pack("DHCPv6", "!II", g.preferred, g.valid)) for g in a.grants)
            if a.status is not None:
                inside += _status(a.status, a.reason)
            out += _option(_PREFIXES if a.prefixes else _ADDRESSES,
                           pack("DHCPv6", "!III", a.number, a.renew, a.rebind) + inside)
        if self.elapsed is not None:
            out += _option(_ELAPSED, pack("DHCPv6", "!H", min(self.elapsed, 65535)))
        if self.wishes:
            out += _option(_WISHES, b"".join(pack("DHCPv6", "!H", n) for n in self.wishes))
        if self.rapid:
            out += _option(_RAPID, b"")
        if self.preference:
            out += _option(_PREFERENCE, bytes([self.preference]))
        if self.status is not None:
            out += _status(self.status, self.reason)
        if self.dns:
            out += _option(_DNS, b"".join(ip.packed for ip in self.dns))
        if self.tftp:
            out += _option(_VENDOR, pack("DHCPv6", "!I", _CISCO) + _option(1, b"".join(ip.packed for ip in self.tftp)))
        if self.domain:
            out += _option(_DOMAINS, b"".join(bytes([len(w)]) + w.encode() for w in self.domain.split(".")) + b"\0")
        return out

    @classmethod
    def decode(cls, data: bytes) -> "Dhcp6Message":
        need("DHCPv6", data, 4)
        if data[0] not in KINDS6 or data[0] in (RELAY_FORWARD, RELAY_REPLY):
            raise MalformedPacketError(f"DHCPv6 message type {data[0]} is unknown")
        found: dict = {"associations": ()}
        for kind, body in _options(data[4:]):
            if kind == _CLIENT:
                found["client"] = body
            elif kind == _SERVER:
                found["server"] = body
            elif kind in (_ADDRESSES, _PREFIXES):
                found["associations"] += (_association(kind == _PREFIXES, body),)
            elif kind == _WISHES:
                found["wishes"] = struct.unpack(f"!{len(body) // 2}H", body[:len(body) // 2 * 2])
            elif kind == _PREFERENCE:
                found["preference"] = body[0] if body else 0
            elif kind == _ELAPSED and len(body) == 2:
                found["elapsed"] = int.from_bytes(body, "big")
            elif kind == _RAPID:
                found["rapid"] = True
            elif kind == _STATUS and len(body) >= 2:
                found["status"], found["reason"] = int.from_bytes(body[:2], "big"), body[2:].decode("utf-8", "replace")
            elif kind == _DNS:
                found["dns"] = tuple(IPv6Address(body[i:i + 16]) for i in range(0, len(body) - 15, 16))
            elif kind == _VENDOR and body[:4] == pack("DHCPv6", "!I", _CISCO):
                phones = dict(_options(body[4:])).get(1, b"")
                found["tftp"] = tuple(IPv6Address(phones[i:i + 16]) for i in range(0, len(phones) - 15, 16))
            elif kind == _DOMAINS:
                found["domain"] = _name(body)
        return cls(data[0], int.from_bytes(data[1:4], "big"), **found)


@dataclass(frozen=True)
class Relayed6:
    """A message inside another, as relays pass it on. ``link`` says where the client is, ``peer`` who sent it."""

    kind: int
    hops: int
    link: IPv6Address
    peer: IPv6Address
    inside: bytes = field(repr=False, default=b"")
    interface: bytes = b""  # the relay's own word for the interface, which the server sends back

    def encode(self) -> bytes:
        return (bytes([self.kind, self.hops]) + self.link.packed + self.peer.packed
                + (_option(_INTERFACE, self.interface) if self.interface else b"") + _option(_INSIDE, self.inside))

    @classmethod
    def decode(cls, data: bytes) -> "Relayed6":
        need("DHCPv6", data, 34)
        if data[0] not in (RELAY_FORWARD, RELAY_REPLY):
            raise MalformedPacketError("This DHCPv6 message did not come through a relay")
        options = dict(_options(data[34:]))
        if _INSIDE not in options:
            raise MalformedPacketError("There is nothing inside a relayed DHCPv6 message")
        return cls(data[0], data[1], IPv6Address(data[2:18]), IPv6Address(data[18:34]), options[_INSIDE],
                   options.get(_INTERFACE, b""))


def _option(kind: int, body: bytes) -> bytes:
    return pack("DHCPv6", "!HH", kind, len(body)) + body


def _status(code: int, text: str) -> bytes:
    return _option(_STATUS, pack("DHCPv6", "!H", code) + text.encode())


def _options(data: bytes) -> "list[tuple[int, bytes]]":
    out = []
    while data:
        need("DHCPv6 option", data, 4)
        kind, size = struct.unpack("!HH", data[:4])
        need("DHCPv6 option", data, 4 + size)
        out.append((kind, data[4:4 + size]))
        data = data[4 + size:]
    return out


def _association(prefixes: bool, body: bytes) -> Association:
    need("DHCPv6 option", body, 12)
    number, renew, rebind = struct.unpack("!III", body[:12])
    grants, status, reason = [], None, ""
    for kind, inside in _options(body[12:]):
        if kind == _ADDRESS and not prefixes:
            need("DHCPv6 address", inside, 24)
            grants.append(Grant(IPv6Address(inside[:16]), *struct.unpack("!II", inside[16:24])))
        elif kind == _PREFIX and prefixes:
            need("DHCPv6 prefix", inside, 25)
            if inside[8] > 128:
                raise MalformedPacketError("A DHCPv6 prefix is longer than an address")
            grants.append(Grant(IPv6Network((inside[9:25], inside[8]), strict=False), *struct.unpack("!II", inside[:8])))
        elif kind == _STATUS and len(inside) >= 2:
            status, reason = int.from_bytes(inside[:2], "big"), inside[2:].decode("utf-8", "replace")
    return Association(number, prefixes, tuple(grants), renew, rebind, status, reason)


def _name(body: bytes) -> str:
    """The first of a list of domain names."""
    words, at = [], 0
    while at < len(body) and body[at]:
        size = body[at]
        words.append(body[at + 1:at + 1 + size].decode("ascii", "replace"))
        at += 1 + size
    return ".".join(words)
