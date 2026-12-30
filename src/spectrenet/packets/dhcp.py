"""DHCP messages (RFC 2131 and the common RFC 2132 options)."""
from __future__ import annotations

import struct
from dataclasses import dataclass
from ipaddress import IPv4Address

from ..addresses import UNSPECIFIED, Mac
from ..errors import MalformedPacketError
from ._util import need, pack

DISCOVER, OFFER, REQUEST, DECLINE, ACK, NAK, RELEASE = 1, 2, 3, 4, 5, 6, 7
KINDS = {1: "DISCOVER", 2: "OFFER", 3: "REQUEST", 4: "DECLINE", 5: "ACK", 6: "NAK", 7: "RELEASE"}
_COOKIE = b"\x63\x82\x53\x63"


@dataclass(frozen=True)
class DhcpMessage:
    kind: int
    xid: int
    client_mac: Mac
    client_ip: IPv4Address = UNSPECIFIED
    your_ip: IPv4Address = UNSPECIFIED
    relay_ip: IPv4Address = UNSPECIFIED
    requested_ip: IPv4Address | None = None
    server_id: IPv4Address | None = None
    netmask: IPv4Address | None = None
    router: IPv4Address | None = None
    dns: tuple[IPv4Address, ...] = ()
    lease: int | None = None
    hostname: str = ""
    domain: str = ""
    tftp: tuple[IPv4Address, ...] = ()  # option 150: where phones fetch their settings
    agent: bytes = b""  # option 82: which switch port the request came in on

    def encode(self) -> bytes:
        op = 2 if self.kind in (OFFER, ACK, NAK) else 1
        fixed = pack("DHCP", "!BBBBIHH", op, 1, 6, 0, self.xid, 0, 0x8000)
        fixed += (self.client_ip.packed + self.your_ip.packed + UNSPECIFIED.packed
                  + self.relay_ip.packed + self.client_mac.packed.ljust(16, b"\0") + bytes(192))
        options = [(53, bytes([self.kind]))]
        for number, value in ((50, self.requested_ip), (54, self.server_id),
                              (1, self.netmask), (3, self.router)):
            if value is not None:
                options.append((number, value.packed))
        if self.dns:
            options.append((6, b"".join(a.packed for a in self.dns)))
        if self.lease is not None:
            options.append((51, pack("DHCP", "!I", self.lease)))
        for number, text in ((12, self.hostname), (15, self.domain)):
            if text:
                options.append((number, text.encode()))
        if self.tftp:
            options.append((150, b"".join(a.packed for a in self.tftp)))
        if self.agent:
            options.append((82, self.agent))
        return (fixed + _COOKIE
                + b"".join(pack("DHCP", "!BB", n, len(v)) + v for n, v in options) + b"\xff")

    @classmethod
    def decode(cls, data: bytes) -> "DhcpMessage":
        need("DHCP", data, 240)
        if data[236:240] != _COOKIE:
            raise MalformedPacketError("DHCP: the magic cookie is missing")
        options: dict[int, bytes] = {}
        i = 240
        while i < len(data) and data[i] != 255:
            if data[i] == 0:
                i += 1
                continue
            need("DHCP", data, i + 2)
            need("DHCP", data, i + 2 + data[i + 1])
            options[data[i]] = data[i + 2:i + 2 + data[i + 1]]
            i += 2 + data[i + 1]
        if len(options.get(53, b"")) != 1 or options[53][0] not in KINDS:
            raise MalformedPacketError("DHCP: the message type is missing")
        for number in (1, 50, 51, 54):
            if number in options and len(options[number]) != 4:
                raise MalformedPacketError(f"DHCP: option {number} must hold 4 bytes")
        if len(options.get(3, b"")) % 4 or len(options.get(6, b"")) % 4 or len(options.get(150, b"")) % 4:
            raise MalformedPacketError("DHCP: address options must hold whole addresses")

        def ip(number: int) -> IPv4Address | None:
            return IPv4Address(options[number][:4]) if options.get(number) else None

        def ips(number: int) -> tuple[IPv4Address, ...]:
            data = options.get(number, b"")
            return tuple(IPv4Address(data[n:n + 4]) for n in range(0, len(data), 4))

        return cls(
            kind=options[53][0], xid=struct.unpack("!I", data[4:8])[0], client_mac=Mac(data[28:34]),
            client_ip=IPv4Address(data[12:16]), your_ip=IPv4Address(data[16:20]),
            relay_ip=IPv4Address(data[24:28]), requested_ip=ip(50), server_id=ip(54),
            netmask=ip(1), router=ip(3),
            dns=ips(6),
            lease=struct.unpack("!I", options[51])[0] if 51 in options else None,
            hostname=options.get(12, b"").decode("utf-8", "replace"),
            domain=options.get(15, b"").decode("utf-8", "replace"), tftp=ips(150), agent=options.get(82, b""))


def agent_information(vlan: int, port: int, switch: Mac) -> bytes:
    """Option 82 as many switches write it: the VLAN and port a request came in on, and which switch says so."""
    return b"\1\6\0\4" + vlan.to_bytes(2, "big") + bytes([0, port % 256]) + b"\2\x08\0\6" + switch.packed


def agent_switch(agent: bytes) -> Mac | None:
    return Mac(agent[12:18]) if len(agent) == 18 and agent[8:12] == b"\2\x08\0\6" else None
