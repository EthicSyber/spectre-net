"""Reading and rewriting the addresses and ports of packets passing through.

Checksums are adjusted for what changed rather than worked out afresh
(RFC 1624), so a packet that was damaged on the way stays damaged.
"""
from __future__ import annotations

import struct
from dataclasses import replace
from ipaddress import IPv4Address
from typing import TYPE_CHECKING, Callable, NamedTuple

from .packets import ICMP, ICMP6, TCP, UDP, Icmp, IPv4, IPv6

if TYPE_CHECKING:
    from .interfaces import Interface

Endpoint = tuple[IPv4Address, int]  # the port is an echo's identifier for ICMP, and 0 where there is none
ECHOES = (ICMP, ICMP6)
PROTOCOLS = {ICMP: "icmp", TCP: "tcp", UDP: "udp", 47: "gre", 50: "esp", 89: "ospf", ICMP6: "icmp6"}
FIN, SYN, RST, ACK = 1, 2, 4, 16


class Flow(NamedTuple):
    proto: int
    src: Endpoint
    dst: Endpoint

    @property
    def back(self) -> "Flow":
        return Flow(self.proto, self.dst, self.src)


def _echo(proto: int, data: bytes) -> bool:
    return len(data) >= 8 and (proto == ICMP and data[0] in (Icmp.ECHO_REQUEST, Icmp.ECHO_REPLY)
                               or proto == ICMP6 and data[0] in (128, 129))


def flow_of(packet: IPv4) -> Flow:
    """Who is talking to whom. Only meaningful for whole packets and first fragments."""
    data, sport, dport = packet.payload, 0, 0
    if packet.proto in (TCP, UDP) and len(data) >= 4:
        sport, dport = struct.unpack("!HH", data[:4])
    elif _echo(packet.proto, data):
        sport = dport = int.from_bytes(data[4:6], "big")
    return Flow(packet.proto, (packet.src, sport), (packet.dst, dport))


def tcp_flags(packet: IPv4) -> int:
    return packet.payload[13] if packet.proto == TCP and len(packet.payload) >= 14 else 0


def is_error(packet: IPv4) -> bool:
    return packet.proto == ICMP and packet.payload[:1] in (b"\x03", b"\x0b") \
        or packet.proto == ICMP6 and packet.payload[:1] in (b"\1", b"\2", b"\3", b"\4")


def is_request(packet: IPv4) -> bool:
    return packet.proto == ICMP and packet.payload[:1] == b"\x08" \
        or packet.proto == ICMP6 and packet.payload[:1] == b"\x80"


def is_discovery(packet: "IPv4 | IPv6") -> bool:
    """Neighbour and router discovery, without which nothing works on an IPv6 link."""
    return packet.proto == ICMP6 and packet.payload[:1] in (b"\x85", b"\x86", b"\x87", b"\x88")


def quoted_flow(packet: IPv4) -> Flow:
    """The conversation an ICMP error is about, as the packet that caused it was travelling."""
    if packet.proto == ICMP6:
        return flow_of(IPv6.decode(packet.payload[8:], quoted=True))
    return flow_of(IPv4.decode(Icmp.decode(packet.payload).payload, quoted=True))


def _adjust(data: bytearray, at: int, old: bytes, new: bytes) -> None:
    """RFC 1624: move a checksum by the difference between the old and new bytes."""
    if len(data) < at + 2:
        return  # an ICMP error quotes too little of a TCP segment to reach its checksum
    count = f"!{len(old) // 2}H"
    total = ~int.from_bytes(data[at:at + 2], "big") & 0xFFFF
    total += sum(~word & 0xFFFF for word in struct.unpack(count, old)) + sum(struct.unpack(count, new))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    data[at:at + 2] = (~total & 0xFFFF).to_bytes(2, "big")


def _patch(proto: int, data: bytearray, old: Flow, new: Flow) -> None:
    """Change the ports in ``data``, and the checksum that covers the addresses too."""
    if proto in (TCP, UDP) and len(data) >= 4:
        before = old.src[0].packed + old.dst[0].packed + bytes(data[:4])
        data[:4] = struct.pack("!HH", new.src[1], new.dst[1])
        after = new.src[0].packed + new.dst[0].packed + bytes(data[:4])
        if proto == TCP:
            _adjust(data, 16, before, after)
        elif data[6:8] != b"\0\0":  # zero means the sender did not use a checksum
            _adjust(data, 6, before, after)
            if data[6:8] == b"\0\0":
                data[6:8] = b"\xff\xff"
    elif _echo(proto, data):
        before = bytes(data[4:6])
        data[4:6] = (new.src[1] if new.src[1] != old.src[1] else new.dst[1]).to_bytes(2, "big")
        _adjust(data, 2, before, bytes(data[4:6]))


def rewrite(packet: IPv4, *, src: Endpoint | None = None, dst: Endpoint | None = None) -> IPv4:
    """A copy with a new source, destination or both. It remembers how the packet arrived."""
    old = flow_of(packet)
    new = Flow(packet.proto, src or old.src, dst or old.dst)
    if new == old:
        return packet
    data = bytearray(packet.payload)
    _patch(packet.proto, data, old, new)
    return replace(packet, src=new.src[0], dst=new.dst[0], payload=bytes(data),
                   came_as=packet.came_as or packet)


def rewrite_error(packet: IPv4, *, src: IPv4Address | None = None, dst: IPv4Address | None = None,
                  about_src: Endpoint | None = None, about_dst: Endpoint | None = None) -> IPv4:
    """The same for an ICMP error, including the packet it quotes."""
    if packet.proto == ICMP6:
        return packet  # nobody changes IPv6 addresses on the way
    icmp = Icmp.decode(packet.payload)
    raw = bytearray(icmp.payload)
    old = quoted_flow(packet)
    new = Flow(old.proto, about_src or old.src, about_dst or old.dst)
    header = (raw[0] & 15) * 4
    before = bytes(raw[12:20])
    raw[12:20] = new.src[0].packed + new.dst[0].packed
    _adjust(raw, 10, before, bytes(raw[12:20]))
    body = raw[header:]
    _patch(old.proto, body, old, new)
    raw[header:] = body
    return replace(packet, src=src or packet.src, dst=dst or packet.dst,
                   payload=replace(icmp, payload=bytes(raw)).encode(), came_as=packet.came_as or packet)


def limit_segments(packet: IPv4, most: int) -> IPv4:
    """"ip tcp adjust-mss": lower what the two ends of a new connection tell each other about their packet size."""
    data = packet.payload
    if not tcp_flags(packet) & SYN or packet.offset:
        return packet
    at, end = 20, min((data[12] >> 4) * 4, len(data))
    while at + 1 < end and data[at]:
        size = 1 if data[at] == 1 else data[at + 1]
        if data[at] == 2 and size == 4 and at + 4 <= end:
            old, new = bytes(data[at + 2:at + 4]), min(int.from_bytes(data[at + 2:at + 4], "big"), most)
            changed = bytearray(data)
            changed[at + 2:at + 4] = new.to_bytes(2, "big")
            _adjust(changed, 16, old, new.to_bytes(2, "big"))
            return replace(packet, payload=bytes(changed)) if at % 2 == 0 else packet
        at += max(1, size)
    return packet


def pick_port(wanted: int, taken: Callable[[int], bool]) -> int | None:
    """Keep the port if it is free, or else find one in the same range, as real address sharing does."""
    if not taken(wanted):
        return wanted
    low, high = (1, 511) if wanted < 512 else (512, 1023) if wanted < 1024 else (1024, 65535)
    return next((port for port in range(low, high + 1) if not taken(port)), None)


class Gate:
    """Watches every packet a device receives or forwards, and may change or refuse it.

    Routers use one for access lists and NAT, firewalls and home routers for
    their rules. Returning None from ``arriving`` or ``leaving`` ends the packet.
    """

    both = False  # whether it looks at IPv6 too

    def arriving(self, packet: IPv4, iface: "Interface") -> IPv4 | None:
        """Before the device decides whether the packet is for itself or for forwarding."""
        return packet

    def leaving(self, packet: IPv4, came_in: "Interface", iface: "Interface") -> IPv4 | None:
        """Once the way out is known. Packets the device makes itself skip this."""
        return packet

    def answers_for(self, ip: IPv4Address, iface: "Interface") -> bool:
        """True for addresses to claim with ARP although no interface has them."""
        return False

    def port_in_use(self, port: int) -> bool:
        """True when someone else's traffic borrows this port on one of the device's own addresses."""
        return False

    def address_gone(self, ip: IPv4Address) -> None:
        """An interface lost this address."""

    def reset(self) -> None:
        """Lose everything a power cut would lose."""
