"""GRE tunnels (RFC 2784): a cable that is not there. Packets travel inside other packets across any network."""
from __future__ import annotations

import struct
from dataclasses import dataclass
from ipaddress import IPv4Address
from typing import TYPE_CHECKING

from .addresses import IP, Mac
from .clock import Timer
from .errors import MalformedPacketError, NetworkError, TruncatedPacketError
from .interfaces import Interface
from .packets import ETH_IPV4, IPv4

if TYPE_CHECKING:
    from .devices import Device

GRE = 47
RECURSION_PAUSE = 10.0


@dataclass(frozen=True)
class GrePacket:
    proto: int  # what is inside, numbered as on Ethernet
    payload: bytes
    key: int | None = None  # tells tunnels between the same two routers apart (RFC 2890)

    def encode(self) -> bytes:
        if self.key is None:
            return struct.pack("!HH", 0, self.proto) + self.payload
        return struct.pack("!HHI", 0x2000, self.proto, self.key) + self.payload

    @classmethod
    def decode(cls, data: bytes) -> "GrePacket":
        if len(data) < 4:
            raise TruncatedPacketError("GRE packet cut short")
        flags, proto = struct.unpack_from("!HH", data)
        if flags & 0x5FFF:
            raise MalformedPacketError("GRE packet with options we do not know")
        at, key = 4, None
        at += 4 if flags & 0x8000 else 0  # a checksum, which nobody here sends
        if flags & 0x2000:
            if len(data) < at + 4:
                raise TruncatedPacketError("GRE packet cut short")
            key, at = int.from_bytes(data[at:at + 4], "big"), at + 4
        return cls(proto, data[at:], key)


class Tunnel(Interface):
    """"interface Tunnel0". Up while its source has an address and there is a way to the destination."""

    point_to_point = True
    has_neighbours = False

    def __init__(self, device: "Device", name: str) -> None:
        super().__init__(device, name)
        self.mtu = 1476  # 1500 less the outer IP and GRE headers
        self.source: "Interface | IPv4Address | None" = None
        self.destination: IPv4Address | None = None
        self.key: int | None = None
        self.line = False
        self.keepalive: tuple[int, int] | None = None  # every how many seconds, and how many may go unanswered
        self._missed = 0
        self._beat: Timer | None = None
        self._paused_until = 0.0
        device.stack.protocols.setdefault(GRE, self._receive)

    @property
    def source_ip(self) -> IP | None:
        if isinstance(self.source, Interface):
            return self.source.ip if self.source.is_up else None
        return self.source

    @property
    def is_up(self) -> bool:
        return self.admin_up and self.device.powered and self.line

    def check(self) -> None:
        """Look again whether the far end can be reached. Called whenever routes or addresses change."""
        stack, clock = self.device.stack, self.device.clock
        if self.keepalive and self._beat is None:
            self._beat = clock.after(self.keepalive[0], self._ask, background=True)
        line = False
        if self.source_ip and self.destination and stack.is_local(self.source_ip) and clock.now >= self._paused_until:
            try:
                line = stack.lookup(self.destination)[0] is not self
            except NetworkError:
                pass
            else:
                if not line:  # the way to the far end leads through the tunnel itself
                    self._paused_until = clock.now + RECURSION_PAUSE
                    clock.after(RECURSION_PAUSE, self.check, background=True)
                    self.device.emit("tunnel.recursion", interface=self.name)
        self.line = line and (self.keepalive is None or self._missed <= self.keepalive[1])
        self.refresh()

    def set_keepalive(self, every: int | None, tries: int = 3) -> None:
        """Without this, a tunnel looks fine even when the router at the far end is gone."""
        self.keepalive = None if every is None else (every, tries)
        self._missed = 0
        if self._beat:
            self._beat.cancel()
            self._beat = None
        if self.device.network:
            self.check()

    def _ask(self) -> None:
        """Send a packet that holds its own answer: the far end only has to unpack it and pass it on."""
        self._beat = None
        if self.keepalive is None or self.device.interfaces.get(self.name) is not self:
            return
        self._beat = self.device.clock.after(self.keepalive[0], self._ask, background=True)
        source, stack = self.source_ip, self.device.stack
        if not (self.admin_up and self.device.powered and source and self.destination):
            return
        self._missed += 1
        if self._missed == self.keepalive[1] + 1:
            self.check()
        answer = IPv4(self.destination, source, GRE, GrePacket(0, b"", self.key).encode(), 255)
        try:
            if stack.lookup(self.destination)[0] is not self:
                stack.send(GRE, GrePacket(ETH_IPV4, answer.encode(), self.key).encode(), self.destination,
                           src=source, ttl=255)
        except NetworkError:
            pass

    def send(self, dst: Mac, ethertype: int, payload: bytes, src: Mac | None = None) -> None:
        if not self.is_up:
            self.device.emit("frame.dropped", interface=self.name, reason="interface is down", raw=b"")
            return
        try:
            if self.device.stack.lookup(self.destination)[0] is self:
                self.device.stack.drop("tunnel leads into itself", dst=self.destination)
                return
            self.counters["tx_packets"] += 1
            self.counters["tx_bytes"] += len(payload)
            self.device.stack.send(GRE, GrePacket(ethertype, payload, self.key).encode(), self.destination,
                                   src=self.source_ip, ttl=255, dscp=payload[1] >> 2 if payload[0] >> 4 == 4 else 0)
        except NetworkError as exc:
            self.device.stack.drop(str(exc), dst=self.destination)

    def _receive(self, packet: IPv4, _: "Interface | None") -> None:
        """Any tunnel can take the packet in; it goes to the one it belongs to."""
        gre = GrePacket.decode(packet.payload)
        for tunnel in self.device.interfaces.values():
            if not isinstance(tunnel, Tunnel) or tunnel.key != gre.key \
                    or (tunnel.destination, tunnel.source_ip) != (packet.src, packet.dst):
                continue
            if gre.proto == 0:  # our own keepalive came back
                tunnel._missed = 0
                if not tunnel.line:
                    tunnel.check()
                return
            if tunnel.admin_up:  # even while its line is down, or two ends waiting for each other would wait for ever
                tunnel.counters["rx_packets"] += 1
                tunnel.counters["rx_bytes"] += len(gre.payload)
                self.device.stack.receive(tunnel, gre.proto, gre.payload, broadcast=False)
                return
        self.device.stack.drop("no tunnel for this GRE packet", packet)
