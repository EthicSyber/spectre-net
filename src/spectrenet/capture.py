"""Packet capture, readable summaries, and export for Wireshark."""
from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Callable

from .errors import PacketError
from .packets import (ARP_REQUEST, ETH_ARP, ETH_IPV4, ICMP, TCP, UDP, Arp, DhcpMessage, DnsMessage,
                      Ethernet, Icmp, IPv4, TcpSegment, UdpDatagram)
from .packets.dhcp import KINDS
from .packets.discovery import CDP_MAC, ETH_LLDP, decode_cdp, decode_lldp
from .packets.sip import SIP_PORT, Rtp, SipMessage
from .packets.lacp import COLLECTING, ETH_SLOW, SYNC, Lacpdu
from .packets.stp import IEEE_MAC, PVST_MAC, Bpdu

if TYPE_CHECKING:
    from .events import Event
    from .network import Network


def describe(raw: bytes) -> tuple[str, str]:
    """The protocol and a tcpdump-style line for one encoded frame."""
    try:
        frame = Ethernet.decode(raw)
        tag = f"vlan {frame.vlan}, " + f"p {frame.priority}, " * bool(frame.priority) if frame.vlan else ""
        if frame.dst in (IEEE_MAC, PVST_MAC):
            bpdu = Bpdu.decode(frame.payload, frame.ethertype)
            if bpdu.tcn:
                return "STP", f"{tag}STP topology change notice"
            flags = ", topology change" if bpdu.topology_change else ""
            if bpdu.rapid:
                flags = f", {bpdu.role}" + ", proposal" * bpdu.proposal + ", agreement" * bpdu.agreement + flags
            return "STP", (f"{tag}{'RSTP' if bpdu.rapid else 'STP config'}, root {bpdu.root[0]}.{bpdu.root[1]:012x}, "
                           f"cost {bpdu.cost}, port 0x{bpdu.port:04x}{flags}")
        if frame.dst == CDP_MAC or frame.ethertype == ETH_LLDP:
            info = decode_lldp(frame.payload) if frame.ethertype == ETH_LLDP else \
                decode_cdp(frame.payload, frame.ethertype)
            who = f"{info.device or info.chassis} port {info.port}"
            return info.protocol, f"{info.protocol}, {who}, hold {info.ttl}s"
        if frame.ethertype == ETH_SLOW:
            pdu = Lacpdu.decode(frame.payload)
            us = pdu.actor
            state = "bundled" if us.flags & COLLECTING else "in sync" if us.flags & SYNC else "negotiating"
            return "LACP", f"LACP, system {us.system:012x}, key {us.key}, port {us.port}, {state}"
        if frame.ethertype == ETH_ARP:
            arp = Arp.decode(frame.payload)
            if arp.op == ARP_REQUEST:
                return "ARP", f"{tag}ARP, Request who-has {arp.target_ip} tell {arp.sender_ip}"
            return "ARP", f"{tag}ARP, Reply {arp.sender_ip} is-at {arp.sender_mac}"
        if frame.ethertype == ETH_IPV4:
            protocol, text = _describe_ip(IPv4.decode(frame.payload))
            return protocol, tag + text
        return "ETH", f"{tag}ethertype 0x{frame.ethertype:04x}"
    except PacketError as exc:
        return "BAD", str(exc)


def _describe_ip(ip: IPv4) -> tuple[str, str]:
    head = f"IP {ip.src} > {ip.dst}: "
    if ip.is_fragment:
        return "IP", f"{head}fragment, offset {ip.offset}, length {len(ip.payload)}"
    if ip.proto == ICMP:
        icmp = Icmp.decode(ip.payload)
        extra = f", id {icmp.ident}, seq {icmp.seq}" if icmp.type in (0, 8) else ""
        return "ICMP", f"{head}ICMP {icmp.text.lower()}{extra}, ttl {ip.ttl}, length {len(ip.payload)}"
    if ip.proto == UDP:
        udp = UdpDatagram.decode(ip.payload, ip.src, ip.dst)
        head = f"IP {ip.src}.{udp.sport} > {ip.dst}.{udp.dport}: "
        try:
            if 53 in (udp.sport, udp.dport):
                dns = DnsMessage.decode(udp.payload)
                question = f"{dns.question.type}? {dns.question.name}"
                if not dns.response:
                    return "DNS", f"{head}DNS query {question}"
                answers = ", ".join(f"{a.type} {a.value}" for a in dns.answers)
                return "DNS", f"{head}DNS reply {question} {answers or f'no answer (code {dns.rcode})'}"
            if {udp.sport, udp.dport} <= {67, 68}:
                dhcp = DhcpMessage.decode(udp.payload)
                return "DHCP", f"{head}DHCP {KINDS[dhcp.kind].title()} from {dhcp.client_mac}, your IP {dhcp.your_ip}"
            if SIP_PORT in (udp.sport, udp.dport):
                return "SIP", f"{head}SIP: {SipMessage.decode(udp.payload).start}"
            if 69 in (udp.sport, udp.dport) and udp.payload[:2] == b"\0\1":
                return "TFTP", f"{head}TFTP, read {udp.payload[2:].split(bytes(1))[0].decode('latin-1')}"
            if udp.payload[:1] == b"\x80" and udp.payload[1:2] in (b"\0", b"\x60") and udp.sport % 2 == 0:
                rtp = Rtp.decode(udp.payload)
                return "RTP", f"{head}RTP {'voice' if rtp.kind == 0 else 'video'}, seq {rtp.seq}, " \
                              f"length {len(rtp.payload)}"
        except PacketError:
            pass
        return "UDP", f"{head}UDP, length {len(udp.payload)}"
    if ip.proto == TCP:
        tcp = TcpSegment.decode(ip.payload, ip.src, ip.dst)
        ack = f", ack {tcp.ack}" if tcp.flags & tcp.ACK else ""
        return "TCP", (f"IP {ip.src}.{tcp.sport} > {ip.dst}.{tcp.dport}: Flags [{tcp.flag_text}], "
                       f"seq {tcp.seq}{ack}, win {tcp.window}, length {len(tcp.payload)}")
    return "IP", f"{head}protocol {ip.proto}, length {len(ip.payload)}"


@dataclass(frozen=True)
class CapturedFrame:
    time: float
    device: str
    interface: str
    raw: bytes

    @property
    def protocol(self) -> str:
        return describe(self.raw)[0]

    def __str__(self) -> str:
        return f"{self.time:.6f} {describe(self.raw)[1]}"


class Capture:
    """Records frames until ``stop()``. Also works in a ``with`` block.

    Give a device, and maybe an interface, to see what it sends and receives.
    With neither, every frame on every cable is recorded once.
    """

    def __init__(self, network: "Network", device: str | None = None, interface: str | None = None,
                 only: "Callable[[CapturedFrame], bool] | str | None" = None) -> None:
        self.frames: list[CapturedFrame] = []
        self._device, self._interface, self._only = device, interface, only
        self._offs = [network.on("frame.sent", self._record)]
        if device:
            self._offs.append(network.on("frame.received", self._record))

    def _record(self, event: "Event") -> None:
        if self._device not in (None, event.device) or self._interface not in (None, event.interface):
            return
        frame = CapturedFrame(event.time, event.device, event.interface, event.raw)
        if isinstance(self._only, str):
            wanted = frame.protocol in self._only.upper().split(",")
        else:
            wanted = self._only is None or self._only(frame)
        if wanted:
            self.frames.append(frame)

    def stop(self) -> "Capture":
        for off in self._offs:
            off()
        self._offs = []
        return self

    def __enter__(self) -> "Capture":
        return self

    def __exit__(self, *_: object) -> None:
        self.stop()

    def __len__(self) -> int:
        return len(self.frames)

    def __str__(self) -> str:
        return "\n".join(map(str, self.frames))

    def to_pcap(self) -> bytes:
        """A classic pcap file with nanosecond timestamps. The CRC is left off, as in real captures."""
        out = [struct.pack("<IHHiIII", 0xA1B23C4D, 2, 4, 0, 0, 262144, 1)]
        for frame in self.frames:
            data, ns = frame.raw[:-4], round(frame.time * 1e9)
            out.append(struct.pack("<IIII", ns // 10**9, ns % 10**9, len(data), len(data)) + data)
        return b"".join(out)

    def save(self, path: "str | Path") -> Path:
        """Write a .pcap that Wireshark and tcpdump can open."""
        path = Path(path)
        path.write_bytes(self.to_pcap())
        return path
