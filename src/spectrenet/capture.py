"""Packet capture, readable summaries, and export for Wireshark."""
from __future__ import annotations

import re
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Callable

from .errors import PacketError
from .packets import (ARP_REQUEST, ETH_ARP, ETH_IPV4, ETH_IPV6, ICMP, ICMP6, TCP, UDP, Arp, DhcpMessage, DnsMessage,
                      Ethernet, Icmp, Icmp6, IPv4, IPv6, TcpSegment, UdpDatagram)
from .packets.dhcp import KINDS
from .packets.dhcp6 import KINDS6, Dhcp6Message, Relayed6
from .packets.discovery import CDP_MAC, ETH_LLDP, decode_cdp, decode_lldp
from .packets.ipv6 import NeighborMessage, RouterAdvert
from .packets import bgp, ospf, ospf3
from .packets.bgp import BGP_PORT
from .packets.capwap import CONTROL_PORT, DATA_PORT, Capwap, unload
from .packets.capwap import NAMES as CAPWAP_NAMES
from .packets.dot11 import ETH_EAPOL
from .packets.eapol import Eap, read_eapol
from .packets.gateways import HSRP_PORT, VRRP, HsrpMessage, VrrpMessage
from .packets.ike import (ANSWER, ESP, EXCHANGES, IKE_PORT, INIT, NAT_PORT, PAYLOADS, EspPacket, IkeMessage)
from .packets.iscsi import ISCSI_PORT
from .packets.iscsi import NAMES as ISCSI_NAMES
from .packets.ntp import CLIENT, NTP_PORT, SERVER, Ntp
from .packets.ppp import (AC_NAME, CHAP, CHAP_CODES, CODES, DATA, ETH_PPPOE, ETH_PPPOE_DATA, HDLC_START, PAP, PAP_CODES,
                          PPP_START, PPPOE_NAMES, PROTOCOLS, Control, Pppoe, is_serial, read_serial)
from .packets.ppp import IP as PPP_IP
from .packets.radius import CODES as RADIUS_CODES
from .packets.radius import EAP, RADIUS_PORT, USER, Radius
from .packets.rpc import MOUNT, MOUNT_PORT, NFS, NFS_CALLS, NFS_PORT, PORTMAP, PORTMAP_PORT, RpcReply, read_rpc
from .packets.sip import SIP_PORT, Rtp, SipMessage
from .packets.snmp import PDUS, SNMP_PORT, TRAP_PORT, Snmp
from .packets.syslog import SHORT, SYSLOG_PORT, SyslogMessage
from .services.snmp import label
from .packets.lacp import COLLECTING, ETH_SLOW, SYNC, Lacpdu
from .packets.stp import IEEE_MAC, PVST_MAC, Bpdu
from .tls import server_name
from .tunnels import GRE, GrePacket

if TYPE_CHECKING:
    from .events import Event
    from .network import Network

TLS_RECORDS = {20: "Change Cipher Spec", 21: "Alert", 22: "Handshake", 23: "Application Data"}


def describe(raw: bytes) -> tuple[str, str]:
    """The protocol and a tcpdump-style line for one encoded frame."""
    try:
        if is_serial(raw):
            start, kind, payload = read_serial(raw)
            if start == PPP_START:
                return _describe_ppp(kind, payload)
            if kind in (ETH_IPV4, ETH_IPV6):
                return _describe_ip((IPv4 if kind == ETH_IPV4 else IPv6).decode(payload))
            return "HDLC", "HDLC keepalive" + f", seq {int.from_bytes(payload[4:8], 'big')}" * (len(payload) >= 8)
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
        if frame.ethertype == ETH_EAPOL:
            kind, body = read_eapol(frame.payload)
            return "EAPOL", f"EAP, {Eap.decode(body).text}" if kind == 0 else \
                f"EAPOL {({1: 'start', 2: 'logoff'}).get(kind, 'key')}"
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
        if frame.ethertype == ETH_IPV6:
            protocol, text = _describe_ip(IPv6.decode(frame.payload))
            return protocol, tag + text
        if frame.ethertype in (ETH_PPPOE, ETH_PPPOE_DATA):
            pppoe = Pppoe.decode(frame.payload)
            if pppoe.code != DATA:
                name = pppoe.tags.get(AC_NAME, b"").decode("latin-1")
                number = f" [ses {pppoe.session}]" if pppoe.session else ""
                return "PPPOE", f"{tag}PPPoE {PPPOE_NAMES[pppoe.code]}{number}" + f' [AC-Name "{name}"]' * bool(name)
            inside = _describe_ppp(int.from_bytes(pppoe.payload[:2], "big"), pppoe.payload[2:])[1]
            return "PPPOE", f"{tag}PPPoE [ses {pppoe.session}] {inside}"
        return "ETH", f"{tag}ethertype 0x{frame.ethertype:04x}"
    except PacketError as exc:
        return "BAD", str(exc)


def _describe_ppp(kind: int, payload: bytes) -> tuple[str, str]:
    if kind == PPP_IP:
        return _describe_ip(IPv4.decode(payload))
    names = {CHAP: CHAP_CODES, PAP: PAP_CODES}.get(kind, CODES)
    if kind not in PROTOCOLS:
        return "PPP", f"PPP protocol 0x{kind:04x}"
    message = Control.decode(payload)
    return "PPP", f"{PROTOCOLS[kind]}, {names.get(message.code, message.code)}, id {message.ident}"


def _describe_dhcp6(data: bytes) -> str:
    if data[:1] in (b"\x0c", b"\x0d"):
        layer = Relayed6.decode(data)
        return f"{KINDS6[layer.kind].lower()} (linkaddr={layer.link} peeraddr={layer.peer} ({_describe_dhcp6(layer.inside)}))"
    message = Dhcp6Message.decode(data)
    what = ", ".join(str(g.what) for a in message.associations for g in a.grants)
    return f"{KINDS6[message.kind].lower()} (xid={message.xid:x}{' ' + what if what else ''})"


def _describe_vpn(data: bytes, ports: "set[int]") -> "tuple[str, str] | None":
    """The VPN protocols that travel in UDP."""
    if NAT_PORT in ports and data[:4] != bytes(4):
        return ("ESP", "isakmp-nat-keep-alive") if data == b"\xff" else ("ESP", "UDP-encap: " + _describe_esp(data))
    if {IKE_PORT, NAT_PORT} & ports:
        message = IkeMessage.decode(data[4:] if NAT_PORT in ports else data)
        parts = "".join(f" ({PAYLOADS.get(k, f'#{k}')})" for k, _ in message.payloads)
        return "IKE", (f"isakmp: {'child_sa ' if message.exchange != INIT else 'parent_sa '}"
                       f" {EXCHANGES.get(message.exchange, message.exchange)}"
                       f"[{'R' if message.flags & ANSWER else 'I'}]:{parts}")
    kind, size = int.from_bytes(data[:4], "little"), len(data)
    if len(data) >= 32 and (kind, size) in ((1, 148), (2, 92)):
        return "WIREGUARD", f"WireGuard, Handshake {'Initiation' if kind == 1 else 'Response'}, " \
                            f"sender 0x{int.from_bytes(data[4:8], 'little'):08x}"
    if kind == 4 and size >= 32 and size % 16 == 0:
        count = int.from_bytes(data[8:16], "little")
        what = "Keepalive" if size == 32 else "Transport Data"
        return "WIREGUARD", f"WireGuard, {what}, receiver 0x{int.from_bytes(data[4:8], 'little'):08x}, " \
                            f"counter {count}, length {size - 32}"
    return None


def _describe_esp(data: bytes) -> str:
    esp = EspPacket.decode(data)
    return f"ESP(spi=0x{esp.spi:08x},seq=0x{esp.seq:x}), length {len(data)}"


def _describe_ip(ip: "IPv4 | IPv6") -> tuple[str, str]:
    name = "IP6" if ip.src.version == 6 else "IP"
    head = f"{name} {ip.src} > {ip.dst}: "
    if ip.is_fragment:
        return name, f"{head}fragment, offset {ip.offset}, length {len(ip.payload)}"
    if ip.proto == ICMP:
        icmp = Icmp.decode(ip.payload)
        extra = f", id {icmp.ident}, seq {icmp.seq}" if icmp.type in (0, 8) else ""
        return "ICMP", f"{head}ICMP {icmp.text.lower()}{extra}, ttl {ip.ttl}, length {len(ip.payload)}"
    if ip.proto == ICMP6:
        icmp6 = Icmp6.decode(ip.payload, ip.src, ip.dst)
        extra = f", id {icmp6.ident}, seq {icmp6.seq}" if icmp6.type in (128, 129) else ""
        if icmp6.type in (Icmp6.NEIGHBOR_SOLICIT, Icmp6.NEIGHBOR_ADVERT):
            message = NeighborMessage.read(icmp6)
            what = f"{message.target} is-at {message.mac}" if message.advert else f"who has {message.target}"
            return "NDP", f"{head}ICMP6, {icmp6.text.lower()}, {what}"
        if icmp6.type == Icmp6.ROUTER_ADVERT:
            advert = RouterAdvert.read(icmp6)
            what = ", ".join(str(p.network) for p in advert.prefixes) or "no prefix"
            return "NDP", f"{head}ICMP6, {icmp6.text.lower()}, {what}, lifetime {advert.lifetime}s"
        kind = "NDP" if icmp6.type == Icmp6.ROUTER_SOLICIT else "ICMP6"
        return kind, f"{head}ICMP6, {icmp6.text.lower()}{extra}, hlim {ip.ttl}, length {len(ip.payload)}"
    if ip.proto == UDP:
        udp = UdpDatagram.decode(ip.payload, ip.src, ip.dst)
        head = f"{name} {ip.src}.{udp.sport} > {ip.dst}.{udp.dport}: "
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
            if {udp.sport, udp.dport} <= {546, 547}:
                return "DHCPv6", f"{head}dhcp6 {_describe_dhcp6(udp.payload)}"
            if udp.dport == HSRP_PORT:
                hsrp = HsrpMessage.decode(udp.payload)
                op = ("hello", "coup", "resign")[hsrp.op]
                return "HSRP", (f"{head}HSRPv0-{op}, state={hsrp.state.lower()} group={hsrp.group} addr={hsrp.ip} "
                                f"hellotime={hsrp.hello}s holdtime={hsrp.hold}s priority={hsrp.priority}")
            if RADIUS_PORT in (udp.sport, udp.dport):
                radius = Radius.decode(udp.payload)
                user = (radius.get(USER) or b"").decode("utf-8", "replace")
                inside = f", {Eap.decode(radius.get(EAP)).text}" if radius.get(EAP) else ""
                return "RADIUS", (f"{head}RADIUS, {RADIUS_CODES.get(radius.code, radius.code)}, id {radius.ident}"
                                  + (f", user {user}" if user else "") + inside)
            if CONTROL_PORT in (udp.sport, udp.dport):
                control = Capwap.decode(udp.payload)
                return "CAPWAP", f"{head}CAPWAP, {CAPWAP_NAMES.get(control.kind, control.kind)}, seq {control.seq}"
            if DATA_PORT in (udp.sport, udp.dport):
                return "CAPWAP", f"{head}CAPWAP data: {describe(unload(udp.payload)[0])[1]}"
            if SIP_PORT in (udp.sport, udp.dport):
                return "SIP", f"{head}SIP: {SipMessage.decode(udp.payload).start}"
            if 69 in (udp.sport, udp.dport) and udp.payload[:2] == b"\0\1":
                return "TFTP", f"{head}TFTP, read {udp.payload[2:].split(bytes(1))[0].decode('latin-1')}"
            vpn = _describe_vpn(udp.payload, {udp.sport, udp.dport})
            if vpn:
                return vpn[0], head + vpn[1]
            if NTP_PORT in (udp.sport, udp.dport):
                ntp = Ntp.decode(udp.payload)
                kind = {CLIENT: "Client", SERVER: "Server"}.get(ntp.mode, f"mode {ntp.mode}")
                return "NTP", f"{head}NTPv4, {kind}, stratum {ntp.stratum}"
            if udp.dport == SYSLOG_PORT:
                log = SyslogMessage.decode(udp.payload)
                return "SYSLOG", f"{head}SYSLOG {log.facility_name}.{SHORT[log.severity]}: {log.text}"
            if {SNMP_PORT, TRAP_PORT} & {udp.sport, udp.dport}:
                snmp = Snmp.decode(udp.payload)
                names = " ".join(label(n) for n, _ in snmp.bindings[:4]) + " ..." * (len(snmp.bindings) > 4)
                return "SNMP", f"{head}C={snmp.community} {PDUS[snmp.pdu]} {names}"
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
        if tcp.payload and BGP_PORT in (tcp.sport, tcp.dport):
            return "BGP", f"{name} {ip.src}.{tcp.sport} > {ip.dst}.{tcp.dport}: BGP, {_describe_bgp(tcp.payload)}"
        inside = _describe_data(tcp) if tcp.payload else None
        return inside[0] if inside else "TCP", (
            f"{name} {ip.src}.{tcp.sport} > {ip.dst}.{tcp.dport}: Flags [{tcp.flag_text}], "
            f"seq {tcp.seq}{ack}, win {tcp.window}, length {len(tcp.payload)}" + (f": {inside[1]}" if inside else ""))
    if ip.proto == ospf.OSPF and ip.src.version == 6:
        newer = ospf3.OspfPacket3.decode(ip.payload, ip.src, ip.dst)
        return "OSPF", f"{head}OSPFv3, {_describe_ospf(newer.message)}, router {newer.router}, area {newer.area}"
    if ip.proto == ospf.OSPF:
        packet = ospf.OspfPacket.decode(ip.payload)
        return "OSPF", f"{head}OSPFv2, {_describe_ospf(packet.message)}, router {packet.router}, area {packet.area}"
    if ip.proto == VRRP:
        vrrp = VrrpMessage.decode(ip.payload)
        return "VRRP", f"{head}VRRPv2, Advertisement, vrid {vrrp.group}, prio {vrrp.priority}, addrs {vrrp.ip}"
    if ip.proto == GRE:
        gre = GrePacket.decode(ip.payload)
        kind = {ETH_IPV4: IPv4, ETH_IPV6: IPv6}.get(gre.proto)
        inside = _describe_ip(kind.decode(gre.payload))[1] if kind else \
            f"protocol 0x{gre.proto:04x}" if gre.proto else "keepalive"
        return "GRE", f"{head}GREv0, length {len(ip.payload)}: {inside}"
    if ip.proto == ESP:
        return "ESP", head + _describe_esp(ip.payload)
    return name, f"{head}protocol {ip.proto}, length {len(ip.payload)}"


def _describe_data(tcp: TcpSegment) -> "tuple[str, str] | None":
    """What starts in a segment, if it is something known. The rest of a long message is plain TCP."""
    data, ports = tcp.payload, {tcp.sport, tcp.dport}
    line = data[:200].split(b"\r\n")[0]
    if re.match(rb"HTTP/1\.[01] \d{3}|[A-Z]{3,7} \S+ HTTP/1\.[01]$", line):
        return "HTTP", "HTTP: " + line.decode("latin-1")
    if data[:1] in (b"\x14", b"\x15", b"\x16", b"\x17") and data[1:2] == b"\3" and len(data) > 5:
        return "TLS", "TLS: " + _describe_tls(data)
    try:
        if ports & {NFS_PORT, MOUNT_PORT, PORTMAP_PORT} and len(data) > 12 and data[0] & 0x80:
            message = read_rpc(data[4:].ljust(int.from_bytes(data[1:4], "big"), b"\0"))
            if isinstance(message, RpcReply):
                return "NFS", f"NFS reply xid {message.ident}"
            program = {NFS: "NFS", MOUNT: "mount", PORTMAP: "portmap"}.get(message.program, message.program)
            what = NFS_CALLS.get(message.procedure, message.procedure) if message.program == NFS else \
                f"call {message.procedure}"
            return "NFS", f"{program} {what} xid {message.ident}"
        if ISCSI_PORT in ports and len(data) >= 48 and data[0] & 0x3F in ISCSI_NAMES:
            return "ISCSI", f"iSCSI {ISCSI_NAMES[data[0] & 0x3F]}"
    except PacketError:
        pass
    return None


def _describe_tls(data: bytes) -> str:
    """The records that start in this segment. Only the first few messages can be read by others."""
    out, at = [], 0
    while at + 5 < len(data) and data[at] in TLS_RECORDS and data[at + 1] == 3:
        kind = data[at]
        what = TLS_RECORDS[kind]
        if kind == 22:
            what = {1: "Client Hello", 2: "Server Hello"}.get(data[at + 5], what)
            if data[at + 5] == 1:
                what += f" ({name})" if (name := server_name(data[at:])) else ""
        if what not in out:
            out.append(what)
        at += 5 + int.from_bytes(data[at + 3:at + 5], "big")
    return ", ".join(out)


def _describe_ospf(message: "ospf.Message") -> str:
    if isinstance(message, (ospf.Hello, ospf3.Hello3)):
        return f"Hello, DR {message.dr}, BDR {message.bdr}, {len(message.neighbors)} neighbours"
    if isinstance(message, (ospf.Description, ospf3.Description3)):
        marks = ", ".join(m for m, on in (("I", message.init), ("M", message.more), ("MS", message.master)) if on)
        return f"Database Description, seq {message.seq}, flags [{marks or 'none'}], {len(message.headers)} headers"
    if isinstance(message, (ospf.Request, ospf3.Request3)):
        return f"LS-Request, {len(message.keys)} wanted"
    if isinstance(message, (ospf.Update, ospf3.Update3)):
        return "LS-Update, " + ", ".join(f"{(ospf3 if isinstance(a, ospf3.Lsa3) else ospf).LSA_NAMES.get(a.kind, a.kind)} {a.id} from {a.router}" for a in message.lsas)
    return f"LS-Ack, {len(message.headers)} headers"


def _describe_bgp(data: bytes) -> str:
    """The whole messages in one segment."""
    out, buffer = [], bytearray(data)
    try:
        while (raw := bgp.split(buffer)) is not None:
            message = bgp.decode(raw)
            if isinstance(message, bgp.Update):
                parts = [f"withdraw {', '.join(map(str, message.withdrawn))}"] if message.withdrawn else []
                if message.networks:
                    path = " ".join(map(str, message.attributes.path)) or "local"
                    parts.append(
                        f"{', '.join(map(str, message.networks))} by {message.next_hop6 or message.attributes.next_hop} path {path}"
                    )
                out.append("Update, " + "; ".join(parts))
            elif isinstance(message, bgp.Open):
                out.append(f"Open, AS {message.asn}, hold {message.hold}s, id {message.id}")
            elif isinstance(message, bgp.Notification):
                out.append(f"Notification, {message.text}")
            else:
                out.append("Keepalive")
    except PacketError:
        pass
    return " | ".join(out) or f"part of a message, length {len(data)}"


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


def _link_type(raw: bytes) -> int:
    """The number that recordings use for a sort of cable: Ethernet, Cisco's HDLC or PPP."""
    return (104 if raw[:2] == HDLC_START else 50) if is_serial(raw) else 1


def _without_crc(raw: bytes) -> bytes:
    return raw[:-2] if is_serial(raw) else raw[:-4]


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
        self._keep(CapturedFrame(event.time, event.device, event.interface, event.raw))

    def _keep(self, frame: CapturedFrame) -> None:
        if isinstance(self._only, str):
            names = self._only.upper().split(",")
            wanted = frame.protocol in names or "TCP" in names and frame.protocol in ("HTTP", "TLS", "NFS", "ISCSI")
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
        """A classic pcap file with nanosecond timestamps. The CRC is left off, as in real captures.

        A file of that kind holds one sort of cable. When serial lines and Ethernet are mixed, the newer pcapng
        format is used, which Wireshark and tcpdump recognise by themselves.
        """
        sorts = sorted({_link_type(f.raw) for f in self.frames}) or [1]
        if len(sorts) > 1:
            return self._to_pcapng(sorts)
        out = [struct.pack("<IHHiIII", 0xA1B23C4D, 2, 4, 0, 0, 262144, sorts[0])]
        for frame in self.frames:
            data, ns = _without_crc(frame.raw), round(frame.time * 1e9)
            out.append(struct.pack("<IIII", ns // 10**9, ns % 10**9, len(data), len(data)) + data)
        return b"".join(out)

    def _to_pcapng(self, sorts: "list[int]") -> bytes:
        def block(kind: int, body: bytes) -> bytes:
            body += bytes(-len(body) % 4)
            size = struct.pack("<I", len(body) + 12)
            return struct.pack("<I", kind) + size + body + size
        out = [block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))]
        out += [block(1, struct.pack("<HHI", sort, 0, 262144) + struct.pack("<HHB3xHH", 9, 1, 9, 0, 0))
                for sort in sorts]
        for frame in self.frames:
            data, ns = _without_crc(frame.raw), round(frame.time * 1e9)
            out.append(block(6, struct.pack("<IIIII", sorts.index(_link_type(frame.raw)), ns >> 32, ns & 0xFFFFFFFF,
                                            len(data), len(data)) + data))
        return b"".join(out)

    def save(self, path: "str | Path") -> Path:
        """Write a .pcap that Wireshark and tcpdump can open."""
        path = Path(path)
        path.write_bytes(self.to_pcap())
        return path
