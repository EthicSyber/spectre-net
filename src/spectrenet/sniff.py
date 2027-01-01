"""What tcpdump does: describe frames in its words, and pick them with its filters.

What everyday conversations look like is compared with the real program. Rarer protocols get shorter words.
"""
from __future__ import annotations

import re
import struct
import zlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Iterator

from .addresses import Mac, is_any, to_any, to_any_network
from .capture import describe
from .errors import ConfigurationError, MalformedPacketError, PacketError
from .packets import (ETH_ARP, ETH_IPV4, ETH_IPV6, ICMP, ICMP6, TCP, UDP, Arp, DnsMessage, Icmp, Icmp6, IPv4, IPv6, TcpSegment,
                      UdpDatagram)
from .packets.dhcp6 import KINDS6
from .packets.gateways import VRRP
from .packets.ipv6 import NeighborMessage
from .packets.ospf import OSPF
from .packets.radius import CODES as RADIUS_CODES
from .packets.syslog import SHORT, SyslogMessage
from .port_names import port_name

ETH_VLAN, ETH_LLDP_TYPE, ETH_EAPOL = 0x8100, 0x88CC, 0x888E
RCODES = {1: " FormErr", 2: " ServFail", 3: " NXDomain", 4: " NotImp", 5: " Refused"}
OSPF_KINDS = {1: "Hello", 2: "Database Description", 3: "LS-Request", 4: "LS-Update", 5: "LS-Ack"}
RATE = {b"GET", b"POST", b"HEAD", b"PUT", b"DELETE", b"OPTIONS", b"CONNECT"}
KINDS6_SHORT = {1: "solicit", 2: "advertise", 3: "request", 4: "confirm", 5: "renew", 6: "rebind", 7: "reply", 8: "release", 9: "decline",
                11: "inf-req", 12: "relay-fwd", 13: "relay-reply"}


@dataclass
class Frame:
    """One recorded frame, without its checksum, taken apart as far as filters need it."""

    time: float
    data: bytes

    def __post_init__(self) -> None:
        d = self.data
        self.dst, self.src = d[:6], d[6:12]
        self.kind, self.vlans, at = int.from_bytes(d[12:14], "big"), [], 14
        while self.kind == ETH_VLAN:
            self.vlans.append(int.from_bytes(d[at:at + 2], "big"))
            self.kind, at = int.from_bytes(d[at + 2:at + 4], "big"), at + 4
        self.inside = d[at:]
        self.ip: Any = None
        self.ports: "tuple[int, int] | None" = None
        try:
            if self.kind in (ETH_IPV4, ETH_IPV6):
                self.ip = (IPv4 if self.kind == ETH_IPV4 else IPv6).decode(self.inside)
                if self.ip.proto in (TCP, UDP) and not self.ip.offset and len(self.ip.payload) >= 4:
                    self.ports = struct.unpack("!HH", self.ip.payload[:4])
        except PacketError:
            pass

    @property
    def addresses(self) -> "tuple[Any, Any]":
        if self.ip:
            return self.ip.src, self.ip.dst
        if self.kind == ETH_ARP:
            try:
                arp = Arp.decode(self.inside)
                return arp.sender_ip, arp.target_ip
            except PacketError:
                pass
        return None, None


def read_pcap(data: bytes) -> "list[Frame]":
    """The frames in a recording, in the classic format."""
    marks = {0xA1B2C3D4: 1e6, 0xA1B23C4D: 1e9}
    for order in "<>":
        scale = marks.get(struct.unpack(order + "I", data[:4])[0]) if len(data) >= 24 else None
        if scale:
            break
    else:
        raise MalformedPacketError("unknown file format")
    if struct.unpack(order + "I", data[20:24])[0] != 1:
        raise MalformedPacketError("only recordings of Ethernet can be read")
    out, at = [], 24
    while at + 16 <= len(data):
        seconds, part, size, _ = struct.unpack(order + "IIII", data[at:at + 16])
        out.append(Frame(seconds + part / scale, data[at + 16:at + 16 + size]))
        at += 16 + size
    return out


def write_pcap(frames: "list[Frame]") -> bytes:
    out = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1)]
    for f in frames:
        micro = round(f.time * 1e6)
        out.append(struct.pack("<IIII", micro // 10**6, micro % 10**6, len(f.data), len(f.data)) + f.data)
    return b"".join(out)


@dataclass
class Style:
    """The options that change how a line looks."""

    names: "Callable[[Any], str] | None" = None  # a name for an address, unless -n was given
    time: str = ""  # one t for each -t
    link: bool = False  # -e
    quick: bool = False  # -q
    loud: int = 0  # -v
    absolute: bool = False  # -S
    dump: str = ""  # x, X or A
    _seen: "dict[Any, list[int]]" = field(default_factory=dict)
    _last: "float | None" = None

    def show(self, frame: Frame) -> str:
        text = self._time(frame.time) + self._link(frame)
        try:
            body = self._ethernet(frame)
        except PacketError as exc:
            body = f"[|{exc}]"
        return text + body + self._dump(frame)

    def _time(self, when: float) -> str:
        when = int(when * 1e6 + 1e-3) / 1e6 + 1e-9  # cut off, not rounded
        last, self._last = self._last, when
        if self.time == "t":
            return ""
        if self.time == "tt":
            return f"{when:.6f} "
        if self.time in ("ttt", "ttttt"):
            when = when - (last if last is not None else when)
            if self.time == "ttttt":
                self._last = last if last is not None else self._last
            return f" {datetime.fromtimestamp(when, timezone.utc):%H:%M:%S.%f} "
        return f"{datetime.fromtimestamp(when, timezone.utc):{'%Y-%m-%d ' if self.time else ''}%H:%M:%S.%f} "

    def _link(self, f: Frame) -> str:
        if not self.link:
            return ""
        src, dst, size = str(Mac(f.src)), str(Mac(f.dst)), len(f.data)
        dst = "Broadcast" if dst == "ff:ff:ff:ff:ff:ff" and self.names else dst
        kind = int.from_bytes(f.data[12:14], "big")
        if kind < 1536:
            return f"{src} > {dst}, 802.3, length {kind}: " + _llc(f.data[14:22], kind)
        names = {ETH_IPV4: "IPv4", ETH_IPV6: "IPv6", ETH_ARP: "ARP", ETH_VLAN: "802.1Q", ETH_LLDP_TYPE: "LLDP",
                 ETH_EAPOL: "EAPOL"}

        def shown(number: int) -> str:
            return f"ethertype {names.get(number, 'Unknown')} (0x{number:04x})"
        out = f"{src} > {dst}, {shown(kind)}, length {size}: "
        for n, tag in enumerate(f.vlans):
            last = n == len(f.vlans) - 1
            out += f"vlan {tag & 4095}, p {tag >> 13}, " + (shown(f.kind) + ", " if last and f.kind >= 1536 else "" if last else
                                                           shown(ETH_VLAN) + ", ")
        if f.kind < 1536:
            out += "802.3" + _llc(f.inside, f.kind)
        return out

    def _ethernet(self, f: Frame) -> str:
        name = "" if self.link else None
        if f.kind == ETH_ARP:
            return (("ARP, " if name is None else "") + ("Ethernet (len 6), IPv4 (len 4), " if self.loud else "")
                    + self._arp(f) + f", length {len(f.inside)}")
        if f.ip:
            return (("IP6 " if f.ip.src.version == 6 else "IP ") if name is None else "") + self._ip(f.ip)
        if f.kind == ETH_EAPOL and len(f.inside) >= 4:
            return self._login(f.inside)
        if f.kind == ETH_LLDP_TYPE:
            return f"LLDP, length {len(f.inside)}" + _lldp(f.inside)
        if f.kind < 1536:
            return _spanning(f.inside[:f.kind]) or _cisco(f.inside[:f.kind]) or describe(_with_crc(f.data))[1]
        return describe(_with_crc(f.data))[1]

    def _login(self, data: bytes) -> str:
        version, kind, size = data[0], data[1], int.from_bytes(data[2:4], "big")
        words = {0: "EAP packet", 1: "EAPOL start", 2: "EAPOL logoff", 3: "EAPOL key"}
        out = f"{words.get(kind, 'unknown')} ({kind}) v{version}, len {size}"
        if kind or not self.loud or size < 4 or len(data) < 4 + size:
            return out
        code, ident, length = data[4], data[5], int.from_bytes(data[6:8], "big")
        out += f", {({1: 'Request', 2: 'Response', 3: 'Success', 4: 'Failure'}).get(code, 'unknown')} ({code}), id {ident}, len {length}"
        if code in (1, 2) and size > 4:
            what = {1: "Identity", 3: "Nak", 4: "MD5-challenge"}.get(data[8], "unknown")
            name = data[9:4 + size].decode("latin-1") if data[8] == 1 else ""
            out += f"\n\t\t Type {what} ({data[8]})" + (f", Identity: {name}" if name else "")
        return out

    def _name(self, ip: Any) -> str:
        return self.names(ip) if self.names else str(ip)

    def _arp(self, f: Frame) -> str:
        arp = Arp.decode(f.inside)
        if arp.op == 1:
            return f"Request who-has {self._name(arp.target_ip)} tell {self._name(arp.sender_ip)}"
        return f"Reply {self._name(arp.sender_ip)} is-at {arp.sender_mac}"

    def _ip(self, ip: Any) -> str:
        src, dst = self._name(ip.src), self._name(ip.dst)
        head = ""
        if self.loud and ip.src.version == 4:
            flags = "DF" if ip.dont_fragment else "+" if ip.more_fragments else "none"
            proto = {ICMP: "ICMP", TCP: "TCP", UDP: "UDP", OSPF: "OSPF", VRRP: "VRRP"}.get(ip.proto, "unknown")
            size = len(ip.payload) + 20
            head = (f"(tos 0x{ip.dscp << 2:x}, ttl {ip.ttl}, id {ip.ident}, offset {ip.offset}, flags [{flags}], proto {proto} "
                    f"({ip.proto}), length {size})\n    ")
        elif self.loud:
            proto = {ICMP6: "ICMPv6", TCP: "TCP", UDP: "UDP", OSPF: "OSPF"}.get(ip.proto, "unknown")
            head = f"(hlim {ip.ttl}, next-header {proto} ({ip.proto}) payload length: {len(ip.payload)}) "
        if ip.offset:
            return f"{head}{src} > {dst}: " + {UDP: "udp", TCP: "tcp", ICMP: "icmp", ICMP6: "icmp6"}.get(ip.proto, f"ip-proto-{ip.proto}")
        if ip.proto == TCP:
            return head + self._tcp(ip, src, dst)
        if ip.proto == UDP:
            return head + self._udp(ip, src, dst)
        if ip.proto == ICMP:
            return f"{head}{src} > {dst}: {self._icmp(ip)}"
        if ip.proto == ICMP6:
            return f"{head}{src} > {dst}: {'[icmp6 sum ok] ' * bool(self.loud)}ICMP6, {self._icmp6(ip)}"
        if ip.proto == OSPF and len(ip.payload) > 1:
            return f"{head}{src} > {dst}: OSPFv{ip.payload[0]}, {OSPF_KINDS.get(ip.payload[1], 'unknown')}, length {len(ip.payload)}"
        if ip.proto == VRRP and ip.payload[:1] == b"\x21":
            p = ip.payload
            return f"{head}{src} > {dst}: VRRPv2, Advertisement, vrid {p[1]}, prio {p[2]}, authtype none, intvl {p[5]}s, length {len(p)}"
        return head + describe(_framed(ip))[1].partition(" ")[2]

    def _end(self, name: str, port: int, proto: str) -> str:
        return f"{name}.{port_name(port, proto) if self.names else port}"

    def _tcp(self, ip: Any, src: str, dst: str) -> str:
        t = TcpSegment.decode(ip.payload, ip.src, ip.dst)
        head = f"{self._end(src, t.sport, 'tcp')} > {self._end(dst, t.dport, 'tcp')}: "
        size = len(t.payload)
        if self.quick:
            return f"{head}tcp {size}"
        seq, ack, flags = t.seq, t.ack, t.flags
        if flags & t.ACK and not self.absolute:
            key, back = (ip.src, t.sport, ip.dst, t.dport), (ip.dst, t.dport, ip.src, t.sport)
            known, turned = (self._seen[key], False) if key in self._seen else (self._seen.get(back), True)
            if known is None or flags & t.SYN:
                if known is None:
                    known, turned = self._seen.setdefault(key, [0, 0]), False
                mine, theirs = (1, 0) if turned else (0, 1)
                known[mine], known[theirs] = seq, ack - 1
            else:
                mine, theirs = (1, 0) if turned else (0, 1)
                seq, ack = (seq - known[mine]) & 0xFFFFFFFF, (ack - known[theirs]) & 0xFFFFFFFF
        marks = "".join(c for bit, c in ((t.FIN, "F"), (t.SYN, "S"), (t.RST, "R"), (t.PSH, "P")) if flags & bit) + "." * bool(
            flags & t.ACK)
        out = [f"{head}Flags [{marks or 'none'}]"]
        if self.loud:
            out.append(f"cksum 0x{int.from_bytes(ip.payload[16:18], 'big'):04x} (correct)")
        if size or flags & (t.SYN | t.FIN | t.RST):
            out.append(f"seq {seq}:{(seq + size) & 0xFFFFFFFF}" if size else f"seq {seq}")
        if flags & t.ACK:
            out.append(f"ack {ack}")
        out.append(f"win {t.window}")
        start = (ip.payload[12] >> 4) * 4
        options = _tcp_options(ip.payload[20:start])
        if options:
            out.append(f"options [{','.join(options)}]")
        return ", ".join([*out, f"length {size}"]) + (_tcp_data(t) if size else "")

    def _udp(self, ip: Any, src: str, dst: str) -> str:
        u = UdpDatagram.decode(ip.payload, ip.src, ip.dst)
        data, size = u.payload, len(u.payload)
        head, ports = f"{self._end(src, u.sport, 'udp')} > {self._end(dst, u.dport, 'udp')}: ", {u.sport, u.dport}
        if self.quick:
            return f"{head}UDP, length {size}"
        if self.loud and ports & {53, 123, 69, 161, 162, 1985}:
            head += "[udp sum ok] "
        try:
            if 53 in ports:
                return head + _dns(data, self.loud)
            if ports & {67, 68} and size > 240:
                if data[0] == 1:
                    return f"{head}BOOTP/DHCP, Request from {Mac(data[28:34])}, length {size}"
                return f"{head}BOOTP/DHCP, Reply, length {size}"
            if ports & {546, 547}:
                return f"{head}dhcp6 {_dhcp6(data)}"
            if 123 in ports and size >= 48:
                kind = {1: "symmetric active", 2: "symmetric passive", 3: "Client", 4: "Server", 5: "Broadcast"}
                return f"{head}NTPv{data[0] >> 3 & 7}, {kind.get(data[0] & 7, 'Reserved')}, length {size}"
            if 1985 in ports and size >= 20:
                op = {0: "hello", 1: "coup", 2: "resign"}.get(data[1], "unknown")
                state = {0: "initial", 1: "learn", 2: "listen", 4: "speak", 8: "standby", 16: "active"}.get(data[2], "unknown")
                return f"{head}HSRPv{data[0]}-{op} {size}: state={state} group={data[6]} addr={'.'.join(map(str, data[16:20]))}"
            if ports & {1812, 1645, 1813} and size >= 20:
                return f"{head}RADIUS, {RADIUS_CODES.get(data[0], 'Unknown')} ({data[0]}), id: 0x{data[1]:02x} length: {size}"
            if 514 in ports:
                log = SyslogMessage.decode(data)
                return f"{head}SYSLOG {log.facility_name}.{SHORT[log.severity]}, length: {size}"
            if 5060 in ports:
                return head + "SIP: " + data.partition(b"\r\n")[0].decode("latin-1")
            if 69 in ports and data[:1] == b"\0" and data[1:2] in b"\1\2":
                name, mode = data[2:].split(b"\0")[:2]
                return f"{head}TFTP, length {size}, {'RRQ' if data[1] == 1 else 'WRQ'} \"{name.decode('latin-1')}\" {mode.decode('latin-1')}"
            if ports & {161, 162, 500, 4500, 5246, 5247}:
                return head + describe(_framed(ip))[1].partition(": ")[2]
        except (PacketError, IndexError, ValueError):
            pass
        return f"{head}UDP, length {size}"

    def _icmp(self, ip: Any) -> str:
        icmp = Icmp.decode(ip.payload)
        size = len(ip.payload)
        if icmp.type in (0, 8):
            return f"ICMP echo {'request' if icmp.type else 'reply'}, id {icmp.ident}, seq {icmp.seq}, length {size}"
        if icmp.type == 11:
            return f"ICMP {'ip reassembly time exceeded' if icmp.code else 'time exceeded in-transit'}, length {size}"
        if icmp.type == 3:
            about = IPv4.decode(icmp.payload, quoted=True)
            dst, port = self._name(about.dst), int.from_bytes(about.payload[2:4], "big")
            proto = {TCP: "tcp", UDP: "udp"}.get(about.proto, str(about.proto))
            number = port_name(port, proto) if self.names else port
            what = {0: f"net {dst} unreachable", 1: f"host {dst} unreachable", 2: f"{dst} protocol {about.proto} unreachable",
                    3: f"{dst} {proto} port {number} unreachable",
                    4: f"{dst} unreachable - need to frag (mtu {int.from_bytes(ip.payload[6:8], 'big')})",
                    9: f"net {dst} unreachable - admin prohibited", 10: f"host {dst} unreachable - admin prohibited",
                    13: f"{dst} unreachable - admin prohibited filter"}.get(icmp.code, f"{dst} unreachable - #{icmp.code}")
            return f"ICMP {what}, length {size}"
        if icmp.type == 5:
            return f"ICMP redirect {dst_of(ip)} to host {'.'.join(map(str, ip.payload[4:8]))}, length {size}"
        return f"ICMP {icmp.text.lower()}, length {size}"

    def _icmp6(self, ip: Any) -> str:
        icmp, size = Icmp6.decode(ip.payload, ip.src, ip.dst), len(ip.payload)
        if icmp.type in (128, 129):
            return f"echo {'request' if icmp.type == 128 else 'reply'}, id {icmp.ident}, seq {icmp.seq}, length {size}"
        if icmp.type in (133, 134):
            return f"router {'solicitation' if icmp.type == 133 else 'advertisement'}, length {size}"
        if icmp.type in (135, 136):
            message = NeighborMessage.read(icmp)
            what = "advertisement, tgt is" if message.advert else "solicitation, who has"
            return f"neighbor {what} {self._name(message.target)}, length {size}"
        if icmp.type == 3:
            return f"time exceeded in-transit, length {size}"
        if icmp.type == 2:
            return f"packet too big, mtu {icmp.mtu}, length {size}"
        if icmp.type == 1:
            about = IPv6.decode(icmp.payload, quoted=True)
            port = int.from_bytes(about.payload[2:4], "big")
            proto = {TCP: "tcp", UDP: "udp"}.get(about.proto, "")
            dst = self._name(about.dst)
            what = {0: f"unreachable route {dst}", 1: f"unreachable prohibited {dst}", 3: f"unreachable address {dst}",
                    4: f"{dst} {proto} port {port_name(port, proto) if self.names else port}"}
            return ("destination unreachable, " + what.get(icmp.code, dst) if icmp.code != 4 else
                    f"destination unreachable, unreachable port, {what[4]}") + f", length {size}"
        return f"{icmp.text.lower()}, length {size}"

    def _dump(self, f: Frame) -> str:
        if not self.dump:
            return ""
        data = f.inside if f.kind >= 1536 else f.inside[8 if f.inside[:1] == b"\xaa" else 3:]
        if self.dump == "A":
            return "\n" + "".join(chr(b) if 32 <= b < 127 or b in (9, 10, 13) else "." for b in data)
        out = []
        for at in range(0, len(data), 16):
            part = data[at:at + 16]
            words = " ".join(part[i:i + 2].hex() for i in range(0, len(part), 2))
            text = "".join(chr(b) if 32 < b < 127 else "." for b in part)
            out.append(f"\n\t0x{at:04x}:  {words:<39}  {text}" if self.dump == "X" else f"\n\t0x{at:04x}:  {words}")
        return "".join(out)


def dst_of(ip: Any) -> str:
    return ".".join(map(str, ip.payload[24:28]))


def _with_crc(data: bytes) -> bytes:
    return data + struct.pack("<I", zlib.crc32(data))


def _framed(ip: Any) -> bytes:
    """An IP packet on its own, for what describes whole frames."""
    kind = ETH_IPV6 if ip.src.version == 6 else ETH_IPV4
    return _with_crc((bytes(12) + kind.to_bytes(2, "big") + ip.encode()).ljust(60, b"\0"))


def _llc(data: bytes, size: int) -> str:
    saps = {0xAA: "SNAP", 0x42: "STP", 0: "Null", 0xFE: "ISO"}
    to, by = data[0], data[1]
    out = (f"LLC, dsap {saps.get(to & 0xFE, 'Unknown')} (0x{to & 0xFE:02x}) {'Group' if to & 1 else 'Individual'}, "
           f"ssap {saps.get(by & 0xFE, 'Unknown')} (0x{by & 0xFE:02x}) {'Response' if by & 1 else 'Command'}, ctrl 0x{data[2]:02x}: ")
    if to == 0xAA:
        who, pid = int.from_bytes(data[3:6], "big"), int.from_bytes(data[6:8], "big")
        name = {0xC: "Cisco", 0: "Ethernet"}.get(who, "Unknown")
        kind = {0x2000: "CDP", 0x10B: "PVST"}.get(pid, "Unknown")
        out += f"oui {name} (0x{who:06x}), pid {kind} (0x{pid:04x}), length {size - 8}: "
    return out


def _cisco(data: bytes) -> str:
    if data[3:8] != b"\0\0\x0c\x20\0" or len(data) < 16:
        return ""
    name = data[16:12 + int.from_bytes(data[14:16], "big")] if data[12:14] == b"\0\1" else b""
    return f"CDPv{data[8]}, ttl: {data[9]}s, Device-ID '{name.decode('latin-1')}', length {len(data) - 8}"


def _spanning(data: bytes) -> str:
    start = 3 if data[:2] == b"\x42\x42" else 8 if data[3:8] == b"\0\0\x0c\x01\x0b" else 0
    if not start:
        return ""
    b = data[start:]
    rapid, size = b[2] == 2, len(b)
    if b[3] == 0x80:
        return "STP 802.1d, Topology Change, length " + str(size)
    flags = b[4]
    bridge = f"{b[17:19].hex()}.{':'.join(f'{x:02x}' for x in b[19:25])}.{b[25:27].hex()}"
    if not rapid:
        marks = [t for bit, t in ((1, "Topology change"), (128, "Topology change ACK")) if flags & bit]
        return f"STP 802.1d, Config, Flags [{', '.join(marks) or 'none'}], bridge-id {bridge}, length {size}"
    marks = [t for bit, t in ((1, "Topology change"), (2, "Proposal"), (16, "Learn"), (32, "Forward"), (64, "Agreement"),
                              (128, "Topology change ACK")) if flags & bit]
    return f"STP 802.1w, Rapid STP, Flags [{', '.join(marks) or 'none'}], bridge-id {bridge}, length {size}"


def _lldp(data: bytes) -> str:
    """The system name is all that a line without -v shows."""
    at = 0
    while at + 2 <= len(data):
        head = int.from_bytes(data[at:at + 2], "big")
        kind, size = head >> 9, head & 511
        if kind == 5:
            return ": " + data[at + 2:at + 2 + size].decode("latin-1")
        if not kind:
            break
        at += 2 + size
    return ""


def _tcp_options(data: bytes) -> "list[str]":
    out, at = [], 0
    while at < len(data):
        kind = data[at]
        if kind == 0:
            out.append("eol")
            break
        if kind == 1:
            out.append("nop")
            at += 1
            continue
        size = max(data[at + 1], 2) if at + 1 < len(data) else 2
        value = data[at + 2:at + size]
        if kind == 2:
            out.append(f"mss {int.from_bytes(value, 'big')}")
        elif kind == 3:
            out.append(f"wscale {value[0]}")
        elif kind == 4:
            out.append("sackOK")
        elif kind == 5:
            blocks = [value[i:i + 8] for i in range(0, len(value), 8)]
            out.append(f"sack {len(blocks)} " + "".join(
                f"{{{int.from_bytes(b[:4], 'big')}:{int.from_bytes(b[4:], 'big')}}}" for b in blocks))
        elif kind == 8:
            out.append(f"TS val {int.from_bytes(value[:4], 'big')} ecr {int.from_bytes(value[4:], 'big')}")
        else:
            out.append(f"unknown-{kind}")
        at += size
    return out


def _tcp_data(t: TcpSegment) -> str:
    ports, line = {t.sport, t.dport}, t.payload[:300].partition(b"\r\n")[0]
    if ports & {80, 8080, 3128}:
        if line.startswith(b"HTTP/") or line.split(b" ")[0] in RATE:
            return ": HTTP: " + line.decode("latin-1")
        return ": HTTP"
    if 179 in ports:
        return ": BGP"
    if 53 in ports and len(t.payload) > 14:
        return " " + _dns(t.payload[2:], 0)
    return ""


def _dns(data: bytes, loud: int) -> str:
    message = DnsMessage.decode(data)
    flags, size = int.from_bytes(data[2:4], "big"), len(data)
    counts = [int.from_bytes(data[i:i + 2], "big") for i in (6, 8, 10)]
    question = f"{message.question.type}? {message.question.name.rstrip('.')}."
    if not message.response:
        more = f" [{counts[2]}au]" if counts[2] else ""
        return f"{message.ident}{'+' if flags & 0x100 else ''}{more} {question} ({size})"
    marks = "*" * bool(flags & 0x400) + "-" * (not flags & 0x80) + "|" * bool(flags & 0x200) + "$" * bool(flags & 0x20)
    answers = []
    for a in message.answers:
        value = str(a.value)
        if a.type in ("CNAME", "PTR", "NS"):
            value = value.rstrip(".") + "."
        answers.append(f"{a.type} {value}")
    return (f"{message.ident}{RCODES.get(flags & 15, '')}{marks}" + (f" q: {question}" if loud else "")
            + f" {counts[0]}/{counts[1]}/{counts[2]} " + ", ".join(answers) + " " * bool(answers) + f"({size})")


def _dhcp6(data: bytes) -> str:
    return KINDS6_SHORT.get(data[0], KINDS6.get(data[0], "unknown").lower())


# --- filters -------------------------------------------------------------------------------------------
Test = Callable[[Frame], bool]
PROTOCOLS = {"tcp": TCP, "udp": UDP, "icmp": ICMP, "icmp6": ICMP6, "ospf": OSPF, "vrrp": VRRP, "esp": 50, "gre": 47}
FLAGS = {"tcp-fin": 1, "tcp-syn": 2, "tcp-rst": 4, "tcp-push": 8, "tcp-ack": 16, "tcp-urg": 32}


class _Filter:
    """A filter such as "tcp port 80 and not host 10.0.0.1", read from left to right."""

    def __init__(self, text: str, resolve: "Callable[[str], list[Any]]") -> None:
        self.words: "Iterator[str]" = iter(re.findall(r"\w+\[[^\]]+\]|&&|\|\||[()]|!=|==|<=|>=|[!&=<>|]|[^\s()!&|=<>]+", text))
        self.resolve = resolve
        self.word = next(self.words, "")
        self.tagged = False  # only after the word "vlan" do other words look inside frames with a tag
        self.before: "tuple[str, str, str]" = ("", "", "")  # a bare value takes the words of the one before it

    def fail(self) -> ConfigurationError:
        return ConfigurationError("can't parse filter expression: syntax error")

    def take(self) -> str:
        word, self.word = self.word, next(self.words, "")
        if not word:
            raise self.fail()
        return word

    # tcpdump gives "and" and "or" the same rank, from left to right
    def whole(self) -> Test:
        test = self.one()
        while self.word in ("and", "&&", "or", "||"):
            both, one, other = self.take() in ("and", "&&"), test, self.one()
            test = (lambda f, a=one, b=other: a(f) and b(f)) if both else (lambda f, a=one, b=other: a(f) or b(f))
        return test

    def one(self) -> Test:
        if self.word in ("not", "!"):
            self.take()
            inner = self.one()
            return lambda f: not inner(f)
        if self.word == "(":
            self.take()
            inner = self.whole()
            if self.take() != ")":
                raise self.fail()
            return inner
        tagged, before = self.tagged, self.word
        test = self.primitive()
        if before in ("ether", "vlan", "less", "greater", "broadcast", "multicast") or tagged:
            return test
        return lambda f: not f.vlans and test(f)

    def primitive(self) -> Test:
        proto = way = kind = ""
        if self.word in ("ether", "ip", "ip6", "arp", "tcp", "udp", "icmp", "icmp6", "ospf", "vrrp", "esp", "gre", "stp", "lldp"):
            proto = self.take()
            if self.word in ("", "and", "or", "&&", "||", ")"):
                return _protocol(proto)
            if proto in ("ip", "ip6") and self.word == "proto":
                self.take()
                name = self.take().lstrip("\\")
                number = PROTOCOLS.get(name, int(name) if name.isdigit() else -1)
                return lambda f: bool(f.ip) and f.ip.proto == number and _protocol(proto)(f)
        if self.word.startswith(("tcp[", "udp[", "ip[", "icmp[", "ether[")):
            return self.bytes_of()
        if self.word in ("src", "dst"):
            way = self.take()
            if self.word in ("or", "and"):
                joined = self.take()
                if self.take() != "dst":
                    raise self.fail()
                way = f"src {joined} dst"
        if self.word in ("host", "net", "port", "portrange"):
            kind = self.take()
        elif self.word in ("broadcast", "multicast") and not way:
            group = self.take() == "multicast"
            return (lambda f: bool(f.dst[0] & 1)) if group else (lambda f: f.dst == b"\xff" * 6)
        elif self.word == "vlan":
            self.take()
            self.tagged = True
            number = int(self.take()) if self.word.isdigit() else None
            return lambda f: any(number in (None, tag & 4095) for tag in f.vlans)
        elif self.word in ("less", "greater"):
            less, size = self.take() == "less", self.take()
            if not size.isdigit():
                raise self.fail()
            return lambda f: len(f.data) <= int(size) if less else len(f.data) >= int(size)
        elif not proto and not way:
            proto, way, kind = self.before  # "port 80 or 443"
        value = self.take()
        self.before = proto, way, kind or "host"
        if proto == "ether":
            try:
                mac = Mac(value).packed
            except (ValueError, ConfigurationError):
                raise ConfigurationError("can't parse filter expression: invalid Ethernet address") from None
            return _ways(way, lambda f, n: (f.src, f.dst)[n] == mac)
        if kind in ("port", "portrange"):
            low, dash, high = value.partition("-")
            names = {port_name(p, x): p for x in ("udp", "tcp") for p in range(1, 10000) if not port_name(p, x).isdigit()} \
                if not low.isdigit() else {}
            if low in names and not dash:
                low = str(names[low])
            if not low.isdigit() or dash and not high.isdigit() or dash and kind == "port":
                raise ConfigurationError(f"unknown port '{value}'" if kind == "port" else
                                         "can't parse filter expression: illegal port range")
            first, last = int(low), int(high or low)
            test = _ways(way, lambda f, n: f.ports is not None and first <= f.ports[n] <= last)
            return (lambda f: test(f) and _protocol(proto)(f)) if proto else test
        if kind == "net":
            parts = value.split("/")[0].split(".")
            if "/" not in value and ":" not in value:
                value = ".".join(parts + ["0"] * (4 - len(parts))) + f"/{8 * len(parts)}"
            network = to_any_network(value)
            test = _ways(way, lambda f, n: f.addresses[n] is not None and f.addresses[n].version == network.version
                         and f.addresses[n] in network)
        else:
            if not is_any(value) and re.fullmatch(r"[\w.-]+", value) is None:
                raise self.fail()
            ips = [to_any(value)] if is_any(value) else self.resolve(value)
            test = _ways(way, lambda f, n: f.addresses[n] in ips)
        return (lambda f: test(f) and _protocol(proto)(f)) if proto else test

    def bytes_of(self) -> Test:
        """tcp[13] & 2 != 0, or tcp[tcpflags] == tcp-syn."""
        found = re.fullmatch(r"(\w+)\[(\w+)(?::([124]))?\]", self.take())
        if not found:
            raise self.fail()
        proto, where, size = found.group(1), found.group(2), int(found.group(3) or 1)
        offset = 13 if where == "tcpflags" else 0 if where == "icmptype" else int(where, 0) if where[0].isdigit() else -1
        if offset < 0:
            raise self.fail()
        mask = None
        if self.word == "&":
            self.take()
            mask = self.number()
        compare = self.take()
        value = self.number()
        tests = {"=": int.__eq__, "==": int.__eq__, "!=": int.__ne__, ">": int.__gt__, "<": int.__lt__, ">=": int.__ge__, "<=": int.__le__}
        if compare not in tests:
            raise self.fail()

        def test(f: Frame) -> bool:
            if proto == "ether":
                data = f.data
            elif not f.ip or proto != "ip" and f.ip.proto != PROTOCOLS[proto] or f.ip.src.version != 4:
                return False
            else:
                data = f.inside if proto == "ip" else f.ip.payload
            part = data[offset:offset + size]
            return len(part) == size and tests[compare](int.from_bytes(part, "big") & (mask if mask is not None else -1), value)
        return test

    def number(self) -> int:
        if self.word == "(":
            self.take()
            out = self.number()
            if self.take() != ")":
                raise self.fail()
            return out
        name = self.take()
        try:
            out = FLAGS[name] if name in FLAGS else int(name, 0)
        except ValueError:
            raise self.fail() from None
        if self.word == "|":
            self.take()
            out |= self.number()
        return out


def _ways(way: str, test: "Callable[[Frame, int], bool]") -> Test:
    if way in ("src", "dst"):
        return lambda f: test(f, way == "dst")
    if way == "src and dst":
        return lambda f: test(f, 0) and test(f, 1)
    return lambda f: test(f, 0) or test(f, 1)


def _protocol(name: str) -> Test:
    if name == "arp":
        return lambda f: f.kind == ETH_ARP
    if name in ("ip", "ip6"):
        return lambda f: f.kind == (ETH_IPV4 if name == "ip" else ETH_IPV6)
    if name == "stp":
        return lambda f: f.kind < 1536 and f.inside[:2] == b"\x42\x42"
    if name == "lldp":
        return lambda f: f.kind == ETH_LLDP_TYPE
    if name == "ether":
        return lambda f: True
    return lambda f: bool(f.ip) and f.ip.proto == PROTOCOLS[name]


def read_filter(text: str, resolve: "Callable[[str], list[Any]]") -> Test:
    """Turn a filter into a test. ``resolve`` finds the addresses of a name."""
    if not text.strip():
        return lambda f: True
    reader = _Filter(text, resolve)
    test = reader.whole()
    if reader.word:
        raise reader.fail()
    return test
