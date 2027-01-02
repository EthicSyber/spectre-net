"""Layer 3: ARP, forwarding, fragmentation, ICMP and UDP. IPv6 packets go to its partner in ``stack6``."""
from __future__ import annotations

from dataclasses import dataclass, replace
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from typing import TYPE_CHECKING, Any, Callable

from .addresses import (BROADCAST_MAC, IP, LIMITED_BROADCAST, UNSPECIFIED, Mac, group_mac, to_host_interface,
                        without_zone)
from .clock import Timer
from .errors import (AddressOverlapError, MessageTooLongError, NetworkError, NoRouteError,
                     NoSourceAddressError, PacketDecodeError, PacketError, PortInUseError, UnknownAddressError)
from .flows import Gate, limit_segments
from .interfaces import Interface, Null
from .packets import (ARP_REPLY, ARP_REQUEST, ETH_ARP, ETH_IPV4, ETH_IPV6, ICMP, TCP, UDP, Arp, Icmp, Icmp6, IPv4,
                      IPv6, TcpSegment, UdpDatagram)
from .routing import Route, RoutingTable
from .stack6 import IPv6Stack
from .tcp import TcpLayer

if TYPE_CHECKING:
    from .devices import Device

LOOPBACK_NET = IPv4Network("127.0.0.0/8")
ARP_TRIES = 3
ARP_INTERVAL = 1.0
REASSEMBLY_TIMEOUT = 30.0


@dataclass
class ArpEntry:
    mac: Mac
    updated: float
    static: bool = False


class UdpSocket:
    """``handler(data, source_ip, source_port, interface)`` runs for every datagram."""

    def __init__(self, stack: "IPStack", port: int, handler: Callable, on_error: Callable | None) -> None:
        self.stack, self.port, self.handler, self.on_error = stack, port, handler, on_error
        self.asked: Any = None  # our address in the datagram that is being handled
        self.only: "Callable[[IP], bool] | None" = None  # which of our addresses it listens on, when not on all

    def answer(self, data: bytes, dst: IP, dport: int) -> None:
        """Send from the address that was asked, which need not be the one on the way back."""
        self.send(data, dst, dport, src=self.asked if self.asked and self.stack.is_local(self.asked) else None)

    def send(self, data: bytes, dst: IP, dport: int, **options: Any) -> None:
        self.stack.send_udp(self.port, data, dst, dport, **options)

    def close(self) -> None:
        self.stack.udp_sockets.pop(self.port, None)


class IPStack(RoutingTable):
    def __init__(self, device: "Device", *, forwarding: bool, ttl: int, queue_while_arping: bool,
                 arp_timeout: float) -> None:
        super().__init__(device)
        self.forwarding = forwarding
        self.ttl = ttl
        self.queue_while_arping = queue_while_arping
        self.arp_timeout = arp_timeout
        self.arp_table: dict[tuple[Interface, IPv4Address], ArpEntry] = {}
        self._arp_waiting: dict[tuple[Interface, IPv4Address], tuple[list[IPv4], Timer]] = {}
        self._arp_failed: dict[tuple[Interface, IPv4Address], float] = {}  # who did not answer, and when
        self._fragments: dict[tuple, tuple[dict[int, IPv4], Timer]] = {}
        self.udp_sockets: dict[int, UdpSocket] = {}
        self.icmp_listeners: list[Callable[[Any, Any], None]] = []
        self.tcp = TcpLayer(self)
        self._ident = 0
        self._ephemeral = 49151
        self.gate: Gate | None = None  # access lists, NAT or a firewall
        self.decrement_ttl = True
        self.groups: set[IPv4Address] = set()  # the multicast groups it listens to
        self.protocols: dict[int, Callable[[IPv4, "Interface | None"], None]] = {}  # besides ICMP, TCP and UDP
        self.v6 = IPv6Stack(self)

    # --- addresses and routes ---------------------------------------------
    @property
    def interfaces(self) -> list[Interface]:
        return [i for i in self.device.interfaces.values() if i.address]

    def set_address(self, iface: Interface, address: IPv4Interface | str | None) -> None:
        """Its first address. None takes the others away too."""
        new = None if address is None else to_host_interface(address)
        if new:
            self._check_overlap(iface, new)
            iface.secondary = [a for a in iface.secondary if a.ip != new.ip]
        else:
            self._address_gone(*iface.secondary)
            iface.secondary = []
        self._forget(iface)
        if self.gate and iface.ip and (new is None or new.ip != iface.ip):
            self.gate.address_gone(iface.ip)
        iface.address = new
        if new and iface.is_up:
            self.announce(iface)
        self.device.addresses_changed()

    def _check_overlap(self, iface: Interface, new: IPv4Interface) -> None:
        for other in self.interfaces:
            if other is not iface and any(a.network.overlaps(new.network) for a in other.addresses) \
                    and (self.forwarding or not (iface.wireless or other.wireless)):  # laptops do both at once
                raise AddressOverlapError(f"{new.network} overlaps with {other.name}",
                                          network=new.network, interface=other.name)

    def _address_gone(self, *addresses: IPv4Interface) -> None:
        for address in addresses if self.gate else ():
            self.gate.address_gone(address.ip)

    def add_address(self, iface: Interface, address: IPv4Interface | str) -> None:
        """One more address. The first one stays what it is."""
        new = to_host_interface(address)
        if not iface.address:
            self.set_address(iface, new)
            return
        if iface.has_ip(new.ip):
            raise AddressOverlapError(f"{iface.name} already has {new.ip}", network=new.network, interface=iface.name)
        self._check_overlap(iface, new)
        iface.secondary.append(new)
        if iface.is_up:
            self.announce(iface, new.ip)
        self.device.addresses_changed()

    def remove_address(self, iface: Interface, ip: IPv4Address) -> None:
        """Take one away. When it was the first, the next one takes its place."""
        gone = next((a for a in iface.addresses if a.ip == ip), None)
        if gone is None:
            raise UnknownAddressError(f"{iface.name} does not have {ip}", interface=iface.name)
        if gone in iface.secondary:
            iface.secondary.remove(gone)
        elif iface.secondary:
            iface.address = iface.secondary.pop(0)
        else:
            self.set_address(iface, None)
            return
        self._address_gone(gone)
        for key in [k for k in self.arp_table if k[0] is iface and not iface.reaches(k[1])]:
            del self.arp_table[key]
        self.device.addresses_changed()

    def announce(self, iface: Interface, only: IPv4Address | None = None) -> None:
        """Gratuitous ARP: tell neighbours, and find anyone else using this address."""
        for ip in [only] if only else [a.ip for a in iface.addresses]:
            if not iface.point_to_point:
                iface.send(BROADCAST_MAC, ETH_ARP, Arp(ARP_REQUEST, iface.mac, ip, Mac(0), ip).encode())

    def table(self, version: int) -> RoutingTable:
        """The routing table for IPv4 or IPv6."""
        return self if version == 4 else self.v6

    def is_local(self, ip: IP) -> bool:
        if ip.version == 6:
            return self.v6.is_local(ip)
        return ip in LOOPBACK_NET or any(i.has_ip(ip) or ip in i.shared for i in self.device.interfaces.values())

    def connected(self) -> list[Route]:
        ends = [Route(IPv4Network(i.peer), "C", None, i) for i in self.device.interfaces.values() if i.peer and i.is_up]
        return [Route(net, "C", None, i) for i in self.interfaces if i.is_up
                for net in dict.fromkeys(a.network for a in i.addresses)] + ends

    # --- sending -----------------------------------------------------------
    def source_for(self, dst: IP, avoid: Interface | None = None) -> IP:
        """The address this device would send from."""
        if dst.version == 6:
            return self.v6.source_for(dst, self.v6.lookup(dst, avoid)[0] if avoid else None)
        if self.is_local(dst):
            return dst
        iface, hop = self.lookup(dst, avoid)
        own = iface.ip_near(hop)
        if own is None:
            raise NoSourceAddressError(f"{iface.name} has no IP address")
        return own

    def send(self, proto: int, payload: bytes, dst: IP, *, src: IP | None = None,
             ttl: int | None = None, dont_fragment: bool = False,
             interface: Interface | None = None, dscp: int = 0, mac: Mac | None = None,
             avoid: Interface | None = None) -> None:
        """Send from this device. Raises NetworkError when it cannot leave at all.

        ``mac`` is another source MAC address for multicasts, as routers that share a gateway address need.
        """
        if dst.version == 6:
            self.v6.send(proto, payload, dst, src=src, ttl=ttl, interface=interface, dscp=dscp, avoid=avoid)
            return
        if len(payload) > 65515:
            raise MessageTooLongError(f"{len(payload)} bytes do not fit in one IPv4 packet")
        self._ident = (self._ident + 1) & 0xFFFF
        packet = IPv4(src or UNSPECIFIED, dst, proto, payload, self.ttl if ttl is None else ttl,
                      self._ident, dont_fragment, dscp=dscp)
        if interface is not None:  # broadcast out of a chosen interface, as DHCP needs
            self._transmit(replace(packet, src=src or interface.ip or UNSPECIFIED), interface, dst, mac)
        elif self.is_local(dst):
            self.device.clock.after(0.00001, self._deliver, replace(packet, src=src or dst), None)
        else:
            iface, hop = self.lookup(dst, avoid)
            self._transmit(replace(packet, src=src or self.source_for(dst, avoid)), iface, hop)

    def _reply(self, proto: int, payload: bytes, dst: IPv4Address, src: IPv4Address | None) -> None:
        """Send without raising, for answers sent from inside event handling."""
        try:
            self.send(proto, payload, dst, src=src)
        except NetworkError as exc:
            self.drop(str(exc), dst=dst)

    def _transmit(self, packet: IPv4, iface: Interface, hop: IPv4Address, mac: Mac | None = None) -> None:
        if isinstance(iface, Null):
            self.drop("routed to Null0", packet)
            self.send_icmp_error(packet, Icmp(Icmp.UNREACHABLE, Icmp.HOST))
            return
        if iface.adjust_mss:
            packet = limit_segments(packet, iface.adjust_mss)
        if packet.size > iface.mtu and packet.dont_fragment:
            self.drop("too big and must not be fragmented", packet)
            self.send_icmp_error(packet, Icmp(Icmp.UNREACHABLE, Icmp.FRAG_NEEDED, 0, iface.mtu))
            return
        for part in packet.fragments(iface.mtu):
            if iface.point_to_point:
                iface.send(BROADCAST_MAC, ETH_IPV4, part.encode())
                continue
            if packet.dst.is_multicast:
                iface.send(group_mac(packet.dst), ETH_IPV4, part.encode(), mac)
                continue
            if packet.dst == LIMITED_BROADCAST or iface.is_broadcast(packet.dst):
                iface.send(BROADCAST_MAC, ETH_IPV4, part.encode())
                continue
            entry = self._arp_get(iface, hop)
            if entry:
                iface.send(entry.mac, ETH_IPV4, part.encode())
            else:
                self._arp_ask(iface, hop, part)

    # --- ARP ---------------------------------------------------------------
    def _arp_get(self, iface: Interface, ip: IPv4Address) -> ArpEntry | None:
        entry = self.arp_table.get((iface, ip))
        if entry and not entry.static and self.device.clock.now - entry.updated > self.arp_timeout:
            del self.arp_table[iface, ip]
            return None
        return entry

    def _arp_ask(self, iface: Interface, ip: IPv4Address, packet: IPv4) -> None:
        key = (iface, ip)
        if key not in self._arp_waiting:
            timer = self.device.clock.after(ARP_INTERVAL, self._arp_retry, key, 1)
            self._arp_waiting[key] = ([], timer)
            self._arp_request(iface, ip)
        waiting = self._arp_waiting[key][0]
        if not self.queue_while_arping:
            # Cisco gear drops the packet that triggers ARP: the "." in ".!!!!"
            self.drop("waiting for ARP", packet)
        elif len(waiting) >= 256:
            self.drop("ARP queue is full", packet)
        else:
            waiting.append(packet)

    def _arp_request(self, iface: Interface, ip: IPv4Address) -> None:
        iface.send(BROADCAST_MAC, ETH_ARP,
                   Arp(ARP_REQUEST, iface.mac, iface.ip_near(ip) or UNSPECIFIED, Mac(0), ip).encode())

    def _arp_retry(self, key: tuple[Interface, IPv4Address], tries: int) -> None:
        waiting = self._arp_waiting[key][0]
        if tries < ARP_TRIES:
            timer = self.device.clock.after(ARP_INTERVAL, self._arp_retry, key, tries + 1)
            self._arp_waiting[key] = (waiting, timer)
            self._arp_request(*key)
            return
        del self._arp_waiting[key]
        self._arp_failed[key] = self.device.clock.now
        self.device.emit("arp.failed", interface=key[0].name, ip=key[1])
        for packet in waiting:
            self.drop(f"no ARP reply from {key[1]}", packet)
            self.send_icmp_error(packet, Icmp(Icmp.UNREACHABLE, Icmp.HOST))

    def _receive_arp(self, iface: Interface, payload: bytes) -> None:
        arp = Arp.decode(payload)
        if iface.address is None or arp.sender_mac == iface.mac:
            return
        if iface.has_ip(arp.sender_ip):
            self.device.emit("arp.conflict", interface=iface.name, ip=arp.sender_ip, mac=arp.sender_mac)
            if arp.op == ARP_REQUEST and arp.target_ip == arp.sender_ip:  # defend the address
                iface.send(arp.sender_mac, ETH_ARP, Arp(
                    ARP_REPLY, iface.mac, arp.sender_ip, arp.sender_mac, arp.sender_ip).encode())
            return
        shared = next((mac for mac, ip in iface.virtual.items() if ip == arp.target_ip), None)
        for_us = iface.has_ip(arp.target_ip) or shared is not None or (
            iface.proxy_neighbours and arp.target_ip != arp.sender_ip and iface.reaches(arp.target_ip)) or (
            self.gate is not None and arp.target_ip != arp.sender_ip and self.gate.answers_for(arp.target_ip, iface))
        key = (iface, arp.sender_ip)
        if iface.reaches(arp.sender_ip) and (
                for_us or key in self.arp_table or key in self._arp_waiting):
            old = self.arp_table.get(key)
            if not (old and old.static):
                self.arp_table[key] = ArpEntry(arp.sender_mac, self.device.clock.now)
                self._arp_failed.pop(key, None)
                if not old or old.mac != arp.sender_mac:
                    self.device.emit("arp.learned", interface=iface.name, ip=arp.sender_ip,
                                     mac=arp.sender_mac)
        if for_us and arp.op == ARP_REQUEST:
            iface.send(arp.sender_mac, ETH_ARP, Arp(
                ARP_REPLY, shared or iface.mac, arp.target_ip, arp.sender_mac, arp.sender_ip).encode(), shared)
        if key in self._arp_waiting and key in self.arp_table:
            waiting, timer = self._arp_waiting.pop(key)
            timer.cancel()
            for packet in waiting:
                iface.send(self.arp_table[key].mac, ETH_IPV4, packet.encode())

    def arp_unanswered(self) -> dict[tuple[Interface, IPv4Address], bool]:
        """Neighbours that were asked for and have not answered: True once we have given up on them."""
        now = self.device.clock.now
        self._arp_failed = {key: at for key, at in self._arp_failed.items() if now - at < 60}
        return {**dict.fromkeys(self._arp_failed, True), **dict.fromkeys(self._arp_waiting, False)}

    def _forget(self, iface: Interface) -> None:
        self._arp_failed = {key: at for key, at in self._arp_failed.items() if key[0] is not iface}
        for key in [k for k in self.arp_table if k[0] is iface]:
            del self.arp_table[key]
        for key in [k for k in self._arp_waiting if k[0] is iface]:
            waiting, timer = self._arp_waiting.pop(key)
            timer.cancel()
            for packet in waiting:
                self.drop("interface changed while waiting for ARP", packet)

    def interface_changed(self, iface: Interface) -> None:
        if iface.is_up:
            self.announce(iface)
        else:
            self._forget(iface)
        self.v6.interface_changed(iface)

    def reset(self) -> None:
        """Lose everything a power cut would lose."""
        for iface in list(self.device.interfaces.values()):
            self._forget(iface)
        for _, timer in self._fragments.values():
            timer.cancel()
        self._fragments.clear()
        self.v6.reset()
        self.tcp.reset()
        if self.gate:
            self.gate.reset()

    # --- receiving ---------------------------------------------------------
    def receive(self, iface: Interface, ethertype: int, payload: bytes, *, broadcast: bool) -> None:
        iface.counters["rx_ip"] += 1
        try:
            if ethertype == ETH_ARP:
                self._receive_arp(iface, payload)
            elif ethertype == ETH_IPV4:
                self._receive_ip(iface, IPv4.decode(payload), broadcast)
            elif ethertype == ETH_IPV6:
                self.v6.receive(iface, IPv6.decode(payload))
        except PacketDecodeError as exc:
            self.drop(str(exc))

    def _receive_ip(self, iface: Interface, packet: IPv4, broadcast: bool) -> None:
        to_all = packet.dst == LIMITED_BROADCAST or iface.is_broadcast(packet.dst)
        if packet.dst in LOOPBACK_NET or packet.src in LOOPBACK_NET:
            self.drop("loopback address on the wire", packet)
            return
        if iface.adjust_mss:
            packet = limit_segments(packet, iface.adjust_mss)
        if self.gate:
            allowed = self.gate.arriving(packet, iface)
            if allowed is None:
                return
            to_all, packet = to_all and allowed.dst == packet.dst, allowed
        if to_all or self.is_local(packet.dst) or packet.dst in self.groups:
            self._deliver(packet, iface)
        elif broadcast or packet.dst.is_multicast:
            self.drop("not for this device", packet)
        elif not self.forwarding:
            self.drop("not a router", packet)
        else:
            self._forward(packet, iface)

    def _forward(self, packet: IPv4, came_in: Interface) -> None:
        if self.decrement_ttl and packet.ttl <= 1:
            self.drop("TTL expired", packet)
            self.send_icmp_error(packet, Icmp(Icmp.TIME_EXCEEDED), came_in.ip)
            return
        packet = replace(packet, ttl=packet.ttl - self.decrement_ttl)
        try:
            iface, hop = self.lookup(packet.dst)
        except NoRouteError:
            self.drop("no route", packet)
            # Cisco routers answer "host unreachable" when they have no route
            self.send_icmp_error(packet, Icmp(Icmp.UNREACHABLE, Icmp.HOST), came_in.ip)
            return
        if iface.is_broadcast(packet.dst):
            self.drop("directed broadcasts are not forwarded", packet)
            return
        if self.gate:
            allowed = self.gate.leaving(packet, came_in, iface)
            if allowed is None:
                return
            packet = allowed
        self.device.emit("packet.forwarded", src=packet.src, dst=packet.dst, ttl=packet.ttl,
                         in_interface=came_in.name, out_interface=iface.name)
        self._transmit(packet, iface, hop)

    def whole(self, packet: Any) -> Any:
        """The packet itself, or the complete one once the last of its fragments is here."""
        return self._reassemble(packet) if packet.is_fragment else packet

    def _reassemble(self, packet: Any) -> Any:
        key = (packet.src, packet.dst, packet.proto, packet.ident)
        if key not in self._fragments:
            self._fragments[key] = ({}, self.device.clock.after(
                REASSEMBLY_TIMEOUT, self._fragments_expired, key, background=True))
        parts, timer = self._fragments[key]
        parts[packet.offset] = packet
        data, last = b"", None
        while len(data) in parts:
            last = parts[len(data)]
            data += last.payload
            if not last.more_fragments:
                timer.cancel()
                del self._fragments[key]
                return replace(parts[0], payload=data, more_fragments=False)
            if not last.payload:
                break
        return None

    def _fragments_expired(self, key: tuple) -> None:
        parts, _ = self._fragments.pop(key)
        self.drop("fragments went missing", next(iter(parts.values())))

    def _deliver(self, packet: "IPv4 | IPv6", iface: Interface | None) -> None:
        if not self.device.powered:
            return
        whole = self.whole(packet)
        if whole is None:
            return
        packet = whole
        try:
            if packet.proto == ICMP:
                self._receive_icmp(packet)
            elif packet.proto == UDP:
                self._receive_udp(packet, iface)
            elif packet.proto == TCP:
                self.tcp.receive(packet, TcpSegment.decode(packet.payload, packet.src, packet.dst))
            elif packet.proto in self.protocols:
                self.protocols[packet.proto](packet, iface)
        except PacketDecodeError as exc:
            self.drop(str(exc), packet)

    # --- ICMP --------------------------------------------------------------
    def send_icmp_error(self, about: IPv4, error: Icmp, src: IPv4Address | None = None) -> None:
        """RFC 1122: never answer broadcasts, later fragments or other ICMP errors."""
        if about.offset or about.src == UNSPECIFIED or about.dst == LIMITED_BROADCAST \
                or about.dst.is_multicast:
            return
        if about.proto == ICMP and about.payload[:1] and about.payload[0] not in (0, 8):
            return
        about = about.came_as or about  # the sender knows it by its own addresses, not the translated ones
        quoted = about.encode()[:28]
        self._reply(ICMP, replace(error, payload=quoted).encode(), about.src, src)

    def _receive_icmp(self, packet: IPv4) -> None:
        icmp = Icmp.decode(packet.payload)
        if icmp.type == Icmp.ECHO_REQUEST:
            self.device.emit("icmp.echo", src=packet.src, dst=packet.dst, seq=icmp.seq)
            src = packet.dst if self.is_local(packet.dst) else None
            self._reply(ICMP, replace(icmp, type=Icmp.ECHO_REPLY).encode(), packet.src, src)
            return
        for listener in list(self.icmp_listeners):
            listener(icmp, packet)
        if icmp.is_error:
            try:
                original = IPv4.decode(icmp.payload, quoted=True)
            except PacketError:
                return
            self.error_for(icmp, original, packet.src)

    def error_for(self, icmp: Any, original: Any, who: IP) -> None:
        """Pass an ICMP error of either kind to the conversation it is about."""
        sport = int.from_bytes(original.payload[:2], "big")
        if original.proto == UDP and sport in self.udp_sockets:
            socket = self.udp_sockets[sport]
            if socket.on_error:
                socket.on_error(icmp, who)
        elif original.proto == TCP:
            self.tcp.receive_error(icmp, original)

    # --- UDP ---------------------------------------------------------------
    def ephemeral_port(self, used: Callable[[int], bool]) -> int:
        for _ in range(16384):
            self._ephemeral = 49152 + (self._ephemeral - 49151) % 16384
            if not used(self._ephemeral) and not (self.gate and self.gate.port_in_use(self._ephemeral)):
                return self._ephemeral
        raise PortInUseError("Every temporary port is in use")

    def ports_in_use(self, proto: int) -> set[int]:
        """The device's own ports, which address sharing must keep clear of."""
        if proto == UDP:
            return set(self.udp_sockets)
        if proto == TCP:
            return {local[1] for local, _ in self.tcp.connections} | set(self.tcp.listeners)
        return self.device.recent_ping_ids()

    def udp_open(self, port: int, handler: Callable, on_error: Callable | None = None) -> UdpSocket:
        """Port 0 picks a free one."""
        if port == 0:
            port = self.ephemeral_port(self.udp_sockets.__contains__)
        if port in self.udp_sockets:
            raise PortInUseError(f"UDP port {port} is already in use", port=port)
        self.udp_sockets[port] = UdpSocket(self, port, handler, on_error)
        return self.udp_sockets[port]

    def send_udp(self, sport: int, data: bytes, dst: IP, dport: int, *,
                 src: IP | None = None, interface: Interface | None = None,
                 ttl: int | None = None, dscp: int = 0, mac: Mac | None = None,
                 avoid: Interface | None = None) -> None:
        if len(data) > 65507:
            raise MessageTooLongError(f"{len(data)} bytes do not fit in one UDP datagram")
        if src is None:
            src = self.source_for(dst, avoid) if not interface else (interface.ip or UNSPECIFIED) \
                if dst.version == 4 else self.v6.source_for(without_zone(dst), interface)
        self.send(UDP, UdpDatagram(sport, dport, data).encode(src, without_zone(dst)), dst, src=src, ttl=ttl,
                  interface=interface, dscp=dscp, mac=mac, avoid=avoid)

    def _receive_udp(self, packet: Any, iface: Interface | None) -> None:
        datagram = UdpDatagram.decode(packet.payload, packet.src, packet.dst)
        if datagram.dport == 67 and self.device.relay_dhcp(datagram, packet, iface):
            return
        socket = self.udp_sockets.get(datagram.dport)
        if socket and (socket.only is None or socket.only(packet.dst)):
            socket.asked = packet.dst
            socket.handler(datagram.payload, packet.src, datagram.sport, iface)
        elif self.is_local(packet.dst):
            self.drop(f"nothing is listening on UDP port {datagram.dport}", packet)
            if packet.dst.version == 6:
                self.v6.send_error(packet, Icmp6(Icmp6.UNREACHABLE, Icmp6.PORT), packet.dst)
            else:
                self.send_icmp_error(packet, Icmp(Icmp.UNREACHABLE, Icmp.PORT), packet.dst)

    def drop(self, reason: str, packet: "IPv4 | IPv6 | None" = None, dst: IP | None = None) -> None:
        data: dict[str, Any] = {"reason": reason}
        if packet:
            data.update(src=packet.src, dst=packet.dst, proto=packet.proto, ttl=packet.ttl)
        elif dst:
            data["dst"] = dst
        self.device.emit("packet.dropped", **data)
