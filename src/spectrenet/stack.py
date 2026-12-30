"""Layer 3: ARP, the routing table, forwarding, fragmentation, ICMP and UDP."""
from __future__ import annotations

from dataclasses import dataclass, replace
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from typing import TYPE_CHECKING, Any, Callable

from .addresses import BROADCAST_MAC, LIMITED_BROADCAST, UNSPECIFIED, Mac, to_host_interface
from .clock import Timer
from .errors import (AddressOverlapError, MessageTooLongError, NetworkError, NoRouteError,
                     NoSourceAddressError, PacketDecodeError, PacketError, PortInUseError, RouteError)
from .flows import Gate
from .interfaces import Interface
from .packets import (ARP_REPLY, ARP_REQUEST, ETH_ARP, ETH_IPV4, ICMP, TCP, UDP, Arp, Icmp, IPv4,
                      TcpSegment, UdpDatagram)
from .tcp import TcpLayer

if TYPE_CHECKING:
    from .devices import Device

LOOPBACK_NET = IPv4Network("127.0.0.0/8")
ARP_TRIES = 3
ARP_INTERVAL = 1.0
REASSEMBLY_TIMEOUT = 30.0


@dataclass(frozen=True)
class Route:
    network: IPv4Network
    source: str  # C connected, L local, S static, D from DHCP
    next_hop: IPv4Address | None = None
    interface: Interface | None = None
    distance: int = 0


@dataclass
class ArpEntry:
    mac: Mac
    updated: float
    static: bool = False


class UdpSocket:
    """``handler(data, source_ip, source_port, interface)`` runs for every datagram."""

    def __init__(self, stack: "IPStack", port: int, handler: Callable, on_error: Callable | None) -> None:
        self.stack, self.port, self.handler, self.on_error = stack, port, handler, on_error

    def send(self, data: bytes, dst: IPv4Address, dport: int, **options: Any) -> None:
        self.stack.send_udp(self.port, data, dst, dport, **options)

    def close(self) -> None:
        self.stack.udp_sockets.pop(self.port, None)


class IPStack:
    def __init__(self, device: "Device", *, forwarding: bool, ttl: int, queue_while_arping: bool,
                 arp_timeout: float) -> None:
        self.device = device
        self.forwarding = forwarding
        self.ttl = ttl
        self.queue_while_arping = queue_while_arping
        self.arp_timeout = arp_timeout
        self.static_routes: list[Route] = []
        self.arp_table: dict[tuple[Interface, IPv4Address], ArpEntry] = {}
        self._arp_waiting: dict[tuple[Interface, IPv4Address], tuple[list[IPv4], Timer]] = {}
        self._fragments: dict[tuple, tuple[dict[int, IPv4], Timer]] = {}
        self.udp_sockets: dict[int, UdpSocket] = {}
        self.icmp_listeners: list[Callable[[Icmp, IPv4], None]] = []
        self.tcp = TcpLayer(self)
        self._ident = 0
        self._ephemeral = 49151
        self.gate: Gate | None = None  # access lists, NAT or a firewall
        self.decrement_ttl = True

    # --- addresses and routes ---------------------------------------------
    @property
    def interfaces(self) -> list[Interface]:
        return [i for i in self.device.interfaces.values() if i.address]

    def set_address(self, iface: Interface, address: IPv4Interface | str | None) -> None:
        new = None if address is None else to_host_interface(address)
        if new:
            for other in self.interfaces:
                if other is not iface and other.address.network.overlaps(new.network):
                    raise AddressOverlapError(f"{new.network} overlaps with {other.name}",
                                              network=new.network, interface=other.name)
        self._forget(iface)
        if self.gate and iface.ip and (new is None or new.ip != iface.ip):
            self.gate.address_gone(iface.ip)
        iface.address = new
        if new and iface.is_up:
            self.announce(iface)

    def announce(self, iface: Interface) -> None:
        """Gratuitous ARP: tell neighbours, and find anyone else using this address."""
        if iface.ip:
            iface.send(BROADCAST_MAC, ETH_ARP,
                       Arp(ARP_REQUEST, iface.mac, iface.ip, Mac(0), iface.ip).encode())

    def is_local(self, ip: IPv4Address) -> bool:
        return ip in LOOPBACK_NET or any(i.ip == ip for i in self.interfaces)

    def add_route(self, network: IPv4Network, next_hop: IPv4Address | None = None,
                  interface: Interface | None = None, distance: int = 1, source: str = "S") -> None:
        if next_hop is None and interface is None:
            raise RouteError("A route needs a next hop or an outgoing interface")
        if next_hop is not None and self.is_local(next_hop):
            raise RouteError(f"{next_hop} is this device's own address, so it cannot be the next hop")
        if not 1 <= distance <= 255:
            raise RouteError(f"Distance {distance} is not between 1 and 255")
        self.static_routes = [r for r in self.static_routes
                              if (r.network, r.next_hop, r.interface) != (network, next_hop, interface)]
        self.static_routes.append(Route(network, source, next_hop, interface, distance))

    def remove_route(self, network: IPv4Network, next_hop: IPv4Address | None = None,
                     source: str | None = None) -> None:
        keep = [r for r in self.static_routes if r.network != network
                or next_hop not in (None, r.next_hop) or source not in (None, r.source)]
        if len(keep) == len(self.static_routes):
            raise RouteError(f"There is no such route to {network}")
        self.static_routes = keep

    def connected(self) -> list[Route]:
        return [Route(i.address.network, "C", None, i) for i in self.interfaces if i.is_up]

    def routes(self) -> list[Route]:
        """The routes in use now: usable ones, at the best distance for each network."""
        best: dict[IPv4Network, list[Route]] = {r.network: [r] for r in self.connected()}
        for route in sorted(self.static_routes, key=lambda r: r.distance):
            if not self._resolve(route) or route.distance >= 255:
                continue
            current = best.setdefault(route.network, [])
            if not current or current[0].distance == route.distance:
                current.append(route)
        return sorted((r for group in best.values() for r in group),
                      key=lambda r: (int(r.network.network_address), r.network.prefixlen))

    def _resolve(self, route: Route, depth: int = 0) -> tuple[Interface, IPv4Address | None] | None:
        """The interface and neighbour a route leads to, following next hops through other routes."""
        if route.interface:
            return (route.interface, route.next_hop) if route.interface.is_up else None
        if route.next_hop is None or depth > 8:
            return None
        options = [r for r in self.connected() + self.static_routes
                   if r is not route and route.next_hop in r.network and r.network.prefixlen > 0]
        for option in sorted(options, key=lambda r: (-r.network.prefixlen, r.distance)):
            if option.source == "C":
                return option.interface, route.next_hop
            found = self._resolve(option, depth + 1)
            if found:
                return found[0], found[1] or route.next_hop
        return None

    def lookup(self, dst: IPv4Address) -> tuple[Interface, IPv4Address]:
        """Longest prefix match: the outgoing interface and the neighbour to send to."""
        matches = [r for r in self.routes() if dst in r.network]
        for route in sorted(matches, key=lambda r: (-r.network.prefixlen, r.distance)):
            found = self._resolve(route)
            if found:
                return found[0], found[1] or dst
        raise NoRouteError(f"{self.device.name} has no route to {dst}", device=self.device.name, dst=dst)

    # --- sending -----------------------------------------------------------
    def source_for(self, dst: IPv4Address) -> IPv4Address:
        if self.is_local(dst):
            return dst
        iface = self.lookup(dst)[0]
        if iface.ip is None:
            raise NoSourceAddressError(f"{iface.name} has no IP address")
        return iface.ip

    def send(self, proto: int, payload: bytes, dst: IPv4Address, *, src: IPv4Address | None = None,
             ttl: int | None = None, dont_fragment: bool = False,
             interface: Interface | None = None, dscp: int = 0) -> None:
        """Send from this device. Raises NetworkError when it cannot leave at all."""
        if len(payload) > 65515:
            raise MessageTooLongError(f"{len(payload)} bytes do not fit in one IPv4 packet")
        self._ident = (self._ident + 1) & 0xFFFF
        packet = IPv4(src or UNSPECIFIED, dst, proto, payload, self.ttl if ttl is None else ttl,
                      self._ident, dont_fragment, dscp=dscp)
        if interface is not None:  # broadcast out of a chosen interface, as DHCP needs
            self._transmit(replace(packet, src=src or interface.ip or UNSPECIFIED), interface, dst)
        elif self.is_local(dst):
            self.device.clock.after(0.00001, self._deliver, replace(packet, src=src or dst), None)
        else:
            iface, hop = self.lookup(dst)
            self._transmit(replace(packet, src=src or self.source_for(dst)), iface, hop)

    def _reply(self, proto: int, payload: bytes, dst: IPv4Address, src: IPv4Address | None) -> None:
        """Send without raising, for answers sent from inside event handling."""
        try:
            self.send(proto, payload, dst, src=src)
        except NetworkError as exc:
            self.drop(str(exc), dst=dst)

    def _transmit(self, packet: IPv4, iface: Interface, hop: IPv4Address) -> None:
        if packet.size > iface.mtu and packet.dont_fragment:
            self.drop("too big and must not be fragmented", packet)
            self.send_icmp_error(packet, Icmp(Icmp.UNREACHABLE, Icmp.FRAG_NEEDED, 0, iface.mtu))
            return
        for part in packet.fragments(iface.mtu):
            if packet.dst == LIMITED_BROADCAST or (
                    iface.address and iface.address.network.prefixlen < 31
                    and packet.dst == iface.address.network.broadcast_address):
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
                   Arp(ARP_REQUEST, iface.mac, iface.ip or UNSPECIFIED, Mac(0), ip).encode())

    def _arp_retry(self, key: tuple[Interface, IPv4Address], tries: int) -> None:
        waiting = self._arp_waiting[key][0]
        if tries < ARP_TRIES:
            timer = self.device.clock.after(ARP_INTERVAL, self._arp_retry, key, tries + 1)
            self._arp_waiting[key] = (waiting, timer)
            self._arp_request(*key)
            return
        del self._arp_waiting[key]
        self.device.emit("arp.failed", interface=key[0].name, ip=key[1])
        for packet in waiting:
            self.drop(f"no ARP reply from {key[1]}", packet)
            self.send_icmp_error(packet, Icmp(Icmp.UNREACHABLE, Icmp.HOST))

    def _receive_arp(self, iface: Interface, payload: bytes) -> None:
        arp = Arp.decode(payload)
        if iface.address is None or arp.sender_mac == iface.mac:
            return
        if arp.sender_ip == iface.ip:
            self.device.emit("arp.conflict", interface=iface.name, ip=arp.sender_ip, mac=arp.sender_mac)
            if arp.op == ARP_REQUEST and arp.target_ip == iface.ip:  # defend the address
                iface.send(arp.sender_mac, ETH_ARP, Arp(
                    ARP_REPLY, iface.mac, iface.ip, arp.sender_mac, arp.sender_ip).encode())
            return
        for_us = arp.target_ip == iface.ip or (
            self.gate is not None and arp.target_ip != arp.sender_ip and self.gate.answers_for(arp.target_ip, iface))
        key = (iface, arp.sender_ip)
        if arp.sender_ip in iface.address.network and (
                for_us or key in self.arp_table or key in self._arp_waiting):
            old = self.arp_table.get(key)
            if not (old and old.static):
                self.arp_table[key] = ArpEntry(arp.sender_mac, self.device.clock.now)
                if not old or old.mac != arp.sender_mac:
                    self.device.emit("arp.learned", interface=iface.name, ip=arp.sender_ip,
                                     mac=arp.sender_mac)
        if for_us and arp.op == ARP_REQUEST:
            iface.send(arp.sender_mac, ETH_ARP, Arp(
                ARP_REPLY, iface.mac, arp.target_ip, arp.sender_mac, arp.sender_ip).encode())
        if key in self._arp_waiting and key in self.arp_table:
            waiting, timer = self._arp_waiting.pop(key)
            timer.cancel()
            for packet in waiting:
                iface.send(self.arp_table[key].mac, ETH_IPV4, packet.encode())

    def _forget(self, iface: Interface) -> None:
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

    def reset(self) -> None:
        """Lose everything a power cut would lose."""
        for iface in list(self.device.interfaces.values()):
            self._forget(iface)
        for _, timer in self._fragments.values():
            timer.cancel()
        self._fragments.clear()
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
        except PacketDecodeError as exc:
            self.drop(str(exc))

    def _receive_ip(self, iface: Interface, packet: IPv4, broadcast: bool) -> None:
        net = iface.address.network if iface.address else None
        to_all = packet.dst == LIMITED_BROADCAST or (
            net is not None and net.prefixlen < 31 and packet.dst == net.broadcast_address)
        if packet.dst in LOOPBACK_NET or packet.src in LOOPBACK_NET:
            self.drop("loopback address on the wire", packet)
            return
        if self.gate:
            allowed = self.gate.arriving(packet, iface)
            if allowed is None:
                return
            to_all, packet = to_all and allowed.dst == packet.dst, allowed
        if to_all or self.is_local(packet.dst):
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
        if iface.address and iface.address.network.prefixlen < 31 \
                and packet.dst == iface.address.network.broadcast_address:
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

    def whole(self, packet: IPv4) -> IPv4 | None:
        """The packet itself, or the complete one once the last of its fragments is here."""
        return self._reassemble(packet) if packet.is_fragment else packet

    def _reassemble(self, packet: IPv4) -> IPv4 | None:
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

    def _deliver(self, packet: IPv4, iface: Interface | None) -> None:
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
            sport = int.from_bytes(original.payload[:2], "big")
            if original.proto == UDP and sport in self.udp_sockets:
                socket = self.udp_sockets[sport]
                if socket.on_error:
                    socket.on_error(icmp, packet.src)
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

    def send_udp(self, sport: int, data: bytes, dst: IPv4Address, dport: int, *,
                 src: IPv4Address | None = None, interface: Interface | None = None,
                 ttl: int | None = None, dscp: int = 0) -> None:
        if len(data) > 65507:
            raise MessageTooLongError(f"{len(data)} bytes do not fit in one UDP datagram")
        if src is None:
            src = (interface.ip or UNSPECIFIED) if interface else self.source_for(dst)
        self.send(UDP, UdpDatagram(sport, dport, data).encode(src, dst), dst, src=src, ttl=ttl,
                  interface=interface, dscp=dscp)

    def _receive_udp(self, packet: IPv4, iface: Interface | None) -> None:
        datagram = UdpDatagram.decode(packet.payload, packet.src, packet.dst)
        socket = self.udp_sockets.get(datagram.dport)
        if socket:
            socket.handler(datagram.payload, packet.src, datagram.sport, iface)
        elif self.is_local(packet.dst):
            self.drop(f"nothing is listening on UDP port {datagram.dport}", packet)
            self.send_icmp_error(packet, Icmp(Icmp.UNREACHABLE, Icmp.PORT), packet.dst)

    def drop(self, reason: str, packet: IPv4 | None = None, dst: IPv4Address | None = None) -> None:
        data: dict[str, Any] = {"reason": reason}
        if packet:
            data.update(src=packet.src, dst=packet.dst, proto=packet.proto, ttl=packet.ttl)
        elif dst:
            data["dst"] = dst
        self.device.emit("packet.dropped", **data)
