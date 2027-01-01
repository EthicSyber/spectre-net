"""A firewall: it remembers every connection and trusts some networks more than others.

Each interface is a zone with a name and a security level from 0 (the internet)
to 100 (the inside). A connection may start from a higher level towards a lower
one. The other way needs an access list. Replies always get back, because the
firewall remembers the connection they belong to.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field, replace
from ipaddress import IPv4Address, IPv4Network, IPv6Network
from typing import TYPE_CHECKING, Any

from .access_lists import AccessList
from .addresses import LIMITED_BROADCAST
from .connections import Connection, Connections
from .devices import Router
from .errors import ConfigurationError, InterfaceError, NoRouteError
from .flows import (ACK, ECHOES, PROTOCOLS, SYN, Endpoint, Flow, Gate, flow_of, is_discovery, is_error, rewrite,
                    tcp_flags)
from .interfaces import Interface, Port
from .packets import ICMP, ICMP6, TCP, Icmp6, IPv4, IPv6
from .packets.syslog import LOCAL4
from .renamed import settings
from .services import DhcpPool

if TYPE_CHECKING:
    from .events import Event
    from .terminal.base import Terminal

TIMEOUTS = {"conn": 3600.0, "half-closed": 600.0, "embryonic": 30.0, "udp": 120.0, "icmp": 2.0}
FLAG_NAMES = ((1, "FIN"), (2, "SYN"), (4, "RST"), (8, "PSH"), (16, "ACK"), (32, "URG"))


@dataclass(frozen=True)
class Translate:
    """How an object's addresses look from another zone. ``mapped`` None means that interface's own address."""

    real_zone: str
    mapped_zone: str
    static: bool
    mapped: IPv4Address | None = None
    proto: int | None = None
    real_port: int = 0
    mapped_port: int = 0


@dataclass
class NetworkObject:
    name: str
    network: "IPv4Network | IPv6Network | None" = None
    description: str = ""
    translate: Translate | None = None


@dataclass
class Verdict:
    """What the firewall decided about a new conversation, and each step on the way there."""

    allowed: bool = True
    reason: str = ""
    code: str = ""
    access_list: str = ""
    out: Interface | None = None
    client_out: Endpoint | None = None
    server_out: Endpoint | None = None
    for_itself: bool = False
    steps: list[tuple[str, bool, str, str]] = field(default_factory=list)  # type, passed, rule, note

    def step(self, kind: str, rule: str = "", note: str = "") -> None:
        self.steps.append((kind, True, rule, note))

    def deny(self, kind: str, code: str, reason: str, rule: str = "") -> "Verdict":
        self.steps.append((kind, False, rule, ""))
        self.allowed, self.code, self.reason = False, code, reason
        return self


def _address(end: Endpoint) -> str:
    return f"{end[0]}/{end[1]}"


class FirewallGate(Gate):
    """Judges every new conversation by the rules, over IPv4 and IPv6 alike. Only IPv4 addresses are translated."""

    both = True

    def __init__(self, device: "Firewall") -> None:
        self.device = device
        self.connections = Connections(device, dict(TIMEOUTS))

    # --- addresses ---------------------------------------------------------
    def _translations(self) -> list[tuple[NetworkObject, Translate]]:
        """Static before dynamic, then the most specific first."""
        found = [(o, o.translate) for o in self.device.objects.values() if o.translate and o.network and o.network.version == 4]
        return sorted(found, key=lambda e: (not e[1].static, -e[0].network.prefixlen, int(e[0].network[0])))

    def _mapped_base(self, translate: Translate) -> IPv4Address | None:
        if translate.mapped:
            return translate.mapped
        iface = self.device.zones.get(translate.mapped_zone)
        return iface.ip if iface else None

    def mapped(self, thing: NetworkObject, translate: Translate, real: IPv4Address) -> IPv4Address | None:
        base = self._mapped_base(translate)
        return base + (int(real) - int(thing.network.network_address)) if base and translate.static else base

    def _unmap(self, flow: Flow, zone: str) -> tuple[Endpoint, NetworkObject] | None:
        """Where a packet for a published address really goes."""
        for thing, how in self._translations() if flow.dst[0].version == 4 else ():
            base = self._mapped_base(how)
            if not how.static or base is None or how.mapped_zone not in ("any", zone):
                continue
            offset = int(flow.dst[0]) - int(base)
            if not 0 <= offset < thing.network.num_addresses or how.proto not in (None, flow.proto):
                continue
            if how.proto is None:
                return (thing.network[offset], flow.dst[1]), thing
            if how.mapped_port == flow.dst[1]:
                return (thing.network[offset], how.real_port), thing
        return None

    def _map(self, flow: Flow, came_in: str, goes_out: str) -> tuple[Endpoint | None, NetworkObject | None]:
        """How the client will look from the other side. None when a shared address has no port left."""
        for thing, how in self._translations():
            if flow.src[0] not in thing.network or how.real_zone not in ("any", came_in) \
                    or how.mapped_zone not in ("any", goes_out):
                continue
            if how.static:
                if how.proto is None:
                    return (self.mapped(thing, how, flow.src[0]), flow.src[1]), thing
                if (how.proto, how.real_port) == (flow.proto, flow.src[1]):
                    return (self.mapped(thing, how, flow.src[0]), how.mapped_port), thing
                continue
            base = self._mapped_base(how)
            reserved = {t.mapped_port for _, t in self._translations()
                        if t.static and t.proto == flow.proto and self._mapped_base(t) == base}
            return (self.connections.borrow(flow, base, reserved) if base else None), thing
        return flow.src, None

    def answers_for(self, ip: IPv4Address, iface: Interface) -> bool:
        return any(how.mapped and how.mapped_zone in ("any", iface.zone)
                   and 0 <= int(ip) - int(how.mapped) < (thing.network.num_addresses if how.static else 1)
                   for thing, how in self._translations())

    def port_in_use(self, port: int) -> bool:
        return self.connections.uses_port(port)

    def address_gone(self, ip: IPv4Address) -> None:
        self.connections.address_gone(ip)

    def reset(self) -> None:
        self.connections.clear("power off")

    # --- judging -----------------------------------------------------------
    def permitted(self, packet: IPv4, came_in: Interface, out: Interface) -> tuple[bool, str, str]:
        """Whether the rules allow a packet with its real addresses: answer, the rule, the access list."""
        lists, lookup = self.device.access_lists, self.device.network_of
        text = "Implicit Rule"
        if came_in is out:
            if not self.device.same_security_intra:
                return False, text, ""
        elif came_in.level == out.level and not self.device.same_security_inter:
            return False, text, ""
        checks = [(name, zone, way) for name, zone, way in ((came_in.access_in, came_in.zone, "in"),
                                                            (out.access_out, out.zone, "out")) if name in lists]
        for name, zone, way in checks:
            rule = lists[name].find(packet, lookup)
            group = f"access-group {name} {way} interface {zone}"
            if rule is None or not rule.permit:
                return False, text if rule is None else f"{group}\naccess-list {name} extended " \
                    + rule.text(firewall=True), name
            text = f"{group}\naccess-list {name} extended {rule.text(firewall=True)}"
        if came_in.access_in not in lists and came_in.level < out.level:
            return False, text, ""
        return True, text, ""

    def _own(self, iface: Interface, version: int) -> list[Any]:
        """The firewall's own addresses on this side."""
        return [iface.ip] if version == 4 else [a.ip for a in self.device.stack.v6.usable(iface)]

    def judge(self, packet: Any, iface: Interface) -> Verdict:
        """Decide about the first packet of a conversation."""
        verdict, flow = Verdict(), flow_of(packet)
        if not iface.zone:
            return verdict.deny("ROUTE-LOOKUP", "no-zone", f"{iface.name} has no name (nameif)")
        published = self._unmap(flow, iface.zone)
        verdict.server_out = published[0] if published else flow.dst
        if not published and self.device.stack.is_local(packet.dst):
            verdict.for_itself = True
            if packet.dst not in self._own(iface, packet.dst.version):
                return verdict.deny("ROUTE-LOOKUP", "far-side", "this address is on the far side of the firewall")
            if packet.proto not in ECHOES and flow.dst[1] not in self.device.stack.ports_in_use(packet.proto):
                return verdict.deny("ACCESS-LIST", "discarded", "the firewall does not offer this service")
            way = {22: "ssh", 23: "telnet"}.get(flow.dst[1]) if packet.proto == TCP else None
            if way and not self.device.admits(way, packet.src):
                return verdict.deny("ACCESS-LIST", "discarded", f"nobody may use {way} from there")
            return verdict
        if packet.proto == TCP and tcp_flags(packet) & (SYN | ACK) != SYN:
            return verdict.deny("FLOW-LOOKUP", "no-connection", "no connection")
        if published:
            verdict.step("UN-NAT", f"object network {published[1].name}",
                         f"Untranslate {_address(flow.dst)} to {_address(verdict.server_out)}")
        try:
            out, hop = self.device.stack.table(packet.dst.version).lookup(verdict.server_out[0])
        except NoRouteError:
            return verdict.deny("ROUTE-LOOKUP", "no-route", "no route")
        verdict.out = out
        if not out.zone:
            return verdict.deny("ROUTE-LOOKUP", "no-zone", f"{out.name} has no name (nameif)")
        verdict.step("ROUTE-LOOKUP", "", f"found next-hop {hop} using egress ifc  {out.zone}")
        real = rewrite(packet, dst=verdict.server_out)
        allowed, rule, verdict.access_list = self.permitted(real, iface, out)
        if not allowed:
            return verdict.deny("ACCESS-LIST", "acl", "denied by the rules", rule)
        verdict.step("ACCESS-LIST", rule)
        verdict.client_out, used = self._map(Flow(flow.proto, flow.src, verdict.server_out), iface.zone, out.zone)
        if verdict.client_out is None:
            return verdict.deny("NAT", "no-port", "no address or port left for NAT")
        if used:
            verdict.step("NAT", f"object network {used.name}",
                         f"{'Static' if used.translate.static else 'Dynamic'} translate {_address(flow.src)} to "
                         f"{_address(verdict.client_out)}")
        if packet.proto in ECHOES and self.device.inspect_icmp:
            verdict.step("INSPECT", "policy-map global_policy\n class inspection_default\n  inspect icmp")
        return verdict

    # --- packets -----------------------------------------------------------
    def _for_all(self, packet: IPv6, iface: Interface) -> IPv6 | None:
        """IPv6 needs its neighbours and routers, and asks for them in groups."""
        if is_discovery(packet) or iface.zone and packet.proto != ICMP6 and packet.dst.is_multicast \
                and flow_of(packet).dst[1] in self.device.stack.ports_in_use(packet.proto):
            return packet
        self.device.stack.drop("the firewall ignores broadcasts", packet)
        return None

    def arriving(self, packet: Any, iface: Interface) -> Any:
        six = packet.src.version == 6
        if six and (packet.dst.is_multicast or is_discovery(packet)):
            return self._for_all(packet, iface)
        network = iface.address.network if iface.address else None
        if not six and (packet.dst == LIMITED_BROADCAST or packet.dst.is_multicast or network and network.prefixlen < 31 \
                and packet.dst == network.broadcast_address):
            if iface.zone and packet.proto != ICMP \
                    and flow_of(packet).dst[1] in self.device.stack.ports_in_use(packet.proto):
                return packet
            self.device.stack.drop("the firewall ignores broadcasts", packet)
            return None
        whole = self.device.stack.whole(packet)
        if whole is None:
            return None
        packet = whole
        if is_error(packet):
            return self._error(packet, iface)
        found = self.connections.find(packet)
        if found:
            conn, forward = found
            if iface.zone != (conn.came_in if forward else conn.goes_out):
                self.device.stack.drop("this connection belongs to another interface", packet)
                return None
            after = self.connections.carry(conn, packet, forward)
            if conn.proto in ECHOES and not forward and not self.device.inspect_icmp:
                # without inspection the firewall does not recognise a reply as one
                return after if self._stateless(packet, after, iface) else None
            return after
        verdict = self.judge(packet, iface)
        if not verdict.allowed:
            self._deny(packet, iface, verdict)
            return None
        if verdict.for_itself:
            return packet
        conn = self.connections.add(flow_of(packet), verdict.client_out, verdict.server_out, iface.zone,
                                    verdict.out.zone)
        return self.connections.carry(conn, packet, True)

    def _error(self, packet: Any, iface: Interface) -> Any:
        found = self.connections.find_error(packet)
        if found:
            after = self.connections.carry_error(found[0], packet, found[1])
            if self.device.inspect_icmp or packet.proto == ICMP6 and packet.payload[0] == Icmp6.TOO_BIG:
                return after  # without the latter nothing big would ever arrive over IPv6
        elif packet.dst in self._own(iface, packet.dst.version):
            return packet  # about something the firewall itself sent
        else:
            after = packet
        return after if self._stateless(packet, after, iface) else None

    def _stateless(self, packet: IPv4, after: IPv4, iface: Interface) -> bool:
        """Judge one packet by the rules alone."""
        verdict = Verdict(server_out=(after.dst, 0))
        try:
            verdict.out = self.device.stack.table(after.dst.version).lookup(after.dst)[0]
        except NoRouteError:
            verdict.deny("ROUTE-LOOKUP", "no-route", "no route")
        else:
            allowed, rule, verdict.access_list = self.permitted(after, iface, verdict.out)
            if not allowed:
                verdict.deny("ACCESS-LIST", "acl", "denied by the rules", rule)
        if not verdict.allowed:
            self._deny(packet, iface, verdict)
        return verdict.allowed

    def _deny(self, packet: IPv4, iface: Interface, verdict: Verdict) -> None:
        """Refuse silently, as firewalls do, so that a stranger learns nothing. Only the log knows."""
        flow, name = flow_of(packet), PROTOCOLS.get(packet.proto, str(packet.proto))
        flags = " ".join(word for bit, word in FLAG_NAMES if tcp_flags(packet) & bit)
        src, dst = _address(flow.src), _address(flow.dst)
        if verdict.code == "no-connection":
            text = f"%ASA-6-106015: Deny TCP (no connection) from {src} to {dst} flags {flags}  " \
                   f"on interface {iface.zone}"
        elif verdict.code == "acl" and verdict.access_list:
            icmp = packet.proto in ECHOES
            target = verdict.server_out
            text = (f"%ASA-4-106023: Deny {name} src {iface.zone}:{packet.src if icmp else src} dst "
                    f"{verdict.out.zone}:{target[0] if icmp else _address(target)}"
                    + (f" (type {packet.payload[0]}, code {packet.payload[1]})" if icmp else "")
                    + f' by access-group "{verdict.access_list}" [0x0, 0x0]')
        elif verdict.code == "acl" and packet.proto == TCP:
            text = f"%ASA-2-106001: Inbound TCP connection denied from {src} to {dst} flags {flags}  " \
                   f"on interface {iface.zone}"
        elif verdict.code == "acl" and packet.proto in ECHOES:
            text = (f"%ASA-3-106014: Deny inbound {name} src {iface.zone}:{packet.src} dst "
                    f"{verdict.out.zone}:{packet.dst} "
                    f"(type {packet.payload[0]}, code {packet.payload[1]})")
        elif verdict.code == "acl":
            text = f"%ASA-2-106006: Deny inbound {name.upper()} from {src} to {dst} on interface {iface.zone}"
        elif verdict.code == "no-route":
            text = f"%ASA-6-110003: Routing failed to locate next hop for {name.upper()} " \
                   f"from {iface.zone}:{src} to {dst}"
        elif verdict.code == "no-port":
            text = f"%ASA-3-305006: portmap translation creation failed for {name} src {iface.zone}:{src} dst " \
                   f"{verdict.out.zone}:{dst}"
        elif verdict.code == "discarded":
            text = f"%ASA-7-710005: {name.upper()} request discarded from {src} to {iface.zone}:{dst}"
        else:
            text = ""
        if text:
            self.device.log(text)
        self.device.emit("firewall.denied", interface=iface.name, zone=iface.zone, reason=verdict.reason,
                         proto=name, src=flow.src, dst=flow.dst)
        self.device.stack.drop(f"firewall: {verdict.reason}", packet)


class Firewall(Router):
    """A firewall with zones, connection tracking and NAT, configured in the style of a Cisco ASA."""

    kind = "firewall"

    @settings(interfaces="ports")
    def __init__(self, name: str, ports: "int | list[str] | dict[str, str | None]" = 4) -> None:
        super().__init__(name, ports)
        self.discovery = None  # a firewall does not introduce itself to the neighbours
        self.stack.gate = self.gate = FirewallGate(self)
        self.stack.v6.forwarding = True
        self.stack.decrement_ttl = False  # and it does not show up in a traceroute
        self.objects: dict[str, NetworkObject] = {}
        self.same_security_inter = self.same_security_intra = False
        self.inspect_icmp = False
        self.dhcp_ranges: dict[str, tuple[IPv4Address, IPv4Address]] = {}
        self.dhcp_options: dict[str, Any] = {"dns": (), "domain": "", "lease": 3600}
        self.dhcp_enabled: set[str] = set()
        self.messages: deque[tuple[float, str]] = deque(maxlen=500)
        self.journal.facility = LOCAL4
        self.managers: list[tuple[str, Any, str]] = []  # "ssh" or "telnet", from which network, in which zone
        self.checked: set[str] = set()  # the ways in that look at the accounts

    def attached(self) -> None:
        super().attached()
        for name, handler in (("connection.opened", self._opened), ("connection.closed", self._closed)):
            self.network.on(name, handler)

    def terminal(self) -> "Terminal":
        from .terminal import FirewallTerminal
        return FirewallTerminal(self)

    @property
    def running_config(self) -> str:
        from .terminal.firewall import running_config
        return running_config(self)

    # --- who may manage it ---------------------------------------------------
    def set_ways(self) -> None:
        """Open the ports that somebody may use."""
        for line in self.logins.lines.values():
            if line.remote:
                line.transport = frozenset(how for how, _, _ in self.managers)
        self.doors.sync()

    def admits(self, how: str, ip: IPv4Address) -> bool:
        """Whether this address may manage the firewall this way."""
        try:
            zone = self.stack.table(ip.version).lookup(ip)[0].zone
        except NoRouteError:
            return False
        return any(way == how and ip in network and name == zone for way, network, name in self.managers)

    # --- zones and rules ---------------------------------------------------
    @property
    def zones(self) -> dict[str, Interface]:
        return {i.zone: i for i in self.interfaces.values() if i.zone}

    def zone(self, interface: str, name: str, address: str | None = None, level: int | None = None) -> None:
        """Name an interface, trust it by ``level`` (100 for "inside", otherwise 0), and switch it on."""
        iface = self.create_interface(interface)
        self.name_zone(iface, name)
        if level is not None:
            if not 0 <= level <= 100:
                raise ConfigurationError("A security level is between 0 and 100")
            iface.level = level
        if address:
            self.set_ip(iface.name, address)
        iface.set_admin(True)

    def name_zone(self, iface: Interface, name: str) -> None:
        if name and self.zones.get(name, iface) is not iface:
            raise ConfigurationError(f"Name \"{name}\" has already been assigned to another interface")
        if name == "any":
            raise InterfaceError('"any" means every zone, so no zone can be called that')
        if name and not iface.zone:
            iface.level = 100 if name == "inside" else 0
        old, iface.zone = iface.zone, name
        if old and old != name:
            self._zone_renamed(iface, old, name)

    def _zone_renamed(self, iface: Interface, old: str, new: str) -> None:
        """Whatever mentions a zone follows its new name, or goes away with it."""
        self.gate.connections.clear()
        for thing in self.objects.values():
            how = thing.translate
            if how and old in (how.real_zone, how.mapped_zone):
                real, mapped = (new if zone == old else zone for zone in (how.real_zone, how.mapped_zone))
                thing.translate = replace(how, real_zone=real, mapped_zone=mapped) if new else None
        if old in self.dhcp_ranges:
            kept = self.dhcp_ranges.pop(old)
            if new:
                self.dhcp_ranges[new] = kept
        if old in self.dhcp_enabled:
            self.dhcp_enabled = self.dhcp_enabled - {old} | ({new} if new else set())
        if not new:
            iface.access_in = iface.access_out = ""
            self.stack.static_routes = [r for r in self.stack.static_routes
                                        if r.interface is not iface or r.source != "S"]
            self.stack.v6.static_routes = [r for r in self.stack.v6.static_routes if r.interface is not iface]
        self.update_dhcp()

    def remove_interface(self, name: str) -> None:
        iface = self.interface(name)
        if not isinstance(iface, Port):
            self.name_zone(iface, "")
        super().remove_interface(name)

    def access_list(self, name: str) -> AccessList:
        return self.access_lists.setdefault(name, AccessList(name))

    def network_of(self, name: str) -> "IPv4Network | IPv6Network | None":
        return self.objects[name].network if name in self.objects else None

    def update_dhcp(self) -> None:
        """Offer addresses on each zone where that is switched on. The gateway is always the firewall."""
        if not self.dhcp_enabled and not self.dhcp_server:
            return
        server = self.serve_dhcp()
        server.pools.clear()
        server.excluded.clear()
        for name in self.dhcp_enabled:
            iface = self.zones.get(name)
            if not iface or not iface.address or name not in self.dhcp_ranges:
                continue
            network, (low, high) = iface.address.network, self.dhcp_ranges[name]
            server.add_pool(DhcpPool(name, network, iface.ip, tuple(self.dhcp_options["dns"]),
                                     self.dhcp_options["domain"], self.dhcp_options["lease"]))
            if low > network.network_address:
                server.excluded.append((network.network_address, low - 1))
            if high < network.broadcast_address:
                server.excluded.append((high + 1, network.broadcast_address))

    # --- the log -----------------------------------------------------------
    def _note(self, name: str, data: "dict[str, Any]") -> None:
        if name in ("link.up", "link.down"):
            up = name == "link.up"
            self.log(f"%ASA-4-{411001 if up else 411002}: Line protocol on Interface {data['interface']}, "
                     f"changed state to {'up' if up else 'down'}")

    def log(self, text: str) -> None:
        self.messages.append((self.clock.now, text))
        self.journal.add(text)
        self.emit("firewall.log", text=text)

    def power_off(self) -> None:
        super().power_off()
        self.messages.clear()

    def _ends(self, event: "Event") -> tuple[str, str, str]:
        """The two sides the way the log writes them: the less trusted one first, unless it is the client."""
        zones = self.zones
        levels = [zones[z].level if z in zones else 0 for z in (event.in_interface, event.out_interface)]
        client = f"{event.in_interface}:{_address(event.client)} ({_address(event.client_out)})"
        server = f"{event.out_interface}:{_address(event.server_out)} ({_address(event.server)})"
        if levels[0] >= levels[1]:
            return "outbound", server, client
        return "inbound", client, server

    def _opened(self, event: "Event") -> None:
        if event.device != self.name:
            return
        way, first, second = self._ends(event)
        name = PROTOCOLS.get(event.proto, str(event.proto)).upper()
        if event.proto in ECHOES:
            self.log(f"%ASA-6-302020: Built {way} {'ICMP' if event.proto == ICMP else 'ICMPv6'} connection for faddr {_address(event.server)} gaddr "
                     f"{_address(event.client_out)} laddr {_address(event.client)}")
        else:
            code = "302013" if event.proto == TCP else "302015"
            self.log(f"%ASA-6-{code}: Built {way} {name} connection {event.number} for {first} to {second}")

    def _closed(self, event: "Event") -> None:
        if event.device != self.name or not self.powered:
            return
        _, first, second = self._ends(event)
        name = PROTOCOLS.get(event.proto, str(event.proto)).upper()
        if event.proto in ECHOES:
            self.log(f"%ASA-6-302021: Teardown {'ICMP' if event.proto == ICMP else 'ICMPv6'} connection for faddr {_address(event.server)} gaddr "
                     f"{_address(event.client_out)} laddr {_address(event.client)}")
            return
        inside_client = first.startswith(event.out_interface + ":")
        why = {"finished": "TCP FINs", "timed out": "Idle Timeout" if event.bytes and event.proto == TCP else "",
               "reset by client": "TCP Reset-I" if inside_client else "TCP Reset-O",
               "reset by server": "TCP Reset-O" if inside_client else "TCP Reset-I"}.get(event.reason, event.reason)
        first, second = (side.split(" (")[0] for side in (first, second))
        self.log(f"%ASA-6-{'302014' if event.proto == TCP else '302016'}: Teardown {name} connection {event.number} "
                 f"for {first} to {second} duration {duration(event.seconds)} bytes {event.bytes} {why}".rstrip())


def duration(seconds: float) -> str:
    whole = int(seconds)
    return f"{whole // 3600}:{whole // 60 % 60:02d}:{whole % 60:02d}"


def connection_flags(conn: Connection, inbound: bool) -> str:
    """The letters "show conn" uses."""
    if conn.proto != TCP:
        return "-"
    letters = {"new": "aB" if inbound else "saA", "open": "UIO", "closing": "UfIO"}.get(conn.state, "UfFRIO")
    return letters + ("B" if inbound and conn.state != "new" else "")
