"""The devices: PC, Router, Switch and Layer3Switch, assembled from shared parts."""
from __future__ import annotations

import re
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network
from typing import TYPE_CHECKING, Any, Callable, Iterable

from . import layout, packages, renamed
from .access_lists import AccessList, AccessList6
from .archive import Archive
from .addresses import (IP, UNSPECIFIED6, Mac, endpoint, to_any, to_any_network, to_interface6, to_ip, to_ip6,
                        to_network6)
from .bridge import Bridge
from .channels import MAX_CHANNELS
from .clock import Clock
from .computer import STARTUP, System
from .discovery import Discovery
from .duties import Duties
from .files import FileSystem
from .errors import (SpectreError, ConfigurationError, DeviceNotAttachedError, DnsError, InterfaceError,
                     NameNotFoundError, NetworkError, NoFreeInterfaceError, PacketDecodeError, PacketError,
                     SignInError,                     TcpTimeoutError, TransportError, UnknownInterfaceError, WirelessError)
from .events import Event
from .ipsec import Ike, simple_tunnel
from .interfaces import Interface, Loopback, Null, Port, PortChannel, SubInterface, Svi, full_name
from .packets.dhcp6 import Dhcp6Message
from .packets import DhcpMessage, DnsRecord, Ethernet, UdpDatagram
from .packets.ppp import ETH_PPPOE, ETH_PPPOE_DATA, is_serial
from .packets.dot11 import ETH_EAPOL
from .packets.lacp import ETH_SLOW, SLOW_MAC
from .packets.stp import IEEE_MAC, PVST_MAC
from .nat import RouterGate
from .bgp import Bgp
from .fronts import front_for
from .logins import Logins
from .copying import FileSession, RouterFiles, sign_in
from .remote import Doors, RemoteTerminal
from .gateways import Gateways
from .ospf import Ospf
from .ospf3 import Ospf3
from .policy import Policy
from .pppoe import Dialer, Lines, VirtualTemplate
from .port_security import PortSecurity
from .power import PowerSupply
from .recovery import Recovery
from .serial_line import SerialPort
from .services import DhcpClient, DhcpPool, DhcpServer, DnsServer, Resolver
from .services.dns import RouterNames, reverse_name
from .services.dhcp import relay
from .services.dhcp6 import MONTH, WEEK, Dhcp6Client, Dhcp6Pool, Dhcp6Server
from .services.radius import LoginServer, RadiusServer
from .services.tacacs import TacacsServer
from .services.printing import print_document
from .services.rtsp import StreamResult, watch
from .services.http import HttpServer
from .services.syslog import CiscoJournal, Journal, StyledJournal
from .services.voice import CallServer
from .routing import RoutingTable
from .stack import IPStack
from .stateful import FlowGate
from .styles import engine_name, port_names, shown_name, style_of
from .tcp import TcpConnection
from .vms import Hypervisor, Machine
from .tunnels import Tunnel
from .wlan import Heard, Profile, WlanPort
from .dot1x import Supplicant
from .port_access import PortAccess
from .scan import ScanResult, scan
from . import iperf
from .tools import Ping, PingResult, Traceroute, TraceResult

if TYPE_CHECKING:
    from .daemons import Daemon
    from .network import Network
    from .packets.discovery import Introduction
    from .terminal.base import Terminal

BOOT = 30.0  # seconds that a reload takes
DEFAULT_ROUTE, DEFAULT_ROUTE6 = IPv4Network("0.0.0.0/0"), IPv6Network("::/0")


class Device(Duties):
    """Shared behaviour. Every device has interfaces, an IP stack and a resolver."""

    kind = "device"
    command_line = False  # whether people can sign in to it
    kind_of_computer = False  # whether it has an operating system for people to use
    copies: tuple[str, ...] = ()  # how files can be copied over SSH: "sftp", "scp"
    adapter = True  # has its own plug
    power_class = 0  # 1 to 4 for devices that can run on power from their cable (see power.py)
    watts = 0.0  # what it really uses
    dhcp_wait = 0.0  # seconds to wait for word from the switch before asking for an address
    follows_dhcp6 = True  # asks a DHCPv6 server when a router says so
    ipv6 = False  # gives itself IPv6 addresses and follows routers, as computers do
    shared = False  # True for hubs, where everyone takes turns on one cable
    forwarding = False
    default_ttl = 64
    queue_while_arping = True
    arp_timeout = 300.0
    stack_type: type[IPStack] = IPStack
    saved_fields: tuple[str, ...] = ()  # attributes of a type of your own that ``Network.save`` keeps
    own_types: "dict[str, type[Device]]" = {}  # types made outside this package, by module and name

    def __init_subclass__(cls, **options: Any) -> None:
        super().__init_subclass__(**options)
        if not cls.__module__.startswith("spectrenet."):
            Device.own_types[f"{cls.__module__}.{cls.__name__}"] = cls

    def __init__(self, name: str) -> None:
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,62}", name or ""):
            raise ConfigurationError(
                f"{name!r} is not a usable device name", hint="Use letters, digits, - and _, starting with a letter.")
        self.name = self.hostname = name
        self.network: "Network | None" = None
        self.base_mac = Mac(0)
        self.powered = True  # running now
        self.switched_on = True  # its own switch. A device without an adapter also needs power from its cable
        self.feed: "Port | None" = None  # the port that powers it
        self.supply: "PowerSupply | None" = None  # what it can give others
        self.interfaces: dict[str, Interface] = {}
        self.stack = self.stack_type(self, forwarding=self.forwarding, ttl=self.default_ttl,
                             queue_while_arping=self.queue_while_arping, arp_timeout=self.arp_timeout)
        self.resolver = Resolver(self)
        self.dhcp_clients: dict[str, DhcpClient] = {}
        self.dhcp_server: DhcpServer | None = None
        self.dhcp6_clients: dict[str, Dhcp6Client] = {}
        self.dhcp6_server: Dhcp6Server | None = None
        self.local_pools6: dict[str, tuple[IPv6Network, int]] = {}  # networks to give away, and the size of each part
        self.dns_server: DnsServer | None = None
        self.call_server: CallServer | None = None
        self.radius_server: RadiusServer | None = None
        self.discovery: "Discovery | None" = None
        self.pppoe: Lines | None = None  # logging in to a provider, or being one
        self.users: dict[str, str] = {}  # names and passwords of those who may log in
        self.tacacs_server: TacacsServer | None = None
        self.logins = Logins(self)  # who may use this device itself, and through which lines
        self.doors = Doors(self)
        self.boots = 0  # how often it was reloaded
        self._programs: list[Any] = []  # what runs in the background of a PC, such as tcpdump
        self.local_pools: dict[str, tuple[IPv4Address, IPv4Address]] = {}  # addresses to hand out to them
        self._start_duties()
        self._dhcp_socket: Any = None
        self._ping_id = 0

    # --- plumbing ----------------------------------------------------------
    @property
    def clock(self) -> Clock:
        if self.network is None:
            raise DeviceNotAttachedError(f"{self.name} has not been added to a network")
        return self.network.clock

    def attached(self) -> None:
        """Called by the network once the device has a clock and a MAC address."""
        for iface in list(self.interfaces.values()):
            iface.refresh()
        self.doors.sync()
        if self.discovery:
            self.discovery.start()
        if self.powered:
            if self.dns_server:
                self.dns_server.resume()
            self._duties_begin()

    def leaving(self) -> None:
        """Called before it is taken out of the network."""

    def emit(self, name: str, /, **data: Any) -> None:
        if self.network:
            if self.powered:
                self._note(name, data)
            self.network.events.emit(name, self.network.clock.now, self.name, data)

    def next_ping_id(self) -> int:
        gate = self.stack.gate
        for _ in range(65535):
            self._ping_id = self._ping_id % 65535 + 1
            if not gate or not gate.port_in_use(self._ping_id):
                break
        return self._ping_id

    def recent_ping_ids(self) -> set[int]:
        return set(range(max(1, self._ping_id - 7), self._ping_id + 1))

    def add_port(self, name: str, *, switched: bool = False) -> Port:
        name = self.engine_name(name)
        if name in self.interfaces:
            raise InterfaceError(f"{self.name} already has an interface called {name}")
        index = len(self.ports)
        if index >= 250:
            raise InterfaceError("A device can have at most 250 ports")
        port = SerialPort(self, name, index) if name.startswith("Serial") else Port(self, name, index, switched=switched)
        port.v6.autoconf = self.ipv6
        self.interfaces[name] = port
        return port

    def engine_name(self, name: str) -> str:
        """The full name of an interface that somebody may have shortened."""
        return full_name(name)

    def interface(self, name: str) -> Interface:
        full = self.engine_name(name)
        found = self.interfaces.get(name) or self.interfaces.get(full)
        if not found and full == "Null0" and isinstance(self, CiscoDevice) and self.forwarding:
            return self.create_interface("Null0")  # always there on a router
        if not found:
            raise UnknownInterfaceError(f"{self.name} has no interface {name!r}", device=self.name,
                                        interface=name, hint=f"It has: {', '.join(self.interfaces)}")
        return found

    __getitem__ = interface

    def __iter__(self) -> Any:
        return iter(self.interfaces.values())

    @property
    def ports(self) -> list[Port]:
        """The physical ports."""
        return [i for i in self.interfaces.values() if isinstance(i, Port) and i.physical]

    def free_port(self) -> Port:
        for port in self.ports:
            if port.link is None:
                return port
        raise NoFreeInterfaceError(f"Every port on {self.name} is already cabled")

    def interface_changed(self, iface: Interface) -> None:
        self.emit("link.up" if iface.is_up else "link.down", interface=iface.name, admin_up=iface.admin_up)
        self.stack.interface_changed(iface)
        if self.discovery and isinstance(iface, Port) and iface.physical:
            self.discovery.interface_changed(iface)
        if self.agent:
            self.agent.link_changed(iface)
        for other in list(self.interfaces.values()):
            if isinstance(other, SubInterface) and other.parent is iface:
                other.refresh()
        if iface.name in self.dhcp_clients:
            self.dhcp_clients[iface.name].interface_changed()
        if self.pppoe:
            self.pppoe.changed(iface)
        if isinstance(iface, Port) and iface.supplicant:
            iface.supplicant.begin()
        self.addresses_changed()

    def receive(self, port: Port, raw: bytes) -> None:
        port.counters["rx_packets"] += 1
        port.counters["rx_bytes"] += len(raw)
        self.emit("frame.received", interface=port.name, raw=raw)
        if isinstance(port, SerialPort) and is_serial(raw):
            port.arrived(raw)
            return
        try:
            frame = Ethernet.decode(raw)
        except PacketDecodeError as exc:
            port.counters["crc_errors"] += 1
            self.emit("frame.dropped", interface=port.name, reason=exc.message, raw=raw)
            return
        if not (self.discovery and self.discovery.receive(port, frame)):
            self.handle_frame(port, frame)

    def handle_frame(self, port: Port, frame: Ethernet) -> None:
        iface: Interface = port
        if frame.ethertype == ETH_EAPOL:
            if port.supplicant:
                port.supplicant.receive(frame)
            return
        if frame.vlan is not None:
            iface = next((i for i in self.interfaces.values() if isinstance(i, SubInterface)
                          and i.parent is port and i.vlan == frame.vlan and i.is_up), None)
            if iface is None:
                self.emit("frame.dropped", interface=port.name, reason=f"no interface for VLAN {frame.vlan}",
                          raw=b"")
                return
        if frame.ethertype in (ETH_PPPOE, ETH_PPPOE_DATA):
            if self.pppoe and (frame.dst == iface.mac or frame.dst.is_group):
                self.pppoe.receive(iface, frame)
        elif frame.dst == port.mac or frame.dst.is_group or frame.dst in iface.virtual:
            self.stack.receive(iface, frame.ethertype, frame.payload, broadcast=frame.dst.is_group)

    def neighbor_heard(self, port: Port, info: "Introduction") -> None:
        """A neighbour introduced itself with CDP or LLDP."""
        if self.supply:
            self.supply.heard(port, info)

    def address_bound(self, iface: Interface, lease: DhcpMessage) -> None:
        """DHCP gave an interface its address, or renewed it."""

    def dhcp6_bound(self, iface: Interface, lease: Dhcp6Message) -> None:
        """A DHCPv6 server answered."""

    def addresses_changed(self) -> None:
        """An interface gained or lost an address, or went up or down."""

    def routes_changed(self) -> None:
        """The routing table is not what it was."""

    def hears_dhcp6(self, iface: Interface) -> bool:
        """Whether DHCPv6 questions on this interface are for us, as a server or a relay."""
        server = self.dhcp6_server
        return bool(iface.v6.relays) or server is not None and (server.everywhere or iface.name in server.interfaces)

    def router_advised(self, iface: Interface, managed: bool, other: bool) -> None:
        """A router said whether to ask a DHCPv6 server for an address, or for other settings only."""
        client = self.dhcp6_clients.get(iface.name)
        if not self.follows_dhcp6 or client and not client.hinted:
            return
        if client and not (managed or other):
            del self.dhcp6_clients[iface.name]
            client.stop()
        elif (managed or other) and (not client or client.address != managed):
            client = client or Dhcp6Client(self, iface)
            client.address, client.hinted = managed, True
            self.dhcp6_clients[iface.name] = client
            client.start()

    def ask_dhcp6(self, interface: str, address: bool = True, prefix: str = "", rapid: bool = False) -> Dhcp6Client:
        """Ask a DHCPv6 server for an address on an interface, for a network under the name ``prefix``, or for both.

        Other interfaces can then have a part of that network, with ``use_prefix``.
        """
        iface = self.interface(interface)
        if isinstance(iface, Port) and iface.switched:
            raise InterfaceError(f"{iface.name} is a switch port",
                                 hint="Use a VLAN interface, or a routed port.")
        client = self.dhcp6_clients.get(iface.name)
        if client:
            client.stop()
        else:
            client = self.dhcp6_clients[iface.name] = Dhcp6Client(self, iface)
        client.address, client.prefix, client.rapid, client.hinted = address, prefix, rapid, False
        if address or prefix:
            self.stack.v6.set_enabled(iface, True) if not iface.v6.active else client.start()
        else:
            del self.dhcp6_clients[iface.name]
        return client

    def use_prefix(self, interface: str, prefix: str, address: str = "::1/64") -> None:
        """Give an interface a part of a network that DHCPv6 will give us. "::5:0:0:0:1/64" takes the fifth /64."""
        iface = self.interface(interface)
        iface.v6.from_prefix.append((prefix, to_interface6(address)))
        self.stack.v6.split_prefixes(iface)

    def serve_dhcp6(self, network: str | None = None, dns: "str | list[str] | None" = None, *, name: str = "LAN",
                    domain: str = "", lease: int = MONTH, prefixes: str | None = None, size: int = 56,
                    tftp: "str | list[str] | None" = None) -> Dhcp6Server:
        """Start a DHCPv6 server on every interface, with a first pool when ``network`` or ``prefixes`` is given.

        ``prefixes`` is a big network, of which every router that asks gets a part with ``size`` bits for itself.
        Devices only ask once a router advertises that they should. ``tftp`` tells phones where to go.
        """
        if not self.dhcp6_server:
            self.dhcp6_server = Dhcp6Server(self)
        self.dhcp6_server.everywhere = True
        if network or prefixes:
            servers = [dns] if isinstance(dns, str) else dns or []
            pool = Dhcp6Pool(name, to_network6(network) if network else None, tuple(map(to_ip6, servers)), domain,
                             lease, min(WEEK, lease), name if prefixes else "",
                             tuple(map(to_ip6, [tftp] if isinstance(tftp, str) else tftp or [])))
            if prefixes:
                whole = to_network6(prefixes)
                if not whole.prefixlen <= size <= 128:
                    raise ConfigurationError(f"{whole} has no parts of /{size}")
                self.local_pools6[name] = whole, size
            self.dhcp6_server.pools[name] = pool
        return self.dhcp6_server

    def relay_dhcp(self, datagram: UdpDatagram, packet: Any, iface: Interface | None) -> bool:
        """Pass a DHCP message on to a server elsewhere. True when that was all there was to do with it."""
        return False

    def port_shut(self, port: Port) -> None:
        """A port was shut because something was wrong."""

    def sending(self, port: Port, frame: Ethernet) -> None:
        """A frame is about to leave."""

    def urgent(self, port: Port, frame: Ethernet) -> bool:
        """Whether a frame may overtake others that wait for the same cable."""
        return False

    # --- power -------------------------------------------------------------
    def cable_power(self, feed: "Port | None") -> None:
        """Power arrived over the cable, or went away."""
        self.feed, switched_on = feed, self.switched_on
        if feed is None:
            self.power_off()
            self.switched_on = switched_on
        elif switched_on:
            self.power_on()

    def _tell_feed(self) -> None:
        """Let the port at the other end notice that this device wants power, or no longer does."""
        link = self.ports[0].link if self.power_class and not self.adapter and self.ports else None
        if link:
            port = link.other(self.ports[0])
            if port.device.supply:
                port.device.supply.check(port)

    def power_off(self) -> None:
        self.switched_on = False
        if self.powered:
            programs, self._programs = self._programs, []
            for program in programs:
                program.killed = True
                program.stop()
            if self.pppoe:
                self.pppoe.reset()
            self.stack.reset()
            for client in self.dhcp_clients.values():
                client.stop(release=False)
            if self.dhcp6_server:
                self.dhcp6_server.reset()
            if self.radius_server:
                self.radius_server.reset()
            if self.dns_server:
                self.dns_server.reset()
            self.resolver.cache.clear()
            if self.call_server:
                self.call_server.reset()
            if self.discovery:
                self.discovery.clear()
            self._duties_end()
            self.powered = False
            self.emit("device.power", on=False)
            for iface in list(self.interfaces.values()):
                iface.refresh()
        self._tell_feed()

    def power_on(self) -> None:
        """Switch it on. Without an adapter it only starts once its cable brings power."""
        self.switched_on = True
        if not self.adapter and self.feed is None:
            self._tell_feed()
        elif not self.powered:
            self.powered = True
            self.emit("device.power", on=True)
            for iface in list(self.interfaces.values()):
                iface.refresh()
            self._duties_begin()
            if self.dns_server:
                self.dns_server.resume()

    # --- configuration -----------------------------------------------------
    def set_ip(self, interface: str, address: str | None) -> None:
        """Give an interface an address such as "10.0.1.10/24", "dhcp", or None to clear it."""
        iface = self.interface(interface)
        if isinstance(iface, Port) and iface.switched and address is not None:
            raise InterfaceError(f"{iface.name} is a switch port",
                                 hint="Put the address on a VLAN interface, or use a routed port.")
        client = self.dhcp_clients.pop(iface.name, None)
        if client:
            client.stop()
        if address == "dhcp":
            self.stack.set_address(iface, None)
            self.dhcp_clients[iface.name] = DhcpClient(self, iface)
            if self.network and iface.is_up:
                self.dhcp_clients[iface.name].start()
        else:
            self.stack.set_address(iface, address)

    def add_ip(self, interface: str, address: str) -> None:
        """One more IPv4 address, such as "10.0.2.10/24", next to the ones that are there."""
        iface = self.interface(interface)
        if isinstance(iface, Port) and iface.switched or iface.name in self.dhcp_clients or not iface.address:
            self.set_ip(interface, address)
        else:
            self.stack.add_address(iface, address)

    def remove_ip(self, interface: str, address: str) -> None:
        """Take one IPv4 address away. The next one, if any, becomes the first."""
        self.stack.remove_address(self.interface(interface), to_ip(address.partition("/")[0]))

    def set_speed(self, interface: str, megabits: int | None) -> None:
        """Make a port slower than it could be: 10, 100 or 1000 Mbit/s. None lets both ends agree on the best."""
        port = self.interface(interface)
        if not isinstance(port, Port) or not port.physical or port.wireless:
            raise InterfaceError(f"{port.name} takes no cable, so it has no speed to choose")
        if getattr(self, "os", "") in ("eos", "junos", "routeros"):
            raise ConfigurationError(f"The speed of a port can't be chosen on {self.os} yet")
        if megabits is not None and (megabits not in (10, 100, 1000) or megabits * 1_000_000 > port.rated):
            raise InterfaceError(f"{port.name} can't do {megabits} Mbit/s")
        port.fixed_speed = megabits * 1_000_000 if megabits else None

    def add_ip6(self, interface: str, address: str = "auto") -> None:
        """Give an interface an IPv6 address, such as "2001:db8::10/64". It may have several.

        "auto" follows what routers advertise, which PCs do from the start. "dhcp" asks a DHCPv6 server.
        """
        iface = self.interface(interface)
        if isinstance(iface, Port) and iface.switched:
            raise InterfaceError(f"{iface.name} is a switch port",
                                 hint="Put the address on a VLAN interface, or use a routed port.")
        if address == "auto":
            self.stack.v6.set_autoconf(iface, True)
        elif address == "dhcp":
            self.ask_dhcp6(iface.name)
        else:
            self.stack.v6.add_address(iface, address)

    def remove_ip6(self, interface: str, address: str | None = None) -> None:
        """Take away one IPv6 address, or with no address switch IPv6 off on that interface."""
        iface = self.interface(interface)
        if address is None:
            client = self.dhcp6_clients.pop(iface.name, None)
            if client:
                client.stop()
            iface.v6.from_prefix.clear()
            iface.v6.enabled = False
            self.stack.v6.set_autoconf(iface, False)
        self.stack.v6.remove_address(iface, address)

    def ip6(self, interface: str | None = None) -> list[IPv6Address]:
        """The IPv6 addresses in use, on one interface or all of them, with link-local ones last."""
        chosen = [self.interface(interface)] if interface else self.stack.v6.interfaces
        return sorted((a.ip for i in chosen if i.is_up for a in self.stack.v6.usable(i)), key=lambda a: a.is_link_local)

    def _via(self, text: str) -> "tuple[RoutingTable, IP, Interface | None]":
        """Which routing table a next hop belongs in. fe80::1%eth0 also names the way out."""
        ip = to_any(text)
        if ip.version == 4:
            return self.stack, ip, None
        if ip.is_link_local and not ip.scope_id:
            raise ConfigurationError(f"{ip} could be on any interface", hint=f"Name one, such as {ip}%eth0.")
        return self.stack.v6, IPv6Address(ip.packed), self.interface(ip.scope_id) if ip.scope_id else None

    def add_route(self, network: str, via: str, distance: int = 1) -> None:
        net, (table, ip, iface) = to_any_network(network), self._via(via)
        if net.version != ip.version:
            raise ConfigurationError(f"{network} and {via} are not the same kind of address")
        table.add_route(net, ip, iface, distance)

    def remove_route(self, network: str, via: str | None = None) -> None:
        net = to_any_network(network)
        table = self.stack if net.version == 4 else self.stack.v6
        table.remove_route(net, self._via(via)[1] if via else None)

    @property
    def gateway(self) -> IPv4Address | None:
        routes = [r for r in self.stack.static_routes if r.network == DEFAULT_ROUTE]
        return min(routes, key=lambda r: r.distance).next_hop if routes else None

    @property
    def gateway6(self) -> IPv6Address | None:
        route = self.stack.v6.via(UNSPECIFIED6)
        return route.next_hop if route else None

    def set_gateway(self, gateway: str | None) -> None:
        """Send everything for elsewhere this way. An IPv6 gateway stands beside the IPv4 one."""
        if gateway and ":" in gateway:
            v6 = self.stack.v6
            v6.static_routes = [r for r in v6.static_routes if r.network != DEFAULT_ROUTE6]
            self.add_route("::/0", gateway)
            return
        new = to_ip(gateway) if gateway else None
        self.stack.static_routes = [r for r in self.stack.static_routes
                                    if r.network != DEFAULT_ROUTE or r.source == "D"]
        if new:
            self.stack.add_route(DEFAULT_ROUTE, new)

    def set_dns(self, *servers: str) -> None:
        self.resolver.servers = [to_any(s) for s in servers]
        self.resolver.from_dhcp = False
        self.resolver.cache.clear()

    def dhcp_socket(self) -> Any:
        if self._dhcp_socket is None:
            def receive(data: bytes, *_: Any) -> None:
                try:
                    message = DhcpMessage.decode(data)
                except PacketError:
                    return
                for client in list(self.dhcp_clients.values()):
                    client.receive(message)
            self._dhcp_socket = self.stack.udp_open(68, receive)
        return self._dhcp_socket

    def status(self) -> str:
        """A short look at the device from the outside."""
        return "\n".join(f"{p.short:<9}{'up' if p.is_up else 'down':<6}{p.address or ''}".rstrip()
                         for p in self.interfaces.values())

    # --- services ----------------------------------------------------------
    def serve_dns(self, records: dict[str, str] | None = None, forwarder: str | None = None, *,
                  recursion: "bool | None" = None) -> DnsServer:
        """Start a DNS server. ``records`` maps names to addresses; reverse records come free.

        For a server like those on the internet, go on with ``add_zone`` and, to find names from the root servers down, with
        ``recursion=True`` and ``use_roots``.
        """
        if self.dns_server:
            raise ConfigurationError(f"{self.name} already runs a DNS server")
        self.dns_server = DnsServer(self, records, forwarder, recursion=recursion)
        self._dns_made(self.dns_server)
        return self.dns_server

    def _dns_made(self, server: DnsServer) -> None:
        """There is a DNS server now."""

    def serve_dhcp(self, network: str | None = None, router: str | None = None,
                   dns: "str | list[str] | None" = None, *, name: str = "LAN", domain: str = "",
                   lease: int = 86400, exclude: Iterable[tuple[str, str]] = (),
                   tftp: "str | list[str] | None" = None) -> DhcpServer:
        """Start a DHCP server, with a first pool when ``network`` is given. ``tftp`` tells phones where to go."""
        pool = DhcpPool.make(name, network, router, dns, domain, lease, tftp) if network else None
        if not self.dhcp_server:
            # Cisco gear ignores requests marked by a snooping switch until "ip dhcp relay information trust-all"
            self.dhcp_server = DhcpServer(self, trust_agents=not isinstance(self, (Router, Switch)))
        if pool:
            self.dhcp_server.add_pool(pool)
        for first, last in exclude:
            self.dhcp_server.exclude(first, last)
        return self.dhcp_server

    def serve_voice(self, numbers: "dict[str, Any] | None" = None) -> CallServer:
        """Start a call server for phones. ``numbers`` maps each number to a phone, its MAC address, or None for any."""
        if not self.call_server:
            self.call_server = CallServer(self)
        for number, phone in (numbers or {}).items():
            self.call_server.add(number, phone)
        return self.call_server

    def serve_radius(self, users: "dict[str, str] | None" = None, secret: str = "") -> RadiusServer:
        """Start a login server for company Wi-Fi, routers and switches. ``users`` maps names to passwords.

        Access points and other devices that ask need the same ``secret``. ``.add(name, password, privilege)`` adds
        somebody with other rights.
        """
        if not self.radius_server:
            self.radius_server = RadiusServer(self)
        if secret:
            self.radius_server.secret = secret
        for name, password in (users or {}).items():
            self.radius_server.add(name, password)
        return self.radius_server

    def serve_tacacs(self, secret: str = "", enable: str = "") -> TacacsServer:
        """Start a TACACS+ server, which decides who may use the routers and switches that ask it.

        They need the same ``secret``. Add people with ``.add(name, password, privilege)``. ``enable`` is the
        password for "enable", for devices that ask here for that too.
        """
        if not self.tacacs_server:
            self.tacacs_server = TacacsServer(self)
        self.tacacs_server.secret = secret or self.tacacs_server.secret
        self.tacacs_server.enable = enable or self.tacacs_server.enable
        return self.tacacs_server

    # --- being used from elsewhere, and using others ------------------------
    def add_user(self, name: str, password: str, privilege: int = 15) -> None:
        """Give somebody an account on this device. ``privilege`` 15 may do everything, 1 may only look."""
        if not 0 <= privilege <= 15:
            raise ConfigurationError("A privilege level is a number from 0 to 15")
        if not password:
            raise ConfigurationError("A login needs a name and a password")
        self.logins.add(name, secret=self.logins.salted(password), privilege=privilege)
        if self.kind_of_computer and self.network:
            self.system.make_home(self.system.account(name))

    def serve_ssh(self, users: "dict[str, str] | None" = None, *, telnet: bool = False) -> None:
        """Let people sign in over the network with SSH. ``users`` maps names to passwords, and they may do everything.

        ``telnet`` opens the older way in as well, which sends every password in the clear.
        """
        self.terminal().close()  # complains when there is no command line
        if self.kind == "pc":
            self.files.own.folders_to(self.files.place(self.files.home + "/.ssh"))
        for name, password in (users or {}).items():
            self.add_user(name, password)
        logins = self.logins
        if not logins.host_key():
            logins.make_key()
        for line in logins.lines.values():
            if line.remote:
                line.transport = frozenset({"ssh", "telnet"} if telnet else {"ssh"})
                line.login = "local"
        self.doors.sync()

    def ssh(self, target: "str | IP", user: str, password: str = "", *, port: int = 22) -> RemoteTerminal:
        """Sign in to another device. The result has ``execute(line)``, ``prompt`` and ``close()``.

        Raises SignInError for a wrong password, and TcpRefusedError when SSH is not switched on there.
        """
        session = RemoteTerminal(self, self.resolve(target), "ssh", user, port)
        session.reach()
        if not session.trust() and not session.sign_in(password):
            session.close()
            raise SignInError(f"{session.ip} did not accept this name and password")
        session.read()
        return session

    def sftp(self, target: "str | IP", user: str, password: str = "", *, port: int = 22) -> FileSession:
        """Work with the files of another computer: ``read(path)``, ``write(path, data)``, ``list(path)`` and more.

        Raises SignInError for a wrong password, or when there is no SFTP over there.
        """
        return FileSession(sign_in(self, self.resolve(target), user, password, port, subsystem="sftp"))

    def telnet(self, target: "str | IP", port: int = 23) -> RemoteTerminal:
        """Open a Telnet session. Names and passwords are typed with ``execute``, as a person would."""
        session = RemoteTerminal(self, self.resolve(target), "telnet", port=port)
        session.reach()
        session.greeting = session.read()
        return session

    # --- tools that run the clock until they finish ------------------------
    def _finish(self, done: Callable[[], bool]) -> None:
        self.clock.run(until=done)

    def _settle(self, ip: IP) -> None:
        """Wait for new IPv6 addresses to pass their check, as a person typing the next command would."""
        if ip.version == 6 and self.stack.v6.settling:
            self.clock.run(3, until=lambda: not self.stack.v6.settling)

    def resolve_all(self, name: str, version: int | None = None) -> list[IP]:
        """Every address of a name. ``version`` asks only for IPv4 (4) or IPv6 (6) ones."""
        found: list[tuple[list[IP], SpectreError | None]] = []
        self.resolver.resolve(str(name), lambda ips, error: found.append((ips, error)), version)
        if not found:
            self._finish(lambda: bool(found))
        if not found:
            raise DnsError(f"The lookup of {name} never finished")
        if found[0][1]:
            raise found[0][1]
        return found[0][0]

    def resolve(self, name: "str | IP", version: int | None = None) -> IP:
        """Name to address. Addresses pass straight through."""
        return self.resolve_all(str(name), version)[0]

    def query(self, name: str, type: str = "A", server: str | None = None) -> tuple[DnsRecord, ...]:
        """Ask DNS directly for any record type, skipping the hosts table."""
        found: list = []
        self.resolver.query(name, type, lambda message, error: found.append((message, error)),
                            to_any(server) if server else None)
        if not found:
            self._finish(lambda: bool(found))
        message, error = found[0]
        if error:
            raise error
        return message.answers

    def reverse(self, ip: "str | IP") -> str:
        """Address to name, from the hosts table or a PTR record."""
        ip = to_any(ip)
        for name, known in [*self.resolver.hosts.items(), *self.resolver.hosts6.items()]:
            if known == ip:
                return name
        for record in self.query(reverse_name(ip), "PTR"):
            if record.type == "PTR":
                return record.value
        raise NameNotFoundError(f"{ip} has no name", ip=ip)

    def ping(self, target: "str | IP", count: int = 4, *, version: int | None = None, **options: Any) -> PingResult:
        """Options: size, timeout, interval, ttl, dont_fragment. ``version`` is 4 or 6, for names that have both."""
        ip = self.resolve(target, version)
        self._settle(ip)
        if not self.stack.is_local(ip):
            self.stack.source_for(ip)  # raises when there is no way out at all
        ping = Ping(self, ip, count=count, **options)
        self._finish(lambda: ping.done)
        return ping.result

    def scan_ports(self, target: "str | IP", ports: "Iterable[int] | None" = None, kind: str = "syn", *,
                   version: int | None = None, look: bool = True) -> ScanResult:
        """Find out which ports are open, as nmap does. ``kind`` is "syn", "connect" or "udp". Without ``ports`` it tries
        the 1000 most usual ones, and with an empty list it only looks whether anybody is there. ``look=False`` skips that."""
        ip = self.resolve(target, version)
        self._settle(ip)
        return scan(self, ip, ports, kind, look=look)

    def measure_speed(self, target: "str | IP", seconds: float = 10.0, *, port: int = iperf.PORT, parallel: int = 1,
                      udp: bool = False, reverse: bool = False, rate: float = 0.0) -> iperf.Report:
        """How fast data gets to ``target``, as iperf3 measures it. The other side must run ``serve_speed_tests()``.
        ``rate`` is in bits per second; 0 means as fast as it goes, and 1 Mbit/s with ``udp``."""
        ip = self.resolve(target)
        self._settle(ip)
        return self._wait(lambda done: iperf.IperfTest(self, ip, done, port=port, seconds=seconds, parallel=parallel, udp=udp,
                                                       reverse=reverse, rate=rate))

    def serve_packages(self, port: int = 80) -> HttpServer:
        """Be the place that programs are installed from, for ``apt``, ``brew`` and ``winget``. Computers look for it by
        the name packages.spectre.test."""
        return packages.serve(self, port)

    def serve_speed_tests(self, port: int = iperf.PORT) -> iperf.IperfServer:
        """Answer the speed tests of ``measure_speed`` and iperf3."""
        return iperf.IperfServer(self, port)

    def traceroute(self, target: "str | IP", *, version: int | None = None, **options: Any) -> TraceResult:
        """Options: max_hops, probes, timeout, method ("udp" or "icmp")."""
        ip = self.resolve(target, version)
        self._settle(ip)
        trace = Traceroute(self, ip, **options)
        self._finish(lambda: trace.done)
        return trace.result

    # --- the same without running the clock, for games and event handlers ----
    def _start(self, target: "str | IP", version: int | None, on_done: Callable, begin: Callable[[IP], Any]) -> None:
        """Look a name up and begin. Whatever goes wrong is told to ``on_done(None, error)``."""
        def ready(ip: IP, tries: int = 30) -> None:
            if ip.version == 6 and self.stack.v6.settling and tries:
                self.clock.after(0.1, ready, ip, tries - 1)
                return
            try:
                if not self.stack.is_local(ip):
                    self.stack.source_for(ip)
                begin(ip)
            except NetworkError as exc:
                on_done(None, exc)

        def found(ips: list[IP], error: SpectreError | None) -> None:
            if error:
                on_done(None, error)
            else:
                ready(ips[0])
        self.resolver.resolve(str(target), found, version)

    def start_ping(self, target: "str | IP", on_done: "Callable[[PingResult | None, SpectreError | None], Any]",
                   count: int = 4, *, version: int | None = None, **options: Any) -> None:
        """Like ``ping``, but returns at once. ``on_done(result, error)`` is called when it is over.

        For game loops and event handlers, where the clock already runs. ``error`` is None unless it could not start.
        """
        self._start(target, version, on_done, lambda ip: Ping(
            self, ip, count=count, on_done=lambda result: on_done(result, None), **options))

    def start_traceroute(self, target: "str | IP", on_done: "Callable[[TraceResult | None, SpectreError | None], Any]",
                         *, version: int | None = None, **options: Any) -> None:
        """Like ``traceroute``, but returns at once. ``on_done(result, error)`` is called when it is over."""
        self._start(target, version, on_done, lambda ip: Traceroute(
            self, ip, on_done=lambda result: on_done(result, None), **options))

    def tcp_connect(self, target: "str | IP", port: int, timeout: float = 130.0) -> TcpConnection:
        """Connect and wait for the handshake. Raises a TransportError if it fails.

        A name with several addresses is tried at each of them in turn.
        """
        ips = self.resolve_all(str(target))
        for ip in ips[:-1]:
            try:
                return self._connect(ip, port, timeout)
            except (NetworkError, TransportError):
                pass
        return self._connect(ips[-1], port, timeout)

    def _connect(self, ip: IP, port: int, timeout: float) -> TcpConnection:
        self._settle(ip)
        conn = self.stack.tcp.connect(ip, port)
        self.clock.run(timeout, until=lambda: conn.state != "SYN_SENT")
        if conn.state == "SYN_SENT":
            conn.abort()
            raise TcpTimeoutError(f"{endpoint(ip, port)} did not answer within {timeout:g} seconds")
        if conn.error:
            raise conn.error
        return conn

    def terminal(self) -> "Terminal":
        """A command line for this device, in the style that suits it."""
        raise ConfigurationError(f"{self.name} has no terminal")

    def __repr__(self) -> str:
        return f"<{type(self).__name__} {self.name}>"


class PC(Device):
    """A computer. ``os`` ("linux", "windows" or "macos") decides its files, programs, services and command line.

    It gives itself IPv6 addresses and follows IPv6 routers, unless ``ipv6`` is False. ``system`` is its operating system,
    with the accounts, services and programs.
    """

    kind = "pc"
    kind_of_computer = True
    ipv6 = True
    guest: "Machine | None" = None  # the virtual machine that this computer is
    _vms: "Hypervisor | None" = None
    copies = ("sftp", "scp")

    @renamed.settings(interfaces="ports")
    def __init__(self, name: str, ip: str | None = None, gateway: str | None = None,
                 dns: "str | list[str] | None" = None, *, os: str = "linux", ports: int = 1,
                 ip6: str | None = None, gateway6: str | None = None, ipv6: bool | None = None,
                 wifi: bool = False) -> None:
        self._system: "System | None" = None
        self._files = None
        self.os = os
        self.default_ttl = 128 if os == "windows" else 64
        if ipv6 is not None:
            self.ipv6 = ipv6
        super().__init__(name)
        for number in range(ports):
            self.add_port(f"eth{number}")
        if wifi:
            self.add_wifi()
        first = "eth0" if ports else "wlan0"
        if ip:
            self.set_ip(first, ip)
        if ip6:
            self.add_ip6(first, ip6)
        if gateway:
            self.set_gateway(gateway)
        if gateway6:
            self.set_gateway(gateway6)
        if dns:
            self.set_dns(*([dns] if isinstance(dns, str) else dns))

    # --- the operating system ------------------------------------------------
    @property
    def os(self) -> str:
        return self._os

    @os.setter
    def os(self, name: str) -> None:
        name = {"mac": "macos", "darwin": "macos"}.get(name, name)
        if name not in ("linux", "windows", "macos"):
            raise ConfigurationError(f"os must be 'linux', 'windows' or 'macos', not {name!r}")
        if getattr(self, "_os", name) != name:  # a different system starts with a fresh disk
            self._system, self._files = None, None
        self._os = name

    @property
    def system(self) -> "System":
        """The operating system: accounts, services, programs, packages and hardware."""
        if self._system is None:
            self._system = System(self)
        return self._system

    @property
    def files(self) -> FileSystem:
        if self._files is None:
            self._files = FileSystem(self)
            layout.furnish(self.system, self._files)
            self.system.packages.show()
            self.system.names.publish()
        return self._files

    @property
    def vms(self) -> "Hypervisor":
        """The virtual machines in this computer, and their networks."""
        if self._vms is None:
            self._vms = Hypervisor(self)
        return self._vms

    def leaving(self) -> None:
        if self._vms:
            for machine in self._vms:
                self._vms.forget(machine)
        if self.guest:  # somebody takes the computer away, and leaves an empty machine
            self.guest.detach()

    def handle_frame(self, port: Port, frame: Ethernet) -> None:
        if self._vms is None or not self._vms.take(port, frame):
            super().handle_frame(port, frame)

    def power_off(self) -> None:
        if self._vms and self.powered:
            self._vms.host_off()
        super().power_off()
        if self.guest:
            self.guest.went_off()

    def _dns_made(self, server: DnsServer) -> None:
        if self.os == "linux":
            self.system.packages.names |= {"bind9", "bind9-utils"}
        self.system.names.adopt(server)

    def restart(self) -> None:
        """Switch off and on again. It is back after some seconds of simulated time, with the settings that were saved."""
        if not self.powered:
            raise ConfigurationError(f"{self.name} is switched off")
        self.system.note("systemd" if self.os == "linux" else "System", "The system will reboot now!")
        self.power_off()
        self.switched_on = True
        self.boots += 1
        self.clock.after(STARTUP[self.os], self._come_back)

    def attached(self) -> None:
        super().attached()
        if self._system:
            self._system.wind_cron()
        if self._vms:
            self._vms.attached()

    def _come_back(self) -> None:
        if self.switched_on:  # and nobody pulled the plug meanwhile
            self.power_on()

    def _duties_end(self) -> None:
        super()._duties_end()
        self.system.halt()

    def power_on(self) -> None:
        was_on = self.powered
        super().power_on()
        if self.powered and not was_on:
            self.system.boot()
            if self._vms:
                self._vms.host_on()

    def shown_name(self, interface: str) -> str:
        """What people see: "Ethernet" or "Wi-Fi" on Windows and a Mac, and "eth0" on Linux."""
        port = self.interfaces.get(interface)
        if self.os == "linux" or port is None or port.point_to_point or not port.lasting:
            return interface
        if port.wireless:
            return "Wi-Fi"
        number = [i.name for i in self.interfaces.values() if not i.wireless and not i.point_to_point and i.lasting].index(interface) + 1
        return "Ethernet" if number == 1 else f"Ethernet {number}"

    def device_name(self, interface: str) -> str:
        """What the system itself says: en0 on a Mac, where Wi-Fi comes first."""
        if self.os != "macos" or interface not in self.interfaces or self.interfaces[interface].point_to_point or not self.interfaces[interface].lasting:
            return interface
        cards = sorted((i for i in self.interfaces.values() if not i.point_to_point and i.lasting), key=lambda i: not i.wireless)
        return f"en{[i.name for i in cards].index(interface)}"

    def engine_name(self, name: str) -> str:
        if name in self.interfaces or self.os == "linux":
            return name
        return next((i for i in self.interfaces if name.lower() in (self.shown_name(i).lower(), self.device_name(i))), name)

    def add_service(self, name: str, title: str = "", **options: Any) -> "Daemon":
        """A service of your own on this computer, for a game or a lesson. See ``System.add_service``."""
        return self.system.add_service(name, title, **options)

    # settings changed from Python last, and so do those of most commands. "ip addr add" says otherwise
    def set_ip(self, interface: str, address: str | None) -> None:
        super().set_ip(interface, address)
        self._lasting()

    def add_ip(self, interface: str, address: str) -> None:
        super().add_ip(interface, address)
        self._lasting()

    def remove_ip(self, interface: str, address: str) -> None:
        super().remove_ip(interface, address)
        self._lasting()

    def add_ip6(self, interface: str, address: str = "auto") -> None:
        super().add_ip6(interface, address)
        self._lasting()

    def remove_ip6(self, interface: str, address: str | None = None) -> None:
        super().remove_ip6(interface, address)
        self._lasting()

    def add_route(self, network: str, via: str, distance: int = 1) -> None:
        super().add_route(network, via, distance)
        self._lasting()

    def remove_route(self, network: str, via: str | None = None) -> None:
        super().remove_route(network, via)
        self._lasting()

    def set_gateway(self, gateway: str | None) -> None:
        super().set_gateway(gateway)
        self._lasting()

    def set_dns(self, *servers: str) -> None:
        super().set_dns(*servers)
        self._lasting()

    def _lasting(self) -> None:
        if self._system:
            self._system.changed_for_good()

    # --- wireless ------------------------------------------------------------
    @property
    def wifi(self) -> "WlanPort | None":
        """The wireless card, if there is one."""
        return next((i for i in self.interfaces.values() if isinstance(i, WlanPort)), None)

    def add_wifi(self, name: str = "wlan0") -> WlanPort:
        """Fit a wireless card. It asks for an address by DHCP once it joins a network."""
        if self.wifi or name in self.interfaces:
            raise ConfigurationError(f"{self.name} already has {name}")
        card = self.interfaces[name] = WlanPort(self, name)
        card.v6.autoconf = self.ipv6
        self.set_ip(name, "dhcp")
        if self.network:
            card.refresh()
        return card

    def _card(self) -> WlanPort:
        if not self.wifi:
            raise InterfaceError(f"{self.name} has no wireless card", hint=f"Fit one with {self.name}.add_wifi().")
        return self.wifi

    def join(self, ssid: str, password: str = "", *, user: str = "", band: float | None = None,
             hidden: bool = False) -> None:
        """Join a wireless network, and wait until that worked. It is remembered, and used whenever it is in range.

        ``user`` is for company networks, where everybody has a login of their own. Before the device is
        part of a network, this only notes down what to join.
        """
        card = self._card()
        card.know(Profile(ssid, password, user, hidden, band))
        if self.network is None:
            return
        card.join(ssid)
        self._finish(lambda: card.settled)
        if card.error:
            raise card.error
        if not card.network:
            raise WirelessError(f"{self.name} did not join {ssid!r}")
        if card.name in self.dhcp_clients:
            self.clock.run(10, until=lambda: card.address is not None or not card.network)

    def sign_in(self, user: str, password: str, interface: str = "eth0") -> None:
        """Sign in on the switch port this computer is plugged into (802.1X), and wait until that worked.

        The login is remembered, and used whenever the cable goes in. Before the computer is part of a network this only
        notes it down.
        """
        port = self.interface(interface)
        if not isinstance(port, Port) or port.wireless or not port.physical:
            raise InterfaceError(f"{port.name} has no cable to sign in on", hint="For Wi-Fi, use join().")
        if port.supplicant:
            port.supplicant.leave()
        port.supplicant = supplicant = Supplicant(port, user, password)
        if self.network is None or not port.is_up:
            return
        supplicant.begin()
        self._finish(lambda: supplicant.settled)
        if supplicant.error:
            raise supplicant.error
        if port.name in self.dhcp_clients:
            self.clock.run(10, until=lambda: port.address is not None)

    def sign_out(self, interface: str = "eth0") -> None:
        """Sign out of the switch port, and forget the login."""
        port = self.interface(interface)
        if isinstance(port, Port) and port.supplicant:
            port.supplicant.leave()
            port.supplicant = None

    def leave(self) -> None:
        """Disconnect from the wireless network, and stay off it until told to join again."""
        self._card().leave()

    def scan(self) -> "list[Heard]":
        """Which wireless networks are in range, strongest first. Listening takes two seconds."""
        card = self._card()
        if not card.ready:
            raise WirelessError(f"The wireless card of {self.name} is off")
        begun = self.clock.now
        self.clock.run(30, until=lambda: card.state not in ("joining", "scanning") or card.scanned_at > begun)
        if card.scanned_at <= begun:
            card.scan()
            self.clock.run(10, until=lambda: card.scanned_at > begun)
        return card.scanned

    def print_to(self, printer: str, text: str, name: str = "document") -> None:
        """Send text to a network printer. A form feed ("\\f") starts a new page."""
        print_document(self, printer, text, name)

    def watch_camera(self, camera: str, seconds: float = 5.0) -> StreamResult:
        """Play a camera's live video for a while and report how well it arrived."""
        return watch(self, camera, seconds)

    def watch(self, camera: str, seconds: float = 5.0) -> StreamResult:
        renamed.warn("PC.watch", "watch_camera")
        return self.watch_camera(camera, seconds)

    def terminal(self) -> "Terminal":
        from .terminal import HostTerminal
        return HostTerminal(self)

    @property
    def shelf(self) -> FileSystem:
        """What others can copy from and to."""
        return self.files


class CiscoDevice(Device):
    """Anything configured through a network vendor's command line: Cisco's, unless ``os`` says otherwise."""

    os = "ios"
    follows_dhcp6 = False
    command_line = True
    battery = False
    introduction: tuple[str, tuple[str, ...]] = ("SIM", ())  # platform and capabilities, for CDP and LLDP

    def __init__(self, name: str, os: str = "ios") -> None:
        style = self.style = style_of(os)
        self.os = os
        self.default_ttl, self.queue_while_arping, self.arp_timeout = style.ttl, style.patient, style.arp_timeout
        super().__init__(name)
        self.front = front_for(self)  # what this vendor's configuration holds that the machine does not
        self.journal: Journal = CiscoJournal(self) if os in ("ios", "eos") else StyledJournal(self)
        platform, capabilities = self.introduction
        self.discovery = Discovery(self, platform.replace("SIM", style.platform), capabilities, cdp=style.cdp,
                                   lldp=style.lldp)
        self.excluded_dhcp: list[tuple[IPv4Address, IPv4Address]] = []
        self.startup_config: str | None = None  # in IOS words, whatever the vendor
        self.startup_text = ""  # the same in Arista's words
        self.saved_at = 0.0  # when that was, by the clock on the wall
        self.archive = Archive(self)  # copies of the configuration in flash memory
        self.shelf: Any = RouterFiles(self)  # both configurations and the flash memory
        self.access_lists: dict[str, AccessList] = {}
        self.access_lists6: dict[str, AccessList6] = {}
        self.ospf: Ospf | None = None
        self.ospf6: Ospf3 | None = None
        self.bgp: Bgp | None = None
        self.ike: Ike | None = None  # the keys of its VPN tunnels
        self.gateways = Gateways(self)
        self.reload_timer: Any = None  # of "reload in"
        self._checking = False  # whether tunnels are about to be looked at
        self.policy = Policy()  # prefix lists and route maps
        if self.forwarding:
            self.stack.gate = RouterGate(self) if os in ("ios", "eos") else FlowGate(self)

    def answer_names(self, on: bool = True) -> None:
        """"ip dns server": answer DNS questions from the "ip host" lines, and ask the name servers about the rest."""
        ours = isinstance(self.dns_server, RouterNames)
        if on and not self.dns_server:
            self.dns_server = RouterNames(self)
        elif not on and ours and self.dns_server:
            self.dns_server.close()
            self.dns_server = None

    def engine_name(self, name: str) -> str:
        return engine_name(self, name)

    def shown_name(self, name: str, unit: bool = True) -> str:
        """What this vendor calls an interface: irb.10 or ge-0/0/0.0 on Junos, for example."""
        return shown_name(self, name, unit)

    def add_route(self, network: str, via: str, distance: int | None = None) -> None:
        super().add_route(network, via, self.style.static if distance is None else distance)

    @property
    def copies(self) -> "tuple[str, ...]":  # type: ignore[override]
        return ("scp",) if self.logins.scp else ()

    def _only_ios(self, what: str) -> None:
        if self.os != "ios":
            raise ConfigurationError(f"{what} is only for routers with os=\"ios\"",
                                     hint=f"{self.name} runs {self.style.name}.")

    @property
    def like(self) -> str:
        """Whose commands it takes, if that is not what ``kind`` says."""
        return self.kind

    def terminal(self) -> "Terminal":
        from .terminal import terminal_for
        return terminal_for(self)

    def _note(self, name: str, data: dict[str, Any]) -> None:
        from .terminal import messages
        if self.os not in ("ios", "eos"):
            from .terminal.logs import note
            for severity, tag, text in note(Event(name, self.clock.now, self.name, data), self):
                self.journal.add(text, severity, tag)
            return
        if messages.wanted(name):
            for line in messages.console(Event(name, self.clock.now, self.name, data), self):
                self.journal.add(line)

    def describe(self) -> str:
        from .terminal.show import version
        return version(self).split("\n")[0]

    def addresses_changed(self) -> None:
        for process in (self.ospf, self.ospf6):
            if process:
                process.sync()
        self.gateways.sync()
        if self.bgp:
            self.bgp.sync()
        self.routes_changed()

    def routes_changed(self) -> None:
        if self.network and not self._checking and any(isinstance(i, Tunnel) for i in self.interfaces.values()):
            self._checking = True
            self.clock.after(0, self._check_tunnels)
        for process in (self.ospf, self.ospf6, self.bgp):
            if process:
                process.routes_changed()

    def _check_tunnels(self) -> None:
        self._checking = False
        for iface in list(self.interfaces.values()):
            if isinstance(iface, Tunnel):
                iface.check()

    def attached(self) -> None:
        super().attached()
        self.archive.started()

    def power_off(self) -> None:
        for process in (self.ospf, self.ospf6, self.bgp):
            if process:
                process.reset()
        self.gateways.reset()
        if self.ike:
            self.ike.reset()
        super().power_off()

    def reload(self) -> None:
        """Start again, which takes half a minute. Whatever was not saved with "write memory" is lost.

        Only devices with Cisco's or Arista's command line forget. Other devices keep what they have.
        """
        if not self.powered:
            raise ConfigurationError(f"{self.name} is switched off")
        self.power_off()
        self.switched_on = True
        if self.os in ("ios", "eos") and self.kind in ("router", "switch", "layer3switch", "firewall"):
            self._forget()
        self.boots += 1
        self.clock.after(BOOT, self.power_on)

    def start_over(self, commands: str = "", keep: bool = True) -> None:
        """Start again with nothing configured, and run these commands then. Files stay, unless ``keep`` is False."""
        self.power_off()
        self.switched_on, self.startup_config = True, None
        self._forget(keep)
        self.boots += 1

        def up() -> None:
            self.power_on()
            try:
                self.configure(commands)
            except SpectreError as exc:
                self.journal.add(f"The configuration could not be read: {exc.message}", 3, "SYS-3-CONFIG")
        self.clock.after(BOOT, up)

    def _forget(self, keep: bool = True) -> None:
        """Become a new device, with the same ports, cables and place, and read the saved configuration."""
        from .lab import reborn
        net, mac, boots, key = self.network, self.base_mac, self.boots, self.logins.key
        flash, hidden, text, at = self.shelf.flash, self.shelf.hidden, self.startup_text, self.saved_at
        names, last = self.archive.names, self.archive.last
        cables = {port.name: port.link for port in self.ports}
        kept, feed, startup = {n: getattr(self, n) for n in self.saved_fields}, self.feed, self.startup_config
        net.clock.drop(self)
        reborn(self)
        self.network, self.base_mac, self.boots, self.feed, self.powered = net, mac, boots, feed, False
        self.startup_config, self.logins.key = startup, key
        if keep:
            self.shelf.flash, self.shelf.hidden, self.startup_text, self.saved_at = flash, hidden, text, at
            self.archive.names, self.archive.last = names, last
        for port in self.ports:
            link = port.link = cables[port.name]
            if link:
                link.swap(link.a if link.a.device is self and link.a.name == port.name else link.b, port)
        for name, value in kept.items():
            setattr(self, name, value)
        if startup:
            self.configure(startup, saved=True)
        self.attached()

    def relay_dhcp(self, datagram: UdpDatagram, packet: Any, iface: Interface | None) -> bool:
        return self.forwarding and packet.dst.version == 4 and relay(self, datagram.payload, iface)

    def configure(self, commands: str, saved: bool = False) -> None:
        """Run configuration commands in this device's own language. Raises TerminalError on the first bad line.

        ``saved`` is for reading back ``running_config``, which is the same for every vendor: lines in conflict
        are left out, with a Python warning for each.
        """
        from .terminal import CiscoTerminal
        terminal: Any = CiscoTerminal(self) if saved and self.os != "ios" else self.terminal()
        powered = self.powered
        if self.network is None:
            self.powered = True  # on the workbench, where even a device without a plug of its own can be set up
        try:
            terminal.configure(commands, saved)
        finally:
            self.powered = powered
            terminal.close()

    @property
    def running_config(self) -> str:
        """The settings of the machine, in IOS words. ``configuration`` has the vendor's own."""
        from .terminal.running_config import running_config
        return running_config(self)

    @property
    def configuration(self) -> str:
        """The whole configuration, as this vendor's own command line shows it."""
        from .terminal import configuration_of
        return configuration_of(self)

    def save_configuration(self) -> None:
        """What "write memory" does: keep the configuration over a restart. Juniper and MikroTik devices always do."""
        from .terminal.keeping import keep
        keep(self)

    @property
    def saved_text(self) -> str:
        """The saved configuration as this vendor writes it. Empty when nothing was saved."""
        return self.startup_text if self.os == "eos" and self.startup_text else self.startup_config or ""

    def create_interface(self, name: str) -> Interface:
        """Find an interface, making virtual ones (loopback, VLAN, subinterface) on demand."""
        name = self.engine_name(name)
        if name in self.interfaces:
            return self.interfaces[name]
        match = re.fullmatch(r"Loopback(\d+)", name)
        if match:
            made: Interface = Loopback(self, name)
        elif name == "Null0" and self.forwarding:
            made = Null(self, name)
        elif re.fullmatch(r"Tunnel\d+", name) and self.forwarding:
            made = Tunnel(self, name)
        elif re.fullmatch(r"Dialer\d+", name) and self.like == "router":
            made = Dialer(self, name)
        elif re.fullmatch(r"Virtual-Template\d+", name) and self.like == "router":
            made = VirtualTemplate(self, name)
        else:
            made = self._create_special(name)
        self.interfaces[name] = made
        if self.network:
            made.refresh()
        return made

    def _create_special(self, name: str) -> Interface:
        raise UnknownInterfaceError(f"{self.name} has no interface {name!r}", device=self.name, interface=name)

    def remove_interface(self, name: str) -> None:
        iface = self.interface(name)
        if isinstance(iface, PortChannel):
            for port in [m.port for m in iface.members]:
                self.bridge.channels.leave(port)
                port.set_admin(False)  # as IOS does, so the loose cables cannot make a loop
            self.bridge.mirror.forget(iface)
            self.bridge.snooping.forget(iface)
        elif isinstance(iface, Port):
            raise InterfaceError("Physical interfaces cannot be removed")
        if self.pppoe:
            for client in [c for c in self.pppoe.clients if c.iface is iface]:
                self.pppoe.drop_client(client.port)
        self.set_ip(iface.name, None)
        self.remove_ip6(iface.name)
        iface.set_admin(False)
        for table in (self.stack, self.stack.v6):
            table.static_routes = [r for r in table.static_routes if r.interface is not iface]
        del self.interfaces[iface.name]


class Router(CiscoDevice):
    """Routes between networks.

    ``interfaces`` is a number of ports, a list of names, or a dict of names to
    addresses. As on real routers, a port without an address starts shut down.

    ``os`` chooses the vendor: "ios" for Cisco's command line, "eos" for Arista's, "junos" for Juniper's or
    "routeros" for MikroTik's. It also decides what the ports are called.
    """

    kind = "router"
    introduction = ("SIM-RTR", ("router",))
    forwarding = True

    @renamed.settings(interfaces="ports")
    def __init__(self, name: str, ports: "int | list[str] | dict[str, str | None]" = 2, *,
                 os: str = "ios") -> None:
        super().__init__(name, os)
        if isinstance(ports, int):
            ports = port_names(os, ports)
        for port_name in ports:
            self.add_port(port_name).admin_up = self.style.ports_up
        if isinstance(ports, dict):
            for port_name, address in ports.items():
                if address:
                    self.set_ip(port_name, address)
                    self.interface(port_name).set_admin(True)

    def _create_special(self, name: str) -> Interface:
        parent, dot, number = name.partition(".")
        if dot and isinstance(self.interfaces.get(parent), Port):
            return SubInterface(self.interfaces[parent], int(number))
        return super()._create_special(name)

    def vpn(self, name: str, *, peer: str, key: str, address: str, source: str) -> Tunnel:
        """An encrypted tunnel to another router, such as "Tunnel0". Both ends need the same ``key``.

        ``source`` is our interface on the internet, ``peer`` the other router's address there, and ``address``
        our own inside the tunnel, such as "10.255.0.1/30". Routes to the other site are still up to you.
        """
        self._only_ios("vpn()")
        self.configure(simple_tunnel(name, source=source, peer=peer, key=key, address=address))
        return self.interface(name)  # type: ignore[return-value]

    def serve_pppoe(self, port: str, users: "dict[str, str]", first: str, last: str, *, address: str,
                    dns: "str | list[str]" = (), auth: str = "chap") -> VirtualTemplate:
        """Let customers behind ``port`` log in with a name and a password, as DSL providers do.

        They get addresses from ``first`` to ``last``. ``address`` is the router's own, for a loopback interface.
        """
        self._only_ios("serve_pppoe()")
        servers = [dns] if isinstance(dns, str) else list(dns)
        for user, password in users.items():
            if not all(word and not any(c.isspace() for c in word) for word in (user, password)):
                raise ConfigurationError("Names and passwords for a login need at least one letter and no spaces")
        self.configure("\n".join([
            *(f"username {user} password 0 {password}" for user, password in users.items()),
            f"ip local pool CUSTOMERS {to_ip(first)} {to_ip(last)}", "interface Loopback100",
            f"ip address {to_ip(address)} 255.255.255.255", "interface Virtual-Template1",
            "ip unnumbered Loopback100", f"ppp authentication {auth}", "peer default ip address pool CUSTOMERS",
            *([f"ppp ipcp dns {' '.join(map(str, map(to_ip, servers[:2])))}"] if servers else []),
            "bba-group pppoe global", "virtual-template 1", f"interface {port}", "no shutdown",
            "pppoe enable group global"]))
        return self.interface("Virtual-Template1")  # type: ignore[return-value]

    def dial(self, port: str, user: str, password: str, *, number: int = 1) -> Dialer:
        """Log in to a provider through ``port`` (PPPoE), with a default route and name servers from there."""
        if self.os != "routeros":
            self._only_ios("dial()")
        if not all(word and not any(c.isspace() for c in word) for word in (user, password)):
            raise ConfigurationError("Names and passwords for a login need at least one letter and no spaces")
        self.configure(f"""
            interface Dialer{number}
             ip address negotiated
             encapsulation ppp
             dialer pool {number}
             ppp chap hostname {user}
             ppp chap password 0 {password}
             ppp pap sent-username {user} password 0 {password}
             ppp ipcp dns request
             ppp ipcp route default
             ip tcp adjust-mss 1452
            interface {port}
             no shutdown
             pppoe-client dial-pool-number {number}""", saved=self.os != "ios")
        return self.interface(f"Dialer{number}")  # type: ignore[return-value]


class Switch(CiscoDevice):
    """A layer 2 switch with VLANs and spanning tree. Its VLAN interfaces are for management.

    ``poe`` is how many watts it can share between phones and cameras over their
    network cables. Without it, the ports carry data only. ``os`` chooses the
    vendor, as for a Router.
    """

    kind = "switch"
    introduction = ("SIM-L2SW", ("switch", "igmp"))

    def __init__(self, name: str, ports: "int | list[str]" = 8, *, poe: float | None = None,
                 os: str = "ios") -> None:
        super().__init__(name, os)
        self.bridge = Bridge(self)
        self.recovery = Recovery(self)
        if poe:
            self.supply = PowerSupply(self, poe)
        if isinstance(ports, int):
            ports = port_names(os, ports, switch=True)
        for port_name in ports:
            self.add_port(port_name, switched=True)
        self.create_interface("Vlan1").admin_up = self.style.ports_up
        if self.style.rapid:
            self.bridge.stp.set_mode("rapid-pvst")

    def attached(self) -> None:
        super().attached()
        self.bridge.changed()

    def _create_special(self, name: str) -> Interface:
        match = re.fullmatch(r"Vlan(\d+)", name)
        if match:
            return Svi(self, int(match.group(1)))
        match = re.fullmatch(r"Port-channel(\d+)", name)
        if match and 1 <= int(match.group(1)) <= MAX_CHANNELS:
            return PortChannel(self, int(match.group(1)))
        return super()._create_special(name)

    def receive(self, port: Port, raw: bytes) -> None:
        if port.monitoring:
            self.emit("frame.dropped", interface=port.name, reason="the port only sends copies", raw=raw)
            return
        if self.bridge.mirror.sessions:
            try:
                self.bridge.mirror.copy(port, Ethernet.decode(raw), "rx")
            except PacketDecodeError:
                pass  # damaged frames are not copied
        super().receive(port, raw)

    def sending(self, port: Port, frame: Ethernet) -> None:
        if self.bridge.mirror.sessions:
            self.bridge.mirror.copy(port, frame, "tx")

    def urgent(self, port: Port, frame: Ethernet) -> bool:
        return self.bridge.qos.urgent(port, frame)

    def port_shut(self, port: Port) -> None:
        self.recovery.shut(port)

    def handle_frame(self, port: Port, frame: Ethernet) -> None:
        if frame.dst == SLOW_MAC and frame.ethertype == ETH_SLOW:
            self.bridge.channels.receive(port, frame)  # never passed on, whether or not it is wanted
            return
        member = port.member
        if member and member.state == "bundled":
            if not member.lacp and frame.dst in (IEEE_MAC, PVST_MAC) \
                    and not self.bridge.channels.guard(member, frame):
                return
            port = member.channel
            port.counters["rx_packets"] += 1
            port.counters["rx_bytes"] += len(frame.payload) + (22 if frame.vlan else 18)
        elif member and member.state != "standalone":
            self.emit("frame.dropped", interface=port.name, raw=b"",
                      reason=f"the port is {member.state} in {member.channel.short}")
            return
        if port.switched:
            self.bridge.receive(port, frame)
        else:
            super().handle_frame(port, frame)

    def interface_changed(self, iface: Interface) -> None:
        super().interface_changed(iface)
        if isinstance(iface, Port) and iface.physical:
            self.bridge.channels.interface_changed(iface)
        if isinstance(iface, Port) and iface.switched:
            self.bridge.interface_changed(iface)

    def power_off(self) -> None:
        self.bridge.reset()
        super().power_off()

    def power_on(self) -> None:
        super().power_on()
        self.bridge.changed()

    def _switch_port(self, name: str) -> Port:
        port = self.interface(name)
        if not isinstance(port, Port) or not port.switched:
            raise InterfaceError(f"{port.name} is not a switch port")
        return port

    def access(self, port: str, vlan: int, *, portfast: bool | None = None) -> None:
        """Put a port in one VLAN."""
        self.bridge.set_access(self._switch_port(port), vlan)
        if portfast is not None:
            self.portfast(port, portfast)

    def voice(self, port: str, vlan: int | None) -> None:
        """Tell a phone on this port to use its own VLAN. As on real switches, this also turns PortFast on."""
        entry = self._switch_port(port)
        if vlan is not None:
            self.bridge.add_vlan(vlan) if vlan not in self.bridge.vlans else None
            self.portfast(port)
        self.bridge.set_port(entry, voice_vlan=vlan)
        self.discovery.interface_changed(entry)  # the phone should not have to wait for the next round

    def power_inline(self, port: str, mode: str = "auto", maximum: float = 30.0) -> None:
        """How a port gives power: "auto", "static" (keep it aside) or "never"."""
        if not self.supply:
            raise ConfigurationError(f"{self.name} does not supply power",
                                     hint='Give it a budget in watts: Switch("sw1", poe=124)')
        self.supply.set_mode(self._switch_port(port), mode, maximum)

    def trunk(self, port: str, allowed: "Iterable[int] | None" = None, native: int = 1) -> None:
        """Carry many VLANs, tagged. ``allowed=None`` means all of them."""
        self.bridge.set_trunk(self._switch_port(port), None if allowed is None else set(allowed), native)

    def portfast(self, port: str, on: bool = True, *, trunk: bool = False) -> None:
        """Skip the 30-second spanning tree wait on a port that leads to a PC, or with ``trunk`` to a server with VLANs."""
        entry = self._switch_port(port)
        self.bridge.set_port(entry, portfast=on, portfast_trunk=on and trunk)
        if entry.is_up:  # restart the port in spanning tree so it takes effect now
            for instance in self.bridge.stp.instances.values():
                if entry in instance.ports and instance.ports[entry].state != "forwarding":
                    instance.sync([p for p in instance.ports if p is not entry])
            self.bridge.changed()


    def spanning_tree(self, mode: str) -> None:
        """Choose "pvst" (30-second waits) or "rapid-pvst" (usually under a second)."""
        self.bridge.stp.set_mode(mode)

    def channel(self, ports: Iterable[str], number: int = 1, mode: str = "active") -> PortChannel:
        """Bundle ports into one EtherChannel. ``mode`` is "active", "passive" or "on"."""
        chosen = [self.interface(p) for p in ports]
        if not chosen or not all(isinstance(p, Port) for p in chosen):
            raise InterfaceError("An EtherChannel needs physical ports")
        for port in chosen:
            made = self.bridge.channels.join(port, number, mode)
        return made

    def port_security(self, port: str, maximum: int = 1, violation: str = "shutdown", *, sticky: bool = False,
                      allow: "Iterable[Mac | str]" = ()) -> PortSecurity:
        """Limit a port to ``maximum`` devices. ``allow`` lists addresses that are always welcome."""
        security = self._switch_port(port).security
        security.set_maximum(maximum)
        security.set_violation(violation)
        security.set_sticky(sticky)
        for mac in allow:
            security.allow(mac)
        security.set_enabled(True)
        return security

    def port_login(self, port: str, *, mab: bool = False, **settings: Any) -> PortAccess:
        """Keep a port shut until whoever is on it has signed in (802.1X). ``ask_radius`` names the server that decides.

        ``mab`` lets devices that cannot sign in try with their MAC address. More settings: ``host_mode`` ("single-host",
        "multi-host", "multi-domain" or "multi-auth"), ``violation``, and ``fail_vlan``, ``guest_vlan`` and ``dead_vlan`` for
        those with a wrong password, those who never answer, and when no server answers.
        """
        entry = self._switch_port(port)
        if self.os != "ios":
            raise ConfigurationError("Only switches with os=\"ios\" ask for logins on their ports")
        for vlan in (settings.get(name) for name in ("fail_vlan", "guest_vlan", "dead_vlan")):
            if vlan is not None and vlan not in self.bridge.vlans:
                self.bridge.add_vlan(vlan)
        self.bridge.set_port(entry, mode="access")
        if not self.bridge.dot1x.on:
            self.bridge.dot1x.set_on(True)
        entry.access.set(**{"control": "auto", "authenticator": True, "mab": mab, **settings})
        return entry.access

    def ask_radius(self, address: str, secret: str, name: str = "LOGIN") -> None:
        """Let this login server decide who may use the ports that ask for a login, and into which VLAN they go.

        This turns on "aaa new-model", so Telnet and SSH to the switch itself ask for a local account from now on.
        """
        logins = self.logins
        logins.aaa = True
        logins.radius[name] = LoginServer(to_ip(address), secret)
        logins.lists.setdefault("dot1x default", ["group radius"])
        logins.lists.setdefault("network default", ["group radius"])


class Layer3Switch(Switch):
    """A switch that also routes between its VLANs, and can have routed ports."""

    kind = "layer3switch"
    introduction = ("SIM-L3SW", ("router", "switch", "igmp"))
    forwarding = True

    def routed(self, port: str, address: str | None = None) -> None:
        """"no switchport": turn a port into a router port."""
        self.set_switched(port, False)
        if address:
            self.set_ip(port, address)

    def set_switched(self, name: str, on: bool) -> None:
        port = self.interface(name)
        if not isinstance(port, Port):
            raise InterfaceError(f"{port.name} is not a physical port")
        if port.switched != on:
            if not on and port.security.enabled:
                raise InterfaceError(f"Command rejected: port security is enabled on {port.name}.")
            if on:
                self.remove_ip6(name)
                self.set_ip(name, None)
            else:
                self.bridge.flush(port=port)
            self.bridge.set_port(port, switched=on)


class Laptop(PC):
    """A PC with a wireless card beside its network socket."""

    kind = "laptop"

    def __init__(self, name: str, ssid: str | None = None, password: str = "", *, user: str = "", os: str = "linux",
                 ip: str | None = None, ipv6: bool | None = None) -> None:
        super().__init__(name, os=os, ipv6=ipv6, wifi=True)
        self.set_ip("eth0", "dhcp")
        if ip:
            self.set_ip("wlan0", ip)
        if ssid:
            self.join(ssid, password, user=user)


KINDS: dict[str, type[Device]] = {c.kind: c for c in (PC, Laptop, Router, Switch, Layer3Switch)}
