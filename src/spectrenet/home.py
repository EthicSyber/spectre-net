"""The box at the edge of a home network: router, switch, DHCP, DNS and a simple firewall in one."""
from __future__ import annotations

import html
from ipaddress import IPv4Address, IPv4Network
from typing import TYPE_CHECKING, Any, Iterable

from .addresses import LIMITED_BROADCAST, Mac, to_host_interface, to_ip
from .connections import Connections
from .errors import ConfigurationError, InterfaceError, NoFreeInterfaceError, NoRouteError
from .flows import PROTOCOLS, Endpoint, Flow, Gate, flow_of, is_error, is_request
from .interfaces import Interface, Port
from .packets import ICMP, TCP, UDP, DnsQuestion, DnsRecord, Ethernet, IPv4
from .packets.dns import NOERROR, NXDOMAIN, SERVFAIL
from .plain import Learner
from .ppp import PppInterface, Terms
from .pppoe import MTU, pppoe_of
from .wifi import Cells, RadioPort, Ssid, Station
from .services.radius import RadiusClient
from .services import DhcpPool, DnsServer

if TYPE_CHECKING:
    from .link import Link

TIMEOUTS = {"conn": 432000.0, "half-closed": 120.0, "embryonic": 120.0, "udp": 180.0, "icmp": 30.0}
SERVICES = {53, 67, 80}  # the router's own, for the home side only
LOCAL_DOMAIN = "lan"
NUMBERS = {"tcp": TCP, "udp": UDP}


class Lan(Interface):
    """The router's own place on its built-in switch."""

    def send(self, dst: Mac, ethertype: int, payload: bytes, src: Mac | None = None) -> None:
        self.counters["tx_packets"] += 1
        self.device.switch(None, Ethernet(dst, self.mac, ethertype, payload))


class Login(PppInterface):
    """The internet side when the provider wants a name and a password."""

    def __init__(self, device: "HomeRouter", user: str, password: str) -> None:
        super().__init__(device, "ppp0")
        self.user, self.password = user, password
        self.negotiated = True
        self.mtu, self.adjust_mss = MTU, MTU - 40
        self.link = None

    def terms(self) -> Terms:
        terms = Terms()
        terms.user, terms.password, terms.want_dns = self.user, self.password, True
        return terms

    def opened(self) -> None:
        super().opened()
        self.device.resolver.servers, self.device.resolver.from_dhcp = list(self.session.given_dns), True


class Relay(DnsServer):
    """Knows the devices at home by name, and asks the provider's DNS server about everything else."""

    @property
    def forwarder(self) -> IPv4Address | None:
        return next(iter(self.device.resolver.servers), None)

    @forwarder.setter
    def forwarder(self, _: Any) -> None:
        """It always follows the internet connection."""

    def _find(self, name: str, type: str) -> list[DnsRecord]:
        found = super()._find(name, type)
        if type == "A" and not found:
            found = [DnsRecord(name, "A", str(b.ip), 60) for b in self.device.dhcp_server.active()
                     if b.hostname and name == f"{b.hostname.lower()}.{LOCAL_DOMAIN}"]
        return found

    def answer(self, question: DnsQuestion) -> tuple[int, list[DnsRecord]]:
        code, found = super().answer(question)
        if code == NXDOMAIN and question.name.lower().rstrip(".").endswith("." + LOCAL_DOMAIN):
            return NOERROR if question.type != "A" else code, found
        return SERVFAIL if code == NXDOMAIN and not self.forwarder else code, found


class HomeGate(Gate):
    """Anything may go out, sharing one address. From outside, only replies and forwarded ports get in."""

    def __init__(self, device: "HomeRouter") -> None:
        self.device = device
        self.connections = Connections(device, dict(TIMEOUTS))
        self.blocked = 0

    def port_in_use(self, port: int) -> bool:
        return self.connections.uses_port(port)

    def address_gone(self, ip: IPv4Address) -> None:
        self.connections.address_gone(ip)

    def reset(self) -> None:
        self.connections.clear("power off")
        self.blocked = 0

    def arriving(self, packet: IPv4, iface: Interface) -> IPv4 | None:
        if packet.dst == LIMITED_BROADCAST or packet.dst.is_multicast:
            return packet if iface is self.device.lan or flow_of(packet).dst[1] == 68 else self._block(packet)
        whole = self.device.stack.whole(packet)
        if whole is None:
            return None
        packet = whole
        if is_error(packet):
            found = self.connections.find_error(packet)
            if found:
                return self.connections.carry_error(found[0], packet, found[1])
            return packet if self.device.stack.is_local(packet.dst) else self._block(packet)
        found = self.connections.find(packet)
        if found:
            return self.connections.carry(found[0], packet, found[1])
        return self._from_home(packet) if iface is self.device.lan else self._from_internet(packet)

    def _start(self, packet: IPv4, client_out: Endpoint | None, server_out: Endpoint, came_in: str,
               goes_out: str) -> IPv4 | None:
        if client_out is None:
            self.device.stack.drop("no port left to share the address", packet)
            return None
        conn = self.connections.add(flow_of(packet), client_out, server_out, came_in, goes_out)
        return self.connections.carry(conn, packet, True)

    def _from_home(self, packet: IPv4) -> IPv4 | None:
        device, flow = self.device, flow_of(packet)
        if packet.dst == device.wan.ip:
            # Using the public address from inside only works if the router also stands in for the client,
            # or the server would answer it directly.
            target = self._published(flow)
            if target:
                return self._start(packet, self.connections.borrow(flow, device.lan.ip), target, "lan", "lan")
            return packet
        if device.stack.is_local(packet.dst):
            return packet
        try:
            out = device.stack.lookup(packet.dst)[0]
        except NoRouteError:
            return packet  # the router will say so itself
        if out is device.lan or packet.ttl <= 1:
            return packet
        reserved = {port for proto, port in device.forwards if NUMBERS[proto] == flow.proto}
        return self._start(packet, self.connections.borrow(flow, out.ip, reserved), flow.dst, "lan", "wan")

    def _published(self, flow: Flow) -> Endpoint | None:
        """Where a port forward, or failing that the exposed host, sends a new conversation."""
        name, port = PROTOCOLS.get(flow.proto, ""), flow.dst[1]
        if (name, port) in self.device.forwards:
            return self.device.forwards[name, port]
        if self.device.dmz_host and name in NUMBERS:
            return self.device.dmz_host, port
        return None

    def _from_internet(self, packet: IPv4) -> IPv4 | None:
        device, flow = self.device, flow_of(packet)
        if packet.dst != device.wan.ip:
            return self._block(packet)
        if packet.proto == ICMP:
            return packet if not is_request(packet) or device.answer_ping else self._block(packet)
        port = flow.dst[1]
        if packet.proto == UDP and port in device.stack.udp_sockets and port not in SERVICES \
                or packet.proto == TCP and (flow.dst, flow.src) in device.stack.tcp.connections:
            return packet  # an answer to something the router asked itself
        target = self._published(flow)
        return self._start(packet, flow.src, target, "wan", "lan") if target else self._block(packet)

    def _block(self, packet: IPv4) -> None:
        self.blocked += 1
        self.device.emit("firewall.denied", interface="wan", zone="wan", reason="not asked for",
                         proto=PROTOCOLS.get(packet.proto, str(packet.proto)), src=flow_of(packet).src,
                         dst=flow_of(packet).dst)
        self.device.stack.drop("firewall: nobody at home asked for this", packet)


class HomeRouter(Learner):
    """Plug the internet into ``wan`` and the home into ``lan1`` to ``lan4``.

    It gets its internet address by DHCP unless given one, hands out addresses
    at home, and lets everyone share the one from the provider. There is no
    command line: use ``forward`` and the other settings here, or look at the
    status page from a PC at home.
    """

    kind = "homerouter"
    forwarding = True

    def __init__(self, name: str, lan: str = "192.168.1.1/24", wan: str | None = "dhcp",
                 gateway: str | None = None, dns: "str | list[str] | None" = None, *,
                 ports: "int | list[str]" = 4, answer_ping: bool = False, dmz_host: str | None = None,
                 forwards: Iterable[tuple[str, int, str, int]] = (), wifi: str | None = None, password: str = "",
                 security: str | None = None, user: str | None = None, line_password: str = "") -> None:
        super().__init__(name)
        self.stack.gate = self.gate = HomeGate(self)
        self.wan: Interface = self.add_port("wan")
        self.socket = self.ports[0]  # where the cable goes. With PPPoE the login has an interface of its own
        for port_name in [f"lan{n}" for n in range(1, ports + 1)] if isinstance(ports, int) else ports:
            self.add_port(port_name)
        self.lan = self.interfaces["lan"] = Lan(self, "lan")
        self.cells = Cells(self, RadiusClient(self))
        if wifi:
            self.set_wifi(wifi, password, security)
        self.forwards: dict[tuple[str, int], Endpoint] = {}
        self.dmz_host: IPv4Address | None = None
        self.answer_ping = answer_ping
        self.set_lan(lan)
        if user:
            self.login(user, line_password)
        elif wan:
            self.set_ip("wan", wan)
        if gateway:
            self.set_gateway(gateway)
        if dns:
            self.set_dns(*([dns] if isinstance(dns, str) else dns))
        self.dns_server = Relay(self)
        self.serve_http({"/": self.page})  # type: ignore[dict-item]
        for protocol, port, to, to_port in forwards:
            self.forward(port, to, to_port, protocol)
        self.expose(dmz_host)

    # --- settings ----------------------------------------------------------
    def set_wifi(self, name: str | None, password: str = "", security: str | None = None) -> None:
        """Name the wireless network and choose its password (WPA2 unless told otherwise). None switches Wi-Fi off."""
        ssid = Ssid(name, security or ("wpa2" if password else "open"), password) if name else None
        if ssid and ssid.security == "wpa2-enterprise":
            raise ConfigurationError(f"{self.name} cannot check company logins")
        if ssid and not self.cells.ports:
            for n, band in enumerate((2.4, 5)):
                radio = self.interfaces[f"wlan{n}"] = RadioPort(self, f"wlan{n}", 0x30 + n, band)
                if self.network:
                    radio.refresh()
        self.cells.ssids = {ssid.name: ssid} if ssid else {}
        self.cells.sync()

    def login(self, user: str | None, password: str = "") -> None:
        """Sign in to the provider with a name and a password (PPPoE), as many DSL lines need. None stops that."""
        lines = pppoe_of(self)
        lines.drop_client(self.socket)
        if isinstance(self.wan, Login):
            self.stack.static_routes = [r for r in self.stack.static_routes if r.interface is not self.wan]
            self.interfaces.pop("ppp0", None)
        self.wan = self.socket
        if user:
            self.set_ip("wan", None)
            self.wan = self.interfaces["ppp0"] = Login(self, user, password)
            self.stack.add_route(IPv4Network("0.0.0.0/0"), None, self.wan, source="P")
            lines.client(self.socket, self.wan)

    def set_lan(self, address: str) -> None:
        """Change the home network. Devices get new addresses when their leases run out or they reconnect."""
        new = to_host_interface(address)
        self.set_ip("lan", address)
        server = self.serve_dhcp()
        server.pools.clear()
        server.excluded.clear()
        server.bindings.clear()
        server.add_pool(DhcpPool(LOCAL_DOMAIN, new.network, new.ip, (new.ip,), LOCAL_DOMAIN))
        if new.network.num_addresses >= 256:  # leave the low addresses for devices with fixed ones
            server.excluded.append((new.network[0], new.network[99]))

    def _at_home(self, address: "str | IPv4Address") -> IPv4Address:
        ip = to_ip(address)
        if ip not in self.lan.address.network or ip == self.lan.ip:
            raise ConfigurationError(f"{ip} is not a device on the home network {self.lan.address.network}")
        return ip

    def forward(self, port: int, to: str, to_port: int | None = None, protocol: str = "tcp") -> None:
        """Pass connections from the internet to ``port`` on to a device at home."""
        if protocol not in NUMBERS:
            raise ConfigurationError(f"The protocol is tcp or udp, not {protocol!r}")
        for number in (port, to_port or port):
            if isinstance(number, bool) or not isinstance(number, int) or not 1 <= number <= 65535:
                raise ConfigurationError(f"{number} is not a port number from 1 to 65535")
        self.forwards[protocol, port] = self._at_home(to), to_port or port

    def remove_forward(self, port: int, protocol: str = "tcp") -> None:
        if self.forwards.pop((protocol, port), None) is None:
            raise ConfigurationError(f"{self.name} does not forward {protocol} port {port}")
        for conn in self.gate.connections:
            if conn.came_in == "wan" and conn.server[1] == port and PROTOCOLS[conn.proto] == protocol:
                self.gate.connections.forget(conn, "no longer forwarded")

    def expose(self, address: str | None) -> None:
        """Send everything else that arrives from the internet to one device ("DMZ host"), or None for nobody."""
        self.dmz_host = self._at_home(address) if address else None

    @property
    def options(self) -> dict[str, Any]:
        resolver, wifi = self.resolver, next(iter(self.cells.ssids.values()), None)
        login = {"user": self.wan.user, "line_password": self.wan.password} if isinstance(self.wan, Login) else {}
        return {**login, "lan": str(self.lan.address),
                "wan": "dhcp" if "wan" in self.dhcp_clients else str(self.wan.address) if self.wan.address and not login else None,
                "gateway": next((str(r.next_hop) for r in self.stack.static_routes if r.source == "S"), None),
                "dns": [] if resolver.from_dhcp else [str(s) for s in resolver.servers],
                "answer_ping": self.answer_ping, "dmz_host": str(self.dmz_host) if self.dmz_host else None,
                "wifi": wifi.name if wifi else None, "password": wifi.password if wifi else "",
                "security": wifi.security if wifi else None,
                "forwards": [[protocol, port, str(ip), to] for (protocol, port), (ip, to) in self.forwards.items()]}

    # --- the built-in switch -----------------------------------------------
    def free_port(self) -> Port:
        """A cable without a named port goes to the home side."""
        for port in self.ports[1:]:
            if port.link is None:
                return port
        raise NoFreeInterfaceError(f"Every LAN port on {self.name} is already cabled",
                                   hint=f'The internet side is "{self.name}:wan".')

    def set_ip(self, interface: str, address: str | None) -> None:
        if interface == "wan" and isinstance(self.wan, Login) and address is not None:
            self.login(None)
        if self.interface(interface) not in (self.wan, self.socket, self.lan):
            raise InterfaceError(f"{interface} is a switch port",
                                 hint='The addresses belong to "wan" and "lan".')
        super().set_ip(interface, address)

    def handle_frame(self, port: Port, frame: Ethernet) -> None:
        if port is self.socket:
            super().handle_frame(port, frame)
            return
        moved = self.cells.find(frame.src)
        if moved:
            moved.network.remove(moved, "plugged in with a cable")
        if self.learn(port, frame):
            if frame.dst == self.lan.mac or frame.dst.is_group:
                if frame.vlan is None:
                    self.stack.receive(self.lan, frame.ethertype, frame.payload, broadcast=frame.dst.is_group)
            if frame.dst != self.lan.mac:
                self.switch(port, frame)

    def attached(self) -> None:
        super().attached()
        self.cells.attached()

    def from_air(self, station: Station, frame: Ethernet) -> None:
        if frame.dst == self.lan.mac or frame.dst.is_group:
            self.stack.receive(self.lan, frame.ethertype, frame.payload, broadcast=frame.dst.is_group)
        if frame.dst != self.lan.mac:
            self.switch(station, frame)

    def station_ready(self, station: Station) -> None:
        self.mac_table.pop(station.mac, None)

    def radio_changed(self, port: RadioPort) -> None:
        """Nor here."""

    def station_gone(self, station: Station) -> None:
        """Nothing to tell anybody."""

    def switch(self, came_in: "Port | Station | None", frame: Ethernet) -> None:
        if self.cells.to_air(frame, None, came_in if isinstance(came_in, Station) else None):
            return
        known = None if frame.dst.is_group else self.lookup(frame.dst)
        for port in [known] if known else self.ports[1:]:
            if port is not came_in and port.is_up:
                port.send_frame(frame)

    # --- looking at it -----------------------------------------------------
    def status(self) -> str:
        client, wan = self.dhcp_clients.get("wan"), self.wan
        cable: "Link | None" = self.socket.link
        if isinstance(wan, Login) and not wan.address:
            call = self.pppoe.clients[0]
            where = f"signing in as {wan.user}" + (f": {call.reason}" if call.reason else "") \
                if self.socket.is_up else "nothing is connected to the WAN port"
        elif wan.address:
            gateway = self.gateway or getattr(wan, "peer", None)
            where = f"{wan.address}, gateway {gateway or 'none'}, " \
                    f"DNS {', '.join(map(str, self.resolver.servers)) or 'none'}"
        elif client and client.error:
            where = f"no address: {client.error.message}"
        else:
            where = "no address yet" if cable and wan.is_up else "nothing is connected to the WAN port"
        conns = len(list(self.gate.connections))
        out = [f"Internet  {where}", f"Home      {self.lan.address}",
               "Sockets   " + ", ".join(f"{p.name} {'up' if p.is_up else 'down'}" for p in self.ports)]
        for port in self.cells.ports:
            if port.radio.on:
                out.append(f"Wi-Fi     {port.networks[0].ssid.name}, {port.band:g} GHz, channel {port.radio.channel}, "
                           f"{len(port.networks[0].stations)} connected")
        leases = self.dhcp_server.active()
        out += [f"Device    {b.ip!s:<16}{b.mac}  {b.hostname}".rstrip() for b in leases]
        out += [f"Forward   {protocol} port {port} to {ip}:{to}"
                for (protocol, port), (ip, to) in self.forwards.items()]
        if self.dmz_host:
            out.append(f"Exposed   {self.dmz_host} gets everything else")
        return "\n".join([*out, f"Traffic   {conns} open conversation{'' if conns == 1 else 's'}, "
                                f"{self.gate.blocked} packets from the internet blocked"])

    def page(self) -> str:
        rows = "".join(f"<p>{html.escape(line)}</p>\n" for line in self.status().splitlines())
        return f"<h1>{html.escape(self.name)}</h1>\n{rows}"

    def terminal(self) -> Any:
        raise ConfigurationError(
            f"{self.name} has no command line",
            hint=f'From lab>, "look {self.name}" shows its status and "forward" opens a port. '
                 f"From a PC at home, open http://{self.lan.ip}/ with curl.")

    def power_off(self) -> None:
        self.cells.reset()
        super().power_off()
        self.mac_table.clear()
