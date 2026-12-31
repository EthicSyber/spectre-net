"""Access points: they join wireless clients to the wired network, alone or on behalf of a controller."""
from __future__ import annotations

from ipaddress import IPv4Address
from dataclasses import dataclass
from typing import Any, Iterable

from .addresses import BROADCAST_MAC, LIMITED_BROADCAST, Mac, to_ip
from .clock import Timer
from .devices import CiscoDevice
from .errors import ConfigurationError, InterfaceError, PacketError, SpectreError
from .interfaces import Interface, Port, check_vlan
from .packets import Ethernet
from .packets.capwap import (CONTROL_PORT, DATA_PORT, DISCOVERED, DISCOVERY, ECHO, ECHOED, EVENT, EVENT_OK, JOIN,
                             JOINED, UPDATE, UPDATED, Capwap, carry, unload)
from .renamed import settings
from .services.capwap import Courier
from .services.radius import LoginServer, RadiusClient, Verdict, enter
from .wifi import XID, Cells, RadioPort, Ssid, Station

RADIOS = {2.4: "Dot11Radio0", 5: "Dot11Radio1"}
CONTROLLER_NAME = "cisco-capwap-controller"
SEARCH, ECHO_TIME, ANSWER_TIME, ANSWER_TRIES = 5.0, 30.0, 3.0, 5


@dataclass
class Offer:
    """"dot11 ssid NAME": a network as the command line builds it up, one line at a time."""

    name: str
    vlan: int | None = None
    open: bool = True  # "authentication open"
    login: str = ""  # the list of login servers behind "authentication open eap"
    versions: str = ""  # "2", "3" or "2 3": which WPA
    password: str = ""
    shown: bool = False  # "mbssid guest-mode": whether the name is announced
    limit: int = 255

    @property
    def security(self) -> str | None:
        """None while something is missing."""
        if not self.open:
            return None
        if not self.versions:
            return None if self.login or self.password else "open"
        if self.login:
            return "wpa2-enterprise" if self.versions == "2" else None
        return {"2": "wpa2", "3": "wpa3", "2 3": "wpa2-wpa3"}[self.versions] if self.password else None


class BridgedVlan(Interface):
    """"interface GigabitEthernet0.10" on an access point: how one VLAN travels on the cable or the radio."""

    has_neighbours = False

    def __init__(self, parent: Port, number: int) -> None:
        super().__init__(parent.device, f"{parent.name}.{number}")
        self.parent = parent
        self.vlan: int | None = None
        self.native = False
        self.group: int | None = None

    @property
    def is_up(self) -> bool:
        return self.admin_up and self.parent.is_up


class Bvi(Interface):
    """An access point's own place on the network it bridges ("interface BVI1")."""

    @property
    def is_up(self) -> bool:
        return super().is_up and self.device.wired.is_up

    def send(self, dst: Mac, ethertype: int, payload: bytes, src: Mac | None = None) -> None:
        self.counters["tx_packets"] += 1
        self.device.bridge_frame(None, None, Ethernet(dst, src or self.mac, ethertype, payload))


class AccessPoint(CiscoDevice):
    """Puts wireless networks on the air at 2.4 and 5 GHz, and their clients on the wired network.

    Use ``ssid`` or the command line to set it up. With ``managed=True`` a
    wireless controller does that: the access point looks for one, and sends
    its clients' traffic there through a tunnel. ``controller`` is the
    controller's address, for when it is not on the same network.
    """

    kind = "ap"
    introduction = ("SIM-AP", ("switch", "igmp"))
    power_class, watts = 4, 15.4
    queue_while_arping = True

    @settings(address="ip")
    def __init__(self, name: str, ports: "list[str] | None" = None, *, managed: bool = False,
                 controller: str | None = None, adapter: bool = True, ip: str | None = "dhcp") -> None:
        super().__init__(name)
        self.managed, self.controller = managed or bool(controller), to_ip(controller) if controller else None
        self.wired: Port = self.add_port((ports or ["GigabitEthernet0"])[0])
        for n, (band, radio) in enumerate(RADIOS.items(), 1):
            self.interfaces[radio] = RadioPort(self, radio, n, band)
        self.bvi = self.interfaces["BVI1"] = Bvi(self, "BVI1")
        self.cells: Cells = _ManagedCells(self) if self.managed else Cells(self, RadiusClient(self))
        self.offers: dict[str, Offer] = {}
        self.radios: dict[str, tuple[list[str], set[int | None]]] = {  # which names each has, and VLANs with encryption
            name: ([], set()) for name in RADIOS.values()}
        self.login_servers: dict[str, LoginServer] = {}
        self.aaa: dict[str, list[str]] = {}
        self.tunnel = Tunnel(self) if self.managed else None
        self.adapter = self.powered = adapter
        if ip:
            self.set_ip("BVI1", ip)

    @property
    def options(self) -> dict[str, Any]:
        return {"managed": self.managed, "controller": str(self.controller) if self.controller else None,
                "adapter": self.adapter}

    @property
    def native_vlan(self) -> int | None:
        """Which VLAN travels without a tag on the cable."""
        return self.cells.native

    @native_vlan.setter
    def native_vlan(self, vlan: int | None) -> None:
        for iface in list(self.interfaces.values()):
            if isinstance(iface, BridgedVlan) and iface.native:
                iface.native = False
        if vlan:
            sub = self.create_interface(f"{self.wired.name}.{check_vlan(vlan)}")
            sub.vlan, sub.native = vlan, True
        self.apply()

    def _create_special(self, name: str) -> Interface:
        parent, dot, number = name.partition(".")
        if dot and isinstance(self.interfaces.get(parent), Port):
            return BridgedVlan(self.interfaces[parent], int(number))
        return super()._create_special(name)

    def remove_interface(self, name: str) -> None:
        if self.interface(name) is self.bvi:
            raise InterfaceError("BVI1 is where the access point itself lives")
        super().remove_interface(name)
        self.apply()

    # --- settings ------------------------------------------------------------
    def ssid(self, name: str, password: str = "", *, security: str | None = None, vlan: int | None = None,
             bands: Iterable[float] = (2.4, 5), hidden: bool = False, limit: int = 255) -> None:
        """Offer a network. With a password it uses WPA2 unless ``security`` says otherwise."""
        self._own()
        made = Ssid(name, security or ("wpa2" if password else "open"), password, vlan, tuple(bands), hidden,
                    limit=limit)
        self.offers[name] = Offer(name, vlan, True, "eap_methods" if made.security == "wpa2-enterprise" else "",
                                  {"open": "", "wpa3": "3", "wpa2-wpa3": "2 3"}.get(made.security, "2"),
                                  password if made.security in ("wpa2", "wpa3", "wpa2-wpa3") else "", not hidden, limit)
        for band, radio in RADIOS.items():
            names, ciphers = self.radios[radio]
            if name in names and band not in made.bands:
                names.remove(name)
            elif name not in names and band in made.bands:
                names.append(name)
            if made.signs:
                ciphers.add(vlan)
        self.apply()

    def remove_ssid(self, name: str) -> None:
        self._own()
        if self.offers.pop(name, None) is None:
            raise ConfigurationError(f"{self.name} has no network called {name!r}")
        for names, _ in self.radios.values():
            if name in names:
                names.remove(name)
        self.apply()

    def missing(self, name: str, radio: str) -> str:
        """Why a network is not on the air on one radio, or nothing if it is."""
        offer, (_, ciphers) = self.offers.get(name), self.radios[radio]
        if not offer:
            return f"there is no \"dot11 ssid {name}\""
        if not offer.security:
            return "its authentication settings are not complete"
        if offer.security != "open" and not {None, offer.vlan} & ciphers:
            return "it needs \"encryption" + f" vlan {offer.vlan}" * bool(offer.vlan) + " mode ciphers aes-ccm\""
        return ""

    def apply(self) -> None:
        """Put the settings to work."""
        if self.managed:
            return
        self.cells.native = next((i.vlan for i in self.interfaces.values() if isinstance(i, BridgedVlan) and i.native
                                  and i.parent is self.wired), None)
        found = {}
        for name, offer in self.offers.items():
            bands = tuple(b for b, r in RADIOS.items() if name in self.radios[r][0] and not self.missing(name, r))
            if bands:
                found[name] = Ssid(name, offer.security, offer.password if offer.versions else "", offer.vlan, bands,
                                   not offer.shown, limit=offer.limit)
        self.cells.ssids = found
        self.cells.radius.servers = [(s.address, s.secret) for s in self.login_servers.values() if s.address]
        self.cells.sync()

    def _own(self) -> None:
        if self.managed:
            raise ConfigurationError(f"{self.name} takes its networks from a wireless controller")

    def login_server(self, address: str, secret: str, name: str | None = None) -> None:
        """Where to check company logins ("wpa2-enterprise"). Several are asked in order."""
        self._own()
        enter(self.login_servers, to_ip(address), secret, name)
        self.apply()

    def radio(self, band: float) -> RadioPort:
        if band not in RADIOS:
            raise ConfigurationError("The bands are 2.4 and 5")
        return self.interfaces[RADIOS[band]]

    def set_ip(self, interface: str, address: str | None) -> None:
        if address and self.interface(interface) is not self.bvi:
            raise InterfaceError("The address of an access point belongs to BVI1")
        super().set_ip(interface, address)

    # --- life ----------------------------------------------------------------
    def attached(self) -> None:
        super().attached()
        self.cells.attached()

    def interface_changed(self, iface: Interface) -> None:
        super().interface_changed(iface)
        if iface is self.wired:
            self.bvi.refresh()

    def addresses_changed(self) -> None:
        super().addresses_changed()
        if getattr(self, "tunnel", None) and self.network:
            self.tunnel.look()

    def power_off(self) -> None:
        self.cells.reset()
        if self.tunnel:
            self.tunnel.reset()
        super().power_off()

    # --- bridging ------------------------------------------------------------
    def handle_frame(self, port: Port, frame: Ethernet) -> None:
        moved = self.cells.find(frame.src)
        if moved and not self.managed:  # it talks from elsewhere now, so it has left us without saying so
            moved.network.remove(moved, "moved to another access point")
        vlan = self.native_vlan if frame.vlan is None else frame.vlan
        self.bridge_frame(port, vlan, Ethernet(frame.dst, frame.src, frame.ethertype, frame.payload, None,
                                               frame.priority))

    def _is_mine(self, vlan: int | None) -> bool:
        return vlan is None or vlan == self.native_vlan

    def bridge_frame(self, came_in: "Port | Station | None", vlan: int | None, frame: Ethernet) -> None:
        """``vlan`` None is the network without tags, where the access point itself lives."""
        if self._is_mine(vlan):
            vlan = self.native_vlan
            if came_in is not None and (frame.dst == self.bvi.mac or frame.dst.is_group):
                self.stack.receive(self.bvi, frame.ethertype, frame.payload, broadcast=frame.dst.is_group)
                if not frame.dst.is_group:
                    return
        station = came_in if isinstance(came_in, Station) else None
        if not self.managed and self.cells.to_air(frame, vlan, station):
            return
        if came_in is not self.wired and self.wired.is_up:
            tag = None if self._is_mine(vlan) else vlan
            self.wired.send_frame(Ethernet(frame.dst, frame.src, frame.ethertype, frame.payload, tag, frame.priority))

    def from_air(self, station: Station, frame: Ethernet) -> None:
        if self.tunnel:
            self.tunnel.send(station, frame)
        else:
            self.bridge_frame(station, station.vlan, frame)

    def station_ready(self, station: Station) -> None:
        """Tell the switches where the client is now."""
        frame = Ethernet(BROADCAST_MAC, station.mac, len(XID), XID)
        if self.tunnel:
            self.tunnel.joined(station)
            self.tunnel.send(station, frame)
        elif self.wired.is_up:
            tag = None if self._is_mine(station.vlan) else station.vlan
            self.wired.send_frame(Ethernet(frame.dst, frame.src, frame.ethertype, frame.payload, tag))

    def station_gone(self, station: Station) -> None:
        if self.tunnel:
            self.tunnel.left(station)

    def radio_changed(self, port: RadioPort) -> None:
        """A radio went on the air or to another channel."""
        if self.tunnel:
            self.tunnel.report()

    def status(self) -> str:
        """Its light and label: what is on the air, and who is there."""
        out = [f"Address   {self.bvi.address or 'none'}"]
        if self.tunnel:
            out.append(f"Controller {self.tunnel.told or 'none found yet'}")
        for port in self.cells.ports:
            r = port.radio
            out.append(f"{port.band:g} GHz   " + (f"channel {r.channel}, {r.width} MHz, {r.power:g} dBm, "
                                                  f"{r.load:.0%} busy" if r.on else "off"))
            out += [f"  {n.ssid.name:<20}{n.bssid}  {len(n.stations)} clients" for n in port.networks]
        return "\n".join(out)


# --- under a controller ----------------------------------------------------------------
class _ManagedCells(Cells):
    def __init__(self, device: AccessPoint) -> None:
        super().__init__(device, RadiusClient(device))

    def remember(self, name: str, mac: Mac, verdict: Verdict) -> None:
        super().remember(name, mac, verdict)
        self.device.tunnel.share_login(name, mac, verdict)


class Tunnel:
    """The access point's side of CAPWAP: find a controller, do as it says, and pass clients' traffic there."""

    def __init__(self, device: AccessPoint) -> None:
        self.device = device
        self.told: str = ""  # the controller's name, once it has taken us in
        self.address: IPv4Address | None = None
        self.state = "idle"  # "searching", "joining", "running"
        self.wlans: dict[str, int] = {}
        self._seq = self._missed = 0
        self._timer: Timer | None = None
        self._tries = 0
        self._sockets: dict[int, Any] = {}
        self._courier: Courier | None = None

    def restart(self) -> None:
        """Look for a controller afresh."""
        self.reset()
        self.look()

    def _after(self, seconds: float, action: Any, background: bool = False) -> None:
        if self._timer:
            self._timer.cancel()
        self._timer = self.device.clock.after(seconds, action, background=background)

    def reset(self) -> None:
        if self._timer:
            self._timer.cancel()
            self._timer = None
        self._lost("switched off", again=False)

    def look(self) -> None:
        """The address may have come or gone."""
        if self.device.bvi.ip and self.device.bvi.is_up:
            if self.state == "idle":
                self._tries, self.state = 0, "searching"
                self._after(0.1, self._search)
        elif self.state != "idle" and self.device.powered and not self.device.bvi.ip:
            if self._timer:
                self._timer.cancel()
            self._lost("no address", again=False)

    def _send(self, kind: int, to: IPv4Address, details: "dict[str, Any] | None" = None,
              seq: int | None = None) -> None:
        if seq is None:
            self._seq = seq = (self._seq + 1) % 256
        self._out(CONTROL_PORT, Capwap(kind, seq, self.device.name, details).encode(), to)

    def _out(self, port: int, data: bytes, to: IPv4Address) -> None:
        if port not in self._sockets:
            handler = self._control if port == CONTROL_PORT else self._data
            self._sockets[port] = self.device.stack.udp_open(port, handler, lambda *_: None)
        try:
            self._sockets[port].send(data, to, port)
        except SpectreError:
            pass  # tried again later

    def _search(self) -> None:
        self.state, self._tries = "searching", self._tries + 1
        device = self.device
        about = {"mac": str(device.base_mac), "model": device.introduction[0]}
        if device.controller:
            self._send(DISCOVERY, device.controller, about)
        else:
            device_out = Capwap(DISCOVERY, self._seq, device.name, about).encode()
            if CONTROL_PORT not in self._sockets:
                self._sockets[CONTROL_PORT] = device.stack.udp_open(CONTROL_PORT, self._control, lambda *_: None)
            device.stack.send_udp(CONTROL_PORT, device_out, LIMITED_BROADCAST, CONTROL_PORT, interface=device.bvi)
            if device.resolver.servers:
                name = CONTROLLER_NAME + (f".{device.resolver.domain}" if device.resolver.domain else "")
                device.resolver.resolve(name, lambda ips, error: [self._send(DISCOVERY, ip, about) for ip in ips or ()
                                                                  if self.state == "searching"], 4)
        self._after(SEARCH, self._search, background=self._tries > 6)

    def _lost(self, reason: str, again: bool = True) -> None:
        was, self.state, self.told, self.address = self.state, "idle", "", None
        if self._courier:
            self._courier.close()
        if was == "running":
            self.device.emit("capwap.lost", reason=reason)
        self.device.cells.ssids.clear()
        self.device.cells.sync()
        if again:
            self.look()

    def _echo(self) -> None:
        if self._missed >= ANSWER_TRIES:
            self._lost("the controller does not answer")
            return
        self._missed += 1
        self._send(ECHO, self.address)
        self._after(ANSWER_TIME, self._echo, background=True)

    def _control(self, data: bytes, src: IPv4Address, _port: int, _iface: object) -> None:
        try:
            message = Capwap.decode(data)
        except PacketError:
            return
        details = message.details or {}
        if message.kind == DISCOVERED and self.state == "searching":
            self.state, self.address = "joining", src
            radios = [[p.band, str(p.mac)] for p in self.device.cells.ports]
            self._send(JOIN, src, {"mac": str(self.device.base_mac), "model": self.device.introduction[0],
                                   "radios": radios})
            self._after(SEARCH, self._search)
        elif src != self.address:
            return
        elif message.kind == JOINED and self.state == "joining" and details.get("ok"):
            self.state, self.told, self._missed = "running", message.name, 0
            self._courier = Courier(self.device.clock, self.device.name,
                                    lambda data: self._out(CONTROL_PORT, data, src),
                                    lambda: self._lost("the controller does not answer"))
            self.device.emit("capwap.joined", controller=message.name, ip=src)
            self._after(ECHO_TIME, self._echo, background=True)
        elif self.state != "running":
            return
        elif message.kind == ECHOED:
            self._missed = 0
            self._after(ECHO_TIME, self._echo, background=True)
        elif message.kind == EVENT_OK:
            self._courier.answered(message.seq)
        elif message.kind == UPDATE:
            self._told_to(details)
            self._send(UPDATED, src, seq=message.seq)

    def _told_to(self, details: dict[str, Any]) -> None:
        cells = self.device.cells
        if "wlans" in details:
            self.wlans = {w["ssid"]["name"]: w["id"] for w in details["wlans"]}
            cells.radius.set(details["login_servers"])
            for band, channel, width, power in details["radios"]:
                port = self.device.radio(band)
                if channel or not port.auto:
                    port.set_channel(channel, width)
                elif width != port.radio.width:
                    port.set_channel(None, width)
                port.set_power(power)
            cells.ssids = {w["ssid"]["name"]: Ssid(**{**w["ssid"], "bands": tuple(w["ssid"]["bands"])})
                           for w in details["wlans"]}
            cells.sync()
            self.report()
        if "login" in details:
            name, mac, key, user, vlan = details["login"]
            cells.logins[name, Mac(mac)] = Verdict("accept", key=bytes.fromhex(key), user=user, vlan=vlan)
        if "forget" in details:
            station = cells.find(Mac(details["forget"]))
            if station:
                station.network.remove(station, "moved to another access point")
        if "dismiss" in details:
            station = cells.find(Mac(details["dismiss"]))
            if station:
                station.network.dismiss(station, 2)

    def report(self) -> None:
        """Tell the controller which channels the radios use."""
        self._tell(radios=[[p.band, p.radio.on, p.radio.channel, p.radio.width, p.radio.power]
                           for p in self.device.cells.ports])

    # --- clients -------------------------------------------------------------------------
    def _tell(self, **details: Any) -> None:
        if self.state == "running":
            self._courier.send(EVENT, details)

    def joined(self, station: Station) -> None:
        self._tell(joined=str(station.mac), wlan=self.wlans.get(station.network.ssid.name, 0),
                   band=station.network.radio.band, bssid=str(station.network.bssid), user=station.user,
                   vlan=station.vlan, signal=round(station.level))

    def left(self, station: Station) -> None:
        self._tell(left=str(station.mac))

    def share_login(self, name: str, mac: Mac, verdict: Verdict) -> None:
        self._tell(login=[name, str(mac), verdict.key.hex(), verdict.user, verdict.vlan])

    def send(self, station: Station, frame: Ethernet) -> None:
        if self.state == "running":
            inside = Ethernet(frame.dst, frame.src, frame.ethertype, frame.payload, station.vlan or 1)
            self._out(DATA_PORT, carry(inside.encode(), self.wlans.get(station.network.ssid.name, 0)), self.address)

    def _data(self, data: bytes, src: IPv4Address, _port: int, _iface: object) -> None:
        if src != self.address or self.state != "running":
            return
        try:
            raw, wlan = unload(data)
            frame = Ethernet.decode(raw)
        except PacketError:
            return
        plain = Ethernet(frame.dst, frame.src, frame.ethertype, frame.payload, None, frame.priority)
        cells = self.device.cells
        if not frame.dst.is_group:
            station = cells.find(frame.dst)
            if station:
                station.network.deliver(plain)
            return
        for network in cells.networks:
            if self.wlans.get(network.ssid.name) == wlan \
                    and any((s.vlan or 1) == frame.vlan and s.state == "ready" for s in network.stations.values()):
                network.deliver(plain, frame.src)
