"""The access point's side of Wi-Fi: networks, who may join them, and passing their traffic on."""
from __future__ import annotations

import hmac
import re
from dataclasses import dataclass, replace
from ipaddress import IPv4Address
from typing import TYPE_CHECKING, Any, Iterable

from .addresses import BROADCAST_MAC, Mac
from .air import CHANNELS, Letter, Radio
from .ciphers import ccm, cmac, kdf, passphrase_key, prf, unwrap, wrap
from .clock import Timer
from .dragonfly import GROUP, Sae
from .errors import ConfigurationError, PacketError, SignInError, SpectreError
from .interfaces import Port, check_vlan
from .packets import ETH_ARP, ETH_IPV4, ETH_IPV6, Ethernet
from .packets.dot11 import (ASSOC_REQUEST, ASSOC_RESPONSE, AUTH, BEACON, DATA, DEAUTH, DISASSOC, ETH_EAPOL, MANAGEMENT,
                            REASONS, REASSOC_REQUEST, REASSOC_RESPONSE, Announcement, Association, AssociationReply,
                            Authentication, Dot11, Elements, data_frame, management, read_rsn, rsn)
from .packets.eapol import (ACK, ENCRYPTED, IDENTITY, INSTALL, KEY, LOGIN, MIC, PAIRWISE, REQUEST, SECURE, START,
                            SUCCESS, Eap, KeyMessage, eapol, pack_group_key, read_eapol)
from .services.radius import Verdict

if TYPE_CHECKING:
    from .devices import Device
    from .services.radius import RadiusClient

SECURITIES = {"open": (), "wpa2": ("wpa2",), "wpa3": ("wpa3",), "wpa2-wpa3": ("wpa2", "wpa3"),
              "wpa2-enterprise": ("wpa2-enterprise",)}
RESEND, SENDS = 1.0, 4  # seconds between key messages, and how often one is sent
LOGIN_TIME = 60.0
IDLE = 300.0  # a silent station is asked to leave after this long
XID = b"\x00\x01\xaf\x81\x01\x00"  # "I am here now", in a client's name, so that switches send its traffic this way
AUTO = {2.4: (1, 6, 11), 5: (36, 44, 149, 157)}


@dataclass(frozen=True)
class Ssid:
    """One wireless network, as it is configured. ``bands`` are 2.4 and 5."""

    name: str
    security: str = "open"
    password: str = ""
    vlan: int | None = None
    bands: tuple[float, ...] = (2.4, 5)
    hidden: bool = False
    isolated: bool = False  # its clients cannot reach each other
    limit: int = 255

    def __post_init__(self) -> None:
        if not 1 <= len(self.name.encode()) <= 32:
            raise ConfigurationError("A network name is 1 to 32 bytes long")
        if self.security not in SECURITIES:
            raise ConfigurationError(f"{self.security!r} is not a kind of security",
                                     hint=f"Choose from {', '.join(SECURITIES)}.")
        if self.security not in ("open", "wpa2-enterprise"):
            check_password(self.password)
        if self.vlan is not None:
            check_vlan(self.vlan)
        if not self.bands or not set(self.bands) <= {2.4, 5}:
            raise ConfigurationError("The bands are 2.4 and 5")
        if not 1 <= self.limit <= 255:
            raise ConfigurationError("A network takes 1 to 255 stations on each radio")

    @property
    def signs(self) -> tuple[str, ...]:
        return SECURITIES[self.security]


def check_password(password: str) -> str:
    if not re.fullmatch(r"[ -~]{8,63}", password):
        raise ConfigurationError("A Wi-Fi password has 8 to 63 ordinary characters")
    return password


class Keys:
    """The keys of one connection, made from the master key, both addresses and two random numbers."""

    def __init__(self, pmk: bytes, sign: str, ap: Mac, station: Mac, first: bytes, second: bytes) -> None:
        self.modern = sign == "wpa3"
        a, b = sorted((ap.packed, station.packed))
        c, d = sorted((first, second))
        make = kdf if self.modern else prf
        made = make(pmk, "Pairwise key expansion", a + b + c + d, 384)
        self.confirm, self.wrap, self.data = made[:16], made[16:32], made[32:]
        self.count = 0  # frames encrypted so far

    def sign(self, message: KeyMessage) -> KeyMessage:
        mic = cmac(self.confirm, message.blank) if self.modern else hmac.digest(
            self.confirm, message.blank, "sha1")[:16]
        return replace(message, mic=mic)

    def check(self, message: KeyMessage) -> bool:
        return hmac.compare_digest(self.sign(message).mic, message.mic)


def encrypt(frame: Dot11, key: bytes, count: int, number: int = 0) -> bytes:
    """CCMP: what is really on the air. Only recordings need it, so it happens only for them."""
    head = frame.header
    control = int.from_bytes(head[:2], "little") & 0xC78F | 0x4000
    extra = control.to_bytes(2, "little") + head[4:22] + b"\0\0" + head[24:26]
    packet = count.to_bytes(6, "big")
    hidden = ccm(key, b"\0" + frame.a2.packed + packet, frame.body, extra)
    mark = bytes([packet[5], packet[4], 0, 0x20 | number << 6, packet[3], packet[2], packet[1], packet[0]])
    return replace(frame, body=mark + hidden).encode()


def pmk_name(pmk: bytes, ap: Mac, station: Mac) -> bytes:
    """How a returning client says which key it still has, without showing it."""
    return hmac.digest(pmk, b"PMK Name" + ap.packed + station.packed, "sha1")[:16]


def is_urgent(ethertype: int, payload: bytes) -> bool:
    """Voice goes first on the air (WMM), if it is marked."""
    if ethertype == ETH_IPV4 and len(payload) > 1:
        return payload[1] >> 5 >= 5
    return ethertype == ETH_IPV6 and len(payload) > 1 and (payload[0] & 15) << 4 | payload[1] >> 4 >= 160


def source_of(frame: Ethernet) -> "IPv4Address | None":
    """The IPv4 address a frame comes from, if it says so."""
    start = {ETH_IPV4: 12, ETH_ARP: 14}.get(frame.ethertype)
    if start is None or len(frame.payload) < start + 4 or not any(frame.payload[start:start + 4]):
        return None
    return IPv4Address(frame.payload[start:start + 4])


class Station:
    """A client, as the access point sees it."""

    def __init__(self, network: "WirelessNetwork", mac: Mac, radio: Radio) -> None:
        self.network, self.mac, self.radio = network, mac, radio
        self.state = "authenticated"  # then "associated", and "ready"
        self.sign = ""
        self.sae: Sae | None = None
        self.sae_done = False
        self.pmk = b""
        self.keys: Keys | None = None
        self.number = 0
        self.nonce = b""
        self.replay = self.sends = 0
        self.step = 0
        self.timer: Timer | None = None
        self.user, self.vlan = "", network.ssid.vlan
        self.ip: IPv4Address | None = None  # as seen in its traffic
        self.since = network.host.clock.now
        self.heard = self.since
        self.level = 0.0
        self.received = self.sent = 0  # bytes
        self.login: Any = None  # what the login server wants to hear back
        self.eap = 0

    def stop(self) -> None:
        if self.timer:
            self.timer.cancel()
            self.timer = None


class RadioPort(Port):
    """An access point's radio. It takes no cable; every network on it has its own address."""

    physical = False
    wireless = True

    def __init__(self, device: "Device", name: str, index: int, band: float, *, channel: "int | None" = None,
                 width: int | None = None, power: float = 17.0) -> None:
        super().__init__(device, name, index)
        self.radio = Radio(device, self.name, band=band, power=power, gain=3.0,
                           channel=channel or AUTO[band][0], width=width or (20 if band == 2.4 else 40))
        self.auto = channel is None
        self.networks: list[WirelessNetwork] = []
        self.radio.networks = self.networks  # type: ignore[attr-defined]
        self.radio.hears = self._hears
        self.radio.seal = self._seal
        self.group_count = 0
        self._starting: Timer | None = None

    @property
    def band(self) -> float:
        return self.radio.band

    @property
    def is_up(self) -> bool:
        return self.ready and self.radio.on

    @property
    def bandwidth(self) -> int:
        return round(max(1.0, 573.6 if self.band == 5 else 286.8) * 1_000_000)

    speed = bandwidth  # type: ignore[assignment]
    half_duplex = True  # type: ignore[assignment]

    def set_channel(self, channel: "int | None", width: int | None = None) -> None:
        """A fixed channel, or None to look for the quietest."""
        width = width or self.radio.width
        if channel is not None and channel not in CHANNELS[self.band]:
            raise ConfigurationError(f"Channel {channel} is not in the {self.band} GHz band")
        if width not in ((20, 40) if self.band == 2.4 else (20, 40, 80)):
            raise ConfigurationError(f"A {self.band} GHz channel cannot be {width} MHz wide")
        if width > 20 and channel == 165:
            raise ConfigurationError("Channel 165 is only 20 MHz wide")
        self.auto = channel is None
        self._retune(channel or self.radio.channel, width)
        if self.auto and self.radio.on:
            self._choose()

    def _retune(self, channel: int, width: int) -> None:
        if (channel, width) != (self.radio.channel, self.radio.width):
            for network in self.networks:
                network.dismiss_all(8, tell=False)  # they find it again on the new channel
            self.radio.channel, self.radio.width = channel, width
            if self.radio.on:
                self.device.radio_changed(self)
            self.device.emit("wifi.channel", interface=self.name, channel=channel, width=width)
            if self.device.network:
                self.device.network.air.changed()

    def set_power(self, dbm: float) -> None:
        if not -1 <= dbm <= 23:
            raise ConfigurationError("A radio sends with -1 to 23 dBm")
        self.radio.power = float(dbm)
        if self.device.network:
            self.device.network.air.changed()

    def update(self) -> None:
        """Bring the radio on or off the air, as things are now."""
        if not self.device.network:
            return
        air = self.device.network.air
        if self.radio not in air.radios:
            air.radios.append(self.radio)
        wanted = self.ready and bool(self.networks)
        if wanted and not self.radio.on and not self._starting:
            # looking around first takes a moment, and never quite the same one
            delay = 1.0 + 2.0 * air.clock.random.random() if self.auto else 0.5
            self._starting = air.clock.after(delay, self._start)
        elif not wanted:
            if self._starting:
                self._starting.cancel()
                self._starting = None
            if self.radio.on:
                for network in self.networks:
                    network.dismiss_all(3, tell=False)
                self.radio.switch(False)
                super().refresh()

    def _start(self) -> None:
        self._starting = None
        if self.auto:
            self._choose()
        self.radio.switch(True)
        self.device.radio_changed(self)
        for network in self.networks:  # whoever still thinks that it is connected has to sign in again
            network._manage(BROADCAST_MAC, None, DEAUTH, (2).to_bytes(2, "little"))
        super().refresh()

    def _choose(self) -> None:
        """Take the channel with the least going on."""
        air, mine = self.device.network.air, self.radio
        was = mine.channel

        def trouble(channel: int) -> float:
            mine.channel = channel
            return sum(10 ** (air.disturbance(r, mine) / 10) for r in air.radios
                       if r is not mine and r.on and getattr(r, "networks", None))

        found = min(AUTO[self.band], key=trouble)
        mine.channel = was
        self._retune(found, mine.width)

    def refresh(self) -> None:
        self.update()
        super().refresh()

    def _hears(self, frame: Dot11, sender: Radio, level: float) -> None:
        network = next((n for n in self.networks if n.bssid == frame.a1), None)
        if network:
            network.hear(frame, sender, level)

    def _seal(self, frame: Dot11) -> bytes:
        if not frame.protected:
            return frame.encode()
        network = next(n for n in self.networks if n.bssid == frame.a2)
        if frame.a1.is_group:
            self.group_count += 1
            return encrypt(frame, network.group_key, self.group_count, 1)
        station = network.stations.get(frame.a1)
        if not station or not station.keys:
            return frame.encode()
        station.keys.count += 1
        return encrypt(frame, station.keys.data, station.keys.count)

    def note(self, what: str, frame: Ethernet) -> None:
        raw, way = frame.encode(), "tx" if what == "sent" else "rx"
        self.counters[f"{way}_packets"] += 1
        self.counters[f"{way}_bytes"] += len(raw)
        self.device.emit("frame." + what, interface=self.name, raw=raw)

    def send_raw(self, raw: bytes, urgent: bool = False) -> None:
        self.device.emit("frame.dropped", interface=self.name, reason="a radio needs to know which network", raw=raw)


class WirelessNetwork:
    """One network name on one radio. Its ``bssid`` is what clients tell access points apart by."""

    def __init__(self, port: RadioPort, ssid: Ssid, index: int) -> None:
        self.port, self.radio, self.ssid, self.index = port, port.radio, ssid, index
        self.host = port.device
        self.stations: dict[Mac, Station] = {}
        self.group_key = b""
        self.leaving = 0

    @property
    def cells(self) -> "Cells":
        return self.host.cells

    @property
    def bssid(self) -> Mac:
        return Mac(self.host.base_mac.value + 0x40 + (0x20 if self.radio.band == 5 else 0) + self.index)

    @property
    def security(self) -> bytes:
        return rsn(self.ssid.signs)

    @property
    def elements(self) -> Elements:
        r = self.radio
        return Elements("" if self.ssid.hidden else self.ssid.name, r.channel, r.width, r.standard, r.streams,
                        self.security, len(self.stations), min(255, round(r.load * 255)), r.band)

    def beacon(self) -> Dot11:
        stamp = self.host.clock.now_ns // 1000
        return management(BEACON, BROADCAST_MAC, self.bssid, self.bssid, Announcement(self.elements, stamp).encode())

    # --- sending ------------------------------------------------------------
    def _manage(self, station_mac: Mac, radio: Radio | None, subtype: int, body: bytes) -> None:
        self.radio.send(Letter(management(subtype, station_mac, self.bssid, self.bssid, body), radio, basic=True,
                               urgent=True))

    def _eapol(self, station: Station, body: bytes) -> None:
        frame = data_frame(station.mac, self.bssid, ETH_EAPOL, body, self.bssid, to_ap=False,
                           protected=station.state == "ready" and bool(station.keys))
        self.radio.send(Letter(frame, station.radio, basic=True, urgent=True))

    def deliver(self, frame: Ethernet, but: Mac | None = None) -> None:
        """Hand an Ethernet frame to one client, or to everybody on this network."""
        secret = bool(self.ssid.signs)
        out = data_frame(frame.dst, frame.src, frame.ethertype, frame.payload, self.bssid, False, secret)
        if not frame.dst.is_group or self.stations:
            self.port.note("sent", frame)
        if frame.dst.is_group:
            if any(s.state == "ready" and s.mac != but for s in self.stations.values()):
                self.radio.send(Letter(out))
            return
        station = self.stations.get(frame.dst)
        if station and station.state == "ready":
            station.sent += len(frame.payload) + 18
            self.radio.send(Letter(out, station.radio, urgent=is_urgent(frame.ethertype, frame.payload)))

    # --- hearing ------------------------------------------------------------
    def hear(self, frame: Dot11, sender: Radio, level: float) -> None:
        station = self.stations.get(frame.a2)
        if station:
            station.heard, station.level = self.host.clock.now, level
        try:
            if frame.type == MANAGEMENT:
                if frame.subtype == AUTH:
                    self._authenticate(frame.a2, sender, Authentication.decode(frame.body))
                elif frame.subtype in (ASSOC_REQUEST, REASSOC_REQUEST) and station:
                    again = frame.subtype == REASSOC_REQUEST
                    station.level = level
                    self._associate(station, Association.decode(frame.body, again), again)
                elif frame.subtype in (DEAUTH, DISASSOC) and station:
                    self.remove(station, "left")
            elif frame.type == DATA and station and station.state != "authenticated":
                self._data(station, frame)
            elif frame.type == DATA and not station:
                # it still thinks that it is connected here
                self._manage(frame.a2, sender, DEAUTH, (7).to_bytes(2, "little"))
        except (PacketError, SignInError) as exc:
            self.host.emit("wifi.denied", interface=self.port.name, ssid=self.ssid.name, mac=frame.a2,
                           reason=exc.message)
            if station:
                self.dismiss(station, 1)

    def _authenticate(self, mac: Mac, radio: Radio, message: Authentication) -> None:
        def answer(step: int, status: int = 0, data: bytes = b"") -> None:
            self._manage(mac, radio, AUTH, Authentication(message.algorithm, step, status, data).encode())

        station = self.stations.get(mac)
        if message.algorithm == 0:
            if self.ssid.signs == ("wpa3",):
                answer(2, 13)
                return
            self._new(mac, radio)
            answer(2)
        elif message.algorithm != 3 or "wpa3" not in self.ssid.signs:
            answer(message.step + (message.algorithm != 3), 13)
        elif message.step == 1:
            if int.from_bytes(message.data[:2], "little") != GROUP or len(message.data) != 98:
                answer(1, 77)
                return
            station = self._new(mac, radio)
            station.sae = Sae(self.ssid.password, self.bssid.packed, mac.packed, self.host.clock.random)
            station.sae.hear_commit(message.data[2:34], message.data[34:98])
            scalar, element = station.sae.offer
            answer(1, 0, GROUP.to_bytes(2, "little") + scalar + element)
        elif station and station.sae:
            count = int.from_bytes(message.data[:2], "little")
            if not station.sae.check(count, message.data[2:34]):
                self._refused(station, "wrong password")
                answer(2, 15)
                self.remove(station, "wrong password")
                return
            station.sae_done, station.pmk = True, station.sae.pmk
            answer(2, 0, b"\1\0" + station.sae.confirm(1))

    def _new(self, mac: Mac, radio: Radio) -> Station:
        old = self.stations.get(mac)
        if old:
            self.remove(old, "came back")
        station = self.stations[mac] = Station(self, mac, radio)
        station.timer = self.host.clock.after(10, self.dismiss, station, 6, background=True)
        return station

    def _refused(self, station: Station, reason: str) -> None:
        self.host.emit("wifi.denied", interface=self.port.name, ssid=self.ssid.name, mac=station.mac, reason=reason)

    def _associate(self, station: Station, message: Association, again: bool) -> None:
        def answer(status: int) -> None:
            reply = AssociationReply(status, station.number, replace(self.elements, security=b""))
            self._manage(station.mac, station.radio, REASSOC_RESPONSE if again else ASSOC_RESPONSE, reply.encode())

        signs, returning = read_rsn(message.elements.security) if message.elements.security else ((), b"")
        station.sign = signs[0] if signs else ""
        if message.elements.ssid != self.ssid.name:
            answer(12)
        elif (station.sign not in self.ssid.signs) if self.ssid.signs else signs:
            answer(43)
        elif station.sign == "wpa3" and not station.sae_done:
            answer(53 if returning else 43)
        elif sum(s.number > 0 for s in self.stations.values() if s is not station) >= self.ssid.limit:
            answer(17)
        else:
            used = {s.number for s in self.stations.values()}
            station.number = station.number or next(n for n in range(1, 2008) if n not in used)
            station.stop()
            station.state = "associated"
            answer(0)
            if not self.ssid.signs:
                self._ready(station)
            elif station.sign == "wpa2":
                station.pmk = passphrase_key(self.ssid.password, self.ssid.name)
                self._shake(station)
            elif station.sign == "wpa3":
                self._shake(station)
            else:
                self._log_in(station, returning)

    # --- company logins -------------------------------------------------------
    def _log_in(self, station: Station, returning: bytes) -> None:
        known = self.cells.logins.get((self.ssid.name, station.mac))
        if known and returning and returning == pmk_name(known.key, self.bssid, station.mac):
            station.pmk, station.user = known.key, known.user
            station.vlan = known.vlan or self.ssid.vlan
            self._shake(station)
            return
        station.timer = self.host.clock.after(LOGIN_TIME, self.dismiss, station, 23)
        self._ask_name(station)

    def _ask_name(self, station: Station) -> None:
        station.eap = (station.eap + 1) % 256
        self._eapol(station, eapol(LOGIN, Eap(REQUEST, station.eap, IDENTITY).encode()))

    def _judged(self, station: Station, verdict: Verdict) -> None:
        """The login server answered, or nobody did."""
        if self.stations.get(station.mac) is not station or station.state != "associated":
            return
        if verdict.eap:
            self._eapol(station, eapol(LOGIN, verdict.eap))
        if verdict.state == "challenge":
            station.login = verdict
        elif verdict.state == "accept" and verdict.key:
            station.stop()
            station.pmk, station.user = verdict.key, verdict.user
            station.vlan = verdict.vlan or self.ssid.vlan
            self.cells.remember(self.ssid.name, station.mac, verdict)
            self._shake(station)
        else:
            self._refused(station, "the login server refused" if verdict.state == "reject"
                          else "no login server answered")
            self.host.clock.after(0.05, self.dismiss, station, 23)

    # --- the four-way handshake -------------------------------------------------
    def _shake(self, station: Station) -> None:
        station.nonce = self.host.clock.random.randbytes(32)
        station.step, station.sends = 1, 0
        self._send_step(station)

    def _send_step(self, station: Station) -> None:
        station.stop()
        if self.stations.get(station.mac) is not station:
            return
        if station.sends >= SENDS:
            if station.step == 1:
                self._refused(station, "no valid answer to the key exchange: probably a wrong password")
            self.dismiss(station, 15)
            return
        station.sends += 1
        station.replay += 1
        version = 0 if station.sign == "wpa3" else 2
        if station.step == 1:
            message = KeyMessage(version | PAIRWISE | ACK, station.replay, station.nonce)
        else:
            keys = station.keys
            data = wrap(keys.wrap, pack_group_key(self.security, self.group_key))
            flags = PAIRWISE | ACK | INSTALL | MIC | SECURE | ENCRYPTED
            message = keys.sign(KeyMessage(version | flags, station.replay, station.nonce, data=data))
        self._eapol(station, message.encode())
        station.timer = self.host.clock.after(RESEND, self._send_step, station)

    def _key(self, station: Station, message: KeyMessage) -> None:
        if message.replay != station.replay or station.state == "ready":
            return
        if station.step == 1 and message.step == 2:
            keys = Keys(station.pmk, station.sign, self.bssid, station.mac, station.nonce, message.nonce)
            if not keys.check(message):
                self.host.emit("wifi.bad_key", interface=self.port.name, ssid=self.ssid.name, mac=station.mac)
                return  # say nothing: it is asked again, and thrown out if it cannot do better
            station.keys, station.step, station.sends = keys, 3, 0
            self._send_step(station)
        elif station.step == 3 and message.step == 4 and station.keys.check(message):
            station.stop()
            self._ready(station)

    def _ready(self, station: Station) -> None:
        for network in self.cells.networks:  # it can only be in one place
            if network is not self and station.mac in network.stations:
                network.dismiss(network.stations[station.mac], 8, tell=False)
        station.state, station.since = "ready", self.host.clock.now
        self.host.emit("wifi.joined", interface=self.port.name, ssid=self.ssid.name, mac=station.mac,
                       vlan=station.vlan, user=station.user)
        self.cells.ready(station)
        station.timer = self.host.clock.after(IDLE, self._still_there, station, background=True)

    def _still_there(self, station: Station) -> None:
        """Ask a silent client for a sign of life, which its card gives by confirming."""
        if self.stations.get(station.mac) is not station:
            return
        idle = self.host.clock.now - station.heard
        if idle >= IDLE:
            null = Dot11(DATA, 4, station.mac, self.bssid, self.bssid, from_ap=True)

            def answered(good: bool) -> None:
                if good:
                    station.heard = self.host.clock.now
                elif self.stations.get(station.mac) is station:
                    self.dismiss(station, 4)
            self.radio.send(Letter(null, station.radio, basic=True, done=answered))
            idle = 0
        station.timer = self.host.clock.after(max(1.0, IDLE - idle), self._still_there, station, background=True)

    # --- traffic ------------------------------------------------------------------
    def _data(self, station: Station, frame: Dot11) -> None:
        ethertype, payload = frame.payload
        if ethertype == ETH_EAPOL:
            kind, body = read_eapol(payload)
            if kind == KEY:
                self._key(station, KeyMessage.decode(body))
            elif self.ssid.signs == ("wpa2-enterprise",) and station.step == 0:
                if kind == START:
                    self._ask_name(station)
                elif kind == LOGIN:
                    reply = Eap.decode(body)
                    if reply.type == IDENTITY:
                        station.user = reply.data.decode("utf-8", "replace")
                    self.cells.radius.ask(self, station, body)
            return
        if station.state != "ready" or bool(self.ssid.signs) != frame.protected:
            return
        dst, src = frame.ends
        station.received += len(payload) + 18
        inside = Ethernet(dst, src, ethertype, payload)
        station.ip = source_of(inside) or station.ip
        self.port.note("received", inside)
        self.cells.from_air(station, inside)

    # --- leaving --------------------------------------------------------------------
    def dismiss(self, station: Station, reason: int, tell: bool = True) -> None:
        if self.stations.get(station.mac) is station:
            if tell:
                self._manage(station.mac, station.radio, DEAUTH, reason.to_bytes(2, "little"))
            self.remove(station, REASONS.get(reason, "told to leave"), keep_queue=tell)

    def dismiss_all(self, reason: int, tell: bool = True) -> None:
        for station in list(self.stations.values()):
            self.dismiss(station, reason, tell)

    def remove(self, station: Station, reason: str, keep_queue: bool = True) -> None:
        station.stop()
        if self.stations.get(station.mac) is station:
            del self.stations[station.mac]
        if not keep_queue:
            self.radio.forget(station.radio)
        if station.state == "ready":
            station.state = "gone"
            self.host.emit("wifi.left", interface=self.port.name, ssid=self.ssid.name, mac=station.mac, reason=reason)
            self.cells.gone(station)
        station.state = "gone"


class Cells:
    """All the wireless networks of one device, on all its radios."""

    def __init__(self, device: "Device", radius: "RadiusClient") -> None:
        self.device, self.radius = device, radius
        self.ssids: dict[str, Ssid] = {}
        self.native: int | None = None  # the VLAN of networks that do not name one
        self.logins: dict[tuple[str, Mac], Verdict] = {}  # who logged in before, so they need not do it again

    @property
    def ports(self) -> list[RadioPort]:
        return [i for i in self.device.interfaces.values() if isinstance(i, RadioPort)]

    @property
    def networks(self) -> list[WirelessNetwork]:
        return [n for port in self.ports for n in port.networks]

    @property
    def stations(self) -> list[Station]:
        return [s for n in self.networks for s in n.stations.values()]

    def find(self, mac: Mac) -> Station | None:
        return next((n.stations[mac] for n in self.networks if mac in n.stations and n.stations[mac].state == "ready"),
                    None)

    def set(self, ssid: Ssid) -> None:
        self.ssids[ssid.name] = ssid
        self.sync()

    def drop(self, name: str) -> None:
        if name not in self.ssids:
            raise ConfigurationError(f"{self.device.name} has no network called {name!r}")
        del self.ssids[name]
        self.sync()

    def sync(self) -> None:
        """Make the radios match what is configured. Networks that did not change keep their clients."""
        for port in self.ports:
            wanted = [s for s in self.wanted(port)]
            for network in [n for n in port.networks if n.ssid not in wanted]:
                network.dismiss_all(3)
                port.networks.remove(network)
            for ssid in wanted:
                if ssid not in [n.ssid for n in port.networks]:
                    used = {n.index for n in port.networks}
                    network = WirelessNetwork(port, ssid, next(i for i in range(32) if i not in used))
                    port.networks.append(network)
                    if self.device.network:
                        network.group_key = self.device.clock.random.randbytes(16)
            port.update()
        if self.device.network:
            self.device.network.air.changed()

    def wanted(self, port: RadioPort) -> Iterable[Ssid]:
        return [s for s in self.ssids.values() if port.band in s.bands]

    def attached(self) -> None:
        for network in self.networks:
            network.group_key = self.device.clock.random.randbytes(16)
        for port in self.ports:
            port.update()

    def remember(self, name: str, mac: Mac, verdict: Verdict) -> None:
        self.logins[name, mac] = verdict

    def reset(self) -> None:
        self.logins.clear()
        self.radius.reset()

    # --- for the device to fill in ---------------------------------------------------
    def from_air(self, station: Station, frame: Ethernet) -> None:
        self.device.from_air(station, frame)

    def ready(self, station: Station) -> None:
        self.device.station_ready(station)

    def gone(self, station: Station) -> None:
        self.device.station_gone(station)

    def to_air(self, frame: Ethernet, vlan: int | None, but: Station | None = None) -> bool:
        """Pass a frame to the clients it is for. True when that was a client here."""
        vlan = vlan or self.native
        if not frame.dst.is_group:
            station = self.find(frame.dst)
            if station and (station.vlan or self.native) == vlan:
                if not (but and but.network.ssid == station.network.ssid and station.network.ssid.isolated):
                    station.network.deliver(frame)
                return True
            return False
        for network in self.networks:
            if but and network.ssid == but.network.ssid and network.ssid.isolated:
                continue
            if any((s.vlan or self.native) == vlan and s.state == "ready" for s in network.stations.values()):
                network.deliver(frame, but.mac if but else None)
        return False


__all__ = ["Cells", "Keys", "RadioPort", "Ssid", "Station", "WirelessNetwork", "check_password", "encrypt", "pmk_name",
           "unwrap", "SUCCESS", "SpectreError"]
