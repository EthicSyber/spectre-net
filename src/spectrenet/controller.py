"""A wireless controller, in the style of a Cisco Catalyst 9800: it runs many access points as one."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from ipaddress import IPv4Address
from typing import Any

from .addresses import Mac, to_ip
from .devices import Switch
from .errors import ConfigurationError, PacketError, SpectreError
from .interfaces import Port, check_vlan
from .packets import Ethernet
from .packets.capwap import (CONTROL_PORT, DATA_PORT, DISCOVERED, DISCOVERY, ECHO, ECHOED, EVENT, EVENT_OK, JOIN,
                             JOINED, UPDATE, UPDATED, Capwap, carry, unload)
from .packets.stp import IEEE_MAC, PVST_MAC
from .services.capwap import Courier
from .services.radius import LoginServer, enter
from .wifi import Ssid, source_of

DEFAULT_TAG, DEFAULT_POLICY = "default-policy-tag", "default-policy-profile"
MISSING = 95.0  # seconds without a word before an access point counts as gone


@dataclass
class Wlan:
    """"wlan OFFICE 1 OFFICE": a network that access points can offer."""

    profile: str
    id: int
    ssid: str
    wpa: set[int] = field(default_factory=lambda: {2})  # versions; as on the real one, WPA2 with logins comes first
    keys: set[str] = field(default_factory=lambda: {"dot1x"})  # how to sign in: "dot1x", "psk", "sae"
    password: str = ""
    login: str = ""  # the list of login servers
    bands: tuple[float, ...] = (2.4, 5)
    hidden: bool = False
    isolated: bool = False
    limit: int = 255
    enabled: bool = False

    @property
    def security(self) -> str | None:
        """None while the settings do not fit together."""
        if not self.wpa and not self.keys:
            return "open"
        kind = {((2,), ("dot1x",)): "wpa2-enterprise", ((2,), ("psk",)): "wpa2", ((3,), ("sae",)): "wpa3",
                ((2, 3), ("psk", "sae")): "wpa2-wpa3"}.get((tuple(sorted(self.wpa)), tuple(sorted(self.keys))))
        return kind if kind == "wpa2-enterprise" or self.password else None

    @security.setter
    def security(self, kind: str) -> None:
        self.wpa, self.keys = {"open": (set(), set()), "wpa2": ({2}, {"psk"}), "wpa3": ({3}, {"sae"}), "wpa2-wpa3": (
            {2, 3}, {"psk", "sae"}), "wpa2-enterprise": ({2}, {"dot1x"})}[kind]


@dataclass
class PolicyProfile:
    """"wireless profile policy": where the clients of a network end up."""

    name: str
    vlan: int = 1
    enabled: bool = True


@dataclass
class RadioPlan:
    """What the controller wants of one radio. No channel means that the access point finds a quiet one."""

    channel: int | None = None
    width: int | None = None
    power: float = 17.0


@dataclass
class Member:
    """An access point that joined."""

    name: str
    mac: Mac
    model: str
    address: IPv4Address
    radios: list[Any]
    since: float
    heard: float
    courier: "Courier | None" = field(default=None, repr=False)
    clients: "dict[Mac, Client]" = field(default_factory=dict, repr=False)


@dataclass
class Client:
    mac: Mac
    member: Member
    wlan: int
    band: float
    bssid: Mac
    user: str
    vlan: int
    signal: int
    since: float
    ip: IPv4Address | None = None  # as seen in its traffic


class CapwapPort(Port):
    """Where the clients of all access points meet the controller's switch."""

    physical = False
    wireless = True

    @property
    def is_up(self) -> bool:
        return self.ready

    @property
    def bandwidth(self) -> int:
        return 1_000_000_000

    speed = bandwidth  # type: ignore[assignment]
    half_duplex = False  # type: ignore[assignment]

    def send_frame(self, frame: Ethernet) -> None:
        self.device.to_members(frame)

    def send_raw(self, raw: bytes, urgent: bool = False) -> None:
        pass  # spanning tree has no business in the air


class WirelessController(Switch):
    """Gives access points their settings, and is where their clients' traffic comes out.

    It has switch ports and VLAN interfaces like a switch. Access points in the
    same network find it by themselves; others need its address.
    """

    kind = "wlc"
    introduction = ("SIM-WLC", ("switch", "igmp"))

    def __init__(self, name: str, ports: "int | list[str]" = 2, **options: Any) -> None:
        super().__init__(name, ports, **options)
        self.wlans: dict[str, Wlan] = {}
        self.policies: dict[str, PolicyProfile] = {DEFAULT_POLICY: PolicyProfile(DEFAULT_POLICY)}
        self.tags: dict[str, dict[str, str]] = {DEFAULT_TAG: {}}  # tag: which policy each wlan profile gets
        self.ap_tags: dict[Mac, str] = {}
        self.plans: dict[tuple[str, float], RadioPlan] = {}
        self.login_servers: dict[str, LoginServer] = {}
        self.aaa: dict[str, list[str]] = {}
        self.management = "Vlan1"
        self.members: dict[Mac, Member] = {}
        self.capwap = CapwapPort(self, "Capwap0", 249, switched=True)
        self.capwap.mode, self.capwap.native_vlan, self.capwap.portfast = "trunk", 0, True
        self.interfaces["Capwap0"] = self.capwap
        self._control = self.stack.udp_open(CONTROL_PORT, self._hear, lambda *_: None)
        self._data = self.stack.udp_open(DATA_PORT, self._carry, lambda *_: None)

    @property
    def like(self) -> str:
        return "switch"  # it knows the commands of one too

    # --- settings ----------------------------------------------------------------
    def wlan(self, name: str, password: str = "", *, security: str | None = None, vlan: int = 1,
             id: int | None = None, bands: "tuple[float, ...]" = (2.4, 5), hidden: bool = False, isolated: bool = False,
             tag: str = DEFAULT_TAG) -> Wlan:
        """Offer a network on every access point (that has this policy tag), with its clients in ``vlan``."""
        security = security or ("wpa2" if password else "open")
        Ssid(name, security, password, check_vlan(vlan), bands)  # complains if something is wrong
        if any(c.isspace() for c in name):
            raise ConfigurationError("Use the command line for a network name with spaces")
        if vlan not in self.bridge.vlans:
            self.bridge.add_vlan(vlan)
        number = id or next(n for n in range(1, 4097) if n not in {w.id for w in self.wlans.values()})
        made = self.wlans[name] = Wlan(name, number, name, password=password, bands=tuple(bands), hidden=hidden,
                                       isolated=isolated, enabled=True)
        made.security = security
        policy = f"{name}-policy"
        self.policies[policy] = PolicyProfile(policy, vlan)
        self.tags.setdefault(tag, {})[name] = policy
        self.push()
        return made

    def login_server(self, address: str, secret: str, name: str | None = None) -> None:
        """Where to check company logins."""
        enter(self.login_servers, to_ip(address), secret, name)
        self.push()

    def set_radio(self, ap: str, band: float, *, channel: int | None = None, width: int | None = None,
                  power: float = 17.0) -> None:
        """Fix the channel or power of one access point's radio."""
        from .air import CHANNELS
        if band not in CHANNELS or channel is not None and channel not in CHANNELS[band]:
            raise ConfigurationError(f"Channel {channel} is not in the {band} GHz band")
        if width not in (None, 20, 40, *((80,) if band == 5 else ())) or not -1 <= power <= 23:
            raise ConfigurationError("The radio cannot do that")
        self.plans[ap, band] = RadioPlan(channel, width, power)
        self.push()

    def offered(self, member: Member) -> list[dict[str, Any]]:
        out = []
        for profile, policy in self.tags.get(self.ap_tags.get(member.mac, DEFAULT_TAG), {}).items():
            wlan, where = self.wlans.get(profile), self.policies.get(policy)
            if wlan and where and wlan.enabled and wlan.security and where.enabled:
                ssid = Ssid(wlan.ssid, wlan.security, wlan.password, where.vlan, wlan.bands, wlan.hidden, wlan.isolated,
                            wlan.limit)
                out.append({"id": wlan.id, "ssid": asdict(ssid)})
        return out

    def push(self) -> None:
        """Bring every access point up to date."""
        for member in list(self.members.values()):
            radios = []
            for band in (2.4, 5):
                plan = self.plans.get((member.name, band), RadioPlan())
                radios.append([band, plan.channel, plan.width or (20 if band == 2.4 else 40), plan.power])
            self._order(member, wlans=self.offered(member), radios=radios,
                        login_servers=[[str(s.address), s.secret] for s in self.login_servers.values() if s.address])

    # --- talking to access points ----------------------------------------------------
    def _order(self, member: Member, **details: Any) -> None:
        member.courier.send(UPDATE, details)

    @staticmethod
    def _out(socket: Any, data: bytes, to: IPv4Address, port: int) -> None:
        try:
            socket.send(data, to, port)
        except SpectreError:
            pass

    def _member(self, address: IPv4Address) -> Member | None:
        return next((m for m in self.members.values() if m.address == address), None)

    def _hear(self, data: bytes, src: IPv4Address, port: int, _iface: object) -> None:
        try:
            message = Capwap.decode(data)
            details = message.details or {}
            mac = Mac(details["mac"]) if "mac" in details else None
        except (PacketError, SpectreError):
            return

        def answer(kind: int, details: "dict[str, Any] | None" = None) -> None:
            self._out(self._control, Capwap(kind, message.seq, self.name, details).encode(), src, port)

        member = self._member(src)
        if message.kind == DISCOVERY and mac:
            answer(DISCOVERED, {"access_points": len(self.members)})
        elif message.kind == JOIN and mac:
            for old in [m for m in self.members.values() if m.mac == mac or m.address == src]:
                self._forget(old, "joined again")
            now = self.clock.now
            member = self.members[mac] = Member(message.name, mac, details.get("model", ""), src, details["radios"],
                                                now, now)
            member.courier = Courier(self.clock, self.name,
                                     lambda data: self._out(self._control, data, src, CONTROL_PORT),
                                     lambda: self._silent(member))
            answer(JOINED, {"ok": True})
            self.emit("capwap.member", ap=member.name, ip=src, state="joined")
            self.clock.after(MISSING, self._check, member, background=True)
            self.push()
        elif not member:
            return
        elif message.kind == ECHO:
            member.heard = self.clock.now
            answer(ECHOED)
        elif message.kind == UPDATED:
            member.courier.answered(message.seq)
        elif message.kind == EVENT:
            member.heard = self.clock.now
            answer(EVENT_OK)
            self._news(member, details)

    def _check(self, member: Member) -> None:
        if self.members.get(member.mac) is not member:
            return
        left = member.heard + MISSING - self.clock.now
        if left <= 1e-6:
            self._forget(member, "silent")
        else:
            self.clock.after(left, self._check, member, background=True)

    def _silent(self, member: Member) -> None:
        if self.members.get(member.mac) is member:
            self._forget(member, "silent")

    def _forget(self, member: Member, reason: str) -> None:
        del self.members[member.mac]
        member.courier.close()
        self.emit("capwap.member", ap=member.name, ip=member.address, state="gone", reason=reason)
        for mac in member.clients:
            self.bridge.flush(mac=mac)

    @property
    def clients(self) -> list[Client]:
        return [c for m in self.members.values() for c in m.clients.values()]

    def _news(self, member: Member, details: dict[str, Any]) -> None:
        if "joined" in details:
            mac = Mac(details["joined"])
            for other in self.members.values():
                if other is not member and other.clients.pop(mac, None):
                    self._order(other, forget=str(mac))
            member.clients[mac] = Client(mac, member, details["wlan"], details["band"], Mac(details["bssid"]),
                                         details["user"], details["vlan"] or 1, details["signal"], self.clock.now)
        elif "radios" in details:
            member.radios = details["radios"]
        elif "left" in details:
            member.clients.pop(Mac(details["left"]), None)
        elif "login" in details:
            for other in self.members.values():
                if other is not member:
                    self._order(other, login=details["login"])

    def dismiss(self, mac: Mac) -> None:
        """Throw a client off. It may well come straight back."""
        client = next((c for c in self.clients if c.mac == mac), None)
        if not client:
            raise ConfigurationError(f"{mac} is not connected")
        self._order(client.member, dismiss=str(mac))

    # --- clients' traffic ----------------------------------------------------------------
    def _carry(self, data: bytes, src: IPv4Address, _port: int, _iface: object) -> None:
        member = self._member(src)
        if not member:
            return
        try:
            raw, wlan = unload(data)
            frame = Ethernet.decode(raw)
        except PacketError:
            return
        if frame.vlan is None or frame.dst in (IEEE_MAC, PVST_MAC):
            return
        self.capwap.counters["rx_packets"] += 1
        self.capwap.counters["rx_bytes"] += len(raw)
        self.bridge.receive(self.capwap, frame)
        # The bridge never sends a frame back where it came from, but here that is one port for everybody.
        source = next((c for c in member.clients.values() if c.mac == frame.src), None)
        if source:
            source.ip = source_of(frame) or source.ip
        self.to_members(frame, source, wlan)

    def to_members(self, frame: Ethernet, source: Client | None = None, wlan: int = 0) -> None:
        """Send a frame to the access point where its receiver is, or to all that have clients in that VLAN."""
        if frame.dst in (IEEE_MAC, PVST_MAC):
            return
        apart = any(w.id == wlan and w.isolated for w in self.wlans.values())
        if not frame.dst.is_group:
            client = next((c for c in self.clients if c.mac == frame.dst and c.vlan == frame.vlan), None)
            if client and not (apart and client.wlan == wlan):
                self._tunnel(client.member, frame, client.wlan)
            return
        for member in self.members.values():
            for number in sorted({c.wlan for c in member.clients.values() if c.vlan == frame.vlan and c is not source}):
                if not (apart and number == wlan):
                    self._tunnel(member, frame, number)

    def _tunnel(self, member: Member, frame: Ethernet, wlan: int) -> None:
        raw = frame.encode()
        self.capwap.counters["tx_packets"] += 1
        self.capwap.counters["tx_bytes"] += len(raw)
        self._out(self._data, carry(raw, wlan), member.address, DATA_PORT)

    def power_off(self) -> None:
        for member in self.members.values():
            member.courier.close()
        self.members.clear()
        super().power_off()
