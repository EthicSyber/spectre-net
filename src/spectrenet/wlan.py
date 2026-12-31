"""The client's side of Wi-Fi: finding networks, signing in, and moving on to a better access point."""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Any

from .addresses import Mac
from .air import Letter, Radio
from .ciphers import passphrase_key, unwrap
from .clock import Timer
from .dragonfly import GROUP, Login, Sae
from .errors import ConfigurationError, NetworkNotHeardError, PacketError, SignInError, WirelessError
from .interfaces import Port
from .packets import Ethernet
from .packets.dot11 import (ASSOC_REQUEST, ASSOC_RESPONSE, AUTH, DATA, DEAUTH, DISASSOC, ETH_EAPOL, MANAGEMENT, REASONS,
                            REASSOC_REQUEST, REASSOC_RESPONSE, STATUSES, Association, AssociationReply, Authentication,
                            Dot11, Elements, data_frame, management, rsn)
from .packets.eapol import (FAILURE, IDENTITY, KEY, LOGIN, MIC, NAK, PAIRWISE, PWD, PWD_COMMIT, PWD_CONFIRM, PWD_ID,
                            RESPONSE, SECURE, Eap, KeyMessage, eapol, read_eapol, read_group_key)
from .wifi import Keys, WirelessNetwork, check_password, encrypt, is_urgent, pmk_name

if TYPE_CHECKING:
    from .devices import Device

SCAN_TIME = 2.0  # seconds to listen on every channel
WEAK = -70.0  # below this a client looks around for something better
BETTER = 8.0  # and moves only for this much
DEAF = -92.0  # nothing gets through any more
SILENCE = 1.0  # how long beacons have to be missing before a client believes it
ANSWER_TIME, ANSWER_TRIES = 0.5, 4
HANDSHAKE_TIME, LOGIN_TIME = 8.0, 70.0
LOOK_AGAIN = 30.0
GIVE_UP = 3  # wrong passwords in a row before a client stops trying


@dataclass(frozen=True)
class Profile:
    """A network a client knows. ``user`` is for company logins."""

    ssid: str
    password: str = ""
    user: str = ""
    hidden: bool = False
    band: float | None = None  # stay on 2.4 or 5
    auto: bool = True

    def names(self, network: WirelessNetwork) -> bool:
        """Whether this is that network. A hidden one is only found by asking for it by name."""
        return network.ssid.name == self.ssid and (self.hidden or not network.ssid.hidden)


@dataclass(frozen=True)
class Heard:
    """One access point's network in a scan."""

    ssid: str
    bssid: Mac
    channel: int
    width: int
    band: float
    signal: float
    signs: tuple[str, ...]
    standard: int
    stations: int
    load: int

    @property
    def security(self) -> str:
        return {(): "open", ("wpa2",): "wpa2", ("wpa3",): "wpa3", ("wpa2-enterprise",): "wpa2-enterprise"}.get(
            self.signs, "wpa2-wpa3")

    @property
    def quality(self) -> int:
        """Out of 100, the way Windows and Linux count it."""
        return round(max(0.0, min(100.0, 2 * (self.signal + 100))))


class WlanPort(Port):
    """A wireless card. It takes no cable, and is up while it is joined to a network."""

    physical = False
    wireless = True

    def __init__(self, device: "Device", name: str, index: int = 0x30, *, standard: int = 6, streams: int = 2) -> None:
        super().__init__(device, name, index)
        self.radio = Radio(device, name, width=80, power=15.0, standard=standard, streams=streams)
        self.radio.hears, self.radio.wants = self._hears, self._wants
        self.radio.seal = self._seal
        self.profiles: list[Profile] = []
        self.wish: str | None = None  # go for this one, whatever else is known. "" is to stay away from all
        self.state = "off"  # "idle", "scanning", "joining", "connected"
        self.network: WirelessNetwork | None = None  # where traffic goes now
        self.target: WirelessNetwork | None = None  # where we are trying to get
        self.profile: Profile | None = None
        self.error: WirelessError | None = None
        self.scanned: list[Heard] = []
        self.scanned_at = -1.0
        self.keys: Keys | None = None
        self.roams = 0
        self.since = 0.0
        self.pmks: dict[str, bytes] = {}  # keys from company logins, to come back with
        self._timers: dict[str, Timer] = {}
        self._avoid: dict[Mac, float] = {}  # access points that did not work, and until when
        self._tried: set[Mac] = set()  # the same, until all have had their turn
        self._wrong = 0
        self._held: deque[tuple[Ethernet, bytes]] = deque(maxlen=64)
        self._step = ""
        self._tries = 0
        self._sae: Sae | None = None
        self._login: Login | None = None
        self._pmk = b""
        self._nonce = b""
        self._new_keys: Keys | None = None
        self._sign = ""
        self._signed_in = False
        self._listening = False

    # --- state ---------------------------------------------------------------
    @property
    def is_up(self) -> bool:
        return self.ready and self.network is not None

    @property
    def bandwidth(self) -> int:
        return round((self.radio.speed_to(self.network.radio).megabits if self.network else 1.0) * 1_000_000)

    speed = bandwidth  # type: ignore[assignment]
    half_duplex = True  # type: ignore[assignment]

    @property
    def settled(self) -> bool:
        """Whether it is done with whatever it was told to do, one way or the other."""
        return self.state == "connected" or self.state in ("idle", "off") and "scan" not in self._timers

    @property
    def signal(self) -> float | None:
        """How strongly the access point is heard, in dBm."""
        return self._air.signal(self.network.radio, self.radio) if self.network else None

    @property
    def _air(self) -> Any:
        return self.device.network.air

    def _after(self, name: str, seconds: float, action: Any, *args: Any, background: bool = False) -> None:
        self._stop(name)
        self._timers[name] = self.device.clock.after(seconds, action, *args, background=background)

    def _stop(self, *names: str) -> None:
        for name in names or tuple(self._timers):
            timer = self._timers.pop(name, None)
            if timer:
                timer.cancel()

    def refresh(self) -> None:
        if self.device.network:
            air = self._air
            if self.radio not in air.radios:
                air.radios.append(self.radio)
                air.listeners.append(self.look)
            if self.ready and self.state == "off":
                self.state = "idle"
                self.radio.switch(True)
                self._wrong = 0
                if self.profiles:
                    self.scan()
            elif not self.ready and self.state != "off":
                self._leave(3)
                self._stop()
                self.radio.switch(False)
                self.state, self._held = "off", deque(maxlen=64)
                self.pmks.clear()
        super().refresh()

    # --- what the user does ------------------------------------------------------
    def know(self, profile: Profile) -> None:
        """Remember a network, and use it whenever it is in range."""
        if not 1 <= len(profile.ssid.encode()) <= 32:
            raise ConfigurationError("A network name is 1 to 32 bytes long")
        if profile.password and not profile.user:
            check_password(profile.password)
        if profile.band not in (None, 2.4, 5):
            raise ConfigurationError("The bands are 2.4 and 5")
        self.profiles = [p for p in self.profiles if p.ssid != profile.ssid] + [profile]
        self.pmks.pop(profile.ssid, None)

    def join(self, ssid: str) -> None:
        """Go to a known network now."""
        profile = next((p for p in self.profiles if p.ssid == ssid), None)
        if not profile:
            raise ConfigurationError(f"{self.device.name} does not know a network called {ssid!r}")
        self.know(replace(profile, auto=True))
        self.wish, self.error, self._wrong = ssid, None, 0
        self._avoid.clear()
        self._tried.clear()
        self._abandon()
        self._leave(3)
        if self.ready:
            self.scan()

    def leave(self) -> None:
        """Disconnect, and stay so until told otherwise."""
        self.wish = ""
        self._abandon()
        self._leave(3)

    def forget(self, ssid: str) -> None:
        if not any(p.ssid == ssid for p in self.profiles):
            raise ConfigurationError(f"{self.device.name} does not know a network called {ssid!r}")
        self.profiles = [p for p in self.profiles if p.ssid != ssid]
        self.wish = None if self.wish == ssid else self.wish
        if self.profile and self.profile.ssid == ssid:
            self._abandon()
            self._leave(3)

    # --- finding a network ----------------------------------------------------------
    def scan(self) -> None:
        """Listen on every channel. It takes two seconds, and then the best known network is joined."""
        if not self.ready or "scan" in self._timers or self.state == "joining":
            return
        if self.state == "idle":
            self.state = "scanning"
        self._after("scan", SCAN_TIME, self._scanned, background=self.state == "connected")

    def _hear(self) -> "list[tuple[WirelessNetwork, float]]":
        out = []
        for network in self._air.stations():
            level = self._air.signal(network.radio, self.radio)
            if level >= DEAF and network.radio.device is not self.device:
                out.append((network, level))
        return sorted(out, key=lambda e: -e[1])

    def _scanned(self) -> None:
        self._timers.pop("scan", None)
        found = self._hear()
        self.scanned = []
        for network, level in found:
            e = network.elements
            self.scanned.append(Heard(e.ssid, network.bssid, e.channel, e.width, e.band, level, e.signs, e.standard,
                                      e.stations or 0, e.load))
        self.scanned_at = self.device.clock.now
        self.device.emit("wifi.scan", interface=self.name, found=len(found))
        if self.state == "scanning":
            self.state = "idle"
        self._decide(found)

    def _score(self, network: WirelessNetwork, level: float) -> float:
        # 5 GHz is much faster, as long as it is not far weaker
        return level + (10 if network.radio.band == 5 and level > -75 else 0)

    def _decide(self, found: "list[tuple[WirelessNetwork, float]]") -> None:
        now, best = self.device.clock.now, None
        for network, level in found:
            profile = next((p for p in self.profiles if p.names(network)), None)
            if not profile or not profile.auto or profile.band not in (None, network.radio.band) \
                    or self.wish not in (None, profile.ssid) or self._avoid.get(network.bssid, 0) > now \
                    or network.bssid in self._tried \
                    or not self._can(profile, network):
                continue
            if self.network and profile.ssid != self.network.ssid.name:
                continue  # stay with this one while it lasts
            score = self._score(network, level)
            if best is None or score > best[0]:
                best = score, network, profile
        if self.network:
            here = self._score(self.network, self.signal)
            if best and best[1] is not self.network and best[0] >= here + BETTER:
                self._join(best[1], best[2])
            else:
                self._look_later()
        elif best:
            self._join(best[1], best[2])
        else:
            known = [n for n, _ in found for p in self.profiles if p.ssid == self.wish and p.names(n)]
            if self.wish and not known:
                self.error = NetworkNotHeardError(f"No network called {self.wish!r} is in range")
                self.wish = None  # anything else that it knows will do from now on
            elif known and not self.error:
                self.error = SignInError(f"{self.wish} needs {_wanted(known[0].ssid.signs)}")
            if self.profiles and self._avoid:
                self._after("again", max(0.1, min(self._avoid.values()) - now), self._again, background=True)
        self.device.addresses_changed()

    @staticmethod
    def _can(profile: Profile, network: WirelessNetwork) -> bool:
        signs = network.ssid.signs
        if not signs:
            return True  # a password that nobody asks for does no harm
        return bool(profile.password) and bool(profile.user) == (signs == ("wpa2-enterprise",))

    def _again(self) -> None:
        now = self.device.clock.now
        self._tried.clear()
        self._avoid = {b: t for b, t in self._avoid.items() if t > now}
        if not self.network and self.state == "idle" and self.wish != "":
            self.scan()

    def look(self) -> None:
        """Something changed around us: check that the access point is still there, and still the best."""
        if self.state in ("off", "scanning", "joining"):
            if self.state == "joining" and self.target and not self._audible(self.target):
                self._failed("The access point went out of range")
            return
        if not self.network:
            if self.wish != "" and any(
                    p.names(n) and p.auto and self._avoid.get(n.bssid, 0) <= self.device.clock.now
                    for n, _ in self._hear() for p in self.profiles):
                self.scan()
            return
        if not self._audible(self.network):
            if "silence" not in self._timers:
                self._after("silence", SILENCE, self._silent)
        elif self.signal < WEAK:
            self._look_later(soon=True)

    def _audible(self, network: WirelessNetwork) -> bool:
        return network.radio.on and network in network.port.networks and network.radio.channel == self.radio.channel \
            and self._air.signal(network.radio, self.radio) >= DEAF

    def _silent(self) -> None:
        self._timers.pop("silence", None)
        if self.network and not self._audible(self.network):
            self._lost("the access point went silent")

    def _look_later(self, soon: bool = False) -> None:
        """While the signal is weak, look for a better one now and then."""
        if self.network and self.signal < WEAK and "scan" not in self._timers:
            wait = max(0.0, self.scanned_at + (3.0 if soon else LOOK_AGAIN) - self.device.clock.now)
            if "look" not in self._timers or self._timers["look"].when > self.device.clock.now_ns + wait * 1e9:
                self._after("look", wait, self._look_now, background=True)

    def _look_now(self) -> None:
        self._timers.pop("look", None)
        if self.state == "connected" and self.signal < WEAK:
            self.scan()

    # --- joining ----------------------------------------------------------------------
    def _join(self, network: WirelessNetwork, profile: Profile) -> None:
        self._abandon()
        self.state, self.target, self.profile = "joining", network, profile
        self.error = None
        radio, there = self.radio, network.radio
        radio.band, radio.channel = there.band, there.channel
        radio.width = min(80 if there.band == 5 else 40, there.width)
        signs = network.ssid.signs
        self._sign = signs[-1] if signs else ""  # the strongest that both know
        self._pmk, self._signed_in = b"", False
        self.device.emit("wifi.joining", interface=self.name, ssid=network.ssid.name, bssid=network.bssid,
                         channel=there.channel)
        self._sae = Sae(profile.password, self.mac.packed, network.bssid.packed, self.device.clock.random) \
            if self._sign == "wpa3" else None
        self._begin("authenticating")

    def _begin(self, step: str) -> None:
        self._step, self._tries = step, 0
        self._ask()

    def _ask(self) -> None:
        """Send the current question, again if need be."""
        if self._tries >= ANSWER_TRIES:
            self._failed("The access point does not answer")
            return
        self._tries += 1
        if self._step == "authenticating":
            if self._sae:
                scalar, element = self._sae.offer
                self._manage(AUTH, Authentication(3, 1, 0, GROUP.to_bytes(2, "little") + scalar + element).encode())
            else:
                self._manage(AUTH, Authentication().encode())
        elif self._step == "confirming":
            self._manage(AUTH, Authentication(3, 2, 0, b"\1\0" + self._sae.confirm(1)).encode())
        elif self._step == "associating":
            known = self.pmks.get(self.target.ssid.name, b"") if self._sign == "wpa2-enterprise" else b""
            mark = pmk_name(known, self.target.bssid, self.mac) if known else b""
            radio = self.radio
            facts = Elements(self.target.ssid.name, 0, 80 if radio.band == 5 else 20, radio.standard, radio.streams,
                             rsn([self._sign], mark) if self._sign else b"", band=radio.band)
            old = self.network.bssid if self.network else None
            self._manage(REASSOC_REQUEST if old else ASSOC_REQUEST, Association(facts, old).encode())
        self._after("answer", ANSWER_TIME, self._ask)

    def _manage(self, subtype: int, body: bytes, to: WirelessNetwork | None = None) -> None:
        network = to or self.target
        self.radio.send(Letter(management(subtype, network.bssid, self.mac, network.bssid, body), network.radio,
                               basic=True, urgent=True))

    def _abandon(self) -> None:
        """Stop trying to get anywhere."""
        self._stop("scan", "answer", "handshake", "again", "look", "silence")
        self.target, self._sae, self._login, self._new_keys, self._step = None, None, None, None, ""
        self.state = "off" if self.state == "off" else "connected" if self.network else "idle"

    def _failed(self, why: str, wrong: bool = False) -> None:
        """It did not work: stay away from there for a moment."""
        target, had = self.target, self.network
        name = target.ssid.name if target else ""
        self._wrong = self._wrong + 1 if wrong else self._wrong
        self.error = (SignInError if wrong else WirelessError)(why)
        self.device.emit("wifi.failed", interface=self.name, ssid=name, reason=why)
        if target:
            self._avoid[target.bssid] = self.device.clock.now + 10.0
            if not had:
                self._tried.add(target.bssid)
        self._abandon()
        if had:
            # the old access point has not heard of the new one yet, unless it is too far away by now
            self.radio.band, self.radio.channel = had.radio.band, had.radio.channel
            if self.keys_lost:
                self._drop_link("the move to another access point failed")
        if self._wrong >= GIVE_UP:  # asking again would only bother people
            self.profiles = [replace(p, auto=False) if p.ssid == name else p for p in self.profiles]
            self.wish, self._wrong = None, 0
        if self.network:
            self.look()
        else:
            self.scan()

    @property
    def keys_lost(self) -> bool:
        """Whether the network we left behind has forgotten us."""
        return not self.network or self.mac not in self.network.stations

    # --- hearing --------------------------------------------------------------------------
    def _wants(self, frame: Dot11) -> bool:
        return self.network is not None and frame.a2 == self.network.bssid and frame.type == DATA

    def _hears(self, frame: Dot11, sender: Radio, level: float) -> None:
        try:
            if frame.type == MANAGEMENT:
                self._managed(frame)
            elif frame.type == DATA and frame.subtype == 8:
                self._data(frame)
        except PacketError:
            pass
        except SignInError as exc:
            self._failed(exc.message, wrong=True)

    def _managed(self, frame: Dot11) -> None:
        if frame.subtype in (DEAUTH, DISASSOC):
            reason = int.from_bytes(frame.body[:2], "little")
            if self.target and frame.a2 == self.target.bssid:
                self._thrown_out(reason)
            elif self.network and frame.a2 == self.network.bssid:
                self._lost(REASONS.get(reason, "told to leave"))
            return
        if not self.target or frame.a2 != self.target.bssid:
            return
        if frame.subtype == AUTH:
            message = Authentication.decode(frame.body)
            if message.status:
                self._failed("Wrong password" if message.status == 15 else STATUSES.get(message.status, "Refused"),
                             wrong=message.status == 15)
            elif self._step == "authenticating" and message.algorithm == 3 and message.step == 1 and self._sae:
                self._sae.hear_commit(message.data[2:34], message.data[34:98])
                self._begin("confirming")
            elif self._step == "confirming" and message.step == 2:
                if not self._sae.check(int.from_bytes(message.data[:2], "little"), message.data[2:34]):
                    raise SignInError("Wrong password")
                self._pmk = self._sae.pmk
                self._begin("associating")
            elif self._step == "authenticating" and message.algorithm == 0:
                self._begin("associating")
        elif frame.subtype in (ASSOC_RESPONSE, REASSOC_RESPONSE) and self._step == "associating":
            reply = AssociationReply.decode(frame.body)
            if reply.status:
                self._failed(STATUSES.get(reply.status, "Refused"))
                return
            self._stop("answer")
            self._step = "keys"
            if not self._sign:
                self._connected()
                return
            if self._sign == "wpa2":
                self._pmk = passphrase_key(self.profile.password, self.profile.ssid)
            elif self._sign == "wpa2-enterprise":
                self._pmk = self.pmks.get(self.profile.ssid, b"")
            self._after("handshake", LOGIN_TIME if self._sign == "wpa2-enterprise" else HANDSHAKE_TIME,
                        self._thrown_out, 15)

    def _thrown_out(self, reason: int) -> None:
        if self._sign == "wpa2" and self._step == "keys" and reason in (2, 15) and self._new_keys:
            self._failed("Wrong password", wrong=True)
        elif reason == 23:
            refused = isinstance(self.error, SignInError) or self._signed_in
            self._failed("Wrong name or password" if refused else "The company login did not work", wrong=refused)
        else:
            self._failed(REASONS.get(reason, "The access point refused"))

    def _data(self, frame: Dot11) -> None:
        dst, src = frame.ends
        ethertype, payload = frame.payload
        if ethertype == ETH_EAPOL:
            if self.target and frame.a2 == self.target.bssid and self._step == "keys":
                kind, body = read_eapol(payload)
                if kind == KEY:
                    self._key(KeyMessage.decode(body))
                elif kind == LOGIN and self._sign == "wpa2-enterprise":
                    self._asked(Eap.decode(body))
            elif self.network and frame.a2 == self.network.bssid:
                self._repeat_last(KeyMessage.decode(read_eapol(payload)[1]))
            return
        if not self.network or frame.a2 != self.network.bssid or src == self.mac:
            return
        self.device.receive(self, Ethernet(dst, src, ethertype, payload).encode())

    # --- signing in --------------------------------------------------------------------------
    def _eapol(self, body: bytes, to: WirelessNetwork | None = None) -> None:
        network = to or self.target
        frame = data_frame(network.bssid, self.mac, ETH_EAPOL, body, network.bssid, to_ap=True)
        self.radio.send(Letter(frame, network.radio, basic=True, urgent=True))

    def _asked(self, question: Eap) -> None:
        """The login server's questions, which the access point only passes on."""
        def answer(type: int, data: bytes) -> None:
            self._eapol(eapol(LOGIN, Eap(RESPONSE, question.ident, type, data).encode()))

        user = self.profile.user.encode()
        if question.code == FAILURE:
            self.error = SignInError("Wrong name or password")
            self._thrown_out(23)
        elif question.type == IDENTITY:
            self._pmk, self._login = b"", None
            self.pmks.pop(self.profile.ssid, None)
            answer(IDENTITY, user)
        elif question.type == PWD and question.data[:1] == bytes([PWD_ID]):
            offer = question.data[1:]
            self._login = Login(self.profile.password, user, offer[9:], offer[4:8], self.device.clock.random)
            answer(PWD, bytes([PWD_ID]) + offer[:9] + user)
        elif question.type == PWD and self._login and question.data[:1] == bytes([PWD_COMMIT]):
            self._login.hear_commit(question.data[1:])
            answer(PWD, bytes([PWD_COMMIT]) + self._login.commit)
        elif question.type == PWD and self._login and question.data[:1] == bytes([PWD_CONFIRM]):
            if question.data[1:] != self._login.confirm(False):
                self._signed_in = True  # that far, and no further
                self.error = SignInError("Wrong name or password")
                self._manage(DEAUTH, (23).to_bytes(2, "little"))
                self._thrown_out(23)
                return
            self._pmk = self._login.session_key(client=True)[:32]
            self.pmks[self.profile.ssid] = self._pmk
            answer(PWD, bytes([PWD_CONFIRM]) + self._login.confirm())
        elif question.type:
            answer(NAK, bytes([PWD]))

    def _key(self, message: KeyMessage) -> None:
        version = 0 if self._sign == "wpa3" else 2
        if message.step == 1 and self._pmk:
            if not self._nonce or not self._new_keys:
                self._nonce = self.device.clock.random.randbytes(32)
            self._new_keys = Keys(self._pmk, self._sign, self.target.bssid, self.mac, message.nonce, self._nonce)
            security = rsn([self._sign])
            data = bytes([48, len(security)]) + security
            reply = KeyMessage(version | PAIRWISE | MIC, message.replay, self._nonce, data=data)
            self._eapol(self._new_keys.sign(reply).encode())
        elif message.step == 3 and self._new_keys and self._new_keys.check(message):
            security, _ = read_group_key(unwrap(self._new_keys.wrap, message.data))
            if security != self.target.security:
                self._failed("The access point claimed another kind of security before")
                return
            self._eapol(self._new_keys.sign(KeyMessage(version | PAIRWISE | MIC | SECURE, message.replay)).encode())
            self._connected()

    def _repeat_last(self, message: KeyMessage) -> None:
        """Our last word got lost, so the access point asks again."""
        if message.step == 3 and self.keys and self.keys.check(message):
            version = 0 if self.keys.modern else 2
            self._eapol(self.keys.sign(KeyMessage(version | PAIRWISE | MIC | SECURE, message.replay)).encode(),
                        self.network)

    # --- connected, and no longer ----------------------------------------------------------------
    def _connected(self) -> None:
        old, network = self.network, self.target
        self.network, self.keys, self._nonce = network, self._new_keys, b""
        self.since, self._wrong, self.error = self.device.clock.now, 0, None
        self._tried.clear()
        self.wish = None if self.wish == network.ssid.name else self.wish
        self._abandon()
        if old and old is not network:
            self.roams += 1
            self.device.emit("wifi.roamed", interface=self.name, ssid=network.ssid.name, old=old.bssid,
                             bssid=network.bssid, signal=round(self.signal))
        else:
            self.device.emit("wifi.connected", interface=self.name, ssid=network.ssid.name, bssid=network.bssid,
                             signal=round(self.signal))
        super().refresh()
        held, self._held = self._held, deque(maxlen=64)
        for frame, raw in held:
            self._transmit(frame, raw)
        self._look_later()

    def _drop_link(self, reason: str) -> None:
        if self.network:
            old, self.network, self.keys = self.network, None, None
            self.state = "idle" if self.state == "connected" else self.state
            self._held.clear()
            self.radio.forget(old.radio)
            self.device.emit("wifi.disconnected", interface=self.name, ssid=old.ssid.name, reason=reason)
            super().refresh()

    def _lost(self, reason: str) -> None:
        """Cut off without wanting to be. Look for the network again."""
        self._drop_link(reason)
        if self.state == "idle":
            self._stop("look", "silence")
            self.scan()

    def _leave(self, reason: int) -> None:
        if self.network:
            if self.radio.on and self.device.powered:
                self._manage(DEAUTH, reason.to_bytes(2, "little"), self.network)
                self._held.clear()
                network = self.network
                self.network, self.keys = None, None
                self.state = "idle"
                self.device.emit("wifi.disconnected", interface=self.name, ssid=network.ssid.name, reason="left")
                super().refresh()
            else:
                self._drop_link("switched off")

    # --- traffic --------------------------------------------------------------------------------
    def send_raw(self, raw: bytes, urgent: bool = False) -> None:
        if not self.is_up:
            self.device.emit("frame.dropped", interface=self.name, reason="interface is down", raw=raw)
            return
        frame = Ethernet.decode(raw)
        if self.state == "joining":
            self._held.append((frame, raw))  # the card is busy moving to another access point
            return
        self._transmit(frame, raw)

    def _transmit(self, frame: Ethernet, raw: bytes) -> None:
        network = self.network
        self.counters["tx_packets"] += 1
        self.counters["tx_bytes"] += len(raw)
        self.device.emit("frame.sent", interface=self.name, raw=raw)
        out = data_frame(frame.dst, self.mac, frame.ethertype, frame.payload, network.bssid, True,
                         bool(network.ssid.signs))
        self.radio.send(Letter(out, network.radio, urgent=is_urgent(frame.ethertype, frame.payload)))

    def _seal(self, frame: Dot11) -> bytes:
        if not frame.protected or not self.keys:
            return frame.encode()
        self.keys.count += 1
        return encrypt(frame, self.keys.data, self.keys.count)


def _wanted(signs: tuple[str, ...]) -> str:
    return "a name and a password" if signs == ("wpa2-enterprise",) else "a password"
