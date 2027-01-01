"""Company logins: a RADIUS server that knows people and passwords, and the access point's questions to it."""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from ipaddress import IPv4Address
from typing import TYPE_CHECKING, Any, Callable, Iterable

from ..addresses import Mac, to_ip
from ..clock import Timer
from ..dragonfly import GROUP, Login
from ..errors import ConfigurationError, PacketError, SignInError, SpectreError
from ..interfaces import check_vlan
from ..packets.eapol import (FAILURE, IDENTITY, PWD, PWD_COMMIT, PWD_CONFIRM, PWD_ID, REQUEST, SUCCESS, Eap)
from ..packets.radius import (ACCESS_ACCEPT, ACCESS_CHALLENGE, ACCESS_REJECT, ACCESS_REQUEST, CALLED, CALLING, EAP,
                              NAS_IP, NAS_NAME, PASSWORD, PORT_TYPE, RADIUS_PORT, SERVICE, SIGNATURE, STATE, TUNNEL_GROUP, TUNNEL_MEDIUM,
                              TUNNEL_TYPE, USER, VENDOR, VOICE, Radius, cover, find_key, hide_keys, level, uncover)

if TYPE_CHECKING:
    from ..devices import Device
    from ..wifi import Station, WirelessNetwork

TIMEOUT, TRIES = 5.0, 3


def pwd_offer(ident: int, name: bytes, token: bytes, code: int) -> Eap:
    """The first EAP-pwd message: which curve to use, and who speaks."""
    return Eap(code, ident, PWD, bytes([PWD_ID]) + GROUP.to_bytes(2, "big") + b"\1\1" + token + b"\0" + name)


@dataclass
class Person:
    password: str
    vlan: int | None = None
    privilege: int = 1
    voice: bool = False

    @property
    def place(self) -> "tuple[tuple[int, bytes], ...]":
        """Which VLAN their device belongs in (RFC 3580)."""
        out = ((TUNNEL_TYPE, b"\0\0\0\x0d"), (TUNNEL_MEDIUM, b"\0\0\0\6"), (TUNNEL_GROUP, str(self.vlan).encode())) \
            if self.vlan else ()
        return out + (((VENDOR, VOICE),) if self.voice else ())


@dataclass
class _Session:
    """One login in progress."""

    user: str
    login: Login | None = None
    token: bytes = b""
    step: int = PWD_ID
    ident: int = 0
    last: tuple[bytes, bytes] = field(default=(b"", b""))  # the last question's mark and our answer to it


class RadiusServer:
    """Listens on UDP port 1812. ``clients`` are the access points it trusts, with the secret each one shares."""

    def __init__(self, device: "Device", users: "dict[str, str] | None" = None, secret: str = "") -> None:
        self.device, self.secret = device, secret
        self.users: dict[str, Person] = {}
        self.clients: dict[IPv4Address, str] = {}  # secrets for particular access points
        self._sessions: dict[bytes, _Session] = {}
        self._next = 1
        self.accepted = self.refused = 0
        for name, password in (users or {}).items():
            self.add(name, password)
        self.socket = device.stack.udp_open(RADIUS_PORT, self._receive)

    def add(self, name: str, password: str, vlan: int | None = None, privilege: int = 1) -> None:
        """Let somebody in. ``vlan`` puts their devices there, wherever they sign in.

        ``privilege`` is for those who look after routers and switches: 15 may do everything there, 1 may only look.
        """
        if not 0 <= privilege <= 15:
            raise ConfigurationError("A privilege level is a number from 0 to 15")
        if not name or not password:
            raise ConfigurationError("A login needs a name and a password")
        self.users[name] = Person(password, check_vlan(vlan) if vlan is not None else None, privilege)

    def add_device(self, mac: "Mac | str", vlan: int | None = None, *, voice: bool = False) -> None:
        """Let a device in by its MAC address, if the switch asks for that ("mab"). ``voice`` says that it is a phone."""
        name = Mac(mac).value.to_bytes(6, "big").hex()
        self.add(name, name, vlan)
        self.users[name].voice = voice

    def remove(self, name: str) -> None:
        if self.users.pop(name, None) is None:
            raise ConfigurationError(f"There is no login called {name!r}")

    def _receive(self, data: bytes, src: Any, port: int, _iface: object) -> None:
        secret = self.clients.get(src, self.secret)
        try:
            request = Radius.decode(data)
        except PacketError:
            return
        if request.code != ACCESS_REQUEST:
            return
        if not secret or not request.signed_with(secret):
            self.device.emit("radius.ignored", client=src, reason="it does not know the shared secret")
            return
        if request.get(PASSWORD) is not None:
            self._password(request, secret, src, port)
            return
        state = request.get(STATE) or b""
        session = self._sessions.get(state)
        if session and session.last[0] == request.authenticator:
            self.socket.send(session.last[1], src, port)  # the answer was lost, so here it is again
            return
        user = (request.get(USER) or b"").decode("utf-8", "replace")
        try:
            message = Eap.decode(request.get(EAP) or b"")
            if message.type == IDENTITY or not session:
                state = self._next.to_bytes(8, "big")
                self._next += 1
                session = self._sessions[state] = _Session(user, token=self.device.clock.random.randbytes(4),
                                                           ident=message.ident)
                self.device.clock.after(120, self._sessions.pop, state, None, background=True)
            code, answer, extra = self._judge(session, message, request, secret)
        except (PacketError, SignInError):
            code, answer, extra = ACCESS_REJECT, Eap(FAILURE, session.ident if session else 0), ()
        if code != ACCESS_CHALLENGE:
            good = code == ACCESS_ACCEPT
            self.accepted, self.refused = self.accepted + good, self.refused + (not good)
            self.device.emit("radius.verdict", user=user, accepted=good, client=src)
        attributes = (((STATE, state),) if code == ACCESS_CHALLENGE else ()) + extra + (
            (EAP, answer.encode()), (SIGNATURE, bytes(16)))
        out = Radius(code, request.ident, bytes(16), attributes).encode(secret, request.authenticator)
        session.last = request.authenticator, out
        self.socket.send(out, src, port)

    def _password(self, request: Radius, secret: str, src: Any, port: int) -> None:
        """Somebody signs in on a router or switch, which sends their password along."""
        user = (request.get(USER) or b"").decode("utf-8", "replace")
        person = self.users.get(user)
        good = person is not None and person.password == uncover(request.get(PASSWORD) or b"", secret, request.authenticator)
        self.accepted, self.refused = self.accepted + good, self.refused + (not good)
        self.device.emit("radius.verdict", user=user, accepted=good, client=src)
        device = request.get(SERVICE) == (10).to_bytes(4, "big")  # asked by its address, not by a person
        about = () if not good or not person else person.place if device else level(person.privilege)
        attributes = (*about, (SIGNATURE, bytes(16)))
        self.socket.send(Radius(ACCESS_ACCEPT if good else ACCESS_REJECT, request.ident, bytes(16), attributes).encode(
            secret, request.authenticator), src, port)

    def _judge(self, session: _Session, message: Eap, request: Radius, secret: str) -> "tuple[int, Eap, tuple]":
        session.ident = (message.ident + 1) % 256
        if message.type == IDENTITY:
            return ACCESS_CHALLENGE, pwd_offer(session.ident, self._name, session.token, REQUEST), ()
        if message.type != PWD or message.data[:1] != bytes([session.step]):
            raise SignInError("The device cannot sign in this way")
        data, person = message.data[1:], self.users.get(session.user)
        if session.step == PWD_ID:
            if data[4:8] != session.token or data[9:].decode("utf-8", "replace") != session.user:
                raise SignInError("The login does not match its name")
            # strangers go through the motions with a password nobody has, so that they learn nothing
            password = person.password if person else self.device.clock.random.randbytes(16).hex()
            session.login = Login(password, session.user.encode(), self._name, session.token, self.device.clock.random)
            session.step = PWD_COMMIT
            return ACCESS_CHALLENGE, Eap(REQUEST, session.ident, PWD, bytes([PWD_COMMIT]) + session.login.commit), ()
        if session.step == PWD_COMMIT:
            session.login.hear_commit(data)
            session.step = PWD_CONFIRM
            proof = bytes([PWD_CONFIRM]) + session.login.confirm()
            return ACCESS_CHALLENGE, Eap(REQUEST, session.ident, PWD, proof), ()
        if data != session.login.confirm(False) or not person:
            raise SignInError("Wrong password")
        extra = ((USER, session.user.encode()),) + hide_keys(
            session.login.session_key(client=False), secret, request.authenticator,
            self.device.clock.random.randrange(1, 32000))
        return ACCESS_ACCEPT, Eap(SUCCESS, message.ident), extra + person.place

    @property
    def _name(self) -> bytes:
        return self.device.name.encode()

    def reset(self) -> None:
        self._sessions.clear()


@dataclass
class LoginServer:
    """How an access point or controller reaches a login server."""

    address: "IPv4Address | None" = None
    secret: str = ""


def enter(servers: dict[str, LoginServer], address: IPv4Address, secret: str, name: str | None = None) -> None:
    """Note down a login server. Without a name, one at the same address is replaced."""
    if not name:
        number = next(n for n in range(1, len(servers) + 2) if f"LOGIN{n}" not in servers)
        name = next((k for k, s in servers.items() if s.address == address), f"LOGIN{number}")
    servers[name] = LoginServer(address, secret)


@dataclass(frozen=True)
class Verdict:
    """What a login server said: "accept", "reject", "challenge" (it wants to know more) or "silent"."""

    state: str
    eap: bytes = b""
    mark: bytes = b""  # comes back with the next answer
    key: bytes = b""
    user: str = ""
    vlan: "int | str | None" = None  # a number, or a name
    voice: bool = False


@dataclass
class _Question:
    about: Any  # who it is that wants to come in
    request: Radius
    told: "Callable[[Verdict], None]"
    servers: "list[tuple[IPv4Address, str]]"
    password: str = ""
    tries: int = 0
    server: int = 0
    timer: Timer | None = None


class RadiusClient:
    """Asks the login servers in order, and moves on to the next when one stays silent."""

    def __init__(self, device: "Device") -> None:
        self.device = device
        self.servers: list[tuple[IPv4Address, str]] = []
        self._waiting: dict[int, _Question] = {}
        self._next = 0
        self._socket: Any = None

    def set(self, servers: "Iterable[tuple[str, str]]") -> None:
        self.servers = [(to_ip(ip), secret) for ip, secret in servers]

    def ask(self, network: "WirelessNetwork", station: "Station", eap: bytes) -> None:
        if any(old.about is station and old.request.get(EAP) == eap for old in self._waiting.values()):
            return  # still thinking about exactly that
        own = network.host.stack
        mark = station.login.mark if station.login and Eap.decode(eap).type != IDENTITY else b""
        attributes = [(USER, station.user.encode()), (CALLED, f"{network.bssid}:{network.ssid.name}".encode()),
                      (CALLING, str(station.mac).encode()), (NAS_NAME, network.host.name.encode()),
                      (PORT_TYPE, (19).to_bytes(4, "big")), (EAP, eap), (SIGNATURE, bytes(16))]
        address = next((i.ip for i in own.interfaces if i.ip), None)
        if address:
            attributes.insert(1, (NAS_IP, address.packed))
        if mark:
            attributes.insert(1, (STATE, mark))
        self.put(station, attributes, lambda verdict: network._judged(station, verdict))

    def put(self, about: Any, attributes: "list[tuple[int, Any]]", told: "Callable[[Verdict], None]",
            servers: "list[tuple[IPv4Address, str]] | None" = None) -> None:
        """Ask about somebody, in place of any earlier question about them. A password is given as plain text."""
        self.forget(about)
        self._next = (self._next + 1) % 256
        password = next((value for kind, value in attributes if kind == PASSWORD), "")
        request = Radius(ACCESS_REQUEST, self._next, self.device.clock.random.randbytes(16), tuple(attributes))
        self._waiting[self._next] = question = _Question(about, request, told, self.servers if servers is None else servers, password)
        self._send(question)

    def forget(self, about: Any) -> None:
        for number, old in list(self._waiting.items()):
            if old.about is about:
                self._drop(number)

    def _drop(self, number: int) -> "_Question | None":
        question = self._waiting.pop(number, None)
        if question and question.timer:
            question.timer.cancel()
        return question

    def _send(self, question: _Question) -> None:
        if question.tries >= TRIES:
            question.tries, question.server = 0, question.server + 1
        if question.server >= len(question.servers):
            self._drop(question.request.ident)
            question.told(Verdict("silent"))
            return
        question.tries += 1
        address, secret = question.servers[question.server]
        if question.password:
            hidden = cover(question.password.encode(), secret, question.request.authenticator)
            question.request = replace(question.request, attributes=tuple(
                (kind, hidden if kind == PASSWORD else value) for kind, value in question.request.attributes))
        if self._socket is None:
            self._socket = self.device.stack.udp_open(0, self._receive, lambda *_: None)
        try:
            self._socket.send(question.request.encode(secret), address, RADIUS_PORT)
        except SpectreError:
            pass  # no address or no route yet: try again like after any silence
        question.timer = self.device.clock.after(TIMEOUT, self._send, question)

    def _receive(self, data: bytes, src: Any, _port: int, _iface: object) -> None:
        try:
            answer = Radius.decode(data)
        except PacketError:
            return
        question = self._waiting.get(answer.ident)
        if not question:
            return
        address, secret = question.servers[question.server] if question.server < len(question.servers) else (None, "")
        first = question.request.authenticator
        proven = answer.proven_by if question.password else answer.signed_with
        if src != address or not proven(secret, first):
            self.device.emit("radius.ignored", client=src, reason="its answer has the wrong signature")
            return
        self._drop(answer.ident)
        group = (answer.get(TUNNEL_GROUP) or b"").lstrip(bytes(range(32))).decode("utf-8", "replace")  # a tag may come first
        state = {ACCESS_ACCEPT: "accept", ACCESS_CHALLENGE: "challenge"}.get(answer.code, "reject")
        verdict = Verdict(state, answer.get(EAP) or b"", answer.get(STATE) or b"",
                          find_key(answer, secret, first)[:32], (answer.get(USER) or question.request.get(USER)
                                                                 or b"").decode("utf-8", "replace"),
                          int(group) if group.isdigit() else group or None, (VENDOR, VOICE) in answer.attributes)
        question.told(verdict)

    def reset(self) -> None:
        for number in list(self._waiting):
            self._drop(number)
