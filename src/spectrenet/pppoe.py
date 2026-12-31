"""PPP over Ethernet (RFC 2516), as DSL and some fibre providers use it: a login before there is any internet."""
from __future__ import annotations

from ipaddress import IPv4Address, IPv4Network
from typing import TYPE_CHECKING, Any

from .addresses import BROADCAST_MAC, Mac
from .clock import Timer
from .errors import ConfigurationError
from .interfaces import Interface
from .packets import Ethernet
from .packets.ppp import (AC_NAME, COOKIE, DATA, ETH_PPPOE, ETH_PPPOE_DATA, HOST_ID, PADI, PADO, PADR, PADS, PADT,
                          SERVICE, Pppoe)
from .ppp import PppInterface, Session, Terms, ignore_damage

if TYPE_CHECKING:
    from .devices import Device

FIRST_TRY, LONGEST = 1.0, 30.0  # seconds between calls for a provider
MTU = 1492  # the login takes 8 bytes of every frame


class _Line:
    """One session at one end: who is there, and its number."""

    def __init__(self, port: Interface, mac: Mac, number: int, session: Session) -> None:
        self.port, self.mac, self.number, self.session = port, mac, number, session
        self.iface: PppInterface | None = None

    def send(self, protocol: int, data: bytes) -> None:
        self.port.send(self.mac, ETH_PPPOE_DATA,
                       Pppoe(DATA, self.number, protocol.to_bytes(2, "big") + data).encode())


class Client:
    """Logs in through one port, and tries again for as long as it takes."""

    def __init__(self, device: "Device", port: Interface, iface: PppInterface) -> None:
        self.device, self.port, self.iface = device, port, iface
        self.state = "down"
        self.reason = ""
        self.provider = ""
        self.line: _Line | None = None
        self._tag = b""
        self._wait = FIRST_TRY
        self._timer: Timer | None = None

    def _later(self, seconds: float) -> None:
        if self._timer:
            self._timer.cancel()
        self._timer = self.device.clock.after(seconds, self.call, background=True)

    def call(self) -> None:
        """Ask who offers a connection here."""
        self._timer = None
        if not (self.port.is_up and self.iface.admin_up and self.device.powered):
            self.state = "down"
            return
        if self.line:
            return
        self.state = "calling"
        self._tag = self.device.clock.random.randbytes(8)
        self.port.send(BROADCAST_MAC, ETH_PPPOE, Pppoe(PADI, 0, tags={SERVICE: b"", HOST_ID: self._tag}).encode())
        self._later(self._wait)
        self._wait = min(self._wait * 2, LONGEST)

    def receive(self, message: Pppoe, sender: Mac) -> None:
        if message.code == PADO and self.state == "calling" and message.tags.get(HOST_ID) == self._tag:
            self.state = "asking"
            self.provider = message.tags.get(AC_NAME, b"").decode("latin-1")
            tags = {SERVICE: b"", HOST_ID: self._tag}
            if COOKIE in message.tags:
                tags[COOKIE] = message.tags[COOKIE]
            self.port.send(sender, ETH_PPPOE, Pppoe(PADR, 0, tags=tags).encode())
            self._later(5.0)
        elif message.code == PADS and self.state == "asking" and message.tags.get(HOST_ID) == self._tag:
            if not message.session:
                return
            self._timer.cancel()
            self._timer = None
            self.state = "signing in"
            session = Session(self.device, self.terms(), lambda *a: self.line and self.line.send(*a), self._changed,
                              self.iface.arrived)
            self.line = _Line(self.port, sender, message.session, session)
            self.iface.session = session
            session.start()
        elif message.code == PADT and self.line and message.session == self.line.number and sender == self.line.mac:
            self.line.session.close("the provider hung up", tell=False)
        elif message.code == DATA and self.line and message.session == self.line.number and sender == self.line.mac \
                and len(message.payload) >= 2:
            self.line.session.receive(int.from_bytes(message.payload[:2], "big"), message.payload[2:])

    def terms(self) -> Terms:
        terms = self.iface.terms()  # type: ignore[attr-defined]
        terms.mtu = MTU
        return terms

    def _changed(self, up: bool, reason: str) -> None:
        if up:
            self.state, self.reason, self._wait = "up", "", FIRST_TRY
            self.iface.opened()
            self.device.emit("ppp.up", interface=self.iface.name, address=self.iface.session.address,
                             provider=self.provider)
        else:
            self.hang_up(reason)
            self._later(self._wait)
            self._wait = min(self._wait * 2, LONGEST)

    def hang_up(self, reason: str) -> None:
        line, self.line = self.line, None
        self.state, self.reason = "down", reason
        if line:
            line.port.send(line.mac, ETH_PPPOE, Pppoe(PADT, line.number).encode())
            session, self.iface.session = self.iface.session, None
            session.up = False
            self.iface.closed()
            self.device.emit("ppp.down", interface=self.iface.name, reason=reason)

    def look(self) -> None:
        """The port or the settings changed."""
        ready = self.port.is_up and self.iface.admin_up and self.device.powered
        if not ready and (self.line or self._timer):
            if self.line:
                self.line.session.close("the line went down")
            self.stop()
        elif ready and not self.line and not self._timer:
            self._wait = FIRST_TRY
            self.call()

    def stop(self) -> None:
        if self.line:
            self.hang_up("stopped")
        if self._timer:
            self._timer.cancel()
            self._timer = None
        self.state, self._wait = "down", FIRST_TRY


class VirtualTemplate(Interface):
    """"interface Virtual-Template1": how the interface of each customer who logs in should look."""

    def __init__(self, device: "Device", name: str) -> None:
        super().__init__(device, name)
        self.unnumbered: Interface | None = None
        self.pool = ""  # which addresses customers get
        self.auth: tuple[str, ...] = ()
        self.dns: tuple[IPv4Address, ...] = ()

    @property
    def is_up(self) -> bool:
        return False


class Dialer(PppInterface):
    """"interface Dialer1": the provider's side of a router that has to log in."""

    def __init__(self, device: "Device", name: str) -> None:
        super().__init__(device, name)
        self.pool = 0
        self.mtu = MTU
        self.user, self.password, self.pap_user, self.pap_password = "", "", "", ""
        self.want_dns = False
        self.default_route = False
        self.auth: tuple[str, ...] = ()  # accepted for looks: only the provider asks here

    def set_admin(self, up: bool) -> None:
        super().set_admin(up)
        if self.device.network:
            pppoe_of(self.device).changed(self)

    def opened(self) -> None:
        super().opened()
        names = self.device.resolver
        if self.session.given_dns and (names.from_dhcp or not names.servers):
            names.servers, names.from_dhcp = list(self.session.given_dns), True
        if self.default_route:
            self.device.stack.add_route(IPv4Network("0.0.0.0/0"), None, self, source="P")

    def closed(self) -> None:
        super().closed()
        table = self.device.stack
        if any(r.source == "P" and r.interface is self for r in table.static_routes):
            table.static_routes = [r for r in table.static_routes if r.source != "P" or r.interface is not self]
            self.device.routes_changed()

    def terms(self) -> Terms:
        terms = Terms()
        terms.user, terms.password = (self.user, self.password) if self.user else (self.pap_user, self.pap_password)
        terms.accounts = lambda name: self.device.users.get(name)
        terms.want_dns = self.want_dns
        terms.address = None if self.negotiated else self.ip
        return terms


class VirtualAccess(PppInterface):
    """One customer who is logged in."""

    def __init__(self, device: "Device", name: str, template: VirtualTemplate) -> None:
        super().__init__(device, name)
        self.unnumbered = template.unnumbered
        self.address = template.address
        self.nat, self.access_in, self.access_out = template.nat, template.access_in, template.access_out
        self.mtu, self.adjust_mss = min(template.mtu, MTU), template.adjust_mss
        self.template = template


class Lines:
    """Everything one device does with PPPoE."""

    def __init__(self, device: "Device") -> None:
        self.device = device
        self.clients: list[Client] = []
        self.template = 0  # the virtual template that customers get; 0 when this is no provider
        self.lines: dict[int, _Line] = {}
        self.serving: set[str] = set()  # ports where customers may call
        self._next = 0

    # --- being called ---------------------------------------------------------------------------
    def _settings(self) -> VirtualTemplate | None:
        found = self.device.interfaces.get(f"Virtual-Template{self.template}")
        return found if isinstance(found, VirtualTemplate) else None

    def _called(self, port: Interface, message: Pppoe, sender: Mac) -> None:
        tags = {SERVICE: message.tags.get(SERVICE, b"")}
        if HOST_ID in message.tags:
            tags[HOST_ID] = message.tags[HOST_ID]
        cookie = b"spectre-" + sender.packed
        if message.code == PADI:
            port.send(sender, ETH_PPPOE, Pppoe(PADO, 0, tags={
                AC_NAME: self.device.hostname.encode(), COOKIE: cookie, **tags}).encode())
        elif message.tags.get(COOKIE) == cookie:
            for old in [n for n, line in self.lines.items() if line.mac == sender and line.port is port]:
                self.lines[old].session.close("the customer called again", tell=False)
            self._next = next(n for n in range(self._next + 1, self._next + 65536) if n % 65535 + 1 not in self.lines)
            number = self._next % 65535 + 1
            self._accept(port, sender, number)
            port.send(sender, ETH_PPPOE, Pppoe(PADS, number, tags=tags).encode())
            self.lines[number].session.start()

    def _accept(self, port: Interface, mac: Mac, number: int) -> None:
        d, template = self.device, self._settings()
        name = next(f"Virtual-Access{n}" for n in range(1, 65536) if f"Virtual-Access{n}" not in d.interfaces)
        iface = VirtualAccess(d, name, template)
        terms = Terms()
        terms.mtu, terms.ask_for, terms.address, terms.dns = MTU, template.auth, iface.ip, template.dns
        terms.accounts = lambda user: d.users.get(user)
        terms.offer = lambda user: self._address(iface, template)
        session = Session(d, terms, lambda *a: line.send(*a), lambda up, why: self._changed(line, up, why),
                          iface.arrived)
        line = self.lines[number] = _Line(port, mac, number, session)
        line.iface, iface.session = iface, session
        d.interfaces[name] = iface

    def _address(self, iface: VirtualAccess, template: VirtualTemplate) -> IPv4Address | None:
        """The first free address of the pool, or the one this customer already has."""
        low, high = self.device.local_pools.get(template.pool, (None, None))
        if low is None:
            return None
        mine = iface.session.peer
        used = {line.session.peer for line in self.lines.values() if line.iface is not iface}
        if mine and low <= mine <= high and mine not in used:
            return mine
        return next((IPv4Address(n) for n in range(int(low), int(high) + 1) if IPv4Address(n) not in used), None)

    def _changed(self, line: _Line, up: bool, reason: str) -> None:
        if up:
            line.iface.opened()
            self.device.emit("ppp.up", interface=line.iface.name, address=line.session.peer, user=line.session.user)
        elif self.lines.pop(line.number, None):
            line.port.send(line.mac, ETH_PPPOE, Pppoe(PADT, line.number).encode())
            line.session.up = False
            line.iface.closed()
            self.device.interfaces.pop(line.iface.name, None)
            self.device.emit("ppp.down", interface=line.iface.name, reason=reason)
            self.device.addresses_changed()

    # --- both --------------------------------------------------------------------------------------
    @ignore_damage
    def receive(self, port: Interface, frame: Ethernet) -> None:
        message = Pppoe.decode(frame.payload)
        for client in self.clients:
            if client.port is port:
                client.receive(message, frame.src)
        if message.code in (PADI, PADR):
            if port.name in self.serving and self._settings():
                self._called(port, message, frame.src)
            return
        line = self.lines.get(message.session)
        if not line or line.mac != frame.src or line.port is not port:
            return
        if message.code == PADT:
            line.session.close("the customer hung up", tell=False)
        elif message.code == DATA and len(message.payload) >= 2:
            line.session.receive(int.from_bytes(message.payload[:2], "big"), message.payload[2:])

    def client(self, port: Interface, iface: PppInterface) -> Client:
        """Log in through ``port`` for ``iface``."""
        if any(c.port is port or c.iface is iface for c in self.clients):
            raise ConfigurationError(f"{port.name} or {iface.name} already logs in somewhere")
        made = Client(self.device, port, iface)
        self.clients.append(made)
        if self.device.network:
            made.look()
        return made

    def drop_client(self, port: Interface) -> None:
        for client in [c for c in self.clients if c.port is port]:
            client.stop()
            self.clients.remove(client)

    def changed(self, iface: "Interface | None" = None) -> None:
        for client in self.clients:
            if iface in (None, client.port, client.iface):
                client.look()
        if iface and not iface.is_up:
            for line in [x for x in self.lines.values() if x.port is iface]:
                line.session.close("the line went down", tell=False)

    def reset(self) -> None:
        for client in self.clients:
            client.stop()
        for line in list(self.lines.values()):
            line.session.close("switched off", tell=False)


def pppoe_of(device: Any) -> Lines:
    """This device's PPPoE, started on first use."""
    if device.pppoe is None:
        device.pppoe = Lines(device)
    return device.pppoe
