"""Logins on switch ports (IEEE 802.1X-2010): a port stays shut until whoever is on it has signed in.

The switch only passes questions and answers on to a login server. Devices that cannot sign in, such as printers, can be
let in by their MAC address instead (MAB, "MAC authentication bypass").
"""
from __future__ import annotations

from hashlib import md5
from typing import TYPE_CHECKING, Any

from .addresses import Mac
from .clock import Timer
from .dragonfly import Login
from .errors import ConfigurationError, PacketError, PortLoginError, SignInError
from .packets import Ethernet
from .packets.dot11 import ETH_EAPOL
from .packets.eapol import (FAILURE, IDENTITY, LOGIN, LOGOFF, NAK, PWD, PWD_COMMIT, PWD_CONFIRM, PWD_ID, REQUEST, RESPONSE, START,
                            SUCCESS, Eap, eapol, read_eapol)
from .packets.radius import (CALLED, CALLING, EAP, NAS_IP, NAS_NAME, NAS_PORT, NAS_PORT_NAME, PASSWORD, PORT_TYPE, SERVICE,
                             SIGNATURE, STATE, USER)
from .port_access import PASSED, REFUSED, WAITING, PortAccess, PortSession
from .services.radius import RadiusClient, Verdict

if TYPE_CHECKING:
    from .bridge import Bridge
    from .devices import Device
    from .interfaces import Port

EVERYBODY = Mac("01:80:c2:00:00:03")  # all switches keep what is sent here to themselves
MD5 = 4


class Authenticator:
    """The part of a switch that asks for logins. Nothing happens until ``on`` is set ("dot1x system-auth-control")."""

    def __init__(self, bridge: "Bridge") -> None:
        self.bridge, self.device = bridge, bridge.device
        self.on = False
        self.client = RadiusClient(self.device)
        self._next = 0

    def set_on(self, on: bool) -> None:
        self.on = on
        for port in self.device.ports:
            self.begin(port)

    # --- beginning and ending ----------------------------------------------------------
    def begin(self, port: "Port") -> None:
        """The cable went in, or the rules changed: everybody starts from nothing."""
        access = port.access
        for session in list(access.sessions.values()):
            self.end(session, "")
        if access._asking:
            access._asking.cancel()
        access._asking, access._asked, access._silent, access.guest = None, 0, False, False
        self._put(port, None)
        if access.active:
            self.bridge.flush(port=port)
        if self.device.network and access.active and access.control == "auto" and port.is_up and self._usable(access, "dot1x"):
            self._ask_around(port)
        self.bridge.changed()

    @staticmethod
    def _usable(access: PortAccess, method: str) -> bool:
        return method in access.order and (access.authenticator if method == "dot1x" else access.mab)

    def _ask_around(self, port: "Port") -> None:
        """Ask whoever is there for a name, a few times."""
        access = port.access
        access._asking = None
        waiting = [s for s in access.sessions.values() if s.method == "dot1x" and s.state == WAITING and not s.user]
        if access._asked > access.ask_again:
            access._asked, access._silent = 0, True
            for session in waiting:
                self._ended(session, "no answer")
            if not access.sessions and not access.mab and access.guest_vlan:
                access.guest = True
                self._put(port, access.guest_vlan)
            return
        if access.sessions and not waiting:
            access._asked = 0
            return
        access._asked += 1
        self._send(port, EVERYBODY, Eap(REQUEST, access._asked, IDENTITY))
        access._asking = self.device.clock.after(access.ask_every, self._ask_around, port, background=True)

    def meet(self, port: "Port", mac: Mac) -> PortSession:
        """Somebody new is on the port."""
        self._next += 1
        session = port.access.sessions[mac] = PortSession(port, mac, self._next, self.device.clock.now)
        if port.access._silent and port.access.mab and self._usable(port.access, "dot1x"):
            session.tried["dot1x"] = "no answer"  # it had its chance
        self._next_method(session)
        return session

    def end(self, session: PortSession, why: str) -> None:
        session.stop()
        self.client.forget(session)
        session.port.access.sessions.pop(session.mac, None)
        self.bridge.flush(port=session.port, mac=session.mac)
        if why:
            self.device.emit("dot1x.ended", interface=session.port.name, mac=session.mac, user=session.user, reason=why)
        if not any(s.open for s in session.port.access.sessions.values()):
            self._put(session.port, None)

    def violated(self, port: "Port", mac: Mac) -> None:
        action = port.access.violation
        if action != "protect":
            self.device.emit("dot1x.violation", interface=port.name, mac=mac, action=action)
        if action == "shutdown":
            port.err_disable("security-violation")

    def interface_changed(self, port: "Port") -> None:
        if port.access.control != "force-authorized":
            self.begin(port)

    def reset(self) -> None:
        for port in self.device.ports:
            if port.access.active:
                self.begin(port)
        self.client.reset()

    # --- one after another ----------------------------------------------------------------
    def _next_method(self, session: PortSession) -> None:
        access = session.port.access
        method = next((m for m in access.order if self._usable(access, m) and m not in session.tried), None)
        session.state, session.mark = WAITING, b""
        if method:
            self.device.emit("dot1x.started", interface=session.port.name, mac=session.mac, method=method)
        if method == "dot1x":
            session.method, session.user = "dot1x", ""
            if not access._asking:
                access._asked, access._silent = 0, False
                self._ask_around(session.port)
        elif method == "mab":
            session.method, name = "mab", session.mac.value.to_bytes(6, "big").hex()
            session.user = name
            self._ask_server(session, [(USER, name.encode()), (PASSWORD, name), (SERVICE, (10).to_bytes(4, "big"))])
        else:
            self._refuse(session)

    def _refuse(self, session: PortSession) -> None:
        """No method let it in. Another VLAN may still have room for it."""
        access, why = session.port.access, set(session.tried.values())
        if "no server" in why and access.dead_vlan:
            self._let_in(session, "dead", access.dead_vlan)
        elif "wrong" in why and session.tried.get("dot1x") == "wrong" and access.fail_vlan:
            self._let_in(session, "fail", access.fail_vlan)
        elif session.tried.get("dot1x") == "no answer" and access.guest_vlan:
            self._let_in(session, "no-response", access.guest_vlan)
        else:
            session.state, was_open, session.open = REFUSED, session.open, False
            if was_open:
                self.end(session, "the login was refused")
                return
            wait = access.quiet if session.tried.get("dot1x") == "wrong" else access.restart
            session.timers["restart"] = self.device.clock.after(wait, self.again, session, background=True)

    def again(self, session: PortSession) -> None:
        """Start over with this device. Until there is an answer, things stay as they are."""
        session.stop()
        self.client.forget(session)
        session.tried = {}
        self._next_method(session)

    def _ended(self, session: PortSession, how: str) -> None:
        """A method came to nothing."""
        access = session.port.access
        session.stop()
        session.tried[session.method] = how
        reason = {"no answer": "no answer", "wrong": "wrong name or password" if session.method == "dot1x" else "unknown address",
                  "no server": "no login server answered"}[how]
        self.device.emit("dot1x.refused", interface=session.port.name, mac=session.mac, user=session.user, method=session.method,
                         reason=reason)
        if how == "wrong" and session.method == "dot1x" and not access.fail_next:
            session.failures += 1
            if access.fail_vlan and session.failures <= access.retries:
                del session.tried["dot1x"]
                session.state, session.user, session.mark = WAITING, "", b""
                session.timers["restart"] = self.device.clock.after(1, self._once_more, session)
                return
            self._refuse(session)
            return
        self._next_method(session)

    def _once_more(self, session: PortSession) -> None:
        if session.port.access._asking:
            session.port.access._asking.cancel()
        session.port.access._asked = 0
        self._ask_around(session.port)

    def _let_in(self, session: PortSession, method: str, vlan: "int | None") -> None:
        session.stop()
        port, access = session.port, session.port.access
        if vlan is not None and not self.bridge.usable(vlan):
            self.device.emit("dot1x.refused", interface=port.name, mac=session.mac, user=session.user, method=method,
                             reason=f"VLAN {vlan} does not exist")
            session.state, session.open = REFUSED, False
            session.timers["restart"] = self.device.clock.after(access.restart, self.again, session, background=True)
            return
        if method == "fail":
            self._send(port, session.mac, Eap(SUCCESS, 0))  # so that the computer stops trying
        session.method, session.state, session.open, session.vlan, session.failures = method, PASSED, True, vlan, 0
        if not session.voice:
            others = [s for s in access.sessions.values() if s is not session and s.open and not s.voice]
            if not others or vlan is not None:
                self._put(port, vlan)
        self.device.emit("dot1x.accepted", interface=port.name, mac=session.mac, user=session.user, method=method, vlan=vlan)
        if access.periodic:
            session.timers["again"] = self.device.clock.after(access.again_every, self.again, session, background=True)
        elif method in ("dead", "no-response", "fail"):
            pass  # until the cable is out, or the device signs in after all
        self.bridge.changed()

    def _put(self, port: "Port", vlan: "int | None") -> None:
        """The VLAN that a login gave the port, in place of the configured one."""
        if port.lent_vlan != vlan:
            port.lent_vlan = vlan
            self.bridge.flush(port=port)
            port.security.clear("dynamic")
            self.bridge.changed()

    # --- the login server ---------------------------------------------------------------------
    def _ask_server(self, session: PortSession, attributes: "list[tuple[int, Any]]") -> None:
        device, port = self.device, session.port
        ways = device.logins.lists.get("dot1x default", [])
        servers = [(s.address, s.secret) for s in device.logins.radius.values() if s.address] if "group radius" in ways else []
        own = next((i.ip for i in device.stack.interfaces if i.ip), None)
        attributes = [*attributes, *([(NAS_IP, own.packed)] if own else []), (NAS_NAME, device.hostname.encode()),
                      (CALLED, port.mac.windows.encode()), (CALLING, session.mac.windows.encode()),
                      (PORT_TYPE, (15).to_bytes(4, "big")), (NAS_PORT, (50000 + port.index + 1).to_bytes(4, "big")),
                      (NAS_PORT_NAME, port.name.encode()), (SIGNATURE, bytes(16))]
        self.client.put(session, attributes, lambda verdict: self._judged(session, verdict), servers)

    def _judged(self, session: PortSession, verdict: Verdict) -> None:
        if session.port.access.sessions.get(session.mac) is not session:
            return
        if verdict.state == "challenge":
            session.mark = verdict.mark
            self._put_question(session, verdict.eap, 0)
        elif verdict.state == "accept":
            if session.method == "dot1x":
                self._send(session.port, session.mac, verdict.eap or Eap(SUCCESS, 0))
                session.user = verdict.user or session.user
            session.voice = verdict.voice
            session.tried[session.method] = "right"
            rules = "network default" in self.device.logins.lists
            vlan: Any = verdict.vlan if rules else None
            if isinstance(vlan, str):
                vlan = next((v.id for v in self.bridge.vlans.values() if v.name == vlan), 4095)
            self._let_in(session, session.method, None if session.voice else vlan)
        else:
            access = session.port.access
            last = access.fail_vlan and not access.fail_next and session.failures >= access.retries
            if session.method == "dot1x" and verdict.state == "reject" and not last:
                self._send(session.port, session.mac, verdict.eap or Eap(FAILURE, 0))
            self._ended(session, "wrong" if verdict.state == "reject" else "no server")

    def _put_question(self, session: PortSession, eap: bytes, times: int) -> None:
        """Pass a question on, and repeat it when nothing comes back."""
        session.stop("answer")
        if times > 2:
            self._ended(session, "no answer")
            return
        self._send(session.port, session.mac, eap)
        session.timers["answer"] = self.device.clock.after(30, self._put_question, session, eap, times + 1)

    # --- talking to the port ----------------------------------------------------------------------
    def _send(self, port: "Port", to: Mac, eap: "Eap | bytes") -> None:
        if port.is_up:
            body = eapol(LOGIN, eap if isinstance(eap, bytes) else eap.encode())
            port.send_frame(Ethernet(to, port.mac, ETH_EAPOL, body))

    def receive(self, port: "Port", frame: Ethernet) -> None:
        """Somebody on the port speaks 802.1X."""
        access = port.access
        if not access.active or access.control != "auto" or not self._usable(access, "dot1x"):
            return
        try:
            kind, body = read_eapol(frame.payload)
            message = Eap.decode(body) if kind == LOGIN else None
        except PacketError as exc:
            self.device.emit("frame.dropped", interface=port.name, reason=exc.message, raw=b"")
            return
        session = access.sessions.get(frame.src)
        if kind == LOGOFF:
            if session and session.method in ("dot1x", "fail"):
                self.end(session, "it signed out")
                access._asked = 0
            return
        if session is None:
            if access.guest:
                access.guest = False
                self._put(port, None)
            access.admit(frame.src, port.access_vlan)
            session = access.sessions.get(frame.src)
            if session is None:
                return
        if session.method == "fail":
            return  # it stays there until the cable is out or somebody clears the session
        if kind == START:
            if session.method == "dot1x" and session.state == WAITING and not session.user and access._asking:
                self._send(port, frame.src, Eap(REQUEST, access._asked, IDENTITY))
                return
            session.stop()
            self.client.forget(session)
            session.tried, session.method, session.state, session.user, session.mark = {}, "dot1x", WAITING, "", b""
            if access._asking:
                access._asking.cancel()
            access._asked = 0
            self._ask_around(port)
        elif message and message.code == RESPONSE:
            if message.type == IDENTITY:
                if session.method != "dot1x" or session.state != WAITING:  # it can sign in after all
                    session.tried, session.method, session.state = {}, "dot1x", WAITING
                session.stop()
                session.user, session.mark = message.data.decode("utf-8", "replace"), b""
            elif session.state != WAITING or not session.mark:
                return
            session.stop("answer")
            self._ask_server(session, [(USER, session.user.encode()), (SERVICE, (2).to_bytes(4, "big")),
                                       *([(STATE, session.mark)] if session.mark else []), (EAP, message.encode())])


class Supplicant:
    """Signs a computer in on the switch port it is plugged into."""

    TRIES, WAIT, HELD = 3, 30.0, 60.0

    def __init__(self, port: "Port", user: str, password: str) -> None:
        if not user:
            raise ConfigurationError("A login needs a name")
        self.port, self.user, self.password = port, user, password
        self.device: "Device" = port.device
        self.state = "disconnected"  # connecting, authenticating, authenticated, held, or unasked: nobody wants a login
        self.error: "PortLoginError | None" = None
        self._login: "Login | None" = None
        self._timer: "Timer | None" = None
        self._tries = 0
        self._fooled = False
        self.signed_in = False  # since the cable went in

    @property
    def settled(self) -> bool:
        return self.state in ("authenticated", "held", "unasked", "disconnected")

    def begin(self) -> None:
        self._stop()
        self._tries, self.error, self._login, self.signed_in = 0, None, None, False
        self.state = "disconnected"
        if self.port.is_up:
            self.state = "connecting"
            self._start()

    def _stop(self) -> None:
        if self._timer:
            self._timer.cancel()
        self._timer = None

    def _start(self) -> None:
        if self._tries >= self.TRIES:
            self.state, self.error = "unasked", PortLoginError("Nobody on this port asks for a login")
            return
        self._tries += 1
        self._send(eapol(START))
        self._timer = self.device.clock.after(self.WAIT, self._start)

    def leave(self) -> None:
        """Sign out."""
        self._stop()
        if self.state in ("authenticated", "held"):
            self._send(eapol(LOGOFF))
        self.state = "disconnected"

    def _send(self, body: bytes) -> None:
        if self.port.is_up:
            self.port.send_frame(Ethernet(EVERYBODY, self.port.mac, ETH_EAPOL, body))

    def receive(self, frame: Ethernet) -> None:
        try:
            kind, body = read_eapol(frame.payload)
            question = Eap.decode(body) if kind == LOGIN else None
            if question:
                self._asked(question)
        except (PacketError, SignInError):
            return  # nonsense; the switch asks again

    def _asked(self, question: Eap) -> None:
        def answer(type: int, data: bytes) -> None:
            self._send(eapol(LOGIN, Eap(RESPONSE, question.ident, type, data).encode()))
        user, data = self.user.encode(), question.data
        if question.code == SUCCESS:
            if self._fooled:
                self._failed()
            elif self._login or self.state == "authenticating":
                self._stop()
                new, self.signed_in, self.state, self.error = not self.signed_in, True, "authenticated", None
                self.device.emit("dot1x.signed_in", interface=self.port.name, user=self.user)
                client = self.device.dhcp_clients.get(self.port.name)
                if client and new:  # it may be in another VLAN now
                    client.stop(release=False)
                    client.start()
            return
        if question.code == FAILURE:
            if self.state in ("connecting", "authenticating", "authenticated"):
                self._failed()
            return
        if question.code != REQUEST:
            return
        self._stop()
        self._timer = self.device.clock.after(self.WAIT, self._start)  # begin again if the other side falls silent
        if question.type == IDENTITY:
            self._login, self._fooled = None, False
            self.state = "authenticating"
            answer(IDENTITY, user)
        elif question.type == PWD and data[:1] == bytes([PWD_ID]):
            self._login = Login(self.password, user, data[10:], data[5:9], self.device.clock.random)
            answer(PWD, data[:10] + user)
        elif question.type == PWD and self._login and data[:1] == bytes([PWD_COMMIT]):
            self._login.hear_commit(data[1:])
            answer(PWD, bytes([PWD_COMMIT]) + self._login.commit)
        elif question.type == PWD and self._login and data[:1] == bytes([PWD_CONFIRM]):
            self._fooled = data[1:] != self._login.confirm(False)  # this server does not know the password
            answer(PWD, bytes([PWD_CONFIRM]) + self._login.confirm())
        elif question.type == MD5 and data:
            digest = md5(bytes([question.ident]) + self.password.encode() + data[1:1 + data[0]]).digest()
            answer(MD5, b"\x10" + digest + user)
        else:
            answer(NAK, bytes([PWD]))

    def _failed(self) -> None:
        self._stop()
        self._login = None
        self.state, self.error = "held", PortLoginError("Wrong name or password")
        self.device.emit("dot1x.sign_in_failed", interface=self.port.name, user=self.user)
        self._timer = self.device.clock.after(self.HELD, self.begin, background=True)
