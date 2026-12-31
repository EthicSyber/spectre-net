"""A TACACS+ server: one place that knows who may use which network device, and how much they may do there."""
from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from ..errors import ConfigurationError, PacketError
from ..packets.tacacs import (AUTHENTICATE, AUTHORIZE, ENABLE, ERROR, FAIL, GET_PASS, GET_USER, PASS, TACACS_PORT, Tacacs,
                              grant, read_answer, read_start, read_wish, reply)

if TYPE_CHECKING:
    from ..devices import Device
    from ..tcp import TcpConnection


@dataclass
class Admin:
    password: str
    privilege: int = 1


class TacacsServer:
    """Listens on TCP port 49. ``enable`` is the password that "enable" asks for, if devices ask here for it too."""

    def __init__(self, device: "Device", secret: str = "", enable: str = "") -> None:
        self.device, self.secret, self.enable = device, secret, enable
        self.users: dict[str, Admin] = {}
        self.accepted = self.refused = 0
        device.stack.tcp.listen(TACACS_PORT, self._call)

    def add(self, name: str, password: str, privilege: int = 1) -> None:
        """Let somebody in. ``privilege`` 15 may do everything, 1 may only look."""
        if not name or not password:
            raise ConfigurationError("A login needs a name and a password")
        if not 0 <= privilege <= 15:
            raise ConfigurationError("A privilege level is a number from 0 to 15")
        self.users[name] = Admin(password, privilege)

    def remove(self, name: str) -> None:
        if self.users.pop(name, None) is None:
            raise ConfigurationError(f"There is no login called {name!r}")

    def _call(self, conn: "TcpConnection") -> None:
        state = {"user": "", "what": 1}
        buffer = bytearray()

        def heard(conn: "TcpConnection", data: bytes) -> None:
            buffer.extend(data)
            while (size := Tacacs.whole(bytes(buffer))) and len(buffer) >= size:
                raw = bytes(buffer[:size])
                del buffer[:size]
                try:
                    asked = Tacacs.decode(raw, self.secret)
                    body = self._judge(asked, state, conn)
                except (PacketError, IndexError):
                    self.device.emit("tacacs.ignored", client=conn.remote[0], reason="it does not know the shared secret")
                    conn.close()
                    return
                conn.send(Tacacs(asked.kind, asked.number + 1, asked.session, body, asked.version).encode(self.secret))

        conn.on_data = heard
        conn.on_close = lambda conn: conn.close()

    def _judge(self, asked: Tacacs, state: "dict", conn: "TcpConnection") -> bytes:
        if asked.kind == AUTHORIZE:
            user, words = read_wish(asked.body)
            admin = self.users.get(user)
            if not admin:
                return grant(16)
            shell = "service=shell" in words and any(w in ("cmd=", "cmd*") for w in words)
            return grant(1, *([f"priv-lvl={admin.privilege}"] if shell else []))
        if asked.kind != AUTHENTICATE:
            return reply(ERROR)
        if asked.number == 1:
            if asked.body[:1] != b"\1" or sum(asked.body[4:8]) + 8 != len(asked.body):
                raise PacketError("that is no start of a login")
            state["user"], _, _, state["what"] = read_start(asked.body)
            return reply(GET_PASS, "Password: ") if state["user"] else reply(GET_USER, "Username: ")
        said = read_answer(asked.body)
        if not state["user"]:
            state["user"] = said
            return reply(GET_PASS, "Password: ")
        admin = self.users.get(state["user"])
        good = said == self.enable != "" if state["what"] == ENABLE else bool(admin) and admin.password == said
        self.accepted, self.refused = self.accepted + good, self.refused + (not good)
        self.device.emit("tacacs.verdict", user=state["user"], accepted=good, client=conn.remote[0])
        return reply(PASS if good else FAIL)
