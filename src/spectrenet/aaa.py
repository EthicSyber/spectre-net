"""Deciding whether a name and a password are good: accounts on the device, or a login server for the whole company."""
from __future__ import annotations

from typing import TYPE_CHECKING, Any

from .errors import PacketError, SpectreError
from .logins import Answer, Line
from .packets import tacacs
from .packets.radius import (ACCESS_ACCEPT, ACCESS_REQUEST, CALLING, NAS_IP, NAS_NAME, PASSWORD, PORT_TYPE, RADIUS_PORT,
                             SERVICE, SIGNATURE, USER, Radius, cover, privilege_of)

if TYPE_CHECKING:
    from .devices import Device

RADIUS_WAIT, RADIUS_TRIES, TACACS_WAIT = 5.0, 4, 5.0


def ways(device: "Device", line: Line) -> "list[str]":
    """How this line finds out who somebody is, in order."""
    logins = device.logins
    if not logins.aaa:
        return {"line": ["line"], "local": ["local"]}.get(line.login, ["none"])
    return logins.lists.get(f"login {line.method}") or logins.lists.get("login default") \
        or (["local"] if line.remote else ["none"])


def decide(device: "Device", line: Line, user: str, password: str, source: str, how: str = "") -> Answer:
    """Try each way in turn. The next one only counts when a way cannot tell, such as when no server answers."""
    logins, methods = device.logins, ways(device, line)
    if line.remote and how not in getattr(device, "checked", (how,)):
        return Answer(False, by="nobody")  # a firewall that was not told where its accounts are
    if how == "ssh" and methods == ["line"]:
        return Answer(False)  # one password for all is not enough for SSH
    for method in methods:
        found = _ask(device, method, line, user, password, source)
        if found:
            if logins.aaa and found.ok:
                found = Answer(True, _rank(device, line, user, found, source), found.by)
            return Answer(found.ok, max(found.privilege, line.privilege), found.by)
    return Answer(False, by="nobody")


def _rank(device: "Device", line: Line, user: str, found: Answer, source: str) -> int:
    """With "aaa new-model", what somebody may do is another question than who they are."""
    if not line.remote:
        return line.privilege
    for method in device.logins.lists.get(f"exec {line.rights}") or device.logins.lists.get("exec default", []):
        if method == "group radius" and found.by == "radius" or method == "local" and found.by == "local":
            return found.privilege
        if method == "group tacacs+":
            level = _tacacs_rank(device, user, line, source)
            if level is not None:
                return level
        if method in ("if-authenticated", "none"):
            return line.privilege
    return line.privilege


def _ask(device: "Device", method: str, line: Line, user: str, password: str, source: str) -> "Answer | None":
    logins = device.logins
    if method == "none":
        return Answer(True, line.privilege, "nobody")
    if method == "line":
        return Answer(password == line.password, line.privilege, "line") if line.password else None
    if method == "enable":
        return Answer(logins.opens(password), line.privilege, "enable") if logins.guarded else None
    if method.startswith("local"):
        if not logins.has(user):
            return Answer(False) if not logins.aaa else None
        return Answer(logins.knows(user, password), logins.level(user), "local")
    if method == "group radius":
        return ask_radius(device, user, password, source)
    return ask_tacacs(device, user, password, line.name, source)


def opens(device: "Device", line: Line, user: str, password: str, source: str) -> "bool | None":
    """Whether this is the password for "enable". None when there is no such password."""
    logins = device.logins
    for method in logins.lists.get("enable default", ["enable"]) if logins.aaa else ["enable"]:
        if method == "none":
            return True
        if method == "group tacacs+":
            found = ask_tacacs(device, user or "$enab15$", password, line.name, source, tacacs.ENABLE)
        elif method == "group radius":
            found = ask_radius(device, "$enab15$", password, source)
        elif method == "line":
            found = Answer(password == line.password) if line.password else None
        else:
            found = Answer(logins.opens(password)) if logins.guarded else None
        if found:
            return found.ok
    return None


def note(device: "Device", answer: Answer, user: str, source: str, line: Line, how: str) -> None:
    device.emit("login.accepted" if answer.ok else "login.refused", user=user, source=source, line=line.name,
                protocol=how, by=answer.by)


# --- asking servers -------------------------------------------------------------------------------
def ask_radius(device: "Device", user: str, password: str, source: str) -> "Answer | None":
    """None when every server stays silent."""
    logins, clock = device.logins, device.clock
    for server in logins.radius.values():
        if not server.address:
            continue
        heard: "list[Answer]" = []
        token = clock.random.randbytes(16)
        own = next((i.ip for i in device.stack.interfaces if i.ip), None)
        attributes = [(USER, user.encode()), (PASSWORD, cover(password.encode(), server.secret, token)),
                      *([(NAS_IP, own.packed)] if own else []), (NAS_NAME, device.hostname.encode()),
                      (SERVICE, (1).to_bytes(4, "big")), (PORT_TYPE, (5).to_bytes(4, "big")),
                      *([(CALLING, source.encode())] if source else []), (SIGNATURE, bytes(16))]
        request = Radius(ACCESS_REQUEST, clock.random.randrange(256), token, tuple(attributes))

        def answered(data: bytes, src: Any, *_: Any, server: Any = server, request: Radius = request,
                     heard: "list[Answer]" = heard) -> None:
            try:
                answer = Radius.decode(data)
            except PacketError:
                return
            if src != server.address or answer.ident != request.ident \
                    or not answer.proven_by(server.secret, request.authenticator):
                device.emit("radius.ignored", client=src, reason="its answer has the wrong signature")
                return
            heard.append(Answer(answer.code == ACCESS_ACCEPT, privilege_of(answer), "radius"))

        socket = device.stack.udp_open(0, answered, lambda *_: None)
        try:
            for _ in range(RADIUS_TRIES):
                try:
                    socket.send(request.encode(server.secret), server.address, RADIUS_PORT)
                except SpectreError:
                    pass  # no way there: the same as silence
                clock.run(RADIUS_WAIT, until=lambda: heard)
                if heard:
                    return heard[0]
        finally:
            socket.close()
    return None


def _talk(device: "Device", server: Any, kind: int, first: bytes, more: "Any" = None) -> "bytes | None":
    """One TACACS+ conversation. ``more(body)`` gives the next thing to say, or None at the end."""
    if not server.address:
        return None
    clock, session = device.clock, device.clock.random.getrandbits(32)
    done: "list[bytes | None]" = []
    buffer = bytearray()
    try:
        conn = device.stack.tcp.connect(server.address, tacacs.TACACS_PORT)
    except SpectreError:
        return None

    def heard(_: Any, data: bytes) -> None:
        buffer.extend(data)
        size = tacacs.Tacacs.whole(bytes(buffer))
        if not size or len(buffer) < size:
            return
        try:
            message = tacacs.Tacacs.decode(bytes(buffer[:size]), server.secret)
        except PacketError:
            done.append(None)
            return
        del buffer[:size]
        following = more(message.body) if more else None
        if following is None:
            done.append(message.body)
        else:
            conn.send(tacacs.Tacacs(kind, message.number + 1, session, following).encode(server.secret))

    conn.on_data = heard
    conn.on_connect = lambda _: conn.send(tacacs.Tacacs(kind, 1, session, first).encode(server.secret))
    conn.on_close = lambda _: done.append(None)
    clock.run(TACACS_WAIT, until=lambda: done)
    conn.close() if done else conn.abort()
    return done[0] if done else None


def ask_tacacs(device: "Device", user: str, password: str, line: str, source: str, what: int = tacacs.LOGIN,
               ) -> "Answer | None":
    def more(body: bytes) -> "bytes | None":
        status = body[0] if body else 0
        return tacacs.answer(password if status == tacacs.GET_PASS else user) \
            if status in (tacacs.GET_PASS, tacacs.GET_USER) else None

    for server in device.logins.tacacs.values():
        body = _talk(device, server, tacacs.AUTHENTICATE, tacacs.start(user, line, source, what), more)
        if body and body[0] in (tacacs.PASS, tacacs.FAIL):
            return Answer(body[0] == tacacs.PASS, 1, "tacacs+")
    return None


def _tacacs_rank(device: "Device", user: str, line: Line, source: str) -> "int | None":
    for server in device.logins.tacacs.values():
        body = _talk(device, server, tacacs.AUTHORIZE, tacacs.wish(user, line.name, source, "service=shell", "cmd="))
        if body:
            status, words = tacacs.read_grant(body)
            level = next((w[9:] for w in words if w.startswith(("priv-lvl=", "priv-lvl*"))), "1")
            return int(level) if status in (1, 2) and level.isdigit() else 1
    return None
