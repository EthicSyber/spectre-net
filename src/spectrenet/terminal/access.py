"""Commands about who may use a device: passwords, accounts, lines, SSH, login servers, and going on to other devices."""
from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any, Callable

from ..errors import InvalidInputError, NetworkError, SpectreError, TcpRefusedError, TerminalError
from ..logins import METHODS, VTYS, Line, hide, reveal
from ..remote import RemoteTerminal
from ..services.radius import LoginServer
from .base import table
from .parser import Command

if TYPE_CHECKING:
    from ..devices import CiscoDevice
    from .cisco import CiscoTerminal

PROMPTS = {"line": "(config-line)#", "radiusserver": "(config-radius-server)#", "tacacsserver": "(config-server-tacacs)#"}
BANNERS = ("motd", "login", "exec")
KEEPERS = ("ap", "wlc", "firewall")  # these have commands of their own for login servers


def commands(t: "CiscoTerminal") -> "dict[str, list[Command]]":
    d, logins = t.device, t.device.logins

    def plain(text: str, kind: str = "0") -> str:
        return reveal(text) if kind == "7" else text

    def secret(text: str, kind: str = "0") -> str:
        if kind == "0":
            return logins.salted(text)
        if not re.fullmatch(r"\$[16]\$[^$]+\$\S+", text):
            raise TerminalError("ERROR: The secret you entered is not a valid encrypted secret.\n"
                                "To enter an UNENCRYPTED secret, do not specify type 5 encryption.")
        return text

    def enable(attribute: str, value: str) -> None:
        setattr(logins, attribute, value)

    # --- lines ----------------------------------------------------------------
    def lines(first: str, last: "int | None" = None, low: int = 0) -> None:
        last = low if last is None else last
        if last < low:
            raise TerminalError("Invalid line range")
        for n in range(5, last + 1) if first == "vty" else ():
            logins.lines.setdefault(f"vty{n}", Line(f"vty{n}", "line", transport=logins.lines["vty0"].transport))
        t.lines, t.mode = [logins.lines[f"{first}{n}"] for n in range(low, last + 1)], "line"

    def no_lines(low: int, last: "int | None" = None) -> None:
        if low < 5:
            raise TerminalError("Can't delete VTY lines 0 to 4")
        for n in range(low, VTYS):
            logins.lines.pop(f"vty{n}", None)

    def put(**values: Any) -> "Callable[..., None]":
        def change(*_: Any) -> None:
            for line in t.lines:
                for name, value in values.items():
                    setattr(line, name, value)
            d.doors.sync()
        return change

    def login(how: str) -> str:
        put(login=how)()
        bare = [line for line in t.lines if not line.password]
        return "\n".join(f"% Login disabled on line {line.number}, until 'password' is set" for line in bare) \
            if how == "line" and not logins.aaa else ""

    def password(text: str, kind: str = "0") -> None:
        put(password=plain(text, kind))()

    def timeout(minutes: int, seconds: int = 0) -> None:
        put(timeout=minutes * 60 + seconds)()

    def transport(text: str) -> None:
        words = set(text.lower().split())
        found = {"all": {"telnet", "ssh"}, "none": set()}.get(text.strip().lower(), words)
        if not found <= {"telnet", "ssh"}:
            raise InvalidInputError(t._line, column=t._line.lower().find(text.lower()), position=99)
        put(transport=frozenset(found))()

    # --- banners ----------------------------------------------------------------
    def banner(kind: str, text: str) -> "str | None":
        text = text.strip()
        mark = "^C" if text.startswith("^C") else text[:1]
        rows = [text[len(mark):]]

        def more(line: str) -> "str | None":
            rows.append(line)
            return look()

        def look() -> "str | None":
            if mark in rows[-1]:
                rows[-1] = rows[-1].partition(mark)[0]
                kept = "\n".join(rows)
                logins.banners[kind] = kept.removeprefix("\n").removesuffix("\n")
                return None
            t._ask("", more)
            return None if len(rows) > 1 else f"Enter TEXT message.  End with the character '{mark}'."
        return look()

    # --- keys ----------------------------------------------------------------------
    def generate(bits: "int | None" = None) -> "str | None":
        if not d.resolver.domain:
            return "% Please define a domain-name first."
        name = f"{d.hostname}.{d.resolver.domain}"
        if bits is None:
            def answer(text: str) -> "str | None":
                if text.strip() and not (text.strip().isdigit() and 360 <= int(text) <= 4096):
                    t._ask("How many bits in the modulus [1024]: ", answer)
                    return "% A decimal number between 360 and 4096."
                return make(int(text or 1024))
            t._ask("How many bits in the modulus [1024]: ", answer)
            return (f"The name for the keys will be: {name}\nChoose the size of the key modulus in the range of 360 to "
                    "4096 for your\n  General Purpose Keys. Choosing a key modulus greater than 512 may take\n  a few minutes.\n")
        return f"The name for the keys will be: {name}\n\n{make(bits)}"

    def make(bits: int) -> str:
        if not 360 <= bits <= 4096:
            raise TerminalError("A decimal number between 360 and 4096.")
        logins.make_key(bits)
        d.doors.sync()
        if bits < 768:
            return (f"% The key modulus size is {bits} bits\n% Generating {bits} bit RSA keys, keys will be "
                    "non-exportable...[OK]\n% SSH needs at least 768 bits, so it stays off")
        d.emit("ssh.enabled")
        return (f"% The key modulus size is {bits} bits\n"
                f"% Generating {bits} bit RSA keys, keys will be non-exportable...[OK]")

    def zeroize() -> str:
        def answer(text: str) -> None:
            if text.strip().lower() in ("y", "yes"):
                logins.key = None
                d.doors.sync()
        if not logins.key:
            return "% No Signature RSA Keys found in configuration."
        t._ask("Do you really want to remove these keys? [yes/no]: ", answer)
        return "% All RSA Keys will be removed.\n% All router certs issued using these keys will also be removed."

    def version(number: int) -> "str | None":
        if number and not logins.key:
            logins.version = number
            return "Please create RSA keys to enable SSH (and of atleast 768 bits for SSH v2)."
        logins.version = number
        return None

    # --- accounts --------------------------------------------------------------------
    def user(name: str, **values: Any) -> None:
        logins.add(name, **values)

    accounts = [Command("no username <word>", logins.remove), Command("username <word>", lambda n: user(n)),
                Command("username <word> privilege <privilege>", lambda n, p: user(n, privilege=p))]
    for rank in ("", "privilege <privilege> "):
        def change(name: str, level: "int | None", what: str, text: str, kind: str) -> None:
            user(name, privilege=level, **{what: plain(text, kind) if what == "password" else secret(text, kind)})
        for what, kinds in (("password", ("", "0 ", "7 ")), ("secret", ("", "0 ", "5 "))):
            for kind in kinds:
                pattern = f"username <word> {rank}{what} {kind}<word>"
                if rank:
                    accounts.append(Command(pattern, lambda n, p, text, w=what, k=kind.strip() or "0": change(n, p, w, text, k)))
                else:
                    accounts.append(Command(pattern, lambda n, text, w=what, k=kind.strip() or "0": change(n, None, w, text, k)))

    # --- login servers -------------------------------------------------------------------
    def methods(what: str, name: str, text: str) -> None:
        words, found = text.lower().split(), []
        while words:
            word = words.pop(0)
            method = f"group {words.pop(0)}" if word == "group" and words else word
            allowed = METHODS if what in ("login", "enable") else ("group radius",) if what == "dot1x" else (
                "group radius", "local", "none") if what == "network" else ("group radius", "group tacacs+", "local", "if-authenticated", "none")
            if method not in allowed:
                raise InvalidInputError(t._line, column=max(0, t._line.lower().rfind(method.split()[-1])), position=99)
            found.append(method)
        logins.lists[f"{what} {name}"] = found
        logins.aaa = logins.aaa or d.os == "eos"  # which has no "aaa new-model"

    def no_methods(name: str) -> None:
        logins.lists.pop(name, None)
        logins.aaa = logins.aaa and (d.os != "eos" or bool(logins.lists))

    def server(kind: str, name: str) -> None:
        t.voice, t.mode = getattr(logins, kind).setdefault(name, LoginServer()), f"{kind}server"

    def host(kind: str, ip: Any, key: str) -> None:
        servers = getattr(logins, kind)
        name = next((n for n, s in servers.items() if s.address == ip), str(ip))
        servers[name] = LoginServer(ip, key)

    def no_server(kind: str, name: str) -> None:
        if getattr(logins, kind).pop(str(name), None) is None:
            raise TerminalError(f"There is no {kind} server {name}")

    def model(on: bool) -> None:
        logins.aaa = on
        if not on:
            logins.lists.clear()

    leave = [Command("exit", lambda: t._go("config")), Command("end", lambda: t._go("exec"))]
    config = [
        *(Command(f"enable {what} {kind}<word>", lambda text, w=what, k=kind.strip() or "0": enable(
            w, secret(text, k) if w == "secret" else plain(text, k)))
          for what, kinds in (("secret", ("", "0 ", "5 ")), ("password", ("", "0 ", "7 "))) for kind in kinds),
        *(Command(f"no enable {what}", lambda w=what: enable(w, "")) for what in ("secret", "password")),
        Command("service password-encryption", lambda: setattr(logins, "hidden", True)),
        Command("no service password-encryption", lambda: setattr(logins, "hidden", False)),
        *(Command(f"banner {kind} <line>", lambda text, kind=kind: banner(kind, text)) for kind in BANNERS),
        *(Command(f"no banner {kind}", lambda kind=kind: logins.banners.pop(kind, None) and None) for kind in BANNERS),
        *accounts,
        *(Command(f"line {word} 0", lambda name=word[:3]: lines(name)) for word in ("console", "aux")),
        Command("line vty <vtyline>", lambda n: lines("vty", n, n)),
        Command("line vty <vtyline> <vtyline>", lambda low, last: lines("vty", last, low)),
        Command("no line vty <vtyline>", no_lines), Command("no line vty <vtyline> <vtyline>", no_lines),
        *(Command(f"login on-{word} log", lambda word=word: logins.logged.add(word)) for word in ("success", "failure")),
        *(Command(f"no login on-{word} log", lambda word=word: logins.logged.discard(word)) for word in ("success", "failure")),
        Command("ip domain name <word>", lambda w: setattr(d.resolver, "domain", w.lower())),
        Command("no ip domain name", lambda: setattr(d.resolver, "domain", "")),
        Command("no ip domain-lookup", lambda: None), Command("ip domain-lookup", lambda: None),
    ]
    if d.like != "firewall":
        config += [
            Command("crypto key generate rsa", generate), Command("crypto key generate rsa modulus <number>", generate),
            Command("crypto key generate rsa general-keys modulus <number>", generate),
            Command("crypto key generate rsa general-keys", generate), Command("crypto key zeroize rsa", zeroize),
            Command("ip ssh version <sshversion>", version), Command("no ip ssh version", lambda: version(0)),
            Command("ip ssh authentication-retries <sshtries>", lambda n: setattr(logins, "tries", n)),
            Command("no ip ssh authentication-retries", lambda: setattr(logins, "tries", 3)),
            Command("ip ssh time-out <sshwait>", lambda n: setattr(logins, "patience", n)),
            Command("no ip ssh time-out", lambda: setattr(logins, "patience", 120)),
        ]
    if d.like != "firewall" and d.os == "ios":
        config += [Command("ip scp server enable", lambda: setattr(logins, "scp", True)),
                   Command("no ip scp server enable", lambda: setattr(logins, "scp", False))]
    if d.like not in KEEPERS:
        kinds = [("authentication login", "login"), ("authentication enable", "enable"), ("authorization exec", "exec")]
        if d.like in ("switch", "layer3switch") and d.os == "ios":
            kinds += [("authentication dot1x", "dot1x"), ("authorization network", "network")]
        config += [
            Command("aaa new-model", lambda: model(True)), Command("no aaa new-model", lambda: model(False)),
            *(Command(f"aaa {long} <word> <line>", lambda name, text, w=short: methods(w, name, text))
              for long, short in kinds),
            *(Command(f"no aaa {long} <word>", lambda name, w=short: no_methods(f"{w} {name}"))
              for long, short in kinds),
            *(command for kind in ("radius", "tacacs") for command in (
                Command(f"{kind} server <word>", lambda name, kind=kind: server(kind, name)),
                Command(f"no {kind} server <word>", lambda name, kind=kind: no_server(kind, name)),
                Command(f"{kind}-server host <ip> key <word>", lambda ip, key, kind=kind: host(kind, ip, key)),
                Command(f"no {kind}-server host <ip>", lambda ip, kind=kind: no_server(kind, ip)))),
        ]
    line = [
        *leave, Command("password <word>", password), Command("password 0 <word>", password),
        Command("password 7 <word>", lambda text: password(text, "7")), Command("no password", put(password="")),
        Command("login", lambda: login("line")), Command("login local", lambda: login("local")),
        Command("no login", put(login="")),
        Command("login authentication <word>", lambda name: put(method=name)()),
        Command("no login authentication", put(method="default")),
        Command("authorization exec <word>", lambda name: put(rights=name)()),
        Command("no authorization exec", put(rights="default")),
        Command("transport input <line>", transport), Command("no transport input", lambda: transport("none")),
        Command("transport output <line>", lambda text: None), Command("transport preferred <line>", lambda text: None),
        Command("exec-timeout <seconds0>", timeout), Command("exec-timeout <seconds0> <seconds0>", timeout),
        Command("no exec-timeout", lambda: timeout(0)),
        Command("logging synchronous", put(synchronous=True)), Command("no logging synchronous", put(synchronous=False)),
        Command("privilege level <privilege>", lambda n: put(privilege=n)()),
        Command("no privilege level", put(privilege=1)),
        Command("access-class <word> in", lambda name: put(access=name)()),
        Command("no access-class <word> in", put(access="")), Command("no access-class in", put(access="")),
        Command("ipv6 access-class <word> in", lambda name: put(access6=name)()),
        Command("no ipv6 access-class <word> in", put(access6="")), Command("no ipv6 access-class in", put(access6="")),
        Command("history size <byte>", lambda n: None), Command("length <number>", lambda n: None),
        Command("width <number>", lambda n: None),
    ]

    def change_server(**values: Any) -> None:
        for name, value in values.items():
            setattr(t.voice, name, value)

    servers = [*leave, Command("key <word>", lambda key: change_server(secret=key)),
               Command("key 0 <word>", lambda key: change_server(secret=key)),
               Command("key 7 <word>", lambda key: change_server(secret=reveal(key))),
               Command("address ipv4 <ip>", lambda ip: change_server(address=ip))]
    ported = Command("address ipv4 <ip> auth-port <port> acct-port <port>", lambda ip, a, b: _ports(change_server, ip, a))

    # --- looking, and going elsewhere ------------------------------------------------------------
    everyone = [
        Command("show users", lambda: users(t)), Command("who", lambda: users(t)),
        Command("show privilege", lambda: f"Current privilege level is {t.privilege}"),
        Command("show sessions", lambda: sessions(t)), Command("where", lambda: sessions(t)),
        Command("telnet <word>", lambda name: telnet(t, name)),
        Command("telnet <word> <port>", lambda name, port: telnet(t, name, port)),
        Command("resume", lambda: resume(t)), Command("resume <number>", lambda n: resume(t, n)),
        Command("disconnect", lambda: disconnect(t)), Command("disconnect <number>", lambda n: disconnect(t, n)),
        Command("show line", lambda: line_table(t)),
        *([] if d.like == "firewall" else [
            Command("ssh -l <word> <word>", lambda who, name: ssh(t, who, name)),
            Command("ssh -l <word> -p <port> <word>", lambda who, port, name: ssh(t, who, name, port)),
            Command("show ip ssh", lambda: ip_ssh(d))]),
    ]
    enabled = [
        *everyone, Command("show ssh", lambda: ssh_sessions(d)),
        Command("show crypto key mypubkey rsa", lambda: public_key(d)),
        Command("clear line vty <vtyline>", lambda n: clear_line(t, n)),
        *([] if d.like in KEEPERS else [Command("show aaa servers", lambda: aaa_servers(d))]),
    ]
    out = {"user": everyone, "exec": enabled, "config": config, "line": line}
    if d.like not in KEEPERS:
        out |= {"radiusserver": [*servers, ported], "tacacsserver": servers}
    return out


def _ports(change: "Callable[..., None]", ip: Any, port: int) -> None:
    if port != 1812:
        raise TerminalError("The login servers here listen on port 1812")
    change(address=ip)


# --- going elsewhere ---------------------------------------------------------------------------------
def _reach(t: "CiscoTerminal", name: str, how: str, port: "int | None", user: str = "") -> "tuple[str, RemoteTerminal | str]":
    ip = t._target(name)
    said = "" if how == "ssh" else f"Trying {name if str(ip) == name else f'{name} ({ip})'}"
    said += f", {port} ... " if port not in (None, 23) and said else " ... " if said else ""
    try:
        session = RemoteTerminal(t.device, ip, how, user, port)
        session.reach()
    except SpectreError as exc:
        return said, ("% Connection refused by remote host" if isinstance(exc, TcpRefusedError) else
                      "% Destination unreachable; gateway or host down" if isinstance(exc, NetworkError) else
                      f"[Connection to {name} aborted: error status 0]" if how == "ssh" else
                      "% Connection timed out; remote host not responding")
    return said, session


def telnet(t: "CiscoTerminal", name: str, port: "int | None" = None) -> str:
    said, session = _reach(t, name, "telnet", port)
    if isinstance(session, str):
        return f"{said}\n{session}"
    session.name = name  # type: ignore[attr-defined]
    return f"{said}Open\n" + t._visit(session, f"\n[Connection to {name} closed by foreign host]")


def ssh(t: "CiscoTerminal", user: str, name: str, port: "int | None" = None) -> str:
    _, session = _reach(t, name, "ssh", port, user)
    if isinstance(session, str):
        return session
    session.name = name  # type: ignore[attr-defined]
    left = [3]

    def goodbye() -> str:
        return f"\n[Connection to {name} closed by foreign host]"

    def answer(word: str) -> str:
        try:
            if session.sign_in(word):
                return t._visit(session, goodbye())
        except SpectreError:
            return goodbye()
        left[0] -= 1
        if not left[0]:
            session.close()
            return goodbye()
        t._ask("Password: ", answer, True)
        return ""

    try:
        if session.trust():
            return t._visit(session, goodbye())
    except SpectreError as exc:
        return f"% {exc.message}"
    t._ask("Password: ", answer, True)
    return session.banner.rstrip("\n")


def resume(t: "CiscoTerminal", number: int = 1) -> str:
    if not 1 <= number <= len(t.parked):
        return "% Connection does not exist" if t.parked else "% No current connection"
    t.away = t.parked.pop(number - 1)
    return f"[Resuming connection {number} to {getattr(t.away, 'name', t.away.ip)} ... ]\n"


def disconnect(t: "CiscoTerminal", number: int = 1) -> str:
    if not 1 <= number <= len(t.parked):
        return "% Connection does not exist" if t.parked else "% No current connection"
    session = t.parked.pop(number - 1)
    session.close()
    return f"Closing connection to {getattr(session, 'name', session.ip)}"


def clear_line(t: "CiscoTerminal", number: int) -> str:
    for desk in list(t.device.doors.desks):
        if desk.line.name == f"vty{number}":
            desk.close()
    return "[OK]"


# --- tables ---------------------------------------------------------------------------------------------
def _here(t: "CiscoTerminal") -> "list[tuple[Line, str, str, float]]":
    """The lines in use: this terminal's, and those of everybody who came over the network."""
    out = [(t.line, t.user, "", t.device.clock.now)] if not t.line.remote else []
    return out + [(desk.line, desk.terminal.user if desk.terminal else "", desk.source, desk.since)
                  for desk in sorted(t.device.doors.desks, key=lambda desk: desk.line.number)]


def users(t: "CiscoTerminal") -> str:
    rows = [("", "Line", "User", "Host(s)", "Idle", "Location")]
    for line, user, source, _ in _here(t):
        rows.append(("*" if line is t.line else " ", f"{line.number:>3} {line.name[:3]} {line.name[3:]}", user, "idle",
                     "00:00:00", source))
    return table(rows, (2, 13, 11, 21, 11, 20)) + "\n\n  Interface    User               Mode         Idle     Peer Address"


def sessions(t: "CiscoTerminal") -> str:
    if not t.parked:
        return "% No connections open"
    rows = [("Conn", "Host", "Address", "Byte", "Idle", "Conn Name")]
    rows += [(f"{'*' if n == len(t.parked) else ' '} {n}", getattr(s, "name", s.ip), s.ip, 0, 0, getattr(s, "name", s.ip))
             for n, s in enumerate(t.parked, 1)]
    return table(rows, (5, 20, 20, 6, 6, 20))


def ip_ssh(d: "CiscoDevice") -> str:
    logins = d.logins
    version = {0: "1.99", 1: "1.5", 2: "2.0"}[logins.version]
    if not logins.host_key():
        return (f"SSH Disabled - version {version}\n%Please create RSA keys to enable SSH (and of atleast 768 bits for SSH v2)."
                f"\nAuthentication timeout: {logins.patience} secs; Authentication retries: {logins.tries}")
    return (f"SSH Enabled - version {version}\nAuthentication timeout: {logins.patience} secs; Authentication retries: {logins.tries}\n"
            "Encryption Algorithms:aes128-ctr\nMAC Algorithms:hmac-sha2-256\nKEX Algorithms:curve25519-sha256")


def ssh_sessions(d: "CiscoDevice") -> str:
    found = [desk for desk in d.doors.desks if desk.how == "ssh"]
    if not found:
        return "%No SSHv2 server connections running.\n%No SSHv1 server connections running."
    rows = [("Connection", "Version", "Mode", "Encryption", "Hmac", "State", "Username")]
    for desk in found:
        user = desk.wire.user  # type: ignore[union-attr]
        rows += [(desk.line.number - 2, "2.0", way, "aes128-ctr", "hmac-sha2-256", "Session started", user) for way in ("IN", "OUT")]
    return table(rows, (12, 8, 5, 12, 15, 22, 12)) + "\n%No SSHv1 server connections running."


def line_table(t: "CiscoTerminal") -> str:
    here = {line.name for line, *_ in _here(t)}
    rows = [("  ", "Tty", "Typ", "Tx/Rx", "A", "Modem", "Roty", "AccO", "AccI", "Uses", "Noise", "Overruns", "Int")]
    for line in t.device.logins.lines.values():
        rows.append(("*" if line.name in here else " ", line.number, {"con": "CTY", "aux": "AUX", "vty": "VTY"}[line.name[:3]],
                     "9600/9600" if line.name == "aux0" else "", "-", "-", "-", "-", line.access or "-", 0, 0, "0/0", "-"))
    return table(rows, (2, 6, 5, 11, 3, 7, 6, 6, 6, 7, 8, 11, 4))


def public_key(d: "CiscoDevice") -> str:
    key = d.logins.key
    if not key:
        return ""
    data = key.blob.hex().upper()
    rows = [" ".join(data[i:i + 64][j:j + 8] for j in range(0, 64, 8)).rstrip() for i in range(0, len(data), 64)]
    return "\n".join([f"Key name: {d.hostname}.{d.resolver.domain or 'example.com'}", "Key type: RSA KEYS",
                      " Storage Device: not specified", " Usage: General Purpose Key", " Key is not exportable.", " Key Data:",
                      *("  " + row for row in rows)])


def aaa_servers(d: "CiscoDevice") -> str:
    out = []
    for kind, port in (("radius", 1812), ("tacacs", 49)):
        for n, (name, s) in enumerate(getattr(d.logins, kind).items(), 1):
            out.append(f"{kind.upper()}: id {n}, name {name}, host {s.address or 'not set'}, auth-port {port}")
    return "\n".join(out)


# --- the running configuration --------------------------------------------------------------------------------
def running(d: "CiscoDevice") -> "list[str]":
    """Everything that comes near the top."""
    logins = d.logins

    def word(password: str) -> str:
        return f"7 {hide(password)}" if logins.hidden else f"0 {password}"

    out = ["service password-encryption"] if logins.hidden else []
    out += [f"enable secret 5 {logins.secret}"] if logins.secret else []
    if logins.password:
        out.append("enable password " + (word(logins.password) if logins.hidden else logins.password))
    if logins.aaa:
        out += ["!", "aaa new-model"]
        long = {"login": "authentication login", "enable": "authentication enable", "exec": "authorization exec",
                "dot1x": "authentication dot1x", "network": "authorization network"}
        for key, methods in logins.lists.items():
            what, _, name = key.partition(" ")
            out.append(f"aaa {long[what]} {name} {' '.join(methods)}")
    for name in logins.names:
        level = logins.privileges.get(name, 1)
        text = f"username {name}" + (f" privilege {level}" if level != 1 else "")
        out.append(text + (f" secret 5 {logins.secrets[name]}" if name in logins.secrets else
                           f" password {word(d.users[name])}" if name in d.users else ""))
    if d.like not in KEEPERS:
        for kind in ("radius", "tacacs"):
            for name, server in getattr(logins, kind).items():
                out += ["!", f"{kind} server {name}"]
                if server.address:
                    out.append(f" address ipv4 {server.address}" + (" auth-port 1812 acct-port 1813" if kind == "radius" else ""))
                out += [f" key {server.secret}"] if server.secret else []
    out += [f"login on-{word} log" for word in ("failure", "success") if word in logins.logged]
    out += ["ip scp server enable"] if logins.scp else []
    out += [f"ip ssh version {logins.version}"] if logins.version else []
    out += [f"ip ssh time-out {logins.patience}"] if logins.patience != 120 else []
    out += [f"ip ssh authentication-retries {logins.tries}"] if logins.tries != 3 else []
    return out


def running_end(d: "CiscoDevice", always: bool = False) -> "list[str]":
    """Banners and lines, which come last."""
    logins, out = d.logins, []
    for kind, text in logins.banners.items():
        out += [f"banner {kind} ^C", *text.split("\n"), "^C"]
    usual = type(logins)(d).lines
    groups: "list[list[Line]]" = []
    for line in logins.lines.values():
        if groups and line.remote and groups[-1][0].remote and line.same(groups[-1][0]) and line.name != "vty5":
            groups[-1].append(line)
        else:
            groups.append([line])
    for group in groups:
        first = group[0]
        if not always and first.name in usual and first.same(usual[first.name]) \
                and all(line.name in usual for line in group):
            continue
        number = first.name[3:] + (f" {group[-1].name[3:]}" if len(group) > 1 else "")
        out += [f"line {first.name[:3]} {number}", *(" " + text for text in _line(d, first, usual[first.name if not first.remote else "vty0"]))]
    return ["!", *out] if out else []


def _line(d: "CiscoDevice", line: Line, usual: Line) -> "list[str]":
    logins, out = d.logins, []
    if line.timeout != 600:
        out.append(f"exec-timeout {line.timeout // 60} {line.timeout % 60}")
    if line.privilege != 1:
        out.append(f"privilege level {line.privilege}")
    if line.password:
        out.append(f"password 7 {hide(line.password)}" if logins.hidden else f"password {line.password}")
    if line.access:
        out.append(f"access-class {line.access} in")
    if line.access6:
        out.append(f"ipv6 access-class {line.access6} in")
    out += ["logging synchronous"] if line.synchronous else []
    if line.rights != "default":
        out.append(f"authorization exec {line.rights}")
    if line.method != "default":
        out.append(f"login authentication {line.method}")
    if line.remote or line.login or usual.login:
        out.append({"line": "login", "local": "login local", "": "no login"}[line.login])
    if line.transport != usual.transport and line.remote:
        out.append("transport input " + (" ".join(sorted(line.transport, reverse=True)) or "none"))
    return out
