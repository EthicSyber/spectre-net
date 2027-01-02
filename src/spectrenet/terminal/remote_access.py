"""ssh, telnet and what goes with them on Linux and Windows computers."""
from __future__ import annotations

from base64 import b64decode, b64encode
from typing import TYPE_CHECKING, Any, Callable

from ..errors import NameNotFoundError, SignInError, SpectreError, TerminalError, DnsError
from ..key_files import private_file, read_private
from ..keys import Ed25519, Reader, fingerprint, kind_of
from ..remote import RemoteTerminal, why
from .copying import CopyCommands

if TYPE_CHECKING:
    from .host import HostTerminal


class RemoteCommands:
    def __init__(self, terminal: "HostTerminal") -> None:
        self.t, self.d = terminal, terminal.device
        self._given: "list[str]" = []  # key files named with -i
        self._eager = False  # believe a host that is new

    def commands(self) -> "dict[str, tuple[Callable[[list[str]], str], str]]":
        return {
            "ssh": (self.ssh, "use another device (ssh USER@HOST), or run one command there (ssh USER@HOST COMMAND)"),
            "telnet": (self.telnet, "the old way, without secrets (telnet HOST [PORT])"),
            "ssh-keygen": (self.keygen, "make a key to sign in with, or forget a host (ssh-keygen -R HOST)"),
            "ssh-copy-id": (self.copy_id, "let your key in on another computer (ssh-copy-id USER@HOST)"),
            **CopyCommands(self).commands(),
        }

    @property
    def home(self) -> str:
        return f"{self.t.account.home}/.ssh"

    @property
    def known(self) -> str:
        return f"{self.home}/known_hosts"

    @property
    def own(self) -> str:
        return f"{self.home}/id_ed25519"

    def _file(self, path: str) -> str:
        try:
            return self.t.disk.read(path)
        except SpectreError:
            return ""

    def _write(self, path: str, content: str, mode: int = 0o600) -> None:
        disk = self.t.disk
        if not disk.is_folder(self.home):
            disk.make_folder(self.home)
            disk.own(self.home, mode=0o700)
        new = not disk.exists(path)
        disk.write(path, content)
        if new:
            disk.own(path, mode=mode)

    # --- ssh ------------------------------------------------------------------------------
    def _where(self, args: "list[str]") -> "tuple[str, str, int, list[str]]":
        user, port, rest = "", 22, list(args)
        self._given, self._eager = [], False
        while rest and rest[0].startswith("-"):
            flag = rest.pop(0)
            if flag[:2] in ("-p", "-l", "-o", "-i"):
                if len(flag) == 2 and not rest:
                    raise TerminalError(f"option requires an argument -- '{flag[1]}'")
                value = flag[2:] or rest.pop(0)
                if flag[1] == "l":
                    user = value
                elif flag[1] == "i":
                    self._given.append(value)
                elif flag[1] == "o" and value.replace(" ", "=").lower() in ("stricthostkeychecking=no", "stricthostkeychecking=accept-new"):
                    self._eager = True
                elif flag[1] == "p":
                    if not value.isdigit() or not 0 < int(value) < 65536:
                        raise TerminalError(f"Bad port '{value}'")
                    port = int(value)
        if not rest:
            raise TerminalError("use: ssh [-p PORT] [USER@]HOST [COMMAND]")
        name, at, host = rest.pop(0).rpartition("@")
        return user or name or self.t.account.name, host, port, rest

    def _open(self, args: "list[str]", command: "str | None" = None, subsystem: str = "",
              ) -> "tuple[RemoteTerminal, str]":
        user, host, port, rest = self._where(args)
        try:
            ip = self.d.resolve(host)
        except (NameNotFoundError, DnsError):
            raise TerminalError(f"Could not resolve hostname {host}: Name or service not known") from None
        session = None
        try:
            session = RemoteTerminal(self.d, ip, "ssh", user, port, command or " ".join(rest) or None,
                                     subsystem=subsystem)
            session.reach()
        except SpectreError as exc:
            if session and session.conn.their_first >= 0:
                raise SignInError(self._said(exc, session)) from None
            raise TerminalError(f"connect to host {host} port {port}: {why(exc)}") from None
        return session, host

    @staticmethod
    def _said(error: SpectreError, session: RemoteTerminal) -> str:
        text = error.message
        return f"Unable to negotiate with {session.ip} port {session.port}: {text}" if text.startswith("no matching") else text

    def ssh(self, args: "list[str]", command: "str | None" = None, then: "Callable[[str], str] | None" = None,
            use: "Callable[[RemoteTerminal], str] | None" = None, subsystem: str = "") -> str:
        """``then`` gets what a command says, and ``use`` the session itself."""
        try:
            session, host = self._open(args, command, subsystem)
        except SignInError as exc:
            return exc.message
        t, blob = self.t, session.host_key
        place = host if session.port == 22 else f"[{host}]:{session.port}"
        entry = f"{Reader(blob).text().decode()} {b64encode(blob).decode()}"
        known = [row.split(None, 1)[1] for row in self._file(self.known).splitlines() if row.split()[:1] == [place]]
        if entry in known:
            return self._trusted(session, host, then, use)
        if known:
            session.close()
            line = [row.split()[0] for row in self._file(self.known).splitlines()].index(place) + 1
            return ("@" * 59 + "\n@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\n" + "@" * 59
                    + "\nSomebody may be listening in, or the host was given a new key.\n"
                    f"The fingerprint for the {session.key_kind} key sent by the remote host is\n{session.fingerprint}.\n"
                    f"Offending key in {self.t.shown(self.known)}:{line}\n  remove with:\n  ssh-keygen -R \"{place}\"\n"
                    "Host key verification failed.")

        def answer(word: str) -> str:
            word = word.strip()
            if word.lower() == "yes" or word == session.fingerprint:
                self._write(self.known, self._file(self.known) + f"{place} {entry}\n")
                said = f"Warning: Permanently added '{place}' ({session.key_kind}) to the list of known hosts."
                more = self._trusted(session, host, then, use)
                return said + ("\n" + more if more else "")
            if word.lower() == "no":
                session.close()
                return "Host key verification failed."
            t._ask("Please type 'yes', 'no' or the fingerprint: ", answer)
            return ""

        if self._eager:
            return answer("yes")
        t._ask("Are you sure you want to continue connecting (yes/no/[fingerprint])? ", answer)
        return (f"The authenticity of host '{host} ({session.ip})' can't be established.\n"
                f"{session.key_kind} key fingerprint is {session.fingerprint}.\nThis key is not known by any other names.")

    def _trusted(self, session: RemoteTerminal, host: str, then: "Callable[[str], str] | None",
                 use: "Callable[[RemoteTerminal], str] | None" = None) -> str:
        t, tries, who = self.t, [3], f"{session.user}@{host}"

        def inside() -> str:
            if use:
                return use(session)
            if session.wire.command is not None:  # type: ignore[union-attr]
                session.finish()
                out = session.read()
                session.close()
                return then(out) if then else out
            return t._visit(session, f"Connection to {host} closed.")

        def answer(password: str) -> str:
            tries[0] -= 1
            try:
                if session.sign_in(password):
                    return inside()
            except SpectreError:
                tries[0] = 0
            if not tries[0]:
                session.close()
                return f"{who}: Permission denied ({','.join(session._ways)})."
            t._ask(f"{who}'s password: ", answer, True)
            return "Permission denied, please try again."

        try:
            good = session.trust()
            keys, warned = self._keys()
            for key in keys:
                good = good or session.prove(key)
        except SpectreError as exc:
            return exc.message
        said = "\n".join(filter(None, (*warned, session.banner.rstrip("\n"))))
        if good:
            return "\n".join(p for p in (said, inside()) if p)
        if "password" not in session._ways:
            session.close()
            return "\n".join(filter(None, (said, f"{who}: Permission denied ({','.join(session._ways)}).")))
        t._ask(f"{who}'s password: ", answer, True)
        return said

    def _keys(self) -> "tuple[list[Any], list[str]]":
        """The keys to try, and what there is to say about those that are no good."""
        keys, said = [], []
        for name in self._given or [self.own]:
            try:
                content, entry = self.t.disk.read(name), self.t.disk.entry(name)
            except SpectreError as exc:
                if self._given:
                    said.append(f"Warning: Identity file {name} not accessible: {exc.message.rpartition(': ')[2]}.")
                continue
            if entry.mode & 0o077 and not self.t.windows and self._given:
                said.append("@" * 59 + "\n@         WARNING: UNPROTECTED PRIVATE KEY FILE!          @\n" + "@" * 59 +
                            f"\nPermissions 0{entry.mode:o} for '{name}' are too open.\nIt is required that your private key files are NOT accessible by "
                            f"others.\nThis private key will be ignored.\nLoad key \"{name}\": bad permissions")
                continue
            try:
                keys.append(read_private(content))
            except SpectreError:
                said.append(f'Load key "{name}": error in libcrypto')
        return keys, said

    def keygen(self, args: "list[str]") -> str:
        if "-R" in args:
            name = args[args.index("-R") + 1:][:1]
            rows = self._file(self.known).splitlines()
            left = [row for row in rows if row.split()[:1] != name]
            if not name or len(left) == len(rows):
                return f"Host {(name or [''])[0]} not found in {self.t.shown(self.known)}"
            self._write(self.known, "".join(row + "\n" for row in left))
            return f"# Host {name[0]} found: line {rows.index(next(r for r in rows if r not in left)) + 1}\n{self.t.shown(self.known)} updated."
        if "-l" in args:
            blob = b64decode((self._file(self.own + ".pub").split() + ["", ""])[1])
            return f"256 {fingerprint(blob)} {self.t.account.name}@{self.d.hostname} ({kind_of(blob)})" if blob else f"{self.t.shown(self.own)}.pub: No such file or directory"
        if "-t" in args and args[args.index("-t") + 1:][:1] != ["ed25519"]:
            raise TerminalError("only ed25519 keys can be made here: ssh-keygen -t ed25519")

        def make() -> str:
            key, note = Ed25519(self.d.clock.random.randbytes(32)), f"{self.t.account.name}@{self.d.hostname}"
            self._write(self.own, private_file(key, note))
            self._write(self.own + ".pub", f"ssh-ed25519 {b64encode(key.blob).decode()} {note}\n", 0o644)
            return (f"Your identification has been saved in {self.t.shown(self.own)}\nYour public key has been saved in {self.t.shown(self.own)}.pub\n"
                    f"The key fingerprint is:\n{fingerprint(key.blob)} {note}")

        if self._file(self.own):
            self.t._ask("Overwrite (y/n)? ", lambda word: make() if word.strip().lower() in ("y", "yes") else "")
            return f"Generating public/private ed25519 key pair.\n{self.t.shown(self.own)} already exists."
        return "Generating public/private ed25519 key pair.\n" + make()

    def copy_id(self, args: "list[str]") -> str:
        own = self._file(self.own + ".pub").strip()
        if not own:
            raise TerminalError("ERROR: No identities found. Make a key first: ssh-keygen")
        return self.ssh(args, f"mkdir -p ~/.ssh && chmod 700 ~/.ssh && echo {own} >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys", lambda out: out or "Number of key(s) added: 1")

    # --- telnet -----------------------------------------------------------------------------
    def telnet(self, args: "list[str]") -> str:
        if not 1 <= len(args) <= 2 or len(args) == 2 and not args[1].isdigit():
            raise TerminalError("use: telnet HOST [PORT]")
        host, port, windows = args[0], int((args[1:] or ["23"])[0]), self.t.windows
        try:
            ip = self.d.resolve(host)
        except (NameNotFoundError, DnsError):
            raise TerminalError(f"could not resolve {host}: Name or service not known") from None
        try:
            session = RemoteTerminal(self.d, ip, "telnet", port=port)
            session.reach()
        except SpectreError as exc:
            if windows:
                return f"Connecting To {host}...Could not open connection to the host, on port {port}: Connect failed"
            return f"Trying {ip}...\ntelnet: Unable to connect to remote host: {why(exc)}"
        out = self.t._visit(session, "\nConnection to host lost." if windows else "Connection closed by foreign host.")
        return out if windows else f"Trying {ip}...\nConnected to {host}.\nEscape character is '^]'." + f"\n{out}" * bool(out)
