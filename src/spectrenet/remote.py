"""Using a device from another one: Telnet and SSH sessions, seen from both ends.

What is typed and shown goes over the network as real packets. A command on the far side may take simulated time
itself (a ping, or another login further on), so it cannot run in the middle of delivering a packet. It is put
aside as a job, and ``pump`` runs the clock and the jobs by turns until there is an answer.
"""
from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any, Callable

from .addresses import IP
from .errors import SignInError, SpectreError, TcpResetError, TcpTimeoutError
from .keys import fingerprint, kind_of
from .logins import Answer, Line
from .packets import TCP, IPv4, IPv6, TcpSegment
from .sftp import ScpSink, ScpSource, SftpServer, Step, gather, look
from .ssh import SSH_PORT, SshClient, SshServer
from .telnet import TELNET_PORT, Telnet

if TYPE_CHECKING:
    from .devices import Device
    from .network import Network
    from .tcp import TcpConnection

QUIET = 0.5  # seconds without news after which a stranger is thought to have finished talking
PATIENCE = 120.0
SCP = re.compile(r"scp((?: -[a-z]+)* -[a-z]*[tf][a-z]*(?: -[a-z]+)*)(?: --)? (.+)")
PORTS = {"telnet": TELNET_PORT, "ssh": SSH_PORT}


def pump(net: "Network", ready: "Callable[[], Any]", seconds: "float | None" = None) -> bool:
    """Let time pass until ``ready()``. False when nothing is left to wait for."""
    end = None if seconds is None else net.now + seconds
    while not ready():
        if net.jobs:
            net.jobs.popleft().work()
            continue
        if end is not None and net.now > end - 1e-9:  # the clock counts whole nanoseconds
            return False
        net.clock.run(None if end is None else end - net.now, until=lambda: net.jobs or ready())
        if end is None and not net.jobs and not ready():
            return False
    return True


# --- the far side ------------------------------------------------------------------------------
class Doors:
    """Opens and closes a device's Telnet and SSH ports as its configuration says."""

    def __init__(self, device: "Device") -> None:
        self.device = device
        self.desks: list[Desk] = []

    def sync(self) -> None:
        tcp, logins = self.device.stack.tcp, self.device.logins
        for how, port in PORTS.items():
            wanted = any(how in line.transport for line in logins.lines.values() if line.remote) \
                and (how != "ssh" or logins.host_key() is not None)
            here = tcp.listeners.get(port)
            if wanted and here is None:
                tcp.listen(port, lambda conn, how=how: self._knock(conn, how))
                tcp.guards[port] = lambda ip, how=how: self._line(how, ip) is not None
            elif not wanted and port in tcp.guards:
                tcp.unlisten(port)

    def _line(self, how: str, ip: IP) -> "Line | None":
        """The first free line that lets this address in this way."""
        admits = getattr(self.device, "admits", None)
        if admits and not admits(how, ip):
            return None
        taken = {desk.line.name for desk in self.desks}
        for line in self.device.logins.lines.values():
            if line.remote and how in line.transport and line.name not in taken and self._allowed(line, ip):
                return line
        return None

    def _allowed(self, line: Line, ip: IP) -> bool:
        if ip.version == 6:
            six = getattr(self.device, "access_lists6", {}).get(line.access6)
            probe = TcpSegment(40000, 22, 0, 0, TcpSegment.SYN, 0).encode(ip, ip)
            return six is None or six.decide(IPv6(ip, ip, TCP, probe))[0]
        lists = getattr(self.device, "access_lists", {})
        if not line.access or line.access not in lists:
            return True
        here = next((i.ip for i in self.device.stack.interfaces if i.ip), ip)
        probe = TcpSegment(40000, 22, 0, 0, TcpSegment.SYN, 0).encode(ip, here)
        return bool(lists[line.access].permits(IPv4(ip, here, TCP, probe)))

    def _knock(self, conn: "TcpConnection", how: str) -> None:
        line = self._line(how, conn.remote[0])
        if line is None:
            conn.abort()
        else:
            self.desks.append(Desk(self, conn, how, line))


def _takes_passwords(device: Any) -> bool:
    """What PasswordAuthentication says in the settings of a computer's SSH server. The first file that says something counts."""
    if device.kind != "pc" or not device._files:
        return True
    own = device.files.own.data
    for name in [*sorted(n for n in own if re.fullmatch(r"/etc/ssh/sshd_config\.d/[^/]+\.conf", n)), "/etc/ssh/sshd_config"]:
        found = re.search(rb"(?im)^[ \t]*PasswordAuthentication[ \t]+(\w+)", own.get(name, b""))
        if found:
            return found[1].lower() != b"no"
    return True


class Desk:
    """One visitor from the network. What they type ends up in a terminal here."""

    def __init__(self, doors: Doors, conn: "TcpConnection", how: str, line: Line) -> None:
        self.doors, self.device, self.conn, self.how, self.line = doors, doors.device, conn, how, line
        self.net: "Network" = self.device.network  # type: ignore[assignment]
        self.source = str(conn.remote[0])
        self.since = self.net.now
        self.terminal: Any = None
        self.closed = False
        self._working = False
        self._queue: "list[Callable[[], None]]" = []
        self._typed, self._last = "", ""
        self._escape = False
        self._timer: Any = None
        self._limit: Any = None
        self._command: "str | None" = None
        conn.on_close = lambda _: self.close()
        self.wire: "Telnet | SshServer"
        if how == "ssh":
            logins = self.device.logins
            self.wire = SshServer(self._send, self.net.clock.random, logins.host_key(), logins.tries,  # type: ignore[arg-type]
                                  logins.banners.get("login", ""))
            self.wire.on_login = lambda *login: self._later(lambda: self._judge(*login))
            self.wire.on_allowed = lambda user, blob: logins.allows(user, blob)
            if logins.keys or not self.device.forwarding and self.device.kind == "pc":
                self.wire.methods = "publickey,password" if _takes_passwords(self.device) else "publickey"
            self.wire.on_shell = self._shell
            self.wire.on_subsystem = self._subsystem
            self.wire.on_eof = lambda: self._later(self._no_more)
            self.wire.on_end = lambda _: self.close()
        else:
            self.wire = Telnet(self._send, server=True)
        self.wire.on_data = self._typing
        conn.on_data = lambda _, data: self.wire.receive(data)
        if how == "ssh":
            self._limit = self.device.clock.after(self.device.logins.patience, self._late, background=True)
        self.wire.start()
        if how == "telnet":
            self._greet(None, None)
        self._wind()

    def _send(self, data: bytes) -> None:
        try:
            self.conn.send(data)
        except SpectreError:
            self.close()

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        for timer in (self._timer, self._limit):
            if timer:
                timer.cancel()
        self.doors.desks.remove(self) if self in self.doors.desks else None
        self._queue.clear()
        if self.terminal:
            self.terminal.close()
        if isinstance(self.wire, SshServer):
            self.wire.stop()
        self.conn.close()

    def _late(self) -> None:
        if isinstance(self.wire, SshServer) and not self.wire.inside:
            self.close()

    def _wind(self) -> None:
        """Start counting again until this line is closed for being idle."""
        if self._timer:
            self._timer.cancel()
        if self.line.timeout and not self.closed:
            self._timer = self.device.clock.after(self.line.timeout, self.close, background=True)

    # --- jobs ------------------------------------------------------------------------
    @property
    def busy(self) -> bool:
        return self._working or bool(self._queue)

    def _later(self, job: "Callable[[], None]") -> None:
        self._queue.append(job)
        if not self._working and len(self._queue) == 1:
            self.net.jobs.append(self)

    def work(self) -> None:
        """Do one job. Never called while the clock is running."""
        if self._working or not self._queue:
            return
        self._working = True
        try:
            self._queue.pop(0)()
        finally:
            self._working = False
            if self._queue:
                self.net.jobs.append(self)

    # --- signing in ----------------------------------------------------------------------
    def _judge(self, user: str, how: str, proof: Any) -> None:
        from .aaa import decide, note
        good = Answer(True, self.device.logins.level(user), "key") if how == "key" else \
            decide(self.device, self.line, user, proof, self.source, how="ssh")
        note(self.device, good, user, self.source, self.line, "ssh")
        if self.closed:
            return
        self._answer = good
        self.wire.welcome() if good.ok else self.wire.refuse()  # type: ignore[union-attr]

    def _shell(self, command: "str | None") -> None:
        self._command = command
        copy = SCP.fullmatch(command or "")
        if copy and "scp" in self.device.copies:
            self._scp(copy)
        elif command is None:
            self._greet(self.wire.user, self._answer)  # type: ignore[union-attr]
        else:
            self._later(self._once)

    def _subsystem(self, name: str) -> bool:
        if name not in self.device.copies:
            return False
        self._command = name
        self._feed(SftpServer(self.wire.data, self._files(), self._copied))  # type: ignore[union-attr]
        self.wire.on_eof = lambda: self._done_copying(0)
        return True

    def _files(self) -> Any:
        """The files of this device, as the one who signed in may use them."""
        if not self.device.kind_of_computer:
            return self.device.shelf.seen_by(self.wire.user if self.wire else "")
        system = self.device.system  # type: ignore[attr-defined]
        account = system.account(self.wire.user)  # type: ignore[union-attr]
        system.make_home(account)
        return self.device.files.as_user(account)

    def _feed(self, end: "SftpServer | ScpSource | ScpSink") -> None:
        """What comes in belongs to a copy, and is not typed."""
        def came(data: bytes) -> None:
            self._wind()
            end.receive(data)
        self.wire.on_data = came

    def _copied(self, what: str, path: str, size: int) -> None:
        self.device.emit("copy.stored" if what == "stored" else "copy.read", file=path, bytes=size, client=self.conn.remote[0],
                         user=self.wire.user)  # type: ignore[union-attr]

    def _done_copying(self, code: int) -> None:
        if not self.closed:
            self.wire.status(code)  # type: ignore[union-attr]
            self.wire.finish()  # type: ignore[union-attr]

    def _scp(self, wish: "re.Match[str]") -> None:
        """The older way: the other side starts "scp -t" or "scp -f" here."""
        flags, path, files, wire = wish[1], wish[2].strip().strip("'\""), self._files(), self.wire
        path = files.at(path)
        if "sftp" not in self.device.copies and self._answer.privilege < 15:
            wire.data(b"\1Privilege denied.\n")
            self._done_copying(1)
        elif "f" in flags:
            def found(steps: "list[Step] | None", error: "SpectreError | None") -> None:
                for step in steps or ():
                    if step.data is not None:
                        self._copied("read", step.name, len(step.data))
                source = ScpSource(wire.data, steps or [], lambda problem: self._done_copying(int(bool(problem or error))),
                                   [f"scp: {error.message}"] if error else [])
                self._feed(source)
            gather(files, path, "r" in flags, found)
        else:
            self._scp_in(path, files, "d" in flags)

    def _scp_in(self, path: str, files: Any, folder: bool) -> None:
        wire = self.wire
        top = [path, False]  # where things go, and whether that is a folder that was there before

        def store(names: "tuple[str, ...]", data: "bytes | None", told: "Callable[[str], None]") -> None:
            place = "/".join((str(top[0]), *(names if top[1] else names[1:])))

            def done(_: Any, error: "SpectreError | None") -> None:
                if not error and data is not None:
                    self._copied("stored", place, len(data))
                told(error.message if error else "")

            def there(entry: Any, _: "SpectreError | None") -> None:
                done(None, None) if entry and entry.folder else files.make_folder(place, done)

            if data is None:
                look(files, place, there)
            else:
                self._later(lambda: files.write(place, data, done))

        sink = ScpSink(wire.data, store)

        def begin(entry: Any, _: "SpectreError | None") -> None:
            top[1] = bool(entry and entry.folder)
            if top[1] and path == "/":
                top[0] = ""
            sink.start("" if top[1] or not folder else f"{path}: Not a directory")
        self._feed(sink)
        wire.on_eof = lambda: self._done_copying(0)
        look(files, path, begin)

    def _greet(self, user: "str | None", answer: "Answer | None") -> None:
        self.terminal = self.device.terminal()  # type: ignore[attr-defined]
        said = self.terminal.arrive(self.line, self.source, self.how, user, answer)
        self._print(said)

    def _no_more(self) -> None:
        """They will not type anything else. A single command does not need them to."""
        if self._command is None and self.terminal and not self.closed:
            self.wire.finish()  # type: ignore[union-attr]

    def _once(self) -> None:
        """Do a single command and hang up: "ssh HOST COMMAND"."""
        self.terminal = self.device.terminal()  # type: ignore[attr-defined]
        self.terminal.arrive(self.line, self.source, self.how, self.wire.user, self._answer)  # type: ignore[union-attr]
        out = self.terminal.execute(self._command)
        if not self.closed:
            self.wire.data((out + "\n" * bool(out)).encode())
            self.wire.status(0)  # type: ignore[union-attr]
            self.wire.finish()  # type: ignore[union-attr]

    # --- the screen ------------------------------------------------------------------------
    def show(self, text: str) -> None:
        if not self.closed and text:
            self.wire.data(text.replace("\n", "\r\n").encode())

    def _print(self, out: str) -> None:
        if self.terminal.closed:
            self.show(out + "\n" * bool(out))
            if isinstance(self.wire, SshServer):
                self.wire.status(0)
                self.wire.finish()
            else:
                self.conn.close()
        else:
            self.show(out + "\n" * bool(out) + self.terminal.prompt)

    def _typing(self, data: bytes) -> None:
        self._wind()
        if self._command is not None or self.terminal is None:
            return
        skip = ""
        for sign in re.findall(r"\x1b\[[0-9;]*[A-Za-z~]|\x1bO.|.", data.decode("utf-8", "replace"), re.S):
            if sign in ("\n", "\0") and self._last == "\r":
                self._last = skip
                continue
            self._last = sign
            self._sign(sign)

    def _echo(self, text: str) -> None:
        if not self.terminal.hidden:
            self.show(text)

    def _sign(self, sign: str) -> None:
        line = self._typed
        if self._escape and sign == "x":
            self._typed, self._escape = "", False
            self.show("\n")
            self._later(lambda: self._line_done("\x1ex"))
        elif sign in "\r\n":
            self._typed = ""
            self.show("\n")
            self._later(lambda: self._line_done(line))
        elif sign in "\b\x7f":
            if line:
                self._typed = line[:-1]
                self._echo("\b \b")
        elif sign == "\x15":
            self._typed = ""
            self._echo("\b \b" * len(line))
        elif sign == "\x03":
            self._typed = ""
            self.show("\n")
            self._later(lambda: self._print(""))
        elif sign in "\x04\x1a":
            word = self.terminal.keys.get(sign, "")
            if word and not line:
                self.show(word + "\n")
                self._later(lambda: self._line_done(word))
        elif sign == "\x1e":  # Ctrl+Shift+6, which wants an x after it
            self._escape = True
        elif sign in ("\x1b[A", "\x1bOA"):
            if self.terminal.history and not self.terminal.hidden:
                self._echo("\b \b" * len(line))
                self._typed = self.terminal.history[-1]
                self._echo(self._typed)
        elif sign == "?" and self.terminal.quick_help and not self.terminal.hidden:
            self.show("?\n")
            self._later(lambda: self._help(line))
        elif sign.isprintable() and len(sign) == 1 and len(line) < 4000:
            self._typed += sign
            self._echo(sign)

    def _line_done(self, line: str) -> None:
        out = self.terminal.execute(line)
        if not self.closed:
            self._print(out)

    def _help(self, line: str) -> None:
        out = self.terminal.execute(line + "?")
        self.show(out + "\n" * bool(out) + self.terminal.prompt + self._typed)


# --- the near side ----------------------------------------------------------------------------------
class RemoteTerminal:
    """A session on another device. ``execute`` sends a line there and returns what comes back.

    ``pc.ssh("10.0.0.1", "admin", "secret")`` and ``pc.telnet("10.0.0.1")`` make one. ``error`` says why it ended,
    if something went wrong.
    """

    def __init__(self, device: "Device", ip: IP, how: str, user: str = "", port: "int | None" = None,
                 command: "str | None" = None, source: "IP | None" = None, subsystem: str = "") -> None:
        self.device, self.ip, self.how, self.user = device, ip, how, user
        self.net: "Network" = device.network  # type: ignore[assignment]
        self.error: "SpectreError | None" = None
        self.host_key = b""
        self.banner = self.greeting = ""
        self._over = False
        self._stage = "connecting"
        self._ways: "list[str]" = []
        self._text = ""  # shown, and not yet taken
        self._line = ""  # the last line, which has no end yet
        self._heard = 0  # bytes that came in
        self._peer: "Desk | None" = None
        self.port = port or PORTS[how]
        self.wire: "Telnet | SshClient"
        conn = self.conn = device.stack.tcp.connect(ip, self.port, src=source)
        if how == "ssh":
            wire = self.wire = SshClient(self._send, device.clock.random, user)
            wire.command, wire.subsystem = command, subsystem
            wire.on_key = self._key
            wire.on_ask = self._ask
            wire.on_inside = lambda: self._go("inside")
            wire.on_banner = lambda said: setattr(self, "banner", self.banner + said)
            wire.on_end = self._end
        else:
            self.wire = Telnet(self._send, server=False)
        self.wire.on_data = self._show
        conn.on_data = lambda _, data: self._receive(data)
        conn.on_connect = lambda _: self._connected()
        conn.on_close = lambda _: self._hung_up()

    # --- what happens on the wire ----------------------------------------------------------
    def _connected(self) -> None:
        if isinstance(self.wire, SshClient):
            self.wire.start()
        else:
            self._go("inside")

    def _receive(self, data: bytes) -> None:
        self._heard += len(data)
        self.wire.receive(data)

    def _send(self, data: bytes) -> None:
        try:
            self.conn.send(data)
        except SpectreError as exc:
            self.error = self.error or exc

    def _go(self, stage: str) -> None:
        self._stage = stage

    def _key(self, blob: bytes) -> None:
        self.host_key = blob
        self._go("key")

    def _ask(self, ways: "list[str]") -> None:
        self._ways = ways
        self._go("ask")

    def _end(self, error: "SpectreError | None") -> None:
        if not self._over:
            self._over, self.error = True, self.error or error
            self.conn.close()

    def _hung_up(self) -> None:
        if not self._over:
            self._over, self.error = True, self.error or self.conn.error
            self.conn.close()

    def _show(self, data: bytes) -> None:
        for sign in re.sub(r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|.)", "", data.decode("utf-8", "replace")):
            if sign == "\b":
                self._line = self._line[:-1]
            elif sign == "\n":
                self._text, self._line = self._text + self._line + "\n", ""
            elif sign not in "\r\0\x07":
                self._line += sign

    # --- waiting ------------------------------------------------------------------------------
    def _settled(self) -> bool:
        """Whether everything that was said has been heard and answered."""
        conn, peer = self.conn, self._peer
        if self._over:
            return True
        if conn._out or conn._unacked:
            return False
        if not peer:
            return True
        if peer.conn.state in ("CLOSED", "TIME_WAIT"):
            return True
        return not (peer.closed or peer.busy or peer.conn._out or peer.conn._unacked)

    def wait(self, stages: "tuple[str, ...]" = ()) -> None:
        """Let time pass until the other side is waiting for us."""
        net, conn = self.net, self.conn

        def ready() -> bool:
            return self._over or self._stage in stages

        if stages:
            pump(net, ready, 600.0)
            return
        if not self._peer:
            self._peer = next((d for x in net.devices.values() for d in x.doors.desks
                               if (d.conn.first, d.conn.their_first) == (conn.their_first, conn.first)), None)
        pump(net, self._settled, 600.0)
        if self._peer or self._over:
            return
        end, before = net.now + PATIENCE, -1  # it is a stranger, so listen until it is quiet
        while not self._over and net.now < end and (self._heard != before or not self._heard):
            before = self._heard
            pump(net, lambda: self._over or self._heard != before, QUIET)

    # --- for whoever uses it --------------------------------------------------------------------
    @property
    def closed(self) -> bool:
        return self._over

    @property
    def prompt(self) -> str:
        return self._line

    @property
    def hidden(self) -> bool:
        """Whether it asks for something that others should not see being typed."""
        return bool(re.search(r"(password|passphrase|passcode|secret)[^:]*:\s*$", self._line, re.I))

    def reach(self) -> None:
        """Wait for the connection. Raises when there is none."""
        self.wait(("inside", "key"))
        if self._over:
            raise self.error or TcpResetError(f"Connection closed by {self.ip}")

    def trust(self) -> bool:
        """Accept the server's key and go on. True when it lets us in without a password."""
        self._go("asking")
        self.wire.trust()  # type: ignore[union-attr]
        return self._inside()

    def _inside(self) -> bool:
        self.wait(("inside", "ask"))
        if self._stage == "inside":
            return True
        if self._over:
            raise self.error or SignInError(f"Connection closed by {self.ip} port {self.port}")
        return False

    def sign_in(self, password: str) -> bool:
        """Try a password."""
        if "password" not in self._ways:
            raise SignInError(f"{self.user}@{self.ip}: Permission denied ({','.join(self._ways)}).")
        self._go("asking")
        self.wire.answer(password)  # type: ignore[union-attr]
        return self._inside()

    def prove(self, key: Any) -> bool:
        """Try a key."""
        if "publickey" not in self._ways:
            return False
        self._go("asking")
        self.wire.prove(key)  # type: ignore[union-attr]
        return self._inside()

    def finish(self) -> None:
        """Wait until a single command is done over there, which a slow computer may think about for a while."""
        before = -1
        while not self._over and self._heard != before:
            before = self._heard
            pump(self.net, lambda: self._over, PATIENCE)

    def read(self) -> str:
        """What appeared on the screen since the last time, without the prompt."""
        self.wait()
        out, self._text = self._text, ""
        if self._over and self._line:
            out, self._line = out + self._line, ""
        return out.removesuffix("\n")

    def execute(self, line: str) -> str:
        """Type a line and press Enter. Returns what comes back, up to the next prompt."""
        if self._over:
            raise self.error or TcpResetError("The session is over")
        was, self._text, line = self._line, "", line.rstrip("\n")
        help_, end = line.endswith("?"), "\r" if self.how == "ssh" else "\r\n"
        self.wire.data((line if help_ else line + end).encode())
        self.wait()
        if help_ and not self._over:  # "?" answers at once and leaves the line there, so clean it up
            shown = self._text
            self.wire.data(b"\x15" if shown else end.encode())
            self.wait()
        out = self._text
        if self._over:
            out, self._line = out + self._line, ""
        self._text = ""
        for echo in (was + line, was, line):  # our own words come back first
            if out.startswith(echo):
                out = out[len(echo):]
                break
        return out.removeprefix("\n").removesuffix("\n")

    def run(self, script: str) -> str:
        """Run several lines and return a transcript with prompts."""
        out = []
        for line in script.strip().splitlines():
            prompt, typed = self.prompt, "" if self.hidden else line.strip()
            result = self.execute(line.strip())
            out.append(f"{prompt}{typed}" + (f"\n{result}" if result else ""))
        return "\n".join(out)

    def close(self) -> None:
        """Hang up."""
        if self._over:
            return
        self.wire.stop() if isinstance(self.wire, SshClient) else None
        self._over = True
        self.conn.close()
        if not self.net.clock.running:
            pump(self.net, lambda: self.conn.state in ("CLOSED", "TIME_WAIT", "FIN_WAIT_2"), 5.0)

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.host_key)

    @property
    def key_kind(self) -> str:
        return kind_of(self.host_key)

    def __repr__(self) -> str:
        return f"<RemoteTerminal {self.how} {self.user + '@' if self.user else ''}{self.ip} " \
               f"{'closed' if self._over else 'open'}>"


def why(error: "SpectreError | None") -> str:
    """The word for a failed connection that Linux programs use."""
    from .errors import NoRouteError, NoSourceAddressError, TcpRefusedError, TcpUnreachableError
    return ("Connection refused" if isinstance(error, TcpRefusedError) else
            "Connection timed out" if isinstance(error, TcpTimeoutError) else
            "Connection reset by peer" if isinstance(error, TcpResetError) else
            "Permission denied" if error.details.get("prohibited") else
            "No route to host" if isinstance(error, TcpUnreachableError) else
            "Network is unreachable" if isinstance(error, (NoRouteError, NoSourceAddressError)) else
            error.message if error else "Connection closed")
