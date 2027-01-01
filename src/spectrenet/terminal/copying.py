"""Copying over SSH: scp and sftp on computers, and "copy" on routers and switches."""
from __future__ import annotations

import posixpath
import re
from fnmatch import fnmatchcase
from typing import TYPE_CHECKING, Any, Callable

from ..addresses import IP, in_url, is_any, to_any
from ..copying import FileSession, scp_fetch, scp_path, scp_send, sign_in
from ..errors import FileError, NoFileError, SignInError, SpectreError, TerminalError
from ..files import Entry
from ..remote import RemoteTerminal, why
from ..services.tftp import Fetch, Put
from ..sftp import Step, listed
from .server import _reason, _size

if TYPE_CHECKING:
    from ..devices import CiscoDevice
    from .cisco import CiscoTerminal
    from .host import HostTerminal
    from .remote_access import RemoteCommands

WILD = re.compile(r"[*?\[]")


def progress(name: str, size: int, took: float) -> str:
    """The line that shows how far a copy is, once it is done."""
    rate = f"{_size(size / took)}B/s" if took > 0 else "-"
    return f"{name:<40} 100% {_size(size):>6} {rate:>9}   {int(took) // 60:02}:{int(took) % 60:02}"


class Local:
    """The files on this side, in the words of the one who types."""

    def __init__(self, terminal: "HostTerminal") -> None:
        self.t, self.d = terminal, terminal.device

    def path(self, name: str) -> str:
        return self.t._more.path(name)

    def look(self, name: str) -> Entry:
        path = self.path(name)
        found = {e.name: e for e in self.d.list_files(posixpath.dirname(path))} if path != "/" else {"": Entry("/", True)}
        try:
            return found[posixpath.basename(path)]
        except KeyError:
            raise NoFileError(f"{name}: No such file or directory") from None

    def is_folder(self, name: str) -> bool:
        try:
            return self.look(name).folder
        except SpectreError:
            return False

    def match(self, name: str) -> "list[str]":
        """What a shell makes of "*.txt"."""
        folder, _, pattern = name.replace("\\", "/").rpartition("/") if self.t.windows else name.rpartition("/")
        if not WILD.search(pattern):
            return [name]
        try:
            entries = self.d.list_files(self.path(folder or "."))
        except SpectreError:
            return [name]
        prefix = folder + "/" if "/" in name else ""
        return [prefix + e.name for e in entries if fnmatchcase(e.name, pattern) and not e.name.startswith(".")] or [name]

    def steps(self, name: str) -> "list[Step]":
        """A file, or a folder with all that is in it."""
        entry, path = self.look(name), self.path(name)
        if not entry.folder:
            return [Step(entry.name, self.d.read_bytes(path))]
        out = [Step(entry.name)]
        for inner in self.d.list_files(path):
            out += self.steps(posixpath.join(path, inner.name))
        return [*out, Step()]


def upload(files: FileSession, steps: "list[Step]", target: str, clock: Any, out: "list[str]") -> None:
    """Send files and folders. ``target`` is a folder when it exists and is one, and otherwise the new name."""
    def folder(path: str) -> bool:
        try:
            return files.look(path).folder
        except NoFileError:
            return False

    top = folder(target)
    inside: "list[str]" = []
    for step in steps:
        if not step.name:
            inside.pop()
            continue
        place = posixpath.join(target, *((*inside, step.name) if top else (*inside[1:], *([step.name] if inside else []))))
        if step.data is None:
            inside.append(step.name)
            if not folder(place):
                files.make_folder(place)
        else:
            start = clock.now
            files.write(place, step.data)
            out.append(progress(step.name, len(step.data), clock.now - start))


def fetch(files: FileSession, path: str, deep: bool, clock: Any, out: "list[str]", inside: "tuple[str, ...]" = (),
          ) -> "list[tuple[tuple[str, ...], bytes | None]]":
    """Names and contents of a file or folder, as ``scp_fetch`` gives them."""
    entry = files.look(path)
    name = posixpath.basename(files.path(path))
    if not entry.folder:
        start = clock.now
        data = files.read(path)
        out.append(progress(name, len(data), clock.now - start))
        return [((*inside, name), data)]
    if not deep:
        raise FileError(f"{path}: not a regular file")
    found: "list[tuple[tuple[str, ...], bytes | None]]" = [((*inside, name), None)]
    for e in files.list(path):
        found += fetch(files, posixpath.join(path, e.name), True, clock, out, (*inside, name))
    return found


def keep(local: Local, found: "list[tuple[tuple[str, ...], bytes | None]]", target: str, folder: bool) -> None:
    """Put what was fetched in this computer."""
    for names, data in found:
        place = posixpath.join(local.path(target), *(names if folder else names[1:]))
        if data is not None:
            local.d.write_file(place, data)
        elif not local.is_folder(place):
            local.d.make_folder(place)


def matching(files: FileSession, name: str) -> "list[str]":
    folder, pattern = posixpath.split(name)
    if not WILD.search(pattern):
        return [name]
    found = [posixpath.join(folder, e.name) for e in files.list(folder or ".")
             if fnmatchcase(e.name, pattern) and (pattern[0] == "." or e.name[0] != ".")]
    if not found:
        raise NoFileError(f"{name}: No such file or directory")
    return found


class CopyCommands:
    def __init__(self, remote: "RemoteCommands") -> None:
        self.remote, self.t, self.d = remote, remote.t, remote.d
        self.local = Local(remote.t)

    def commands(self) -> "dict[str, tuple[Callable[[list[str]], str], str]]":
        return {
            "scp": (self.scp, "copy files over SSH (scp FILE USER@HOST:PATH, or the other way; -r, -O for routers)"),
            "sftp": (self.sftp, "look around and copy files on another computer (sftp USER@HOST)"),
        }

    # --- scp -------------------------------------------------------------------------------
    def _far(self, name: str) -> "tuple[str, str] | None":
        """USER@HOST and the path behind it, unless it is a file here."""
        found = re.fullmatch(r"([^/@\[\]]+@)?(\[[^\]/]+\]|[^:/\[\]]+):(.*)", name, re.S)
        if not found or self.t.windows and re.match(r"[A-Za-z]:", name):
            return None
        return (found[1] or "") + found[2].strip("[]"), found[3]

    def scp(self, args: "list[str]") -> str:
        names, port, flags = [], "22", set()
        args = list(args)
        while args:
            arg = args.pop(0)
            if len(arg) < 2 or arg[0] != "-" or names:
                names.append(arg)
            elif arg[1] in "Pioc":
                if len(arg) == 2 and not args:
                    raise TerminalError(f"option requires an argument -- '{arg[1]}'")
                value = arg[2:] or args.pop(0)
                port = value if arg[1] == "P" else port
            elif set(arg[1:]) - set("rOpqCv46s3BT"):
                raise TerminalError(f"unknown option -- {(set(arg[1:]) - set('rOpqCv46s3BT')).pop()}")
            else:
                flags |= set(arg[1:])
        if len(names) < 2:
            raise TerminalError("use: scp [-r] [-O] [-P PORT] FILE ... [USER@]HOST:[PATH], or scp [USER@]HOST:FILE ... PLACE")
        *sources, target = names
        to, old, deep, quiet = self._far(target), "O" in flags, "r" in flags, "q" in flags
        out: "list[str]" = []

        def done() -> str:
            return "" if quiet else "\n".join(out)

        if to:
            steps: "list[Step]" = []
            for name in [m for s in sources for m in self.local.match(s)]:
                if self._far(name):
                    raise TerminalError("one of the two sides must be this computer")
                try:
                    some = self.local.steps(name)
                except NoFileError:
                    raise TerminalError(f'stat local "{name}": No such file or directory') from None
                if some[0].data is None and not deep:
                    raise TerminalError(f'local "{name}" is not a regular file')
                steps += some
            many = sum(1 for _ in _tops(steps)) > 1
            place = to[1] or "."

            def send(session: RemoteTerminal) -> str:
                start = self.d.clock.now
                if old:
                    scp_send(session, steps)
                    took = self.d.clock.now - start
                    out.extend(progress(s.name, len(s.data), took) for s in steps if s.data is not None)
                    return done()
                with FileSession(session) as files:
                    if many and not files.look(place).folder:
                        raise FileError(f"{place}: Not a directory")
                    upload(files, steps, place, self.d.clock, out)
                return done()
            command = f"scp{' -r' * deep}{' -d' * many} -t {scp_path(place)}" if old else None
            return self._with(to[0], port, command, send)

        far = [self._far(s) for s in sources]
        if None in far or len({f[0] for f in far if f}) != 1:
            raise TerminalError("all files must come from one other computer" if any(far) else "no host given: use HOST:PATH")
        folder = self.local.is_folder(target)
        if len(sources) > 1 and not folder:
            raise TerminalError(f"{target}: Not a directory")
        paths = [f[1] or "." for f in far if f]

        def take(session: RemoteTerminal) -> str:
            start = self.d.clock.now
            if old:
                found = scp_fetch(session)
                took = self.d.clock.now - start
                out.extend(progress(names[-1], len(data), took) for names, data in found if data is not None)
                keep(self.local, found, target, folder)
                return done()
            with FileSession(session) as files:
                for path in (m for p in paths for m in matching(files, _tilde(p))):
                    keep(self.local, fetch(files, path, deep, self.d.clock, out), target, folder)
            return done()
        command = f"scp{' -r' * deep} -f {' '.join(map(scp_path, paths))}" if old else None
        return self._with(far[0][0], port, command, take)  # type: ignore[index]

    def _with(self, who: str, port: str, command: "str | None", use: "Callable[[RemoteTerminal], str]", name: str = "scp") -> str:
        def careful(session: RemoteTerminal) -> str:
            try:
                return use(session)
            except SignInError as exc:
                return f"{exc.message}\n{name}: Connection closed"
            except SpectreError as exc:
                return f"{name}: {exc.message}"
            finally:
                if not isinstance(self.t.away, SftpShell):
                    session.close()
        return self.remote.ssh(["-p", port, who], command, use=careful, subsystem="" if command else "sftp")

    # --- sftp --------------------------------------------------------------------------------
    def sftp(self, args: "list[str]") -> str:
        port, args = "22", list(args)
        while args and args[0][:1] == "-" and len(args[0]) > 1:
            flag = args.pop(0)
            if flag[1] in "Pio":
                if len(flag) == 2 and not args:
                    raise TerminalError(f"option requires an argument -- '{flag[1]}'")
                value = flag[2:] or args.pop(0)
                port = value if flag[1] == "P" else port
        if not 1 <= len(args) <= 2:
            raise TerminalError("use: sftp [-P PORT] [USER@]HOST[:PATH]")
        who, path = self._far(args[0]) or (args[0], "")

        def begin(session: RemoteTerminal) -> str:
            files = FileSession(session)
            shell = SftpShell(self, files)
            out = f"Connected to {who.rpartition('@')[2]}."
            if path and not files.look(_tilde(path)).folder:
                return "\n".join((out, shell.execute(f"get {_quoted(path)}" + (f" {_quoted(args[1])}" if args[1:] else ""))))
            if path:
                files.go(_tilde(path))
            self.t.away, self.t._goodbye = shell, ""  # type: ignore[assignment]
            return out
        return self._with(who, port, None, begin, "sftp")


def _tilde(path: str) -> str:
    return path[2:] or "." if path[:2] == "~/" else "." if path == "~" else path


def _quoted(name: str) -> str:
    return f'"{name}"'


def _tops(steps: "list[Step]") -> "list[Step]":
    """What was named, without what is inside folders."""
    out, depth = [], 0
    for step in steps:
        if step.name and not depth:
            out.append(step)
        depth += -1 if not step.name else step.data is None
    return out


class SftpShell:
    """The program behind "sftp>". Takes the place of a session on another device."""

    how, error, hidden, prompt = "sftp", None, False, "sftp> "

    def __init__(self, home: CopyCommands, files: FileSession) -> None:
        self.home, self.files, self.local, self.clock = home, files, home.local, home.d.clock
        self.commands: "dict[str, tuple[Callable[[list[str], bool], str | None], str]]" = {
            "ls": (self.ls, "[-l] [PATH]: what is in a folder there"),
            "cd": (lambda a, _: files.go(_tilde(a[0]) if a else self.start), "PATH: go to another folder there"),
            "pwd": (lambda a, _: f"Remote working directory: {files.folder}", ": which folder that is"),
            "get": (self.get, "[-r] FILE [NAME]: copy a file from there"),
            "put": (self.put, "[-r] FILE [NAME]: copy a file to there"),
            "mkdir": (lambda a, _: files.make_folder(one(a)), "PATH: make a folder there"),
            "rmdir": (self.rm, "PATH: delete an empty folder there"),
            "rm": (self.rm, "PATH: delete a file there"),
            "rename": (lambda a, _: files.rename(*two(a)), "OLD NEW: give a file there another name"),
            "lls": (lambda a, _: home.t._more.ls(a), "[PATH]: what is in a folder here"),
            "lcd": (lambda a, _: home.t._more.cd(a) and None, "PATH: go to another folder here"),
            "lpwd": (lambda a, _: f"Local working directory: {home.t.cwd}", ": which folder that is"),
            "help": (self.help, ": this list"),
            "bye": (lambda a, _: files.close(), ": stop"),
        }
        self.start = files.folder
        self.others = {"dir": "ls", "chdir": "cd", "reget": "get", "mget": "get", "mput": "put", "quit": "bye", "exit": "bye",
                       "?": "help", "delete": "rm"}

    @property
    def closed(self) -> bool:
        return self.files.closed

    def close(self) -> None:
        self.files.close()

    def execute(self, line: str) -> str:
        words = [a or b or c for a, b, c in re.findall(r'"([^"]*)"|\'([^\']*)\'|(\S+)', line)]
        if not words or words[0].startswith("#"):
            return ""
        name = self.others.get(words[0].lower(), words[0].lower())
        if name not in self.commands:
            return "Invalid command."
        flags = "".join(w[1:] for w in words[1:] if w[0] == "-")
        rest = words[1:] if name == "lls" else [w for w in words[1:] if w[:1] != "-"]
        try:
            return self.commands[name][0](rest, bool({"r", "R", "l"} & set(flags))) or ""
        except SpectreError as exc:
            return exc.message

    def help(self, _: "list[str]", __: bool) -> str:
        return "Available commands:\n" + "\n".join(f"{name:<8}{text.removeprefix(': ')}" for name, (_, text) in self.commands.items())

    def ls(self, names: "list[str]", long: bool) -> str:
        found: "list[Entry]" = []
        for name in names or ["."]:
            for path in matching(self.files, _tilde(name)):
                entry = self.files.look(path)
                found += self.files.list(path) if entry.folder else [Entry(path, False, entry.size)]
        found = [e for e in found if not e.name.startswith(".")]
        return "\n".join(listed(e) if long else e.name for e in found)

    def get(self, names: "list[str]", deep: bool) -> str:
        source, out = one(names, True), []
        target = names[1] if names[1:] else "."
        for path in matching(self.files, _tilde(source)):
            progress_ = []
            found = fetch(self.files, path, deep, self.clock, progress_)
            keep(self.local, found, target, self.local.is_folder(target))
            out += [f"Fetching {self.files.path(path)} to {posixpath.basename(path) if target == '.' else target}", *progress_]
        return "\n".join(out)

    def put(self, names: "list[str]", deep: bool) -> str:
        source, out = one(names, True), []
        target = _tilde(names[1]) if names[1:] else "."
        for name in self.local.match(source):
            steps = self.local.steps(name)
            if steps[0].data is None and not deep:
                raise FileError(f"local {name} is not a regular file")
            out.append(f"Uploading {name} to {self.files.path(posixpath.basename(name) if target == '.' else target)}")
            upload(self.files, steps, target, self.clock, out)
        return "\n".join(out)

    def rm(self, names: "list[str]", _: bool) -> str:
        out = []
        for path in matching(self.files, _tilde(one(names))):
            out.append(f"Removing {self.files.path(path)}")
            self.files.remove(path)
        return "\n".join(out)


def one(names: "list[str]", more: bool = False) -> str:
    if not names or len(names) > 1 + more:
        raise TerminalError("You must specify a path")
    return names[0]


def two(names: "list[str]") -> "list[str]":
    if len(names) != 2:
        raise TerminalError("You must specify two paths")
    return names


# --- "copy" on a router or switch ------------------------------------------------------------------------
NETWORK = ("tftp", "scp", "sftp")
HERE = ("running-config", "startup-config")


class Place:
    """One side of a copy: a file here, or one on a server."""

    def __init__(self, t: "CiscoTerminal", text: str) -> None:
        self.t, self.d, self.text = t, t.device, text
        found = re.fullmatch(r"(tftp|scp|sftp):(?://(?:([^/@:]+)(?::([^/@]*))?@)?(\[[^\]/]+\]|[^/]+)(?:/(.*))?)?", text, re.I)
        self.kind = found[1].lower() if found else ""
        self.user, self.password, self.host, self.name = \
            (found[2] or "", found[3] or "", (found[4] or "").strip("[]"), found[5] or "") if found else ("", "", "", text)
        self.ip: "IP | None" = None
        if not found and text.lower() not in HERE and not re.match(r"(flash0?|bootflash|disk0|nvram|system):", text, re.I):
            raise TerminalError(f"Unknown place {text!r}. Use running-config, startup-config, flash:NAME, or tftp:, scp: or sftp:")

    @property
    def missing(self) -> bool:
        """A name is still needed for "flash:"."""
        return not self.kind and self.text.endswith(":")

    def url(self) -> str:
        return f"{self.kind}://{in_url(self.ip)}/{self.name}" if self.ip and self.kind else self.text


def copy(t: "CiscoTerminal", source: str, target: str) -> "str | None":
    """Ask for whatever the two names leave out, and then do it."""
    d = t.device
    a, b = Place(t, source), Place(t, target)
    if a.kind and b.kind:
        return "%Error: one side has to be this device"
    usual = f"{d.hostname.lower()}-confg"
    data: "bytes | None" = None
    if not a.kind and not a.missing:
        data = _own(d, a.text)
        if data is None:
            return "%% Non-volatile configuration memory is not present" if "startup" in a.text else \
                f"%Error opening {a.text} (No such file or directory)"
    questions: "list[tuple[str, str, Callable[[str], None]]]" = []
    for side, word in ((a, "Source"), (b, "Destination")):
        if side.kind and not side.host:
            questions.append(("Address or name of remote host []? ", "", lambda text, side=side: setattr(side, "host", text)))
        if side.kind in ("scp", "sftp") and not side.user:
            questions.append((f"{word} username [{d.hostname}]? ", d.hostname, lambda text, side=side: setattr(side, "user", text)))
        if side.kind and not side.name:
            suggestion = posixpath.basename(a.text.rpartition(":")[2]) if side is b and a.text.lower() not in HERE else usual
            questions.append((f"{word} filename [{suggestion}]? ", suggestion, lambda text, side=side: setattr(side, "name", text)))
        elif side.missing:
            suggestion = "" if side is a else posixpath.basename(a.name) or usual
            questions.append((f"{word} filename [{suggestion}]? ", suggestion,
                              lambda text, side=side: setattr(side, "text", side.text + text)))

    def ask() -> "str | None":
        if not questions:
            return finish()
        prompt, default, keep_ = questions.pop(0)

        def answer(text: str) -> "str | None":
            text = text.strip() or default
            if not text:
                return "?No address or name of remote host given" if "host" in prompt else "%No file name given"
            keep_(text)
            return ask()
        t._ask(prompt, answer)
        return None

    def finish() -> "str | None":
        far = a if a.kind else b
        if not far.kind:
            content = data if data is not None else _own(d, a.text)
            if content is None:
                return f"%Error opening {a.text} (No such file or directory)"
            return _store(d, b.text, content) + f"{len(content)} bytes copied in 0.010 secs"
        far.ip = to_any(far.host) if is_any(far.host) else t._target(far.host)
        if far.kind != "tftp" and not far.password:
            t._ask("Password: ", lambda word: (setattr(far, "password", word), _move(d, a, b, data))[1], True)
            return None
        return _move(d, a, b, data)
    return ask()


def _own(d: "CiscoDevice", text: str) -> "bytes | None":
    try:
        return d.shelf.get(d.shelf.at(text))
    except SpectreError:
        return None


def _store(d: "CiscoDevice", text: str, data: bytes) -> str:
    """Keep something here. Returns what the configuration complains about."""
    from .everyday import merge
    if d.shelf.at(text) == d.shelf.at("running-config"):
        said = merge(d, data.decode("utf-8", "replace"))
        return said + "\n" if said else ""
    try:
        d.shelf.put(d.shelf.at(text), data)
    except SpectreError as exc:
        raise TerminalError(f"Error writing {text} ({_reason(exc)})") from None
    return ""


def _move(d: "CiscoDevice", a: Place, b: Place, data: "bytes | None") -> str:
    far, start = a if a.kind else b, d.clock.now
    mark = "!" * max(1, min(60, len(data or b"") // 5000))
    try:
        if data is not None:
            _send(d, far, data)
            out, size = (f"Writing {far.name} {mark}" if far.kind != "tftp" else "!!") + "\n", len(data)
        else:
            content = _fetch(d, far)
            took = d.clock.now - start
            size = len(content)
            out = (f"Accessing {far.url()}...\nLoading {far.name} from {far.ip}: !\n" if far.kind == "tftp" else
                   f" Sending file modes: C0644 {size} {posixpath.basename(far.name)}\n!\n") + f"[OK - {size} bytes]\n"
            out += _store(d, b.text, content) + "\n"
            start = d.clock.now - took
    except TerminalError:
        raise
    except SpectreError as exc:
        reason = why(exc) if far.kind != "tftp" else exc.message
        reason = "Permission denied" if isinstance(exc, SignInError) and "did not accept" in exc.message else \
            "No such file or directory" if reason.endswith("No such file or directory") else reason
        return f"%Error opening {far.url()} ({reason})"
    took = max(0.001, d.clock.now - start)
    return out + f"{size} bytes copied in {took:.3f} secs ({round(size / took)} bytes/sec)"


def _send(d: "CiscoDevice", far: Place, data: bytes) -> None:
    if far.kind == "tftp":
        problem: "list[str]" = []
        Put(d, far.ip, far.name, data, problem.append)
        d.clock.run(until=lambda: problem)
        if not problem or problem[0]:
            raise FileError(problem[0] if problem else "Timed out")
    elif far.kind == "sftp":
        with FileSession(sign_in(d, far.ip, far.user, far.password, subsystem="sftp")) as files:
            files.write(far.name, data)
    else:
        session = sign_in(d, far.ip, far.user, far.password, command=f"scp -t {scp_path(far.name)}")
        try:
            scp_send(session, [Step(posixpath.basename(far.name) or "file", data)])
        finally:
            session.close()


def _fetch(d: "CiscoDevice", far: Place) -> bytes:
    if far.kind == "tftp":
        got: "list[bytes | None]" = []
        Fetch(d, far.ip, far.name, got.append)
        d.clock.run(until=lambda: got)
        if not got or not got[0]:
            raise FileError("No such file or directory" if got and got[0] == b"" else "Timed out")
        return got[0]
    if far.kind == "sftp":
        with FileSession(sign_in(d, far.ip, far.user, far.password, subsystem="sftp")) as files:
            return files.read(far.name)
    session = sign_in(d, far.ip, far.user, far.password, command=f"scp -f {scp_path(far.name)}")
    try:
        return next((data for _, data in scp_fetch(session) if data is not None), b"")
    finally:
        session.close()


def folder(d: "CiscoDevice") -> str:
    """ "dir": the flash memory."""
    rows = [(e.size, e.name) for e in d.shelf.flash.entries("/flash")]
    if d.startup_config:
        rows.insert(0, (len(d.startup_config), "startup-config"))
    free = 255_000_000 - d.shelf.flash.used
    return "\n".join(["Directory of flash:/", "", *([f"{n:>5}  -rw-    {size:>9}  {name}" for n, (size, name) in
                                                     enumerate(rows, 1)] or ["No files in directory"]),
                      "", f"256000000 bytes total ({free} bytes free)"])


def more(d: "CiscoDevice", name: str) -> str:
    data = _own(d, name)
    return f"%Error opening {name} (No such file or directory)" if data is None else data.decode("utf-8", "replace").rstrip("\n")


def delete(t: "CiscoTerminal", name: str) -> None:
    short = posixpath.basename(name.rpartition(":")[2])

    def confirm(answer: str) -> str:
        if answer.strip().lower() not in ("", "y", "yes"):
            return ""
        try:
            t.device.shelf.flash.delete(f"/flash/{short}")
        except SpectreError:
            return f"%Error deleting flash:/{short} (No such file or directory)"
        return ""
    t._ask(f"Delete filename [{short}]? ", lambda _: t._ask(f"Delete flash:/{short}? [confirm]", confirm))
