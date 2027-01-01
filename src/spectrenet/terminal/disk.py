"""The files of a computer, seen from its command line: names as they are typed there, and what its programs say about them."""
from __future__ import annotations

import fnmatch
import posixpath
import re
from typing import TYPE_CHECKING, Any

from ..errors import DeniedError, FileError, NoFileError, SpectreError, TerminalError
from ..files import Entry, UserFiles

if TYPE_CHECKING:
    from .host import HostTerminal


class Disk:
    def __init__(self, terminal: "HostTerminal") -> None:
        self.t, self.d = terminal, terminal.device

    @property
    def files(self) -> UserFiles:
        return self.d.files.as_user(self.t.account, self.t.shell.mask)

    @property
    def windows(self) -> bool:
        return self.d.os == "windows"

    # --- names ----------------------------------------------------------------------------------
    def path(self, text: str) -> str:
        """Where a name leads, in the way that the file system writes it."""
        home, here = self.t.account.home or "/", self.t.cwd
        if self.windows:
            text = text.strip('"').replace("\\", "/")
            drive = re.match(r"([A-Za-z]):(.*)", text)
            if drive:
                top = f"/{drive[1].upper()}:"
                text = top + "/" + drive[2].lstrip("/") if drive[2].startswith("/") or not here.startswith(top) else here + "/" + drive[2]
            elif re.match(r"/[A-Za-z]:(/|$)", text):
                pass
            elif text.startswith("/") and not text.startswith("//"):
                text = here[:3] + text if re.match(r"/[A-Z]:", here) else text
        if text == "~" or text.startswith("~/"):
            text = home + text[1:]
        return self.d.files.place(posixpath.join(here, text))

    def shown(self, path: str) -> str:
        """The way this system writes a path."""
        if not self.windows:
            return path
        path = path.lstrip("/").replace("/", "\\")
        return path + "\\" if re.fullmatch("[A-Z]:", path) else path

    def glob(self, pattern: str) -> "list[str]":
        """The names that fit, in order. Nothing when there are none."""
        slash = pattern.endswith("/")
        steps = [s for s in pattern.split("/") if s]
        found = ["/"] if pattern.startswith("/") else [""]
        fold = self.d.files.folded
        for n, step in enumerate(steps):
            more = []
            for top in found:
                if not re.search(r"[*?[]", step):
                    name = top + step
                    if n < len(steps) - 1 or self.exists(name):
                        more.append(name + "/" * (n < len(steps) - 1))
                    continue
                try:
                    inside = self.list(top or ".")
                except SpectreError:
                    continue
                for entry in inside:
                    hidden = entry.name.startswith(".") and not step.startswith(".") and not self.windows
                    fits = fnmatch.fnmatchcase(entry.name.lower(), step.lower()) if fold else fnmatch.fnmatchcase(entry.name, step)
                    if fits and not hidden and (n == len(steps) - 1 and not slash or entry.folder or entry.link):
                        more.append(top + entry.name + "/" * (n < len(steps) - 1 or slash))
            found = more
        return sorted(found, key=lambda s: (re.sub(r"[^\w/]", "", s).lower(), s))

    # --- what is there -----------------------------------------------------------------------------
    def _do(self, what: str, *args: Any) -> Any:
        return self.d._wait(lambda done: getattr(self.files, what)(*args, done))

    def list(self, name: str = ".") -> "list[Entry]":
        """What is in a folder, with the places where other disks are mounted."""
        path = self.path(name)
        found = {e.name: e for e in self._do("list", path)}
        real = self.d.files.real(path)
        for spot in (*self.d.files.mounts, *self.d.files.wanted):
            if spot != "/" and posixpath.dirname(spot) == real:
                found.setdefault(posixpath.basename(spot), Entry(posixpath.basename(spot), True))
        return sorted(found.values(), key=lambda e: e.name)

    def entry(self, name: str, last: bool = True) -> Entry:
        """Everything that is known about one file or folder. ``last`` off: a link itself, and not where it leads."""
        fs, path = self.d.files, self.path(name)
        shown = posixpath.basename(path) or "/"
        self.files.check(posixpath.join(path, "x") if path == "/" else path, "s")
        if any(path == w and w not in fs.mounts for w in fs.wanted):
            return Entry(shown, True)
        files, inside = fs.find(path, last)
        own = fs.own
        if files is own:
            found = own.entry(inside)
            return Entry(shown, found.folder, found.size, found.mode, found.owner, found.group, found.changed, found.link if not last else "")
        if inside == "/":
            return Entry(shown, True)
        rows = self._do("list", posixpath.dirname(path))
        found = next((e for e in rows if e.name == shown), None)
        if not found:
            raise NoFileError(f"{path}: No such file or directory")
        return found

    def exists(self, name: str, last: bool = True) -> bool:
        try:
            self.entry(name, last)
        except SpectreError:
            return False
        return True

    def is_folder(self, name: str) -> bool:
        try:
            return self.entry(name).folder
        except SpectreError:
            return False

    # --- reading and writing --------------------------------------------------------------------------
    def read_bytes(self, name: str) -> bytes:
        if name == "/dev/null":
            return b""
        if name.startswith("/dev/fd/") and name in self.t.shell.feeds:
            return self.t.shell.feeds[name].encode()
        name = "-" if name == "/dev/stdin" else name
        if name == "-" and self.t.stdin is not None:
            return self.t.stdin.encode()
        try:
            return self._do("read", self.path(name))
        except SpectreError as exc:
            raise named(exc, name) from None

    def read(self, name: str) -> str:
        return self.read_bytes(name).decode("utf-8", "replace").replace("\r\n", "\n" if self.windows else "\r\n")

    def write_bytes(self, name: str, data: bytes) -> None:
        if name in ("/dev/null", "/dev/stdout", "/dev/stderr") or self.windows and name.lower() == "nul":
            return
        if name.startswith("/dev/fd/") and self.t.shell.sink(name, data.decode("utf-8", "replace"), self.t.io):
            return
        if name.endswith("/") or not name:
            raise FileError(f"{name}: " + ("Is a directory" if name else "No such file or directory"))
        try:
            self._do("write", self.path(name), data)
        except SpectreError as exc:
            raise named(exc, name) from None

    def write(self, name: str, text: str, more: bool = False, create: bool = False) -> None:
        """What > and >> do. With ``create``, an empty text makes the file, and with ``more`` leaves one that is there alone."""
        old = ""
        if more:
            try:
                old = self.read(name)
            except SpectreError as exc:
                if not isinstance(exc, NoFileError) and "No such file" not in exc.message and "Permission" not in exc.message:
                    raise
                if "Permission" in exc.message and not text:
                    self.files.check(self.path(name), "w")
            else:
                if create and not text:
                    self.files.check(self.path(name), "w")
                    return
        self.write_bytes(name, (old + text).encode())

    def remove(self, name: str) -> None:
        self._do("remove", self.path(name))

    def make_folder(self, name: str) -> None:
        self._do("make_folder", self.path(name))

    def walk(self, name: str) -> "list[tuple[str, Entry]]":
        """A file or folder, and everything below it, with the names they have from here."""
        top = self.entry(name, last=False)
        out = [(name, top)]
        if top.folder:
            for entry in self.list(name):
                inside = name.rstrip("/") + "/" + entry.name if name != "/" else "/" + entry.name
                out += self.walk(inside) if entry.folder else [(inside, self.entry(inside, last=False))]
        return out

    def own(self, name: str, owner: "str | None" = None, group: "str | None" = None, mode: "int | None" = None,
            last: bool = True, changed: "float | None" = None) -> None:
        """Change whose it is, or who may do what with it."""
        fs = self.d.files
        files, inside = fs.find(self.path(name), last)
        self.entry(name, last)
        if files is not fs.own:
            raise TerminalError("Operation not permitted")
        who, facts = self.t.account, fs.own.facts_of(inside)
        if not who.almighty and (facts.owner != who.name or owner not in (None, who.name) or group is not None and group not in who.groups):
            raise DeniedError(f"{name}: Operation not permitted")
        fs.own.own(inside, owner, group, mode, changed)

    def copy(self, source: str, target: str) -> None:
        """One file, with the right to run it."""
        known, there = self.entry(source), self.exists(target)
        self.write_bytes(target, self.read_bytes(source))
        if not there and self.d.files.find(self.path(target))[0] is self.d.files.own:
            self.own(target, mode=known.mode & 0o777 & ~(0o002 if self.t.account.number else 0o022) if known.mode >= 0 else None)


def reason(error: SpectreError) -> str:
    return error.message.rpartition(": ")[2]


def named(error: SpectreError, name: str) -> SpectreError:
    """The same trouble, with the name that was typed."""
    why = reason(error)
    return type(error)(f"{name}: {why}") if isinstance(error, (DeniedError, NoFileError, FileError)) else TerminalError(f"{name}: {why}")


__all__ = ["Disk"]
