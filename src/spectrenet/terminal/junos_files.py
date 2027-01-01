"""Files on a Juniper device: the configurations before this one, the rescue configuration, "load", "save" and the "file" commands."""
from __future__ import annotations

import hashlib
import posixpath
import re
from typing import TYPE_CHECKING, Any

from ..errors import NoFileError, SpectreError, TerminalError
from ..junos import as_text, compare, copy, put
from ..junos_schema import StatementError
from .parser import Command

if TYPE_CHECKING:
    from ..files import Entry
    from ..junos import Tree
    from .junos import JunosTerminal

DISK = 8_000_000_000
TAKEN = 1_450_000_000  # by the operating system


# --- reading a configuration with braces ------------------------------------------------------------------
def statements(text: str) -> "list[tuple[list[str], str]]":
    """Each statement in full, and what is to be done with it: "", "replace" or "delete"."""
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    words = [m[0] for line in text.splitlines() for m in re.finditer(r'"(?:\\.|[^"])*"|[{};\[\]]|#.*|[^\s{};\[\]"#]+', line) if m[0][0] != "#"]
    out: "list[tuple[list[str], str]]" = []
    above: "list[list[str]]" = []
    here: "list[str]" = []
    sign, several = "", None
    for word in words:
        if several is not None:
            if word == "]":
                for value in several:
                    out.append(([w for part in above for w in part] + here + [value], sign))
                here, several = [], None
            else:
                several.append(word.strip('"'))
        elif word == "[":
            several = []
        elif word == "{":
            if not here:
                raise TerminalError("error: syntax error: {")
            above.append(here)
            out.append(([w for part in above for w in part], sign))
            here, sign = [], ""
        elif word == "}":
            if not above or here:
                raise TerminalError(f"error: syntax error: {' '.join(here) or '}'}")
            above.pop()
        elif word == ";":
            if here:
                out.append(([w for part in above for w in part] + here, sign))
            here, sign = [], ""
        elif word in ("replace:", "delete:") and not here:
            sign = word[:-1]
        elif word == "inactive:" and not here:
            raise TerminalError("error: inactive statements are not simulated")
        else:
            here.append(word.strip('"'))
    if above or here or several is not None:
        raise TerminalError("error: syntax error: the text ends too early" + (", a } is missing" if above else ""))
    return out


def loaded(t: "JunosTerminal", how: str, text: str) -> str:
    """ "load": change the candidate configuration."""
    front = t.front
    tree: "Tree" = {} if how == "override" else copy(front.candidate if front.candidate is not None else front.current())
    wrong: "list[str]" = []
    if how == "set":
        lines = [x.strip() for x in text.splitlines() if x.strip() and not x.strip().startswith("#")]
        before, front.candidate, path = front.candidate, tree, t.path
        try:
            for line in lines:
                verb = line.split()[0]
                try:
                    if verb not in ("set", "delete", "edit", "top", "up", "rename", "insert", "exit"):
                        raise TerminalError("syntax error")
                    t._run(line)
                except SpectreError as exc:
                    wrong.append(f"terminal:{len(wrong) + 1}: {line}: {exc.message}")
            tree = front.candidate or {}
        finally:
            front.candidate, t.path = before, path
    else:
        from ..junos import drop
        for words, sign in statements(text):
            try:
                if sign in ("replace", "delete"):
                    try:
                        drop(tree, words)
                    except StatementError:
                        pass
                if sign != "delete":
                    put(tree, words)
            except SpectreError as exc:
                wrong.append(f"error: {' '.join(words)}: {exc.message}")
    if wrong and len(wrong) >= max(1, len(text.splitlines())):
        raise TerminalError("\n".join(wrong))
    front.candidate = tree
    if how == "override":
        t.path = []
    return "\n".join([*wrong, f"load complete ({len(wrong)} error{'s' * (len(wrong) != 1)})" if wrong else "load complete"])


def load(t: "JunosTerminal", words: "list[str]") -> str:
    how = next((w for w in ("override", "merge", "replace", "set", "update") if words and w.startswith(words[0])), "")
    if not how or len(words) < 2:
        raise StatementError("syntax error, expecting override, merge, replace or set, and then a file or terminal", 0)
    how = "override" if how == "update" else how
    if words[1] != "terminal":
        return loaded(t, how, read(t, words[1]))
    typed: "list[str]" = []

    def more(line: str) -> str:
        if line.strip() in ("\x04", "^D"):
            return loaded(t, how, "\n".join(typed))
        typed.append(line)
        t._ask("", more, raw=True)
        return ""
    t._ask("", more, raw=True)
    return "[Type ^D at a new line to end input]"


# --- files ----------------------------------------------------------------------------------------------------
def read(t: "JunosTerminal", name: str) -> str:
    shelf = t.device.shelf.seen_by(t.user)
    path = shelf.at(name)
    try:
        return shelf.get(path).decode("utf-8", "replace")
    except NoFileError:
        raise TerminalError(f"error: could not open {path}: No such file or directory" if t.configuring else
                            f"error: could not resolve file: {path}") from None


def save(t: "JunosTerminal", name: str, text: str, what: str = "output") -> str:
    shelf = t.device.shelf.seen_by(t.user)
    shelf.put(shelf.at(name), (text + "\n").encode())
    return f"Wrote {len(text.splitlines())} lines of {what} to '{name}'"


def _mode(e: "Entry") -> str:
    return ("d" if e.folder else "-") + ("rwxr-xr-x" if e.folder else "rw-r--r--")


def listing(t: "JunosTerminal", name: str = "", detail: bool = False) -> str:
    from datetime import datetime, timezone
    shelf = t.device.shelf.seen_by(t.user)
    path = shelf.at(name or ".")
    try:
        found, title = shelf.entries(path), f"{path.rstrip('/')}/:"
    except SpectreError:
        above, _, last = path.rpartition("/")
        try:
            found, title = [e for e in shelf.entries(above or "/") if e.name == last], ""
        except SpectreError:
            found = []
        if not found:
            return f"{path}: No such file or directory"
    if not detail:
        return "\n".join(["", title, *(e.name + "/" * e.folder for e in found)]) if title else path
    rows = [f"{_mode(e)}  1 {'root' if not path.startswith('/var/home/') else t.user or 'root':<8} wheel {e.size:>10} "
            f"{datetime.fromtimestamp(max(e.changed, 0), timezone.utc):%b %d %H:%M} {e.name}{'/' * e.folder}" for e in found]
    return "\n".join(["", title, f"total blocks: {sum(e.size // 512 + 1 for e in found)}", *rows, f"total files: {len(found)}"])


def copied(t: "JunosTerminal", source: str, target: str, gone: bool = False) -> "str | None":
    from .copying import Place, _fetch, _send
    d = t.device
    shelf = d.shelf.seen_by(t.user)
    far = next((x for x in (source, target) if re.match(r"(scp|sftp)://|[^/@\s]+@[^/:\s]+:", x)), "")
    if not far:
        data = shelf.get(shelf.at(source))
        to = shelf.at(target)
        if to in shelf.flash.folders:
            to = posixpath.join(to, posixpath.basename(source))
        shelf.put(to, data)
        if gone:
            shelf.delete(shelf.at(source))
        return ""
    found = re.fullmatch(r"(?:(scp|sftp)://)?(?:([^@/]+)@)?([^/:]+)[:/](.*)", far)
    if not found or source == target:
        raise TerminalError(f"error: could not understand {far}")
    place = object.__new__(Place)
    place.kind, place.user, place.host, place.name = found[1] or "scp", found[2] or t.user or "root", found[3], found[4] or "."
    from .unix import look_up
    place.ip = look_up(d, place.host, f"ssh: Could not resolve hostname {place.host}: hostname nor servname provided, or not known")

    def go(word: str) -> str:
        place.password = word
        if far == source:
            data = _fetch(d, place)
            to = shelf.at(target)
            shelf.put(posixpath.join(to, posixpath.basename(place.name)) if to in shelf.flash.folders else to, data)
        else:
            data = shelf.get(shelf.at(source))
            if place.name in ("", ".") or place.name.endswith("/"):
                place.name = posixpath.join(place.name, posixpath.basename(source))
            _send(d, place, data)
        return f"{posixpath.basename(place.name):<40} 100% {len(data):>5}     {len(data) / 1000:.1f}KB/s   00:00"
    t._ask(f"{place.user}@{place.host}'s password: ", go, True)
    return ""


def storage(t: "JunosTerminal") -> str:
    """ "show system storage" """
    full = TAKEN + t.device.shelf.flash.used

    def size(n: float) -> str:
        return next(f"{n / step:.1f}{letter}" if n / step < 10 else f"{n / step:.0f}{letter}" for letter, step in
                    (("G", 1 << 30), ("M", 1 << 20), ("K", 1 << 10), ("B", 1)) if n >= step or step == 1)
    rows = [("/dev/gpt/junos", DISK, full, "/.mount"), ("tmpfs", 2 << 30, 1 << 20, "/.mount/tmp"),
            ("/dev/gpt/config", 768 << 20, 64 << 10, "/.mount/config")]
    return "\n".join([f"{'Filesystem':<24}{'Size':>8}{'Used':>12}{'Avail':>12}  Capacity   Mounted on",
                      *(f"{name:<24}{size(total):>8}{size(used):>12}{size(total - used):>12}{100 * used // total:>9}%  {at}" for name, total, used, at in rows)])


def commands(t: "JunosTerminal") -> "list[Command]":
    d, front = t.device, t.front

    def rescue(what: str) -> str:
        if what == "save":
            front.rescue = (d.clock.now, copy(front.current()))
        elif what == "delete":
            front.rescue = None
        elif front.rescue is None:
            return "No rescue configuration is set."
        else:
            return "\n".join(as_text(front.rescue[1]))
        return ""

    def wipe() -> str:
        def go(word: str) -> str:
            if word.strip().lower() not in ("yes", "y"):
                return ""
            d.start_over(keep=False)
            if not t.line.remote:
                d.clock.run(until=lambda: d.powered)
                t._started_again()
            return "warning: zeroizing re0"
        t._ask("warning: System will be rebooted and may not boot without configuration\nErase all data, including configuration and log files? [yes,no] (no) ", go)
        return ""

    def delete(name: str) -> str:
        shelf = d.shelf.seen_by(t.user)
        path = shelf.at(name)
        try:
            shelf.delete(path)
        except NoFileError:
            return f"error: {path}: No such file or directory"
        return ""

    def checksum(way: str) -> Any:
        def run(name: str) -> str:
            path = d.shelf.seen_by(t.user).at(name)
            return f"{way.upper()} ({path}) = {hashlib.new(way.replace('-', ''), read(t, name).encode()).hexdigest()}"
        return run

    def files(a: str, b: str) -> str:
        from .unix_text import compared
        return compared(read(t, a).splitlines(True), read(t, b).splitlines(True))

    def between(a: int, b: int) -> str:
        return "\n".join(compare(t._older(a), t._older(b)))
    return [
        Command("file list", lambda: listing(t)), Command("file list detail", lambda: listing(t, "", True)),
        Command("file list <word>", lambda name: listing(t, name)), Command("file list <word> detail", lambda name: listing(t, name, True)),
        Command("file show <word>", lambda name: read(t, name).rstrip("\n")), Command("file delete <word>", delete),
        Command("file copy <word> <word>", lambda a, b: copied(t, a, b)), Command("file rename <word> <word>", lambda a, b: copied(t, a, b, True)),
        Command("file compare files <word> <word>", files),
        *(Command(f"file checksum {way} <word>", checksum(way)) for way in ("md5", "sha1", "sha-256")),
        Command("request system zeroize", wipe), Command("show system storage", lambda: storage(t)),
        Command("show system rollback <byte>", lambda n: "\n".join(as_text(t._older(n)))),
        Command("show system rollback compare <byte> <byte>", between),
        Command("request system configuration rescue save", lambda: rescue("save")),
        Command("request system configuration rescue delete", lambda: rescue("delete")),
        Command("show system configuration rescue", lambda: rescue("show")),
    ]
