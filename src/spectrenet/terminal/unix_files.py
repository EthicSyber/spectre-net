"""ls, cp, mv, rm, chmod, find and the others that Linux and macOS have for files."""
from __future__ import annotations

import fnmatch
import posixpath
import re
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any, Callable

from ..errors import SpectreError, TerminalError
from ..files import Entry
from .disk import reason
from .shell import Exact, escaped

if TYPE_CHECKING:
    from .host import HostTerminal

Table = "dict[str, tuple[Callable[[list[str]], str], str]]"
HALF_YEAR = 15778476


def options(args: "list[str]", flags: str, values: str = "", long: "dict[str, str] | None" = None, many: str = "",
            ) -> "tuple[dict[str, str], list[str]]":
    """Options the way GNU programs read them: -la, -n5, -n 5, --lines=5. Long ones are turned into their letter, and the values of
    those in ``many`` come one per line."""
    found: "dict[str, str]" = {}
    rest: "list[str]" = []
    queue = list(args)
    while queue:
        arg = queue.pop(0)
        if arg == "--":
            return found, rest + queue
        if arg.startswith("--"):
            name, given, value = arg[2:].partition("=")
            letter = (long or {}).get(name)
            if letter is None:
                raise TerminalError(f"unrecognized option '--{name}'")
            if letter in values and letter and not given:
                value = queue.pop(0) if queue else ""
            found[letter] = value
        elif len(arg) > 1 and arg[0] == "-":
            letters = arg[1:]
            while letters:
                letter, letters = letters[0], letters[1:]
                if letter in values:
                    if not letters and not queue:
                        raise TerminalError(f"option requires an argument -- '{letter}'")
                    value, letters = letters or queue.pop(0), ""
                    found[letter] = found[letter] + "\n" + value if letter in many and letter in found else value
                elif letter in flags:
                    found[letter] = ""
                else:
                    raise TerminalError(f"invalid option -- '{letter}'")
        else:
            rest.append(arg)
    return found, rest


def rights(entry: Entry) -> str:
    """drwxr-xr-x"""
    m = entry.mode
    text = "".join(c if m >> (8 - n) & 1 else "-" for n, c in enumerate("rwxrwxrwx"))
    if m & 0o1000:
        text = text[:8] + ("t" if m & 1 else "T")
    if m & 0o4000:
        text = text[:2] + ("s" if m & 0o100 else "S") + text[3:]
    if m & 0o2000:
        text = text[:5] + ("s" if m & 0o010 else "S") + text[6:]
    return ("d" if entry.folder else "l" if entry.link else "-") + text


def new_mode(text: str, old: int, folder: bool) -> int:
    """What chmod makes of 644, u+x or go-w,a=r."""
    if re.fullmatch("[0-7]{1,4}", text):
        return int(text, 8)
    for part in text.split(","):
        found = re.fullmatch("([ugoa]*)([-+=])([rwxXst]*)", part)
        if not found:
            raise TerminalError(f"invalid mode: '{text}'")
        who, how, what = found.groups()
        bits = sum({"r": 4, "w": 2, "x": 1, "X": 1 if folder or old & 0o111 else 0}.get(c, 0) for c in set(what))
        shifts = {"u": 6, "g": 3, "o": 0}
        for letter in "ugo" if not who or "a" in who else who:
            part_ = bits << shifts[letter]
            old = old | part_ if how == "+" else old & ~part_ if how == "-" else old & ~(7 << shifts[letter]) | part_
        if "t" in what:
            old = old & ~0o1000 if how == "-" else old | 0o1000
        if "s" in what:
            special = (0o4000 if "u" in who or not who else 0) | (0o2000 if "g" in who or not who else 0)
            old = old & ~special if how == "-" else old | special
    return old


def stamp(entry: Entry, now: float) -> str:
    """Jan 31 12:00, or with the year when that is long ago."""
    when = datetime.fromtimestamp(max(entry.changed, 0), timezone.utc)
    return f"{when:%b} {when.day:>2} " + (f"{when:%H:%M}" if 0 <= now - entry.changed + 60 < HALF_YEAR else f" {when.year}")


def moment(text: str, now: float) -> float:
    """What date -d and touch -d understand: 2026-01-31 12:00, @0, yesterday, 3 days ago, tomorrow 08:00. ValueError for the rest."""
    text = text.strip().lower()
    if re.fullmatch(r"@-?\d+(\.\d+)?", text):
        return float(text[1:])
    try:
        when = datetime.fromisoformat(text.upper().replace("Z", "+00:00"))
        return (when if when.tzinfo else when.replace(tzinfo=timezone.utc)).timestamp()
    except ValueError:
        pass
    sizes = {"sec": 1, "second": 1, "min": 60, "minute": 60, "hour": 3600, "day": 86400, "week": 604800, "fortnight": 1209600}
    when = datetime.fromtimestamp(now, timezone.utc)
    while text:
        found = re.match(r"(?:(now|today|yesterday|tomorrow)|(next|last|[-+]?\s*\d+)\s*([a-z]+?)s?(\s+ago)?|(\d\d?):(\d\d)(?::(\d\d))?|(\d{4})-(\d\d)-(\d\d)|utc)(?=\s|$)\s*", text)
        if not found:
            raise ValueError(text)
        word, count, unit, ago, hour, minute, second, year, month, day = found.groups()
        if word:
            when += timedelta(days={"yesterday": -1, "tomorrow": 1}.get(word, 0))
        elif count:
            many = {"next": 1, "last": -1}.get(count) or int(count.replace(" ", ""))
            many = -many if ago else many
            if unit in ("month", "year"):
                place = when.year * 12 + when.month - 1 + many * (12 if unit == "year" else 1)
                when = when.replace(year=place // 12, month=place % 12 + 1, day=1) + timedelta(days=when.day - 1)
            elif unit in sizes:
                when += timedelta(seconds=many * sizes[unit])
            else:
                raise ValueError(text)
        elif hour:
            when = when.replace(hour=int(hour), minute=int(minute), second=int(second or 0), microsecond=0)
        elif year:
            when = when.replace(int(year), int(month), int(day), 0, 0, 0, 0)
        text = text[found.end():]
    return when.timestamp()


def human(size: float) -> str:
    """As ls -h and du -h write it: 4.0K, 12M."""
    for unit in ("", "K", "M", "G", "T"):
        if size < 1024 or unit == "T":
            if not unit:
                return str(int(size))
            return f"{-(-size * 10 // 1) / 10:.1f}{unit}" if size < 9.95 else f"{int(-(-size // 1))}{unit}"
        size /= 1024
    return ""


class FileCommands:
    def __init__(self, terminal: "HostTerminal") -> None:
        self.t, self.d, self.disk = terminal, terminal.device, terminal.disk

    def commands(self) -> Table:
        return {
            "ls": (self.ls, "list files (-l owners and sizes, -a hidden ones too, -h -t -S -r -R -d)"),
            "cd": (self.cd, "go to another folder (cd - goes back)"),
            "pwd": (lambda args: self.d.files.real(self.t.cwd) if "-P" in args else self.t.cwd, "show which folder this is"),
            "cat": (self.cat, "show files, such as /etc/hosts or /var/log/syslog (-n with line numbers)"),
            "cp": (self.cp, "copy files (-r with whole folders, -p keep the time)"),
            "mv": (self.mv, "move or rename files"),
            "rm": (self.rm, "delete files (-r with whole folders, -f without complaining)"),
            "mkdir": (self.mkdir, "make a folder (-p with those above it, -m MODE)"),
            "rmdir": (self.rmdir, "delete an empty folder"),
            "touch": (self.touch, "make an empty file, or give one a new time"),
            "ln": (self.ln, "make another name for a file (ln -s FILE NAME)"),
            "readlink": (self.readlink, "where such a name leads (-f all the way)"),
            "realpath": (self.realpath, "the full name of a file"),
            "basename": (self.basename, "the last part of a path"),
            "dirname": (lambda args: "\n".join(posixpath.dirname(a.rstrip("/")) or ("/" if a.startswith("/") else ".") for a in args),
                        "a path without its last part"),
            "chmod": (self.chmod, "who may read, write and run a file (chmod 640 FILE, chmod +x FILE, -R)"),
            "chown": (self.chown, "give a file to somebody (chown ann:www-data FILE, -R)"),
            "chgrp": (lambda args: self.chown([a for a in args[:-1] if a.startswith("-")] + [":" + next(
                a for a in args if not a.startswith("-"))] + [a for a in args if not a.startswith("-")][1:])
                if len(args) > 1 else self._use("chgrp"), "give a file to a group"),
            "stat": (self.stat, "everything that is known about a file"),
            "file": (self.file, "what kind of file it is"),
            "find": (self.find, "search for files (find / -name '*.conf' -size +1k -type f -exec cat {} \\;)"),
            "du": (self.du, "how much space folders take (-sh)"),
            "tree": (self.tree, "draw a folder and what is in it"),
            "mktemp": (self.mktemp, "make an empty file with a name nobody has (-d a folder)"),
            "dd": (self.dd, "copy bytes (dd if=/dev/zero of=FILE bs=1M count=10)"),
            **({"fallocate": (self.fallocate, "take room on the disk (fallocate -l 10M FILE)")} if self.t.device.os == "linux" else {}),
            "truncate": (self.truncate, "make a file shorter or longer (truncate -s 1M FILE)"),
            "cmp": (self.cmp, "whether two files are the same"),
        }

    @staticmethod
    def _use(name: str) -> str:
        raise TerminalError(f"missing operand\nTry '{name} --help' for more information.")

    def _say(self, name: str, text: str) -> None:
        self.t.complain(f"{name}: {text}")

    # --- looking ------------------------------------------------------------------------------------
    def ls(self, args: "list[str]") -> str:
        opts, names = options(args, "alhtrS1RdAFinoGCpsum", "w", {"all": "a", "almost-all": "A", "human-readable": "h", "recursive": "R",
                                                              "color": "", "directory": "d", "reverse": "r"})
        names = names or ["."]
        files, folders, trouble = [], [], False
        for name in names:
            try:
                entry = self.disk.entry(name, last="l" not in opts and "d" not in opts or name.endswith("/"))
            except SpectreError as exc:
                if self.disk.exists(name, last=False):  # a link that leads nowhere
                    e = self.disk.entry(name, last=False)
                    files.append(Entry(name, False, e.size, e.mode, e.owner, e.group, e.changed, e.link))
                    continue
                self._say("ls", f"cannot access '{name}': {reason(exc)}" if not self.t.mac else f"{name}: {reason(exc)}")
                trouble = True
                continue
            if entry.link and entry.link and "d" not in opts and self.disk.is_folder(name) and "l" not in opts:
                folders.append(name)
            elif entry.folder and "d" not in opts:
                folders.append(name)
            else:
                files.append(Entry(name, entry.folder, entry.size, entry.mode, entry.owner, entry.group, entry.changed, entry.link))
        out = []
        if files:
            out.append(self._rows(self._sorted(files, opts), opts))
        queue = sorted(folders) if len(folders) > 1 else folders
        while queue:
            name = queue.pop(0)
            try:
                inside = self._inside(name, opts)
            except SpectreError as exc:
                self._say("ls", f"cannot open directory '{name}': {reason(exc)}" if not self.t.mac else f"{name}: {reason(exc)}")
                continue
            head = [f"{name}:"] if len(names) > 1 or "R" in opts else []
            if {"l", "n", "o", "s"} & set(opts):
                head.append(f"total {sum(self._blocks(e) for e in inside) * (2 if self.t.mac else 1)}")
            out.append("\n".join([*head, *filter(None, [self._rows(inside, opts)])]))
            if "R" in opts:
                queue = [name.rstrip("/") + "/" + e.name for e in inside if e.folder and e.name not in (".", "..")] + queue
        if trouble:
            self.t.status = 2 if not self.t.mac else 1
        return "\n\n".join(out)

    def _inside(self, name: str, opts: "dict[str, str]") -> "list[Entry]":
        found = [e for e in self.disk.list(name) if not e.name.startswith(".") or "a" in opts or "A" in opts]
        if "a" in opts:
            for dots in (".", ".."):
                e = self.disk.entry(name.rstrip("/") + "/" + dots if name != "/" else "/")
                found.append(Entry(dots, True, 0, e.mode, e.owner, e.group, e.changed))
        return self._sorted(found, opts)

    @staticmethod
    def _sorted(found: "list[Entry]", opts: "dict[str, str]") -> "list[Entry]":
        found = sorted(found, key=lambda e: (e.name not in (".", ".."), re.sub(r"[^\w]", "", e.name).lower() or e.name, e.name))
        if "t" in opts:
            found.sort(key=lambda e: -e.changed)
        if "S" in opts:
            found.sort(key=lambda e: -(4096 if e.folder else e.size))
        return found[::-1] if "r" in opts else found

    def _blocks(self, e: Entry) -> int:
        """In KB. The disk gives out 4 KB at a time."""
        return 0 if e.link else 4 if e.folder else -(-e.size // 4096) * 4

    def _rows(self, entries: "list[Entry]", opts: "dict[str, str]") -> str:
        def shown(e: Entry) -> str:
            mark = "/" if e.folder and ("F" in opts or "p" in opts) else "@" if e.link and "F" in opts else \
                "*" if "F" in opts and e.mode & 0o111 and not e.folder else ""
            name = e.name
            if self.t.to_screen and not self.t.mac and re.search(r"[^\w.,:/@%+=~^-]|^~", name):
                name = f"'{name}'" if "'" not in name else f'"{name}"'
            return name + mark
        if not {"l", "n", "o"} & set(opts):
            names = [shown(e) for e in entries]
            if "m" in opts:
                return ", ".join(names)
            if "1" in opts or not self.t.to_screen:
                return "\n".join(names)
            return columns(names)
        size = (lambda e: human(4096 if e.folder else e.size)) if "h" in opts else (lambda e: str(4096 if e.folder else e.size))
        people = self.d.system.people
        who = [(str(a.number) if (a := people.all.get(e.owner)) and "n" in opts else e.owner,
                str(people.groups.get(e.group, e.group)) if "n" in opts else e.group) for e in entries]
        wide = [max([0, *map(len, column)]) for column in (*zip(*who), [size(e) for e in entries])] if entries else [0, 0, 0]
        now, out = self.d.wall.time, []
        for e, (owner, group) in zip(entries, who):
            links = 2 if e.folder else 1
            out.append(f"{rights(e)} {links} {owner:<{wide[0]}} {group:<{wide[1]}} {size(e):>{wide[2]}} {stamp(e, now)} "
                       f"{shown(e)}" + f" -> {e.link}" * bool(e.link))
        return "\n".join(out)

    def cd(self, args: "list[str]") -> str:
        names = [a for a in args if a not in ("--", "-P", "-L")]
        target = names[0] if names else self.t.account.home
        if target == "-":
            if not self.t.before:
                raise TerminalError("OLDPWD not set")
            target = self.t.before
        try:
            entry = self.disk.entry(target)
            if not entry.folder:
                raise TerminalError(f"{target}: Not a directory")
            self.disk.files.check(self.disk.path(target), "x")
            self.disk._do("list", self.disk.path(target)) if self.disk.files.may(self.disk.path(target), "r") else None
        except SpectreError as exc:
            raise TerminalError(f"{reason(exc).lower()}: {target}" if self.t.mac else f"{target}: {reason(exc)}") from None
        before, self.t.before, self.t.cwd = self.t.before, self.t.cwd, self.disk.path(target)
        return self.t.cwd if names[:1] == ["-"] and before else ""

    def cat(self, args: "list[str]") -> str:
        opts, names = options(args, "nbsAETvetu", "", {"number": "n", "show-all": "A"})
        out = []
        for name in names or ["-"]:
            if name == "-":
                out.append(self.t.take_input())
                continue
            try:
                out.append(self.disk.read(name))
            except SpectreError as exc:
                self._say("cat", exc.message)
        text = "".join(out)
        if "s" in opts:
            text = re.sub(r"\n{3,}", "\n\n", text)
        if "A" in opts or "E" in opts or "e" in opts:
            text = text.replace("\t", "^I" if "A" in opts else "\t").replace("\r", "^M").replace("\n", "$\n")
        if "n" in opts or "b" in opts:
            rows, number = [], 0
            for row in text.splitlines(True):
                number += bool(row.strip() or "n" in opts)
                rows.append(f"{number:>6}\t{row}" if row.strip() or "n" in opts else row)
            text = "".join(rows)
        return Exact(text)

    def stat(self, args: "list[str]") -> str:
        opts, names = options(args, "xL", "cf", {"format": "c", "printf": "c"})
        out = []
        for name in names or [self._use("stat")]:
            try:
                e = self.disk.entry(name, last="L" in opts)
            except SpectreError as exc:
                self._say("stat", f"cannot statx '{name}': {reason(exc)}" if not self.t.mac else f"{name}: stat: {reason(exc)}")
                continue
            people, size = self.d.system.people, 4096 if e.folder else e.size
            number = people.all[e.owner].number if e.owner in people.all else 0
            group = people.groups.get(e.group, 0)
            kind = "directory" if e.folder else "symbolic link" if e.link else "regular file" if size else "regular empty file"
            when = datetime.fromtimestamp(e.changed, timezone.utc)
            stamp = f"{when:%Y-%m-%d %H:%M:%S.%f}000 +0000"
            inode = 131072 + sum(map(ord, self.disk.path(name))) * 7
            if "c" in opts or "f" in opts:
                known = {"n": name, "s": size, "a": f"{e.mode:o}", "A": rights(e), "U": e.owner, "G": e.group, "u": number, "g": group,
                         "F": kind, "y": stamp, "Y": int(e.changed), "N": f"'{name}'", "i": inode, "h": 2 if e.folder else 1,
                         "z": size, "Su": e.owner, "Sg": e.group, "Lp": f"{e.mode:o}", "%": "%"}
                out.append(re.sub(r"%(S[ug]|Lp|[a-zA-Z%])", lambda m: str(known.get(m[1], "?")), opts.get("c") or opts["f"]))
                continue
            title = name + f" -> {e.link}" * bool(e.link)
            out.append(f"  File: {title}\n  Size: {size:<10}\tBlocks: {self._blocks(e) * 2:<10} IO Block: 4096   {kind}\n"
                       f"Device: 8,1\tInode: {inode:<11} Links: {2 if e.folder else 1}\n"
                       f"Access: ({e.mode:04o}/{rights(e)})  Uid: ({number:>5}/{e.owner:>8})   Gid: ({group:>5}/{e.group:>8})\n"
                       f"Access: {stamp}\nModify: {stamp}\nChange: {stamp}\n Birth: {stamp}")
        return "\n".join(out)

    def file(self, args: "list[str]") -> str:
        names = [a for a in args if not a.startswith("-")]
        wide, out = max(map(len, names), default=0) + 1, []
        for name in names or [self._use("file")]:
            try:
                e = self.disk.entry(name, last=False)
                if e.link:
                    kind = f"symbolic link to {e.link}"
                elif e.folder:
                    kind = "sticky, directory" if e.mode & 0o1000 else "directory"
                else:
                    kind = sort_of(self.disk.read_bytes(name))
            except SpectreError as exc:
                kind = f"cannot open `{name}' ({reason(exc)})"
            out.append(f"{name + ':':<{wide}} {kind}")
        return "\n".join(out)

    # --- changing ------------------------------------------------------------------------------------------
    def _pairs(self, name: str, names: "list[str]", into: str = "") -> "list[tuple[str, str]]":
        """What to copy or move, and where to."""
        if len(names) < (1 if into else 2):
            raise TerminalError("missing file operand" if not names else f"missing destination file operand after '{names[0]}'")
        sources, target = (names, into) if into else (names[:-1], names[-1])
        if self.disk.is_folder(target):
            return [(s, target.rstrip("/") + "/" + posixpath.basename(self.disk.path(s)) if target != "/" else "/" + posixpath.basename(
                self.disk.path(s))) for s in sources]
        if len(sources) > 1 or target.endswith("/"):
            raise TerminalError(f"target '{target}': {'No such file or directory' if not self.disk.exists(target) else 'Not a directory'}")
        return [(sources[0], target)]

    def _copy(self, source: str, target: str, opts: "dict[str, str]") -> None:
        entry = self.disk.entry(source, last=not {"P", "a", "d"} & set(opts))
        if not entry.folder:
            if entry.link:
                fs = self.d.files
                self.disk.files.check(self.disk.path(target), "w")
                fs.own.link(fs.real(self.disk.path(target), False), entry.link)
                return
            self.disk.copy(source, target)
            if "p" in opts or "a" in opts:
                try:
                    self.disk.own(target, entry.owner if self.t.account.almighty else None, entry.group if self.t.account.almighty else None,
                                  entry.mode, changed=entry.changed)
                except SpectreError:
                    pass
            return
        if self.disk.path(target).startswith(self.disk.path(source) + "/"):
            raise TerminalError(f"cannot copy a directory, '{source}', into itself, '{target}'")
        if not self.disk.is_folder(target):
            self.disk.make_folder(target)
        for inside in self.disk.list(source):
            self._copy(f"{source.rstrip('/')}/{inside.name}", f"{target.rstrip('/')}/{inside.name}", opts)

    def cp(self, args: "list[str]") -> str:
        opts, names = options(args, "rRapfvinudPL", "t", {"recursive": "r", "archive": "a", "verbose": "v", "force": "f", "preserve": "p"})
        out = []
        for source, target in self._pairs("cp", names, opts.get("t", "")):
            try:
                if self.disk.is_folder(source) and not {"r", "R", "a"} & set(opts):
                    self._say("cp", f"-r not specified; omitting directory '{source}'" if not self.t.mac else f"{source} is a directory (not copied).")
                    continue
                if self.disk.path(source) == self.disk.path(target):
                    self._say("cp", f"'{source}' and '{target}' are the same file")
                    continue
                if "n" in opts and self.disk.exists(target):
                    continue
                self._copy(source, target, opts)
                out += [f"'{source}' -> '{target}'"] * ("v" in opts)
            except SpectreError as exc:
                self._say("cp", self._cannot(exc, source, target))
        return "\n".join(out)

    def _cannot(self, exc: SpectreError, source: str, target: str) -> str:
        if exc.message.startswith("cannot "):
            return exc.message
        if not self.disk.exists(source, last=False):
            return f"cannot stat '{source}': {reason(exc)}"
        at_source = exc.message.startswith((source + ":", self.disk.path(source) + ":"))
        return f"cannot open '{source}' for reading: {reason(exc)}" if at_source else \
            f"cannot create regular file '{target}': {reason(exc)}"

    def mv(self, args: "list[str]") -> str:
        opts, names = options(args, "fvinuT", "t", {"verbose": "v", "force": "f"})
        out = []
        for source, target in self._pairs("mv", names, opts.get("t", "")):
            if "n" in opts and self.disk.exists(target):
                continue
            try:
                self.move(source, target)
                out += [f"renamed '{source}' -> '{target}'"] * ("v" in opts)
            except SpectreError as exc:
                self._say("mv", exc.message if exc.message.startswith("cannot ") else
                          f"cannot stat '{source}': {reason(exc)}" if not self.disk.exists(source, last=False) else
                          f"cannot move '{source}' to '{target}': {reason(exc)}")
        return "\n".join(out)

    def move(self, source: str, target: str) -> None:
        """Within the computer's own disk only the name changes. Otherwise it is copied and deleted."""
        disk, fs = self.disk, self.d.files
        entry, a, b = disk.entry(source, last=False), disk.path(source), disk.path(target)
        if (b + "/").startswith(a + "/") and a != b:
            raise TerminalError(f"cannot move '{source}' to a subdirectory of itself, '{target}'")
        disk.files.check(a, "c")
        disk.files.check(b, "c")
        (files, old), (there, new) = fs.find(a, False), fs.find(b, False)
        if files is fs.own and there is fs.own and old not in fs.own.made and not any(m != "/" and (m + "/").startswith(a + "/") for m in fs.mounts):
            own = fs.own
            if old == new:
                return
            if posixpath.dirname(new) not in own.folders:
                raise TerminalError("No such file or directory")
            if own.has(new) and not (fs.folded and old.lower() == new.lower()):
                if new in own.folders:
                    if not entry.folder:
                        raise TerminalError("Is a directory")
                elif new in own.made:
                    disk.write_bytes(target, disk.read_bytes(source))
                    disk.remove(source)
                    return
                elif entry.folder:
                    raise TerminalError("Not a directory")
                own.delete(new)
            for some in (own.data, own.links, own.facts):
                for path in [p for p in some if p == old or p.startswith(old + "/")]:
                    some[new + path[len(old):]] = some.pop(path)  # type: ignore[attr-defined, index]
            for path in [p for p in own.folders if p == old or p.startswith(old + "/")]:
                own.folders.discard(path)
                own.folders.add(new + path[len(old):])
            return
        self._copy(source, target, {"p": ""})
        self._remove(source)

    def _remove(self, name: str) -> None:
        entry = self.disk.entry(name, last=False)
        if entry.folder:
            for inside in self.disk.list(name):
                self._remove(f"{name.rstrip('/')}/{inside.name}")
        self.disk.remove(name)

    def rm(self, args: "list[str]") -> str:
        opts, names = options(args, "rRfvidI", "", {"recursive": "r", "force": "f", "no-preserve-root": "N", "verbose": "v"})
        if not names and "f" not in opts:
            self._use("rm")
        out, deep = [], "r" in opts or "R" in opts
        for name in names:
            path = self.disk.path(name)
            if path == "/" and deep and "N" not in opts:
                self._say("rm", "it is dangerous to operate recursively on '/'\nrm: use --no-preserve-root to override this failsafe")
                continue
            if posixpath.basename(name.rstrip("/")) in (".", "..") and deep:
                self._say("rm", f"refusing to remove '.' or '..' directory: skipping '{name}'")
                continue
            try:
                entry = self.disk.entry(name, last=False)
                if entry.folder and not deep:
                    self._say("rm", f"cannot remove '{name}': Is a directory" if not self.t.mac else f"{name}: is a directory")
                    continue
                self._remove(name)
                out += [f"removed '{name}'"] * ("v" in opts)
            except SpectreError as exc:
                if "f" in opts and reason(exc) == "No such file or directory":
                    continue
                self._say("rm", f"cannot remove '{name}': {reason(exc)}" if not self.t.mac else f"{name}: {reason(exc)}")
        return "\n".join(out)

    def mkdir(self, args: "list[str]") -> str:
        opts, names = options(args, "pv", "m", {"parents": "p", "verbose": "v", "mode": "m"})
        out = []
        for name in names or [self._use("mkdir")]:
            todo = [name]
            while "p" in opts and posixpath.dirname(todo[0].rstrip("/")) not in ("", "/", todo[0]):
                todo.insert(0, posixpath.dirname(todo[0].rstrip("/")))
            for step in todo:
                if "p" in opts and self.disk.is_folder(step):
                    continue
                try:
                    self.disk.make_folder(step)
                    if "m" in opts and step == name:
                        self.disk.own(step, mode=new_mode(opts["m"], 0o755, True))
                    out += [f"mkdir: created directory '{step}'"] * ("v" in opts)
                except SpectreError as exc:
                    self._say("mkdir", f"cannot create directory '{name}': {reason(exc)}" if not self.t.mac else f"{name}: {reason(exc)}")
                    break
        return "\n".join(out)

    def rmdir(self, args: "list[str]") -> str:
        for name in [a for a in args if not a.startswith("-")] or [self._use("rmdir")]:
            try:
                if not self.disk.entry(name, last=False).folder:
                    raise TerminalError("Not a directory")
                self.disk.remove(name)
            except SpectreError as exc:
                self._say("rmdir", f"failed to remove '{name}': {reason(exc)}" if not self.t.mac else f"{name}: {reason(exc)}")
        return ""

    def touch(self, args: "list[str]") -> str:
        opts, names = options(args, "acm", "dtr", {"date": "d", "no-create": "c", "reference": "r"})
        when = self.d.wall.time
        if "d" in opts:
            try:
                when = moment(opts["d"], when)
            except ValueError:
                raise TerminalError(f"invalid date format '{opts['d']}'") from None
        elif "r" in opts:
            when = self.disk.entry(opts["r"]).changed
        for name in names or [self._use("touch")]:
            try:
                if not self.disk.exists(name):
                    if "c" in opts:
                        continue
                    self.disk.write_bytes(name, b"")
                elif not self.disk.files.may(self.disk.path(name), "w"):
                    raise TerminalError("Permission denied")
                if self.d.files.find(self.disk.path(name))[0] is self.d.files.own:
                    self.d.files.own.own(self.d.files.real(self.disk.path(name)), changed=when)
            except SpectreError as exc:
                self._say("touch", f"cannot touch '{name}': {reason(exc)}" if not self.t.mac else f"{name}: {reason(exc)}")
        return ""

    def ln(self, args: "list[str]") -> str:
        opts, names = options(args, "sfnvr", "", {"symbolic": "s", "force": "f"})
        if not names:
            self._use("ln")
        target = names[0]
        name = names[1] if len(names) > 1 else posixpath.basename(target)
        if self.disk.is_folder(name) and "n" not in opts:
            name = name.rstrip("/") + "/" + posixpath.basename(target.rstrip("/"))
        fs, path = self.d.files, self.disk.path(name)
        try:
            if self.disk.exists(name, last=False):
                if "f" not in opts:
                    raise TerminalError("File exists")
                self.disk.remove(name)
            self.disk.files.check(path, "w")
            if "s" not in opts:  # a second name for the same file cannot be told from a copy, except by changing it
                self.disk.copy(target, name)
                return ""
            files, inside = fs.find(path, False)
            if files is not fs.own:
                raise TerminalError("Operation not permitted")
            fs.own.link(inside, target)
            fs.own.own(inside, self.t.account.name, self.t.account.group)
        except SpectreError as exc:
            raise TerminalError(f"failed to create {'symbolic' if 's' in opts else 'hard'} link '{name}': {reason(exc)}"
                                if not self.t.mac else f"{name}: {reason(exc)}") from None
        return ""

    def readlink(self, args: "list[str]") -> str:
        opts, names = options(args, "fenm")
        if "f" in opts or "e" in opts:
            return self.realpath(names)
        out = []
        for name in names:
            try:
                out += [e.link] if (e := self.disk.entry(name, last=False)).link else []
            except SpectreError:
                pass
        self.t.status = int(len(out) < len(names) or not names)
        return "\n".join(out)

    def realpath(self, args: "list[str]") -> str:
        out = []
        for name in (a for a in args if not a.startswith("-")):
            if not self.disk.exists(name):
                raise TerminalError(f"{name}: No such file or directory")
            out.append(self.d.files.real(self.disk.path(name)))
        return "\n".join(out)

    def basename(self, args: "list[str]") -> str:
        if not args:
            self._use("basename")
        name = posixpath.basename(args[0].rstrip("/")) or "/"
        return name[:-len(args[1])] if args[1:] and args[1] and name.endswith(args[1]) and name != args[1] else name

    def _below(self, names: "list[str]", deep: bool) -> "list[str]":
        return [found for name in names for found, _ in (self.disk.walk(name) if deep else [(name, None)])]

    def chmod(self, args: "list[str]") -> str:
        # "-x" is a mode here, and not an option
        opts = {a[1:] for a in args if re.fullmatch("-[Rvfc]+|--recursive", a)}
        rest = [a for a in args if not re.fullmatch("-[Rvfc]+|--recursive", a)]
        if len(rest) < 2:
            raise TerminalError(f"missing operand after '{rest[0]}'" if rest else "missing operand")
        deep = any("R" in o or "recursive" in o for o in opts)
        try:
            new_mode(rest[0], 0, False)
        except TerminalError as exc:
            raise TerminalError(exc.message + ("" if self.t.mac else "\nTry 'chmod --help' for more information.")) from None
        for name in rest[1:]:
            try:
                for one in self._below([name], deep):
                    e = self.disk.entry(one)
                    self.disk.own(one, mode=new_mode(rest[0], e.mode, e.folder))
            except SpectreError as exc:
                self._say("chmod", f"cannot access '{name}': {reason(exc)}" if "No such" in exc.message else
                          f"changing permissions of '{name}': {reason(exc)}")
        return ""

    def chown(self, args: "list[str]") -> str:
        opts, rest = options(args, "Rvhf", "", {"recursive": "R"})
        if len(rest) < 2:
            raise TerminalError(f"missing operand after '{rest[0]}'" if rest else "missing operand")
        who, mark, group = rest[0].partition(":")
        people = self.d.system.people
        account = people.find(who) or next((a for a in people.all.values() if str(a.number) == who), None) if who else None
        if who and not account:
            raise TerminalError(f"invalid user: '{rest[0]}'")
        if mark and not group and account:
            group = account.group
        group = people.group_name(int(group)) if group.isdigit() else group
        if group and group not in people.groups:
            raise TerminalError(f"invalid group: '{rest[0]}'")
        for name in rest[1:]:
            try:
                for one in self._below([name], "R" in opts):
                    self.disk.own(one, account.name if account else None, group or None, last="h" not in opts)
            except SpectreError as exc:
                self._say("chown", f"cannot access '{name}': {reason(exc)}" if "No such" in exc.message else
                          f"changing ownership of '{name}': {reason(exc)}")
        return ""

    def mktemp(self, args: "list[str]") -> str:
        random = self.d.clock.random
        name = "/tmp/tmp." + "".join(random.choice("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") for _ in range(10))
        if "-d" in args:
            self.disk.make_folder(name)
        else:
            self.disk.write_bytes(name, b"")
        self.disk.own(name, mode=0o700 if "-d" in args else 0o600)
        return name

    def truncate(self, args: "list[str]") -> str:
        opts, names = options(args, "c", "s", {"size": "s"})
        size = amount(opts.get("s", ""))
        if size is None:
            raise TerminalError("you must specify either '--size' or '--reference'" if "s" not in opts else f"Invalid number: '{opts['s']}'")
        for name in names:
            old = self.disk.read_bytes(name) if self.disk.exists(name) else b""
            if size > self.d.files.own.size:
                raise TerminalError(f"failed to truncate '{name}' at {size} bytes: File too large")
            if size > 50_000_000:
                raise TerminalError("files over 50 MB are not simulated")
            self.disk.write_bytes(name, old[:size] + bytes(size - len(old[:size])))
        return ""

    def fallocate(self, args: "list[str]") -> str:
        opts, names = options(args, "nvxz", "lo", {"length": "l"})
        size = amount(opts.get("l", ""))
        if size is None or len(names) != 1:
            raise TerminalError("no length argument specified" if "l" not in opts else "invalid length value specified" if size is None else
                                "no filename specified")
        own = self.d.files.own
        if size > own.size - own.used:
            raise TerminalError("fallocate failed: No space left on device")
        if size > 50_000_000:
            raise TerminalError("files over 50 MB are not simulated")
        old = self.disk.read_bytes(names[0]) if self.disk.exists(names[0]) else b""
        self.disk.write_bytes(names[0], old + bytes(max(0, size - len(old))))
        return ""

    def dd(self, args: "list[str]") -> str:
        given = dict(a.partition("=")[::2] for a in args)
        wrong = next((a for a in args if a.partition("=")[0] not in ("if", "of", "bs", "ibs", "obs", "count", "skip", "seek", "conv", "status", "oflag",
                                                                   "iflag")), None)
        if wrong:
            raise TerminalError(f"unrecognized operand '{wrong}'")
        number = {k: amount(given.get(k, usual)) for k, usual in (("bs", given.get("ibs", "512")), ("count", "-1"), ("skip", "0"), ("seek", "0"))}
        block, most = number["bs"], number["count"] if "count" in given else None
        for name, value in number.items():
            if name in given and (value is None or name == "bs" and value < 1):
                raise TerminalError(f"invalid number: '{given[name]}'")
        assert block and number["skip"] is not None and number["seek"] is not None
        source, limit = given.get("if", ""), 50_000_000
        if source in ("/dev/zero", "/dev/urandom", "/dev/random"):
            if most is None or block * most > limit:
                raise TerminalError("files over 50 MB are not simulated")
            size = block * most
            data = bytes(size) if source == "/dev/zero" else self.d.clock.random.randbytes(size)
        else:
            data = (self.disk.read_bytes(source) if source else self.t.take_input().encode())[number["skip"] * block:]
            data = data if most is None else data[:block * most]
        out = data.decode("utf-8", "replace") if "of" not in given else ""
        if given.get("of") not in (None, "/dev/null"):
            old = self.disk.read_bytes(given["of"]) if self.disk.exists(given["of"]) else b""
            at = number["seek"] * block
            kept = old[at + len(data):] if "notrunc" in given.get("conv", "") else b""
            self.disk.write_bytes(given["of"], old[:at] + bytes(max(0, at - len(old))) + data + kept)
        full, part = divmod(len(data), block)
        records = f"{full}+{int(part > 0)}"
        if given.get("status") != "none":
            n, seconds = len(data), max(len(data) / 1.5e9, 0.00005)
            def short(step: int, names: str) -> str:
                power = max(k for k in range(4) if n >= step ** k or not k)
                value = n / step ** power
                return f"{value:.{int(value < 10)}f} {names.split()[power]}"
            size = ", ".join(x for x, least in ((short(1000, "B kB MB GB"), 1000), (short(1024, "B KiB MiB GiB"), 1024)) if n >= least)
            lines = [f"{records} records in", f"{records} records out",
                     f"{n} byte{'s' * (n != 1)}{f' ({size})' if size else ''} copied, {seconds:.6g} s, {n / seconds / 1e9:.1f} GB/s" if given.get("status") != "noxfer" else ""]
            self.t.complain("\n".join(x for x in lines if x))
        return Exact(out)

    def cmp(self, args: "list[str]") -> str:
        names = [a for a in args if not a.startswith("-")]
        if len(names) != 2:
            self._use("cmp")
        a, b = map(self.disk.read_bytes, names)
        if a == b:
            return ""
        self.t.status = 1
        at = next((n for n, (x, y) in enumerate(zip(a, b)) if x != y), None)
        if at is None:
            short = names[len(a) > len(b)]
            return f"cmp: EOF on {short} after byte {min(len(a), len(b))}"
        return f"{names[0]} {names[1]} differ: byte {at + 1}, line {a[:at].count(10) + 1}"

    # --- searching ----------------------------------------------------------------------------------------------
    def find(self, args: "list[str]") -> str:
        places, queue = [], list(args)
        while queue and not (queue[0].startswith("-") or queue[0] in ("!", "(")):
            places.append(queue.pop(0))
        limits, out, batches = {"-maxdepth": 99, "-mindepth": 0}, [], []
        acts, last = "-delete" in queue, "-delete" in queue or "-depth" in queue
        Test = Callable[[str, Entry, int], bool]  # the name, what it is, and how deep

        def value(flag: str) -> str:
            if not queue:
                raise TerminalError(f"missing argument to `{flag}'")
            return queue.pop(0)

        def compare(flag: str, text: str, size: "Callable[[Entry], float]") -> "Test":
            sign, count = text[:1] if text[:1] in "+-" else "", text.lstrip("+-")
            if not count.isdigit():
                raise TerminalError(f"invalid argument `{text}' to `{flag}'")
            n = int(count)
            return lambda _, e, __: size(e) > n if sign == "+" else size(e) < n if sign == "-" else size(e) == n

        def either() -> "Test":
            ways = [both()]
            while queue and queue[0] in ("-o", "-or", ","):
                queue.pop(0)
                ways.append(both())
            return lambda p, e, n: any(w(p, e, n) for w in ways)

        def both() -> "Test":
            steps = []
            while queue and queue[0] not in ("-o", "-or", ",", ")"):
                if queue[0] in ("-a", "-and"):
                    queue.pop(0)
                    continue
                steps.append(one())
            return lambda p, e, n: all(s(p, e, n) for s in steps)

        def said(text: str) -> bool:
            out.append(text)
            return True

        def printed(p: str, e: Entry, form: str) -> str:
            base = posixpath.basename(p.rstrip("/")) or "/"
            known = {"p": p, "f": base, "s": str(e.size), "m": f"{e.mode:o}", "M": rights(e), "u": e.owner, "g": e.group, "h": posixpath.dirname(p) or ".",
                     "y": "d" if e.folder else "l" if e.link else "f", "l": e.link, "%": "%", "P": p.partition("/")[2], "d": str(p.count("/")),
                     "t": f"{datetime.fromtimestamp(e.changed, timezone.utc):%a %b %d %H:%M:%S.0000000000 %Y}", "T@": f"{e.changed:.10f}",
                     "TY": f"{datetime.fromtimestamp(e.changed, timezone.utc):%Y}", "T+": f"{datetime.fromtimestamp(e.changed, timezone.utc):%Y-%m-%d+%H:%M:%S.0000000000}"}
            return re.sub(r"%(-?\d*)(T.|.)", lambda m: ("%" + m[1] + "s") % known.get(m[2], m[0]), escaped(form))

        def one() -> "Test":
            nonlocal acts
            flag = queue.pop(0)
            if flag in ("!", "-not"):
                if not queue:
                    raise TerminalError(f"expected an expression after '{flag}'")
                turned = one()
                return lambda p, e, n: not turned(p, e, n)
            if flag == "(":
                inside = either()
                if not queue:
                    raise TerminalError("invalid expression; I was expecting to find a ')' somewhere but did not see one.")
                queue.pop(0)
                return inside
            if flag in ("-xdev", "-mount", "-depth", "-true", "-noleaf", "-follow", "-regextype"):
                if flag == "-regextype":
                    value(flag)
                return lambda *_: True
            if flag in ("-print", "-print0", "-printf", "-ls", "-delete", "-quit", "-prune"):
                acts |= flag != "-prune"
                if flag == "-printf":
                    form = value(flag)
                    return lambda p, e, _: said(printed(p, e, form))
                if flag == "-ls":
                    return lambda p, e, _: said(f"{self._blocks(e):>8} {rights(e)} {1:>3} {e.owner:<8} {e.group:<8} {e.size:>8} {stamp(e, self.d.wall.time)} {p}\n")
                if flag == "-delete":
                    def delete(p: str, _: Entry, __: int) -> bool:
                        try:
                            self.disk.remove(p)
                        except SpectreError as exc:
                            self._say("find", f"cannot delete '{p}': {reason(exc)}")
                            return False
                        return True
                    return delete
                if flag == "-prune":
                    return lambda p, _, __: bool(pruned.add(p)) or True  # type: ignore[func-returns-value]
                if flag == "-quit":
                    def quit_(*_: Any) -> bool:
                        raise StopIteration
                    return quit_
                return lambda p, _, __: said(p + ("\0" if flag == "-print0" else "\n"))
            if flag == "-empty":
                return lambda p, e, _: not e.size and not e.link if not e.folder else not self.disk.list(p)
            if flag in ("-readable", "-writable", "-executable"):
                return lambda p, _, __: self.disk.files.may(self.disk.path(p), {"r": "r", "w": "w", "e": "x"}[flag[1]])
            if flag in ("-exec", "-ok", "-execdir"):
                acts = True
                end = next((n for n, w in enumerate(queue) if w == ";" or w == "+" and n and queue[n - 1] == "{}"), None)
                if end is None:
                    raise TerminalError(f"missing argument to `{flag}'")
                words, how = queue[:end], queue[end]
                del queue[:end + 1]
                if how == "+":
                    names: "list[str]" = []
                    batches.append((words[:-1], names))
                    return lambda p, _, __: bool(names.append(p)) or True  # type: ignore[func-returns-value]

                def run(p: str, _: Entry, __: int) -> bool:
                    kept, self.t.status = self.t.status, 0
                    out.append(self.t.inner([w.replace("{}", p) for w in words]))
                    good, self.t.status = not self.t.status, kept
                    return good
                return run
            if flag in limits:
                text = value(flag)
                if not text.isdigit():
                    raise TerminalError(f"Expected a positive decimal integer argument to {flag}, but got ‘{text}’")
                limits[flag] = int(text)
                return lambda *_: True
            if flag not in ("-name", "-iname", "-path", "-wholename", "-ipath", "-type", "-user", "-group", "-perm", "-size", "-mtime", "-mmin", "-newer",
                            "-regex", "-iregex", "-uid", "-gid", "-links", "-lname"):
                raise TerminalError(f"unknown predicate `{flag}'" if flag.startswith("-") else f"paths must precede expression: `{flag}'")
            v = value(flag)
            if flag in ("-name", "-iname", "-path", "-wholename", "-ipath"):
                fold = flag[1] == "i"
                find = re.compile(fnmatch.translate(v), re.I if fold else 0)
                return lambda p, _, __: bool(find.match((posixpath.basename(p.rstrip("/")) or "/") if flag.endswith("name") and flag != "-wholename" else p))
            if flag in ("-regex", "-iregex"):
                find = re.compile(v.replace("\\(", "(").replace("\\)", ")").replace("\\|", "|"), re.I if flag[1] == "i" else 0)
                return lambda p, _, __: bool(find.fullmatch(p))
            if flag == "-lname":
                return lambda _, e, __: bool(e.link) and fnmatch.fnmatchcase(e.link, v)
            if flag == "-type":
                return lambda _, e, __: ("d" if e.folder else "l" if e.link else "f") in v
            if flag in ("-user", "-group"):
                known = self.d.system.people.find(v) if flag == "-user" else v in self.d.system.people.groups
                if not known:
                    raise TerminalError(f"‘{v}’ is not the name of a known {flag[1:]}")
                return lambda _, e, __: (e.owner if flag == "-user" else e.group) == v
            if flag in ("-uid", "-gid"):
                return compare(flag, v, lambda e: self.disk.files.numbers(e)[flag == "-gid"])
            if flag == "-links":
                return compare(flag, v, lambda e: 2 if e.folder else 1)
            if flag == "-perm":
                bits = int(v.lstrip("-/"), 8) if re.fullmatch("[-/]?[0-7]+", v) else new_mode(v.lstrip("-/"), 0, False)
                return lambda _, e, __: e.mode & bits == bits if v[0] == "-" else bool(e.mode & bits) if v[0] == "/" else e.mode == bits
            if flag == "-size":
                unit = {"c": 1, "k": 1024, "M": 1024 ** 2, "G": 1024 ** 3, "b": 512}.get(v[-1:], 512)
                return compare(flag, v.rstrip("ckMGb"), lambda e: -(-(4096 if e.folder else e.size) // unit))
            if flag in ("-mtime", "-mmin"):
                return compare(flag, v, lambda e: (self.d.wall.time - e.changed) // (86400 if flag == "-mtime" else 60))
            when = self.disk.entry(v).changed
            return lambda _, e, __: e.changed > when
        pruned: "set[str]" = set()
        fits = either()
        if queue:
            raise TerminalError("invalid expression; you have used a binary operator '-o' with nothing before it." if queue[0] != ")" else
                                "invalid expression; you have too many ')'")

        def check(name: str, entry: Entry, deep: int) -> None:
            if deep >= limits["-mindepth"] and fits(name, entry, deep) and not acts:
                out.append(name + "\n")

        def visit(name: str, deep: int) -> None:
            try:
                entry = self.disk.entry(name, last=False)
            except SpectreError as exc:
                self._say("find", f"‘{name}’: {reason(exc)}" if not self.t.mac else f"{name}: {reason(exc)}")
                return
            if not last:
                check(name, entry, deep)
            if entry.folder and deep < limits["-maxdepth"] and name not in pruned:
                try:
                    inside = self.disk.list(name)
                except SpectreError as exc:
                    inside = []
                    self._say("find", f"‘{name}’: {reason(exc)}" if not self.t.mac else f"{name}: {reason(exc)}")
                for e in inside:
                    visit(name.rstrip("/") + "/" + e.name if name != "/" else "/" + e.name, deep + 1)
            if last:
                check(name, entry, deep)
        try:
            for place in places or ["."]:
                visit(place, 0)
        except StopIteration:
            pass
        for words, names in batches:
            if names:
                out.append(self.t.inner([*words, *names]))
        return Exact("".join(out))

    def _weigh(self, name: str) -> int:
        """KB, with everything in it."""
        entry = self.disk.entry(name, last=False)
        if not entry.folder:
            return self._blocks(entry)
        total = 4
        for e in self.disk.list(name):
            total += self._weigh(f"{name.rstrip('/')}/{e.name}")
        return total

    def du(self, args: "list[str]") -> str:
        opts, names = options(args, "shackmbx", "d", {"summarize": "s", "human-readable": "h", "max-depth": "d", "all": "a"})
        out = []

        def show(kb: int, name: str) -> None:
            out.append(f"{human(kb * 1024) if 'h' in opts else str(-(-kb // 1024)) if 'm' in opts else str(kb * 1024) if 'b' in opts else str(kb)}\t{name}")

        def visit(name: str, deep: int) -> int:
            entry = self.disk.entry(name, last=False)
            if not entry.folder:
                total = self._blocks(entry)
                if deep == 0 or "a" in opts and deep <= deepest:
                    show(total, name)
                return total
            total = 4
            try:
                inside = self.disk.list(name)
            except SpectreError as exc:
                self._say("du", f"cannot read directory '{name}': {reason(exc)}")
                inside = []
            for e in inside:
                total += visit(name.rstrip("/") + "/" + e.name, deep + 1)
            if deep <= deepest:
                show(total, name)
            return total
        deepest = 0 if "s" in opts else int(opts.get("d") or 99)
        whole = 0
        for name in names or ["."]:
            try:
                whole += visit(name, 0)
            except SpectreError as exc:
                self._say("du", f"cannot access '{name}': {reason(exc)}")
        if "c" in opts:
            show(whole, "total")
        return "\n".join(out)

    def tree(self, args: "list[str]") -> str:
        opts, names = options(args, "adfphs", "L")
        deepest, count = int(opts.get("L") or 99), [0, 0]
        out = []

        def visit(name: str, before: str, deep: int) -> None:
            inside = [e for e in self.disk.list(name) if ("a" in opts or not e.name.startswith(".")) and ("d" not in opts or e.folder)]
            for n, e in enumerate(inside):
                last = n == len(inside) - 1
                count[not e.folder] += 1
                out.append(f"{before}{'└── ' if last else '├── '}{e.name}" + f" -> {e.link}" * bool(e.link))
                if e.folder and deep < deepest:
                    try:
                        visit(f"{name.rstrip('/')}/{e.name}", before + ("    " if last else "│   "), deep + 1)
                    except SpectreError:
                        out[-1] += "  [error opening dir]"
        for name in names or ["."]:
            out.append(name)
            try:
                visit(name, "", 1)
            except SpectreError:
                out[-1] += "  [error opening dir]"
                self.t.status = 2
        return "\n".join([*out, "", f"{count[0]} director{'y' if count[0] == 1 else 'ies'}" + (
            f", {count[1]} file{'s' * (count[1] != 1)}" if "d" not in opts else "")])


def columns(names: "list[str]", wide: int = 80) -> str:
    """Side by side, going down first, as ls shows them on a screen."""
    if not names:
        return ""
    if sum(len(n) + 2 for n in names) - 2 <= wide:
        return "  ".join(names)
    for rows in range(1, len(names) + 1):
        parts = [names[n:n + rows] for n in range(0, len(names), rows)]
        widths = [max(map(len, part)) + 2 for part in parts]
        if sum(widths) - 2 <= wide or rows == len(names):
            return "\n".join("".join(f"{part[r]:<{w}}" for part, w in zip(parts, widths) if r < len(part)).rstrip() for r in range(rows))
    return ""


def amount(text: str) -> "int | None":
    """10, 4K, 1M."""
    found = re.fullmatch(r"(\d+)([KMGkmg]?)[Bb]?", text)
    return int(found[1]) * 1024 ** " KMG".index(found[2].upper() or " ") if found else None


def sort_of(data: bytes) -> str:
    """What "file" says about some content."""
    if not data:
        return "empty"
    if data.startswith(b"\x7fELF"):
        return "ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, stripped"
    if data.startswith((b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4")):
        return "pcap capture file, microsecond ts (little-endian) - version 2.4 (Ethernet, capture length 262144)"
    if data.startswith(b"#!"):
        program = data.split(b"\n")[0][2:].decode("utf-8", "replace").strip()
        name = {"bash": "Bourne-Again shell", "sh": "POSIX shell"}.get(posixpath.basename(program.split()[0]) if program else "", f"a {program}")
        return f"{name} script, ASCII text executable"
    for mark, name in ((b"-----BEGIN CERTIFICATE", "PEM certificate"), (b"-----BEGIN OPENSSH PRIVATE KEY", "OpenSSH private key"),
                       (b"ssh-ed25519 ", "OpenSSH ED25519 public key"), (b"<!DOCTYPE html", "HTML document, ASCII text"),
                       (b"<html", "HTML document, ASCII text"), (b"{", "JSON text data")):
        if data.startswith(mark):
            return name
    try:
        text = data.decode()
    except UnicodeDecodeError:
        return "data"
    if "\0" in text:
        return "data"
    kind = "ASCII text" if text.isascii() else "Unicode text, UTF-8 text"
    return kind + ", with CRLF line terminators" * ("\r\n" in text) + ", with no line terminators" * ("\n" not in text)


__all__ = ["FileCommands", "options"]
