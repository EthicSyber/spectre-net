"""Files on a computer: its own, and those of other machines that it has mounted.

Everything takes a callback, because a file may be on the other side of the network.
"""
from __future__ import annotations

import json
import posixpath
import re
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Any, Callable, Protocol

from .errors import ConfigurationError, DeniedError, FileError, NoFileError, SpectreError, StorageError

if TYPE_CHECKING:
    from .devices import Device
    from .people import Account

BLOCK = 512
TABLE = 2048  # blocks at the start of a disk that hold the list of files
MARK = b"SPFS1\n"
Done = Callable[[Any, "SpectreError | None"], None]


@dataclass(frozen=True)
class Entry:
    """Something in a folder. ``mode`` has the nine bits of rwxrwxrwx, and ``changed`` is in seconds since 1970."""

    name: str
    folder: bool
    size: int = 0
    mode: int = -1
    owner: str = "root"
    group: str = "root"
    changed: float = 0.0
    link: str = ""  # where a symbolic link leads

    def __post_init__(self) -> None:
        if self.mode < 0:
            object.__setattr__(self, "mode", 0o755 if self.folder else 0o644)


@dataclass(frozen=True)
class Facts:
    """Who a file belongs to, what others may do with it, and when it was changed."""

    owner: str = "root"
    group: str = "root"
    mode: int = 0o644
    changed: float = 0.0


@dataclass
class Made:
    """A file that is not kept anywhere, because what is in it is known already. Without ``write`` nobody can change it."""

    read: "Callable[[], str]"
    write: "Callable[[str], None] | None" = None
    mode: int = 0o644
    owner: str = "root"
    group: str = "root"
    size: int = -1  # when the real thing is much longer than what "read" gives


CLAIM = b"SPNSIZE"


def claim(data: bytes, length: int, used: int) -> bytes:
    """A file that stands for a much longer one, such as the disk of a virtual machine."""
    return data + CLAIM + length.to_bytes(8, "big") + used.to_bytes(8, "big")


def claimed(data: bytes) -> "tuple[int, int]":
    """How long a file is, and how many bytes it really takes on the disk."""
    if data[-23:-16] == CLAIM:
        return int.from_bytes(data[-16:-8], "big"), int.from_bytes(data[-8:], "big")
    return len(data), len(data)


def tidy(path: str) -> str:
    """An absolute path without "." and ".."."""
    path = posixpath.normpath("/" + path.replace("\\", "/"))
    return "/" + path.lstrip("/")


class Files(Protocol):
    """What every kind of storage offers. Paths start at its own top folder."""

    source: str
    kind: str

    def read(self, path: str, done: Done) -> None: ...
    def write(self, path: str, data: bytes, done: Done) -> None: ...
    def remove(self, path: str, done: Done) -> None: ...
    def make_folder(self, path: str, done: Done) -> None: ...
    def list(self, path: str, done: Done) -> None: ...
    def space(self, done: Done) -> None: ...  # bytes in all, and bytes used


class MemoryFiles:
    """Files in the computer itself."""

    kind = "ext4"

    def __init__(self, size: int = 64 * 10 ** 9, source: str = "/dev/sda1") -> None:
        self.size, self.source = size, source
        self.data: dict[str, bytes] = {}
        self.folders: set[str] = {"/"}
        self.facts: dict[str, Facts] = {}
        self.links: dict[str, str] = {}  # symbolic links, and where they lead
        self.made: dict[str, Made] = {}
        self.system = 0  # bytes that the operating system itself takes
        self.now: Callable[[], float] = lambda: 0.0  # for the time on new files

    @property
    def used(self) -> int:
        return self.system + sum(claimed(data)[1] for data in self.data.values())

    def facts_of(self, path: str) -> Facts:
        if path in self.made:
            made = self.made[path]
            return Facts(made.owner, made.group, made.mode, self.now())
        return self.facts.get(path) or Facts(mode=0o755 if path in self.folders else 0o777 if path in self.links else 0o644)

    def _new(self, path: str, mode: int) -> None:
        """A new file belongs to whoever has the folder it is in."""
        above = self.facts_of(posixpath.dirname(path))
        self.facts[path] = Facts(above.owner, above.group, mode, self.now())

    def own(self, path: str, owner: str | None = None, group: str | None = None, mode: int | None = None,
            changed: float | None = None) -> None:
        """Change what is known about a file or folder."""
        if not self.has(path):
            raise NoFileError(f"{path}: No such file or directory")
        new = {k: v for k, v in (("owner", owner), ("group", group), ("mode", mode), ("changed", changed)) if v is not None}
        if path in self.made:
            raise FileError(f"{path}: Operation not permitted")
        self.facts[path] = replace(self.facts_of(path), **new)

    def has(self, path: str) -> bool:
        return path in self.folders or path in self.data or path in self.made or path in self.links

    def changed(self, path: str, done: Done) -> None:
        """Something was changed, and is safe once ``done`` was called."""
        done(None, None)

    # these do the work at once, and raise when it cannot be done
    def get(self, path: str) -> bytes:
        if path in self.folders:
            raise FileError(f"{path}: Is a directory")
        if path in self.made:
            return self.made[path].read().encode()
        if path not in self.data:
            raise NoFileError(f"{path}: No such file or directory")
        return self.data[path]

    def put(self, path: str, data: bytes) -> None:
        if path in self.folders:
            raise FileError(f"{path}: Is a directory")
        if path in self.made:
            write = self.made[path].write
            if not write:
                raise DeniedError(f"{path}: Permission denied")
            write(bytes(data).decode("utf-8", "replace"))
            return
        if posixpath.dirname(path) not in self.folders:
            raise NoFileError(f"{path}: {'Not a directory' if posixpath.dirname(path) in self.data else 'No such file or directory'}")
        if self.used - len(self.data.get(path, b"")) + len(data) > self.size:
            raise FileError(f"{path}: No space left on device")
        if path in self.data:
            self.facts[path] = replace(self.facts_of(path), changed=self.now())
        else:
            self._new(path, 0o644)
        self.data[path] = bytes(data)

    def delete(self, path: str) -> None:
        if path in self.made:
            raise FileError(f"{path}: Operation not permitted")
        if path in self.links:
            del self.links[path]
            self.facts.pop(path, None)
            return
        if path in self.folders:
            if path == "/" or self.entries(path):
                raise FileError(f"{path}: Directory not empty")
            self.folders.discard(path)
        else:
            self.get(path)
            del self.data[path]
        self.facts.pop(path, None)

    def folder(self, path: str) -> None:
        if self.has(path):
            raise FileError(f"{path}: File exists")
        if posixpath.dirname(path) not in self.folders:
            raise NoFileError(f"{path}: No such file or directory")
        self._new(path, 0o755)
        self.folders.add(path)

    def link(self, path: str, target: str) -> None:
        """Make a symbolic link."""
        if self.has(path):
            raise FileError(f"{path}: File exists")
        if posixpath.dirname(path) not in self.folders:
            raise NoFileError(f"{path}: No such file or directory")
        self._new(path, 0o777)
        self.links[path] = target

    def folders_to(self, path: str) -> None:
        """Make a folder and all those above it."""
        todo = []
        while path not in self.folders:
            todo.append(path)
            path = posixpath.dirname(path)
        for step in reversed(todo):
            self._new(step, 0o755)
            self.folders.add(step)

    def entry(self, path: str) -> Entry:
        """One file, folder or link."""
        known, name = self.facts_of(path), posixpath.basename(path)
        about = (known.mode, known.owner, known.group, known.changed)
        if path in self.links:
            return Entry(name, False, len(self.links[path]), *about, self.links[path])
        if path in self.folders:
            return Entry(name or "/", True, 0, *about)
        return Entry(name, False, self.size_of(path), *about)

    def size_of(self, path: str) -> int:
        return self.made[path].size if path in self.made and self.made[path].size >= 0 else claimed(self.get(path))[0]

    def entries(self, path: str) -> "list[Entry]":
        if path in self.data or path in self.made:
            return [self.entry(path)]
        if path not in self.folders:
            raise NoFileError(f"{path}: No such file or directory")
        return sorted((self.entry(f) for some in (self.folders, self.data, self.links, self.made) for f in some
                       if f != "/" and posixpath.dirname(f) == path), key=lambda e: e.name)

    # and these fit in with storage that takes its time
    @staticmethod
    def _now(done: Done, action: Callable, *args: Any) -> None:
        try:
            result = action(*args)
        except SpectreError as exc:
            done(None, exc)
        else:
            done(result, None)

    def _change(self, path: str, done: Done, action: Callable, *args: Any) -> None:
        try:
            action(*args)
        except SpectreError as exc:
            done(None, exc)
        else:
            self.changed(path, done)

    def read(self, path: str, done: Done) -> None:
        self._now(done, self.get, path)

    def write(self, path: str, data: bytes, done: Done) -> None:
        self._change(path, done, self.put, path, data)

    def remove(self, path: str, done: Done) -> None:
        self._change(path, done, self.delete, path)

    def make_folder(self, path: str, done: Done) -> None:
        self._change(path, done, self.folder, path)

    def list(self, path: str, done: Done) -> None:
        self._now(done, self.entries, path)

    def space(self, done: Done) -> None:
        done((self.size, self.used), None)


class DiskFiles(MemoryFiles):
    """Files on a bare disk, such as one from a storage box by iSCSI. The list of files is kept at its start.

    The computer reads that list when it mounts the disk, and from then on trusts its own copy. So a disk
    belongs to one computer at a time: a second one does not see changes, and writes over them.
    """

    kind = "ext4"

    def __init__(self, disk: Any) -> None:
        super().__init__((disk.blocks - TABLE) * BLOCK, disk.name)
        self.disk = disk
        self.places: dict[str, tuple[int, int]] = {}  # path to first block and size in bytes

    @staticmethod
    def make(disk: Any, done: Done) -> None:
        """mkfs: an empty list of files."""
        if disk.blocks <= TABLE:
            done(None, FileError(f"{disk.name} is too small"))
            return
        disk.write(0, empty_table(), done)

    def mount(self, done: Done) -> None:
        def head(data: "bytes | None", error: SpectreError | None) -> None:
            if error:
                done(None, error)
            elif data[:len(MARK)] != MARK:
                done(None, FileError(f"{self.disk.name}: wrong fs type, bad superblock, or not formatted yet"))
            else:
                size = int.from_bytes(data[len(MARK):len(MARK) + 4], "big") + len(MARK) + 4
                self.disk.read(0, -(-size // BLOCK), lambda table, exc: rest(table, exc, size))

        def rest(data: "bytes | None", error: SpectreError | None, size: int) -> None:
            if error:
                done(None, error)
                return
            try:
                found = json.loads(data[len(MARK) + 4:size])
                self.places = {path: (int(a), int(b)) for path, (a, b) in found["files"].items()}
                self.folders = set(found["folders"])
                self.facts = {path: Facts(*some) for path, some in found.get("facts", {}).items()}
                self.links = dict(found.get("links", {}))
            except (ValueError, KeyError, TypeError):
                done(None, FileError(f"{self.disk.name}: the file system is damaged"))
                return
            done(self, None)
        self.disk.read(0, 1, head)

    @property
    def used(self) -> int:
        return sum(-(-size // BLOCK) * BLOCK for _, size in self.places.values())

    def size_of(self, path: str) -> int:
        return self.places[path][1]

    def entries(self, path: str) -> "list[Entry]":
        self.data = {name: b"" for name in self.places}
        return super().entries(path)

    def read(self, path: str, done: Done) -> None:
        if path in self.folders:
            done(None, FileError(f"{path}: Is a directory"))
        elif path not in self.places:
            done(None, NoFileError(f"{path}: No such file or directory"))
        else:
            start, size = self.places[path]
            self.disk.read(start, -(-size // BLOCK), lambda data, error: done(data and data[:size], error)) \
                if size else done(b"", None)

    def _room(self, blocks: int, but: str) -> int | None:
        """The first gap that is large enough."""
        at = TABLE
        for start, size in sorted(place for path, place in self.places.items() if path != but):
            if start - at >= blocks:
                break
            at = max(at, start + -(-size // BLOCK))
        return at if at + blocks <= self.disk.blocks else None

    def write(self, path: str, data: bytes, done: Done) -> None:
        if path in self.folders or posixpath.dirname(path) not in self.folders:
            done(None, FileError(f"{path}: Is a directory") if path in self.folders
                 else NoFileError(f"{path}: No such file or directory"))
            return
        start = self._room(-(-len(data) // BLOCK), "")
        if start is None:
            done(None, FileError(f"{path}: No space left on device"))
            return

        def written(_: Any, error: SpectreError | None) -> None:
            if error:
                done(None, error)
                return
            if path in self.places:
                self.facts[path] = replace(self.facts_of(path), changed=self.now())
            else:
                self._new(path, 0o644)
            self.places[path] = start, len(data)
            self.changed(path, done)
        if data:
            self.disk.write(start, data + bytes(-len(data) % BLOCK), written)
        else:
            written(None, None)

    def delete(self, path: str) -> None:
        if path in self.places:
            del self.places[path]
            self.facts.pop(path, None)
        elif path in self.folders or path in self.links:
            super().delete(path)
        else:
            raise NoFileError(f"{path}: No such file or directory")

    def folder(self, path: str) -> None:
        self.data = {name: b"" for name in self.places}
        super().folder(path)

    def changed(self, path: str, done: Done) -> None:
        table = _table(self.places, sorted(self.folders), {p: [f.owner, f.group, f.mode, f.changed]
                                                           for p, f in self.facts.items()}, self.links)
        if len(table) > TABLE * BLOCK:
            done(None, FileError(f"{path}: No space left on device"))
        else:
            self.disk.write(0, table, done)


def _table(places: "dict[str, tuple[int, int]]", folders: "list[str]", facts: "dict[str, list]", links: "dict[str, str]",
           ) -> bytes:
    text = json.dumps({"files": places, "folders": folders, **({"facts": facts} if facts else {}),
                       **({"links": links} if links else {})}, separators=(",", ":")).encode()
    raw = MARK + len(text).to_bytes(4, "big") + text
    return raw + bytes(-len(raw) % BLOCK)


def empty_table() -> bytes:
    """What mkfs writes."""
    return _table({}, ["/"], {}, {})


class LocalDisk:
    """A disk of bare blocks. ``name`` is what the computer calls it, such as "/dev/sdb"."""

    def __init__(self, name: str, blocks: int) -> None:
        self.name, self.blocks = name, blocks

    def read(self, start: int, count: int, done: Done) -> None:
        raise NotImplementedError

    def write(self, start: int, data: bytes, done: Done) -> None:
        raise NotImplementedError


class FileSystem:
    """All files of one computer: its own, with others mounted on top.

    Inside, every path looks like Linux's. C:\\Users on Windows is /C:/Users here, as it is over SFTP.
    """

    def __init__(self, device: "Device") -> None:
        self.device = device
        self.own = MemoryFiles()
        self.style = getattr(device, "os", "") if device.kind_of_computer else ""
        self.folded = self.style in ("windows", "macos")  # NOTES and notes are the same file
        self.own.now = self._time
        for folder in ("/etc", "/mnt", "/tmp", "/var/log", "/var/www", "/home/user") if not self.style else ():
            self.own.folders_to(folder)
        self.mounts: dict[str, Files] = {"/": self.own}
        self.wanted: dict[str, str] = {}  # /etc/fstab: folder to source. Mounted when first used

    def _time(self) -> float:
        d = self.device
        return d.wall.time if d.network else d.wall.at(0.0)

    @property
    def home(self) -> str:
        """Where the files of the one in front of this computer are."""
        return {"windows": "/C:/Users/user", "macos": "/Users/user"}.get(self.style, "/home/user")

    def place(self, path: str) -> str:
        """Where something is, whichever way it was written down: "C:\\x" and "/home/user/x" work on Windows too."""
        path = tidy(path)
        if not self.folded:
            return path
        if (path + "/").startswith("/home/user/"):
            path = self.home + path[10:]
        if self.style == "windows" and path != "/":
            drive = re.match(r"/([A-Za-z]):", path)
            path = f"/{drive[1].upper()}:{path[3:]}" if drive else "/C:" + path
        return path

    def real(self, path: str, last: bool = True) -> str:
        """The same after following links, and in the letters that names really have. With ``last`` off, a link at the
        very end is left alone."""
        path, turns = self.place(path), 0
        if not self.own.links and not self.folded:
            return path
        todo, at = [p for p in path.split("/") if p], ""
        while todo:
            at = f"{at}/{todo.pop(0)}"
            if at in self.mounts:
                continue
            if self.folded and not self.own.has(at):
                folder, name = posixpath.split(at)
                at = next((f for some in (self.own.folders, self.own.data, self.own.links, self.own.made) for f in some
                           if f.lower() == at.lower() and posixpath.dirname(f) == folder), at) if name else at
            if at in self.own.links and (todo or last):
                turns += 1
                if turns > 40:
                    raise FileError(f"{path}: Too many levels of symbolic links")
                target = tidy(posixpath.join(posixpath.dirname(at), self.own.links[at]))
                todo, at = [*(p for p in target.split("/") if p), *todo], ""
        return at or "/"

    def find(self, path: str, last: bool = True) -> tuple[Files, str]:
        """Which storage a path is on, and its name there."""
        path = self.real(path, last)
        spot = max((m for m in self.mounts if m == "/" or path == m or path.startswith(m + "/")), key=len)
        return self.mounts[spot], tidy(path if spot == "/" else path[len(spot):])

    def is_folder(self, path: str) -> bool:
        """Whether this is a folder, as far as can be told without asking another machine."""
        files, inside = self.find(path)
        return inside == "/" or inside in getattr(files, "folders", ()) or self.place(path) in self.wanted

    def keep(self, path: str, data: "bytes | str") -> None:
        """Put a file in the computer itself, with the folders above it."""
        path = self.real(path)
        self.own.folders_to(posixpath.dirname(path))
        self.own.put(path, data.encode() if isinstance(data, str) else data)

    def kept(self, path: str) -> "bytes | None":
        """A file in the computer itself, or None."""
        path = self.real(path)
        return self.own.get(path) if path in self.own.data or path in self.own.made else None

    def at(self, name: str) -> str:
        """Where a name leads that somebody gave who signed in over the network."""
        if self.style == "windows" and re.match(r"/?[A-Za-z]:", name):
            return self.place(name)
        return self.place(posixpath.join(self.home, name[2:] if name[:2] == "~/" else "" if name == "~" else name))

    def _use(self, path: str, done: Done, action: "Callable[[Files, str, Done], None]", last: bool = True) -> None:
        """Do something with a path, after mounting what belongs there."""
        path = self.place(path)
        def told(result: Any, error: SpectreError | None) -> None:
            inside = self.find(path, last)[1]
            if error and inside != path and error.message.startswith(inside + ":"):  # the name as it is here
                error = type(error)(path + error.message[len(inside):], **error.details)
            done(result, error)

        spots = [s for s in self.wanted if s not in self.mounts and (path == s or path.startswith(s + "/"))]
        if not spots:
            try:
                where = self.find(path, last)
            except FileError as exc:
                done(None, exc)
                return
            action(*where, told)
            return
        spot = min(spots, key=len)
        self.mount(self.wanted[spot], spot, lambda _, error: done(None, error) if error
                   else self._use(path, done, action, last))

    def read(self, path: str, done: Done) -> None:
        self._use(path, done, lambda files, inside, told: files.read(inside, told))

    def write(self, path: str, data: bytes, done: Done) -> None:
        self._use(path, done, lambda files, inside, told: files.write(inside, data, told))

    def remove(self, path: str, done: Done) -> None:
        self._use(path, done, lambda files, inside, told: files.remove(inside, told), last=False)

    def make_folder(self, path: str, done: Done) -> None:
        self._use(path, done, lambda files, inside, told: files.make_folder(inside, told))

    def list(self, path: str, done: Done) -> None:
        self._use(path, done, lambda files, inside, told: files.list(inside, told))

    def as_user(self, who: "Account", mask: "int | None" = None) -> "UserFiles":
        """The same files, in the hands of somebody who may not do everything."""
        return UserFiles(self, who, mask)

    def mount(self, source: str, spot: str, done: Done) -> None:
        """Bring in a shared folder ("10.0.0.5:/web") or a network disk ("/dev/sdb")."""
        from .services.nfs import NfsFiles
        spot = self.place(spot)

        def ready(files: Any, error: SpectreError | None) -> None:
            if not error:
                try:
                    if not self.device.powered:
                        raise FileError("the computer was switched off")
                    if isinstance(files, DiskFiles) and any(m.source == files.source for m in self.mounts.values()):
                        raise FileError(f"{files.source} is already mounted")
                    self.attach(spot, files)
                except SpectreError as exc:
                    error = exc
            done(None, error)

        if spot in self.mounts:
            done(None, FileError(f"{spot} is already in use"))
        elif source.startswith("/dev/"):
            self.device.disks.find(source, lambda disk, error: ready(None, error) if error
                                   else DiskFiles(disk).mount(ready))
        elif ":/" in source:
            host, _, share = source.partition(":/")
            self.device.resolver.resolve(host, lambda ips, error: ready(None, error) if error
                                         else NfsFiles.mount(self.device, ips[0], "/" + share, source, ready))
        else:
            done(None, FileError(f"{source}: not a shared folder (HOST:/NAME) or a disk (/dev/sdb)"))

    def reset(self) -> None:
        """The power went off. What is in the computer stays; the rest is mounted again when it is needed."""
        self.mounts = {"/": self.own}

    def attach(self, spot: str, files: Files) -> None:
        spot = self.place(spot)
        if spot == "/":
            raise ConfigurationError("The top folder is the computer's own")
        if spot in self.mounts:
            raise FileError(f"{spot} is already in use")
        if self.find(spot)[0] is self.own:
            self.own.folders_to(spot)
        if isinstance(files, MemoryFiles):
            files.now = self._time
        self.mounts[spot] = files

    def detach(self, spot: str) -> Files:
        spot = self.place(spot)
        if spot == "/" or spot not in self.mounts:
            raise FileError(f"{spot}: not mounted")
        if any(m.startswith(spot + "/") for m in self.mounts):
            raise FileError(f"{spot}: target is busy")
        files = self.mounts.pop(spot)
        if hasattr(files, "unmount"):
            files.unmount()
        return files


class UserFiles:
    """Files with an eye on who wants them. Only the computer's own disk knows about owners; a mounted one lets everybody in."""

    def __init__(self, files: FileSystem, who: "Account", mask: "int | None" = None) -> None:
        self.files, self.who, self.mask = files, who, mask

    def at(self, name: str) -> str:
        """Where a name leads, seen from this person's home folder."""
        home = self.who.home
        if self.files.style == "windows" and re.match(r"/?[A-Za-z]:", name):
            return self.files.place(name)
        return self.files.place(posixpath.join(home, name[2:] if name[:2] == "~/" else "" if name == "~" else name))

    def numbers(self, entry: Entry) -> "tuple[int, int]":
        """What the system calls the owner and the group of something."""
        people = self.files.device.system.people  # type: ignore[attr-defined]
        return people.all[entry.owner].number if entry.owner in people.all else 0, people.groups.get(entry.group, 0)

    def may(self, path: str, what: str, last: bool = True) -> bool:
        """Whether this person may read ("r"), write ("w") or enter or run ("x") something that exists."""
        if self.who.almighty:
            return not (what == "x" and self._kept(path, last) and not self._facts(path, last).mode & 0o111)
        known = self._facts(path, last)
        shift = 6 if known.owner == self.who.name else 3 if known.group in self.who.groups else 0
        return bool(known.mode >> shift & {"r": 4, "w": 2, "x": 1}[what])

    def _kept(self, path: str, last: bool) -> bool:
        files, inside = self.files.find(path, last)
        return files is self.files.own and inside not in self.files.own.folders

    def _facts(self, path: str, last: bool) -> Facts:
        files, inside = self.files.find(path, last)
        return files.facts_of(inside) if files is self.files.own else Facts(mode=0o777)

    def check(self, path: str, what: str) -> None:
        """Raises DeniedError when this person may not "r"ead, "w"rite, "c"hange the folder around it, or "x" enter it."""
        if self.who.almighty:
            return
        files, inside = self.files.find(path, what != "c")
        if files is not self.files.own:
            return
        own, denied = self.files.own, DeniedError(f"{self.files.place(path)}: Permission denied")
        above = posixpath.dirname(inside)
        step = above
        while True:
            if step in own.folders and not self.may(step, "x"):
                raise denied
            if step == "/":
                break
            step = posixpath.dirname(step)
        there = own.has(inside)
        if what in "rx" and there and not self.may(inside, what):
            raise denied
        if what == "w" and there and not self.may(inside, "w"):
            raise denied
        if (what == "c" or what == "w" and not there) and above in own.folders:
            around = own.facts_of(above)
            sticky = around.mode & 0o1000 and there and self.who.name not in (around.owner, own.facts_of(inside).owner)
            if not self.may(above, "w") or sticky:
                raise denied

    def _first(self, path: str, what: str, done: Done, action: "Callable[[Done], None]") -> None:
        try:
            self.check(path, what)
        except SpectreError as exc:
            done(None, exc)
            return
        action(done)

    def _mine(self, path: str, done: Done) -> Done:
        """What is new belongs to the one who made it."""
        files, inside = self.files.find(path)
        own = self.files.own
        if files is not own or own.has(inside):
            return done

        def told(result: Any, error: "SpectreError | None") -> None:
            if not error and own.has(inside):
                own.own(inside, self.who.name, self.who.group)
                if self.mask is not None and inside not in own.links:
                    own.own(inside, mode=(0o777 if inside in own.folders else 0o666) & ~self.mask)
            done(result, error)
        return told

    def read(self, path: str, done: Done) -> None:
        self._first(path, "r", done, lambda done: self.files.read(path, done))

    def write(self, path: str, data: bytes, done: Done) -> None:
        self._first(path, "w", done, lambda done: self.files.write(path, data, self._mine(path, done)))

    def remove(self, path: str, done: Done) -> None:
        self._first(path, "c", done, lambda done: self.files.remove(path, done))

    def make_folder(self, path: str, done: Done) -> None:
        self._first(path, "w", done, lambda done: self.files.make_folder(path, self._mine(path, done)))

    def list(self, path: str, done: Done) -> None:
        self._first(path, "r", done, lambda done: self.files.list(path, done))


__all__ = ["BLOCK", "DiskFiles", "Done", "Entry", "FileSystem", "Files", "LocalDisk", "MemoryFiles", "StorageError",
           "UserFiles", "empty_table", "tidy"]
