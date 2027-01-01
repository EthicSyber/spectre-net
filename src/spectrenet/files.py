"""Files on a computer: its own, and those of other machines that it has mounted.

Everything takes a callback, because a file may be on the other side of the network.
"""
from __future__ import annotations

import json
import posixpath
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Callable, Protocol

from .errors import ConfigurationError, FileError, NoFileError, SpectreError, StorageError

if TYPE_CHECKING:
    from .devices import Device

BLOCK = 512
TABLE = 2048  # blocks at the start of a disk that hold the list of files
MARK = b"SPFS1\n"
Done = Callable[[Any, "SpectreError | None"], None]


@dataclass(frozen=True)
class Entry:
    name: str
    folder: bool
    size: int = 0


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

    @property
    def used(self) -> int:
        return sum(map(len, self.data.values()))

    def changed(self, path: str, done: Done) -> None:
        """Something was changed, and is safe once ``done`` was called."""
        done(None, None)

    # these do the work at once, and raise when it cannot be done
    def get(self, path: str) -> bytes:
        if path in self.folders:
            raise FileError(f"{path}: Is a directory")
        if path not in self.data:
            raise NoFileError(f"{path}: No such file or directory")
        return self.data[path]

    def put(self, path: str, data: bytes) -> None:
        if path in self.folders:
            raise FileError(f"{path}: Is a directory")
        if posixpath.dirname(path) not in self.folders:
            raise NoFileError(f"{path}: No such file or directory")
        if self.used - len(self.data.get(path, b"")) + len(data) > self.size:
            raise FileError(f"{path}: No space left on device")
        self.data[path] = bytes(data)

    def delete(self, path: str) -> None:
        if path in self.folders:
            if path == "/" or self.entries(path):
                raise FileError(f"{path}: Directory not empty")
            self.folders.discard(path)
        else:
            self.get(path)
            del self.data[path]

    def folder(self, path: str) -> None:
        if path in self.folders or path in self.data:
            raise FileError(f"{path}: File exists")
        if posixpath.dirname(path) not in self.folders:
            raise NoFileError(f"{path}: No such file or directory")
        self.folders.add(path)

    def folders_to(self, path: str) -> None:
        """Make a folder and all those above it."""
        while path not in self.folders:
            self.folders.add(path)
            path = posixpath.dirname(path)

    def entries(self, path: str) -> "list[Entry]":
        if path in self.data:
            return [Entry(posixpath.basename(path), False, len(self.data[path]))]
        if path not in self.folders:
            raise NoFileError(f"{path}: No such file or directory")
        out = [Entry(posixpath.basename(f), True) for f in self.folders if f != "/" and posixpath.dirname(f) == path]
        out += [Entry(posixpath.basename(f), False, len(d)) for f, d in self.data.items()
                if posixpath.dirname(f) == path]
        return sorted(out, key=lambda e: e.name)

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
            except (ValueError, KeyError, TypeError):
                done(None, FileError(f"{self.disk.name}: the file system is damaged"))
                return
            done(self, None)
        self.disk.read(0, 1, head)

    @property
    def used(self) -> int:
        return sum(-(-size // BLOCK) * BLOCK for _, size in self.places.values())

    def entries(self, path: str) -> "list[Entry]":
        self.data = {name: b"" for name in self.places}
        return [e if e.folder else Entry(e.name, False, self.places[path if path in self.places else posixpath.join(
            path, e.name)][1]) for e in super().entries(path)]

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
            self.places[path] = start, len(data)
            self.changed(path, done)
        if data:
            self.disk.write(start, data + bytes(-len(data) % BLOCK), written)
        else:
            written(None, None)

    def delete(self, path: str) -> None:
        if path in self.places:
            del self.places[path]
        elif path in self.folders:
            super().delete(path)
        else:
            raise NoFileError(f"{path}: No such file or directory")

    def folder(self, path: str) -> None:
        self.data = {name: b"" for name in self.places}
        super().folder(path)

    def changed(self, path: str, done: Done) -> None:
        table = _table(self.places, sorted(self.folders))
        if len(table) > TABLE * BLOCK:
            done(None, FileError(f"{path}: No space left on device"))
        else:
            self.disk.write(0, table, done)


def _table(places: "dict[str, tuple[int, int]]", folders: "list[str]") -> bytes:
    text = json.dumps({"files": places, "folders": folders}, separators=(",", ":")).encode()
    raw = MARK + len(text).to_bytes(4, "big") + text
    return raw + bytes(-len(raw) % BLOCK)


def empty_table() -> bytes:
    """What mkfs writes."""
    return _table({}, ["/"])


class LocalDisk:
    """A disk of bare blocks. ``name`` is what the computer calls it, such as "/dev/sdb"."""

    def __init__(self, name: str, blocks: int) -> None:
        self.name, self.blocks = name, blocks

    def read(self, start: int, count: int, done: Done) -> None:
        raise NotImplementedError

    def write(self, start: int, data: bytes, done: Done) -> None:
        raise NotImplementedError


class FileSystem:
    """All files of one computer: its own, with others mounted on top."""

    def __init__(self, device: "Device") -> None:
        self.device = device
        self.own = MemoryFiles()
        for folder in ("/etc", "/home/user", "/mnt", "/tmp", "/var/log", "/var/www"):
            self.own.folders_to(folder)
        self.mounts: dict[str, Files] = {"/": self.own}
        self.wanted: dict[str, str] = {}  # /etc/fstab: folder to source. Mounted when first used

    def find(self, path: str) -> tuple[Files, str]:
        """Which storage a path is on, and its name there."""
        path = tidy(path)
        spot = max((m for m in self.mounts if m == "/" or path == m or path.startswith(m + "/")), key=len)
        return self.mounts[spot], tidy(path if spot == "/" else path[len(spot):])

    @staticmethod
    def at(name: str) -> str:
        """Where a name leads that somebody gave who signed in over the network."""
        return tidy(posixpath.join("/home/user", name[2:] if name[:2] == "~/" else "" if name == "~" else name))

    def _use(self, path: str, done: Done, action: "Callable[[Files, str, Done], None]") -> None:
        """Do something with a path, after mounting what belongs there."""
        path = tidy(path)
        def told(result: Any, error: SpectreError | None) -> None:
            inside = self.find(path)[1]
            if error and inside != path and error.message.startswith(inside + ":"):  # the name as it is here
                error = type(error)(path + error.message[len(inside):], **error.details)
            done(result, error)

        spots = [s for s in self.wanted if s not in self.mounts and (path == s or path.startswith(s + "/"))]
        if not spots:
            action(*self.find(path), told)
            return
        spot = min(spots, key=len)
        self.mount(self.wanted[spot], spot, lambda _, error: done(None, error) if error
                   else self._use(path, done, action))

    def read(self, path: str, done: Done) -> None:
        self._use(path, done, lambda files, inside, told: files.read(inside, told))

    def write(self, path: str, data: bytes, done: Done) -> None:
        self._use(path, done, lambda files, inside, told: files.write(inside, data, told))

    def remove(self, path: str, done: Done) -> None:
        self._use(path, done, lambda files, inside, told: files.remove(inside, told))

    def make_folder(self, path: str, done: Done) -> None:
        self._use(path, done, lambda files, inside, told: files.make_folder(inside, told))

    def list(self, path: str, done: Done) -> None:
        self._use(path, done, lambda files, inside, told: files.list(inside, told))

    def mount(self, source: str, spot: str, done: Done) -> None:
        """Bring in a shared folder ("10.0.0.5:/web") or a network disk ("/dev/sdb")."""
        from .services.nfs import NfsFiles
        spot = tidy(spot)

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
        spot = tidy(spot)
        if spot == "/":
            raise ConfigurationError("The top folder is the computer's own")
        if spot in self.mounts:
            raise FileError(f"{spot} is already in use")
        if self.find(spot)[0] is self.own:
            self.own.folders_to(spot)
        self.mounts[spot] = files

    def detach(self, spot: str) -> Files:
        spot = tidy(spot)
        if spot == "/" or spot not in self.mounts:
            raise FileError(f"{spot}: not mounted")
        if any(m.startswith(spot + "/") for m in self.mounts):
            raise FileError(f"{spot}: target is busy")
        files = self.mounts.pop(spot)
        if hasattr(files, "unmount"):
            files.unmount()
        return files


__all__ = ["BLOCK", "DiskFiles", "Done", "Entry", "FileSystem", "Files", "LocalDisk", "MemoryFiles", "StorageError",
           "empty_table", "tidy"]
