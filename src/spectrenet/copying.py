"""Copying files to and from other devices over SSH, seen from the device that starts it, and the files of a router."""
from __future__ import annotations

import posixpath
import re
from typing import TYPE_CHECKING, Any, Callable

from .addresses import IP
from .errors import FileError, NoFileError, SignInError, SpectreError
from .files import Done, Entry, MemoryFiles, tidy
from .remote import PATIENCE, RemoteTerminal, pump
from .sftp import ScpSink, ScpSource, SftpClient, Step

if TYPE_CHECKING:
    from .devices import CiscoDevice, Device

RUNNING, STARTUP, FLASH = "/system/running-config", "/nvram/startup-config", "/flash"


class RouterFiles:
    """What a router or switch calls files: both configurations, and its flash memory."""

    def __init__(self, device: "CiscoDevice") -> None:
        self.device = device
        self.flash = MemoryFiles(256_000_000, "flash:")
        self.flash.folders_to(FLASH)

    def at(self, name: str) -> str:
        """Where "flash:notes", "running-config" and the like are."""
        disk, colon, rest = name.rpartition(":")
        rest = rest.strip("/")
        if rest in ("running-config", "startup-config") and disk in ("", "system", "nvram"):
            return RUNNING if rest == "running-config" else STARTUP
        if colon and disk not in ("flash", "flash0", "bootflash", "disk0"):
            return f"/{disk}/{rest}"
        return tidy(f"{FLASH}/{rest.removeprefix('flash/') if name.startswith('/') else rest}")

    def get(self, path: str) -> bytes:
        d = self.device
        if path == RUNNING:
            return (d.running_config + "\n").encode()
        if path == STARTUP:
            if d.startup_config is None:
                raise NoFileError(f"{path}: No such file or directory")
            return (d.startup_config + "\n").encode()
        return self.flash.get(path)

    def put(self, path: str, data: bytes) -> None:
        from .terminal.everyday import merge
        if path == RUNNING:
            merge(self.device, data.decode("utf-8", "replace"))
        elif path == STARTUP:
            self.device.startup_config = data.decode("utf-8", "replace").rstrip("\n")
        else:
            self.flash.put(path, data)

    def read(self, path: str, done: Done) -> None:
        MemoryFiles._now(done, self.get, path)

    def write(self, path: str, data: bytes, done: Done) -> None:
        MemoryFiles._now(done, self.put, path, data)

    def make_folder(self, path: str, done: Done) -> None:
        done(None, FileError(f"{path}: Permission denied"))

    def list(self, path: str, done: Done) -> None:
        if path in ("/system", "/nvram"):
            place = RUNNING if path == "/system" else STARTUP
            here = path == "/system" or self.device.startup_config is not None
            done([Entry(posixpath.basename(place), False, len(self.get(place)))] if here else [], None)
        else:
            MemoryFiles._now(done, self.flash.entries, path)


class FileSession:
    """Files on another device. ``pc.sftp("10.0.0.5", "ada", "secret")`` makes one.

    Paths that do not start with "/" are in the home folder over there.
    """

    def __init__(self, session: RemoteTerminal) -> None:
        self.session = session
        self.folder = ""
        session.wire.on_data = lambda data: self._client.receive(data)
        session.wire.on_aside = session._show  # type: ignore[union-attr]
        self._client = SftpClient(session.wire.data)
        until(session, lambda: self._client.version)
        self.folder = self._do(self._client.real, ".")

    def _do(self, ask: "Callable[..., None]", *args: Any) -> Any:
        found: "list[tuple[Any, SpectreError | None]]" = []
        if self.session.closed:
            raise FileError("Connection closed")
        ask(*args, lambda result, error: found.append((result, error)))
        until(self.session, lambda: found)
        if found[0][1]:
            raise found[0][1]
        return found[0][0]

    def path(self, name: str) -> str:
        """The whole path of something in the folder we are in."""
        return posixpath.normpath(posixpath.join(self.folder or "/", name))

    def read(self, path: str) -> bytes:
        """Fetch a file."""
        return self._do(self._client.read, self.path(path))

    def write(self, path: str, data: "bytes | str") -> None:
        """Make a file there, or replace it."""
        self._do(self._client.write_file, self.path(path), data.encode() if isinstance(data, str) else data)

    def list(self, path: str = ".") -> "list[Entry]":
        """What is in a folder: entries with a ``name``, a ``size``, and whether it is a ``folder``."""
        return self._do(self._client.list, self.path(path))

    def look(self, path: str) -> Entry:
        """What is at a path. Raises NoFileError when there is nothing."""
        return self._do(self._client.look, self.path(path))

    def go(self, path: str) -> None:
        """Make another folder the one that paths start from."""
        place = self._do(self._client.real, self.path(path))
        if not self.look(place).folder:
            raise FileError(f"{place}: Not a directory")
        self.folder = place

    def make_folder(self, path: str) -> None:
        """Make a folder. The one it is in must exist."""
        self._do(self._client.make_folder, self.path(path))

    def remove(self, path: str) -> None:
        """Delete a file, or an empty folder."""
        place = self.path(path)
        self._do(self._client.remove_folder if self.look(place).folder else self._client.remove, place)

    def rename(self, path: str, new: str) -> None:
        """Give a file another name or place."""
        self._do(self._client.rename, self.path(path), self.path(new))

    def close(self) -> None:
        """Hang up."""
        self.session.close()

    @property
    def closed(self) -> bool:
        return self.session.closed

    def __enter__(self) -> "FileSession":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def __repr__(self) -> str:
        return f"<FileSession {self.session.user}@{self.session.ip}:{self.folder} {'closed' if self.closed else 'open'}>"


def until(session: RemoteTerminal, ready: "Callable[[], Any]") -> None:
    """Let time pass until the other side is done. Raises when it hangs up, or says nothing for ten minutes."""
    conn, wire = session.conn, session.wire

    def state() -> tuple:
        return session._heard, len(conn._out), len(conn._unacked), len(getattr(wire, "_waiting", ""))
    while not ready() and not session.closed:
        before = state()
        if not pump(session.net, lambda: ready() or session.closed, 5 * PATIENCE) and state() == before:
            session.close()
            raise session.error or FileError("Connection timed out")
    if not ready():
        said = session._text.strip() or session._line.strip()
        raise session.error or FileError(said.splitlines()[-1] if said else "Connection closed")


# --- the older way -----------------------------------------------------------------------------------------
def scp_send(session: RemoteTerminal, steps: "list[Step]") -> None:
    """Send files to an "scp -t" that runs over there."""
    over: "list[SpectreError | None]" = []
    source = ScpSource(session.wire.data, steps, over.append)
    _scp(session, source, lambda: over)
    session.wire.finish()
    if over[0]:
        raise over[0]


def scp_fetch(session: RemoteTerminal) -> "list[tuple[tuple[str, ...], bytes | None]]":
    """Everything an "scp -f" over there sends: names and contents, with None for a folder."""
    found: "list[tuple[tuple[str, ...], bytes | None]]" = []

    def store(names: "tuple[str, ...]", data: "bytes | None", told: "Callable[[str], None]") -> None:
        found.append((names, data))
        told("")
    sink = ScpSink(session.wire.data, store)
    ended: "list[bool]" = []
    session.wire.on_eof = lambda: ended.append(True)
    sink.start()
    _scp(session, sink, lambda: ended or session.closed)
    if sink.told or session.error or not found:
        raise session.error if session.error and not sink.told else FileError(
            (sink.told or [session._text.strip() or session._line.strip() or "nothing came"])[0].removeprefix("scp: "))
    return found


def _scp(session: RemoteTerminal, end: "ScpSource | ScpSink", ready: "Callable[[], Any]") -> None:
    session.wire.on_data = end.receive
    session.wire.on_aside = session._show  # type: ignore[union-attr]
    until(session, ready)


def sign_in(device: "Device", ip: IP, user: str, password: str, port: int = 22, *, command: "str | None" = None,
            subsystem: str = "") -> RemoteTerminal:
    """A session for copying, without asking about the key of the other side."""
    session = RemoteTerminal(device, ip, "ssh", user, port, command, subsystem=subsystem)
    session.reach()
    if not session.trust() and not session.sign_in(password):
        session.close()
        raise SignInError(f"{session.ip} did not accept this name and password")
    return session


def scp_path(path: str) -> str:
    """A path as it goes into a command over there."""
    return path if re.fullmatch(r"[\w@%+=:,./~*?\[\]-]*", path) else "'" + path.replace("'", "'\\''") + "'"


__all__ = ["FileSession", "RouterFiles"]
