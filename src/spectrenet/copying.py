"""Copying files to and from other devices over SSH, seen from the device that starts it, and the files of a router."""
from __future__ import annotations

import base64
import posixpath
import re
from copy import copy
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
    """What a router or switch calls files: its configurations, and its flash memory.

    Every vendor keeps them somewhere else. Cisco has the saved configuration in ``nvram:``, Arista in ``flash:`` (which is the folder
    /mnt/flash), Juniper in /config with the ones before it, and MikroTik in a database that is no file at all.
    """

    def __init__(self, device: "CiscoDevice") -> None:
        self.device, self.user = device, ""
        self.flash = MemoryFiles(256_000_000, "flash:")
        self.flash.now = lambda: device.wall.time if device.network else 0.0
        self.hidden: "set[str]" = set()  # what comes with the device, and was deleted
        for folder in {"junos": ("/config", "/var/home", "/var/tmp", "/var/log", "/var/db/config", "/root"), "routeros": ()}.get(device.os, (FLASH,)):
            self.flash.folders_to(folder)

    def seen_by(self, user: str) -> "RouterFiles":
        """The same files for somebody who signed in: on Junos, everybody has a folder of their own."""
        other = copy(self)
        other.user = user
        return other

    @property
    def home(self) -> str:
        if self.device.os != "junos":
            return "/" if self.device.os == "routeros" else FLASH
        home = f"/var/home/{self.user}" if self.user and self.user != "root" else "/root"
        self.flash.folders_to(home)
        return home

    def at(self, name: str) -> str:
        """Where "flash:notes", "running-config" and the like are."""
        os = self.device.os
        if os in ("junos", "routeros"):
            return tidy(posixpath.join(self.home, name))
        if os == "eos":
            name = re.sub(r"^(file:)?/mnt/flash(/|$)", "flash:", name)
        disk, colon, rest = name.rpartition(":")
        rest = rest.strip("/")
        if rest in ("running-config", "startup-config") and disk in ("", "system", "nvram", "flash" if os == "eos" else ""):
            return RUNNING if rest == "running-config" else STARTUP
        if colon and disk not in ("flash", "flash0", "bootflash", "disk0"):
            return f"/{disk}/{rest}"
        return tidy(f"{FLASH}/{rest.removeprefix('flash/') if name.startswith('/') else rest}")

    # --- what nobody put there ------------------------------------------------------------
    def _older(self) -> "dict[str, Any]":
        """Junos: the configurations of the last commits, and when they were replaced."""
        out = {"/config/juniper.conf.gz": (self.device.front.tree_since, None)}  # type: ignore[attr-defined]
        for n, (when, tree) in enumerate(self.device.front.history, 1):  # type: ignore[attr-defined]
            out[f"{'/config' if n < 4 else '/var/db/config'}/juniper.conf.{n}.gz"] = (when, tree)
        if self.device.front.rescue:  # type: ignore[attr-defined]
            out["/config/rescue.conf.gz"] = self.device.front.rescue  # type: ignore[attr-defined]
        return out

    def built_in(self) -> "dict[str, bytes | None]":
        """Files that come with the device. None for one that is too big to look at."""
        from .terminal.keeping import IMAGES
        d = self.device
        if d.os == "routeros":
            return {}
        if d.os == "junos":
            from .junos import as_text
            out: "dict[str, bytes | None]" = {"/var/log/messages": "".join(f"{x}\n" for x in d.journal.lines()).encode()}
            for path, (_, tree) in self._older().items():
                out[path] = ("\n".join(as_text(tree if tree is not None else d.front.current())) + "\n").encode()  # type: ignore[attr-defined]
            return out
        image = IMAGES["asa" if d.kind == "firewall" else d.os]
        out = {f"{FLASH}/{image}": None}
        if d.os == "eos":
            out[f"{FLASH}/boot-config"] = f"SWI=flash:/{image}\n".encode()
        elif d.kind in ("switch", "layer3switch"):
            from .terminal.show import vlan
            out[f"{FLASH}/vlan.dat"] = (vlan(d) + "\n").encode()
        return {path: data for path, data in out.items() if path not in self.hidden}

    def saved(self) -> "dict[str, Any]":
        """For the lab file."""
        flash = self.flash
        out: "dict[str, Any]" = {}
        if flash.data:
            out["data"] = {path: [base64.b64encode(data).decode(), flash.facts_of(path).changed] for path, data in flash.data.items()}
        folders = sorted(flash.folders - RouterFiles(self.device).flash.folders)
        if folders:
            out["folders"] = folders
        if self.hidden:
            out["hidden"] = sorted(self.hidden)
        return out

    def load(self, saved: "dict[str, Any]") -> None:
        for folder in saved.get("folders", []):
            self.flash.folders_to(folder)
        for path, (data, changed) in saved.get("data", {}).items():
            self.flash.put(path, base64.b64decode(data))
            self.flash.own(path, changed=changed)
        self.hidden = set(saved.get("hidden", []))

    def _shown(self, path: str) -> str:
        """Junos unpacks by itself: juniper.conf and juniper.conf.gz are the same."""
        return path + ".gz" if self.device.os == "junos" and re.fullmatch(r"/(config|var/db/config)/(juniper|rescue)\.conf(\.\d+)?", path) else path

    # --- what anybody can do ------------------------------------------------------------------
    def get(self, path: str) -> bytes:
        d = self.device
        if path == RUNNING:
            return (d.configuration + "\n").encode()
        if path == STARTUP:
            if d.startup_config is None:
                raise NoFileError(f"{path}: No such file or directory")
            return (d.saved_text + "\n").encode()
        path, built_in = self._shown(path), self.built_in()
        if path in built_in and path not in self.flash.data:
            data = built_in[path]
            if data is None:
                raise FileError(f"{path}: this stands for the operating system, and there is nothing in it to copy")
            return data
        return self.flash.get(path)

    def put(self, path: str, data: bytes) -> None:
        from .terminal.everyday import merge
        if path == RUNNING:
            merge(self.device, data.decode("utf-8", "replace"))
        elif path == STARTUP:
            from .terminal.keeping import keep_text
            keep_text(self.device, data.decode("utf-8", "replace").rstrip("\n"))
        else:
            path = self._shown(path)
            if self.device.os == "junos" and path in self.built_in():
                raise FileError(f"{path}: Permission denied")
            self.hidden.discard(path)
            self.flash.put(path, data)

    def delete(self, path: str) -> None:
        path = self._shown(path)
        if path == STARTUP:
            self.device.startup_config = None
        elif path in self.flash.data or path in self.flash.folders or path not in self.built_in():
            self.flash.delete(path)
        elif self.device.os == "junos":
            raise FileError(f"{path}: Permission denied")
        else:
            self.hidden.add(path)

    def entries(self, path: str) -> "list[Entry]":
        """What is in a folder."""
        from .terminal.keeping import SIZES
        d = self.device
        if path in ("/system", "/nvram"):
            place = RUNNING if path == "/system" else STARTUP
            here = path == "/system" or d.startup_config is not None
            return [Entry(posixpath.basename(place), False, len(self.get(place)), changed=d.wall.time if path == "/system" else d.saved_at)] if here else []
        out = {e.name: e for e in self.flash.entries(path)}
        older = self._older() if d.os == "junos" else {}
        for name, data in self.built_in().items():
            above, _, base = name.rpartition("/")
            if (above or "/") == path and base not in out:
                out[base] = Entry(base, False, SIZES.get(d.os, 0) if data is None else len(data), changed=d.wall.at(older[name][0]) if name in older else
                                  d.wall.at(0.0) if data is None else d.wall.time)
        if d.os == "eos" and path == FLASH and d.startup_config is not None:
            out["startup-config"] = Entry("startup-config", False, len(self.get(STARTUP)), changed=d.saved_at)
        return [out[name] for name in sorted(out)]

    def read(self, path: str, done: Done) -> None:
        MemoryFiles._now(done, self.get, path)

    def write(self, path: str, data: bytes, done: Done) -> None:
        MemoryFiles._now(done, self.put, path, data)

    def make_folder(self, path: str, done: Done) -> None:
        done(None, FileError(f"{path}: Permission denied"))

    def list(self, path: str, done: Done) -> None:
        MemoryFiles._now(done, self.entries, path)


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
