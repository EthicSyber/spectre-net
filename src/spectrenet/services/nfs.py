"""Shared folders by NFS version 3 (RFC 1813), with the port mapper and mount services it needs."""
from __future__ import annotations

import posixpath
from dataclasses import dataclass, field
from hashlib import sha1
from ipaddress import IPv4Network
from typing import TYPE_CHECKING, Any, Callable

from ..errors import (FileError, NetworkError, NoFileError, PacketError, ServiceError, SpectreError, StorageError,
                      TcpTimeoutError, TransportError)
from ..files import Done, Entry, MemoryFiles, tidy
from ..packets.rpc import (MOUNT, MOUNT_PORT, NFS, NFS_PORT, PORTMAP, PORTMAP_PORT, RpcCall, RpcReply, Xdr, frame, opaque,
                           read_rpc, split, u32, u64)
from ..tcp import TcpConnection

if TYPE_CHECKING:
    from ..devices import Device

CHUNK = 65536  # bytes in one read or write
PATIENCE = 20.0  # seconds before a program is told that the server does not answer
NOENT, IO, ACCES, EXIST, NOTDIR, ISDIR, NOSPC, ROFS, NOTEMPTY, STALE = 2, 5, 13, 17, 20, 21, 28, 30, 66, 70
TEXTS = {NOENT: "No such file or directory", IO: "Input/output error", ACCES: "Permission denied",
         EXIST: "File exists", NOTDIR: "Not a directory", ISDIR: "Is a directory", NOSPC: "No space left on device",
         ROFS: "Read-only file system", NOTEMPTY: "Directory not empty", STALE: "Stale file handle"}
GETATTR, SETATTR, LOOKUP, ACCESS, READ, WRITE, CREATE, MKDIR, REMOVE, RMDIR = 1, 2, 3, 4, 6, 7, 8, 9, 12, 13
READDIR, READDIRPLUS, FSSTAT, FSINFO, PATHCONF, COMMIT = 16, 17, 18, 19, 20, 21
NOTHING = u32(0)  # "no attributes"


@dataclass
class Share:
    """A folder for others. ``clients`` are the networks that may use it; none means everybody."""

    name: str  # such as "/web"
    files: MemoryFiles
    read_only: bool = False
    clients: "list[IPv4Network]" = field(default_factory=list)
    users: dict[Any, str] = field(default_factory=dict)  # who has it mounted

    def allows(self, ip: Any) -> bool:
        return not self.clients or any(ip in n for n in self.clients)


def handle(share: str, path: str) -> bytes:
    """What stands for a file between client and server. It stays the same when the server restarts."""
    return sha1(f"{share}\0{path}".encode()).digest()[:16]


def _code(error: SpectreError) -> int:
    return next((code for code, text in TEXTS.items() if error.message.endswith(text)), IO)


class NfsServer:
    """Three services on one device: port mapper (111), mount (20048) and NFS itself (2049).

    ``work(bytes, write, done)`` stands for the disks behind it, which take their time and may fail.
    """

    def __init__(self, device: "Device", work: "Callable[[int, bool, Callable], None] | None" = None) -> None:
        self.device, self.work = device, work or (lambda size, write, done: done(None))
        self.shares: dict[str, Share] = {}
        self._handles: dict[bytes, tuple[str, str]] = {}
        self.reads = self.writes = 0
        for port in (PORTMAP_PORT, MOUNT_PORT, NFS_PORT):
            device.stack.tcp.listen(port, self._accept)

    def close(self) -> None:
        for port in (PORTMAP_PORT, MOUNT_PORT, NFS_PORT):
            self.device.stack.tcp.unlisten(port)

    def _accept(self, conn: TcpConnection) -> None:
        buffer = bytearray()

        def data(_: TcpConnection, chunk: bytes) -> None:
            buffer.extend(chunk)
            try:
                while (raw := split(buffer)) is not None:
                    call = read_rpc(raw)
                    if isinstance(call, RpcCall):
                        self._called(conn, call)
            except PacketError:
                conn.abort()
        conn.on_data, conn.on_close = data, lambda c: c.close()

    def _called(self, conn: TcpConnection, call: RpcCall) -> None:
        def reply(body: bytes = b"", status: int = 0) -> None:
            try:
                conn.send(frame(RpcReply(call.ident, body, status).encode()))
            except SpectreError:
                pass  # the client has gone

        table = {PORTMAP: self._portmap, MOUNT: self._mount, NFS: self._nfs}.get(call.program)
        if not table:
            reply(status=1)
        elif not call.procedure:
            reply()  # number 0 always just answers
        else:
            try:
                table(call, Xdr(call.body), conn.remote[0], reply)
            except PacketError:
                reply(status=4)

    # --- the port mapper and mounting ---------------------------------------------------
    def _portmap(self, call: RpcCall, x: Xdr, _who: Any, reply: Callable) -> None:
        if call.procedure == 3:
            reply(u32({NFS: NFS_PORT, MOUNT: MOUNT_PORT, PORTMAP: PORTMAP_PORT}.get(x.u32(), 0)))
        else:
            reply(status=3)

    def _mount(self, call: RpcCall, x: Xdr, who: Any, reply: Callable) -> None:
        if call.procedure == 1:  # mount
            share = self.shares.get(tidy(x.text()))
            if not share:
                reply(u32(NOENT))
            elif not share.allows(who):
                self.device.emit("nfs.refused", client=who, share=share.name)
                reply(u32(ACCES))
            else:
                share.users[who] = call.machine
                self.device.emit("nfs.mounted", client=who, share=share.name)
                reply(u32(0) + opaque(self._handle(share, "/")) + u32(1, 1))
        elif call.procedure == 3:  # unmount
            share = self.shares.get(tidy(x.text()))
            if share:
                share.users.pop(who, None)
            reply()
        elif call.procedure == 5:  # the list of shares
            out = b""
            for share in self.shares.values():
                groups = b"".join(u32(1) + opaque(str(n)) for n in share.clients) or u32(1) + opaque("*")
                out += u32(1) + opaque(share.name) + groups + u32(0)
            reply(out + u32(0))
        else:
            reply(status=3)

    # --- files -----------------------------------------------------------------------------
    def _handle(self, share: Share, path: str) -> bytes:
        found = handle(share.name, path)
        self._handles[found] = share.name, path
        return found

    def _where(self, found: bytes, who: Any) -> tuple[Share, str]:
        if found not in self._handles:  # from before a restart
            for share in self.shares.values():
                for path in (*share.files.folders, *share.files.data):
                    self._handle(share, path)
        name, path = self._handles.get(found, ("", ""))
        share = self.shares.get(name)
        if not share or path not in share.files.folders and path not in share.files.data:
            raise FileError(TEXTS[STALE])
        if not share.allows(who):
            raise FileError(TEXTS[ACCES])
        return share, path

    @staticmethod
    def _facts(share: Share, path: str) -> bytes:
        folder = path in share.files.folders
        size = 4096 if folder else len(share.files.data.get(path, b""))
        number = int.from_bytes(handle(share.name, path)[:8], "big")
        return u32(2 if folder else 1, 0o755 if folder else 0o644, 2 if folder else 1, 0, 0) + u64(size) + u64(size) \
            + u32(0, 0) + u64(1) + u64(number) + u32(0, 0, 0, 0, 0, 0)

    def _nfs(self, call: RpcCall, x: Xdr, who: Any, reply: Callable) -> None:
        what = call.procedure
        changes = what in (SETATTR, WRITE, CREATE, MKDIR, REMOVE, RMDIR, COMMIT)
        failed = {GETATTR: b""}.get(what, NOTHING + NOTHING if changes else NOTHING)

        def fail(error: SpectreError) -> None:
            reply(u32(_code(error)) + failed)

        try:
            share, path = self._where(x.opaque(), who)
            if changes and share.read_only:
                raise FileError(TEXTS[ROFS])
            files = share.files

            def about(name: str) -> bytes:
                return u32(1) + self._facts(share, name)

            if what == GETATTR:
                reply(u32(0) + self._facts(share, path))
            elif what == SETATTR:
                size = _new_size(x)
                if size is not None:
                    files.put(path, files.get(path)[:size].ljust(size, b"\0"))
                self.work(0, True, lambda error: fail(error) if error else reply(u32(0) + NOTHING + about(path)))
            elif what == LOOKUP:
                name = tidy(posixpath.join(path, x.text()))
                if name not in files.folders and name not in files.data:
                    raise NoFileError(TEXTS[NOENT])
                reply(u32(0) + opaque(self._handle(share, name)) + about(name) + about(path))
            elif what == ACCESS:
                reply(u32(0) + about(path) + u32(x.u32() & (0x23 if share.read_only else 0x3F)))
            elif what == READ:
                offset, count = x.u64(), min(x.u32(), CHUNK)
                data = files.get(path)
                part = data[offset:offset + count]
                self.reads += 1
                body = u32(0) + about(path) + u32(len(part), offset + count >= len(data)) + opaque(part)
                self.work(len(part), False, lambda error: fail(error) if error else reply(body))
            elif what == WRITE:
                offset, _, _ = x.u64(), x.u32(), x.u32()
                part = x.opaque()
                old = files.get(path)
                files.put(path, old[:offset].ljust(offset, b"\0") + part + old[offset + len(part):])
                self.writes += 1
                body = u32(0) + NOTHING + about(path) + u32(len(part), 2) + bytes(8)
                self.work(len(part), True, lambda error: fail(error) if error else reply(body))
            elif what in (CREATE, MKDIR):
                name = tidy(posixpath.join(path, x.text()))
                if what == MKDIR:
                    files.folder(name)
                else:
                    files.put(name, b"")
                body = u32(0, 1) + opaque(self._handle(share, name)) + about(name) + NOTHING + about(path)
                self.work(0, True, lambda error: fail(error) if error else reply(body))
            elif what in (REMOVE, RMDIR):
                name = tidy(posixpath.join(path, x.text()))
                if (name in files.folders) != (what == RMDIR) and (name in files.folders or name in files.data):
                    raise FileError(TEXTS[ISDIR if what == REMOVE else NOTDIR])
                files.delete(name)
                self.work(0, True, lambda error: fail(error) if error else reply(u32(0) + NOTHING + about(path)))
            elif what in (READDIR, READDIRPLUS):
                cookie = x.u64()
                out, entries = u32(0) + about(path) + bytes(8), files.entries(path) if path in files.folders else []
                part = entries[cookie:cookie + 100]
                for n, entry in enumerate(part, cookie + 1):
                    name = tidy(posixpath.join(path, entry.name))
                    number = int.from_bytes(handle(share.name, name)[:8], "big")
                    out += u32(1) + u64(number) + opaque(entry.name) + u64(n)
                    if what == READDIRPLUS:
                        out += about(name) + u32(1) + opaque(self._handle(share, name))
                reply(out + u32(0, cookie + 100 >= len(entries)))
            elif what == FSSTAT:
                free = files.size - files.used
                reply(u32(0) + about(path) + u64(files.size) + u64(free) + u64(free) + u64(10 ** 6) * 3 + u32(0))
            elif what == FSINFO:  # the sizes that suit us, and that links and exact times are not to be had
                reply(u32(0) + about(path) + u32(CHUNK, CHUNK, 4096) * 2 + u32(CHUNK) + u64(2 ** 63 - 1)
                      + u32(1, 0, 0x08))
            elif what == PATHCONF:
                reply(u32(0) + about(path) + u32(1, 255, 1, 1, 0, 1))
            elif what == COMMIT:  # everything is written at once here
                reply(u32(0) + NOTHING + about(path) + bytes(8))
            else:
                reply(status=3)
        except PacketError:
            raise
        except SpectreError as error:
            fail(error)


def _new_size(x: Xdr) -> int | None:
    """Read the attributes somebody wants to change. Only the size means something here."""
    for _ in range(3):  # permissions, owner and group
        if x.u32():
            x.u32()
    return x.u64() if x.u32() else None


# --- the other side -------------------------------------------------------------------------
class RpcClient:
    """Calls to one port of one server. It connects when there is something to ask, and again if that breaks."""

    def __init__(self, device: "Device", ip: Any, port: int) -> None:
        self.device, self.ip, self.port = device, ip, port
        self.conn: TcpConnection | None = None
        self._buffer = bytearray()
        self._waiting: dict[int, tuple[bytes, Done, Any]] = {}
        self._next = 0

    def call(self, program: int, version: int, procedure: int, body: bytes, done: Done) -> None:
        """``done(Xdr of the answer, error)``."""
        self._next += 1
        ident = self._next
        raw = frame(RpcCall(ident, program, version, procedure, body, self.device.hostname).encode())
        timer = self.device.clock.after(PATIENCE, self._late, ident)
        self._waiting[ident] = raw, done, timer
        try:
            if self.conn is None:
                self._connect()
            else:
                self.conn.send(raw)
        except SpectreError as exc:
            self._settle(ident, None, exc)

    def _late(self, ident: int) -> None:
        conn, self.conn = self.conn, None  # a fresh connection has a better chance than this one
        if conn:
            conn.abort()
        self._settle(ident, None, TcpTimeoutError(f"NFS server {self.ip} not responding, timed out"))
        self._again()

    def _connect(self) -> None:
        self._buffer.clear()
        conn = self.conn = self.device.stack.tcp.connect(self.ip, self.port)
        conn.on_data, conn.on_close = self._data, self._closed
        for raw, _, _ in self._waiting.values():
            conn.send(raw)

    def _data(self, conn: TcpConnection, data: bytes) -> None:
        self._buffer += data
        try:
            while (raw := split(self._buffer)) is not None:
                reply = read_rpc(raw)
                if isinstance(reply, RpcReply):
                    error = ServiceError(f"RPC error {reply.status} from {self.ip}") if reply.status else None
                    self._settle(reply.ident, Xdr(reply.body), error)
        except PacketError:
            conn.abort()

    def _closed(self, conn: TcpConnection) -> None:
        if conn is not self.conn:
            return
        self.conn = None
        conn.close()
        if isinstance(conn.error, (TransportError, NetworkError)) and conn.error.code in (
                "tcp.refused", "tcp.unreachable", "tcp.timeout"):
            for ident in list(self._waiting):
                self._settle(ident, None, conn.error)
        elif self._waiting:  # it broke in the middle: ask again until the time is up
            self.device.clock.after(1.0, self._again)

    def _again(self) -> None:
        if self.conn is None and self._waiting:
            try:
                self._connect()
            except SpectreError as exc:
                for ident in list(self._waiting):
                    self._settle(ident, None, exc)

    def _settle(self, ident: int, answer: Xdr | None, error: SpectreError | None) -> None:
        if ident in self._waiting:
            _, done, timer = self._waiting.pop(ident)
            timer.cancel()
            done(answer, error)

    def close(self) -> None:
        if self.conn:
            conn, self.conn = self.conn, None
            conn.on_close = lambda c: None
            conn.close()


class NfsFiles:
    """A shared folder of another machine. Use ``NfsFiles.mount``."""

    kind = "nfs"

    def __init__(self, device: "Device", ip: Any, share: str, source: str) -> None:
        self.device, self.ip, self.share, self.source = device, ip, share, source
        self.client: RpcClient | None = None
        self.root = b""
        self.port = 0

    @classmethod
    def mount(cls, device: "Device", ip: Any, share: str, source: str, done: Done) -> None:
        self = cls(device, ip, tidy(share), source)

        def wrong(error: SpectreError) -> None:
            done(None, error)

        def ask_port(program: int, then: Callable[[int], None]) -> None:
            mapper = RpcClient(device, ip, PORTMAP_PORT)

            def told(x: Xdr | None, error: SpectreError | None) -> None:
                mapper.close()
                if error:
                    wrong(error)
                    return
                port = x.u32()
                then(port) if port else wrong(ServiceError(f"{ip} offers no such service"))
            mapper.call(PORTMAP, 2, 3, u32(program, 3, 6, 0), told)

        def with_mounter(port: int) -> None:
            self.port, mounter = port, RpcClient(device, ip, port)

            def told(x: Xdr | None, error: SpectreError | None) -> None:
                mounter.close()
                if error:
                    wrong(error)
                    return
                status = x.u32()
                if status:
                    wrong(FileError("access denied by server while mounting " + source if status == ACCES
                                    else f"mounting {source} failed, reason given by server: "
                                    + TEXTS.get(status, str(status))))
                    return
                self.root = x.opaque()
                ask_port(NFS, ready)
            mounter.call(MOUNT, 3, 1, opaque(self.share), told)

        def ready(port: int) -> None:
            self.client = RpcClient(device, ip, port)
            done(self, None)
        ask_port(MOUNT, with_mounter)

    @staticmethod
    def shares(device: "Device", ip: Any, done: Done) -> None:
        """What a server offers: names and who may use them."""
        client = RpcClient(device, ip, MOUNT_PORT)

        def told(x: Xdr | None, error: SpectreError | None) -> None:
            client.close()
            out = []
            while x and x.u32():
                name, groups = x.text(), []
                while x.u32():
                    groups.append(x.text())
                out.append((name, groups))
            done(None if error else out, error)
        client.call(MOUNT, 3, 5, b"", told)

    def unmount(self) -> None:
        mounter = RpcClient(self.device, self.ip, self.port)
        mounter.call(MOUNT, 3, 3, opaque(self.share), lambda *_: mounter.close())
        self.client.close()

    # --- asking -----------------------------------------------------------------------------
    def _ask(self, procedure: int, body: bytes, path: str, done: Done) -> None:
        """``done(Xdr behind the status, error)``."""
        def told(x: Xdr | None, error: SpectreError | None) -> None:
            if error:
                done(None, StorageError(f"{path}: Input/output error", reason=error.message))
                return
            try:
                status = x.u32()
                if status:
                    kind = NoFileError if status == NOENT else StorageError if status == IO else FileError
                    done(None, kind(f"{path}: {TEXTS.get(status, f'NFS error {status}')}"))
                else:
                    done(x, None)
            except PacketError as exc:
                done(None, exc)
        self.client.call(NFS, 3, procedure, body, told)

    @staticmethod
    def _facts(x: Xdr) -> tuple[bool, int]:
        """Whether it is a folder, and its size."""
        kind = x.u32()
        x.take(16)
        size = x.u64()
        x.take(56)
        return kind == 2, size

    def _find(self, path: str, done: Done) -> None:
        """Walk down from the top folder, one name at a time. ``done((handle, folder, size), error)``."""
        names = [n for n in path.split("/") if n]

        def step(found: bytes, folder: bool, size: int) -> None:
            if not names:
                done((found, folder, size), None)
                return

            def told(x: Xdr | None, error: SpectreError | None) -> None:
                if error:
                    done(None, error)
                    return
                inside = x.opaque()
                step(inside, *(self._facts(x) if x.u32() else (False, 0)))
            self._ask(LOOKUP, opaque(found) + opaque(names.pop(0)), path, told)
        step(self.root, True, 0)

    def read(self, path: str, done: Done) -> None:
        out = bytearray()

        def found(place: Any, error: SpectreError | None) -> None:
            if error or place[1]:
                done(None, error or FileError(f"{path}: Is a directory"))
                return

            def more() -> None:
                self._ask(READ, opaque(place[0]) + u64(len(out)) + u32(CHUNK), path, told)

            def told(x: Xdr | None, error: SpectreError | None) -> None:
                if error:
                    done(None, error)
                    return
                if x.u32():
                    self._facts(x)
                _, end = x.u32(), x.u32()
                part = x.opaque()
                out.extend(part)
                if end or not part:
                    done(bytes(out), None)
                else:
                    more()
            more()
        self._find(path, found)

    def _inside(self, path: str, done: Done, then: Callable[[bytes, str], None]) -> None:
        """Find the folder something is in."""
        self._find(posixpath.dirname(path), lambda place, error: done(None, error) if error
                   else then(place[0], posixpath.basename(path)))

    def write(self, path: str, data: bytes, done: Done) -> None:
        def made(x: Xdr | None, error: SpectreError | None) -> None:
            if error:
                done(None, error)
                return
            x.u32()
            put(x.opaque(), 0)

        def put(found: bytes, at: int) -> None:
            part = data[at:at + CHUNK]
            if not part:
                done(None, None)
                return
            self._ask(WRITE, opaque(found) + u64(at) + u32(len(part), 2) + opaque(part), path,
                      lambda _, error: done(None, error) if error else put(found, at + len(part)))
        # make it, or cut it down to nothing if it is there
        settings = u32(1, 0o644, 0, 0, 1) + u64(0) + u32(0, 0)
        self._inside(path, done, lambda folder, name: self._ask(
            CREATE, opaque(folder) + opaque(name) + u32(0) + settings, path, made))

    def make_folder(self, path: str, done: Done) -> None:
        settings = u32(1, 0o755, 0, 0, 0, 0, 0)
        self._inside(path, done, lambda folder, name: self._ask(
            MKDIR, opaque(folder) + opaque(name) + settings, path, lambda _, error: done(None, error)))

    def remove(self, path: str, done: Done) -> None:
        self._find(path, lambda place, error: done(None, error) if error else self._inside(
            path, done, lambda folder, name: self._ask(RMDIR if place[1] else REMOVE, opaque(folder) + opaque(name), path,
                                                       lambda _, exc: done(None, exc))))

    def list(self, path: str, done: Done) -> None:
        out: "list[Entry]" = []

        def found(place: Any, error: SpectreError | None) -> None:
            if error:
                done(None, error)
            elif not place[1]:
                done([Entry(posixpath.basename(path), False, place[2])], None)
            else:
                more(place[0], 0)

        def more(folder: bytes, cookie: int) -> None:
            def told(x: Xdr | None, error: SpectreError | None) -> None:
                if error:
                    done(None, error)
                    return
                if x.u32():
                    self._facts(x)
                x.take(8)
                last = cookie
                while x.u32():
                    x.u64()
                    name, last = x.text(), x.u64()
                    folder_too, size = self._facts(x) if x.u32() else (False, 0)
                    if x.u32():
                        x.opaque()
                    out.append(Entry(name, folder_too, 0 if folder_too else size))
                if x.u32():
                    done(out, None)
                else:
                    more(folder, last)
            self._ask(READDIRPLUS, opaque(folder) + u64(cookie) + bytes(8) + u32(8192, 32768), path, told)
        self._find(path, found)

    def space(self, done: Done) -> None:
        def told(x: Xdr | None, error: SpectreError | None) -> None:
            if error:
                done(None, error)
                return
            if x.u32():
                self._facts(x)
            total, free = x.u64(), x.u64()
            done((total, total - free), None)
        self._ask(FSSTAT, opaque(self.root), self.source, told)
