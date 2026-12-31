"""Network disks: a storage box hands out bare blocks, and a computer uses them as a disk of its own."""
from __future__ import annotations

from dataclasses import dataclass, field
from ipaddress import IPv4Network
from typing import TYPE_CHECKING, Any, Callable

from ..errors import (FileError, NetworkError, PacketError, ServiceError, SpectreError, StorageError, TcpTimeoutError,
                      TransportError)
from ..files import BLOCK, Done, LocalDisk
from ..packets.iscsi import (CHUNK, COMMAND, DATA_IN, IMMEDIATE, ISCSI_PORT, LOGIN, LOGIN_REPLY, LOGOUT, LOGOUT_REPLY,
                             RESPONSE, TEXT, TEXT_REPLY, Pdu, lun, pairs, split, text)
from ..tcp import TcpConnection

if TYPE_CHECKING:
    from ..devices import Device

PATIENCE = 20.0  # seconds before a program is told that the disk does not answer
GOOD, CHECK = 0, 2  # SCSI status
MEDIUM_ERROR, ILLEGAL = (3, 0x11), (5, 0x24)  # what went wrong: sense key and additional code
PIECE = 65536
OFFER = (("HeaderDigest", "None"), ("DataDigest", "None"), ("MaxRecvDataSegmentLength", CHUNK),
         ("MaxBurstLength", CHUNK), ("FirstBurstLength", CHUNK), ("ImmediateData", "Yes"), ("InitialR2T", "No"))


@dataclass
class Volume:
    """A disk that is handed out. Blocks that were never written read as zeros, and take no room."""

    name: str
    blocks: int
    clients: "list[IPv4Network]" = field(default_factory=list)
    pieces: dict[int, bytearray] = field(default_factory=dict)
    users: "dict[Any, str]" = field(default_factory=dict)  # address to name of the computers logged in

    def allows(self, ip: Any) -> bool:
        return not self.clients or any(ip in n for n in self.clients)

    def read(self, start: int, count: int) -> bytes:
        out, at, end = bytearray(), start * BLOCK, (start + count) * BLOCK
        while at < end:
            piece, offset = divmod(at, PIECE)
            size = min(PIECE - offset, end - at)
            out += self.pieces[piece][offset:offset + size] if piece in self.pieces else bytes(size)
            at += size
        return bytes(out)

    def write(self, start: int, data: bytes) -> None:
        at = start * BLOCK
        while data:
            piece, offset = divmod(at, PIECE)
            size = min(PIECE - offset, len(data))
            self.pieces.setdefault(piece, bytearray(PIECE))[offset:offset + size] = data[:size]
            at, data = at + size, data[size:]


class IscsiTarget:
    """The storage side, on TCP port 3260. ``work(bytes, write, done)`` stands for the drives."""

    def __init__(self, device: "Device", work: "Callable[[int, bool, Callable], None] | None" = None) -> None:
        self.device, self.work = device, work or (lambda size, write, done: done(None))
        self.volumes: dict[str, Volume] = {}
        self._sessions = 0
        self._logins: dict[tuple[str, str], TcpConnection] = {}
        device.stack.tcp.listen(ISCSI_PORT, self._accept)

    def iqn(self, volume: str) -> str:
        """The long name every disk needs: a date, a domain turned round, and a name of its own."""
        return f"iqn.2026-01.example:{self.device.name.lower()}.{volume}"

    def _accept(self, conn: TcpConnection) -> None:
        buffer = bytearray()
        about: dict[str, Any] = {"volume": None, "stat": 0}

        def data(_: TcpConnection, chunk: bytes) -> None:
            buffer.extend(chunk)
            try:
                while (pdu := split(buffer)) is not None:
                    self._handle(conn, about, pdu)
            except PacketError:
                conn.abort()

        def closed(_: TcpConnection) -> None:
            if about["volume"]:
                about["volume"].users.pop(conn.remote, None)
            conn.close()
        conn.on_data, conn.on_close = data, closed

    def _reply(self, conn: TcpConnection, about: dict, opcode: int, asked: Pdu, *, flags: int = 0x80, extra: int = 0,
               data: bytes = b"", left: int = 0, lun_: bytes = bytes(8), rest: tuple = (0, 0, 0)) -> None:
        about["stat"] += 1
        command = asked.words[1]
        expect = command + (0 if asked.opcode & IMMEDIATE else 1)
        try:
            conn.send(Pdu(opcode, flags, lun_, asked.tag, (left, about["stat"], expect % 2 ** 32,
                                                           (expect + 31) % 2 ** 32, *rest), data, extra).encode())
        except SpectreError:
            pass  # the computer has gone

    def _handle(self, conn: TcpConnection, about: dict, pdu: Pdu) -> None:
        if pdu.kind == LOGIN:
            asked = dict(pairs(pdu.data))
            found = next((v for v in self.volumes.values() if self.iqn(v.name) == asked.get("TargetName")), None)
            code = 0
            if asked.get("SessionType") != "Discovery":
                code = 0x0203 if not found else 0 if found.allows(conn.remote[0]) else 0x0202
            if not code:
                about.update(volume=found, name=asked.get("InitiatorName", ""), open=True)
                if found:
                    old = self._logins.pop((about["name"], found.name), None)
                    if old and old is not conn:  # the computer restarted, and has forgotten that connection
                        found.users.pop(old.remote, None)
                        old.abort()
                    self._logins[about["name"], found.name] = conn
                    found.users[conn.remote] = about["name"]
                self._sessions += 1
            else:
                self.device.emit("iscsi.refused", client=conn.remote[0], target=asked.get("TargetName", ""))
            answer = text(*OFFER) if not code else b""
            self._reply(conn, about, LOGIN_REPLY, pdu, flags=0x87, data=answer, rest=(code << 16, 0, 0),
                        lun_=pdu.lun[:6] + (self._sessions % 65535 + 1).to_bytes(2, "big"))
            if code:
                conn.close()
        elif not about.get("open"):
            conn.abort()
        elif pdu.kind == TEXT:
            where = f"{conn.local[0]}:{ISCSI_PORT},1"
            rows = [pair for v in self.volumes.values() if v.allows(conn.remote[0])
                    for pair in (("TargetName", self.iqn(v.name)), ("TargetAddress", where))]
            self._reply(conn, about, TEXT_REPLY, pdu, data=text(*rows), left=2 ** 32 - 1)
        elif pdu.kind == LOGOUT:
            self._reply(conn, about, LOGOUT_REPLY, pdu)
            conn.close()
        elif pdu.kind == COMMAND:
            self._command(conn, about, pdu)

    def _command(self, conn: TcpConnection, about: dict, pdu: Pdu) -> None:
        volume: Volume | None = about["volume"]
        cdb = b"".join(w.to_bytes(4, "big") for w in pdu.words[3:])
        code = cdb[0]
        size = pdu.words[0]  # how much the computer expects

        def bad(sense: tuple[int, int]) -> None:
            body = bytes([0x70, 0, sense[0], 0, 0, 0, 0, 10, 0, 0, 0, 0, sense[1], 0, 0, 0, 0, 0])
            self._reply(conn, about, RESPONSE, pdu, extra=CHECK, data=len(body).to_bytes(2, "big") + body)

        def give(data: bytes) -> None:
            data = data[:size]
            flags = 0x81 | (0x02 if len(data) < size else 0)  # the last one, with the status in it
            self._reply(conn, about, DATA_IN, pdu, flags=flags, data=data, left=2 ** 32 - 1,
                        rest=(0, 0, size - len(data)))

        if volume is None or volume.name not in self.volumes or pdu.lun[1] and code != 0xA0:
            bad((5, 0x25))  # no such unit
        elif code == 0x00:
            self._reply(conn, about, RESPONSE, pdu)
        elif code == 0x12 and cdb[1] & 1:  # more about the disk: which pages there are, and its serial number
            serial = volume.name.encode()
            page = {0: bytes([0, 0x80]), 0x80: serial}.get(cdb[2])
            if page is None:
                bad(ILLEGAL)
            else:
                give(bytes([0, cdb[2]]) + len(page).to_bytes(2, "big") + page)
        elif code == 0x12:
            give(bytes([0, 0, 6, 2, 31, 0, 0, 2]) + b"SPECTRE " + f"{'VIRTUAL-DISK':<16}".encode() + b"1.0 ")
        elif code == 0xA0:
            give((8).to_bytes(4, "big") + bytes(4) + lun(0))
        elif code == 0x25:
            give((volume.blocks - 1).to_bytes(4, "big") + BLOCK.to_bytes(4, "big"))
        elif code == 0x9E and cdb[1] & 0x1F == 0x10:  # the same for disks of more than 2 TB
            give((volume.blocks - 1).to_bytes(8, "big") + BLOCK.to_bytes(4, "big") + bytes(20))
        elif code == 0x1A:  # settings: none worth mentioning
            give(bytes([3, 0, 0, 0]))
        elif code in (0x35, 0x91):  # "write everything down", which has already happened
            self._reply(conn, about, RESPONSE, pdu)
        elif code in (0x28, 0x2A, 0x88, 0x8A):
            wide = code >= 0x88
            start = int.from_bytes(cdb[2:10] if wide else cdb[2:6], "big")
            count = int.from_bytes(cdb[10:14] if wide else cdb[7:9], "big")
            if start + count > volume.blocks:
                bad((5, 0x21))
            elif code in (0x28, 0x88):
                self.work(count * BLOCK, False, lambda error: bad(MEDIUM_ERROR) if error
                          else give(volume.read(start, count)))
            elif len(pdu.data) != count * BLOCK:
                bad(ILLEGAL)
            else:
                def written(error: SpectreError | None) -> None:
                    if error:
                        bad(MEDIUM_ERROR)
                    else:
                        volume.write(start, pdu.data)
                        self._reply(conn, about, RESPONSE, pdu)
                self.work(count * BLOCK, True, written)
        else:
            bad((5, 0x20))


# --- the computer's side ----------------------------------------------------------------
class NetworkDisk(LocalDisk):
    """A disk of a storage box, with the name it has here. It logs in again by itself after a broken cable."""

    def __init__(self, device: "Device", ip: Any, target: str, name: str = "") -> None:
        super().__init__(name, 0)
        self.device, self.ip, self.target = device, ip, target
        self.conn: TcpConnection | None = None
        self.state = "FREE"  # "LOGGING_IN", then "LOGGED_IN"
        self._buffer = bytearray()
        self._waiting: dict[int, tuple[Pdu, Callable, Any]] = {}
        self._tag = self._command = 0
        self._on_login: Callable[[SpectreError | None], None] | None = None

    @property
    def me(self) -> str:
        return f"iqn.2026-01.example:{self.device.name.lower()}"

    def login(self, done: "Callable[[SpectreError | None], None]") -> None:
        """``target`` may be empty, to ask only which disks there are."""
        self._on_login, self._late = done, self.device.clock.after(PATIENCE, self._no_login)
        self._open()

    def _no_login(self) -> None:
        conn, self.conn = self.conn, None
        if conn:
            conn.abort()
        self._logged_in(TcpTimeoutError(f"cannot make a connection to {self.ip}: connection timed out"))

    def _logged_in(self, error: SpectreError | None) -> None:
        done, self._on_login = self._on_login, None
        if done:
            self._late.cancel()
            done(error)

    def _open(self) -> None:
        self._buffer.clear()
        self.state = "LOGGING_IN"
        try:
            conn = self.conn = self.device.stack.tcp.connect(self.ip, ISCSI_PORT)
        except NetworkError as exc:
            self.state = "FREE"
            self._gone(exc)
            return
        conn.on_connect, conn.on_data, conn.on_close = self._hello, self._data, self._closed

    def _hello(self, conn: TcpConnection) -> None:
        kind = (("SessionType", "Normal"), ("TargetName", self.target)) if self.target else \
            (("SessionType", "Discovery"),)
        self._command = 1
        conn.send(Pdu(LOGIN | IMMEDIATE, 0x87, b"\x80\0\0\0\0\1\0\0", 0, (0, self._command, 0, 0, 0, 0, 0),
                      text(("InitiatorName", self.me), *kind, *OFFER)).encode())

    def _data(self, conn: TcpConnection, data: bytes) -> None:
        self._buffer += data
        try:
            while conn is self.conn and (pdu := split(self._buffer)) is not None:
                self._handle(pdu)
        except PacketError:
            conn.abort()

    def _handle(self, pdu: Pdu) -> None:
        if pdu.kind == LOGIN_REPLY:
            code = pdu.words[4] >> 16
            if code:
                conn, self.conn, self.state = self.conn, None, "FREE"
                conn.close()
                why = {0x0202: "authorization failure", 0x0203: "target not found"}.get(code, f"status {code:#06x}")
                self._fail(ServiceError(f"initiator reported error: {why}"))
                return
            self.state = "LOGGED_IN"
            for asked, _, _ in list(self._waiting.values()):
                self._send(asked)
            self._logged_in(None)
        elif pdu.tag in self._waiting:
            asked, done, timer = self._waiting.pop(pdu.tag)
            timer.cancel()
            if pdu.kind == RESPONSE and pdu.extra & 0xFF != GOOD:
                sense = pdu.data[4] if len(pdu.data) > 14 else 0
                done(None, StorageError(f"{self.name}: Input/output error" if sense == 3 else
                                        f"{self.name}: the disk refused the command", sense=sense))
            else:
                done(pdu.data, None)

    def _send(self, pdu: Pdu) -> None:
        pdu.words = (pdu.words[0], self._command, *pdu.words[2:])
        self._command = (self._command + 1) % 2 ** 32
        self.conn.send(pdu.encode())

    def _ask(self, pdu: Pdu, done: Done) -> None:
        self._tag += 1
        pdu.tag = self._tag
        timer = self.device.clock.after(PATIENCE, self._no_answer, pdu.tag)
        self._waiting[pdu.tag] = pdu, done, timer
        if self.state == "LOGGED_IN":
            self._send(pdu)
        elif self.conn is None:
            self._open()

    def _no_answer(self, tag: int) -> None:
        conn, self.conn, self.state = self.conn, None, "FREE"  # a fresh connection has a better chance than this one
        if conn:
            conn.abort()
        _, done, _ = self._waiting.pop(tag)
        self._again()
        done(None, StorageError(f"{self.name}: Input/output error", reason="the storage does not answer"))

    def _closed(self, conn: TcpConnection) -> None:
        conn.close()
        if conn is self.conn:
            self.conn, self.state = None, "FREE"
            self._gone(conn.error)

    def _gone(self, error: SpectreError | None) -> None:
        if self._on_login and isinstance(error, (TransportError, NetworkError)):
            self._logged_in(ServiceError(f"cannot make a connection to {self.ip}: {error.message}"))
        elif self._waiting:
            self.device.clock.after(1.0, self._again)

    def _again(self) -> None:
        if self.conn is None and self._waiting:
            self._open()

    def _fail(self, error: SpectreError) -> None:
        self._logged_in(error)
        waiting, self._waiting = list(self._waiting.values()), {}
        for _, done, timer in waiting:
            timer.cancel()
            done(None, StorageError(f"{self.name}: Input/output error", reason=error.message))

    def scsi(self, cdb: bytes, done: Done, size: int = 0, data: bytes = b"") -> None:
        """Send one command. ``size`` is how much should come back."""
        flags = 0x80 | (0x40 if size else 0) | (0x20 if data else 0) | 1
        words = tuple(int.from_bytes(cdb.ljust(16, b"\0")[n:n + 4], "big") for n in range(0, 16, 4))
        self._ask(Pdu(COMMAND, flags, lun(0), 0, (size or len(data), 0, 0, *words), data), done)

    def targets(self, done: Done) -> None:
        """Every disk that is offered to us."""
        self._ask(Pdu(TEXT, 0x80, bytes(8), 0, (2 ** 32 - 1, 0, 0, 0, 0, 0, 0), text(("SendTargets", "All"))),
                  lambda data, error: done(None if error else [v for k, v in pairs(data) if k == "TargetName"], error))

    def measure(self, done: Done) -> None:
        """Ask how large it is."""
        def told(data: "bytes | None", error: SpectreError | None) -> None:
            if not error:
                self.blocks = int.from_bytes(data[:4], "big") + 1
            done(self, error)
        self.scsi(b"\x25", told, 8)

    def logout(self) -> None:
        conn, self.conn, self.state = self.conn, None, "FREE"
        if conn:
            conn.on_close = lambda c: c.close()
            if conn.state == "ESTABLISHED":
                conn.send(Pdu(LOGOUT | IMMEDIATE, 0x80, bytes(8), 2 ** 32 - 2, (0, self._command, 0, 0, 0, 0, 0)).encode())
            conn.close()
        self._fail(FileError("logged out"))

    # --- as a disk ----------------------------------------------------------------------
    def read(self, start: int, count: int, done: Done) -> None:
        out = bytearray()

        def more() -> None:
            at, n = start + len(out) // BLOCK, min(CHUNK // BLOCK, count - len(out) // BLOCK)
            if n:
                self.scsi(b"\x28\0" + at.to_bytes(4, "big") + b"\0" + n.to_bytes(2, "big"), told, n * BLOCK)
            else:
                done(bytes(out), None)

        def told(data: "bytes | None", error: SpectreError | None) -> None:
            if error:
                done(None, error)
            else:
                out.extend(data)
                more()
        more()

    def write(self, start: int, data: bytes, done: Done) -> None:
        def more(at: int) -> None:
            part = data[at:at + CHUNK]
            if not part:
                done(None, None)
                return
            place, n = start + at // BLOCK, len(part) // BLOCK
            self.scsi(b"\x2a\0" + place.to_bytes(4, "big") + b"\0" + n.to_bytes(2, "big"),
                      lambda _, error: done(None, error) if error else more(at + len(part)), data=part)
        more(0)


class Disks:
    """The network disks of one computer. Names stay the same, and logins are repeated after a restart."""

    def __init__(self, device: "Device") -> None:
        self.device = device
        self.known: "dict[str, tuple[Any, str]]" = {}  # "/dev/sdb" to storage address and target
        self.sessions: dict[str, NetworkDisk] = {}

    def name_for(self, ip: Any, target: str) -> str:
        """The name a disk has here, or will get."""
        known = next((n for n, place in self.known.items() if place == (ip, target)), None)
        free = known or next((f"/dev/sd{c}" for c in "bcdefghijklmnopqrstuvwxyz" if f"/dev/sd{c}" not in self.known), None)
        if not free:
            raise FileError("no more than 25 network disks")
        return free

    def discover(self, ip: Any, done: Done) -> None:
        disk = NetworkDisk(self.device, ip, "")

        def ready(error: SpectreError | None) -> None:
            if error:
                done(None, error)
            else:
                disk.targets(told)

        def told(found: Any, error: SpectreError | None) -> None:
            disk.logout()
            done(found, error)
        disk.login(ready)

    def login(self, ip: Any, target: str, done: Done) -> None:
        """``done(disk, error)``. The disk is ready for use then."""
        try:
            name = self.name_for(ip, target)
        except FileError as exc:
            done(None, exc)
            return
        if name in self.sessions:
            done(self.sessions[name], None)
            return
        disk = NetworkDisk(self.device, ip, target, name)

        def ready(error: SpectreError | None) -> None:
            if error:
                done(None, error)
            else:
                self.known[name], self.sessions[name] = (ip, target), disk
                disk.measure(done)
        disk.login(ready)

    def find(self, name: str, done: Done) -> None:
        """The disk behind a name, after logging in again if need be."""
        if name in self.sessions:
            done(self.sessions[name], None)
        elif name in self.known:
            self.login(*self.known[name], done)
        else:
            done(None, FileError(f"{name}: special device does not exist"))

    def logout(self, name: str) -> None:
        self.known.pop(name, None)
        disk = self.sessions.pop(name, None)
        if disk:
            disk.logout()

    def reset(self) -> None:
        self.sessions.clear()
