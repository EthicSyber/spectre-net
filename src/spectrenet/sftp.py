"""Copying files over SSH: SFTP version 3 (draft-ietf-secsh-filexfer-02), and the older SCP protocol.

Like ``ssh.py`` this knows nothing of networks: bytes come in through ``receive`` and go out through ``send``.
"""
from __future__ import annotations

import posixpath
from datetime import datetime, timezone
from typing import Any, Callable, NamedTuple

from .errors import DeniedError, FileError, MalformedPacketError, NoFileError, SpectreError
from .files import Done, Entry, tidy
from .keys import Reader, text

INIT, VERSION, OPEN, CLOSE, READ, WRITE, LSTAT, FSTAT, SETSTAT, FSETSTAT = range(1, 11)
OPENDIR, READDIR, REMOVE, MKDIR, RMDIR, REALPATH, STAT, RENAME = range(11, 19)
STATUS, HANDLE, DATA, NAME, ATTRS = range(101, 106)
OK, END, MISSING, DENIED, FAILED, BAD, UNSUPPORTED = 0, 1, 2, 3, 4, 5, 8
WORDS = {OK: "Success", END: "End of file", MISSING: "No such file", DENIED: "Permission denied", FAILED: "Failure",
         BAD: "Bad message", UNSUPPORTED: "Operation unsupported"}
FOR_READING, FOR_WRITING, APPEND, CREATE, EMPTY, NEW = 1, 2, 4, 8, 16, 32
PIECE, AHEAD = 32000, 16  # bytes asked for at a time, and how many such questions may be open
MOST = 1 << 30  # bytes in one file


def look(files: Any, path: str, done: Done) -> None:
    """What is at a path: an entry, or NoFileError."""
    path = tidy(path)
    name = posixpath.basename(path)

    def found(entries: "list[Entry] | None", error: "SpectreError | None") -> None:
        entry = next((e for e in entries or () if e.name == name), None)
        done(entry, None if entry else error or NoFileError(f"{path}: No such file or directory"))

    if path == "/":
        done(Entry("/", True), None)
    else:
        files.list(posixpath.dirname(path), found)


# --- SFTP --------------------------------------------------------------------------------------------
class _Messages:
    """Cuts a stream into messages."""

    def __init__(self, send: "Callable[[bytes], None]") -> None:
        self._send, self._buffer = send, bytearray()

    def write(self, kind: int, body: bytes) -> None:
        self._send(text(bytes([kind]) + body))

    def receive(self, data: bytes) -> None:
        self._buffer += data
        while len(self._buffer) >= 4:
            size = int.from_bytes(self._buffer[:4], "big")
            if not 1 <= size <= 1 << 18:
                raise MalformedPacketError("SFTP: a message has an impossible length")
            if len(self._buffer) < size + 4:
                return
            payload = bytes(self._buffer[4:size + 4])
            del self._buffer[:size + 4]
            self._handle(payload[0], Reader(payload[1:]))

    def _handle(self, kind: int, read: Reader) -> None:
        raise NotImplementedError


def attributes(entry: Entry, owners: "tuple[int, int]" = (1000, 1000)) -> bytes:
    """Size, owners, mode, and when it was changed."""
    mode = (0o040000 if entry.folder else 0o120000 if entry.link else 0o100000) | entry.mode & 0o7777
    return ((1 | 2 | 4 | 8).to_bytes(4, "big") + (4096 if entry.folder else entry.size).to_bytes(8, "big")
            + b"".join((n & 0xFFFFFFFF).to_bytes(4, "big") for n in owners) + mode.to_bytes(4, "big")
            + max(int(entry.changed), 0).to_bytes(4, "big") * 2)


def _entry(name: str, read: Reader, long: str = "") -> Entry:
    """The other way round. Names of owners are only in the line that is meant for people."""
    flags, size, mode, changed = read.number(), 0, 0, 0
    if flags & 1:
        size = read.number() << 32 | read.number()
    if flags & 2:
        read.number(), read.number()
    if flags & 4:
        mode = read.number()
    if flags & 8:
        read.number()
        changed = read.number()
    if flags & 1 << 31:
        for _ in range(read.number()):
            read.text(), read.text()
    words = long.split()
    owners = (words[2], words[3]) if len(words) > 4 else ("root", "root")
    return Entry(name, mode & 0o170000 == 0o040000, size, mode & 0o7777 if flags & 4 else -1, *owners, changed,
                 "?" if mode & 0o170000 == 0o120000 else "")


def listed(entry: Entry) -> str:
    """One line of "ls -l"."""
    letters = "".join(c if entry.mode >> (8 - n) & 1 else "-" for n, c in enumerate("rwxrwxrwx"))
    when = datetime.fromtimestamp(max(entry.changed, 0), timezone.utc)
    return (f"{'d' if entry.folder else 'l' if entry.link else '-'}{letters}    1 {entry.owner:<8} {entry.group:<8} "
            f"{4096 if entry.folder else entry.size:>8} {when:%b} {when.day:>2} {when:%H:%M} {entry.name}")


# --- the server ------------------------------------------------------------------------------------------
class _Opened:
    def __init__(self, path: str, data: bytes = b"", writing: bool = False, more: bool = False) -> None:
        self.path, self.data, self.writing, self.more = path, bytearray(data), writing, more
        self.entries: "list[Entry] | None" = None  # of a folder


class SftpServer(_Messages):
    """``note(what, path, size)`` hears of every file that was read or written."""

    def __init__(self, send: "Callable[[bytes], None]", files: Any, note: "Callable[[str, str, int], None]") -> None:
        super().__init__(send)
        self.files, self.note = files, note
        self._open: "dict[bytes, _Opened]" = {}
        self._count = 0

    def _say(self, number: bytes, code: int, said: str = "") -> None:
        self.write(STATUS, number + code.to_bytes(4, "big") + text(said or WORDS[code]) + text(""))

    def _told(self, number: bytes, error: "SpectreError | None") -> None:
        if error is None:
            self._say(number, OK)
        elif isinstance(error, NoFileError):
            self._say(number, MISSING)
        elif isinstance(error, DeniedError):
            self._say(number, DENIED)
        else:
            self._say(number, FAILED, error.message.rpartition(": ")[2])

    def _owners(self, entry: Entry) -> "tuple[int, int]":
        find = getattr(self.files, "numbers", None)
        return find(entry) if find else (1000, 1000)

    def _keep(self, number: bytes, opened: _Opened) -> None:
        self._count += 1
        handle = self._count.to_bytes(4, "big")
        self._open[handle] = opened
        self.write(HANDLE, number + text(handle))

    def _handle(self, kind: int, read: Reader) -> None:
        if kind == INIT:
            self.write(VERSION, (3).to_bytes(4, "big"))
            return
        number = read.number().to_bytes(4, "big")
        files = self.files

        def path() -> str:
            return self.files.at(read.text().decode("utf-8", "replace"))

        def told(_: Any, error: "SpectreError | None") -> None:
            self._told(number, error)

        def name(*entries: "tuple[str, str, bytes]") -> None:
            self.write(NAME, number + len(entries).to_bytes(4, "big")
                       + b"".join(text(short) + text(long) + more for short, long, more in entries))

        if kind in (CLOSE, READ, WRITE, FSTAT, FSETSTAT, READDIR):
            handle = read.text()
            opened = self._open.get(handle)
            if opened is None:
                self._say(number, FAILED, "Invalid handle")
            elif kind == CLOSE:
                del self._open[handle]
                if opened.writing:
                    self.note("stored", opened.path, len(opened.data))
                    files.write(opened.path, bytes(opened.data), told)
                else:
                    if opened.entries is None:
                        self.note("read", opened.path, len(opened.data))
                    self._say(number, OK)
            elif kind == READ:
                start, size = read.number() << 32 | read.number(), read.number()
                piece = bytes(opened.data[start:start + min(size, 1 << 17)])
                self.write(DATA, number + text(piece)) if piece else self._say(number, END)
            elif kind == WRITE:
                start, data = read.number() << 32 | read.number(), read.text()
                start = len(opened.data) if opened.more else start
                if not opened.writing:
                    self._say(number, DENIED)
                elif start + len(data) > MOST:
                    self._say(number, FAILED, "File too large")
                else:
                    opened.data.extend(bytes(max(0, start - len(opened.data))))
                    opened.data[start:start + len(data)] = data
                    self._say(number, OK)
            elif kind == READDIR:
                some, opened.entries = (opened.entries or [])[:100], (opened.entries or [])[100:]
                if some:
                    name(*((e.name, listed(e), attributes(e, self._owners(e))) for e in some))
                else:
                    self._say(number, END)
            elif kind == FSTAT:
                self.write(ATTRS, number + attributes(Entry("", opened.entries is not None, len(opened.data))))
            else:
                if opened.writing and read.number() & 1:
                    size = min(read.number() << 32 | read.number(), MOST)
                    opened.data[size:] = bytes(max(0, size - len(opened.data)))
                self._say(number, OK)
        elif kind == OPEN:
            self._opening(number, path(), read.number())
        elif kind == OPENDIR:
            place = path()

            def there(entry: "Entry | None", error: "SpectreError | None") -> None:
                if entry and not entry.folder:
                    self._say(number, FAILED, "Not a directory")
                elif error:
                    self._told(number, error)
                else:
                    files.list(place, filled)

            def filled(entries: "list[Entry]", error: "SpectreError | None") -> None:
                if error:
                    self._told(number, error)
                    return
                opened = _Opened(place)
                opened.entries = [Entry(".", True), Entry("..", True), *entries]
                self._keep(number, opened)
            look(files, place, there)
        elif kind in (STAT, LSTAT):
            look(files, path(), lambda entry, error: self._told(number, error) if error
                 else self.write(ATTRS, number + attributes(entry, self._owners(entry))))  # type: ignore[arg-type]
        elif kind == REALPATH:
            place = path()
            name((place, place, bytes(4)))
        elif kind == MKDIR:
            files.make_folder(path(), told)
        elif kind in (REMOVE, RMDIR):
            place = path()

            def right(entry: "Entry | None", error: "SpectreError | None") -> None:
                if error:
                    self._told(number, error)
                elif entry.folder != (kind == RMDIR):  # type: ignore[union-attr]
                    self._say(number, FAILED, "Is a directory" if kind == REMOVE else "Not a directory")
                else:
                    files.remove(place, told)
            look(files, place, right)
        elif kind == SETSTAT:
            look(files, path(), told)  # accepted, and then left as it is
        elif kind == RENAME:
            self._renaming(path(), path(), told)
        else:
            self._say(number, UNSUPPORTED)

    def _opening(self, number: bytes, place: str, wish: int) -> None:
        files, writing = self.files, bool(wish & FOR_WRITING)

        def ready(data: "bytes | None", error: "SpectreError | None") -> None:
            if error:
                self._told(number, error)
            else:
                self._keep(number, _Opened(place, data or b"", writing, bool(wish & APPEND)))

        def old(data: "bytes | None", error: "SpectreError | None") -> None:
            if isinstance(error, NoFileError) and wish & CREATE or not error and wish & EMPTY:
                files.write(place, b"", lambda _, problem: ready(b"", problem))
            elif not error and wish & NEW:
                self._say(number, FAILED, "File exists")
            else:
                ready(data, error)
        files.read(place, old if writing else ready)

    def _renaming(self, old: str, new: str, told: Done) -> None:
        files = self.files

        def taken(entry: "Entry | None", error: "SpectreError | None") -> None:
            if entry:
                told(None, FileError(f"{new}: File exists"))
            else:
                files.read(old, moved)

        def moved(data: "bytes | None", error: "SpectreError | None") -> None:
            if error:
                told(None, error)
            else:
                files.write(new, data, lambda _, problem: told(None, problem) if problem else files.remove(old, told))
        look(files, new, taken)


class SftpClient(_Messages):
    """Each method calls ``done(result, error)`` when the answer is there."""

    def __init__(self, send: "Callable[[bytes], None]") -> None:
        super().__init__(send)
        self.version = 0
        self._count = 0
        self._waiting: "dict[int, Callable[[int, Reader], None]]" = {}
        self.write(INIT, (3).to_bytes(4, "big"))

    def _handle(self, kind: int, read: Reader) -> None:
        if kind == VERSION:
            self.version = read.number()
            return
        then = self._waiting.pop(read.number(), None)
        if then:
            then(kind, read)

    def _ask(self, kind: int, body: bytes, want: int, done: Done, path: str = "",
             make: "Callable[[Reader], Any]" = lambda read: None) -> None:
        def answered(got: int, read: Reader) -> None:
            if got == STATUS:
                code, said = read.number(), read.text().decode("utf-8", "replace")
                if code == OK and want == STATUS:
                    done(None, None)
                elif code == END:
                    done(None, None)
                else:
                    what = {MISSING: "No such file or directory", DENIED: "Permission denied"}.get(code, said or "Failure")
                    done(None, (NoFileError if code == MISSING else DeniedError if code == DENIED else FileError)(f"{path}: {what}" if path else what))
            elif got == want:
                done(make(read), None)
            else:
                done(None, FileError("SFTP: an answer that does not fit"))
        self._count += 1
        self._waiting[self._count] = answered
        self.write(kind, self._count.to_bytes(4, "big") + body)

    def real(self, path: str, done: Done) -> None:
        self._ask(REALPATH, text(path), NAME, done, path, lambda r: (r.number(), r.text().decode("utf-8", "replace"))[1])

    def look(self, path: str, done: Done) -> None:
        self._ask(STAT, text(path), ATTRS, done, path, lambda r: _entry(posixpath.basename(path), r))

    def make_folder(self, path: str, done: Done) -> None:
        self._ask(MKDIR, text(path) + bytes(4), STATUS, done, path)

    def remove(self, path: str, done: Done) -> None:
        self._ask(REMOVE, text(path), STATUS, done, path)

    def remove_folder(self, path: str, done: Done) -> None:
        self._ask(RMDIR, text(path), STATUS, done, path)

    def rename(self, old: str, new: str, done: Done) -> None:
        self._ask(RENAME, text(old) + text(new), STATUS, done, old)

    def _shut(self, handle: bytes, done: Done, path: str = "") -> None:
        self._ask(CLOSE, text(handle), STATUS, done, path)

    def list(self, path: str, done: Done) -> None:
        found: "list[Entry]" = []

        def names(read: Reader) -> "list[Entry]":
            out = []
            for _ in range(read.number()):
                name = read.text().decode("utf-8", "replace")
                long = read.text().decode("utf-8", "replace")
                out.append(_entry(name, read, long))
            return out

        def opened(handle: bytes, error: "SpectreError | None") -> None:
            if error:
                done(None, error)
                return

            def more(some: "list[Entry] | None", problem: "SpectreError | None") -> None:
                if some and not problem:
                    found.extend(e for e in some if e.name not in (".", ".."))
                    self._ask(READDIR, text(handle), NAME, more, path, names)
                else:
                    self._shut(handle, lambda *_: done(None if problem else sorted(found, key=lambda e: e.name), problem))
            self._ask(READDIR, text(handle), NAME, more, path, names)
        self._ask(OPENDIR, text(path), HANDLE, opened, path, Reader.text)

    def read(self, path: str, done: Done) -> None:
        def sized(entry: Entry, error: "SpectreError | None") -> None:
            if error or entry.folder:
                done(None, error or FileError(f"{path}: not a regular file"))
            else:
                self._ask(OPEN, text(path) + FOR_READING.to_bytes(4, "big") + bytes(4), HANDLE,
                          lambda handle, problem: done(None, problem) if problem else _Reading(self, path, handle, entry.size, done),
                          path, Reader.text)
        self.look(path, sized)

    def write_file(self, path: str, data: bytes, done: Done) -> None:
        def opened(handle: bytes, error: "SpectreError | None") -> None:
            if error:
                done(None, error)
                return
            left, problems = [0, 0], []

            def go(_: Any = None, problem: "SpectreError | None" = None, answer: bool = True) -> None:
                left[1] -= answer
                if problem:
                    problems.append(problem)
                while left[0] < len(data) and left[1] < AHEAD and not problems:
                    start, piece = left[0], data[left[0]:left[0] + PIECE]
                    left[0] += len(piece)
                    left[1] += 1
                    self._ask(WRITE, text(handle) + start.to_bytes(8, "big") + text(piece), STATUS, go, path)
                if not left[1]:
                    self._shut(handle, lambda _, last: done(None, problems[0] if problems else last), path)
            go(answer=False)
        wish = (FOR_WRITING | CREATE | EMPTY).to_bytes(4, "big")
        self._ask(OPEN, text(path) + wish + bytes(4), HANDLE, opened, path, Reader.text)


class _Reading:
    """One file on its way here. Several pieces are asked for at once, so that a long way does not make it slow."""

    def __init__(self, client: SftpClient, path: str, handle: bytes, size: int, done: Done) -> None:
        self.client, self.path, self.handle, self.size, self.done = client, path, handle, size, done
        self.parts: "dict[int, bytes]" = {}
        self.next, self.open = 0, 0
        self.error: "SpectreError | None" = None
        self._more()

    def _more(self) -> None:
        while self.next < self.size and self.open < AHEAD and not self.error:
            self._ask(self.next, min(PIECE, self.size - self.next))
            self.next += PIECE
        if not self.open:
            data = b"".join(self.parts[start] for start in sorted(self.parts))
            self.client._shut(self.handle, lambda *_: self.done(None if self.error else data, self.error))

    def _ask(self, start: int, size: int) -> None:
        self.open += 1

        def came(data: "bytes | None", error: "SpectreError | None") -> None:
            self.open -= 1
            self.error = self.error or error
            if data:
                self.parts[start] = data
                if len(data) < size and not self.error:  # a server may give less than asked for
                    self._ask(start + len(data), size - len(data))
            self._more()
        self.client._ask(READ, text(self.handle) + start.to_bytes(8, "big") + size.to_bytes(4, "big"), DATA, came,
                         self.path, Reader.text)


# --- SCP -----------------------------------------------------------------------------------------------
class Step(NamedTuple):
    """One part of a copy. ``data`` is None for a folder, and a step without a name leaves that folder again."""
    name: str = ""
    data: "bytes | None" = None


class ScpSource:
    """Sends files. ``done(error)`` is called at the end; ``told`` has what the other side complained about."""

    def __init__(self, send: "Callable[[bytes], None]", steps: "list[Step]", done: "Callable[[SpectreError | None], None]",
                 complaints: "list[str] | tuple[str, ...]" = ()) -> None:
        self._send, self._steps, self._done = send, list(steps), done
        self._buffer, self._data = b"", None
        self._complaints = list(complaints)
        self.told: "list[str]" = []
        self._over = False
        self._folder = False  # whether the last step opened one

    def receive(self, data: bytes) -> None:
        self._buffer += data
        while self._buffer and not self._over:
            code = self._buffer[0]
            if code == 0:
                self._buffer = self._buffer[1:]
                self._next()
                continue
            line, found, rest = self._buffer.partition(b"\n")
            if not found:
                return
            self._buffer = rest
            self.told.append((line[1:] if code in (1, 2) else line).decode("utf-8", "replace"))
            if code != 1:
                self._end(FileError(self.told[-1]))
            else:
                self._data = None
                depth = int(self._folder)
                while depth and self._steps:  # nothing inside a folder that they do not want
                    step = self._steps.pop(0)
                    depth += -1 if not step.name else step.data is None
                self._next()

    def _end(self, error: "SpectreError | None") -> None:
        self._over = True
        self._done(error or (FileError(self.told[0]) if self.told else None))

    def _next(self) -> None:
        if self._data is not None:
            data, self._data = self._data, None
            self._send(data + b"\0")
            return
        for said in self._complaints:
            self._send(b"\1" + said.encode() + b"\n")
        self._complaints = []
        if not self._steps:
            self._end(None)
            return
        step = self._steps.pop(0)
        self._folder = bool(step.name) and step.data is None
        if not step.name:
            self._send(b"E\n")
        elif step.data is None:
            self._send(f"D0755 0 {step.name}\n".encode())
        else:
            self._data = step.data
            self._send(f"C0644 {len(step.data)} {step.name}\n".encode())


class ScpSink:
    """Receives files. ``store(names, data, told)`` keeps one and calls ``told(problem)``; ``data`` is None for a folder."""

    def __init__(self, send: "Callable[[bytes], None]",
                 store: "Callable[[tuple[str, ...], bytes | None, Callable[[str], None]], None]") -> None:
        self._send, self._store = send, store
        self._buffer = bytearray()
        self._inside: "list[str]" = []
        self._coming: "tuple[str, int] | None" = None
        self._busy = True
        self.told: "list[str]" = []  # what the other side complained about

    def start(self, problem: str = "") -> None:
        """Say that we are ready, or why not."""
        self._answer(problem)

    def _answer(self, problem: str = "") -> None:
        self._busy = False
        self._send(b"\1scp: " + problem.encode() + b"\n" if problem else b"\0")
        self.receive(b"")

    def receive(self, data: bytes) -> None:
        self._buffer += data
        while self._buffer and not self._busy:
            if self._coming:
                name, size = self._coming
                if len(self._buffer) <= size:
                    return
                content = bytes(self._buffer[:size])
                del self._buffer[:size + 1]
                self._coming, self._busy = None, True
                self._store((*self._inside, name), content, self._answer)
                continue
            end = self._buffer.find(b"\n")
            if self._buffer[0] == 0:
                del self._buffer[0]
                continue
            if end < 0:
                return
            line = bytes(self._buffer[:end]).decode("utf-8", "replace")
            del self._buffer[:end + 1]
            self._line(line)

    def _line(self, line: str) -> None:
        kind, words = line[0], line[1:].split(" ", 2)
        if kind in "\1\2":
            self.told.append(line[1:])
        elif kind == "T":
            self._answer()
        elif kind == "E":
            self._inside = self._inside[:-1]
            self._answer()
        elif kind in "CD" and len(words) == 3 and words[1].isdigit() and words[2] not in ("", ".", "..") \
                and "/" not in words[2] and int(words[1]) <= MOST:
            if kind == "C":
                self._coming = words[2], int(words[1])
                self._answer()
            else:
                self._inside.append(words[2])
                self._busy = True

                def made(problem: str) -> None:
                    if problem:
                        self._inside.pop()
                    self._answer(problem)
                self._store(tuple(self._inside), None, made)
        else:
            self._answer(f"protocol error: {line[:40]}")


def gather(files: Any, path: str, deep: bool, done: Done) -> None:
    """Everything SCP has to send for one path, as a list of steps."""
    steps: "list[Step]" = []

    def walk(place: str, entry: Entry, then: "Callable[[], None]") -> None:
        if not entry.folder:
            def came(data: bytes, error: "SpectreError | None") -> None:
                if error:
                    done(None, error)
                    return
                steps.append(Step(entry.name, data))
                then()
            files.read(place, came)
            return
        steps.append(Step(entry.name))

        def inside(entries: "list[Entry]", error: "SpectreError | None") -> None:
            if error:
                done(None, error)
                return
            left = list(entries)

            def on() -> None:
                if left:
                    e = left.pop(0)
                    walk(posixpath.join(place, e.name), e, on)
                else:
                    steps.append(Step())
                    then()
            on()
        files.list(place, inside)

    def found(entry: Entry, error: "SpectreError | None") -> None:
        if error:
            done(None, error)
        elif entry.folder and not deep:
            done(None, FileError(f"{path}: not a regular file"))
        else:
            walk(path, entry, lambda: done(steps, None))
    look(files, path, found)
