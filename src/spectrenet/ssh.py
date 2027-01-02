"""SSH version 2 (RFC 4250 to 4254, 8731 and 8332): both ends of a safe connection, in plain Python.

This knows nothing of networks: bytes come in through ``receive`` and go out through ``send``. The key exchange is
curve25519-sha256, the cipher aes128-ctr and the check hmac-sha2-256, and other SSH programs understand it.
"""
from __future__ import annotations

import hmac
from hashlib import sha256
from random import Random
from typing import Any, Callable

from .ciphers import Aes
from .errors import MalformedPacketError, SignInError, SpectreError
from .keys import HostKey, Reader, big, signed_by, text
from .vpn_ciphers import x25519

SSH_PORT = 22
VERSION = b"SSH-2.0-spectrenet"
MOST = 256 * 1024  # bytes in one message
WINDOW, PIECE = 1 << 21, 32768

DISCONNECT, IGNORE, UNIMPLEMENTED, DEBUG, SERVICE, SERVICE_OK, EXT_INFO, KEXINIT, NEWKEYS = 1, 2, 3, 4, 5, 6, 7, 20, 21
HELLO, HELLO_REPLY = 30, 31
AUTH, AUTH_FAILED, AUTH_OK, AUTH_BANNER, AUTH_KEY_OK = 50, 51, 52, 53, 60
GLOBAL, GLOBAL_NO = 80, 82
OPEN, OPENED, OPEN_FAILED, ADJUST, DATA, EXTENDED, EOF, CLOSE, REQUEST, YES, NO = 90, 91, 92, 93, 94, 95, 96, 97, 98, 99, 100

EXCHANGES = ("curve25519-sha256", "curve25519-sha256@libssh.org")
CIPHERS, CHECKS, PACKING = ("aes128-ctr",), ("hmac-sha2-256",), ("none",)
SIGNATURES = ("ssh-ed25519", "rsa-sha2-256")


class _Stream:
    """One direction: numbers the messages, scrambles them and adds a check."""

    def __init__(self) -> None:
        self.count = 0
        self.aes: Aes | None = None
        self.counter = 0
        self.check = b""
        self._left = b""

    def use(self, key: bytes, start: bytes, check: bytes) -> None:
        self.aes, self.counter, self.check = Aes(key), int.from_bytes(start, "big"), check

    def crypt(self, data: bytes) -> bytes:
        """The same in both directions."""
        blocks = []
        for i in range(self.counter, self.counter + len(data) // 16):
            blocks.append(self.aes.encrypt((i & (1 << 128) - 1).to_bytes(16, "big")))
        self.counter += len(blocks)
        return (int.from_bytes(data, "big") ^ int.from_bytes(b"".join(blocks), "big")).to_bytes(len(data), "big")

    def mark(self, plain: bytes) -> bytes:
        return hmac.digest(self.check, self.count.to_bytes(4, "big") + plain, "sha256")

    def next(self) -> None:
        self.count = self.count + 1 & 0xFFFFFFFF


class Ssh:
    """What both ends share. ``on_end(error)`` is called once, with None when all went well."""

    client = False

    def __init__(self, send: "Callable[[bytes], None]", dice: Random) -> None:
        self._send, self.dice = send, dice
        self.on_end: "Callable[[SpectreError | None], None]" = lambda error: None
        self.on_data: "Callable[[bytes], None]" = lambda data: None
        self.on_eof: "Callable[[], None]" = lambda: None
        self.on_aside: "Callable[[bytes], None]" = lambda data: self.on_data(data)  # what does not belong to a file
        self.ended = False
        self.theirs, self.session = b"", b""
        self._in, self._out = _Stream(), _Stream()
        self._buffer = b""
        self._length: "int | None" = None  # of the message that is coming in, once known
        self._first = b""  # its first block, made readable
        self._offer, self._their_offer = b"", b""
        self._secret, self._ready = dice.randbytes(32), False
        self._new: "tuple[bytes, bytes, bytes] | None" = None
        self._skip = False  # they guessed the key exchange wrong
        self.channel: "int | None" = None  # their number for the one channel
        self._room, self._most, self._heard = 0, PIECE, 0
        self._waiting = b""
        self._closed = self._last = False
        self._waits = False  # until somebody trusts the key, nothing more is read

    def start(self) -> None:
        self._send(VERSION + b"\r\n")
        self._propose()

    # --- messages ------------------------------------------------------------------
    def write(self, payload: bytes) -> None:
        if self.ended:
            return
        out, size = self._out, 16 if self._out.aes else 8
        pad = -(len(payload) + 5) % size
        pad += size if pad < 4 else 0
        plain = (len(payload) + pad + 1).to_bytes(4, "big") + bytes([pad]) + payload + self.dice.randbytes(pad)
        self._send(out.crypt(plain) + out.mark(plain) if out.aes else plain)
        out.next()

    def receive(self, data: bytes) -> None:
        if self.ended:
            return
        self._buffer += data
        try:
            while not self.ended and not self._waits and self._one():
                pass
        except SpectreError as exc:
            self.stop(exc)

    def _one(self) -> bool:
        if not self.theirs:
            line, found, rest = self._buffer.partition(b"\n")
            if not found:
                if len(line) > 8192:
                    raise MalformedPacketError("SSH: the other side does not speak it")
                return False
            self._buffer, line = rest, line.rstrip(b"\r")
            if line.startswith((b"SSH-2.0-", b"SSH-1.99-")):
                self.theirs = line
            elif line.startswith(b"SSH-") or not self.client:
                raise MalformedPacketError("Protocol major versions differ")
            return True
        come, size = self._in, 16 if self._in.aes else 8
        if self._length is None:
            if len(self._buffer) < size:
                return False
            self._first = come.crypt(self._buffer[:size]) if come.aes else self._buffer[:size]
            self._length = int.from_bytes(self._first[:4], "big")
            if not 12 <= self._length <= MOST or (self._length + 4) % size:
                raise MalformedPacketError("SSH: a message has an impossible length")
        whole, tail = self._length + 4, 32 if come.aes else 0
        if len(self._buffer) < whole + tail:
            return False
        rest = self._buffer[size:whole]
        plain = self._first + (come.crypt(rest) if come.aes and rest else rest)
        if tail and not hmac.compare_digest(come.mark(plain), self._buffer[whole:whole + tail]):
            raise MalformedPacketError("Corrupted MAC on input")
        self._buffer, self._length = self._buffer[whole + tail:], None
        come.next()
        payload = plain[5:len(plain) - plain[4]]
        if payload:
            self._handle(payload[0], payload)
        return True

    def stop(self, error: "SpectreError | None" = None, why: int = 11) -> None:
        """Hang up."""
        if self.ended:
            return
        said = error.message if error else "disconnected by user"
        self.write(bytes([DISCONNECT]) + (2 if error else why).to_bytes(4, "big") + text(said) + text(""))
        self.ended = True
        self.on_end(error)

    # --- agreeing on keys ----------------------------------------------------------
    def _propose(self) -> None:
        def names(*words: str) -> bytes:
            return text(",".join(words))

        self._offer = (bytes([KEXINIT]) + self.dice.randbytes(16)
                       + names(*EXCHANGES, *(["ext-info-c"] if self.client else [])) + names(*self._signatures())
                       + names(*CIPHERS) * 2 + names(*CHECKS) * 2 + names(*PACKING) * 2 + names() * 2 + bytes(5))
        self.write(self._offer)

    def _signatures(self) -> "tuple[str, ...]":
        return SIGNATURES

    def _agree(self, payload: bytes) -> None:
        if self.session and not self._offer:  # they want fresh keys
            self._secret = self.dice.randbytes(32)
            self._propose()
        self._their_offer = payload
        read, ours = Reader(payload[17:]), Reader(self._offer[17:])
        what = ("key exchange method", "host key type", "cipher", "cipher", "MAC", "MAC", "compression", "compression")
        for n, title in enumerate(what):
            theirs, own = read.names(), ours.names()
            wishes, offered = (own, theirs) if self.client else (theirs, own)
            if next((w for w in wishes if w in offered and not w.startswith("ext-info")), None) is None:
                raise SignInError(f"no matching {title} found. Their offer: {','.join(theirs)}")
            if n < 2 and theirs[:1] != own[:1]:
                self._skip = True
        read.names(), read.names()
        self._skip = self._skip and bool(read.byte())
        if self.client:
            self.write(bytes([HELLO]) + text(x25519(self._secret)))

    def _hash(self, blob: bytes, client: bytes, server: bytes, shared: int) -> bytes:
        versions, offers = (VERSION, self.theirs), (self._offer, self._their_offer)
        if not self.client:
            versions, offers = versions[::-1], offers[::-1]
        return sha256(b"".join(map(text, (*versions, *offers, blob, client, server))) + big(shared)).digest()

    def _shared(self, theirs: bytes) -> int:
        point = x25519(self._secret, theirs) if len(theirs) == 32 else bytes(32)
        if not any(point):
            raise MalformedPacketError("The other side's public number is not a sensible one")
        return int.from_bytes(point, "big")

    def _switch(self, shared: int, proof: bytes) -> None:
        """The keys are known: from the next message on, ours are scrambled with them."""
        self.session = self.session or proof

        def key(letter: str, size: int) -> bytes:
            return sha256(big(shared) + proof + letter.encode() + self.session).digest()[:size]

        self.write(bytes([NEWKEYS]))
        mine, others = ("ACE", "BDF") if self.client else ("BDF", "ACE")
        self._out.use(key(mine[1], 16), key(mine[0], 16), key(mine[2], 32))
        self._new = key(others[1], 16), key(others[0], 16), key(others[2], 32)
        self._offer = b""

    def _handle(self, kind: int, payload: bytes) -> None:
        read = Reader(payload[1:])
        if kind == DISCONNECT:
            why, said = read.number(), read.text().decode("utf-8", "replace")
            self.ended = True
            self.on_end(None if why == 11 else SignInError(said))
        elif kind == KEXINIT:
            self._agree(payload)
        elif kind == NEWKEYS:
            if not self._new:
                raise MalformedPacketError("SSH: new keys before there were any")
            self._in.use(*self._new)
            self._new = None
            if not self._ready:
                self._ready = True
                self._keyed()
        elif kind in (HELLO, HELLO_REPLY) and self._skip:
            self._skip = False
        elif kind in (IGNORE, DEBUG, UNIMPLEMENTED, EXT_INFO):
            pass
        elif not self._ready and kind not in (HELLO, HELLO_REPLY):
            raise MalformedPacketError("SSH: a message came before the keys")
        elif kind == GLOBAL:
            read.text()
            if read.byte():
                self.write(bytes([GLOBAL_NO]))
        elif not self._more(kind, read, payload):
            self.write(bytes([UNIMPLEMENTED]) + (self._in.count - 1 & 0xFFFFFFFF).to_bytes(4, "big"))

    def _keyed(self) -> None:
        """The connection is safe now."""

    def _more(self, kind: int, read: Reader, payload: bytes) -> bool:
        if kind == ADJUST:
            read.number()
            self._room += read.number()
            self._pour()
        elif kind in (DATA, EXTENDED):
            read.number()
            if kind == EXTENDED:
                read.number()
            data = read.text()
            self._heard += len(data)
            if self._heard > WINDOW // 2:
                self._to(ADJUST, self._heard.to_bytes(4, "big"))
                self._heard = 0
            (self.on_aside if kind == EXTENDED else self.on_data)(data)
        elif kind == EOF:
            self.on_eof()
        elif kind == CLOSE:
            if not self._closed:
                self._closed = True
                self._to(CLOSE)
            self._gone()
        else:
            return False
        return True

    # --- the channel -----------------------------------------------------------------
    def _to(self, kind: int, rest: bytes = b"") -> None:
        if self.channel is not None:
            self.write(bytes([kind]) + self.channel.to_bytes(4, "big") + rest)

    def data(self, data: bytes) -> None:
        self._waiting += data
        self._pour()

    def _pour(self) -> None:
        while self._waiting and self._room > 0 and self.channel is not None and not self._closed:
            size = min(self._room, self._most, len(self._waiting))
            self._to(DATA, text(self._waiting[:size]))
            self._waiting, self._room = self._waiting[size:], self._room - size
        if self._last and not self._waiting and not self._closed:
            self._closed = True
            self._to(EOF)
            self._to(CLOSE)

    def finish(self) -> None:
        """Close the channel once everything is said."""
        self._last = True
        self._pour()

    def _gone(self) -> None:
        """The channel is closed on both sides."""


class SshServer(Ssh):
    """``on_login(user, how, proof)`` decides later, with ``welcome()`` or ``refuse()``. ``how`` is "password" or "key"."""

    def __init__(self, send: "Callable[[bytes], None]", dice: Random, key: HostKey, tries: int = 3,
                 banner: str = "") -> None:
        super().__init__(send, dice)
        self.key, self.tries, self.banner = key, tries, banner
        self.user = ""
        self.inside = False
        self.terminal = False  # whether they asked for a screen, on which what they type is repeated
        self.on_login: "Callable[[str, str, Any], None]" = lambda *_: self.refuse()
        self.on_shell: "Callable[[str | None], None]" = lambda command: None
        self.on_allowed: "Callable[[str, bytes], bool]" = lambda user, blob: False
        self.on_subsystem: "Callable[[str], bool]" = lambda name: False
        self.methods = "password"

    def _signatures(self) -> "tuple[str, ...]":
        return ("rsa-sha2-256",) if self.key.kind == "ssh-rsa" else (self.key.kind,)

    def refuse(self) -> None:
        self.tries -= 1
        if self.tries <= 0:
            self.stop(SignInError("Too many authentication failures"))
            return
        self._ask()

    def _ask(self) -> None:
        self.write(bytes([AUTH_FAILED]) + text(self.methods) + b"\0")

    def welcome(self) -> None:
        self.inside = True
        self.write(bytes([AUTH_OK]))

    def status(self, number: int) -> None:
        self._to(REQUEST, text("exit-status") + b"\0" + number.to_bytes(4, "big"))

    def _more(self, kind: int, read: Reader, payload: bytes) -> bool:
        if kind == HELLO:
            theirs = read.text()
            shared, own = self._shared(theirs), x25519(self._secret)
            proof = self._hash(self.key.blob, theirs, own, shared)
            self.write(bytes([HELLO_REPLY]) + text(self.key.blob) + text(own) + text(self.key.sign(proof)))
            self._switch(shared, proof)
        elif kind == SERVICE:
            name = read.text()
            if name != b"ssh-userauth":
                raise SignInError("There is no such service")
            self.write(bytes([SERVICE_OK]) + text(name))
            if self.banner:
                self.write(bytes([AUTH_BANNER]) + text(self.banner.replace("\n", "\r\n") + "\r\n") + text(""))
        elif kind == AUTH and not self.inside:
            self._judge(read)
        elif kind == AUTH:
            pass
        elif not self.inside:
            raise SignInError("Nobody has signed in yet")
        elif kind == OPEN:
            what, number, room, most = read.text(), read.number(), read.number(), read.number()
            if what != b"session" or self.channel is not None:
                self.write(bytes([OPEN_FAILED]) + number.to_bytes(4, "big") + (3).to_bytes(4, "big")
                           + text("open failed") + text(""))
            else:
                self.channel, self._room, self._most = number, room, most
                self._to(OPENED, bytes(4) + WINDOW.to_bytes(4, "big") + PIECE.to_bytes(4, "big"))
        elif kind == REQUEST:
            read.number()
            what, reply = read.text(), read.byte()
            good = what in (b"pty-req", b"shell", b"exec", b"env", b"window-change") \
                or what == b"subsystem" and self.on_subsystem(read.text().decode("utf-8", "replace"))
            self.terminal = self.terminal or what == b"pty-req"
            if reply:
                self._to(YES if good else NO)
            if what in (b"shell", b"exec"):
                self.on_shell(read.text().decode("utf-8", "replace") if what == b"exec" else None)
        else:
            return super()._more(kind, read, payload)
        return True

    def _judge(self, read: Reader) -> None:
        user, service, how = read.text(), read.text(), read.text()
        self.user = user.decode("utf-8", "replace")
        if how == b"password" and "password" in self.methods:
            read.byte()
            self.on_login(self.user, "password", read.text().decode("utf-8", "replace"))
        elif how == b"publickey":
            signed, kind, blob = read.byte(), read.text(), read.text()
            if not self.on_allowed(self.user, blob):
                self._ask()  # programs try all the keys they have, so this does not count
            elif not signed:
                self.write(bytes([AUTH_KEY_OK]) + text(kind) + text(blob))
            elif signed_by(blob, text(self.session) + bytes([AUTH]) + text(user) + text(service) + text(how) + b"\1"
                           + text(kind) + text(blob), read.text()):
                self.on_login(self.user, "key", blob)
            else:
                self.refuse()
        else:
            self._ask()

    def _gone(self) -> None:
        """The visitor hangs up now, not we."""


class SshClient(Ssh):
    """Stops to ask twice: ``on_key(blob)`` until ``trust()``, and ``on_ask(ways)`` until ``answer()`` or ``prove()``."""

    client = True

    def __init__(self, send: "Callable[[bytes], None]", dice: Random, user: str) -> None:
        super().__init__(send, dice)
        self.user = user
        self.on_key: "Callable[[bytes], None]" = lambda blob: self.trust()
        self.on_ask: "Callable[[list[str]], None]" = lambda ways: None
        self.on_inside: "Callable[[], None]" = lambda: None
        self.on_banner: "Callable[[str], None]" = lambda said: None
        self.command: "str | None" = None
        self.subsystem = ""
        self.screen = True
        self.code: "int | None" = None  # what the command said when it was done
        self._pending: "tuple[int, bytes] | None" = None

    def trust(self) -> None:
        shared, proof = self._pending  # type: ignore[misc]
        self._switch(shared, proof)
        self._waits = False
        self.receive(b"")  # what came in meanwhile

    def answer(self, password: str) -> None:
        self._try("password", b"\0" + text(password))

    def prove(self, key: HostKey) -> None:
        """Sign in with a key instead."""
        body = b"\1" + text("rsa-sha2-256" if key.kind == "ssh-rsa" else key.kind) + text(key.blob)
        start = bytes([AUTH]) + text(self.user) + text("ssh-connection") + text("publickey")
        self._try("publickey", body + text(key.sign(text(self.session) + start + body)))

    def _try(self, how: str, rest: bytes = b"") -> None:
        self.write(bytes([AUTH]) + text(self.user) + text("ssh-connection") + text(how) + rest)

    def _keyed(self) -> None:
        self.write(bytes([SERVICE]) + text("ssh-userauth"))

    def _more(self, kind: int, read: Reader, payload: bytes) -> bool:
        if kind == HELLO_REPLY:
            blob, theirs, signature = read.text(), read.text(), read.text()
            shared = self._shared(theirs)
            proof = self._hash(blob, x25519(self._secret), theirs, shared)
            if not signed_by(blob, proof, signature):
                raise SignInError("The server could not prove that the key it showed is its own")
            self._pending, self._waits = (shared, proof), True
            self.on_key(blob) if not self.session else self.trust()
        elif kind == SERVICE_OK:
            self._try("none")
        elif kind == AUTH_BANNER:
            self.on_banner(read.text().decode("utf-8", "replace").replace("\r\n", "\n"))
        elif kind == AUTH_FAILED:
            self.on_ask(read.names())
        elif kind == AUTH_OK:
            self.on_inside()
            self.write(bytes([OPEN]) + text("session") + bytes(4) + WINDOW.to_bytes(4, "big") + PIECE.to_bytes(4, "big"))
        elif kind == OPENED:
            read.number()
            self.channel, self._room, self._most = read.number(), read.number(), read.number()
            if self.subsystem:
                self._to(REQUEST, text("subsystem") + b"\1" + text(self.subsystem))
                self._pour()
                return True
            if self.screen and self.command is None:
                self._to(REQUEST, text("pty-req") + b"\0" + text("xterm") + (80).to_bytes(4, "big")
                         + (24).to_bytes(4, "big") + bytes(8) + text("\0"))
            self._to(REQUEST, text("shell") + b"\0" if self.command is None else
                     text("exec") + b"\0" + text(self.command))
            self._pour()
        elif kind == NO and self.subsystem:
            raise SignInError("subsystem request failed on channel 0")
        elif kind in (YES, NO):
            pass
        elif kind == OPEN_FAILED:
            raise SignInError("The server does not open a session")
        elif kind == REQUEST:
            read.number()
            what, reply = read.text(), read.byte()
            if what == b"exit-status":
                self.code = read.number()
            if reply:
                self._to(NO)
        else:
            return super()._more(kind, read, payload)
        return True

    def _gone(self) -> None:
        self.stop()
