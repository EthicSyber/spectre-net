"""TLS 1.3 (RFC 8446): what the s in https stands for. Real browsers and servers understand it.

There is one cipher (ChaCha20-Poly1305), and keys are agreed with X25519 or P-256. Everybody has had those for years.
"""
from __future__ import annotations

import hmac
from dataclasses import dataclass
from hashlib import sha256
from typing import TYPE_CHECKING, Any, Callable

from .addresses import is_any
from .certificates import REASONS, Certificate, verify
from .errors import CertificateError, MalformedPacketError, SpectreError, TcpResetError, TlsError
from .keys import Reader
from .vpn_ciphers import CurvePoint, seal, unseal, x25519

if TYPE_CHECKING:
    from .devices import Device
    from .tcp import TcpConnection

CHANGE, ALERT, HANDSHAKE, DATA = 20, 21, 22, 23
CLIENT_HELLO, SERVER_HELLO, TICKET, EXTENSIONS, CERTIFICATE, ASK_CERTIFICATE, PROOF, FINISHED, KEY_UPDATE = \
    1, 2, 4, 8, 11, 13, 15, 20, 24
SUITE, P256, X25519, TLS13 = 0x1303, 23, 29, 0x0304
SUITE_NAME = "TLS_CHACHA20_POLY1305_SHA256"
SERVER_NAME, GROUPS, SCHEMES, PROTOCOLS, VERSIONS, KEY_SHARE = 0, 10, 13, 16, 43, 51
SIGNERS = {0x0403: ("ecdsa", "sha256"), 0x0503: ("ecdsa", "sha384"), 0x0804: ("pss", "sha256"), 0x0805: ("pss", "sha384"),
           0x0806: ("pss", "sha512"), 0x0807: ("ed25519", ""), 0x0401: ("rsa", "sha256"), 0x0501: ("rsa", "sha384"),
           0x0601: ("rsa", "sha512")}
ALERTS = {0: "close notify", 10: "unexpected message", 20: "bad record mac", 40: "handshake failure", 42: "bad certificate",
          43: "unsupported certificate", 44: "certificate revoked", 45: "certificate expired", 46: "certificate unknown",
          47: "illegal parameter", 48: "unknown ca", 50: "decode error", 51: "decrypt error", 70: "protocol version",
          80: "internal error", 90: "user canceled", 109: "missing extension", 112: "unrecognized name", 116: "certificate required",
          120: "no application protocol"}
COMPLAINTS = {"expired": 45, "not yet valid": 42, "wrong signature": 51, "wrong name": 42}
GROUPS_HERE = X25519.to_bytes(2, "big") + P256.to_bytes(2, "big")
RETRY = sha256(b"HelloRetryRequest").digest()
MOST = 16384


def _expand(secret: bytes, label: str, data: bytes, size: int = 32) -> bytes:
    name = b"tls13 " + label.encode()
    info = size.to_bytes(2, "big") + bytes([len(name)]) + name + bytes([len(data)]) + data + b"\1"
    return hmac.new(secret, info, sha256).digest()[:size]  # 32 bytes are enough for every key we need


def _extract(salt: bytes, data: bytes) -> bytes:
    return hmac.new(salt, data, sha256).digest()


def _sized(data: bytes, width: int = 2) -> bytes:
    return len(data).to_bytes(width, "big") + data


def _offer(group: int, secret: bytes) -> bytes:
    """What goes to the other side, so that both can make the same secret."""
    return x25519(secret) if group == X25519 else b"\4" + CurvePoint(secret).public


def _meet(group: int, secret: bytes, theirs: bytes) -> bytes:
    if group == X25519:
        return x25519(secret, theirs) if len(theirs) == 32 else b""
    return CurvePoint(secret).shared(theirs[1:]) if len(theirs) == 65 and theirs[0] == 4 else b""


class _Keys:
    """One direction."""

    def __init__(self, secret: bytes) -> None:
        self.secret, self.count = secret, 0
        self.key, self.start = _expand(secret, "key", b""), int.from_bytes(_expand(secret, "iv", b"", 12), "big")

    def nonce(self) -> bytes:
        self.count += 1
        return (self.start ^ self.count - 1).to_bytes(12, "big")

    def renewed(self) -> "_Keys":
        return _Keys(_expand(self.secret, "traffic upd", b""))


@dataclass(frozen=True)
class Trust:
    """What a client expects of a server. ``roots`` may sign certificates; ``check=False`` takes whatever comes."""

    host: str
    roots: "tuple[Certificate, ...]" = ()
    check: bool = True


class TlsConnection:
    """Behaves like the TCP connection inside it, but nobody on the way can read or change what it carries.

    Set ``on_connect``, ``on_data`` and ``on_close`` as on a TCP connection. With a ``certificate`` this is the
    server's end, and with a ``trust`` the client's.
    """

    def __init__(self, device: "Device", conn: "TcpConnection", *, certificate: Certificate | None = None,
                 trust: Trust | None = None) -> None:
        self.device, self.conn, self.trust = device, conn, trust
        self.own = certificate
        self.certificate: Certificate | None = None  # the server's, as the client got it
        self.host = trust.host.strip("[]") if trust else ""  # the name the client asked for
        self.ready = self.peer_closed = False
        self.error: SpectreError | None = None
        self.on_connect: Callable[[Any], None] | None = None
        self.on_data: Callable[[Any, bytes], None] | None = None
        self.on_close: Callable[[Any], None] | None = None
        self._raw, self._messages, self._packed = bytearray(), bytearray(), bytearray()
        self._busy = False  # reading, and not done answering
        self._heard = sha256()  # everything both sides said during the handshake
        self._waiting = bytearray()
        self._in: _Keys | None = None
        self._out: _Keys | None = None
        self._expect = (SERVER_HELLO,) if trust else (CLIENT_HELLO,)
        self._closing = self._told = False
        self._secret = device.clock.random.randbytes(32)
        conn.on_data, conn.on_close = self._data, self._gone
        if trust:
            self._hello()

    # --- what a TCP connection has too ------------------------------------------------------
    @property
    def local(self) -> Any:
        return self.conn.local

    @property
    def remote(self) -> Any:
        return self.conn.remote

    @property
    def state(self) -> str:
        return self.conn.state

    def send(self, data: bytes) -> None:
        if self.error:
            raise self.error
        if self.ready:
            self._protect(DATA, data)
        else:
            self._waiting += data

    def close(self) -> None:
        if self._closing:
            return
        if self._waiting:
            self._closing = True  # once it is ready and everything is sent
            return
        self._closing = True
        self._say_goodbye()

    def abort(self) -> None:
        self._closing = self._told = True
        self.conn.abort()

    def _say_goodbye(self) -> None:
        if self._out and self.conn.state in ("ESTABLISHED", "CLOSE_WAIT"):
            self._protect(ALERT, b"\1\0")
        self._hang_up()

    # --- records ---------------------------------------------------------------------------------
    def _write(self, kind: int, data: bytes) -> None:
        self._packed += bytes([kind, 3, 3]) + _sized(data)
        if not self._busy:
            self._flush()

    def _flush(self) -> None:
        """Messages that belong together leave together."""
        data, self._packed = bytes(self._packed), bytearray()
        if data:
            try:
                self.conn.send(data)
            except SpectreError:
                pass  # they have gone, and the connection says so itself

    def _hang_up(self) -> None:
        self._flush()
        self.conn.close()

    def _protect(self, kind: int, data: bytes) -> None:
        if not self._out:
            self._write(kind, data)
            return
        for at in range(0, max(len(data), 1), MOST):
            inner = data[at:at + MOST] + bytes([kind])
            head = bytes([DATA, 3, 3]) + (len(inner) + 16).to_bytes(2, "big")
            self._write(DATA, seal(self._out.key, self._out.nonce(), inner, head))

    def _data(self, _: Any, data: bytes) -> None:
        self._raw += data
        if self.own and not self._in and self._raw[:1] in (b"G", b"H", b"P", b"D", b"O", b"C"):
            self._plain()
            return
        self._busy = True
        try:
            while len(self._raw) >= 5 and not self._told:
                kind, size = self._raw[0], int.from_bytes(self._raw[3:5], "big")
                if kind not in (CHANGE, ALERT, HANDSHAKE, DATA) or self._raw[1] != 3 or size > MOST + 256:
                    raise TlsError("That is not TLS", reason="not tls")
                if len(self._raw) < 5 + size:
                    return
                head, body = bytes(self._raw[:5]), bytes(self._raw[5:5 + size])
                del self._raw[:5 + size]
                self._record(kind, head, body)
        except TlsError as exc:
            self._fail(exc)
        except (MalformedPacketError, IndexError, ValueError):
            self._fail(TlsError("The other side's message makes no sense", reason="decode error"), 50)
        finally:
            self._busy = False
            self._flush()

    def _record(self, kind: int, head: bytes, body: bytes) -> None:
        if kind == CHANGE:
            return  # only there for the sake of old equipment on the way
        if self._in and kind == DATA:
            plain = unseal(self._in.key, self._in.nonce(), body, head)
            if plain is None:
                self._alert(20)
                raise TlsError("What arrived was changed on the way", reason="bad record mac")
            plain = plain.rstrip(b"\0")
            kind, body = plain[-1], plain[:-1]
        elif kind == DATA:
            raise TlsError("Data came before the keys", reason="unexpected message")
        if kind == ALERT:
            self._alerted(body[1])
        elif kind == DATA and self.ready:
            if self.on_data and body:
                self.on_data(self, body)
        elif kind == HANDSHAKE:
            self._messages += body
            while len(self._messages) >= 4:
                size = 4 + int.from_bytes(self._messages[1:4], "big")
                if len(self._messages) < size:
                    return
                message = bytes(self._messages[:size])
                del self._messages[:size]
                self._handshake(message)
        else:
            raise TlsError("A message came at the wrong time", reason="unexpected message")

    def _alerted(self, number: int) -> None:
        if number in (0, 90):
            self.peer_closed = True
            self._tell_closed()
            return
        name = ALERTS.get(number, str(number))
        raise TlsError(f"The other side ended the conversation: {name}", reason=name, alert=number)

    def _alert(self, number: int) -> None:
        self._protect(ALERT, bytes([2, number]))

    def _fail(self, error: TlsError, alert: int = 0) -> None:
        if self.error or self._told:
            return
        self.error = error
        if alert:
            self._alert(alert)
        self.device.emit("tls.failed", client=self.remote[0] if self.own else self.local[0],
                         server=self.local[0] if self.own else self.remote[0], reason=error.details.get("reason", error.message))
        self._waiting.clear()
        self._hang_up()
        self._tell_closed()

    def _plain(self) -> None:
        """Somebody came with http:// to a door for https://. Say so, as real web servers do."""
        if b"\r\n\r\n" not in self._raw:
            return
        body = b"<h1>400 Bad Request</h1>\nThe plain HTTP request was sent to HTTPS port\n"
        self._raw.clear()
        self.conn.send(b"HTTP/1.1 400 Bad Request\r\nServer: spectre-net\r\nContent-Type: text/html\r\nContent-Length: "
                       + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
        self.error = TlsError("The client speaks plain HTTP", reason="plain http")
        self.conn.close()
        self._tell_closed()

    def _gone(self, conn: Any) -> None:
        if not self.ready and not self.error:
            self.error = conn.error or TcpResetError("The server closed the connection early" if self.trust else
                                                     "The client left during the handshake")
        elif not self.error:
            self.error = conn.error
        self.peer_closed = self.peer_closed or conn.peer_closed
        self._tell_closed()
        conn.close()

    def _tell_closed(self) -> None:
        if not self._told:
            self._told = True
            if self.on_close:
                self.on_close(self)
            if self.conn.peer_closed and not self._closing:
                self.conn.close()

    # --- the handshake -------------------------------------------------------------------------
    def _say(self, kind: int, body: bytes) -> None:
        message = bytes([kind]) + _sized(body, 3)
        self._heard.update(message)
        self._protect(HANDSHAKE, message)

    def _hello(self) -> None:
        def extension(kind: int, body: bytes) -> bytes:
            return kind.to_bytes(2, "big") + _sized(body)
        dice = self.device.clock.random
        schemes = b"".join(n.to_bytes(2, "big") for n in SIGNERS)
        extensions = b"" if is_any(self.host) else extension(SERVER_NAME, _sized(b"\0" + _sized(self.host.encode())))
        extensions += extension(GROUPS, _sized(GROUPS_HERE)) + extension(SCHEMES, _sized(schemes)) \
            + extension(PROTOCOLS, _sized(_sized(b"http/1.1", 1))) + extension(VERSIONS, _sized(TLS13.to_bytes(2, "big"), 1)) \
            + extension(KEY_SHARE, _sized(b"".join(
                g.to_bytes(2, "big") + _sized(_offer(g, self._secret)) for g in (X25519, P256))))
        self._say(CLIENT_HELLO, b"\3\3" + dice.randbytes(32) + _sized(dice.randbytes(32), 1)
                  + _sized(SUITE.to_bytes(2, "big")) + b"\1\0" + _sized(extensions))

    def _handshake(self, message: bytes) -> None:
        kind, body = message[0], message[4:]
        if self.ready and kind == TICKET:
            return  # for coming back sooner, which we never do
        if self.ready and kind == KEY_UPDATE and self._in and self._out:
            self._in = self._in.renewed()
            if body == b"\1":
                self._protect(HANDSHAKE, bytes([KEY_UPDATE, 0, 0, 1, 0]))
                self._out = self._out.renewed()
            return
        if kind not in self._expect:
            self._alert(10)
            raise TlsError("The handshake is out of order", reason="unexpected message")
        before = self._heard.digest()
        if kind == SERVER_HELLO:
            self._heard.update(message)
            self._answered(body)
        elif kind == CLIENT_HELLO:
            self._heard.update(message)
            self._asked(body)
        elif kind == EXTENSIONS:
            self._expect = (CERTIFICATE, ASK_CERTIFICATE)
        elif kind == ASK_CERTIFICATE:
            self._alert(40)
            raise TlsError("The server wants a certificate from us too, which is not simulated", reason="certificate required")
        elif kind == CERTIFICATE:
            self._read_certificate(body)
            self._expect = (PROOF,)
        elif kind == PROOF:
            self._check_proof(body, before)
            self._expect = (FINISHED,)
        elif kind == FINISHED:
            self._finished(body, before, message)
            return
        if kind not in (SERVER_HELLO, CLIENT_HELLO):
            self._heard.update(message)

    def _share(self, group: int, theirs: bytes) -> None:
        """From the secret that both sides now know to keys for the rest of the handshake."""
        empty = sha256().digest()
        shared = _meet(group, self._secret, theirs)
        if not any(shared):
            self._alert(47)
            raise TlsError("The other side's key is not a sensible one", reason="illegal parameter")
        secret = _extract(_expand(_extract(bytes(32), bytes(32)), "derived", empty), shared)
        here = self._heard.digest()
        client, server = _expand(secret, "c hs traffic", here), _expand(secret, "s hs traffic", here)
        self._master = _extract(_expand(secret, "derived", empty), bytes(32))
        mine, other = (client, server) if self.trust else (server, client)
        self._in, self._out = _Keys(other), _Keys(mine)

    def _application(self) -> "tuple[_Keys, _Keys]":
        here = self._heard.digest()
        return _Keys(_expand(self._master, "c ap traffic", here)), _Keys(_expand(self._master, "s ap traffic", here))

    def _mark(self, keys: "_Keys | None", heard: bytes) -> bytes:
        assert keys is not None
        return hmac.new(_expand(keys.secret, "finished", b""), heard, sha256).digest()

    # the server's half
    def _asked(self, body: bytes) -> None:
        r = _Fields(body)
        r.take(34)
        session, suites = r.sized(1), r.sized(2)
        r.sized(1)
        found = _extensions(r)
        versions, groups = found.get(VERSIONS, b"\0")[1:], found.get(GROUPS, b"\0\0")[2:]
        if TLS13.to_bytes(2, "big") not in _pairs(versions):
            self._alert(70)
            raise TlsError("The client is too old for TLS 1.3", reason="protocol version")
        shares, theirs = _Fields(_Fields(found.get(KEY_SHARE, b"\0\0")).sized(2)), {}
        while shares.more:
            group, key = int.from_bytes(shares.take(2), "big"), shares.sized(2)
            theirs[group] = key
        group = X25519 if X25519 in theirs else P256
        if SUITE.to_bytes(2, "big") not in _pairs(suites) or group not in theirs or group.to_bytes(2, "big") not in _pairs(groups):
            self._alert(40)
            raise TlsError("The client knows no cipher that we know", reason="handshake failure")
        if b"\4\3" not in _pairs(found.get(SCHEMES, b"\0\0")[2:]):
            self._alert(40)
            raise TlsError("The client cannot check our kind of certificate", reason="handshake failure")
        if SERVER_NAME in found:
            names = _Fields(_Fields(found[SERVER_NAME]).sized(2))
            names.take(1)
            self.host = names.sized(2).decode("ascii", "replace")
        self._say(SERVER_HELLO, b"\3\3" + self.device.clock.random.randbytes(32) + _sized(session, 1) + SUITE.to_bytes(2, "big")
                  + b"\0" + _sized(VERSIONS.to_bytes(2, "big") + b"\0\2\3\4" + KEY_SHARE.to_bytes(2, "big")
                                   + _sized(group.to_bytes(2, "big") + _sized(_offer(group, self._secret)))))
        self._write(CHANGE, b"\1")
        self._share(group, theirs[group])
        offered = _Fields(_Fields(found.get(PROTOCOLS, b"\0\0")).sized(2))
        protocols = []
        while offered.more:
            protocols.append(offered.sized(1))
        chosen = PROTOCOLS.to_bytes(2, "big") + _sized(_sized(_sized(b"http/1.1", 1))) if b"http/1.1" in protocols else b""
        self._say(EXTENSIONS, _sized(chosen))
        own = self.own
        assert own is not None and own.key is not None
        self._say(CERTIFICATE, b"\0" + _sized(b"".join(_sized(c.der, 3) + b"\0\0" for c in (own, *own.chain)), 3))
        self._say(PROOF, b"\4\3" + _sized(own.key.sign(_statement(self._heard.digest()))))
        self._say(FINISHED, self._mark(self._out, self._heard.digest()))
        self._later = self._application()
        self._out = self._later[1]
        self._expect = (FINISHED,)

    # the client's half
    def _answered(self, body: bytes) -> None:
        r = _Fields(body)
        r.take(2)
        if r.take(32) == RETRY:
            self._alert(40)
            raise TlsError("The server wants another key exchange, which is not simulated", reason="handshake failure")
        r.sized(1)
        suite = int.from_bytes(r.take(2), "big")
        r.take(1)
        found = _extensions(r)
        if found.get(VERSIONS) != TLS13.to_bytes(2, "big"):
            self._alert(70)
            raise TlsError("The server is too old for TLS 1.3", reason="protocol version")
        share = _Fields(found.get(KEY_SHARE, b""))
        group = int.from_bytes(share.take(2), "big")
        if suite != SUITE or group not in (X25519, P256):
            self._alert(47)
            raise TlsError("The server chose a cipher that we did not offer", reason="illegal parameter")
        self._share(group, share.sized(2))
        self._expect = (EXTENSIONS,)

    def _read_certificate(self, body: bytes) -> None:
        r = _Fields(body)
        r.sized(1)
        listed, certificates = _Fields(r.sized(3)), []
        while listed.more:
            certificates.append(Certificate(listed.sized(3)))
            listed.sized(2)
        if not certificates:
            self._alert(50)
            raise TlsError("The server sent no certificate", reason="decode error")
        self.certificate = Certificate(certificates[0].der, None, tuple(certificates[1:]))

    def _check_proof(self, body: bytes, heard: bytes) -> None:
        assert self.trust is not None and self.certificate is not None
        r = _Fields(body)
        how, hashed = SIGNERS.get(int.from_bytes(r.take(2), "big"), ("", ""))
        if not how or how == "rsa" or not verify(self.certificate.public, how, hashed, _statement(heard), r.sized(2)):
            self._alert(51)
            raise TlsError("The server does not have the key that belongs to its certificate", reason="decrypt error")
        if not self.trust.check:
            return
        problem = self.certificate.problem(self.device.wall.time, self.trust.roots)
        text = REASONS.get(problem, problem)
        if not problem and not self.certificate.covers(self.host):
            problem, text = "wrong name", f"the certificate is for {', '.join(self.certificate.names) or 'nobody'}, not for {self.host}"
        if problem:
            self._alert(COMPLAINTS.get(problem, 48))
            raise CertificateError(text, reason=problem, host=self.host, certificate=self.certificate)

    def _finished(self, body: bytes, heard: bytes, message: bytes) -> None:
        if not hmac.compare_digest(body, self._mark(self._in, heard)):
            self._alert(51)
            raise TlsError("The two sides did not hear the same conversation", reason="decrypt error")
        if self.trust:
            self._heard.update(message)
            client, server = self._application()
            self._write(CHANGE, b"\1")
            self._say(FINISHED, self._mark(self._out, self._heard.digest()))
            self._in, self._out = server, client
        else:
            self._in = self._later[0]
        self._expect, self.ready = (), True
        if self.own:
            self.device.emit("tls.established", client=self.remote[0], server=self.local[0], host=self.host,
                             certificate=self.own.subject)
        if self.on_connect:
            self.on_connect(self)
        if self._waiting:
            data = bytes(self._waiting)
            self._waiting.clear()
            self._protect(DATA, data)
            if self._closing:
                self._say_goodbye()

    def __repr__(self) -> str:
        return f"<TlsConnection {'ready' if self.ready else 'handshake'} over {self.conn!r}>"


def _statement(heard: bytes) -> bytes:
    return b" " * 64 + b"TLS 1.3, server CertificateVerify\0" + heard


class _Fields(Reader):
    """Takes a message apart. Lists start with their length."""

    def sized(self, width: int) -> bytes:
        return self.take(int.from_bytes(self.take(width), "big"))

    @property
    def more(self) -> bool:
        return self.at < len(self.data)


def _extensions(r: _Fields) -> "dict[int, bytes]":
    listed, out = _Fields(r.sized(2)), {}
    while listed.more:
        kind = int.from_bytes(listed.take(2), "big")
        out[kind] = listed.sized(2)
    return out


def _pairs(data: bytes) -> "set[bytes]":
    return {data[i:i + 2] for i in range(0, len(data) - 1, 2)}


def server_name(data: bytes) -> str:
    """The host that a client asks for, which travels in the clear in the first message."""
    r = _Fields(data)
    try:
        r.take(5 + 4 + 34)
        r.sized(1), r.sized(2), r.sized(1)
        names = _Fields(_Fields(_extensions(r)[SERVER_NAME]).sized(2))
        names.take(1)
        return names.sized(2).decode("ascii", "replace")
    except (MalformedPacketError, KeyError):
        return ""
