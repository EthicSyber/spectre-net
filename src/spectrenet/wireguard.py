"""WireGuard: a VPN of few parts. Everybody has a key, and packets go to whoever's key owns their address.

The messages are those of the real protocol (Noise IKpsk2, ChaCha20-Poly1305), so Wireshark can read them with
the keys. Not here: cookies, which a busy server uses against floods.
"""
from __future__ import annotations

import base64
import binascii
import struct
from hashlib import sha256
from ipaddress import ip_address, ip_network
from typing import TYPE_CHECKING, Any, Iterable

from .addresses import IP, Mac, is_any, to_any
from .clock import Timer
from .connections import Connections
from .errors import ConfigurationError, NetworkError, NoRouteError, SpectreError
from .flows import Gate, flow_of, is_error
from .interfaces import Interface
from .packets import ETH_IPV4, ETH_IPV6, IPv4
from .vpn_ciphers import blake, blake_mac, clamp, seal, stretch, unseal, x25519
from .virtual import blocked

if TYPE_CHECKING:
    from .devices import PC

PORT, MTU = 51820, 1420
INITIATION, RESPONSE, DATA = 1, 2, 4
REKEY, REJECT, RETRY, GIVE_UP, KEEPALIVE = 120.0, 180.0, 5.0, 90.0, 10.0  # seconds, as the protocol fixes them
SPACE = 128  # packets that wait for a handshake
WINDOW = 8192
NAME = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
START = blake(NAME)
IDENTITY = blake(START, b"WireGuard v1 zx2c4 Jason@zx2c4.com")
FOLDER = "/etc/wireguard"


def read_key(text: str) -> bytes:
    try:
        raw = base64.b64decode(text.strip(), validate=True)
    except (binascii.Error, ValueError):
        raw = b""
    if len(raw) != 32:
        raise ConfigurationError(f"Key is not the correct length or format: `{text.strip()}'")
    return raw


def show_key(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def new_key(device: "PC") -> str:
    """A private key. In a simulation it comes from the network's own random numbers, so runs can be repeated."""
    if device.network:
        return show_key(clamp(device.clock.random.randbytes(32)))
    return show_key(clamp(sha256(f"spectre-net {device.name}".encode()).digest()))


def public_key(private: str) -> str:
    return show_key(x25519(read_key(private)))


def _nonce(count: int) -> bytes:
    return bytes(4) + count.to_bytes(8, "little")


def split_endpoint(text: str) -> tuple[str, int]:
    """"host:51820" or "[2001:db8::1]:51820"."""
    host, _, port = text.rpartition(":")
    if not host or not port.isdigit() or not 0 < int(port) < 65536:
        raise ConfigurationError(f"Unable to find port of endpoint: `{text}'", hint="Write it as HOST:51820.")
    return host.strip("[]"), int(port)


class _Session:
    """Keys that two sides agreed on, good for three minutes."""

    def __init__(self, ours: int, theirs: int, send: bytes, take: bytes, began: bool, now: float) -> None:
        self.ours, self.theirs, self.send, self.take = ours, theirs, send, take
        self.began, self.born = began, now
        self.count = 0
        self.highest = -1
        self.seen: set[int] = set()
        self.confirmed = began  # whoever answers waits for the first packet before using the keys

    def fresh(self, count: int) -> bool:
        if count in self.seen or count + WINDOW <= self.highest:
            return False
        self.seen.add(count)
        if count > self.highest:
            self.highest = count
            if len(self.seen) > 2 * WINDOW:
                self.seen = {n for n in self.seen if n + WINDOW > count}
        return True


class WgPeer:
    """One other computer, known by its public key."""

    def __init__(self, port: "WgPort", public: bytes) -> None:
        self.port, self.public = port, public
        self.psk = bytes(32)
        self.allowed: list[Any] = []
        self.endpoint = ""  # as it was written, perhaps with a name
        self.where: "tuple[IP, int] | None" = None  # where it was last
        self.asked: IP | None = None  # our own address that it talks to
        self.keepalive = 0
        self.sessions: list[_Session] = []
        self.received = self.sent = 0
        self.handshake_at: float | None = None
        self.waiting: list[bytes] = []
        self._static = b""
        self._newest = b""  # the time in its last call, so that old ones cannot be played back
        self._call: "tuple[int, bytes, bytes, bytes] | None" = None  # our number, key, chain and hash
        self._calling_since = 0.0
        self._timers: dict[str, Timer] = {}

    @property
    def key(self) -> str:
        return show_key(self.public)

    @property
    def device(self) -> "PC":
        return self.port.device  # type: ignore[return-value]

    @property
    def static(self) -> bytes:
        if not self._static:
            self._static = x25519(self.port.private, self.public)
        return self._static

    # --- timers -------------------------------------------------------------------------
    def _set(self, name: str, seconds: float, action: Any, again: bool = True) -> None:
        if name in self._timers:
            if not again:
                return
            self._timers[name].cancel()
        self._timers[name] = self.device.clock.after(seconds, self._ring, name, action, background=True)

    def _ring(self, name: str, action: Any) -> None:
        self._timers.pop(name, None)
        if self.port.is_up:
            action()

    def _clear(self, *names: str) -> None:
        for name in names or tuple(self._timers):
            timer = self._timers.pop(name, None)
            if timer:
                timer.cancel()

    def stop(self) -> None:
        self._clear()
        self.sessions, self.waiting, self._call = [], [], None
        if self.endpoint:
            self.where = None

    # --- handshake ------------------------------------------------------------------------
    def begin(self) -> None:
        """Call the other side, unless that is happening already."""
        if "call" not in self._timers:
            self._calling_since = self.device.clock.now
            self._try()

    def _try(self) -> None:
        clock = self.device.clock
        if clock.now - self._calling_since > GIVE_UP:
            self._call = None
            for _ in self.waiting:
                self.device.stack.drop("WireGuard: no answer to the handshake")
            self.waiting = []
            return
        self._set("call", RETRY + clock.random.random() / 3, self._try)
        if self.where is None:
            if self.endpoint:
                self._find()
            return
        number, private = self.port.number(self), clock.random.randbytes(32)
        public = x25519(private)
        chain, sofar = START, blake(IDENTITY, self.public)
        sofar, chain = blake(sofar, public), stretch(chain, public, 1)[0]
        chain, key = stretch(chain, x25519(private, self.public), 2)
        name = seal(key, _nonce(0), self.port.public, sofar)
        sofar = blake(sofar, name)
        chain, key = stretch(chain, self.static, 2)
        time = seal(key, _nonce(0), self.port.time(), sofar)
        sofar = blake(sofar, time)
        self._call = number, private, chain, sofar
        body = struct.pack("<II", INITIATION, number) + public + name + time
        self._out(body + blake_mac(blake(b"mac1----", self.public), body) + bytes(16))

    def _find(self) -> None:
        """Look the other side up by name, if it was given as one. The VPN itself cannot be used for that."""
        host, port = split_endpoint(self.endpoint)
        names = self.device.resolver

        def found(message: Any, _: SpectreError | None) -> None:
            ips = [r.value for r in message.answers if r.type == "A"] if message else []
            known(ips[0] if ips else None)

        def known(ip: "IP | str | None") -> None:
            if ip and self.where is None and self in self.port.peers.values():
                self.where = to_any(ip), port
                if "call" in self._timers:
                    self._try()
        if is_any(host):
            known(host)
        elif host.lower() in names.hosts:
            known(names.hosts[host.lower()])
        elif names.servers or self.device.stack.v6.dns:
            names.query(host, "A", found, (names.servers + self.device.stack.v6.dns)[0], self.port)

    def called(self, sender: int, public: bytes, chain: bytes, sofar: bytes) -> None:
        """Answer the other side's call."""
        clock, number = self.device.clock, self.port.number(self)
        private = clock.random.randbytes(32)
        mine = x25519(private)
        chain, sofar = stretch(chain, mine, 1)[0], blake(sofar, mine)
        chain = stretch(chain, x25519(private, public), 1)[0]
        chain = stretch(chain, x25519(private, self.public), 1)[0]
        chain, extra, key = stretch(chain, self.psk, 3)
        sofar = blake(sofar, extra)
        body = struct.pack("<III", RESPONSE, number, sender) + mine + seal(key, _nonce(0), b"", sofar)
        self._out(body + blake_mac(blake(b"mac1----", self.public), body) + bytes(16))
        take, send = stretch(chain, b"", 2)
        self._agree(_Session(number, sender, send, take, False, clock.now))

    def answered(self, sender: int, data: bytes) -> bool:
        """The other side answered our call. False when it was not really them."""
        number, private, chain, sofar = self._call  # type: ignore[misc]
        public = data[12:44]
        chain, sofar = stretch(chain, public, 1)[0], blake(sofar, public)
        chain = stretch(chain, x25519(private, public), 1)[0]
        chain = stretch(chain, x25519(self.port.private, public), 1)[0]
        chain, extra, key = stretch(chain, self.psk, 3)
        if unseal(key, _nonce(0), data[44:60], blake(sofar, extra)) is None:
            return False
        send, take = stretch(chain, b"", 2)
        self._call = None
        self._clear("call")
        self._agree(_Session(number, sender, send, take, True, self.device.clock.now))
        self._flush()
        if "alive" not in self._timers and not self.sessions[-1].count:
            self.send(b"")  # so that the other side knows that the keys work
        return True

    def _agree(self, session: _Session) -> None:
        first = self.handshake_at is None or not self.sessions
        self.sessions = [*self.sessions[-2:], session]
        self.handshake_at = session.born
        self._set("forget", 3 * REJECT, self._forget)
        if self.keepalive:
            self._set("persist", self.keepalive, self._persist)
        if first:
            self.device.emit("vpn.up", interface=self.port.name, peer=self.where[0], port=self.where[1],
                             identity=self.key)

    def _forget(self) -> None:
        self.sessions = []
        self.device.emit("vpn.down", interface=self.port.name, peer=self.where[0] if self.where else None,
                         port=self.where[1] if self.where else 0, identity=self.key, reason="nothing was heard for long")

    # --- traffic ------------------------------------------------------------------------------
    def _usable(self) -> _Session | None:
        now = self.device.clock.now
        return next((s for s in reversed(self.sessions) if s.confirmed and now - s.born < REJECT), None)

    def push(self, packet: bytes) -> None:
        """Send a packet as soon as there are keys."""
        if self._usable():
            self.send(packet)
            return
        if len(self.waiting) >= SPACE:
            self.waiting.pop(0)
        self.waiting.append(packet)
        self.begin()

    def _flush(self) -> None:
        waiting, self.waiting = self.waiting, []
        for packet in waiting:
            self.push(packet)

    def send(self, packet: bytes) -> None:
        """Hide a packet and send it. An empty one only says that we are here."""
        session = self._usable()
        if not session:
            self.begin()
            return
        now = self.device.clock.now
        padded = packet + bytes(-len(packet) % 16)
        if len(padded) > self.port.mtu:
            padded = packet
        count, session.count = session.count, session.count + 1
        self._out(struct.pack("<IIQ", DATA, session.theirs, count) + seal(session.send, _nonce(count), padded))
        self._clear("alive")
        if packet:
            self._set("dead", KEEPALIVE + RETRY, self.begin, again=False)
        if self.keepalive:
            self._set("persist", self.keepalive, self._persist)
        if session.began and now - session.born >= REKEY:
            self.begin()

    def _persist(self) -> None:
        self.send(b"")
        self._set("persist", self.keepalive, self._persist)

    def heard(self, session: _Session, packet: bytes) -> None:
        """Something with the right keys came in."""
        now = self.device.clock.now
        self._clear("dead")
        if self.keepalive:
            self._set("persist", self.keepalive, self._persist)
        if not session.confirmed:
            session.confirmed = True
            self._flush()
        if session.began and session is self.sessions[-1] and now - session.born >= REJECT - KEEPALIVE - RETRY:
            self.begin()
        if packet:
            self._set("alive", KEEPALIVE, lambda: self.send(b""), again=False)

    def _out(self, data: bytes) -> None:
        if not self.where:
            return
        self.sent += len(data)
        self.port.transmit(data, *self.where, self.asked)


class WgPort(Interface):
    """"wg0". Its peers and their addresses decide where a packet goes."""

    point_to_point = True
    has_neighbours = False

    def __init__(self, device: "PC", name: str, private: str, port: int = 0) -> None:
        super().__init__(device, name)
        self.mtu = MTU
        self.private = read_key(private)
        self.public = x25519(self.private)
        self.wanted = port
        self.peers: dict[bytes, WgPeer] = {}
        self.written: list[str] = []
        self.dns: list[str] = []
        self.sharing = False  # others may go out through this computer's own address
        self._socket: Any = None
        self._numbers: dict[int, WgPeer] = {}
        self._seconds = b""

    @property
    def listening(self) -> int:
        return self._socket.port if self._socket else self.wanted

    def number(self, peer: WgPeer) -> int:
        """A new number for one conversation, which tells the other side's packets apart."""
        self._numbers = {n: p for n, p in self._numbers.items() if p in self.peers.values() and (
            any(s.ours == n for s in p.sessions) or p._call and p._call[0] == n)}
        while (number := self.device.clock.random.randrange(1 << 32)) in self._numbers:
            pass
        self._numbers[number] = peer
        return number

    def time(self) -> bytes:
        """The computer's own idea of the time, as TAI64N."""
        now = self.device.wall.at(self.device.clock.now)
        raw = struct.pack("!QI", (1 << 62) + 10 + int(now), int(now % 1 * 1e9) & ~0xFFFFFF)
        self._seconds = max(raw, (int.from_bytes(self._seconds, "big") + 1).to_bytes(12, "big"))
        return self._seconds

    def open(self) -> None:
        if self._socket is None:
            self._socket = self.device.stack.udp_open(self.wanted, self._arrived)
        for peer in self.peers.values():
            if peer.keepalive and self.is_up:
                peer.begin()
                peer._set("persist", peer.keepalive, peer._persist)

    def close(self) -> None:
        for peer in self.peers.values():
            peer.stop()
        if self._socket:
            self._socket.close()
            self._socket = None

    def refresh(self) -> None:
        if self.is_up and self.device.network and self._socket is None:
            self.open()
        elif not self.is_up and self._socket:
            self.close()
        super().refresh()

    def with_key(self, public: str) -> WgPeer:
        """The peer with this key, new if need be."""
        raw = read_key(public)
        if raw == self.public:
            raise ConfigurationError("A computer cannot be its own peer")
        if raw not in self.peers:
            self.peers[raw] = WgPeer(self, raw)
        return self.peers[raw]

    def allow(self, peer: WgPeer, networks: "Iterable[str]") -> None:
        """Which addresses are behind a peer. An address can only be behind one."""
        try:
            nets = [ip_network(n, strict=False) for n in networks]
        except ValueError as exc:
            raise ConfigurationError(f"Unable to parse IP address: {exc}") from None
        for other in self.peers.values():
            if other is not peer:
                other.allowed = [n for n in other.allowed if n not in nets]
        peer.allowed = nets

    def owner(self, ip: IP) -> WgPeer | None:
        found = [(n.prefixlen, p) for p in self.peers.values() for n in p.allowed if n.version == ip.version and ip in n]
        return max(found, key=lambda f: f[0])[1] if found else None

    # --- packets --------------------------------------------------------------------------------
    def send(self, dst: Mac, ethertype: int, payload: bytes, src: Mac | None = None) -> None:
        if not self.is_up or ethertype not in (ETH_IPV4, ETH_IPV6):
            return
        target = ip_address(payload[16:20] if ethertype == ETH_IPV4 else payload[24:40])
        peer = self.owner(target)
        if target.is_multicast:
            return
        if not peer or not peer.where and not peer.endpoint:
            why = "nobody has this address" if not peer else "the peer has not called yet, so nobody knows where it is"
            self.device.stack.drop(f"WireGuard: {why}", dst=target)
            return
        self.counters["tx_packets"] += 1
        self.counters["tx_bytes"] += len(payload)
        peer.push(payload)

    def transmit(self, data: bytes, ip: IP, port: int, src: IP | None) -> None:
        stack = self.device.stack
        try:
            self._socket.send(data, ip, port, src=src if src and stack.is_local(src) else None, avoid=self)
        except NetworkError as exc:
            stack.drop(str(exc), dst=ip)

    def _arrived(self, data: bytes, ip: IP, port: int, _: "Interface | None") -> None:
        kind = int.from_bytes(data[:4], "little") if len(data) >= 4 else 0
        peer = None
        if kind == INITIATION and len(data) == 148:
            peer = self._call(data, ip, port)
        elif kind == RESPONSE and len(data) == 92:
            sender, ours = struct.unpack_from("<II", data, 4)
            peer = self._numbers.get(ours)
            if not self._addressed(data) or not peer or not peer._call or peer._call[0] != ours:
                return
            peer.where, peer.asked, before = (ip, port), self._socket.asked, peer.where
            if not peer.answered(sender, data):
                peer.where, peer = before, None
        elif kind == DATA and len(data) >= 32:
            peer = self._packet(data, ip, port)
        if peer:
            peer.received += len(data)
        else:
            self.device.stack.drop("WireGuard: a message that nobody here can read", dst=ip)

    def _addressed(self, data: bytes) -> bool:
        return blake_mac(blake(b"mac1----", self.public), data[:-32]) == data[-32:-16]

    def _call(self, data: bytes, ip: IP, port: int) -> WgPeer | None:
        if not self._addressed(data):
            return None
        sender, public = int.from_bytes(data[4:8], "little"), data[8:40]
        chain, sofar = stretch(START, public, 1)[0], blake(blake(IDENTITY, self.public), public)
        chain, key = stretch(chain, x25519(self.private, public), 2)
        name = unseal(key, _nonce(0), data[40:88], sofar)
        peer = self.peers.get(name) if name else None
        if not peer:
            self.device.emit("vpn.refused", peer=ip, reason="unknown key")
            return None
        sofar = blake(sofar, data[40:88])
        chain, key = stretch(chain, peer.static, 2)
        time = unseal(key, _nonce(0), data[88:116], sofar)
        if time is None or time <= peer._newest:
            return None
        peer._newest, peer.where, peer.asked = time, (ip, port), self._socket.asked
        peer.called(sender, public, chain, blake(sofar, data[88:116]))
        return peer

    def _packet(self, data: bytes, ip: IP, port: int) -> WgPeer | None:
        ours, count = struct.unpack_from("<IQ", data, 4)
        peer = self._numbers.get(ours)
        session = next((s for s in peer.sessions if s.ours == ours), None) if peer else None
        if not session or self.device.clock.now - session.born >= REJECT:
            return None
        packet = unseal(session.take, _nonce(count), data[16:])
        if packet is None or not session.fresh(count):
            return None
        if peer.where != (ip, port):  # it moved; answers follow it
            peer.where = ip, port
            self.device.emit("vpn.moved", interface=self.name, peer=ip, port=port, identity=peer.key)
        peer.asked = self._socket.asked
        peer.heard(session, packet)
        if packet:
            self._inside(peer, packet)
        return peer

    def _inside(self, peer: WgPeer, packet: bytes) -> None:
        v4 = packet[0] >> 4 == 4
        if len(packet) < (20 if v4 else 40):
            return
        size = int.from_bytes(packet[2:4], "big") if v4 else 40 + int.from_bytes(packet[4:6], "big")
        source = ip_address(packet[12:16] if v4 else packet[8:24])
        if self.owner(source) is not peer:
            self.device.stack.drop(f"WireGuard: {source} does not belong to who sent it")
            return
        self.counters["rx_packets"] += 1
        self.counters["rx_bytes"] += size
        self.device.stack.receive(self, ETH_IPV4 if v4 else ETH_IPV6, packet[:size], broadcast=False)


class SharedAddress(Gate):
    """Lets VPN users and virtual machines go out with this computer's own address, as "iptables ... -j MASQUERADE" does."""

    def __init__(self, device: "PC") -> None:
        self.device = device
        self.connections = Connections(device, {"conn": 432000.0, "half-closed": 120.0, "embryonic": 120.0,
                                                "udp": 180.0, "icmp": 30.0})

    def port_in_use(self, port: int) -> bool:
        return self.connections.uses_port(port)

    def address_gone(self, ip: Any) -> None:
        self.connections.address_gone(ip)

    def reset(self) -> None:
        self.connections.clear("power off")

    def arriving(self, packet: IPv4, iface: Interface) -> IPv4 | None:
        stack = self.device.stack
        if packet.dst.is_multicast or int(packet.dst) == 0xFFFFFFFF:
            return packet
        packet = stack.whole(packet)
        if packet is None:
            return None
        found = self.connections.find_error(packet) if is_error(packet) else self.connections.find(packet)
        if found:
            carry = self.connections.carry_error if is_error(packet) else self.connections.carry
            return carry(found[0], packet, found[1])
        if blocked(self, packet, iface):
            return None
        if not getattr(iface, "sharing", False) or stack.is_local(packet.dst) or packet.ttl <= 1 \
                or is_error(packet):
            return packet
        try:
            out = stack.lookup(packet.dst)[0]
        except NoRouteError:
            return packet
        if out is iface or isinstance(iface, WgPort) and isinstance(out, WgPort) or not out.ip:
            return packet
        flow = flow_of(packet)
        borrowed = self.connections.borrow(flow, out.ip)
        if borrowed is None:
            stack.drop("no port left to share the address", packet)
            return None
        conn = self.connections.add(flow, borrowed, flow.dst, iface.name, out.name)
        return self.connections.carry(conn, packet, True)


def share(device: "PC") -> None:
    """Somebody in here uses the computer's own address."""
    if device.stack.gate is None:
        device.stack.gate = SharedAddress(device)


def unshare(device: "PC") -> None:
    """One of them is gone. The last one takes the table of conversations with it."""
    if isinstance(device.stack.gate, SharedAddress) and not any(getattr(i, "sharing", False) for i in device.interfaces.values()):
        device.stack.gate.reset()
        device.stack.gate = None


# --- settings, as wg-quick reads them ------------------------------------------------------------
def up(device: "PC", name: str, text: str) -> WgPort:
    """Make an interface from the text of a configuration file."""
    if name in device.interfaces:
        raise ConfigurationError(f"`{name}' already exists")
    if not name.isalnum() or len(name) > 15 or name.startswith(("eth", "wlan", "lo")):
        raise ConfigurationError(f"{name!r} is not a usable name", hint="Try wg0.")
    sections: "list[tuple[str, dict[str, str]]]" = []
    for line in text.splitlines():
        line = line.partition("#")[0].strip()
        if line.startswith("["):
            sections.append((line.strip("[]").lower(), {}))
        elif line:
            key, equals, value = line.partition("=")
            if not equals or not sections:
                raise ConfigurationError(f"Line unrecognized: `{line}'")
            old, key = sections[-1][1], key.strip().lower()
            repeats = key in ("address", "allowedips", "dns", "postup", "postdown") and key in old
            old[key] = f"{old[key]},{value.strip()}" if repeats else value.strip()
    main = next((settings for kind, settings in sections if kind == "interface"), None)
    if main is None or "privatekey" not in main:
        raise ConfigurationError(f"{name} needs an [Interface] with a PrivateKey")
    iface = WgPort(device, name, main["privatekey"], _whole(main, "listenport", 0, 65535, 0))
    iface.mtu = _whole(main, "mtu", 576, 9000, MTU)
    iface.written, iface.dns = _list(main, "address"), _list(main, "dns")
    iface.sharing = "MASQUERADE" in main.get("postup", "")
    for kind, settings in sections:
        if kind == "peer":
            if "publickey" not in settings:
                raise ConfigurationError("A [Peer] needs a PublicKey")
            change(iface.with_key(settings["publickey"]), settings)
        elif kind != "interface":
            raise ConfigurationError(f"Line unrecognized: `[{kind}]'")
    device.interfaces[name] = iface
    try:
        for address in iface.written:
            if ":" in address:
                device.add_ip6(name, address if "/" in address else f"{address}/128")
            else:
                device.stack.set_address(iface, address if "/" in address else f"{address}/32")
        routes(iface)
    except SpectreError:
        down(device, name)
        raise
    if iface.dns:
        device.resolver.inside = [to_any(s) for s in iface.dns]
        device.resolver.cache.clear()
    if iface.sharing:
        share(device)
    iface.refresh()
    return iface


def down(device: "PC", name: str) -> None:
    iface = device.interfaces.get(name)
    if not isinstance(iface, WgPort):
        raise ConfigurationError(f"`{name}' is not a WireGuard interface")
    iface.set_admin(False)
    iface.close()
    device.stack.set_address(iface, None)
    for table in (device.stack, device.stack.v6):
        table.static_routes = [r for r in table.static_routes if r.interface is not iface]
    device.remove_ip6(name)
    if iface.dns:
        device.resolver.inside = []
        device.resolver.cache.clear()
    del device.interfaces[name]
    unshare(device)
    device.routes_changed()


def routes(iface: WgPort) -> None:
    """A route to everything that is behind a peer. "Everything" becomes two halves, which win over the old way."""
    stack = iface.device.stack
    for table in (stack, stack.v6):
        table.static_routes = [r for r in table.static_routes if r.interface is not iface]
    for net in {n for p in iface.peers.values() for n in p.allowed}:
        table = stack if net.version == 4 else stack.v6
        own = iface.address and net.version == 4 and net.subnet_of(iface.address.network)
        for part in net.subnets() if net.prefixlen == 0 else () if own else (net,):
            table.add_route(part, None, iface, source="W")


def change(peer: WgPeer, settings: "dict[str, str]") -> None:
    if "presharedkey" in settings:
        peer.psk = read_key(settings["presharedkey"])
    if "allowedips" in settings:
        peer.port.allow(peer, _list(settings, "allowedips"))
    if "endpoint" in settings:
        split_endpoint(settings["endpoint"])
        peer.endpoint, peer.where = settings["endpoint"], None
    if "persistentkeepalive" in settings:
        peer.keepalive = 0 if settings["persistentkeepalive"] == "off" else _whole(
            settings, "persistentkeepalive", 0, 65535, 0)


def _list(settings: "dict[str, str]", key: str) -> list[str]:
    return [part.strip() for part in settings.get(key, "").split(",") if part.strip()]


def _whole(settings: "dict[str, str]", key: str, low: int, high: int, usual: int) -> int:
    text = settings.get(key, str(usual))
    if not text.isdigit() or not low <= int(text) <= high:
        raise ConfigurationError(f"{key} must be from {low} to {high}, not {text!r}")
    return int(text)


def text_of(iface: WgPort, quick: bool = True) -> str:
    """The configuration file of an interface as it is now."""
    out = ["[Interface]"]
    if quick:
        out += [f"Address = {a}" for a in iface.written]
    out += [f"ListenPort = {iface.wanted}"] * bool(iface.wanted) + [f"PrivateKey = {show_key(iface.private)}"]
    if quick:
        out += [f"DNS = {', '.join(iface.dns)}"] * bool(iface.dns) + [f"MTU = {iface.mtu}"] * (iface.mtu != MTU)
        out += [f"PostUp = iptables -t nat -A POSTROUTING -s {a} -j MASQUERADE" for a in iface.written[:1]
                if iface.sharing]
    for p in iface.peers.values():
        out += ["", "[Peer]", f"PublicKey = {p.key}"]
        out += [f"PresharedKey = {show_key(p.psk)}"] * any(p.psk)
        out += [f"AllowedIPs = {', '.join(map(str, p.allowed))}"] * bool(p.allowed)
        out += [f"Endpoint = {p.endpoint}"] * bool(p.endpoint)
        out += [f"PersistentKeepalive = {p.keepalive}"] * bool(p.keepalive)
    return "\n".join(out) + "\n"


def wg_ports(device: Any) -> list[WgPort]:
    return [i for i in device.interfaces.values() if isinstance(i, WgPort)]
