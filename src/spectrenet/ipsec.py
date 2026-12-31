"""Site-to-site VPNs: IKEv2 finds out who is at the other end and agrees on keys, and ESP hides the traffic."""
from __future__ import annotations

import hmac
from collections import Counter
from dataclasses import dataclass, field
from hashlib import sha1
from ipaddress import IPv4Address, IPv4Network
from typing import TYPE_CHECKING, Any, Iterator

from .clock import Timer
from .errors import ConfigurationError, MalformedPacketError, NetworkError, PacketDecodeError
from .packets import IPv4
from .packets.ike import (AES_CBC, ANSWER, ANYTHING, AUTH, AUTHENTICATE, CHILD, DELETE, ENCRYPTION, ESP, FAILED,
                          FIRST_CONTACT, FROM_FIRST, GROUP, ID_I, ID_R, IKE_PORT, INFORM, INIT, INTEGRITY, KE,
                          NAT_DESTINATION, NAT_PORT, NAT_SOURCE, NO_PROPOSAL, NONCE, RANDOM, REKEY, SA, SEQUENCE, SK,
                          TRANSPORT, TS_I, TS_R, WRONG_GROUP, EspPacket, IkeMessage, Offer, chain, identity, notice,
                          read_identity, read_offers, selector, unchain, write_offers)
from .vpn_ciphers import GROUPS, AesCbc, exchange, prf_plus

if TYPE_CHECKING:
    from .devices import CiscoDevice
    from .tunnels import Tunnel

IP_IN_IP, GRE = 4, 47
AGAIN = (2.0, 4.0, 8.0, 16.0)  # seconds between tries of one message
PAUSE = 10.0  # before beginning anew
BOTH_CALLED = 3.0  # how long two routers that call each other at the same moment stick to the rule for that
NAT_ALIVE = 20.0
IKE_LIFE = 86400


@dataclass(frozen=True)
class Hash:
    """Numbers and sizes of one way to sign: as a source of keys, as a signature, its key, and what is sent of it."""

    random: int
    integrity: int
    key: int
    sent: int


HASHES = {"sha1": Hash(2, 2, 20, 12), "sha256": Hash(5, 12, 32, 16), "sha512": Hash(7, 14, 64, 32)}


# --- settings, as Cisco routers name them ----------------------------------------------------
@dataclass
class Proposal:
    name: str
    bits: list[int] = field(default_factory=list)  # AES key lengths
    hashes: list[str] = field(default_factory=list)
    groups: list[int] = field(default_factory=list)

    @property
    def complete(self) -> bool:
        return bool(self.bits and self.hashes and self.groups)


DEFAULT = Proposal("default", [256, 192, 128], ["sha512", "sha256"], [14, 5])


@dataclass
class Known:
    """Another gateway in a keyring."""

    name: str
    network: IPv4Network | None = None
    key: str = ""


@dataclass
class IkeProfile:
    name: str
    matches: list[IPv4Network] = field(default_factory=list)
    keyring: str = ""
    local: IPv4Address | None = None  # what we call ourselves
    remote_auth: bool = False
    local_auth: bool = False
    dpd: tuple[int, int] | None = None  # seconds of silence before asking, and between tries

    def suits(self, name: str) -> bool:
        try:
            return any(IPv4Address(name) in net for net in self.matches)
        except ValueError:
            return False


@dataclass
class TransformSet:
    name: str
    bits: int = 128
    hash: str = "sha256"
    transport: bool = False


@dataclass
class IpsecProfile:
    name: str
    transform: str = ""
    ike: str = ""
    life: int = 3600


class Settings:
    def __init__(self) -> None:
        self.proposals: dict[str, Proposal] = {}
        self.policies: dict[str, list[str]] = {}
        self.keyrings: dict[str, dict[str, Known]] = {}
        self.profiles: dict[str, IkeProfile] = {}
        self.transforms: dict[str, TransformSet] = {}
        self.ipsec: dict[str, IpsecProfile] = {}

    def wanted(self) -> list[Proposal]:
        names = [n for names in self.policies.values() for n in names]
        found = [self.proposals[n] for n in names if n in self.proposals and self.proposals[n].complete]
        return found or [DEFAULT]


# --- keys in use -----------------------------------------------------------------------------
class Child:
    """A pair of keys for traffic: one for each way."""

    def __init__(self, sa: "Sa", tunnel: "Tunnel", transform: TransformSet, ours: int, theirs: int, keys: bytes,
                 began: bool, now: float, life: float) -> None:
        self.sa, self.tunnel, self.transform = sa, tunnel, transform
        self.ours, self.theirs = ours, theirs  # numbers: what comes to us carries ours
        size, sign = transform.bits // 8, HASHES[transform.hash].key
        parts = [keys[:size], keys[size:size + sign], keys[size + sign:2 * size + sign], keys[2 * size + sign:]]
        if not began:
            parts = parts[2:] + parts[:2]
        self.keys = parts  # to hide and to sign what goes out, then the same for what comes in
        self.out, self.come = AesCbc(parts[0]), AesCbc(parts[2])
        self.seq = self.highest = 0
        self.seen: set[int] = set()
        self.began, self.until = now, now + life
        self.counters: Counter[str] = Counter()

    def hide(self, following: int, data: bytes, start: bytes) -> bytes:
        self.seq += 1
        pad = -(len(data) + 2) % 16
        plain = data + bytes(range(1, pad + 1)) + bytes([pad, following])
        head = EspPacket(self.theirs, self.seq, start + self.out.encrypt(start, plain)).encode()
        how = HASHES[self.transform.hash]
        self.counters["encaps"] += 1
        return head + hmac.digest(self.keys[1], head, self.transform.hash)[:how.sent]

    def open(self, raw: bytes) -> "tuple[int, bytes] | str":
        """The kind of what is inside, and what it is, or why it was refused."""
        size = HASHES[self.transform.hash].sent
        packet = EspPacket.decode(raw)
        if len(packet.body) < 32 + size or (len(packet.body) - size) % 16:
            return "damaged"
        if packet.seq in self.seen or packet.seq + 64 <= self.highest:
            self.counters["replayed"] += 1
            return "a copy of an earlier packet"
        if not hmac.compare_digest(hmac.digest(self.keys[3], raw[:-size], self.transform.hash)[:size], raw[-size:]):
            self.counters["errors"] += 1
            return "wrong signature"
        self.highest = max(self.highest, packet.seq)
        self.seen = {n for n in self.seen if n + 64 > self.highest} | {packet.seq}
        plain = self.come.decrypt(packet.body[:16], packet.body[16:-size])
        if plain[-2] + 2 > len(plain):
            return "damaged"
        self.counters["decaps"] += 1
        return plain[-1], plain[:-2 - plain[-2]]


class Sa:
    """One conversation with another gateway."""

    def __init__(self, ike: "Ike", peer: IPv4Address, ours: IPv4Address, began: bool) -> None:
        self.ike, self.peer, self.local, self.began = ike, peer, ours, began
        self.port, self.via = IKE_PORT, IKE_PORT  # theirs, and ours
        self.state = "INIT"
        self.first = self.second = bytes(8)
        self.tunnel: "Tunnel | None" = None
        self.profile: IkeProfile | None = None
        self.chosen: tuple[int, str, int] = (0, "sha256", 0)  # key bits, hash, group
        self.children: list[Child] = []
        self.natted = self.we_are_hidden = False
        self.nonces = [b"", b""]
        self.firsts = [b"", b""]  # the opening messages, which both sides sign
        self.dh: Any = None
        self.keys: list[bytes] = []
        self.next_out = self.next_in = 0
        self.answers: dict[int, bytes] = {}
        self.identity = ""
        self.since = self.heard = 0.0
        self._pending: "tuple[bytes, Any] | None" = None
        self._tries = 0
        self.kept = -NAT_ALIVE  # when we last kept a NAT entry alive
        self._timer: Timer | None = None
        self._queue: "list[tuple[int, list, Any]]" = []

    # --- sending ---------------------------------------------------------------------------
    def put(self, raw: bytes) -> None:
        self.ike.put(self, raw)

    def ask(self, raw: bytes, then: Any) -> None:
        """Send a question and repeat it until the answer comes."""
        self._pending, self._tries = (raw, then), 0
        self._again()

    def _again(self) -> None:
        self._timer = None
        if not self._pending:
            return
        waits = AGAIN if not (self.state == "READY" and self.profile and self.profile.dpd) \
            else (float(self.profile.dpd[1]),) * 5
        if self._tries >= len(waits):
            self.ike.drop(self, "the other end does not answer")
            return
        self.put(self._pending[0])
        self._timer = self.ike.device.clock.after(waits[self._tries], self._again, background=True)
        self._tries += 1

    def answered(self) -> Any:
        """The answer is here: what to do with it."""
        then = self._pending[1]
        self._pending = None
        if self._timer:
            self._timer.cancel()
            self._timer = None
        return then

    @property
    def waiting(self) -> bool:
        return self._pending is not None

    def stop(self) -> None:
        self._pending, self._queue = None, []
        if self._timer:
            self._timer.cancel()
            self._timer = None

    # --- hiding what is said -----------------------------------------------------------------
    def make_keys(self, shared: bytes) -> None:
        bits, name, _ = self.chosen
        size, sign = bits // 8, HASHES[name].key
        seed = hmac.digest(self.nonces[0] + self.nonces[1], shared, name)
        raw = prf_plus(seed, self.nonces[0] + self.nonces[1] + self.first + self.second, 5 * sign + 2 * size, name)
        self.keys = []
        for length in (sign, sign, sign, size, size, sign, sign):
            self.keys.append(raw[:length])
            raw = raw[length:]

    def seal(self, kind: int, ident: int, payloads: "list[tuple[int, bytes]]", answer: bool) -> bytes:
        flags = FROM_FIRST * self.began | ANSWER * answer
        inside, sent = chain(tuple(payloads)), HASHES[self.chosen[1]].sent
        pad = -(len(inside) + 1) % 16
        start = self.ike.device.clock.random.randbytes(16)
        hidden = start + AesCbc(self.keys[3 if self.began else 4]).encrypt(start, inside + bytes(pad) + bytes([pad]))
        size = 4 + len(hidden) + sent
        head = IkeMessage(self.first, self.second, kind, flags, ident).head(SK, size)
        raw = head + bytes([payloads[0][0] if payloads else 0, 0]) + size.to_bytes(2, "big") + hidden
        return raw + hmac.digest(self.keys[1 if self.began else 2], raw, self.chosen[1])[:sent]

    def unseal(self, message: IkeMessage) -> IkeMessage | None:
        body, sent = message.get(SK), HASHES[self.chosen[1]].sent
        if not self.keys or body is None or len(body) < 33 + sent or (len(body) - 1 - sent) % 16:
            return None
        ours = hmac.digest(self.keys[2 if self.began else 1], message.raw[:-sent], self.chosen[1])[:sent]
        if not hmac.compare_digest(ours, message.raw[-sent:]):
            return None
        plain = AesCbc(self.keys[4 if self.began else 3]).decrypt(body[1:17], body[17:-sent])
        inside = plain[:len(plain) - 1 - plain[-1]]
        return IkeMessage(message.first, message.second, message.exchange, message.flags, message.ident,
                          tuple(unchain(body[0], inside)), message.raw)

    def proof(self, first: bool, name: bytes, key: str) -> bytes:
        """What only somebody with the shared key can work out about this conversation."""
        hashed = hmac.digest(self.keys[5 if first else 6], name, self.chosen[1])
        said = self.firsts[0 if first else 1] + self.nonces[1 if first else 0] + hashed
        return hmac.digest(hmac.digest(key.encode(), b"Key Pad for IKEv2", self.chosen[1]), said, self.chosen[1])

    def request(self, kind: int, payloads: "list[tuple[int, bytes]]", then: Any) -> None:
        """Say something new, once the last thing has been answered."""
        if self.waiting:
            self._queue.append((kind, payloads, then))
            return
        ident, self.next_out = self.next_out, self.next_out + 1
        self.ask(self.seal(kind, ident, payloads, False), then)

    def next_request(self) -> None:
        if self._queue and not self.waiting:
            self.request(*self._queue.pop(0))


class Ike:
    """The part of a router that keeps its VPN tunnels up."""

    def __init__(self, device: "CiscoDevice") -> None:
        self.device = device
        self.settings = Settings()
        self.sas: list[Sa] = []
        self.failures: "dict[Tunnel, str]" = {}
        self._pauses: "dict[Tunnel, float]" = {}
        self._sockets: dict[int, Any] = {}
        self._tick: Timer | None = None

    # --- upkeep ------------------------------------------------------------------------------
    def _tunnels(self) -> "Iterator[Tunnel]":
        from .tunnels import Tunnel
        return (i for i in list(self.device.interfaces.values()) if isinstance(i, Tunnel) and i.protection)

    def look(self) -> None:
        """Something about the tunnels changed."""
        if not self.device.network or not self.device.powered:
            return
        if any(self._tunnels()):
            self._listen()
            if self._tick is None:
                self._tick = self.device.clock.after(0, self._work, background=True)
        for sa in list(self.sas):
            if sa.tunnel and (sa.tunnel.protection == "" or not sa.tunnel.base_line
                              or (sa.peer, sa.local) != (sa.tunnel.destination, sa.tunnel.source_ip)):
                self.close(sa)

    def _listen(self) -> None:
        if not self._sockets:
            for port in (IKE_PORT, NAT_PORT):
                self._sockets[port] = self.device.stack.udp_open(
                    port, lambda data, ip, sport, iface, port=port: self._arrived(port, data, ip, sport))
            self.device.stack.protocols[ESP] = lambda packet, iface: self._traffic(packet.payload)

    def _work(self) -> None:
        """Once a second: call whoever is missing, renew old keys, and ask silent ends whether they are there."""
        self._tick = None
        tunnels, now = list(self._tunnels()), self.device.clock.now
        if not self.device.powered or not tunnels and not self.sas:
            return
        self._tick = self.device.clock.after(1.0, self._work, background=True)
        for tunnel in tunnels:
            if tunnel.base_line and not any(s.tunnel is tunnel for s in self.sas) \
                    and now >= self._pauses.get(tunnel, 0.0) and self._usable(tunnel):
                self._begin(tunnel)
        for sa in list(self.sas):
            if sa.state != "READY":
                if now - sa.since > 60:
                    self.drop(sa, "the other end does not answer")
                continue
            if now - sa.since >= IKE_LIFE:
                self.close(sa)
                continue
            for child in list(sa.children):
                if now >= child.until:
                    self._forget(child)
                elif sa.began and child is sa.children[-1] and now >= child.until - 60 - 0.05 * (
                        child.until - child.began) and not sa.waiting:
                    self._renew(sa, child)
            dpd = sa.profile.dpd if sa.profile else None
            if dpd and now - sa.heard >= dpd[0] and not sa.waiting:
                sa.request(INFORM, [], lambda message: None)
            if sa.we_are_hidden and now - sa.kept >= NAT_ALIVE:
                sa.kept = now
                self._send(sa.via, b"\xff", sa.peer, sa.port, sa.local)

    def _usable(self, tunnel: "Tunnel") -> bool:
        why = self.problem(tunnel)
        if why:
            self.failures[tunnel] = why
        return not why

    def problem(self, tunnel: "Tunnel") -> str:
        """What is missing in the settings of a tunnel, or nothing."""
        s = self.settings
        ipsec = s.ipsec.get(tunnel.protection)
        if not ipsec:
            return f"there is no IPsec profile {tunnel.protection}"
        if ipsec.transform not in s.transforms:
            return f"IPsec profile {ipsec.name} has no transform set"
        profile = s.profiles.get(ipsec.ike)
        if not profile:
            return f"IPsec profile {ipsec.name} has no IKEv2 profile"
        if not (profile.remote_auth and profile.local_auth):
            return f"IKEv2 profile {profile.name} does not say how to authenticate"
        if tunnel.destination and self._key(profile, tunnel.destination) is None:
            return f"no pre-shared key for {tunnel.destination}"
        return ""

    def _key(self, profile: IkeProfile, peer: IPv4Address) -> str | None:
        ring = self.settings.keyrings.get(profile.keyring, {})
        found = [k for k in ring.values() if k.network and peer in k.network and k.key]
        return max(found, key=lambda k: k.network.prefixlen).key if found else None

    def child_for(self, tunnel: "Tunnel") -> Child | None:
        """The newest keys for a tunnel."""
        ready = [c for sa in self.sas if sa.tunnel is tunnel and sa.state == "READY" for c in sa.children]
        return ready[-1] if ready else None

    # --- the wire -----------------------------------------------------------------------------
    def _send(self, via: int, data: bytes, ip: IPv4Address, port: int, src: IPv4Address) -> None:
        try:
            self._sockets[via].send(data, ip, port, src=src)
        except (NetworkError, KeyError) as exc:
            self.device.stack.drop(str(exc), dst=ip)

    def put(self, sa: Sa, raw: bytes) -> None:
        self._send(sa.via, bytes(4) * (sa.via == NAT_PORT) + raw, sa.peer, sa.port, sa.local)

    def _arrived(self, port: int, data: bytes, ip: IPv4Address, sport: int) -> None:
        local = self._sockets[port].asked
        if data == b"\xff":
            return
        if port == NAT_PORT:
            if data[:4] != bytes(4):
                self._traffic(data, (ip, sport))
                return
            data = data[4:]
        try:
            self._message(IkeMessage.decode(data), ip, sport, local, port)
        except PacketDecodeError as exc:
            self.device.stack.drop(str(exc), dst=ip)

    def _message(self, m: IkeMessage, ip: IPv4Address, sport: int, local: IPv4Address, port: int) -> None:
        if m.exchange == INIT:
            if m.flags & ANSWER:
                sa = next((s for s in self.sas if s.first == m.first and s.began and s.state == "INIT"), None)
                if sa and sa.waiting and ip == sa.peer:
                    self._agreed(sa, m)
            elif m.flags & FROM_FIRST and not any(m.second):
                self._called(m, ip, sport, local, port)
            return
        sa = next((s for s in self.sas if s.first == m.first and s.second == m.second), None)
        if not sa or bool(m.flags & FROM_FIRST) == sa.began:
            return
        inside = sa.unseal(m)
        if inside is None:
            self.device.stack.drop("IKE message with a wrong signature", dst=ip)
            return
        sa.heard = self.device.clock.now
        if port == NAT_PORT:
            sa.port, sa.via = sport, port
        if m.flags & ANSWER:
            if sa.waiting and m.ident == sa.next_out - 1:
                sa.answered()(inside)
                if sa in self.sas:
                    sa.next_request()
        elif m.ident in sa.answers:
            sa.put(sa.answers[m.ident])
        elif m.ident == sa.next_in:
            sa.next_in += 1
            self._asked(sa, inside)

    def _answer(self, sa: Sa, m: IkeMessage, payloads: "list[tuple[int, bytes]]") -> None:
        raw = sa.seal(m.exchange, m.ident, payloads, True)
        sa.answers = {m.ident: raw}
        sa.put(raw)

    # --- the first two messages: which ciphers, and a secret nobody else can know -----------------
    def _nat_notices(self, first: bytes, second: bytes, src: IPv4Address, sport: int, dst: IPv4Address,
                     dport: int) -> "list[tuple[int, bytes]]":
        return [notice(kind, sha1(first + second + ip.packed + port.to_bytes(2, "big")).digest())
                for kind, ip, port in ((NAT_SOURCE, src, sport), (NAT_DESTINATION, dst, dport))]

    def _hidden(self, sa: Sa, m: IkeMessage, ip: IPv4Address, sport: int, local: IPv4Address, port: int) -> None:
        """Whether an address was changed on the way here."""
        said = m.notices()
        seen = {k: b for k, b in ((NAT_SOURCE, (ip, sport)), (NAT_DESTINATION, (local, port)))}
        changed = {k: k in said and said[k] != sha1(m.first + m.second + a.packed + p.to_bytes(2, "big")).digest()
                   for k, (a, p) in seen.items()}
        sa.natted, sa.we_are_hidden = any(changed.values()), changed[NAT_DESTINATION]

    @staticmethod
    def _offer(proposal: Proposal, number: int) -> Offer:
        return Offer(1, (*((ENCRYPTION, AES_CBC, b) for b in proposal.bits),
                         *((RANDOM, HASHES[h].random, 0) for h in proposal.hashes),
                         *((INTEGRITY, HASHES[h].integrity, 0) for h in proposal.hashes),
                         *((GROUP, g, 0) for g in proposal.groups)), number=number)

    def _begin(self, tunnel: "Tunnel", group: int | None = None) -> None:
        sa = Sa(self, tunnel.destination, tunnel.source_ip, True)
        sa.tunnel = tunnel
        sa.profile = self.settings.profiles[self.settings.ipsec[tunnel.protection].ike]
        random = self.device.clock.random
        sa.first, sa.since = random.randbytes(8), self.device.clock.now
        sa.nonces[0] = random.randbytes(32)
        wanted = self.settings.wanted()
        sa.dh = exchange(group or wanted[0].groups[0], random.randbytes(32))
        self.sas.append(sa)
        sa.firsts[0] = IkeMessage(sa.first, bytes(8), INIT, FROM_FIRST, 0, (
            (SA, write_offers(tuple(self._offer(p, n) for n, p in enumerate(wanted, 1)))),
            (KE, sa.dh.group.to_bytes(2, "big") + bytes(2) + sa.dh.public), (NONCE, sa.nonces[0]),
            *self._nat_notices(sa.first, bytes(8), sa.local, IKE_PORT, sa.peer, IKE_PORT))).encode()
        sa.next_out = 1
        sa.ask(sa.firsts[0], None)

    def _choose(self, offers: "tuple[Offer, ...]") -> "tuple[Offer, int, str, int] | None":
        """The first of our own wishes that the other side offers too."""
        for p in self.settings.wanted():
            for offer in offers:
                have = set(offer.transforms)
                bits = next((b for b in p.bits if (ENCRYPTION, AES_CBC, b) in have), 0)
                name = next((h for h in p.hashes if (INTEGRITY, HASHES[h].integrity, 0) in have
                             and (RANDOM, HASHES[h].random, 0) in have), "")
                group = next((g for g in p.groups if (GROUP, g, 0) in have), 0)
                if bits and name and group:
                    return offer, bits, name, group
        return None

    def _called(self, m: IkeMessage, ip: IPv4Address, sport: int, local: IPv4Address, port: int) -> None:
        again = next((s for s in self.sas if s.first == m.first and not s.began), None)
        if again:
            if again.state == "INIT" and again.firsts[1]:
                again.put(again.firsts[1])
            return
        rival = next((s for s in self.sas if s.began and s.peer == ip and s.state == "INIT"), None)
        if rival and rival.first > m.first and self.device.clock.now - rival.since < BOTH_CALLED:
            return  # both called at once: the higher number goes on, unless its messages seem to get lost
        if not self.settings.profiles:
            return
        offers, key, nonce = m.get(SA), m.get(KE), m.get(NONCE)
        if offers is None or key is None or nonce is None or len(key) < 5 or not 16 <= len(nonce) <= 256:
            raise MalformedPacketError("IKE: something is missing in the first message")
        random = self.device.clock.random
        found = self._choose(read_offers(offers))

        def refuse(kind: int, data: bytes = b"") -> None:
            self._send(port, bytes(4) * (port == NAT_PORT) + IkeMessage(
                m.first, bytes(8), INIT, ANSWER, 0, (notice(kind, data),)).encode(), ip, sport, local)
        if not found:
            self.device.emit("vpn.refused", peer=ip, reason="no proposal in common")
            refuse(NO_PROPOSAL)
            return
        offer, bits, name, group = found
        if int.from_bytes(key[:2], "big") != group:
            refuse(WRONG_GROUP, group.to_bytes(2, "big"))
            return
        if rival:
            rival.stop()
            self.sas.remove(rival)
        sa = Sa(self, ip, local, False)
        sa.port, sa.via, sa.chosen, sa.since = sport, port, (bits, name, group), self.device.clock.now
        sa.first, sa.second = m.first, random.randbytes(8)
        sa.nonces = [nonce, random.randbytes(32)]
        sa.dh = exchange(group, random.randbytes(32))
        self._hidden(sa, m, ip, sport, local, port)
        sa.make_keys(sa.dh.shared(key[4:]))
        chosen = Offer(1, ((ENCRYPTION, AES_CBC, bits), (RANDOM, HASHES[name].random, 0),
                           (INTEGRITY, HASHES[name].integrity, 0), (GROUP, group, 0)), number=offer.number)
        sa.firsts = [m.raw, IkeMessage(sa.first, sa.second, INIT, ANSWER, 0, (
            (SA, write_offers((chosen,))), (KE, group.to_bytes(2, "big") + bytes(2) + sa.dh.public),
            (NONCE, sa.nonces[1]), *self._nat_notices(sa.first, sa.second, local, port, ip, sport))).encode()]
        sa.next_in = 1
        self.sas.append(sa)
        sa.put(sa.firsts[1])

    def _agreed(self, sa: Sa, m: IkeMessage) -> None:
        said = m.notices()
        if NO_PROPOSAL in said:
            self.drop(sa, "no proposal in common")
            return
        if WRONG_GROUP in said:
            group = int.from_bytes(said[WRONG_GROUP], "big")
            tunnel = sa.tunnel
            sa.stop()
            self.sas.remove(sa)
            if any(group in p.groups for p in self.settings.wanted()) and group in GROUPS:
                self._begin(tunnel, group)
            return
        offers, key, nonce = m.get(SA), m.get(KE), m.get(NONCE)
        found = self._choose(read_offers(offers)) if offers else None
        if not found or key is None or nonce is None or int.from_bytes(key[:2], "big") != sa.dh.group:
            raise MalformedPacketError("IKE: something is missing in the first answer")
        shared = sa.dh.shared(key[4:])
        sa.answered()
        sa.second, sa.nonces[1], sa.firsts[1], sa.chosen = m.second, nonce, m.raw, found[1:]
        sa.make_keys(shared)
        self._hidden(sa, m, sa.peer, IKE_PORT, sa.local, IKE_PORT)
        if sa.natted:
            sa.port = sa.via = NAT_PORT
        sa.state = "AUTH"
        name = identity(sa.profile.local or sa.local)
        spi, extra = self._child_offer(sa.tunnel)
        key_text = self._key(sa.profile, sa.peer) or ""
        proof = b"\x02\0\0\0" + sa.proof(True, name, key_text)
        sa.request(AUTHENTICATE, [(ID_I, name), notice(FIRST_CONTACT), (AUTH, proof), *extra],
                   lambda answer: self._accepted(sa, answer, spi))

    # --- the next two: who are you, and keys for the traffic ----------------------------------------
    def _transform(self, tunnel: "Tunnel") -> TransformSet:
        return self.settings.transforms[self.settings.ipsec[tunnel.protection].transform]

    def _child_offer(self, tunnel: "Tunnel", spi: int = 0) -> "tuple[int, list[tuple[int, bytes]]]":
        t = self._transform(tunnel)
        while not spi or any(c.ours == spi for s in self.sas for c in s.children):
            spi = self.device.clock.random.randrange(256, 1 << 32)
        offer = Offer(3, ((ENCRYPTION, AES_CBC, t.bits), (INTEGRITY, HASHES[t.hash].integrity, 0), (SEQUENCE, 0, 0)),
                      spi.to_bytes(4, "big"))
        ends = [ANYTHING, ANYTHING]
        if tunnel.mode == "gre":
            ends = [selector(ip, ip, GRE) for ip in (tunnel.source_ip, tunnel.destination)]
        out = [(SA, write_offers((offer,))), (TS_I, ends[0]), (TS_R, ends[1])]
        return spi, [notice(TRANSPORT)] * (t.transport and tunnel.mode == "gre") + out

    def _suits(self, tunnel: "Tunnel", m: IkeMessage) -> int:
        """Their number for the new keys, or 0 when the transform sets differ."""
        t = self._transform(tunnel)
        for offer in read_offers(m.get(SA) or b""):
            have = set(offer.transforms)
            if offer.protocol == 3 and (ENCRYPTION, AES_CBC, t.bits) in have and len(offer.spi) == 4 \
                    and (INTEGRITY, HASHES[t.hash].integrity, 0) in have:
                return int.from_bytes(offer.spi, "big")
        return 0

    def _add_child(self, sa: Sa, ours: int, theirs: int, nonces: bytes, began: bool) -> Child:
        t = self._transform(sa.tunnel)
        size = 2 * (t.bits // 8 + HASHES[t.hash].key)
        child = Child(sa, sa.tunnel, t, ours, theirs, prf_plus(sa.keys[0], nonces, size, sa.chosen[1]), began,
                      self.device.clock.now, self.settings.ipsec[sa.tunnel.protection].life)
        sa.children.append(child)
        return child

    def _ready(self, sa: Sa) -> None:
        sa.state = "READY"
        for old in [s for s in self.sas if s is not sa and s.tunnel is sa.tunnel]:
            old.stop()
            self.sas.remove(old)
        self.failures.pop(sa.tunnel, None)
        self.device.emit("vpn.up", interface=sa.tunnel.name, peer=sa.peer, port=sa.port, identity=sa.identity)
        sa.tunnel.check()

    def _asked(self, sa: Sa, m: IkeMessage) -> None:
        if m.exchange == AUTHENTICATE and sa.state == "INIT":
            self._check(sa, m)
        elif sa.state != "READY":
            return
        elif m.exchange == CHILD:
            theirs, nonce = self._suits(sa.tunnel, m), m.get(NONCE)
            if not theirs or not nonce:
                self._answer(sa, m, [notice(NO_PROPOSAL)])
                return
            ours, extra = self._child_offer(sa.tunnel)
            mine = self.device.clock.random.randbytes(32)
            swapped = [(TS_I, extra[-1][1]), (TS_R, extra[-2][1])]
            self._answer(sa, m, [*extra[:-2], (NONCE, mine), *swapped])
            self._add_child(sa, ours, theirs, nonce + mine, False)
        elif m.exchange == INFORM:
            gone = m.get(DELETE)
            self._answer(sa, m, [])
            if gone and gone[0] == 1:
                self.drop(sa, "the other end closed it", tell=False)
            elif gone and gone[0] == 3:
                numbers = {int.from_bytes(gone[i:i + 4], "big") for i in range(4, len(gone), 4)}
                for child in [c for c in sa.children if c.theirs in numbers]:
                    self._forget(child)

    def _check(self, sa: Sa, m: IkeMessage) -> None:
        name, proof = m.get(ID_I), m.get(AUTH)
        if name is None or proof is None:
            return
        sa.identity = read_identity(name)
        profile = next((p for p in self.settings.profiles.values() if p.suits(sa.identity)
                        and p.remote_auth and p.local_auth), None)
        key = self._key(profile, sa.peer) if profile else None
        good = key is not None and hmac.compare_digest(proof[4:], sa.proof(True, name, key))
        tunnel = next((t for t in self._tunnels() if t.destination == sa.peer and t.source_ip == sa.local
                       and t.base_line and self.settings.ipsec.get(t.protection) and not self.problem(t)
                       and self.settings.ipsec[t.protection].ike == profile.name), None) if good else None
        if not tunnel:
            why = "nobody here knows them" if not key else "wrong key" if not good else "no tunnel leads there"
            self._answer(sa, m, [notice(FAILED)])
            self.device.emit("vpn.refused", peer=sa.peer, reason=why)
            self.device.clock.after(5.0, lambda: sa in self.sas and sa.state != "READY" and self.sas.remove(sa),
                                    background=True)
            return
        sa.tunnel, sa.profile = tunnel, profile
        mine = identity(profile.local or sa.local)
        answer = [(ID_R, mine), (AUTH, b"\x02\0\0\0" + sa.proof(False, mine, key))]
        theirs = self._suits(tunnel, m)
        if not theirs:
            self._answer(sa, m, [*answer, notice(NO_PROPOSAL)])
            self.device.emit("vpn.refused", peer=sa.peer, reason="different transform sets")
            self.drop(sa, "different transform sets", tell=False)
            return
        ours, extra = self._child_offer(tunnel)
        self._answer(sa, m, [*answer, *extra[:-2], (TS_I, extra[-1][1]), (TS_R, extra[-2][1])])
        self._add_child(sa, ours, theirs, sa.nonces[0] + sa.nonces[1], False)
        self._ready(sa)

    def _accepted(self, sa: Sa, m: IkeMessage, spi: int) -> None:
        name, proof, key = m.get(ID_R), m.get(AUTH), self._key(sa.profile, sa.peer)
        if FAILED in m.notices() or name is None or proof is None:
            self.drop(sa, "the other end refused our key or name", tell=False)
            return
        sa.identity = read_identity(name)
        if not sa.profile.suits(sa.identity) or not hmac.compare_digest(proof[4:], sa.proof(False, name, key or "")):
            self.drop(sa, "the other end is not who we expected")
            return
        theirs = self._suits(sa.tunnel, m) if m.get(SA) else 0
        if not theirs:
            self.drop(sa, "different transform sets", tell=False)
            return
        self._add_child(sa, spi, theirs, sa.nonces[0] + sa.nonces[1], True)
        self._ready(sa)

    # --- later ------------------------------------------------------------------------------------
    def _renew(self, sa: Sa, old: Child) -> None:
        spi, extra = self._child_offer(sa.tunnel)
        nonce = self.device.clock.random.randbytes(32)

        def done(m: IkeMessage) -> None:
            theirs, other = self._suits(sa.tunnel, m) if m.get(SA) else 0, m.get(NONCE)
            if not theirs or not other:
                self.drop(sa, "the other end did not renew the keys")
                return
            self._add_child(sa, spi, theirs, nonce + other, True)
            self.device.emit("vpn.rekeyed", interface=sa.tunnel.name, peer=sa.peer)
            sa.request(INFORM, [(DELETE, b"\x03\x04\0\x01" + old.ours.to_bytes(4, "big"))],
                       lambda _: self._forget(old))
        sa.request(CHILD, [notice(REKEY, b"", 3, old.ours.to_bytes(4, "big")), *extra[:-2], (NONCE, nonce),
                           *extra[-2:]], done)

    def _forget(self, child: Child) -> None:
        if child in child.sa.children:
            child.sa.children.remove(child)
            if not child.sa.children:
                child.tunnel.check()

    def close(self, sa: Sa) -> None:
        """Say goodbye and forget it. A tunnel that is still wanted starts again at once."""
        self.drop(sa, "closed", pause=0.0)

    def drop(self, sa: Sa, reason: str, tell: bool = True, pause: float = PAUSE) -> None:
        if sa not in self.sas:
            return
        self.sas.remove(sa)
        sa.stop()
        ready, sa.state = sa.state == "READY", "GONE"
        if tell and ready:
            sa.put(sa.seal(INFORM, sa.next_out, [(DELETE, b"\x01\0\0\0")], False))
        if sa.tunnel:
            self.failures[sa.tunnel] = reason
            self._pauses[sa.tunnel] = self.device.clock.now + pause
            if ready:
                self.device.emit("vpn.down", interface=sa.tunnel.name, peer=sa.peer, port=sa.port,
                                 identity=sa.identity, reason=reason)
                sa.tunnel.check()
            elif sa.began:
                self.device.emit("vpn.failed", interface=sa.tunnel.name, peer=sa.peer, reason=reason)

    def clear(self) -> None:
        for sa in list(self.sas):
            self.close(sa)

    def reset(self) -> None:
        """The power went off."""
        for sa in self.sas:
            sa.stop()
        self.sas, self.failures, self._pauses = [], {}, {}
        for socket in self._sockets.values():
            socket.close()
        self._sockets = {}
        if self._tick:
            self._tick.cancel()
            self._tick = None

    # --- traffic ------------------------------------------------------------------------------------
    def protect(self, tunnel: "Tunnel", following: int, data: bytes, dscp: int = 0) -> bool:
        """Send something through a tunnel, hidden. False when there are no keys yet."""
        child = self.child_for(tunnel)
        if not child:
            return False
        sa = child.sa
        if following == GRE and not child.transform.transport:
            following, data = IP_IN_IP, IPv4(sa.local, sa.peer, GRE, data, 255).encode()
        raw = child.hide(following, data, self.device.clock.random.randbytes(16))
        if sa.natted:
            self._send(sa.via, raw, sa.peer, sa.port, sa.local)
        else:
            self.device.stack.send(ESP, raw, sa.peer, src=sa.local, ttl=255, dscp=dscp)
        return True

    def _traffic(self, raw: bytes, seen: "tuple[IPv4Address, int] | None" = None) -> None:
        try:
            spi = EspPacket.decode(raw).spi
            child = next((c for sa in self.sas for c in sa.children if c.ours == spi), None)
            found = child.open(raw) if child else "keys that are not known here"
            if isinstance(found, str):
                self.device.stack.drop(f"IPsec: {found}")
                return
            sa, (following, data) = child.sa, found
            sa.heard = self.device.clock.now
            if seen and sa.natted and not sa.we_are_hidden:
                sa.port = seen[1]
            if child.tunnel.mode == "gre" and following == IP_IN_IP:
                inner = IPv4.decode(data)
                following, data = inner.proto, inner.payload
            child.tunnel.unhidden(following, data)
        except PacketDecodeError as exc:
            self.device.stack.drop(str(exc))


def simple_tunnel(name: str, *, source: str, peer: str, key: str, address: str) -> str:
    """The configuration of a VPN tunnel with sensible settings, for ``Router.vpn``."""
    from .addresses import to_host_interface, to_ip
    if not key or any(c.isspace() for c in key):
        raise ConfigurationError("A VPN needs a key without spaces")
    to_ip(peer)
    inner, tag = to_host_interface(address), name.replace(" ", "").upper()
    return f"""
        crypto ikev2 proposal SIMPLE
         encryption aes-cbc-256
         integrity sha256
         group 14
        crypto ikev2 policy SIMPLE
         proposal SIMPLE
        crypto ikev2 keyring {tag}
         peer PEER
          address {peer}
          pre-shared-key {key}
        crypto ikev2 profile {tag}
         match identity remote address 0.0.0.0
         authentication remote pre-share
         authentication local pre-share
         keyring local {tag}
         dpd 10 2 periodic
        crypto ipsec transform-set SIMPLE esp-aes 256 esp-sha256-hmac
         mode tunnel
        crypto ipsec profile {tag}
         set transform-set SIMPLE
         set ikev2-profile {tag}
        interface {name}
         ip address {inner.ip} {inner.netmask}
         ip tcp adjust-mss 1360
         tunnel source {source}
         tunnel destination {peer}
         tunnel mode ipsec ipv4
         tunnel protection ipsec profile {tag}"""
