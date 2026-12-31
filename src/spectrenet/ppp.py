"""Point-to-point connections: two ends agree on terms, prove who they are and hand out an address (RFC 1661)."""
from __future__ import annotations

from hashlib import md5
from ipaddress import IPv4Address
from typing import TYPE_CHECKING, Any, Callable

from .addresses import Mac
from .clock import Timer
from .errors import PacketDecodeError
from .interfaces import Interface
from .packets import ETH_IPV4
from .packets.ppp import (ACK, ADDRESS, AUTH, CHALLENGE, CHAP, DNS1, DNS2, ECHO, ECHO_REPLY, FAILURE, IP, IPCP, LCP,
                          MAGIC, MRU, NAK, PAP, PAP_ACK, PAP_NAK, PAP_REQUEST, REJECT, REQUEST, RESPONSE, SUCCESS,
                          TERMINATE, TERMINATED, UNKNOWN_PROTOCOL, Control, read_options, read_pair, write_options)

if TYPE_CHECKING:
    from .devices import Device

RETRY, TRIES = 3.0, 10
KEEPALIVE, MISSES = 10.0, 5
AUTHS = {"chap": CHAP.to_bytes(2, "big") + b"\x05", "pap": PAP.to_bytes(2, "big")}


class Terms:
    """What one end wants of a connection. Interfaces fill this in from their settings."""

    def __init__(self) -> None:
        self.mtu = 1500
        self.ask_for: tuple[str, ...] = ()  # "chap" and "pap", in order: how the other end must sign in
        self.user, self.password = "", ""  # how we sign in
        self.accounts: Callable[[str], str | None] = lambda name: None  # the password of a user, to check
        self.address: IPv4Address | None = None  # our own, or None to be given one
        self.offer: Callable[[str], IPv4Address | None] = lambda user: None  # an address for the other end
        self.dns: tuple[IPv4Address, ...] = ()  # name servers for the other end
        self.want_dns = False


class _Talk:
    """Two ends asking each other to agree to a list of options, for LCP or IPCP."""

    def __init__(self, session: "Session", protocol: int, wish: "Callable[[], dict[int, bytes]]",
                 judge: "Callable[[dict[int, bytes]], tuple[int, dict[int, bytes]]]",
                 learn: "Callable[[dict[int, bytes]], None]", opened: Callable[[], None]) -> None:
        self.session, self.protocol = session, protocol
        self.wish, self.judge, self.learn, self.opened = wish, judge, learn, opened
        self.refused: set[int] = set()  # options the other end does not know
        self.ours = self.theirs = False  # who has agreed to what
        self.ident = self.tries = 0
        self.timer: Timer | None = None

    @property
    def open(self) -> bool:
        return self.ours and self.theirs

    def start(self) -> None:
        self.stop()
        self.ask()

    def stop(self) -> None:
        self.ours = self.theirs = False
        self.tries = 0
        if self.timer:
            self.timer.cancel()
            self.timer = None

    def ask(self) -> None:
        self.timer = None
        self.tries += 1
        if self.tries > TRIES:
            self.session.close("the other end does not answer")
            return
        self.ident = self.ident % 255 + 1
        options = {k: v for k, v in self.wish().items() if k not in self.refused}
        self.timer = self.session.clock.after(RETRY, self.ask, background=True)
        self.session.send(self.protocol, Control(REQUEST, self.ident, write_options(options)).encode())

    def receive(self, message: Control) -> None:
        if message.code == REQUEST:
            again = self.open
            if again:  # the other end starts over
                self.stop()
            code, options = self.judge(read_options(message.data))
            self.theirs = code == ACK
            data = message.data if code == ACK else write_options(options)
            self.session.send(self.protocol, Control(code, message.ident, data).encode())
            if again or self.timer is None and not self.ours:
                self.ask()
        elif message.ident != self.ident or self.ours or message.code not in (ACK, NAK, REJECT):
            return
        else:
            if self.timer:
                self.timer.cancel()
                self.timer = None
            if message.code == ACK:
                self.ours = True
            else:
                options = read_options(message.data)
                if message.code == REJECT:
                    self.refused |= options.keys()
                else:
                    self.learn(options)
                self.ask()
                return
        if self.open:
            self.opened()


class Session:
    """One connection. ``transmit(protocol, data)`` puts a message on the wire."""

    def __init__(self, device: "Device", terms: Terms, transmit: Callable[[int, bytes], None],
                 changed: Callable[[bool, str], None], deliver: Callable[[bytes], None]) -> None:
        self.device, self.terms, self.send = device, terms, transmit
        self.changed, self.deliver = changed, deliver
        self.up = False
        self.reason = ""
        self.user = ""  # who signed in here
        self.address: IPv4Address | None = terms.address
        self.peer: IPv4Address | None = None
        self.given_dns: list[IPv4Address] = []
        self._magic = b""
        self._want: tuple[str, ...] = terms.ask_for
        self._asked = ""  # how we have to sign in: "chap" or "pap"
        self._proved = self._accepted = False
        self._dns: dict[int, bytes] = {}
        self._challenge, self._ident, self._missed, self._tries = b"", 0, 0, 0
        self._timer: Timer | None = None
        self.lcp = _Talk(self, LCP, self._lcp_wish, self._lcp_judge, self._lcp_learn, self._sign_in)
        self.ipcp = _Talk(self, IPCP, self._ip_wish, self._ip_judge, self._ip_learn, self._open)

    @property
    def clock(self) -> Any:
        return self.device.clock

    def start(self) -> None:
        self._magic = self.clock.random.randbytes(4)
        self.lcp.start()

    def _cancel(self) -> None:
        if self._timer:
            self._timer.cancel()
            self._timer = None

    def _down(self, reason: str) -> None:
        self._cancel()
        self.ipcp.stop()
        self._proved = self._accepted = False
        if self.up:
            self.up, self.reason = False, reason
            self.changed(False, reason)

    def close(self, reason: str, tell: bool = True) -> None:
        """End it. ``changed`` is called even if it never came up, so that the owner can try again."""
        was, self.reason = self.up, reason
        if tell and self.lcp.theirs:
            self.send(LCP, Control(TERMINATE, self.lcp.ident + 1 & 255, reason.encode()[:60]).encode())
        self._down(reason)
        self.lcp.stop()
        if not was:
            self.changed(False, reason)

    # --- the terms (LCP) -----------------------------------------------------------------
    def _lcp_wish(self) -> "dict[int, bytes]":
        out = {MRU: self.terms.mtu.to_bytes(2, "big")} if self.terms.mtu != 1500 else {}
        if self._want:
            out[AUTH] = AUTHS[self._want[0]]
        return {**out, MAGIC: self._magic}

    def _lcp_judge(self, options: "dict[int, bytes]") -> "tuple[int, dict[int, bytes]]":
        self._down("the other end starts over")
        unknown = {k: v for k, v in options.items() if k not in (MRU, AUTH, MAGIC)}
        if unknown:
            return REJECT, unknown
        self._asked = ""
        if AUTH in options:
            how = next((name for name, code in AUTHS.items() if code == options[AUTH]), "")
            if not how:
                return NAK, {AUTH: AUTHS["chap"]}
            self._asked = how
        return ACK, options

    def _lcp_learn(self, options: "dict[int, bytes]") -> None:
        how = next((name for name, code in AUTHS.items() if code == options.get(AUTH)), "")
        if how in self.terms.ask_for:
            self._want = (how,)
        if MAGIC in options:
            self._magic = self.clock.random.randbytes(4)

    # --- who are you (CHAP and PAP) --------------------------------------------------------
    def _sign_in(self) -> None:
        self._missed = self._tries = 0
        self._proved, self._accepted = not self._want, not self._asked
        self._ask_again()
        self._ready()

    def _ask_again(self) -> None:
        """Send the first move of each sign-in, until it is answered."""
        self._timer = None
        if self._proved and self._accepted:
            return
        self._tries += 1
        if self._tries > TRIES:
            self.close("the other end does not sign in")
            return
        self._timer = self.clock.after(RETRY, self._ask_again, background=True)
        if not self._proved and self._want[0] == "chap":
            self._ident, self._challenge = self._ident + 1 & 255, self.clock.random.randbytes(16)
            self.send(CHAP, Control(CHALLENGE, self._ident,
                                    b"\x10" + self._challenge + self.device.hostname.encode()).encode())
        if not self._accepted and self._asked == "pap":
            user, password = self.terms.user.encode(), self.terms.password.encode()
            self.send(PAP, Control(PAP_REQUEST, self._ident, bytes([len(user)]) + user + bytes([len(password)])
                                   + password).encode())

    def _chap(self, m: Control) -> None:
        if m.code == CHALLENGE and self._asked == "chap":
            value, name = read_pair(m.data)
            user = self.terms.user or self.device.hostname
            password = self.terms.password or self.terms.accounts(name.decode("latin-1")) or ""
            proof = md5(bytes([m.ident]) + password.encode() + value).digest()
            self.send(CHAP, Control(RESPONSE, m.ident, b"\x10" + proof + user.encode()).encode())
        elif m.code == RESPONSE and self._want[:1] == ("chap",) and m.ident == self._ident and not self._proved:
            value, name = read_pair(m.data)
            user = name.decode("latin-1")
            password = self.terms.accounts(user)
            good = password is not None and value == md5(bytes([m.ident]) + password.encode()
                                                        + self._challenge).digest()
            self._judged(CHAP, SUCCESS if good else FAILURE, m.ident, good, user)
        elif m.code in (SUCCESS, FAILURE) and self._asked == "chap":
            self._told(m.code == SUCCESS)

    def _pap(self, m: Control) -> None:
        if m.code == PAP_REQUEST and self._want[:1] == ("pap",):
            name, rest = read_pair(m.data)
            password, user = read_pair(rest)[0], name.decode("latin-1")
            good = self.terms.accounts(user) == password.decode("latin-1")
            self._judged(PAP, PAP_ACK if good else PAP_NAK, m.ident, good, user)
        elif m.code in (PAP_ACK, PAP_NAK) and self._asked == "pap":
            self._told(m.code == PAP_ACK)

    def _judged(self, protocol: int, code: int, ident: int, good: bool, user: str) -> None:
        text = b"" if good else b"Authentication failed"
        self.send(protocol, Control(code, ident, text if protocol == CHAP else bytes([len(text)]) + text).encode())
        if good:
            self.user, self._proved = user, True
            self._ready()
        else:
            self.device.emit("ppp.refused", user=user)
            self.close("wrong name or password")

    def _told(self, good: bool) -> None:
        if good:
            self._accepted = True
            self._ready()
        else:
            self.close("our name or password was refused")

    def _ready(self) -> None:
        if self._proved and self._accepted and self.lcp.open:
            self._cancel()
            self._timer = self.clock.after(KEEPALIVE, self._keepalive, background=True)
            if not self.ipcp.theirs and not self.ipcp.ours:
                self.ipcp.start()

    # --- the address (IPCP) ------------------------------------------------------------------
    def _ip_wish(self) -> "dict[int, bytes]":
        out = {ADDRESS: (self.address or IPv4Address(0)).packed}
        if self.terms.want_dns:
            out |= {DNS1: bytes(4), DNS2: bytes(4)} | self._dns
        return out

    def _ip_judge(self, options: "dict[int, bytes]") -> "tuple[int, dict[int, bytes]]":
        unknown = {k: v for k, v in options.items() if k not in (ADDRESS, DNS1, DNS2) or len(v) != 4}
        dns = dict(zip((DNS1, DNS2), (*(ip.packed for ip in self.terms.dns), *[b""] * 2)))
        unknown |= {k: v for k, v in options.items() if k in dns and not dns[k]}
        if unknown:
            return REJECT, unknown
        change = {k: v for k, v in dns.items() if k in options and options[k] != v}
        theirs = IPv4Address(options.get(ADDRESS, bytes(4)))
        given = self.terms.offer(self.user)
        if given and theirs != given:
            change[ADDRESS] = given.packed
        elif not given and not int(theirs):
            return REJECT, {ADDRESS: options.get(ADDRESS, bytes(4))}
        if change:
            return NAK, change
        self.peer = theirs
        return ACK, options

    def _ip_learn(self, options: "dict[int, bytes]") -> None:
        if len(options.get(ADDRESS, b"")) == 4 and self.terms.address is None:
            self.address = IPv4Address(options[ADDRESS])
        self._dns |= {k: v for k, v in options.items() if k in (DNS1, DNS2) and len(v) == 4}

    def _open(self) -> None:
        if not self.address:
            self.close("the other end gave no address")
            return
        self.given_dns = [IPv4Address(v) for k, v in sorted(self._dns.items()) if any(v) and k not in self.ipcp.refused]
        if not self.up:
            self.up = True
            self.changed(True, "")

    # --- traffic ------------------------------------------------------------------------------
    def _keepalive(self) -> None:
        self._missed += 1
        if self._missed > MISSES:
            self.close("the other end went silent", tell=False)
            return
        self._timer = self.clock.after(KEEPALIVE, self._keepalive, background=True)
        self.send(LCP, Control(ECHO, self._missed, self._magic).encode())

    def receive(self, protocol: int, data: bytes) -> None:
        if protocol == IP:
            if self.up:
                self.deliver(data)
            return
        if protocol not in (LCP, IPCP, CHAP, PAP):
            if self.lcp.open:
                self.send(LCP, Control(UNKNOWN_PROTOCOL, self.lcp.ident + 1 & 255,
                                       protocol.to_bytes(2, "big") + data[:60]).encode())
            return
        message = Control.decode(data)
        if protocol == LCP:
            if message.code == ECHO and self.lcp.open:
                self.send(LCP, Control(ECHO_REPLY, message.ident, self._magic + message.data[4:]).encode())
            elif message.code == ECHO_REPLY:
                self._missed = 0
            elif message.code == TERMINATE:
                self.send(LCP, Control(TERMINATED, message.ident).encode())
                self.close(message.data.decode("latin-1") or "the other end hung up", tell=False)
            elif message.code <= REJECT:
                self.lcp.receive(message)
        elif not self.lcp.open:
            return
        elif protocol == CHAP:
            self._chap(message)
        elif protocol == PAP:
            self._pap(message)
        elif self._proved and self._accepted:
            self.ipcp.receive(message)


class PppInterface(Interface):
    """An interface with one other device at its far end, reached through a PPP session."""

    point_to_point = True
    has_neighbours = False

    def __init__(self, device: "Device", name: str) -> None:
        super().__init__(device, name)
        self.session: Session | None = None
        self.negotiated = False  # "ip address negotiated": the other end decides
        self.unnumbered: Interface | None = None  # borrow the address of this one

    @property
    def ip(self) -> IPv4Address | None:
        return self.address.ip if self.address else self.unnumbered.ip if self.unnumbered else None

    @property
    def is_up(self) -> bool:
        return self.admin_up and self.device.powered and self.session is not None and self.session.up

    def send(self, dst: Mac, ethertype: int, payload: bytes, src: Mac | None = None) -> None:
        if not self.is_up or ethertype != ETH_IPV4:
            return
        self.counters["tx_packets"] += 1
        self.counters["tx_bytes"] += len(payload)
        self.session.send(IP, payload)

    def arrived(self, payload: bytes) -> None:
        self.counters["rx_packets"] += 1
        self.counters["rx_bytes"] += len(payload)
        if self.is_up:
            self.device.stack.receive(self, ETH_IPV4, payload, broadcast=False)

    def opened(self) -> None:
        """The session is up: take the address that was agreed on."""
        self.peer = self.session.peer
        if self.negotiated:
            self.device.stack.set_address(self, f"{self.session.address}/32")
        self.refresh()

    def closed(self) -> None:
        self.peer = None
        self.refresh()
        if self.negotiated and self.address:
            self.device.stack.set_address(self, None)


def ignore_damage(function: Callable[..., None]) -> Callable[..., None]:
    """Messages that make no sense are dropped, as on any real device."""
    def run(self: Any, *args: Any) -> None:
        try:
            function(self, *args)
        except PacketDecodeError as exc:
            self.device.stack.drop(str(exc))
    return run
