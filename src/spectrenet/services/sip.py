"""The part of SIP (RFC 3261) that phones and call servers share: reliable messages over UDP, and calls."""
from __future__ import annotations

from ipaddress import IPv4Address, IPv6Address
from typing import TYPE_CHECKING, Callable

from ..addresses import IP, UNSPECIFIED, UNSPECIFIED6, in_url
from ..clock import Timer
from ..errors import SpectreError
from ..packets.sip import SIP_PORT, SipMessage, user_of
from ..qos import SIGNALLING

if TYPE_CHECKING:
    from ..devices import Device

FIRST_RETRY, SLOWEST_RETRY, GIVE_UP = 0.5, 4.0, 32.0  # the RFC's T1, T2 and 64 x T1, in seconds
REASONS = {100: "Trying", 180: "Ringing", 200: "OK", 400: "Bad Request", 403: "Forbidden", 404: "Not Found",
           405: "Method Not Allowed",
           480: "Temporarily Unavailable", 481: "Call Leg/Transaction Does Not Exist", 486: "Busy Here",
           487: "Request Terminated", 488: "Not Acceptable Here", 603: "Decline"}


class _Request:
    """A request on its way, sent again and again until somebody answers."""

    def __init__(self, message: SipMessage, to: tuple[IP, int],
                 answered: "Callable[[SipMessage | None], None]") -> None:
        self.message, self.to, self.answered = message, to, answered
        self.wait = FIRST_RETRY
        self.started = 0.0
        self.timer: Timer | None = None


class Endpoint:
    """One end of SIP on a device. ``on_invite`` gets new calls, ``on_register`` gets REGISTER requests."""

    def __init__(self, device: "Device", address: IPv4Address | None = None, port: int = SIP_PORT) -> None:
        self.device, self.address, self.port = device, address, port
        self.address6: IPv6Address | None = None  # the same for calls over IPv6
        self.legs: dict[str, Leg] = {}
        self.on_invite: "Callable[[Leg], None] | None" = None
        self.on_register: "Callable[[SipMessage, IP, int], None] | None" = None
        self._requests: dict[tuple[str, str], _Request] = {}
        self._answers: dict[tuple[str, str], tuple[float, SipMessage | None]] = {}
        self._unconfirmed: dict[str, Timer] = {}  # by call: final answers that still need an ACK
        self._socket = device.stack.udp_open(port, self._receive)

    def close(self) -> None:
        self.reset()
        self._socket.close()

    def reset(self) -> None:
        """Forget everything without telling anyone, as in a power cut."""
        for request in self._requests.values():
            if request.timer:
                request.timer.cancel()
        self._requests.clear()
        self._answers.clear()
        for timer in self._unconfirmed.values():
            timer.cancel()
        self._unconfirmed.clear()
        for leg in list(self.legs.values()):
            leg.drop()

    def new_id(self) -> str:
        return f"{self.device.clock.random.getrandbits(48):012x}"

    def _chosen(self, to: IP) -> "IP | None":
        return self.address if to.version == 4 else self.address6

    def source(self, to: IP) -> IP:
        """The address to call ``to`` from."""
        try:
            return self._chosen(to) or self.device.stack.source_for(to)
        except SpectreError:
            return UNSPECIFIED if to.version == 4 else UNSPECIFIED6

    def send(self, message: SipMessage, to: tuple[IP, int]) -> None:
        try:
            self._socket.send(message.encode(), *to, src=self._chosen(to[0]), dscp=SIGNALLING)
        except SpectreError:
            pass  # no way out just now; the message is sent again soon

    # --- requests ----------------------------------------------------------
    def request(self, message: SipMessage, to: tuple[IP, int],
                answered: "Callable[[SipMessage | None], None]") -> None:
        """Send a request until it is answered. ``answered`` gets every response, or None when nobody replied."""
        request = _Request(message, to, answered)
        request.started = self.device.clock.now
        self._requests[message.parameter("Via", "branch"), message.method] = request
        self._try(request)

    def forget(self, message: SipMessage) -> None:
        self._requests.pop((message.parameter("Via", "branch"), message.method), None)

    def _try(self, request: _Request) -> None:
        clock, message = self.device.clock, request.message
        if clock.now - request.started >= GIVE_UP:
            self.forget(message)
            request.answered(None)
            return
        request.timer = clock.after(request.wait, self._try, request)
        request.wait = min(request.wait * 2, SLOWEST_RETRY)
        self.send(message, request.to)

    def _response(self, message: SipMessage) -> None:
        key = message.parameter("Via", "branch"), message.sequence[1]
        request = self._requests.get(key)
        if not request:
            return
        if request.timer:
            request.timer.cancel()
        if message.status >= 200:
            del self._requests[key]
            if key[1] == "INVITE" and message.status >= 300:  # a refusal gets its ACK straight away
                ack = SipMessage(request.message.start.replace("INVITE", "ACK", 1), request.message.headers)
                ack = ack.with_header("To", message.get("To")).with_header("CSeq", f"{message.sequence[0]} ACK")
                self.send(ack, request.to)
        request.answered(message)

    # --- answers -----------------------------------------------------------
    def respond(self, request: SipMessage, to: tuple[IP, int], status: int, *,
                extra: tuple[tuple[str, str], ...] = (), body: str = "", tag: str = "") -> None:
        said_to = request.get("To")
        if tag and ";tag=" not in said_to:
            said_to += f";tag={tag}"
        kept = tuple((n, request.get(n)) for n in ("Via", "From", "Call-ID", "CSeq"))
        answer = SipMessage(f"SIP/2.0 {status} {REASONS[status]}", (*kept, ("To", said_to), *extra), body)
        self._answers[request.parameter("Via", "branch"), request.method] = self.device.clock.now, answer
        self.send(answer, to)
        if request.method == "INVITE" and status >= 200:
            self._until_confirmed(request.get("Call-ID"), answer, to, FIRST_RETRY, self.device.clock.now + GIVE_UP)

    def _until_confirmed(self, call: str, answer: SipMessage, to: tuple[IP, int], wait: float,
                         end: float) -> None:
        """The caller must hear how it ended, so repeat the final answer until its ACK is here."""
        self._unconfirmed[call] = self.device.clock.after(wait, self._repeat, call, answer, to, wait, end)

    def _repeat(self, call: str, answer: SipMessage, to: tuple[IP, int], wait: float, end: float) -> None:
        del self._unconfirmed[call]
        if self.device.clock.now < end:
            self.send(answer, to)
            self._until_confirmed(call, answer, to, min(wait * 2, SLOWEST_RETRY), end)
        elif call in self.legs:
            self.legs[call].hang_up()

    def _receive(self, data: bytes, src: IP, sport: int, _iface: object) -> None:
        try:
            message = SipMessage.decode(data)
        except SpectreError:
            return
        if message.status:
            self._response(message)
            return
        now, key = self.device.clock.now, (message.parameter("Via", "branch"), message.method)
        self._answers = {k: a for k, a in self._answers.items() if now - a[0] < GIVE_UP}
        if key in self._answers:  # a repeat: our answer got lost, or is not ready yet
            if self._answers[key][1]:
                self.send(self._answers[key][1], (src, sport))
            return
        self._answers[key] = now, None
        leg, where = self.legs.get(message.get("Call-ID")), (src, sport)
        if message.method == "INVITE" and leg is None and self.on_invite:
            leg = Leg(self, where, user_of(message.get("To")), user_of(message.get("From")))
            leg.offered(message)
            self.respond(message, where, 100)
            self.on_invite(leg)
        elif message.method == "REGISTER" and self.on_register:
            self.on_register(message, src, sport)
        elif message.method == "OPTIONS":
            self.respond(message, where, 200 if leg or not message.parameter("To", "tag") else 481)
        elif message.method == "ACK":
            timer = self._unconfirmed.pop(message.get("Call-ID"), None)
            if timer:
                timer.cancel()
        elif leg and message.method in ("BYE", "CANCEL"):
            self.respond(message, where, 200)
            leg.ended_by_peer(message.method)
        else:
            self.respond(message, where, 481 if message.method in ("BYE", "CANCEL") else 405)


class Leg:
    """One call between two SIP devices, seen from one of them.

    ``state`` goes from "calling" or "offered" through "ringing" to "up" and "over".
    """

    def __init__(self, endpoint: Endpoint, peer: tuple[IP, int], ours: str, theirs: str) -> None:
        self.endpoint, self.peer, self.ours, self.theirs = endpoint, peer, ours, theirs
        self.state = "calling"
        self.outgoing = True
        self.call_id = f"{endpoint.new_id()}@{in_url(endpoint.source(peer[0]))}"
        self.started: float | None = None
        self.remote_sdp = ""
        self.on_ringing: Callable[[], None] = lambda: None
        self.on_answer: Callable[[str], None] = lambda sdp: None
        self.on_over: Callable[[str], None] = lambda why: None
        self._tag, self._their_tag = endpoint.new_id(), ""
        self._sequence, self._invite = 0, SipMessage("")
        self._heard = self._cancelled = self._hang_up_early = False
        endpoint.legs[self.call_id] = self

    # --- calling somebody --------------------------------------------------
    def _make(self, method: str, body: str = "") -> SipMessage:
        here, there = in_url(self.endpoint.source(self.peer[0])), in_url(self.peer[0])
        self._sequence += method != "CANCEL"
        # an answered call turns the names round: whoever hangs up is "From"
        to = f"<sip:{self.theirs}@{there}>" + (f";tag={self._their_tag}" if self._their_tag else "")
        headers = [("Via", f"SIP/2.0/UDP {here}:{self.endpoint.port};branch=z9hG4bK{self.endpoint.new_id()}"),
                   ("Max-Forwards", "70"), ("From", f"<sip:{self.ours}@{here}>;tag={self._tag}"), ("To", to),
                   ("Call-ID", self.call_id), ("CSeq", f"{self._sequence} {method}"),
                   ("Contact", f"<sip:{self.ours}@{here}:{self.endpoint.port}>")]
        if body:
            headers.append(("Content-Type", "application/sdp"))
        return SipMessage(f"{method} sip:{self.theirs}@{there} SIP/2.0", tuple(headers), body)

    def invite(self, sdp: str) -> None:
        self._invite = self._make("INVITE", sdp)
        self.endpoint.request(self._invite, self.peer, self._answered)

    def _answered(self, message: SipMessage | None) -> None:
        if message is None:
            self._over("the call server did not answer")
        elif message.status < 200:
            self._heard = True
            if self._hang_up_early:
                self._cancel()
            elif message.status == 180 and self.state == "calling":
                self.state = "ringing"
                self.on_ringing()
        elif message.status == 200:
            self._their_tag = message.parameter("To", "tag")
            self.remote_sdp = message.body
            self._acknowledge()
            if self._hang_up_early:  # answered just as we gave up
                self._bye()
            elif self.state != "up":
                self._up()
                self.on_answer(message.body)
        elif message.status >= 300:
            self._over({404: "no such number", 480: "the phone is not connected", 486: "busy",
                        487: "nobody answered", 603: "refused"}.get(message.status, message.reason.lower()))

    def _acknowledge(self) -> None:
        self._sequence -= 1  # an ACK repeats the number of its INVITE
        self.endpoint.send(self._make("ACK"), self.peer)

    def _cancel(self) -> None:
        if self._cancelled:
            return
        self._cancelled = True
        cancel = self._make("CANCEL").with_header("Via", self._invite.get("Via"))
        self.endpoint.request(cancel, self.peer, self._cancel_heard)

    def _cancel_heard(self, _answer: SipMessage | None) -> None:
        self._over("nobody answered")
        # the refusal of the INVITE itself usually follows at once, but it may have been lost
        self.endpoint.device.clock.after(GIVE_UP, self.endpoint.forget, self._invite, background=True)

    def check(self) -> None:
        """Ask the other side whether it still knows this call. It ends if not."""
        def heard(answer: SipMessage | None) -> None:
            if answer is None or answer.status == 481:
                self._over("the other side forgot the call")
        if self.state == "up":
            self.endpoint.request(self._make("OPTIONS"), self.peer, heard)

    # --- being called ------------------------------------------------------
    def offered(self, invite: SipMessage) -> None:
        """Take over the details of a call that somebody else started."""
        del self.endpoint.legs[self.call_id]
        self.call_id, self.state, self.outgoing = invite.get("Call-ID"), "offered", False
        self.endpoint.legs[self.call_id] = self
        self._invite, self._their_tag, self.remote_sdp = invite, invite.parameter("From", "tag"), invite.body

    def ring(self) -> None:
        if self.state == "offered":
            self.state = "ringing"
            self.endpoint.respond(self._invite, self.peer, 180, tag=self._tag)

    def answer(self, sdp: str) -> None:
        if self.state not in ("offered", "ringing"):
            return
        here = in_url(self.endpoint.source(self.peer[0]))
        extra = ("Contact", f"<sip:{self.ours}@{here}:{self.endpoint.port}>"), ("Content-Type", "application/sdp")
        self.endpoint.respond(self._invite, self.peer, 200, extra=extra, body=sdp, tag=self._tag)
        self._up()

    def reject(self, status: int) -> None:
        self.endpoint.respond(self._invite, self.peer, status, tag=self._tag)
        self._over(REASONS[status].lower())

    # --- the end -----------------------------------------------------------
    def _up(self) -> None:
        self.state, self.started = "up", self.endpoint.device.clock.now

    def hang_up(self) -> None:
        if self.state == "up":
            self._bye()
        elif self.outgoing and self.state in ("calling", "ringing"):
            self._hang_up_early = True
            if self._heard:  # a request that nobody confirmed yet cannot be cancelled
                self._cancel()
        elif self.state in ("offered", "ringing"):
            self.reject(603)

    def _bye(self) -> None:
        self.endpoint.request(self._make("BYE"), self.peer, lambda _: None)
        self._over("hung up")

    def ended_by_peer(self, method: str) -> None:
        if method == "CANCEL":
            if self.state in ("offered", "ringing") and not self.outgoing:
                self.endpoint.respond(self._invite, self.peer, 487, tag=self._tag)
                self._over("the caller gave up")
        else:
            self._over("the other side hung up")

    def _over(self, why: str) -> None:
        if self.state != "over":
            self.drop()
            self.on_over(why)

    def drop(self) -> None:
        """Forget the call without telling anyone."""
        self.state = "over"
        self.endpoint.legs.pop(self.call_id, None)
