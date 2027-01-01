"""IP phones: a small switch with a PC behind it, power from the network cable, and calls."""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from .addresses import IP, Mac, in_url, to_any
from .appliances import Appliance
from .clock import Timer
from .discovery import Discovery
from .dot1x import EVERYBODY
from .errors import ConfigurationError, VoiceError
from .interfaces import Interface, Port
from .packets import DhcpMessage, Ethernet
from .packets.dhcp6 import Dhcp6Message
from .packets.dot11 import ETH_EAPOL
from .packets.eapol import LOGOFF, eapol
from .packets.sip import SipMessage, make_sdp, read_sdp
from .packets.stp import IEEE_MAC
from .services.sip import Endpoint, Leg
from .services.tftp import Fetch
from .services.voice import EXPIRES, Audio, Quality, check_number

if TYPE_CHECKING:
    from .packets.discovery import Introduction

AGAIN = 20.0  # seconds between attempts to find the call server
SILENCE = 30.0  # a phone ends a call after hearing nothing for this long


@dataclass(frozen=True)
class Call:
    """A finished call, from one phone's side. ``bool(call)`` is True when somebody answered and was heard."""

    number: str
    outgoing: bool
    answered: bool
    seconds: float
    ended: str
    heard: Quality

    def __bool__(self) -> bool:
        return self.answered and bool(self.heard)

    def __str__(self) -> str:
        way = "to" if self.outgoing else "from"
        if not self.answered:
            return f"Call {way} {self.number}: {self.ended}"
        return f"Call {way} {self.number}, {self.seconds:.1f} s, {self.ended}: {self.heard}"


class Phone(Appliance):
    """Plugs into a switch with "eth0" and passes a PC on "pc" through.

    It learns the voice VLAN from the switch, gets its address by DHCP, fetches its
    number from the call server that DHCP names (option 150), and registers. Give
    ``number`` and ``server`` to skip that. Without ``adapter`` it needs a PoE port.
    Somebody picks up ``answer_after`` seconds after it rings, or never if that is None.
    """

    kind = "phone"
    platform = "SIM-PHONE"
    power_class, watts = 2, 6.3
    dhcp_wait = 1.0

    def __init__(self, name: str, ip: str | None = "dhcp", gateway: str | None = None,
                 dns: "str | list[str] | None" = None, *, number: str = "", server: str | None = None,
                 adapter: bool = False, answer_after: float | None = 2.0, ip6: str | None = None,
                 gateway6: str | None = None) -> None:
        self.registered, self.leg, self._known = False, None, frozenset()
        super().__init__(name, ip, gateway, dns, ip6=ip6, gateway6=gateway6)
        if answer_after is not None and not 0 <= answer_after <= 3600:
            raise ConfigurationError("answer_after must be from 0 to 3600 seconds, or None")
        self.add_port("pc")
        self.discovery = Discovery(self, self.platform, ("host", "phone"), cdp=True, lldp=True)
        self.own_number = check_number(number) if number else ""
        self.own_server = to_any(server) if server else None
        self.answer_after = answer_after
        self.adapter = self.powered = adapter
        self.number, self.label, self.server = "", "", None
        self.calls: list[Call] = []
        self.leg: Leg | None
        self.audio: Audio | None = None
        self.trouble = ""
        self._fetch: Fetch | None = None
        self._timers: dict[str, Timer] = {}
        self._gave_up = False
        self._signed_in: "Mac | None" = None  # the PC behind it, if that talks to the switch about a login
        self.sip = Endpoint(self)
        self.sip.on_invite = self._ringing

    @property
    def options(self) -> dict[str, Any]:
        return {"number": self.own_number, "server": str(self.own_server) if self.own_server else None,
                "adapter": self.adapter, "answer_after": self.answer_after}

    @property
    def lan(self) -> Port:
        return self.ports[0]

    @property
    def voice_vlan(self) -> int | None:
        return self.lan.own_vlan

    # --- the switch inside -------------------------------------------------
    def handle_frame(self, port: Port, frame: Ethernet) -> None:
        if frame.vlan == self.voice_vlan and (frame.dst == self.lan.mac or frame.dst.is_group):
            self.stack.receive(self.lan, frame.ethertype, frame.payload, broadcast=frame.dst.is_group)
        if frame.dst == self.lan.mac or frame.dst != EVERYBODY and IEEE_MAC.value < frame.dst.value <= IEEE_MAC.value + 0x0F:
            return
        if frame.ethertype == ETH_EAPOL and port is not self.lan:
            self._signed_in = frame.src
        other = self.ports[port is self.lan]
        if other.is_up:
            other.send_frame(frame)

    def urgent(self, port: Port, frame: Ethernet) -> bool:
        return frame.priority == 5  # its own sound goes before the PC's traffic

    def neighbor_heard(self, port: Port, info: "Introduction") -> None:
        if port is self.lan and "switch" in info.capabilities and info.voice_vlan != self.voice_vlan \
                and (info.protocol == "CDP" or info.voice_vlan is not None):
            self._disconnected()
            self.lan.own_vlan = info.voice_vlan
            self.emit("phone.voice_vlan", vlan=info.voice_vlan)
            self.stack.interface_changed(self.lan)
            client = self.dhcp_clients.get(self.lan.name)
            if client:
                client.start()
            else:
                self._later("server", 1.0, self._find_server)

    # --- getting ready -----------------------------------------------------
    def _later(self, what: str, seconds: float, action: Any, *, background: bool = False) -> None:
        self._stop_timer(what)
        self._timers[what] = self.clock.after(seconds, action, background=background)

    def _stop_timer(self, what: str) -> None:
        timer = self._timers.pop(what, None)
        if timer:
            timer.cancel()

    def interface_changed(self, iface: Interface) -> None:
        if iface is self.ports[-1] and not iface.is_up and self._signed_in and self.lan.is_up:
            self.lan.send_frame(Ethernet(EVERYBODY, self._signed_in, ETH_EAPOL, eapol(LOGOFF)))  # the switch cannot see this
            self._signed_in = None
        if iface is self.lan and not iface.is_up:
            self._disconnected()
            self.lan.own_vlan = None
        super().interface_changed(iface)
        if iface is self.lan and iface.is_up and iface.name not in self.dhcp_clients:
            self._later("server", 1.0, self._find_server)

    def address_bound(self, iface: Interface, lease: DhcpMessage) -> None:
        if iface is self.lan and not self.registered and not self.leg:
            self._later("server", 0.0, self._find_server)

    def dhcp6_bound(self, iface: Interface, lease: Dhcp6Message) -> None:
        if iface is self.lan and lease.tftp and not self.registered and not self.leg and not self._fetch:
            self._later("server", 0.0, self._find_server)

    def addresses_changed(self) -> None:
        """With a new IPv6 address of its own it may reach a call server that it could not reach before."""
        super().addresses_changed()
        if not self.network or not self.ports or not self.lan.v6.active:
            return
        known = frozenset(ip for ip in self.ip6(self.lan.name) if not ip.is_link_local)
        new, self._known = known - self._known, known
        if new and not self.registered and not self.leg and self.own_server and self.own_server.version == 6:
            self.sip.reset()
            self._later("server", 0.0, self._find_server)

    def _own(self, to: IP) -> IP:
        """The address others see when this phone talks to ``to``."""
        return self.lan.ip if to.version == 4 and self.lan.ip else self.sip.source(to)

    def _disconnected(self) -> None:
        """The cable, the power or the address went away."""
        for what in list(self._timers):
            self._stop_timer(what)
        if self._fetch:
            self._fetch.cancel()
        if self.leg:
            self._over("the network went away")
        self.sip.reset()
        self._fetch, self.registered, self.trouble = None, False, ""

    def power_off(self) -> None:
        self._disconnected()
        super().power_off()

    def _find_server(self) -> None:
        client = self.dhcp_clients.get(self.lan.name)
        lease = client.lease if client else None
        client6 = self.dhcp6_clients.get(self.lan.name)
        offered = [*(lease.tftp if lease else ()), *(client6.lease.tftp if client6 and client6.lease else ())]
        if len(offered) > 1 and self.server == offered[0] and self.trouble:
            offered.reverse()  # the other kind of address may work better
        self.server = self.own_server or next(iter(offered), None)
        if not self.server:
            self._wait("nobody said where the call server is")
        elif self.own_number:
            self.number = self.own_number
            self._register()
        elif self._fetch is None:
            self._fetch = Fetch(self, self.server, f"SEP{self.lan.mac.value:012X}.cnf.xml", self._settings)

    def _wait(self, trouble: str) -> None:
        self.trouble = trouble
        self._later("server", AGAIN, self._find_server, background=True)

    def _settings(self, content: bytes | None) -> None:
        self._fetch, text = None, (content or b"").decode("utf-8", "replace")
        found = {tag: re.search(rf"<{tag}>([^<]*)</{tag}>", text) for tag in ("callManager", "name", "displayName")}
        if not found["callManager"] or not found["name"]:
            self._wait("the call server did not answer" if content is None else
                       "the call server has no number for this phone")
            return
        self.server = to_any(found["callManager"].group(1))
        self.number = found["name"].group(1)
        self.label = found["displayName"].group(1) if found["displayName"] else ""
        self._register()

    def _register(self) -> None:
        here, there = in_url(self._own(self.server)), in_url(self.server)
        uri = f"<sip:{self.number}@{there}>"
        self.sip.request(SipMessage(f"REGISTER sip:{there} SIP/2.0", (
            ("Via", f"SIP/2.0/UDP {here}:5060;branch=z9hG4bK{self.sip.new_id()}"), ("Max-Forwards", "70"),
            ("From", f"{uri};tag={self.sip.new_id()}"), ("To", uri), ("Call-ID", f"{self.sip.new_id()}@{here}"),
            ("CSeq", "1 REGISTER"), ("Expires", str(EXPIRES)), ("Contact", f"<sip:{self.number}@{here}:5060>;"
             f'+sip.instance="<urn:uuid:00000000-0000-0000-0000-{self.lan.mac.value:012x}>"'))),
            (self.server, 5060), self._registration)

    def _registration(self, answer: SipMessage | None) -> None:
        if answer is not None and answer.status == 200:
            if not self.registered:
                self.emit("phone.ready", number=self.number, server=self.server)
            self.registered, self.trouble = True, ""
            self._later("register", EXPIRES / 2, self._register, background=True)
            return
        self.registered = False
        self._wait("the call server did not answer" if answer is None else
                   f"the call server refused: {answer.reason.lower()}")

    # --- calls -------------------------------------------------------------
    @property
    def state(self) -> str:
        """"idle", "calling" (somebody else's phone), "ringing" or "talking"; or what it is still waiting for."""
        if self.leg:
            return "talking" if self.audio else "calling" if self.leg.outgoing else "ringing"
        if not self.powered:
            return "no power"
        if not self.lan.is_up:
            return "not connected"
        if self.registered:
            return "idle"
        return self.trouble or ("getting an address" if not self.lan.ip and not self._known else "looking for the call server")

    def dial(self, number: "str | Phone") -> None:
        """Start a call and return at once. ``call`` also waits for it to finish."""
        if isinstance(number, Phone):
            number = number.number
        number = check_number(number)
        if self.leg:
            raise VoiceError(f"{self.name} is already in a call")
        if not self.registered or not self.server:
            raise VoiceError(f"{self.name} cannot call yet: {self.state}", device=self.name)
        self._gave_up = False
        self.leg = leg = Leg(self.sip, (self.server, 5060), self.number, number)
        leg.on_answer, leg.on_over = self._talk, self._over
        self._microphone = Audio(self)
        self.emit("phone.calling", number=number)
        leg.invite(make_sdp(self._own(self.server), self._microphone.port))

    def _ringing(self, leg: Leg) -> None:
        if self.leg or read_sdp(leg.remote_sdp) is None:
            leg.reject(486 if self.leg else 488)
            return
        self.leg = leg
        leg.on_over = self._over
        leg.ring()
        self.emit("phone.ringing", number=leg.theirs)
        if self.answer_after is not None:
            self._later("answer", self.answer_after, self.answer)

    def answer(self) -> None:
        """Pick up."""
        self._stop_timer("answer")
        if self.state != "ringing":
            raise VoiceError(f"{self.name} is not ringing")
        self._microphone = Audio(self)
        self.leg.answer(make_sdp(self._own(self.leg.peer[0]), self._microphone.port))
        self._talk(self.leg.remote_sdp)

    def _talk(self, sdp: str) -> None:
        to = read_sdp(sdp)
        if to is None:
            self.leg.hang_up()
            return
        self.audio = self._microphone
        self.emit("phone.talking", number=self.leg.theirs)
        self.audio.start(to)
        self._later("silence", SILENCE, self._listen, background=True)

    def _listen(self) -> None:
        if not self.audio:
            return
        quiet = self.clock.now - self.audio.last_heard
        if quiet >= SILENCE - 0.01:
            self._gave_up = True
            self.leg.hang_up()
        else:
            self._later("silence", SILENCE - quiet, self._listen, background=True)

    def hang_up(self) -> None:
        if self.leg:
            leg = self.leg
            leg.hang_up()
            if self.leg is leg:  # still ringing over there; the rest happens without us
                self._over("nobody answered")

    def _over(self, why: str) -> None:
        leg, self.leg = self.leg, None
        if leg is None:
            return
        leg.on_over = leg.on_answer = lambda _: None
        self._stop_timer("answer")
        self._stop_timer("silence")
        answered = self.audio is not None
        heard = self._microphone.stop() if answered or leg.outgoing else Quality()
        self.audio = None
        if self._gave_up and answered:
            why = "nothing was heard for too long"
        seconds = self.clock.now - leg.started if answered and leg.started is not None else 0.0
        call = Call(leg.theirs, leg.outgoing, answered, seconds, why, heard)
        self.calls = [*self.calls[-19:], call]
        self.emit("phone.over", number=leg.theirs, answered=answered, reason=why)

    def call(self, number: "str | Phone", seconds: float = 10.0, *, ring_for: float = 30.0) -> Call:
        """Call somebody, talk for a while and hang up. The answer tells how it went and how it sounded."""
        if not 0 < seconds <= 3600 or not 0 < ring_for <= 600:
            raise ConfigurationError("Talk for more than 0 and at most 3600 seconds, and ring for at most 600")
        self.dial(number)
        leg = self.leg
        self.clock.run(ring_for, until=lambda: self.audio is not None or self.leg is not leg)
        if self.leg is leg and self.audio:
            self.clock.run(seconds, until=lambda: self.leg is not leg)
        if self.leg is leg:
            self.hang_up()
            self.clock.run(0.5)  # the other phone hears it too
        return self.calls[-1]

    def status(self) -> str:
        power = "its own adapter" if self.adapter else f"the cable, from {self.feed}" if self.feed else "none"
        number = f"{self.number or self.own_number or 'none'}" + (f" ({self.label})" if self.label else "")
        talking = f" with {self.leg.theirs}" if self.leg else ""
        vlan = f"voice VLAN {self.voice_vlan}" if self.voice_vlan else "no voice VLAN"
        here = ", ".join(map(str, [*([self.lan.ip] if self.lan.ip else []), *sorted(self._known)])) or "none"
        return "\n".join([f"Phone: {self.state}{talking}", f"Number: {number}",
                          f"Address: {here}, {vlan}", f"Call server: {self.server or 'unknown'}",
                          f"Power: {power}", *(str(c) for c in self.calls[-5:])])
