"""Phone calls: the call server that knows every number, and the sound itself (G.711 over RTP)."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv6Address
from typing import TYPE_CHECKING, Any

from ..addresses import IP, Mac, to_any
from ..clock import Timer
from ..errors import ConfigurationError, SpectreError
from ..packets.sip import Rtp, SipMessage, user_of
from ..qos import VOICE
from .sip import Endpoint, Leg
from .tftp import TftpServer

if TYPE_CHECKING:
    from ..devices import Device

EVERY, SAMPLES = 0.02, 160  # one packet holds 20 ms of sound: 160 bytes at 64 kbit/s
BUFFER = 0.06  # a phone plays sound this much later, so that packets may be a little late
CHECK = 60.0  # seconds between questions to both phones whether their call is still on
EXPIRES = 120  # seconds a registration lasts; phones renew it halfway


# --- sound -----------------------------------------------------------------
@dataclass(frozen=True)
class Quality:
    """How a call sounded at one end. ``bool(quality)`` is True when any sound arrived."""

    received: int = 0
    lost: int = 0
    late: int = 0  # arrived after its moment had passed, which is as bad as lost
    delay: float = 0.0  # average, one way, in seconds
    jitter: float = 0.0

    @property
    def loss(self) -> float:
        total = self.received + self.lost
        return (self.lost + self.late) / total if total else 1.0

    @property
    def score(self) -> float:
        """An estimated opinion score from 1 (useless) to about 4.4 (clear), after ITU-T G.107."""
        if not self.received:
            return 1.0
        late, loss = (self.delay + BUFFER) * 1000, self.loss * 100
        r = 93.2 - 0.024 * late - 0.11 * max(0.0, late - 177.3) - 95 * loss / (loss + 25.1)
        r = min(max(r, 0.0), 100.0)
        return round(max(1.0, 1 + 0.035 * r + r * (r - 60) * (100 - r) * 7e-6), 2)

    @property
    def verdict(self) -> str:
        return next(word for least, word in ((4.0, "clear"), (3.6, "fair"), (2.6, "poor"), (0.0, "unusable"))
                    if self.score >= least)

    def __bool__(self) -> bool:
        return self.received > 0

    def __str__(self) -> str:
        if not self:
            return "no sound"
        return (f"{self.verdict} ({self.score:.1f} of 5), {self.loss:.0%} lost or late, "
                f"delay {self.delay * 1000:.1f} ms, jitter {self.jitter * 1000:.2f} ms")


class Audio:
    """Sends a phone's sound and measures what comes back."""

    def __init__(self, device: "Device") -> None:
        self.device = device
        port = 16384
        while port in device.stack.udp_sockets:
            port += 2
        self._socket = device.stack.udp_open(port, self._arrived)
        self.port = port
        self._to: tuple[IP, int] | None = None
        self._timer: Timer | None = None
        self._source = device.clock.random.getrandbits(32)
        self._sequence = 0
        self._seen: set[int] = set()
        self._high = -1
        self._late = 0
        self._first = self._last = self._total = self._jitter = 0.0
        self.last_heard = device.clock.now

    def start(self, to: tuple[IP, int]) -> None:
        self._to, self.last_heard = to, self.device.clock.now
        self._send()

    def _send(self) -> None:
        clock = self.device.clock
        self._timer = clock.after(EVERY, self._send, background=True)
        packet = Rtp(0, self._sequence, round(clock.now * 8000), self._source, b"\xff" * SAMPLES)
        self._sequence += 1
        try:
            self._socket.send(packet.encode(), *self._to, dscp=VOICE)
        except SpectreError:
            pass  # sound does not wait for the network to come back

    def _arrived(self, data: bytes, src: IP, _port: int, _iface: object) -> None:
        try:
            packet = Rtp.decode(data)
        except SpectreError:
            return
        now = self.device.clock.now
        full = packet.seq if self._high < 0 else self._high + ((packet.seq - self._high + 0x8000) & 0xFFFF) - 0x8000
        if full in self._seen:
            return
        # both ends share the simulated clock, so the true delay is known
        transit = max(0.0, now - packet.stamp / 8000)
        if self._seen:
            self._jitter += (abs(transit - self._last) - self._jitter) / 16
        else:
            self._first = transit
        if transit > self._first + BUFFER:
            self._late += 1
        self._last, self._total, self.last_heard = transit, self._total + transit, now
        self._seen.add(full)
        self._high = max(self._high, full)

    def stop(self) -> Quality:
        if self._timer:
            self._timer.cancel()
        self._socket.close()
        got = len(self._seen)
        return Quality(got, max(0, self._high + 1 - got), self._late, self._total / got if got else 0.0, self._jitter)


# --- the call server -------------------------------------------------------
@dataclass
class Line:
    number: str = ""
    name: str = ""


@dataclass
class PhoneEntry:
    """One phone the server knows, by MAC address, and the lines on its buttons."""

    mac: Mac | None = None
    lines: dict[int, int] = field(default_factory=dict)  # button: tag of the line


@dataclass
class Registration:
    ip: IP
    port: int
    expires: float


@dataclass
class Bridge:
    """A call through the server: one leg to each phone."""

    caller: Leg
    called: Leg


class CallServer:
    """Registers phones and connects their calls. The sound goes straight from phone to phone.

    It hands each phone its settings by TFTP, in a file named after the phone's MAC address.
    """

    def __init__(self, device: "Device") -> None:
        self.device = device
        self.address6: IPv6Address | None = None  # the same for phones that ask over IPv6
        self.address: IPv4Address | None = None  # told to the phones; the device's first address if not set
        self.lines: dict[int, Line] = {}
        self.phones: dict[int, PhoneEntry] = {}
        self.registered: dict[str, Registration] = {}
        self.bridges: list[Bridge] = []
        self.registrar = True
        self.max_dn: int | None = None  # the highest tags the command line accepts
        self.max_pool: int | None = None
        self.endpoint = Endpoint(device)
        self.endpoint.on_invite, self.endpoint.on_register = self._invited, self._register
        self.tftp = TftpServer(device, self._settings)

    # --- settings ----------------------------------------------------------
    def set_address(self, address: "IP | str | None") -> None:
        """The address that phones should use: one for IPv4, and one for IPv6. None forgets the IPv4 one."""
        ip = to_any(address) if address is not None else None
        if ip is not None and ip.version == 6:
            self.set_address6(ip)
        else:
            self.address = self.endpoint.address = ip

    def set_address6(self, address: "IPv6Address | None") -> None:
        self.address6 = self.endpoint.address6 = address

    def _own(self) -> "IP | None":
        """The address to tell the phone that is asking, of the kind it asked with."""
        stack = self.device.stack
        if self.tftp.client.version == 6:
            return self.address6 or next((ip for ip in self.device.ip6() if not ip.is_link_local), None)
        return self.address or next((i.ip for i in stack.interfaces if i.is_up), None)

    def add(self, number: str, phone: Any = None, name: str = "") -> None:
        """Give out a number: to a Phone, to a MAC address, or to any phone that asks for it."""
        number = check_number(number)
        if self.line(number):
            raise ConfigurationError(f"{number} is already given out")
        tag = max(self.lines, default=0) + 1
        mac = None if phone is None else Mac(phone) if isinstance(phone, (str, Mac)) else phone.ports[0].mac
        self.lines[tag] = Line(number, name)
        entry = next((p for p in self.phones.values() if mac and p.mac == mac), None)
        if entry:
            entry.lines[max(entry.lines, default=0) + 1] = tag
        else:
            self.phones[max(self.phones, default=0) + 1] = PhoneEntry(mac, {1: tag})

    def line(self, number: str) -> Line | None:
        return next((line for line in self.lines.values() if line.number == number), None)

    def owner(self, number: str) -> PhoneEntry | None:
        return next((p for p in self.phones.values()
                     if any(tag in self.lines and self.lines[tag].number == number for tag in p.lines.values())), None)

    def reset(self) -> None:
        self.endpoint.reset()
        self.registered.clear()
        self.bridges.clear()

    def close(self) -> None:
        self.reset()
        self.endpoint.close()
        self.tftp.close()

    def _settings(self, name: str) -> bytes | None:
        """A phone's own settings file."""
        found = re.fullmatch(r"SEP([0-9A-F]{12})\.cnf\.xml", name)
        entry = next((p for p in self.phones.values() if found and p.mac and p.mac.value == int(found.group(1), 16)),
                     None)
        line = self.lines.get(next(iter(sorted(entry.lines.items())), (0, 0))[1]) if entry else None
        address = self._own()
        if not line or not line.number or not address:
            return None
        return (f"<device>\n <callManager>{address}</callManager>\n <line button=\"1\">\n"
                f"  <name>{line.number}</name>\n  <displayName>{line.name}</displayName>\n </line>\n"
                "</device>\n").encode()

    # --- registrations -----------------------------------------------------
    def current(self) -> dict[str, Registration]:
        now = self.device.clock.now
        for number, r in list(self.registered.items()):
            if r.expires <= now or not self.line(number):
                del self.registered[number]
                self.device.emit("voice.unregistered", number=number, ip=r.ip)
        return dict(sorted(self.registered.items()))

    def _register(self, message: SipMessage, src: IP, port: int) -> None:
        number, entry = user_of(message.get("To")), self.owner(user_of(message.get("To")))
        said = re.search(r"([0-9a-f]{12})>\"", message.get("Contact"))
        mac = Mac(int(said.group(1), 16)) if said else None
        where = src, port
        if not self.registrar:
            self.endpoint.respond(message, where, 405)
        elif entry is None:
            self.endpoint.respond(message, where, 404)
        elif entry.mac and entry.mac != mac:
            self.endpoint.respond(message, where, 403)
        else:
            if number not in self.current():
                self.device.emit("voice.registered", number=number, ip=src)
            self.registered[number] = Registration(src, port, self.device.clock.now + EXPIRES)
            self.endpoint.respond(message, where, 200, extra=(("Expires", str(EXPIRES)),))

    # --- calls -------------------------------------------------------------
    def _invited(self, caller: Leg) -> None:
        number = caller.ours
        if caller.theirs not in self.current():
            caller.reject(403)
            return
        if not self.line(number):
            caller.reject(404)
            return
        phone = self.current().get(number)
        if not phone:
            caller.reject(480)
            return
        called = Leg(self.endpoint, (phone.ip, phone.port), caller.theirs, number)
        bridge = Bridge(caller, called)
        self.bridges.append(bridge)

        def over(_why: str = "") -> None:
            if bridge in self.bridges:
                self.bridges.remove(bridge)

        def called_over(why: str) -> None:
            over()
            if caller.state in ("offered", "ringing"):
                caller.reject(486 if why == "busy" else 603 if why == "refused" else 480)
            else:
                caller.hang_up()

        def caller_over(_why: str) -> None:
            over()
            called.hang_up()

        called.on_ringing, called.on_answer, called.on_over = caller.ring, caller.answer, called_over
        caller.on_over = caller_over
        self.device.emit("voice.call", caller=caller.theirs, called=number)
        called.invite(caller.remote_sdp)
        self.device.clock.after(CHECK, self._check, bridge, background=True)

    def _check(self, bridge: Bridge) -> None:
        """Phones that lost power never said goodbye."""
        if bridge in self.bridges:
            bridge.caller.check()
            bridge.called.check()
            self.device.clock.after(CHECK, self._check, bridge, background=True)


def check_number(number: str) -> str:
    number = str(number)
    if not re.fullmatch(r"\+?\d{1,24}", number):
        raise ConfigurationError(f"{number!r} is not a phone number", hint="Use digits only, such as 1001.")
    return number
