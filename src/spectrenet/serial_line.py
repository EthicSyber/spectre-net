"""Serial ports and leased lines between two routers, with HDLC (Cisco's own kind) or PPP on them."""
from __future__ import annotations

import struct
from typing import TYPE_CHECKING

from .addresses import Mac
from .clock import Timer
from .errors import ConfigurationError, PacketDecodeError
from .interfaces import Port
from .packets import ETH_IPV4, ETH_IPV6
from .packets.ppp import HDLC_START, PPP_START, SLARP, frame_serial, read_serial
from .ppp import Session, Terms

if TYPE_CHECKING:
    from .devices import Device

KEEPALIVE, MISSES = 10.0, 3


class SerialPort(Port):
    """"interface Serial0/0/0". Its cable leads to one other serial port, usually far away.

    The line can be fine and still useless: "line protocol is down" when the two ends speak differently.
    """

    point_to_point = True
    has_neighbours = False

    def __init__(self, device: "Device", name: str, index: int) -> None:
        super().__init__(device, name, index)
        self.medium = "serial"
        self.encapsulation = "hdlc"
        self.clock_rate = 0  # bits per second, or 0 for the usual 1.544 Mbit/s
        self.auth: tuple[str, ...] = ()
        self.user = self.password = self.pap_user = self.pap_password = ""
        self.protocol_up = False
        self.session: Session | None = None
        self._was_wired = False
        self._sent = self._seen = self._quiet = 0
        self._beat: Timer | None = None

    @property
    def bandwidth(self) -> int:
        return self.clock_rate or super().bandwidth

    @property
    def is_up(self) -> bool:
        return self.carrier and self.protocol_up

    def set_encapsulation(self, how: str) -> None:
        if how not in ("hdlc", "ppp"):
            raise ConfigurationError("Serial lines speak hdlc or ppp")
        self.encapsulation = how
        self.restart()

    def restart(self) -> None:
        """Begin again, as after the settings changed."""
        self._was_wired = False
        self._stop()
        if self.device.network:
            self.refresh()

    def _stop(self) -> None:
        if self._beat:
            self._beat.cancel()
            self._beat = None
        session, self.session = self.session, None
        if session:
            session.changed = lambda up, why: None
            session.close("the line went down")
        self.protocol_up, self.peer = False, None

    def refresh(self) -> None:
        wired = self.carrier
        if wired != self._was_wired:
            self._was_wired = wired
            self._stop()
            if wired:
                self._sent = self._seen = self._quiet = 0
                self.device.clock.after(0, self._start, background=True)
        super().refresh()

    def _start(self) -> None:
        if not self.carrier or self._beat or self.session:
            return
        if self.encapsulation == "hdlc":
            self._keepalive()
            return
        terms, device = Terms(), self.device
        terms.ask_for, terms.address = self.auth, self.ip
        terms.user, terms.password = (self.user, self.password) if self.user else (self.pap_user, self.pap_password)
        terms.accounts = lambda name: device.users.get(name)
        terms.offer = lambda user: None
        if terms.address is None:
            self._beat = device.clock.after(KEEPALIVE, self._again, background=True)
            return
        self.session = Session(device, terms, self._send_ppp, self._changed, lambda data: self._deliver(
            ETH_IPV4, data))
        self.session.start()

    def _again(self) -> None:
        self._beat = None
        self._start()

    def _changed(self, up: bool, reason: str) -> None:
        self.protocol_up, self.peer = up, self.session.peer if up and self.session else None
        super().refresh()
        if not up:
            self.session = None
            if not self._beat:
                self._beat = self.device.clock.after(KEEPALIVE, self._again, background=True)

    # --- HDLC's keepalives ---------------------------------------------------------------------
    def _keepalive(self) -> None:
        self._beat = self.device.clock.after(KEEPALIVE, self._keepalive, background=True)
        self._quiet += 1
        if self._quiet > MISSES and self.protocol_up:
            self.protocol_up = False
            super().refresh()
        self._say_hello()

    def _say_hello(self) -> None:
        self._sent += 1
        self.send_raw(frame_serial(HDLC_START, SLARP, struct.pack("!IIIH", 2, self._sent, self._seen, 0xFFFF)))

    # --- traffic -------------------------------------------------------------------------------
    def _send_ppp(self, protocol: int, data: bytes) -> None:
        self.send_raw(frame_serial(PPP_START, protocol, data))

    def send(self, dst: Mac, ethertype: int, payload: bytes, src: Mac | None = None) -> None:
        if not self.is_up:
            self.device.emit("frame.dropped", interface=self.name, reason="interface is down", raw=b"")
        elif self.encapsulation == "hdlc" and ethertype in (ETH_IPV4, ETH_IPV6):
            self.send_raw(frame_serial(HDLC_START, ethertype, payload))
        elif ethertype == ETH_IPV4:
            self._send_ppp(0x21, payload)

    def send_frame(self, frame: object) -> None:
        """Ethernet frames, such as CDP's, have no place here."""

    def _deliver(self, ethertype: int, payload: bytes) -> None:
        self.device.stack.receive(self, ethertype, payload, broadcast=False)

    def arrived(self, raw: bytes) -> None:
        try:
            start, protocol, payload = read_serial(raw)
            if start == PPP_START and self.session:
                self.session.receive(protocol, payload)
            elif start == HDLC_START and self.encapsulation == "hdlc":
                self._heard(protocol, payload)
        except PacketDecodeError as exc:
            self.counters["crc_errors"] += 1
            self.device.emit("frame.dropped", interface=self.name, reason=exc.message, raw=raw)

    def _heard(self, protocol: int, payload: bytes) -> None:
        if protocol != SLARP:
            if self.protocol_up and protocol in (ETH_IPV4, ETH_IPV6):
                self._deliver(protocol, payload)
        elif len(payload) >= 14 and payload[:4] == b"\0\0\0\2":
            self._seen, self._quiet = int.from_bytes(payload[4:8], "big"), 0
            if not self.protocol_up:
                self.protocol_up = True
                self._say_hello()  # so that the other end need not wait for the next one
                super().refresh()
