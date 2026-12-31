"""Recordings of the air: every 802.11 frame as it really looks, encrypted ones included."""
from __future__ import annotations

import struct
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Callable

from .air import CHANNELS, Burst, Letter, frequency, marked
from .capture import CapturedFrame, Capture
from .errors import ConfigurationError, PacketError
from .packets.dot11 import (ASSOC_REQUEST, AUTH, BEACON, DATA, DEAUTH, DISASSOC, ETH_EAPOL, MANAGEMENT, REASONS,
                            REASSOC_REQUEST, STATUSES, Announcement, Association, AssociationReply, Authentication,
                            Dot11)
from .packets.eapol import KEY, LOGIN, Eap, KeyMessage, read_eapol

if TYPE_CHECKING:
    from .air import Radio
    from .devices import Device
    from .network import Network

RADIOTAP = 127  # what pcap files call 802.11 with a note about the radio in front
FAINT = -92.0  # dBm: weaker than this is not understood


def describe_dot11(raw: bytes) -> tuple[str, str]:
    """The protocol and a tcpdump-style line for one encoded 802.11 frame."""
    try:
        frame = Dot11.decode(raw)
        who = f"{frame.a2} > {frame.a1}: "
        again = " (retry)" * frame.retry
        if frame.type == MANAGEMENT:
            return "802.11", who + frame.text + _management(frame) + again
        if frame.type == DATA and frame.subtype != 8:
            return "802.11", f"{who}Null data{again}"
        if frame.protected:
            return "802.11", f"{who}Data, encrypted, length {len(frame.body)}{again}"
        ethertype, payload = frame.payload
        if ethertype == ETH_EAPOL:
            return "EAPOL", who + describe_eapol(payload) + again
        return "802.11", f"{who}Data, ethertype 0x{ethertype:04x}, length {len(payload)}{again}"
    except PacketError as exc:
        return "BAD", str(exc)


def describe_eapol(data: bytes) -> str:
    kind, body = read_eapol(data)
    if kind == KEY:
        return f"EAPOL key, message {KeyMessage.decode(body).step} of 4"
    return f"EAP, {Eap.decode(body).text}" if kind == LOGIN else "EAPOL start"


def _management(frame: Dot11) -> str:
    if frame.subtype == BEACON:
        e = Announcement.decode(frame.body).elements
        return f" ({e.ssid or 'hidden'}), channel {e.channel}, {' '.join(e.signs) or 'open'}"
    if frame.subtype == AUTH:
        m = Authentication.decode(frame.body)
        way = "SAE" if m.algorithm == 3 else "Open System"
        return f" ({way}) step {m.step}" + (f", {STATUSES.get(m.status, m.status)}" if m.status else "")
    if frame.subtype in (ASSOC_REQUEST, REASSOC_REQUEST):
        return f" ({Association.decode(frame.body, frame.subtype == REASSOC_REQUEST).elements.ssid})"
    if frame.subtype in (DEAUTH, DISASSOC):
        reason = int.from_bytes(frame.body[:2], "little")
        return f", reason {reason}: {REASONS.get(reason, 'unknown')}"
    return f", {STATUSES.get(AssociationReply.decode(frame.body).status, 'refused')}"


@dataclass(frozen=True)
class AirFrame(CapturedFrame):
    """``signal`` is in dBm, and ``rate`` in megabits per second."""

    channel: int = 1
    signal: float = 0.0
    rate: float = 1.0

    @property
    def protocol(self) -> str:
        return describe_dot11(self.raw)[0]

    def __str__(self) -> str:
        return (f"{self.time:.6f} {self.rate:g} Mb/s {frequency(self.channel)} MHz {self.signal:.0f}dBm "
                f"{describe_dot11(self.raw)[1]}")

    @property
    def radiotap(self) -> bytes:
        """The note that Wireshark reads: flags (the CRC is there), rate, channel and signal."""
        rate = min(255, round(self.rate * 2))
        band = 0x0140 if self.channel > 14 else 0x00A0 if self.rate < 6 else 0x00C0
        return struct.pack("<BBHIBBHHb", 0, 0, 15, 0x2E, 0x10, rate, frequency(self.channel), band,
                           max(-127, round(self.signal)))


class AirCapture(Capture):
    """Records what is sent by radio, beacons included, until ``stop()``.

    With ``at``, only what that device could hear, as strong as it hears it. ``channel`` keeps to one channel.
    """

    frames: "list[AirFrame]"  # type: ignore[assignment]

    def __init__(self, network: "Network", channel: int | None = None, at: "Device | None" = None,
                 only: "Callable[[AirFrame], bool] | str | None" = None) -> None:
        self.frames = []
        self._device = self._interface = None
        self._only, self._channel, self._at, self._network = only, channel, at, network
        self._numbers: dict[int, tuple[Letter, int]] = {}
        self._next: dict[Radio, int] = {}
        self._offs = [lambda: network.air.monitors.remove(self)]
        if channel is not None and not any(channel in c for c in CHANNELS.values()):
            raise ConfigurationError(f"There is no channel {channel}")
        network.air.watch(self)

    def _number(self, radio: "Radio", letter: Letter) -> int:
        """Frames are counted, and one that is sent again keeps its number."""
        known = self._numbers.pop(id(letter), None)
        if known and known[0] is letter:
            number = known[1]
        else:
            number = self._next[radio] = (self._next.get(radio, -1) + 1) % 4096
        self._numbers[id(letter)] = letter, number
        while len(self._numbers) > 1024:
            del self._numbers[next(iter(self._numbers))]
        return number

    def record(self, burst: Burst) -> None:
        radio = burst.sender
        if self._channel not in (None, radio.channel):
            return
        level = radio.power
        if self._at:
            level += radio.gain - self._network.air.fading(radio.device, self._at, radio.band)
            if level < FAINT:
                return
        for letter in burst.letters:
            frame = replace(marked(letter), seq=self._number(radio, letter))
            self._keep(AirFrame(burst.start / 1e9, radio.device.name, radio.name, radio.seal(frame), radio.channel,
                                level, burst.speed.megabits))

    def to_pcap(self) -> bytes:
        out = [struct.pack("<IHHiIII", 0xA1B23C4D, 2, 4, 0, 0, 262144, RADIOTAP)]
        for frame in self.frames:
            data, ns = frame.radiotap + frame.raw, round(frame.time * 1e9)
            out.append(struct.pack("<IIII", ns // 10**9, ns % 10**9, len(data), len(data)) + data)
        return b"".join(out)
