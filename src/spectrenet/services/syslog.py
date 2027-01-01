"""Logs: what each device notes down, and a server where all of it comes together."""
from __future__ import annotations

import re
from collections import deque
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from ..errors import NetworkError, PacketError, SpectreError
from ..packets.syslog import FACILITIES, LOCAL7, SYSLOG_PORT, SyslogMessage

if TYPE_CHECKING:
    from ..devices import Device

KEEP = 500  # lines a device remembers


@dataclass(frozen=True)
class Note:
    """One line of a device's own log. ``stamp`` is what its clock said."""

    time: float  # simulated time
    stamp: str
    severity: int
    text: str
    tag: str = ""


class Journal:
    """A device's own log. Lines up to severity ``level`` also go to ``hosts``."""

    def __init__(self, device: "Device") -> None:
        self.device = device
        self.notes: deque[Note] = deque(maxlen=KEEP)
        self.hosts: list[str] = []
        self.level = 6
        self.facility = FACILITIES["daemon"]
        self.sent = self.count = 0
        self.paused = False  # by "systemctl stop rsyslog"
        self.gaps: "list[list[Any]]" = []  # from when to when nothing was written in the file
        self._socket: Any = None

    def stamp(self) -> str:
        date = self.device.wall.date()
        return f"{date:%b} {date.day:>2} {date:%H:%M:%S}"

    def line(self, note: Note) -> str:
        return f"{note.stamp} {self.device.hostname} {note.tag}: {note.text}"

    def wire(self, note: Note) -> str:
        """The words that go over the network."""
        return self.line(note)

    def add(self, text: str, severity: int = 6, tag: str = "", facility: int | None = None) -> None:
        note = Note(self.device.clock.now, self.stamp(), severity, text, tag)
        self.notes.append(note)
        self.count += 1
        if severity <= self.level and self.hosts and not self.paused:
            self._send(SyslogMessage(self.facility if facility is None else facility, severity, self.wire(note)))

    def _send(self, message: SyslogMessage) -> None:
        if not self._socket:
            self._socket = self.device.stack.udp_open(0, lambda *_: None)
        raw = message.encode()

        def found(ips: list, error: SpectreError | None) -> None:
            if error:
                return
            try:
                self._socket.send(raw, ips[0], SYSLOG_PORT)
                self.sent += 1
            except NetworkError:
                pass  # nobody hears why the network is down, unless it is written down here
        for host in self.hosts:
            self.device.resolver.resolve(host, found)

    def clear(self) -> None:
        self.notes.clear()

    def lines(self) -> list[str]:
        """What it remembers, oldest first."""
        return [self.line(note) for note in self.notes]


class CiscoJournal(Journal):
    """The log of a router, switch or firewall: every line starts with a time and a code."""

    def __init__(self, device: "Device") -> None:
        super().__init__(device)
        self.facility = LOCAL7

    def stamp(self) -> str:
        from ..terminal.show import stamp
        return stamp(self.device, self.device.clock.now)

    def line(self, note: Note) -> str:
        return f"{note.stamp}: {note.text}"

    def wire(self, note: Note) -> str:
        return f"{self.count}: {self.line(note)}"

    def add(self, text: str, severity: int | None = None, tag: str = "", facility: int | None = None) -> None:
        if severity is None:
            code = re.match(r"%\w+-([0-7])-", text)
            severity = int(code.group(1)) if code else 7
        super().add(text, severity, tag, facility)


class StyledJournal(Journal):
    """The log of a router or switch that is not Cisco's or Arista's."""

    def line(self, note: Note) -> str:
        if self.device.os == "junos":
            return f"{note.stamp}  {self.device.hostname} {note.tag}: {note.text}"
        return f"{note.stamp.split(' ')[-1]} {note.tag} {note.text}"

    def wire(self, note: Note) -> str:
        return self.line(note) if self.device.os == "junos" else f"{note.tag} {note.text}"


@dataclass(frozen=True)
class LogEntry:
    time: float  # when it arrived, in simulated time
    stamp: str  # the same by the server's clock
    source: Any
    message: SyslogMessage

    def __str__(self) -> str:
        return f"{self.stamp} {self.source} {self.message.text}"


class LogServer:
    """Collects everybody's lines on UDP port 514. ``entries`` holds the newest 5000."""

    def __init__(self, device: "Device") -> None:
        self.device = device
        self.entries: deque[LogEntry] = deque(maxlen=5000)
        device.stack.udp_open(SYSLOG_PORT, self._receive)

    def _receive(self, data: bytes, src: Any, _sport: int, _iface: Any) -> None:
        try:
            message = SyslogMessage.decode(data)
        except PacketError:
            return
        self.entries.append(LogEntry(self.device.clock.now, self.device.journal.stamp(), src, message))
        self.device.emit("syslog.received", source=src, severity=message.severity, facility=message.facility_name,
                         text=message.text)

    def find(self, text: str = "", source: str = "", severity: int = 7) -> list[LogEntry]:
        """Lines with some words in them, from one address, or at least this bad (0 is the worst)."""
        return [e for e in self.entries if text.lower() in e.message.text.lower() and e.message.severity <= severity
                and (not source or str(e.source) == source)]
