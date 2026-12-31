"""Syslog messages (RFC 3164): one line of text behind a number for who and how bad."""
from __future__ import annotations

import re
from dataclasses import dataclass

from ..errors import MalformedPacketError

SYSLOG_PORT = 514
SEVERITIES = ("emergencies", "alerts", "critical", "errors", "warnings", "notifications", "informational", "debugging")
SHORT = ("emerg", "alert", "crit", "err", "warning", "notice", "info", "debug")
FACILITIES = {"kern": 0, "user": 1, "mail": 2, "daemon": 3, "auth": 4, "syslog": 5, "lpr": 6, "cron": 9,
              **{f"local{n}": 16 + n for n in range(8)}}
LOCAL4, LOCAL7 = 20, 23


@dataclass(frozen=True)
class SyslogMessage:
    facility: int
    severity: int
    text: str  # with its own time stamp in front

    def encode(self) -> bytes:
        return f"<{self.facility * 8 + self.severity}>{self.text}".encode()[:1024]

    @classmethod
    def decode(cls, data: bytes) -> "SyslogMessage":
        found = re.match(rb"<(\d{1,3})>", data)
        if not found or int(found.group(1)) > 191:
            raise MalformedPacketError("Syslog: the message does not start with a priority")
        facility, severity = divmod(int(found.group(1)), 8)
        return cls(facility, severity, data[found.end():].decode("utf-8", "replace"))

    @property
    def facility_name(self) -> str:
        return next((name for name, n in FACILITIES.items() if n == self.facility), str(self.facility))
