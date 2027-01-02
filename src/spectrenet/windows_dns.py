"""The DNS server of a Windows computer: its zone files, and dns.log. PowerShell changes it, in ``terminal/powershell_dns.py``."""
from __future__ import annotations

import zlib
from typing import TYPE_CHECKING, Any

from .errors import ServiceError, SpectreError
from .files import Facts, Made
from .services.dns import DnsServer
from .services.recursion import CODES
from .services.zones import Zone, ZoneFileError, check_zone, read_zone, write_zone

if TYPE_CHECKING:
    from .addresses import IP
    from .computer import System
    from .packets.dns import DnsMessage

FOLDER = "/C:/Windows/System32/dns"
LOG = FOLDER + "/dns.log"
LARGEST = 5_000_000


class WindowsDns:
    """The role "DNS Server" on one computer."""

    def __init__(self, system: "System") -> None:
        self.system, self.device = system, system.device
        self.logging = False  # Set-DnsServerDiagnostics -All $true
        self.log_path = LOG
        self._shown: "set[str]" = set()
        self._changed: "dict[str, str]" = {}  # zone files that somebody changed, for the next start of the service

    @property
    def server(self) -> "DnsServer | None":
        return self.device.dns_server

    def adopt(self, server: DnsServer) -> None:
        if self._packet not in server.watchers:
            server.watchers.append(self._packet)
            server.on_zones = self.publish
        self.publish()

    def install(self) -> None:
        """Install-WindowsFeature DNS."""
        if not self.server:
            self.device.dns_server = DnsServer(self.device, recursion=True)
            self.device.dns_server.use_roots()
            self.adopt(self.device.dns_server)

    def uninstall(self) -> None:
        if self.server:
            self.server.close()
            self.device.dns_server = None

    def start(self) -> None:
        server = self.server
        if server:
            for path, text in list(self._changed.items()):
                zone = next((z for z in server.zones.values() if self.file_of(z) == path), None)
                if zone:
                    try:
                        zone.records, _ = read_zone(text, zone.name, path)
                        check_zone(zone, path)
                    except ZoneFileError as exc:
                        zone.loaded = False
                        self.system.note("DNS", f"The DNS server could not open or read the file for the zone {zone.title}: {exc.message}", 3)
                del self._changed[path]
            server.start()

    def stop(self) -> None:
        if self.server:
            self.server.close()

    def reload(self) -> None:
        raise ServiceError("This service cannot read its settings again without a restart")

    def boot(self) -> None:
        if self.server and self.server.running:
            self.server.close()
            self.start()

    # --- files ------------------------------------------------------------------------------------------------
    def file_of(self, zone: Zone) -> str:
        return f"{FOLDER}/{(zone.file or f'{zone.name or chr(46)}.dns').replace(chr(92), '/').rsplit('/', 1)[-1]}"

    def publish(self) -> None:
        """Show the zone files."""
        files = self.device._files
        if files is None or self.server is None:
            return
        own = files.own
        if FOLDER not in own.folders:
            own.folders_to(FOLDER)
            own.facts[FOLDER] = Facts("SYSTEM", "SYSTEM", 0o755, own.now())
        for path in self._shown:
            own.made.pop(path, None)
        self._shown = set()
        for zone in self.server.zones.values():
            if zone.kind == "hint" or zone.automatic:
                continue
            path = self.file_of(zone)

            def read(name: str = zone.name, path: str = path) -> str:
                now = self.server.zones.get(name) if self.server else None
                text = self._changed.get(path) or (write_zone(now, f"Database file {path.rsplit('/', 1)[-1]} for {name} zone.") if now else "")
                return text.replace("\r\n", "\n").replace("\n", "\r\n")
            own.made[path] = Made(read, lambda text, path=path: self._changed.__setitem__(path, text), 0o644, "SYSTEM", "SYSTEM")
            self._shown.add(path)

    # --- dns.log ------------------------------------------------------------------------------------------------
    def log_questions(self, path: str = "") -> None:
        self.logging, self.log_path = True, path or LOG

    def _packet(self, message: "DnsMessage", ip: "IP", port: int, tcp: bool, sent: bool) -> None:
        if not self.logging:
            return
        now = self.device.wall.date()
        flags = (message.response << 15 | message.opcode << 11 | message.authoritative << 10 | message.truncated << 9 | message.recurse << 8
                 | (message.response and message.available) << 7 | message.rcode)
        flags = flags >> 8 | (flags & 255) << 8
        marks = ("A" if message.authoritative else " ") + ("T" if message.truncated else " ") + ("D" if message.recurse else " ") \
            + ("R" if message.response and message.available else " ")
        name = "".join(f"({len(label)}){label}" for label in message.question.name.split(".") if label) + "(0)"
        mark = zlib.crc32(f"{ip}{port}".encode())
        self._write(f"{now.month}/{now.day}/{now.year} {now.hour % 12 or 12}:{now:%M:%S %p} {mark % 0x1000 & ~3:04X} PACKET  "
                    f"{0x1B400000000 + mark:016X} {'TCP' if tcp else 'UDP'} {'Snd' if sent else 'Rcv'} {str(ip):<15} {message.ident:04x} "
                    f"{'R' if message.response else ' '} {'N' if message.opcode == 4 else 'Q'} [{flags:04x} {marks} "
                    f"{CODES.get(message.rcode, 'NOERROR'):>8}] {message.question.type:<6} {name}")

    def _write(self, line: str) -> None:
        files = self.device.files
        own, path = files.own, files.real(self.log_path)
        before = own.data.get(path, b"")
        if not before:
            try:
                own.folders_to(path.rsplit("/", 1)[0])
            except SpectreError:
                return
            now = self.device.wall.date()
            before = (f"DNS Server log file creation at {now.month}/{now.day}/{now.year} {now.hour % 12 or 12}:{now:%M:%S %p}\r\n\r\n"
                      "Each line: date, time, thread, PACKET, packet, UDP or TCP, Rcv or Snd, the other computer, number,\r\n"
                      "R for an answer, Q for a question, [flags, A T D R, result], type, name\r\n\r\n").encode()
        elif len(before) > LARGEST:
            before = before[before.index(b"\n", len(before) // 2) + 1:]
        own.data[path] = before + line.encode() + b"\r\n"
        own.facts[path] = Facts("SYSTEM", "SYSTEM", 0o644, own.now())

    # --- in a lab file ---------------------------------------------------------------------------------------------
    def to_dict(self) -> "dict[str, Any]":
        out: "dict[str, Any]" = {}
        if self.logging:
            out["log"] = self.log_path
        if self._changed:
            out["changed"] = dict(self._changed)
        return out

    def load(self, saved: "dict[str, Any]") -> None:
        if "log" in saved:
            self.log_questions(saved["log"])
        self._changed = dict(saved.get("changed", {}))


__all__ = ["WindowsDns"]
