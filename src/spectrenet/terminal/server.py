"""Commands of Linux and Windows machines for files, clocks, logs, SNMP, network disks and services."""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Callable

from ..errors import SnmpError, TerminalError
from ..files import BLOCK
from ..packets.syslog import SHORT
from .base import table
from .unix_files import moment

if TYPE_CHECKING:
    from .host import HostTerminal

GB = 10 ** 9


class ServerCommands:
    """``terminal.stdin`` holds what came through a pipe."""

    def __init__(self, terminal: "HostTerminal") -> None:
        self.t, self.d = terminal, terminal.device

    def commands(self) -> "dict[str, tuple[Callable[[list[str]], str], str]]":
        return {
            "df": (self.df, "how full the disks are"),
            "mount": (self.mount, "use a shared folder or network disk (mount HOST:/SHARE FOLDER)"),
            "umount": (self.umount, "stop using it"),
            "showmount": (self.showmount, "what a storage box shares (showmount -e HOST)"),
            "iscsiadm": (self.iscsiadm, "network disks (iscsiadm -m discovery -t st -p HOST)"),
            "lsblk": (self.lsblk, "show the disks"),
            "mkfs.ext4": (self.mkfs, "prepare an empty disk for files"),
            "date": (self.date, 'show the time (date -s "2026-01-31 12:00:00" to set it)'),
            "timedatectl": (self.timedatectl, "show the time and whether it is synchronised"),
            "chronyc": (self.chronyc, "time servers (chronyc sources, tracking, add server HOST)"),
            "w32tm": (self.w32tm, "the same, Windows style (w32tm /query /status)"),
            "logger": (self.logger, "write a line in the log (-p warning, -n HOST)"),
            "snmpwalk": (self.snmpwalk, "ask a device about itself (snmpwalk -v2c -c public HOST ifTable)"),
            "snmpget": (self.snmpget, "ask for one value (snmpget -v2c -c public HOST sysName.0)"),
            "snmpset": (self.snmpset, "change a value (snmpset -v2c -c private HOST ifAdminStatus.1 i 2)"),
            "socat": (self.socat, 'ask the load balancer (echo "show stat" | socat stdio /run/haproxy.sock)'),
        }

    # --- files -------------------------------------------------------------------------
    def path(self, text: str) -> str:
        return self.t.disk.path(text)

    def read(self, name: str) -> str:
        return self.t.disk.read(name)

    def write(self, name: str, text: str, more: bool = False) -> None:
        self.t.disk.write(name, text, more, create=True)

    # --- disks and shares ----------------------------------------------------------------
    def df(self, _: "list[str]") -> str:
        rows = [("Filesystem", "Size", "Used", "Avail", "Use%", "Mounted on")]
        for spot, files in self.d.files.mounts.items():
            total, used = self.d._wait(files.space)
            rows.append((files.source, _size(total), _size(used), _size(max(0, total - used)),
                         f"{100 * used / total if total else 0:.0f}%", spot))
        return table(rows, (max(12, *(len(r[0]) + 2 for r in rows)), 7, 7, 7, 6, 20))

    def mount(self, args: "list[str]") -> str:
        queue, names = list(args), []
        while queue:
            arg = queue.pop(0)
            if arg in ("-t", "-o") and queue:
                queue.pop(0)
            elif not arg.startswith("-"):
                names.append(arg)
        if not names:
            return "\n".join(f"{f.source} on {spot} type {f.kind} (rw)" for spot, f in self.d.files.mounts.items())
        if len(names) != 2:
            raise TerminalError("use: mount HOST:/SHARE FOLDER, or mount /dev/sdb FOLDER")
        self.d.mount(names[0], self.path(names[1]), keep=True)
        return ""

    def umount(self, args: "list[str]") -> str:
        if len(args) != 1:
            raise TerminalError("use: umount FOLDER")
        path = self.path(args[0])
        path = next((m for m, f in self.d.files.mounts.items() if f.source == args[0]), path)
        if self.t.cwd == path or self.t.cwd.startswith(path + "/"):
            raise TerminalError(f"{path}: target is busy.")
        self.d.umount(path)
        return ""

    def showmount(self, args: "list[str]") -> str:
        names = [a for a in args if not a.startswith("-")]
        if len(names) != 1:
            raise TerminalError("use: showmount -e HOST")
        shares = self.d.find_shares(names[0])
        return "\n".join([f"Export list for {names[0]}:", *(f"{n} {','.join(who)}" for n, who in shares.items())])

    def iscsiadm(self, args: "list[str]") -> str:
        def after(*flags: str) -> str:
            return next((args[n + 1] for n, a in enumerate(args[:-1]) if a in flags), "")
        mode, portal, target = after("-m", "--mode"), after("-p", "--portal"), after("-T", "--targetname")
        host = portal.partition(":3260")[0].partition(",")[0]
        disks = self.d.disks
        if mode == "discovery" and host:
            ip = self.d.resolve(host)
            return "\n".join(f"{ip}:3260,1 {name}" for name in self.d.find_disks(ip)) or \
                "iscsiadm: No portals found"
        if mode == "node" and target and ("-l" in args or "--login" in args):
            place = host or next((str(ip) for ip, name in disks.known.values() if name == target), "")
            if not place:
                raise TerminalError("name the storage box with -p HOST")
            ip = self.d.resolve(place)
            name = self.d.attach_disk(ip, target)
            return (f"Logging in to [iface: default, target: {target}, portal: {ip},3260]\n"
                    f"Login to [iface: default, target: {target}, portal: {ip},3260] successful.\n"
                    f"Attached SCSI disk {name}")
        if mode == "node" and ("-u" in args or "--logout" in args):
            names = [n for n, (_, t) in disks.known.items() if not target or t == target]
            if not names:
                raise TerminalError("No matching sessions found")
            for name in names:
                if any(f.source == name for f in self.d.files.mounts.values()):
                    raise TerminalError(f"{name} is in use")
                disks.logout(name)
            return f"Logout of {len(names)} session{'s' * (len(names) != 1)} successful."
        if mode in ("session", "node"):
            rows = [f"tcp: [{n}] {s.ip}:3260,1 {s.target}" for n, s in enumerate(disks.sessions.values(), 1)]
            return "\n".join(rows) or "iscsiadm: No active sessions."
        raise TerminalError("use: iscsiadm -m discovery -t st -p HOST, or iscsiadm -m node -T NAME -p HOST -l")

    def lsblk(self, _: "list[str]") -> str:
        spots = {f.source: spot for spot, f in self.d.files.mounts.items()}
        rows = [("NAME", "SIZE", "TYPE", "MOUNTPOINT"), ("sda", _size(self.d.files.own.size), "disk", "/")]
        rows += [(name[5:], _size(s.blocks * BLOCK), "disk", spots.get(name, ""))
                 for name, s in self.d.disks.sessions.items()]
        return table(rows, (8, 8, 6, 20))

    def mkfs(self, args: "list[str]") -> str:
        names = [a for a in args if a.startswith("/dev/")]
        if len(names) != 1:
            raise TerminalError("use: mkfs.ext4 /dev/sdb")
        self.d.format_disk(names[0])
        blocks = self.d.disks.sessions[names[0]].blocks
        return f"Creating filesystem with {blocks} {BLOCK}-byte blocks\nWriting superblocks and file table: done"

    # --- the clock --------------------------------------------------------------------------
    def date(self, args: "list[str]") -> str:
        if self.t.windows:
            now = self.d.wall.date()
            return f"The current date is: {now:%a %m/%d/%Y} {now:%H:%M:%S}"
        queue, when, form, name = list(args), self.d.wall.time, "", ""
        while queue:
            arg = queue.pop(0)
            if arg.startswith("+"):
                form = arg[1:]
            elif arg in ("-d", "--date", "-s", "--set", "-r") and queue or arg.startswith(("--date=", "--set=")):
                flag, _, text = arg.partition("=")
                text = text or queue.pop(0)
                if arg == "-r":  # seconds on a Mac, a file on Linux
                    when = float(text) if text.isdigit() else self.t.disk.entry(text).changed
                    continue
                try:
                    when = moment(text, when)
                except ValueError:
                    raise TerminalError(f"invalid date '{text}'") from None
                name = flag if flag in ("-s", "--set") else name
            elif arg in ("-u", "--utc", "-R", "-I", "-Iseconds"):
                form = {"-R": "%a, %d %b %Y %H:%M:%S +0000", "-I": "%F", "-Iseconds": "%FT%T+00:00"}.get(arg, form)
            else:
                raise TerminalError(f"invalid date '{arg}'" if arg[0] != "-" else f"invalid option -- '{arg[1:2]}'")
        if name:
            if not 1993 <= datetime.fromtimestamp(when, timezone.utc).year <= 2035:
                raise TerminalError("cannot set date: Invalid argument")
            self.t.need("date: cannot set date: Operation not permitted")
            self.d.wall.set(when)
        now = datetime.fromtimestamp(when, timezone.utc)
        known = {"s": str(int(when)), "N": f"{int(when % 1 * 1e9):09d}", "F": f"{now:%Y-%m-%d}", "T": f"{now:%H:%M:%S}", "e": f"{now.day:>2}", "Z": "UTC",
                 "z": "+0000", "R": f"{now:%H:%M}", "D": f"{now:%m/%d/%y}", "n": "\n", "t": "\t", "k": f"{now.hour:>2}", "P": f"{now:%p}".lower(),
                 "l": f"{now.hour % 12 or 12:>2}", "%": "%", "c": f"{now:%a %b} {now.day:>2} {now:%H:%M:%S %Y}", "x": f"{now:%m/%d/%y}", "X": f"{now:%H:%M:%S}",
                 "h": f"{now:%b}", "C": str(now.year // 100), "r": f"{now:%I:%M:%S %p}", "q": str((now.month + 2) // 3)}
        return re.sub(r"%(-?)([a-zA-Z%])", lambda m: (lambda v: re.sub("^[0 ]+(?=.)", "", v) if m[1] else v)(
            known[m[2]] if m[2] in known else now.strftime("%" + m[2])), form or "%a %b %e %H:%M:%S %Z %Y")

    def timedatectl(self, _: "list[str]") -> str:
        now, s = self.d.wall.date(), self.d.time_service
        return (f"               Local time: {now:%a %Y-%m-%d %H:%M:%S} UTC\n"
                f"           Universal time: {now:%a %Y-%m-%d %H:%M:%S} UTC\n"
                f"System clock synchronized: {'yes' if s.chosen else 'no'}\n"
                f"              NTP service: {'active' if s.sources else 'inactive'}")

    def chronyc(self, args: "list[str]") -> str:
        s, now = self.d.time_service, self.d.clock.now
        if args[:2] == ["add", "server"] and len(args) >= 3:
            self.d.sync_time(args[2])
            return "200 OK"
        if args[:1] == ["delete"] and len(args) == 2:
            if args[1] not in s.sources:
                raise TerminalError("503 No such source")
            s.remove(args[1])
            return "200 OK"
        if args[:1] == ["sources"]:
            rows = [("MS Name/IP address", "Stratum", "Poll", "Reach", "LastRx", "Last sample"), ("=" * 78,) + ("",) * 5]
            for source in s.sources.values():
                mark = "*" if source is s.chosen else "+" if source.usable else "?"
                heard = str(round(now - source.heard)) if source.heard >= 0 else "-"
                rows.append((f"^{mark} {source.ip or source.name}", source.stratum if source.stratum < 16 else 0, 6,
                             f"{source.reach:o}", heard, f"{source.offset * 1e6:+.0f}us" if source.reach else ""))
            return "\n".join(["=" * 78 if r[1:] == ("",) * 5 else table([r], (31, 9, 6, 7, 8, 14)) for r in rows])
        if args[:1] == ["tracking"]:
            return "\n".join([
                f"Reference ID    : {s.reference if s.synchronized else '00000000 ()'}",
                f"Stratum         : {s.stratum if s.synchronized else 0}",
                f"System time     : {abs(s.chosen.offset) if s.chosen else 0:.9f} seconds "
                f"{'slow' if s.chosen and s.chosen.offset > 0 else 'fast'} of NTP time",
                f"Root delay      : {s.chosen.delay if s.chosen else 0:.9f} seconds",
                f"Leap status     : {'Normal' if s.synchronized else 'Not synchronised'}"])
        raise TerminalError("use: chronyc sources, chronyc tracking, chronyc add server HOST or chronyc delete HOST")

    def w32tm(self, args: "list[str]") -> str:
        words, s = [a.lower() for a in args], self.d.time_service
        peers = next((a.partition(":")[2] for a in args if a.lower().startswith("/manualpeerlist:")), "")
        if "/config" in words:
            for name in list(s.sources):
                s.remove(name)
            self.d.sync_time(*(p.partition(",")[0] for p in peers.replace('"', "").split()))
            return "The command completed successfully."
        if "/query" in words:
            return "\n".join([f"Leap Indicator: {'0(no warning)' if s.chosen else '3(not synchronized)'}",
                              f"Stratum: {s.stratum if s.chosen else '0 (unspecified)'}",
                              f"Source: {s.chosen.name if s.chosen else 'Local CMOS Clock'}", "Poll Interval: 6 (64s)"])
        if "/resync" in words:
            return "Sending resync command to local computer\nThe command completed successfully." if s.chosen else \
                "The computer did not resync because no time data was available."
        raise TerminalError("use: w32tm /query /status, or w32tm /config /manualpeerlist:HOST /syncfromflags:manual")

    # --- the log ------------------------------------------------------------------------------
    def logger(self, args: "list[str]") -> str:
        severity, host, tag, words, queue = 5, "", "user", [], list(args)
        while queue:
            arg = queue.pop(0)
            if arg in ("-p", "-n", "-t") and queue:
                value = queue.pop(0)
                if arg == "-p":
                    name = value.rpartition(".")[2].replace("error", "err").replace("warn", "warning").replace(
                        "warninging", "warning")
                    if name not in SHORT:
                        raise TerminalError(f"unknown priority name: {value}")
                    severity = SHORT.index(name)
                elif arg == "-n":
                    host = value
                else:
                    tag = value
            else:
                words.append(arg)
        text = " ".join(words) or self.t.stdin or ""
        journal, hosts = self.d.journal, self.d.journal.hosts
        if host:
            journal.hosts = [host]
        try:
            journal.add(text, severity, tag, 1)
        finally:
            journal.hosts = hosts
        return ""

    # --- SNMP -----------------------------------------------------------------------------------
    @staticmethod
    def _snmp(args: "list[str]") -> "tuple[str, list[str]]":
        community, rest, queue = "public", [], list(args)
        while queue:
            arg = queue.pop(0)
            if arg == "-c" and queue:
                community = queue.pop(0)
            elif arg == "-v" and queue:
                queue.pop(0)
            elif not arg.startswith("-"):
                rest.append(arg)
        if not rest:
            raise TerminalError("use: snmpwalk -v2c -c public HOST NAME")
        return community, rest

    def snmpwalk(self, args: "list[str]") -> str:
        community, (host, *names) = self._snmp(args)
        try:
            rows = self.d.snmp_walk(host, *names or ("mib-2",), community=community)
        except SnmpError as exc:
            return exc.message
        return "\n".join(f"{name} = {value}" for name, value in rows.items()) or \
            f"{names[0] if names else 'mib-2'} = No Such Object available on this agent at this OID"

    def snmpget(self, args: "list[str]") -> str:
        from ..packets.snmp import GET, NULL, Value
        from ..services.snmp import ask, label, number, show
        community, (host, *names) = self._snmp(args)
        if not names:
            raise TerminalError("Missing object name")
        ip = self.d.resolve(host)
        wanted = [(number(n), Value(NULL)) for n in names]
        try:
            reply = self.d._wait(lambda done: ask(self.d, ip, community, GET, wanted, done))
        except SnmpError as exc:
            return exc.message
        return "\n".join(f"{label(name)} = {show(value)}" for name, value in reply.bindings)

    def snmpset(self, args: "list[str]") -> str:
        community, (host, *rest) = self._snmp(args)
        if len(rest) != 3 or rest[1] not in ("i", "s") or rest[1] == "i" and not rest[2].lstrip("-").isdigit():
            raise TerminalError("use: snmpset -v2c -c private HOST NAME i NUMBER (or s TEXT)")
        try:
            self.d.snmp_set(host, rest[0], int(rest[2]) if rest[1] == "i" else rest[2], community)
        except SnmpError as exc:
            return exc.message
        return f"{rest[0]} = {'INTEGER' if rest[1] == 'i' else 'STRING'}: {rest[2]}"

    # --- services --------------------------------------------------------------------------------
    def socat(self, _: "list[str]") -> str:
        balancer = getattr(self.d, "balancer", None)
        if not balancer:
            raise TerminalError("/run/haproxy.sock: No such file or directory")
        text = (self.t.stdin or "").strip()
        found = re.fullmatch(r"set server (\S+)/(\S+) state (ready|drain|maint)", text)
        if found:
            balancer.set_state(*found.groups())
            return ""
        if text == "show stat":
            rows = ["# pxname,svname,status,scur,stot,econ,qcur"]
            return "\n".join(rows + [",".join(map(str, (a, b, c, d_, e, f, g)))
                                     for a, b, c, d_, e, f, g in balancer.stats()])
        return 'Unknown command. Use "show stat", or "set server POOL/SERVER state ready|drain|maint".'


def _size(size: float) -> str:
    for unit, much in (("T", 1e12), ("G", 1e9), ("M", 1e6), ("K", 1e3)):
        if size >= much:
            return f"{size / much:.1f}{unit}" if size < 10 * much else f"{size / much:.0f}{unit}"
    return f"{size:.0f}"
