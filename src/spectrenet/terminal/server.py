"""Commands of Linux and Windows machines for files, clocks, logs, SNMP, network disks and services."""
from __future__ import annotations

import posixpath
import re
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Callable

from ..addresses import is_any
from ..errors import (ConfigurationError, FileError, NoFileError, ProxyError, SnmpError, SpectreError, TcpRefusedError,
                      TerminalError, TcpTimeoutError, TcpUnreachableError, TransportError, NetworkError, DnsError)
from ..files import BLOCK, tidy
from ..packets.http import split_url
from ..packets.syslog import SHORT
from .base import table

if TYPE_CHECKING:
    from ..devices import PC
    from .host import HostTerminal

GB = 10 ** 9


def virtual_files(d: "PC") -> "dict[str, Callable[[], str]]":
    """Files that are not kept anywhere, because what is in them is known already."""
    r = d.resolver
    out: "dict[str, Callable[[], str]]" = {
        "/etc/hosts": lambda: "\n".join(["127.0.0.1\tlocalhost", *(
            f"{ip}\t{name}" for name, ip in [*r.hosts.items(), *r.hosts6.items()])]),
        "/etc/resolv.conf": lambda: "\n".join([*([f"search {r.domain}"] if r.domain else []),
                                               *(f"nameserver {s}" for s in r.in_use)]),
        "/etc/fstab": lambda: "\n".join(f"{source} {spot} {'ext4' if source.startswith('/dev/') else 'nfs'} "
                                        "_netdev,x-systemd.automount 0 0" for spot, source in d.files.wanted.items()),
        "/var/log/syslog": lambda: "\n".join(log_lines(d)),
    }
    web = getattr(d, "web", None)
    if web:
        out["/var/log/squid/access.log"] = lambda: "\n".join(web.log)
    return out


def log_lines(d: "PC") -> "list[str]":
    """Its own log, with the lines that others sent here."""
    lines = [(n.time, d.journal.line(n)) for n in d.journal.notes]
    if d.log_server:
        lines += [(e.time, str(e)) for e in d.log_server.entries]
    return [text for _, text in sorted(lines, key=lambda pair: pair[0])]


class ServerCommands:
    """``terminal.stdin`` holds what came through a pipe."""

    def __init__(self, terminal: "HostTerminal") -> None:
        self.t, self.d = terminal, terminal.device

    def commands(self) -> "dict[str, tuple[Callable[[list[str]], str], str]]":
        return {
            "cat": (self.cat, "show files, such as /etc/hosts or /var/log/syslog"),
            "type": (self.cat, "the same, Windows style"),
            "ls": (self.ls, "list files (-l for sizes)"),
            "dir": (self.ls, "the same, Windows style"),
            "cd": (self.cd, "go to another folder"),
            "pwd": (lambda _: self.t.cwd, "show which folder this is"),
            "echo": (lambda args: " ".join(a for a in args if a != "-e"), "repeat some text (echo TEXT > FILE)"),
            "cp": (self.cp, "copy a file"),
            "copy": (self.cp, "the same, Windows style"),
            "rm": (self.rm, "delete files"),
            "del": (self.rm, "the same, Windows style"),
            "mkdir": (self.mkdir, "make a folder"),
            "grep": (self.grep, "only show lines with a text (-i, -v, -c)"),
            "findstr": (self.grep, "the same, Windows style"),
            "head": (lambda args: self.part(args, False), "the first lines (-n 10)"),
            "tail": (lambda args: self.part(args, True), "the last lines (-n 10)"),
            "wc": (self.wc, "count lines, words and letters"),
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
            "journalctl": (self.journalctl, "show the log (-n 20, -t haproxy, -p err)"),
            "snmpwalk": (self.snmpwalk, "ask a device about itself (snmpwalk -v2c -c public HOST ifTable)"),
            "snmpget": (self.snmpget, "ask for one value (snmpget -v2c -c public HOST sysName.0)"),
            "snmpset": (self.snmpset, "change a value (snmpset -v2c -c private HOST ifAdminStatus.1 i 2)"),
            "systemctl": (self.systemctl, "start, stop, reload or look at a service (ssh, nginx, haproxy, squid)"),
            "socat": (self.socat, 'ask the load balancer (echo "show stat" | socat stdio /run/haproxy.sock)'),
            "export": (self.export, "export http_proxy=http://HOST:3128 uses a proxy"),
            "unset": (self.unset, "unset http_proxy goes back to no proxy"),
        }

    # --- files -------------------------------------------------------------------------
    def path(self, text: str) -> str:
        text = re.sub(r"^[A-Za-z]:", "", text).replace("\\", "/") if self.t.windows else text
        if self.t.windows and text.lower().startswith("/users/user"):
            text = "/home/user" + text[11:]
        if text == "~" or text.startswith("~/"):
            text = "/home/user" + text[1:]
        return tidy(posixpath.join(self.t.cwd, text))

    def read(self, name: str) -> str:
        path = self.path(name)
        if self.t.windows and path.lower().endswith("/drivers/etc/hosts"):
            path = "/etc/hosts"
        found = virtual_files(self.d).get(path)
        if found:
            return found()
        try:
            return self.d.read_file(path)
        except SpectreError as exc:
            raise _named(exc, name) from None

    def write(self, name: str, text: str, more: bool = False) -> None:
        """What > and >> do."""
        path = self.path(name)
        if path == "/etc/hosts" and more:
            for line in text.splitlines():
                ip, *names = line.partition("#")[0].split() or [""]
                if names and is_any(ip):
                    for host in names:
                        self.d.resolver.add_host(host, ip)
            return
        if path in virtual_files(self.d):
            raise TerminalError(f"{name}: Permission denied")
        try:
            old = ""
            if more:
                try:
                    old = self.d.read_file(path)
                except NoFileError:
                    pass
            self.d.write_file(path, old + text)
        except SpectreError as exc:
            raise _named(exc, name) from None

    def _input(self, names: "list[str]") -> str:
        """The files that were named, or what came through the pipe."""
        if names:
            return "\n".join(self.read(n).rstrip("\n") for n in names)
        if self.t.stdin is None:
            raise TerminalError("name a file, or send something through a pipe")
        return self.t.stdin

    def cat(self, args: "list[str]") -> str:
        return self._input([a for a in args if not a.startswith("-")])

    def ls(self, args: "list[str]") -> str:
        flags = "".join(a[1:] for a in args if a.startswith("-"))
        names = [a for a in args if not a.startswith("-") and not (self.t.windows and a.startswith("/") and len(a) == 2)]
        out = []
        for name in names or ["."]:
            path = self.path(name)
            try:
                entries = [(e.name, e.folder, e.size) for e in self.d.list_files(path)]
            except SpectreError as exc:
                raise TerminalError(f"cannot access '{name}': {_reason(exc)}") from None
            for full, text in virtual_files(self.d).items():
                if posixpath.dirname(full) == path or full == path:
                    entries.append((posixpath.basename(full), False, len(text())))
            entries += [(posixpath.basename(m), True, 0) for m in [*self.d.files.mounts, *self.d.files.wanted]
                        if m != "/" and posixpath.dirname(m) == path]
            entries = sorted(dict.fromkeys(entries))
            if len(names) > 1:
                out.append(f"{name}:")
            if self.t.windows:
                out += [f"{'<DIR>' if folder else size:>14} {n}" for n, folder, size in entries]
            elif "l" in flags:
                out += [f"{'drwxr-xr-x' if folder else '-rw-------' if n == 'id_ed25519' else '-rw-r--r--'} root root "
                        f"{4096 if folder else size:>10} {n}" for n, folder, size in entries]
            else:
                out.append("  ".join(n for n, _, _ in entries))
        return "\n".join(out)

    def cd(self, args: "list[str]") -> str:
        path = self.path(args[0]) if args else "/home/user"
        try:
            found = self.d.list_files(path)
        except SpectreError as exc:
            raise TerminalError(f"{args[0]}: {_reason(exc)}") from None
        if len(found) == 1 and not found[0].folder and found[0].name == posixpath.basename(path):
            try:
                self.d.read_bytes(path)
                raise TerminalError(f"{args[0]}: Not a directory")
            except (FileError, NoFileError):
                pass  # a folder with one file of the same name
        self.t.cwd = path
        return ""

    def cp(self, args: "list[str]") -> str:
        names = [a for a in args if not a.startswith("-")]
        if len(names) != 2:
            raise TerminalError("use: cp FILE NEW")
        text = self.read(names[0])
        target = names[1]
        path = self.path(target)
        if path in self.d.files.mounts or path in self.d.files.wanted or path in self.d.files.own.folders:
            target = path + "/" + posixpath.basename(self.path(names[0]))
        self.write(target, text)
        return ""

    def rm(self, args: "list[str]") -> str:
        names = [a for a in args if not a.startswith("-")]
        if not names:
            raise TerminalError("missing operand")
        for name in names:
            path = self.path(name)
            if path in virtual_files(self.d):
                raise TerminalError(f"cannot remove '{name}': Permission denied")
            try:
                self.d.remove_file(path)
            except SpectreError as exc:
                raise TerminalError(f"cannot remove '{name}': {_reason(exc)}") from None
        return ""

    def mkdir(self, args: "list[str]") -> str:
        for name in (a for a in args if not a.startswith("-")):
            path, parents = self.path(name), "-p" in args
            todo = [path]
            while parents and posixpath.dirname(todo[0]) != "/":
                todo.insert(0, posixpath.dirname(todo[0]))
            for step in todo:
                try:
                    self.d.make_folder(step)
                except SpectreError as exc:
                    if not (parents and exc.message.endswith("File exists")):
                        raise TerminalError(f"cannot create directory '{name}': {_reason(exc)}") from None
        return ""

    def grep(self, args: "list[str]") -> str:
        flags = "".join(a[1:].lower() for a in args if a[:1] in "-/" and len(a) > 1 and "/" not in a[1:]
                        and len(a) < 5)
        rest = [a for a in args if not (a[:1] in "-/" and len(a) > 1 and "/" not in a[1:] and len(a) < 5)]
        if not rest:
            raise TerminalError("use: grep TEXT FILE")
        try:
            wanted = re.compile(rest[0], re.I if "i" in flags else 0)
        except re.error:
            wanted = re.compile(re.escape(rest[0]), re.I if "i" in flags else 0)
        lines = [x for x in self._input(rest[1:]).splitlines() if bool(wanted.search(x)) != ("v" in flags)]
        return str(len(lines)) if "c" in flags else "\n".join(lines)

    def part(self, args: "list[str]", last: bool) -> str:
        count, names, queue = 10, [], list(args)
        while queue:
            arg = queue.pop(0)
            if arg == "-n" and queue:
                arg = "-" + queue.pop(0).lstrip("-+")
            if re.fullmatch(r"-n?\d+", arg):
                count = int(arg.lstrip("-n"))
            elif not arg.startswith("-"):
                names.append(arg)
        lines = self._input(names).splitlines()
        return "\n".join((lines[-count:] if count else []) if last else lines[:count])

    def wc(self, args: "list[str]") -> str:
        text = self._input([a for a in args if not a.startswith("-")])
        counts = {"l": len(text.splitlines()), "w": len(text.split()), "c": len(text.encode())}
        flags = "".join(a[1:] for a in args if a.startswith("-")) or "lwc"
        return " ".join(str(counts[f]) for f in "lwc" if f in flags)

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
        if args[:1] in (["-s"], ["--set"]):
            text = " ".join(args[1:])
            for form in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d", "%H:%M:%S"):
                try:
                    when = datetime.strptime(text, form)
                except ValueError:
                    continue
                if form == "%H:%M:%S":
                    now = self.d.wall.date()
                    when = when.replace(year=now.year, month=now.month, day=now.day)
                if not 1993 <= when.year <= 2035:
                    break
                self.d.wall.set(when.replace(tzinfo=timezone.utc).timestamp())
                return self.date([])
            raise TerminalError(f"invalid date '{text}'")
        now = self.d.wall.date()
        return f"{now:%a %b} {now.day:>2} {now:%H:%M:%S} UTC {now.year}"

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

    def journalctl(self, args: "list[str]") -> str:
        def after(flag: str) -> str:
            return next((args[n + 1] for n, a in enumerate(args[:-1]) if a == flag), "")
        notes, tag, level, count = list(self.d.journal.notes), after("-t") or after("-u"), after("-p"), after("-n")
        if tag:
            notes = [n for n in notes if n.tag.startswith(tag)]
        if level:
            if level not in SHORT and level not in "01234567":
                raise TerminalError(f"Unknown log level {level}")
            limit = int(level) if level.isdigit() else SHORT.index(level)
            notes = [n for n in notes if n.severity <= limit]
        if count.isdigit():
            notes = notes[-int(count):] if int(count) else []
        return "\n".join(map(self.d.journal.line, notes)) or "-- No entries --"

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
    def systemctl(self, args: "list[str]") -> str:
        words = [a.removesuffix(".service") for a in args if not a.startswith("-")]
        if len(words) != 2 or words[0] not in ("start", "stop", "restart", "reload", "status", "is-active"):
            raise TerminalError("use: systemctl start|stop|restart|reload|status SERVICE")
        what, name = words
        d, own = self.d, getattr(self.d, "service", "")
        if name == own:
            part = getattr(d, "balancer", None) or d.web  # type: ignore[attr-defined]
            running, start, stop = part.running, part.start, part.stop
        elif name in ("ssh", "sshd"):
            def change(on: bool) -> None:
                for line in d.logins.lines.values():
                    if line.remote:
                        line.transport = line.transport | {"ssh"} if on else line.transport - {"ssh"}
                d.doors.sync()
            running, start, stop = 22 in d.stack.tcp.listeners, lambda: change(True), lambda: change(False)
        elif name in ("nginx", "apache2", "httpd") and d.http_servers:
            servers = list(d.http_servers.values())
            running = any(s.running for s in servers)

            def start() -> None:
                for s in servers:
                    s.start()

            def stop() -> None:
                for s in servers:
                    s.close()
        else:
            raise TerminalError(f"Unit {name}.service could not be found.")
        if what in ("status", "is-active"):
            state = "active" if running else "inactive"
            if what == "is-active":
                return state
            return f"● {name}.service\n     Active: {state} ({'running' if running else 'dead'})"
        if what == "stop":
            stop()
        elif what == "reload" and not running:
            raise TerminalError(f"{name}.service is not active, cannot reload.")
        else:
            if name == own:
                try:
                    d.reload()  # type: ignore[attr-defined]
                except ConfigurationError as exc:
                    raise TerminalError(f"Job for {name}.service failed: {exc.message}") from None
            if what == "restart":
                stop()
            start()
        return ""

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

    # --- the web ------------------------------------------------------------------------------------
    def export(self, args: "list[str]") -> str:
        name, equals, value = " ".join(args).partition("=")
        value = value.strip("\"'")
        if not equals:
            raise TerminalError("use: export http_proxy=http://HOST:3128")
        if name.lower() == "http_proxy":
            self.d.set_proxy(value or None, self.d.no_proxy)
        elif name.lower() == "no_proxy":
            self.d.no_proxy = [v.strip().lower() for v in value.split(",") if v.strip()]
        return ""

    def unset(self, args: "list[str]") -> str:
        for name in args:
            if name.lower() == "http_proxy":
                self.d.proxy = None
            elif name.lower() == "no_proxy":
                self.d.no_proxy = []
        return ""

    def curl(self, args: "list[str]") -> str:
        options: "dict[str, list[str]]" = {}
        flags, urls, queue = "", [], list(args)
        while queue:
            arg = queue.pop(0)
            arg = {"--proxy": "-x", "--cookie": "-b", "--cookie-jar": "-c", "--header": "-H", "--data": "-d",
                   "--request": "-X", "--output": "-o", "--head": "-I", "--include": "-i"}.get(arg, arg)
            if re.fullmatch("-[xbcHdXo]", arg):
                if not queue:
                    return f"curl: option {arg}: requires parameter"
                options.setdefault(arg[1], []).append(queue.pop(0))
            elif arg.startswith("-"):
                flags += arg.lstrip("-") if not arg.startswith("--") else ""
            else:
                urls.append(arg)
        if len(urls) != 1:
            return "curl: try 'curl http://host/path'"
        url = urls[0]
        parts = split_url(url)
        if not parts:
            return "curl: (3) URL rejected: only http:// addresses are supported"
        host, port, path = parts
        headers = {}
        for line in options.get("H", []):
            name, _, value = line.partition(":")
            headers[name.strip()] = value.strip()
        cookies = []
        for text in options.get("b", []):
            try:
                cookies += [text] if "=" in text else [
                    "=".join(line.split("\t")[5:7]) for line in self.read(text).splitlines()
                    if line.count("\t") == 6 and line.split("\t")[0] == host]
            except TerminalError:
                pass  # curl goes on without cookies too
        if cookies:
            headers["Cookie"] = "; ".join(cookies)
        body = "&".join(options.get("d", []))
        method = options.get("X", ["HEAD" if "I" in flags else "POST" if body else "GET"])[-1].upper()
        start = self.d.clock.now

        def since() -> int:
            return round((self.d.clock.now - start) * 1000)

        try:
            answer = self.d.http_request(url, method, body, headers=headers, proxy=options.get("x", [None])[-1])
        except ProxyError as exc:
            if isinstance(exc.__cause__, (TransportError, NetworkError)):
                return f"curl: (7) {exc.message}"
            return f"curl: (5) {exc.message}"
        except DnsError:
            return f"curl: (6) Could not resolve host: {host.strip('[]')}"
        except TcpRefusedError:
            return (f"curl: (7) Failed to connect to {host.strip('[]')} port {port} after {since()} ms: "
                    "Couldn't connect to server")
        except (TransportError, NetworkError) as exc:
            if isinstance(exc, (TcpTimeoutError, TcpUnreachableError, NetworkError)):
                number = 28 if isinstance(exc, TcpTimeoutError) else 7
                return (f"curl: ({number}) Failed to connect to {host.strip('[]')} port {port} after {since()} ms: "
                        + ("Connection timed out" if number == 28 else "Couldn't connect to server"))
            return f"curl: (52) {exc.message}"
        if "c" in options:
            rows = [value.partition(";")[0].partition("=") for name, value in answer.headers
                    if name.lower() == "set-cookie"]
            if rows:
                self.write(options["c"][-1], "".join(f"{host}\tFALSE\t/\tFALSE\t0\t{k}\t{v}\n" for k, _, v in rows))
        text = answer.body.decode("utf-8", "replace")
        if "o" in options:
            self.write(options["o"][-1], text)
            text = ""
        if "i" in flags or "I" in flags:
            head = "\n".join([answer.start, *(f"{k}: {v}" for k, v in answer.headers)])
            return f"{head}\n\n{text}"
        return text


def _reason(error: SpectreError) -> str:
    return error.message.rpartition(": ")[2] if isinstance(error, (FileError, NoFileError)) or ": " in error.message \
        else error.message


def _named(error: SpectreError, name: str) -> TerminalError:
    return TerminalError(f"{name}: {_reason(error)}")


def _size(size: float) -> str:
    for unit, much in (("T", 1e12), ("G", 1e9), ("M", 1e6), ("K", 1e3)):
        if size >= much:
            return f"{size / much:.1f}{unit}" if size < 10 * much else f"{size / much:.0f}{unit}"
    return f"{size:.0f}"
