"""Programs, accounts, services and packages on Linux, and the parts of them that a Mac has too."""
from __future__ import annotations

import posixpath
import re
import zlib
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any, Callable

from .. import layout
from ..addresses import is_any
from ..computer import Process, terminal_name
from ..daemons import Daemon
from ..errors import ConfigurationError, ServiceError, SpectreError, TerminalError
from ..net_settings import read_netplan, take
from ..packages import Package, sizes
from ..packets.syslog import SHORT
from .editor import edit
from .shell import Exact
from .unix_files import human, options

if TYPE_CHECKING:
    from ..people import Account
    from .host import HostTerminal
    from .unix_files import Table

SIGNALS = {"HUP": 1, "INT": 2, "QUIT": 3, "KILL": 9, "USR1": 10, "USR2": 12, "TERM": 15, "CONT": 18, "STOP": 19}


def clock(seconds: float) -> str:
    """0:07 minutes of work, as ps shows them."""
    return f"{int(seconds // 60)}:{int(seconds % 60):02d}"


def up_for(seconds: float) -> str:
    """As uptime says it."""
    minutes = int(seconds // 60)
    days, hours, minutes = minutes // 1440, minutes // 60 % 24, minutes % 60
    day = f"{days} day{'s' * (days != 1)}, " if days else ""
    return day + (f"{hours:>2}:{minutes:02d}" if hours else f"{minutes} min")


class SystemCommands:
    def __init__(self, terminal: "HostTerminal") -> None:
        self.t, self.d, self.disk = terminal, terminal.device, terminal.disk

    @property
    def s(self) -> Any:
        return self.d.system

    def shared(self) -> "Table":
        """What a Mac has as well."""
        return {
            "ps": (self.ps, "what runs now (ps aux, ps -ef)"),
            "kill": (self.kill, "end a program by its number, or a job (kill 1234, kill -9 1234, kill %1)"),
            "pgrep": (self.pgrep, "the numbers of programs with a name (-l names too)"),
            "pkill": (lambda args: self.pgrep(args, True), "end programs by name"),
            "killall": (lambda args: self.pgrep(args, True), "the same"),
            "uptime": (self.uptime, "for how long it has been on"),
            "who": (self.who, "who is signed in"),
            "w": (self.w, "the same, with what they do"),
            "last": (self.last, "who was signed in, and when it was started"),
            "id": (self.id, "your number and groups"),
            "groups": (self.groups, "the groups somebody is in"),
            "whoami": (lambda _: self.t.account.name, "show who you are"),
            "sudo": (self.sudo, "do something as root (sudo COMMAND, sudo -i, sudo -u ann COMMAND)"),
            "su": (self.su, "go on as somebody else (su - ann)"),
            "passwd": (self.passwd, "change your password, or as root anybody's"),
            "crontab": (self.crontab, "commands at set times (crontab -e, -l, -r, crontab FILE)"),
            "env": (self.env, "the variables that programs see"),
            "printenv": (self.env, "the same, or one of them"),
            "nohup": (self.nohup, "run something that goes on when you leave (nohup COMMAND &)"),
            "which": (self.which, "where a program is"),
            "nano": (lambda args: edit(self.t, "nano", args), "change a file, line by line (see docs/systems.md)"),
            "vi": (lambda args: edit(self.t, "vi", args), "the same, with vi's commands for lines"),
            "vim": (lambda args: edit(self.t, "vi", args), "the same"),
            "bash": (self.shell, "run a script (bash FILE, bash -c 'COMMANDS')"),
            "sh": (self.shell, "the same"),
            "reboot": (lambda args: self.power("reboot", args), "start the computer again"),
            "halt": (lambda args: self.power("halt", args), "switch it off"),
            "shutdown": (self.shutdown, "switch it off, or start it again (shutdown now, shutdown -r now)"),
            "sync": (lambda _: "", "write everything to the disk"),
            "nproc": (lambda _: str(self.s.hardware.cores), "how many processors there are"),
            "true": (lambda _: "", "do nothing, and succeed"),
            "htop": (self.top, "what runs, and how busy the computer is"),
            "cowsay": (self.cowsay, "a cow says it"),
            "watch": (self.watch, "run a command again and again (-n SECONDS)"),
        }

    def commands(self) -> "Table":
        return {
            **self.shared(),
            "top": (self.top, "what runs, and how busy the computer is (top -bn1)"),
            "free": (self.free, "how much memory is in use (-h)"),
            "lscpu": (self.lscpu, "about the processor"),
            "dmesg": (self.dmesg, "what the system said while it started"),
            "lastlog": (self.last, "who was signed in"),
            "useradd": (self.useradd, "make an account (useradd -m -s /bin/bash -G sudo ann)"),
            "usermod": (self.usermod, "change an account (usermod -aG sudo ann, -L lock, -s SHELL)"),
            "userdel": (self.userdel, "delete an account (-r with its home folder)"),
            "adduser": (self.adduser, "make an account, with questions (adduser ann, adduser ann sudo)"),
            "deluser": (self.deluser, "delete an account, or take it out of a group"),
            "groupadd": (self.groupadd, "make a group"),
            "addgroup": (self.groupadd, "the same"),
            "groupdel": (self.groupdel, "delete a group"),
            "delgroup": (self.groupdel, "the same"),
            "chpasswd": (self.chpasswd, 'set passwords (echo "ann:secret" | sudo chpasswd)'),
            "getent": (self.getent, "look something up (getent passwd ann, getent hosts NAME)"),
            "systemctl": (self.systemctl, "services: status, start, stop, restart, reload, enable, disable, list-units"),
            "service": (self.service, "the older way (service nginx restart)"),
            "journalctl": (self.journalctl, "the log (-u nginx, -n 20, -p err, -k, -b, -f, --since '10 min ago')"),
            "snap": (self.snap, "programs from the snap store (snap install multipass, snap list, snap remove)"),
            "apt": (self.apt, "programs: apt update, install, remove, list --installed, search, show, upgrade"),
            "apt-get": (self.apt, "the same"),
            "apt-cache": (self.apt, "the same, for search, show and policy"),
            "dpkg": (self.dpkg, "what is installed (dpkg -l, -L PACKAGE, -S FILE, -s PACKAGE)"),
            "netplan": (self.netplan, "use the settings in /etc/netplan (netplan apply, try, get)"),
            "resolvectl": (self.resolvectl, "DNS: resolvectl status, query NAME, flush-caches, dns eth0 ADDRESS"),
            "hostnamectl": (self.hostnamectl, "the name of this computer (hostnamectl set-hostname NAME)"),
            "loginctl": (self.loginctl, "who is signed in"),
            "lsb_release": (lambda _: "Distributor ID:\tSpectre\nDescription:\tSpectre Linux 1 (simulated)\nRelease:\t1\nCodename:\tstable",
                            "which system this is (-a)"),
            "poweroff": (lambda args: self.power("halt", args), "switch the computer off"),
            "sysctl": (self.sysctl, "settings of the kernel (sysctl net.ipv4.ip_forward)"),
            "lsof": (self.lsof, "which program has a port open (lsof -i)"),
            "apache2ctl": (self._apachectl, "the web server"),
            "visudo": (lambda args: edit(self.t, "nano", ["/etc/sudoers"]), "change who may use sudo"),
        }

    def _root(self, text: str) -> None:
        if not self.t.account.almighty:
            raise self.t.plain(text)

    def _pool(self) -> "list[Process]":
        return self.s.processes(self.t)

    # --- programs ----------------------------------------------------------------------------------------
    def ps(self, args: "list[str]") -> str:
        text = "".join(a.lstrip("-") for a in args if not a.isdigit() and "," not in a and "=" not in a)
        pool, me = self._pool(), self.t.pid
        now = Process(self.s.new_pid("ps"), me, self.t.account.name, "ps", " ".join(["ps", *args]), self.s.now, 4400, 11000,
                      terminal_name(self.d.os, self.t.line.name), "R+")
        if "-p" in args and args[-1:] != ["-p"]:
            wanted = set(re.findall(r"\d+", args[args.index("-p") + 1]))
            pool, text = [p for p in pool if str(p.pid) in wanted], text.replace("p", "", 1) + "e"
        elif "-C" in args and args[-1:] != ["-C"]:
            pool, text = [p for p in pool if p.name == args[args.index("-C") + 1]], "e"
        else:
            pool.append(now)
        if "-o" in args or "-eo" in args or "-axo" in args:
            flag = next(a for a in ("-o", "-eo", "-axo") if a in args)
            return self._ps_columns(pool, args[args.index(flag) + 1:][:1])
        total = self.s.hardware.memory * 1024 * 1024 * .97
        every = "aux" in text or "ax" in text or "ef" in text or "e" in text or "A" in text
        if not every:
            pool = [p for p in pool if p.terminal == now.terminal]
        if "u" in text and "x" in text or text in ("au", "u"):
            rows = [f"{'USER':<10} {'PID':>7} {'%CPU':>4} {'%MEM':>4} {'VSZ':>6} {'RSS':>5} {'TTY':<8} {'STAT':<4} {'START':<5}  {'TIME':>4} COMMAND"]
            for p in pool:
                age = max(self.s.now - p.started, 1)
                rows.append(f"{_short(p.user):<10} {p.pid:>7} {min(99.9, 100 * p.used / age):>4.1f} {100 * p.memory / total:>4.1f} {p.virtual:>6} {p.memory:>5} "
                            f"{p.terminal:<8} {p.state + ('s' if p.service or p.pid == 1 or p.name in ('bash', 'zsh') else ''):<4} {self._began(p):<5}  "
                            f"{clock(p.used):>4} {p.command}")
            return "\n".join(rows)
        if "f" in text:
            rows = [f"{'UID':<8} {'PID':>7} {'PPID':>7} {'C':>2} {'STIME':<5} {'TTY':<8} {'TIME':>8} CMD"]
            rows += [f"{_short(p.user):<8} {p.pid:>7} {p.parent:>7}  0 {self._began(p):<5} {p.terminal:<8} 00:{int(p.used // 60):02d}:{int(p.used % 60):02d} {p.command}"
                     for p in pool]
            return "\n".join(rows)
        if "x" in text:
            return "\n".join([f"{'PID':>7} {'TTY':<8} {'STAT':<4}   TIME COMMAND", *(
                f"{p.pid:>7} {p.terminal:<8} {p.state:<4}   {clock(p.used)} {p.command}" for p in pool)])
        return "\n".join([f"{'PID':>7} {'TTY':<8} {'TIME':>8} CMD", *(
            f"{p.pid:>7} {p.terminal:<8} 00:{int(p.used // 60):02d}:{int(p.used % 60):02d} {p.name}" for p in pool)])

    def _ps_columns(self, pool: "list[Process]", names: "list[str]") -> str:
        total, rows = self.s.hardware.memory * 1024 * 1024 * .97, []
        columns = [c.strip() for c in (names or ["pid"])[0].split(",")]
        known: "dict[str, tuple[str, Callable[[Process], str], bool]]" = {
            "pid": ("PID", lambda p: str(p.pid), True), "ppid": ("PPID", lambda p: str(p.parent), True), "user": ("USER", lambda p: _short(p.user), False),
            "comm": ("COMMAND", lambda p: p.name, False), "cmd": ("CMD", lambda p: p.command, False), "args": ("COMMAND", lambda p: p.command, False),
            "command": ("COMMAND", lambda p: p.command, False), "rss": ("RSS", lambda p: str(p.memory), True), "vsz": ("VSZ", lambda p: str(p.virtual), True),
            "%mem": ("%MEM", lambda p: f"{100 * p.memory / total:.1f}", True), "pmem": ("%MEM", lambda p: f"{100 * p.memory / total:.1f}", True),
            "%cpu": ("%CPU", lambda p: f"{min(99.9, 100 * p.used / max(self.s.now - p.started, 1)):.1f}", True), "tty": ("TT", lambda p: p.terminal, False),
            "stat": ("STAT", lambda p: p.state, False), "state": ("S", lambda p: p.state[0], False), "time": ("TIME", lambda p: clock(p.used), True)}
        bare = [c.partition("=")[0] for c in columns]
        bad = next((c for c in bare if c not in known), None)
        if bad:
            raise TerminalError(f"error: unknown user-defined format specifier \"{bad}\"")
        if not all("=" in c for c in columns):
            rows.append([known[c][0] for c in bare])
        rows += [[known[c][1](p) for c in bare] for p in pool]
        wide = [max(len(r[n]) for r in rows) for n in range(len(bare))]
        return "\n".join(" ".join(f"{c:>{w}}" if known[k][2] else f"{c:<{w}}" for c, w, k in zip(r, wide, bare)).rstrip() for r in rows)

    def _began(self, p: Process) -> str:
        when, now = self.d.wall.date(p.started), self.d.wall.date()
        return f"{when:%H:%M}" if now - when < timedelta(days=1) else f"{when:%b%d}"

    def _load(self) -> str:
        busy = len(self.d._programs) * .1 + .02
        return ", ".join(f"{busy * part:.2f}" for part in (1, .7, .4))

    def uptime(self, args: "list[str]") -> str:
        since = self.s.now - self.s.booted
        if "-p" in args:
            return f"up {up_for(since).strip().replace(' min', ' minutes')}"
        people = len(self._visitors())
        return f" {self.d.wall.date():%H:%M:%S} up {up_for(since)},  {people} user{'s' * (people != 1)},  load average: {self._load()}"

    def top(self, args: "list[str]") -> str:
        pool, (total, used, cached) = self._pool(), layout.memory(self.s)
        head = (f"top -{self.uptime([])[0:]}\nTasks: {len(pool):>3} total,   1 running, {len(pool) - 1:>3} sleeping,   0 stopped,   0 zombie\n"
                f"%Cpu(s):  0.3 us,  0.2 sy,  0.0 ni, 99.5 id,  0.0 wa,  0.0 hi,  0.0 si,  0.0 st\n"
                f"MiB Mem : {total / 1024:>8.1f} total, {(total - used - cached) / 1024:>8.1f} free, {used / 1024:>8.1f} used, {cached / 1024:>8.1f} buff/cache\n"
                f"MiB Swap: {0:>8.1f} total, {0:>8.1f} free, {0:>8.1f} used. {(total - used) / 1024:>8.1f} avail Mem\n\n"
                f"{'PID':>7} {'USER':<8} {'PR':>3} {'NI':>3} {'VIRT':>7} {'RES':>6} {'SHR':>6} S  %CPU  %MEM     TIME+ COMMAND")
        rows = [f"{p.pid:>7} {_short(p.user):<8} {20:>3} {0:>3} {p.virtual:>7} {p.memory:>6} {p.memory * 2 // 3:>6} {p.state[0]} {min(99.9, 100 * p.used / max(self.s.now - p.started, 1)):>5.1f} "
                f"{100 * p.memory / total:>5.1f} {int(p.used // 60):>6}:{p.used % 60:05.2f} {p.name}"
                for p in sorted(pool, key=lambda p: (-p.memory, p.pid))[:None if any("b" in a for a in args) else 17]]
        return "\n".join([head, *rows])

    def kill(self, args: "list[str]") -> str:
        if args[:1] == ["-l"]:
            return " ".join(f"{n:>2}) SIG{name}" for name, n in SIGNALS.items())
        number, targets = 15, []
        queue = list(args)
        while queue:
            arg = queue.pop(0)
            if arg in ("-s", "-n") and queue:
                arg = "-" + queue.pop(0)
            if re.fullmatch(r"-(\d+|[A-Za-z]+\d?)", arg) and not targets:
                name = arg[1:].upper().removeprefix("SIG")
                if name not in SIGNALS and not name.isdigit():
                    raise TerminalError(f"{arg[1:]}: invalid signal specification")
                number = SIGNALS.get(name) or int(name)
            else:
                targets.append(arg)
        if not targets or targets[0].startswith("%"):
            return self.t._inspect.kill(targets)
        pool = {p.pid: p for p in self._pool()}
        for target in targets:
            if target.startswith("%"):
                self.t._inspect.kill([target])
                continue
            process = pool.get(int(target)) if target.isdigit() else None
            if not target.isdigit():
                self.t.complain(f"{self.t.shell.me}kill: {target}: arguments must be process or job IDs")
            elif not process:
                self.t.complain(f"{self.t.shell.me}kill: ({target}) - No such process")
            elif not self._may(process):
                self.t.complain(f"{self.t.shell.me}kill: ({target}) - Operation not permitted")
            elif number not in (0, 1, 18, 19):
                self.s.end(process, number == 9)
            elif number == 1 and process.service and (service := self.s.service(process.service)).on_reload:
                service.on_reload()
        return ""

    def _may(self, p: Process) -> bool:
        return self.t.account.almighty or p.user == self.t.account.name

    def pgrep(self, args: "list[str]", end: bool = False) -> str:
        opts, names = options(args, "lafxnoicv0123456789KILTERMHUP", "uP")
        if not names and "u" not in opts:
            raise TerminalError("no matching criteria specified\nTry `pgrep --help' for more information.")
        if names and self.t.running != "killall":
            try:
                re.compile(names[0])
            except re.error:
                raise self.t.plain(f"{self.t.running}: regex error", 2) from None
        found = [p for p in self._pool() if (not names or (p.name == names[0] if "x" in opts or self.t.running == "killall" else re.search(
            names[0], p.command if "f" in opts else p.name))) and ("u" not in opts or p.user == opts["u"]) and p.pid != self.t.pid]
        self.t.status = int(not found)
        if not end:
            return "\n".join(f"{p.pid}" + (f" {p.command if 'a' in opts else p.name}" if {"l", "a"} & set(opts) else "") for p in found)
        if not found and self.t.running == "killall":
            return f"{names[0]}: no process found"
        for p in found:
            if self._may(p):
                self.s.end(p, "9" in opts or "K" in opts)
            else:
                self.t.complain(f"{self.t.running}: killing pid {p.pid} failed: Operation not permitted")
        return ""

    def free(self, args: "list[str]") -> str:
        opts, _ = options(args, "hmgkbtw")
        total, used, cached = layout.memory(self.s)

        def show(kb: int) -> str:
            return human(kb * 1024).replace("K", "Ki").replace("M", "Mi").replace("G", "Gi") if "h" in opts else \
                str(kb // 1024 if "m" in opts else kb // 1024 ** 2 if "g" in opts else kb * 1024 if "b" in opts else kb)
        rows = [("", "total", "used", "free", "shared", "buff/cache", "available"),
                ("Mem:", *map(show, (total, used, total - used - cached, 1100, cached, total - used))), ("Swap:", *map(show, (0, 0, 0)))]
        return "\n".join(f"{r[0]:<7}" + "".join(f"{c:>{13 if n == 0 else 12}}" for n, c in enumerate(r[1:])) for r in rows)

    def lscpu(self, _: "list[str]") -> str:
        h = self.s.hardware
        rows = (("Architecture", "x86_64"), ("CPU op-mode(s)", "32-bit, 64-bit"), ("Byte Order", "Little Endian"), ("CPU(s)", h.cores),
                ("On-line CPU(s) list", f"0-{h.cores - 1}" if h.cores > 1 else "0"), ("Vendor ID", "SpectreNet"), ("Model name", h.processor),
                ("Thread(s) per core", 1), ("Core(s) per socket", h.cores), ("Socket(s)", 1), ("Hypervisor vendor", "spectre-net"),
                ("Virtualization type", "full"))
        return "\n".join(f"{name + ':':<25}{value}" for name, value in rows)

    def dmesg(self, _: "list[str]") -> str:
        out, began = [], self.s.booted
        for n, text in enumerate(t for t in layout.BOOT_LOG["linux"] if t.startswith("kernel: ")):
            said = text[8:].format(name=self.d.hostname, hw=self.s.hardware, kernel=layout.KERNEL["linux"])
            out.append((n * .214 + (.3 if n else 0), said))
        out += [(1.9 + .1 * n, f"e1000 {i.name}: NIC Link is {'Up' if i.is_up else 'Down'}" + " 1000 Mbps Full Duplex" * i.is_up)
                for n, i in enumerate(self.d.interfaces.values()) if not i.wireless and not i.point_to_point]
        out += [(n.time - began, n.text) for n in self.d.journal.notes if n.tag == "kernel" and n.time > began]
        return "\n".join(f"[{at:>12.6f}] {text}" for at, text in out)

    def lsof(self, args: "list[str]") -> str:
        port = next((int(m[1]) for a in args if (m := re.search(r":(\d+)$", a))), None)
        rows = [f"{'COMMAND':<9} {'PID':>5} {'USER':<8} {'FD':>4} {'TYPE':>6} {'NODE':>5} NAME"]
        pool = {p.service: p for p in self._pool() if p.service}
        for kind, number, name in self.t.ports():
            p = pool.get(name)
            if p and port in (None, number):
                rows.append(f"{p.name[:9]:<9} {p.pid:>5} {_short(p.user):<8} {'3u':>4} {'IPv4':>6} {kind.upper():>5} *:{number}" + " (LISTEN)" * (kind == "tcp"))
        self.t.status = int(not rows[1:])
        return "\n".join(rows) if rows[1:] else ""

    # --- who is there ------------------------------------------------------------------------------------------
    def _visitors(self) -> "list[tuple[str, str, float, str]]":
        """Name, terminal, since when, and from where."""
        here = self.t if not self.t.line.remote else None
        out = [(here.user or "user", terminal_name(self.d.os, "con0"), here.began, "")] if here else []
        out += [(desk.terminal.user or "user", terminal_name(self.d.os, desk.line.name), desk.since, desk.source)
                for desk in self.d.doors.desks if desk.terminal]
        return out

    def who(self, args: "list[str]") -> str:
        if args[:2] == ["am", "i"] or "-m" in args:
            name = terminal_name(self.d.os, self.t.line.name)
            rows = [r for r in self._visitors() if r[1] == name]
        else:
            rows = self._visitors()
        if "-b" in args:
            return f"{'':<9}system boot  {self.d.wall.date(self.s.booted):%Y-%m-%d %H:%M}"
        return "\n".join(f"{name:<8} {tty:<12} {self.d.wall.date(since):%Y-%m-%d %H:%M}" + f" ({source})" * bool(source) for name, tty, since, source in rows)

    def w(self, _: "list[str]") -> str:
        rows = [self.uptime([]), f"{'USER':<8} {'TTY':<8} {'FROM':<16} {'LOGIN@':<8} {'IDLE':>6} {'JCPU':>6} {'PCPU':>5} WHAT"]
        return "\n".join(rows + [f"{name:<8} {tty:<8} {source or '-':<16} {self.d.wall.date(since):%H:%M}    {'0.00s':>6} {'0.01s':>6} {'0.00s':>5} "
                                 f"{'w' if tty == terminal_name(self.d.os, self.t.line.name) else '-bash'}" for name, tty, since, source in self._visitors()])

    def last(self, args: "list[str]") -> str:
        out = [f"{name:<8} {tty:<12} {source:<16} {self.d.wall.date(since):%a %b %d %H:%M}   still logged in"
               for name, tty, since, source in sorted(self._visitors(), key=lambda r: -r[2])]
        out.append(f"{'reboot':<8} {'system boot':<12} {layout.KERNEL[self.d.os]:<16} {self.d.wall.date(self.s.booted):%a %b %d %H:%M}   still running")
        return "\n".join([*out, "", f"wtmp begins {self.d.wall.date(0):%a %b %d %H:%M:%S %Y}"])

    def _who(self, name: str, what: str = "") -> "Account":
        found = self.s.people.find(name)
        if not found:
            raise TerminalError(what or f"‘{name}’: no such user")
        return found

    def id(self, args: "list[str]") -> str:
        opts, names = options(args, "ugnGr")
        who, people = self._who(names[0]) if names else self.t.account, self.s.people
        numbers = [(people.groups.get(g, who.number), g) for g in who.groups]
        if "G" in opts:
            return " ".join(g if "n" in opts else str(n) for n, g in numbers)
        if "u" in opts:
            return who.name if "n" in opts else str(who.number)
        if "g" in opts:
            return who.group if "n" in opts else str(numbers[0][0])
        return f"uid={who.number}({who.name}) gid={numbers[0][0]}({who.group}) groups=" + ",".join(f"{n}({g})" for n, g in numbers)

    def groups(self, args: "list[str]") -> str:
        return "\n".join(f"{name} : {' '.join(self._who(name).groups)}" for name in args) if args else " ".join(self.t.account.groups)

    # --- being somebody else ----------------------------------------------------------------------------------------
    def sudo(self, args: "list[str]") -> str:
        me, people, queue, who, login = self.t.account, self.s.people, list(args), "root", ""
        while queue and queue[0].startswith("-"):
            flag = queue.pop(0)
            if flag in ("-u", "--user", "-g") and queue:
                who = queue.pop(0) if flag != "-g" else who
            elif flag in ("-i", "-s", "--login"):
                login = flag
            elif flag == "-k":
                self.t.trusted_until = -1.0
                return ""
            elif flag == "-l":
                return (f"User {me.name} may run the following commands on {self.d.hostname}:\n    (ALL : ALL) ALL" if people.boss(me) or me.almighty
                        else f"Sorry, user {me.name} may not run sudo on {self.d.hostname}.")
            elif flag not in ("-E", "-n", "-S", "-H", "-v", "-b"):
                raise TerminalError(f"invalid option -- '{flag.lstrip('-')}'\nusage: sudo [-u user] [-i] [command]")
        while queue and re.match(r"[A-Za-z_]\w*=", queue[0]):
            queue.pop(0)
        if not queue and not login and "-v" not in args:
            raise TerminalError("usage: sudo [-u user] [-i] [command]") if not args else TerminalError("a command is needed")
        target = people.find(who)
        if not target:
            raise TerminalError(f"unknown user {who}")
        if not me.almighty:
            self.t.must_trust()
            tty = terminal_name(self.d.os, self.t.line.name)
            line = f"{me.name:>8} : {{}}TTY={tty} ; PWD={self.t.shown(self.t.cwd)} ; USER={who} ; COMMAND={' '.join([self.t.which(queue[0]) or queue[0], *queue[1:]]) if queue else '/bin/bash'}"
            if not people.boss(me):
                self.s.note("sudo", line.format("user NOT in sudoers ; "), 1)
                raise self.t.plain(f"{me.name} is not in the sudoers file." + ("\nThis incident has been reported to the administrator." if self.t.mac else ""))
            self.s.note("sudo", line.format(""), 5)
        if "-v" in args and not queue:
            return ""
        if queue[:1] == ["su"] and not any(a.startswith(("-c", "--c")) for a in queue):  # "sudo su" stays root
            names = [a for a in queue[1:] if not a.startswith("-")]
            if who == "root" and people.find(names[0] if names else "root"):
                self.t.become(names[0] if names else "root", home=len(queue) - 1 > len(names))
                return ""
        elif queue in (["bash"], ["sh"], ["zsh"]):
            self.t.become(who)
            return ""
        if login:
            if queue:
                return Exact(self.t.inner(queue, target))
            self.t.become(who, home=login == "-i" or login == "--login")
            return ""
        return Exact(self.t.inner(queue, target))

    def su(self, args: "list[str]") -> str:
        opts, names = options([a for a in args if a != "-"], "lm", "cs", {"login": "l", "command": "c"})
        login, name = "-" in args or "l" in opts, names[0] if names else "root"
        target = self.s.people.find(name)
        if not target:
            raise TerminalError(f"user {name} does not exist or the user entry does not contain all the required fields")
        io = self.t.io

        def inside() -> str:
            self.s.note("su", f"(to {name}) {self.t.account.name} on {terminal_name(self.d.os, self.t.line.name)}", 5)
            if "nologin" in target.shell or "false" in target.shell:
                return "This account is currently not available."
            if "c" in opts:
                return Exact(self.t.inner(["bash", "-c", opts["c"]], target, io))
            self.t.become(name, home=login)
            return ""
        if self.t.account.almighty:
            return inside()

        def check(word: str) -> str:
            if self.d.logins.knows(name, word):
                return inside()
            self.s.note("su", f"FAILED SU (to {name}) {self.t.account.name} on {terminal_name(self.d.os, self.t.line.name)}", 4)
            return "su: Authentication failure" if not self.t.mac else "su: Sorry"
        self.t._ask("Password: ", check, True)
        return ""

    # --- accounts ---------------------------------------------------------------------------------------------------------
    def set_password(self, name: str, word: str) -> None:
        people, logins = self.s.people, self.d.logins
        boss = people.boss(people.find(name)) or name == "root"
        self.d.add_user(name, word, 15 if boss else logins.privileges.get(name, 1))
        self.s.note("passwd", f"password changed for {name}", 5)

    def _new_password(self, name: str, then: "Callable[[], str]") -> str:
        """Ask for it twice."""
        mac = self.t.mac

        def again(first: str, second: str) -> str:
            if not first:
                return "No password has been supplied.\npasswd: Authentication token manipulation error\npasswd: password unchanged"
            if first != second:
                return "Sorry, passwords do not match.\npasswd: Authentication token manipulation error\npasswd: password unchanged"
            self.set_password(name, first)
            return then()
        self.t._ask("New password:" + " " * (not mac), lambda first: self.t._ask(
            "Retype new password:" + " " * (not mac), lambda second: again(first, second), True), True)
        return ""

    def passwd(self, args: "list[str]") -> str:
        opts, names = options(args, "ludSe")
        me = self.t.account
        name = names[0] if names else me.name
        who = self._who(name, f"user '{name}' does not exist")
        if (name != me.name or opts) and not me.almighty and "S" not in opts:
            raise TerminalError(f"You may not view or modify password information for {name}." if not opts else "Permission denied.")
        if "S" in opts:
            state = "L" if who.locked else "P" if name in self.d.logins.names else "NP"
            return f"{name} {state} {datetime.fromtimestamp(layout.INSTALLED):%Y-%m-%d} 0 99999 7 -1"
        if "l" in opts or "u" in opts:
            who.locked = "l" in opts
            return "passwd: password changed."
        if "d" in opts:
            self.d.logins.remove(name)
            return "passwd: password changed."

        def done() -> str:
            return "passwd: password updated successfully" if not self.t.mac else ""
        if me.almighty or name not in self.d.logins.names:
            return self._new_password(name, done)

        def known(word: str) -> str:
            if not self.d.logins.knows(name, word):
                return "passwd: Authentication token manipulation error\npasswd: password unchanged"
            return self._new_password(name, done)
        self.t._ask("Current password: " if not self.t.mac else "Old Password:", known, True)
        return f"Changing password for {name}."

    def chpasswd(self, args: "list[str]") -> str:
        self._root("chpasswd: cannot lock /etc/passwd; try again later.")
        for n, line in enumerate(self.t.take_input().splitlines(), 1):
            name, mark, word = line.partition(":")
            if not mark:
                raise TerminalError(f"line {n}: missing new password")
            self._who(name, f"line {n}: user '{name}' does not exist")
            self.set_password(name, word)
        return ""

    def _groups(self, text: str) -> "list[str]":
        out = [g for g in text.split(",") if g]
        bad = next((g for g in out if g not in self.s.people.groups), None)
        if bad:
            raise TerminalError(f"group '{bad}' does not exist")
        return out

    def _make(self, name: str, what: str, **more: Any) -> "Account":
        if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", name):
            raise TerminalError(f"invalid user name '{name}'")
        if self.s.people.find(name):
            raise TerminalError(what.format(name))
        who = self.s.people.make(name, **more)
        self.s.note("useradd", f"new user: name={name}, UID={who.number}, GID={who.number}, home={who.home}, shell={who.shell}")
        return who

    def _right(self, who: "Account") -> None:
        """Whoever is in the sudo group may do everything, also over SSH."""
        if who.name in self.d.logins.names:
            self.d.logins.privileges[who.name] = 15 if self.s.people.boss(who) else 1

    def useradd(self, args: "list[str]") -> str:
        opts, names = options(args, "mMrNU", "sdGcgup", {"create-home": "m", "shell": "s", "groups": "G", "comment": "c", "home-dir": "d",
                                                       "uid": "u", "system": "r", "password": "p"})
        if len(names) != 1:
            raise TerminalError("use: useradd -m -s /bin/bash [-G GROUPS] NAME")
        groups = self._groups(opts.get("G", ""))
        self._root("useradd: Permission denied.\nuseradd: cannot lock /etc/passwd; try again later.")
        if opts.get("u") and any(str(a.number) == opts["u"] for a in self.s.people.all.values()):
            raise TerminalError(f"UID {opts['u']} is not unique")
        who = self._make(names[0], "user '{}' already exists", home=opts.get("d"), shell=opts.get("s", "/bin/sh"), full=opts.get("c", ""),
                         number=int(opts["u"]) if opts.get("u", "").isdigit() else None)
        who.groups = [who.group, *groups]
        if "m" in opts:
            self.s.make_home(who)
        return ""

    def usermod(self, args: "list[str]") -> str:
        opts, names = options(args, "aLU", "sdGclg", {"append": "a", "groups": "G", "lock": "L", "unlock": "U", "shell": "s", "login": "l"})
        if len(names) != 1:
            raise TerminalError("use: usermod [-aG GROUPS] [-s SHELL] [-L] NAME")
        who = self._who(names[0], f"user '{names[0]}' does not exist")
        groups = self._groups(opts.get("G", ""))
        self._root("usermod: Permission denied.\nusermod: cannot lock /etc/passwd; try again later.")
        if "G" in opts:
            who.groups = list(dict.fromkeys([*(who.groups if "a" in opts else who.groups[:1]), *groups]))
        who.shell, who.home, who.full = opts.get("s", who.shell), opts.get("d", who.home), opts.get("c", who.full)
        if "L" in opts or "U" in opts:
            who.locked = "L" in opts
        self._right(who)
        return ""

    def userdel(self, args: "list[str]") -> str:
        opts, names = options(args, "rf", "", {"remove": "r", "force": "f"})
        if len(names) != 1:
            raise TerminalError("use: userdel [-r] NAME")
        who = self._who(names[0], f"user '{names[0]}' does not exist")
        self._root("userdel: Permission denied.\nuserdel: cannot lock /etc/passwd; try again later.")
        if who.almighty or any(v[0] == who.name for v in self._visitors()):
            raise TerminalError(f"user {who.name} is currently used by process {self.t.pid}")
        self.s.people.drop(who.name)
        self.s.crontabs.pop(who.name, None)
        if "r" in opts and self.disk.exists(who.home):
            self.t.inner(["rm", "-r", who.home])
        self.s.note("userdel", f"delete user '{who.name}'")
        return ""

    def adduser(self, args: "list[str]") -> str:
        opts, names = options(args, "", "", {"system": "y", "disabled-password": "D", "gecos": "G", "ingroup": "I"})
        if not 1 <= len(names) <= 2:
            raise TerminalError("use: adduser NAME, or adduser NAME GROUP")
        self._root("fatal: Only root may add a user or group to the system.")
        name = names[0]
        if len(names) == 2:
            who, group = self._who(name, f"The user '{name}' does not exist."), names[1]
            if group not in self.s.people.groups:
                raise TerminalError(f"The group '{group}' does not exist.")
            if group in who.groups:
                return f"info: The user `{name}' is already a member of `{group}'."
            who.groups.append(group)
            self._right(who)
            return f"info: Adding user `{name}' to group `{group}' ..."
        who = self._make(name, "The user '{}' already exists.")
        self.s.make_home(who)
        said = (f"info: Adding user `{name}' ...\ninfo: Adding new group `{name}' ({who.number}) ...\n"
                f"info: Adding new user `{name}' ({who.number}) with group `{name} ({who.number})' ...\n"
                f"info: Creating home directory `{who.home}' ...\ninfo: Copying files from `/etc/skel' ...")
        if "D" not in opts:
            self._new_password(name, lambda: f"passwd: password updated successfully\ninfo: Adding user `{name}' to group `users' ...")
        return said

    def deluser(self, args: "list[str]") -> str:
        opts, names = options(args, "", "", {"remove-home": "r"})
        self._root("fatal: Only root may remove a user or group from the system.")
        if len(names) == 2:
            who = self._who(names[0], f"The user `{names[0]}' does not exist.")
            if names[1] not in who.groups:
                raise TerminalError(f"The user `{names[0]}' is not a member of group `{names[1]}'.")
            who.groups.remove(names[1])
            self._right(who)
            return f"info: Removing user `{names[0]}' from group `{names[1]}' ..."
        self.userdel([*(["-r"] if "r" in opts else []), *names])
        return f"info: Removing user `{names[0]}' ..."

    def groupadd(self, args: "list[str]") -> str:
        opts, names = options(args, "rf", "g")
        if len(names) != 1:
            raise TerminalError("use: groupadd NAME")
        groups = self.s.people.groups
        if names[0] in groups:
            raise TerminalError(f"group '{names[0]}' already exists")
        self._root("groupadd: Permission denied.\ngroupadd: cannot lock /etc/group; try again later.")
        groups[names[0]] = int(opts["g"]) if opts.get("g", "").isdigit() else next(n for n in range(1000, 60000) if n not in groups.values())
        return ""

    def groupdel(self, args: "list[str]") -> str:
        if len(args) != 1 or args[0] not in self.s.people.groups:
            raise TerminalError(f"group '{args[0] if args else ''}' does not exist")
        self._root("groupdel: Permission denied.\ngroupdel: cannot lock /etc/group; try again later.")
        owner = next((a for a in self.s.people.all.values() if a.group == args[0]), None)
        if owner:
            raise TerminalError(f"cannot remove the primary group of user '{owner.name}'")
        for a in self.s.people.all.values():
            a.groups = [g for g in a.groups if g != args[0]]
        del self.s.people.groups[args[0]]
        return ""

    def getent(self, args: "list[str]") -> str:
        if not args:
            raise TerminalError("use: getent passwd|group|hosts [NAME]")
        if args[0] in ("hosts", "ahosts") and args[1:]:
            try:
                ip = self.d.resolve(args[1])
            except SpectreError:
                self.t.status = 2
                return ""
            return f"{ip!s:<15} {args[1]}"
        rows = self.disk.read({"passwd": "/etc/passwd", "group": "/etc/group", "hosts": "/etc/hosts", "services": "/etc/services"}.get(
            args[0]) or f"/etc/{args[0]}").splitlines()
        out = [r for r in rows if not args[1:] or args[1] in (r.split(":")[0], (r.split(":") + [""] * 3)[2])]
        self.t.status = 2 if not out else 0
        return "\n".join(out)

    # --- services --------------------------------------------------------------------------------------------------------------
    def _unit(self, name: str) -> Daemon:
        try:
            return self.s.service(name)
        except ServiceError:
            raise self.t.plain(f"Unit {name.removesuffix('.service')}.service could not be found.", 4) from None

    def systemctl(self, args: "list[str]") -> str:
        opts = [a for a in args if a.startswith("-")]
        words = [a for a in args if not a.startswith("-")] or ["list-units"]
        what, names = words[0], words[1:]
        known = ("start", "stop", "restart", "reload", "try-restart", "reload-or-restart", "status", "is-active", "is-enabled", "is-failed",
                 "enable", "disable", "cat", "show", "mask", "unmask", "reset-failed")
        if what == "list-units":
            rows = [(f"{s.name}.service", "loaded", "active" if s.running else "failed" if s.name in self.s.marks.failed else "inactive",
                     "running" if s.running else "failed" if s.name in self.s.marks.failed else "dead", s.title)
                    for s in sorted(self.s.services.values(), key=lambda s: s.name) if s.running or "--all" in opts or "-a" in opts or s.name in self.s.marks.failed]
            if any("failed" in o for o in opts):
                rows = [r for r in rows if r[2] == "failed"]
            wide = max([4, *(len(r[0]) for r in rows)])
            return "\n".join([f"  {'UNIT':<{wide}} LOAD   ACTIVE   SUB     DESCRIPTION",
                              *(f"{'●' if r[2] == 'failed' else ' '} {r[0]:<{wide}} {r[1]:<6} {r[2]:<8} {r[3]:<7} {r[4]}" for r in rows), "",
                              "Legend: LOAD   → Reflects whether the unit definition was properly loaded.",
                              "        ACTIVE → The high-level unit activation state, i.e. generalization of SUB.",
                              "        SUB    → The low-level unit activation state, values depend on unit type.", "",
                              f"{len(rows)} loaded units listed." + "" * 1])
        if what == "list-unit-files":
            rows_ = [(f"{s.name}.service", "static" if s.essential else "enabled" if self.s.is_enabled(s.name) else "disabled")
                     for s in sorted(self.s.services.values(), key=lambda s: s.name)]
            wide = max(len(r[0]) for r in rows_)
            return "\n".join([f"{'UNIT FILE':<{wide}} STATE    PRESET", *(f"{n:<{wide}} {state:<8} enabled" for n, state in rows_), "",
                              f"{len(rows_)} unit files listed."])
        if what in ("daemon-reload", "reset-failed") and not names:
            if what == "reset-failed":
                self.s.marks.failed.clear()
            return ""
        if what in ("reboot", "poweroff", "halt"):
            return self.power("reboot" if what == "reboot" else "halt", [])
        if what == "get-default":
            return "multi-user.target"
        if what not in known or not names:
            raise TerminalError(f"Unknown command verb '{what}'." if what not in known else "Too few arguments.")
        out = [self._one_unit(what, name, opts) for name in names]
        return "\n\n".join(out) if what == "status" else "\n".join(filter(None, out))

    def _one_unit(self, what: str, name: str, opts: "list[str]") -> str:
        if what in ("is-active", "is-enabled", "is-failed"):
            try:
                s = self.s.service(name)
            except ServiceError:
                self.t.status = 4
                return "inactive" if what != "is-enabled" else f"Failed to get unit file state for {name}.service: No such file or directory"
            good = s.running if what == "is-active" else s.name in self.s.marks.failed if what == "is-failed" else self.s.is_enabled(s.name)
            self.t.status = 0 if good or what == "is-enabled" and s.essential else 3 if what == "is-active" else 1
            return "static" if what == "is-enabled" and s.essential else {"is-active": ("inactive", "active"), "is-enabled": (
                "disabled", "enabled"), "is-failed": ("active" if s.running else "inactive", "failed")}[what][good] if s.name not in self.s.marks.failed or \
                what != "is-active" else "failed"
        if what in ("start", "stop", "restart", "try-restart", "reload", "reload-or-restart", "enable", "disable", "mask", "unmask"):
            try:
                s = self.s.service(name)
            except ServiceError:
                raise self.t.plain(f"Failed to {what} {name.removesuffix('.service')}.service: Unit {name.removesuffix('.service')}.service not found.", 5) from None
            if not self.t.boss:
                raise self.t.plain(f"Failed to {what} {s.name}.service: Access denied\nSee system logs and 'systemctl status {s.name}.service' for details.", 4)
            return self._change(what, s, opts)
        s = self._unit(name)
        if what == "cat":
            path, text = self._unit_file(s)
            return f"# {path}\n{text.rstrip()}"
        if what == "show":
            pid = next((p.pid for p in self._pool() if p.service == s.name), 0)
            rows = {"Id": f"{s.name}.service", "Description": s.title, "LoadState": "loaded", "ActiveState": "active" if s.running else "inactive",
                    "SubState": "running" if s.running else "dead", "MainPID": pid, "UnitFileState": "enabled" if self.s.is_enabled(s.name) else "disabled"}
            wanted = next((o.split("=", 1)[1].split(",") for o in opts if o.startswith("--property=")), None)
            return "\n".join(f"{k}={v}" for k, v in rows.items() if not wanted or k in wanted)
        self.t.status = 0 if s.running else 3
        return self._status(s)

    def _change(self, what: str, s: Daemon, opts: "list[str]") -> str:
        if what in ("enable", "disable"):
            on = what == "enable"
            if "--now" in opts:
                self._change("start" if on else "stop", s, [])
            if s.essential or self.s.is_enabled(s.name) == on:
                return ""
            self.s.enable(s.name, on)
            link = f"/etc/systemd/system/multi-user.target.wants/{s.name}.service"
            return f"Created symlink {link} → {self._unit_file(s)[0]}." if on else f"Removed \"{link}\"."
        if s.essential and what == "stop" or what in ("mask", "unmask"):
            return ""
        if what == "reload" or what == "reload-or-restart" and s.on_reload:
            if not s.running:
                raise self.t.plain(f"{s.name}.service is not active, cannot reload.")
            if not s.on_reload and s.name not in ("nginx", "apache2", "ssh", "named", "chrony", "squid", "haproxy"):
                raise self.t.plain(f"Failed to reload {s.name}.service: Job type reload is not applicable for unit {s.name}.service.")
        try:
            if s.on_reload and (what == "reload" or what != "stop" and "named" not in (s.name, *s.also)):  # BIND has no check first
                s.on_reload()
            if what == "reload":
                self.s.note("systemd", f"Reloaded {s.label}.")
            elif what == "stop":
                self.s.stop(s.name)
            elif what in ("start", "restart", "reload-or-restart") or s.running:
                self.s.restart(s.name) if what != "start" else self.s.start(s.name)
        except (ConfigurationError, ServiceError) as exc:
            self.s.note(s.name, exc.message, 3)
            raise self.t.plain(f"Job for {s.name}.service failed{' because' if exc.message.startswith('the ') else ':'} {exc.message}\nSee \"systemctl status {s.name}.service\" and \"journalctl -xeu {s.name}.service\" "
                               "for details.") from None
        return ""

    def _unit_file(self, s: Daemon) -> "tuple[str, str]":
        own = self.s.unit_files().get(s.name)
        if own is not None:
            return f"/etc/systemd/system/{s.name}.service", own
        return (f"/usr/lib/systemd/system/{s.name}.service", f"[Unit]\nDescription={s.title}\nAfter=network.target\n\n[Service]\n"
                f"ExecStart={s.command.split(': ', 1)[-1]}\nUser={s.user}\nRestart={'on-failure' if s.returns else 'no'}\n\n"
                "[Install]\nWantedBy=multi-user.target\n")

    def _status(self, s: Daemon) -> str:
        p, failed = next((p for p in self._pool() if p.service == s.name), None), s.name in self.s.marks.failed
        enabled = "static" if s.essential else "enabled" if self.s.is_enabled(s.name) else "disabled"
        since = self.d.wall.date(p.started if p else self.s.now)
        ago = up_for(self.s.now - p.started).strip() if p else ""
        state = f"active (running) since {since:%a %Y-%m-%d %H:%M:%S} UTC; {ago} ago" if p else "active (running)" if s.running else \
            f"failed (Result: exit-code): {self.s.marks.failed[s.name]}" if failed else "inactive (dead)"
        out = [f"{'●' if s.running else '×' if failed else '○'} {s.label}",
               f"     Loaded: loaded ({self._unit_file(s)[0]}; {enabled}" + ("; preset: enabled)" if enabled != "static" else ")"), f"     Active: {state}"]
        if p:
            out += [f"   Main PID: {p.pid} ({p.name[:15]})", f"      Tasks: {1 + zlib.crc32(s.name.encode()) % 5} (limit: 9441)",
                    f"     Memory: {p.memory / 1024:.1f}M", f"        CPU: {int(p.used * 1000)}ms", f"     CGroup: /system.slice/{s.name}.service",
                    f"             └─{p.pid} {p.command}"]
        said = [self.d.journal.line(n) for n in self.d.journal.notes if n.tag == s.name or n.tag == s.program or n.tag == "systemd" and s.label in n.text]
        return "\n".join([*out, *([""] + said[-10:] if said else [])])

    def service(self, args: "list[str]") -> str:
        if args[:1] == ["--status-all"]:
            return "\n".join(f" [ {'+' if s.running else '-'} ]  {s.name}" for s in sorted(self.s.services.values(), key=lambda s: s.name))
        if len(args) != 2:
            raise TerminalError("Usage: service < option > | --status-all | [ service_name [ command | --full-restart ] ]")
        try:
            self.s.service(args[0])
        except ServiceError:
            raise self.t.plain(f"{args[0]}: unrecognized service") from None
        return self.systemctl([args[1], args[0]])

    def _apachectl(self, args: "list[str]") -> str:
        what = (args or [""])[0]
        return "Syntax OK" if what == "configtest" else self.systemctl([{"graceful": "reload"}.get(what, what), "apache2"])

    def journalctl(self, args: "list[str]") -> str:
        opts, rest = options(["-n" + a[1:] if re.fullmatch(r"-\d+", a) else a for a in args], "xefkbraq", "ntupo", {
            "unit": "u", "lines": "n", "priority": "p", "follow": "f", "no-pager": "q", "since": "S", "until": "U", "dmesg": "k", "reverse": "r",
            "identifier": "t", "disk-usage": "D", "boot": "b"})
        if "D" in opts:
            return "Archived and active journals take up 8.0M in the file system."
        notes, tag = list(self.d.journal.notes), opts.get("t")
        if "u" in opts:
            name = opts["u"].removesuffix(".service")
            try:
                s = self.s.service(name)
                notes = [n for n in notes if n.tag in (s.name, s.program, *s.also) or n.tag.startswith(name) or n.tag == "systemd" and s.label in n.text]
            except ServiceError:
                notes = [n for n in notes if n.tag.startswith(name)]
        if tag:
            notes = [n for n in notes if n.tag.startswith(tag)]
        if "k" in opts:
            notes = [n for n in notes if n.tag == "kernel"]
        if "b" in opts:
            notes = [n for n in notes if n.time >= self.s.booted]
        for letter in "SU":
            if letter in opts:
                edge = self._moment(opts[letter])
                notes = [n for n in notes if (n.time >= edge if letter == "S" else n.time <= edge)]
        level = opts.get("p", "").split("..")[-1]
        if level:
            level = {"error": "err", "warn": "warning"}.get(level, level)
            if level not in SHORT and level not in "01234567":
                raise TerminalError(f"Unknown log level {level}")
            limit = int(level) if level.isdigit() else SHORT.index(level)
            notes = [n for n in notes if n.severity <= limit]
        count = opts.get("n") or ("10" if "f" in opts else "")
        if count.isdigit():
            notes = notes[-int(count):] if int(count) else []
        if "r" in opts:
            notes.reverse()
        out = [self.d.journal.line(n) for n in notes]
        if "f" in opts:
            before = self.d.journal.count
            self.d.clock.run(self.t.patience)
            fresh = self.d.journal.count - before
            return "\n".join([*out, *(self.d.journal.line(n) for n in list(self.d.journal.notes)[-fresh:] if fresh), "^C"])
        return "\n".join(out) or "-- No entries --"

    def _moment(self, text: str) -> float:
        """ "10 min ago", "yesterday", "2027-01-01 10:00" as simulated time."""
        now, wall = self.s.now, self.d.wall
        found = re.fullmatch(r"-?(\d+)\s*(s|sec|second|min|minute|m|h|hour|d|day)s?(\s+ago)?", text.strip())
        if found:
            return now - int(found[1]) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[found[2][0]]
        day = {"today": 0, "yesterday": 1}.get(text)
        if day is not None:
            start = wall.date().replace(hour=0, minute=0, second=0, microsecond=0)
            return now - (wall.date() - start).total_seconds() - day * 86400
        for form in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d", "%H:%M:%S", "%H:%M"):
            try:
                when = datetime.strptime(text, form)
            except ValueError:
                continue
            today = wall.date()
            when = when.replace(tzinfo=today.tzinfo) if "%Y" in form else when.replace(today.year, today.month, today.day, tzinfo=today.tzinfo)
            return now - (today - when).total_seconds()
        raise TerminalError(f"Failed to parse timestamp: {text}")

    # --- programs to install -----------------------------------------------------------------------------------------------------
    def fetch(self, path: str) -> int:
        """Get something from the place that programs come from. Returns how many bytes."""
        source = self.disk.d.files.kept("/etc/apt/sources.list") if self.d.os == "linux" else None
        found = re.search(r"^\s*deb\s+(?:\[[^]]*\]\s*)?(?:http://)?([^/\s]+)", (source or b"").decode("utf-8", "replace"), re.M)
        host = found[1] if found else layout.MIRROR
        status, body = self.d.http_get(f"http://{host}{path}")
        if status != 200:
            raise TerminalError(f"404  Not Found [IP: {host} 80]")
        return len(body)

    def apt(self, args: "list[str]") -> str:
        opts, words, installed = [a for a in args if a.startswith("-")], [a for a in args if not a.startswith("-")], self.s.packages
        what, names = (words or [""])[0], words[1:]
        known = {n: p for n, p in installed.catalogue.items() if not p.snap}
        if what == "list":
            chosen = [p for p in known.values() if "--installed" not in opts or p.name in installed.names]
            if "--upgradable" in opts:
                chosen = []
            return "\n".join(["Listing... Done", *(f"{p.name}/stable{',now' if p.name in installed.names else ''} {p.version} amd64" + (
                " [installed]" if p.name in installed.names else "") for p in sorted(chosen, key=lambda p: p.name) if not names or p.name in names)])
        if what == "search":
            find = " ".join(names).lower()
            return "\n".join(["Sorting... Done", "Full Text Search... Done", *(f"{p.name}/stable {p.version} amd64\n  {p.text}\n" for p in sorted(
                known.values(), key=lambda p: p.name) if find in (p.name + " " + p.text).lower())])
        if what in ("show", "policy"):
            out = []
            for name in names:
                p = known.get(name)
                if not p:
                    raise self.t.plain(f"N: Unable to locate package {name}", 100)
                out.append(f"{name}:\n  Installed: {p.version if name in installed.names else '(none)'}\n  Candidate: {p.version}" if what == "policy" else
                           f"Package: {name}\nVersion: {p.version}\nPriority: optional\nInstalled-Size: {p.size * 3} kB\nDownload-Size: {p.size} kB\nDescription: {p.text}")
            return "\n\n".join(out)
        if what not in ("update", "upgrade", "full-upgrade", "dist-upgrade", "install", "reinstall", "remove", "purge", "autoremove", "clean", "autoclean"):
            raise self.t.plain(f"E: Invalid operation {what}" if what else "apt 2.8.3 (amd64)\nUsage: apt [options] command", 100)
        if what in ("clean", "autoclean"):
            return ""
        if not self.t.account.almighty:
            lock = "/var/lib/apt/lists/lock" if what == "update" else "/var/lib/dpkg/lock-frontend"
            raise self.t.plain(f"E: Could not open lock file {lock} - open (13: Permission denied)\nE: Unable to acquire the dpkg frontend lock "
                               "(/var/lib/dpkg/lock-frontend), are you root?" if what != "update" else
                               f"Reading package lists... Done\nE: Could not open lock file {lock} - open (13: Permission denied)\nE: Unable to lock directory "
                               "/var/lib/apt/lists/", 100)
        if what == "update":
            return self._update()
        head = "Reading package lists... Done\nBuilding dependency tree... Done\nReading state information... Done\n"
        nothing = "0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded."
        if what in ("upgrade", "full-upgrade", "dist-upgrade", "autoremove") or what == "install" and not names:
            return head + ("Calculating upgrade... Done\n" if "upgrade" in what else "") + nothing
        bad = [n for n in names if n not in known]
        if bad:
            raise self.t.plain(head + "\n".join(f"E: Unable to locate package {n}" for n in bad), 100)
        if what in ("install", "reinstall"):
            wanted = [known[n] for n in names if n not in installed.names or what == "reinstall"]
            there = [f"{n} is already the newest version ({known[n].version})." for n in names if n in installed.names and what == "install"]
            if not wanted:
                return head + "\n".join([*there, nothing])
            more: "list[Package]" = []
            for p in wanted:  # grows while it goes through
                found = [known[n] for n in p.needs if n not in installed.names and known[n] not in wanted]
                more += found
                wanted += found
            wanted = [*reversed(more), *(p for p in wanted if p not in more)]
            if more:
                there += ["The following additional packages will be installed:", "  " + " ".join(sorted(p.name for p in more))]
            fetch, space = sizes(wanted)
            return (head + "\n".join([*there, "The following NEW packages will be installed:", "  " + " ".join(p.name for p in wanted),
                                      f"0 upgraded, {len(wanted)} newly installed, 0 to remove and 0 not upgraded.",
                                      f"Need to get {fetch} kB of archives.", f"After this operation, {_kb(space)} of additional disk space will be used."])
                    + "\n" + self._install(wanted))
        gone = [known[n] for n in names if n in installed.names]
        absent = [f"Package '{n}' is not installed, so not removed" for n in names if n not in installed.names]
        if not gone:
            return head + "\n".join([*absent, nothing])
        if any(not p.removable for p in gone):
            raise self.t.plain(head + "E: Removing essential system-critical packages is not permitted. This might break the system.", 100)
        space = sizes(gone)[1]
        text = head + "\n".join([*absent, "The following packages will be REMOVED:", "  " + " ".join(p.name + "*" * (what == "purge") for p in gone),
                                 f"0 upgraded, 0 newly installed, {len(gone)} to remove and 0 not upgraded.",
                                 f"After this operation, {_kb(space)} disk space will be freed."])

        def remove(answer: str) -> str:
            if answer.strip().lower() not in ("", "y", "yes"):
                return "Abort."
            out = []
            for p in gone:
                installed.drop(p.name)
                self._logged("remove", p)
                out.append(f"Removing {p.name} ({p.version}) ...")
            self.d.clock.run(1.0)
            return "\n".join(out)
        if {"-y", "--yes", "-qy", "-yq"} & set(opts):
            return text + "\n" + remove("")
        self.t._ask("Do you want to continue? [Y/n] ", remove)
        return text

    def _logged(self, what: str, p: Package) -> None:
        self.s.log("dpkg", f"{self.d.wall.date():%Y-%m-%d %H:%M:%S} {what} {p.name}:amd64 {p.version}")

    def _update(self) -> str:
        began = self.d.clock.now
        try:
            size = self.fetch("/spectre/dists/stable/InRelease") + self.fetch("/linux/list.json")
        except SpectreError as exc:
            why = self._reason(exc)
            return (f"Ign:1 http://{layout.MIRROR}/spectre stable InRelease\nErr:1 http://{layout.MIRROR}/spectre stable InRelease\n  {why}\n"
                    f"Reading package lists... Done\nBuilding dependency tree... Done\nReading state information... Done\nAll packages are up to date.\n"
                    f"W: Failed to fetch http://{layout.MIRROR}/spectre/dists/stable/InRelease  {why}\n"
                    "W: Some index files failed to download. They have been ignored, or old ones used instead.")
        first, self.s.packages.listed = not self.s.packages.listed, True
        took = max(self.d.clock.now - began, .001)
        return (f"{'Get' if first else 'Hit'}:1 http://{layout.MIRROR}/spectre stable InRelease" + (f" [{size} B]" if first else "") + "\n"
                + (f"Fetched {size} B in {round(took)}s ({_rate(size / took)})\n" if first else "")
                + "Reading package lists... Done\nBuilding dependency tree... Done\nReading state information... Done\nAll packages are up to date.")

    @staticmethod
    def _reason(exc: SpectreError) -> str:
        if exc.code.startswith("service.dns"):
            return f"Could not resolve '{layout.MIRROR}'"
        return f"Could not connect to {layout.MIRROR}:80 ({exc.message})" if not exc.message.startswith("404") else exc.message

    def _install(self, wanted: "list[Package]") -> str:
        out, began, total = [], self.d.clock.now, 0
        for n, p in enumerate(wanted, 1):
            try:
                total += self.fetch(f"/linux/{p.name}")
            except SpectreError as exc:
                why = self._reason(exc)
                self.t.status = 100
                return "\n".join([*out, f"Err:{n} http://{layout.MIRROR}/spectre stable/main amd64 {p.name} amd64 {p.version}", f"  {why}",
                                  f"E: Failed to fetch http://{layout.MIRROR}/spectre/pool/main/{p.name}_{p.version}_amd64.deb  {why}",
                                  "E: Unable to fetch some archives, maybe run apt-get update or try with --fix-missing?"])
            out.append(f"Get:{n} http://{layout.MIRROR}/spectre stable/main amd64 {p.name} amd64 {p.version} [{p.size} kB]")
        fetch, took = sizes(wanted)[0], max(self.d.clock.now - began, .001)
        out.append(f"Fetched {fetch} kB in {round(took)}s ({_rate(total / took)})")
        for p in wanted:
            out += [f"Selecting previously unselected package {p.name}.", f"Preparing to unpack .../{p.name}_{p.version}_amd64.deb ...",
                    f"Unpacking {p.name} ({p.version}) ..."]
        self.d.clock.run(1.0 + .5 * len(wanted))
        for p in wanted:
            self.s.packages.add(p.name)
            self._logged("install", p)
            out.append(f"Setting up {p.name} ({p.version}) ...")
            if p.service and not self.s.service(p.service).running:
                out.append(f"Created symlink /etc/systemd/system/multi-user.target.wants/{p.service}.service → /usr/lib/systemd/system/{p.service}.service.")
                self.s.enable(p.service)
                try:
                    self.s.start(p.service)
                except SpectreError as exc:
                    out.append(f"Job for {p.service}.service failed: {exc.message}")
                root = "/var/www/html"
                if self.disk.is_folder(root) and not self.disk.exists(f"{root}/index.html"):
                    self.d.files.keep(f"{root}/index.html", f"<html><head><title>Welcome</title></head><body><h1>{p.name} works</h1>"
                                                            f"<p>This page is in {root}.</p></body></html>\n")
        return "\n".join(out)

    def snap(self, args: "list[str]") -> str:
        installed, (what, *names) = self.s.packages, [a for a in args if not a.startswith("-")] or [""]
        stock = {"aws-cli" if n == "awscli" else n: p for n, p in installed.catalogue.items() if p.snap or n == "awscli"}
        here = [(n, p) for n, p in sorted(stock.items()) if p.name in installed.names]
        if what == "list":
            return _grid([("Name", "Version", "Rev", "Tracking", "Publisher", "Notes"), *((n, p.version, str(len(p.text) * 97), "latest/stable", "store", "classic" if n == "aws-cli" else "-") for n, p in here)]) \
                if here else "No snaps are installed yet. Try 'snap install multipass'."
        if what == "find":
            return _grid([("Name", "Version", "Publisher", "Notes", "Summary"), *((n, p.version, "store", "-", p.text) for n, p in sorted(stock.items()) if not names or names[0] in n)])
        if what not in ("install", "remove", "refresh") or what != "refresh" and not names:
            raise self.t.plain("Usage: snap <command> [<options>...]\nCommonly used commands: find, install, list, remove", 64)
        if not self.t.account.almighty:
            raise self.t.plain(f'error: access denied (try with sudo)')
        out = [] if names else ["All snaps up to date."]
        for name in names:
            p = stock.get(name)
            if not p:
                raise self.t.plain(f'error: snap "{name}" not found')
            there = p.name in installed.names
            if what == "remove":
                if not there:
                    raise self.t.plain(f'snap "{name}" is not installed')
                installed.drop(p.name)
                out.append(f"{name} removed")
            elif there:
                out.append(f'snap "{name}" is already installed, see \'snap help refresh\'' if what == "install" else f'snap "{name}" has no updates available')
            elif what == "install":
                if name == "aws-cli" and "--classic" not in args:
                    raise self.t.plain(f'error: This revision of snap "{name}" was published using classic confinement and thus may perform\n'
                                       "       arbitrary system changes outside of the security sandbox that snaps are usually confined to,\n"
                                       f"       which may put your system at risk.\n\n       If you understand and want to proceed repeat the command including --classic.")
                try:
                    self.fetch(f"/linux/{p.name}")
                except SpectreError as exc:
                    raise self.t.plain(f"error: unable to contact snap store ({self._reason(exc)})") from None
                self.d.clock.run(4.0)
                installed.add(p.name)
                out.append(f"{name} {p.version} from the snap store installed")
        return "\n".join(out)

    def dpkg(self, args: "list[str]") -> str:
        installed, flag, name = self.s.packages, (args or [""])[0], (args[1:] or [""])[0]
        if flag in ("-l", "--list"):
            chosen = [installed.catalogue[n] for n in sorted(installed.names) if not name or re.fullmatch(name.replace("*", ".*"), n)]
            if not chosen:
                raise TerminalError(f"no packages found matching {name}")
            wide, number = max(len(p.name) for p in chosen), max(len(p.version) for p in chosen)
            return "\n".join(["Desired=Unknown/Install/Remove/Purge/Hold", "| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst/trig-aWait/Trig-pend",
                              "|/ Err?=(none)/Reinst-required (Status,Err: uppercase=bad)", f"||/ {'Name':<{wide}} {'Version':<{number}} Architecture Description",
                              f"+++-{'=' * wide}-{'=' * number}-============-{'=' * 40}",
                              *(f"ii  {p.name:<{wide}} {p.version:<{number}} amd64        {p.text}" for p in chosen)])
        if flag in ("-s", "--status", "-L", "--listfiles"):
            if name not in installed.names:
                raise TerminalError(f"package '{name}' is not installed" + (" and no information is available" if flag in ("-s", "--status") else ""))
            p = installed.catalogue[name]
            if flag in ("-s", "--status"):
                return f"Package: {name}\nStatus: install ok installed\nVersion: {p.version}\nInstalled-Size: {p.size * 3}\nDescription: {p.text}"
            return "\n".join(["/.", "/usr", *(path for path in installed.programs() if posixpath.basename(path) in p.commands)])
        if flag in ("-S", "--search"):
            base = posixpath.basename(name)
            found = next((p for n in sorted(installed.names) if base in (p := installed.catalogue[n]).commands), None)
            if not found:
                raise TerminalError(f"no path found matching pattern {name}")
            return f"{found.name}: {self.t.which(base) or name}"
        raise TerminalError("use: dpkg -l, dpkg -s PACKAGE, dpkg -L PACKAGE or dpkg -S FILE")

    # --- settings -------------------------------------------------------------------------------------------------------------------
    def netplan(self, args: "list[str]") -> str:
        what = (args or [""])[0]
        if what == "get":
            return self.s.netplan_text().rstrip()
        if what not in ("apply", "try", "generate"):
            raise TerminalError("use: netplan apply, netplan try, netplan get or netplan generate")
        self._root("Error: cannot open /etc/netplan/50-cloud-init.yaml: Permission denied")
        try:
            read_netplan(self.s.netplan_text(), take(self.d))
            before = take(self.d)
            if what != "generate":
                self.s.apply_network()
        except ConfigurationError as exc:
            raise self.t.plain(exc.message, 78) from None
        if what != "try":
            return ""
        from ..net_settings import give

        def keep(_: str) -> str:
            return "Configuration accepted."
        event = self.d.clock.after(120, lambda: give(self.d, before), background=True)

        def answer(text: str) -> str:
            event.cancel()
            return keep(text)
        self.t._ask("Press ENTER before the timeout to accept the new configuration. It goes back after 120 seconds: ", answer)
        return "Do you want to keep these settings?\n"

    def resolvectl(self, args: "list[str]") -> str:
        r, what, rest = self.d.resolver, (args or ["status"])[0], args[1:]
        if what == "flush-caches":
            r.cache.clear()
            return ""
        if r.stopped:
            raise self.t.plain("Failed to get global data: Unit dbus-org.freedesktop.resolve1.service not found.")
        if what == "query" and rest:
            out = []
            for name in rest:
                try:
                    found = self.d.reverse(name) if is_any(name) else self.d.resolve(name)
                except SpectreError as exc:
                    self.t.complain(f"{name}: resolve call failed: " + (f"'{name}' not found" if exc.code == "service.dns.not_found" else "All attempts to contact name "
                                                                     "servers or networks failed" if exc.code == "service.dns.timeout" else exc.message))
                    continue
                card = next((i.name for i in self.d.interfaces.values() if i.is_up), "lo")
                out.append(f"{name}: {found}{' ' * 20}-- link: {card}\n\n-- Information acquired via protocol DNS.")
            return "\n".join(out)
        if what == "statistics":
            return f"Cache\n             Current Cache Size: {len(r.cache)}"
        if what == "dns" and len(rest) > 1:
            self.t._card(rest[0])
            with self.s.passing():
                self.d.set_dns(*rest[1:])
            return ""
        if what == "domain" and len(rest) > 1:
            with self.s.passing():
                r.domain = rest[1]
            return ""
        out = ["Global", "         Protocols: -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported", "  resolv.conf mode: uplink"]
        for n, i in enumerate(self.d.interfaces.values(), 2):
            if i.point_to_point:
                continue
            near = i.is_up and bool(r.in_use) and n == next((m for m, j in enumerate(self.d.interfaces.values(), 2) if j.is_up), 0)
            out += ["", f"Link {n} ({i.name})", f"    Current Scopes: {'DNS' if near else 'none'}",
                    f"         Protocols: {'+' if near else '-'}DefaultRoute -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported"]
            if near:
                servers = list(map(str, r.in_use))
                out += [f"Current DNS Server: {servers[0]}", f"       DNS Servers: {' '.join(servers)}", *([f"        DNS Domain: {r.domain}"] if r.domain else [])]
        return "\n".join(out)

    def hostnamectl(self, args: "list[str]") -> str:
        words = [a for a in args if not a.startswith("-")]
        if words[:1] in (["set-hostname"], ["hostname"]) and len(words) == 2:
            if not self.t.boss:
                raise TerminalError("Could not set static hostname: Interactive authentication required.")
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,62}", words[1]):
                raise TerminalError(f"Could not set static hostname: Invalid static hostname '{words[1]}'")
            self.d.hostname, self.s.next_hostname = words[1], ""
            return ""
        if words[:1] == ["hostname"]:
            return self.d.hostname
        mark = zlib.crc32(self.d.name.encode())
        rows = (("Static hostname", self.d.hostname), ("Icon name", "computer-vm"), ("Chassis", "vm"), ("Machine ID", f"{mark:08x}{mark * 31 % 2 ** 96:024x}"),
                ("Virtualization", "spectre-net"), ("Operating System", "Spectre Linux 1 (simulated)"), ("Kernel", f"Linux {layout.KERNEL['linux']}"),
                ("Architecture", "x86-64"), ("Hardware Vendor", self.s.hardware.maker), ("Hardware Model", self.s.hardware.model))
        return "\n".join(f"{name:>16}: {value}" for name, value in rows)

    def loginctl(self, _: "list[str]") -> str:
        rows = [f"{'SESSION':>7} {'UID':>5} {'USER':<8} {'SEAT':<5} {'TTY':<8}"]
        for n, (name, tty, _, source) in enumerate(self._visitors(), 1):
            who = self.s.people.find(name)
            rows.append(f"{n:>7} {who.number if who else 0:>5} {name:<8} {'-' if source else 'seat0':<5} {tty:<8}".rstrip())
        return "\n".join([*rows, "", f"{len(rows) - 1} sessions listed."])

    def sysctl(self, args: "list[str]") -> str:
        words = [a for a in args if not a.startswith("-")]
        known = {"net.ipv4.ip_forward": int(self.d.forwarding), "kernel.hostname": self.d.hostname, "kernel.osrelease": layout.KERNEL["linux"],
                 "net.ipv4.ip_default_ttl": self.d.default_ttl}
        if not words:
            return "\n".join(f"{k} = {v}" for k, v in known.items())
        out = []
        for word in words:
            name, given, value = word.partition("=")
            if name not in known:
                raise TerminalError(f"cannot stat /proc/sys/{name.replace('.', '/')}: No such file or directory")
            if given:
                raise TerminalError("the simulated kernel's settings can only be read. A computer that passes packets on is a Router here")
            out.append(f"{name} = {known[name]}" if "-n" not in args else str(known[name]))
        return "\n".join(out)

    def crontab(self, args: "list[str]") -> str:
        opts, names = options(args, "elr", "u")
        who = opts.get("u", self.t.account.name)
        if who != self.t.account.name:
            self._root("must be privileged to use -u")
            self._who(who, f"user `{who}' unknown")
        old = self.s.crontabs.get(who, "")
        if "l" in opts:
            if not old:
                raise self.t.plain(f"no crontab for {who}")
            return old.rstrip("\n")
        if "r" in opts:
            if not old:
                raise self.t.plain(f"no crontab for {who}")
            self.s.set_crontab(who, "")
            return ""

        def save(text: str) -> str:
            try:
                self.s.set_crontab(who, text)
            except ConfigurationError as exc:
                raise self.t.plain(exc.message) from None
            return "crontab: installing new crontab" if "e" in opts else ""
        if "e" in opts:
            start = old or "# m h  dom mon dow   command\n"
            return ("" if old else f"no crontab for {who} - using an empty one\n") + edit(self.t, "nano", [], start, save)
        return save(self.t.take_input() if not names or names == ["-"] else self.disk.read(names[0]))

    def env(self, args: "list[str]") -> str:
        known, queue, sh = self.t.shell.environment(), list(args), self.t.shell
        if self.t.running == "printenv" and queue:
            self.t.status = int(any(a not in known for a in queue))
            return "\n".join(known[a] for a in queue if a in known)
        kept = dict(sh.variables), set(sh.exported)
        while queue and (queue[0].startswith("-") or "=" in queue[0]):
            word = queue.pop(0)
            if word in ("-i", "-"):
                known = {}
                sh.variables = {n: v for n, v in sh.variables.items() if n not in sh.exported}
                sh.exported = set()
            elif word == "-u" and queue:
                known.pop(queue[0], None)
                sh.variables.pop(queue.pop(0), None)
            elif "=" in word:
                name, _, value = word.partition("=")
                known[name] = sh.variables[name] = value
                sh.exported.add(name)
        try:
            return Exact(self.t.inner(queue)) if queue else "\n".join(f"{n}={v}" for n, v in known.items())
        finally:
            sh.variables, sh.exported = kept

    def nohup(self, args: "list[str]") -> str:
        if not args:
            raise TerminalError("missing operand\nTry 'nohup --help' for more information.")
        if not self.t.to_screen:
            return Exact(self.t.inner(args))
        self.t.complain("nohup: ignoring input and appending output to 'nohup.out'")
        self.disk.write("nohup.out", self.t.inner(args), more=True, create=True)
        return ""

    def which(self, args: "list[str]") -> str:
        out = []
        for name in (a for a in args if not a.startswith("-")):
            place = self.t.which(name)
            if place:
                out.append(place)
            else:
                self.t.status = 1
                out += [f"{name} not found"] * self.t.mac
        return "\n".join(out)

    def shell(self, args: "list[str]") -> str:
        flags = "".join(a[1:] for a in args if a.startswith("-"))
        rest, sh = [a for a in args if not a.startswith("-")], self.t.shell
        io = self.t.io
        if "c" in flags and rest:
            sh.script(rest[0], [self.t.running, *rest[2:]], io)
        elif rest:
            try:
                sh.script(self.disk.read(rest[0]), [rest[0], *rest[1:]], io)
            except SpectreError as exc:
                raise self.t.plain(f"{self.t.running}: {exc.message}", 127) from None
        elif io and io.stdin is not None:
            text, io.stdin = io.stdin, None
            sh.script(text, [self.t.running], io)
        else:
            self.t.become(self.t.account.name, home=False)
            return ""
        self.t.status = sh.status
        return ""

    def watch(self, args: "list[str]") -> str:
        opts, rest = options(args[:2] if args[:1] == ["-n"] else [a for a in args[:1] if re.fullmatch(r"-n[\d.]+", a)], "", "n")
        rest = args[2 if args[:1] == ["-n"] else len(args[:1]) if opts else 0:]
        if not rest:
            raise TerminalError("use: watch [-n SECONDS] COMMAND")
        every, out = max(float(opts.get("n", 2)), .1), []
        until = self.d.clock.now + self.t.patience
        while self.d.clock.now < until and len(out) < 20:
            out.append(f"Every {every:.1f}s: {' '.join(rest)}    {self.d.hostname}: {self.d.wall.date():%a %b %d %H:%M:%S %Y}\n\n" + self.t.inner(["bash", "-c", " ".join(rest)]))
            self.d.clock.run(every)
        return "\n".join(out) + "^C"

    @staticmethod
    def cowsay(args: "list[str]") -> str:
        text = " ".join(args) or "Moo"
        return f" {'_' * (len(text) + 2)}\n< {text} >\n {'-' * (len(text) + 2)}\n        \\   ^__^\n         \\  (oo)\\_______\n            (__)\\       )\\/\\\n                ||----w |\n                ||     ||"

    # --- off and on again ---------------------------------------------------------------------------------------------------------------
    def power(self, what: str, args: "list[str]") -> str:
        """Somebody in front of it waits until it is back. Whoever came over the network loses the connection."""
        if not (self.t.boss or self.t.mac and self.t.account.almighty):
            raise self.t.plain(f"Call to {'Reboot' if what == 'reboot' else 'PowerOff'} failed: Interactive authentication required." if not self.t.mac else
                               f"{self.t.running}: Operation not permitted")
        if self.t.mac and not self.t.account.almighty:
            raise self.t.plain(f"{self.t.running}: Operation not permitted")
        return self.t.power(what == "reboot")

    def shutdown(self, args: "list[str]") -> str:
        again = any(a in ("-r", "--reboot") for a in args)
        when = next((a for a in args if not a.startswith("-")), "+1")
        if "-c" in args:
            if self.t.planned:
                self.t.planned.cancel()
                self.t.planned = None
            return ""
        if when != "now" and not re.fullmatch(r"\+?\d+", when):
            raise TerminalError(f"Failed to parse time specification: {when}")
        minutes = 0 if when == "now" else int(when.lstrip("+"))
        if minutes and self.t.boss:
            d = self.d
            self.t.planned = d.clock.after(minutes * 60, lambda: d.restart() if again else d.power_off())
            at = d.wall.date() + timedelta(minutes=minutes)
            return f"{'Reboot' if again else 'Shutdown'} scheduled for {at:%a %Y-%m-%d %H:%M:%S} UTC, use 'shutdown -c' to cancel."
        return self.power("reboot" if again else "halt", [])


def _grid(rows: "list[tuple[str, ...]]") -> str:
    wide = [max(len(r[n]) for r in rows) + 2 for n in range(len(rows[0]))]
    return "\n".join("".join(f"{c:<{w}}" for c, w in zip(r, wide)).rstrip() for r in rows)


def _short(user: str) -> str:
    return user if len(user) <= 8 else user[:7] + "+"


def _kb(kb: int) -> str:
    return f"{kb} kB" if kb < 1000 else f"{kb:,} kB" if kb < 10000 else f"{kb / 1000:.1f} MB"


def _rate(rate: float) -> str:
    return f"{rate / 1e6:.1f} MB/s" if rate >= 1e6 else f"{rate / 1e3:.0f} kB/s" if rate >= 1e3 else f"{rate:.0f} B/s"


__all__ = ["SystemCommands"]
