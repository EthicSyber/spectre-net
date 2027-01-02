"""What a PC is apart from its network: accounts, programs, services, packages, hardware, and starting up.

``pc.system`` is one of these. Nothing here runs real programs. Each one has the name, number and memory that it would
have, and the ones that do something on the network really do that here.
"""
from __future__ import annotations

import posixpath
import zlib
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Callable

from . import daemons, layout, packages
from .bind import Bind
from .daemons import Daemon
from .errors import ConfigurationError, ServiceError, SpectreError
from .net_settings import NetSettings, give, read_netplan, take, write_netplan
from .people import Account, People
from .services.syslog import Note
from .windows_dns import WindowsDns

if TYPE_CHECKING:
    from .devices import PC

MB, GB = 1024, 1024 ** 2  # in kilobytes, as programs count memory
STARTUP = {"linux": 12.0, "macos": 20.0, "windows": 25.0}  # seconds from the power button to the login screen


@dataclass
class Hardware:
    """What is inside the box. ``memory`` and ``disk`` are in GB."""

    processor: str = "Spectre Virtual CPU @ 3.00GHz"
    cores: int = 4
    memory: int = 8
    disk: int = 64
    maker: str = "spectre-net"
    model: str = "Virtual Machine"
    serial: str = ""


@dataclass
class Process:
    """One running program. ``memory`` and ``virtual`` are in KB, ``used`` is seconds of work."""

    pid: int
    parent: int
    user: str
    name: str
    command: str
    started: float  # simulated time
    memory: int = 0
    virtual: int = 0
    terminal: str = "?"
    state: str = "S"
    service: str = ""
    used: float = 0.0
    stop: "Callable[[], Any] | None" = None  # what happens when it is ended


@dataclass
class _Marks:
    """What somebody did to services, by name."""

    off: "set[str]" = field(default_factory=set)  # those without an effect of their own that are stopped
    stopped: "set[str]" = field(default_factory=set)  # by a command, so they come back with a restart
    started: "set[str]" = field(default_factory=set)
    enabled: "dict[str, bool]" = field(default_factory=dict)  # where somebody decided
    failed: "dict[str, str]" = field(default_factory=dict)


class System:
    """The operating system of one PC."""

    def __init__(self, device: "PC") -> None:
        self.device, self.os = device, device.os
        self.hardware = Hardware(model={"macos": "Mac", "windows": "Virtual Machine"}.get(device.os, "Virtual Machine"),
                                 serial=f"SPN{zlib.crc32(device.name.encode()):08X}")
        self.people = People(self)
        self.marks = _Marks()
        self.packages = packages.Installed(self)
        self.own_services: "dict[str, Daemon]" = {}  # added with add_service, or by a unit file
        self.saved: "NetSettings | None" = None  # the network settings on disk, when the running ones differ
        self.netplan = ""  # the settings file in the words of whoever wrote it
        self.next_hostname = ""  # from a changed /etc/hostname, for the next start
        self.units_run: "list[str]" = []  # services from unit files that were started
        self.crontabs: "dict[str, str]" = {}
        self.variables: "dict[str, str]" = {}  # set for good with "setx"
        self.logs: "dict[str, list[str]]" = {}  # of programs that keep a file of their own
        self.booted = 0.0  # simulated time of the last start
        self._passing = 0
        self._alive: "dict[str, Process]" = {}
        self._pid = 0
        self._cron: Any = None
        self.names: "Bind | WindowsDns" = WindowsDns(self) if self.os == "windows" else Bind(self)  # the DNS server, if there is one
        self._fresh()

    # --- starting and stopping -----------------------------------------------------------------
    def _fresh(self) -> None:
        self._alive.clear()
        self._since: "dict[str, float]" = {}  # when services were started, those that did not start with the computer
        self._new = True  # nobody looked at the programs yet
        self._pid = {"linux": 300, "macos": 80, "windows": 700}[self.os]

    @property
    def now(self) -> float:
        return self.device.network.clock.now if self.device.network else 0.0

    def halt(self) -> None:
        """The power went off."""
        self._alive.clear()

    def boot(self) -> None:
        """The power came back: read the settings from disk, and start what is enabled."""
        d = self.device
        self.booted = self.now
        self._fresh()
        own = d.files.own
        for top in {"linux": ("/tmp/",), "macos": ("/private/tmp/",)}.get(self.os, ()):  # emptied at every start
            for path in [p for p in own.data if p.startswith(top)]:
                own.data.pop(path)
            for path in [p for p in own.links if p.startswith(top)]:
                own.links.pop(path)
            own.folders -= {p for p in own.folders if p.startswith(top)}
            for path in [p for p in own.facts if p.startswith(top)]:
                own.facts.pop(path)
        if self.next_hostname:
            d.hostname, self.next_hostname = self.next_hostname, ""
        try:
            self.apply_network()
        except SpectreError as exc:
            self.note("systemd-networkd" if self.os == "linux" else "configd", f"Could not read the settings: {exc.message}", 3)
        marks = self.marks
        for name, service in self.services.items():
            wanted = self.is_enabled(name)
            try:
                if service.running and not wanted and (name in marks.started or name in marks.enabled):
                    service.stop()
                elif not service.running and wanted and (name in marks.stopped or marks.enabled.get(name)):
                    service.start()
            except SpectreError as exc:
                marks.failed[name] = exc.message
        self.names.boot()
        marks.off = {name for name in marks.off if not self.is_enabled(name)}
        marks.stopped, marks.started = set(), set()
        d.doors.sync()
        for text in layout.BOOT_LOG[self.os]:
            tag, _, said = text.partition(": ")
            self.note(tag, said.format(name=d.hostname, hw=self.hardware, kernel=layout.KERNEL[self.os]))

    def note(self, tag: str, text: str, severity: int = 6) -> None:
        """Write a line in the log of this computer only."""
        journal = self.device.journal
        journal.notes.append(Note(self.now, journal.stamp() if self.device.network else "", severity, text, tag))
        journal.count += 1

    # --- the network settings, running and on disk -----------------------------------------------
    def passing(self) -> "_Passing":
        """``with system.passing():`` what changes now is gone after a restart, as with "ip addr add"."""
        return _Passing(self)

    def changed_for_good(self) -> None:
        """The settings were changed in a way that lasts."""
        if not self._passing:
            self.saved, self.netplan = None, ""

    def network_settings(self) -> NetSettings:
        """What a restart would bring back."""
        return self.saved or take(self.device)

    def netplan_text(self) -> str:
        return self.netplan or write_netplan(self.network_settings())

    def write_netplan(self, text: str) -> None:
        """Somebody changed the file. It counts after "netplan apply", or after a restart."""
        if not self.saved:
            self.saved = take(self.device)
        self.netplan = text

    def apply_network(self) -> None:
        """Make the running settings what the ones on disk say."""
        if self.netplan:
            settings = read_netplan(self.netplan, take(self.device))
        elif self.saved:
            settings = self.saved
        else:
            return
        with self.passing():
            give(self.device, settings)
        self.saved = None

    # --- services ----------------------------------------------------------------------------------
    @property
    def services(self) -> "dict[str, Daemon]":
        """Every service, by the name that this system gives it."""
        found = daemons.usual(self)
        found.update(self.own_services)
        return dict(sorted(found.items(), key=lambda item: item[0].lower()))

    def service(self, name: str) -> Daemon:
        """One service, by any of its names."""
        name = name.removesuffix(".service")
        found = self.services
        if name in found:
            return found[name]
        for service in found.values():
            if name.lower() in (service.name.lower(), service.title.lower(), *map(str.lower, service.also)):
                return service
        raise ServiceError(f"Unit {name}.service could not be found.", missing=True)

    def add_service(self, name: str, title: str = "", *, start: "Callable[[], Any] | None" = None,
                    stop: "Callable[[], Any] | None" = None, command: str = "", user: str = "root", memory: int = 12,
                    enabled: bool = True, running: bool = True) -> Daemon:
        """A service of your own, for a game or a lesson. ``start`` and ``stop`` are called when somebody does that.

        It shows up in ``systemctl``, ``sc query`` or ``launchctl``, and in the list of programs with ``memory`` MB.
        """
        if name in self.services:
            raise ConfigurationError(f"There is a service {name!r} already")
        service = Daemon(self, name, title or name, command or f"/usr/local/bin/{name}", user=user, memory=memory,
                         enabled=enabled, on_start=start, on_stop=stop, own=True)
        self.own_services[name] = service
        self.marks.off.discard(name)
        if not running:
            self.marks.off.add(name)
        return service

    def is_enabled(self, name: str) -> bool:
        service = self.services.get(name)
        return self.marks.enabled.get(name, bool(service and service.enabled))

    def enable(self, name: str, on: bool = True) -> None:
        """Whether a service starts with the computer."""
        self.marks.enabled[self.service(name).name] = on

    def start(self, name: str) -> None:
        service = self.service(name)
        if service.running:
            return
        self.marks.failed.pop(service.name, None)
        try:
            service.start()
        except SpectreError as exc:
            self.marks.failed[service.name] = exc.message
            self.note("systemd" if self.os == "linux" else "Service Control Manager", f"Failed to start {service.label}.", 3)
            raise
        self._since[service.name] = self.now
        self.marks.stopped.discard(service.name)
        self.marks.started.add(service.name)
        self._said("Started", service)

    def stop(self, name: str) -> None:
        service = self.service(name)
        if not service.running:
            return
        service.stop()
        self._alive.pop(service.name, None)
        self.marks.started.discard(service.name)
        self.marks.stopped.add(service.name)
        self._said("Stopped", service)

    def restart(self, name: str) -> None:
        self.stop(name)
        self.start(name)

    def _said(self, what: str, service: Daemon) -> None:
        if self.os == "linux":
            self.note("systemd", f"{what} {service.label}.")
        elif self.os == "windows":
            state = "running" if what == "Started" else "stopped"
            self.note("Service Control Manager", f"The {service.title} service entered the {state} state.")
        else:
            self.note("launchd", f"{'Successfully spawned' if what == 'Started' else 'service inactive:'} {service.name}")

    # --- programs ------------------------------------------------------------------------------------
    def new_pid(self, name: str = "") -> int:
        """The next number. Windows gives out multiples of four."""
        self._pid += 1 + zlib.crc32(f"{name}{self._pid}".encode()) % 9
        return self._pid * 4 if self.os == "windows" else self._pid

    def _process(self, key: str, name: str, command: str, user: str, memory: int, parent: int = 1, **more: Any) -> Process:
        """The program behind a key. It keeps its number for as long as it runs."""
        if key not in self._alive:
            began = self._since.get(key[8:]) if key.startswith("service ") else self.booted if key.startswith("base ") else None
            first = self._new or self.now - self.booted < STARTUP[self.os]
            pid = more.pop("pid", None)
            pid = self.new_pid(name) if pid is None else pid
            self._alive[key] = Process(pid, parent, user, name, command, began if began is not None else
                                       self.booted if first and not key.startswith("job ") else self.now, memory,
                                       memory * 3 + 4000, **more)
        found = self._alive[key]
        found.command, found.user = command, user
        return found

    def processes(self, *shells: Any) -> "list[Process]":
        """Everything that runs now, by number. ``shells`` are terminals in front of the computer."""
        out = [self._process(f"base {name}", name, command, user, memory, parent, pid=pid)
               for name, command, user, memory, parent, pid in layout.PROGRAMS[self.os]]
        running = {name: s for name, s in self.services.items() if s.running and s.command}
        for key in [k for k in self._alive if k.startswith("service ") and k[8:] not in running]:
            del self._alive[key]
        host = {"linux": 1, "macos": 1, "windows": next((p.pid for p in out if p.name == "services.exe"), 0)}[self.os]
        for name, s in running.items():
            process = self._process(f"service {name}", s.program, s.command, s.user, s.memory * MB, host)
            process.service, process.stop = name, lambda name=name: self.stop(name)
            out.append(process)
        out += self._sessions(shells)
        out += self._virtual()
        self._new = False
        for job in self.device._programs:
            if not job.done:
                key = f"job {id(job)}"
                process = self._process(key, job.program, job.command.rstrip(" &"), job.user, 9000, job.parent, pid=job.pid or None)
                process.stop, job.pid = job.stop, process.pid
                process.terminal = job.terminal
                out.append(process)
        jobs = {f"job {id(j)}" for j in self.device._programs if not j.done}
        for key in [k for k in self._alive if k.startswith("job ") and k not in jobs]:
            del self._alive[key]
        for p in out:
            p.used = (self.now - p.started) * (zlib.crc32(p.name.encode()) % 97) / 40000 + p.memory / 400000
        return sorted(out, key=lambda p: p.pid)

    def _virtual(self) -> "list[Process]":
        """Every virtual machine is a program, and so is what gives its network addresses."""
        out, vms = [], self.device._vms
        keys = set()
        for network in vms.networks.values() if vms and self.os == "linux" else ():
            if network.active and network.kind in ("nat", "isolated"):
                key = f"vm-net {network.name}"
                keys.add(key)
                out.append(self._process(key, "dnsmasq", f"/usr/sbin/dnsmasq --conf-file=/var/lib/libvirt/dnsmasq/{network.name}.conf "
                                         "--leasefile-ro --dhcp-script=/usr/lib/libvirt/libvirt_leaseshelper", "nobody", 2400))
        for m in vms or ():
            if m.running:
                key = f"vm {m.owner} {m.name} {m.number}"
                keys.add(key)
                name, command, user = {
                    "linux": ("qemu-system-x86_64", f"/usr/bin/qemu-system-x86_64 -name guest={m.name},debug-threads=on -machine pc-q35-noble,accel=kvm -m size={m.memory * 1024}k "
                              f"-smp {m.cpus},sockets={m.cpus},cores=1,threads=1 -uuid {m.uuid}", "libvirt-qemu"),
                    "macos": ("qemu-system-aarch64", f"/Library/Application Support/com.canonical.multipass/bin/qemu-system-aarch64 -m {m.memory}M -smp {m.cpus} -name {m.name}", "root"),
                    "windows": ("vmwp.exe", f"C:\\WINDOWS\\System32\\vmwp.exe {m.uuid.upper()}", "SYSTEM")}[self.os]
                process = self._process(key, name, command, user, m.memory * 700)
                process.stop = m.destroy
                out.append(process)
        for key in [k for k in self._alive if k.startswith("vm") and k not in keys]:
            del self._alive[key]
        return out

    def _sessions(self, shells: "tuple[Any, ...]") -> "list[Process]":
        """The shells of those who are signed in."""
        out, seen = [], set()
        shell = {"linux": "bash", "macos": "zsh", "windows": "cmd.exe"}[self.os]
        for desk in self.device.doors.desks:
            if desk.terminal:
                key, user, tty = f"desk {id(desk)}", desk.terminal.user or "user", terminal_name(self.os, desk.line.name)
                door = self._process(key + " door", "sshd" if self.os != "windows" else "sshd.exe", f"sshd: {user}@{tty}", user, 9800)
                inside = self._process(key, shell, f"-{shell}" if self.os != "windows" else shell, user, 5200, door.pid, terminal=tty)
                door.stop = inside.stop = desk.close
                seen |= {key, key + " door"}
                out += [door, inside]
                desk.terminal.pid = inside.pid
        for number, terminal in enumerate(dict.fromkeys(shells)):
            if not terminal.line.remote:
                key = f"console {number}"
                seen.add(key)
                top = self._process(key, shell, f"-{shell}" if self.os != "windows" else '"C:\\WINDOWS\\system32\\cmd.exe"',
                                    terminal.account.name, 5300, terminal=terminal_name(self.os, "con0"))
                terminal.pid = top.pid
                out.append(top)
        for key in [k for k in self._alive if k.startswith(("desk ", "console ")) and k not in seen]:
            del self._alive[key]
        return out

    def end(self, process: Process, force: bool = False) -> bool:
        """End a program. False when it does not listen to that."""
        if process.service:
            service = self.service(process.service)
            if service.essential or force and service.returns:  # the system starts it again at once
                self._alive.pop(f"service {service.name}", None)
                self.note("systemd" if self.os == "linux" else "launchd",
                          f"{service.name}.service: Main process exited, code=killed, status={'9/KILL' if force else '15/TERM'}", 5)
                return True
        if process.stop:
            process.stop()
            return True
        return False

    def memory_used(self, processes: "list[Process]") -> int:
        """In KB, the system itself included."""
        return sum(p.memory for p in processes) + {"linux": 310, "macos": 2400, "windows": 1900}[self.os] * MB

    # --- people ------------------------------------------------------------------------------------------
    def account(self, name: str) -> Account:
        found = self.people.find(name)
        if not found:
            raise ConfigurationError(f"There is no account {name!r} on {self.device.name}")
        return found

    def make_home(self, account: Account) -> None:
        """A home folder, with what every new one has in it."""
        layout.home(self.device.files, account)

    def log(self, name: str, line: str) -> None:
        """Add a line to the file that one program keeps, such as /var/log/dpkg.log."""
        kept = self.logs.setdefault(name, [])
        kept.append(line)
        del kept[:-500]

    # --- at set times --------------------------------------------------------------------------------------
    def set_crontab(self, user: str, text: str) -> None:
        """What one person wants done at set times. Raises ConfigurationError for a line that makes no sense."""
        from .cron import read_table
        read_table(text)
        if text.strip():
            self.crontabs[user] = text
        else:
            self.crontabs.pop(user, None)
        self.wind_cron()

    def wind_cron(self) -> None:
        """Wake up at the next full minute, if there is anything to do at set times."""
        if self.crontabs and self.device.network and not (self._cron and self._cron.active):
            wait = 60 - self.device.wall.time % 60
            self._cron = self.device.clock.after(max(wait, 0.001), self._minute, background=True)

    def _minute(self) -> None:
        from .cron import CronJob, due
        if self.device.wall.time % 60 > 59:  # its clock is a little slow, and the minute is not over yet
            self._cron = None
            self.wind_cron()
            return
        if self.device.powered and self.services["cron" if self.os == "linux" else "com.vix.cron"].running:
            when = self.device.wall.date()
            for user, text in list(self.crontabs.items()):
                for command in due(text, when):
                    self.device.network.jobs.append(CronJob(self, user, command))  # type: ignore[union-attr]
        self._cron = None
        self.wind_cron()

    def unit_files(self) -> "dict[str, str]":
        """What people wrote in /etc/systemd/system."""
        own = self.device.files.own
        return {posixpath.basename(p)[:-8]: data.decode("utf-8", "replace") for p, data in own.data.items()
                if posixpath.dirname(p) == "/etc/systemd/system" and p.endswith(".service")}


class _Passing:
    def __init__(self, system: System) -> None:
        self.system = system

    def __enter__(self) -> None:
        if not self.system._passing and not self.system.saved:
            self.before = take(self.system.device)
        else:
            self.before = None
        self.system._passing += 1

    def __exit__(self, *_: Any) -> None:
        self.system._passing -= 1
        if self.before and take(self.system.device) != self.before:
            self.system.saved = self.before


def terminal_name(os: str, line: str) -> str:
    """What the system calls the terminal of a line: tty1, pts/0 or ttys001."""
    if line.startswith("con"):
        return {"linux": "tty1", "macos": "ttys000", "windows": "Console"}[os]
    number = int(line[3:])
    return {"linux": f"pts/{number}", "macos": f"ttys{number + 1:03d}", "windows": f"RDP-Tcp#{number}"}[os]


__all__ = ["Hardware", "Process", "System"]
