"""A cable between the simulator and real programs.

The simulator normally runs on its own clock. Here its clock follows the wall clock, and an ``Outside`` device hands
every frame it gets to the Linux kernel and back, through a virtual network card (a TAP device) in a network namespace
of its own. So a simulated router can be the neighbour of a real one. Linux only, and it needs to be root.
"""
from __future__ import annotations

import fcntl
import itertools
import os
import re
import select
import shutil
import struct
import subprocess
import tempfile
import time
import zlib
from pathlib import Path

from spectrenet import Network
from spectrenet.air import Air
from spectrenet.clock import Clock
from spectrenet.devices import Device

_numbers = itertools.count(1)
TUNSETIFF, IFF_TAP, IFF_NO_PI = 0x400454CA, 0x0002, 0x1000


class LiveClock(Clock):
    """Runs every event at its real time, and lets frames in from outside while it waits."""

    def __init__(self, *args) -> None:
        super().__init__(*args)
        self.outside: "dict[int, Outside]" = {}
        self.started = time.monotonic_ns()

    @property
    def wall(self) -> int:
        return time.monotonic_ns() - self.started

    def _next(self, deadline: "int | None") -> bool:
        while self._queue and not self._queue[0][2].active:
            super()._next(-1)  # throws away the cancelled ones
        due = [t for t in (self._queue[0][0] if self._queue else None, deadline) if t is not None]
        wait = max(0, min(due) - self.wall) / 1e9 if due else 0.05
        ready = select.select(list(self.outside), [], [], min(wait, 0.05))[0]
        self.now_ns = max(self.now_ns, min([self.wall, *due]))
        for fd in ready:
            raw = os.read(fd, 65536)
            self.after(0, self.outside[fd].inject, raw)
            return True
        if due and self.wall >= min(due):
            return super()._next(deadline)
        return True


class Outside(Device):
    """One port of the simulated network that is really a network card of ``host``."""

    adapter = True

    def __init__(self, name: str, host: "Host", card: str) -> None:
        super().__init__(name)
        self.add_port("eth0")
        self.fd = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK)
        temporary = f"sn{os.getpid() % 100000}t{next(_numbers)}"
        fcntl.ioctl(self.fd, TUNSETIFF, struct.pack("16sH22s", temporary.encode(), IFF_TAP | IFF_NO_PI, b""))
        sh(f"ip link set {temporary} netns {host.ns} name {card}")
        host.run(f"ip link set {card} up")

    def attached(self) -> None:
        super().attached()
        self.clock.outside[self.fd] = self

    def receive(self, port, raw: bytes) -> None:
        self.emit("frame.received", interface=port.name, raw=raw)
        try:
            os.write(self.fd, raw[:-4])  # a real card checks and removes the CRC itself
        except OSError:
            pass  # the card is down

    def inject(self, raw: bytes) -> None:
        raw = raw.ljust(60, b"\0")
        self.ports[0].send_raw(raw + struct.pack("<I", zlib.crc32(raw)))


def sh(command: str, check: bool = True, timeout: float = 30, **options) -> str:
    done = subprocess.run(command, shell=True, text=True, capture_output=True, timeout=timeout, **options)
    if check and done.returncode:
        raise RuntimeError(f"{command}\n{done.stdout}{done.stderr}")
    return done.stdout + done.stderr


CLEAN = {k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy")}  # no detour by the machine's proxy


class Host:
    """A real Linux computer, as far as its network goes: a namespace, with the programs started in it."""

    def __init__(self, live: "Live", label: str) -> None:
        self.live, self.label = live, label
        self.ns = f"sn{os.getpid()}-{next(_numbers)}"
        self.dir = Path(tempfile.mkdtemp(prefix=f"realcheck-{label}-"))
        self.dir.chmod(0o755)
        self.programs: "list[tuple[str, subprocess.Popen]]" = []
        sh(f"ip netns add {self.ns}")
        self.run("ip link set lo up; sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=0 "
                 "net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0", check=False)

    def run(self, command: str, check: bool = True, timeout: float = 30) -> str:
        """For commands that need nothing from the simulator: it stands still meanwhile."""
        return sh(f"ip netns exec {self.ns} sh -c '{command}'", check, timeout, cwd=self.dir)

    def start(self, command: str) -> subprocess.Popen:
        log = open(self.dir / "log.txt", "a")
        program = subprocess.Popen(f"exec ip netns exec {self.ns} {command}", shell=True, cwd=self.dir, text=True,
                                   stdin=subprocess.DEVNULL, stdout=log, stderr=log, env=CLEAN, start_new_session=True)
        self.programs.append((command, program))
        return program

    def serve(self, command: str, port: int, kind: str = "tcp", limit: float = 30) -> subprocess.Popen:
        """Start a server, and let the simulator run until it listens. A busy computer can take seconds for that."""
        program = self.start(command)

        def listening() -> bool:
            if program.poll() is not None:
                raise RuntimeError(f"{command} stopped with {program.returncode}\n{self.log}")
            return bool(self.run(f"ss -Hln --{kind} sport = :{port}").strip())
        if not self.live.until(listening, limit):
            raise RuntimeError(f"{command} does not listen on port {port}\n{self.log}")
        return program

    def talk(self, command: str, timeout: float = 40) -> str:
        """Run a command that talks to the simulator, while the simulator runs. Returns what it printed."""
        with tempfile.TemporaryFile("w+") as out:
            program = subprocess.Popen(["ip", "netns", "exec", self.ns, "sh", "-c", command], cwd=self.dir, text=True,
                                       stdin=subprocess.DEVNULL, stdout=out, stderr=out, env=CLEAN, start_new_session=True)
            self.live.run(timeout, until=lambda: program.poll() is not None)
            if program.poll() is None:
                os.killpg(program.pid, 15)
                program.wait(5)
            out.seek(0)
            return out.read()

    @property
    def log(self) -> str:
        path = self.dir / "log.txt"
        return path.read_text(errors="replace") if path.exists() else ""

    def file(self, name: str, text: str, mode: int = 0o644) -> Path:
        path = self.dir / name
        path.write_text(re.sub(r"(?m)^        ", "", text.lstrip("\n")))
        path.chmod(mode)
        return path

    def close(self) -> None:
        for _, program in self.programs:
            if program.poll() is None:
                os.killpg(program.pid, 15)
        for _, program in self.programs:
            try:
                program.wait(3)
            except subprocess.TimeoutExpired:
                os.killpg(program.pid, 9)
        for pid in sh(f"ip netns pids {self.ns}", check=False).split():  # only what we started lives in there
            sh(f"kill -9 {pid}", check=False)
        sh(f"ip netns del {self.ns}", check=False)
        shutil.rmtree(self.dir, ignore_errors=True)


class Live(Network):
    """A simulated network with cables to real programs."""

    def __init__(self, seed: int = 1) -> None:
        super().__init__(seed, event_limit=10_000_000)
        self.clock = LiveClock(seed, 10_000_000)
        self.air = Air(self)  # the first one kept the ordinary clock
        self.hosts: "list[Host]" = []

    def host(self, label: str = "host") -> Host:
        self.hosts.append(Host(self, label))
        return self.hosts[-1]

    def wire(self, end, host: Host, card: str = "eth0", address: "str | None" = None) -> Outside:
        """Plug a cable from a simulated port into a real computer."""
        outside = self.add(Outside(f"wire{next(_numbers)}", host, card))
        for one in (address or "").split():
            host.run(f"ip addr add {one} dev {card}{' nodad' if ':' in one else ''}")
        self.connect(outside, end)
        return outside

    def until(self, done, limit: float = 30, step: float = 0.2) -> bool:
        """Run until something is true. ``done`` may ask a real program, so it is not asked too often."""
        end = self.now + limit
        while self.now < end:
            if done():
                return True
            self.run(step)
        return bool(done())

    def close(self) -> None:
        for host in self.hosts:
            host.close()
        for fd in self.clock.outside:
            os.close(fd)


class Frr:
    """FRRouting on a real computer: zebra and the daemons that are asked for."""

    LIB = "/usr/lib/frr"

    def __init__(self, host: Host, daemons: str, config: str) -> None:
        self.host, name = host, host.ns
        self.folders = [Path("/etc/frr") / name, Path("/var/run/frr") / name]
        for folder in self.folders:
            folder.mkdir(parents=True, exist_ok=True)
            shutil.chown(folder, "frr", "frr")
        for daemon in ["zebra", *daemons.split()]:
            path = self.folders[0] / f"{daemon}.conf"
            text = "\n".join(line.strip() if not line.startswith(" " * 9) else " " + line.strip()
                             for line in config.splitlines()) if daemon != "zebra" else "\n"
            path.write_text(text + "\n")
            shutil.chown(path, "frr", "frr")
            host.start(f"{self.LIB}/{daemon} -N {name} -f {path} --log stdout")
            time.sleep(0.4)

    def show(self, command: str) -> str:
        out = sh(f"vtysh -N {self.host.ns} -c '{command}'", check=False)
        return "\n".join(line for line in out.splitlines() if "vtysh.conf" not in line)

    def json(self, command: str):
        import json
        out = self.show(command + " json")
        return json.loads(out[out.index("{"):]) if "{" in out else {}

    def close(self) -> None:
        for folder in self.folders:
            shutil.rmtree(folder, ignore_errors=True)
