"""tcpdump, nmap, iperf3 and ethtool: looking at a network closely. Also programs that go on in the background."""
from __future__ import annotations

import re
from datetime import datetime, timezone
from ipaddress import ip_network
from typing import TYPE_CHECKING, Any, Callable

from ..addresses import is_any, to_any
from ..capture import Capture
from ..computer import terminal_name
from ..errors import (ConfigurationError, MalformedPacketError, NetworkError, PortInUseError, SpectreError, TcpRefusedError,
                      TcpTimeoutError, TerminalError)
from ..interfaces import Port
from ..iperf import IperfServer, IperfTest, Report
from ..port_names import NMAP_TCP, NMAP_UDP, TCP_NAMES, UDP_NAMES
from ..scan import ScanResult, scan, usual_ports
from ..sniff import Frame, Style, read_filter, read_pcap, write_pcap

from .shell import Exact

if TYPE_CHECKING:
    from ..devices import PC
    from .host import HostTerminal
    from .server import ServerCommands

PATIENCE = 10.0  # seconds that a program in front listens before we press Ctrl+C
LISTENED = 262144


class Job:
    """A program in the background. ``news`` is what it has printed since the last time."""

    def __init__(self, command: str) -> None:
        self.command, self.number, self.done, self.killed = command, 0, False, False
        self.out: "list[str]" = []
        self.program, self.user, self.terminal = command, "user", "tty1"
        self.pid, self.parent = 0, 1

    def news(self) -> "list[str]":
        out, self.out = self.out, []
        return out

    def stop(self) -> None:
        self.done = True


class Listening(Job):
    """tcpdump at work."""

    def __init__(self, device: "PC", iface: str, test: "Callable[[Frame], bool]", style: Style, count: int, file: str,
                 write: "Callable[[str, bytes], None]") -> None:
        super().__init__("tcpdump")
        self.device, self.test, self.style, self.count, self.file, self.write = device, test, style, count, file, write
        self.frames: "list[Frame]" = []
        self.heard = 0
        self._shown = 0
        assert device.network is not None
        self.tap: "Capture | None" = Capture(device.network, device.name, None if iface == "any" else iface, self._keep)

    def _keep(self, frame: Any) -> bool:
        if self.done:
            return False
        one = Frame(self.device.wall.time, frame.raw[:-4])
        self.heard += 1
        if self.test(one):
            self.frames.append(one)
            if self.count and len(self.frames) >= self.count:
                self.stop()
        return False

    def news(self) -> "list[str]":
        fresh, self._shown = self.frames[self._shown:], len(self.frames)
        if self.file:
            self.write(self.file, write_pcap(self.frames))
        else:
            self.out = [self.style.show(f) for f in fresh] + self.out
        return super().news()

    def stop(self) -> None:
        if self.done:
            return
        super().stop()
        if self.tap:
            self.tap.stop()
        n = len(self.frames)
        plural = "s" * (n != 1)
        self.out.append(f"{n} packet{plural} captured\n{n} packet{plural} received by filter\n0 packets dropped by kernel")


class Serving(Job):
    """iperf3 -s at work."""

    def __init__(self, device: "PC", port: int) -> None:
        super().__init__("iperf3")
        self.server = IperfServer(device, port, self._over)
        self.out = self._waiting()

    def _waiting(self) -> "list[str]":
        line = "-" * 59
        return [line, f"Server listening on {self.server.port} (test #{self.server.tests + 1})", line]

    def _over(self, server: IperfServer) -> None:
        seconds = server.seconds
        remote = server.control.remote if server.control else ("", 0)
        self.out.append(f"Accepted connection from {remote[0]}, port {remote[1]}")
        for s in server.streams:
            self.out.append(f"[{s.number + 4 if s.number == 1 else s.number + 4:3}] local {server.control.local[0]} port {server.port} "
                            f"connected to {s.remote[0]} port {s.remote[1]}")
        self.out.append("[ ID] Interval           Transfer     Bitrate")
        for s in server.streams:
            self.out.append(f"[{s.number + 4:3}] {_span(0, seconds)} {_bytes(s.bytes)}  {_rate(s.bytes * 8 / max(seconds, 1e-9))}"
                            f"                  {'sender' if server.reverse else 'receiver'}")
        self.out += self._waiting()

    def stop(self) -> None:
        if not self.done:
            super().stop()
            self.server.close()
            self.out.append("iperf3: interrupt - the server has terminated")


class InspectCommands:
    def __init__(self, terminal: "HostTerminal", files: "ServerCommands") -> None:
        self.t, self.d, self.files = terminal, terminal.device, files
        self.jobs: "dict[int, Job]" = {}
        self.behind = False  # the command that runs now ended with "&"
        self.patience = PATIENCE
        self._no_names: "set[Any]" = set()

    def commands(self) -> "dict[str, tuple[Callable[[list[str]], str], str]]":
        return {
            "tcpdump": (self.tcpdump, "watch the traffic (tcpdump -n icmp, -c 5, -w FILE; & at the end for the background)"),
            "nmap": (self.nmap, "find computers and open ports (nmap HOST, nmap -sn 10.0.0.0/24, -p 22,80)"),
            "iperf3": (self.iperf3, "measure the speed (iperf3 -s & on one side, iperf3 -c HOST on the other)"),
            "ethtool": (self.ethtool, "look at a network card (ethtool eth0, -S counters, -s eth0 speed 100)"),
            "timeout": (self.timeout, "let a program listen for so many seconds (timeout 60 tcpdump ...)"),
            "jobs": (self.list_jobs, "what goes on in the background"),
            "fg": (self.foreground, "bring it back, for 10 seconds"),
            "kill": (self.kill, "stop it (kill %1)"),
        }

    # --- in the background --------------------------------------------------------------
    def reset(self) -> None:
        """The computer went off."""
        for job in self.jobs.values():
            job.stop()
        self.jobs.clear()

    def news(self) -> str:
        """What the programs in the background have printed meanwhile."""
        out: "list[str]" = []
        for number, job in list(self.jobs.items()):
            if job.killed:  # the computer went off
                del self.jobs[number]
                continue
            out += job.news()
            if job.done:
                out.append(f"[{number}]+  Done                    {job.command}")
                del self.jobs[number]
        return "\n".join(out)

    def start(self, job: Job, first: "list[str]", line: str) -> str:
        """Run it in the background if it was asked for, and otherwise until it is done or our patience is."""
        if self.behind:
            job.number = max(self.jobs, default=0) + 1
            job.command = line
            self.d._programs = [p for p in self.d._programs if not p.done] + [job]
            self.jobs[job.number] = job
            job.pid, job.user, job.parent = 1000 + self.d.clock.random.randrange(9000), self.t.account.name, self.t.pid or 1
            job.terminal = terminal_name(self.d.os, self.t.line.name)
            self.t.last_job = job.pid
            return "\n".join([f"[{job.number}] {job.pid}", *first, *job.news()])
        self._wait(job)
        return "\n".join([*first, *job.news()])

    def _wait(self, job: Job) -> None:
        self.d.clock.run(self.patience, until=lambda: job.done)
        if not job.done:
            job.out.insert(0, "^C")
            lines = job.news()  # first what it saw, then that it was stopped
            mark = lines.index("^C")
            job.stop()
            job.out = [*lines[:mark], *lines[mark + 1:], "^C" + job.out[0], *job.out[1:]]

    def _job(self, args: "list[str]") -> Job:
        if not self.jobs:
            raise TerminalError("no current job")
        if not args:
            return self.jobs[max(self.jobs)]
        number = args[-1].lstrip("%")
        if not number.isdigit() or int(number) not in self.jobs:
            raise TerminalError(f"{args[-1]}: no such job")
        return self.jobs[int(number)]

    def timeout(self, args: "list[str]") -> str:
        if len(args) < 2 or not re.fullmatch(r"\d+(\.\d+)?[sm]?", args[0]):
            raise TerminalError("use: timeout SECONDS COMMAND")
        if not self.t.windows and not self.t.knows(args[1]):
            raise TerminalError(f"failed to run command '{args[1]}': No such file or directory")
        self.patience = min(float(args[0].rstrip("sm")) * (60 if args[0].endswith("m") else 1), 86400.0)
        try:
            return Exact(self.t.inner(args[1:]).replace("^C", ""))
        finally:
            self.patience = PATIENCE

    def list_jobs(self, _: "list[str]") -> str:
        last = max(self.jobs, default=0)
        return "\n".join(f"[{n}]{'+' if n == last else '-' if n == last - 1 else ' '}  Running                 {job.command} &"
                         for n, job in self.jobs.items())

    def foreground(self, args: "list[str]") -> str:
        job = self._job(args)
        del self.jobs[job.number]
        self._wait(job)
        return "\n".join([job.command, *job.news()])

    def kill(self, args: "list[str]") -> str:
        self._job(args).stop()
        return ""

    # --- tcpdump ------------------------------------------------------------------------------
    def _name(self, ip: Any) -> str:
        hosts = self.d.resolver.hosts if ip.version == 4 else self.d.resolver.hosts6
        found = next((name for name, known in hosts.items() if known == ip), None)
        if found or ip in self._no_names or ip.is_multicast or str(ip) == "255.255.255.255" or ip.is_unspecified or \
                not self.d.resolver.in_use:
            return found or str(ip)
        names = self.t._names([ip])
        if ip in names:
            return names[ip].rstrip(".")
        self._no_names.add(ip)
        return str(ip)

    def tcpdump(self, args: "list[str]") -> str:
        style, iface, count, save, load, words = Style(names=self._memo()), "", 0, "", "", []
        queue = list(args)
        while queue:
            arg = queue.pop(0)
            if arg in ("-D", "--list-interfaces"):
                names = [i.name for i in self.d.stack.interfaces]
                return "\n".join(f"{n}.{name} [{'Up, Running, Connected' if self.d.interface(name).is_up else 'none'}]"
                                 for n, name in enumerate(names, 1)) + f"\n{len(names) + 1}.any (Pseudo-device that captures on " \
                                                                       "all interfaces) [Up, Running]"
            if not re.fullmatch("-[a-zA-Z]+", arg) and not re.fullmatch("-[icwrs].+", arg) or words:
                words.append(arg)
                continue
            letters = arg[1:]
            while letters:
                letter, letters = letters[0], letters[1:]
                if letter in "icwrsBGCWFyEM":
                    value = letters or (queue.pop(0) if queue else "")
                    if not value:
                        return f"tcpdump: option requires an argument -- '{letter}'"
                    letters = ""
                    if letter == "c":
                        if not value.isdigit() or not int(value):
                            return f"tcpdump: invalid packet count {value}"
                        count = int(value)
                    elif letter in "iwr":
                        iface, save, load = (value if letter == "i" else iface, value if letter == "w" else save,
                                             value if letter == "r" else load)
                elif letter == "n":
                    style.names = None
                elif letter in "xXA":
                    style.dump = letter
                elif letter == "t":
                    style.time += "t"
                elif letter == "v":
                    style.loud += 1
                elif letter == "e":
                    style.link = True
                elif letter == "q":
                    style.quick = True
                elif letter == "S":
                    style.absolute = True
                elif letter not in "lUpKN":
                    return f"tcpdump: invalid option -- '{letter}'"
        try:
            test = read_filter(" ".join(words), self._addresses)
        except ConfigurationError as exc:
            return f"tcpdump: {exc.message}"
        if load:
            return self._replay(load, test, style, count, save)
        ports = self.d.stack.interfaces
        iface = iface or next((i.name for i in ports if i.is_up and isinstance(i, Port)), ports[0].name if ports else "any")
        if iface != "any" and not any(i.name == iface for i in ports):
            return f"tcpdump: {iface}: No such device exists\n(No such device exists)"
        job = Listening(self.d, iface, test, style, count, save, self._save)
        kind = "LINUX_SLL2 (Linux cooked v2)" if iface == "any" else "EN10MB (Ethernet)"
        first = [] if save or style.loud else ["tcpdump: verbose output suppressed, use -v[v]... for full protocol decode"]
        first.append(("tcpdump: " if save or style.loud else "")
                     + f"listening on {iface}, link-type {kind}, snapshot length {LISTENED} bytes")
        return self.start(job, first, "tcpdump " + " ".join(args))

    def _memo(self) -> "Callable[[Any], str]":
        known: "dict[Any, str]" = {}

        def name(ip: Any) -> str:
            if ip not in known:
                known[ip] = self._name(ip)
            return known[ip]
        return name

    def _addresses(self, name: str) -> "list[Any]":
        try:
            return list(self.d.resolve_all(name))
        except SpectreError:
            raise ConfigurationError(f"unknown host '{name}'") from None

    def _save(self, name: str, data: bytes) -> None:
        self.d.write_file(self.files.path(name), data)

    def _replay(self, name: str, test: "Callable[[Frame], bool]", style: Style, count: int, save: str) -> str:
        try:
            frames = read_pcap(self.d.read_bytes(self.files.path(name)))
        except MalformedPacketError as exc:
            return f"tcpdump: {exc.message}"
        except SpectreError as exc:
            return f"tcpdump: {name}: {exc.message.rpartition(': ')[2]}"
        found = [f for f in frames if test(f)]
        found = found[:count] if count else found
        first = f"reading from file {name}, link-type EN10MB (Ethernet), snapshot length {LISTENED}"
        if save:
            self._save(save, write_pcap(found))
            return first
        return "\n".join([first, *map(style.show, found)])

    # --- nmap --------------------------------------------------------------------------------------
    def nmap(self, args: "list[str]") -> str:
        kind, look, ports, names, only_open, reasons, v6, scanning = "syn", True, "", True, False, False, False, True
        targets, queue, fast = [], list(args), False
        while queue:
            arg = queue.pop(0)
            if arg in ("-sS", "-sT", "-sU"):
                kind = {"S": "syn", "T": "connect", "U": "udp"}[arg[2]]
            elif arg in ("-sn", "-sP"):
                scanning = False
            elif arg in ("-Pn", "-P0"):
                look = False
            elif arg == "-F":
                fast = True
            elif arg == "-n":
                names = False
            elif arg == "-6":
                v6 = True
            elif arg == "--open":
                only_open = True
            elif arg == "--reason":
                reasons = True
            elif arg == "-p-":
                ports = "1-65535"
            elif arg.startswith("-p"):
                ports = arg[2:] or (queue.pop(0) if queue else "")
            elif re.fullmatch("-v+|-T[0-5]|-R|-d", arg):
                pass
            elif arg.startswith("-"):
                return f"nmap: unrecognized option '{arg}'\nSee the output of nmap -h for a summary of options."
            else:
                targets.append(arg)
        if not targets:
            return "Nmap 7.94 ( https://nmap.org )\nUsage: nmap [Scan Type(s)] [Options] {target specification}\n" \
                   "  -sn: only look who is there    -Pn: skip that\n  -sS/-sT/-sU: TCP SYN, TCP connect or UDP scan\n" \
                   "  -p <ports>: such as 22 or 1-1000,8080    -F: fewer ports    -p-: all\n  -n: no names    -6: IPv6    --open    --reason"
        proto = "udp" if kind == "udp" else "tcp"
        try:
            wanted = _port_list(ports, proto) if ports else usual_ports(proto, 100 if fast else 1000)
        except ValueError:
            return ("Ports specified must be between 0 and 65535 inclusive\nQUITTING!")
        now = datetime.fromtimestamp(self.d.wall.time, timezone.utc)
        out = [f"Starting Nmap 7.94 ( https://nmap.org ) at {now:%Y-%m-%d %H:%M} UTC"]
        begun, hosts = self.d.clock.now, []
        for target in targets:
            try:
                hosts += self._targets(target, 6 if v6 else 4)
            except SpectreError:
                out.append(f'Failed to resolve "{target}".')
            except ValueError as exc:
                return "\n".join([*out, str(exc)])
        if not hosts:
            out.append("WARNING: No targets were specified, so 0 hosts scanned.")
        sweep, up = len(hosts) > 1, 0
        alive = self._sweep([ip for _, ip in hosts]) if sweep and look else None
        for name, ip in hosts:
            if alive is not None and ip not in alive:
                continue
            try:
                result = scan(self.d, ip, wanted if scanning else [], kind, look=look)
            except NetworkError:
                result = ScanResult(ip)
            if not result.up or not look and sweep and not scanning:
                continue
            up += 1
            out += self._host(name, result, proto, kind, scanning, names, only_open, reasons)
        if not up and len(hosts) == 1:
            out.append("Note: Host seems down. If it is really up, but blocking our ping probes, try -Pn")
        took = self.d.clock.now - begun
        count = len(hosts)
        out.append(f"Nmap done: {count} IP address{'es' * (count != 1)} ({up} host{'s' * (up != 1)} up) scanned in {took:.2f} seconds")
        return "\n".join(out)

    def _targets(self, text: str, version: int) -> "list[tuple[str, Any]]":
        if "/" in text:
            host, _, size = text.partition("/")
            try:
                net = ip_network(f"{to_any(host) if is_any(host) else self.d.resolve(host, version)}/{size}", strict=False)
            except ValueError:
                raise ValueError(f"Illegal netmask in \"{text}\". Assuming /32 (one host)\nQUITTING!") from None
            if net.num_addresses > 1024:
                raise ValueError("That is more than 1024 addresses, which takes too long here. Give a smaller network.\nQUITTING!")
            return [("", ip) for ip in net]
        parts = text.split(".")
        if len(parts) == 4 and "-" in text or "*" in text or "," in text:
            lists = []
            for part in parts:
                found: "list[int]" = []
                for piece in part.replace("*", "0-255").split(","):
                    low, dash, high = piece.partition("-")
                    if not (low or dash) or not (low + high).isdigit():
                        raise ValueError(f'Failed to resolve "{text}".')
                    found += range(int(low or 0), int(high or (255 if dash else low)) + 1)
                lists.append(found)
            if len(lists) == 4 and max(max(x) for x in lists) < 256:
                every = [("", to_any(f"{a}.{b}.{c}.{e}")) for a in lists[0] for b in lists[1] for c in lists[2] for e in lists[3]]
                if len(every) <= 1024:
                    return every
            raise ValueError("That is more than 1024 addresses, which takes too long here. Give a smaller range.\nQUITTING!")
        return [("" if is_any(text) else text, self.d.resolve(text, None if is_any(text) else version))]

    def _sweep(self, hosts: "list[Any]") -> "set[Any]":
        """Ask everybody at the same time."""
        from ..scan import Scan
        found: "list[ScanResult]" = []
        waiting = list(hosts)
        busy = [0]

        def done(result: ScanResult) -> None:
            busy[0] -= 1
            found.append(result)
            more()

        def more() -> None:
            while waiting and busy[0] < 32:
                busy[0] += 1
                Scan(self.d, waiting.pop(0), on_done=done)
        more()
        self.d.clock.run(until=lambda: len(found) == len(hosts))
        return {r.target for r in found if r.up}

    def _host(self, name: str, r: ScanResult, proto: str, kind: str, scanning: bool, names: bool, only_open: bool,
              reasons: bool) -> "list[str]":
        if names and not name:
            shown = self.t._names([r.target]).get(r.target, "").rstrip(".")
            title = f"{shown} ({r.target})" if shown else str(r.target)
        else:
            title = f"{name} ({r.target})" if name else str(r.target)
        out = [f"Nmap scan report for {title}", "Host is up" + (f", received {r.why}" if reasons else "")
               + (f" ({_latency(r.rtt)}s latency)." if r.rtt is not None else ".")]
        if scanning:
            out += self._ports(r, proto, kind, title, only_open, reasons)
        if r.mac:
            out.append(f"MAC Address: {str(r.mac).upper()} (Unknown)")
        return out + [""] * scanning

    def _ports(self, r: ScanResult, proto: str, kind: str, title: str, only_open: bool, reasons: bool) -> "list[str]":
        states: "dict[str, list[int]]" = {}
        for port, state in r.ports.items():
            states.setdefault(state, []).append(port)
        hidden = {s for s, found in states.items() if s != "open" and (only_open or len(found) > 25)}
        rows = sorted((p, s) for p, s in r.ports.items() if s not in hidden)
        said = []
        for state in sorted(hidden, key=lambda s: -len(states[s])):
            why = r.reasons[states[state][0]]
            said.append(f"{len(states[state])} {state} {proto} ports ({why})")
        out = [f"All {len(r.ports)} scanned ports on {title} are in ignored states."] if hidden and not rows else []
        out.append("Not shown: " + ", ".join(said) if hidden else "")
        if not rows:
            return out
        known = {**(TCP_NAMES if proto == "tcp" else UDP_NAMES), **(NMAP_TCP if proto == "tcp" else NMAP_UDP)}
        cells = [["PORT", "STATE", "SERVICE", "REASON"][:4 if reasons else 3]]
        cells += [[f"{p}/{proto}", s, known.get(p, "unknown"), r.reasons[p]][:4 if reasons else 3] for p, s in rows]
        widths = [max(len(c[i]) for c in cells) for i in range(len(cells[0]) - 1)]
        return out + [" ".join([*(c.ljust(w) for c, w in zip(row, widths)), row[-1]]) for row in cells]

    # --- iperf3 --------------------------------------------------------------------------------------
    def iperf3(self, args: "list[str]") -> str:
        target, serve, v, queue = "", False, {"p": "5201", "t": "10", "P": "1", "b": "", "i": "1", "l": ""}, list(args)
        udp = reverse = False
        names = {"--client": "-c", "--server": "-s", "--port": "-p", "--time": "-t", "--parallel": "-P", "--udp": "-u",
                 "--reverse": "-R", "--bitrate": "-b", "--bandwidth": "-b", "--interval": "-i", "--length": "-l"}
        while queue:
            arg = queue.pop(0)
            arg = names.get(arg, arg)
            if arg == "-s":
                serve = True
            elif arg in ("-u", "-R", "-D", "-4", "-6", "-1"):
                udp, reverse, self.behind = udp or arg == "-u", reverse or arg == "-R", self.behind or arg == "-D"
            elif arg[:2] in ("-c", *("-" + k for k in v)):
                value = arg[2:] or (queue.pop(0) if queue else "")
                if not value:
                    return f"iperf3: option requires an argument -- '{arg[1]}'"
                if arg[1] == "c":
                    target = value
                else:
                    v[arg[1]] = value
            else:
                return f"iperf3: unrecognized option '{arg}'"
        try:
            port, seconds, parallel, every = int(v["p"]), float(v["t"]), int(v["P"]), float(v["i"])
            rate, size = _amount(v["b"], 1000), int(_amount(v["l"], 1024))
        except ValueError:
            return "iperf3: parameter error - a number makes no sense"
        if serve:
            try:
                job = Serving(self.d, port)
            except PortInUseError:
                return "iperf3: error - unable to start listener for connections: Address already in use\niperf3: exiting"
            return self.start(job, [], "iperf3 " + " ".join(args))
        if not target:
            return "iperf3: parameter error - must either be a client (-c) or server (-s)\n\n" \
                   "Usage: iperf3 [-s|-c host] [options]"
        try:
            ip = self.d.resolve(target)
        except SpectreError:
            return "iperf3: error - unable to connect to server - server may have stopped running or use a different port, " \
                   "firewall issue, etc.: Name or service not known"
        try:
            report: Report = self.d._wait(lambda done: IperfTest(
                self.d, ip, done, port=port, seconds=seconds, parallel=parallel, udp=udp, reverse=reverse, rate=rate, size=size))
        except ConfigurationError as exc:
            return f"iperf3: parameter error - {exc.message}"
        except (SpectreError, NetworkError) as exc:
            if exc.code.startswith("service"):
                return f"iperf3: error - {exc.message}"
            why = "Connection refused" if isinstance(exc, TcpRefusedError) else \
                "Connection timed out" if isinstance(exc, TcpTimeoutError) else "No route to host" \
                if not isinstance(exc, NetworkError) else "Network is unreachable"
            return ("iperf3: error - unable to connect to server - server may have stopped running or use a different port, "
                    f"firewall issue, etc.: {why}")
        self.d.clock.run(0.01)  # the other side sums up too
        return _iperf_text(report, target, port, every)

    # --- ethtool -------------------------------------------------------------------------------------
    def ethtool(self, args: "list[str]") -> str:
        flag = args.pop(0) if args and args[0].startswith("-") else ""
        if not args:
            return "ethtool: bad command line argument(s)\nFor more information run ethtool -h"
        port = next((i for i in self.d.stack.interfaces if i.name == args[0]), None)
        if not isinstance(port, Port):
            if flag in ("-i", "-S"):
                return f"Cannot get {'driver' if flag == '-i' else 'stats strings'} information: No such device"
            lines = "netlink error: no device matches name (offset 24)\nnetlink error: No such device"
            return lines if flag else "\n".join([*[lines] * 7, "No data available"])
        if flag == "-i":
            return "driver: spectre\nversion: 1.0\nfirmware-version: \nexpansion-rom-version: \nbus-info: 0000:00:03.0\n" \
                   "supports-statistics: yes\nsupports-test: no\nsupports-eeprom-access: no\nsupports-register-dump: no\n" \
                   "supports-priv-flags: no"
        if flag == "-S":
            keys = ("rx_packets", "tx_packets", "rx_bytes", "tx_bytes", "rx_errors", "rx_crc_errors", "tx_dropped")
            return "\n".join(["NIC statistics:", *(f"     {k}: {port.counters[k]}" for k in keys)])
        if flag == "-s":
            return self._set_card(port, args[1:])
        if flag:
            return "ethtool: bad command line argument(s)\nFor more information run ethtool -h"
        rated = port.rated // 10**6
        modes = ["10baseT/Half 10baseT/Full", "100baseT/Half 100baseT/Full", "1000baseT/Full", "10000baseT/Full"]
        modes = modes[:sum(rated >= s for s in (10, 100, 1000, 10000)) or 1]
        auto = not port.fixed_speed
        now = [f"{port.fixed_speed // 10**6}baseT/Full"] if port.fixed_speed else modes
        gap = "\n\t" + " " * 24
        up = port.is_up
        return "\n\t".join([
            f"Settings for {port.name}:", "Supported ports: [ TP ]", f"Supported link modes:   {gap.join(modes)}",
            "Supported pause frame use: No", "Supports auto-negotiation: Yes", "Supported FEC modes: Not reported",
            f"Advertised link modes:  {gap.join(now)}", "Advertised pause frame use: No",
            f"Advertised auto-negotiation: {'Yes' if auto else 'No'}", "Advertised FEC modes: Not reported",
            f"Speed: {port.speed // 10**6}Mb/s" if up else "Speed: Unknown!",
            f"Duplex: {'Half' if port.half_duplex else 'Full'}" if up else "Duplex: Unknown! (255)",
            f"Auto-negotiation: {'on' if auto else 'off'}", "Port: Twisted Pair", "PHYAD: 0", "Transceiver: internal",
            "MDI-X: Unknown", f"Link detected: {'yes' if up else 'no'}"])

    def _set_card(self, port: Port, words: "list[str]") -> str:
        wanted = dict(zip(words[::2], words[1::2]))
        if len(words) % 2 or not words or not set(wanted) <= {"speed", "duplex", "autoneg"}:
            return "ethtool: bad command line argument(s)\nFor more information run ethtool -h"
        try:
            if "speed" in wanted:
                self.d.set_speed(port.name, int(wanted["speed"]))
            elif wanted.get("autoneg") == "on":
                self.d.set_speed(port.name, None)
        except (ValueError, ConfigurationError):
            return "netlink error: link settings update failed\nnetlink error: Invalid argument"
        return ""


def _port_list(text: str, proto: str) -> "list[int]":
    out: "list[int]" = []
    names = {name: p for p, name in (TCP_NAMES if proto == "tcp" else UDP_NAMES).items()}
    for part in re.sub(r"[TU]:", "", text).split(","):
        low, dash, high = part.partition("-")
        if part in names:
            out.append(names[part])
            continue
        first, last = int(low or 1), int(high or (65535 if dash else low))
        if not 0 <= first <= last <= 65535:
            raise ValueError
        out += range(first, last + 1)
    return list(dict.fromkeys(out))


def _latency(seconds: float) -> str:
    """Two digits that count."""
    for digits in range(2, 9):
        if round(seconds, digits) >= 10 ** (1 - digits):
            break
    return f"{seconds:.{digits}f}"


def _amount(text: str, step: int) -> float:
    if not text:
        return 0
    found = re.fullmatch(r"(\d+(?:\.\d+)?)([KMGkmg]?)", text)
    if not found:
        raise ValueError
    return float(found.group(1)) * step ** " kmg".index(found.group(2).lower() or " ")


def _four(value: float) -> str:
    """As many digits as fit in four places, as iperf3 has it."""
    return f"{value:4.2f}" if value < 9.995 else f"{value:4.1f}" if value < 99.95 else f"{value:4.0f}"


def _bytes(count: float) -> str:
    unit = ""
    for unit in ("", "K", "M", "G", "T"):
        if count < 1024 or unit == "T":
            break
        count /= 1024
    return f"{_four(count)} {unit + 'Bytes':<6}"


def _rate(bits: float) -> str:
    unit = ""
    for unit in ("", "K", "M", "G", "T"):
        if bits < 1000 or unit == "T":
            break
        bits /= 1000
    return f"{_four(bits)} {unit}bits/sec"


def _span(start: float, end: float) -> str:
    return f"{start:6.2f}-{end:<6.2f} sec"


def _iperf_text(r: Report, target: str, port: int, every: float) -> str:
    out = [f"Connecting to host {target}, port {port}"]
    if r.reverse:
        out.append(f"Reverse mode, remote host {target} is sending")
    for n, s in enumerate(r.streams):
        out.append(f"[{5 + 2 * n:3}] local {s.local[0]} port {s.local[1]} connected to {s.remote[0]} port {s.remote[1]}")
    sending = not r.reverse
    extra = "Total Datagrams" if r.udp and sending else "Jitter    Lost/Total Datagrams" if r.udp else "Retr  Cwnd" if sending else ""
    head = "[ ID] Interval           Transfer     Bitrate"
    out.append(f"{head}         {extra}".rstrip())
    many, step = len(r.streams) > 1, every if every > 0 else r.seconds
    start = 0.0
    while start < r.seconds - 1e-9:
        end = min(start + step, r.seconds)
        if start and many:
            out.append("- " * 25)
        sums = [0.0, 0, 0]
        for n, s in enumerate(r.streams):
            size = (s.until(end) if end < r.seconds else s.bytes) - s.until(start)
            line = f"[{5 + 2 * n:3}] {_span(start, end)}  {_bytes(size)}  {_rate(size * 8 / (end - start))}"
            packets = round(size / max(s.bytes, 1) * s.packets) if r.udp else 0
            again = window = 0
            for when, total, cwnd in s.retransmits:
                if when <= start:
                    again = -total
                elif when > end:
                    break
                window = cwnd
            if s.retransmits and not r.udp:
                seen = [total for when, total, _ in s.retransmits if when <= end]
                again = (seen[-1] if seen else 0) + again
                line += f"  {again:3}   {_bytes(window).rstrip()}"
            elif r.udp:
                line += f"  {packets}" if sending else f"  {s.jitter * 1000:.3f} ms  {round(s.lost * packets / max(s.packets, 1))}/{packets}"
            out.append(line)
            sums = [sums[0] + size, sums[1] + again, sums[2] + packets]
        if many:
            tail = f"  {sums[1]:3}" if not r.udp and sending else f"  {sums[2]}" if r.udp else ""
            out.append(f"[SUM] {_span(start, end)}  {_bytes(sums[0])}  {_rate(sums[0] * 8 / (end - start))}{tail}".rstrip())
        start = end
    out.append("- " * 25)
    out.append(f"{head}         {'Jitter    Lost/Total Datagrams' if r.udp else 'Retr'}")

    def line(name: str, size: float, tail: str, who: str) -> str:
        took = r.took if who == "receiver" else r.seconds
        return f"[{name:>3}] {_span(0, took)}  {_bytes(size)}  {_rate(size * 8 / took)}  {tail:<14}  {who}"
    totals: "list[list[float]]" = []
    for n, (s, far) in enumerate(zip(r.streams, r.far)):
        sent, came = (s.bytes, far["bytes"]) if sending else (far["bytes"], s.bytes)
        if r.udp:
            lost, jitter = (far.get("errors", 0), far.get("jitter", 0.0)) if sending else (s.lost, s.jitter)
            packets = max(s.packets if sending else far.get("packets", 0), 1)
            tails = f"0.000 ms  0/{packets} (0%)", f"{jitter * 1000:.3f} ms  {lost}/{packets} ({_four(100 * lost / packets).strip() if lost else 0}%)"
        else:
            again = (s.retransmits[-1][1] if s.retransmits else 0) if sending else max(far.get("retransmits", 0), 0)
            tails = f"{again:3}", ""
            totals.append([sent, came, again])
        out += [line(str(5 + 2 * n), sent, tails[0], "sender"), line(str(5 + 2 * n), came, tails[1], "receiver")]
    if many and totals:
        sent, came, again = (sum(t[i] for t in totals) for i in range(3))
        out += [line("SUM", sent, f"{again:3}", "sender"), line("SUM", came, "", "receiver")]
    return "\n".join([*out, "", "iperf Done."])
