"""The PC command line: Linux commands, with the Windows names for the same things.

Both names always work. Commands with a Windows name of their own (ipconfig,
tracert) print Windows-style output; shared ones (ping, arp) follow the PC's ``os``.
"""
from __future__ import annotations

import re
import shlex
from datetime import datetime
from ipaddress import ip_interface
from typing import TYPE_CHECKING, Callable, Iterable

from ..addresses import Mac, endpoint, is_any, to_any, to_any_network, to_ip, to_ip6, to_network
from ..errors import (AddressError, SpectreError, DhcpError, DhcpTimeoutError, DnsError, DnsNotConfiguredError,
                      DnsServerError, DnsTimeoutError, NameNotFoundError, NetworkError, NoRouteError,
                      NoSourceAddressError, RouteError, TcpRefusedError, TerminalError, TransportError,
                      UnknownCommandError, UnknownInterfaceError)
from ..interfaces import Interface, Port
from ..packets.dns import TYPES, DnsRecord
from ..services.dns import reverse_name
from ..stack import ArpEntry
from ..tools import PingReply
from ..names import Names
from . import wifi, wireguard
from .base import Terminal, table
from .inspecting import InspectCommands
from .remote_access import RemoteCommands
from .server import ServerCommands
from .web import WebCommands
from .windows import WindowsCommands
from .wired import WiredCommands

if TYPE_CHECKING:
    from ..devices import PC


class UsageError(TerminalError):
    """The options of a PC command are wrong."""
    code = "terminal.usage"


class PlainError(TerminalError):
    """Something went wrong, and the program says so without its own name in front."""
    code = "terminal.plain"


# what netstat, ss and nc call a port
PORT_NAMES = {22: "ssh", 53: "domain", 67: "bootps", 68: "bootpc", 80: "http", 123: "ntp", 161: "snmp",
              162: "snmp-trap", 443: "https", 514: "syslog", 554: "rtsp", 1812: "radius", 2049: "nfs",
              3260: "iscsi-target", 5060: "sip", 8080: "http-alt"}


def _whole(text: str, low: int, high: int) -> int:
    if not text.isdigit():
        raise UsageError(f"invalid argument: '{text}'")
    if not low <= int(text) <= high:
        raise UsageError(f"invalid argument: '{text}': out of range: {low} <= value <= {high}")
    return int(text)


def _number(opts: dict[str, str], letter: str, default: int, low: int, high: int) -> int:
    """The number after a Windows option."""
    text = opts.get(letter, str(default))
    if not text.isdigit() or not low <= int(text) <= high:
        raise PlainError(f"Bad value for option -{letter}, valid range is from {low} to {high}.")
    return int(text)


def _options(args: list[str], values: str, flags: str) -> tuple[dict[str, str], list[str]]:
    """Read single-letter options. Windows-style /x works like -x."""
    found: dict[str, str] = {}
    rest: list[str] = []
    queue = list(args)
    while queue:
        arg = queue.pop(0)
        if len(arg) >= 2 and arg[0] in "-/" and (not arg[1:].isdigit() or arg[1:] in flags):
            letter, attached = arg[1], arg[2:]
            if letter in values:
                if not attached and not queue:
                    raise UsageError(f"option requires an argument -- '{letter}'")
                found[letter] = attached or queue.pop(0)
                continue
            if all(c in flags for c in arg[1:]):
                found.update(dict.fromkeys(arg[1:], ""))
                continue
            raise UsageError(f"invalid option -- '{arg.lstrip('-/')}'")
        rest.append(arg)
    return found, rest


def _plumbing(line: str) -> tuple[list[str], str, bool]:
    """Split at | and > outside quotes: the commands, the file to write, and whether to add to it."""
    parts, quote, more = [""], "", False
    marks = ""
    at = 0
    while at < len(line):
        c = line[at]
        if quote:
            quote = "" if c == quote else quote
        elif c in "\"'":
            quote = c
        elif c == "|" or c == ">" and line[at - 1:at] == " ":
            if line[at:at + 2] == ">>":
                more, at = True, at + 1
            marks += c
            parts.append("")
            at += 1
            continue
        parts[-1] += c
        at += 1
    target = parts.pop().strip().strip("\"'") if marks.endswith(">") else ""
    if marks.endswith(">") and not target:
        return [""], "", False
    return parts, target, more


class HostTerminal(Terminal):
    device: "PC"

    def __init__(self, device: "PC") -> None:
        super().__init__(device)
        self.cwd = "/home/user"
        self.stdin: str | None = None  # what came through a pipe
        more = self._more = ServerCommands(self)
        remote, self._inspect = RemoteCommands(self), InspectCommands(self, more)
        self._brief = False  # after "ip -br"
        self._family: int | None = None  # 4 or 6 after "ip -4" or "ip -6"
        self.commands: dict[str, tuple[Callable[[list[str]], str], str]] = {
            "ping": (self._ping, "send echo requests to a host"),
            "ping6": (lambda args: self._ping(["-6", *args]), "the same over IPv6"),
            "traceroute": (self._traceroute, "show the path to a host"),
            "tracert": (self._tracert, "the same, Windows style"),
            "traceroute6": (lambda args: self._traceroute(["-6", *args]), "traceroute over IPv6"),
            "ip": (self._ip, "show or change addresses, links, routes and neighbours (-6 for IPv6)"),
            "ifconfig": (self._ifconfig, "show or change interfaces"),
            "ipconfig": (self._ipconfig, "show interfaces, Windows style (/all /renew /release /flushdns)"),
            "dhclient": (self._dhclient, "get an address by DHCP (-6 for IPv6, -r to release)"),
            "arp": (self._arp, "show the IP to MAC table (-a), or delete an entry (-d)"),
            "netsh": (self._netsh, "netsh interface ipv6 show neighbors, or netsh wlan for Wi-Fi"),
            "nmcli": (lambda args: wifi.nmcli(self.device, args), "Wi-Fi: nmcli dev wifi [connect NAME ...]"),
            "iw": (lambda args: wifi.iw(self.device, args), "the wireless card in detail (iw dev wlan0 link)"),
            "iwconfig": (lambda args: wifi.iwconfig(self.device, args), "the same, briefly"),
            "route": (self._route, "show the routing table"),
            "netstat": (self._netstat, "show connections (-a for listening ports too, -r for routes)"),
            "ss": (self._ss, "the same, the newer way (ss -tuln for what is listening)"),
            "nslookup": (self._nslookup, "look up a name or an address in DNS"),
            "dig": (self._dig, "query DNS in detail (-x for reverse)"),
            "host": (self._host, "look up a name or an address briefly"),
            "wg": (lambda args: wireguard.wg(self, args), "WireGuard: who is connected (wg genkey, wg pubkey, wg set)"),
            "wg-quick": (lambda args: wireguard.wg_quick(self, args), "start or stop a VPN (wg-quick up wg0)"),
            "lp": (self._lp, "print some text (lp -h PRINTER TEXT)"),
            "lpr": (self._lp, "the same, Windows style (lpr -S PRINTER TEXT)"),
            "ffplay": (self._ffplay, "watch a camera (ffplay -t SECONDS rtsp://CAMERA/live)"),
            "nc": (self._nc, "test a TCP port (nc -zv host port)"),
            "hostname": (self._hostname, "show or set this computer's name"),
            "uname": (self._uname, "show the system name"),
            "ver": (self._uname, "the same, Windows style"),
            "history": (self._history, "show earlier commands"),
            "clear": (lambda _: "\x1b[H\x1b[2J", "clear the screen"),
            "cls": (lambda _: "\x1b[H\x1b[2J", "the same, Windows style"),
            "help": (self._help, "show this list"),
            "exit": (self._exit, "close the terminal"),
        }
        last = {name: self.commands.pop(name) for name in ("history", "clear", "cls", "help", "exit")}
        self.commands |= {**more.commands(), **WebCommands(self, more).commands(), **self._inspect.commands(),
                          **WindowsCommands(self).commands(), **WiredCommands(self, more).commands(),
                          **remote.commands(), **last}

    @property
    def windows(self) -> bool:
        return self.device.os == "windows"

    @property
    def _usual_prompt(self) -> str:
        where = self.cwd
        if self.windows:
            return "C:" + ("/Users/user" + where[10:] if (where + "/").startswith("/home/user/") else where).replace(
                "/", "\\") + ">"
        short = "~" + where[10:] if (where + "/").startswith("/home/user/") else where
        return f"{self.user or 'user'}@{self.device.hostname}:{short}$ "

    # --- when somebody comes in over the network ----------------------------
    @property
    def user_prompt(self) -> str:  # type: ignore[override]
        return f"{self.device.hostname} login: "

    def _enter(self, privilege: int) -> str:
        self.device.files.own.folders_to("/home/user/.ssh")
        return ""

    wrong = "\nLogin incorrect"
    keys = {"\x04": "exit"}

    def _execute(self, line: str) -> str:
        if not line.strip():
            return self._inspect.news()
        self.history.append(self._typed)
        if not self.device.powered:
            return "The computer is switched off."
        self._inspect.behind = line.rstrip().endswith("&") and not line.rstrip().endswith("&&")
        out = self._pipeline(line.rstrip()[:-1] if self._inspect.behind else line)
        self._inspect.behind = False
        return "\n".join(filter(None, (out, self._inspect.news())))

    def _started_again(self) -> None:
        self._inspect.reset()
        super()._started_again()

    def _pipeline(self, line: str) -> str:
        steps, target, more = _plumbing(line)
        self.stdin = None
        for step in steps:
            out, good = self._command(step)
            if not good:
                return out
            self.stdin = out
        if target:
            try:
                self._more.write(target, out + "\n" * bool(out), more)
            except SpectreError as exc:
                return f"bash: {exc.message}" if not self.windows else exc.message
            return ""
        return out

    def _read(self, names: Names, line: str) -> "tuple[str, tuple[str, str, int] | None]":
        """Every program in a pipe may have another name here."""
        parts, first = [""], None
        for piece in re.findall(r"""\\.|"[^"]*"|'[^']*'|[|]|.""", line):
            if piece == "|":
                parts.append("")
            else:
                parts[-1] += piece
        for n, part in enumerate(parts):
            parts[n], used = names._read(part)
            first = first or used
        return "|".join(parts), first

    def _command(self, line: str) -> tuple[str, bool]:
        """Run one command. Also says whether that went well."""
        if not line.strip():
            return ("The syntax of the command is incorrect." if self.windows else
                    "bash: syntax error near unexpected token"), False
        try:
            quoted = line.split()[0].lower().startswith(("netsh", "echo", "findstr", "certutil"))
            words = (wifi.words(line) if quoted else line.split()) if self.windows \
                else shlex.split(line)
        except ValueError as exc:
            return f"bash: syntax error: {exc}", False
        name = words[0].lower() if self.windows else words[0]
        name = name.removesuffix(".exe")
        if name == "sudo" and len(words) > 1:
            words = words[1:]
            name = words[0]
        try:
            if name not in self.commands:
                raise UnknownCommandError(name)
            return self.commands[name][0](words[1:]).rstrip("\n"), True
        except UnknownCommandError:
            if self.windows:
                return (f"'{name}' is not recognized as an internal or external command,\n"
                        "operable program or batch file."), False
            return f"{name}: command not found", False
        except PlainError as exc:
            return exc.message, False
        except SpectreError as exc:
            return f"{name}: {exc.message}", False

    # --- reachability ------------------------------------------------------
    @staticmethod
    def _version(opts: dict[str, str]) -> int | None:
        return 6 if "6" in opts else 4 if "4" in opts else None

    def _lookup(self, name: str, version: int | None = None) -> object:
        try:
            return self.device.resolve(name, version)
        except NameNotFoundError:
            raise TerminalError(f"{name}: Name or service not known") from None
        except DnsError:
            raise TerminalError(f"{name}: Temporary failure in name resolution") from None

    def _ping(self, args: list[str]) -> str:
        return self._ping_windows(args) if self.windows else self._ping_linux(args)

    def _ping_linux(self, args: list[str]) -> str:
        # "-n 4" is the Windows count; a bare "-n" is Linux for "numeric"
        if "-n" in args[:-1] and args[args.index("-n") + 1].isdigit():
            args = [("-c" if a == "-n" else a) for a in args]
        numbers = "-n" in args
        if numbers:
            args = [a for a in args if a != "-n"]
        opts, rest = _options([a for a in args if a not in ("-4", "-6")], "csitWMI", "")
        opts.update({a[1]: "" for a in args if a in ("-4", "-6")})
        if len(rest) != 1:
            raise UsageError("usage error: Destination address required")
        count = _whole(opts.get("c", "4"), 1, 10000)
        size = _whole(opts.get("s", "56"), 0, 65507)
        ttl = _whole(opts["t"], 0, 255) if "t" in opts else None
        if ttl == 0:
            raise TerminalError("cannot set unicast time-to-live: Invalid argument")
        try:
            interval = float(opts.get("i", 1))
        except ValueError:
            raise UsageError(f"bad timing interval: '{opts['i']}'") from None
        wait = float(_whole(opts["W"], 1, 3600)) if "W" in opts else 10.0
        target = self._lookup(rest[0], self._version(opts))
        v6 = target.version == 6
        try:
            result = self.device.ping(target, count, size=size, ttl=ttl, interval=interval, timeout=wait,
                                      dont_fragment=opts.get("M") == "do")
        except (NoRouteError, NoSourceAddressError):
            return "ping: connect: Network is unreachable"
        lines = [f"PING {rest[0]}({target}) {size} data bytes" if v6 else
                 f"PING {rest[0]} ({target}) {size}({size + 28}) bytes of data."]
        own = {str(a) for a in (*(a.ip for i in self.device.stack.interfaces for a in i.addresses), *self.device.ip6())}
        # somebody who asks for a name gets names back
        names = {} if numbers or is_any(rest[0]) else self._names(reply.source for reply in result.replies)
        for reply in result.replies:
            who = f"{names[reply.source]} ({reply.source})" if reply.source in names else reply.source
            if reply.ok:
                lines.append(f"{size + 8} bytes from {who}: icmp_seq={reply.seq} ttl={reply.ttl} "
                             f"time={self._ms(reply)} ms")
            elif reply.status == "no_route":
                lines.append("ping: sendmsg: Network is unreachable")
            elif reply.status == "too_big" and str(reply.source) in own:  # it never left this computer
                lines.append(f"ping: local error: message too long, mtu={reply.text.rpartition('= ')[2].rstrip(')')}")
            elif reply.source:
                lines.append(f"From {who} icmp_seq={reply.seq} {reply.text}")
        errors = sum(r.source is not None and not r.ok for r in result.replies)
        lines += ["", f"--- {rest[0]} ping statistics ---",
                  f"{result.sent} packets transmitted, {result.received} received, "
                  + (f"+{errors} errors, " if errors else "")
                  + f"{100 * result.loss:.6g}% packet loss, time {round(result.duration * 1000)}ms"]
        if result.rtts:
            ms = [r * 1000 for r in result.rtts]
            mean = sum(ms) / len(ms)
            deviation = (sum(m * m for m in ms) / len(ms) - mean * mean)
            lines.append(f"rtt min/avg/max/mdev = {min(ms):.3f}/{mean:.3f}/{max(ms):.3f}/"
                         f"{max(deviation, 0) ** 0.5:.3f} ms" + f", pipe {result.pipe}" * (result.pipe > 1))
        elif result.pipe > 1:
            lines.append(f"pipe {result.pipe}")
        return "\n".join(lines)

    @staticmethod
    def _ms(reply: PingReply) -> str:
        ms = (reply.rtt or 0) * 1000
        return f"{ms:.3f}" if ms < 1 else f"{ms:.2f}" if ms < 10 else f"{ms:.1f}" if ms < 100 else f"{ms:.0f}"

    def _ping_windows(self, args: list[str]) -> str:
        opts, rest = _options(
            [a.lower() if a[:1] in "-/" else a for a in args if a not in ("-4", "-6")], "nliwc", "tfa"
        )
        opts.update({a[1]: "" for a in args if a in ("-4", "-6")})
        if len(rest) != 1:
            return "\nUsage: ping [-n count] [-l size] [-i TTL] [-w timeout] [-f] [-4] [-6] target_name"
        opts.setdefault("n", opts.get("c", "4"))
        count = _number(opts, "n", 4, 1, 10000)
        size = _number(opts, "l", 32, 0, 65500)
        ttl = _number(opts, "i", 0, 1, 255) if "i" in opts else None
        wait = _number(opts, "w", 4000, 1, 3600000) / 1000
        try:
            target = self.device.resolve(rest[0], self._version(opts))
        except DnsError:
            return (f"Ping request could not find host {rest[0]}. Please check the name and try again.")
        label = f"{rest[0]} [{target}]" if not is_any(rest[0]) else str(target)
        lines = ["", f"Pinging {label} with {size} bytes of data:"]
        try:
            replies = self.device.ping(target, count, size=size, ttl=ttl, timeout=wait, interval=1.0,
                                       dont_fragment="f" in opts).replies
        except NetworkError:
            replies = [PingReply(n + 1, "no_route") for n in range(count)]
        heard = 0
        for reply in replies:
            if reply.ok:
                ms = round((reply.rtt or 0) * 1000)
                time = f"time={ms}ms" if ms else "time<1ms"
                lines.append(f"Reply from {reply.source}: {time}" if target.version == 6 else
                             f"Reply from {reply.source}: bytes={size} {time} TTL={reply.ttl}")
            elif reply.status == "too_big":
                lines.append("Packet needs to be fragmented but DF set.")
            elif reply.status == "no_route":
                lines.append("PING: transmit failed. General failure.")
            elif reply.source:
                text = "TTL expired in transit." if reply.status == "ttl_expired" else \
                    reply.text.capitalize() + "."
                lines.append(f"Reply from {reply.source}: {text}")
            else:
                lines.append("Request timed out.")
            heard += reply.ok or (reply.source is not None and reply.status != "too_big")
        lost = len(replies) - heard
        lines += ["", f"Ping statistics for {target}:",
                  f"    Packets: Sent = {len(replies)}, Received = {heard}, Lost = {lost} "
                  f"({100 * lost // len(replies)}% loss),"]
        times = [round((r.rtt or 0) * 1000) for r in replies if r.ok]
        if times:
            lines += ["Approximate round trip times in milli-seconds:",
                      f"    Minimum = {min(times)}ms, Maximum = {max(times)}ms, "
                      f"Average = {sum(times) // len(times)}ms"]
        return "\n".join(lines)

    def _names(self, addresses: Iterable[object]) -> dict:
        """Reverse lookups, giving up on DNS after the first failure to answer."""
        names = {}
        for address in dict.fromkeys(a for a in addresses if a):
            try:
                names[address] = self.device.reverse(address)
            except NameNotFoundError:
                pass
            except SpectreError:
                break
        return names

    def _traceroute(self, args: list[str]) -> str:
        opts, rest = _options([a for a in args if a not in ("-4", "-6")], "mqw", "nI")
        opts.update({a[1]: "" for a in args if a in ("-4", "-6")})
        if len(rest) != 1:
            raise UsageError("Specify \"host\" missing argument.")
        if opts.get("m", "30").isdigit() and not 1 <= int(opts.get("m", "30")) <= 255:
            raise PlainError("first hop out of range" if int(opts["m"]) < 1 else "max hops cannot be more than 255")
        hops = _whole(opts.get("m", "30"), 1, 255)
        target = self._lookup(rest[0], self._version(opts))
        head = f"traceroute to {rest[0]} ({target}), {hops} hops max, {80 if target.version == 6 else 60} byte packets"
        try:
            trace = self.device.traceroute(
                target, max_hops=hops, probes=_whole(opts.get("q", "3"), 1, 10),
                timeout=_whole(opts.get("w", "5"), 1, 3600), method="icmp" if "I" in opts else "udp")
        except NetworkError:
            return head + "\nconnect: Network is unreachable"
        names = {} if "n" in opts else self._names(trace.path)
        lines = [head]
        for hop in trace.hops:
            parts, last = [], None
            for probe in hop.probes:
                if probe.source is None:
                    parts.append("*")
                    continue
                if probe.source != last:
                    last = probe.source
                    parts.append(str(last) if "n" in opts else f"{names.get(last, last)} ({last})")
                    parts[-1] = " " + parts[-1] if len(parts) > 1 else parts[-1]
                parts.append(f" {(probe.rtt or 0) * 1000:.3f} ms" + (f" {probe.flag}" if probe.flag else ""))
            lines.append(f"{hop.ttl:>2}  " + " ".join(parts))
        return "\n".join(lines)

    def _tracert(self, args: list[str]) -> str:
        opts, rest = _options([a for a in args if a not in ("-4", "-6")], "hw", "d")
        opts.update({a[1]: "" for a in args if a in ("-4", "-6")})
        if len(rest) != 1:
            return "\nUsage: tracert [-d] [-h maximum_hops] [-w timeout] target_name"
        hops = _number(opts, "h", 30, 1, 255)
        try:
            target = self.device.resolve(rest[0], self._version(opts))
        except DnsError:
            return f"Unable to resolve target system name {rest[0]}."
        name = rest[0] if not is_any(rest[0]) else None if "d" in opts else self._names([target]).get(target)
        lines = ["", f"Tracing route to {name} [{target}]", f"over a maximum of {hops} hops:", ""] if name else \
            ["", f"Tracing route to {target} over a maximum of {hops} hops", ""]
        try:
            trace = self.device.traceroute(target, max_hops=hops, method="icmp",
                                           timeout=_number(opts, "w", 4000, 1, 3600000) / 1000)
        except NetworkError:
            return "\n".join([*lines, "  1  Transmit error: code 1231.", "", "Trace complete."])
        names = {} if "d" in opts else self._names(trace.path)
        for hop in trace.hops:
            cells = "".join("     *   " if p.source is None or p.flag else
                            f"{max(1, round((p.rtt or 0) * 1000)):>6} ms" if (p.rtt or 0) >= 0.001 else "    <1 ms"
                            for p in hop.probes)
            who, flag = hop.address, next((p.flag for p in hop.probes if p.flag), "")
            text = f"{names[who]} [{who}]" if who in names else str(who)
            if flag:
                why = "net" if flag == "!N" else "host"
                lines.append(f"{hop.ttl:>3}  {text}  reports: Destination {why} unreachable.")
            else:
                lines.append(f"{hop.ttl:>3}{cells}  {'Request timed out.' if who is None else text}")
        return "\n".join([*lines, "", "Trace complete."])

    # --- interfaces --------------------------------------------------------
    def _ip(self, args: list[str]) -> str:
        self._family = 6 if "-6" in args else 4 if "-4" in args else None
        self._brief = "-br" in args or "-brief" in args
        args = [a for a in args if a not in ("-4", "-6", "-br", "-brief", "-c")]
        kinds = {"address": self._ip_addr, "link": self._ip_link, "route": self._ip_route,
                 "neighbour": self._ip_neigh, "neighbor": self._ip_neigh}
        words = [k for k in kinds if args and k.startswith(args[0])]
        if not words:
            if args:
                raise PlainError(f'Object "{args[0]}" is unknown, try "ip help".')
            return "Usage: ip { address | link | route | neigh } [ COMMAND ]"
        rest = args[1:]
        if rest and rest[0] in ("show", "list", "sh", "ls"):
            rest = rest[1:]
        return kinds[words[0]](rest)

    def _card(self, name: str) -> Interface:
        try:
            return self.device.interface(name)
        except UnknownInterfaceError:
            raise PlainError(f'Cannot find device "{name}"') from None

    @staticmethod
    def _prefix(text: str, version: int = 4) -> str:
        """Check the network in an ip command, in the words ip uses."""
        try:
            net = to_any_network(text)
        except AddressError as exc:
            try:
                ip_interface(text)
            except ValueError:
                raise PlainError(f'Error: any valid prefix is expected rather than "{text}".') from None
            raise PlainError("Error: Invalid prefix for given prefix length.") from exc
        if net.version != version:
            raise PlainError(f'Error: any valid prefix is expected rather than "{text}".')
        return text

    @staticmethod
    def _after(args: list[str], word: str) -> str | None:
        return args[args.index(word) + 1] if word in args[:-1] else None

    def _ip_addr(self, args: list[str], link_only: bool = False) -> str:
        if args and args[0] in ("add", "del", "flush"):
            name = self._after(args, "dev")
            if name is None or (args[0] != "flush" and len(args) < 4):
                raise PlainError('Not enough information: "dev" argument is required.')
            if args[0] != "flush":
                try:
                    ip_interface(args[1])
                except ValueError:
                    raise PlainError(f'Error: any valid prefix is expected rather than "{args[1]}".') from None
            iface = self._card(name)
            if args[0] != "flush" and ":" in args[1]:
                (self.device.add_ip6 if args[0] == "add" else self.device.remove_ip6)(name, args[1])
            elif args[0] == "flush" and self._family == 6:
                self.device.stack.v6.remove_address(iface)
            elif args[0] == "add":
                wanted = ip_interface(args[1])
                if iface.has_ip(wanted.ip):
                    raise PlainError("Error: ipv4: Address already assigned.")
                self.device.add_ip(name, str(wanted))
            elif args[0] == "del":
                if ip_interface(args[1]) not in iface.addresses:
                    raise PlainError("Error: ipv4: Address not found.")
                self.device.remove_ip(name, args[1])
            else:
                self.device.set_ip(name, None)
            return ""
        names = [a for a in args if a != "dev"]
        if self._brief:
            return self._ip_brief(names, link_only)
        out = []
        group = "mode DEFAULT group default" if link_only else "group default"
        if not names or names == ["lo"]:
            out += [f"1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN {group} qlen 1000",
                    "    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00"]
            if not link_only:
                out += ["    inet 127.0.0.1/8 scope host lo", "       valid_lft forever preferred_lft forever",
                        "    inet6 ::1/128 scope host", "       valid_lft forever preferred_lft forever"]
            if names:
                return "\n".join(out)
        for number, i in enumerate(self.device.interfaces.values(), 2):
            if names and i.name not in names:
                continue
            flags = self._flags(i)
            if i.point_to_point:
                out += [f"{number}: {i.name}: <{flags}> mtu {i.mtu} qdisc noqueue state "
                        f"{'UNKNOWN' if i.is_up else 'DOWN'} {group} qlen 1000", "    link/none"]
            else:
                out += [f"{number}: {i.name}: <{flags}> mtu {i.mtu} qdisc fq_codel state "
                        f"{'UP' if i.is_up else 'DOWN'} {group} qlen 1000",
                        f"    link/ether {i.mac} brd ff:ff:ff:ff:ff:ff"]
            if i.address and not link_only and self._family != 6:
                client = self.device.dhcp_clients.get(i.name)
                dynamic = " dynamic" if client else ""
                life = f"{max(0, round(client.expires - self.device.clock.now))}sec" if client else "forever"
                brd = "" if i.point_to_point else f" brd {i.address.network.broadcast_address}"
                out += [
                    f"    inet {i.address}{brd} scope global{dynamic} {i.name}",
                    f"       valid_lft {life} preferred_lft {life}",
                ]
                # an address added by hand has no broadcast address, unless somebody asks for one
                out += [line for n, a in enumerate(i.secondary, 1) for line in (
                    f"    inet {a} scope global{' secondary' * any(a.network == b.network for b in i.addresses[:n])} {i.name}",
                    "       valid_lft forever preferred_lft forever")]
                out += [line for ip in i.shared for line in (
                    f"    inet {ip}/32 scope global {i.name}", "       valid_lft forever preferred_lft forever")]
            if not link_only and self._family != 4:
                out += self._inet6(i)
        if names and not out:
            raise PlainError(f'Device "{names[0]}" does not exist.')
        return "\n".join(out)

    @staticmethod
    def _flags(i: Interface) -> str:
        flags = "POINTOPOINT,NOARP" if i.point_to_point else "BROADCAST,MULTICAST"
        flags += (",UP" if i.admin_up else "") + (",LOWER_UP" if i.is_up else "")
        return "NO-CARRIER," + flags if i.admin_up and not i.is_up else flags

    def _ip_brief(self, names: list[str], link_only: bool) -> str:
        """ip -br addr and ip -br link: one line for each interface."""
        rows = [("lo", "UNKNOWN", "00:00:00:00:00:00 <LOOPBACK,UP,LOWER_UP>" if link_only else
                 " ".join(["127.0.0.1/8"] * (self._family != 6) + ["::1/128"] * (self._family != 4)))]
        for i in self.device.interfaces.values():
            state = "DOWN" if not i.is_up else "UNKNOWN" if i.point_to_point else "UP"
            found = [*map(str, i.addresses), *(f"{ip}/32" for ip in i.shared)] if i.address and self._family != 6 else []
            if self._family != 4:
                link = self.device.stack.v6.links.get(i)
                found += [str(a) for a in (*i.v6.addresses, *([link] if link else []))]
            mac = "" if i.point_to_point else f"{i.mac} "
            rows.append((i.name, state, f"{mac}<{self._flags(i)}>" if link_only else " ".join(found)))
        rows = [row for row in rows if not names or row[0] in names]
        if not rows:
            raise PlainError(f'Device "{names[0]}" does not exist.')
        return "\n".join(f"{name:<16} {state:<14} {rest}".rstrip() for name, state, rest in rows)

    def _inet6(self, iface: Interface) -> list[str]:
        out, v6, now = [], self.device.stack.v6, self.device.clock.now
        link = v6.links.get(iface)
        for a in [*iface.v6.addresses, *([link] if link else [])]:
            flags = {"tentative": " tentative", "duplicate": " tentative dadfailed"}.get(a.state, "")
            flags = " dynamic" * (a.origin in ("auto", "dhcp")) + flags
            lives = ["forever" if t is None else f"{max(0, round(t - now))}sec"
                     for t in (a.valid_until, a.preferred_until)]
            out += [f"    inet6 {a} scope {'link' if a.ip.is_link_local else 'global'}{flags}",
                    f"       valid_lft {lives[0]} preferred_lft {lives[1]}"]
        return out

    def _ip_link(self, args: list[str]) -> str:
        if args and args[0] == "set":
            rest = [a for a in args[1:] if a != "dev"]
            if len(rest) == 2 and rest[1] in ("up", "down"):
                self._card(rest[0]).set_admin(rest[1] == "up")
                return ""
            if len(rest) == 3 and rest[1] == "mtu":
                self._card(rest[0]).mtu = _whole(rest[2], 68, 1500)
                return ""
            if len(rest) == 2:
                raise PlainError(f'Error: either "dev" is duplicate, or "{rest[1]}" is a garbage.')
            raise UsageError("use: ip link set DEVICE { up | down | mtu N }")
        return self._ip_addr(args, link_only=True)

    def _ip_route(self, args: list[str]) -> str:
        stack = self.device.stack
        if self._family == 6 or any(":" in a for a in args):
            return self._ip6_route(args)
        if args and args[0] in ("add", "del", "delete", "replace"):
            if len(args) < 2:
                raise UsageError("use: ip route add NETWORK via GATEWAY")
            network = "0.0.0.0/0" if args[1] == "default" else args[1] if "/" in args[1] else args[1] + "/32"
            self._prefix(network)
            via = self._after(args, "via")
            if args[0].startswith("del"):
                return self._drop_route(network, via)
            dev = self._after(args, "dev")
            if via is None and dev and self._card(dev).point_to_point:
                stack.add_route(to_network(network), None, self.device.interface(dev))
                return ""
            if via is None:
                raise UsageError("use: ip route add NETWORK via GATEWAY")
            if any(r.network == to_network(network) for r in stack.static_routes) and args[0] == "add":
                raise PlainError("RTNETLINK answers: File exists")
            if not any(to_ip(via) in r.network for r in stack.connected()):
                raise PlainError("Error: Nexthop has invalid gateway.")
            if args[0] == "replace":
                stack.static_routes = [r for r in stack.static_routes if r.network != to_network(network)]
            self.device.add_route(network, via)
            return ""
        if args and args[0] == "get" and len(args) > 1:
            ip = to_ip(args[1])
            try:
                iface, hop = stack.lookup(ip)
            except NoRouteError:
                raise PlainError("RTNETLINK answers: Network is unreachable") from None
            via = f" via {hop}" if hop != ip else ""
            return f"{ip}{via} dev {iface.name} src {iface.ip} uid 1000\n    cache"
        out = []
        for r in stack.routes():
            if r.source == "C":
                proto = "dhcp" if r.interface.name in self.device.dhcp_clients else "kernel"
                out.append(f"{r.network} dev {r.interface.name} proto {proto} scope link src {r.interface.ip_near(r.network.network_address)}")
            else:
                where = "default" if r.network.prefixlen == 0 else str(r.network).removesuffix("/32")
                found = stack._resolve(r)
                dhcp = " proto dhcp" if r.source == "D" else ""
                out.append(f"{where} dev {r.interface.name} scope link" if r.next_hop is None else
                           f"{where} via {r.next_hop} dev {found[0].name if found else '?'}{dhcp}")
        return "\n".join(out)

    def _drop_route(self, network: str, via: str | None) -> str:
        try:
            self.device.remove_route(network, via)
        except RouteError:
            raise PlainError("RTNETLINK answers: No such process") from None
        return ""

    def _ip6_route(self, args: list[str]) -> str:
        v6 = self.device.stack.v6
        if args and args[0] in ("add", "del", "delete", "replace"):
            if len(args) < 2:
                raise UsageError("use: ip -6 route add NETWORK via GATEWAY [dev DEVICE]")
            network = "::/0" if args[1] == "default" else args[1] if "/" in args[1] else args[1] + "/128"
            self._prefix(network, 6)
            via, dev = self._after(args, "via"), self._after(args, "dev")
            if via and dev and "%" not in via and to_ip6(via).is_link_local:
                via += f"%{dev}"
            if args[0].startswith("del"):
                return self._drop_route(network, via)
            if via is None:
                raise UsageError("use: ip -6 route add NETWORK via GATEWAY [dev DEVICE]")
            if any(r.network == to_any_network(network) for r in v6.static_routes):
                if args[0] == "add":
                    raise PlainError("RTNETLINK answers: File exists")
                self.device.remove_route(network)
            self.device.add_route(network, via)
            return ""
        if args and args[0] == "get" and len(args) > 1:
            ip = to_ip6(args[1])
            try:
                iface, hop = v6.lookup(ip)
            except NoRouteError:
                raise PlainError("RTNETLINK answers: Network is unreachable") from None
            via = f" via {hop}" if hop != ip else ""
            return f"{ip} from ::{via} dev {iface.name} src {v6.source_for(ip)} metric 1024"
        out = []
        for r in v6.routes():
            if r.source == "C":
                proto = "ra" if (r.interface, r.network) in v6.on_link else "kernel"
                out.append(f"{r.network} dev {r.interface.name} proto {proto} metric 256")
            else:
                found = v6._resolve(r)
                hop = f"via {r.next_hop} " if r.next_hop else ""
                out.append(f"{'default' if r.network.prefixlen == 0 else str(r.network).removesuffix('/128')} {hop}"
                           f"dev {found[0].name if found else '?'}" + " proto ra" * (r.source == "RA") + " metric 1024")
        out += [f"fe80::/64 dev {i.name} proto kernel metric 256" for i in v6.links]
        return "\n".join(sorted(out, key=lambda line: line.startswith("default")))

    def _neighbours6(self) -> list[tuple]:
        now = self.device.clock.now
        return [(i, ip, n, "PERMANENT" if n.static else "PROBE" if n.probes else "DELAY" if n.timer else
                 "REACHABLE" if now - n.confirmed <= 30 else "STALE")
                for (i, ip), n in self.device.stack.v6.neighbours.items()]

    def _netsh(self, args: list[str]) -> str:
        words = [a.lower() for a in args]
        if words[:1] == ["winhttp"]:
            return self._winhttp(args[1:])
        if words[:1] == ["wlan"]:
            return wifi.netsh(self.device, args[1:])
        if len(words) != 4 or not all(full.startswith(w) and len(w) > 2 for w, full in zip(
                words, ("interface", "ipv6", "show", "neighbors"))):
            raise UsageError("use: netsh interface ipv6 show neighbors, or netsh wlan show interfaces")
        out = []
        for number, i in enumerate(self.device.interfaces.values(), 2):
            rows = [("Internet Address", "Physical Address", "Type"), ("-" * 44, "-" * 17, "-" * 11)]
            rows += [(ip, n.mac.windows.lower(), state.capitalize() + (" (Router)" if n.router else ""))
                     for j, ip, n, state in self._neighbours6() if j is i]
            out += ["", f"Interface {number}: {self._adapter(i)}", "", table(rows, (46, 19, 20))]
        return "\n".join(out)

    def _winhttp(self, args: list[str]) -> str:
        words = [a.lower() for a in args]
        if words[:2] == ["set", "proxy"] and len(args) > 2:
            self.device.set_proxy(args[2].rpartition("=")[2].strip('"'), args[3].strip('"').split(";") if args[3:] else ())
        elif words[:2] == ["reset", "proxy"]:
            self.device.set_proxy(None)
        elif words[:2] != ["show", "proxy"]:
            raise UsageError("use: netsh winhttp show proxy, set proxy HOST:3128 or reset proxy")
        proxy = self.device.proxy
        return "\nCurrent WinHTTP proxy settings:\n\n" + (
            f"    Proxy Server(s) :  {proxy[0]}:{proxy[1]}\n    Bypass List     :  "
            f"{';'.join(self.device.no_proxy) or '(none)'}" if proxy else "    Direct access (no proxy server).")

    def _neighbours(self) -> list[tuple]:
        stack, now = self.device.stack, self.device.clock.now
        return [
            (i, ip, e) for (i, ip), e in stack.arp_table.items() if e.static or now - e.updated <= stack.arp_timeout
        ]

    def _ip_neigh(self, args: list[str]) -> str:
        if args and args[0] == "flush":
            if self._family != 6:
                self._clear_arp()
            if self._family != 4:
                self.device.stack.v6.clear_neighbours()
            return ""
        now = self.device.clock.now
        out = [f"{ip} dev {i.name} lladdr {e.mac} "
               f"{'PERMANENT' if e.static else 'REACHABLE' if now - e.updated < 30 else 'STALE'}"
               for i, ip, e in self._neighbours()] if self._family != 6 else []
        out += [f"{ip} dev {i.name} {'FAILED' if failed else 'INCOMPLETE'}" for (i, ip), failed in
                self.device.stack.arp_unanswered().items()] if self._family != 6 else []
        out += [f"{ip} dev {i.name} lladdr {n.mac}" + " router" * n.router + f" {state}"
                for i, ip, n, state in self._neighbours6()] if self._family != 4 else []
        return "\n".join(out)

    def _ifconfig(self, args: list[str]) -> str:
        every = "-a" in args
        args = [a for a in args if a != "-a"]
        if args and args[0] != "lo" and args[0] not in self.device.interfaces:
            raise PlainError(f"{args[0]}: error fetching interface information: Device not found")
        if len(args) > 1:
            iface = self.device.interface(args[0])
            if args[1] in ("up", "down"):
                iface.set_admin(args[1] == "up")
                return ""
            address = args[1]
            if "/" not in address:
                address += "/" + (self._after(args, "netmask") or "255.255.255.0")
            self.device.set_ip(args[0], address)
            iface.set_admin(True)
            return ""
        out = []
        for i in self.device.interfaces.values():
            if i.name not in args if args else not (i.admin_up or every):
                continue
            flags = "UP,BROADCAST,RUNNING,MULTICAST" if i.is_up else "UP,BROADCAST,MULTICAST" if i.admin_up \
                else "BROADCAST,MULTICAST"
            number = {"UP,BROADCAST,RUNNING,MULTICAST": 4163, "UP,BROADCAST,MULTICAST": 4099}.get(flags, 4098)
            out.append(f"{i.name}: flags={number}<{flags}>  mtu {i.mtu}")
            if i.address:
                out.append(f"        inet {i.ip}  netmask {i.address.netmask}  "
                           f"broadcast {i.address.network.broadcast_address}")
            v6 = self.device.stack.v6
            for a in v6.usable(i) if i.is_up else []:
                scope = "0x20<link>" if a.ip.is_link_local else "0x0<global>"
                out.append(f"        inet6 {a.ip}  prefixlen {a.prefix}  scopeid {scope}")
            c = i.counters
            out += [f"        ether {i.mac}  txqueuelen 1000  (Ethernet)",
                    f"        RX packets {c['rx_packets']}  bytes {_size(c['rx_bytes'])}",
                    f"        RX errors {c['crc_errors']}  dropped 0  overruns 0  frame {c['crc_errors']}",
                    f"        TX packets {c['tx_packets']}  bytes {_size(c['tx_bytes'])}",
                    "        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0", ""]
        if not args or args == ["lo"]:
            out += ["lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536", "        inet 127.0.0.1  netmask 255.0.0.0",
                    "        inet6 ::1  prefixlen 128  scopeid 0x10<host>",
                    "        loop  txqueuelen 1000  (Local Loopback)",
                    "        RX packets 0  bytes 0 (0.0 B)", "        RX errors 0  dropped 0  overruns 0  frame 0",
                    "        TX packets 0  bytes 0 (0.0 B)",
                    "        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0", ""]
        return "\n".join(out)

    def _ipconfig(self, args: list[str]) -> str:
        what = args[0].lower().lstrip("/-") if args else ""
        d = self.device
        if what == "flushdns":
            d.resolver.cache.clear()
            return "\nWindows IP Configuration\n\nSuccessfully flushed the DNS Resolver Cache."
        if what == "displaydns":
            out = ["", "Windows IP Configuration", ""]
            for (name, type_), (expires, message) in d.resolver.cache.items():
                if expires > d.clock.now:
                    out += [f"    {name}", "    " + "-" * 40,
                            *(f"    {r.type} Record  . . . . . : {r.value}" for r in message.answers), ""]
            return "\n".join(out)
        if what in ("renew", "release"):
            if not d.dhcp_clients:
                return ("\nWindows IP Configuration\n\nThe operation failed as no adapter is in the state "
                        "permissible for\nthis operation.")
            for client in list(d.dhcp_clients.values()):
                if what == "release":
                    client.stop()
                    continue
                try:
                    self._lease(client.iface.name)
                except DhcpError:
                    return (f"\nWindows IP Configuration\n\nAn error occurred while renewing interface "
                            f"{self._adapter(client.iface)} : unable to contact your DHCP server. "
                            "Request has timed out.")
            what = ""
        if what in ("renew6", "release6"):
            if not d.dhcp6_clients:
                return ("\nWindows IP Configuration\n\nThe operation failed as no adapter is in the state "
                        "permissible for\nthis operation.")
            for six in list(d.dhcp6_clients.values()):
                if what == "release6":
                    six.stop()
                elif self._lease6(six.iface.name, False):
                    return (f"\nWindows IP Configuration\n\nAn error occurred while renewing interface "
                            f"{self._adapter(six.iface)} : unable to contact your DHCP server. "
                            "Request has timed out.")
            what = ""
        if what not in ("", "all"):
            return "\nError: unrecognized or incomplete command line.\n\nUSAGE:\n    ipconfig [/all | /renew | /release | /renew6 | /release6 | /flushdns | /displaydns]"

        def field(label: str, value: object) -> str:
            return f"   {label}{_dots(label)}: {value}".rstrip()

        out = ["", "Windows IP Configuration", ""]
        if what == "all":
            out += [field("Host Name", d.hostname), field("Primary Dns Suffix", d.resolver.domain),
                    field("Node Type", "Hybrid"), field("IP Routing Enabled", "No"), field("WINS Proxy Enabled", "No"),
                    *([field("DNS Suffix Search List", d.resolver.domain)] if d.resolver.domain else []), ""]
        sure = "(Preferred)" if what == "all" else ""
        for number, i in enumerate(d.interfaces.values(), 2):
            kind = "Wireless LAN" if i.wireless else "Ethernet"
            out += [f"{kind} adapter {self._adapter(i)}:", ""]
            if not i.is_up:
                out.append(field("Media State", "Media disconnected"))
            out.append(field("Connection-specific DNS Suffix", d.resolver.domain))
            client = d.dhcp_clients.get(i.name)
            if what == "all":
                out += [field("Description", "spectre-net virtual Ethernet adapter"),
                        field("Physical Address", i.mac.windows), field("DHCP Enabled", "Yes" if client else "No"),
                        field("Autoconfiguration Enabled", "Yes")]
            if not i.is_up:
                out.append("")
                continue
            v6 = d.stack.v6
            for a in v6.usable(i):
                out.append(field("Link-local IPv6 Address", f"{a.ip}%{number}{sure}") if a.ip.is_link_local else
                           field("IPv6 Address", f"{a.ip}{sure}"))
            if i.address:
                out += [line for a in i.addresses for line in (
                    field("IPv4 Address", f"{a.ip}{sure}"), field("Subnet Mask", a.netmask))]
            leased = what == "all" and client and client.lease
            if leased:
                out += [field("Lease Obtained", _long_date(d.wall.date(client.obtained))),
                        field("Lease Expires", _long_date(d.wall.date(client.expires)))]
            gateways = [str(r.next_hop) for r in v6.routes() if r.network.prefixlen == 0 and r.next_hop
                        and (v6._resolve(r) or [None])[0] is i]
            gateways += [g for g in [self._gateway_for(i)] if g]
            out.append(field("Default Gateway", gateways[0] if gateways else ""))
            out += [" " * 39 + g for g in gateways[1:]]
            if leased:
                out.append(field("DHCP Server", client.server))
            servers = d.resolver.in_use
            if what == "all" and servers:
                out += [field("DNS Servers", servers[0]), *(" " * 39 + str(s) for s in servers[1:])]
            if what == "all":
                out.append(field("NetBIOS over Tcpip", "Enabled"))
            out.append("")
        return "\n".join(out)

    def _adapter(self, iface: Interface) -> str:
        if iface.wireless:
            return "Wi-Fi"
        index = iface.index if isinstance(iface, Port) else 0
        return "Ethernet" if index == 0 else f"Ethernet {index + 1}"

    def _gateway_for(self, iface: Interface) -> str:
        gateway = self.device.gateway
        return str(gateway) if gateway and iface.reaches(gateway) else ""

    def _lease(self, name: str) -> None:
        d = self.device
        if name not in d.dhcp_clients:
            d.set_ip(name, "dhcp")
        client = d.dhcp_clients[name]
        if not client.iface.is_up:
            raise DhcpTimeoutError(f"{name}: the link is down")
        results: list = []
        client.start(results.append)
        d.clock.run(until=lambda: bool(results))
        if results and results[0]:
            raise results[0]

    def _dhclient(self, args: list[str]) -> str:
        opts, rest = _options(args, "", "rv46")
        name = rest[0] if rest else next(iter(self.device.interfaces))
        self.device.interface(name)
        if "6" in opts:
            return self._dhclient6(name, "r" in opts, "v" in opts)
        if "r" in opts:
            if name in self.device.dhcp_clients:
                self.device.dhcp_clients[name].stop()
            return ""
        try:
            self._lease(name)
        except DhcpError:
            return "No DHCPOFFERS received.\nNo working leases in persistent database - sleeping."
        client = self.device.dhcp_clients[name]
        return (f"DHCPACK of {client.lease.your_ip} from {client.server}\n"
                f"bound to {client.lease.your_ip} -- renewal in {(client.lease.lease or 0) // 2} seconds."
                if "v" in opts else "")

    def _lease6(self, name: str, address: bool = True) -> "SpectreError | None":
        """Ask a DHCPv6 server for an address now. The error, if that failed."""
        d, results = self.device, []
        client = d.dhcp6_clients.get(name)
        if not client or address and not client.address:
            d.ask_dhcp6(name)
            client = d.dhcp6_clients[name]
        if not client.iface.is_up:
            return DhcpTimeoutError(f"{name}: the link is down")
        client.start(results.append)
        d.clock.run(until=lambda: bool(results))
        return results[0] if results else None

    def _dhclient6(self, name: str, release: bool, talk: bool) -> str:
        if release:
            client = self.device.dhcp6_clients.pop(name, None)
            if client:
                client.stop()
            return ""
        if self._lease6(name):
            return "No working leases in persistent database - sleeping."
        client = self.device.dhcp6_clients[name]
        return "\n".join(f"PRC: Bound to lease {client.server.hex(':')}.\nbound to {g.what}"
                         for g in client.granted(False)) if talk else ""

    # --- tables ------------------------------------------------------------
    def _arp(self, args: list[str]) -> str:
        if args and args[0] in ("-d", "/d"):
            if len(args) < 2 or args[1] == "*":
                self._clear_arp()
                return ""
            ip = to_ip(args[1])
            stack = self.device.stack
            keys = [k for k in (*stack.arp_table, *stack.arp_unanswered()) if k[1] == ip]
            for key in keys:
                stack.arp_table.pop(key, None)
                stack._arp_failed.pop(key, None)
            return "" if keys else f"No ARP entry for {ip}"
        if args and args[0] in ("-s", "/s") and len(args) == 3:
            ip = to_ip(args[1])
            iface = self.device.stack.lookup(ip)[0]
            self.device.stack.arp_table[iface, ip] = ArpEntry(Mac(args[2]), self.device.clock.now, True)
            return ""
        known = self._neighbours()
        only = next((a for a in args if not a.startswith(("-", "/"))), None)
        if not self.windows:
            silent = list(self.device.stack.arp_unanswered())
            if only:
                ip = self._lookup(only, 4)
                known, silent = [k for k in known if k[1] == ip], [k for k in silent if k[1] == ip]
                if not known and not silent:
                    return f"{only} ({ip}) -- no entry"
            names = {} if any(a.startswith("-") and "n" in a for a in args) else \
                self._names([*(ip for _, ip, _ in known), *(ip for _, ip in silent)])
            if not any(a.startswith("-") and "a" in a for a in args):
                rows = [("Address", "HWtype", "HWaddress", "Flags", "Mask", "Iface")]
                rows += [(str(names.get(ip, ip))[:23], "ether", e.mac, "CM" if e.static else "C", "", i.name)
                         for i, ip, e in known]
                rows += [(str(names.get(ip, ip))[:23], "", "(incomplete)", "", "", i.name) for i, ip in silent]
                return table(rows, (25, 8, 20, 6, 16, 8)) if rows[1:] else ""
            return "\n".join([*(f"{names.get(ip, '?')} ({ip}) at {e.mac} [ether]{' PERM' if e.static else ''} "
                                f"on {i.name}" for i, ip, e in known),
                              *(f"{names.get(ip, '?')} ({ip}) at <incomplete> on {i.name}" for i, ip in silent)])
        if only and is_any(only):
            known = [k for k in known if str(k[1]) == only]
        if not known:
            return "No ARP Entries Found."
        out = []
        for number, i in enumerate(self.device.interfaces.values(), 2):  # the first is the computer itself
            mine = [(ip, e) for j, ip, e in known if j is i]
            if mine:
                out += ["", f"Interface: {i.ip} --- 0x{number:x}",
                        "  Internet Address      Physical Address      Type",
                        *(f"  {ip!s:<22}{e.mac.windows.lower():<22}{'static' if e.static else 'dynamic'}"
                          for ip, e in mine)]
        return "\n".join(out)

    def _route_print(self) -> str:
        d, line = self.device, "=" * 75
        out = [line, "Interface List"]
        out += [f"{number:>3}...{str(i.mac).replace(':', ' ')} ......spectre-net virtual Ethernet adapter"
                for number, i in enumerate(d.interfaces.values(), 2)]
        out += ["  1...........................Software Loopback Interface 1", line, "", "IPv4 Route Table", line,
                "Active Routes:", "Network Destination        Netmask          Gateway       Interface  Metric"]
        rows = []
        cards = [("127.0.0.1", 331), *((str(i.ip), 281) for i in d.stack.interfaces if i.ip)]
        for r in d.stack.routes():
            found = d.stack._resolve(r)
            if not found:
                continue
            own = str(found[0].ip)
            rows.append((r.network, r.next_hop or "On-link ", own, 25 if r.source != "C" else 281))
            if r.source == "C" and r.network.prefixlen < 31:  # Windows lists its own address and the broadcast too
                rows += [(to_network(f"{ip}/32"), "On-link ", own, 281)
                         for ip in (found[0].ip, r.network.broadcast_address)]
        rows += [(to_network(net), "On-link ", "127.0.0.1", 331)
                 for net in ("127.0.0.0/8", "127.0.0.1/32", "127.255.255.255/32")]
        rows.sort(key=lambda row: row[0])
        rows += [(to_network(net), "On-link ", ip, metric) for net in ("224.0.0.0/4", "255.255.255.255/32")
                 for ip, metric in cards]
        out += [f"{net.network_address!s:>17}{net.netmask!s:>17}{hop!s:>17}{own:>17}{metric:>7}"
                for net, hop, own, metric in rows]
        fixed = [r for r in d.stack.static_routes if r.source == "S" and r.next_hop]
        out += [line, "Persistent Routes:"]
        if fixed:
            out.append("  Network Address          Netmask  Gateway Address  Metric")
            out += [f"{r.network.network_address!s:>17}{r.network.netmask!s:>17}{r.next_hop!s:>17}  Default"
                    for r in fixed]
        return "\n".join([*out, line] if fixed else [*out, "  None"])

    def _clear_arp(self) -> None:
        self.device.stack.arp_table.clear()
        self.device.stack._arp_failed.clear()

    def _route(self, args: list[str], irtt: bool = False) -> str:
        numbers = any(a.startswith("-") and "n" in a for a in args)
        words = [a.lower() for a in args if a.lower() not in ("-n", "print", "-4")]
        if "-6" in words:
            self._family = 6
            return self._ip6_route([])
        if words and words[0] in ("add", "del", "delete"):
            raise UsageError('use "ip route add NETWORK via GATEWAY" to change routes')
        stack = self.device.stack
        if self.windows or "print" in [a.lower() for a in args]:
            return self._route_print()
        out = ["Kernel IP routing table", "Destination     Gateway         Genmask         Flags "
               + ("  MSS Window  irtt Iface" if irtt else "Metric Ref    Use Iface")]
        routes = stack.routes()
        names = {} if numbers else self._names(r.next_hop for r in routes)
        for r in routes:
            found = stack._resolve(r)
            hop = str(names.get(r.next_hop, r.next_hop or "0.0.0.0"))[:15]
            to = "default" if r.network.prefixlen == 0 and not numbers else str(r.network.network_address)
            flags = "U" + "G" * bool(r.next_hop) + "H" * (r.network.prefixlen == 32)
            out.append(f"{to:<15} {hop:<15} {r.network.netmask!s:<15} {flags:<5} "
                       + ("    0 0          0 " if irtt else "0      0        0 ") + (found[0].name if found else ""))
        return "\n".join(out)

    def _netstat(self, args: list[str]) -> str:
        wants = "".join(a[1:] for a in args if a.startswith(("-", "/")))
        if "r" in wants:
            return self._route(["-n"] if "n" in wants else [], irtt=not self.windows)
        rows = self._sockets()
        if self.windows:
            names = {"LISTEN": "LISTENING", "SYN_RCVD": "SYN_RECEIVED"}
            head = "\nActive Connections\n\n"
            rows = [("  Proto", "Local Address", "Foreign Address", "State"),
                    *((f"  {p.upper()}", a, b.replace("0.0.0.0:*", "0.0.0.0:0" if p == "tcp" else "*:*"),
                       names.get(s, s)) for p, a, b, s in rows if "a" in wants or s not in ("LISTEN", ""))]
            return head + table(rows, (9, 23, 23, 12))
        names = {"SYN_RCVD": "SYN_RECV", "FIN_WAIT_1": "FIN_WAIT1", "FIN_WAIT_2": "FIN_WAIT2"}
        name = str if "n" in wants else _named
        rows = [("Proto", "Recv-Q", "Send-Q", "Local Address", "Foreign Address", "State"),
                *((p, "     0", "     0", name(a), name(b), names.get(s, s))
                  for p, a, b, s in self._filter(rows, wants))]
        kind = "servers and established" if "a" in wants else "only servers" if "l" in wants else "w/o servers"
        return f"Active Internet connections ({kind})\n" + table(rows, (6, 7, 7, 24, 24, 12))

    def _sockets(self) -> list[tuple[str, str, str, str]]:
        """Protocol, own address, other address and state of everything open. The state is empty for UDP."""
        tcp = self.device.stack.tcp
        rows = [("tcp", f"0.0.0.0:{port}", "0.0.0.0:*", "LISTEN") for port in sorted(tcp.listeners)]
        rows += [("tcp6" if c.local[0].version == 6 else "tcp", endpoint(*c.local), endpoint(*c.remote), c.state)
                 for c in tcp.connections.values()]
        return rows + [("udp", f"0.0.0.0:{port}", "0.0.0.0:*", "") for port in sorted(self.device.stack.udp_sockets)]

    @staticmethod
    def _filter(rows: list[tuple[str, str, str, str]], wants: str) -> list[tuple[str, str, str, str]]:
        """Keep what -t, -u, -l and -a ask for. Without -l or -a, only what is connected to somebody."""
        kinds = [k for k, letter in (("tcp", "t"), ("udp", "u")) if letter in wants]
        return [r for r in rows if (not kinds or r[0][:3] in kinds)
                and ("a" in wants or (r[3] in ("LISTEN", "")) == ("l" in wants))]

    def _ss(self, args: list[str]) -> str:
        wants = "".join(a[1:] for a in args if a.startswith("-"))
        if "r" in wants or self.windows:
            return self._netstat(args)
        names = {"": "UNCONN", "ESTABLISHED": "ESTAB", "SYN_RCVD": "SYN-RECV"}
        found = sorted(self._filter(self._sockets(), wants), key=lambda r: r[0] != "udp")
        both = ("t" in wants) == ("u" in wants)
        states = "t" in wants or "u" not in wants or "a" in wants or "l" in wants  # else there is only one
        rows = []
        for kind, a, b, state in found:
            sides = [(x if "n" in wants else _named(x)).rpartition(":") for x in (a, b)]
            rows.append((kind[:3], names.get(state, state.replace("_", "-")), 128 if state == "LISTEN" else 0,
                         *(part for host, _, port in sides for part in (host, port))))
        wide = [max(len(low), *(len(str(row[n])) for row in rows)) if rows else len(low) for n, low in enumerate(
            ("Netid", "State", "Send-Q", "Local Address", "Port", "Peer Address", "Port"))]
        out = []
        for kind, state, queue, host, port, other, far in [("Netid", "State", "Send-Q", "Local Address", "Port",
                                                            "Peer Address", "Port"), *rows]:
            waiting = "Recv-Q" if queue == "Send-Q" else "0"
            out.append((f"{kind:<{wide[0]}} " * both + f"{state:<{wide[1]}} " * states + f"{waiting:<6} {queue:<6} "
                        f"{host:>{wide[3]}}:{port:<{wide[4]}} {other:>{wide[5]}}:{far:<{wide[6]}}"
                        + "Process" * (waiting == "Recv-Q")).rstrip())
        return "\n".join(out)

    # --- names -------------------------------------------------------------
    def _server(self, name: str | None) -> str:
        if name:
            return str(self.device.resolve(name))
        servers = self.device.resolver.in_use
        if not servers:
            raise DnsNotConfiguredError("no DNS server is configured")
        return str(servers[0])

    def _nslookup(self, args: list[str]) -> str:
        kind = ""
        names = []
        for arg in args:
            found = re.fullmatch(r"[-/](?:query|type|q|querytype)=(\w+)", arg, re.IGNORECASE)
            if found:
                kind = found.group(1).upper()
            else:
                names.append(arg)
        if not 1 <= len(names) <= 2:
            raise UsageError("use: nslookup [-type=TYPE] NAME [SERVER]")
        name = names[0]
        try:
            server = self._server(names[1] if len(names) > 1 else None)
        except DnsNotConfiguredError:
            return "*** Default servers are not available" if self.windows else \
                ";; communications error to 127.0.0.1#53: connection refused\n" * 3 + ";; no servers could be reached"
        reverse = is_any(name)
        both, kind = not kind, kind or "A"
        if self.windows:
            head = f"Server:  UnKnown\nAddress:  {server}\n"
            try:
                head = f"Server:  {self.device.reverse(server)}\nAddress:  {server}\n"
            except SpectreError:
                pass
        else:
            head = f"Server:\t\t{server}\nAddress:\t{server}#53\n"
        asked = reverse_name(name) if reverse else name
        try:
            records = self.device.query(asked, "PTR" if reverse else kind, server)
            if both and not reverse:
                records += tuple(r for r in self.device.query(asked, "AAAA", server) if r.type == "AAAA")
        except DnsTimeoutError:
            return (
                "DNS request timed out.\n    timeout was 2 seconds.\n*** Request to UnKnown timed-out"
                if self.windows
                else f";; communications error to {server}#53: timed out\n" * 3 + ";; no servers could be reached"
            )
        except (NameNotFoundError, DnsServerError) as exc:
            code = "NXDOMAIN" if isinstance(exc, NameNotFoundError) else "SERVFAIL"
            return f"{head}\n*** UnKnown can't find {name}: Non-existent domain" if self.windows else \
                f"{head}\n" * (not reverse) + f"** server can't find {asked}: {code}"
        out = [head] if self.windows or not reverse else []
        final = next((r.name for r in records if r.type == "A"), name)
        for r in records:
            if self.windows and r.type == "PTR":
                out += [f"Name:    {r.value}", f"Address:  {name}"]
            elif self.windows and r.type in ("A", "AAAA"):
                out += [f"Name:    {r.name}", f"Address:  {r.value}"]
            elif r.type in ("A", "AAAA"):
                out += [f"Name:\t{r.name}", f"Address: {r.value}"]
            else:
                label = {"PTR": "name", "CNAME": "canonical name", "MX": "mail exchanger", "TXT": "text",
                         "NS": "nameserver"}.get(r.type, r.type)
                out.append(f"{r.name}\t{label} = {r.value if self.windows else _full(r)}")
        if not records:
            out.append(f"*** Can't find {final}: No answer")
        return "\n".join(out)

    def _dig(self, args: list[str]) -> str:
        server, name, kind = None, None, "A"
        short = "+short" in args
        queue = [a for a in args if not a.startswith("+")]
        while queue:
            arg = queue.pop(0)
            if arg.startswith("@"):
                server = arg[1:]
            elif arg == "-x" and queue:
                name, kind = reverse_name(queue.pop(0)), "PTR"
            elif arg.upper() in TYPES:
                kind = arg.upper()
            else:
                name = arg
        if name is None:
            raise UsageError("use: dig [@SERVER] NAME [TYPE], or dig -x ADDRESS")
        start = self.device.clock.now
        head = ["", f"; <<>> DiG spectre-net <<>> {' '.join(args)}", "; (1 server found)" if server else None,
                ";; global options: +cmd"]
        head = [line for line in head if line is not None]
        found: list = []
        try:
            server = self._server(server)
            self.device.resolver.query(name, kind, lambda *answer: found.append(answer), to_any(server))
            self.device.clock.run(until=lambda: bool(found))
            message, error = found[0]
            if message is None:
                raise error
        except DnsNotConfiguredError:
            trouble = [";; communications error to 127.0.0.1#53: connection refused"] * 3
            return "\n".join(trouble + head * (not short) + [";; no servers could be reached"])
        except DnsTimeoutError:
            trouble = [f";; communications error to {server}#53: timed out"] * 3
            return "\n".join(trouble + head * (not short) + [";; no servers could be reached"])
        records = message.answers
        if short:
            return "\n".join(map(_full, records))
        status = RCODES.get(message.rcode, f"RESERVED{message.rcode}")
        flags = "qr" + " aa" * message.authoritative + " tc" * message.truncated + " rd ra"
        out = [*head, ";; Got answer:", f";; ->>HEADER<<- opcode: QUERY, status: {status}, id: {message.ident}",
               f";; flags: {flags}; QUERY: 1, ANSWER: {len(records)}, AUTHORITY: 0, ADDITIONAL: 0", "",
               ";; QUESTION SECTION:", ";" + _tabbed((name.rstrip(".") + ".", 24), ("", 32), ("IN", 40), (kind, 0)), ""]
        if records:
            out.append(";; ANSWER SECTION:")
            out += [_tabbed((r.name + ".", 24), (r.ttl, 32), ("IN", 40), (r.type, 48), (_full(r), 0)) for r in records]
            out.append("")
        return "\n".join([*out, f";; Query time: {round((self.device.clock.now - start) * 1000)} msec",
                          f";; SERVER: {server}#53({server}) (UDP)", f";; MSG SIZE  rcvd: {len(message.encode())}"])

    def _host(self, args: list[str]) -> str:
        if len(args) != 1:
            raise UsageError("use: host NAME or host ADDRESS")
        name = args[0]
        asked, kind = (reverse_name(name), "PTR") if is_any(name) else (name, "A")
        try:
            records = self.device.query(asked, kind)
            if kind == "A":
                records += tuple(r for r in self.device.query(asked, "AAAA") if r.type == "AAAA")
        except NameNotFoundError:
            return f"Host {asked} not found: 3(NXDOMAIN)"
        except DnsError:
            return ";; communications error: timed out\n;; no servers could be reached"
        verbs = {
            "A": "has address {}",
            "AAAA": "has IPv6 address {}",
            "CNAME": "is an alias for {}.",
            "PTR": "domain name pointer {}.",
        }
        return "\n".join(f"{r.name} {verbs.get(r.type, r.type + ' {}').format(r.value)}" for r in records) \
            or f"{name} has no {kind} record"

    # --- everything else ---------------------------------------------------
    def _lp(self, args: list[str]) -> str:
        opts, rest = _options(args, "hHSPd", "")
        printer = next((opts[o] for o in "hHSd" if o in opts), None)
        if not printer or not rest:
            raise UsageError("use: lpr -S PRINTER TEXT" if self.windows else "use: lp -h PRINTER TEXT")
        target = self._lookup(printer)
        try:
            self.device.print_to(str(target), " ".join(rest), name=" ".join(rest)[:30])
        except (TransportError, NetworkError) as exc:
            raise TerminalError(f"cannot reach {printer}: {exc.message}") from None
        return "" if self.windows else f"sent to {printer} (1 file)"

    def _ffplay(self, args: list[str]) -> str:
        opts, rest = _options(args, "t", "")
        found = re.fullmatch(r"rtsp://([^/:\[\]]+|\[[^/\[\]]+\])(?::\d+)?(/.*)?", rest[0]) if len(rest) == 1 else None
        if not found:
            raise UsageError("use: ffplay -t SECONDS rtsp://CAMERA/live")
        self._lookup(found.group(1).strip("[]"))
        seconds = _whole(opts.get("t", "5"), 1, 3600)
        try:
            result = self.device.watch_camera(rest[0], seconds)
        except (TransportError, NetworkError) as exc:
            raise TerminalError(f"{rest[0]}: {exc.message}") from None
        return f"Input #0, rtsp, from '{rest[0]}':\n  Stream #0:0: Video: h264 (simulated)\n{result}"

    def _nc(self, args: list[str]) -> str:
        opts, rest = _options(args, "w", "zvn")
        if len(rest) != 2 or not rest[1].isdigit() or not 1 <= int(rest[1]) <= 65535:
            raise UsageError("use: nc -zv HOST PORT")
        target = self._lookup(rest[0])
        where = f"{rest[0]} port {rest[1]}" if is_any(rest[0]) else f"{rest[0]} ({target}) port {rest[1]}"
        try:
            conn = self.device.tcp_connect(target, int(rest[1]), float(_whole(opts.get("w", "130"), 1, 3600)))
        except TcpRefusedError:
            return f"nc: connect to {where} (tcp) failed: Connection refused"
        except NoRouteError:
            return f"nc: connect to {where} (tcp) failed: Network is unreachable"
        except TransportError as exc:
            reason = "Permission denied" if exc.details.get("prohibited") else "No route to host" if exc.code == "tcp.unreachable" else "Connection timed out"
            return f"nc: connect to {where} (tcp) failed: {reason}"
        conn.close()
        self.device.clock.run(until=lambda: conn.state in ("FIN_WAIT_2", "TIME_WAIT", "CLOSED"))
        service = "*" if "n" in opts else PORT_NAMES.get(int(rest[1]), "*")
        return f"Connection to {where.replace(' port ', ' ')} port [tcp/{service}] succeeded!"

    def _hostname(self, args: list[str]) -> str:
        if not args:
            return self.device.hostname
        if args == ["-I"]:
            return " ".join(map(str, [*(a.ip for i in self.device.stack.interfaces for a in i.addresses),
                                      *(ip for ip in self.device.ip6() if not ip.is_link_local)]))
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,62}", args[0]):
            raise TerminalError("the specified hostname is invalid")
        self.device.hostname = args[0]
        return ""

    def _uname(self, args: list[str]) -> str:
        if self.windows:
            return "\nMicrosoft Windows (simulated by spectre-net)"
        parts = {"s": "Linux", "n": self.device.hostname, "r": "spectre-net", "v": "#1 SMP", "m": "x86_64",
                 "o": "GNU/Linux"}
        wants = "".join(a[1:] for a in args if a.startswith("-") and a[1:2] != "-") or "s"
        bad = next((c for c in wants if c not in {*parts, "a"}), None)
        if bad:
            raise UsageError(f"invalid option -- '{bad}'")
        return " ".join(text for letter, text in parts.items() if letter in wants or "a" in wants)

    def _history(self, _: list[str]) -> str:
        return "\n".join(f"{n:>5}  {line}" for n, line in enumerate(self.history, 1))

    def _help(self, _: list[str]) -> str:
        renamed = self.names.commands
        rows = [(renamed.get(name, name), text) for name, (_, text) in self.commands.items()]
        rows += [(new, self.commands[old.split()[0]][1]) for old, new in renamed.items()
                 if " " in old and old.split()[0] in self.commands]
        return table(rows, (max(12, *(len(name) + 2 for name, _ in rows)), 60))

    def _exit(self, _: list[str]) -> str:
        self._leave()
        return ""


RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}


def _full(record: DnsRecord) -> str:
    """A record's value the way DNS programs write it: whole names end in a dot, text stands in quotes."""
    if record.type == "TXT":
        return f'"{record.value}"'
    return record.value + "." * (record.type in ("PTR", "CNAME", "MX", "NS") and not record.value.endswith("."))


def _tabbed(*cells: tuple[object, int]) -> str:
    """Cells with the column that the next one starts at. dig fills up with tabs."""
    line, at = "", 0
    for cell, until in cells:
        line, at = line + str(cell), at + len(str(cell))
        if at >= until > 0:
            line, at = line + " ", at + 1
        while at < until:
            line, at = line + "\t", at // 8 * 8 + 8
    return line


def _named(address: str) -> str:
    """10.0.2.10:80 as 10.0.2.10:http."""
    host, _, port = address.rpartition(":")
    return f"{host}:{PORT_NAMES.get(int(port), port) if port.isdigit() else port}"


def _size(count: int) -> str:
    """Bytes, with the round number ifconfig adds."""
    value, unit = count * 10, "B"
    for bigger in ("KB", "MB", "GB", "TB"):
        if value < 10000:
            break
        value, unit = value // 1000, bigger
    return f"{count} ({value // 10}.{value % 10} {unit})"


def _dots(label: str) -> str:
    """The ". . . :" leaders ipconfig uses, lined up at column 39. It writes two spaces after "Suffix"."""
    first = len(label) + 2 * label.endswith("Suffix")
    return "".join("." if column >= first and column % 2 == 0 else " " for column in range(len(label), 34))


def _long_date(when: datetime) -> str:
    """Thursday, December 31, 2026 9:05:00 AM"""
    return f"{when:%A, %B} {when.day}, {when.year} {when.hour % 12 or 12}:{when:%M:%S %p}"
