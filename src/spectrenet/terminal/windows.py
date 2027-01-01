"""pathping, getmac and Test-NetConnection. Written from what is known about them, and not compared with the real ones."""
from __future__ import annotations

from hashlib import sha1
from typing import TYPE_CHECKING, Any, Callable

from ..addresses import is_any
from ..errors import DnsError, NetworkError, SpectreError, TransportError
from ..interfaces import Port

if TYPE_CHECKING:
    from .host import HostTerminal


class WindowsCommands:
    def __init__(self, terminal: "HostTerminal") -> None:
        self.t, self.d = terminal, terminal.device

    def commands(self) -> "dict[str, tuple[Callable[[list[str]], str], str]]":
        return {
            "pathping": (self.pathping, "Windows: where on the way packets get lost (-n no names, -q 100 questions)"),
            "getmac": (self.getmac, "Windows: the MAC addresses of this computer (/v for more)"),
            "test-netconnection": (self.test, "Windows: is a host or port reachable (Test-NetConnection HOST -Port 80)"),
            "Test-NetConnection": (self.test, "Windows: the same"),
            "tnc": (self.test, "Windows: short for Test-NetConnection"),
        }

    def pathping(self, args: "list[str]") -> str:
        from .host import _number, _options
        opts, rest = _options([a for a in args if a not in ("-4", "-6")], "hqpw", "n")
        opts.update({a[1]: "" for a in args if a in ("-4", "-6")})
        if len(rest) != 1:
            return "\nUsage: pathping [-h maximum_hops] [-n] [-p period] [-q num_queries] [-w timeout] target_name"
        hops, count = _number(opts, "h", 30, 1, 255), _number(opts, "q", 100, 1, 255)
        period, wait = _number(opts, "p", 250, 1, 10000) / 1000, _number(opts, "w", 3000, 1, 3600000) / 1000
        try:
            target = self.d.resolve(rest[0], self.t._version(opts))
        except DnsError:
            return f"Unable to resolve target system name {rest[0]}."
        name = rest[0] if not is_any(rest[0]) else None if "n" in opts else self.t._names([target]).get(target)
        out = ["", f"Tracing route to {name} [{target}]", f"over a maximum of {hops} hops:"] if name else \
            ["", f"Tracing route to {target} over a maximum of {hops} hops"]
        try:
            trace = self.d.traceroute(target, max_hops=hops, method="icmp", timeout=wait, probes=1)
            own = self.d.stack.source_for(target)
        except NetworkError as exc:
            return "\n".join([*out, "", exc.message])
        way = []
        for hop in trace.hops:
            if hop.address is None:
                break
            way.append(hop.address)
        names = {} if "n" in opts else self.t._names(way)
        shown = [f"{self.d.hostname} [{own}]", *(f"{names[ip]} [{ip}]" if ip in names else str(ip) for ip in way)]
        out += ["", *(f"{n:>3}  {text}" for n, text in enumerate(shown))]
        if len(way) < len(trace.hops):
            out.append(f"{len(way) + 1:>3}     *        *        *")
        out += ["", f"Computing statistics for {round(period * count * max(len(way), 1))} seconds...",
                "            Source to Here   This Node/Link",
                "Hop  RTT    Lost/Sent = Pct  Lost/Sent = Pct  Address", f"  0{'':43}{shown[0]}"]
        found = [self.d.ping(ip, count, interval=period, timeout=wait) for ip in way]
        lost = [r.sent - r.received for r in found]
        through = [min(lost[n:]) for n in range(len(lost))]  # lost on the way there, as those further on show

        def share(n: int) -> str:
            return f"{n:>4}/{count:>4} ={round(100 * n / count):>3}%"
        before = 0
        for n, result in enumerate(found):
            took = f"{round(1000 * sum(result.rtts) / len(result.rtts)):>3}ms" if result.rtts else " ---  "[:5]
            out += [f"{'':28}{share(through[n] - before)}   |",
                    f"{n + 1:>3}  {took} {share(lost[n])}  {share(lost[n] - through[n])}  {shown[n + 1]}"]
            before = through[n]
        return "\n".join([*out, "", "Trace complete."])

    def getmac(self, args: "list[str]") -> str:
        loud = any(a.lower() in ("/v", "-v") for a in args)
        rows = []
        for i in self.d.stack.interfaces:
            if isinstance(i, Port):
                mark = sha1(str(i.mac).encode()).hexdigest().upper()
                where = f"\\Device\\Tcpip_{{{mark[:8]}-{mark[8:12]}-{mark[12:16]}-{mark[16:20]}-{mark[20:32]}}}" if i.is_up else \
                    "Media disconnected"
                rows.append((i.name, i.mac.windows, where))
        if loud:
            return "\n".join(["", "Connection Name Network Adapter Physical Address    Transport Name",
                              "=============== =============== =================== " + "=" * 58,
                              *(f"{name:<15} {'spectre-net vir':<15} {mac:<19} {where}" for name, mac, where in rows)])
        return "\n".join(["", "Physical Address    Transport Name", "=" * 19 + " " + "=" * 58,
                          *(f"{mac:<19} {where}" for _, mac, where in rows)])

    def test(self, args: "list[str]") -> str:
        target, port, trace, queue = "", None, False, list(args)
        usual = {"http": 80, "rdp": 3389, "smb": 445, "winrm": 5985}
        while queue:
            arg = queue.pop(0)
            low = arg.lower()
            if low in ("-port", "-remoteport", "-computername", "-commontcpport", "-informationlevel", "-hops"):
                value = queue.pop(0) if queue else ""
                if low == "-computername":
                    target = value
                elif low == "-commontcpport":
                    port = usual.get(value.lower())
                elif low in ("-port", "-remoteport"):
                    if not value.isdigit() or not 1 <= int(value) <= 65535:
                        return f"Test-NetConnection : Cannot validate argument on parameter 'Port'. The argument \"{value}\" is not a port."
                    port = int(value)
            elif low == "-traceroute":
                trace = True
            elif arg.startswith("-"):
                return f"Test-NetConnection : A parameter cannot be found that matches parameter name '{arg[1:]}'."
            elif target:
                port = int(arg) if arg.isdigit() else port
            else:
                target = arg
        if not target:
            return "use: Test-NetConnection HOST [-Port 80] [-TraceRoute]"
        rows: "list[tuple[str, Any]]" = [("ComputerName", target)]
        try:
            ip = self.d.resolve(target)
        except SpectreError:
            rows += [("RemoteAddress", ""), ("InterfaceAlias", ""), ("SourceAddress", ""), ("PingSucceeded", False)]
            return f"WARNING: Name resolution of {target} failed\n" + _listed(rows)
        rows.append(("RemoteAddress", ip))
        try:
            own = self.d.stack.source_for(ip)
            card = self.d.stack.lookup(ip)[0].name if ip.version == 4 else next(
                (i.name for i in self.d.stack.interfaces if i.is_up), "")
        except NetworkError:
            own, card = "", ""
        opened = None
        warnings = []
        if port:
            rows.append(("RemotePort", port))
            try:
                self.d.tcp_connect(ip, port).abort()
                opened = True
            except (TransportError, NetworkError):
                opened = False
                warnings.append(f"WARNING: TCP connect to ({ip} : {port}) failed")
        rows += [("InterfaceAlias", self.d.shown_name(card) if card else ""), ("SourceAddress", own)]
        if not opened:
            try:
                reply = self.d.ping(ip, 1)
            except NetworkError:
                reply = None
            good = bool(reply and reply.received)
            if not good:
                warnings.append(f"WARNING: Ping to {ip} failed with status: TimedOut")
            rows += [("PingSucceeded", good),
                     ("PingReplyDetails (RTT)", f"{round(reply.rtts[0] * 1000) if good and reply else 0} ms")]
        if trace:
            path = self.d.traceroute(ip, method="icmp", probes=1).path
            rows.append(("TraceRoute", ("\n" + " " * 25).join(str(p or "0.0.0.0") for p in path)))
        if port:
            rows.append(("TcpTestSucceeded", bool(opened)))
        return "\n".join([*warnings, _listed(rows)])


def _listed(rows: "list[tuple[str, Any]]") -> str:
    width = max(len(name) for name, _ in rows)
    return "\n" + "\n".join(f"{name:<{width}} : {value}".rstrip() for name, value in rows) + "\n"
