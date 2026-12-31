"""ping and traceroute as they look on the operating systems underneath Arista's and Juniper's command lines."""
from __future__ import annotations

from typing import TYPE_CHECKING, Any

from ..errors import DnsError, NetworkError, SpectreError, TerminalError
from ..remote import RemoteTerminal, why
from ..tools import Ping, PingResult, Traceroute, TraceResult

if TYPE_CHECKING:
    from ..devices import Device
    from .base import Terminal


def look_up(device: "Device", name: str, complaint: str) -> Any:
    try:
        return device.resolve(name)
    except DnsError:
        raise TerminalError(complaint) from None


def send(device: "Device", ip: Any, count: int = 5, **options: Any) -> PingResult:
    ping = Ping(device, ip, count=count, **options)
    device.clock.run(until=lambda: ping.done)
    return ping.result


def trace(device: "Device", ip: Any, **options: Any) -> TraceResult | None:
    """None when there is no way there at all."""
    try:
        run = Traceroute(device, ip, **options)
    except NetworkError:
        return None
    device.clock.run(until=lambda: run.done)
    return run.result


def _times(result: PingResult) -> str:
    ms = [r * 1000 for r in result.rtts]
    mean = sum(ms) / len(ms)
    spread = max(0.0, sum(m * m for m in ms) / len(ms) - mean * mean) ** 0.5
    return f"{min(ms):.3f}/{mean:.3f}/{max(ms):.3f}/{spread:.3f} ms"


def linux_ping(device: "Device", name: str, count: int = 5, size: int = 72, source: Any = None) -> str:
    """Arista's: a Linux ping, with its own idea of the size."""
    ip = look_up(device, name, f"ping: {name}: Name or service not known")
    result = send(device, ip, count, size=size, timeout=2, interval=None, src=source)
    out = [f"PING {name} ({ip}) {size}({size + 28}) bytes of data."]
    for r in result.replies:
        if r.ok:
            out.append(f"{size + 8} bytes from {r.source}: icmp_seq={r.seq} ttl={r.ttl} time={(r.rtt or 0) * 1000:.3f} ms")
        elif r.status == "no_route":
            return "ping: connect: Network is unreachable"
        elif r.source:
            out.append(f"From {r.source} icmp_seq={r.seq} {r.text}")
    lost = round(100 * (1 - result.received / result.sent))
    out += ["", f"--- {name} ping statistics ---",
            f"{result.sent} packets transmitted, {result.received} received, {lost}% packet loss, "
            f"time {round(result.duration * 1000)}ms"]
    return "\n".join(out + ([f"rtt min/avg/max/mdev = {_times(result)}"] if result.rtts else []))


def bsd_ping(device: "Device", name: str, count: int = 5, size: int = 56, source: Any = None, ttl: int | None = None,
             rapid: bool = False) -> str:
    """Juniper's, from FreeBSD. It counts from 0, and says nothing about a missing answer."""
    ip = look_up(device, name, f"cannot resolve {name}: Host name lookup failure")
    result = send(device, ip, count, size=size, timeout=1, interval=None if rapid else 1.0, src=source, ttl=ttl)
    out = [f"PING {name} ({ip}): {size} data bytes"]
    if rapid:
        out.append("".join("!" if r.ok else "." for r in result.replies))
    for n, r in enumerate(result.replies if not rapid else []):
        if r.ok:
            out.append(f"{size + 8} bytes from {r.source}: icmp_seq={n} ttl={r.ttl} time={(r.rtt or 0) * 1000:.3f} ms")
        elif r.status == "no_route":
            out.append("ping: sendto: No route to host")
        elif r.source:
            out.append(f"{size + 28} bytes from {r.source}: {r.text}")
    lost = round(100 * (1 - result.received / result.sent))
    out += ["" if not rapid else None, f"--- {name} ping statistics ---",
            f"{result.sent} packets transmitted, {result.received} packets received, {lost}% packet loss"]
    out += [f"round-trip min/avg/max/stddev = {_times(result)}"] if result.rtts else []
    return "\n".join(line for line in out if line is not None)


def _hops(result: TraceResult) -> list[str]:
    out = []
    for hop in result.hops:
        parts: list[str] = []
        last = None
        for probe in hop.probes:
            if probe.source is None:
                parts.append("*")
                continue
            if probe.source != last:
                last = probe.source
                parts.append(f"{last} ({last})")
            parts.append(f" {(probe.rtt or 0) * 1000:.3f} ms" + (f" {probe.flag}" if probe.flag else ""))
        out.append(f"{hop.ttl:>2}  " + " ".join(parts))
    return out


def linux_traceroute(device: "Device", name: str) -> str:
    ip = look_up(device, name, f"{name}: Name or service not known")
    result = trace(device, ip)
    if result is None:
        return "connect: Network is unreachable"
    return "\n".join([f"traceroute to {name} ({ip}), 30 hops max, 60 byte packets", *_hops(result)])


def bsd_traceroute(device: "Device", name: str) -> str:
    ip = look_up(device, name, f"traceroute: unknown host {name}")
    result = trace(device, ip)
    if result is None:
        return "traceroute: sendto: No route to host"
    return "\n".join([f"traceroute to {name} ({ip}), 30 hops max, 52 byte packets", *_hops(result)])


# --- going on to another device ---------------------------------------------------------------
def visit(t: "Terminal", how: str, name: str, user: str = "", port: int | None = None) -> str:
    """"ssh" and "telnet", as OpenSSH and BSD's telnet look."""
    ip = look_up(t.device, name, f"{how}: Could not resolve hostname {name}: Name or service not known" if how == "ssh" else
                 f"{name}: hostname nor servname provided, or not known")
    try:
        session = RemoteTerminal(t.device, ip, how, user, port)
        session.reach()
    except SpectreError as exc:
        if how == "ssh":
            return f"ssh: connect to host {name} port {port or 22}: {why(exc)}"
        return f"Trying {ip}...\ntelnet: connect to address {ip}: {why(exc)}\ntelnet: Unable to connect to remote host"
    if how == "telnet":
        out = t._visit(session, "Connection closed by foreign host.")
        return f"Trying {ip}...\nConnected to {name}.\nEscape character is '^]'." + f"\n{out}" * bool(out)
    left, goodbye = [3], f"Connection to {name} closed."

    def answer(password: str) -> str:
        try:
            if session.sign_in(password):
                return t._visit(session, goodbye)
        except SpectreError:
            left[0] = 0
        left[0] -= 1
        if left[0] <= 0:
            session.close()
            return f"{user}@{name}: Permission denied (password)."
        t._ask(f"{user}@{name}'s password: ", answer, True)
        return "Permission denied, please try again."

    try:
        if session.trust():
            return t._visit(session, goodbye)
    except SpectreError as exc:
        return exc.message
    t._ask(f"{user}@{name}'s password: ", answer, True)
    return session.banner.rstrip("\n")


def who(t: "Terminal") -> str:
    """Everybody who is signed in."""
    rows = [("USER", "TTY", "FROM")] + ([(t.user or "root", "u0", "-")] if not t.line.remote else [])
    rows += [(desk.terminal.user if desk.terminal else "", f"pts/{desk.line.name[3:]}", desk.source)
             for desk in t.device.doors.desks]
    return "\n".join(f"{a:<9}{b:<9}{c}" for a, b, c in rows)
