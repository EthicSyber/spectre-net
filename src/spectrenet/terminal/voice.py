"""Commands that turn a router into a call server ("voice register"), as Cisco's CME does for SIP phones."""
from __future__ import annotations

from ipaddress import IPv4Address
from typing import TYPE_CHECKING

from ..addresses import Mac, endpoint
from ..errors import TerminalError
from ..services.voice import CallServer, Line, PhoneEntry, check_number
from .base import table
from .parser import Command

if TYPE_CHECKING:
    from ..devices import CiscoDevice
    from .cisco import CiscoTerminal

ROUTED = ("router", "layer3switch")


def commands(t: "CiscoTerminal") -> dict[str, list[Command]]:
    d = t.device
    if d.like not in ROUTED:
        return {}

    def server() -> CallServer:
        if not d.call_server:
            d.serve_voice().registrar = False  # until "registrar server"
        return d.call_server

    def enter(mode: str) -> None:
        server()
        t.mode = mode

    def limits(name: str, tag: int) -> None:
        most = getattr(server(), name)
        if most is not None and tag > most:
            raise TerminalError(f"The tag must not be above {name.replace('_', '-')}, which is {most}")

    def set_limit(name: str, most: int) -> None:
        used = max(server().lines if name == "max_dn" else server().phones, default=0)
        if used > most:
            raise TerminalError(f"Tag {used} is in use, so the limit cannot be {most}")
        setattr(server(), name, most)

    def dn(tag: int) -> None:
        limits("max_dn", tag)
        t.voice = server().lines.setdefault(tag, Line())
        t.mode = "vdn"

    def pool(tag: int) -> None:
        limits("max_pool", tag)
        t.voice = server().phones.setdefault(tag, PhoneEntry())
        t.mode = "vpool"

    def number(text: str) -> None:
        other = server().line(check_number(text))
        if other not in (None, t.voice):
            raise TerminalError(f"{text} is already given out")
        t.voice.number = text

    def mac(address: Mac) -> None:
        if any(p.mac == address for p in server().phones.values() if p is not t.voice):
            raise TerminalError(f"{address.cisco} already has a pool")
        t.voice.mac = address

    def off() -> None:
        if d.call_server:
            d.call_server.close()
            d.call_server = None

    def registrar(on: bool) -> None:
        server().registrar = on

    ends = [Command("end", lambda: t._go("exec"))]
    leave = [Command("exit", lambda: t._go("config")), *ends]
    both = [Command("show voice register global", lambda: register_global(d)),
            Command("show voice register pool all", lambda: register_pools(d)),
            Command("show voice register pool <tag>", lambda n: register_pools(d, n)),
            Command("show sip-ua status registrar", lambda: registrar_status(d)),
            Command("show call active voice compact", lambda: active_calls(d))]
    return {
        "user": both, "exec": both,
        "config": [
            Command("voice service voip", lambda: enter("voip")),
            Command("voice register global", lambda: enter("vglobal")), Command("no voice register global", off),
            Command("voice register dn <tag>", dn),
            Command("no voice register dn <tag>", lambda n: server().lines.pop(n, None) and None),
            Command("voice register pool <tag>", pool),
            Command("no voice register pool <tag>", lambda n: server().phones.pop(n, None) and None)],
        "voip": [*leave, Command("allow-connections sip to sip", lambda: None),
                 Command("sip", lambda: t._go("voipsip"))],
        "voipsip": [Command("exit", lambda: t._go("voip")), *ends,
                    Command("registrar server", lambda: registrar(True)),
                    Command("no registrar server", lambda: registrar(False))],
        "vglobal": [*leave, Command("mode cme", lambda: None), Command("create profile", lambda: None),
                    Command("source-address <ip>", lambda ip: server().set_address(ip)),
                    Command("source-address <ip> port 5060", lambda ip: server().set_address(ip)),
                    Command("ipv6 source-address <ip6>", lambda ip: server().set_address6(ip)),
                    Command("ipv6 source-address <ip6> port 5060", lambda ip: server().set_address6(ip)),
                    Command("no ipv6 source-address", lambda: server().set_address6(None)),
                    Command("no source-address", lambda: server().set_address(None)),
                    Command("max-dn <tag>", lambda n: set_limit("max_dn", n)),
                    Command("max-pool <tag>", lambda n: set_limit("max_pool", n))],
        "vdn": [*leave, Command("number <word>", number), Command("no number", lambda: setattr(t.voice, "number", "")),
                Command("name <line>", lambda text: setattr(t.voice, "name", text)),
                Command("no name", lambda: setattr(t.voice, "name", ""))],
        "vpool": [*leave, Command("id mac <mac>", mac), Command("no id", lambda: setattr(t.voice, "mac", None)),
                  Command("number <button> dn <tag>", lambda button, tag: t.voice.lines.__setitem__(button, tag)),
                  Command("no number <button>", lambda button: t.voice.lines.pop(button, None) and None),
                  Command("codec g711ulaw", lambda: None)],
        "dhcp": [Command("option 150 ip <line>", lambda text: setattr(t.pool, "tftp", _addresses(text))),
                 Command("no option 150", lambda: setattr(t.pool, "tftp", ()))],
    }


def _addresses(text: str) -> tuple[IPv4Address, ...]:
    try:
        return tuple(map(IPv4Address, text.split()))
    except ValueError:
        raise TerminalError("Bad IP address") from None


def running(d: "CiscoDevice") -> list[str]:
    server = d.call_server
    if not server:
        return []
    out = []
    if server.registrar:
        out += ["voice service voip", " allow-connections sip to sip", " sip", "  registrar server", "!"]
    out += ["voice register global", " mode cme"]
    if server.address:
        out.append(f" source-address {server.address} port 5060")
    if server.address6:
        out.append(f" ipv6 source-address {str(server.address6).upper()} port 5060")
    out += [f" {word} {most}" for word, most in (("max-dn", server.max_dn), ("max-pool", server.max_pool))
            if most is not None]
    for tag, line in sorted(server.lines.items()):
        out += ["!", f"voice register dn {tag}"] + [f" {word} {value}" for word, value in (
            ("number", line.number), ("name", line.name)) if value]
    for tag, entry in sorted(server.phones.items()):
        out += ["!", f"voice register pool {tag}"] + ([f" id mac {entry.mac.cisco}"] if entry.mac else [])
        out += [f" number {button} dn {line}" for button, line in sorted(entry.lines.items())]
    return [*out, "!"]


def register_global(d: "CiscoDevice") -> str:
    s = d.call_server
    if not s:
        return "% voice register is not configured"
    return (f"CONFIG [Version=SIM]\n========================\nMode is cme\n"
            f"Max-pool is {s.max_pool or 'not set'}\nMax-dn is {s.max_dn or 'not set'}\n"
            f"Source-address is {s.address or 'not set'} port 5060\n"
            f"Registrar is {'enabled' if s.registrar else 'disabled'}")


def register_pools(d: "CiscoDevice", only: int | None = None) -> str:
    out, server = [], d.call_server
    for tag, entry in sorted(server.phones.items()) if server else []:
        if only not in (None, tag):
            continue
        out += [f"Pool Tag {tag}", "Config:", f"  Mac address is {entry.mac.cisco if entry.mac else 'not set'}"]
        for button, line_tag in sorted(entry.lines.items()):
            line = server.lines.get(line_tag, Line())
            r = server.current().get(line.number)
            where = f"REGISTERED, {endpoint(r.ip, r.port)}" if r else "UNREGISTERED"
            out.append(f"  Number list {button} : DN {line_tag}, {line.number or 'no number'}"
                       + (f" ({line.name})" if line.name else "") + f", {where}")
        out.append("")
    return "\n".join(out).rstrip() or "% There is no such pool"


def registrar_status(d: "CiscoDevice") -> str:
    rows = [("Line", "destination", "expires(sec)", "contact"), ("=" * 14, "=" * 16, "=" * 14, "=" * 16)]
    for number, r in (d.call_server.current() if d.call_server else {}).items():
        rows.append((number, r.ip, f"{r.expires - d.clock.now:.0f}", f"{endpoint(r.ip, r.port)}"))
    wide = max(16, *(len(str(row[1])) for row in rows)) + 1
    return table(rows, (15, wide, 15, 21))


def active_calls(d: "CiscoDevice") -> str:
    legs = [(leg, way) for b in (d.call_server.bridges if d.call_server else [])
            for leg, way in ((b.caller, "ANS"), (b.called, "ORG")) if leg.started is not None]
    rows = [("A/O", "T<sec>", "Codec", "Type", "Peer", "Address")]
    rows += [(way, f"T{d.clock.now - leg.started:.0f}", "g711ulaw", "VOIP", f"P{leg.theirs}", leg.peer[0])
             for leg, way in legs]
    return f"Total call-legs: {len(legs)}" + (f"\n{table(rows, (6, 8, 12, 8, 14, 16))}" if legs else "")
