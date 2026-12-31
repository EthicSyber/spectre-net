"""Commands for the clock, the log and SNMP."""
from __future__ import annotations

from datetime import datetime, timezone
from ipaddress import IPv4Address
from typing import TYPE_CHECKING, Any

from ..errors import TerminalError
from ..packets.syslog import SEVERITIES
from ..services.snmp import Agent
from .base import table
from .parser import Command
from .show import clock_text

if TYPE_CHECKING:
    from ..devices import CiscoDevice
    from .cisco import CiscoTerminal


def commands(t: "CiscoTerminal") -> dict[str, list[Command]]:
    d = t.device
    wall = d.like == "firewall"

    def agent() -> Agent:
        return d.snmp_agent()

    def community(name: str, rights: str = "ro") -> None:
        agent().communities[name] = rights

    def no_community(name: str) -> None:
        if not d.agent or d.agent.communities.pop(name, None) is None:
            raise TerminalError("% Community string not found")

    def trap_host(ip: IPv4Address, name: str) -> None:
        agent().trap_hosts[str(ip)] = name

    def no_trap_host(ip: IPv4Address, *_: Any) -> None:
        agent().trap_hosts.pop(str(ip), None)

    def ntp_master(stratum: int = 8) -> None:
        d.time_service.serve(stratum)

    def no_master() -> None:
        d.time_service.master = None

    def ntp_server(name: Any) -> None:
        d.time_service.serve()  # whoever knows the time tells it to others too
        d.time_service.add(str(name))

    def log_host(ip: IPv4Address) -> None:
        d.log_to(str(ip))

    def no_log_host(ip: IPv4Address) -> None:
        if str(ip) in d.journal.hosts:
            d.journal.hosts.remove(str(ip))

    def level(number: int) -> None:
        d.journal.level = number

    everyone = [
        Command("show ntp status", lambda: ntp_status(d)), Command("show ntp associations", lambda: associations(d)),
    ]
    enabled = [
        *everyone, Command("clock set <line>", lambda text: _clock_set(d, text)),
        *([] if wall else [Command("show logging", lambda: logging(d)),
                           Command("clear logging", lambda: d.journal.clear()), Command("show snmp", lambda: snmp(d))]),
    ]
    config = [
        Command("ntp server <ip>", ntp_server), Command("no ntp server <ip>",
                                                        lambda ip: d.time_service.remove(str(ip))),
        *(Command(f"logging trap {word}", lambda n=n: level(n)) for n, word in enumerate(SEVERITIES)),
        Command("no logging trap", lambda: level(-1)),
        *(Command(f"no snmp-server {what}", lambda what=what: setattr(agent(), what, ""))
          for what in ("location", "contact")),
        *(Command(f"snmp-server {what} <line>", lambda text, what=what: setattr(agent(), what, text))
          for what in ("location", "contact")),
        Command("snmp-server enable traps", lambda: setattr(agent(), "traps", True)),
        Command("no snmp-server enable traps", lambda: setattr(agent(), "traps", False)),
        Command("no snmp-server community <word>", no_community),
    ]
    if wall:
        def zone(name: str) -> None:
            t._zone(name)

        config += [
            Command("logging enable", lambda: None),
            Command("logging host <word> <ip>", lambda name, ip: (zone(name), log_host(ip))[1]),
            Command("no logging host <word> <ip>", lambda _, ip: no_log_host(ip)),
            Command("snmp-server community <word>", community),
            Command("snmp-server host <word> <ip> community <word>",
                    lambda name, ip, word: (zone(name), community(word), trap_host(ip, word))[2]),
            Command("no snmp-server host <word> <ip>", lambda _, ip: no_trap_host(ip)),
        ]
    else:
        config += [
            Command("ntp server <word>", ntp_server), Command("no ntp server <word>", d.time_service.remove),
            Command("ntp master", ntp_master), Command("ntp master <stratum>", ntp_master),
            Command("no ntp master", no_master),
            Command("logging host <ip>", log_host), Command("logging <ip>", log_host),
            Command("no logging host <ip>", no_log_host), Command("no logging <ip>", no_log_host),
            Command("logging buffered", lambda: None), Command("logging on", lambda: None),
            Command("snmp-server community <word>", community),
            Command("snmp-server community <word> ro", community),
            Command("snmp-server community <word> rw", lambda name: community(name, "rw")),
            Command("snmp-server host <ip> <word>", trap_host),
            Command("snmp-server host <ip> version 2c <word>", trap_host),
            Command("snmp-server host <ip> traps version 2c <word>", trap_host),
            Command("no snmp-server host <ip>", no_trap_host),
        ]
    return {"user": everyone, "exec": enabled, "config": config}


def running(d: "CiscoDevice") -> list[str]:
    out, a, times = [], d.agent, d.time_service
    if d.like == "firewall":
        out += ["logging enable"] * bool(d.journal.hosts)
        out += [f"logging host {_side(d, host)} {host}" for host in d.journal.hosts]
    else:
        out += [f"logging host {host}" for host in d.journal.hosts]
    if d.journal.level != 6:
        out.insert(0, f"logging trap {SEVERITIES[d.journal.level]}" if d.journal.level >= 0 else "no logging trap")
    if a:
        if d.like == "firewall":
            out += [f"snmp-server community {name}" for name in a.communities]
            out += [f"snmp-server host {_side(d, ip)} {ip} community {name}" for ip, name in a.trap_hosts.items()]
        else:
            out += [f"snmp-server community {name} {rights.upper()}" for name, rights in a.communities.items()]
            out += [f"snmp-server host {ip} version 2c {name}" for ip, name in a.trap_hosts.items()]
        out += ["snmp-server enable traps"] * a.traps
        out += [f"snmp-server {what} {getattr(a, what)}" for what in ("location", "contact") if getattr(a, what)]
    out += [f"ntp master {times.master}"] * (times.master is not None)
    return out + [f"ntp server {name}" for name in times.sources]


def _side(d: "CiscoDevice", ip: str) -> str:
    """The zone behind which an address is."""
    try:
        return d.stack.lookup(IPv4Address(ip))[0].zone or "inside"
    except Exception:  # noqa: BLE001 - no way there, or none yet
        return next((i.zone for i in d.interfaces.values() if i.address and IPv4Address(ip) in i.address.network),
                    next(iter(d.zones), "inside"))


def _clock_set(d: "CiscoDevice", text: str) -> None:
    for form in ("%H:%M:%S %d %B %Y", "%H:%M:%S %B %d %Y", "%H:%M:%S %d %b %Y", "%H:%M:%S %b %d %Y"):
        try:
            date = datetime.strptime(" ".join(text.split()), form)
        except ValueError:
            continue
        if not 1993 <= date.year <= 2035:
            break
        d.wall.set(date.replace(tzinfo=timezone.utc).timestamp())
        return
    raise TerminalError("The time is written like this: clock set 14:30:00 31 December 2026")


def ntp_status(d: "CiscoDevice") -> str:
    s = d.time_service
    if not s.synchronized:
        return "Clock is unsynchronized, stratum 16, no reference clock"
    reference = "127.127.1.1" if not s.chosen else s.reference
    offset, delay = (s.chosen.offset * 1000, s.chosen.delay * 1000) if s.chosen else (0.0, 0.0)
    out = [f"Clock is synchronized, stratum {s.stratum}, reference is {reference}"]
    if s.chosen:
        out.append(f"reference time is {clock_text(d, s.chosen.heard)} UTC")
    return "\n".join([*out, f"clock offset is {offset:.4f} msec, root delay is {delay:.2f} msec"])


def associations(d: "CiscoDevice") -> str:
    s, now = d.time_service, d.clock.now
    rows = [("  address", "ref clock", "st", "when", "poll", "reach", "delay", "offset")]
    if s.master is not None:
        rows.append((f"{'*' if not s.chosen else ' '}~127.127.1.1", ".LOCL.", max(0, s.master - 1), 1, 16, 377,
                     "0.000", "0.000"))
    for source in s.sources.values():
        mark = "*" if source is s.chosen else "+" if source.usable else " "
        rows.append((f"{mark}~{source.ip or source.name}", source.reference, source.stratum,
                     round(now - source.heard) if source.heard >= 0 else "-", 64, f"{source.reach:o}",
                     f"{source.delay * 1000:.3f}", f"{source.offset * 1000:.3f}"))
    return table(rows, (18, 17, 4, 6, 6, 7, 9, 10)) + "\n * sys.peer, + candidate, ~ configured"


def logging(d: "CiscoDevice") -> str:
    j = d.journal
    out = [f"Syslog logging: enabled ({len(j.notes)} messages buffered)", "",
           f"    Buffer logging:  level debugging, {j.count} messages logged",
           f"    Trap logging: level {SEVERITIES[j.level]}, {j.sent} message lines logged" if j.level >= 0 else
           "    Trap logging: disabled",
           *(f"        Logging to {host}  (udp port 514)" for host in j.hosts), "",
           f"Log Buffer ({j.notes.maxlen} lines):", ""]
    return "\n".join([*out, *j.lines()])


def snmp(d: "CiscoDevice") -> str:
    a = d.agent
    if not a or not a.communities:
        return "%SNMP agent not enabled"
    return "\n".join([
        *([f"Contact: {a.contact}"] if a.contact else []), *([f"Location: {a.location}"] if a.location else []),
        f"{a.questions + a.refused} SNMP packets input", f"    {a.refused} Unknown community name",
        f"{a.questions} SNMP packets output", f"SNMP Trap logging: {'enabled' if a.traps else 'disabled'}",
        *(f"    Logging to {ip}.162" for ip in a.trap_hosts)])
