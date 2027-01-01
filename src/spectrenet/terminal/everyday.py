"""Commands that people type every day: filters behind "show", reload, copies of the configuration, and the state of the box."""
from __future__ import annotations

import re
from typing import TYPE_CHECKING, Callable

from ..errors import SpectreError, TerminalError
from .base import table
from .copying import copy, delete, folder, more
from .parser import Command

if TYPE_CHECKING:
    from ..devices import CiscoDevice
    from .cisco import CiscoTerminal

FILTERS = ("begin", "count", "exclude", "include", "section")
BLANK = "\nBuilding configuration...\n[OK]"


# --- output filters -------------------------------------------------------------------------
def parts(line: str) -> "tuple[str, str]":
    """A "show" command and the filter behind it."""
    if not re.match(r"\s*(do\s+)?(sh[a-z]*|more)\s", line, re.I) or "|" not in line:
        return line, ""
    command, _, rest = line.partition("|")
    return command.rstrip(), rest.strip() or "?"


def filtered(text: str, wish: str) -> str:
    word, _, pattern = wish.partition(" ")
    found = [f for f in FILTERS if f.startswith(word.lower())]
    if len(found) != 1 or not pattern:
        raise TerminalError("Incomplete command." if found or not word else f'Unknown filter "{word}". There are: {", ".join(FILTERS)}')
    try:
        look = re.compile(pattern.strip().strip('"'))
    except re.error:
        raise TerminalError("Invalid regular expression") from None
    lines, kind = text.splitlines(), found[0]
    if kind == "include":
        return "\n".join(x for x in lines if look.search(x))
    if kind == "exclude":
        return "\n".join(x for x in lines if not look.search(x))
    if kind == "count":
        return f"Number of lines which match regexp = {sum(bool(look.search(x)) for x in lines)}"
    if kind == "begin":
        start = next((n for n, x in enumerate(lines) if look.search(x)), None)
        return "" if start is None else "\n".join(lines[start:])
    blocks: "list[list[str]]" = []
    for x in lines:
        if x.startswith(" ") and blocks:
            blocks[-1].append(x)
        else:
            blocks.append([x])
    return "\n".join(x for block in blocks for x in block if look.search(block[0])
                     or any(look.search(y) for y in block[1:]) and (x is block[0] or look.search(x)))


# --- commands ----------------------------------------------------------------------------------
def commands(t: "CiscoTerminal") -> "dict[str, list[Command]]":
    d = t.device
    everyone = [
        Command("terminal length <number>", lambda n: None), Command("terminal width <number>", lambda n: None),
        Command("terminal no monitor", lambda: t._monitor(False)), Command("terminal monitor", lambda: t._monitor(True)),
        Command("show inventory", lambda: inventory(d)), Command("show environment all", lambda: environment(d)),
        Command("show environment", lambda: environment(d)),
        Command("show interfaces description", lambda: descriptions(d)),
        Command("show interfaces counters", lambda: counters(d), "switch,layer3switch"),
        Command("show protocols", lambda: protocols(d)),
    ]
    enabled = [
        *everyone,
        Command("reload", lambda: reload(t)), Command("reload cancel", lambda: cancel(d)),
        Command("reload in <minutes>", lambda n: plan(t, n)), Command("show reload", lambda: planned(d)),
        Command("erase startup-config", lambda: erase(t)), Command("write erase", lambda: erase(t)),
        Command("erase nvram:", lambda: erase(t)), Command("delete vlan.dat", lambda: vlans(t), "switch,layer3switch"),
        Command("copy startup-config running-config", lambda: merge(d, d.startup_config or "")),
        *(Command(f"copy {a} {b}", lambda *names, a=a, b=b: copy(t, *(names[0] if x == "<word>" else x for x in (a, b))))
          for a, b in (("running-config", "<word>"), ("startup-config", "<word>"), ("<word>", "running-config"),
                       ("<word>", "startup-config"))),
        Command("copy <word> <word>", lambda a, b: copy(t, a, b)), Command("more <word>", lambda name: more(d, name)),
        Command("delete <word>", lambda name: delete(t, name)),
        Command("clear counters", lambda: clear(d)), Command("clear counters <iface>", lambda name: clear(d, name)),
        Command("dir", lambda: folder(d)), Command("dir <word>", lambda _: folder(d)),
        Command("show processes cpu", lambda: processor(d)),
        Command("debug ip icmp", lambda: t.debug("icmp", True)), Command("no debug ip icmp", lambda: t.debug("icmp", False)),
        Command("undebug ip icmp", lambda: t.debug("icmp", False)),
    ]
    return {"user": everyone, "exec": enabled}


# --- starting again -----------------------------------------------------------------------------
def reload(t: "CiscoTerminal") -> "str | None":
    d = t.device

    def confirm(answer: str) -> str:
        if answer.strip().lower() not in ("", "y", "yes"):
            return ""
        d.reload()
        if t.line.remote:
            return ""
        d.clock.run(until=lambda: d.powered)
        t._started_again()
        return f"\n\nSystem Bootstrap\n\n{d.hostname} started again with " + (
            "its saved configuration." if d.startup_config else "an empty configuration, because none was saved.") + \
            "\n\nPress RETURN to get started!"

    _save_first(t, confirm)


def _save_first(t: "CiscoTerminal", confirm: "Callable[[str], str | None]", note: str = "") -> None:
    """Ask whether to keep what was changed, and then whether to go on."""
    d, last = t.device, f"{note}Proceed with reload? [confirm]"

    def save(answer: str) -> "str | None":
        word = answer.strip().lower()
        if word not in ("y", "yes", "n", "no"):
            t._ask("System configuration has been modified. Save? [yes/no]: ", save)
            return "% Please answer 'yes' or 'no'."
        t._ask(last, confirm)
        if word.startswith("y"):
            d.startup_config = d.running_config
            return "Building configuration...\n[OK]"
        return None

    if d.running_config != d.startup_config:
        t._ask("System configuration has been modified. Save? [yes/no]: ", save)
    else:
        t._ask(last, confirm)


def plan(t: "CiscoTerminal", minutes: int) -> None:
    """The careful way to change a device from afar: if you lock yourself out, it comes back by itself."""
    d = t.device

    def confirm(answer: str) -> None:
        if answer.strip().lower() in ("", "y", "yes"):
            cancel(d)
            d.reload_timer = d.clock.after(minutes * 60, d.reload, background=True)

    _save_first(t, confirm, f"Reload scheduled in {minutes} minutes by {t.how}\n")


def cancel(d: "CiscoDevice") -> str:
    if not d.reload_timer or not d.reload_timer.active:
        return "%No reload is scheduled."
    d.reload_timer.cancel()
    d.reload_timer = None
    return "***\n*** --- SHUTDOWN ABORTED ---\n***"


def planned(d: "CiscoDevice") -> str:
    if not d.reload_timer or not d.reload_timer.active:
        return "No reload is scheduled."
    left = round(d.reload_timer.when / 1e9 - d.clock.now)
    return f"Reload scheduled in {left // 3600} hours, {left % 3600 // 60} minutes and {left % 60} seconds"


def erase(t: "CiscoTerminal") -> None:
    def confirm(answer: str) -> str:
        if answer.strip().lower() not in ("", "y", "yes"):
            return ""
        t.device.startup_config = None
        return "[OK]\nErase of nvram: complete"
    t._ask("Erasing the nvram filesystem will remove all configuration files! Continue? [confirm]", confirm)


def vlans(t: "CiscoTerminal") -> None:
    t._ask("Delete filename [vlan.dat]? ", lambda _: t._ask("Delete flash:/vlan.dat? [confirm]", lambda _: None))


def merge(d: "CiscoDevice", text: str) -> str:
    """Type a configuration line by line, on top of what is there."""
    if not text:
        return "%% Non-volatile configuration memory is not present"
    from .cisco import CiscoTerminal
    other, out = CiscoTerminal(d), []
    other.mode = "config"
    try:
        for line in text.splitlines():
            if not other._question and (not line.strip() or line.strip().startswith(("!", "version ")) or line.strip() == "end"):
                continue
            if other._question:
                said = other._reply(line)
            else:
                try:
                    said = other._run(line.strip())
                except SpectreError as exc:
                    said = other._error(line, exc, "")
            if said.lstrip().startswith(("^", "%")):
                out.append(said if "^" not in said else f"{line}\n{said}")
    finally:
        other.close()
    return "\n".join(out)


# --- tables ----------------------------------------------------------------------------------------------
def clear(d: "CiscoDevice", name: "str | None" = None) -> str:
    for iface in [d.interface(name)] if name else d.interfaces.values():
        iface.counters.clear()
    return 'Clear "show interface" counters on ' + (name or "all interfaces") + " [confirm]"


def _serial(d: "CiscoDevice") -> str:
    return "SIM" + str(d.base_mac).replace(":", "").upper()[4:]


def inventory(d: "CiscoDevice") -> str:
    model = {"router": "SIM-RTR", "switch": "SIM-SW", "layer3switch": "SIM-L3SW", "firewall": "SIM-FW", "ap": "SIM-AP",
             "wlc": "SIM-WLC"}.get(d.kind, "SIM")
    return (f'NAME: "Chassis", DESCR: "spectre-net simulated {d.kind}, {len(d.ports)} ports"\n'
            f"PID: {model:<18}, VID: V01, SN: {_serial(d)}")


def environment(d: "CiscoDevice") -> str:
    supply = f"\nPoE: {d.supply.budget:g} W for devices on its cables" if d.supply else ""
    return f"FAN is OK\nTEMPERATURE is OK\nTemperature Value: 35 Degree Celsius\nPOWER is OK{supply}"


def descriptions(d: "CiscoDevice") -> str:
    from .show import _some, _status
    rows = [("Interface", "Status", "Protocol", "Description")]
    rows += [(i.short, {"administratively down": "admin down"}.get(_status(i)[0], _status(i)[0]), _status(i)[1], i.description)
             for i in _some(d, None)]
    return table(rows, (31, 15, 9, 40))


def counters(d: "CiscoDevice") -> str:
    out = []
    for way, long in (("rx", "In"), ("tx", "Out")):
        rows = [("Port", f"{long}Octets", f"{long}Pkts")]
        rows += [(p.short, p.counters[f"{way}_bytes"], p.counters[f"{way}_packets"]) for p in d.ports]
        out.append("\n".join(f"{a:<14}{b:>17}{c:>14}" for a, b, c in rows))
    return "\n\n".join(out)


def protocols(d: "CiscoDevice") -> str:
    from .show import _status
    out = ["Global values:", f"  Internet Protocol routing is {'enabled' if d.stack.forwarding else 'disabled'}"]
    for i in d.interfaces.values():
        status, line = _status(i)
        out.append(f"{i.name} is {status}, line protocol is {line}")
        out += [f"  Internet address is {i.address}"] if i.address else []
    return "\n".join(out)


def processor(d: "CiscoDevice") -> str:
    return ("CPU utilization for five seconds: 0%/0%; one minute: 0%; five minutes: 0%\n"
            "(The processor is not simulated, so it is never busy.)")
