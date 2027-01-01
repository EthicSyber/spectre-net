"""Where routers and switches keep their configuration, and the commands to look there: dir, show file systems, archive, configure replace.

The running configuration is in memory and gone after a restart. What is saved has another place for every vendor; docs/saving.md has
the list.
"""
from __future__ import annotations

import hashlib
import posixpath
from datetime import datetime, timezone
from difflib import SequenceMatcher
from typing import TYPE_CHECKING, Any, Callable

from ..errors import ConfigurationError, FileError, SpectreError, TerminalError
from ..translate import apply
from .parser import Command

if TYPE_CHECKING:
    from ..devices import CiscoDevice
    from ..files import Entry
    from .cisco import CiscoTerminal

# names for what would be the operating system
IMAGES = {"ios": "spectre-ios.15.2.bin", "asa": "spectre-asa.9.bin", "eos": "spectre-eos.swi"}
SIZES = {"ios": 61_440_000, "eos": 98_304_000}
FLASH_SIZE, NVRAM_SIZE = 256_000_000, 262_136
DISKS = {"flash": "/flash", "flash0": "/flash", "bootflash": "/flash", "disk0": "/flash", "nvram": "/nvram", "system": "/system"}


# --- saving ---------------------------------------------------------------------------------------------------
def keep(d: "CiscoDevice") -> None:
    """Write the running configuration where it survives a restart."""
    from . import configuration_of
    d.startup_config = d.running_config
    d.startup_text = configuration_of(d).replace("show running-config", "show startup-config", 1) if d.os == "eos" else ""
    d.saved_at = d.wall.time if d.network else 0.0
    d.archive.saved()


def keep_text(d: "CiscoDevice", text: str) -> None:
    """Make a file the saved configuration."""
    d.startup_config = understood(d, text) if d.os == "eos" else text
    d.startup_text = text if d.os == "eos" else ""
    d.saved_at = d.wall.time if d.network else 0.0


def understood(d: "CiscoDevice", text: str) -> str:
    """A configuration as the machine underneath would write it. Another device of the same kind reads it first."""
    from ..lab import blank
    other = object.__new__(type(d))
    blank(other, d)
    terminal = other.terminal()
    terminal.mode, terminal.privilege, terminal._question = "config", 15, None  # type: ignore[attr-defined]
    for line in text.splitlines():
        if terminal._question:  # type: ignore[attr-defined]
            terminal._reply(line)  # type: ignore[attr-defined]
        elif line.strip() and not line.strip().startswith(("!", "version ", ":")) and line.strip() != "end":
            try:
                terminal._run(line.strip())  # type: ignore[attr-defined]
            except SpectreError:
                continue  # merging shows what is wrong, and a saved file may hold anything
    return other.running_config


def items(text: str) -> "list[tuple[str, str]]":
    """Each line of a configuration, with the line it stands under."""
    out, above = [], ""
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith("!") or line.startswith("version ") or line.strip() == "end":
            continue
        if line[0] != " ":
            above = line.strip()
            out.append(("", above))
        else:
            out.append((above, line.strip()))
    return out


def replace(d: "CiscoDevice", text: str) -> int:
    """Turn the running configuration into this one. Returns how many lines had to change."""
    old, new = items(d.running_config), items(understood(d, text))
    count = len(set(old) ^ set(new))
    apply(d, old, new, careful=False)
    return count


def differences(old: str, new: str) -> str:
    """What "show archive config differences" says."""
    a, b = ([x for x in text.splitlines() if x.strip() and not x.startswith(("!", "version "))] for text in (old, new))
    out, above = [], ["", ""]

    def line(sign: str, text: str, side: int, rows: "list[str]", at: int) -> None:
        if text[0] == " ":  # say which section it belongs to
            head = next((rows[k] for k in range(at, -1, -1) if rows[k][0] != " "), "")
            if head and above[0] != head:
                above[0] = head
                out.append(f" {head}")
        else:
            above[0] = text
        out.append(sign + text)
    for what, a1, a2, b1, b2 in SequenceMatcher(None, a, b, False).get_opcodes():
        if what != "equal":
            for k in range(a1, a2):
                line("-", a[k], 0, a, k)
            for k in range(b1, b2):
                line("+", b[k], 1, b, k)
    return "!Contextual Config Diffs:\n" + ("\n".join(out) or "!No changes were found")


# --- looking ------------------------------------------------------------------------------------------------------
def _when(e: "Entry") -> datetime:
    return datetime.fromtimestamp(max(e.changed, 0), timezone.utc)


def _place(d: "CiscoDevice", name: str) -> "tuple[str, str]":
    """The disk of "flash:notes" and the folder on it."""
    if d.os == "eos" and name.startswith("/mnt/flash"):
        name = "flash:" + name[len("/mnt/flash"):]
    disk, colon, rest = name.partition(":")
    usual = "disk0" if d.kind == "firewall" else "flash"
    if not colon:
        disk, rest = usual, name
    if disk not in DISKS or d.os == "eos" and disk in ("nvram",):
        raise TerminalError(f"Error opening {name} (Invalid argument)" if colon else f"Error opening {disk}:/{rest} (No such file or directory)")
    return disk, posixpath.normpath(f"{DISKS[disk]}/{rest.strip('/')}")


def folder(d: "CiscoDevice", name: str = "") -> str:
    """ "dir" """
    disk, path = _place(d, name)
    try:
        rows = d.shelf.entries(path)
    except SpectreError:
        above, _, last = path.rpartition("/")
        rows = [e for e in d.shelf.entries(above) if e.name == last]
        if not rows:
            return f"%Error opening {disk}:/{path[len(DISKS[disk]) + 1:]} (No such file or directory)"
        path = above
    shown = f"{disk}:/{path[len(DISKS[disk]) + 1:]}"
    total = NVRAM_SIZE if disk == "nvram" else FLASH_SIZE
    free = total - sum(e.size for e in rows) if disk == "nvram" else FLASH_SIZE - used(d)
    if d.os == "eos":
        lines = [f"       {'drwx' if e.folder else '-rw-'}{e.size:>12}           {_when(e):%b} {_when(e).day:>2} {_when(e):%H:%M}  {e.name}" for e in rows]
        return "\n".join([f"Directory of {shown}", "", *(lines or ["No files in directory"]), "", f"{total} bytes total ({free} bytes free)"])
    lines = [f"{n:>5}  {'drw-' if e.folder else '-rw-'} {e.size:>11}  {_when(e):%b} {_when(e).day:>2} {_when(e):%Y %H:%M:%S} +00:00  {e.name}"
             for n, e in enumerate(rows, 1)]
    if d.kind == "firewall":
        lines = [f"{n:<6} {'drwx' if e.folder else '-rwx'}  {e.size:<11}  {_when(e):%H:%M:%S %b %d %Y}  {e.name}" for n, e in enumerate(rows, 1)]
    return "\n".join([f"Directory of {shown}", "", *(lines or ["No files in directory"]), "", "No space information available" if disk == "system" else
                      f"{total} bytes total ({free} bytes free)"])


def used(d: "CiscoDevice") -> int:
    return d.shelf.flash.used + sum(SIZES.get(d.os, 0) if data is None else len(data) for data in d.shelf.built_in().values())


def everywhere(d: "CiscoDevice") -> str:
    """ "dir all-filesystems" """
    return "\n\n".join(folder(d, f"{disk}:") for disk in ("system", "nvram", "flash"))


def file_systems(d: "CiscoDevice") -> str:
    free, usual = FLASH_SIZE - used(d), "disk0: flash:" if d.kind == "firewall" else "flash:"
    saved = len(d.saved_text) + 1 if d.startup_config is not None else 0
    rows: "list[tuple[Any, Any, str, str, str]]" = [("-", "-", "opaque", "rw", "system:"), (FLASH_SIZE, free, "disk" if d.kind == "firewall" else "flash", "rw", usual)]
    if d.os != "eos":
        rows.append((NVRAM_SIZE, NVRAM_SIZE - saved, "nvram", "rw", "nvram:"))
    rows += [("-", "-", "network", "rw", f"{way}:") for way in ("tftp", "scp", "sftp")]
    return "\n".join(["File Systems:", "", "       Size(b)       Free(b)      Type  Flags  Prefixes",
                      *(f"{'*' if kind in ('flash', 'disk') else ' '}{size:>13} {left:>13} {kind:>9} {flags:>6}   {names}"
                        for size, left, kind, flags, names in rows)])


def boot(d: "CiscoDevice") -> str:
    """ "show bootvar" and "show boot" """
    image = f"flash:/{IMAGES['asa' if d.kind == 'firewall' else d.os]}"
    if d.os == "eos":
        return f"Software image: {image}\nConsole speed: (not set)\nAboot password (encrypted): (not set)"
    if d.kind == "router":
        return (f"BOOT variable = {image};\nCONFIG_FILE variable =\nBOOTLDR variable does not exist\nConfiguration register is 0x2102")
    return (f"BOOT path-list      : {image}\nConfig file         : flash:/config.text\nPrivate Config file : flash:/private-config.text\n"
            "Enable Break        : yes\nManual Boot         : no")


def startup(d: "CiscoDevice") -> str:
    """ "show startup-config" says how much of the memory it takes."""
    if d.startup_config is None:
        return "startup-config is not present" if d.kind != "firewall" else "No Configuration"
    if d.kind == "firewall":
        when = datetime.fromtimestamp(d.saved_at, timezone.utc)
        return f": Saved\n: Written by enable_15 at {when:%H:%M:%S.000} UTC {when:%a %b} {when.day} {when.year}\n!\n{d.startup_config}"
    return f"Using {len(d.startup_config) + 1} out of {NVRAM_SIZE} bytes\n{d.startup_config}"


def archive(d: "CiscoDevice") -> str:
    a = d.archive
    if not a.path:
        return "Archive feature not enabled"
    rows = [f"{n:>4}        {name}" + " <- Most Recent" * (n == len(a.names)) for n, name in enumerate(a.names, 1)]
    return "\n".join([f"The maximum archive configurations allowed is {a.most}.", f"There are currently {len(a.names)} archive configurations saved.",
                      f"The next archive file will be named {a.name(a.last + 1)}", " Archive #  Name", *rows])


# --- commands -----------------------------------------------------------------------------------------------------------
def commands(t: "CiscoTerminal") -> "dict[str, list[Command]]":
    d = t.device
    shelf = d.shelf

    def read(name: str) -> str:
        try:
            return shelf.get(shelf.at(name)).decode("utf-8", "replace")
        except SpectreError:
            raise TerminalError(f"Error opening {name} (No such file or directory)") from None

    def change(name: str, sure: bool) -> "str | None":
        text = read(name)

        def go(answer: str = "y") -> str:
            if answer.strip().lower() not in ("y", "yes"):
                return "Aborting Rollback."
            replace(d, text)
            return "\nTotal number of passes: 1\nRollback Done\n"
        if sure:
            return go()
        t._ask("This will apply all necessary additions and deletions\nto replace the current running configuration with the\n"
               "contents of the specified configuration file, which is\nassumed to be a complete configuration, not a partial\n"
               "configuration. Enter Y if you are sure you want to proceed. ? [no]: ", go)
        return None

    def make(name: str) -> "str | None":
        disk, path = _place(d, name)
        if path in shelf.flash.folders:
            return f"%Error Creating dir {disk}:{path[6:]} (Can't create a file that exists)"

        def go(answer: str) -> str:
            at = _place(d, f"{disk}:{answer.strip()}")[1] if answer.strip() else path
            shelf.flash.folders_to(at)
            return f"Created dir {disk}:{at[6:]}"
        t._ask(f"Create directory filename [{path.rpartition('/')[2]}]? ", go)
        return None

    def drop(name: str, sure: bool = False) -> "str | None":
        disk, path = _place(d, name)
        short = path[len(DISKS[disk]) + 1:]

        def confirm(answer: str) -> str:
            if answer.strip().lower() not in ("", "y", "yes"):
                return ""
            try:
                shelf.delete(shelf.at(f"{disk}:{short}"))
            except SpectreError as exc:
                return f"%Error deleting {disk}:/{short} ({'Directory not empty' if 'not empty' in exc.message else 'No such file or directory'})"
            return ""
        if sure:
            return confirm("y")
        t._ask(f"Delete filename [{short}]? ", lambda _: t._ask(f"Delete {disk}:/{short}? [confirm]", confirm))
        return None

    def rename(old: str, new: str) -> "str | None":
        data = shelf.get(shelf.at(old))

        def go(answer: str) -> str:
            shelf.put(shelf.at(f"flash:{answer.strip()}" if answer.strip() else new), data)
            shelf.delete(shelf.at(old))
            return ""
        t._ask(f"Destination filename [{new.rpartition(':')[2]}]? ", go)
        return None

    def check(name: str) -> str:
        return f"verify /md5 ({name}) = {hashlib.md5(read(name).encode()).hexdigest()}"

    def compare(*names: str) -> str:
        known = [read(n) for n in names] or [read("startup-config" if d.startup_config is not None else "running-config")]
        return differences(known[0], known[1] if known[1:] else read("running-config"))

    def setting(name: str, value: Any) -> "Callable[[], None]":
        return lambda: setattr(d.archive, name, value)

    def path(name: str) -> "str | None":
        if not name.lower().startswith(("flash:", "flash0:", "bootflash:", "disk0:", "tftp:", "scp:", "sftp:")):
            return "% Invalid archive path"
        d.archive.path = name
        return None

    def now() -> str:
        try:
            d.archive.keep()
        except ConfigurationError as exc:
            return f"% {exc.message}"
        except FileError as exc:
            return f"%Error: {exc.message}"
        return ""
    ios = d.os == "ios" and d.kind != "firewall"
    enabled = [
        Command("dir", lambda: folder(d)), Command("dir <word>", lambda name: folder(d, name)),
        Command("dir all-filesystems", lambda: everywhere(d)), Command("show file systems", lambda: file_systems(d)),
        Command("show flash:", lambda: folder(d, "flash:")), Command("show flash", lambda: folder(d, "flash:")),
        Command("delete <word>", drop), Command("delete /force <word>", lambda name: drop(name, True)),
        Command("mkdir <word>", make), Command("rmdir <word>", drop), Command("rename <word> <word>", rename),
        Command("verify /md5 <word>", check), Command("pwd", lambda: "disk0:/" if d.kind == "firewall" else "flash:/"),
        Command("configure replace <word>", lambda name: change(name, False)), Command("configure replace <word> force", lambda name: change(name, True)),
        *([Command("show boot", lambda: boot(d)), Command("show bootvar", lambda: boot(d))] if d.kind != "firewall" else
          [Command("show disk0:", lambda: folder(d, "disk0:"))]),
    ]
    if ios:
        enabled += [Command("show archive", lambda: archive(d)), Command("archive config", now),
                    Command("show archive config differences", compare), Command("show archive config differences <word>", compare),
                    Command("show archive config differences <word> <word>", compare)]
    config = [Command("archive", lambda: t._go("archive")), Command("no archive", lambda: d.archive.__init__(d))] if ios else []  # type: ignore[misc]
    below = [
        Command("exit", lambda: t._go("config")), Command("end", lambda: t._go("exec")),
        Command("path <word>", path), Command("no path", setting("path", "")),
        Command("maximum <number>", lambda n: setattr(d.archive, "most", max(1, min(n, 14)))), Command("no maximum", setting("most", 10)),
        Command("write-memory", setting("on_save", True)), Command("no write-memory", setting("on_save", False)),
        Command("time-period <minutes>", d.archive.repeat), Command("no time-period", lambda: d.archive.repeat(0)),
    ]
    return {"exec": enabled, "config": config, "archive": below}


PROMPTS = {"archive": "(config-archive)#"}
