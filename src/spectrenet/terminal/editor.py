"""A small editor for a command line that only knows lines. The names are nano, vi and notepad. What it looks like is our own.

Everything typed goes in front of the current place. Lines that start with a dot do something else, as in old line editors.
"""
from __future__ import annotations

import re
from typing import TYPE_CHECKING, Callable

from ..errors import SpectreError, TerminalError

if TYPE_CHECKING:
    from .host import HostTerminal

HELP = {
    "nano": "Type lines to add them at the end. .N TEXT replaces line N, .iN TEXT puts one before it, .dN or .dN,M deletes, .p shows,\n"
            "^O saves, ^X saves and leaves, .q leaves without saving.",
    "vi": ":N TEXT replaces line N, :Ni TEXT puts one before it, :a TEXT adds one, :Nd or :N,Md deletes, :%s/OLD/NEW/g swaps, :p shows,\n"
          ":w saves, :wq saves and leaves, :q! leaves without saving.",
    "notepad": "Type lines to add them at the end. .N TEXT replaces line N, .iN TEXT puts one before it, .dN deletes, .p shows,\n"
               ".s saves, .x saves and leaves, .q leaves without saving.",
}


def edit(t: "HostTerminal", program: str, args: "list[str]", text: "str | None" = None, save: "Callable[[str], str] | None" = None) -> str:
    """Open a file, or some text with a place to put it."""
    names = [a for a in args if not a.startswith(("-", "+"))]
    if text is None and len(names) != 1:
        raise TerminalError(f"use: {program} FILE")
    name, disk, who = names[0] if names else "", t.disk, t.account
    new = False
    if text is None:
        try:
            if disk.is_folder(name):
                raise TerminalError(f"\"{name}\" is a directory")
            text = disk.read(name)
        except SpectreError as exc:
            if "No such file" not in exc.message:
                raise TerminalError(f"Error reading {exc.message}") from None
            text, new = "", True
    lines, changed = text.splitlines(), [False]
    ending = "\r\n" if t.windows else "\n"

    def show(first: int = 1, last: "int | None" = None) -> str:
        wide = len(str(len(lines)))
        return "\n".join(f"{n:>{wide}}  {line}" for n, line in enumerate(lines, 1) if first <= n <= (last or len(lines)))

    def write() -> str:
        whole = "".join(line + ending for line in lines)
        if save:
            out = save(whole)
        else:
            with t.acting(who):
                disk.write_bytes(name, whole.encode())
            out = f"[ Wrote {len(lines)} line{'s' * (len(lines) != 1)} ]" if program != "vi" else f'"{name}" {len(lines)}L, {len(whole.encode())}B written'
        changed[0] = False
        return out

    def more(said: str = "") -> str:
        t._ask(f"{program} {name}> ".replace("  ", " ") if name else f"{program}> ", took, raw=True)
        return said

    def took(line: str) -> str:
        try:
            return step(line)
        except SpectreError as exc:
            return more(f"[ Error writing {exc.message} ]")
        except re.error:
            return more("[ That is not a pattern ]")

    def spot(number: str) -> int:
        n = len(lines) if number == "$" else int(number)
        if not 1 <= n <= len(lines):
            raise TerminalError(f"there is no line {number}")
        return n - 1

    def step(line: str) -> str:
        word = line.strip()
        mark = ":" if program == "vi" else "."
        if word in ("^O", "\x0f", ".s", ":w", ":w!"):
            return more(write())
        if word in ("^X", "\x18", ".x", ":wq", ":x", ":wq!", "ZZ"):
            return write() if changed[0] or new or save else ""
        if word in (".q", ":q!") or word == ":q" and not changed[0]:
            return ""
        if word == ":q":
            return more("E37: No write since last change (add ! to override)")
        body = word[1:] if word.startswith(mark) else None
        if body is None:
            if program == "vi":
                return more("Type :a TEXT to add a line, or :wq to save and leave") if word else more()
            lines.append(line)
            changed[0] = True
            return more()
        if body.startswith(mark):  # twice for a line that begins with it
            lines.append(line.replace(mark, "", 1))
            changed[0] = True
            return more()
        if body in ("p", "") or body == "%p":
            return more(show())
        if body in ("h", "help"):
            return more(HELP[program])
        swap = re.fullmatch(r"(?:%|(\d+|\$)(?:,(\d+|\$))?)?s(.)(.*?)(?<!\\)\3(.*?)(?<!\\)\3(g?i?)", body)
        gone = re.fullmatch(r"(?:d(\d+|\$)(?:,(\d+|\$))?|(\d+|\$)(?:,(\d+|\$))?d)", body)
        add = re.fullmatch(r"(?:i(\d+)|(\d+)i)(?: (.*))?", body)
        put = re.fullmatch(r"(\d+|\$)(?: (.*))?", body)
        end = re.fullmatch(r"a(?: (.*))?", body)
        if swap:
            first = spot(swap[1]) if swap[1] else 0
            last = spot(swap[2]) if swap[2] else first if swap[1] else len(lines) - 1
            hits = 0
            for n in range(first, last + 1):
                lines[n], count = re.subn(swap[4], swap[5].replace("\\" + swap[3], swap[3]), lines[n], 0 if "g" in swap[6] else 1,
                                          re.I if "i" in swap[6] else 0)
                hits += count
            changed[0] |= bool(hits)
            return more(f"{hits} substitution{'s' * (hits != 1)}" if hits else f"E486: Pattern not found: {swap[4]}")
        if gone:
            first = spot(gone[1] or gone[3])
            last = spot(gone[2] or gone[4]) if gone[2] or gone[4] else first
            del lines[first:last + 1]
        elif add:
            lines.insert(min(max(int(add[1] or add[2]) - 1, 0), len(lines)), add[3] or "")
        elif put and put[2] is None:
            return more(show(spot(put[1]) + 1, spot(put[1]) + 1))
        elif put:
            lines[spot(put[1])] = put[2]
        elif end:
            lines.append(end[1] or "")
        else:
            return more(f"[ Unknown command. {mark}h shows them ]")
        changed[0] = True
        return more()

    head = f"[ New file: {name} ]" if new else f"[ {name + ': ' if name else ''}{len(lines)} line{'s' * (len(lines) != 1)} ]"
    return more("\n".join(filter(None, [head, show(), HELP[program]])))


__all__ = ["edit"]
