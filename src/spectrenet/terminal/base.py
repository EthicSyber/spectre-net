"""What every terminal shares. Terminals return text; they never print."""
from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any

from ..errors import SpectreError
from ..names import Names

if TYPE_CHECKING:
    from ..devices import Device


class Terminal:
    def __init__(self, device: "Device") -> None:
        self.device = device
        self.history: list[str] = []
        self.closed = False
        self._typed = ""  # the line as it was typed, for the history

    @property
    def prompt(self) -> str:
        raise NotImplementedError

    def execute(self, line: str) -> str:
        """Run one line and return its output. Bad input returns an error message, as on a real device."""
        self._typed = line
        names = self.names
        if not names:
            return self._execute(line)
        prompt, (real, used) = self.prompt, self._read(names, line)
        out = self._execute(real)
        if line.rstrip().endswith("?"):
            out = self._offer(names, line.rstrip()[:-1], out)
        elif used:
            out = _echo(out, line, real, used, len(prompt.rpartition("\n")[2]))
        return names.printed(out)

    def _execute(self, line: str) -> str:
        """The same, in the usual words."""
        raise NotImplementedError

    # --- a world with other names (see names.py) ---------------------------
    @property
    def names(self) -> Names:
        return self.device.network.names if self.device.network else Names()

    def _read(self, names: Names, line: str) -> "tuple[str, tuple[str, str, int] | None]":
        return names._read(line)

    def _help(self, text: Any) -> str:
        """What could come next, a line for each."""
        return ""

    def _listed(self, text: str) -> list[str]:
        try:
            return [row.split()[0] for row in self._help(text).splitlines() if row.split()]
        except SpectreError:
            return []

    def _offer(self, names: Names, text: str, out: str) -> str:
        """Put the new commands in what "?" shows, where they could be typed next."""
        before = text.split()
        last = before.pop().lower() if before and not text.endswith(" ") else ""
        rows = [] if out.startswith("% Unrecognized") or out == "No valid completions" else out.splitlines()
        margin = "" if rows and not any(r.startswith("  ") for r in rows) else "  "
        for old, new in names.commands.items():
            usual, words, at = old.split(), new.split(), len(before)
            if at >= len(words) or not words[at].lower().startswith(last) \
                    or not all(w.lower() == b.lower() or w.lower() == u and u.startswith(b.lower())
                               for w, b, u in zip(words, before, [*usual, *words])) \
                    or usual[-1].lstrip("/") not in self._listed(old):
                continue
            row = margin + words[at]
            same = [n for n, r in enumerate(rows) if r.split()[:1] == usual[at:at + 1]]
            if same and len(usual) == at + 1 and all(u.startswith(b.lower()) for u, b in zip(usual, before)):
                rows[same[0]] = row
            elif row not in rows:
                end = [n for n, r in enumerate(rows) if r.strip() == "<cr>"]
                rows.insert(end[0] if end else len(rows), row)
        return "\n".join(rows) or out

    def run(self, script: str) -> str:
        """Run several lines and return a transcript with prompts."""
        out = []
        for line in script.strip().splitlines():
            prompt = self.prompt
            result = self.execute(line.strip())
            out.append(f"{prompt}{line.strip()}" + (f"\n{result}" if result else ""))
        return "\n".join(out)


def _echo(out: str, line: str, real: str, used: "tuple[str, str, int]", indent: int) -> str:
    """Errors quote the command and point into it. Make them do that with the line that was typed."""
    usual, new, start = used
    longer, more = len(new) - len(usual), len(new.split()) - len(usual.split())

    def column(at: int) -> int:
        return at + longer if at >= start + len(usual) else min(at, start)

    out = out.replace(f'"{real}"', f'"{line}"')
    out = re.sub(rf"^{re.escape(usual)}(?=: )", lambda _: new, out, flags=re.M)
    out = re.sub(r"^( *)\^$", lambda m: " " * (indent + column(len(m[1]) - indent)) + "^", out, count=1, flags=re.M)
    out = re.sub(r"\(line 1 column (\d+)\)", lambda m: f"(line 1 column {column(int(m[1]))})", out)

    def token(m: "re.Match[str]") -> str:
        n, first = int(m[1]), len(line[:start].split())
        if n < first or n >= first + len(usual.split()):
            return f"(at token {n + more if n >= first else n}: '{m[2]}')"
        n = min(n - first, len(new.split()) - 1)
        return f"(at token {n + first}: '{new.split()[n]}')"

    return re.sub(r"\(at token (\d+): '(.*?)'\)", token, out)


def table(rows: list[tuple[Any, ...]], widths: tuple[int, ...]) -> str:
    """Left-aligned columns. The last one is not padded."""
    return "\n".join("".join(f"{cell!s:<{w}}" for cell, w in zip(row, widths, strict=True)).rstrip()
                     for row in rows)
