"""The ways in which ``aws`` shows an answer: JSON, text with tabs, a table, and YAML."""
from __future__ import annotations

import json
import re
from typing import Any, Iterator

FORMATS = ("json", "text", "table", "yaml", "yaml-stream")
WIDTH = 80  # a table that is wider shows every row on lines of its own


def show(data: Any, how: str, title: str) -> str:
    if how == "text":
        return "\n".join(_rows(data, None, None))
    if how == "table":
        return table(data, title)
    if how.startswith("yaml"):
        text = "\n".join(_yaml(data, 0))
        return "- " + text.replace("\n", "\n  ") if how == "yaml-stream" else text
    return json.dumps(data, indent=4, ensure_ascii=False)


def _simple(value: Any) -> bool:
    return not isinstance(value, (dict, list))


# --- text ----------------------------------------------------------------------------------------------------
def _rows(value: Any, name: "str | None", fields: "list[str] | None") -> "Iterator[str]":
    """Every thing is a line: its kind, and its simple values in the order of their names."""
    if isinstance(value, dict):
        names = fields if fields is not None else sorted(k for k, v in value.items() if _simple(v))
        cells = [str(value.get(n, "")) for n in names]
        if cells:
            yield "\t".join(([name.upper()] if name else []) + cells)
        for key in sorted(k for k, v in value.items() if not _simple(v) and k not in names):
            yield from _rows(value[key], key, None)
    elif isinstance(value, list):
        if any(isinstance(v, dict) for v in value):
            shared = sorted({k for v in value if isinstance(v, dict) for k, x in v.items() if _simple(x)})
            for v in value:
                yield from _rows(v, name, shared)
        elif value:
            simple = [str(v) for v in value if _simple(v)]
            if simple and name:
                yield from (f"{name.upper()}\t{v}" for v in simple)
            elif simple:
                yield "\t".join(simple)
            for v in value:
                if not _simple(v):
                    yield from _rows(v, name, None)
    else:
        yield str(value)


# --- tables ------------------------------------------------------------------------------------------------------
class _Part:
    """One box of a table. Those that belong to something are further in."""

    def __init__(self, title: str, deep: int) -> None:
        self.title, self.deep = title, deep
        self.head: "list[str]" = []
        self.rows: "list[list[str]]" = []

    @property
    def longest(self) -> "list[int]":
        every = [self.head] * bool(self.head) + self.rows
        return [max(len(r[n]) for r in every if n < len(r)) for n in range(max((len(r) for r in every), default=0))]

    @property
    def width(self) -> int:
        return max(len(self.title) + 2, sum(w + 4 for w in self.longest) + 2) + 2 * self.deep

    def share(self, room: int) -> "list[int]":
        """Spread the columns over the whole width. What is left over or missing goes to the last and first ones."""
        wanted = [w + 4 for w in self.longest]
        out = [round(w * (room / sum(wanted))) for w in wanted]
        while sum(out) != room:
            much = sum(out) > room
            for n in range(len(out)) if much else reversed(range(len(out))):
                out[n] += -1 if much else 1
                if sum(out) == room:
                    break
        return out

    def lines(self, whole: int) -> "Iterator[str]":
        room = whole - 2 * self.deep
        edge = "|" * self.deep
        if self.title:
            yield edge + "|" + _middle(self.title, room) + "|" + edge
            if not self.head and not self.rows:
                yield edge + "+" + "-" * (room - 2) + "+" + edge
        if not self.longest:
            return
        widths = self.share(room)
        line = edge + "+" + "+".join("-" * (w - 1 - (n == 0)) for n, w in enumerate(widths)) + "+" + edge
        if self.head:
            yield line
            yield edge + "|" + "|".join(_middle(h, w, n == 0) for n, (h, w) in enumerate(zip(self.head, widths))) + "|" + edge
        if self.rows:
            yield line
            for row in self.rows:
                yield edge + "|" + "|".join(("  " * (len(c) + 2 <= w - 1 - (n == 0)) + c).ljust(w - 1 - (n == 0)) for n, (c, w) in enumerate(zip(row, widths))) + "|" + edge
            yield line


def _middle(text: str, width: int, both: bool = True) -> str:
    """In the middle of a cell, without its edges. ``width`` has them in it: the first cell of a line has two."""
    left = max(0, width // 2 - len(text) // 2 - 1)
    return (" " * left + text).ljust(width - 1 - both)


def table(data: Any, title: str) -> str:
    parts: "list[_Part]" = []

    def cells(row: "list[Any]") -> "list[str]":
        return [str(v) for v in row]

    def build(name: "str | None", value: Any, deep: int) -> None:
        if not value:
            return
        if name is not None:
            parts.append(_Part(name, deep))
        if isinstance(value, dict):
            simple, more = sorted(k for k, v in value.items() if _simple(v)), sorted(k for k, v in value.items() if not _simple(v))
            if len(simple) == 1:
                parts[-1].rows.append([simple[0], str(value[simple[0]])])
            elif simple:
                parts[-1].head = simple
                parts[-1].rows.append(cells([value[k] for k in simple]))
            for k in more:
                build(k, value[k], deep + 1)
        elif isinstance(value, list) and isinstance(value[0], dict):
            simple = sorted({k for v in value for k, x in v.items() if _simple(x)})
            more = sorted({k for v in value for k, x in v.items() if not _simple(x)})
            parts[-1].head = simple
            for number, one in enumerate(value):
                if number and more:
                    parts.append(_Part(name or "", deep))
                    parts[-1].head = simple
                parts[-1].rows.append(cells([one.get(k, "") for k in simple]))
                for k in more:
                    if k in one:
                        build(k, one[k], deep + 1)
        elif isinstance(value, list):
            for one in value:
                if _simple(one):
                    parts[-1].rows.append([str(one)])
                elif all(_simple(x) for x in one):
                    parts[-1].rows.append(cells(one))
                else:
                    build(None, one, deep)
    build(title, data, 0)
    if not parts:
        return ""
    if max(p.width for p in parts) > WIDTH:
        for part in parts:
            if part.head and len(part.rows) == 1:
                part.rows = [[h, c] for row in part.rows for h, c in zip(part.head, row)]
                part.head = []
    whole = max(p.width for p in parts)
    return "\n".join(["-" * whole, *(line for p in parts for line in p.lines(whole))])


# --- YAML ------------------------------------------------------------------------------------------------------------
def _scalar(value: Any) -> str:
    if value is None or isinstance(value, bool):
        return {None: "null", True: "true", False: "false"}[value]
    if not isinstance(value, str):
        return str(value)
    plain = re.fullmatch(r"[A-Za-z0-9_./(*\\][^#\n]*", value) and not value.endswith((" ", ":")) and ": " not in value and not re.fullmatch(
        r"(?i)[-+]?[\d_.,:]+(e[-+]?\d+)?|0x[\da-f]+|true|false|null|yes|no|on|off|~|\d{4}-\d\d?-\d\d?([Tt ].*)?", value) and value[0] != "*"
    if plain:
        return value
    return "'" + value.replace("'", "''") + "'" if "\n" not in value else json.dumps(value)


def _yaml(value: Any, deep: int) -> "Iterator[str]":
    pad = "  " * deep
    if isinstance(value, dict) and value:
        for k, v in sorted(value.items()):
            if _simple(v) or not v:
                yield f"{pad}{k}: {_scalar(v) if _simple(v) else '[]' if isinstance(v, list) else '{}'}"
            else:
                yield f"{pad}{k}:"
                yield from _yaml(v, deep + (1 if isinstance(v, dict) else 0))
    elif isinstance(value, list) and value:
        for v in value:
            if _simple(v) or not v:
                yield f"{pad}- {_scalar(v) if _simple(v) else '[]' if isinstance(v, list) else '{}'}"
            else:
                first, *rest = _yaml(v, deep + 1)
                yield f"{pad}- {first.lstrip()}"
                yield from rest
    else:
        yield pad + (_scalar(value) if _simple(value) else "[]" if isinstance(value, list) else "{}")


__all__ = ["FORMATS", "show", "table"]
