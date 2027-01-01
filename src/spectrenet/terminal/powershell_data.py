"""PowerShell's tables and JSON: Import-Csv, Export-Csv, ConvertTo-Json and the like."""
from __future__ import annotations

import csv
import io
import json
from typing import Any


def _rows(text: str, mark: str, names: "list[str]") -> "list[Any]":
    from .powershell import Item
    lines = [x for x in text.splitlines() if x.strip() and not x.startswith("#TYPE")]
    cells = list(csv.reader(lines, delimiter=mark))
    head = names or (cells.pop(0) if cells else [])
    return [Item("Custom", {name: row[n] if n < len(row) else None for n, name in enumerate(head)}) for row in cells]


def _csv(values: "list[Any]", mark: str, typed: bool) -> "list[str]":
    from .powershell import Item, show
    names = [k for k in values[0] if not k.startswith("_")] if values and isinstance(values[0], Item) else ["Length"]
    out = io.StringIO()
    write = csv.writer(out, delimiter=mark, quoting=csv.QUOTE_ALL, lineterminator="\n")
    write.writerow(names)
    for value in values:
        found = [value.find(n) if isinstance(value, Item) else len(show(value)) for n in names]
        write.writerow(["" if x is None or type(x) is object else show(x) for x in found])
    return ["#TYPE System.Management.Automation.PSCustomObject"] * typed + out.getvalue().splitlines()


def _json(value: Any, at: int, short: bool, deep: int) -> str:
    from .powershell import show
    if isinstance(value, (bool, int, float)) or value is None:
        return json.dumps(value)
    if isinstance(value, (dict, list, tuple)) and deep < 0:
        return json.dumps(show(value))
    pad = "" if short else " " * (at + 4)
    line = "" if short else "\n"
    if isinstance(value, dict):
        gap = ":" if short else ":  "
        parts = [f"{pad}{json.dumps(str(k))}{gap}" + _json(v, at + 4 + len(json.dumps(str(k))) + len(gap), short, deep - 1)
                 for k, v in value.items() if not str(k).startswith("_")]
        ends = "{}"
    elif isinstance(value, (list, tuple)):
        parts, ends = [pad + _json(v, at + 4, short, deep - 1) for v in value], "[]"
    else:
        return json.dumps(show(value))
    return ends[0] + line + ("," + line).join(parts) + line + ("" if short else " " * at) + ends[1]


class DataCommands:
    """What PowerShell has on top of files and text."""

    disk: Any
    _paths: Any

    @staticmethod
    def _mark(o: Any) -> str:
        from .powershell import show
        return show(o.get("delimiter", ",")).replace("`t", "\t")

    def _do_Import_Csv(self, o: Any, rest: Any, values: Any) -> Any:
        from .powershell import flat
        return [row for name in self._paths(o, rest[:1], values) for row in _rows(self.disk.read(name), self._mark(o), list(map(str, flat(o.get("header", [])))))]

    def _do_ConvertFrom_Csv(self, o: Any, rest: Any, values: Any) -> Any:
        from .powershell import flat, show
        return _rows("\n".join(show(v) for v in flat(rest or values)), self._mark(o), list(map(str, flat(o.get("header", [])))))

    def _do_ConvertTo_Csv(self, o: Any, rest: Any, values: Any) -> Any:
        from .powershell import flat
        return _csv(flat(rest or values), self._mark(o), "notypeinformation" not in o)

    def _do_Export_Csv(self, o: Any, rest: Any, values: Any) -> Any:
        from .powershell import flat, show
        lines = _csv(flat(values), self._mark(o), "notypeinformation" not in o)
        name = show(o.get("path", rest[0] if rest else ""))
        if "append" in o and self.disk.exists(name):
            lines = lines[1 + ("notypeinformation" not in o):]
        self.disk.write(name, "".join(x + "\r\n" for x in lines), "append" in o)

    def _do_ConvertTo_Json(self, o: Any, rest: Any, values: Any) -> Any:
        from .powershell import flat
        given = flat(rest or values)
        return _json(given[0] if len(given) == 1 else given, 0, "compress" in o, int(o.get("depth", 2)))

    def _do_ConvertFrom_Json(self, o: Any, rest: Any, values: Any) -> Any:
        from .powershell import Item, PsError, flat, show

        def made(value: Any) -> Any:
            return Item("Custom", {k: made(v) for k, v in value.items()}) if isinstance(value, dict) else \
                [made(v) for v in value] if isinstance(value, list) else value
        try:
            return made(json.loads("\n".join(show(v) for v in flat(rest or values))))
        except ValueError as exc:
            raise PsError(f"ConvertFrom-Json : Invalid JSON primitive: {exc}.") from None


__all__ = ["DataCommands"]
