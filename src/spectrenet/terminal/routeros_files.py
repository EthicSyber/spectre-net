"""Files on a MikroTik: exports, backups, and starting over. The configuration itself is in a database and not among them."""
from __future__ import annotations

import posixpath
from datetime import datetime, timezone
from typing import TYPE_CHECKING

from ..errors import TerminalError

if TYPE_CHECKING:
    from .routeros import RouterOsTerminal, Token

MARK = b"\x88\xac\xa1\xb1 spectre-net backup\n"
KINDS = {".rsc": "script", ".backup": "backup", ".txt": ".txt file", ".npk": "package"}


def options(t: "RouterOsTerminal", rest: "list[Token]", known: "tuple[str, ...]") -> "dict[str, str]":
    out = {}
    for token in rest:
        name = token.name or known[0]
        if name not in known or name in out:
            raise t._unexpected(token)
        out[name] = token.value if token.name else token.text
    return out


def named(name: str, ending: str) -> str:
    return "/" + (name if name.endswith(ending) else name + ending).strip("/")


def write(t: "RouterOsTerminal", path: str, data: bytes) -> None:
    flash = t.device.shelf.flash
    flash.folders_to(posixpath.dirname(path))
    flash.put(path, data)


def show(t: "RouterOsTerminal") -> str:
    flash = t.device.shelf.flash
    paths = sorted([p for p in flash.folders if p != "/"] + list(flash.data))
    if not paths:
        return ""
    rows = [("#", "NAME", "TYPE", "SIZE", "LAST-MODIFIED")]
    for n, path in enumerate(paths):
        size, kind = len(flash.data.get(path, b"")), KINDS.get(posixpath.splitext(path)[1], "file")
        rows.append((str(n), path[1:], "directory" if path in flash.folders else kind, "" if path in flash.folders else
                     f"{size / 1024:.1f}KiB" if size >= 1024 else str(size),
                     f"{datetime.fromtimestamp(flash.facts_of(path).changed, timezone.utc):%Y-%m-%d %H:%M:%S}"))
    wide = [max(len(r[c]) for r in rows) for c in range(5)]
    return "\n".join(["Columns: NAME, TYPE, SIZE, LAST-MODIFIED", *("  ".join(x.ljust(w) for x, w in zip(row, wide, strict=True)).rstrip() for row in rows)])


def chosen(t: "RouterOsTerminal", rest: "list[Token]") -> "list[str]":
    flash = t.device.shelf.flash
    paths = sorted([p for p in flash.folders if p != "/"] + list(flash.data))
    out = []
    for token in rest:
        if token.found is not None:
            wanted = [x for x in token.found if x.name == "name"]
            out += [p for p in paths if all((x.value in p if x.sign == "~" else p[1:] == x.value) for x in wanted)]
            continue
        for name in (token.value if token.name else token.text).split(","):
            path = paths[int(name)] if name.isdigit() and int(name) < len(paths) else "/" + name.strip("/")
            if path not in paths:
                raise TerminalError("no such item")
            out.append(path)
    return out


def contents(t: "RouterOsTerminal", name: str) -> str:
    """ :put [/file get NAME contents] """
    path = "/" + name.strip("/")
    if path not in t.device.shelf.flash.data:
        raise TerminalError("no such item")
    return t.device.shelf.flash.data[path].decode("utf-8", "replace").rstrip("\n")


def _again(t: "RouterOsTerminal", text: str) -> None:
    t.device.start_over(text)
    if not t.line.remote:
        t.device.clock.run(until=lambda: t.device.powered)
        t._started_again()


def do(t: "RouterOsTerminal", path: str, word: str, rest: "list[Token]") -> "str | None":
    d = t.device
    flash = d.shelf.flash
    if path == "/file":
        if word == "print":
            return show(t)
        for p in chosen(t, rest):
            flash.delete(p)
        return None
    if word == "import":
        given = options(t, rest, ("file-name", "verbose"))
        name = "/" + given.get("file-name", "").strip("/")
        if name not in flash.data:
            raise TerminalError("cannot open import file" if given else "missing value(s) of argument(s) file-name")
        here = t.path
        try:
            t.configure(flash.data[name].decode("utf-8", "replace"))
        finally:
            t.path = here
        return "\nScript file loaded and executed successfully"
    if path == "/system/backup":
        given = options(t, rest, ("name", "password", "encryption", "dont-encrypt"))
        if word == "save":
            usual = f"{d.hostname}-{d.wall.date():%Y%m%d-%H%M}"
            write(t, named(given.get("name", usual), ".backup"), MARK + t.front.text().encode())
            return "Saving system configuration\nConfiguration backup saved"
        name = named(given.get("name", ""), ".backup")
        if name not in flash.data:
            raise TerminalError("backup file not found" if "name" in given else "missing value(s) of argument(s) name")
        data = flash.data[name]
        if not data.startswith(MARK):
            raise TerminalError("not a backup file")

        def restore(word: str) -> str:
            if word.strip().lower() not in ("y", "yes"):
                return ""
            _again(t, data[len(MARK):].decode())
            return "Restoring system configuration\nSystem configuration restored, rebooting now"
        t._ask("Restore and reboot? [y/N]: ", restore)
        return None
    given = options(t, rest, ("no-defaults", "run-after-reset", "keep-users", "skip-backup"))  # /system/reset-configuration
    later = given.get("run-after-reset", "")
    if later and "/" + later.strip("/") not in flash.data:
        raise TerminalError("no such file")

    def reset(word: str) -> str:
        if word.strip().lower() not in ("y", "yes"):
            return ""
        if given.get("skip-backup") != "yes":
            write(t, "/auto-before-reset.backup", MARK + t.front.text().encode())
        _again(t, contents(t, later) if later else "")
        return "system configuration will be reset"
    t._ask("Dangerous! Reset anyway? [y/N]: ", reset)
    return None


def export(t: "RouterOsTerminal", path: str, rest: "list[Token]") -> str:
    to = next((x.value for x in rest if x.name == "file"), None)
    text = t.front.export(path, any(x.text == "show-sensitive" for x in rest))
    if to is None:
        return text
    write(t, named(to, ".rsc"), (text + "\n").encode())
    return ""


__all__ = ["contents", "do", "export"]
