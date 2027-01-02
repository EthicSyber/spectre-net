"""PowerShell, small: objects that go through pipes, variables, conditions, and the cmdlets for files, programs, services,
accounts and the network. Programs such as ping and ipconfig work here as in the command prompt.

The words in its answers were written from what is known about Windows, and not compared with the real one.
"""
from __future__ import annotations

import fnmatch
import posixpath
import re
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Callable, Iterator

from .powershell_data import DataCommands
from .powershell_dns import DnsCommands
from .powershell_vms import VmCommands
from .. import layout
from ..addresses import is_any, to_any, to_any_network
from ..files import claimed
from ..errors import NameNotFoundError, SpectreError, TerminalError
from ..virtual import Tap
from .shell import Exact, Io

if TYPE_CHECKING:
    from .cmd import Cmd

ALIASES = {
    "ls": "Get-ChildItem", "dir": "Get-ChildItem", "gci": "Get-ChildItem", "cd": "Set-Location", "chdir": "Set-Location", "sl": "Set-Location", "pwd": "Get-Location",
    "gl": "Get-Location", "cat": "Get-Content", "type": "Get-Content", "gc": "Get-Content", "cp": "Copy-Item", "copy": "Copy-Item", "cpi": "Copy-Item",
    "mv": "Move-Item", "move": "Move-Item", "mi": "Move-Item", "rm": "Remove-Item", "del": "Remove-Item", "rmdir": "Remove-Item", "rd": "Remove-Item",
    "erase": "Remove-Item", "ri": "Remove-Item", "ren": "Rename-Item", "rni": "Rename-Item", "md": "mkdir", "ni": "New-Item", "echo": "Write-Output",
    "write": "Write-Output", "ps": "Get-Process", "gps": "Get-Process", "kill": "Stop-Process", "spps": "Stop-Process", "gsv": "Get-Service", "sasv": "Start-Service",
    "spsv": "Stop-Service", "where": "Where-Object", "?": "Where-Object", "foreach": "ForEach-Object", "%": "ForEach-Object", "select": "Select-Object",
    "sort": "Sort-Object", "measure": "Measure-Object", "group": "Group-Object", "ft": "Format-Table", "fl": "Format-List", "sls": "Select-String",
    "clear": "Clear-Host", "cls": "Clear-Host", "h": "Get-History", "history": "Get-History", "sleep": "Start-Sleep", "iwr": "Invoke-WebRequest",
    "gcm": "Get-Command", "help": "Get-Help", "man": "Get-Help", "gm": "Get-Member", "gip": "Get-NetIPConfiguration", "tnc": "Test-NetConnection",
    "oh": "Out-Host", "sc": "Set-Content", "tee": "Tee-Object", "gi": "Get-Item", "set": "Set-Variable", "gv": "Get-Variable", "rvpa": "Resolve-Path",
}
SWITCHES = {"recurse", "force", "file", "directory", "hidden", "name", "descending", "unique", "autosize", "append", "nonewline", "wrap", "passthru", "raw", "whatif",
            "detailed", "includeusername", "confirm", "sum", "average", "maximum", "minimum", "line", "word", "character", "quiet", "simplematch", "casesensitive",
            "usebasicparsing", "asplaintext", "allmatches", "all", "nopassword", "listenonly", "notmatch", "restart", "ignorecase", "noemphasis", "cached", "examples",
            "wait", "computerinfo", "last_", "asstring", "reset", "notypeinformation", "nti", "compress", "online", "norestart", "dynamic",
            "fixed", "differencing", "turnoff", "save", "novhd", "managementos", "nocheck", "includeallchildsnapshots", "includeallsubfeature", "includemanagementtools"}
MISSING = object()


class Item(dict):  # type: ignore[type-arg]
    """One object. ``kind`` says how it is shown, and names are found in any letters."""

    def __init__(self, kind: str, values: "dict[str, Any]", text: "str | None" = None) -> None:
        super().__init__(values)
        self.kind, self.text = kind, text

    def find(self, name: str) -> Any:
        if name in self:
            return self[name]
        return next((v for k, v in self.items() if k.lower() == name.lower()), MISSING)

    def spelled(self, name: str) -> str:
        return next((k for k in self if k.lower() == name.lower()), name)


class Block:
    """{ some code }"""

    def __init__(self, text: str) -> None:
        self.text = text


class PsError(TerminalError):
    """What PowerShell says when a command did not work."""
    code = "terminal.powershell"


class _Leave(Exception):
    def __init__(self, kind: str) -> None:
        super().__init__(kind)
        self.kind = kind


TOKEN = re.compile(r"""\s*(?:
    (?P<here>@"\n.*?\n"@|@'\n.*?\n'@) | (?P<text>"(?:`.|""|[^"`])*") | (?P<plain>'(?:''|[^'])*')
    | (?P<number>0x[0-9a-fA-F]+|\d+(?:\.\d+)?(?:[kKmMgGtT][bB])?(?![\w\-:\\/]|\.(?!\.)))
    | (?P<variable>\$(?:\{[^}]+\}|(?:env|global|script|local):\w+|[A-Za-z_]\w*|[?_$]))
    | (?P<type>\[[A-Za-z][\w.]*(?:\[\])?\](?=::|\s*[$"'(\d@]))
    | (?P<op>-(?:eq|ne|gt|ge|lt|le|like|notlike|match|notmatch|contains|notcontains|in|notin|and|or|not|replace|split|join|is|f|ceq|cne|clike|cmatch|ieq)\b)
    | (?P<mark>@\(|@\{|\$\(|\+=|-=|\+\+|--|\.\.|::|[-+*/%=(){}\[\],;.!|&])
    )""", re.X | re.S | re.I)


def number_of(text: str) -> Any:
    if text.lower().startswith("0x"):
        return int(text, 16)
    found = re.fullmatch(r"(\d+(?:\.\d+)?)([kmgt]b)?", text, re.I)
    value = float(found[1]) if "." in text else int(found[1])  # type: ignore[index]
    return value * 1024 ** " kmgt".index(found[2][0].lower()) if found and found[2] else value


def show(value: Any) -> str:
    """One value as text, as in a string or a table."""
    if value is None or value is MISSING:
        return ""
    if isinstance(value, bool):
        return str(value)
    if isinstance(value, float):
        return f"{value:.15g}"
    if isinstance(value, datetime):
        return f"{value.month}/{value.day}/{value.year} {value.hour % 12 or 12}:{value:%M:%S %p}"
    if isinstance(value, list):
        return " ".join(map(show, value))
    if isinstance(value, Item):
        return value.text if value.text is not None else "@{" + "; ".join(f"{k}={show(v)}" for k, v in value.items()) + "}"
    return str(value)


def true(value: Any) -> bool:
    if isinstance(value, list):
        return bool(value) and (len(value) > 1 or true(value[0]))
    return value is not None and value is not MISSING and value is not False and value != 0 and value != ""


def flat(value: Any) -> "list[Any]":
    return [] if value is None or value is MISSING else list(value) if isinstance(value, list) else [value]


class PowerShell(DataCommands, DnsCommands, VmCommands):
    def __init__(self, cmd: "Cmd") -> None:
        self.cmd, self.t, self.d, self.disk = cmd, cmd.t, cmd.d, cmd.disk
        self.variables: "dict[str, Any]" = {}
        self.functions: "dict[str, tuple[list[str], str]]" = {}
        self.policy = "RemoteSigned" if "ExecutionPolicy" in cmd.d.system.variables else "Restricted"
        self.good = True
        self._io = Io()
        self._turns = 0
        self.table = {name[4:].replace("_", "-").lower(): (name, getattr(self, name)) for name in dir(self) if name.startswith("_do_")}

    @property
    def s(self) -> Any:
        return self.d.system

    def spelled(self, name: str) -> str:
        """Get-ChildItem, in the letters it is written with."""
        found = self.table.get(name.lower())
        return found[0][4:].replace("_", "-") if found else name

    # --- running ------------------------------------------------------------------------------------
    def run(self, text: str, io: Io) -> None:
        kept, self._io, self._turns = self._io, io, 0
        try:
            self._show(list(self._statements(text)), io)
        except _Leave as jump:
            if jump.kind == "exit":
                self.t._exit([])
        finally:
            self._io = kept

    def file(self, name: str, args: "list[str]", io: Io, bypass: bool = False) -> None:
        """Run a .ps1 file, if that is allowed."""
        path = self.t.shown(self.disk.path(name))
        if self.policy == "Restricted" and not bypass and "ExecutionPolicy" not in self.s.variables:
            io.err.append(f"{name} : File {path} cannot be loaded because running scripts is disabled on this system.\n"
                          "    + CategoryInfo          : SecurityError: (:) [], PSSecurityException\n    + FullyQualifiedErrorId : UnauthorizedAccess\n")
            self.cmd.level = 1
            return
        kept, self._io = dict(self.variables), io
        text = self.disk.read(name)
        head = re.match(r"\s*param\s*\((.*?)\)", text, re.S | re.I)
        names = re.findall(r"\$(\w+)", head[1]) if head else []
        text = text[head.end():] if head else text
        self.variables.update({"args": args})
        queue, place = list(args), 0
        while queue:
            arg = queue.pop(0)
            if arg.startswith("-") and arg[1:].lower() in [n.lower() for n in names]:
                self._set(arg[1:], queue.pop(0) if queue else True)
            elif place < len(names):
                self._set(names[place], arg)
                place += 1
        try:
            self._show(list(self._statements(text)), io)
        except _Leave:
            pass
        finally:
            self.variables = kept

    def _show(self, values: "list[Any]", io: Io) -> None:
        if values:
            io.out.append(formatted(values, self))

    def _wrong(self, error: SpectreError, name: str) -> None:
        from .cmd import said
        why = said(error)
        kind = "ObjectNotFound" if "find" in why or "not exist" in why else "PermissionDenied" if "denied" in why else "InvalidOperation"
        self._io.err.append(f"{name} : {why}\n    + CategoryInfo          : {kind}: (:) [{name}], Exception\n")
        self.good, self.cmd.level = False, 1

    def _statements(self, text: str) -> "Iterator[Any]":
        for one in statements(text):
            yield from self._statement(one)
            if self.t.asking or self.t.away or self.t.closed:
                return

    def _statement(self, text: str) -> "Iterator[Any]":
        self._turns += 1
        if self._turns > 20000:
            raise PsError("stopped: this goes on for ever")
        word = re.match(r"(if|foreach|for|while|function|return|break|continue|exit|try|do)\b(?!-)", text, re.I)
        low = word[1].lower() if word else ""
        if low == "foreach" and not re.match(r"foreach\s*\(", text, re.I):
            low = ""
        try:
            if low == "if":
                yield from self._if(text)
            elif low in ("foreach", "for", "while"):
                yield from self._loop(low, text)
            elif low == "function":
                found = re.match(r"function\s+([\w-]+)\s*(?:\((.*?)\))?\s*\{(.*)\}\s*$", text, re.S | re.I)
                if not found:
                    raise PsError("Missing function body in function declaration.")
                body = found[3]
                head = re.match(r"\s*param\s*\((.*?)\)", body, re.S | re.I)
                names = re.findall(r"\$(\w+)", head[1] if head else found[2] or "")
                self.functions[found[1].lower()] = names, body[head.end():] if head else body
            elif low == "try":
                body, rest = _block(text[3:])
                catch = re.match(r"\s*catch\s*(?:\[[^]]*\]\s*)?", rest, re.I)
                before, err = self.good, len(self._io.err)
                self.good = True
                out = list(self._statements(body))
                if not self.good and catch:
                    del self._io.err[err:]
                    out += list(self._statements(_block(rest[catch.end():])[0]))
                self.good = before
                yield from out
            elif low in ("break", "continue", "exit"):
                raise _Leave(low)
            elif low == "return":
                if text[6:].strip():
                    yield from self._pipeline(text[6:].strip())
                raise _Leave("return")
            else:
                yield from self._pipeline(text)
        except PsError as exc:
            self._io.err.append(exc.message + "\n")
            self.good, self.cmd.level = False, 1

    def _if(self, text: str) -> "Iterator[Any]":
        rest = text[2:]
        while True:
            test, rest = _round(rest)
            body, rest = _block(rest)
            if true(self.value(test)):
                yield from self._statements(body)
                return
            more = re.match(r"\s*(elseif|else)\b", rest, re.I)
            if not more:
                return
            rest = rest[more.end():]
            if more[1].lower() == "else":
                yield from self._statements(_block(rest)[0])
                return

    def _loop(self, kind: str, text: str) -> "Iterator[Any]":
        head, rest = _round(text[len(kind):])
        body = _block(rest)[0]
        after = ""
        if kind == "foreach":
            found = re.match(r"\s*\$(\w+)\s+in\s+(.*)", head, re.S | re.I)
            if not found:
                raise PsError("Missing 'in' after variable in foreach loop.")
            name, turns = found[1], iter(flat(self.value(found[2])))
        else:
            first, test, after = (head.split(";") + ["", ""])[:3] if kind == "for" else ("", head, "")
            if first.strip():
                list(self._statement(first.strip()))
            name, turns = "", iter(lambda: true(self.value(test)), False)
        count, began = 0, self.d.clock.now
        for value in turns:
            count += 1
            if count > 1000 or self.d.clock.now - began > 3600:
                self._io.err.append("^C\n")
                return
            if name:
                self._set(name, value)
            try:
                yield from self._statements(body)
            except _Leave as jump:
                if jump.kind == "break":
                    return
                if jump.kind != "continue":
                    raise
            if after.strip():
                list(self._statement(after.strip()))

    # --- a pipeline -----------------------------------------------------------------------------------------
    def _pipeline(self, text: str) -> "Iterator[Any]":
        found = re.match(r"(\$(?:env:)?[\w:]+)((?:\.\w+|\[[^]]*\])*)\s*(=|\+=|-=|\*=)(?!=)\s*(.*)", text, re.S | re.I)
        if found:
            value: Any = list(self._whole(found[4]))
            value = value[0] if len(value) == 1 else None if not value else value
            if found[3] != "=":
                old = self._get(found[1][1:])
                value = self._two(found[3][0], old, value)
            self._set(found[1][1:], value)
            self.good = True
            return
        if re.fullmatch(r"\$\w+(\+\+|--)", text):
            name = text[1:-2]
            self._set(name, (self._get(name) or 0) + (1 if text.endswith("++") else -1))
            return
        yield from self._whole(text)

    def _whole(self, text: str) -> "list[Any]":
        """Everything that comes out of a pipeline."""
        target = re.search(r"\s(2?)(>>?)\s*(&1|\"[^\"]*\"|\S+)\s*$", _unquoted(text))
        sink = None
        if target:
            sink = text[target.start(3):].strip().strip("\"'"), target[2] == ">>", target[1]
            text = text[:target.start()]
        values: Any = None
        for n, part in enumerate(cut(text, "|")):
            part = part.strip()
            if not part:
                raise PsError("An empty pipe element is not allowed.")
            if re.match(r"(if|foreach|for|while|try)\b\s*[({]", part, re.I) and not n:
                values = list(self._statement(part))
            elif n == 0 and re.match(r"[$(\"'@\[\d!]|-\d|-not\b", part):
                values = flat(self.value(part))
            else:
                values = self._command(part, values)
            self.good = self.good if n else self.good
        if sink and sink[2] != "2" and sink[0] != "&1":
            out = formatted(values, self)
            if sink[0].lower() != "$null":
                self._keep(sink[0], out, sink[1])
            return []
        return values

    def _keep(self, name: str, text: str, more: bool = False) -> None:
        text = text if not text or text.endswith("\n") else text + "\n"
        try:
            self.disk.write(name, text.replace("\n", "\r\n"), more, create=True)
        except SpectreError as exc:
            self._wrong(exc, "Out-File")

    def _command(self, text: str, values: "list[Any] | None") -> "list[Any]":
        pieces = list(arguments(text))
        if not pieces:
            return []
        name = pieces[0]
        if name == "&" or name == ".":
            if pieces[1].startswith("{"):
                return list(self._statements(pieces[1][1:-1]))
            pieces = pieces[1:]
            name = show(self._word(pieces[0]))
        low = name.lower()
        if low in self.functions:
            return self._function(low, [self._word(p) for p in pieces[1:]])
        full = ALIASES.get(low, name)
        row = self.table.get(full.lower())
        if row:
            opts, rest = self._read(pieces[1:], row[0])
            try:
                self.good = True
                found = row[1](opts, rest, values)
            except PsError as exc:
                self._io.err.append(exc.message + "\n")
                self.good, self.cmd.level = False, 1
                return []
            except SpectreError as exc:
                self._wrong(exc, self.spelled(full))
                return []
            return flat(found)
        out: "list[str]" = []
        given = None if values is None else formatted(values, self)
        words = [show(self._word(p)) for p in pieces[1:]]
        line = " ".join([f'"{name}"' if " " in name else name, *(f'"{w}"' if " " in w or not w else w for w in words)])
        if low.removesuffix(".exe") in self.cmd.INSIDE and low != "exit" or low not in self.t.commands and not self._there(name):
            raise PsError(f"{name} : The term '{name}' is not recognized as the name of a cmdlet, function, script file, or operable program. Check the \n"
                          "spelling of the name, or if a path was included, verify that the path is correct and try again.\n"
                          f"    + CategoryInfo          : ObjectNotFound: ({name}:String) [], CommandNotFoundException\n"
                          "    + FullyQualifiedErrorId : CommandNotFoundException")
        self.cmd._run(line, Io(given, out, self._io.err if self._io.err is not self._io.out else out))
        self.good = not self.cmd.level
        whole = "".join(out)
        return whole.removesuffix("\n").split("\n") if whole else []

    def _there(self, name: str) -> bool:
        return any(self.disk.exists(name + end) for end in ("", ".bat", ".cmd", ".ps1")) and ("\\" in name or "/" in name or ":" in name) or \
            name.lower().removesuffix(".exe") in self.t.commands

    def _function(self, name: str, args: "list[Any]") -> "list[Any]":
        names, body = self.functions[name]
        kept, queue, place = dict(self.variables), list(args), 0
        self.variables["args"] = args
        while queue:
            arg = queue.pop(0)
            if isinstance(arg, str) and arg.startswith("-") and arg[1:].lower() in map(str.lower, names):
                self.variables[arg[1:].lower()] = queue.pop(0) if queue else True
            elif place < len(names):
                self.variables[names[place].lower()] = arg
                place += 1
        out = []
        try:
            for value in self._statements(body):
                out.append(value)
        except _Leave as jump:
            if jump.kind != "return":
                raise
        finally:
            self.variables = kept
        return out

    def _read(self, pieces: "list[str]", name: str) -> "tuple[dict[str, Any], list[Any]]":
        """-Name VALUE and -Switch, and what has no name."""
        opts: "dict[str, Any]" = {}
        rest: "list[Any]" = []
        queue = list(pieces)
        while queue:
            piece = queue.pop(0)
            found = re.fullmatch(r"-([A-Za-z]\w*)(?::(.+))?", piece)
            if found and not (name == "_do_Write_Output"):
                key = found[1].lower()
                follows = queue[0] if queue else ""
                if found[2]:
                    opts[key] = self._word(found[2])
                elif key in SWITCHES and not (name, key) in (("_do_New_Service", "name"),) and not (
                        key == "name" and name not in ("_do_Get_ChildItem",)) or not queue or re.fullmatch(r"-[A-Za-z]\w*", follows) and not (
                        name in ("_do_Where_Object",)):
                    opts[key] = True
                else:
                    opts[key] = self._word(queue.pop(0))
            else:
                rest.append(self._word(piece))
        return opts, rest

    def _word(self, piece: str) -> Any:
        """One argument: a value, a list with commas, a block, or plain text."""
        if piece.startswith("{"):
            return Block(piece[1:-1])
        parts = cut(piece, ",")
        if len(parts) > 1:
            return [v for p in parts if p.strip() for v in flat(self._word(p.strip()))]
        if piece[:1] in "$(\"'@[" and piece:
            try:
                return self.value(piece)
            except PsError:
                if piece[0] in "\"'(":
                    raise
                return self._text(piece)
        if re.fullmatch(r"\d+(\.\d+)?([kKmMgG][bB])?", piece):
            return number_of(piece)
        return self._text(piece) if "$" in piece else piece.replace("`", "")

    # --- values -----------------------------------------------------------------------------------------------------
    def _get(self, name: str) -> Any:
        low = name.strip("{}").lower()
        if low.startswith("env:"):
            return self.cmd.get(low[4:]) or None
        low = re.sub(r"^(global|script|local):", "", low)
        if low in self.variables:
            return self.variables[low]
        home = self.cmd.get("USERPROFILE")
        known: "dict[str, Callable[[], Any]]" = {
            "true": lambda: True, "false": lambda: False, "null": lambda: None, "home": lambda: home, "pwd": lambda: self._place(), "?": lambda: self.good,
            "pid": lambda: self.t.pid, "lastexitcode": lambda: self.cmd.level, "host": lambda: Item("Host", {"Name": "ConsoleHost", "Version": "5.1.26100.1"}),
            "psversiontable": lambda: Item("Table", {"PSVersion": "5.1.26100.1", "PSEdition": "Desktop", "BuildVersion": layout.KERNEL["windows"]}),
            "profile": lambda: home + "\\Documents\\WindowsPowerShell\\Microsoft.PowerShell_profile.ps1", "error": lambda: []}
        return known[low]() if low in known else None

    def _set(self, name: str, value: Any) -> None:
        low = re.sub(r"^(global|script|local):", "", name.strip("{}").lower())
        if low.startswith("env:"):
            if low[4:] in ("http_proxy", "https_proxy"):
                self.t.set_proxy(low[4:], show(value))
            else:
                self.cmd.variables[name[4:]] = show(value)
            return
        self.variables[low] = value

    def _text(self, text: str) -> str:
        """Put values into "..."."""
        out, at = [], 0
        while at < len(text):
            c = text[at]
            if c == "`" and at + 1 < len(text):
                out.append({"n": "\n", "t": "\t", "r": "\r", "0": "\0"}.get(text[at + 1], text[at + 1]))
                at += 2
            elif text.startswith("$(", at):
                inside, end = _inside(text, at + 1)
                values = [v for s in statements(inside) for v in self._statement(s)]
                out.append(" ".join(map(show, values)))
                at = end
            elif c == "$" and (found := re.compile(r"\$(\{[^}]+\}|(?:env|global|script):\w+|\w+|[?_])", re.I).match(text, at)):
                out.append(show(self._get(found[1])))
                at = found.end()
            else:
                out.append(c)
                at += 1
        return "".join(out)

    def value(self, text: str) -> Any:
        return _Reader(self, text).whole()

    def property(self, value: Any, name: str) -> Any:
        low = name.lower()
        if isinstance(value, Item):
            found = value.find(name)
            if found is not MISSING:
                return found
        if low in ("count", "length"):
            return len(value) if isinstance(value, (list, str)) else 0 if value is None else 1
        if isinstance(value, list):
            return [p for v in value for p in flat(self.property(v, name))] or None
        if isinstance(value, datetime):
            return {"year": value.year, "month": value.month, "day": value.day, "hour": value.hour, "minute": value.minute, "second": value.second,
                    "dayofweek": f"{value:%A}", "date": value.replace(hour=0, minute=0, second=0, microsecond=0), "dayofyear": value.timetuple().tm_yday}.get(low)
        return None

    def method(self, value: Any, name: str, args: "list[Any]") -> Any:
        low, text = name.lower(), show(value)
        words = [show(a) for a in args]
        if isinstance(value, datetime):
            if low == "tostring":
                return f"{value:{_strftime(words[0]) if words else '%m/%d/%Y %H:%M:%S'}}"
            step = {"adddays": 86400, "addhours": 3600, "addminutes": 60, "addseconds": 1}.get(low)
            if step:
                return datetime.fromtimestamp(value.timestamp() + float(args[0]) * step, timezone.utc)
        if isinstance(value, Item) and value.kind == "Process" and low == "kill":
            self.s.end(value["_process"], True)
            return None
        if isinstance(value, Item) and low in ("start", "stop") and value.kind == "Service":
            getattr(self.s, low)(value["Name"])
            return None
        known: "dict[str, Callable[[], Any]]" = {
            "toupper": text.upper, "tolower": text.lower, "trim": lambda: text.strip(*words), "trimend": lambda: text.rstrip(*words), "trimstart": lambda: text.lstrip(*words),
            "startswith": lambda: text.startswith(words[0]), "endswith": lambda: text.endswith(words[0]),
            "contains": lambda: args[0] in value if isinstance(value, list) else words[0] in text, "replace": lambda: text.replace(words[0], words[1]),
            "split": lambda: re.split("[" + re.escape(words[0]) + "]", text) if words else text.split(), "indexof": lambda: text.find(words[0]),
            "substring": lambda: text[int(args[0]):int(args[0]) + int(args[1]) if args[1:] else None], "padleft": lambda: text.rjust(int(args[0]), *words[1:]),
            "padright": lambda: text.ljust(int(args[0]), *words[1:]), "gettype": lambda: Item("Type", {"Name": type(value).__name__.replace("str", "String").replace(
                "int", "Int32").replace("list", "Object[]").replace("float", "Double").replace("bool", "Boolean")}),
            "tostring": lambda: format(value, f",.{words[0][1:] or 0}f") if words and words[0][:1].upper() == "N" else text, "equals": lambda: value == args[0]}
        if low not in known:
            raise PsError(f"Method invocation failed because [System.Object] does not contain a method named '{name}'.")
        return known[low]()

    def _two(self, how: str, a: Any, b: Any) -> Any:
        how = how.lower()
        if how == "+":
            if isinstance(a, list):
                return a + flat(b)
            if a is None:
                return b
            if isinstance(a, (int, float)) and not isinstance(a, bool):
                return a + (b if isinstance(b, (int, float)) else _num(b))
            return show(a) + show(b)
        if how == "*" and isinstance(a, str):
            return a * int(_num(b))
        if how in ("-", "*", "/", "%"):
            x, y = _num(a), _num(b)
            if how in "/%" and not y:
                raise PsError("Attempted to divide by zero.")
            found = {"-": lambda: x - y, "*": lambda: x * y, "/": lambda: x / y, "%": lambda: x % y}[how]()
            return int(found) if isinstance(found, float) and found.is_integer() else found
        if how == "..":
            x, y = int(_num(a)), int(_num(b))
            return list(range(x, y + (1 if y >= x else -1), 1 if y >= x else -1))[:10000]
        if how == "-and":
            return true(a) and true(b)
        if how == "-or":
            return true(a) or true(b)
        if how in ("-contains", "-notcontains", "-in", "-notin"):
            pool, one = (a, b) if "contains" in how else (b, a)
            return any(self._same(x, one) for x in flat(pool)) != ("not" in how)
        if how == "-join":
            return show(b).join(map(show, flat(a)))
        if how == "-f":
            return _format(show(a), flat(b))
        if how == "-is":
            return True
        if isinstance(a, list):  # with many on the left, it picks those that fit
            return [x for x in a if true(self._two(how, x, b))]
        if how == "-split":
            return [p for p in re.split(show(b), show(a), flags=re.I)]
        if how == "-replace":
            old, new = (flat(b) + [""])[:2]
            return re.sub(show(old), re.sub(r"\$(\d)", r"\\\1", show(new)), show(a), flags=re.I)
        if how in ("-like", "-notlike", "-clike"):
            return fnmatch.fnmatchcase(show(a).lower(), show(b).lower()) != ("not" in how)
        if how in ("-match", "-notmatch", "-cmatch"):
            found_ = re.search(show(b), show(a), 0 if how == "-cmatch" else re.I)
            if found_:
                self.variables["matches"] = Item("Table", {str(n): g for n, g in enumerate([found_[0], *found_.groups()])})
            return bool(found_) != ("not" in how)
        if how in ("-eq", "-ieq", "-ceq"):
            return self._same(a, b) if how != "-ceq" else show(a) == show(b)
        if how in ("-ne", "-cne"):
            return not self._same(a, b)
        x, y = (a, b) if isinstance(a, datetime) and isinstance(b, datetime) else (_num(a), _num(b)) if isinstance(a, (int, float)) else (show(a).lower(), show(b).lower())
        return {"-gt": x > y, "-ge": x >= y, "-lt": x < y, "-le": x <= y}[how]

    @staticmethod
    def _same(a: Any, b: Any) -> bool:
        if isinstance(a, bool) or isinstance(b, bool):
            return true(a) == true(b)
        if isinstance(a, (int, float)) and b is not None:
            try:
                return a == _num(b)
            except PsError:
                return False
        return a is None and b is None or a is not None and b is not None and show(a).lower() == show(b).lower()

    def block(self, block: Any, value: Any) -> "list[Any]":
        """Run a { } for one object, which is $_ in there."""
        kept = self.variables.get("_")
        self.variables["_"] = self.variables["psitem"] = value
        try:
            return list(self._statements(block.text))
        finally:
            self.variables["_"] = kept

    # --- cmdlets for anything ------------------------------------------------------------------------------------------
    def _do_Where_Object(self, o: Any, rest: Any, values: Any) -> Any:
        block = next((r for r in rest if isinstance(r, Block)), o.get("filterscript"))
        if block:
            return [v for v in flat(values) if true((self.block(block, v) or [None])[-1])]
        name = o.get("property") or (rest[0] if rest else "")
        how = next((k for k in o if k in ("eq", "ne", "gt", "ge", "lt", "le", "like", "notlike", "match", "notmatch", "contains", "in")), None)
        if not how:
            return [v for v in flat(values) if true(self.property(v, show(name)))]
        return [v for v in flat(values) if true(self._two("-" + how, self.property(v, show(name)), o[how] if o[how] is not True else rest[1] if rest[1:] else ""))]

    def _do_ForEach_Object(self, o: Any, rest: Any, values: Any) -> Any:
        out = []
        if isinstance(o.get("begin"), Block):
            out += self.block(o["begin"], None)
        for v in flat(values):
            for r in [*rest, *([o["process"]] if "process" in o else [])]:
                out += self.block(r, v) if isinstance(r, Block) else flat(self.property(v, show(r)))
        if isinstance(o.get("end"), Block):
            out += self.block(o["end"], None)
        return out

    def _names(self, value: Any) -> "list[tuple[str, Any]]":
        """Names for columns, and those that are worked out: @{Name='x'; Expression={...}}."""
        out = []
        for one in [x for v in flat(value) for x in flat(v)]:
            if isinstance(one, Item):
                label = one.find("name") if one.find("name") is not MISSING else one.find("label") if one.find("label") is not MISSING else one.find("n") \
                    if one.find("n") is not MISSING else one.find("l")
                code = one.find("expression") if one.find("expression") is not MISSING else one.find("e")
                out.append((show(label) if label is not MISSING else code.text.strip() if isinstance(code, Block) else show(code), code))
            elif isinstance(one, Block):
                out.append((one.text.strip(), one))
            else:
                out.append((show(one), None))
        return out

    def _pick(self, value: Any, name: str, code: Any) -> Any:
        if isinstance(code, Block):
            found = self.block(code, value)
            return found[0] if len(found) == 1 else found or None
        return self.property(value, show(code) if code is not None else name)

    def _do_Select_Object(self, o: Any, rest: Any, values: Any) -> Any:
        values = flat(values)
        names = self._names(o.get("property", rest))
        if "expandproperty" in o:
            values = [p for v in values for p in flat(self.property(v, show(o["expandproperty"])))]
        elif names:
            out = []
            for v in values:
                row = {}
                for name, code in names:
                    if "*" in name and isinstance(v, Item):
                        row.update({k: x for k, x in v.items() if not k.startswith("_") and fnmatch.fnmatchcase(k.lower(), name.lower())})
                    else:
                        row[v.spelled(name) if isinstance(v, Item) else name] = self._pick(v, name, code)
                out.append(Item("Custom", row))
            values = out
        if "unique" in o:
            seen: "list[str]" = []
            values = [v for v in values if show(v) not in seen and not seen.append(show(v))]  # type: ignore[func-returns-value]
        if "skip" in o:
            values = values[int(o["skip"]):]
        if "first" in o:
            values = values[:int(o["first"])]
        if "last" in o:
            values = values[-int(o["last"]):] if int(o["last"]) else []
        return values

    def _do_Sort_Object(self, o: Any, rest: Any, values: Any) -> Any:
        names = self._names(o.get("property", rest))

        def key(v: Any) -> Any:
            found = [self._pick(v, n, c) for n, c in names] if names else [v]
            return [(0, x, "") if isinstance(x, (int, float)) else (1, x.timestamp(), "") if isinstance(x, datetime) else (2, 0, show(x).lower()) for x in found]
        out = sorted(flat(values), key=key, reverse="descending" in o)
        return [v for n, v in enumerate(out) if not n or key(v) != key(out[n - 1])] if "unique" in o else out

    def _do_Measure_Object(self, o: Any, rest: Any, values: Any) -> Any:
        values, name = flat(values), o.get("property", rest[0] if rest else None)
        if {"line", "word", "character"} & set(o):
            text = "\n".join(map(show, values))
            return Item("Measure", {"Lines": len(values) if "line" in o else None, "Words": len(text.split()) if "word" in o else None,
                                    "Characters": len(text.replace("\n", "")) if "character" in o else None, "Property": None})
        numbers = [_num(x) for v in values for x in flat(self.property(v, show(name)) if name else v) if isinstance(x, (int, float)) or name] if name or {
            "sum", "average", "maximum", "minimum"} & set(o) else []
        return Item("List", {"Count": len(numbers) if name else len(values), "Average": sum(numbers) / len(numbers) if "average" in o and numbers else None,
                             "Sum": sum(numbers) if "sum" in o else None, "Maximum": max(numbers) if "maximum" in o and numbers else None,
                             "Minimum": min(numbers) if "minimum" in o and numbers else None, "Property": name})

    def _do_Group_Object(self, o: Any, rest: Any, values: Any) -> Any:
        groups: "dict[str, list[Any]]" = {}
        names = self._names(o.get("property", rest))
        for v in flat(values):
            groups.setdefault(", ".join(show(self._pick(v, n, c)) for n, c in names) if names else show(v), []).append(v)
        return [Item("Group", {"Count": len(g), "Name": name, "Group": g}) for name, g in groups.items()]

    def _do_Format_Table(self, o: Any, rest: Any, values: Any) -> Any:
        names = self._names(o.get("property", rest))
        rows = [Item("Custom", {(v.spelled(n) if isinstance(v, Item) else n): self._pick(v, n, c) for n, c in names}) if names else v for v in flat(values)]
        return Exact(formatted(rows, self, "table")) if rows else None

    def _do_Format_List(self, o: Any, rest: Any, values: Any) -> Any:
        names = self._names(o.get("property", rest))
        rows = self._do_Select_Object({"property": o.get("property", rest)}, [], values) if names else flat(values)
        return Exact(formatted(rows, self, "list")) if rows else None

    def _do_Out_String(self, o: Any, rest: Any, values: Any) -> Any:
        return formatted(flat(values), self)

    def _do_Out_Null(self, o: Any, rest: Any, values: Any) -> Any:
        return None

    def _do_Out_Host(self, o: Any, rest: Any, values: Any) -> Any:
        return values

    def _do_Out_File(self, o: Any, rest: Any, values: Any) -> Any:
        self._keep(show(o.get("filepath", rest[0] if rest else "")), formatted(flat(values), self), "append" in o)

    def _do_Tee_Object(self, o: Any, rest: Any, values: Any) -> Any:
        self._keep(show(o.get("filepath", rest[0] if rest else "")), formatted(flat(values), self), "append" in o)
        return values

    def _do_Get_Member(self, o: Any, rest: Any, values: Any) -> Any:
        one = (flat(values) or [None])[0]
        names = [k for k in one if not k.startswith("_")] if isinstance(one, Item) else ["Length"]
        return [Item("Custom", {"Name": n, "MemberType": "Property", "Definition": f"{type(one.find(n)).__name__ if isinstance(one, Item) else 'int'} {n} {{get;}}"})
                for n in sorted(names)]

    def _do_Write_Output(self, o: Any, rest: Any, values: Any) -> Any:
        return [x for r in rest for x in flat(r)]

    def _do_Write_Host(self, o: Any, rest: Any, values: Any) -> Any:
        self._io.out.append(" ".join(map(show, rest)) + "\n" * ("nonewline" not in o))

    def _do_Write_Error(self, o: Any, rest: Any, values: Any) -> Any:
        raise PsError(f"Write-Error : {show(rest)}")

    def _do_Write_Warning(self, o: Any, rest: Any, values: Any) -> Any:
        self._io.out.append(f"WARNING: {show(rest)}\n")

    def _do_Read_Host(self, o: Any, rest: Any, values: Any) -> Any:
        raise PsError("Read-Host : this PowerShell cannot wait for an answer in the middle of a line.")

    def _do_Get_Date(self, o: Any, rest: Any, values: Any) -> Any:
        now = self.d.wall.date()
        if "format" in o:
            return f"{now:{_strftime(show(o['format']))}}"
        return now

    def _do_Set_Date(self, o: Any, rest: Any, values: Any) -> Any:
        self._raised("Set-Date")
        return self.cmd._clock(show(o.get("date", rest[0] if rest else "")), ("%m/%d/%Y %H:%M:%S", "%m/%d/%Y %H:%M", "%H:%M:%S", "%H:%M"), "time") or None

    def _do_Start_Sleep(self, o: Any, rest: Any, values: Any) -> Any:
        seconds = o["milliseconds"] / 1000 if "milliseconds" in o else o.get("seconds", rest[0] if rest else 1)
        self.t.wait(float(_num(seconds)))

    def _do_Get_Variable(self, o: Any, rest: Any, values: Any) -> Any:
        return [Item("Custom", {"Name": k, "Value": v}) for k, v in sorted(self.variables.items()) if not rest or k == show(rest[0]).lower()]

    def _do_Set_Variable(self, o: Any, rest: Any, values: Any) -> Any:
        name = o.get("name", rest[0] if rest else "")
        self._set(show(name), o.get("value", rest[-1] if rest else None))

    def _do_Clear_Host(self, o: Any, rest: Any, values: Any) -> Any:
        return Exact("\x1b[H\x1b[2J")

    def _do_Get_History(self, o: Any, rest: Any, values: Any) -> Any:
        return [Item("Custom", {"Id": n, "CommandLine": line}) for n, line in enumerate(self.t.history, 1)]

    def _do_Get_Alias(self, o: Any, rest: Any, values: Any) -> Any:
        return [Item("Custom", {"CommandType": "Alias", "Name": f"{k} -> {v}"}) for k, v in sorted(ALIASES.items()) if not rest or k == show(rest[0]).lower()]

    def _do_Get_Command(self, o: Any, rest: Any, values: Any) -> Any:
        wanted = show(rest[0] if rest else o.get("name", "*")).lower()
        verb, noun = show(o.get("verb", "*")).lower(), show(o.get("noun", "*")).lower()
        names = [self.spelled(n) for n in self.table]
        found = [Item("Custom", {"CommandType": "Cmdlet", "Name": n}) for n in sorted(names) if "-" in n and fnmatch.fnmatchcase(n.lower(), wanted)
                 and fnmatch.fnmatchcase(n.partition("-")[0].lower(), verb) and fnmatch.fnmatchcase(n.partition("-")[2].lower(), noun)]
        if wanted in ALIASES:
            found.append(Item("Custom", {"CommandType": "Alias", "Name": f"{wanted} -> {ALIASES[wanted]}"}))
        elif wanted in self.t.commands and wanted not in self.cmd.INSIDE:
            found.append(Item("Custom", {"CommandType": "Application", "Name": f"{wanted}.exe"}))
        if not found:
            raise PsError(f"Get-Command : The term '{show(rest)}' is not recognized as the name of a cmdlet, function, script file, or operable program.")
        return found

    def _do_Get_Help(self, o: Any, rest: Any, values: Any) -> Any:
        names = sorted(self.spelled(n) for n in self.table if "-" in n)
        from .unix_files import columns
        return Exact("These cmdlets are here. Programs such as ping, ipconfig, netsh and ssh work too.\n\n" + columns(names) + "\n")

    def _do_Get_ExecutionPolicy(self, o: Any, rest: Any, values: Any) -> Any:
        return self.s.variables.get("ExecutionPolicy", self.policy)

    def _do_Set_ExecutionPolicy(self, o: Any, rest: Any, values: Any) -> Any:
        new = show(o.get("executionpolicy", rest[0] if rest else ""))
        known = next((p for p in ("Restricted", "AllSigned", "RemoteSigned", "Unrestricted", "Bypass") if p.lower() == new.lower()), None)
        if not known:
            raise PsError(f"Set-ExecutionPolicy : Cannot bind parameter 'ExecutionPolicy'. Cannot convert value \"{new}\".")
        if show(o.get("scope", "")).lower() not in ("process", "currentuser"):
            self._raised("Set-ExecutionPolicy")
        self.policy = known
        if show(o.get("scope", "")).lower() != "process":
            self.s.variables.pop("ExecutionPolicy", None)
            if known not in ("Restricted", "AllSigned"):
                self.s.variables["ExecutionPolicy"] = known

    def _raised(self, name: str) -> None:
        if not self.t.account.almighty:
            raise PsError(f"{name} : Access is denied. Run PowerShell as an administrator.\n    + CategoryInfo          : PermissionDenied: (:) [{name}], Exception")

    # --- files ------------------------------------------------------------------------------------------------------------
    def _place(self) -> Item:
        path = self.t.shown(self.t.cwd)
        return Item("Path", {"Path": path}, path)

    def _paths(self, o: Any, rest: Any, values: Any, *, must: bool = True) -> "list[str]":
        """The names that were given, with * and ? filled in."""
        given = flat(o.get("path", o.get("literalpath", o.get("filepath"))))
        if not given and values and not rest:
            given = [v.find("FullName") if isinstance(v, Item) and v.find("FullName") is not MISSING else v for v in flat(values)]
        given = given or flat(rest[0] if rest else None)
        out = []
        for name in map(show, given):
            name = re.sub(r"^~(?=[\\/]|$)", lambda _: self.cmd.get("USERPROFILE"), name)
            found = self.cmd._match(name) if re.search("[*?]", name) else [name] if self.disk.exists(name) else []
            if not found and must and not re.search("[*?]", name):
                raise PsError(f"Cannot find path '{self.t.shown(self.disk.path(name))}' because it does not exist.\n"
                              "    + CategoryInfo          : ObjectNotFound: (:String) [], ItemNotFoundException\n    + FullyQualifiedErrorId : PathNotFound")
            out += found if found or must else [name]
        return out

    def _item(self, name: str) -> Item:
        e = self.disk.entry(name)
        path = self.disk.path(name)
        full, base = self.t.shown(path), posixpath.basename(path)
        stem, dot, end = base.rpartition(".")
        return Item("Folder" if e.folder else "File", {
            "Mode": "d-----" if e.folder else "-ar---" if e.mode & 0o4000 else "-a----", "LastWriteTime": datetime.fromtimestamp(max(e.changed, 0), timezone.utc),
            "Length": None if e.folder else e.size, "Name": base or full, "BaseName": stem if dot and not e.folder else base, "Extension": dot + end if dot and not e.folder else "",
            "FullName": full, "Directory": full.rpartition("\\")[0], "PSIsContainer": e.folder, "Exists": True}, base or full)

    def _do_Get_ChildItem(self, o: Any, rest: Any, values: Any) -> Any:
        if flat(o.get("path", rest[0] if rest else None)) and show(o.get("path", rest[0] if rest else "")).lower().rstrip("\\").startswith("env:"):
            return [Item("Custom", {"Name": self.cmd._spelled(n), "Value": self.cmd.get(n)}) for n in self.cmd.names()]
        pattern = show(o.get("filter", o.get("include", rest[1] if rest[1:] else "*")))
        out = []

        def visit(place: str) -> None:
            inside = [e for e in self.disk.list(place) if "force" in o or e.name not in ("AppData", "ProgramData") and not e.mode & 0o2000]
            for e in sorted(inside, key=lambda e: (not e.folder, e.name.lower())):
                name = place.rstrip("\\") + "\\" + e.name
                if fnmatch.fnmatchcase(e.name.lower(), pattern.lower()) and not ("file" in o and e.folder) and not ("directory" in o and not e.folder):
                    out.append(self._item(name))
            if "recurse" in o:
                for e in inside:
                    if e.folder:
                        try:
                            visit(place.rstrip("\\") + "\\" + e.name)
                        except SpectreError as exc:
                            self._wrong(exc, "Get-ChildItem")
        for name in self._paths(o, rest, values) or ["."] if rest or values or "path" in o or "literalpath" in o else ["."]:
            if self.disk.is_folder(name):
                visit(name)
            else:
                out.append(self._item(name))
        return [i["Name"] for i in out] if "name" in o else out

    def _do_Get_Item(self, o: Any, rest: Any, values: Any) -> Any:
        return [self._item(n) for n in self._paths(o, rest, values)]

    def _do_Get_Location(self, o: Any, rest: Any, values: Any) -> Any:
        return self._place()

    def _do_Set_Location(self, o: Any, rest: Any, values: Any) -> Any:
        name = show(o.get("path", rest[0] if rest else "~"))
        if name.startswith("~"):
            name = self.cmd.get("USERPROFILE") + name[1:]
        if not self.disk.is_folder(name) and not re.fullmatch(r"[A-Za-z]:\\?", name):
            raise PsError(f"Set-Location : Cannot find path '{self.t.shown(self.disk.path(name))}' because it does not exist.")
        self.cmd.cd(["/d", name])

    def _do_Test_Path(self, o: Any, rest: Any, values: Any) -> Any:
        name = show(o.get("path", o.get("literalpath", rest[0] if rest else "")))
        kind = show(o.get("pathtype", "any")).lower()
        found = self.cmd._match(name) if re.search("[*?]", name) else [name] if self.disk.exists(name) else []
        return any(kind == "any" or self.disk.is_folder(n) == (kind == "container") for n in found)

    def _do_Resolve_Path(self, o: Any, rest: Any, values: Any) -> Any:
        return [Item("Path", {"Path": (p := self.t.shown(self.disk.path(n)))}, p) for n in self._paths(o, rest, values)]

    def _do_Join_Path(self, o: Any, rest: Any, values: Any) -> Any:
        parts = [show(p) for p in (o.get("path", rest[0] if rest else ""), o.get("childpath", rest[-1] if rest else ""))]
        return parts[0].rstrip("\\") + "\\" + parts[1].lstrip("\\")

    def _do_Split_Path(self, o: Any, rest: Any, values: Any) -> Any:
        path = show(o.get("path", rest[0] if rest else ""))
        return path.rpartition("\\")[2 if "leaf" in o else 0]

    def _do_Get_Content(self, o: Any, rest: Any, values: Any) -> Any:
        out: "list[str]" = []
        for name in self._paths(o, rest, values):
            if self.disk.is_folder(name):
                raise PsError(f"Get-Content : Access to the path '{self.t.shown(self.disk.path(name))}' is denied.")
            text = self.disk.read(name)
            out += [text] if "raw" in o else text.splitlines()
        count = o.get("totalcount", o.get("head", o.get("first")))
        last = o.get("tail", o.get("last"))
        return out[:int(count)] if count is not None else out[-int(last):] if last is not None else out

    def _do_Set_Content(self, o: Any, rest: Any, values: Any) -> Any:
        self._put_in(o, rest, values, False)

    def _do_Add_Content(self, o: Any, rest: Any, values: Any) -> Any:
        self._put_in(o, rest, values, True)

    def _put_in(self, o: Any, rest: Any, values: Any, more: bool) -> None:
        name = show(o.get("path", rest[0] if rest else ""))
        given = o.get("value", rest[1] if rest[1:] else rest[0] if rest and "path" in o else values)
        text = "\r\n".join(show(v) for v in flat(given)) + "\r\n" * ("nonewline" not in o)
        self.disk.write(name, text, more)

    def _do_Clear_Content(self, o: Any, rest: Any, values: Any) -> Any:
        for name in self._paths(o, rest, values):
            self.disk.write_bytes(name, b"")

    def _do_New_Item(self, o: Any, rest: Any, values: Any) -> Any:
        path, name = show(o.get("path", rest[0] if rest else ".")), o.get("name")
        whole = (path.rstrip("\\") + "\\" + show(name)) if name not in (None, True) else path
        kind = show(o.get("itemtype", o.get("type", "file"))).lower()
        if self.disk.exists(whole):
            if "force" not in o:
                raise PsError(f"New-Item : {'An item with the specified name' if kind.startswith('dir') else 'The file'} '{self.t.shown(self.disk.path(whole))}' already exists.")
            if kind.startswith("dir"):
                return self._item(whole)
        if kind.startswith("dir"):
            self.cmd.md([whole])
        elif kind == "symboliclink":
            self.cmd.mklink([whole, show(o.get("target", o.get("value", "")))])
        else:
            if "force" in o and not self.disk.is_folder(whole.rpartition("\\")[0] or "."):
                self.cmd.md([whole.rpartition("\\")[0]])
            value = o.get("value")
            self.disk.write_bytes(whole, show(value).encode() if value is not None else b"")
        return self._item(whole)

    def _do_mkdir(self, o: Any, rest: Any, values: Any) -> Any:
        return [self._do_New_Item({"path": name, "itemtype": "directory", **({"force": True} if "force" in o else {})}, [], None) for name in rest or flat(o.get("path"))]

    def _do_Remove_Item(self, o: Any, rest: Any, values: Any) -> Any:
        for name in self._paths(o, rest, values):
            if self.disk.is_folder(name) and "recurse" not in o and self.disk.list(name):
                raise PsError(f"Remove-Item : The directory {self.t.shown(self.disk.path(name))} is not empty and the Recurse parameter was not specified.")
            if self.disk.entry(name, last=False).mode & 0o4000 and "force" not in o and not self.disk.is_folder(name):
                raise PsError(f"Remove-Item : Cannot remove item {self.t.shown(self.disk.path(name))}: You do not have sufficient access rights to perform this operation.")
            self.t._files._remove(name)

    def _pair(self, o: Any, rest: Any, values: Any) -> "list[tuple[str, str]]":
        names = self._paths(o, rest, values)
        target = show(o.get("destination", rest[-1] if rest and ("path" in o or values and len(rest) == 1 or rest[1:]) else "."))
        return [(n, self.cmd._target(n, target)) for n in names]

    def _do_Copy_Item(self, o: Any, rest: Any, values: Any) -> Any:
        for source, target in self._pair(o, rest, values):
            if self.disk.is_folder(source):
                if "recurse" in o:
                    self.cmd._deep_copy(source, target)
                elif not self.disk.is_folder(target):
                    self.cmd.md([target])
            else:
                self.disk.copy(source, target)

    def _do_Move_Item(self, o: Any, rest: Any, values: Any) -> Any:
        for source, target in self._pair(o, rest, values):
            self.t._files.move(source, target)

    def _do_Rename_Item(self, o: Any, rest: Any, values: Any) -> Any:
        source = self._paths(o, rest, values)[0]
        new = show(o.get("newname", rest[-1] if rest else ""))
        self.t._files.move(source, self.t.shown(posixpath.join(posixpath.dirname(self.disk.path(source)), new)))

    def _do_Select_String(self, o: Any, rest: Any, values: Any) -> Any:
        pattern = show(o.get("pattern", rest[0] if rest else ""))
        find = re.compile(re.escape(pattern) if "simplematch" in o else pattern, 0 if "casesensitive" in o else re.I)
        names = flat(o.get("path", rest[1] if rest[1:] else rest[0] if "pattern" in o and rest else None))
        out = []
        for name in names if names else [None]:
            for one in self.cmd._match(show(name)) if name is not None else [""]:
                lines = self.disk.read(one).splitlines() if one else [show(v) for v in flat(values) for v in show(v).splitlines()]
                for n, line in enumerate(lines, 1):
                    if bool(find.search(line)) != ("notmatch" in o):
                        base = one.rpartition("\\")[2]
                        out.append(Item("Match", {"LineNumber": n, "Line": line, "Filename": base, "Path": one, "Pattern": pattern}, f"{one}:{n}:{line}" if one else line))
        return bool(out) if "quiet" in o else out

    def _do_Get_FileHash(self, o: Any, rest: Any, values: Any) -> Any:
        import hashlib
        how = show(o.get("algorithm", "SHA256")).lower()
        return [Item("Custom", {"Algorithm": how.upper(), "Hash": hashlib.new(how, self.disk.read_bytes(n)).hexdigest().upper(), "Path": self.t.shown(self.disk.path(n))})
                for n in self._paths(o, rest[:1], values)]

    def _do_Get_Acl(self, o: Any, rest: Any, values: Any) -> Any:
        out = []
        for name in self._paths(o, rest, values) if rest or values or "path" in o else ["."]:
            path = self.d.files.real(self.disk.path(name))
            owner = self.d.files.own.facts_of(path).owner
            access = "\n".join(f"{who} Allow  {right}" for who, right in self.cmd._rules(path))
            out.append(Item("Custom", {"Path": posixpath.basename(path), "Owner": f"{self.d.hostname.upper()}\\{owner}" if owner != "root" else "NT SERVICE\\TrustedInstaller",
                                       "Access": access}))
        return out

    def _do_Get_PSDrive(self, o: Any, rest: Any, values: Any) -> Any:
        own = self.d.files.own
        out = [Item("Custom", {"Name": "C", "Used (GB)": round(own.used / 2 ** 30, 2), "Free (GB)": round((own.size - own.used) / 2 ** 30, 2), "Provider": "FileSystem", "Root": "C:\\"})]
        return out + [Item("Custom", {"Name": spot[1:2], "Used (GB)": None, "Free (GB)": None, "Provider": "FileSystem", "Root": spot[1:] + "\\"})
                      for spot in self.d.files.mounts if spot != "/"]

    def _do_Get_Volume(self, o: Any, rest: Any, values: Any) -> Any:
        own = self.d.files.own
        return Item("Custom", {"DriveLetter": "C", "FriendlyName": "", "FileSystemType": "NTFS", "DriveType": "Fixed", "HealthStatus": "Healthy",
                               "SizeRemaining": f"{(own.size - own.used) / 2 ** 30:.2f} GB", "Size": f"{own.size / 2 ** 30:.2f} GB"})

    # --- programs and services -----------------------------------------------------------------------------------------------
    def _do_Get_Process(self, o: Any, rest: Any, values: Any) -> Any:
        names = [show(n).lower() for n in flat(o.get("name", rest[0] if rest else None))]
        numbers = [int(_num(n)) for n in flat(o.get("id"))]
        out = []
        for p in sorted(self.cmd.pool(), key=lambda p: p.name.lower()):
            base = p.name.removesuffix(".exe")
            if names and not any(fnmatch.fnmatchcase(base.lower(), n) for n in names) or numbers and p.pid not in numbers:
                continue
            out.append(Item("Process", {"Handles": 60 + p.pid % 700, "NPM(K)": p.memory // 1200 + 4, "PM(K)": p.memory * 3 // 4, "WS(K)": p.memory, "CPU(s)": round(p.used, 2),
                                        "Id": p.pid, "SI": int(self.cmd._session(p) != "Services"), "ProcessName": base, "Name": base, "CPU": round(p.used, 2),
                                        "WS": p.memory * 1024, "WorkingSet": p.memory * 1024, "StartTime": self.d.wall.date(p.started), "Path": p.command,
                                        "UserName": p.user, "_process": p}, f"System.Diagnostics.Process ({base})"))
        if (names and not any(c in names[0] for c in "*?") or numbers) and not out:
            what = f"the name \"{names[0]}\"" if names else f"the process identifier {numbers[0]}"
            raise PsError(f"Get-Process : Cannot find a process with {what}. Verify the process name and call the cmdlet again.")
        return out

    def _do_Stop_Process(self, o: Any, rest: Any, values: Any) -> Any:
        found = [v for v in flat(values) if isinstance(v, Item) and v.kind == "Process"] or self._do_Get_Process(
            {"name": o["name"]} if "name" in o else {"id": o.get("id", rest[0] if rest else 0)}, [], None)
        for one in found:
            p = one["_process"]
            if not self.t.account.almighty and p.user != self.t.account.name or not p.service and not p.stop:
                raise PsError(f"Stop-Process : Cannot stop process \"{one['Name']} ({p.pid})\" because of the following error: Access is denied")
            self.s.end(p, True)

    def _do_Start_Process(self, o: Any, rest: Any, values: Any) -> Any:
        line = [show(o.get("filepath", rest[0] if rest else "")), *map(show, flat(o.get("argumentlist", rest[1:])))]
        if line[0].lower().removesuffix(".exe") in ("powershell", "cmd"):
            return [f"{line[0]} opens in a window of its own, which there is none of here. Type it without Start-Process."]
        with self.t.behind(" ".join(line)):
            out = self.t.inner(line)
        return out.splitlines()

    def _service(self, s: Any) -> Item:
        kind = "Automatic" if self.s.is_enabled(s.name) else "Disabled" if self.s.marks.enabled.get(s.name) is False else "Manual"
        return Item("Service", {"Status": "Running" if s.running else "Stopped", "Name": s.name, "DisplayName": s.title, "ServiceName": s.name, "StartType": kind,
                                "CanStop": not s.essential}, s.name)

    def _services(self, o: Any, rest: Any, values: Any, name: str) -> "list[Any]":
        names = [show(n) for n in flat(o.get("name", rest[0] if rest else None))] or [v["Name"] if isinstance(v, Item) else show(v) for v in flat(values)]
        pool = sorted(self.s.services.values(), key=lambda s: s.name.lower())
        if "displayname" in o:
            return [s for s in pool if fnmatch.fnmatchcase(s.title.lower(), show(o["displayname"]).lower())]
        out = []
        for wanted in names:
            found = [s for s in pool if fnmatch.fnmatchcase(s.name.lower(), wanted.lower()) or s.title.lower() == wanted.lower()]
            if not found and not re.search("[*?]", wanted):
                raise PsError(f"{name} : Cannot find any service with service name '{wanted}'.\n    + CategoryInfo          : ObjectNotFound: ({wanted}:String) [{name}], "
                              "ServiceCommandException")
            out += found
        return out if names else pool if name == "Get-Service" else []

    def _do_Get_Service(self, o: Any, rest: Any, values: Any) -> Any:
        return [self._service(s) for s in self._services(o, rest, values, "Get-Service")]

    def _change(self, what: str, o: Any, rest: Any, values: Any) -> Any:
        name = f"{what.capitalize()}-Service"
        chosen = self._services(o, rest, values, name)
        for s in chosen:
            if not self.t.account.almighty or what != "start" and s.essential and what != "restart":
                raise PsError(f"{name} : Service '{s.title} ({s.name})' cannot be {'started' if what == 'start' else 'stopped'} due to the following error: "
                              f"Cannot open {s.name} service on computer '.'.")
            getattr(self.s, what)(s.name)
        return [self._service(s) for s in chosen] if "passthru" in o else None

    def _do_Start_Service(self, o: Any, rest: Any, values: Any) -> Any:
        return self._change("start", o, rest, values)

    def _do_Stop_Service(self, o: Any, rest: Any, values: Any) -> Any:
        return self._change("stop", o, rest, values)

    def _do_Restart_Service(self, o: Any, rest: Any, values: Any) -> Any:
        return self._change("restart", o, rest, values)

    def _do_Set_Service(self, o: Any, rest: Any, values: Any) -> Any:
        self._raised("Set-Service")
        for s in self._services(o, rest, values, "Set-Service"):
            if "startuptype" in o:
                self.s.enable(s.name, show(o["startuptype"]).lower().startswith("auto"))
            if "status" in o:
                (self.s.start if show(o["status"]).lower() == "running" else self.s.stop)(s.name)

    def _do_Get_ComputerInfo(self, o: Any, rest: Any, values: Any) -> Any:
        h, (total, used, _) = self.s.hardware, layout.memory(self.s)
        every = Item("List", {"WindowsProductName": "Windows 11 Pro", "WindowsVersion": "2009", "OsName": "Microsoft Windows 11 Pro", "OsVersion": layout.KERNEL["windows"],
                              "OsArchitecture": "64-bit", "CsName": self.d.hostname.upper(), "CsManufacturer": h.maker, "CsModel": h.model, "CsProcessors": h.processor,
                              "CsNumberOfLogicalProcessors": h.cores, "OsTotalVisibleMemorySize": total, "OsFreePhysicalMemory": total - used,
                              "OsUptime": str(self.s.now - self.s.booted), "CsDomain": self.d.resolver.domain or "WORKGROUP"})
        names = flat(o.get("property", rest))
        return self._do_Select_Object({"property": names}, [], [every]) if names else every

    def _do_Rename_Computer(self, o: Any, rest: Any, values: Any) -> Any:
        self._raised("Rename-Computer")
        new = show(o.get("newname", rest[0] if rest else ""))
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,14}", new):
            raise PsError(f"Rename-Computer : Skip computer '{self.d.hostname}' with new name '{new}' because the new name is not valid.")
        self.s.next_hostname = new
        if "restart" in o:
            return self.t.power(True)
        self._io.out.append(f"WARNING: The changes will take effect after you restart the computer {self.d.hostname}.\n")

    def _do_Restart_Computer(self, o: Any, rest: Any, values: Any) -> Any:
        self._raised("Restart-Computer")
        return self.t.power(True) or None

    def _do_Stop_Computer(self, o: Any, rest: Any, values: Any) -> Any:
        self._raised("Stop-Computer")
        return self.t.power(False) or None

    def _do_Get_EventLog(self, o: Any, rest: Any, values: Any) -> Any:
        return self._do_Get_WinEvent({"maxevents": o.get("newest", 50), "logname": o.get("logname", "System")}, [], None)

    def _do_Get_WinEvent(self, o: Any, rest: Any, values: Any) -> Any:
        level = {3: "Error", 4: "Warning"}
        out = [Item("Custom", {"TimeCreated": self.d.wall.date(n.time), "Id": 7036 if n.tag == "Service Control Manager" else 1, "LevelDisplayName": "Error" if n.severity <= 3 else
                               level.get(n.severity, "Information"), "ProviderName": n.tag, "Message": n.text}) for n in reversed(self.d.journal.notes)]
        return out[:int(o.get("maxevents", 100))]

    # --- accounts --------------------------------------------------------------------------------------------------------------
    def _do_Get_LocalUser(self, o: Any, rest: Any, values: Any) -> Any:
        name = show(o.get("name", rest[0] if rest else "")) if o.get("name") or rest else ""
        people = self.s.people
        people.sync()
        found = [a for a in people.all.values() if a.number != 18 and (not name or a.name.lower() == name.lower())]
        if name and not found:
            raise PsError(f"Get-LocalUser : User {name} was not found.")
        return [Item("Custom", {"Name": a.name, "Enabled": not a.locked, "Description": a.full}) for a in found]

    def _do_ConvertTo_SecureString(self, o: Any, rest: Any, values: Any) -> Any:
        return Item("Secret", {"_word": show(o.get("string", rest[0] if rest else ""))}, "System.Security.SecureString")

    def _do_New_LocalUser(self, o: Any, rest: Any, values: Any) -> Any:
        self._raised("New-LocalUser")
        name = show(o.get("name", rest[0] if rest else ""))
        if self.s.people.find(name):
            raise PsError(f"New-LocalUser : User {name} already exists.")
        who = self.s.people.make(name)
        who.full = show(o.get("description", o.get("fullname", "")))
        who.groups = ["None"]  # New-LocalUser puts nobody in a group
        word = o.get("password")
        if isinstance(word, Item):
            self.cmd.set_password(name, word["_word"])
        return Item("Custom", {"Name": name, "Enabled": True, "Description": who.full})

    def _do_Set_LocalUser(self, o: Any, rest: Any, values: Any) -> Any:
        self._raised("Set-LocalUser")
        name = show(o.get("name", rest[0] if rest else ""))
        if not self.s.people.find(name):
            raise PsError(f"Set-LocalUser : User {name} was not found.")
        if isinstance(o.get("password"), Item):
            self.cmd.set_password(name, o["password"]["_word"])

    def _do_Remove_LocalUser(self, o: Any, rest: Any, values: Any) -> Any:
        self.cmd._net_user([show(o.get("name", rest[0] if rest else "")), "/delete"])

    def _do_Get_LocalGroup(self, o: Any, rest: Any, values: Any) -> Any:
        return [Item("Custom", {"Name": g, "SID": f"S-1-5-32-{n}"}) for g, n in self.s.people.groups.items() if g not in ("SYSTEM", "None")]

    def _do_Get_LocalGroupMember(self, o: Any, rest: Any, values: Any) -> Any:
        group = show(o.get("group", o.get("name", rest[0] if rest else "")))
        found = next((g for g in self.s.people.groups if g.lower() == group.lower()), None)
        if not found:
            raise PsError(f"Get-LocalGroupMember : Group {group} was not found.")
        return [Item("Custom", {"ObjectClass": "User", "Name": f"{self.d.hostname.upper()}\\{n}", "PrincipalSource": "Local"}) for n in self.s.people.members(found) if n != "SYSTEM"]

    def _do_Add_LocalGroupMember(self, o: Any, rest: Any, values: Any) -> Any:
        self.cmd._net_group([show(o.get("group", rest[0] if rest else "")), *map(show, flat(o.get("member", rest[1:]))), "/add"])

    def _do_Remove_LocalGroupMember(self, o: Any, rest: Any, values: Any) -> Any:
        self.cmd._net_group([show(o.get("group", rest[0] if rest else "")), *map(show, flat(o.get("member", rest[1:]))), "/delete"])

    # --- the network --------------------------------------------------------------------------------------------------------------
    def _cards(self, o: Any, rest: Any = ()) -> "list[tuple[int, Any]]":
        name = o.get("interfacealias", o.get("name", rest[0] if rest else None))
        number = o.get("interfaceindex", o.get("ifindex"))
        found = [(n, i) for n, i in enumerate(self.d.interfaces.values(), 2) if (i.lasting or not i.physical and not isinstance(i, Tap)) and (name is None or fnmatch.fnmatchcase(self.d.shown_name(i.name).lower(), show(name).lower()) or
                                                                                 i.name == show(name)) and (number is None or n == int(_num(number)))]
        if not found and (name is not None or number is not None):
            raise PsError(f"No MSFT_NetAdapter objects found with property 'Name' equal to '{show(name if name is not None else number)}'. Verify the value of the property and retry.")
        return found

    def _do_Get_NetAdapter(self, o: Any, rest: Any, values: Any) -> Any:
        return [Item("Custom", {"Name": self.d.shown_name(i.name), "InterfaceDescription": "spectre-net virtual Ethernet adapter", "ifIndex": n,
                                "Status": "Up" if i.is_up else "Disconnected" if i.admin_up else "Disabled", "MacAddress": "" if i.point_to_point else i.mac.windows,
                                "LinkSpeed": f"{i.speed / 1e9:g} Gbps" if getattr(i, "speed", 0) >= 1e9 else f"{getattr(i, 'speed', 0) / 1e6:g} Mbps"}) for n, i in self._cards(o, rest)]

    def _switch(self, o: Any, rest: Any, values: Any, up: bool) -> None:
        self._raised("Enable-NetAdapter" if up else "Disable-NetAdapter")
        for _, i in self._cards(o if o.get("name") or o.get("interfacealias") or rest else {"name": flat(values)[0]["Name"]} if values else o, rest):
            i.set_admin(up)
            self.d._lasting()

    def _do_Enable_NetAdapter(self, o: Any, rest: Any, values: Any) -> Any:
        self._switch(o, rest, values, True)

    def _do_Disable_NetAdapter(self, o: Any, rest: Any, values: Any) -> Any:
        self._switch(o, rest, values, False)

    def _do_Restart_NetAdapter(self, o: Any, rest: Any, values: Any) -> Any:
        self._switch(o, rest, values, False)
        self.d.clock.run(1)
        self._switch(o, rest, values, True)

    def _do_Get_NetIPAddress(self, o: Any, rest: Any, values: Any) -> Any:
        family, out = show(o.get("addressfamily", "")).lower(), []
        for n, i in self._cards(o):
            dhcp = i.name in self.d.dhcp_clients
            six = [a for a in self.d.stack.v6.usable(i)] if i.is_up else []
            for a in [*([] if family == "ipv4" else six), *([] if family == "ipv6" else i.addresses)]:
                version = 6 if a.ip.version == 6 else 4
                out.append(Item("List", {"IPAddress": str(a.ip), "InterfaceIndex": n, "InterfaceAlias": self.d.shown_name(i.name), "AddressFamily": f"IPv{version}", "Type": "Unicast",
                                         "PrefixLength": a.prefix if version == 6 else a.network.prefixlen, "PrefixOrigin": "Dhcp" if dhcp and version == 4 else "Manual" if version == 4 else "WellKnown",
                                         "AddressState": "Preferred"}, str(a.ip)))
        if family != "ipv6" and "interfacealias" not in o and "interfaceindex" not in o:
            out.append(Item("List", {"IPAddress": "127.0.0.1", "InterfaceIndex": 1, "InterfaceAlias": "Loopback Pseudo-Interface 1", "AddressFamily": "IPv4", "Type": "Unicast",
                                     "PrefixLength": 8, "PrefixOrigin": "WellKnown", "AddressState": "Preferred"}, "127.0.0.1"))
        wanted = o.get("ipaddress", rest[0] if rest else None)
        return [x for x in out if wanted is None or x["IPAddress"] == show(wanted)]

    def _do_New_NetIPAddress(self, o: Any, rest: Any, values: Any) -> Any:
        self._raised("New-NetIPAddress")
        address, prefix = show(o.get("ipaddress", rest[0] if rest else "")), int(_num(o.get("prefixlength", 24)))
        if not is_any(address):
            raise PsError("New-NetIPAddress : The parameter is incorrect.")
        (_, card), *_rest = self._cards(o)
        if card.name in self.d.dhcp_clients:
            self.d.set_ip(card.name, None)
        if to_any(address).version == 6:
            self.d.add_ip6(card.name, f"{address}/{prefix}")
        elif card.has_ip(to_any(address)):
            raise PsError("New-NetIPAddress : Instance MSFT_NetIPAddress already exists")
        elif card.address:
            self.d.add_ip(card.name, f"{address}/{prefix}")
        else:
            self.d.set_ip(card.name, f"{address}/{prefix}")
        if "defaultgateway" in o:
            self.d.set_gateway(show(o["defaultgateway"]))
        return self._do_Get_NetIPAddress({"ipaddress": address}, [], None)

    _do_Set_NetIPAddress = _do_New_NetIPAddress

    def _do_Remove_NetIPAddress(self, o: Any, rest: Any, values: Any) -> Any:
        self._raised("Remove-NetIPAddress")
        wanted = [show(w["IPAddress"] if isinstance(w, Item) else w) for w in flat(o.get("ipaddress", rest[0] if rest else None)) or flat(values)]
        for i in list(self.d.interfaces.values()):
            for a in list(i.addresses):
                if not wanted or str(a.ip) in wanted:
                    self.d.remove_ip(i.name, str(a))

    def _do_Set_NetIPInterface(self, o: Any, rest: Any, values: Any) -> Any:
        self._raised("Set-NetIPInterface")
        for _, i in self._cards(o):
            if show(o.get("dhcp", "")).lower() == "enabled" and i.name not in self.d.dhcp_clients:
                self.d.set_ip(i.name, "dhcp")
                self.d.clock.run(15, until=lambda i=i: i.address is not None)

    def _do_Get_NetIPConfiguration(self, o: Any, rest: Any, values: Any) -> Any:
        out = []
        for n, i in self._cards(o, rest):
            rows = {"InterfaceAlias": self.d.shown_name(i.name), "InterfaceIndex": n, "InterfaceDescription": "spectre-net virtual Ethernet adapter",
                    "NetProfile.Name": self.d.resolver.domain or "Network"}
            if i.is_up:
                rows |= {"IPv4Address": str(i.ip) if i.ip else "", "IPv4DefaultGateway": self.t._gateway_for(i), "DNSServer": [str(s) for s in self.d.resolver.in_use]}
            else:
                rows["NetAdapter.Status"] = "Disconnected"
            out.append(Item("List", rows))
        return out

    def _do_Get_NetRoute(self, o: Any, rest: Any, values: Any) -> Any:
        out, wanted = [], o.get("destinationprefix", rest[0] if rest else None)
        numbers = {i: n for n, i in enumerate(self.d.interfaces.values(), 2)}
        for stack in (self.d.stack.v6, self.d.stack):
            for r in stack.routes():
                found = stack._resolve(r)
                if found and (wanted is None or str(r.network) == show(wanted)):
                    out.append(Item("Route", {"ifIndex": numbers.get(found[0], 1), "DestinationPrefix": str(r.network), "NextHop": str(r.next_hop or ("0.0.0.0" if r.network.version == 4 else "::")),
                                              "RouteMetric": 256 if r.source == "C" else r.distance, "ifMetric": 25, "InterfaceAlias": self.d.shown_name(found[0].name)}))
        return out

    def _do_New_NetRoute(self, o: Any, rest: Any, values: Any) -> Any:
        self._raised("New-NetRoute")
        network, via = show(o.get("destinationprefix", rest[0] if rest else "")), show(o.get("nexthop", ""))
        if any(r.network == to_any_network(network) for r in self.d.stack.static_routes):
            raise PsError("New-NetRoute : Instance MSFT_NetRoute already exists")
        self.d.add_route(network, via)
        return self._do_Get_NetRoute({"destinationprefix": network}, [], None)

    def _do_Remove_NetRoute(self, o: Any, rest: Any, values: Any) -> Any:
        self._raised("Remove-NetRoute")
        self.d.remove_route(show(o.get("destinationprefix", rest[0] if rest else "")), show(o["nexthop"]) if "nexthop" in o else None)

    def _do_Get_NetNeighbor(self, o: Any, rest: Any, values: Any) -> Any:
        numbers = {i: n for n, i in enumerate(self.d.interfaces.values(), 2)}
        now = self.d.clock.now
        out = [Item("Custom", {"ifIndex": numbers.get(i, 0), "IPAddress": str(ip), "LinkLayerAddress": e.mac.windows, "State": "Permanent" if e.static else "Reachable"
                               if now - e.updated < 30 else "Stale"}) for i, ip, e in self.t._neighbours()]
        return [Item("Custom", {"ifIndex": numbers.get(i, 0), "IPAddress": str(ip), "LinkLayerAddress": n.mac.windows, "State": state.capitalize()})
                for i, ip, n, state in self.t._neighbours6()] + out

    def _do_Get_NetTCPConnection(self, o: Any, rest: Any, values: Any) -> Any:
        names = {"LISTEN": "Listen", "ESTABLISHED": "Established", "TIME_WAIT": "TimeWait", "CLOSE_WAIT": "CloseWait", "SYN_SENT": "SynSent", "SYN_RCVD": "SynReceived",
                 "FIN_WAIT_1": "FinWait1", "FIN_WAIT_2": "FinWait2", "LAST_ACK": "LastAck"}
        out = []
        for kind, here, there, state in self.t._sockets():
            if not kind.startswith("tcp"):
                continue
            (a, _, p), (b, _, q) = here.rpartition(":"), there.rpartition(":")
            row = Item("Custom", {"LocalAddress": a, "LocalPort": int(p), "RemoteAddress": b, "RemotePort": int(q) if q.isdigit() else 0, "State": names.get(state, state)})
            if all(self._same(row.find(k), v) for k, v in o.items() if row.find(k) is not MISSING):
                out.append(row)
        return out

    def _do_Get_DnsClientServerAddress(self, o: Any, rest: Any, values: Any) -> Any:
        return [Item("Custom", {"InterfaceAlias": self.d.shown_name(i.name), "InterfaceIndex": n, "AddressFamily": "IPv4", "ServerAddresses": [str(s) for s in self.d.resolver.servers]})
                for n, i in self._cards(o) if not i.point_to_point]

    def _do_Set_DnsClientServerAddress(self, o: Any, rest: Any, values: Any) -> Any:
        self._raised("Set-DnsClientServerAddress")
        self._cards(o)
        if o.get("resetserveraddresses"):
            self.d.set_dns()
            for client in self.d.dhcp_clients.values():
                if client.lease and client.lease.dns:
                    self.d.set_dns(*map(str, client.lease.dns))
            self.d.resolver.from_dhcp = True
            return
        self.d.set_dns(*map(show, flat(o.get("serveraddresses", rest[-1] if rest else None))))

    def _do_Resolve_DnsName(self, o: Any, rest: Any, values: Any) -> Any:
        from ..services.dns import reverse_name
        name, kind = show(o.get("name", rest[0] if rest else "")), show(o.get("type", rest[1] if rest[1:] else "")).upper()
        if is_any(name):
            name, kind = reverse_name(name), kind or "PTR"
        try:
            records = self.d.query(name, kind or "A", to_any(show(o["server"])) if "server" in o else None) if "server" in o else self.d.query(name, kind or "A")
            if not kind:
                try:
                    records = (*self.d.query(name, "AAAA"), *records)
                except SpectreError:
                    pass
        except NameNotFoundError:
            raise PsError(f"Resolve-DnsName : {name} : DNS name does not exist") from None
        except SpectreError:
            raise PsError(f"Resolve-DnsName : {name} : This operation returned because the timeout period expired") from None
        def more(r: Any) -> "dict[str, Any]":
            words = r.value.split()
            if r.type == "MX":
                return {"NameExchange": words[1], "Preference": int(words[0])}
            if r.type == "SOA":
                return dict(zip(("PrimaryServer", "NameAdministrator", "SerialNumber", "TimeToZoneRefresh", "TimeToZoneFailureRetry", "TimeToExpiration", "DefaultTTL"), words))
            if r.type == "SRV":
                return {"NameTarget": words[3], "Priority": int(words[0]), "Weight": int(words[1]), "Port": int(words[2])}
            return {{"A": "IPAddress", "AAAA": "IPAddress", "TXT": "Strings"}.get(r.type, "NameHost"): r.value}
        return [Item("Custom", {"Name": r.name, "Type": r.type, "TTL": r.ttl, "Section": "Answer", **more(r)}, str(r.value)) for r in dict.fromkeys(records)]

    def _do_Get_DnsClientCache(self, o: Any, rest: Any, values: Any) -> Any:
        return [Item("Custom", {"Entry": name, "RecordName": r.name, "RecordType": r.type, "Status": "Success", "TimeToLive": round(until - self.d.clock.now), "Data": r.value})
                for (name, _), (until, message) in self.d.resolver.cache.items() if until > self.d.clock.now for r in message.answers]

    def _do_Clear_DnsClientCache(self, o: Any, rest: Any, values: Any) -> Any:
        self.d.resolver.cache.clear()

    def _do_Test_Connection(self, o: Any, rest: Any, values: Any) -> Any:
        host, count = show(o.get("computername", o.get("targetname", rest[0] if rest else ""))), int(_num(o.get("count", 4)))
        try:
            ip = self.d.resolve(host)
            replies = self.d.ping(ip, count).replies
        except SpectreError:
            if "quiet" in o:
                return False
            raise PsError(f"Test-Connection : Testing connection to computer '{host}' failed: No such host is known") from None
        if "quiet" in o:
            return any(r.ok for r in replies)
        out = []
        for r in replies:
            if r.ok:
                out.append(Item("Custom", {"Source": self.d.hostname.upper(), "Destination": host, "IPV4Address": str(ip), "Bytes": 32, "Time(ms)": round((r.rtt or 0) * 1000)}))
            else:
                self._io.err.append(f"Test-Connection : Testing connection to computer '{host}' failed: Error due to lack of resources\n")
                self.good = False
        return out

    def _do_Test_NetConnection(self, o: Any, rest: Any, values: Any) -> Any:
        args = [x for k, v in o.items() for x in ([f"-{k}"] if v is True else [f"-{k}", show(v)])]
        return Exact(self.t.commands["test-netconnection"][0]([*map(show, rest), *args]).rstrip("\n") + "\n\n")

    def _do_Invoke_WebRequest(self, o: Any, rest: Any, values: Any) -> Any:
        url = show(o.get("uri", rest[0] if rest else ""))
        url = url if "://" in url else "http://" + url
        try:
            answer = self.d.http_request(url)
            status, body = answer.status, answer.body.decode("utf-8", "replace")
        except NameNotFoundError:
            raise PsError(f"Invoke-WebRequest : The remote name could not be resolved: '{re.sub('^.*://|[/:].*$', '', url)}'") from None
        except SpectreError as exc:
            raise PsError(f"Invoke-WebRequest : Unable to connect to the remote server ({exc.message})") from None
        if status >= 400:
            raise PsError(f"Invoke-WebRequest : The remote server returned an error: ({status}).")
        if "outfile" in o:
            self.d.clock.run((claimed(answer.body)[0] - len(answer.body)) / 1.1e8)
            self.disk.write_bytes(show(o["outfile"]), answer.body)
            return None
        return Item("List", {"StatusCode": status, "StatusDescription": "OK", "Content": body, "RawContentLength": len(body.encode())}, body)

    def _do_Invoke_RestMethod(self, o: Any, rest: Any, values: Any) -> Any:
        found = self._do_Invoke_WebRequest(o, rest, values)
        return found["Content"] if found else None


class _Reader:
    """Reads one expression, and works it out on the way."""

    LEVELS = (("-and", "-or"), ("-eq", "-ne", "-gt", "-ge", "-lt", "-le", "-like", "-notlike", "-match", "-notmatch", "-contains", "-notcontains", "-in", "-notin", "-replace",
                                "-split", "-join", "-is", "-ceq", "-cne", "-clike", "-cmatch", "-ieq"), ("+", "-"), ("*", "/", "%"), ("-f",), ("..",))

    def __init__(self, ps: PowerShell, text: str) -> None:
        self.ps, self.text, self.at = ps, text.strip(), 0

    def _peek(self) -> "re.Match[str] | None":
        return TOKEN.match(self.text, self.at)

    def _mark(self) -> str:
        found = self._peek()
        return (found["mark"] or found["op"] or "").lower() if found else ""

    def whole(self) -> Any:
        found = self._list()
        if self.text[self.at:].strip():
            raise PsError(f"Unexpected token '{self.text[self.at:].split()[0]}' in expression or statement.")
        return found

    def _list(self) -> Any:
        first = self._level(0)
        if self._mark() != ",":
            return first
        out = [first]
        while self._mark() == ",":
            self.at = self._peek().end()  # type: ignore[union-attr]
            out.append(self._level(0))
        return out

    def _level(self, n: int) -> Any:
        if n == len(self.LEVELS):
            return self._one()
        found = self._level(n + 1)
        while self._mark() in self.LEVELS[n]:
            how = self._mark()
            self.at = self._peek().end()  # type: ignore[union-attr]
            if how in ("-f", "-replace", "-in", "-notin", "-contains", "-join", "-split"):
                other = self._level(n + 1)
                if self._mark() == ",":
                    more = [other]
                    while self._mark() == ",":
                        self.at = self._peek().end()  # type: ignore[union-attr]
                        more.append(self._level(n + 1))
                    other = more
            else:
                other = self._level(n + 1)
            found = self.ps._two(how, found, other)
        return found

    def _one(self) -> Any:
        found = self._peek()
        if not found:
            raise PsError("You must provide a value expression.")
        self.at, kind = found.end(), found.lastgroup
        text = found[kind]  # type: ignore[index]
        value: Any = None
        if kind == "text":
            value = self.ps._text(text[1:-1].replace('""', '"'))
        elif kind == "plain":
            value = text[1:-1].replace("''", "'")
        elif kind == "here":
            value = self.ps._text(text[3:-3]) if text[1] == '"' else text[3:-3]
        elif kind == "number":
            value = number_of(text)
        elif kind == "variable":
            value = self.ps._get(text[1:])
        elif kind == "type":
            return self._type(text[1:-1].lower())
        elif text.lower() in ("-not", "!"):
            return not true(self._one())
        elif text == "-":
            return -_num(self._one())
        elif text == ",":
            return [self._one()]
        elif text in ("(", "$(", "@("):
            inside, self.at = _inside(self.text, self.at - 1)
            values = [v for s in statements(inside) for v in self.ps._statement(s)]
            value = values if text == "@(" or len(values) > 1 else values[0] if values else None
        elif text == "@{":
            inside, self.at = _inside(self.text, self.at - 1)
            rows = {}
            for line in cut(inside.replace("\n", ";"), ";"):
                name, given, rest = line.partition("=")
                if given:
                    rest = rest.strip()
                    rows[name.strip().strip("\"'")] = Block(rest[1:-1]) if rest.startswith("{") else self.ps.value(rest)
            value = Item("Table", rows)
        elif text == "{":
            inside, self.at = _inside(self.text, self.at - 1)
            value = Block(inside)
        else:
            raise PsError(f"Unexpected token '{text}' in expression or statement.")
        return self._after(value)

    def _after(self, value: Any) -> Any:
        """.Name, .Method(...) and [0]"""
        while True:
            rest = self.text[self.at:]
            name = re.match(r"\.([A-Za-z_]\w*)", rest)
            if name:
                self.at += name.end()
                if self.text[self.at:self.at + 1] == "(":
                    inside, self.at = _inside(self.text, self.at)
                    value = self.ps.method(value, name[1], [self.ps.value(p) for p in cut(inside, ",") if p.strip()])
                else:
                    value = self.ps.property(value, name[1])
            elif rest.startswith("["):
                inside, self.at = _inside(self.text, self.at)
                spot = self.ps.value(inside)
                if isinstance(value, Item):
                    found = value.find(show(spot))
                    value = None if found is MISSING else found
                else:
                    rows = value if isinstance(value, (list, str)) else flat(value)
                    picked = [rows[int(_num(s))] for s in flat(spot) if -len(rows) <= int(_num(s)) < len(rows)]
                    value = picked if isinstance(spot, list) else picked[0] if picked else None
            else:
                return value

    def _type(self, name: str) -> Any:
        found = re.match(r"::(\w+)(\()?", self.text[self.at:])
        if found:
            self.at += found.end()
            args: "list[Any]" = []
            if found[2]:
                inside, self.at = _inside(self.text, self.at - 1)
                args = [self.ps.value(p) for p in cut(inside, ",") if p.strip()]
            import math
            low = found[1].lower()
            if name in ("math", "system.math"):
                known: "dict[str, Callable[..., Any]]" = {"round": lambda x, n=0: round(x, int(n)) if n else int(round(x)), "floor": math.floor, "ceiling": math.ceil, "abs": abs,
                                                          "max": max, "min": min, "sqrt": math.sqrt, "pow": pow, "pi": lambda: math.pi}
                if low in known:
                    return known[low](*args)
            if name in ("datetime", "system.datetime") and low in ("now", "utcnow"):
                return self._after(self.ps.d.wall.date())
            raise PsError(f"Method invocation failed because [{name}] does not contain a method named '{found[1]}'.")
        value = self._one()
        if name in ("int", "int32", "int64", "long"):
            return round(_num(value))
        if name in ("double", "float", "decimal"):
            return float(_num(value))
        if name == "string":
            return show(value)
        if name in ("bool", "switch"):
            return true(value)
        if name in ("array", "string[]", "int[]"):
            return flat(value)
        if name == "pscustomobject" and isinstance(value, Item):
            return Item("Custom", dict(value))
        return value


# --- cutting text up -----------------------------------------------------------------------------------
PAIRS = {"(": ")", "{": "}", "[": "]"}


def _walk(text: str, at: int = 0) -> "Iterator[tuple[int, str, int]]":
    """Each place outside quotes, with the letter there and how deep it is in brackets."""
    deep = 0
    while at < len(text):
        c = text[at]
        if c == "`":
            at += 2
            continue
        if c in "\"'" and not (c == "'" and False):
            end = at + 1
            while end < len(text) and text[end] != c:
                end += 2 if c == '"' and text[end] == "`" else 1
            at = end + 1
            continue
        if c == "#" and (at == 0 or text[at - 1] in " \t\n;"):
            end = text.find("\n", at)
            at = len(text) if end < 0 else end
            continue
        deep -= c in ")}]"
        yield at, c, deep
        deep += c in "({["
        at += 1


def _inside(text: str, at: int) -> "tuple[str, int]":
    """What is between the bracket here and its other half, and the place behind it."""
    for n, c, deep in _walk(text, at):
        if n > at and deep <= 0 and c in ")}]":
            return text[at + 1:n], n + 1
    raise PsError(f"Missing closing '{PAIRS.get(text[at:at + 1], ')')}' in statement block or expression.")


def _round(text: str) -> "tuple[str, str]":
    at = text.find("(")
    if at < 0 or text[:at].strip():
        raise PsError("Missing '(' in statement.")
    inside, end = _inside(text, at)
    return inside, text[end:]


def _block(text: str) -> "tuple[str, str]":
    at = text.find("{")
    if at < 0 or text[:at].strip():
        raise PsError("Missing statement block.")
    inside, end = _inside(text, at)
    return inside, text[end:]


def cut(text: str, mark: str) -> "list[str]":
    """Split at a mark that is outside quotes and brackets."""
    spots = [n for n, c, deep in _walk(text) if c == mark and not deep]
    return [text[a + 1:b] for a, b in zip([-1, *spots], [*spots, len(text)])]


def _unquoted(text: str) -> str:
    """The same with everything in quotes or brackets blanked out, and the places kept."""
    keep = {n for n, _, deep in _walk(text) if not deep}
    return "".join(c if n in keep else "\x01" for n, c in enumerate(text))


def statements(text: str) -> "list[str]":
    spots = []
    for n, c, deep in _walk(text):
        if c in ";\n" and not deep:
            rest, before = text[n + 1:].lstrip(), text[:n].rstrip()
            if c == "\n" and (re.match(r"(else|elseif|catch|finally)\b", rest, re.I) or before.endswith(("|", ",", "`")) or rest.startswith("|")):
                continue
            spots.append(n)
    parts = [text[a + 1:b] for a, b in zip([-1, *spots], [*spots, len(text)])]
    bare = []
    for part in parts:
        keep = {n for n, _, _ in _walk(part)}
        note = next((n for n in keep if False), None)
        part = part if note is None else part[:note]
        part = re.sub(r"(^|[ \t;])#[^\n\"']*$", r"\1", part, flags=re.M)
        if part.strip():
            bare.append(part.strip())
    return bare


def arguments(text: str) -> "Iterator[str]":
    """The words of a command, with quotes and brackets kept together."""
    now, last = "", 0
    spots = [(n, c, deep) for n, c, deep in _walk(text)]
    known = {n: (c, deep) for n, c, deep in spots}
    for n, c in enumerate(text):
        if n in known and c in " \t\n" and not known[n][1]:
            if now and not (now.endswith(",") or text[n:].lstrip().startswith(",")):
                yield now
                now = ""
            continue
        now += c
        last = n
    if now:
        yield now


def _num(value: Any) -> Any:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, float)):
        return value
    if value is None:
        return 0
    if isinstance(value, datetime):
        return value.timestamp()
    text = show(value).strip()
    if re.fullmatch(r"-?\d+", text):
        return int(text)
    try:
        return float(text)
    except ValueError:
        raise PsError(f"Cannot convert value \"{text}\" to type \"System.Int32\". Error: \"Input string was not in a correct format.\"") from None


def _strftime(text: str) -> str:
    """yyyy-MM-dd as %Y-%m-%d."""
    known = {"yyyy": "%Y", "yy": "%y", "MMMM": "%B", "MMM": "%b", "MM": "%m", "dddd": "%A", "ddd": "%a", "dd": "%d", "HH": "%H", "hh": "%I", "mm": "%M", "ss": "%S", "tt": "%p",
             "fff": "%f", "o": "%Y-%m-%dT%H:%M:%S"}
    return re.sub(r"yyyy|yy|M{2,4}|d{2,4}|HH|hh|mm|ss|tt|fff|^o$", lambda m: known[m[0]], text)


def _format(text: str, values: "list[Any]") -> str:
    def one(m: "re.Match[str]") -> str:
        value, how = values[int(m[1])] if int(m[1]) < len(values) else "", m[3] or ""
        if isinstance(value, datetime) and how:
            out = f"{value:{_strftime(how)}}"
        elif re.fullmatch("[nNfF]\\d*", how):
            out = format(_num(value), f"{',' if how[0] in 'nN' else ''}.{how[1:] or 2}f")
        elif re.fullmatch("[dD]\\d+", how):
            out = str(int(_num(value))).zfill(int(how[1:]))
        elif re.fullmatch("[xX]\\d*", how):
            out = format(int(_num(value)), f"0{how[1:] or 1}{how[0]}")
        elif re.fullmatch("[pP]\\d*", how):
            out = f"{_num(value) * 100:.{how[1:] or 2}f} %"
        else:
            out = show(value)
        wide = int(m[2][1:]) if m[2] else 0
        return out.ljust(-wide) if wide < 0 else out.rjust(wide)
    return re.sub(r"\{(\d+)(,-?\d+)?(?::([^}]+))?\}", one, text)


# --- what is shown at the end ---------------------------------------------------------------------------
COLUMNS = {"Process": ("Handles", "NPM(K)", "PM(K)", "WS(K)", "CPU(s)", "Id", "SI", "ProcessName"), "Service": ("Status", "Name", "DisplayName"),
           "Group": ("Count", "Name", "Group"), "Table4": ("Success", "Restart Needed", "Exit Code", "Feature Result"),
           "DnsZone": ("ZoneName", "ZoneType", "IsAutoCreated", "IsDsIntegrated", "IsReverseLookupZone", "IsSigned"),
           "DnsRecord": ("HostName", "RecordType", "Type", "Timestamp", "TimeToLive", "RecordData"), "Route": ("ifIndex", "DestinationPrefix", "NextHop", "RouteMetric", "ifMetric"),
           "VM": ("Name", "State", "CPUUsage(%)=CPUUsage", "MemoryAssigned(M)=_Memory", "Uptime", "Status", "Version"), "VMSwitch": ("Name", "SwitchType", "NetAdapterInterfaceDescription"),
           "VMNic": ("Name", "IsManagementOs", "VMName", "SwitchName", "MacAddress", "Status", "IPAddresses"),
           "VMDisk": ("VMName", "ControllerType", "ControllerNumber", "ControllerLocation", "Path"),
           "VMSnapshot": ("VMName", "Name", "SnapshotType", "CreationTime", "ParentSnapshotName")}


def _cell(value: Any) -> str:
    return "{" + ", ".join(map(show, value)) + "}" if isinstance(value, list) else show(value)


def _table(rows: "list[Item]", columns: "list[str]") -> str:
    """A column may be written as TITLE=NAME."""
    names, columns = [c.rpartition("=")[2] for c in columns], [c.partition("=")[0] for c in columns]
    right = {c for c, n in zip(columns, names) if all(isinstance(r.find(n), (int, float)) and not isinstance(r.find(n), bool) or r.find(n) in (None, MISSING) for r in rows)
             and any(isinstance(r.find(n), (int, float)) for r in rows)}
    cells = [[_cell(r.find(n)).split("\n")[0][:60] for n in names] for r in rows]
    wide = [max(len(c), *(len(row[n]) for row in cells)) for n, c in enumerate(columns)]

    def line(values: "list[str]") -> str:
        return " ".join(f"{v:>{w}}" if c in right else f"{v:<{w}}" for v, w, c in zip(values, wide, columns)).rstrip()
    return "\n".join(["", line(columns), line(["-" * len(c) for c in columns]), *(line(row) for row in cells), "", ""])


def _listed(row: Item) -> str:
    names = [k for k in row if not k.startswith("_")]
    wide = max(map(len, names), default=0)
    return "\n".join(f"{n:<{wide}} : " + _cell(row[n]).replace("\n", "\n" + " " * (wide + 3)) for n in names).rstrip(" ") + "\n"


def formatted(values: "list[Any]", ps: PowerShell, how: str = "") -> str:
    """Text for everything that comes out of a pipeline."""
    out: "list[str]" = []
    at = 0
    values = flat(values)
    while at < len(values):
        value = values[at]
        if isinstance(value, Exact):
            out.append(value)
            at += 1
            continue
        if not isinstance(value, Item):
            if isinstance(value, datetime):
                out.append(f"\n{value:%A}, {value:%B} {value.day}, {value.year} {value.hour % 12 or 12}:{value:%M:%S %p}\n\n")
            else:
                out.append("".join(show(v) + "\n" for v in flat(value)) if isinstance(value, list) else show(value) + "\n")
            at += 1
            continue
        kind, rows = value.kind, [value]
        folder = value.get("Directory")
        while at + len(rows) < len(values) and isinstance(values[at + len(rows)], Item):
            following = values[at + len(rows)]
            same = following.kind == kind or {following.kind, kind} <= {"File", "Folder"} and following.get("Directory") == folder
            if not same or kind in ("File", "Folder") and following.get("Directory") != folder:
                break
            rows.append(following)
        at += len(rows)
        if kind in ("File", "Folder") and not how:
            out.append(f"\n\n    Directory: {folder or value['FullName']}\n\n\nMode                 LastWriteTime         Length Name\n"
                       "----                 -------------         ------ ----\n" + "".join(
                           f"{r['Mode']:<13}{r['LastWriteTime'].month:>5}/{r['LastWriteTime'].day}/{r['LastWriteTime'].year}  {r['LastWriteTime'].hour % 12 or 12:>2}:{r['LastWriteTime']:%M %p} "
                           f"{'' if r['Length'] is None else r['Length']:>14} {r['Name']}\n" for r in rows) + "\n")
        elif kind == "Path":
            out.append(_table(rows, ["Path"]))
        elif kind == "Match":
            out.append("\n" + "\n".join(map(show, rows)) + "\n\n")
        elif kind == "Secret":
            out.append("System.Security.SecureString\n" * len(rows))
        elif kind == "Table" and how != "list":
            for r in rows:
                out.append(_table([Item("Custom", {"Name": k, "Value": v}) for k, v in r.items()], ["Name", "Value"]))
        elif how == "table" or how != "list" and (kind in COLUMNS or kind != "List" and len([k for k in value if not k.startswith("_")]) <= 4 + 3 * (kind == "Custom")):
            columns = list(COLUMNS.get(kind, [k for k in value if not k.startswith("_")]))
            out.append(_table(rows, columns))
        else:
            out.append("\n" + "\n".join(_listed(r) for r in rows) + "\n")
    return "".join(out)


__all__ = ["PowerShell"]
