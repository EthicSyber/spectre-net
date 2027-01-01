"""grep, sed, awk, sort and the others that read text and print text."""
from __future__ import annotations

import base64
import hashlib
import posixpath
import re
import shlex
from dataclasses import dataclass
from datetime import timedelta
from difflib import unified_diff
from functools import cmp_to_key
from typing import TYPE_CHECKING, Any, Callable, Iterable

from ..errors import SpectreError, TerminalError
from .awk import Awk
from .disk import reason
from .shell import Exact, Io, escaped
from .unix_files import options

if TYPE_CHECKING:
    from .host import HostTerminal
    from .unix_files import Table

CLASSES = {"alpha": "a-zA-Z", "digit": "0-9", "alnum": "a-zA-Z0-9", "space": r"\s", "upper": "A-Z", "lower": "a-z", "punct": r"!-/:-@\[-`{-~",
           "blank": r" \t", "xdigit": "0-9a-fA-F"}


def pattern(text: str, extended: bool, flags: int = 0) -> "re.Pattern[str]":
    """A POSIX regular expression. In basic ones, ( ) { } + ? and | are ordinary characters until a \\ stands before them."""
    out, at = [], 0
    while at < len(text):
        c = text[at]
        if c == "[":
            end = at + 1 + (text[at + 1:at + 2] == "^")
            end += text[end:end + 1] == "]"
            while end < len(text) and text[end] != "]":
                end = text.index(":]", end) + 2 if text.startswith("[:", end) and ":]" in text[end:] else end + 1
            if end >= len(text):
                raise TerminalError("Unmatched [, [^, [:, [., or [=")
            inside = re.sub(r"\[:(\w+):]", lambda m: "\0" + m[1] + "\0", text[at + 1:end]).replace("\\", "\\\\").replace("[", "\\[")
            inside = re.sub("\0(\\w+)\0", lambda m: CLASSES.get(m[1], ""), inside)
            lead = "^" * inside.startswith("^")
            inside = inside[len(lead):]
            out.append("[" + lead + ("\\" + inside if inside.startswith("]") else inside) + "]")
            at = end + 1
            continue
        if c == "\\" and at + 1 < len(text):
            n = text[at + 1]
            at += 2
            if n in "(){}+?|" and not extended:
                out.append(n)
            elif n in "<>":
                out.append(r"\b")
            else:
                out.append("\\" + n)
            continue
        out.append("\\" + c if c in "(){}+?|" and not extended or c == "*" and not out else c)
        at += 1
    try:
        return re.compile("".join(out), flags)
    except re.error as exc:
        raise TerminalError({"missing ), unterminated subpattern": "Unmatched ( or \\(", "unbalanced parenthesis": "Unmatched ) or \\)"}.get(
            exc.msg, "Invalid regular expression")) from None


def _rows(lines: "Iterable[str]") -> Exact:
    """Every line with its end, also when the last ones are empty."""
    return Exact("".join(line + "\n" for line in lines))


class TextCommands:
    def __init__(self, terminal: "HostTerminal") -> None:
        self.t, self.d, self.disk = terminal, terminal.device, terminal.disk

    def commands(self) -> "Table":
        return {
            "echo": (self.echo, "repeat some text (echo TEXT > FILE, echo TEXT >> FILE)"),
            "printf": (self.printf, 'the same with a pattern (printf "%-10s %d\\n" eth0 5)'),
            "grep": (self.grep, "only show lines with a text (-i -v -c -n -r -l -w -o -q -E -A 2 -B 2)"),
            "egrep": (lambda args: self.grep(["-E", *args]), "grep -E"),
            "head": (lambda args: self.part(args, False), "the first lines (-n 10)"),
            "tail": (lambda args: self.part(args, True), "the last lines (-n 10, -f keeps watching)"),
            "less": (self.less, "look at a file"),
            "more": (self.less, "the same"),
            "wc": (self.wc, "count lines, words and letters (-l)"),
            "sort": (self.sort, "put lines in order (-n numbers, -r backwards, -u once, -k 2 by column, -t , -h)"),
            "uniq": (self.uniq, "leave out lines that repeat the one before (-c count them, -d, -u)"),
            "cut": (self.cut, "pick columns (cut -d: -f1 /etc/passwd)"),
            "tr": (self.tr, "swap letters for others (tr a-z A-Z, -d delete, -s squeeze)"),
            "sed": (self.sed, "change text on its way through (sed -i 's/old/new/g' FILE, sed -n '2,5p')"),
            "awk": (self.awk, "work with columns (awk '{print $1}', -F:)"),
            "tee": (self.tee, "write what passes by into a file too (-a at its end)"),
            "xargs": (self.xargs, "give what passes by to a command (-n 1, -I {})"),
            "seq": (self.seq, "count"),
            "tac": (lambda args: _rows(reversed(self._lines(args))), "the last line first"),
            "rev": (lambda args: _rows(x[::-1] for x in self._lines(args)), "every line backwards"),
            "split": (self.split, "cut a file into pieces (-l 1000 lines, -b 1M, -n 4)"),
            "nl": (lambda args: self.disk.t.commands["cat"][0](["-n" if "-ba" in args else "-b", *(a for a in args if a not in ("-ba", "-bt"))]), "number the lines"),
            "paste": (self.paste, "put files side by side (-d, -s)"),
            "column": (self.column, "line up columns (-t)"),
            "diff": (self.diff, "what is different between two files (-u)"),
            "base64": (self.base64, "write bytes as letters (-d back)"),
            "md5sum": (lambda args: self.sums(args, "md5"), "a number that says whether a file was changed"),
            "sha256sum": (lambda args: self.sums(args, "sha256"), "the same, and safe"),
            "sleep": (self.sleep, "wait so many seconds"),
            "yes": (lambda args: "\n".join([" ".join(args) or "y"] * 100), "say y, again and again (100 times here)"),
            "comm": (self.comm, "what two sorted files have in common (-1 -2 -3 leave out a column)"),
            "fold": (self.fold, "break long lines (-w 80)"),
            "expr": (self.expr, "work something out (expr 3 + 4)"),
            "shuf": (self.shuf, "put lines in any order (-n 1, -i 1-6, -e a b c)"),
            "sha1sum": (lambda args: self.sums(args, "sha1"), "an older one"),
            "strings": (lambda args: "\n".join(re.findall(r"[ -~]{4,}", self._text(args))), "readable text in a file"),
        }

    # --- where the text comes from ---------------------------------------------------------------------------
    def _text(self, names: "list[str]", who: str = "") -> str:
        if not names:
            return self.t.take_input()
        out = []
        for name in names:
            try:
                out.append(self.t.take_input() if name == "-" else self.disk.read(name))
            except SpectreError as exc:
                self.t.complain(f"{who or self.t.running}: " + ("cannot read: " if self.t.running == "sort" and not self.t.mac else "") + exc.message)
        return "".join(t if t.endswith("\n") or n == len(out) - 1 or not t else t + "\n" for n, t in enumerate(out))

    def _lines(self, names: "list[str]") -> "list[str]":
        return self._text([n for n in names if not n.startswith("-") or n == "-"]).splitlines()

    # --- making text -------------------------------------------------------------------------------------------
    def echo(self, args: "list[str]") -> str:
        flags = ""
        while args and re.fullmatch("-[neE]+", args[0]):
            flags, args = flags + args[0][1:], args[1:]
        text = " ".join(args)
        return Exact((escaped(text) if "e" in flags or self.t.mac else text) + "\n" * ("n" not in flags))

    def printf(self, args: "list[str]") -> str:
        if not args:
            raise TerminalError("usage: printf [-v var] format [arguments]")
        form, rest, out = args[0], list(args[1:]), []
        while True:
            before = len(rest)

            def one(m: "re.Match[str]") -> str:
                if m[0] == "%%":
                    return "%"
                value = rest.pop(0) if rest else ""
                kind = m[2]
                if kind in "di":
                    if value and not re.fullmatch(r"[-+]?\d+", value):
                        self.t.complain(f"{self.t.shell.me}printf: {value}: invalid number")
                    return ("%" + m[1] + "d") % int(value if re.fullmatch(r"[-+]?\d+", value) else 0)
                if kind in "xXou":
                    return ("%" + m[1] + kind.replace("u", "d")) % int(value or 0)
                if kind in "feEgG":
                    return ("%" + m[1] + kind) % float(value or 0)
                if kind == "c":
                    return value[:1]
                if kind == "q":
                    value = re.sub(r"([^\w@%+=:,./-])", r"\\\1", value) or "''"
                return ("%" + m[1] + "s") % (escaped(value) if kind == "b" else value)
            out.append(re.sub(r"%([-+ 0#]*\d*(?:\.\d+)?)([diouxXeEfgGcsbq])|%%", one, escaped(form)))
            if not rest or len(rest) == before:
                break
        return Exact("".join(out))

    def seq(self, args: "list[str]") -> str:
        opts, names = options([a if not re.fullmatch(r"-\d+(\.\d+)?", a) else "\0" + a for a in args], "w", "s")
        values = [float(n.strip("\0")) for n in names if re.fullmatch(r"\0?-?\d+(\.\d+)?", n)]
        if not 1 <= len(values) <= 3 or len(values) != len(names):
            raise TerminalError(f"invalid floating point argument: '{names[0]}'" if names else "missing operand")
        first, step, last = (1.0, 1.0, values[0]) if len(values) == 1 else (values[0], 1.0, values[1]) if len(values) == 2 else tuple(values)
        count = min(int((last - first) / step + 1e-9) + 1, 100_000) if step else 0
        out = [f"{first + n * step:g}" if abs(first) < 1e6 else str(int(first + n * step)) for n in range(max(count, 0))]
        if "w" in opts:
            out = [x.zfill(max(map(len, out))) for x in out]
        return opts.get("s", "\n").join(out)

    # --- searching ------------------------------------------------------------------------------------------------
    def grep(self, args: "list[str]") -> str:
        args = [f"-C{a[1:]}" if re.fullmatch(r"-\d+", a) else a for a in args]
        opts, rest = options(args, "ivcnrRlLwoqEFGPHhsxa", "ABCem", {
            "ignore-case": "i", "invert-match": "v", "count": "c", "line-number": "n", "recursive": "r", "color": "a", "only-matching": "o",
            "quiet": "q", "word-regexp": "w", "extended-regexp": "E", "fixed-strings": "F", "files-with-matches": "l", "regexp": "e"}, "e")
        if "e" not in opts and not rest:
            raise TerminalError("use: grep [OPTION]... PATTERNS [FILE]...")
        text = opts["e"] if "e" in opts else rest.pop(0)
        flags = re.I if "i" in opts else 0
        sources = text.split("\n")
        parts = [re.compile(re.escape(s), flags) if "F" in opts else re.compile(s, flags) if "P" in opts else pattern(s, "E" in opts, flags)
                 for s in sources]

        def spots(line: str) -> "list[re.Match[str]]":
            found = [m for p in parts for m in p.finditer(line)]
            if "w" in opts:
                found = [m for m in found if not re.match(r"\w", line[m.end():]) and not re.search(r"\w$", line[:m.start()])]
            return [m for m in found if m[0] == line] if "x" in opts else found
        deep, names = "r" in opts or "R" in opts, rest
        if deep:
            names = []
            for name in rest or ["."]:
                try:
                    names += [n for n, e in self.disk.walk(name) if not e.folder and not e.link]
                except SpectreError as exc:
                    self.t.complain(f"grep: {name}: {reason(exc)}")
        many = (deep or len(names) > 1 or "H" in opts) and "h" not in opts
        out, hits, bad = [], 0, False
        before, after = (int(opts.get(k) or opts.get("C") or 0) for k in "BA")
        for name in names or ["-"]:
            try:
                lines = (self.t.take_input() if name == "-" else self.disk.read(name)).splitlines()
            except SpectreError as exc:
                if "s" not in opts:
                    self.t.complain(f"grep: {exc.message}")
                bad = True
                continue
            head = ("(standard input)" if name == "-" else name) + ":" if many else ""
            found = [n for n, line in enumerate(lines) if bool(spots(line)) != ("v" in opts)][:int(opts["m"]) if "m" in opts else None]
            hits += len(found)
            if "l" in opts or "L" in opts:
                out += [head[:-1] or name] if bool(found) == ("l" in opts) else []
            elif "c" in opts:
                out.append(f"{head}{len(found)}")
            elif "o" in opts:
                out += [f"{head}{f'{n + 1}:' * ('n' in opts)}{m[0]}" for n in found for m in spots(lines[n]) if m[0]]
            else:
                last, chosen = -1, set(found)
                for n in sorted({k for f in found for k in range(max(0, f - before), min(len(lines), f + after + 1))}):
                    if (before or after) and last >= 0 and n > last + 1:
                        out.append("--")
                    last, mark = n, ":" if n in chosen else "-"
                    out.append(f"{head[:-1] + mark if head else ''}{f'{n + 1}{mark}' * ('n' in opts)}{lines[n]}")
        self.t.status = 2 if bad and not ("q" in opts and hits) else int(not hits)
        return "" if "q" in opts else _rows(out)

    # --- parts of it ------------------------------------------------------------------------------------------------
    def part(self, args: "list[str]", last: bool) -> str:
        who = "tail" if last else "head"
        args = [a if n and args[n - 1] in ("-n", "-c") else "-n" + a[1:] if re.fullmatch(r"-\d+", a) else "-n" + a if re.fullmatch(r"\+\d+", a) else a
                for n, a in enumerate(args)]
        opts, names = options(args, "qvfF", "nc", {"lines": "n", "bytes": "c", "follow": "f"})
        text = opts.get("n") or opts.get("c") or "10"
        if not re.fullmatch(r"[-+]?\d+", text):
            raise TerminalError(f"invalid number of {'bytes' if 'c' in opts else 'lines'}: ‘{text}’")
        count, out = int(text.lstrip("+-")), []
        shown = False
        for name in names or ["-"]:
            try:
                whole = self.t.take_input() if name == "-" else self.disk.read(name)
            except SpectreError as exc:
                if name == "-":
                    raise
                self.t.io.out.append("".join(out))  # type: ignore[union-attr]
                out.clear()
                self.t.complain(f"{who}: cannot open '{name}' for reading: {reason(exc)}" if not self.t.mac else f"{who}: {exc.message}")
                continue
            rows: Any = whole.splitlines(True) if "c" not in opts else whole
            if last:
                piece = rows[count - 1 if count else 0:] if text.startswith("+") else rows[-count:] if count else rows[:0]
            else:
                piece = rows[:-count or None] if text.startswith("-") else rows[:count]
            if len(names) > 1 and "q" not in opts:
                out.append("\n" * shown + f"==> {name} <==\n")
                shown = True
            out.append("".join(piece))
        if last and ("f" in opts or "F" in opts) and names:
            return Exact("".join(out) + self._watch(names[0]))
        return Exact("".join(out))

    def _diff_folders(self, names: "list[str]", args: "list[str]") -> str:
        one, two = ({e.name: e for e in self.disk.list(n)} for n in names)
        out, status = [], 0
        for name in sorted({*one, *two}):
            if name not in one or name not in two:
                out.append(f"Only in {names[name not in one].rstrip('/')}: {name}")
                status = 1
                continue
            pair = [n.rstrip("/") + "/" + name for n in names]
            if one[name].folder and two[name].folder and not any(re.fullmatch("-[a-zA-Z]*r[a-zA-Z]*", a) for a in args):
                out.append(f"Common subdirectories: {pair[0]} and {pair[1]}")
                continue
            self.t.status = 0
            found = self.diff([a for a in args if a.startswith("-")] + pair)
            if found:
                flags = [a for a in args if a.startswith("-")]
                out.append(("" if "q" in "".join(flags) or found.startswith("Only") else f"diff {' '.join([*flags, *pair])}\n") + found.rstrip("\n"))
            status = max(status, self.t.status)
        self.t.status = status
        return "\n".join(out)

    def _watch(self, name: str) -> str:
        """tail -f, for as long as our patience lasts."""
        before = self.disk.read(name)
        self.d.clock.run(self.t.patience)
        now = self.disk.read(name)
        return (now[len(before):] if now.startswith(before) else now) + "^C"

    def less(self, args: "list[str]") -> str:
        return Exact(self._text([a for a in args if not a.startswith(("-", "+"))]))

    def wc(self, args: "list[str]") -> str:
        opts, names = options(args, "lwcmL", "", {"lines": "l", "words": "w", "bytes": "c", "chars": "m"})
        kinds, rows = [k for k in "lwmc" if k in opts] or ["l", "w", "c"], []
        for name in names or ["-"]:
            try:
                text = self.t.take_input() if name == "-" else self.disk.read(name)
            except SpectreError as exc:
                if name == "-":
                    raise
                self.t.complain(f"wc: {exc.message}")
                continue
            counts = {"l": text.count("\n"), "w": len(text.split()), "c": len(text.encode()), "m": len(text)}
            rows.append(([counts[k] for k in kinds], "" if name == "-" else name))
        if not rows:
            return ""
        if len(names) > 1:
            rows.append(([sum(r[0][n] for r in rows) for n in range(len(kinds))], "total"))
        wide = 8 if self.t.mac else 1 if len(kinds) == 1 and len(rows) == 1 else 7 if not names else max(len(str(n)) for r in rows for n in r[0])
        return "\n".join(" ".join(f"{n:>{wide}}" for n in numbers) + f" {name}" * bool(name) for numbers, name in rows)

    def cut(self, args: "list[str]") -> str:
        opts, names = options(args, "sC", "dfcbO", {"delimiter": "d", "fields": "f", "characters": "c", "output-delimiter": "O", "complement": "C",
                                                 "only-delimited": "s"})
        which = opts.get("f") or opts.get("c") or opts.get("b")
        if not which:
            raise TerminalError("you must specify a list of bytes, characters, or fields" + "\nTry 'cut --help' for more information." * (not self.t.mac))
        spans = []
        for span in which.split(","):
            found = re.fullmatch(r"(\d*)(-?)(\d*)", span)
            if not found or not (found[1] or found[3]):
                raise TerminalError(f"invalid field value ‘{span}’")
            first = int(found[1] or 1)
            spans.append((first, int(found[3] or 10 ** 9) if found[2] else first))
        mark, out = opts.get("d", "\t"), []
        for line in self._lines(names):
            cells: Any = line.split(mark) if "f" in opts else line
            if "f" in opts and mark not in line:
                out += [line] * ("s" not in opts)
                continue
            out.append((opts.get("O", mark) if "f" in opts else "").join(c for n, c in enumerate(cells, 1) if any(a <= n <= b for a, b in spans) != ("C" in opts)))
        return _rows(out)

    def paste(self, args: "list[str]") -> str:
        opts, names = options(args, "s", "d")
        mark, files = escaped(opts.get("d", "\t")), [self._lines([n]) for n in names or ["-"]]
        if "s" in opts:
            return _rows(mark.join(rows) for rows in files)
        return _rows(mark.join(f[n] if n < len(f) else "" for f in files) for n in range(max(map(len, files), default=0)))

    def column(self, args: "list[str]") -> str:
        opts, names = options(args, "t", "so")
        rows = [[c for c in (re.split(f"[{re.escape(opts['s'])}]+", line) if "s" in opts else line.split())] for line in self._lines(names)]
        wide = [max(len(r[n]) for r in rows if len(r) > n) for n in range(max(map(len, rows), default=0))]
        return "\n".join("  ".join(f"{c:<{w}}" for c, w in zip(r, wide)).rstrip() for r in rows if r)

    # --- putting it in order ---------------------------------------------------------------------------------------------
    def sort(self, args: "list[str]") -> str:
        opts, names = options(args, "nruhVfbgcsMdRz", "tko", {"numeric-sort": "n", "reverse": "r", "unique": "u", "key": "k", "human-numeric-sort": "h",
                                                            "field-separator": "t", "ignore-case": "f", "version-sort": "V", "output": "o"}, "k")
        lines, mark, spots = self._lines(names), opts.get("t"), []
        if self.t.status:
            self.t.status = 2
            return ""
        for text in opts["k"].split("\n") if "k" in opts else ["1"]:
            spot = re.fullmatch(r"(\d+)(?:\.(\d+))?([a-zA-Z]*)(?:,(\d+)(?:\.(\d+))?([a-zA-Z]*))?", text)
            if not spot:
                raise TerminalError(f"invalid number at field start: invalid count at start of ‘{text}’")
            own = {*(spot[3] + (spot[6] or ""))}
            spots.append((spot, own or {k for k in opts if k in "nrhVfbgM"}))

        def value(line: str, spot: "re.Match[str]", kinds: "set[str]") -> Any:
            text = line
            if "k" in opts:
                cells = line.split(mark) if mark else re.findall(r"\s*\S+", line)
                cells = cells[int(spot[1]) - 1:int(spot[4]) if spot[4] else None]
                text = (mark or "").join(cells)
                if spot[2]:
                    text = (text.lstrip() if "b" in kinds else text)[int(spot[2]) - 1:]
            if kinds & {"n", "h", "g"}:
                found = re.match(r"\s*(-?\d*\.?\d+)([KMGT]?)", text)
                return (float(found[1]) * 1024 ** " KMGT".index(found[2] or " ") if "h" in kinds else float(found[1])) if found else 0.0
            if "V" in kinds:
                return [(0, int(p), "") if p.isdigit() else (1, 0, p) for p in re.findall(r"\d+|\D+", text)]
            if "M" in kinds:
                months = "janfebmaraprmayjunjulaugsepoctnovdec"
                return months.find(text.strip()[:3].lower()) if len(text.strip()) > 2 else -1
            letters = text.lstrip() if "b" in kinds else text
            return letters.lower() if "f" in kinds else (re.sub(r"[^\w]", "", letters).lower(), letters.swapcase())

        def same(a: str, b: str) -> int:
            for spot, kinds in spots:
                x, y = value(a, spot, kinds), value(b, spot, kinds)
                if x != y:
                    return (1 if x > y else -1) * (-1 if "r" in kinds else 1)
            return 0

        def compare(a: str, b: str) -> int:
            found = same(a, b)
            if not found and "u" not in opts and "s" not in opts:
                x, y = (re.sub(r"\W", "", a).lower(), a.swapcase()), (re.sub(r"\W", "", b).lower(), b.swapcase())
                found = ((x > y) - (x < y)) * (-1 if "r" in opts else 1)
            return found
        done = sorted(lines, key=cmp_to_key(compare))
        if "R" in opts:
            self.d.clock.random.shuffle(done)
        if "c" in opts:
            self.t.status = int(done != lines)
            wrong = next((n for n in range(1, len(lines)) if compare(lines[n - 1], lines[n]) > 0), 0)
            return f"sort: {names[0] if names else '-'}:{wrong + 1}: disorder: {lines[wrong]}" if wrong else ""
        if "u" in opts:
            done = [line for n, line in enumerate(done) if not n or same(line, done[n - 1])]
        if "o" in opts:
            self.disk.write(opts["o"], "".join(x + "\n" for x in done))
            return ""
        return _rows(done)

    def uniq(self, args: "list[str]") -> str:
        opts, names = options(args, "cdui", "fs", {"count": "c", "repeated": "d", "unique": "u"})
        groups: "list[list[Any]]" = []

        def rest(line: str) -> str:
            line = re.sub(rf"^(\s*\S+){{0,{int(opts.get('f', 0))}}}", "", line)[int(opts.get("s", 0)):]
            return line.lower() if "i" in opts else line
        for line in self._lines(names[:1]):
            if groups and rest(groups[-1][0]) == rest(line):
                groups[-1][1] += 1
            else:
                groups.append([line, 1])
        groups = [g for g in groups if not ("d" in opts and g[1] < 2 or "u" in opts and g[1] > 1)]
        return _rows(f"{n:>7} {line}" if "c" in opts else line for line, n in groups)

    def tr(self, args: "list[str]") -> str:
        opts, sets = options(args, "dscC")
        if not sets or len(sets) < 2 and not {"d", "s"} & set(opts):
            raise TerminalError("missing operand" + (f" after ‘{sets[0]}’\nTwo strings must be given when translating." if sets else "") +
                                ("\nTry 'tr --help' for more information." if not self.t.mac else ""))

        def letters(text: str) -> str:
            text = re.sub(r"\[:(\w+):]", lambda m: "".join(c for c in map(chr, range(128)) if re.fullmatch(f"[{CLASSES.get(m[1], '')}]", c)), escaped(text))
            return re.sub(r"(.)-(.)", lambda m: "".join(map(chr, range(ord(m[1]), ord(m[2]) + 1))), text, flags=re.S)
        first, text = letters(sets[0]), self.t.take_input()
        other = "c" in opts or "C" in opts
        known = (lambda c: c not in first) if other else (lambda c: c in first)
        if "d" in opts:
            text = "".join(c for c in text if not known(c))
        elif len(sets) > 1:
            second = letters(sets[1])
            second += second[-1:] * (len(first) - len(second))
            swap = dict(zip(first, second)) if not other else {}
            text = "".join((second[-1:] if other else swap[c]) if known(c) else c for c in text)
        if "s" in opts:
            what = letters(sets[-1])
            text = re.sub(r"(.)\1+", lambda m: m[1] if (m[1] in what) != (other and len(sets) == 1) else m[0], text, flags=re.S)
        return Exact(text)

    # --- changing it -----------------------------------------------------------------------------------------------------
    def sed(self, args: "list[str]") -> str:
        if self.t.mac and "-i" in args and args[args.index("-i") + 1:][:1] == [""]:  # BSD wants an ending for the old file
            del args[args.index("-i") + 1]
        opts, rest = options(args, "nErsi", "ef", {"in-place": "i", "quiet": "n", "silent": "n", "expression": "e", "regexp-extended": "E", "file": "f"}, "e")
        if "f" in opts:
            opts["e"] = re.sub(r"\A#!.*\n", "", self.disk.read(opts["f"]))
        if "e" not in opts and not rest:
            raise TerminalError("use: sed [OPTION]... {script} [FILE]...")
        script = opts["e"] if "e" in opts else rest.pop(0)
        steps = _sed(script, "E" in opts or "r" in opts)

        def tool(what: str, name: str, text: str = "") -> str:
            if what == "r":
                return self.disk.read(name) if self.disk.exists(name) else ""
            self.disk.write(name, text, more=what == "more")
            return ""
        if "i" in opts:
            for name in rest:
                old = self.disk.read(name)
                new = _run_sed(steps, old, "n" in opts, tool)
                self.disk.write(name, new)
            return ""
        return Exact(_run_sed(steps, self._text(rest), "n" in opts, tool))

    def awk(self, args: "list[str]") -> str:
        opts, rest = options(args, "", "Fvf", {"field-separator": "F", "assign": "v", "file": "f"}, "v")
        if "f" in opts:
            rest.insert(0, self.disk.read(opts["f"]))
        if not rest:
            raise TerminalError("use: awk [-F SEPARATOR] 'PROGRAM' [FILE]...")
        given = {n: escaped(v) for n, _, v in (one.partition("=") for one in opts["v"].split("\n"))} if "v" in opts else {}
        mark = escaped(opts.get("F", " "))

        def read(name: str) -> str:
            try:
                return self.t.take_input() if name == "-" else self.disk.read(name)
            except SpectreError as exc:
                raise self.t.plain(f'awk: cannot open "{name}" ({reason(exc)})' if not self.t.mac else f"awk: can't open file {name}", 2) from None

        def shell(line: str, text: str) -> str:
            io = Io(text, [], self.t.io.err if self.t.io else [])
            self.t.shell.script(line, ["sh"], io)
            return "".join(io.out)
        try:
            one = Awk(rest[0], rest[1:], read, {"FS": "\t" if mark == "t" else mark, **given}, shell,
                      lambda name, text, more: self.disk.write(name, text, more, create=True), lambda text: pattern(text, True), self.d.wall.time,
                      self.d.clock.random, self.t.shell.environment())
            out = one.run()
        except TerminalError as exc:
            if "status" in exc.details:
                raise
            raise self.t.plain(f"awk: {exc.message}", 2) from None
        self.t.status = one.status
        return Exact(out)

    def tee(self, args: "list[str]") -> str:
        opts, names = options(args, "ai", "", {"append": "a"})
        text = self.t.take_input()
        for name in names:
            try:
                self.disk.write(name, text, "a" in opts, create=True)
            except SpectreError as exc:
                self.t.complain(f"tee: {exc.message}")
        return Exact(text)

    def xargs(self, args: "list[str]") -> str:
        queue, each, mark, zero, shown, quiet = list(args), 0, "", False, False, False
        while queue and queue[0].startswith("-"):
            flag = queue.pop(0)
            if flag[:2] in ("-n", "-I", "-P", "-L"):
                value = flag[2:] or (queue.pop(0) if queue else "")
                each = int(value) if flag[1] in "nL" and value.isdigit() else each
                mark = value if flag[1] == "I" else mark
            zero |= flag == "-0"
            shown |= flag == "-t"
            quiet |= flag in ("-r", "--no-run-if-empty")
        command = queue or ["echo"]
        text, out, went = self.t.take_input(), [], 0

        def go(words: "list[str]") -> None:
            nonlocal went
            if shown:
                self.t.complain(" ".join(words))
            out.append(self.t.inner(words))
            went = went or self.t.status
        if mark:
            for line in text.splitlines():
                if line.strip():
                    go([w.replace(mark, line.strip()) for w in command])
        else:
            words = [w for w in text.split("\0") if w] if zero else shlex.split(text.replace("\n", " "))
            groups = [words[n:n + each] for n in range(0, len(words), each)] if each else [words]
            for some in groups or [[]]:
                if some or not quiet and not self.t.mac:
                    go([*command, *some])
        self.t.status = 0 if not went else 127 if went == 127 else 123
        return Exact("".join(out))

    def split(self, args: "list[str]") -> str:
        opts, names = options(args, "d", "lbna", {"lines": "l", "bytes": "b", "number": "n", "numeric-suffixes": "d"})
        data, top = self.disk.read_bytes(names[0]) if names and names[0] != "-" else self.t.take_input().encode(), names[1] if names[1:] else "x"
        if "b" in opts or "n" in opts:
            size = re.fullmatch(r"(\d+)([KMG]?)B?", opts.get("b", "1"))
            if not size:
                raise TerminalError(f"invalid number of bytes: ‘{opts['b']}’")
            each = int(size[1]) * 1024 ** " KMG".index(size[2] or " ") if "b" in opts else max(1, -(-len(data) // int(opts["n"])))
            pieces = [data[n:n + each] for n in range(0, len(data), each)]
        else:
            rows, each = data.splitlines(True), int(opts.get("l", 1000))
            pieces = [b"".join(rows[n:n + each]) for n in range(0, len(rows), each)]
        wide = int(opts.get("a", 2))
        for n, piece in enumerate(pieces):
            end = f"{n:0{wide}d}" if "d" in opts else "".join(chr(97 + n // 26 ** k % 26) for k in reversed(range(wide)))
            self.disk.write_bytes(top + end, piece)
        return ""

    def comm(self, args: "list[str]") -> str:
        opts, names = options(args, "123")
        if len(names) != 2:
            raise TerminalError(f"missing operand{f' after ‘{names[0]}’' if names else ''}")
        a, b = (self._lines([n]) for n in names)
        out = []
        while a or b:
            which = 3 if a and b and a[0] == b[0] else 1 if not b or a and (a[0].lower(), a[0].swapcase()) < (b[0].lower(), b[0].swapcase()) else 2
            line = a.pop(0) if which != 2 else b[0]
            if which != 1:
                b.pop(0)
            if str(which) not in opts:
                out.append("\t" * sum(str(k) not in opts for k in range(1, which)) + line)
        return _rows(out)

    def fold(self, args: "list[str]") -> str:
        opts, names = options(args, "sb", "w", {"width": "w", "spaces": "s"})
        wide, out = int(opts.get("w", 80)), []
        for line in self._lines(names):
            while len(line) > wide:
                cut = line.rfind(" ", 0, wide) + 1 if "s" in opts else 0
                out.append(line[:cut or wide])
                line = line[cut or wide:]
            out.append(line)
        return _rows(out)

    def expr(self, args: "list[str]") -> str:
        levels = (("|",), ("&",), ("<", "<=", "=", "==", "!=", ">=", ">"), ("+", "-"), ("*", "/", "%"), (":",))
        queue = list(args)

        def whole(text: str) -> int:
            if not re.fullmatch(r"-?\d+", text):
                raise self.t.plain("expr: non-integer argument", 2)
            return int(text)

        def match(text: str, rule: str) -> str:
            found = pattern(rule, False).match(text)
            return (found[1] or "") if found and found.re.groups else str(len(found[0])) if found else "" if r"\(" in rule else "0"

        def level(n: int) -> str:
            if n == len(levels):
                if not queue:
                    raise self.t.plain(f"expr: syntax error: missing argument after ‘{args[-1]}’" if args else "expr: missing operand\nTry 'expr --help' for more information.", 2)
                word = queue.pop(0)
                if word == "(":
                    found = level(0)
                    queue[:1] = []
                    return found
                if word == "length" and queue:
                    return str(len(level(n)))
                if word == "index" and queue:
                    text, marks = level(n), level(n)
                    return str(next((i for i, c in enumerate(text, 1) if c in marks), 0))
                if word == "substr" and queue:
                    text, first, size = level(n), whole(level(n)), whole(level(n))
                    return text[first - 1:first - 1 + size] if first > 0 else ""
                if word == "match" and queue:
                    return match(level(n), level(n))
                return word
            left = level(n + 1)
            while queue and queue[0] in levels[n]:
                how = queue.pop(0)
                right = level(n + 1)
                if how in "|&":
                    true = [x not in ("", "0") for x in (left, right)]
                    left = (left if true[0] else right or "0") if how == "|" else left if all(true) else "0"
                elif how == ":":
                    left = match(left, right)
                elif n == 2:
                    x: Any = (left, right)
                    if all(re.fullmatch(r"-?\d+", v) for v in x):
                        x = (int(left), int(right))
                    left = str(int({"<": x[0] < x[1], "<=": x[0] <= x[1], "=": x[0] == x[1], "==": x[0] == x[1], "!=": x[0] != x[1],
                                    ">=": x[0] >= x[1], ">": x[0] > x[1]}[how]))
                else:
                    a, b = whole(left), whole(right)
                    if how in "/%" and not b:
                        raise self.t.plain("expr: division by zero", 2)
                    cut = abs(a) // abs(b) * (1 if (a < 0) == (b < 0) else -1) if how in "/%" else 0
                    left = str({"+": a + b, "-": a - b, "*": a * b, "/": cut, "%": a - cut * b}[how])
            return left
        found = level(0)
        if queue:
            raise self.t.plain(f"expr: syntax error: unexpected argument ‘{queue[0]}’", 2)
        self.t.status = int(found in ("", "0"))
        return Exact(found + "\n")

    def shuf(self, args: "list[str]") -> str:
        opts, names = options(args, "er", "ni", {"head-count": "n", "input-range": "i", "echo": "e"})
        if "i" in opts:
            first, _, last = opts["i"].partition("-")
            lines = [str(n) for n in range(int(first), int(last) + 1)]
        else:
            lines = names if "e" in opts else self._lines(names)
        self.d.clock.random.shuffle(lines)
        return "\n".join(lines[:int(opts["n"])] if "n" in opts else lines)

    # --- comparing -----------------------------------------------------------------------------------------------------------
    def diff(self, args: "list[str]") -> str:
        opts, names = options(args, "uqrNwbi", "U", {"unified": "u", "brief": "q"})
        if len(names) != 2:
            raise TerminalError("missing operand" + (f" after '{names[0]}'" if names else ""))
        folders = [self.disk.is_folder(n) for n in names]
        if all(folders):
            return self._diff_folders(names, args)
        if any(folders):  # the file of the same name in there
            other = posixpath.basename(names[folders.index(False)])
            names = [n.rstrip("/") + "/" + other if f else n for n, f in zip(names, folders)]
        a, b = (self._text([n]).splitlines(True) for n in names)
        if self.t.status:
            self.t.status = 2
            return ""
        if a == b:
            return ""
        self.t.status = 1
        if "q" in opts:
            return f"Files {names[0]} and {names[1]} differ"
        if "u" in opts or "U" in opts:
            stamps = [f"{self.d.wall.date() + timedelta(seconds=self.disk.entry(n).changed - self.d.wall.time):%Y-%m-%d %H:%M:%S.%f}000 +0000"
                      if n != "-" else "" for n in names]
            rows = unified_diff(a, b, names[0], names[1], *stamps, n=int(opts.get("U") or 3))
            return Exact("".join(r if r.endswith("\n") else r + "\n\\ No newline at end of file\n" for r in rows))
        return compared(a, b)

    def base64(self, args: "list[str]") -> str:
        opts, names = options(args, "dD", "w", {"decode": "d"})
        data = self.disk.read_bytes(names[0]) if names else self.t.take_input().encode()
        if "d" in opts or "D" in opts:
            try:
                return Exact(base64.b64decode(re.sub(rb"\s", b"", data), validate=True).decode("utf-8", "replace"))
            except ValueError:
                raise TerminalError("invalid input") from None
        text, wide = base64.b64encode(data).decode(), int(opts.get("w", 76))
        return "\n".join(text[n:n + wide] for n in range(0, len(text), wide)) if wide else Exact(text)

    def sums(self, args: "list[str]", how: str) -> str:
        names = [a for a in args if not a.startswith("-")]
        if "-c" in args and names:
            out, bad, tool = [], 0, self.t.running
            for line in self.disk.read(names[0]).splitlines():
                want, _, name = line.partition("  ")
                try:
                    good = hashlib.new(how, self.disk.read_bytes(name)).hexdigest() == want
                except SpectreError as exc:
                    self.t.complain(f"{tool}: {exc.message}")
                    out.append(f"{name}: FAILED open or read")
                    continue
                out.append(f"{name}: {'OK' if good else 'FAILED'}")
                bad += not good
            if bad:
                self.t.io.out.append("\n".join(out) + "\n")  # type: ignore[union-attr]
                self.t.complain(f"{tool}: WARNING: {bad} computed checksum{'s' * (bad > 1)} did NOT match")
                return ""
            return "\n".join(out)
        out = []
        for name in names or ["-"]:
            try:
                data = self.t.take_input().encode() if name == "-" else self.disk.read_bytes(name)
            except SpectreError as exc:
                self.t.complain(f"{self.t.running}: {exc.message}")
                continue
            out.append(f"{hashlib.new(how, data).hexdigest()}  {name}")
        return "\n".join(out)

    def sleep(self, args: "list[str]") -> str:
        if not args or not all(re.fullmatch(r"\d*\.?\d+[smhd]?", a) for a in args):
            raise TerminalError(f"invalid time interval ‘{args[0]}’" if args else "missing operand")
        seconds = sum(float(a.rstrip("smhd")) * {"m": 60, "h": 3600, "d": 86400}.get(a[-1], 1) for a in args)
        return self.t.rest(seconds, "sleep " + " ".join(args))


# --- sed ------------------------------------------------------------------------------------------------------
@dataclass
class Step:
    """One command of a sed script."""

    what: str
    first: Any = None
    last: Any = None
    turned: bool = False
    more: Any = None
    to: int = 0  # where to go on: behind the } of a {, or at a label
    inside: Any = None  # a range is running, until this line when it is a number


def _sed(script: str, extended: bool) -> "list[Step]":
    steps: "list[Step]" = []
    at, open_, labels = 0, [], {}

    def wrong(why: str) -> TerminalError:
        return TerminalError(f"-e expression #1, char {min(at, len(script))}: {why}")

    def until(mark: str, what: str = "unterminated address regex") -> str:
        nonlocal at
        start, group = at, False
        while at < len(script) and (script[at] != mark or group):
            if script[at] == "[" and not group:
                group = "]" in script[at + 2:]
            elif script[at] == "]" and script[at - 1:at] not in ("[", "^"):
                group = False
            at += 2 if script[at] == "\\" and not group else 1
        if at >= len(script):
            at = len(script)
            raise wrong(what)
        at += 1
        return script[start:at - 1].replace("\\" + mark, mark)

    def address() -> Any:
        nonlocal at
        found = re.compile(r"(\d+)~(\d+)|\d+|\$|\+\d+").match(script, at)
        if found:
            at = found.end()
            if found[1]:
                return int(found[1]), int(found[2])
            return found[0] if found[0][0] in "$+" else int(found[0])
        if script[at:at + 1] == "/" or script[at:at + 1] == "\\":
            at += 1 if script[at] == "/" else 2
            text = until(script[at - 1])
            fold = script[at:at + 1] == "I"
            at += fold
            return pattern(text, extended, re.I if fold else 0) if text else ""
        return None
    while True:
        at += len(script[at:]) - len(script[at:].lstrip(" \t\n;"))
        if at >= len(script):
            break
        if script[at] == "#":
            at = script.find("\n", at) if "\n" in script[at:] else len(script)
            continue
        step = Step("", address())
        if script[at:at + 1] == ",":
            at += 1
            step.last = address()
            if step.last is None:
                raise wrong("unexpected `,'")
        at += len(script[at:]) - len(script[at:].lstrip(" "))
        step.turned = script[at:at + 1] == "!"
        at += step.turned
        step.what = what = script[at:at + 1]
        at += 1
        if what == "s":
            mark = script[at:at + 1]
            at += 1
            old, new = until(mark, "unterminated `s' command"), until(mark, "unterminated `s' command")
            flags = re.compile(r"[gpIiMm\d]*").match(script, at)
            assert flags
            at = flags.end()
            if at < len(script) and script[at] not in " \t\n;}#":
                at += 1
                raise wrong("unknown option to `s'")
            step.more = pattern(old, extended, re.I if "i" in flags[0].lower() else 0) if old else "", new.replace("\\\n", "\n"), flags[0]
        elif what == "y":
            mark = script[at:at + 1]
            at += 1
            old, new = until(mark, "unterminated `y' command"), until(mark, "unterminated `y' command")
            if len(old) != len(new):
                raise wrong("strings for `y' command are different lengths")
            step.more = str.maketrans(old, new)
        elif what and what in "aic":
            found = re.compile(r"[ \t]*(?:\\\n)?((?:\\\n|[^\n])*)").match(script, at)
            assert found
            at = found.end()
            step.more = re.sub(r"\\(.)", r"\1", found[1].removeprefix("\\") if found[1][:2] != "\\\n" else found[1], flags=re.S)
            if not step.more:
                raise wrong("expected \\ after `a', `c' or `i'")
        elif what and what in "btT:rwR":
            found = re.compile(r"[ \t]*([^\n;]*)" if what in "btT:" else r"[ \t]*([^\n]*)").match(script, at)
            assert found
            at, step.more = found.end(), found[1].strip()
            if what == ":":
                labels[step.more] = len(steps)
        elif what == "{":
            open_.append(len(steps))
        elif what == "}":
            if not open_:
                raise wrong("unexpected `}'")
            steps[open_.pop()].to = len(steps)
        elif what and what in "qQl":
            found = re.compile(r"[ \t]*(\d*)").match(script, at)
            assert found
            at, step.more = found.end(), int(found[1] or 0)
        elif not what:
            raise wrong("missing command")
        elif what not in "dDpPnNgGhHx=":
            raise wrong(f"unknown command: `{what}'")
        if what in "dDpPnNgGhHx=}qQl" and re.match(r"[ \t]*[^\s;}#]", script[at:]):
            at += 1
            raise wrong("extra characters after command")
        steps.append(step)
    if open_:
        raise TerminalError("-e expression #1, char 0: unmatched `{'")
    for step in steps:
        if step.what and step.what in "btT":
            if step.more and step.more not in labels:
                raise TerminalError(f"-e expression #1, char {len(script)}: can't find label for jump to `{step.more}'")
            step.to = labels[step.more] if step.more else len(steps)
    return steps


def _replaced(found: "re.Match[str]", new: str) -> str:
    r"""The right side of s///, with &, \1, \n and the \U, \L, \u and \l of GNU."""
    out, case, once = [], "", ""

    def add(text: str) -> None:
        nonlocal once
        text = text.upper() if case == "U" else text.lower() if case == "L" else text
        if once and text:
            text, once = (text[0].upper() if once == "u" else text[0].lower()) + text[1:], ""
        out.append(text)
    for m in re.finditer(r"\\(.)|&|[^\\&]+", new, re.S):
        c = m[1]
        if c is None:
            add(found[0] if m[0] == "&" else m[0])
        elif c.isdigit():
            if int(c) > found.re.groups:
                raise TerminalError(f"-e expression #1, char {len(new)}: invalid reference \\{c} on `s' command's RHS")
            add(found[int(c)] or "")
        elif c in "ULE":
            case = c
        elif c in "ul":
            once = c
        else:
            add({"n": "\n", "t": "\t"}.get(c, c))
    return "".join(out)


def _run_sed(steps: "list[Step]", text: str, quiet: bool, tool: "Callable[..., str]") -> str:
    lines, out, at = text.splitlines(), [], 0
    hold, regex = "", None
    for name in {s.more for s in steps if s.what == "w"}:
        tool("new", name)
    again, line = False, ""
    while at < len(lines) or again:
        if not again:
            line, at = lines[at], at + 1
        again, after, swapped, rounds = False, [], False, 0

        def fits(a: Any) -> bool:
            nonlocal regex
            if isinstance(a, tuple):
                return at == a[0] if not a[1] else at >= a[0] and (at - a[0]) % a[1] == 0
            if isinstance(a, int):
                return a == at
            if a == "$":
                return at == len(lines)
            regex = a or regex
            return bool(regex and regex.search(line))

        def chosen(s: Step) -> bool:
            if s.first is None:
                return True
            if s.last is None:
                return fits(s.first)
            if s.inside is not None or s.first == 0 and at == 1 and not isinstance(s.last, int):
                if s.inside is None:
                    s.inside = True
                if isinstance(s.last, int) or isinstance(s.inside, int) and s.inside is not True:
                    end = s.last if isinstance(s.last, int) else s.inside
                    if at >= end:
                        s.inside = None
                    return at <= end
                if fits(s.last):
                    s.inside = None
                return True
            if not fits(s.first):
                return False
            if isinstance(s.last, str) and s.last[:1] == "+":
                s.inside = at + int(s.last[1:])
                s.inside = None if s.inside == at else s.inside
            elif not (isinstance(s.last, int) and s.last <= at):
                s.inside = True
            return True
        here, gone, stop = 0, False, False
        while here < len(steps):
            s, here = steps[here], here + 1
            what = s.what
            rounds += 1
            if rounds > 100_000:
                raise TerminalError("stopped: this script goes round and round")
            if what in "}:":
                continue
            if chosen(s) == s.turned:
                here = s.to if what == "{" else here
                continue
            if what == "s":
                find, new, flags = s.more
                find = regex = find or regex
                if find is None:
                    raise TerminalError("-e expression #1, char 0: no previous regular expression")
                which, seen = int(re.sub(r"\D", "", flags) or 1), [0, 0]

                def change(m: "re.Match[str]") -> str:
                    seen[0] += 1
                    if seen[0] < which or seen[0] > which and "g" not in flags:
                        return m[0]
                    seen[1] += 1
                    return _replaced(m, new)
                line = find.sub(change, line)
                if seen[1]:
                    swapped = True
                    if "p" in flags:
                        out.append(line)
            elif what == "y":
                line = line.translate(s.more)
            elif what in "pP":
                out.append(line if what == "p" else line.partition("\n")[0])
            elif what == "=":
                out.append(str(at))
            elif what == "l":
                out.append(line.replace("\\", "\\\\").replace("\t", "\\t").replace("\n", "\\n") + "$")
            elif what == "i":
                out.append(s.more)
            elif what == "a":
                after.append(s.more)
            elif what == "r":
                found = tool("r", s.more)
                after += [found.removesuffix("\n")] if found else []
            elif what == "w":
                tool("more", s.more, line + "\n")
            elif what == "c":
                if s.last is None or s.inside is None or s.turned:
                    out.append(s.more)
                gone = True
                break
            elif what == "d" or what == "D" and "\n" not in line:
                gone = True
                break
            elif what == "D":
                line, gone, again = line.partition("\n")[2], True, True
                break
            elif what in "nN":
                if at >= len(lines):
                    stop = True
                    gone = False
                    break
                if what == "n":
                    out += [line] * (not quiet) + after
                    after = []
                    line = lines[at]
                else:
                    line += "\n" + lines[at]
                at += 1
            elif what in "hH":
                hold = line if what == "h" else hold + "\n" + line
            elif what in "gG":
                line = hold if what == "g" else line + "\n" + hold
            elif what == "x":
                line, hold = hold, line
            elif what == "b" or what == "t" and swapped or what == "T" and not swapped:
                here, swapped = s.to, False if what != "b" else swapped
            elif what == "t" or what == "T":
                swapped = False
            elif what in "qQ":
                stop, gone = True, what == "Q"
                break
        if not gone and not quiet:
            out.append(line)
        out += after
        if stop:
            break
    for s in steps:
        s.inside = None
    return "".join(x + "\n" for x in out) if not text or text.endswith("\n") or not out or at < len(lines) else "\n".join(out)


def compared(a: "list[str]", b: "list[str]") -> str:
    """What diff says about two lists of lines."""
    from difflib import SequenceMatcher
    out = []

    def span(x: int, y: int) -> str:
        return str(x + 1) if y - x == 1 else f"{x + 1},{y}"
    for what, a1, a2, b1, b2 in SequenceMatcher(None, a, b, False).get_opcodes():
        if what == "equal":
            continue
        out.append({"replace": f"{span(a1, a2)}c{span(b1, b2)}", "delete": f"{span(a1, a2)}d{b1}", "insert": f"{a1}a{span(b1, b2)}"}[what])
        out += ["< " + x.rstrip("\n") for x in a[a1:a2]]
        out += ["---"] * (what == "replace") + ["> " + x.rstrip("\n") for x in b[b1:b2]]
    return "\n".join(out)


__all__ = ["TextCommands", "compared", "pattern"]
