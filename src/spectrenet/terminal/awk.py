"""The awk language: patterns and what to do with the lines that fit.

Written from the POSIX description. ``realcheck/`` compares it with a real awk. Programs stop after a million steps, so that a loop without
an end can't hold up the whole network.
"""
from __future__ import annotations

import math
import re
from typing import Any, Callable, Iterator

from ..errors import TerminalError

STEPS = 1_000_000
WORDS = {"BEGIN", "END", "function", "func", "if", "else", "while", "for", "do", "break", "continue", "next", "nextfile", "exit", "return", "delete",
         "in", "getline", "print", "printf"}
TOKEN = re.compile(r"""(?P<space>(?:[ \t\r]|\\\n|\#[^\n]*)+)|(?P<line>\n)|(?P<number>0[xX][0-9a-fA-F]+|(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?)
    |(?P<text>"(?:\\.|[^"\\\n])*")|(?P<call>[A-Za-z_]\w*(?=\())|(?P<word>[A-Za-z_]\w*)
    |(?P<op>&&|\|\||\+\+|--|[-+*/%^<>=!]=|>>|[-+*/%^!<>|?:~$=,;(){}\[\]])""", re.X | re.S)
ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", '"': '"', "/": "/", "a": "\a", "b": "\b", "f": "\f", "v": "\v"}


class Awkward(TerminalError):
    """A mistake in the program."""


class _Leave(Exception):
    def __init__(self, how: str, value: Any = None) -> None:
        super().__init__(how)
        self.how, self.value = how, value


class Typed(str):
    """Text from a file. It counts as a number where it looks like one."""


def number(value: Any) -> float:
    if isinstance(value, float):
        return value
    found = re.match(r"\s*[-+]?(?:\d+\.?\d*(?:[eE][-+]?\d+)?|\.\d+(?:[eE][-+]?\d+)?)", value or "")
    return float(found[0]) if found else 0.0


def _looks(value: Any) -> bool:
    return isinstance(value, float) or value is None or isinstance(value, Typed) and bool(
        re.fullmatch(r"\s*[-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?\s*", value))


class Reader:
    """Turns the program into nested tuples."""

    def __init__(self, text: str) -> None:
        self.text, self.at, self.line, self.before = text, 0, 1, ""
        self.kind, self.now = "", ""
        self.functions: "dict[str, tuple[list[str], Any]]" = {}
        self.rules: "list[tuple[Any, Any, Any]]" = []
        self.deep = 1  # 0 behind "print", where ">" is for a file
        self.take()

    def wrong(self) -> Awkward:
        what = f"near {self.now}" if self.kind != "line" and self.now else "near end of line" if self.kind == "line" else "at source line"
        return Awkward(f"line {self.line}: syntax error at or {what}" if self.now else f"line {self.line}: syntax error at or near end of file")

    def take(self) -> str:
        """The word that stood here. Goes on to the next one."""
        old, self.before = self.now, self.now if self.kind != "text" else '"'
        while True:
            if self.at >= len(self.text):
                self.kind, self.now = "end", ""
                return old
            found = TOKEN.match(self.text, self.at)
            if not found:
                self.now = self.text[self.at]
                raise Awkward(f"line {self.line}: " + ("runaway string constant " + self.text[self.at:self.at + 20] + " ..." if self.now == '"' else
                                                       f"syntax error at or near {self.now}"))
            self.at = found.end()
            if found.lastgroup == "space":
                self.line += found[0].count("\n")
                continue
            self.kind, self.now = str(found.lastgroup), found[0]
            self.line += self.now == "\n" and old == "\n"
            return old

    def regex(self) -> Any:
        """The "/" was read already, and here is the rest."""
        at, group = self.at - len(self.now) + 1, False
        start = at
        while at < len(self.text) and (self.text[at] != "/" or group) and self.text[at] != "\n":
            if self.text[at] == "[" and "]" in self.text[at + 2:]:
                group = True
            elif self.text[at] == "]" and self.text[at - 1] not in "[^":
                group = False
            at += 2 if self.text[at] == "\\" else 1
        if self.text[at:at + 1] != "/":
            raise Awkward(f"line {self.line}: regular expression runs past end of line")
        found, self.at = self.text[start:at].replace("\\/", "/"), at + 1
        self.take()
        return "regex", found

    def want(self, text: str) -> None:
        if self.now != text or self.kind == "text":
            raise self.wrong()
        self.take()

    def skip(self, *what: str) -> None:
        while self.kind != "text" and self.now in (what or ("\n",)) and self.kind != "end":
            self.take()

    # --- rules ------------------------------------------------------------------------------------------
    def whole(self) -> None:
        self.skip("\n", ";")
        while self.kind != "end":
            first: Any = None
            last: Any = None
            if self.now in ("function", "func"):
                self.take()
                name = self.take()
                self.want("(")
                names = []
                while self.now != ")":
                    names.append(self.take())
                    self.skip(",", "\n")
                self.take()
                self.skip()
                self.functions[name] = names, self.block()
                self.skip("\n", ";")
                continue
            if self.now in ("BEGIN", "END"):
                first = self.take()
                if self.now != "{":
                    raise self.wrong()
            elif self.now != "{":
                first = self.expression()
                if self.now == ",":
                    self.take()
                    self.skip()
                    last = self.expression()
            self.rules.append((first, last, self.block() if self.now == "{" else ("print", [], None)))
            if self.kind != "end" and self.now not in ("\n", ";") and self.before != "}":
                raise self.wrong()
            self.skip("\n", ";")

    def block(self) -> Any:
        self.want("{")
        parts = []
        self.skip("\n", ";")
        while self.now != "}" or self.kind == "text":
            if self.kind == "end":
                raise self.wrong()
            parts.append(self.statement())
            self.skip("\n", ";")
        self.take()
        return "block", parts

    def ended(self) -> None:
        if self.kind == "end" or self.now == "}":
            return
        if self.kind == "text" or self.now not in (";", "\n"):
            raise self.wrong()
        self.take()

    def body(self) -> Any:
        self.skip()
        if self.now == ";":
            self.take()
            return "block", []
        return self.statement()

    def statement(self) -> Any:
        word = self.now if self.kind in ("word", "call", "op") else ""
        if word == "{":
            return self.block()
        if word == "if":
            self.take()
            self.want("(")
            test = self.inside()
            yes = self.body()
            kept = self.at, self.kind, self.now, self.line, self.before
            self.skip("\n", ";")
            if self.now == "else" and self.kind == "word":
                self.take()
                return "if", test, yes, self.body()
            self.at, self.kind, self.now, self.line, self.before = kept
            return "if", test, yes, None
        if word == "while":
            self.take()
            self.want("(")
            test = self.inside()
            return "while", test, self.body(), None
        if word == "do":
            self.take()
            body = self.body()
            self.skip("\n", ";")
            self.want("while")
            self.want("(")
            test = self.inside()
            self.ended()
            return "do", test, body
        if word == "for":
            self.take()
            self.want("(")
            found = re.compile(r"\s*\(?\s*(\w+)\s+in\s+(\w+)\s*\)").match(self.text, self.at - len(self.now))
            if found and self.kind == "word":
                self.at = found.end()
                self.take()
                return "each", found[1], found[2], self.body()
            first = self.simple() if self.now != ";" else None
            self.want(";")
            self.skip()
            test = self.expression() if self.now != ";" else None
            self.want(";")
            self.skip()
            step = self.simple() if self.now != ")" else None
            self.want(")")
            return "for", first, test, step, self.body()
        if word in ("next", "nextfile", "break", "continue"):
            self.take()
            self.ended()
            return "leave", word, None
        if word in ("exit", "return"):
            self.take()
            value = None if self.kind == "end" or self.kind != "text" and self.now in (";", "\n", "}") else self.expression()
            self.ended()
            return "leave", word, value
        found_ = self.simple()
        self.ended()
        return found_

    def inside(self) -> Any:
        """An expression with its closing bracket."""
        self.deep += 1
        found = self.expression()
        self.deep -= 1
        self.want(")")
        return found

    def simple(self) -> Any:
        word = self.now if self.kind != "text" else ""
        if word in ("print", "printf"):
            self.take()
            parts, deep, self.deep = [], self.deep, 0
            if self.now == "(" and self.kind == "op":
                parts = self._bracketed()
            if not parts and not (self.kind == "end" or self.kind != "text" and self.now in (";", "\n", "}", ">", ">>", "|")):
                parts = self.several()
            to = None
            if self.kind == "op" and self.now in (">", ">>", "|"):
                how = self.take()
                to = how, self.joined(plain=True)
            self.deep = deep
            return word, parts, to
        if word == "delete":
            self.take()
            name = self.take()
            if self.now != "[":
                return "delete", name, None
            self.take()
            keys = self.several()
            self.want("]")
            return "delete", name, keys
        return "do_", self.expression()

    def _bracketed(self) -> "list[Any]":
        """print (a, b) > file: the brackets belong to print only when nothing else follows."""
        kept = self.at, self.kind, self.now, self.line, self.before
        self.take()
        self.deep = 1
        parts = self.several() if self.now != ")" else []
        self.deep = 0
        if self.now == ")":
            self.take()
            if self.kind == "end" or self.kind != "text" and self.now in (";", "\n", "}", ">", ">>", "|"):
                return parts
        self.at, self.kind, self.now, self.line, self.before = kept
        return []

    def several(self) -> "list[Any]":
        parts = [self.expression()]
        while self.now == "," and self.kind == "op":
            self.take()
            self.skip()
            parts.append(self.expression())
        return parts

    # --- expressions, the loosest first ------------------------------------------------------------------
    def expression(self) -> Any:
        left = self.either()
        if self.now == "?" and self.kind == "op":
            self.take()
            self.skip()
            yes = self.expression()
            self.skip()
            self.want(":")
            self.skip()
            return "choose", left, yes, self.expression()
        if self.kind == "op" and self.now in ("=", "+=", "-=", "*=", "/=", "%=", "^="):
            if left[0] not in ("name", "field", "item"):
                raise self.wrong()
            how = self.take()
            self.skip()
            return "set", left, how[:-1], self.expression()
        return left

    def either(self) -> Any:
        left = self.both()
        while self.now == "||" and self.kind == "op":
            self.take()
            self.skip()
            left = "or", left, self.both()
        return left

    def both(self) -> Any:
        left = self.member()
        while self.now == "&&" and self.kind == "op":
            self.take()
            self.skip()
            left = "and", left, self.member()
        return left

    def member(self) -> Any:
        left = self.match()
        while self.now == "in" and self.kind == "word":
            self.take()
            left = "in", left[1] if left[0] == "keys" else [left], self.take()
        return left

    def match(self) -> Any:
        left = self.compare()
        while self.kind == "op" and (self.now == "~" or self.now == "!" and self.text[self.at:self.at + 1] == "~"):
            turned = self.take() == "!"
            if turned:
                self.take()
            left = "match", left, self.compare(), turned
        return left

    def compare(self) -> Any:
        left = self.joined()
        while True:
            if self.kind == "op" and self.now in ("<", "<=", "==", "!=", ">", ">=") and (self.now != ">" or self.deep):
                how = self.take()
                left = "compare", how, left, self.joined()
            elif self.kind == "op" and self.now == "|" and re.match(r"\s*getline\b", self.text[self.at:]):
                self.take()
                self.take()
                left = "getline", "|", left, self._target()
            else:
                return left

    def _target(self) -> Any:
        return self.unary() if self.now == "$" or self.kind == "word" and self.now not in WORDS else None

    def joined(self, plain: bool = False) -> Any:
        left = self.sum()
        while (self.kind in ("text", "number", "call") or self.kind == "word" and self.now not in WORDS or
               self.kind == "op" and self.now in ("$", "!", "(", "-", "+", "++", "--") and not (self.now == "!" and self.text[self.at:self.at + 1] == "~")):
            left = "join", left, self.sum()
        return left

    def sum(self) -> Any:
        left = self.product()
        while self.kind == "op" and self.now in ("+", "-"):
            left = "sum", self.take(), left, self.product()
        return left

    def product(self) -> Any:
        left = self.unary()
        while self.kind == "op" and self.now in ("*", "/", "%"):
            left = "sum", self.take(), left, self.unary()
        return left

    def unary(self) -> Any:
        if self.kind == "op" and self.now in ("!", "-", "+"):
            how = self.take()
            return how + "x", self.unary()
        return self.power()

    def power(self) -> Any:
        left = self.step()
        if self.kind == "op" and self.now == "^":
            self.take()
            if self.now == "-":
                self.take()
                return "sum", "^", left, ("-x", self.power())
            return "sum", "^", left, self.power()
        return left

    def step(self) -> Any:
        if self.kind == "op" and self.now in ("++", "--"):
            how = self.take()
            return "step", how, self.atom(), True
        left = self.atom()
        if self.kind == "op" and self.now in ("++", "--") and left[0] in ("name", "field", "item"):
            return "step", self.take(), left, False
        return left

    def atom(self) -> Any:
        kind, text = self.kind, self.now
        if kind == "op" and text in ("/", "/="):
            return self.regex()
        if kind == "number":
            self.take()
            return "value", float(int(text, 16)) if text[:2].lower() == "0x" else float(text)
        if kind == "text":
            self.take()
            return "value", re.sub(r"\\([0-7]{1,3}|.)", lambda m: chr(int(m[1], 8)) if m[1][0] in "01234567" else ESCAPES.get(m[1], m[0]), text[1:-1],
                                   flags=re.S)
        if text == "$":
            self.take()
            if self.now in ("++", "--"):
                return "field", self.step()
            if self.now == "-":
                self.take()
                return "field", ("-x", self.atom())
            return "field", self.atom()
        if text == "(":
            self.take()
            self.deep += 1
            parts = self.several()
            self.deep -= 1
            self.want(")")
            return ("group", parts[0]) if len(parts) == 1 else ("keys", parts)
        if text == "-" or text == "+" or text == "!":
            return self.unary()
        if kind == "word" and text == "getline":
            self.take()
            target = self._target()
            if self.now == "<":
                self.take()
                return "getline", "<", self.step(), target
            return "getline", "", None, target
        if kind == "call" and text not in WORDS:
            self.take()
            self.take()
            self.skip()
            self.deep += 1
            parts = self.several() if self.now != ")" else []
            self.deep -= 1
            self.skip()
            self.want(")")
            return "call", text, parts
        if kind == "word" and text not in WORDS:
            self.take()
            if text == "length":
                return "call", text, []
            if self.now == "[" and self.kind == "op":
                self.take()
                self.deep += 1
                keys = self.several()
                self.deep -= 1
                self.want("]")
                return "item", text, keys
            return "name", text
        raise self.wrong()


class Awk:
    def __init__(self, program: str, files: "list[str]", read: "Callable[[str], str]", given: "dict[str, str]", shell: "Callable[[str, str], str]",
                 write: "Callable[[str, str, bool], None]", rule: "Callable[[str], re.Pattern[str]]", now: float = 0.0, chance: Any = None,
                 environment: "dict[str, str] | None" = None) -> None:
        reader = Reader(program)
        reader.whole()
        self.rules, self.functions = reader.rules, reader.functions
        self.files, self._read, self._shell, self._write, self._rule = list(files), read, shell, write, rule
        self.now, self.chance = now, chance
        self.names: "dict[str, Any]" = {"FS": " ", "OFS": " ", "ORS": "\n", "RS": "\n", "NR": 0.0, "FNR": 0.0, "NF": 0.0, "FILENAME": "", "SUBSEP": "\x1c",
                                        "RSTART": 0.0, "RLENGTH": -1.0, "CONVFMT": "%.6g", "OFMT": "%.6g"}
        self.names.update({n: Typed(v) for n, v in given.items()})
        self.arrays: "dict[str, dict[str, Any]]" = {"ENVIRON": {n: Typed(v) for n, v in (environment or {}).items()},
                                                    "ARGV": {"0": "awk", **{str(n): Typed(f) for n, f in enumerate(files, 1)}}}
        self.names["ARGC"] = float(len(files) + 1)
        self.scopes: "list[dict[str, Any]]" = []
        self.fields: "list[Any]" = [""]
        self.out: "list[str]" = []
        self.pipes: "dict[str, list[str]]" = {}
        self.open: "set[str]" = set()
        self.sources: "dict[str, Iterator[str]]" = {}
        self.steps, self.status = 0, 0
        self._rules: "dict[str, re.Pattern[str]]" = {}
        self._rows = self._lines()

    # --- values -------------------------------------------------------------------------------------------
    def text(self, value: Any, form: str = "CONVFMT") -> str:
        if value is None:
            return ""
        if not isinstance(value, float):
            return str(value)
        if math.isinf(value) or math.isnan(value):
            return ("-" if value < 0 else "") + ("inf" if math.isinf(value) else "nan")
        return str(int(value)) if value == int(value) and abs(value) < 1e16 else str(self.names[form]) % value

    def true(self, value: Any) -> bool:
        return bool(number(value)) if _looks(value) and value is not None else bool(value)

    def pattern(self, part: Any) -> "re.Pattern[str]":
        text = part[1] if part[0] == "regex" else self.text(self.get(part))
        if text not in self._rules:
            self._rules[text] = self._rule(text)
        return self._rules[text]

    def _array(self, name: str) -> "dict[str, Any]":
        if self.scopes and name in self.scopes[-1]:
            found = self.scopes[-1][name]
            if not isinstance(found, dict):
                found = self.scopes[-1][name] = {}
            return found
        return self.arrays.setdefault(name, {})

    def _key(self, parts: "list[Any]") -> str:
        return self.text(self.names["SUBSEP"]).join(self.text(self.get(p)) for p in parts)

    def record(self, line: str) -> None:
        self.fields = [Typed(line), *map(Typed, self._cut(line, self.text(self.names["FS"])))]
        self.names["NF"] = float(len(self.fields) - 1)

    def _cut(self, line: str, mark: str) -> "list[str]":
        if not line:
            return []
        if mark == " ":
            return line.split()
        if len(mark) < 2:
            return line.split(mark) if mark else list(line)
        if mark not in self._rules:
            self._rules[mark] = self._rule(mark)
        out, at = [], 0
        for found in self._rules[mark].finditer(line):
            if found.end() > found.start():
                out.append(line[at:found.start()])
                at = found.end()
        return [*out, line[at:]]

    def _joined(self) -> None:
        self.fields[0] = Typed(self.text(self.names["OFS"]).join(map(self.text, self.fields[1:])))

    def put(self, target: Any, value: Any) -> Any:
        if target[0] == "group":
            target = target[1]
        if target[0] == "name":
            name = target[1]
            if self.scopes and name in self.scopes[-1]:
                self.scopes[-1][name] = value
                return value
            self.names[name] = value
            if name == "NF":
                count = int(number(value))
                self.fields = (self.fields + [""] * count)[:count + 1]
                self._joined()
        elif target[0] == "item":
            self._array(target[1])[self._key(target[2])] = value
        elif target[0] == "field":
            n = int(number(self.get(target[1])))
            if not n:
                self.record(self.text(value))
                return value
            self.fields += [""] * (n + 1 - len(self.fields))
            self.fields[n] = Typed(self.text(value)) if not isinstance(value, float) else value
            self.names["NF"] = float(len(self.fields) - 1)
            self._joined()
        else:
            raise TerminalError("syntax error: that can't be given a value")
        return value

    def get(self, part: Any) -> Any:
        kind = part[0]
        if kind == "value":
            return part[1]
        if kind == "name":
            if self.scopes and part[1] in self.scopes[-1]:
                return self.scopes[-1][part[1]]
            return self.names.get(part[1])
        if kind == "field":
            n = int(number(self.get(part[1])))
            if n < 0:
                raise TerminalError(f"trying to access out of range field {n}")
            return self.fields[n] if n < len(self.fields) else None
        if kind == "item":
            return self._array(part[1]).setdefault(self._key(part[2]), None)
        if kind == "group":
            return self.get(part[1])
        if kind == "regex":
            return float(bool(self.pattern(part).search(self.text(self.fields[0]))))
        if kind == "join":
            return self.text(self.get(part[1])) + self.text(self.get(part[2]))
        if kind == "sum":
            return self._count(part[1], number(self.get(part[2])), number(self.get(part[3])))
        if kind == "compare":
            return float(self._compare(part[1], self.get(part[2]), self.get(part[3])))
        if kind == "match":
            return float(bool(self.pattern(part[2]).search(self.text(self.get(part[1])))) != part[3])
        if kind == "and":
            return float(self.true(self.get(part[1])) and self.true(self.get(part[2])))
        if kind == "or":
            return float(self.true(self.get(part[1])) or self.true(self.get(part[2])))
        if kind == "in":
            return float(self._key(part[1]) in self._array(part[2]))
        if kind == "choose":
            return self.get(part[2] if self.true(self.get(part[1])) else part[3])
        if kind == "!x":
            return float(not self.true(self.get(part[1])))
        if kind in ("-x", "+x"):
            return number(self.get(part[1])) * (-1 if kind == "-x" else 1) + 0.0
        if kind == "set":
            value = self.get(part[3])
            return self.put(part[1], self._count(part[2], number(self.get(part[1])), number(value)) if part[2] else value)
        if kind == "step":
            old = number(self.get(part[2]))
            new = old + (1 if part[1] == "++" else -1)
            self.put(part[2], new)
            return new if part[3] else old
        if kind == "getline":
            return self._getline(part)
        if kind == "call":
            return self._call(part[1], part[2])
        raise TerminalError("syntax error")

    @staticmethod
    def _count(how: str, a: float, b: float) -> float:
        if how in "/%" and not b:
            raise TerminalError("division by zero" + " in %" * (how == "%"))
        try:
            return a + b if how == "+" else a - b if how == "-" else a * b if how == "*" else a / b if how == "/" else math.fmod(a, b) if how == "%" else a ** b
        except OverflowError:
            return math.inf

    def _compare(self, how: str, a: Any, b: Any) -> bool:
        x: Any = a
        y: Any = b
        if _looks(a) and _looks(b):
            x, y = number(a), number(b)
        else:
            x, y = self.text(a), self.text(b)
        return bool({"<": x < y, "<=": x <= y, "==": x == y, "!=": x != y, ">": x > y, ">=": x >= y}[how])

    def _getline(self, part: Any) -> float:
        how, target = part[1], part[3]
        if not how:
            line = next(self._rows, None)
        else:
            name = self.text(self.get(part[2]))
            if name not in self.sources:
                try:
                    self.sources[name] = iter((self._shell(name, "") if how == "|" else self._read(name)).splitlines())
                except TerminalError:
                    return -1.0
                except Exception:  # a file that isn't there
                    return -1.0
            line = next(self.sources[name], None)
            if line is not None and how == "|":
                self.names["NR"] = number(self.names["NR"]) + 1
        if line is None:
            return 0.0
        if target:
            self.put(target, Typed(line))
        else:
            self.record(line)
        return 1.0

    def _call(self, name: str, parts: "list[Any]") -> Any:
        if name in self.functions:
            names, body = self.functions[name]
            if len(parts) > len(names):
                raise TerminalError(f"function {name} called with too many args")
            scope: "dict[str, Any]" = {}
            for n, own in enumerate(names):
                if n >= len(parts):
                    scope[own] = None
                elif parts[n][0] == "name" and (self.scopes and isinstance(self.scopes[-1].get(parts[n][1]), dict) or
                                                parts[n][1] in self.arrays and not (self.scopes and parts[n][1] in self.scopes[-1])):
                    scope[own] = self._array(parts[n][1])
                elif parts[n][0] == "name" and self.get(parts[n]) is None:  # it may turn out to be an array
                    scope[own] = self._array(parts[n][1]) if _fills(body, own) else None
                else:
                    scope[own] = self.get(parts[n])
            if len(self.scopes) > 100:
                raise TerminalError("function calls are nested too deep")
            self.scopes.append(scope)
            try:
                self.do(body)
            except _Leave as leave:
                if leave.how != "return":
                    raise
                return leave.value
            finally:
                self.scopes.pop()
            return None
        if name not in ("length", "substr", "index", "split", "sub", "gsub", "match", "sprintf", "toupper", "tolower", "int", "sqrt", "exp", "log", "sin",
                        "cos", "atan2", "rand", "srand", "system", "close", "fflush", "systime", "strftime"):
            raise Awkward(f"line 1: function {name} never defined")
        if name == "length":
            if parts and parts[0][0] == "name" and (parts[0][1] in self.arrays or self.scopes and isinstance(self.scopes[-1].get(parts[0][1]), dict)):
                return float(len(self._array(parts[0][1])))
            return float(len(self.text(self.get(parts[0]) if parts else self.fields[0])))
        if name in ("sub", "gsub"):
            return self._swap(parts, name == "gsub")
        if name == "split":
            text, array = self.text(self.get(parts[0])), self._array(parts[1][1])
            if parts[2:] and parts[2][0] == "regex":
                find = self.pattern(parts[2])
                cells = []
                at = 0
                for found in find.finditer(text):
                    cells.append(text[at:found.start()])
                    at = found.end()
                cells = [*cells, text[at:]] if text else []
            else:
                cells = self._cut(text, self.text(self.get(parts[2])) if parts[2:] else self.text(self.names["FS"]))
            array.clear()
            array.update({str(n): Typed(c) for n, c in enumerate(cells, 1)})
            return float(len(cells))
        if name == "match":
            found_ = self.pattern(parts[1]).search(self.text(self.get(parts[0])))
            self.names["RSTART"], self.names["RLENGTH"] = (float(found_.start() + 1), float(len(found_[0]))) if found_ else (0.0, -1.0)
            return self.names["RSTART"]
        values = [self.get(p) for p in parts]
        text = self.text(values[0]) if values else ""
        if name == "substr":
            first = round(number(values[1]))
            last = first + round(number(values[2])) if values[2:] else len(text) + 1
            return text[max(first, 1) - 1:max(last - 1, 0)]
        if name == "index":
            return float(text.find(self.text(values[1])) + 1)
        if name in ("toupper", "tolower"):
            return text.upper() if name == "toupper" else text.lower()
        if name == "sprintf":
            return self.form(values)
        if name == "int":
            return float(int(number(values[0])))
        if name == "atan2":
            return math.atan2(number(values[0]), number(values[1]))
        if name in ("sqrt", "exp", "log", "sin", "cos"):
            try:
                return float(getattr(math, name)(number(values[0])))
            except (ValueError, OverflowError):
                return math.nan if name != "exp" else math.inf
        if name == "rand":
            return float(self.chance.random()) if self.chance else 0.5
        if name == "srand":
            return 0.0
        if name == "systime":
            return float(int(self.now))
        if name == "strftime":
            from datetime import datetime, timezone
            return datetime.fromtimestamp(number(values[1]) if values[1:] else self.now, timezone.utc).strftime(text or "%c")
        if name == "system":
            self.out.append(self._shell(text, ""))
            return 0.0
        if name == "close":
            self.sources.pop(text, None)
            if text in self.pipes:
                self.out.append(self._shell(text, "".join(self.pipes.pop(text))))
            self.open.discard(text)
        return 0.0

    def _swap(self, parts: "list[Any]", every: bool) -> float:
        find, new = self.pattern(parts[0]), self.text(self.get(parts[1]))
        target = parts[2] if parts[2:] else ("field", ("value", 0.0))
        text, hits = find.subn(lambda m: re.sub(r"\\\\|\\&|&", lambda a: {"\\&": "&", "\\\\": "\\"}.get(a[0], m[0]), new), self.text(self.get(target)),
                               count=0 if every else 1)
        if hits:
            self.put(target, text)
        return float(hits)

    def form(self, values: "list[Any]") -> str:
        """printf"""
        if not values:
            return ""
        rest = list(values[1:])

        def one(m: "re.Match[str]") -> str:
            if m[0] == "%%":
                return "%"
            flags = m[1]
            while "*" in flags:
                flags = flags.replace("*", str(int(number(rest.pop(0) if rest else 0.0))), 1)
            if not rest:
                raise TerminalError(f'not enough arguments passed to sprintf("{self.text(values[0])}")')
            value, kind = rest.pop(0), m[2]
            if kind == "c":
                return ("%" + flags + "s") % (chr(int(value)) if isinstance(value, float) else self.text(value)[:1])
            if kind in "dixXou":
                return ("%" + flags + {"i": "d", "u": "d"}.get(kind, kind)) % int(number(value))
            return ("%" + flags + kind) % (self.text(value) if kind == "s" else number(value))
        return re.sub(r"%([-+ 0#]*(?:\d+|\*)?(?:\.(?:\d+|\*))?)([diouxXeEfFgGcs])|%%", one, self.text(values[0]))

    # --- doing ------------------------------------------------------------------------------------------------
    def do(self, part: Any) -> None:
        self.steps += 1
        if self.steps > STEPS:
            raise TerminalError("stopped: this program goes round and round")
        kind = part[0]
        if kind == "block":
            for one in part[1]:
                self.do(one)
        elif kind == "do_":
            self.get(part[1])
        elif kind in ("print", "printf"):
            if kind == "printf":
                text = self.form([self.get(p) for p in part[1]])
            else:
                text = self.text(self.names["OFS"]).join(self.text(self.get(p), "OFMT") for p in part[1]) if part[1] else self.text(self.fields[0])
                text += self.text(self.names["ORS"])
            self._say(text, part[2])
        elif kind == "if":
            if self.true(self.get(part[1])):
                self.do(part[2])
            elif part[3]:
                self.do(part[3])
        elif kind == "while":
            while self.true(self.get(part[1])) and self._turn(part[2]):
                pass
        elif kind == "do":
            while self._turn(part[2]) and self.true(self.get(part[1])):
                pass
        elif kind == "for":
            if part[1]:
                self.do(part[1])
            while (not part[2] or self.true(self.get(part[2]))) and self._turn(part[4]):
                if part[3]:
                    self.do(part[3])
        elif kind == "each":
            for key in list(self._array(part[2])):
                self.put(("name", part[1]), Typed(key))
                if not self._turn(part[3]):
                    break
        elif kind == "delete":
            if part[2] is None:
                self._array(part[1]).clear()
            else:
                self._array(part[1]).pop(self._key(part[2]), None)
        elif kind == "leave":
            raise _Leave(part[1], self.get(part[2]) if part[2] else None)

    def _turn(self, body: Any) -> bool:
        """One round of a loop. Whether to go on."""
        self.steps += 1
        try:
            self.do(body)
        except _Leave as leave:
            if leave.how not in ("break", "continue"):
                raise
            return leave.how == "continue"
        return True

    def _say(self, text: str, to: Any) -> None:
        if not to:
            self.out.append(text)
            return
        how, name = to[0], self.text(self.get(to[1]))
        if how == "|":
            self.pipes.setdefault(name, []).append(text)
        elif name in ("/dev/stdout", "-"):
            self.out.append(text)
        else:
            self._write(name, text, how == ">>" or name in self.open)
            self.open.add(name)

    def _lines(self) -> "Iterator[str]":
        """All the input, with FILENAME and the numbers of the lines kept right."""
        given = [self.text(v) for n in range(1, int(number(self.names["ARGC"]))) if (v := self.arrays["ARGV"].get(str(n)))]
        read = False
        for name in given:
            setting = re.fullmatch(r"([A-Za-z_]\w*)=(.*)", name, re.S)
            if setting:
                self.names[setting[1]] = Typed(setting[2])
                continue
            read = True
            yield from self._one(name)
        if not read:
            yield from self._one("-")

    def _one(self, name: str) -> "Iterator[str]":
        text, mark = self._read(name), self.text(self.names["RS"])
        self.names["FILENAME"], self.names["FNR"] = "" if name == "-" else name, 0.0
        if mark == "\n":
            rows = text.split("\n")
        elif not mark:
            rows = re.split(r"\n{2,}", text.strip("\n"))
        else:
            rows = re.split(mark if len(mark) > 1 else re.escape(mark), text)
        if rows and rows[-1] == "":
            rows.pop()
        for row in rows:
            self.names["NR"], self.names["FNR"] = number(self.names["NR"]) + 1, number(self.names["FNR"]) + 1
            yield row

    def run(self) -> str:
        try:
            self._do_all()
        except _Leave as leave:
            self.status = int(number(leave.value)) % 256 if leave.value is not None else self.status
            if leave.how == "exit" and not self._ending:
                self._end()
        for name in list(self.pipes):
            self.out.append(self._shell(name, "".join(self.pipes.pop(name))))
        return "".join(self.out)

    _ending = False

    def _do_all(self) -> None:
        for first, _, body in self.rules:
            if first == "BEGIN":
                self.do(body)
        if all(first == "BEGIN" for first, _, _ in self.rules):
            self._ending = True
            return
        inside: "set[int]" = set()
        skipped = ""
        for line in self._rows:
            if skipped and skipped == self.names["FILENAME"]:
                continue
            skipped = ""
            self.record(line)
            try:
                for n, (first, last, body) in enumerate(self.rules):
                    if isinstance(first, str):
                        continue
                    if last is not None:
                        if n not in inside and not self.true(self.get(first)):
                            continue
                        inside.add(n)
                        if self.true(self.get(last)):
                            inside.discard(n)
                    elif first is not None and not self.true(self.get(first)):
                        continue
                    self.do(body)
            except _Leave as leave:
                if leave.how not in ("next", "nextfile"):
                    raise
                skipped = self.text(self.names["FILENAME"]) if leave.how == "nextfile" else ""
        self._end()

    def _end(self) -> None:
        self._ending = True
        try:
            for first, _, body in self.rules:
                if first == "END":
                    self.do(body)
        except _Leave as leave:
            if leave.value is not None:
                self.status = int(number(leave.value)) % 256


def _fills(body: Any, name: str) -> bool:
    """Whether a function uses this name as an array."""
    if isinstance(body, tuple):
        if body[:2] == ("item", name) or body[0] in ("each", "in") and body[2] == name or body[:2] == ("delete", name) or (
                body[:2] == ("call", "split") and len(body[2]) > 1 and body[2][1] == ("name", name)):
            return True
        return any(_fills(part, name) for part in body)
    return isinstance(body, list) and any(_fills(part, name) for part in body)


__all__ = ["Awk"]
