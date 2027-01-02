"""What bash and zsh do with a line before any program runs: quotes, variables, pipes, files, conditions, loops and scripts.

Written from the POSIX description of the shell. ``realcheck/`` compares it with the real bash.
"""
from __future__ import annotations

import fnmatch
import posixpath
import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Iterator

from ..errors import SpectreError, TerminalError

if TYPE_CHECKING:
    from .host import HostTerminal

ROUNDS, LONGEST = 1000, 3600.0  # after that many turns, or simulated seconds, a loop gets Ctrl+C
OPERATORS = ("&&", "||", ";;", "<<<", "<<-", "<<", "&>>", "1>>", ">>", "2>&1", "1>&2", ">&2", ">&1", "&>", "2>>", "2>", "1>", ">|", "|&", ">", "<", "|", "&",
             ";", "(", ")",
             "\n")
KEYWORDS = {"if", "then", "elif", "else", "fi", "for", "while", "until", "do", "done", "case", "esac", "in", "{", "}", "!"}
STARTERS = KEYWORDS - {"in", "for", "case", "esac", "}"}  # a command can follow right behind these
GLOB = re.compile(r"[*?[]")
BUILT_IN = ("cd", "echo", "pwd", "history", "jobs", "fg", "bg", "kill", "printf", "pushd", "popd", "dirs", "help", "test", "[", ".", ":")
NAME = r"(?:\w+(?:\[[^\]]*\])?|[?#$@*!-])"


class Unfinished(Exception):
    """There has to come more: a quote, a loop or a here-document is open."""


class SyntaxTrouble(TerminalError):
    """The line makes no sense."""
    code = "terminal.syntax"


class Jump(Exception):
    """break, continue, return and exit."""

    def __init__(self, kind: str, status: int = 0) -> None:
        super().__init__(kind)
        self.kind, self.status = kind, status


class Exact(str):
    """What a program prints, to the letter. Other text gets its last line break from the shell."""


@dataclass
class Io:
    """Where the input of a program comes from, and where what it says goes."""

    stdin: "str | None" = None
    out: "list[str]" = field(default_factory=list)
    err: "list[str]" = field(default_factory=list)
    screen: bool = False  # somebody reads it, so ls writes columns


@dataclass
class Node:
    kind: str
    parts: "list[Any]" = field(default_factory=list)
    redirects: "list[tuple[str, str]]" = field(default_factory=list)
    text: str = ""
    line: int = 1


# --- reading ------------------------------------------------------------------------------------
def _closing(text: str, at: int) -> int:
    """The end of $( or (, which starts right before ``at``."""
    depth = 1
    while at < len(text):
        c = text[at]
        if c == "\\":
            at += 1
        elif c in "'\"":
            at = _quote(text, at)
            continue
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if not depth:
                return at
        at += 1
    raise Unfinished


def _quote(text: str, at: int) -> int:
    """The place behind a quoted part that starts here."""
    mark, at = text[at], at + 1
    while at < len(text):
        if text[at] == mark:
            return at + 1
        if mark == '"' and text[at] == "\\":
            at += 1
        elif mark == '"' and text[at:at + 2] == "$(":
            at = _closing(text, at + 2)
        elif mark == '"' and text[at:at + 2] == "${":
            at = _brace(text, at + 2)
        at += 1
    raise Unfinished


def _special(text: str, at: int) -> int:
    """The place behind $'...', where \\' doesn't end it."""
    found = re.compile(r"\$'(?:\\.|[^'\\])*'", re.S).match(text, at)
    if not found:
        raise Unfinished
    return found.end()


def _brace(text: str, at: int) -> int:
    """The } of a ${ that ends right before ``at``."""
    while at < len(text):
        if text[at] == "}":
            return at
        if text[at] == "\\":
            at += 1
        elif text[at] == '"':
            at = _quote(text, at) - 1
        elif text[at:at + 2] in ("${", "$("):
            at = (_brace if text[at + 1] == "{" else _closing)(text, at + 2)
        at += 1
    raise Unfinished


def _sum_end(text: str, at: int) -> int:
    """The place behind the )) of a (( that starts here. 0 when these are two groups in each other."""
    end = _closing(text, at + 2)
    return end + 2 if text[end + 1:end + 2] == ")" else 0


def _asked(text: str, at: int) -> "tuple[list[str], int]":
    """What stands between [[ and ]], and the place behind it."""
    out: "list[str]" = []
    while True:
        at += len(text[at:]) - len(text[at:].lstrip(" \t\n"))
        if at >= len(text):
            raise Unfinished
        regex, start = out[-1:] == ["=~"], at
        if re.match(r"\]\](?=[\s;&|)]|$)", text[at:at + 3]):
            return out, at + 2
        mark = next((o for o in ("&&", "||", "(", ")") if text.startswith(o, at)), "") if not regex else ""
        if mark or text[at] in "<>" and not regex:
            out.append(mark or text[at])
            at += len(out[-1])
            continue
        depth = 0
        while at < len(text) and (text[at] not in " \t\n" or depth):
            if text[at] == "\\":
                at += 1
            elif text[at] in "'\"":
                at = _quote(text, at) - 1
            elif text[at:at + 2] in ("${", "$("):
                at = (_brace if text[at + 1] == "{" else _closing)(text, at + 2)
            elif regex and text[at] in "()":
                depth += 1 if text[at] == "(" else -1
            elif not regex and (text[at] == ")" or text[at:at + 2] in ("&&", "||")):
                break
            at += 1
        out.append(text[start:at])


def tokens(text: str, places: "list[int] | None" = None) -> "list[tuple[str, Any]]":
    """Words with their quotes still on, operators, and here-documents right behind their "<<". ``places`` gets where each one ends."""
    out: "list[tuple[str, Any]]" = []
    wanted: "list[tuple[int, str, bool]]" = []  # here-documents that start on the next line
    at, word = 0, ""

    def finish() -> None:
        nonlocal word
        if word:
            out.append(("word", word))
            word = ""

    def starts() -> bool:
        """Whether a command can start here."""
        return not word and (not out or out[-1] in [("op", o) for o in ("&&", "||", ";;", "|", "|&", "&", ";", "(", ")", "\n")] or
                             out[-1][0] == "word" and out[-1][1] in STARTERS)
    while at < len(text):
        c = text[at]
        if places is not None:
            places += [max(at - 1, 0)] * (len(out) - len(places))
        if c == "\\" and text[at + 1:at + 2] == "\n":
            at += 2
            if at >= len(text):
                raise Unfinished
            continue
        if c == "\\":
            if at + 1 == len(text):
                raise Unfinished
            word, at = word + text[at:at + 2], at + 2
        elif c in "'\"" or text[at:at + 2] == "$'":
            end = _quote(text, at) if c != "$" else _special(text, at)
            word, at = word + text[at:end], end
        elif c == "`":
            end = text.find("`", at + 1)
            if end < 0:
                raise Unfinished
            word, at = word + text[at:end + 1], end + 1
        elif text[at:at + 2] == "$(":
            end = _closing(text, at + 2)
            word, at = word + text[at:end + 1], end + 1
        elif text[at:at + 2] == "${":
            end = _brace(text, at + 2)
            word, at = word + text[at:end + 1], end + 1
        elif text[at:at + 2] in ("<(", ">(") or c == "(" and re.fullmatch(r"\w+\+?=", word):
            end = _closing(text, at + 2 if c != "(" else at + 1)
            word, at = word + text[at:end + 1], end + 1
        elif text[at:at + 2] == "((" and (starts() or out[-1:] == [("word", "for")]) and not word and (end := _sum_end(text, at)):
            out.append(("sum", text[at + 2:end - 2]))
            at = end
        elif text[at:at + 2] == "[[" and text[at + 2:at + 3] in tuple(" \t\n") and starts():
            inside, at = _asked(text, at + 2)
            out.append(("test", inside))
        elif c in " \t":
            finish()
            at += 1
        elif c == "#" and not word:
            at = text.find("\n", at) if "\n" in text[at:] else len(text)
        else:
            op = next((o for o in OPERATORS if text.startswith(o, at) and (not o[0].isdigit() or not word)), None)
            if op is None:
                word, at = word + c, at + 1
                continue
            finish()
            at += len(op)
            out.append(("op", op))
            if op in ("<<", "<<-"):
                found = re.compile(r"[ \t]*(\S+)").match(text, at)
                if not found:
                    raise SyntaxTrouble("syntax error near unexpected token `newline'")
                at = found.end()
                wanted.append((len(out), found[1], op == "<<-"))
                out.append(("here", ""))
            elif op == "\n" and wanted:
                for place, mark, tabs in wanted:
                    bare, rows = re.sub(r"['\"\\]", "", mark), []
                    while True:
                        if at >= len(text):
                            raise Unfinished
                        end = text.find("\n", at)
                        row, at = (text[at:], len(text)) if end < 0 else (text[at:end], end + 1)
                        row = row.lstrip("\t") if tabs else row
                        if row == bare:
                            break
                        rows.append(row + "\n")
                    out[place] = ("here" if bare == mark else "here-quoted", "".join(rows))
                wanted.clear()
    finish()
    if wanted:
        raise Unfinished
    if places is not None:
        places += [max(at - 1, 0)] * (len(out) - len(places))
    return out


class Parser:
    def __init__(self, text: str) -> None:
        self.text, self.places = text, []  # type: str, list[int]
        self.tokens, self.at = tokens(text, self.places), 0

    @property
    def line(self) -> int:
        """The line of the word that comes next."""
        place = self.places[min(self.at, len(self.places) - 1)] if self.places else 0
        return self.text.count("\n", 0, place) + 1

    def peek(self) -> "tuple[str, Any]":
        return self.tokens[self.at] if self.at < len(self.tokens) else ("end", "")

    def take(self) -> "tuple[str, Any]":
        token = self.peek()
        self.at += 1
        return token

    def _is(self, *words: str) -> bool:
        kind, text = self.peek()
        return kind in ("word", "op") and text in words

    def _want(self, word: str) -> None:
        self._lines()
        if self.peek()[0] == "end":
            raise Unfinished
        if not self._is(word):
            self._trouble()
        self.take()

    def _trouble(self) -> None:
        text = self.peek()[1]
        raise SyntaxTrouble(f"syntax error near unexpected token `{'newline' if text in (chr(10), '') else text}'")

    def _lines(self) -> None:
        while self._is("\n"):
            self.take()

    def whole(self) -> Node:
        node = self.list()
        if self.peek()[0] != "end":
            self._trouble()
        return node

    def list(self, *ends: str) -> Node:
        """Commands one after the other, until one of these words."""
        parts: "list[tuple[str, Node]]" = []  # what must be true of the one before, and the command
        link = ";"
        while True:
            while self._is("\n"):
                self.take()
            if self.peek()[0] == "end":
                if ends or link in ("&&", "||"):
                    raise Unfinished
                break
            if self._is(*ends) and ends:
                if link in ("&&", "||"):
                    self._trouble()
                break
            node = self._pipe()
            parts.append((link, node))
            link = ";"
            if self._is("&&", "||"):
                link = self.take()[1]
            elif self._is("&"):
                self.take()
                parts[-1] = (parts[-1][0], Node("behind", [node], text=node.text))
            elif self._is(";", "\n"):
                self.take()
            elif self.peek()[0] != "end" and not (ends and self._is(*ends)):
                self._trouble()
        return Node("list", parts)

    def _pipe(self) -> Node:
        turned = False
        while self._is("!"):
            self.take()
            turned = not turned
        parts, both = [self._command()], []
        while self._is("|", "|&"):
            both.append(self.take()[1] == "|&")
            self._lines()
            if self.peek()[0] == "end":
                raise Unfinished
            parts.append(self._command())
        node = parts[0] if len(parts) == 1 else Node("pipe", [*zip(parts, [*both, False])], text=" | ".join(p.text for p in parts))
        return Node("not", [node], text=node.text) if turned else node

    def _command(self) -> Node:
        line = self.line
        node = self._one()
        node.line = line
        return node

    def _one(self) -> Node:
        kind, text = self.peek()
        node = None
        if kind in ("sum", "test"):
            self.take()
            node = Node(kind, [text])
        elif kind == "op" and text == "(":
            self.take()
            node = Node("sub", [self.list(")")])
            self._want(")")
        elif kind == "word" and text in ("{", "if", "while", "until", "for", "case"):
            self.take()
            node = getattr(self, "_" + {"{": "group", "until": "while"}.get(text, text))(text)
        elif kind == "word" and text == "function" or kind == "word" and self.tokens[self.at + 1:self.at + 3] == [("op", "("), ("op", ")")]:
            if text == "function":
                self.take()
                text = self.peek()[1]
            self.take()
            if self._is("("):
                self.take()
                self._want(")")
            self._lines()
            if self.peek()[0] == "end":
                raise Unfinished
            return Node("function", [text, self._command()])
        elif kind == "word" and text in KEYWORDS - {"in", "!"} or kind == "op" and text in ("&&", "||", ";;", "|", "|&", "&", ";", "(", ")", "\n"):
            self._trouble()
        if node:
            while self._redirect(node):
                pass
            return node
        node = Node("simple")
        while True:
            if self._redirect(node):
                continue
            if self.peek()[0] != "word":
                break
            node.parts.append(self.take()[1])
        if not node.parts and not node.redirects:
            self._trouble()
        node.text = " ".join(node.parts)
        return node

    def _redirect(self, node: Node) -> bool:
        kind, text = self.peek()
        if kind != "op" or text in ("&&", "||", ";;", "|", "|&", "&", ";", "(", ")", "\n"):
            return False
        self.take()
        if text in ("2>&1", "1>&2", ">&2", ">&1"):
            node.redirects.append((text, ""))
            return True
        kind, target = self.take()
        if kind not in ("word", "here", "here-quoted"):
            self.at -= 1
            self._trouble()
        node.redirects.append((kind if kind != "word" else {">|": ">", "1>": ">", "1>>": ">>"}.get(text, text), target))
        return True

    # --- what is built from other commands ----------------------------------------------------
    def _group(self, _: str) -> Node:
        body = self.list("}")
        self._want("}")
        return Node("group", [body])

    def _if(self, _: str) -> Node:
        ways = []
        while True:
            test = self.list("then")
            self._want("then")
            ways.append((test, self.list("elif", "else", "fi")))
            if not self._is("elif"):
                break
            self.take()
        other = None
        if self._is("else"):
            self.take()
            other = self.list("fi")
        self._want("fi")
        return Node("if", [ways, other])

    def _while(self, word: str) -> Node:
        test = self.list("do")
        self._want("do")
        body = self.list("done")
        self._want("done")
        return Node("while", [test, body, word == "until"])

    def _for(self, _: str) -> Node:
        kind, name = self.take()
        words = None
        self._lines()
        if self._is("in"):
            self.take()
            words = []
            while self.peek()[0] == "word":
                words.append(self.take()[1])
        while self._is(";", "\n"):
            self.take()
        self._want("do")
        body = self.list("done")
        self._want("done")
        if kind == "sum":
            parts = name.split(";")
            if len(parts) != 3:
                raise SyntaxTrouble("syntax error: arithmetic expression required")
            return Node("count", [parts, body])
        return Node("for", [name, words, body])

    def _case(self, _: str) -> Node:
        word, ways = self.take()[1], []
        self._want("in")
        self._lines()
        while not self._is("esac"):
            if self._is("("):
                self.take()
            patterns = [self.take()[1]]
            while self._is("|"):
                self.take()
                patterns.append(self.take()[1])
            self._want(")")
            ways.append((patterns, self.list(";;", "esac")))
            if self._is(";;"):
                self.take()
            self._lines()
            if self.peek()[0] == "end":
                raise Unfinished
        self.take()
        return Node("case", [word, ways])


# --- doing ------------------------------------------------------------------------------------------
class Shell:
    """One running shell. ``variables`` holds all of them, and ``exported`` the names that programs get to see."""

    def __init__(self, terminal: "HostTerminal") -> None:
        self.t = terminal
        self.variables: "dict[str, str]" = {}
        self.exported: "set[str]" = set()
        self.functions: "dict[str, Node]" = {}
        self.aliases: "dict[str, str]" = {}
        self.arguments: "list[str]" = [terminal.shell_name]
        self.status = 0
        self.later: "list[tuple[str, Node]] | None" = None  # what is left of a line that waits for an answer
        self.flags: "set[str]" = set()  # "e", "u", "x" and "pipefail"
        self.lists: "dict[str, dict[Any, str]]" = {}  # the arrays
        self.named: "set[str]" = set()  # those whose keys are words: declare -A
        self.fixed: "set[str]" = set()  # readonly
        self.traps: "dict[str, str]" = {}
        self.feeds: "dict[str, str]" = {}  # what <( ... ) printed
        self.sinks: "dict[str, str]" = {}  # the commands of >( ... )
        self.mask = 0o002 if terminal.device.os == "linux" and terminal.account.number else 0o022
        self.line = 1
        self._script = ""  # the script that runs
        self._scopes: "list[dict[str, str | None]]" = []
        self._loops = 0
        self._depth = 0

    @property
    def me(self) -> str:
        """How a message of the shell starts."""
        if self._script:
            return f"{self._script}:{self.line}: " if self.t.mac else f"{self._script}: line {self.line}: "
        return self.t.shell_name + ": "

    def _stop(self, status: int) -> Jump:
        """A mistake that ends a script, and at the keyboard only the line."""
        return Jump("exit" if self._script else "stop", status)

    # --- from outside ---------------------------------------------------------------------------------
    def start(self, text: str) -> str:
        """A line from the keyboard."""
        if self.aliases:
            text = self._spelled(text)
        return self._go(Parser(text).whole().parts)

    def go_on(self) -> str:
        """The question in the middle of a line was answered."""
        rest, self.later = self.later, None
        return self._go(rest) if rest else ""

    def _go(self, parts: "list[tuple[str, Node]]") -> str:
        screen: "list[str]" = []
        io = Io(None, screen, screen, True)
        try:
            self._list(parts, io, top=True)
        except Jump as jump:
            self.status = jump.status
            if jump.kind == "exit":
                if "EXIT" in self.traps:
                    self._do(Parser(self.traps.pop("EXIT")).whole(), io)
                self.t._exit([])
        return "".join(screen)

    def _spelled(self, text: str) -> str:
        first = text.split(None, 1)
        return self.aliases[first[0]] + text[len(text) - len(text.lstrip()) + len(first[0]):] if first and first[0] in self.aliases else text

    def script(self, text: str, arguments: "list[str]", io: "Io | None" = None, *, here: bool = False) -> str:
        """Run a file. Returns what it prints, unless there is an ``io`` to print to."""
        own, screen = io or Io(), []
        if not io:
            own.out = own.err = screen
            own.screen = True
        kept, script, loops = self._state(), (self._script, self.line), self._loops
        if not here:
            self.variables = {n: v for n, v in self.variables.items() if n in self.exported}
            self.flags, self.lists, self.traps, self.functions, self._loops = set(), {}, {}, {}, 0
        self.arguments, self._script = arguments, arguments[0]
        self._deeper()
        reading = None
        try:
            try:
                reading = Parser(text)
                self._list(reading.whole().parts, own)
            except Jump as jump:
                if here and jump.kind != "return":
                    raise
                self.status = jump.status
            if not here and "EXIT" in self.traps:
                status = self.status
                self._do(Parser(self.traps.pop("EXIT")).whole(), own)
                self.status = status
        except Unfinished:
            self.line = len(text.splitlines()) + 1
            own.err.append(f"{self.me}syntax error: unexpected end of file\n")
            self.status = 2
        except SyntaxTrouble as exc:
            self.line = reading.line if reading else 1
            rows = text.splitlines()
            own.err.append(f"{self.me}{exc.message}\n{self.me}`{rows[min(self.line, len(rows)) - 1] if rows else ''}'\n")
            self.status = 2
        except Jump as jump:
            if here:
                raise
            self.status = jump.status
        finally:
            self._depth -= 1
            (self._script, self.line), self._loops = script, loops
            if here:
                self.arguments = kept["arguments"]
            else:
                self._restore(kept)
        return "".join(screen)

    def _state(self) -> "dict[str, Any]":
        """Everything that a shell inside this one can change without this one noticing."""
        return {"variables": dict(self.variables), "exported": set(self.exported), "functions": dict(self.functions), "arguments": list(self.arguments),
                "flags": set(self.flags), "lists": {n: dict(v) for n, v in self.lists.items()}, "traps": dict(self.traps), "mask": self.mask, "cwd": self.t.cwd}

    def _restore(self, state: "dict[str, Any]") -> None:
        self.t.cwd = state["cwd"]
        for name, value in state.items():
            if name != "cwd":
                setattr(self, name, value)

    def _deeper(self) -> None:
        self._depth += 1
        if self._depth > 40:
            self._depth = 0
            raise TerminalError("maximum nesting level exceeded")

    # --- variables ------------------------------------------------------------------------------------
    def get(self, name: str) -> "str | None":
        t, who = self.t, self.t.account
        if name.endswith("]") and "[" in name:
            values, key = self._element(name)
            return values.get(key)
        if name in self.lists:
            return self.lists[name].get(0)
        if name in self.variables:
            return self.variables[name]
        special = {"?": lambda: str(self.status), "#": lambda: str(len(self.arguments) - 1), "$": lambda: str(t.pid or 1000), "-": lambda: "".join(sorted(f for f in self.flags if len(f) == 1)) + "hB",
                   "@": lambda: " ".join(self.arguments[1:]), "*": lambda: (self.get("IFS") or " ")[:1].join(self.arguments[1:]), "!": lambda: str(t.last_job),
                   "HOME": lambda: who.home, "USER": lambda: who.name, "LOGNAME": lambda: who.name, "PWD": lambda: t.shown(t.cwd),
                   "SHELL": lambda: who.shell or "/bin/sh", "HOSTNAME": lambda: t.device.hostname, "LANG": lambda: "en_US.UTF-8",
                   "TERM": lambda: "xterm-256color", "OLDPWD": lambda: t.shown(t.before) if t.before else None, "UID": lambda: str(who.number),
                   "EUID": lambda: str(who.number), "RANDOM": lambda: str(t.device.clock.random.randrange(32768)),
                   "SECONDS": lambda: str(int(t.device.clock.now - t.began)), "LINES": lambda: "24", "COLUMNS": lambda: "80",
                   "PATH": lambda: t.search_path, "http_proxy": t.proxy_text, "https_proxy": t.proxy_text,
                   "no_proxy": lambda: ",".join(t.device.no_proxy) or None}
        if name.isdigit():
            return self.arguments[int(name)] if int(name) < len(self.arguments) else None
        return special[name]() if name in special else None

    def _element(self, name: str) -> "tuple[dict[Any, str], Any]":
        """The array of "a[3]", and its key."""
        name, _, key = name[:-1].partition("[")
        values = self.lists.get(name)
        if values is None:
            values = {0: self.variables[name]} if name in self.variables else {}
        if values and any(isinstance(k, str) for k in values) or name in self.named:
            return values, self.text(key)
        place = self.sum(key)
        return values, place if place >= 0 else max(values, default=-1) + 1 + place

    def _several(self, name: str) -> "list[str] | None":
        """The values of $@, ${a[@]} and ${!a[@]}, or None for everything that has only one."""
        if name in ("@", "*"):
            return self.arguments[1:]
        found = re.fullmatch(r"(!?)(\w+)\[[@*]\]", name)
        if not found:
            return None
        values = self.lists.get(found[2], {0: self.variables[found[2]]} if found[2] in self.variables else {})
        keys = list(values) if found[2] in self.named else sorted(values)
        return [str(k) if found[1] else values[k] for k in keys]

    def set(self, name: str, value: str) -> None:
        if name in self.fixed:
            raise TerminalError(f"{name}: readonly variable")
        if name.endswith("]") and "[" in name:
            values, key = self._element(name)
            values[key] = value
            self.lists[name.partition("[")[0]] = values
            self.variables.pop(name.partition("[")[0], None)
            return
        if name in self.lists:
            self.lists[name][0] = value
            return
        if name.lower() in ("http_proxy", "https_proxy", "no_proxy") and name in self.exported:
            self.t.set_proxy(name.lower(), value)
        else:
            self.variables[name] = value

    def environment(self) -> "dict[str, str]":
        names = ["SHELL", "PWD", "LOGNAME", "HOME", "LANG", "TERM", "USER", "PATH", "http_proxy", "https_proxy", "no_proxy", *sorted(self.exported)]
        return {n: v for n in dict.fromkeys(names) if (v := self.get(n)) is not None}

    # --- from raw words to what a program gets ---------------------------------------------------------------
    def _pieces(self, text: str, io: Io, quoted: bool = False) -> "Iterator[tuple[str, bool]]":
        """Parts of a word, and whether each was in quotes."""
        at, plain = 0, ""
        while at < len(text):
            c = text[at]
            if c == "\\" and at + 1 < len(text):
                follows = text[at + 1]
                if quoted and follows not in '$`"\\\n':
                    yield c + follows, True
                elif follows != "\n":
                    yield follows, True
                at += 2
            elif c == "'" and not quoted:
                end = text.index("'", at + 1)
                yield text[at + 1:end], True
                at = end + 1
            elif c == '"' and not quoted:
                end = _quote(text, at)
                inner = text[at + 1:end - 1]
                if not inner:
                    yield "", True
                for piece, _ in self._pieces(inner, io, True):
                    yield piece, True
                at = end
            elif c == "`":
                end = text.index("`", at + 1)
                yield self._output(text[at + 1:end], io), quoted
                at = end + 1
            elif text.startswith("$((", at):
                end = _closing(text, at + 2)
                yield str(self.sum(text[at + 3:end - 1], io)), quoted
                at = end + 1
            elif text.startswith("$(", at):
                end = _closing(text, at + 2)
                yield self._output(text[at + 2:end], io), quoted
                at = end + 1
            elif c == "$" and not quoted and text[at + 1:at + 2] == "'":
                end = _special(text, at) - 1
                yield escaped(text[at + 2:end]), True
                at = end + 1
            elif text.startswith((">(", "<("), at) and not quoted:
                end = _closing(text, at + 2)
                name = f"/dev/fd/{63 - (len(self.feeds) + len(self.sinks)) % 50}"
                if c == ">":
                    self.sinks[name] = text[at + 2:end]
                    yield name, True
                    at = end + 1
                    continue
                self.feeds[name] = self._output(text[at + 2:end], io, False)
                yield name, True
                at = end + 1
            elif c == "$":
                found = re.compile(r"[A-Za-z_]\w*|[0-9?#$@*!-]").match(text, at + 1)
                if text.startswith("${", at):
                    end = _brace(text, at + 2)
                    inside = text[at + 2:end]
                    end += 1
                elif found:
                    inside, end = found[0], found.end()
                else:
                    yield "$", quoted or None  # type: ignore[misc]
                    at += 1
                    continue
                for n, one in enumerate(self._values(inside, io, quoted)):
                    if n:
                        yield "\0", False
                    yield one, quoted
                at = end
            else:
                plain = re.compile(r"(?:[^\\'\"`$<>]|[<>](?!\())+" if not quoted else r"[^\\`$\"]+|[\"']").match(text, at)[0]  # type: ignore[index]
                yield plain, quoted or None  # type: ignore[misc]
                at += len(plain)

    def _values(self, inside: str, io: Io, quoted: bool) -> "list[str]":
        """What stands between ${ and }. Only $@ and arrays can be several."""
        found = re.fullmatch(r"(!?(?:\w+\[[@*]\]|[@*]))(.*)", inside, re.S)
        values = self._several(found[1]) if found else None
        if not found or values is None:
            return [self._value(inside, io)]
        rest = found[2]
        if rest.startswith(":") and rest[1:2] not in tuple("-=+?"):
            start, _, length = rest[1:].partition(":")
            if found[1] in ("@", "*"):
                values = self.arguments
            first = int(self.sum(start, io))
            values = values[first:][:int(self.sum(length, io)) if length else None]
        elif rest[:1] in tuple("#%/^,"):
            values = [self._change(v, *self._split(rest), io) for v in values]  # type: ignore[call-arg]
        elif rest and not values:
            return [self._value(inside, io)]
        if "*" in found[1] and quoted:
            space = self.get("IFS")
            return [(" " if space is None else space[:1]).join(values)]
        return values

    @staticmethod
    def _split(change: str) -> "tuple[str, str]":
        found = re.match(r"##?|%%?|//?|\^\^?|,,?", change)
        assert found
        return found[0], change[found.end():]

    def _value(self, inside: str, io: Io) -> str:
        """What stands between ${ and }, when it is one value."""
        if re.fullmatch(NAME, inside):
            found = self.get(inside)
            if found is None and "u" in self.flags and inside not in "@*":
                io.err.append(f"{self.me}{inside}: unbound variable\n")
                raise self._stop(127 if self._depth == 1 else 1)
            return found or ""
        if re.fullmatch("#" + NAME, inside):
            several = self._several(inside[1:])
            return str(len(several if several is not None else self.get(inside[1:]) or ""))
        if re.fullmatch(r"!\w+", inside):
            return self.get(self.get(inside[1:]) or "") or ""
        found_ = re.fullmatch(rf"({NAME})(:?[-=+?]|##?|%%?|//?|\^\^?|,,?|:)(.*)", inside, re.S)
        if not found_:
            raise TerminalError(f"${{{inside}}}: bad substitution")
        name, what, rest = found_.groups()
        value = self.get(name)
        empty = not value if what.startswith(":") else value is None
        if what[-1] in "-=?" and what not in ("?",) or what == "?":
            if not empty:
                return value or ""
            new = self.text(rest, io)
            if what[-1] == "=":
                self.set(name, new)
            if what[-1] == "?":
                io.err.append(f"{self.me}{name}: {new or 'parameter null or not set'}\n")
                raise self._stop(127 if self._depth == 1 else 1)
            return new
        if what[-1] == "+":
            return "" if empty else self.text(rest, io)
        value = value or ""
        if what == ":":
            start, _, length = rest.partition(":")
            first = int(self.sum(start, io))
            first = max(0, len(value) + first) if first < 0 else first
            size = int(self.sum(length, io)) if length else len(value)
            return value[first:first + size] if size >= 0 else value[first:size]
        return self._change(value, what, rest, io)

    def _pattern(self, raw: str, io: Io) -> str:
        """A pattern with * and ?, as a regular expression. What is in quotes only stands for itself."""
        return _regex("".join(re.sub(r"([*?[])", r"[\1]", p) if q else p for p, q in self._pieces(self._home(raw), io)))

    def _change(self, value: str, what: str, rest: str, io: Io) -> str:
        """${name#...}, ${name%...}, ${name/old/new}, ${name^} and ${name,}"""
        if what[0] in "^,":
            change = str.upper if what[0] == "^" else str.lower
            return change(value) if len(what) == 2 else change(value[:1]) + value[1:]
        if what[0] == "/":
            cut = re.match(r"((?:\\.|'[^']*'|\"[^\"]*\"|[^/\\])*)(?:/(.*))?", rest, re.S)
            assert cut
            old, new = cut[1], self.text(cut[2] or "", io)
            edge, old = (old[0], old[1:]) if old[:1] in ("#", "%") else ("", old)
            ways = self._pattern(old, io)
            pattern = re.compile((r"\A" if edge == "#" else "") + ways + (r"\Z" if edge == "%" else ""), re.S)
            return pattern.sub(lambda _: new, value, 0 if what == "//" else 1) if old else value
        pattern_ = re.compile(self._pattern(rest, io), re.S)
        cuts = range(len(value) + 1)
        if what[0] == "#":
            found__ = [n for n in cuts if pattern_.fullmatch(value[:n])]
            return value[(found__[-1] if what == "##" else found__[0]):] if found__ else value
        found__ = [n for n in cuts if pattern_.fullmatch(value[n:])]
        return value[:(found__[0] if what == "%%" else found__[-1])] if found__ else value

    def _output(self, command: str, io: Io, cut: bool = True) -> str:
        """$( ... )"""
        inner, line = Io(io.stdin, [], io.err), self.line
        node = Parser(command).whole()
        only = node.parts[0][1] if len(node.parts) == 1 else None
        if only and only.kind == "simple" and not only.parts and [how for how, _ in only.redirects] == ["<"]:
            only.parts = ["cat"]  # $(< file)
        self._inside(node, inner)
        self.line = line
        out = "".join(inner.out)
        return out.rstrip("\n") if cut else out

    def sink(self, name: str, text: str, io: "Io | None") -> bool:
        """Something was written to >( ... )."""
        command = self.sinks.pop(name, None)
        if command is None:
            return False
        self._inside(Parser(command).whole(), Io(text, io.out if io else [], io.err if io else []))
        return True

    def _inside(self, node: Node, io: Io) -> None:
        """In a shell of its own: what it changes is gone afterwards."""
        kept = self._state()
        self._deeper()
        try:
            self._do(node, io)
        except Jump as jump:
            self.status = jump.status
        finally:
            self._depth -= 1
            if self.t.shell is self:
                self._restore(kept)

    def text(self, raw: str, io: "Io | None" = None) -> str:
        """One word without splitting it up."""
        io = io or Io()
        raw = self._home(raw)
        return "".join(piece for piece, _ in self._pieces(raw, io)).replace("\0", " ")

    def _home(self, raw: str) -> str:
        found = re.match(r"~([\w.-]*)(?=/|$)", raw)
        if not found:
            return raw
        who = self.t.device.system.people.find(found[1]) if found[1] else self.t.account
        return who.home + raw[found.end():] if who else raw

    def words(self, raw: str, io: Io) -> "list[str]":
        """One word as it was typed can become several, or none."""
        brace = _braces(raw)
        if brace != [raw]:
            return [w for one in brace for w in self.words(one, io)]
        raw = self._home(raw)
        fields: "list[list[tuple[str, bool]]]" = [[]]
        for piece, quoted in self._pieces(raw, io):
            if piece == "\0":
                fields.append([])
            elif quoted or quoted is None:  # None: it stood there like this
                fields[-1].append((piece, bool(quoted)))
            else:
                parts = self._cut(piece)
                for n, part in enumerate(parts):
                    if n:
                        fields.append([])
                    if part:
                        fields[-1].append((part, False))
        out = []
        for row in fields:
            if not row:
                continue
            whole = "".join(p for p, _ in row)
            if any(not q and GLOB.search(p) for p, q in row):
                pattern = "".join(re.sub(r"([*?[\]])", r"[\1]", p) if q else p for p, q in row)
                found = self.t.disk.glob(pattern)
                if found:
                    out += found
                    continue
            out.append(whole)
        return out

    def _cut(self, text: str) -> "list[str]":
        """Split as IFS says."""
        marks = self.get("IFS")
        if marks is None:
            return re.split(r"[ \t\n]+", text)
        if not marks:
            return [text]
        return re.split(self._edges(marks), text)

    @staticmethod
    def _edges(marks: str) -> str:
        space, other = (re.escape("".join(c for c in marks if (c in " \t\n") == way)) for way in (True, False))
        around = f"[{space}]*" if space else ""
        return "|".join(filter(None, (f"{around}[{other}]{around}" if other else "", f"[{space}]+" if space else "")))

    def sum(self, text: str, io: "Io | None" = None) -> int:
        """$(( ... ))"""
        text = self.text(text, io) if "$" in text or "`" in text else text
        return _sum(text, self)

    # --- running ----------------------------------------------------------------------------------------------
    def _list(self, parts: "list[tuple[str, Node]]", io: Io, top: bool = False) -> None:
        for n, (link, node) in enumerate(parts):
            if link == "&&" and self.status or link == "||" and not self.status:
                continue
            self._do(node, io)
            if node.kind != "pipe":
                self.lists["PIPESTATUS"] = {0: str(self.status)}
            if "e" in self.flags and self.status and node.kind in ("simple", "pipe", "sub", "sum", "test") and (n + 1 == len(parts) or parts[n + 1][0] == ";"):
                raise Jump("exit", self.status)
            if self.t.shell is not self:  # the computer was started again
                return
            if top and (self.t.asking or self.t.away) or self.t.closed:
                self.later = parts[n + 1:] or None
                return

    def _do(self, node: Node, io: Io) -> None:
        if node.kind not in ("list", "not", "pipe", "behind"):
            self.line = node.line
        if node.redirects:
            self._redirected(node, io)
        else:
            getattr(self, "_do_" + node.kind)(node, io)

    def _redirected(self, node: Node, io: Io) -> None:
        mine, files = Io(io.stdin, io.out, io.err, io.screen), []
        disk = self.t.disk
        for how, target in node.redirects:
            if how == "here":
                mine.stdin = "".join(p for p, _ in self._pieces(target, io, True))
            elif how == "here-quoted":
                mine.stdin = target
            elif how == "<<<":
                mine.stdin = self.text(target, io) + "\n"
            elif how in ("2>&1", ">&1"):
                mine.err = mine.out if how == "2>&1" else mine.err
            elif how in ("1>&2", ">&2"):
                mine.out, mine.screen = mine.err, mine.err is io.err and io.screen
            else:
                names = self.words(target, io)
                if len(names) != 1:
                    io.err.append(f"{self.me}{target}: ambiguous redirect\n")
                    self.status = 1
                    return
                name = names[0]
                try:
                    if how == "<":
                        mine.stdin = disk.read(name)
                        continue
                    sink: "list[str]" = []
                    if name != "/dev/null":
                        disk.write(name, "", more=how.endswith(">>"), create=True)
                        files.append((name, sink, how.endswith(">>")))
                except SpectreError as exc:
                    io.err.append(f"{self.me}{_why(exc, name, self.t.mac)}\n")
                    self.status = 1
                    return
                if how in (">", ">>", "&>", "&>>"):
                    mine.out, mine.screen = sink, False
                if how in ("2>", "2>>", "&>", "&>>"):
                    mine.err = sink
        bare = Node(node.kind, node.parts, text=node.text, line=node.line)
        try:
            if node.kind != "simple" or node.parts:
                getattr(self, "_do_" + node.kind)(bare, mine)
        finally:
            for name, sink, more in files:
                text = "".join(sink)
                if text:
                    try:
                        disk.write(name, text, more=True)
                    except SpectreError as exc:
                        io.err.append(f"{self.me}{_why(exc, name, self.t.mac)}\n")
                        self.status = 1

    def _do_list(self, node: Node, io: Io) -> None:
        self._list(node.parts, io)

    def _do_not(self, node: Node, io: Io) -> None:
        self._do(node.parts[0], io)
        self.status = int(not self.status)

    def _do_behind(self, node: Node, io: Io) -> None:
        with self.t.behind(node.parts[0].text):
            self._do(node.parts[0], io)
        self.status = 0

    def _do_pipe(self, node: Node, io: Io) -> None:
        said, went = io.stdin, []
        for n, (part, both) in enumerate(node.parts):
            last = n == len(node.parts) - 1
            out: "list[str]" = io.out if last else []
            one = Io(said, out, out if both else io.err, last and io.screen)
            if last and self.t.mac:  # zsh runs the last one itself, so that "read" works there
                self._do(part, one)
            else:
                self._inside(part, one)
            went.append(self.status)
            said = "".join(out)
        self.lists["PIPESTATUS"] = {n: str(w) for n, w in enumerate(went)}
        if "pipefail" in self.flags:
            self.status = next((w for w in reversed(went) if w), 0)

    def _do_group(self, node: Node, io: Io) -> None:
        self._do(node.parts[0], io)

    def _do_sub(self, node: Node, io: Io) -> None:
        self._inside(node.parts[0], io)

    def _do_function(self, node: Node, io: Io) -> None:
        self.functions[node.parts[0]] = node.parts[1]
        self.status = 0

    def _do_if(self, node: Node, io: Io) -> None:
        ways, other = node.parts
        for test, body in ways:
            if self._true(test, io):
                self._do(body, io)
                return
        self.status = 0
        if other:
            self._do(other, io)

    def _true(self, test: Node, io: Io) -> bool:
        strict = "e" in self.flags
        self.flags.discard("e")
        self._do(test, io)
        if strict:
            self.flags.add("e")
        return not self.status

    def _loop(self, turns: "Iterator[None]", body: Node, io: Io) -> None:
        began, status = self.t.device.clock.now, 0
        self._loops += 1
        try:
            for n, _ in enumerate(turns):
                if n >= ROUNDS or self.t.device.clock.now - began > LONGEST:
                    io.err.append("^C\n")
                    raise Jump("stop", 130)
                try:
                    self._do(body, io)
                except Jump as jump:
                    if jump.kind not in ("break", "continue"):
                        raise
                    if jump.status > 1 and self._loops > 1:  # "break 2"
                        raise Jump(jump.kind, jump.status - 1) from None
                    self.status = 0
                    if jump.kind == "break":
                        status = 0
                        break
                status = self.status
        finally:
            self._loops -= 1
        self.status = status

    def _do_while(self, node: Node, io: Io) -> None:
        test, body, turned = node.parts

        def turns() -> "Iterator[None]":
            while self._true(test, io) != turned:
                yield
        self._loop(turns(), body, io)

    def _do_for(self, node: Node, io: Io) -> None:
        name, words, body = node.parts
        values = self.arguments[1:] if words is None else [w for raw in words for w in self.words(raw, io)]

        def turns() -> "Iterator[None]":
            for value in values:
                self.set(name, value)
                yield
        self._loop(turns(), body, io)

    def _do_count(self, node: Node, io: Io) -> None:
        (first, test, step), body = node.parts
        self._sums(first, io)

        def turns() -> "Iterator[None]":
            while not test.strip() or self._sums(test, io):
                yield
                self._sums(step, io)
        self._loop(turns(), body, io)

    def _sums(self, text: str, io: Io) -> int:
        """Sums with commas between them. The last one counts."""
        found = 0
        for part in text.split(","):
            found = self.sum(part, io)
        return found

    def _do_sum(self, node: Node, io: Io) -> None:
        try:
            self.status = int(not self._sums(node.parts[0], io))
        except TerminalError as exc:
            io.err.append(f"{self.me}((: {exc.message}\n")
            self.status = 1

    def _do_test(self, node: Node, io: Io) -> None:
        try:
            self.status = int(not self._decide(node.parts[0], io))
        except SpectreError as exc:
            io.err.append(f"{self.me}{exc.message}\n")
            self.status = 2

    def _decide(self, parts: "list[str]", io: Io) -> bool:
        """[[ ... ]]: || below && below !."""
        at = 0

        def either() -> bool:
            nonlocal at
            found = both()
            while parts[at:at + 1] == ["||"]:
                at += 1
                found = both() or found
            return found

        def both() -> bool:
            nonlocal at
            found = one()
            while parts[at:at + 1] == ["&&"]:
                at += 1
                found = one() and found
            return found

        def one() -> bool:
            nonlocal at
            if at >= len(parts):
                raise TerminalError("syntax error near `]]'")
            first = parts[at]
            at += 1
            if first == "!":
                return not one()
            if first == "(":
                found = either()
                at += 1
                return found
            how = parts[at] if at < len(parts) else ""
            if re.fullmatch(r"-[a-zA-Z]", first) and how not in ("", "&&", "||", ")", "=", "==", "!="):
                at += 1
                return self._is(first, self.text(how, io))
            if how in ("", "&&", "||", ")"):
                return bool(self.text(first, io))
            x, y = self.text(first, io), parts[at + 1]
            at += 2
            if how in ("=", "==", "!="):
                return bool(re.fullmatch(self._pattern(y, io), x, re.S)) == (how != "!=")
            if how == "=~":
                found_ = re.search("".join(re.escape(p) if q else p for p, q in self._pieces(y, io)), x)
                self.lists["BASH_REMATCH"] = {n: v or "" for n, v in enumerate((found_[0], *found_.groups()))} if found_ else {}
                return bool(found_)
            if how in ("-eq", "-ne", "-lt", "-le", "-gt", "-ge"):
                return self._test([str(self.sum(x, io)), how, str(self.sum(self.text(y, io), io))])
            return self._test([x, how, self.text(y, io)])
        return either()

    def _do_case(self, node: Node, io: Io) -> None:
        value, self.status = self.text(node.parts[0], io), 0
        for patterns, body in node.parts[1]:
            if any(re.fullmatch(self._pattern(p, io), value, re.S) for p in patterns):
                self._do(body, io)
                return

    def _do_simple(self, node: Node, io: Io) -> None:
        raw, given = list(node.parts), []
        while raw and (begins := re.match(r"[A-Za-z_]\w*(?:\[[^\]]*\])?\+?=", raw[0])):
            name, value = begins[0][:-1], raw.pop(0)[begins.end():]
            try:
                if value.startswith("("):
                    self._fill(name, value[1:-1], io)
                    self.status = 0
                    continue
                new = self.text(value, io)
            except TerminalError as exc:
                io.err.append(f"{self.me}{exc.message}\n")
                self.status = 1
                return
            given.append((name.rstrip("+"), (self.get(name[:-1]) or "") + new if name.endswith("+") else new))
        try:
            if raw and raw[0] in ("declare", "local", "typeset", "export", "readonly"):  # no splitting behind the "="
                words = [w for r in raw for w in ([r] if re.match(r"\w+\+?=\(", r) else [self.text(r, io)] if re.match(r"\w+=", r) else self.words(r, io))]
            else:
                words = [w for r in raw for w in self.words(r, io)]
        except (SyntaxTrouble, TerminalError) as exc:
            io.err.append(f"{self.me}{exc.message}\n")
            self.status = 1
            if self._script in ("", self.t.shell_name):
                raise self._stop(1) from None
            return
        if not words:
            if not raw and "$(" not in node.text:
                self.status = 0
            try:
                for name, value in given:
                    self.set(name, value)
            except TerminalError as exc:
                io.err.append(f"{self.me}{exc.message}\n")
                raise self._stop(1) from None
            if "x" in self.flags:
                io.err += [f"+ {n}={v}\n" for n, v in given]
            return
        if "x" in self.flags:
            io.err.append("+ " + " ".join(w if re.fullmatch(r"[\w@%+=:,./-]+", w) else "'" + w.replace("'", "'\\''") + "'" for w in words) + "\n")
        before = {name: self.variables.get(name) for name, _ in given}
        lent = {name for name, _ in given} - self.exported - {"http_proxy", "https_proxy", "no_proxy", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"}
        for name, value in given:
            self.set(name, value)
        self.exported |= lent
        try:
            self._call(words, io)
        finally:
            self.exported -= lent
            for name, old in before.items():
                if old is None:
                    self.variables.pop(name, None)
                else:
                    self.variables[name] = old

    def _fill(self, name: str, text: str, io: Io) -> None:
        """name=( ... )"""
        more, name = name.endswith("+"), name.rstrip("+")
        values = dict(self.lists.get(name, {0: self.variables[name]} if name in self.variables else {})) if more else {}
        place = max((k for k in values if isinstance(k, int)), default=-1) + 1
        for raw in [w for kind, w in tokens(text) if kind == "word"]:
            keyed = re.match(r"\[([^\]]*)\]=", raw)
            if keyed:
                key: Any = self.text(keyed[1], io) if name in self.named else self.sum(keyed[1], io)
                values[key] = self.text(raw[keyed.end():], io)
                place = key + 1 if isinstance(key, int) else place
                continue
            for word in self.words(raw, io):
                values[place] = word
                place += 1
        self.variables.pop(name, None)
        self.lists[name] = values

    def _call(self, words: "list[str]", io: Io) -> None:
        name, args = words[0], words[1:]
        if name in self.functions:
            kept, self.arguments = self.arguments, [self.arguments[0], *args]
            self._deeper()
            self._scopes.append({})
            try:
                self._do(self.functions[name], io)
            except Jump as jump:
                if jump.kind != "return":
                    raise
                self.status = jump.status
            finally:
                self._depth -= 1
                self.arguments = kept
                for own_, old in self._scopes.pop().items():
                    self.lists.pop(own_, None)
                    if old is None:
                        self.variables.pop(own_, None)
                    else:
                        self.variables[own_] = old
            return
        own = getattr(self, "_own_" + {".": "source", ":": "true", "[": "test", "typeset": "declare", "readarray": "mapfile"}.get(name, name), None)
        if own and name not in self.t.names.commands:
            self.status = own(words if name == "[" else args, io) or 0
        else:
            self.status = self.t.call(name, args, io)

    # --- commands that are part of the shell -------------------------------------------------------------------
    def _own_true(self, _: "list[str]", io: Io) -> int:
        return 0

    def _own_false(self, _: "list[str]", io: Io) -> int:
        return 1

    def _own_test(self, args: "list[str]", io: Io) -> int:
        if args[:1] == ["["]:
            if args[-1] != "]":
                io.err.append(f"{self.me}[: missing `]'\n")
                return 2
            args = args[1:-1]
        try:
            return int(not self._test(list(args)))
        except TerminalError as exc:
            io.err.append(f"{self.me}[: {exc.message}\n")
            return 2

    def _test(self, a: "list[str]") -> bool:
        for word, both in (("-o", any), ("-a", all)):
            marks = [n for n, w in enumerate(a) if n and w == word]
            if marks and len(a) > 3:
                return both([self._test(a[:marks[0]]), self._test(a[marks[0] + 1:])])
        if a[:1] == ["!"]:
            return not self._test(a[1:])
        if not a:
            return False
        if len(a) == 1:
            return bool(a[0])
        if len(a) == 2:
            return self._is(a[0], a[1])
        if len(a) != 3:
            raise TerminalError("too many arguments")
        x, how, y = a
        if how in ("=", "=="):
            return x == y
        if how == "!=":
            return x != y
        if how in ("<", ">"):
            return x < y if how == "<" else x > y
        if how in ("-nt", "-ot"):
            one, two = self.t.disk.entry(x), self.t.disk.entry(y)
            return one.changed > two.changed if how == "-nt" else one.changed < two.changed
        compare = {"-eq": "==", "-ne": "!=", "-lt": "<", "-le": "<=", "-gt": ">", "-ge": ">="}
        if how not in compare:
            raise TerminalError(f"{how}: binary operator expected")
        for value in (x, y):
            if not re.fullmatch(r"\s*[-+]?\d+\s*", value):
                raise TerminalError(f"{value}: integer expression expected")
        return {"==": int(x) == int(y), "!=": int(x) != int(y), "<": int(x) < int(y), "<=": int(x) <= int(y), ">": int(x) > int(y),
                ">=": int(x) >= int(y)}[compare[how]]

    def _is(self, flag: str, value: str) -> bool:
        if flag in ("-z", "-n"):
            return bool(value) == (flag == "-n")
        disk = self.t.disk
        if flag == "-v":
            return self.get(value) is not None
        if flag not in ("-e", "-f", "-d", "-r", "-w", "-x", "-s", "-L", "-h"):
            raise TerminalError(f"{flag}: unary operator expected")
        try:
            entry = disk.entry(value, last=flag not in ("-L", "-h"))
        except SpectreError:
            return False
        if flag in ("-r", "-w", "-x"):
            return disk.files.may(disk.path(value), flag[1])
        return {"-e": True, "-f": not entry.folder and not entry.link, "-d": entry.folder, "-s": entry.size > 0, "-L": bool(entry.link),
                "-h": bool(entry.link)}[flag]

    def _own_exit(self, args: "list[str]", io: Io) -> int:
        raise Jump("exit", int(args[0]) % 256 if args and args[0].isdigit() else self.status)

    _own_logout = _own_exit

    def _own_return(self, args: "list[str]", io: Io) -> int:
        raise Jump("return", int(args[0]) % 256 if args and args[0].isdigit() else self.status)

    def _own_break(self, args: "list[str]", io: Io) -> int:
        return self._leave_loop("break", args, io)

    def _own_continue(self, args: "list[str]", io: Io) -> int:
        return self._leave_loop("continue", args, io)

    def _leave_loop(self, how: str, args: "list[str]", io: Io) -> int:
        if not self._loops:
            io.err.append(f"{self.me}{how}: only meaningful in a `for', `while', or `until' loop\n")
            return 0
        raise Jump(how, int(args[0]) if args and args[0].isdigit() else 1)

    def _own_shift(self, args: "list[str]", io: Io) -> int:
        del self.arguments[1:1 + (int(args[0]) if args and args[0].isdigit() else 1)]
        return 0

    def _own_export(self, args: "list[str]", io: Io) -> int:
        if not args or args == ["-p"]:
            io.out += [f'declare -x {n}="{v}"\n' for n, v in sorted(self.environment().items())]
        for arg in args:
            name, given, value = arg.partition("=")
            if name.startswith("-"):
                continue
            if not re.fullmatch(r"[A-Za-z_]\w*", name):
                io.err.append(f"{self.me}export: `{arg}': not a valid identifier\n")
                return 1
            self.exported.add(name)
            if given:
                self.set(name, value)
            elif name in self.variables:
                self.set(name, self.variables[name])
        return 0

    def _own_unset(self, args: "list[str]", io: Io) -> int:
        for name in args:
            if name.endswith("]") and "[" in name:
                values, key = self._element(name)
                values.pop(key, None)
                continue
            self.lists.pop(name, None)
            self.named.discard(name)
            self.variables.pop(name, None)
            self.functions.pop(name, None)
            self.exported.discard(name)
            if name.lower() in ("http_proxy", "https_proxy", "no_proxy"):
                self.t.set_proxy(name.lower(), "")
        return 0

    def _own_local(self, args: "list[str]", io: Io) -> int:
        if not self._scopes:
            io.err.append(f"{self.me}local: can only be used in a function\n")
            return 1
        return self._own_declare(args, io)

    def _own_declare(self, args: "list[str]", io: Io) -> int:
        flags = "".join(a[1:] for a in args if re.match(r"-\w", a))
        for arg in [a for a in args if not re.match(r"[-+]\w", a)]:
            name, given, value = arg.partition("=")
            if self._scopes and "g" not in flags:
                self._scopes[-1].setdefault(name, self.variables.get(name))
                self.variables.pop(name, None)
            if "A" in flags:
                self.named.add(name)
            if value.startswith("(") and value.endswith(")"):
                self._fill(name, value[1:-1], io)
            elif given:
                self.set(name, str(self.sum(value)) if "i" in flags else value)
            elif "A" in flags or "a" in flags:
                self.lists.setdefault(name, {})
            elif "p" in flags:
                found = self.get(name)
                if found is None:
                    io.err.append(f"{self.me}declare: {name}: not found\n")
                    return 1
                io.out.append(f'declare -{"x" if name in self.exported else "-"} {name}="{found}"\n')
            if "x" in flags:
                self.exported.add(name)
            if "r" in flags:
                self.fixed.add(name)
        return 0

    def _own_readonly(self, args: "list[str]", io: Io) -> int:
        kept, self._scopes = self._scopes, []
        try:
            return self._own_declare(["-r", *args], io)
        finally:
            self._scopes = kept

    def _own_let(self, args: "list[str]", io: Io) -> int:
        found = 0
        for arg in args:
            found = self.sum(arg, io)
        return int(not found)

    def _own_mapfile(self, args: "list[str]", io: Io) -> int:
        rows, name = (io.stdin or "").splitlines(True), next((a for a in args if not a.startswith("-")), "MAPFILE")
        self.lists[name] = {n: row.rstrip("\n") if "-t" in args else row for n, row in enumerate(rows)}
        io.stdin = ""
        return 0

    def _own_getopts(self, args: "list[str]", io: Io) -> int:
        known, name, words = args[0], args[1], args[2:] or self.arguments[1:]
        at, inside = int(self.get("OPTIND") or 1), int(self.get("_OPTAT") or 1)
        word = words[at - 1] if at <= len(words) else ""
        if not re.match(r"-[^-]", word):
            self.set(name, "?")
            self.set("OPTIND", str(at + (word == "--")))
            return 1
        letter, rest = word[inside], word[inside + 1:]
        found = known.find(letter) if letter != ":" else -1
        self.variables.pop("OPTARG", None)
        self.variables.pop("_OPTAT", None)
        if found >= 0 and known[found + 1:found + 2] == ":":
            value = rest or (words[at] if at < len(words) else None)
            at += 1 if rest else 2
            if value is None:
                io.err.append(f"{self.arguments[0]}: option requires an argument -- {letter}\n") if known[0] != ":" else None
                letter = "?"
            else:
                self.set("OPTARG", value)
        elif rest:
            self.set("_OPTAT", str(inside + 1))
        else:
            at += 1
        if found < 0:
            if known[:1] == ":":
                self.set("OPTARG", letter)
            else:
                io.err.append(f"{self.arguments[0]}: illegal option -- {letter}\n")
            letter = "?"
        self.set("OPTIND", str(at))
        self.set(name, letter)
        return 0

    def _own_set(self, args: "list[str]", io: Io) -> int:
        if not args:
            io.out += [f"{n}={v}\n" for n, v in sorted({**self.environment(), **self.variables}.items())]
        queue = list(args)
        while queue:
            arg = queue.pop(0)
            if arg == "--" or not re.match(r"[-+]\w", arg):
                self.arguments = [self.arguments[0], *(queue if arg == "--" else [arg, *queue])]
                break
            names = [{"errexit": "e", "nounset": "u", "xtrace": "x"}.get(w, w) for w in ([queue.pop(0)] if arg[-1] == "o" and queue else [])]
            for flag in [*arg[1:].replace("o", ""), *names]:
                (self.flags.add if arg[0] == "-" else self.flags.discard)(flag)
        return 0

    def _own_read(self, args: "list[str]", io: Io) -> int:
        names, queue, asked = [], list(args), ""
        while queue:
            arg = queue.pop(0)
            if arg.startswith("-"):
                if arg.endswith("p") and queue:
                    asked = queue.pop(0)
            else:
                names.append(arg)
        names = names or ["REPLY"]

        flags = "".join(a[1:] for a in args if a.startswith("-"))

        def given(line: str) -> str:
            line = line if "r" in flags else re.sub(r"\\(.)", r"\1", line)
            marks = self.get("IFS")
            marks = " \t\n" if marks is None else marks
            space = "".join(c for c in marks if c in " \t\n")
            line = line.strip(space) if names != ["REPLY"] else line
            if "a" in flags:
                self.lists[names[0]] = dict(enumerate(self._cut(line) if line else []))
                return ""
            cut = self._edges(marks)
            for n, name in enumerate(names):
                found = re.search(cut, line) if cut and n < len(names) - 1 else None
                self.set(name, line[:found.start()] if found else line)
                line = line[found.end():] if found else ""
            return ""
        if io.stdin is None:
            self.t._ask(asked, given, any("s" in a for a in args if a.startswith("-")))
            return 0
        line, found, rest = io.stdin.partition("\n")
        io.stdin = rest
        given(line)
        return int(not line and not found)

    def _own_alias(self, args: "list[str]", io: Io) -> int:
        if not args:
            io.out += [f"alias {n}='{v}'\n" for n, v in sorted(self.aliases.items())]
        for arg in args:
            name, given, value = arg.partition("=")
            if given:
                self.aliases[name] = value
            elif name in self.aliases:
                io.out.append(f"alias {name}='{self.aliases[name]}'\n")
            else:
                io.err.append(f"{self.me}alias: {name}: not found\n")
                return 1
        return 0

    def _own_unalias(self, args: "list[str]", io: Io) -> int:
        for name in args:
            self.aliases.pop(name, None)
        return 0

    def _own_source(self, args: "list[str]", io: Io) -> int:
        if not args:
            io.err.append(f"{self.me}source: filename argument required\n")
            return 2
        try:
            text = self.t.disk.read(args[0])
        except SpectreError as exc:
            io.err.append(f"{self.me}{_why(exc, args[0])}\n")
            return 1
        self.script(text, [args[0], *args[1:]], io, here=True)
        return self.status

    def _own_eval(self, args: "list[str]", io: Io) -> int:
        self._do(Parser(" ".join(args)).whole(), io)
        return self.status

    def _own_exec(self, args: "list[str]", io: Io) -> int:
        self._call(args, io)
        raise Jump("exit", self.status)

    def _own_type(self, args: "list[str]", io: Io) -> int:
        status = 0
        for name in args:
            place = self.t.which(name)
            if name in self.aliases:
                io.out.append(f"{name} is aliased to `{self.aliases[name]}'\n")
            elif name in self.functions:
                io.out.append(f"{name} is a function\n")
            elif hasattr(self, "_own_" + name) or name in BUILT_IN:
                io.out.append(f"{name} is a shell builtin\n")
            elif place:
                io.out.append(f"{name} is {place}\n")
            elif self.t.disk.exists(name):  # the Windows command of the same name shows a file
                io.out.append(self.t.disk.read(name))
            else:
                io.err.append(f"{self.me}type: {name}: not found\n")
                status = 1
        return status

    def _own_command(self, args: "list[str]", io: Io) -> int:
        if args[:1] in (["-v"], ["-V"]):
            found = [n if hasattr(self, "_own_" + n) or n in BUILT_IN or n in self.functions else self.t.which(n) for n in args[1:]]
            io.out += [f"{f}\n" for f in found if f]
            return int(not all(found))
        self._call(args, io)
        return self.status

    def _own_trap(self, args: "list[str]", io: Io) -> int:
        if not args:
            io.out += [f"trap -- '{text}' {name}\n" for name, text in self.traps.items()]
        for name in args[1:]:
            name = {"0": "EXIT", "2": "INT", "15": "TERM"}.get(name, name.upper().removeprefix("SIG"))
            if args[0] == "-":
                self.traps.pop(name, None)
            else:
                self.traps[name] = args[0]
        return 0

    def _own_wait(self, _: "list[str]", io: Io) -> int:
        return 0

    def _own_umask(self, args: "list[str]", io: Io) -> int:
        if not args:
            io.out.append(f"{self.mask:04o}\n")
        elif args == ["-S"]:
            io.out.append(",".join(f"{who}=" + "".join(c for c, bit in zip("rwx", (4, 2, 1)) if not self.mask >> shift & bit)
                                   for who, shift in zip("ugo", (6, 3, 0))) + "\n")
        elif re.fullmatch("[0-7]{1,4}", args[0]):
            self.mask = int(args[0], 8) & 0o777
        else:
            io.err.append(f"{self.me}umask: {args[0]}: octal number out of range\n")
            return 1
        return 0


def _why(error: SpectreError, name: str, mac: bool = False) -> str:
    reason = error.message.rpartition(": ")[2]
    return f"{reason.lower()}: {name}" if mac else f"{name}: {reason}"


def _regex(pattern: str) -> str:
    return fnmatch.translate(pattern).removesuffix(r"\Z").removesuffix(r"\z")


def _braces(raw: str) -> "list[str]":
    """{a,b} and {1..5}, outside quotes."""
    at = 0
    while "{" in raw[at:]:
        after = _past(raw, at)
        if raw[at] == "{" and (found := _options(raw, at)):
            options, end = found
            rest = _braces(raw[end:])
            return [raw[:at] + middle + tail for option in options for middle in _braces(option) for tail in rest]
        at = after
    return [raw]


def _past(raw: str, at: int) -> int:
    """Where the next thing in a word begins, when something quoted is one thing."""
    if raw[at] == "\\":
        return at + 2
    if raw[at] == "'":
        end = raw.find("'", at + 1)
        return end + 1 if end >= 0 else len(raw)
    if raw[at] == '"':
        at += 1
        while at < len(raw) and raw[at] != '"':
            at = _past(raw, at) if raw[at] != "'" else at + 1
        return at + 1
    if raw[at:at + 2] in ("${", "$("):
        return (_brace if raw[at + 1] == "{" else _closing)(raw, at + 2) + 1
    return at + 1


def _options(raw: str, start: int) -> "tuple[list[str], int] | None":
    """What the braces that open here offer, and where they end. None when they are just braces."""
    at, depth, cuts = start + 1, 0, [start]
    while at < len(raw) and (depth or raw[at] != "}"):
        if raw[at] == "," and not depth:
            cuts.append(at)
        depth += (raw[at] == "{") - (raw[at] == "}")
        at = _past(raw, at)
    if at >= len(raw):
        return None
    if len(cuts) > 1:
        return [raw[a + 1:b] for a, b in zip(cuts, [*cuts[1:], at])], at + 1
    steps = re.fullmatch(r"(?:(-?\d+)\.\.(-?\d+)|([a-zA-Z])\.\.([a-zA-Z]))(?:\.\.-?(\d+))?", raw[start + 1:at])
    if not steps:
        return None
    jump = int(steps[5] or 1) or 1
    first, last = (int(steps[1]), int(steps[2])) if steps[1] else (ord(steps[3]), ord(steps[4]))
    wide = len(steps[1]) if steps[1] and steps[1].startswith("0") else 0
    numbers = range(first, last + (1 if last >= first else -1), jump if last >= first else -jump)
    return [str(n).zfill(wide) if steps[1] else chr(n) for n in numbers][:10000], at + 1


def escaped(text: str) -> str:
    r"""\n, \t and the others, as echo -e and printf know them."""
    known = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "e": "\x1b", "f": "\f", "v": "\v", "\\": "\\", '"': '"', "'": "'"}

    def one(m: "re.Match[str]") -> str:
        if m[1]:
            return chr(int(m[1][1:], 16))
        if m[2]:
            return chr(int(m[2], 8) % 256)
        return known.get(m[3], "\\" + m[3])
    return re.sub(r"\\(?:(x[0-9a-fA-F]{1,2}|u[0-9a-fA-F]{1,4})|(0?[0-7]{1,3})|(.))", one, text, flags=re.S)


def _sum(text: str, shell: Shell) -> int:
    """Whole numbers with + - * / % ** ( ) comparisons, && || ! ?: and = += ++."""
    marks = re.findall(r"\s*(0[xX][0-9a-fA-F]+|\d+|[A-Za-z_]\w*(?:\[[^\]]*\])?|\*\*|<<|>>|&&|\|\||[<>=!]=|[-+*/%]=|\+\+|--|[-+*/%<>=!&|^~()?:])", text)
    if "".join(marks) != re.sub(r"\s+", "", text):
        raise TerminalError(f"{text}: syntax error: operand expected")
    at = 0

    def peek() -> str:
        return marks[at] if at < len(marks) else ""

    def take() -> str:
        nonlocal at
        at += 1
        return marks[at - 1] if at <= len(marks) else ""

    def value(name: str) -> int:
        found = shell.get(name) or "0"
        return int(found, 0) if re.fullmatch(r"-?(0[xX][0-9a-fA-F]+|[1-9]\d*|0)", found) else int(found) if found.lstrip("-").isdigit() else 0

    def atom() -> int:
        mark = take()
        if mark == "(":
            found = choice()
            if take() != ")":
                raise TerminalError(f"{text}: missing `)'")
            return found
        if mark in ("-", "+", "!", "~"):
            inner = atom()
            return {"-": -inner, "+": inner, "!": int(not inner), "~": ~inner}[mark]
        if mark in ("++", "--"):
            name = take()
            shell.set(name, str(value(name) + (1 if mark == "++" else -1)))
            return value(name)
        if re.match(r"\d", mark):
            return int(mark, 16) if mark[:2].lower() == "0x" else int(mark, 8) if mark[0] == "0" and mark.isdigit() and len(mark) > 1 else int(mark)
        if re.match(r"[A-Za-z_]", mark):
            old = value(mark)
            if peek() in ("++", "--"):
                shell.set(mark, str(old + (1 if take() == "++" else -1)))
            elif peek() == "=":
                take()
                shell.set(mark, str(old := choice()))
            elif peek() in ("+=", "-=", "*=", "/=", "%="):
                shell.set(mark, str(old := two(take()[0], old, choice())))
            return old
        raise TerminalError(f"{text}: syntax error: operand expected")

    def two(mark: str, a: int, b: int) -> int:
        if mark in "/%" and not b:
            raise TerminalError(f"{text}: division by 0 (error token is \"{b}\")")
        if mark in "/%":
            whole = abs(a) // abs(b) * (1 if (a < 0) == (b < 0) else -1)
            return whole if mark == "/" else a - whole * b
        return int({"**": lambda: a ** b if 0 <= b < 1000 else 0, "*": lambda: a * b, "+": lambda: a + b, "-": lambda: a - b, "<<": lambda: a << min(b, 64),
                    ">>": lambda: a >> b, "<": lambda: a < b, ">": lambda: a > b, "<=": lambda: a <= b, ">=": lambda: a >= b,
                    "==": lambda: a == b, "!=": lambda: a != b, "&": lambda: a & b, "^": lambda: a ^ b, "|": lambda: a | b,
                    "&&": lambda: bool(a and b), "||": lambda: bool(a or b)}[mark]())

    levels = (("||",), ("&&",), ("|",), ("^",), ("&",), ("==", "!="), ("<", ">", "<=", ">="), ("<<", ">>"), ("+", "-"), ("*", "/", "%"), ("**",))

    def level(n: int) -> int:
        if n == len(levels):
            return atom()
        found = level(n + 1)
        while peek() in levels[n]:
            found = two(take(), found, level(n + 1))
        return found

    def choice() -> int:
        found = level(0)
        if peek() == "?":
            take()
            yes = choice()
            if take() != ":":
                raise TerminalError(f"{text}: `:' expected for conditional expression")
            no = choice()
            return yes if found else no
        return found

    if not marks:
        return 0
    found = choice()
    if at != len(marks):
        raise TerminalError(f'{text}: syntax error in expression (error token is "{" ".join(marks[at:])}")')
    return found


def base(path: str) -> str:
    return posixpath.basename(path.rstrip("/")) or "/"


__all__ = ["Exact", "Io", "Jump", "Parser", "Shell", "Unfinished"]
