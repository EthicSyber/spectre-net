"""What every terminal shares. Terminals return text; they never print."""
from __future__ import annotations

import re
from textwrap import dedent
from typing import TYPE_CHECKING, Any, Callable

from ..aaa import decide, note, opens, ways
from ..errors import SpectreError
from ..logins import Answer, Line
from ..names import Names

if TYPE_CHECKING:
    from ..devices import Device
    from ..remote import RemoteTerminal


class Terminal:
    """``hidden`` is true while it waits for a password, which others should not see being typed."""

    quick_help = False  # whether "?" answers before Enter is pressed
    keys: "dict[str, str]" = {}  # what Ctrl+D and Ctrl+Z stand for
    user_prompt, password_prompt = "Username: ", "Password: "
    wrong = "% Login invalid"
    tries = 3

    def __init__(self, device: "Device") -> None:
        self.device = device
        self.history: list[str] = []
        self.closed = False
        self._typed = ""  # the line as it was typed, for the history
        self.line: Line = device.logins.lines["con0"]
        self.source, self.how, self.user = "", "console", ""
        self.away: "RemoteTerminal | None" = None  # another device that this one is signed in to
        self._question: "tuple[str, bool, Callable[[str], str | None]] | None" = None
        self._exactly = False  # whether spaces at the start of the next line matter
        self._goodbye = ""  # what to say when the session over there is over
        self._boots = device.boots
        self._failed = 0

    @property
    def prompt(self) -> str:
        if self.away:
            return self.away.prompt
        return self._question[0] if self._question else self._usual_prompt

    @property
    def hidden(self) -> bool:
        """Whether it waits for a password, which others should not see being typed."""
        return self.away.hidden if self.away else bool(self._question and self._question[1])

    @property
    def _usual_prompt(self) -> str:
        raise NotImplementedError

    def close(self) -> None:
        """The person walks away."""
        if self.away:
            self.away.close()
            self.away = None

    def execute(self, line: str) -> str:
        """Run one line and return its output. Bad input returns an error message, as on a real device."""
        if self._boots != self.device.boots:
            self._started_again()
        if self.away:
            return self._far(line)
        if self._question:
            return self._reply(line)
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

    # --- questions --------------------------------------------------------
    def _ask(self, prompt: str, then: "Callable[[str], str | None]", hidden: bool = False, *, raw: bool = False) -> None:
        """What is typed next is an answer to this, and not a command. ``raw`` when spaces in front of it matter."""
        self._exactly = raw
        self._question = prompt, hidden, then

    def _reply(self, line: str) -> str:
        then, self._question, self._exactly = self._question[2], None, False  # type: ignore[index]
        if not self.device.powered:
            self._leave()
            return ""
        try:
            return then(line) or ""
        except SpectreError as exc:
            return exc.message

    # --- signing in ---------------------------------------------------------
    def arrive(self, line: Line, source: str, how: str, user: "str | None" = None, answer: "Answer | None" = None) -> str:
        """Somebody comes in over the network. Returns what they see first. With an ``answer`` they signed in already."""
        self.line, self.source, self.how = line, source, how
        banner = self.device.logins.banners.get("motd", "")
        shown = [banner] if banner else []
        if answer:
            self.user, self.outside = user or "", False
            self._question = None
            return "\n".join([*shown, *filter(None, [self._enter(answer.privilege)])])
        return "\n".join([*shown, *filter(None, [self._sign_in()])])

    def _guarded(self) -> bool:
        """Whether this line wants to know who is there."""
        return ways(self.device, self.line) != ["none"]

    def _header(self) -> str:
        return ""

    def _sign_in(self) -> str:
        """Start asking, if this line is guarded."""
        self._question, self._failed, self.user, self.outside = None, 0, "", False
        if not self._guarded():
            return self._enter(self.line.privilege)
        self._ask_who()
        return self._header()

    @property
    def asking(self) -> bool:
        """Whether what is typed next answers a question."""
        return bool(self._question) and not self.away

    outside = False  # still asked who they are

    @property
    def greeting(self) -> str:
        """What stands above the first question, when this console wants to know who is there."""
        return self._header() if self.outside and not self.away else ""

    def _ask_who(self) -> None:
        self.outside = True
        if ways(self.device, self.line)[0] in ("line", "enable"):
            self._ask(self.password_prompt, lambda word: self._check("", word), True)
        else:
            self._ask(self.user_prompt, self._named)

    def _named(self, name: str) -> None:
        if name.strip():
            self._ask(self.password_prompt, lambda word: self._check(name.strip(), word), True)
        else:
            self._ask_who()

    def _check(self, user: str, password: str) -> str:
        found = decide(self.device, self.line, user, password, self.source, self.how)
        note(self.device, found, user, self.source, self.line, self.how)
        if found.ok:
            self.user, self.outside = user, False
            return self._enter(found.privilege)
        self._failed += 1
        if self._failed < self.tries:
            self._ask_who()
            return self._wrong(user)
        self._leave()
        return self._wrong(user)

    def _wrong(self, user: str) -> str:
        return self.wrong

    def _enter(self, privilege: int) -> str:
        """They are in. Returns what is said to that."""
        return ""

    def _opens(self, password: str) -> "bool | None":
        return opens(self.device, self.line, self.user, password, self.source)

    def _leave(self) -> None:
        """Log out. Whoever comes to the console next has to sign in again."""
        self.closed = True
        self._question = None
        if not self.line.remote and self._guarded():
            self._sign_in()

    def _started_again(self) -> None:
        """The device was reloaded, so nothing of the old session is left."""
        self.__init__(self.device)  # type: ignore[misc]

    # --- other devices, from here -----------------------------------------------
    def _visit(self, session: "RemoteTerminal", goodbye: str) -> str:
        """Hand the keyboard to a session that is ready."""
        out, self._goodbye = session.read(), goodbye
        return self._hand_over(session, out)

    def _far(self, line: str) -> str:
        session = self.away
        if session.closed:  # it ended while nobody typed
            return self._hand_over(session, "")
        if line.strip() in ("~.", "\x1d", "^]"):
            session.close()
            return self._hand_over(session, "")
        return self._hand_over(session, session.execute(line))

    def _hand_over(self, session: "RemoteTerminal", out: str) -> str:
        if not session.closed:
            self.away = session
            return out
        self.away = None
        said = self._parting(session)
        return "\n".join(p for p in (out, said) if p)

    def _parting(self, session: "RemoteTerminal") -> str:
        from ..remote import why
        if session.error and session.how == "ssh":
            word = why(session.error)
            return f"client_loop: send disconnect: {word}" if word != "Connection closed" else self._goodbye
        return self._goodbye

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
        for line in dedent(script).strip("\n").splitlines():
            line = line.rstrip() if self._exactly and not self.away else line.strip()
            prompt, typed = self.prompt, "" if self.hidden else line  # passwords are not shown
            result = self.execute(line)
            out.append(f"{prompt}{typed}" + (f"\n{result}" if result else ""))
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
