"""Juniper's command line: an operational mode for looking, and a configuration mode where nothing counts until "commit"."""
from __future__ import annotations

import re
from ipaddress import IPv4Address
from typing import TYPE_CHECKING, Any, Callable

from ..errors import (AmbiguousCommandError, ConfigurationError, IncompleteCommandError, InvalidInputError, SpectreError,
                      TerminalError)
from ..junos import JunosFront, Tree, as_sets, as_text, compare, copy, drop, find, locate, put, split
from ..junos_schema import StatementError, completions, walk
from . import junos_files
from . import junos_show as show
from . import unix
from .base import Terminal
from .parser import Command, complete, match

if TYPE_CHECKING:
    from ..devices import CiscoDevice

CONFIRM_MINUTES = 10


class JunosTerminal(Terminal):
    """``edit``, ``set``, ``delete``, ``show | compare``, ``commit`` and ``rollback`` work as on the real thing."""

    device: "CiscoDevice"
    quick_help = True
    keys = {"\x04": "exit"}
    user_prompt, password_prompt, wrong = "login: ", "Password:", "Login incorrect"

    def __init__(self, device: "CiscoDevice") -> None:
        super().__init__(device)
        self.rank = 15  # whether this person may change things
        self.configuring = False
        self.path: list[str] = []  # where "edit" went, as typed words
        self._news: list[str] = []
        self._offs: list[Callable[[], None]] = []
        self.table = [c for c in self._operational() if c.on(device.kind)]
        self.config_table = self._configuration()
        if self._guarded():
            self._sign_in()

    # --- signing in --------------------------------------------------------------------
    def _guarded(self) -> bool:
        """The console is open until root, or somebody else, has a password."""
        return bool(self.device.logins.names)

    def _header(self) -> str:
        return "\n".join(p for p in (self.device.logins.banners.get("login", ""), f"\n{self.device.hostname} (ttyu0)\n") if p)

    def _enter(self, privilege: int) -> str:
        self.rank = privilege if self.user else 15
        return f"\n--- JUNOS {self.device.style.version} (simulated)" if self.line.remote else ""

    def _new_password(self, start: "list[str]") -> str:
        """After "plain-text-password": it is asked for, and only a scrambled form is kept."""
        def first(word: str) -> str:
            if len(word) < 6:
                return "error: minimum password length is 6"

            def again(other: str) -> str:
                if other != word:
                    return "error: Passwords are not equal; aborting"
                put(self.front.candidate, [*start, "encrypted-password", self.device.logins.salted(word)])
                return ""
            self._ask("Retype new password:", again, True)
            return ""
        self._ask("New password:", first, True)
        return ""

    def _ssh(self, name: str, user: str = "") -> str:
        who, at, host = name.rpartition("@")
        return unix.visit(self, "ssh", host, who or user or self.user or "root")

    def close(self) -> None:
        super().close()
        for off in self._offs:
            off()

    @property
    def front(self) -> JunosFront:
        return self.device.front  # type: ignore[return-value]

    @property
    def _usual_prompt(self) -> str:
        if not self.configuring:
            return f"{self.user or 'root'}@{self.device.hostname}> "
        return f"[edit{''.join(' ' + w for w in self.path)}]\n{self.user or 'root'}@{self.device.hostname}# "

    # --- running lines -----------------------------------------------------------------
    def _execute(self, line: str) -> str:
        self.history.append(self._typed)
        news, self._news = self._news, []
        try:
            out = self._run(line)
        except StatementError as exc:
            out = f"{self._caret(line, exc.at)}\n{exc.message}."
        except InvalidInputError as exc:
            space = len(self.prompt.rpartition("\n")[2]) + exc.details.get("column", 0)
            out = " " * space + f"^\n{'unknown command' if not exc.details.get('position') else 'syntax error, expecting <command>'}."
        except AmbiguousCommandError as exc:
            out = f"'{exc.details.get('word', line.split()[0])}' is ambiguous."
        except IncompleteCommandError:
            out = " " * (len(self.prompt.rpartition('\n')[2]) + len(line)) + "^\nsyntax error, expecting <command>."
        except SpectreError as exc:
            out = exc.message if exc.message.startswith(("error", "[edit")) else f"error: {exc.message}"
        return "\n".join(p for p in ("\n".join(news), out) if p)

    def _caret(self, line: str, at: int) -> str:
        """Under the word a statement went wrong at. The first word is the command itself."""
        words = list(re.finditer(r'"[^"]*"|\S+', line))
        column = words[at + 1].start() if at + 1 < len(words) else len(line.rstrip())
        return " " * (len(self.prompt.rpartition("\n")[2]) + column) + "^"

    def configure(self, commands: str, saved: bool = False) -> None:
        """Run configuration commands and commit, raising on the first line that is wrong."""
        candidate, path = self.front.candidate, self.path
        self.front.candidate, self.path, self.configuring = copy(self.front.current()), [], True
        try:
            for number, line in enumerate(commands.splitlines(), 1):
                text = line.strip()
                if not text or text.startswith("#"):
                    continue
                try:
                    self._run(text)
                except SpectreError as exc:
                    message = "invalid input" if isinstance(exc, InvalidInputError) else exc.message
                    raise type(exc)(f"Line {number}: {text!r}: {message}", **exc.details) from exc
            if self.front.candidate is not None and self.front.candidate != self.front.current():
                self.front.commit(self.front.candidate)
        finally:
            self.front.candidate, self.path, self.configuring = candidate, path, False

    def _run(self, line: str) -> str:
        if not self.device.powered:
            raise TerminalError("The device is switched off")
        if line.rstrip().endswith("?"):
            return self._help(line.rstrip()[:-1])
        text, *pipes = [part.strip() for part in line.split("|")]
        if not text or text.startswith("#"):
            return ""
        return self._piped(self._command(text, pipes), pipes)

    def _command(self, text: str, pipes: "list[str]") -> str:
        words = split(text)
        if self.configuring:
            return self._configure_line(words, text, pipes)
        if len(words) > 1 and "show".startswith(words[0]) and len(words[0]) > 1 and len(words[1]) > 4 \
                and "configuration".startswith(words[1]):
            return self._shown(self.front.current(), words[2:], pipes)
        command, args = match(self.table, text)
        return command.handler(*args) or ""

    def _piped(self, out: str, pipes: "list[str]") -> str:
        for pipe in pipes:
            word, _, rest = pipe.partition(" ")
            rest, lines = rest.strip().strip('"'), out.splitlines()
            if word and "match".startswith(word):
                out = "\n".join(x for x in lines if re.search(rest, x, re.IGNORECASE))
            elif word and "except".startswith(word):
                out = "\n".join(x for x in lines if not re.search(rest, x, re.IGNORECASE))
            elif word and "find".startswith(word):
                at = next((n for n, x in enumerate(lines) if re.search(rest, x, re.IGNORECASE)), None)
                out = "Pattern not found" if at is None else "\n".join(lines[at:])
            elif word and "count".startswith(word) and len(word) > 1:
                out = f"Count: {len(lines)} lines"
            elif word and "last".startswith(word):
                out = "\n".join(lines[-int(rest or 20):])
            elif word and "save".startswith(word):
                if not rest:
                    raise TerminalError("syntax error, expecting a file name")
                out = junos_files.save(self, rest, out)
            elif not (word in ("no-more", "display") or word and "compare".startswith(word)):
                raise TerminalError(f"syntax error in what follows |: {pipe}")
        return out

    def _help(self, line: str) -> str:
        found = self.words(line)
        return "Possible completions:\n" + "\n".join(f"  {w}" for w in found) if found else "No valid completions"

    def words(self, line: str) -> "list[str]":
        """What could stand where the last word of the line is."""
        words = split(line)
        last = "" if line.endswith(" ") or not words else words.pop()
        if self.configuring and words and any(w.startswith(words[0]) and len(words[0]) > 1
                                              for w in ("set", "delete", "edit", "show")):
            return completions([*self.path, *words[1:]], last)
        return [w for w, _ in complete(self.config_table if self.configuring else self.table, line.lstrip())]

    # --- looking around ---------------------------------------------------------------------
    def _operational(self) -> "list[Command]":
        d = self.device

        def shown(function: Callable[..., str], **options: Any) -> Callable[..., str]:
            return lambda *args: function(d, *args, **options)
        routers, switches = "router,layer3switch", "switch,layer3switch"

        def target(text: str, **options: Any) -> str:
            try:
                return show.route(d, target=text, **options)
            except ValueError:
                raise TerminalError(f"invalid value: {text}") from None
        out = [
            Command("configure", self._change), Command("edit", self._change), Command("configure private", self._change),
            Command("configure exclusive", self._change),
            Command("exit", self._leave), Command("quit", self._leave),
            Command("show version", shown(show.version)), Command("show system uptime", shown(show.uptime)),
            Command("show configuration", lambda: ""),  # for the help; the real one takes a path
            Command("show interfaces", shown(show.interfaces)), Command("show interfaces terse", shown(show.terse)),
            Command("show interfaces terse <word>", shown(show.terse)),
            Command("show interfaces descriptions", shown(show.descriptions)),
            Command("show interfaces <word>", shown(show.interfaces)),
            Command("show interfaces <word> terse", shown(show.terse)),
            Command("show arp", shown(show.arp)), Command("show arp no-resolve", shown(show.arp)),
            Command("show lldp neighbors", shown(show.lldp)),
            Command("show route", shown(show.route)), Command("show route terse", shown(show.route, brief=True)),
            *(Command(f"show route protocol {p}", shown(show.route, protocol=p)) for p in (
                "static", "direct", "local", "ospf", "bgp", "aggregate")),
            Command("show route <word>", target), Command("show route <word> exact", lambda t: target(t, exact=True)),
            Command("show route <word> terse", lambda t: target(t, brief=True)),
            Command("show route receive-protocol bgp <ip>", lambda ip: show.bgp_routes(d, ip, True), routers),
            Command("show route advertising-protocol bgp <ip>", lambda ip: show.bgp_routes(d, ip, False), routers),
            Command("show ospf neighbor", shown(show.ospf_neighbor), routers),
            Command("show ospf interface", shown(show.ospf_interface), routers),
            Command("show ospf overview", shown(show.ospf_overview), routers),
            Command("show ospf database", shown(show.ospf_database), routers),
            Command("show bgp summary", shown(show.bgp_summary), routers),
            Command("show bgp neighbor", shown(show.bgp_neighbor), routers),
            Command("show bgp neighbor <ip>", shown(show.bgp_neighbor), routers),
            Command("show vrrp", shown(show.vrrp), routers), Command("show vrrp summary", shown(show.vrrp), routers),
            Command("show dhcp server binding", shown(show.dhcp_binding), routers),
            Command("show firewall", shown(show.firewall)), Command("show firewall filter <word>", shown(show.firewall)),
            Command("show security flow session", shown(show.sessions), routers),
            Command("show security flow session summary", shown(show.sessions, summary=True), routers),
            Command("show security policies", shown(show.policies), routers),
            Command("show security zones", shown(show.zones), routers),
            *(Command(f"show security nat {kind} rule all", lambda kind=kind: show.nat_rules(d, kind), routers)
              for kind in ("source", "destination", "static")),
            Command("show vlans", shown(show.vlans), switches),
            Command("show ethernet-switching table", shown(show.switching_table), switches),
            Command("show spanning-tree interface", shown(show.spanning_tree), switches),
            Command("show lacp interfaces", shown(show.lacp), switches),
            Command("show log messages", lambda: "\n".join(d.journal.lines())),
            Command("show system commit", self._commits), Command("show cli history", lambda: "\n".join(
                f"  {line}" for line in self.history[-20:])),
            Command("show ntp associations", lambda: self._associations()),
            Command("ping <word>", lambda t: unix.bsd_ping(d, t)), Command("ping <word> <line>", self._ping),
            Command("ssh <word>", self._ssh), Command("ssh user <word> <word>", lambda who, name: self._ssh(name, who)),
            Command("telnet <word>", lambda name: unix.visit(self, "telnet", name)),
            Command("telnet <word> port <port>", lambda name, port: unix.visit(self, "telnet", name, port=port)),
            Command("show system users", lambda: unix.who(self)), Command("request system reboot", self._reboot),
            Command("traceroute <word>", lambda t: unix.bsd_traceroute(d, t)),
            Command("clear arp", lambda: d.stack.arp_table.clear()),
            Command("clear bgp neighbor", lambda: self._clear_bgp(), routers),
            Command("clear bgp neighbor <ip>", lambda ip: self._clear_bgp(ip), routers),
            Command("clear ospf neighbor", lambda: d.ospf.restart() if d.ospf else None, routers),
            Command("clear ethernet-switching table", lambda: d.bridge.flush(), switches),
            Command("clear security flow session all", lambda: d.stack.gate.connections.clear(), routers),
            Command("clear firewall all", lambda: self.front.rules.counters.clear()),
            Command("clear log messages", lambda: d.journal.clear()), *junos_files.commands(self),
        ]
        return out

    def _associations(self) -> str:
        from .monitoring import associations
        return associations(self.device)

    def _reboot(self) -> str:
        def answer(word: str) -> str:
            if word.strip().lower() not in ("yes", "y"):
                return ""
            self.device.reload()
            if not self.line.remote:
                self.device.clock.run(until=lambda: self.device.powered)
                self._started_again()
            return "\n*** FINAL System shutdown message ***\nSystem going down IMMEDIATELY"
        self._ask("Reboot the system ? [yes,no] (no) ", answer)
        return ""

    def _change(self) -> str:
        if self.rank < 15:
            raise TerminalError("permission denied: configure")
        front = self.front
        if front.candidate is None:
            front.candidate = copy(front.current())
        changed = front.candidate != front.current()
        self.configuring, self.path = True, []
        return "Entering configuration mode" + ("\nThe configuration has been changed but not committed" if changed else "")

    def _ping(self, name: str, text: str) -> str:
        words, options = text.split(), {}
        while words:
            word = words.pop(0)
            if word == "rapid":
                options["rapid"] = True
                continue
            if word not in ("count", "size", "source", "ttl") or not words:
                raise InvalidInputError(text, column=len("ping  ") + len(name), position=2)
            value = words.pop(0)
            if word == "source":
                ip = IPv4Address(value) if re.fullmatch(r"[\d.]+", value) else None
                if ip is None or not self.device.stack.is_local(ip):
                    raise TerminalError("ping: bind: Can't assign requested address")
                options["source"] = ip
            elif not value.isdigit() or not 1 <= int(value) <= 65507:
                raise TerminalError(f"invalid value: {value}")
            else:
                options[word] = min(int(value), 1000 if word == "count" else 255 if word == "ttl" else 65507)
        return unix.bsd_ping(self.device, name, **options)

    def _clear_bgp(self, ip: "IPv4Address | None" = None) -> str:
        bgp = self.device.bgp
        chosen = [p for p in bgp.peers.values() if ip in (None, p.ip)] if bgp else []
        if not chosen:
            raise TerminalError("BGP is not running" if not bgp else "No such neighbor")
        bgp.clear(chosen)
        return f"Cleared {len(chosen)} connection{'s' * (len(chosen) != 1)}"

    def _commits(self) -> str:
        out = []
        for n, at in enumerate([self.front.tree_since, *(when for when, _ in self.front.history)]):
            out.append(f"{n:<4}{self.device.wall.date(at):%Y-%m-%d %H:%M:%S} UTC by root via cli")
        return "\n".join(out)

    # --- configuring --------------------------------------------------------------------------
    def _configuration(self) -> "list[Command]":
        def nothing(*_: Any) -> None:
            """Only for the help. Statements are read in ``_configure_line``."""
        return [Command(p, nothing) for p in (
            "set <line>", "delete <line>", "edit <line>", "show", "show <line>", "up", "up <count>", "top", "exit", "quit",
            "exit configuration-mode", "commit", "commit check", "commit and-quit", "commit confirmed",
            "commit confirmed <count>", "commit comment <line>", "rollback", "rollback <byte>", "run <line>", "status",
            "insert <line>", "rename <line>", "load <line>", "save <word>", "rollback rescue")]

    def _configure_line(self, words: "list[str]", text: str, pipes: "list[str]") -> str:
        front = self.front
        candidate = front.candidate
        if candidate is None:
            candidate = front.candidate = copy(front.current())
        names = [c.words[0] for c in self.config_table]
        found = sorted({n for n in names if n == words[0]} or {n for n in names if n.startswith(words[0])})
        if len(found) != 1:
            if not found:
                raise InvalidInputError(text, column=0, position=0)
            raise TerminalError(f"'{words[0]}' is ambiguous: {', '.join(found)}")
        verb, rest = found[0], words[1:]
        if verb == "set":
            self._need(rest)
            if rest[-1] == "plain-text-password":
                walk([*self.path, *rest])  # complains when it does not belong there
                return self._new_password([*self.path, *rest[:-1]])
            new = copy(candidate)
            put(new, [*self.path, *rest])
            front.candidate = new
        elif verb == "delete":
            if not rest and not self.path:
                raise TerminalError("this would delete everything. Name what should go")
            drop(candidate, [*self.path, *rest])
        elif verb == "edit":
            self._need(rest)
            path, value = locate([*self.path, *rest])
            if value is not None or not isinstance(walk([*self.path, *rest], partly=True)[-1][1], dict):
                raise TerminalError("there is nothing below this statement to edit")
            self.path = [w for key in path for w in key]
            put(candidate, self.path)
        elif verb == "up":
            for _ in range(int(rest[0]) if rest and rest[0].isdigit() else 1):
                self._up()
        elif verb == "top":
            if rest:
                saved, self.path = self.path, []
                try:
                    return self._configure_line(rest, text.split(None, 1)[1], pipes)
                finally:
                    self.path = saved
            self.path = []
        elif verb in ("exit", "quit"):
            if verb == "exit" and self.path and not rest:
                self._up()
                return ""
            return self._out()
        elif verb == "show":
            return self._shown(candidate, [*self.path, *rest], pipes)
        elif verb == "commit":
            return self._commit(rest)
        elif verb == "rollback":
            return self._rollback(rest)
        elif verb == "run":
            command, args = match(self.table, text.split(None, 1)[1] if rest else "")
            if command.handler in (self._leave, self._change):
                raise TerminalError("not from configuration mode")
            return command.handler(*args) or ""
        elif verb == "status":
            return "Users currently editing the configuration:\n  root terminal (this one)"
        elif verb == "load":
            return junos_files.load(self, rest)
        elif verb == "save":
            self._need(rest)
            return junos_files.save(self, rest[0], self._shown(candidate, list(self.path), []), "configuration")
        elif verb == "insert":
            self._insert(candidate, rest)
        elif verb == "rename":
            self._rename(candidate, rest)
        return ""

    @staticmethod
    def _need(rest: "list[str]") -> None:
        if not rest:
            raise StatementError("missing argument", 0)

    def _up(self) -> None:
        path, _ = locate(self.path)
        self.path = [w for key in path[:-1] for w in key]

    def _out(self) -> str:
        front = self.front
        changed = front.candidate != front.current()
        self.configuring, self.path = False, []
        if changed:
            return "The configuration has been changed but not committed\nExiting configuration mode"
        front.candidate = None
        return "Exiting configuration mode"

    def _shown(self, tree: Tree, words: "list[str]", pipes: "list[str]") -> str:
        display = next((p.split() for p in pipes if p.startswith("dis")), [])
        if any(p and "compare".startswith(p.split()[0]) and len(p) > 2 for p in pipes):
            wanted = next(p for p in pipes if "compare".startswith(p.split()[0])).split()
            other = self._older(int(wanted[-1])) if wanted[-1].isdigit() else self.front.current()
            return "\n".join(compare(other, tree))
        path, _ = locate(words)
        try:
            part = find(tree, path)
        except KeyError:
            return ""
        if display[1:2] == ["set"] or display and "set".startswith(display[-1]):
            words_so_far = tuple(w for key in path for w in key)
            if isinstance(part, dict) and part:
                return "\n".join(as_sets(part, path=words_so_far))
            return "\n".join(as_sets({path[-1]: part}, path=tuple(w for key in path[:-1] for w in key))) if path else ""
        if isinstance(part, dict):
            return "\n".join(as_text(part))
        return "\n".join(as_text({path[-1]: part}))

    def _older(self, number: int) -> Tree:
        """The configuration of so many commits ago. 0 is the active one."""
        if number == 0:
            return self.front.current()
        if number > len(self.front.history):
            raise TerminalError(f"rollback {number} does not exist")
        return self.front.history[number - 1][1]

    def _rollback(self, rest: "list[str]") -> str:
        if rest and len(rest[0]) > 1 and "rescue".startswith(rest[0]):
            if self.front.rescue is None:
                raise TerminalError("error: rescue configuration is not set")
            self.front.candidate, self.path = copy(self.front.rescue[1]), []
            return "load complete"
        number = int(rest[0]) if rest and rest[0].isdigit() else 0
        self.front.candidate = copy(self._older(number))
        self.path = []
        return "load complete"

    def _commit(self, rest: "list[str]") -> str:
        front, d = self.front, self.device
        word = rest[0] if rest else ""
        options = [w for w in ("check", "and-quit", "confirmed", "comment") if word and w.startswith(word)]
        if word and len(options) != 1:
            raise StatementError("syntax error", 0)
        how = options[0] if options else ""
        try:
            front.check(front.candidate)
            if how == "check":
                return "configuration check succeeds"
            before = copy(front.current())
            front.commit(front.candidate)
        except StatementError:
            raise
        except ConfigurationError as exc:
            raise ConfigurationError(f"{exc.message}\nerror: {'configuration check-out failed' if how == 'check' else 'commit failed: (statements constraint check failed)'}"
                                     if exc.message.startswith("[edit") else f"error: {exc.message}\nerror: commit failed") from None
        front.candidate = copy(front.current())
        waiting, front.deadline = front.deadline, None
        if waiting:
            waiting.cancel()
        if how == "confirmed":
            minutes = int(rest[1]) if len(rest) > 1 and rest[1].isdigit() else CONFIRM_MINUTES
            front.deadline = d.clock.after(60 * minutes, self._undo, before)
            return (f"commit confirmed will be automatically rolled back in {minutes} minutes unless confirmed\ncommit complete\n\n"
                    f"# commit confirmed will be rolled back in {minutes} minutes")
        if how == "and-quit":
            self.configuring, self.path, front.candidate = False, [], None
            return "commit complete\nExiting configuration mode"
        return "commit complete"

    def _undo(self, before: Tree) -> None:
        """Nobody confirmed in time."""
        self.front.deadline = None
        self.front.commit(before)
        self.front.candidate = None if not self.configuring else copy(before)
        self._news.append("\nBroadcast Message from root@" + self.device.hostname + "\n        (no tty) at "
                          f"{self.device.wall.date():%H:%M} UTC...\n\nCommit was not confirmed; automatic rollback complete.\n")

    def _insert(self, tree: Tree, rest: "list[str]") -> None:
        """insert term b before term a"""
        way = next((w for w in ("before", "after") if w in rest), None)
        if way is None:
            raise StatementError("missing argument, expecting before or after", len(rest))
        at = rest.index(way)
        path, _ = locate([*self.path, *rest[:at]])
        other, _ = locate([*(w for key in path[:-1] for w in key), *rest[at + 1:]])
        try:
            level = find(tree, path[:-1])
            moving = level.pop(path[-1])
            if other[-1] not in level:
                level[path[-1]] = moving
                raise KeyError
        except KeyError:
            raise TerminalError("statement not found") from None
        items = list(level.items())
        spot = [k for k, _ in items].index(other[-1]) + (way == "after")
        items.insert(spot, (path[-1], moving))
        level.clear()
        level.update(items)

    def _rename(self, tree: Tree, rest: "list[str]") -> None:
        if "to" not in rest:
            raise StatementError("missing argument, expecting to", len(rest))
        at = len(rest) - 1 - rest[::-1].index("to")
        path, _ = locate([*self.path, *rest[:at]])
        other, _ = locate([*(w for key in path[:-1] for w in key), *rest[at + 1:]])
        try:
            level = find(tree, path[:-1])
            if path[-1] not in level:
                raise KeyError
        except KeyError:
            raise TerminalError("statement not found") from None
        items = [(other[-1] if k == path[-1] else k, v) for k, v in level.items()]
        level.clear()
        level.update(items)
