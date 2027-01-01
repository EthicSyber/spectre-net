"""MikroTik's command line: menus with "add", "set", "remove" and "print", where every change counts at once."""
from __future__ import annotations

import re
from dataclasses import dataclass
from ipaddress import IPv4Address
from typing import TYPE_CHECKING, Any

from ..errors import ConfigurationError, SpectreError, TerminalError
from ..routeros import KINDS, Entry, RouterOsFront
from ..routeros_menus import MENUS, VIEWS, Menu, ValueProblem, checked, seconds
from . import routeros_files as files
from . import routeros_show as show
from . import unix
from .base import Terminal

if TYPE_CHECKING:
    from ..devices import CiscoDevice

EVERYWHERE = ("ping", "quit", "export")
TOOLS = {"/tool": ("traceroute", "ping"), "": ("ping", "quit", "export", "import"),
         "/system": ("reboot", "reset-configuration", "ssh", "telnet"), "/system/backup": ("save", "load"), "/file": ("print", "remove")}


@dataclass
class Token:
    """A word of the line. ``name`` is set for name=value, and ``found`` for [find ...]."""

    text: str
    at: int  # the column it starts in, from 1
    name: str = ""
    value: str = ""
    sign: str = ""  # = != or ~
    found: "list[Token] | None" = None
    quoted: bool = False


class RouterOsTerminal(Terminal):
    """``/ip address add address=10.0.0.1/24 interface=ether1`` and ``/ip/address/add`` are both understood."""

    device: "CiscoDevice"

    def __init__(self, device: "CiscoDevice") -> None:
        super().__init__(device)
        self.path = ""
        self._printed: dict[str, list[Any]] = {}  # what the numbers of the last "print" stand for
        self.rank = 15
        if self._guarded():
            self._sign_in()

    # --- signing in ----------------------------------------------------------------
    quick_help = True
    keys = {"\x04": "/quit"}
    user_prompt, password_prompt, wrong = "Login: ", "Password: ", "Login failed, incorrect username or password\n"

    def _guarded(self) -> bool:
        """The console is open until "admin" gets a password, or somebody else an account."""
        return bool(self.device.logins.names)

    def _enter(self, privilege: int) -> str:
        self.rank = privilege if self.user else 15
        return f"\n  MikroTik RouterOS {self.device.style.version} (simulated)\n" if self.line.remote else ""

    def _system(self, verb: str, rest: "list[Token]") -> str:
        """/system reboot, ssh and telnet."""
        if verb == "reboot":
            def answer(word: str) -> str:
                if word.strip().lower() not in ("y", "yes"):
                    return ""
                self.device.reload()
                if not self.line.remote:
                    self.device.clock.run(until=lambda: self.device.powered)
                    self._started_again()
                return "system will reboot shortly"
            self._ask("Reboot, yes? [y/N]: ", answer)
            return ""
        given = {t.name or "address": t.value if t.name else t.text for t in rest}
        if "address" not in given or not set(given) <= {"address", "user", "port"}:
            raise TerminalError(f"use: /system {verb} ADDRESS" + " user=NAME" * (verb == "ssh"))
        port = int(given["port"]) if given.get("port", "").isdigit() else None
        return unix.visit(self, verb, given["address"], given.get("user") or self.user or "admin", port)

    @property
    def front(self) -> RouterOsFront:
        return self.device.front  # type: ignore[return-value]

    @property
    def _usual_prompt(self) -> str:
        return f"[{self.user or 'admin'}@{self.device.hostname}] {self.path}> "

    # --- running lines -------------------------------------------------------------
    def _execute(self, line: str) -> str:
        self.history.append(self._typed)
        try:
            return self._run(line)
        except SpectreError as exc:
            return exc.message

    def configure(self, commands: str, saved: bool = False) -> None:
        """Run commands, raising on the first line that is wrong. The output of "export" is understood."""
        text = re.sub(r"\\\n\s*", "", commands)
        self.path = ""
        for number, line in enumerate(text.splitlines(), 1):
            try:
                self._run(line)
            except SpectreError as exc:
                raise type(exc)(f"Line {number}: {line.strip()!r}: {exc.message}", **exc.details) from exc

    def close(self) -> None:
        """Nothing is left open."""

    def _run(self, line: str) -> str:
        if not self.device.powered:
            raise TerminalError("The device is switched off")
        text = line.strip()
        if not text or text.startswith("#"):
            return ""
        if text.endswith("?"):
            return self._help(text[:-1])
        out = []
        for part in _split(text):
            out.append(self._command(part))
        return "\n".join(p for p in out if p)

    def _command(self, text: str) -> str:
        if text.strip() == "exit":  # RouterOS only knows "quit", but every other terminal here closes with this
            text = "/quit"
        shown = re.fullmatch(r"\s*:put\s+\[\s*/file[ /]get\s+\"?([^\s\"]+)\"?\s+contents\s*\]\s*", text)
        if shown:
            return files.contents(self, shown[1])
        tokens = _tokens(text)
        path, verb, rest = self._place(tokens)
        if verb is None:
            self.path = path
            return ""
        if verb.text == "quit":
            self._leave()
            return "interrupted"
        self.front.refresh()
        return self._do(path, verb, rest) or ""

    def _place(self, tokens: "list[Token]") -> "tuple[str, Token | None, list[Token]]":
        """The menu, the command and what follows."""
        path, rest = self.path, list(tokens)
        while rest:
            token = rest.pop(0)
            text, at = token.text, token.at
            if token.name or token.found is not None or token.quoted:
                raise self._unexpected(token)
            text = text.lstrip(":")
            if text.startswith("/"):
                path, text, at = "", text[1:], at + 1
            words = text.split("/")
            for n, word in enumerate(words):
                if not word:
                    continue
                if word == "..":
                    path = path.rpartition("/")[0]
                    continue
                kind, found = self._word(path, word, at)
                if kind == "command":
                    if n < len(words) - 1:
                        raise TerminalError(f"expected end of command (line 1 column {at + len(word)})")
                    return path, Token(found, at), rest
                path, at = f"{path}/{found}", at + len(word) + 1
        return path, None, []

    def _word(self, path: str, word: str, at: int) -> "tuple[str, str]":
        menus = _below(path)
        commands = [*self._commands(path), *(c for c in EVERYWHERE if c not in menus)]
        choices = [("menu", m) for m in menus] + [("command", c) for c in dict.fromkeys(commands)]
        exact = [c for c in choices if c[1] == word]
        found = exact or [c for c in choices if c[1].startswith(word)]
        if not found:
            raise TerminalError(f"bad command name {word} (line 1 column {at})")
        if len(found) > 1:
            raise TerminalError(f"ambiguous command name {word}, more than one possible value: {', '.join(c for _, c in found)}")
        return found[0]

    @staticmethod
    def _commands(path: str) -> "tuple[str, ...]":
        if path in TOOLS:
            return TOOLS[path]
        menu, out = MENUS.get(path), []
        if path in ("/interface", *KINDS):
            out += ["enable", "disable"]
        if menu:
            out += ["print", "set", "export"]
            if not menu.single:
                out += ["enable", "disable", "comment", "find", "unset"] + ([] if menu.fixed else ["add", "remove"])
            out += ["move", "reset-counters", "reset-counters-all"] if menu.ordered else []
            out += ["release", "renew"] if path == "/ip/dhcp-client" else []
        if path in VIEWS:
            out += ["print"]
        if path in ("/ip/arp", "/interface/bridge/host", "/ip/firewall/connection", "/routing/bgp/session", "/log"):
            out += {"/ip/arp": ["remove"], "/ip/firewall/connection": ["remove"], "/routing/bgp/session": ["clear", "reset"],
                    "/log": ["info", "warning", "error"]}.get(path, [])
        return tuple(dict.fromkeys(out))

    @staticmethod
    def _unexpected(token: Token) -> TerminalError:
        return TerminalError(f"expected end of command (line 1 column {token.at})")

    def _help(self, text: str) -> str:
        return "\n".join(w.rpartition("/")[2] for w in self.words(text))

    def words(self, text: str) -> "list[str]":
        """What could stand where the last word of the line is."""
        space = text.endswith(" ") or not text
        tokens = _tokens(text.strip())
        last = "" if space or not tokens else tokens.pop().text
        path, verb, _ = self._place(tokens)
        above = last[:last.rfind("/") + 1]
        if above:
            path, last = self._place(_tokens(above.rstrip("/") or "/"))[0], last[len(above):]
        if verb is None:
            found = [*_below(path), *self._commands(path)]
        else:
            menu = MENUS.get(path)
            found = [f"{p}=" for p in menu.props] if menu and verb.text in ("add", "set", "find") else [
                "brief", "count-only", "detail", "stats", "where"] if verb.text == "print" else []
        return [above + w for w in sorted(set(found)) if w.startswith(last)]

    # --- commands ---------------------------------------------------------------------
    def _do(self, path: str, verb: Token, rest: "list[Token]") -> "str | None":
        d, word = self.device, verb.text
        if word == "ping":
            return self._ping(rest)
        if word == "traceroute":
            return self._traceroute(rest)
        if path == "/system" and word in ("reboot", "ssh", "telnet"):
            return self._system(word, rest)
        if word not in ("print", "export", "find") and self.rank < 15:
            raise TerminalError("not enough permissions (9)")
        if word == "export":
            return files.export(self, path, rest)
        if word == "import" or path in ("/file", "/system/backup", "/system"):
            return files.do(self, path, word, rest)
        if word == "print":
            return self._print(path, rest)
        if path == "/log":
            text = " ".join(t.text for t in rest)
            d.journal.add(text, {"info": 6, "warning": 4, "error": 3}[word], f"script,{word}")
            return None
        if path == "/ip/arp":
            for row in self._targets(path, rest):
                d.stack.arp_table = {k: e for k, e in d.stack.arp_table.items() if str(k[1]) != row.values["address"]}
            return None
        if path == "/ip/firewall/connection":
            if self._targets(path, rest):
                d.stack.gate.connections.clear()
            return None
        if path == "/routing/bgp/session":
            chosen = {str(r.values["remote.address"]) for r in self._targets(path, rest)}
            d.bgp.clear([p for p in d.bgp.peers.values() if str(p.ip) in chosen])
            return None
        if path == "/interface":
            self._switch_interfaces(word, rest)
            return None
        if word == "find":
            return ";".join(f"*{e.id:X}" for e in self._found(path, rest))
        if word.startswith("reset-counters"):
            for entry in self._entries(path, rest) if rest else self.front.entries(path):
                self.front.rules.counters.pop(entry.id, None)
            return None
        if word in ("release", "renew"):
            for entry in self._entries(path, rest):
                client = d.dhcp_clients.get(self.front.real_name(entry["interface"]) or "")
                if client:
                    client.stop()
                    client.start()
            return None
        self._change(path, word, rest)
        self._printed.pop(path, None) if word in ("remove", "move") else None
        return None

    def _switch_interfaces(self, word: str, rest: "list[Token]") -> None:
        chosen = [r.entry for r in self._targets("/interface", rest) if r.entry]

        def action() -> None:
            for entry in chosen:
                entry.values["disabled"] = "yes" if word == "disable" else "no"
        self.front.change(self._again(chosen, action))

    def _again(self, chosen: "list[Entry]", action: Any) -> Any:
        """The lists are read afresh before a change, which can leave out items that are gone."""
        def run() -> None:
            for entries in self.front.state.items.values():
                if any(e in entries for e in chosen):
                    break
            else:
                if chosen:
                    raise TerminalError("no such item")
            action()
        return run

    def _change(self, path: str, word: str, rest: "list[Token]") -> None:
        front, menu = self.front, MENUS[path]
        if word == "add":
            values = self._values(path, rest)
            missing = [n for n in menu.need if n not in values and not (path == "/interface/vrrp" and n == "vrid")]
            if path == "/ip/route" and not {"gateway", "blackhole"} & values.keys():
                missing = ["gateway"]
            if missing:
                raise TerminalError(f"missing value(s) of argument(s) {' '.join(missing)}")
            place = values.pop("place-before", None)

            def add() -> None:
                self._sensible(path, values)
                entry = front.new(path, values)
                if place is not None:
                    entries = front.entries(path)
                    other = self._numbered(path, place)
                    entries.remove(entry)
                    entries.insert(entries.index(other), entry)
            front.change(add)
            return
        if menu.single:
            values = self._values(path, rest)
            front.change(lambda: front.state.settings[path].update(values))
            return
        if word == "move":
            targets = [t.value if t.name == "numbers" else t.text for t in rest if t.name in ("", "numbers")]
            to = next((t.value for t in rest if t.name == "destination"), targets[1] if len(targets) > 1 else None)
            if not targets:
                raise TerminalError("missing value(s) of argument(s) numbers")
            moving = [self._numbered(path, t) for t in targets[0].split(",")]
            other = self._numbered(path, to) if to is not None else None

            def move() -> None:
                entries = front.entries(path)
                for entry in moving:
                    entries.remove(entry)
                at = entries.index(other) if other in entries else len(entries)
                entries[at:at] = moving
            front.change(move)
            return
        chosen = self._entries(path, rest)
        if word == "remove":
            def remove() -> None:
                for entry in chosen:
                    front.entries(path).remove(entry)
            front.change(self._again(chosen, remove))
            return
        if word in ("enable", "disable"):
            values = {"disabled": "yes" if word == "disable" else "no"}
        elif word == "comment":
            texts = [t.value if t.name == "comment" else t.text for t in rest if t.quoted or t.name == "comment" or t is rest[-1]]
            values = {"comment": texts[-1] if len(rest) > 1 or rest and rest[0].name else ""}
        elif word == "unset":
            values = {}
            for token in rest[1:]:
                self._prop(menu, token, token.text or token.value)
                for entry in chosen:
                    front.change(lambda entry=entry, name=token.value or token.text: entry.values.pop(name, None))
        else:
            values = self._values(path, [t for t in rest if t.name and t.name != "numbers" or t is not rest[0] and t.name != "numbers"
                                         and t.found is None])

        def change() -> None:
            for entry in chosen:
                old = entry["name"]
                if len(chosen) == 1:
                    self._sensible(path, {**entry.values, **values}, entry)
                entry.values.update(values)
                if path in KINDS and "name" in values and values["name"] != old:
                    front.renamed(old, values["name"])
        front.change(self._again(chosen, change))

    def _sensible(self, path: str, values: "dict[str, str]", entry: "Entry | None" = None) -> None:
        """What RouterOS refuses because of the other items."""
        front = self.front
        others = [e for e in front.entries(path) if e is not entry]
        if "name" in values and "name" in MENUS[path].props and path != "/ip/dns/static" and any(
                e["name"] == values["name"] for e in others):
            raise ConfigurationError("failure: already have such name")
        if path == "/ip/address" and any(e["address"] == values["address"] and e["interface"] == values["interface"] for e in others):
            raise ConfigurationError("failure: already have such address")
        if path == "/interface/list/member" and values["list"] not in {e["name"] for e in front.entries("/interface/list")}:
            raise ConfigurationError("input does not match any value of list")
        if path == "/interface/vlan" and any(e["interface"] == values["interface"] and e["vlan-id"] == values["vlan-id"]
                                             for e in others):
            raise ConfigurationError("failure: already have vlan with such vlan-id on this interface")
        known = {"/ip/dhcp-server": ("address-pool", "/ip/pool", "name", ("static-only",)),
                 "/routing/ospf/area": ("instance", "/routing/ospf/instance", "name", ()),
                 "/routing/ospf/interface-template": ("area", "/routing/ospf/area", "name", ()),
                 "/system/logging": ("action", "/system/logging/action", "name", ())}.get(path)
        if known:
            prop, menu, name, more = known
            value = values.get(prop, MENUS[path].props[prop].default)
            if value not in {e[name] for e in front.entries(menu)} | set(more):
                raise ConfigurationError(f"input does not match any value of {prop}")
        if path in ("/ip/firewall/filter", "/ip/firewall/nat"):
            self._sensible_rule(path, values)

    @staticmethod
    def _sensible_rule(path: str, values: "dict[str, str]") -> None:
        ports = {"src-port", "dst-port", "to-ports"} & values.keys()
        if ports - {"to-ports"} and values.get("protocol") not in ("tcp", "udp"):
            raise ConfigurationError("failure: ports can be specified if proto is tcp or udp")
        chain, action = values["chain"], values.get("action", "accept")
        wrong = {"input": "out", "srcnat": "in", "dstnat": "out", "output": "in"}.get(chain)
        if wrong and {f"{wrong}-interface", f"{wrong}-interface-list"} & values.keys():
            raise ConfigurationError(f"failure: {'outgoing' if wrong == 'out' else 'incoming'} interface matching not possible in "
                                     f"{'input and prerouting' if wrong == 'out' else 'output and postrouting'} chains")
        if path.endswith("nat"):
            if action in ("masquerade", "src-nat") and chain == "dstnat" or action == "dst-nat" and chain == "srcnat":
                raise ConfigurationError(f"failure: {action} action must be in {'srcnat' if chain == 'dstnat' else 'dstnat'} chain")
        elif action == "reject" and values.get("reject-with") == "tcp-reset" and values.get("protocol") != "tcp":
            raise ConfigurationError("failure: tcp-reset can be specified only if proto is tcp")
        if action == "jump" and not values.get("jump-target"):
            raise ConfigurationError("failure: jump-target must be specified")

    # --- reading what was typed -----------------------------------------------------------
    def _prop(self, menu: Menu, token: Token, name: str) -> str:
        props = [*menu.props, *(["place-before"] if menu.ordered else [])]
        found = [p for p in props if p == name] or [p for p in props if p.startswith(name)]
        if len(found) != 1 or menu.props.get(found[0]) and menu.props[found[0]].kind == "fixed":
            raise self._unexpected(token)
        return found[0]

    def _values(self, path: str, tokens: "list[Token]") -> "dict[str, str]":
        menu, out = MENUS[path], {}
        for token in tokens:
            if token.name:
                name, value = self._prop(menu, token, token.name), token.value
                if token.sign != "=":
                    raise self._unexpected(token)
            else:
                no = token.text[:1] == "!"
                name, value = self._prop(menu, token, token.text.lstrip("!")), "no" if no else "yes"
                if menu.props[name].kind not in ("flag", "bool"):
                    raise self._unexpected(token)
            if name == "place-before":
                out[name] = value
                continue
            out[name] = self._value(path, name, value)
        return out

    def _value(self, path: str, name: str, value: str) -> str:
        prop = MENUS[path].props[name]
        try:
            text = checked(prop, value)
            if not text and name in MENUS[path].need:
                raise ValueProblem(text)
        except ValueProblem:
            if prop.kind in ("bool", "enum", "flag"):
                raise ConfigurationError(f"input does not match any value of {name}") from None
            if prop.kind == "int" and re.fullmatch(r"-?\d+", value):
                raise ConfigurationError(f"value of {name} out of range ({prop.more.replace(',', '..')})") from None
            raise ConfigurationError(f"invalid value for argument {name}") from None
        front = self.front
        names = {n for n, *_ in front.named()}
        if prop.kind in ("iface", "ifaces") and path != "/ip/firewall/address-list":
            wanted = text.split(",") if prop.kind == "ifaces" else [text]
            if any(n and n not in names | {"all"} for n in wanted):
                raise ConfigurationError(f"input does not match any value of {name}")
        if prop.kind == "maybe" and text:
            bare = text.lstrip("!")
            known = names if name.endswith("-interface") else {"all", "static", *(e["name"] for e in front.entries("/interface/list"))} \
                if "interface-list" in name else {bare}
            if bare not in known:
                raise ConfigurationError(f"input does not match any value of {name}")
        if prop.kind == "gateway":
            for part in re.split(r"%", text):
                if not re.fullmatch(r"\d+\.\d+\.\d+\.\d+", part) and part not in names:
                    raise ConfigurationError("invalid value for argument gateway")
                if re.fullmatch(r"[\d.]+", part):
                    checked(MENUS["/ip/dns/static"].props["address"], part)
        return text

    def _entries(self, path: str, tokens: "list[Token]") -> "list[Entry]":
        """The items that a command is about."""
        rows = self._targets(path, tokens)
        if any(row.entry is None for row in rows):
            raise ConfigurationError("failure: can not change dynamic")
        return [row.entry for row in rows if row.entry]

    def _targets(self, path: str, tokens: "list[Token]") -> "list[show.Row]":
        first = next((t for t in tokens if t.name == "numbers"), tokens[0] if tokens and not tokens[0].name else None)
        if first is None:
            raise TerminalError("missing value(s) of argument(s) numbers")
        if first.found is not None:
            rows = show.rows(self.device, path)
            return [r for r in rows if r.entry is not None and self._matches(path, r, first.found)] if path != "/ip/arp" else [
                r for r in rows if self._matches(path, r, first.found)]
        text = first.value if first.name else first.text
        return [self._row(path, part) for part in text.split(",")]

    def _found(self, path: str, tokens: "list[Token]") -> "list[Entry]":
        return [r.entry for r in show.rows(self.device, path) if r.entry and self._matches(path, r, tokens)]

    def _row(self, path: str, text: str) -> "show.Row":
        rows = show.rows(self.device, path)
        if text.startswith("*"):
            found = [r for r in rows if r.entry and f"*{r.entry.id:X}" == text.upper()]
        elif re.fullmatch(r"\d+", text):
            shown = self._printed.get(path)
            if shown is None:
                numbers = show._numbers(path, rows)
                shown = [_key(r) for n, r in zip(numbers, rows, strict=True) if n]
            wanted = shown[int(text)] if int(text) < len(shown) else None
            found = [r for r in rows if wanted is not None and _key(r) == wanted]
        else:
            found = [r for r in rows if text and text in (r.values.get("name"), r.values.get("default-name"))]
        if not found:
            raise TerminalError("no such item")
        return found[0]

    def _numbered(self, path: str, text: str) -> Entry:
        entry = self._row(path, text).entry
        if entry is None:
            raise TerminalError("no such item")
        return entry

    def _matches(self, path: str, row: "show.Row", tokens: "list[Token]") -> bool:
        """Whether an item fits all conditions, such as dst-address=0.0.0.0/0 or a word like disabled."""
        known: dict[str, Any] = {**row.values, **row.extra, "comment": row.comment}
        if row.entry:
            known = {**{n: p.default for n, p in MENUS[path].props.items()}, **known} if path in MENUS else known
            known["disabled"] = "no" if row.entry.on else "yes"
        words = {**show.LETTERS, **show.WORDS.get(path, {})}
        flags = {words[f].lower() for f in row.flags}
        for token in tokens:
            if token.text in ("and", "&&"):
                continue
            if not token.name:
                no, word = token.text[:1] == "!", token.text.lstrip("!")
                if word not in {w.lower() for w in words.values()}:
                    raise self._unexpected(token)
                if (word in flags) == no:
                    return False
                continue
            if token.name not in known and path in MENUS and token.name not in MENUS[path].props:
                raise self._unexpected(token)
            have = str(known.get(token.name, ""))
            fits = bool(re.search(token.value, have)) if token.sign == "~" else have == token.value or \
                token.sign != "~" and have.lower() == token.value.lower()
            if fits == (token.sign == "!="):
                return False
        return True

    # --- looking --------------------------------------------------------------------------------
    def _print(self, path: str, rest: "list[Token]") -> str:
        d = self.device
        if path == "/system/resource":
            return show.resource(d)
        if path == "/system/clock":
            return show.clock(d)
        words = [t.text for t in rest]
        where = rest[words.index("where") + 1:] if "where" in words else []
        options = rest[:words.index("where")] if "where" in words else rest
        allowed = ("detail", "brief", "terse", "stats", "count-only", "without-paging", "follow-only", "show-ids")
        for token in options:
            if not token.name and not any(a.startswith(token.text) for a in allowed) and not token.found:
                raise self._unexpected(token)
        chosen = {a for a in allowed for t in options if not t.name and a.startswith(t.text)}
        if path == "/log":
            lines = d.journal.lines()
            for token in where:
                if token.name in ("topics", "message"):
                    at = {"topics": 1, "message": 2}[token.name]
                    lines = [x for x in lines if (re.search(token.value, x.split(" ", 2)[at]) is not None) != (token.sign == "!=")]
            return "\n".join(f" {line}" for line in lines)
        if MENUS.get(path) and MENUS[path].single:
            return show.settings(d, path)
        rows = show.rows(d, path)
        numbers = show._numbers(path, rows)
        self._printed[path] = [_key(r) for n, r in zip(numbers, rows, strict=True) if n]
        if where:
            kept = [(n, r) for n, r in zip(numbers, rows, strict=True) if self._matches(path, r, where)]
            numbers, rows = [n for n, _ in kept], [r for _, r in kept]
        if "count-only" in chosen:
            return str(len(rows))
        return show.listing(path, rows, numbers, detail="detail" in chosen, stats="stats" in chosen and "/firewall/" in path)

    # --- tools ----------------------------------------------------------------------------------------
    def _options(self, rest: "list[Token]", known: "tuple[str, ...]") -> "tuple[str, dict[str, str]]":
        target, out = "", {}
        for token in rest:
            if not token.name and not target:
                target = token.text
                continue
            found = [k for k in known if k == token.name] or [k for k in known if token.name and k.startswith(token.name)]
            if len(found) != 1:
                raise self._unexpected(token)
            out[found[0]] = token.value
        target = out.pop("address", target)
        if not target:
            raise TerminalError("missing value(s) of argument(s) address")
        return target, out

    def _ping(self, rest: "list[Token]") -> str:
        d = self.device
        target, options = self._options(rest, ("address", "count", "size", "ttl", "src-address", "interval"))
        ip = unix.look_up(d, target, "invalid value for argument address:\n    while resolving ip-address: could not get answer from "
                                     "dns server")
        given: dict[str, Any] = {}
        for name in ("count", "size", "ttl"):
            if name in options:
                low, high = {"count": (1, 1000), "size": (28, 65535), "ttl": (1, 255)}[name]
                if not options[name].isdigit() or not low <= int(options[name]) <= high:
                    raise TerminalError(f"value of {name} out of range ({low}..{high})")
                given[name] = int(options[name])
        size = given.pop("size", 56)
        if "src-address" in options:
            try:
                given["src"] = IPv4Address(options["src-address"])
            except ValueError:
                raise TerminalError("invalid value for argument src-address") from None
            if not d.stack.is_local(given["src"]):
                raise TerminalError("invalid value for argument src-address")
        interval = 1.0
        if "interval" in options:
            try:
                interval = max(0.01, seconds(options["interval"]))
            except ValueProblem:
                raise TerminalError("invalid value for argument interval") from None
        return show.ping(unix.send(d, ip, given.pop("count", 5), size=size - 28, timeout=1, interval=interval, **given), ip, size)

    def _traceroute(self, rest: "list[Token]") -> str:
        d = self.device
        target, _ = self._options(rest, ("address", "count", "use-dns"))
        ip = unix.look_up(d, target, "invalid value for argument address:\n    while resolving ip-address: could not get answer from "
                                     "dns server")
        result = unix.trace(d, ip, method="icmp")
        return "no route to host" if result is None else show.traceroute(result)


def _key(row: "show.Row") -> Any:
    return row.entry.id if row.entry else tuple(sorted((k, str(v)) for k, v in row.values.items() if k not in (
        "expires-after", "timeout", "status")))


def _below(path: str) -> "list[str]":
    """The menus right under this one."""
    start = path + "/"
    return list(dict.fromkeys(p[len(start):].split("/")[0] for p in (*MENUS, *VIEWS, *(t for t in TOOLS if t))
                              if p.startswith(start)))


def _split(text: str) -> "list[str]":
    """Commands on one line, with ; between them."""
    return [p for p in (part.strip() for part in re.findall(r'(?:"(?:\\.|[^"\\])*"|[^;"])+', text)) if p]


def _tokens(text: str) -> "list[Token]":
    out, at = [], 0
    while at < len(text):
        if text[at].isspace():
            at += 1
            continue
        start = at
        if text[at] == "[":
            end = text.find("]", at)
            if end < 0:
                raise TerminalError(f"syntax error (line 1 column {len(text) + 1})")
            inner = _tokens(text[at + 1:end])
            if not inner or inner[0].text != "find":
                raise TerminalError(f"syntax error (line 1 column {at + 2})")
            out.append(Token(text[at:end + 1], start + 1, found=[t for t in inner[1:] if t.text != "where"]))
            at = end + 1
            continue
        found = re.match(r'([A-Za-z.][\w.-]*)(!=|=|~)', text[at:])
        name, sign = found.groups() if found else ("", "")
        at += found.end() if found else 0
        value = re.match(r'"((?:\\.|[^"\\])*)"|([^\s\[\]"]*)', text[at:])
        body = value.group(1) if value.group(1) is not None else value.group(2)  # type: ignore[union-attr]
        if not name and value.end() == 0:  # type: ignore[union-attr]
            raise TerminalError(f"syntax error (line 1 column {at + 1})")
        at += value.end()  # type: ignore[union-attr]
        body = re.sub(r"\\(.)", r"\1", body)
        out.append(Token(body if not name else "", start + 1, name, body if name else "", sign,
                         quoted=not name and value.group(1) is not None))  # type: ignore[union-attr]
    return out
