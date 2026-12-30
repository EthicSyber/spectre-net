"""Reads access list rules, which are too free-form for the command tables."""
from __future__ import annotations

import re
from ipaddress import IPv4Address, IPv4Network
from typing import Any, Callable

from ..access_lists import (EVERYTHING, FIREWALL_TCP_PORTS, ICMP_TYPES, TCP_PORTS, UDP_PORTS, Ports, Rule, Where)
from ..addresses import is_ip, to_ip
from ..errors import AmbiguousCommandError, IncompleteCommandError, InvalidInputError, TerminalError
from ..packets import ICMP, TCP, UDP

NAMED_PROTOCOLS = {"ip": None, "tcp": TCP, "udp": UDP, "icmp": ICMP, "gre": 47, "esp": 50, "ospf": 89}


class _Expected(Exception):
    """Raised at the end of a partial line, when ``?`` asks what may follow."""

    def __init__(self, options: list[str]) -> None:
        self.options = options


def _number(high: int) -> Callable[[str], int]:
    def parse(text: str) -> int:
        if not text.isdigit() or int(text) > high:
            raise ValueError
        return int(text)
    return parse


def _address(text: str) -> int:
    if not is_ip(text):
        raise ValueError
    return int(to_ip(text))


class Reader:
    """Takes a line one word at a time, knowing what may come next."""

    def __init__(self, text: str, helping: bool = False) -> None:
        self.text, self.helping = text, helping
        self.words = [(m.group(), m.start()) for m in re.finditer(r"\S+", text)]

    def take(self, words: "list[str] | tuple[str, ...]", *params: tuple[str, Callable[[str], Any]],
             optional: bool = False) -> Any:
        """One of ``words``, or a value one of ``params`` accepts. None at the end of an optional part."""
        if not self.words:
            if self.helping:
                raise _Expected([*words, *(name for name, _ in params), *["<cr>"] * optional])
            if optional:
                return None
            raise IncompleteCommandError(self.text)
        text, column = self.words[0]
        found = [w for w in words if w == text.lower()] or [w for w in words if w.startswith(text.lower())]
        if len(found) > 1:
            raise AmbiguousCommandError(text)
        if found:
            self.words.pop(0)
            return found[0]
        for _, parse in params:
            try:
                value = parse(text)
            except ValueError:
                continue
            self.words.pop(0)
            return value
        raise InvalidInputError(self.text, column=column, position=column)

    def next_is(self, *words: str) -> bool:
        """Whether an optional part starting with one of ``words`` comes next."""
        return bool(self.words) and any(w.startswith(self.words[0][0].lower()) for w in words)

    def finish(self) -> None:
        if self.words:
            raise InvalidInputError(self.text, column=self.words[0][1], position=self.words[0][1])


def _where(read: Reader, firewall: bool, bare_host: bool = False) -> Where:
    words = ["any", "host"] + ["object"] * firewall
    first = read.take(words, ("A.B.C.D", _address))
    if first == "any":
        return Where()
    if first == "object":
        return Where(object=read.take((), ("WORD", str)))
    if first == "host":
        return Where(read.take((), ("A.B.C.D", _address)), 0)
    if bare_host and not (read.words and is_ip(read.words[0][0])):
        if read.helping and not read.words:
            raise _Expected(["A.B.C.D", "log", "<cr>"])
        return Where(first, 0)
    mask = read.take((), ("A.B.C.D", _address))
    if not firewall:
        return Where(first & ~mask & EVERYTHING, mask)
    try:
        return Where.network(IPv4Network((first, str(IPv4Address(mask)))))
    except ValueError:
        raise TerminalError(f"IP address,mask <{IPv4Address(first)},{IPv4Address(mask)}> doesn't pair") from None


HOW = ("eq", "gt", "lt", "neq", "range")


def _port(read: Reader, proto: int, firewall: bool) -> int:
    names = UDP_PORTS if proto == UDP else FIREWALL_TCP_PORTS if firewall else TCP_PORTS
    value = read.take(list(names), ("<0-65535>", _number(65535)))
    return names.get(value, value)


def _ports(read: Reader, proto: int, firewall: bool) -> Ports:
    how = read.take(HOW)
    first = _port(read, proto, firewall)
    last = _port(read, proto, firewall) if how == "range" else 0
    if how == "range" and last < first:
        first, last = last, first
    return Ports(how, first, last)


def _rule(read: Reader, extended: bool, firewall: bool) -> Rule:
    rule = Rule(read.take(("permit", "deny")) == "permit")
    if not extended:
        rule.src = _where(read, False, bare_host=True)
        rule.log = read.take(("log",), optional=True) is not None
        read.finish()
        return rule
    proto = read.take(list(NAMED_PROTOCOLS), ("<0-255>", _number(255)))
    rule.proto = NAMED_PROTOCOLS.get(proto, proto)
    has_ports = rule.proto in (TCP, UDP)
    rule.src = _where(read, firewall)
    if has_ports and read.next_is(*HOW):
        rule.sport = _ports(read, rule.proto, firewall)
    elif has_ports and read.helping and not read.words:
        raise _Expected(["any", "host", "A.B.C.D", *HOW])
    rule.dst = _where(read, firewall)
    options = ["log"] + ["established"] * (rule.proto == TCP and not firewall)
    if has_ports:
        if read.next_is(*HOW):
            rule.dport = _ports(read, rule.proto, firewall)
        elif read.helping and not read.words:
            raise _Expected([*HOW, *options, "<cr>"])
    elif rule.proto == ICMP and not read.next_is("log"):
        kind = read.take(list(ICMP_TYPES), ("<0-255>", _number(255)), optional=True)
        if isinstance(kind, int):
            more = bool(read.words) and read.words[0][0].isdigit()
            rule.icmp = kind, read.take((), ("<0-255>", _number(255))) if more else None
        elif kind:
            rule.icmp = ICMP_TYPES[kind]
    while options:
        word = read.take(options, optional=True)
        if word is None:
            break
        options.remove(word)
        rule.log |= word == "log"
        rule.established |= word == "established"
    read.finish()
    return rule


def parse_rule(text: str, extended: bool = True, firewall: bool = False) -> Rule:
    """Read ``permit tcp any host 10.0.0.1 eq www``. Firewalls write netmasks where routers write wildcards."""
    return _rule(Reader(text), extended, firewall)


def expected(text: str, extended: bool = True, firewall: bool = False) -> list[str]:
    """What may follow a partial rule, for the ``?`` key."""
    partial = ""
    if text and not text.endswith(" "):
        text, _, partial = text.rpartition(" ")
    try:
        _rule(Reader(text, helping=True), extended, firewall)
    except _Expected as exc:
        return [o for o in exc.options if o.startswith(partial.lower()) or not partial]
    except TerminalError:
        pass
    return []
