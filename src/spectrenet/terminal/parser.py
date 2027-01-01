"""Matches abbreviated commands the way IOS does.

A pattern is words and parameters: ``"ip address <ip> <mask>"``. Any word can be
shortened while it stays unambiguous.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Interface, IPv4Network, IPv6Address, IPv6Interface, IPv6Network
from typing import Any, Callable

from ..addresses import Mac, is_ip, to_ip
from ..access_lists import FIREWALL_TCP_PORTS, UDP_PORTS, is_number
from ..errors import (InvalidMacError, AmbiguousCommandError, IncompleteCommandError, InvalidInputError,
                      TerminalError)
from ..interfaces import KINDS, full_name

_VENDOR = re.compile(r"(ge|xe|et|fe|mge)-\d+/\d+/\d+(\.\d+)?|(q?sfp[a-z-]*|combo)\d+(\.\d+)?")  # see styles.py
_KIND_WORDS = [k.lower() for k in KINDS]


def _number(low: int, high: int) -> Callable[[str], int]:
    def parse(text: str) -> int:
        if not text.isdigit() or not low <= int(text) <= high:
            raise ValueError
        return int(text)
    return parse


def _percent(text: str) -> float:
    if not re.fullmatch(r"\d{1,3}(\.\d{1,2})?", text) or float(text) > 100:
        raise ValueError
    return float(text)


def _interface(text: str) -> str:
    if _VENDOR.fullmatch(text):
        return text
    short = re.fullmatch(r"(lo|eth)(\d+)", text.lower())  # names that full_name leaves to computers
    name = {"lo": "Loopback", "eth": "Ethernet"}[short.group(1)] + short.group(2) if short else full_name(text)
    if not re.match(rf"({'|'.join(KINDS)})\d", name):
        raise ValueError
    return name


def _mask(text: str) -> int:
    """A netmask as a prefix length."""
    bits = f"{int(to_ip(text)):032b}" if is_ip(text) else "01"
    if "01" in bits:
        raise ValueError
    return bits.count("1")


def _mac(text: str) -> Mac:
    try:
        return Mac(text)
    except InvalidMacError:
        raise ValueError from None


def _ip(text: str) -> Any:
    if not is_ip(text):
        raise ValueError
    return to_ip(text)


def _port(text: str) -> int:
    return {**UDP_PORTS, **FIREWALL_TCP_PORTS}.get(text.lower()) or _number(1, 65535)(text)


def _list_number(text: str) -> str:
    if is_number(text) is None:
        raise ValueError
    return text


def _zero(parse: Callable[[str], Any]) -> Callable[[str], Any]:
    """Firewalls let you write 0 for 0.0.0.0."""
    return lambda text: parse("0.0.0.0" if text == "0" else text)


def _wildcard(text: str) -> int:
    """0.0.0.255 as a prefix length: OSPF writes masks the other way round."""
    return _mask(str(IPv4Address(int(_ip(text)) ^ 0xFFFFFFFF)))


def _area(text: str) -> IPv4Address:
    return IPv4Address(_number(0, 4294967295)(text)) if text.isdigit() else _ip(text)


def _cidr(text: str) -> IPv4Network:
    if not re.fullmatch(r"[\d.]+/\d+", text):
        raise ValueError
    return IPv4Network(text)


def _host_cidr(text: str) -> IPv4Interface:
    if not re.fullmatch(r"[\d.]+/\d+", text):
        raise ValueError
    return IPv4Interface(text)


def _slash6(kind: Callable[..., Any], **options: Any) -> Callable[[str], Any]:
    def parse(text: str) -> Any:
        if "/" not in text or ":" not in text or "%" in text:
            raise ValueError
        return kind(text, **options)
    return parse


def _ip6(text: str) -> IPv6Address:
    if ":" not in text or "%" in text:
        raise ValueError
    return IPv6Address(text)


def _peer(text: str) -> Any:
    return _ip6(text) if ":" in text else _ip(text)


def _dbm(text: str) -> int:
    if not re.fullmatch(r"-1|\d{1,2}", text) or int(text) > 23:
        raise ValueError
    return int(text)


PARAMS: dict[str, tuple[Callable[[str], Any], str]] = {  # parser, help text
    "ip": (_ip, "A.B.C.D"), "mask": (_mask, "A.B.C.D  mask"), "word": (str, "WORD"),
    "line": (str, "LINE"), "iface": (_interface, "Interface name"), "vlan": (_number(1, 4094), "<1-4094>"),
    "loop": (_number(0, 2147483647), "<0-2147483647>"), "distance": (_number(1, 255), "<1-255>"),
    "priority": (_number(0, 61440), "<0-61440>"), "cost": (_number(1, 200000000), "<1-200000000>"),
    "portprio": (_number(0, 240), "<0-240>"), "mtu": (_number(68, 1500), "<68-1500>"),
    "days": (_number(0, 365), "<0-365>"), "hours": (_number(0, 23), "<0-23>"),
    "minutes": (_number(0, 59), "<0-59>"), "count": (_number(1, 100000), "<1-100000>"),
    "group": (_number(1, 48), "<1-48>  Channel group number"), "lacpprio": (_number(0, 65535), "<0-65535>"),
    "securemax": (_number(1, 8192), "<1-8192>"), "aging": (_number(0, 1440), "<0-1440>  minutes"),
    "seconds": (_number(5, 254), "<5-254>  seconds"), "holdtime": (_number(10, 255), "<10-255>  seconds"),
    "mac": (_mac, "H.H.H"), "port": (_port, "<1-65535>  port number or name"),
    "aclnumber": (_list_number, "<1-199>, <1300-2699>  access list number"),
    "sequence": (_number(1, 2147483647), "<1-2147483647>  sequence number"),
    "timeout": (_number(1, 2147483), "<1-2147483>  seconds"), "level": (_number(0, 100), "<0-100>  security level"),
    "netip": (_zero(_ip), "A.B.C.D"), "netmask": (_zero(_mask), "A.B.C.D  mask"),
    "icmpnumber": (_number(0, 255), "<0-255>  ICMP type or code"),
    "prefix": (_number(1, 32), "<1-32>"),
    "session": (_number(1, 66), "<1-66>  session number"), "rate": (_number(1, 2048), "<1-2048>  packets a second"),
    "recovery": (_number(30, 86400), "<30-86400>  seconds"), "dscp": (_number(0, 63), "<0-63>"),
    "milliwatts": (_number(4000, 30000), "<4000-30000>  milliwatts"), "percent": (_percent, "<0.00 - 100.00>"),
    "pps": (_number(0, 10_000_000), "<0-10000000>  packets a second"), "tag": (_number(1, 720), "<1-720>  tag"),
    "button": (_number(1, 10), "<1-10>  button"),
    "size": (_number(36, 18024), "<36-18024>"),
    "peer": (_peer, "A.B.C.D or X:X:X:X::X"), "ip6": (_ip6, "X:X:X:X::X"), "net6": (_slash6(IPv6Interface), "X:X:X:X::X/<0-128>"),
    "net6route": (_slash6(IPv6Network, strict=False), "X:X:X:X::X/<0-128>"),
    "cidr": (_cidr, "A.B.C.D/nn"), "hostcidr": (_host_cidr, "A.B.C.D/nn"), "wildcard": (_wildcard, "A.B.C.D  wildcard bits"),
    "area": (_area, "<0-4294967295>  area number or A.B.C.D"), "asn": (_number(1, 4294967295), "<1-4294967295>"),
    "process": (_number(1, 65535), "<1-65535>"), "ospfcost": (_number(1, 65535), "<1-65535>  cost"),
    "byte": (_number(0, 255), "<0-255>"), "vrid": (_number(1, 255), "<1-255>"), "rank": (_number(1, 254), "<1-254>"),
    "trackid": (_number(1, 1000), "<1-1000>  track number"), "number": (_number(0, 4294967295), "<0-4294967295>"),
    "weight": (_number(0, 65535), "<0-65535>  weight"), "paths": (_number(1, 32), "<1-32>"),
    "seconds0": (_number(0, 65535), "<0-65535>  seconds"), "mbits": (_number(1, 4294967), "<1-4294967>  Mbit/s"),
    "mtu6": (_number(1280, 1500), "<1280-1500>"), "rainterval": (_number(4, 1800), "<4-1800>  seconds"),
    "channel": (_number(1, 165), "<1-165>  channel"), "dbm": (_dbm, "<-1 - 23>  dBm"),
    "wlanid": (_number(1, 4096), "<1-4096>  WLAN ID"), "txlevel": (_number(1, 8), "<1-8>  power level, 1 is the most"),
    "stratum": (_number(1, 15), "<1-15>  stratum number"),
    "stations": (_number(1, 255), "<1-255>  clients"),
    "mss": (_number(500, 1460), "<500-1460>  segment size in bytes"),
    "privilege": (_number(0, 15), "<0-15>  privilege level"), "vtyline": (_number(0, 15), "<0-15>  line number"),
    "sshwait": (_number(1, 120), "<1-120>  SSH time-out interval (secs)"),
    "sshversion": (_number(1, 2), "<1-2>  protocol version"), "sshtries": (_number(0, 5), "<0-5>  number of retries"),
    "ralifetime": (_number(0, 9000), "<0-9000>  seconds"),
}


@dataclass(frozen=True)
class Command:
    pattern: str
    handler: Callable[..., Any]
    only: str = ""  # device kinds this exists on; empty means all
    helper: "Callable[[str], list[str]] | None" = None  # what ? shows inside a <line>

    @property
    def words(self) -> list[str]:
        return self.pattern.split()

    def on(self, kind: str) -> bool:
        return not self.only or kind in self.only.split(",")


@dataclass
class Token:
    text: str
    column: int


def tokenize(line: str, virtual: bool = False) -> list[Token]:
    """Split into words, joining "gig 0/1" into one interface name, and with ``virtual`` "tunnel 0" too."""
    tokens = [Token(m.group(), m.start()) for m in re.finditer(r"\S+", line)]
    out: list[Token] = []
    for token in tokens:
        if virtual and out and token.text.isdigit() and re.fullmatch(
                r"lo(o(p(b(a(ck?)?)?)?)?)?|tu(n(n(el?)?)?)?|vl(an?)?|di(a(l(er?)?)?)?|virtual-template|"
                r"po(r(t(-channel)?)?)?|bvi?|do(t(11(r(a(d(io?)?)?)?)?)?)?",
                out[-1].text.lower()):
            out[-1] = Token(out[-1].text + " " * out[-1].text.endswith("1") + token.text, out[-1].column)
        elif out and re.fullmatch(r"\d+(/\d+)+(\.\d+)?", token.text) and out[-1].text.isalpha() \
                and any(w.startswith(out[-1].text.lower()) for w in _KIND_WORDS):
            out[-1] = Token(out[-1].text + token.text, out[-1].column)
        else:
            out.append(token)
    return out


def _is_param(word: str) -> bool:
    return word.startswith("<")


def _narrow(candidates: list[tuple[Command, list[Any]]], token: Token, position: int, rest: str,
            ) -> list[tuple[Command, list[Any]]]:
    words = [(c, args, c.words[position]) for c, args in candidates if len(c.words) > position]
    text = token.text.lower()
    exact = [(c, a) for c, a, w in words if w == text]
    if exact:
        return exact
    keywords = [(c, a, w) for c, a, w in words if not _is_param(w) and w.startswith(text)]
    if len({w for _, _, w in keywords}) > 1:
        raise AmbiguousCommandError(token.text)
    if keywords:
        return [(c, a) for c, a, _ in keywords]
    found = []
    for command, args, word in words:
        if _is_param(word):
            name = word[1:-1]
            try:
                found.append((command, [*args, PARAMS[name][0](rest if name == "line" else token.text)]))
            except ValueError:
                pass
    return found


def match(commands: list[Command], line: str) -> tuple[Command, list[Any]]:
    """Find the command and its arguments. Raises a TerminalError when there is no single match."""
    tokens = tokenize(line)
    try:
        return _match(commands, line, tokens)
    except (InvalidInputError, IncompleteCommandError):
        joined = tokenize(line, virtual=True)
        if len(joined) < len(tokens):
            try:
                return _match(commands, line, joined)
            except TerminalError:
                pass
        raise


def _match(commands: list[Command], line: str, tokens: list[Token]) -> tuple[Command, list[Any]]:
    candidates: list[tuple[Command, list[Any]]] = [(c, []) for c in commands]
    for position, token in enumerate(tokens):
        following = _narrow(candidates, token, position, line[token.column:].rstrip())
        if not following:
            raise InvalidInputError(line, column=token.column, position=position)
        lines = [f for f in following if f[0].words[position] == "<line>"]
        if lines:
            return lines[0]
        candidates = following
    for command, args in candidates:
        if len(command.words) == len(tokens):
            return command, args
    raise IncompleteCommandError(line)


def complete(commands: list[Command], line: str) -> list[tuple[str, str]]:
    """What ``?`` shows: the words that could come next."""
    partial = bool(line) and not line.endswith(" ")
    tokens = tokenize(line)
    last = tokens.pop().text.lower() if partial and tokens else ""
    candidates: list[tuple[Command, list[Any]]] = [(c, []) for c in commands]
    for position, token in enumerate(tokens):
        candidates = _narrow(candidates, token, position, token.text)
        helper = next((c.helper for c, _ in candidates if c.helper and c.words[position] == "<line>"), None)
        if helper:
            return [(word, "") for word in helper(line[token.column:])]
    found: dict[str, str] = {}
    for command, _ in candidates:
        if len(command.words) == len(tokens):
            found["<cr>"] = ""
            continue
        word = command.words[len(tokens)]
        if word == "<line>" and command.helper:
            found.update((option, "") for option in command.helper(last))
        elif _is_param(word):
            found[PARAMS[word[1:-1]][1]] = ""
        elif word.startswith(last):
            found[word] = ""
    return sorted(found.items(), key=lambda item: (item[0] == "<cr>", item[0]))
