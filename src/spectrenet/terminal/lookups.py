"""dig, host and nslookup, which ask DNS servers, and rndc, named-checkconf and named-checkzone, which look after one."""
from __future__ import annotations

import hashlib
import posixpath
import re
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any, Callable

from ..addresses import IP, is_any, to_any
from ..bind import NamedConfError, read_named_conf, show_conf
from ..errors import NameNotFoundError, ServiceError, SpectreError, TerminalError
from ..packets.dns import NOERROR, NXDOMAIN, QUESTIONS, TYPE_NAMES, DnsMessage, DnsQuestion, DnsRecord, dotted
from ..services.dns import reverse_name
from ..services.recursion import EDNS, Exchange, Reply, ZoneFetch
from ..services.zones import Soa, Zone, ZoneFileError, below, check_zone, clean, read_zone, spoken

if TYPE_CHECKING:
    from .host import HostTerminal

VERSION = "9.18.30"
CODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED", 9: "NOTAUTH"}
SWITCHES = {"short": False, "trace": False, "recurse": True, "tcp": False, "answer": True, "authority": True, "additional": True, "question": True,
            "comments": True, "stats": True, "cmd": True, "edns": True, "search": False, "multiline": False, "ttlunits": False, "ttlid": True,
            "cookie": True, "identify": False, "class": True, "ignore": False, "qr": False}
SAME = {"rec": "recurse", "rdflag": "recurse", "vc": "tcp", "showsearch": "search", "defname": "search", "cl": "class"}
NOTHING = ("dnssec", "nsid", "adflag", "cdflag", "aaflag", "aaonly", "crypto", "rrcomments", "onesoa", "fail", "besteffort", "nssearch", "sit", "idnin",
           "idnout", "mapped", "keepalive", "expire", "unknownformat", "tls", "https", "raflag", "tcflag", "zflag", "badcookie", "keepopen", "expandaaaa")
NUMBERS = ("time", "timeout", "tries", "retry", "bufsize", "ndots", "subnet", "split", "padding", "qid", "ednsopt", "ednsflags", "opcode")


def tabbed(*cells: "tuple[object, int]") -> str:
    """Cells with the column that the next one starts at. dig fills up with tabs."""
    line, at = "", 0
    for cell, until in cells:
        line, at = line + str(cell), at + len(str(cell))
        if at >= until > 0:
            line, at = line + " ", at + 1
        while at < until:
            line, at = line + "\t", at // 8 * 8 + 8
    return line


def units(ttl: int) -> str:
    """3600 as 1h."""
    out = ""
    for letter, size in (("w", 604800), ("d", 86400), ("h", 3600), ("m", 60), ("s", 1)):
        count, ttl = divmod(ttl, size)
        if count:
            out += f"{count}{letter}"
    return out or "0s"


@dataclass
class _Question:
    """One of the things on dig's command line."""

    name: str = "."
    type: str = ""
    server: str = ""
    source: str = ""
    on: "dict[str, bool]" = field(default_factory=lambda: dict(SWITCHES))
    wait: float = 5.0
    tries: int = 3
    size: int = EDNS


class LookupCommands:
    def __init__(self, terminal: "HostTerminal") -> None:
        self.t, self.d = terminal, terminal.device

    def commands(self) -> "dict[str, tuple[Callable[[list[str]], str], str]]":
        return {
            "nslookup": (self.nslookup, "look up a name or an address in DNS (-type=mx NAME SERVER)"),
            "dig": (self.dig, "query DNS in detail (dig @SERVER NAME TYPE, -x ADDRESS, +short, +trace, axfr)"),
            "host": (self.host, "look up a name or an address briefly (host -t mx NAME SERVER)"),
            "rndc": (self.rndc, "control the DNS server here (rndc status, reload, querylog, flush, retransfer ZONE)"),
            "named-checkconf": (self.checkconf, "look for mistakes in named.conf (-z reads the zones too, -p prints it)"),
            "named-checkzone": (self.checkzone, "look for mistakes in a zone file (named-checkzone ZONE FILE)"),
        }

    # --- asking ---------------------------------------------------------------------------------------------------------
    def _servers(self) -> "list[IP]":
        return list(self.d.resolver.in_use) or [to_any("127.0.0.1")]

    def _wait(self, begin: "Callable[[Callable[..., None]], Any]") -> "tuple[Any, ...]":
        """Start something that calls back, and wait for that."""
        got: "list[tuple[Any, ...]]" = []
        begin(lambda *answer: got.append(answer))
        self.d.clock.run(until=lambda: bool(got))
        return got[0]

    def ask(self, server: IP, name: str, type: str, *, recurse: bool = True, tcp: bool = False, edns: int = 0, cookie: bool = False,
            wait: float = 5.0, again: bool = True, source: str = "") -> Reply:
        """One question to one server, once."""
        ident = self.d.clock.random.randrange(65536)
        mark = hashlib.sha256(f"{self.d.name}{ident}{name}".encode()).digest()[:8] if cookie and edns else b""
        if type.startswith("TYPE"):
            type = TYPE_NAMES.get(int(type[4:]), type)
        message = DnsMessage(ident, DnsQuestion(clean(name), type), recurse=recurse, edns=edns, cookie=mark)
        message.encode()  # complain about impossible names now
        reply: Reply = self._wait(lambda done: Exchange(self.d, message, server, done, wait=wait, tcp=tcp, again=again,
                                                        src=to_any(source) if source else None))[0]
        return reply

    def _find(self, name: str) -> IP:
        """The address of a server that somebody named."""
        return to_any(name) if is_any(name) else self.d.resolve(name)

    # --- dig --------------------------------------------------------------------------------------------------------------
    def _switch(self, q: _Question, word: str) -> None:
        name, _, value = word[1:].partition("=")
        name = name.lower()
        on = not name.startswith("no")
        bare = name if on else name[2:]
        bare = SAME.get(bare, bare)
        if bare == "all":
            for key in ("answer", "authority", "additional", "question", "comments", "stats", "cmd"):
                q.on[key] = on
            return
        known = [s for s in (*SWITCHES, *NOTHING, *NUMBERS) if s == bare] or [s for s in (*SWITCHES, *NOTHING, *NUMBERS) if bare and s.startswith(bare)]
        if not known:
            raise self.t.plain(f"Invalid option: {word}\nUsage:  dig [@global-server] [domain] [q-type] [q-class] {{q-opt}}\n"
                               "            {global-d-opt} host [@local-server] {local-d-opt}\n            [ host [@local-server] {local-d-opt} [...]]\n\n"
                               'Use "dig -h" (or "dig -h | more") for complete list of options', 1)
        key = known[0]
        if key in ("yaml", "json"):
            raise self.t.plain("dig: this way of printing is not simulated")
        if key in ("time", "timeout", "tries", "retry", "bufsize"):
            if not value.isdigit():
                raise self.t.plain(f"Couldn't parse {key}: '{value}'" if value else f"Invalid option: {word}", 1)
            if key.startswith("time"):
                q.wait = max(float(value), 1.0)
            elif key == "bufsize":
                q.size = max(int(value), 512)
            else:
                q.tries = max(int(value) + (key == "retry"), 1)
        elif key in SWITCHES:
            q.on[key] = on
            if key == "short" and on:
                for other in ("question", "comments", "stats", "cmd", "authority", "additional"):
                    q.on[other] = False
            if key == "trace" and on:
                q.on.update(comments=False, question=False, additional=False, stats=True, recurse=False)

    def _questions(self, args: "list[str]") -> "list[_Question]":
        base, out, queue = _Question(), [], list(args)

        def now() -> _Question:
            return out[-1] if out else base

        def fresh(name: str) -> _Question:
            first = not out
            out.append(replace(base, name=name, type=base.type if first else "", on=dict(base.on)))
            return out[-1]
        while queue:
            word = queue.pop(0)
            if word.startswith("@"):
                now().server = word[1:]
                if out and not base.server and len(out) == 1:
                    base.server = word[1:]
            elif word.startswith("+"):
                self._switch(now(), word)
                if len(out) == 1:
                    self._switch(base, word)
            elif word.startswith("-"):
                letter, value = word[1:2], word[2:]
                if letter in "46" and not value:
                    continue
                if letter == "h":
                    raise self.t.plain("use: dig [@SERVER] [-x ADDRESS | NAME] [TYPE] [+short +trace +tcp +norecurse +noall +answer +multiline +time=N +tries=N]")
                if letter == "v":
                    raise self.t.plain(f"DiG {VERSION}", 0)
                if letter not in "xtqbpcyk" or not letter:
                    raise self.t.plain(f"Invalid option: {word}", 1)
                value = value or (queue.pop(0) if queue else "")
                if letter == "x":
                    if not is_any(value):
                        raise self.t.plain(f"Invalid IP address {value}", 1)
                    fresh(reverse_name(value)).type = "PTR"
                elif letter == "t":
                    now().type = self._type(value)
                elif letter == "q":
                    fresh(value)
                elif letter == "b":
                    base.source = now().source = value.partition("#")[0]
            elif word.upper() in ("IN", "CH", "HS") and word.upper() not in QUESTIONS:
                continue
            elif (word.upper() in QUESTIONS or re.fullmatch(r"TYPE\d{1,5}", word.upper())) and not (out and out[-1].type):
                now().type = word.upper()
            elif word.upper() in QUESTIONS:
                out[-1].type = word.upper()
            else:
                fresh(word)
        return out or [replace(base, type=base.type or "NS")]

    def _type(self, word: str) -> str:
        if word.upper() not in QUESTIONS and not re.fullmatch(r"TYPE\d{1,5}", word.upper()):
            raise self.t.plain(f";; Warning, ignoring invalid type {word}", 1)
        return word.upper()

    def dig(self, args: "list[str]") -> str:
        out = [self._dig_one(q, args, n == 0) for n, q in enumerate(self._questions(args))]
        return "\n".join(x for x in out if x)

    def _row(self, q: _Question, record: DnsRecord) -> str:
        ttl = units(record.ttl) if q.on["ttlunits"] else record.ttl
        value = record.text
        if q.on["multiline"]:
            if record.type == "SOA":
                soa = Soa.read(record.value)
                value = f"{dotted(soa.primary)} {dotted(soa.mail)} (\n" + "".join(f"\t\t\t\t{n:<11}; {text}\n" for n, text in (
                    (soa.serial, "serial"), *((n, f"{text} ({spoken(n)})") for n, text in (
                        (soa.refresh, "refresh"), (soa.retry, "retry"), (soa.expire, "expire"), (soa.minimum, "minimum"))))) + "\t\t\t\t)"
            return tabbed((dotted(record.name), 24), (ttl, 24), ("IN", 32), (record.type, 32), (value, 0))
        cells = [dotted(record.name), *([ttl] if q.on["ttlid"] else []), *(["IN"] if q.on["class"] else []), record.type]
        return tabbed(*((cell, 24 + 8 * n) for n, cell in enumerate(cells)), (value, 0))

    def _dig_one(self, q: _Question, args: "list[str]", first: bool) -> str:
        t, on, type = self.t, q.on, q.type or "A"
        name = clean(q.name)
        head = ["", f"; <<>> DiG {VERSION} <<>> {' '.join(args)}", *(["; (1 server found)"] if q.server else []), ";; global options: +cmd"]
        try:
            places = [self._find(q.server)] if q.server else self._servers()
        except SpectreError:
            raise t.plain(f"dig: couldn't get address for '{q.server}': not found", 10) from None
        label = q.server or str(places[0])
        if on["search"] and "." not in q.name and self.d.resolver.domain:
            name = f"{name}.{self.d.resolver.domain}"
        if type == "AXFR":
            return self._dig_zone(q, name, places[0], label, head if first else [""])
        if on["trace"]:
            return self._dig_trace(q, name, type, places[0], head)
        trouble: "list[str]" = []
        tcp, notes = on["tcp"] or type == "ANY", []
        began = self.d.clock.now
        for turn in range(q.tries):
            place = places[turn % len(places)]
            began = self.d.clock.now
            reply = self.ask(place, name, type, recurse=on["recurse"], tcp=tcp, edns=q.size if on["edns"] else 0, cookie=on["cookie"], wait=q.wait,
                             again=False, source=q.source)
            if reply.message and reply.message.truncated and not tcp and not on["ignore"]:
                notes, tcp = [";; Truncated, retrying in TCP mode."], True
                reply = self.ask(place, name, type, recurse=on["recurse"], tcp=True, edns=q.size if on["edns"] else 0, cookie=on["cookie"], wait=q.wait)
            if reply.message:
                break
            if tcp:
                trouble.append(f";; Connection to {place}#53({label if q.server else place}) for {name or '.'} failed: {reply.why}.")
            else:
                trouble.append(f";; communications error to {place}#53: {reply.why}" if reply.why != "network unreachable" else
                               f";; UDP setup with {place}#53({place}) for {name or '.'} failed: network unreachable.")
        message = reply.message
        if message is None:
            t.status = 9
            return "\n".join([*trouble, *(head if first and on["cmd"] else []), ";; no servers could be reached", ""])
        out = [*trouble, *notes]
        if on["short"]:
            return "\n".join([*out, *(r.text for r in message.answers)])
        if first and on["cmd"]:
            out += head
        sections = (("ANSWER", message.answers, "answer"), ("AUTHORITY", message.authority, "authority"), ("ADDITIONAL", message.additional, "additional"))
        if on["comments"]:
            flags = "qr" + " aa" * message.authoritative + " tc" * message.truncated + " rd" * message.recurse + " ra" * message.available
            out += [";; Got answer:", f";; ->>HEADER<<- opcode: QUERY, status: {CODES.get(message.rcode, f'RESERVED{message.rcode}')}, id: {message.ident}",
                    f";; flags: {flags}; QUERY: 1, ANSWER: {len(message.answers)}, AUTHORITY: {len(message.authority)}, "
                    f"ADDITIONAL: {len(message.additional) + bool(message.edns)}"]
            if message.recurse and not message.available:
                out.append(";; WARNING: recursion requested but not available")
            out.append("")
            if message.edns:
                out += [";; OPT PSEUDOSECTION:", f"; EDNS: version: 0, flags:; udp: {message.edns}"]
                if len(message.cookie) > 8:
                    out.append(f"; COOKIE: {message.cookie.hex()} (good)")
        if on["question"]:
            out += [";; QUESTION SECTION:"] * on["comments"] + [";" + tabbed((dotted(name), 24), ("", 32), ("IN", 40), (message.question.type, 0))] + [""] * on["comments"]
        for title, records, switch in sections:
            if records and on[switch]:
                out += [f";; {title} SECTION:"] * on["comments"] + [self._row(q, r) for r in records] + [""] * on["comments"]
        if on["stats"]:
            out += [*self._stats(began, place, q.server or str(place), reply.tcp), f";; MSG SIZE  rcvd: {reply.size}", ""]
        return "\n".join(out)

    def _stats(self, began: float, place: IP, label: str, tcp: bool) -> "list[str]":
        return [f";; Query time: {round((self.d.clock.now - began) * 1000)} msec", f";; SERVER: {place}#53({label}) ({'TCP' if tcp else 'UDP'})",
                f";; WHEN: {self.d.wall.date():%a %b %d %H:%M:%S} UTC {self.d.wall.date():%Y}"]

    def _dig_zone(self, q: _Question, name: str, place: IP, label: str, head: "list[str]") -> str:
        began = self.d.clock.now
        records, why, messages, size, _ = self._wait(lambda done: ZoneFetch(self.d, name, place, done, src=to_any(q.source) if q.source else None, cookie=b"spectre!"))
        if why and why not in ("connection refused", "timed out", "network unreachable", "host unreachable"):
            return "\n".join([*(head if q.on["cmd"] else []), "; Transfer failed."])
        if why:
            self.t.status = 9
            return f";; Connection to {place}#53({label}) for {name or '.'} failed: {why}.\n;; no servers could be reached"
        rows = [r.text if q.on["short"] else self._row(q, r) for r in records]
        return "\n".join([*(head if q.on["cmd"] else []), *rows, *([*self._stats(began, place, label, True),
                         f";; XFR size: {len(records)} records (messages {messages}, bytes {size})", ""] if q.on["stats"] else [])])

    def _dig_trace(self, q: _Question, name: str, type: str, place: IP, head: "list[str]") -> str:
        """From the root servers down, one step after the other."""
        out = list(head)
        asked, recurse, label, cut, now = "", True, str(place), None, "NS"
        for _ in range(20):
            began = self.d.clock.now
            reply = self.ask(place, asked, now, recurse=recurse, edns=q.size, wait=q.wait)
            message = reply.message
            if message is None:
                self.t.status = 9
                return "\n".join([*out, f";; communications error to {place}#53: {reply.why}", ";; no servers could be reached"])
            rows = [*message.answers, *(r for r in message.authority if r.type in ("NS", "SOA"))]
            out += [*(self._row(q, r) for r in rows), f";; Received {reply.size} bytes from {place}#53({label}) in {round((self.d.clock.now - began) * 1000)} ms", ""]
            lower = [r for r in rows if r.type == "NS" and below(name, r.name) and (cut is None or r.name != cut and below(r.name, cut))]
            if not lower or cut is not None and message.answers:
                break
            cut, recurse, asked, now = lower[0].name, False, name, type
            glue = {r.name: r.value for r in message.additional if r.type == "A"}
            for host in (r.value for r in lower if r.name == cut):
                try:
                    place, label = to_any(glue[host]) if host in glue else self.d.resolve(host), host
                    break
                except SpectreError:
                    out.append(f"couldn't get address for '{host}': not found")
            else:
                return "\n".join([*out, f"dig: couldn't get address for '{lower[0].value}': no more"])
        return "\n".join(out)

    # --- host ------------------------------------------------------------------------------------------------------------------
    def host(self, args: "list[str]") -> str:
        types: "list[str]" = []
        rest, loud, queue, edns, recurse, tcp, wait = [], False, list(args), 0, True, False, 5.0
        while queue:
            word = queue.pop(0)
            if word in ("-t", "-W", "-R", "-c", "-N") and queue:
                value = queue.pop(0)
                if word == "-t":
                    if value.upper() not in QUESTIONS:
                        raise self.t.plain(f"host: invalid type: {value}", 1)
                    types = [value.upper()]
                elif word == "-W" and value.isdigit():
                    wait = float(value)
            elif word == "-l":
                types = ["AXFR"]
            elif word == "-a":
                types, loud = ["ANY"], True
            elif word.startswith("-"):
                loud, tcp, recurse = loud or "v" in word or "d" in word, tcp or "T" in word, recurse and "r" not in word
            else:
                rest.append(word)
        if not 1 <= len(rest) <= 2:
            raise self.t.plain("Usage: host [-aCdilrTvVw] [-c class] [-N ndots] [-t type] [-W time]\n            [-R number] [-m flag] [-p port] hostname [server]", 1)
        name = clean(rest[0])
        if is_any(rest[0]) and types != ["AXFR"]:
            name, types = reverse_name(rest[0]), types or ["PTR"]
        names = [f"{name}.{self.d.resolver.domain}", name] if "." not in name and self.d.resolver.domain and not rest[0].endswith(".") else [name]
        out = [f'Trying "{names[0]}"'] * loud
        try:
            place = self._find(rest[1]) if rest[1:] else self._servers()[0]
        except SpectreError:
            raise self.t.plain(f"host: couldn't get address for '{rest[1]}': not found", 1) from None
        if rest[1:]:
            out += ["Using domain server:", f"Name: {rest[1]}", f"Address: {place}#53", "Aliases: ", ""]
        if types == ["AXFR"]:
            records, why, *_ = self._wait(lambda done: ZoneFetch(self.d, name, place, done, edns=False))
            if why:
                self.t.status = 1
                return "\n".join([*out, f"Host {name} not found: {[k for k, v in CODES.items() if v == why][0]}({why})\n; Transfer failed." if why in CODES.values()
                                  else f";; Connection to {place}#53({place}) for {name} failed: {why}.\n;; no servers could be reached"])
            return "\n".join([*out, *(self._said(r) for r in records if r.type in ("A", "AAAA", "NS", "PTR"))])
        plain, wanted = not types, types or ["A", "AAAA", "MX"]
        found_any = False
        for number, type in enumerate(wanted):
            for turn, candidate in enumerate(names):
                if loud and (number or turn):
                    out.append(f'Trying "{candidate}"')
                began, reply = self.d.clock.now, self.ask(place, candidate, type, recurse=recurse, tcp=tcp or type == "ANY", wait=wait)
                if reply.message is None and reply.why == "timed out":
                    out.append(f";; communications error to {place}#53: {reply.why}")
                    reply = self.ask(place, candidate, type, recurse=recurse, tcp=tcp or type == "ANY", wait=wait)
                message = reply.message
                if message is None:
                    self.t.status = 1
                    return "\n".join([*out, f";; communications error to {place}#53: {reply.why}", ";; no servers could be reached"])
                if message.rcode == NXDOMAIN and turn < len(names) - 1:
                    continue
                name, names = candidate, [candidate]
                break
            if message.rcode:
                self.t.status = 1
                out.append(f"Host {name}{'.' * is_any(rest[0])} not found: {message.rcode}({CODES.get(message.rcode, message.rcode)})")
                if loud:
                    out.append(f"Received {reply.size} bytes from {place}#53 in {round((self.d.clock.now - began) * 1000)} ms")
                return "\n".join(out)
            if loud:
                out += [self._whole(message), f"Received {reply.size} bytes from {place}#53 in {round((self.d.clock.now - began) * 1000)} ms"]
                found_any = True
                continue
            rows = [r for r in message.answers if number == 0 or r.type == type]
            out += [self._said(r) for r in rows]
            found_any = found_any or bool(rows)
            if number == 0 and plain and message.answers and message.answers[0].type == "CNAME":  # the rest is asked about what it really is
                name = message.answers[-1].name if message.answers[-1].type != "CNAME" else message.answers[-1].value
                names = [name]
        if not found_any:
            out.append(f"{name} has no {wanted[0]} record")
        return "\n".join(out)

    def _whole(self, message: DnsMessage) -> str:
        q = _Question()
        flags = "qr" + " aa" * message.authoritative + " rd" * message.recurse + " ra" * message.available
        out = [f";; ->>HEADER<<- opcode: QUERY, status: {CODES.get(message.rcode, message.rcode)}, id: {message.ident}",
               f";; flags: {flags}; QUERY: 1, ANSWER: {len(message.answers)}, AUTHORITY: {len(message.authority)}, ADDITIONAL: {len(message.additional)}",
               "", ";; QUESTION SECTION:", ";" + tabbed((dotted(message.question.name), 24), ("", 32), ("IN", 40), (message.question.type, 0)), ""]
        for title, records in (("ANSWER", message.answers), ("AUTHORITY", message.authority), ("ADDITIONAL", message.additional)):
            if records:
                out += [f";; {title} SECTION:", *(self._row(q, r) for r in records), ""]
        return "\n".join(out)

    @staticmethod
    def _said(r: DnsRecord) -> str:
        verbs = {"A": "has address", "AAAA": "has IPv6 address", "CNAME": "is an alias for", "PTR": "domain name pointer", "MX": "mail is handled by",
                 "NS": "name server", "TXT": "descriptive text"}
        return f"{r.name} {verbs.get(r.type, f'has {r.type} record')} {r.text}"

    # --- nslookup ----------------------------------------------------------------------------------------------------------------
    def nslookup(self, args: "list[str]") -> str:
        settings = {"type": "", "server": "", "debug": False, "norec": False, "vc": False, "wait": 2.0 if self.t.windows else 5.0}
        names = []
        for arg in args:
            if arg[:1] in "-/" and len(arg) > 1:
                self._set(settings, arg[1:])
            else:
                names.append(arg)
        if len(names) > 2:
            raise self.t.plain("use: nslookup [-type=TYPE] NAME [SERVER]")
        if not names or names == ["-"] or names[0] == "-":
            settings["server"] = names[1] if names[1:] else ""
            return self._talk(settings)
        settings["server"] = names[1] if names[1:] else ""
        return self._look(names[0], settings)

    def _set(self, settings: "dict[str, Any]", word: str) -> None:
        name, _, value = word.partition("=")
        name = name.lower()
        if name in ("type", "query", "q", "querytype", "ty"):
            if value.upper() not in QUESTIONS:
                raise self.t.plain(f"unknown query type: {value}")
            settings["type"] = value.upper()
        elif name in ("debug", "nodebug", "d2"):
            settings["debug"] = name != "nodebug"
        elif name in ("norecurse", "norec", "recurse", "rec"):
            settings["norec"] = name.startswith("no")
        elif name in ("vc", "novc"):
            settings["vc"] = name == "vc"
        elif name == "timeout" and value.isdigit():
            settings["wait"] = float(value)
        elif name not in ("retry", "class", "cl", "port", "domain", "srchlist", "search", "nosearch", "defname", "nodefname", "all", "ndots", "fail", "nofail"):
            raise self.t.plain(f"*** Invalid option: {word}")

    def _talk(self, settings: "dict[str, Any]") -> str:
        """Without a name, it goes on asking for one."""
        def answer(line: str) -> str:
            words = line.split()
            if words[:1] in (["exit"], ["quit"]):
                return ""
            out = ""
            try:
                if words[:1] == ["set"] and words[1:]:
                    for word in words[1:]:
                        if word == "all":
                            out = f"Default server: {settings['server'] or self._servers()[0]}\nAddress: {settings['server'] or self._servers()[0]}#53\n\n" \
                                  f"Set options:\n  {'' if settings['vc'] else 'no'}vc\t\t\t{'' if settings['debug'] else 'no'}debug\n  querytype = {settings['type'] or 'A'}"
                        else:
                            self._set(settings, word)
                elif words[:1] in (["server"], ["lserver"]):
                    place = self._find(words[1]) if words[1:] else self._servers()[0]
                    settings["server"] = str(place)
                    out = f"Default server: {words[1] if words[1:] else place}\nAddress: {place}#53" if not self.t.windows else \
                        f"Default Server:  {self._called(place)}\nAddress:  {place}\n"
                elif words:
                    out = self._look(words[0], {**settings, "server": words[1] if words[1:] else settings["server"]})
            except (TerminalError, SpectreError) as exc:
                out = exc.message
            self.t._ask("> ", answer)
            return out
        self.t._ask("> ", answer)
        if self.t.windows:
            place = self._servers()[0]
            return f"Default Server:  {self._called(place)}\nAddress:  {place}\n"
        return ""

    def _called(self, place: IP) -> str:
        """The name of the server, or what Windows says when it has none."""
        reply = self.ask(place, reverse_name(place), "PTR", wait=2.0)
        found = [r.value for r in reply.message.answers if r.type == "PTR"] if reply.message else []
        return found[0] if found else "UnKnown"

    def _look(self, name: str, settings: "dict[str, Any]") -> str:
        windows, t = self.t.windows, self.t
        if windows and not settings["server"] and not self.d.resolver.in_use:
            return "*** Default servers are not available"
        try:
            places = [self._find(settings["server"])] if settings["server"] else self._servers()
        except SpectreError:
            raise t.plain(f"nslookup: couldn't get address for '{settings['server']}': not found", 1) from None
        place = places[0]
        type = settings["type"]
        reverse = is_any(name)
        if windows:
            head = f"Server:  {self._called(place)}\nAddress:  {place}\n"
        else:
            head = f"Server:\t\t{settings['server'] or place}\nAddress:\t{place}#53\n"
        asked = reverse_name(name) if reverse else clean(name)
        names = [f"{asked}.{self.d.resolver.domain}", asked] if "." not in asked and self.d.resolver.domain and not name.endswith(".") else [asked]
        kinds = ["PTR"] if reverse else [type] if type else ["A", "AAAA"]
        answers: "list[DnsMessage]" = []
        debug: "list[str]" = []
        for number, kind in enumerate(kinds):
            for candidate in names:
                trouble = ""
                for turn in range(3):
                    at = places[turn % len(places)]
                    reply = self.ask(at, candidate, kind, wait=settings["wait"], recurse=not settings["norec"], tcp=settings["vc"] or kind == "ANY")
                    if reply.message:
                        break
                    trouble += f";; communications error to {at}#53: {reply.why}\n"
                message = reply.message
                if message is None:
                    t.status = 1
                    return ("DNS request timed out.\n    timeout was 2 seconds.\n*** Request to UnKnown timed-out" if windows
                            else trouble + ";; no servers could be reached\n")
                place = at
                if settings["debug"] and not windows:
                    debug.append(self._debug(message).rstrip("\n"))
                if message.rcode != NXDOMAIN:
                    asked, names = candidate, [candidate]
                    break
            if message.rcode and number == 0:
                t.status = 1
                code = CODES.get(message.rcode, str(message.rcode))
                if windows:
                    return f"{head}\n*** UnKnown can't find {name}: " + {"NXDOMAIN": "Non-existent domain", "SERVFAIL": "Server failed", "REFUSED": "Query refused"}.get(code, code)
                return (f"{head}\n" if not reverse else "") + "".join(d + "\n" for d in debug) + f"** server can't find {asked if reverse else name}: {code}\n"
            if message.rcode == NOERROR:
                answers.append(message)
                if message.answers and message.answers[0].type == "CNAME":
                    last = message.answers[-1]
                    names = [last.value if last.type == "CNAME" else last.name]
        return self._windows_says(head, answers, name, asked, type, reverse) if windows else self._linux_says(head, debug, answers, asked, type, reverse)

    def _linux_says(self, head: str, debug: "list[str]", answers: "list[DnsMessage]", asked: str, type: str, reverse: bool) -> str:
        first = answers[0]
        out = [] if reverse else [head]
        far = not first.authoritative
        told = not far or reverse
        seen = False
        for n, message in enumerate(answers):
            out += debug[n:n + 1]
            if not told:
                out.append("Non-authoritative answer:")
                told = True
            records = message.answers if n == 0 else [r for r in message.answers if r.type == "AAAA"]
            out += [self._entry(r) for r in records]
            seen = seen or bool(records)
        if not seen:
            out.append(f"*** Can't find {asked}: No answer")
        if far and (type or reverse):
            out += ["", "Authoritative answers can be found from:"]
            out += [f"{r.name}\t{'has AAAA address' if r.type == 'AAAA' else 'internet address ='} {r.value}" if r.type in ("A", "AAAA") else self._entry(r)
                    for r in (*first.authority, *first.additional)]
        return "\n".join(out) + "\n"

    @staticmethod
    def _entry(r: DnsRecord) -> str:
        if r.type in ("A", "AAAA"):
            return f"Name:\t{r.name}\nAddress: {r.value}"
        if r.type == "SOA":
            soa = Soa.read(r.value)
            return (f"{r.name}\n\torigin = {soa.primary}\n\tmail addr = {soa.mail}\n\tserial = {soa.serial}\n\trefresh = {soa.refresh}\n\tretry = {soa.retry}\n"
                    f"\texpire = {soa.expire}\n\tminimum = {soa.minimum}")
        label = {"PTR": "name", "CNAME": "canonical name", "MX": "mail exchanger", "TXT": "text", "NS": "nameserver", "SRV": "service",
                 "CAA": "rdata_257"}.get(r.type, r.type)
        return f"{r.name}\t{label} = {r.text}"

    def _debug(self, message: DnsMessage) -> str:
        out = ["------------", "    QUESTIONS:", f"\t{message.question.name}, type = {message.question.type}, class = IN"]
        for title, records in (("ANSWERS", message.answers), ("AUTHORITY RECORDS", message.authority), ("ADDITIONAL RECORDS", message.additional)):
            out.append(f"    {title}:")
            for r in records:
                text = self._entry(r)
                inner = f"internet address = {r.value}" if r.type == "A" else f"has AAAA address {r.value}" if r.type == "AAAA" else text.split("\n\t" if r.type == "SOA" else "\t", 1)[1]
                out += [f"    ->  {r.name}", f"\t{inner}", f"\tttl = {r.ttl}"]
        return "\n".join([*out, "------------"]) + "\n"

    def _windows_says(self, head: str, answers: "list[DnsMessage]", name: str, asked: str, type: str, reverse: bool) -> str:
        first = answers[0]
        out = [head]
        if not first.authoritative:
            out.append("Non-authoritative answer:")
        records = [*first.answers, *(r for m in answers[1:] for r in m.answers if r.type == "AAAA")]
        if reverse:
            out += [f"Name:    {r.value}\nAddress:  {name}" for r in records if r.type == "PTR"]
        elif not type or type in ("A", "AAAA"):
            addresses = [r for r in records if r.type in ("A", "AAAA")]
            addresses.sort(key=lambda r: r.type != "AAAA")
            aliases = [r.name for r in records if r.type == "CNAME"]
            if addresses:
                out.append(f"Name:    {addresses[0].name}\nAddress{'es' if len(addresses) > 1 else ''}:  " + "\n          ".join(r.value for r in addresses)
                           + ("\nAliases:  " + "\n          ".join(aliases) if aliases else ""))
            else:
                out.append(f"Name:    {asked}")
        else:
            for r in (*records, *(first.authority if not records else ())):
                words = r.value.split()
                if r.type == "SOA":
                    soa = Soa.read(r.value)
                    out.append(f"{r.name}\n        primary name server = {soa.primary}\n        responsible mail addr = {soa.mail}\n        serial  = {soa.serial}\n"
                               + "\n".join(f"        {label} = {n} ({spoken(n).replace('minute', 'min').replace('second', 'sec')})" for label, n in (
                                   ("refresh", soa.refresh), ("retry  ", soa.retry), ("expire ", soa.expire), ("default TTL", soa.minimum))))
                elif r.type == "MX":
                    out.append(f"{r.name}\tMX preference = {words[0]}, mail exchanger = {words[1]}")
                elif r.type == "SRV":
                    out.append(f"{r.name}\tSRV service location:\n          priority       = {words[0]}\n          weight         = {words[1]}\n"
                               f"          port           = {words[2]}\n          svr hostname   = {words[3]}")
                elif r.type == "TXT":
                    out.append(f"{r.name}\ttext =\n\n\t{r.text}")
                elif r.type in ("A", "AAAA"):
                    out.append(f"{r.name}\t{'AAAA IPv6' if r.type == 'AAAA' else 'internet'} address = {r.value}")
                else:
                    out.append(f"{r.name}\t{ {'PTR': 'name', 'CNAME': 'canonical name', 'NS': 'nameserver'}.get(r.type, r.type)} = {r.value}")
            if records:
                out += [f"{r.name}\t{'AAAA IPv6' if r.type == 'AAAA' else 'internet'} address = {r.value}" for r in first.additional]
        return "\n".join(out)

    # --- looking after a server -----------------------------------------------------------------------------------------------------
    def rndc(self, args: "list[str]") -> str:
        words = [a for a in args if not a.startswith("-")] if not any(a in ("-s", "-p", "-k", "-c") for a in args) else []
        queue = list(args)
        while queue and not words:
            if queue[0] in ("-s", "-p", "-k", "-c"):
                if queue[0] == "-s" and queue[1:2] not in (["127.0.0.1"], ["localhost"]):
                    raise self.t.plain(f"rndc: connect failed: {(queue[1:2] or ['?'])[0]}#953: connection refused", 1)
                queue = queue[2:]
            elif queue[0].startswith("-"):
                queue = queue[1:]
            else:
                words = queue
        if not words:
            raise self.t.plain("Usage: rndc [-b address] [-c config] [-s server] [-p port]\n\t[-k key-file ] [-y key] [-r] [-V] [-4 | -6] command\n\n"
                               "command is one of the following: status, reload [zone], reconfig, querylog [on|off], flush, flushname name,\n"
                               "flushtree name, refresh zone, retransfer zone, notify zone, zonestatus zone, dumpdb [-cache], stats, stop", 1)
        if not self.t.account.almighty and "bind" not in self.t.account.groups and not self.t.mac:
            raise self.t.plain("rndc: error: none:0: open: /etc/bind/rndc.key: permission denied\nrndc: could not load rndc configuration", 1)
        text, worked = self.d.system.names.control(words)
        if not worked:
            self.t.status = 1
        return text

    def _reader(self, folder: str = "") -> "Callable[[str], str | None]":
        def read(path: str) -> "str | None":
            try:
                return self.t.disk.read(posixpath.join(folder, path))
            except SpectreError as exc:
                if "ermission" in exc.message:
                    raise ServiceError("permission denied") from None
                return None
        return read

    def checkconf(self, args: "list[str]") -> str:
        names = [a for a in args if not a.startswith("-")]
        bind = self.d.system.names
        main = names[0] if names else bind.main
        try:
            conf = read_named_conf(self._reader(), main)
            folder = conf.options.get("directory", bind.cache)
            if folder and not self.t.disk.is_folder(folder):
                where = next((e.where for s in conf.tree if s.name == "options" for e in s.block or [] if e.name == "directory"), main)
                raise NamedConfError("file not found", lines=[f"{where}: change directory to '{folder}' failed: file not found", "", f"{where}: parsing failed: file not found"])
            if "-p" in args:
                return show_conf(conf.tree)
            out = []
            if "-z" in args:
                for entry in conf.zones:
                    if entry.kind == "primary":
                        text, fine = self._checked(entry.name, entry.file, self._reader(folder), True)
                        out.append(text if fine else f"{text}\n_default/{entry.name}/IN: {text.splitlines()[-2].rsplit(': ', 1)[-1]}")
                        if not fine:
                            self.t.status = 1
            return "\n".join(out)
        except NamedConfError as exc:
            self.t.status = 1
            return "\n".join(exc.lines)
        except ServiceError as exc:
            self.t.status = 1
            return f"open: {main}: {exc.message}"

    def _checked(self, name: str, file: str, read: "Callable[[str], str | None]", strict: bool = False, mode: str = "local-sibling") -> "tuple[str, bool]":
        label = f"zone {clean(name) or '.'}/IN"
        try:
            text = read(file)
        except ServiceError as exc:
            return f"{label}: loading from master file {file} failed: {exc.message}\n{label}: not loaded due to errors.", False
        if text is None:
            return f"{label}: loading from master file {file} failed: file not found\n{label}: not loaded due to errors.", False
        zone = Zone(name)
        try:
            zone.records, notes = read_zone(text, name, file, read)
            notes += check_zone(zone, file, strict, self._outside if mode.startswith("full") else None, not mode.endswith("sibling"))
        except ZoneFileError as exc:
            return "\n".join(exc.lines), False
        self._zone = zone
        return "\n".join([*notes, f"{label}: loaded serial {zone.serial}"]), True

    def _outside(self, name: str) -> "tuple[list[str], str]":
        """The addresses of a computer and its real name, as this computer finds them."""
        resolver = self.d.resolver
        known = [str(table[name]) for table in (resolver.hosts, resolver.hosts6) if name in table]
        if known:
            return known, name
        found, real = [], name
        for type in ("A", "AAAA"):
            for record in self.d.query(name, type):
                if record.type == type:
                    found.append(record.value)
                elif record.type == "CNAME" and record.name == real:
                    real = record.value
        if not found:
            raise NameNotFoundError(f"{name} has no address", name=name)
        return found, real

    def checkzone(self, args: "list[str]") -> str:
        mode = "full"
        if "-i" in args[:-1]:
            at = args.index("-i")
            mode, args = args[at + 1], args[:at] + args[at + 2:]
            if mode == "none":
                raise self.t.plain("-i none is not simulated", 1)
            if mode not in ("full", "full-sibling", "local", "local-sibling"):
                raise self.t.plain(f"invalid argument to -i: {mode}", 1)
        names = [a for a in args if not a.startswith("-")]
        if len(names) != 2:
            raise self.t.plain("usage: named-checkzone [-D] [-q] [-i full|local] ZONE FILE", 1)
        text, fine = self._checked(names[0], names[1], self._reader(), mode=mode)
        if not fine:
            self.t.status = 1
            return "" if "-q" in args else text
        if "-D" in args:
            text += "\n" + "\n".join(tabbed((dotted(r.name), 40), (f"      {r.ttl} IN {r.type}", 64), (r.text, 0)) for r in self._zone.records)
        return "" if "-q" in args else f"{text}\nOK"


__all__ = ["LookupCommands", "tabbed"]
