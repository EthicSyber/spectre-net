"""Zones: the part of the names that one DNS server knows everything about, and the files that they are written in."""
from __future__ import annotations

import re
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any, Callable, Iterable

from ..addresses import is_any, to_any, to_network, to_network6
from ..errors import ConfigurationError, DnsError, NameNotFoundError, SpectreError
from ..packets.dns import NOERROR, NXDOMAIN, TYPES, DnsRecord, dotted

if TYPE_CHECKING:
    from .dns import DnsServer

UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
REFRESH, RETRY, EXPIRE, MINIMUM = 3600, 900, 604800, 300
ALONE = ("CNAME", "SOA")  # a name can have one of these
UNUSUAL = {"DS", "DNSKEY", "RRSIG", "NSEC", "NSEC3", "NSEC3PARAM", "CDS", "CDNSKEY", "TLSA", "SSHFP", "NAPTR", "HINFO", "RP", "LOC", "SPF",
           "DNAME", "SVCB", "HTTPS", "URI", "CERT", "AFSDB", "APL", "OPENPGPKEY", "SMIMEA"}  # real, but not simulated


def clean(name: str) -> str:
    return name.strip().rstrip(".").lower()


def below(name: str, zone: str) -> bool:
    """Whether a name is in a zone, or is the zone itself."""
    return not zone or name == zone or name.endswith("." + zone)


def parents(name: str) -> "list[str]":
    """The name, and everything above it: a.b.c, b.c, c and the root."""
    labels = name.split(".") if name else []
    return [".".join(labels[n:]) for n in range(len(labels) + 1)]


def order(name: str) -> "tuple[str, ...]":
    """To sort names the way zones do: by their last part first."""
    return tuple(reversed(name.split("."))) if name else ()


def seconds(text: str) -> int:
    """A time as zone files write it: 3600, 1h or 1h30m."""
    if text.isdigit():
        return int(text)
    if not re.fullmatch(r"(?:\d+[smhdw])+", text, re.I):
        raise ValueError(text)
    return sum(int(number) * UNITS[unit.lower()] for number, unit in re.findall(r"(\d+)([a-z])", text, re.I))


def spoken(value: int) -> str:
    """3600 as "1 hour"."""
    out = []
    for name, size in (("week", 604800), ("day", 86400), ("hour", 3600), ("minute", 60), ("second", 1)):
        count, value = divmod(value, size)
        if count:
            out.append(f"{count} {name}" + "s" * (count != 1))
    return " ".join(out) or "0 seconds"


def reverse_zone(network: str) -> str:
    """The zone with the names of a network's addresses: 0.0.10.in-addr.arpa for 10.0.0.0/24."""
    net = to_network6(network) if ":" in network else to_network(network)
    if net.version == 4:
        return ".".join([*reversed(str(net.network_address).split(".")[:max(net.prefixlen // 8, 1)]), "in-addr", "arpa"])
    return ".".join([*reversed(net.network_address.exploded.replace(":", "")[:max(net.prefixlen // 4, 1)]), "ip6", "arpa"])


@dataclass
class Soa:
    """The first record of a zone: who looks after it, and how often copies should be renewed."""

    primary: str
    mail: str
    serial: int = 1
    refresh: int = REFRESH
    retry: int = RETRY
    expire: int = EXPIRE
    minimum: int = MINIMUM  # how long others remember that a name does not exist

    @classmethod
    def read(cls, value: str) -> "Soa":
        words = value.split()
        return cls(words[0], words[1], *map(int, words[2:7]))

    @property
    def value(self) -> str:
        return f"{self.primary} {self.mail} {self.serial} {self.refresh} {self.retry} {self.expire} {self.minimum}"


@dataclass
class Found:
    """What a zone has to say about a name."""

    rcode: int = NOERROR
    answers: "list[DnsRecord]" = field(default_factory=list)
    away: "list[DnsRecord]" = field(default_factory=list)  # others look after this name: their NS records


def newer(one: int, other: int) -> bool:
    """Whether a serial number comes after another one. They go round (RFC 1982)."""
    return one != other and (one - other) % 2 ** 32 < 2 ** 31


class Zone:
    """``kind`` is "primary" (this is where it is changed), "secondary" (a copy from ``primaries``), "hint" (where the root
    servers are) or "forward" (others are asked about it)."""

    def __init__(self, name: str, kind: str = "primary", *, file: str = "", primaries: "Iterable[str]" = (),
                 forwarders: "Iterable[str]" = (), also_notify: "Iterable[str]" = (), allow_transfer: "tuple[str, ...] | None" = None,
                 allow_query: "tuple[str, ...] | None" = None, notify: "bool | None" = None, forward_only: bool = False) -> None:
        self.name, self.kind, self.file = clean(name), kind, file
        self.primaries, self.forwarders = [str(to_any(s)) for s in primaries], [str(to_any(s)) for s in forwarders]
        self.also_notify = [str(to_any(s)) for s in also_notify]
        self.allow_transfer, self.allow_query, self.notify, self.forward_only = allow_transfer, allow_query, notify, forward_only
        self.server: "DnsServer | None" = None
        self.loaded = kind == "primary"
        self.changed = 0.0  # when it was loaded last
        self.refreshed: float = 0.0  # when the primary said last that the copy is good
        self.next_look: float = 0.0
        self.automatic = False  # one of the empty ones that BIND makes up
        self._names: "dict[str, dict[str, list[DnsRecord]]]" = {}
        self._above: "dict[str, int]" = {}  # names that exist because there is something below them

    def __repr__(self) -> str:
        return f"<Zone {self.name or '.'} ({self.kind}, {len(self.records)} records)>"

    @property
    def title(self) -> str:
        return self.name or "."

    # --- what is in it ---------------------------------------------------------------------
    @property
    def records(self) -> "list[DnsRecord]":
        """Everything in it, in the order that zones are sent in."""
        rank = {"SOA": 0, "NS": 1, "A": 2, "AAAA": 3}
        return [r for name in sorted(self._names, key=order)
                for type in sorted(self._names[name], key=lambda t: rank.get(t, TYPES.get(t, 999) + 9)) for r in self._names[name][type]]

    @records.setter
    def records(self, records: "Iterable[DnsRecord]") -> None:
        self._names, self._above = {}, {}
        for record in records:
            self._keep(record)

    def at(self, name: str, type: str) -> "list[DnsRecord]":
        return self._names.get(name, {}).get(type, [])

    def __len__(self) -> int:
        return sum(len(rows) for types in self._names.values() for rows in types.values())

    def __bool__(self) -> bool:
        return True

    def _keep(self, record: DnsRecord) -> None:
        rows = self._names.setdefault(record.name, {}).setdefault(record.type, [])
        if all(r.value != record.value for r in rows):
            if not rows and len(self._names[record.name]) == 1:
                for name in parents(record.name)[1:]:
                    if not below(name, self.name):
                        break
                    self._above[name] = self._above.get(name, 0) + 1
            rows.append(record)

    @property
    def soa(self) -> "Soa | None":
        rows = self.at(self.name, "SOA")
        return Soa.read(rows[0].value) if rows else None

    @property
    def serial(self) -> int:
        """The number that goes up with every change. Copies are renewed when it does."""
        return self.soa.serial if self.soa else 0

    @serial.setter
    def serial(self, value: int) -> None:
        row, soa = self.at(self.name, "SOA")[0], self.soa
        assert soa
        soa.serial = value
        self._names[self.name]["SOA"] = [replace(row, value=soa.value)]

    def soa_record(self) -> "list[DnsRecord]":
        """What goes with "no": for how long that can be remembered is in it."""
        rows = self.at(self.name, "SOA")
        return [replace(rows[0], ttl=min(rows[0].ttl, self.soa.minimum))] if rows and self.soa else []

    # --- changing it --------------------------------------------------------------------------
    def whole(self, name: str) -> str:
        """A name in this zone: "www", "@" for the zone itself, or with the dot at the end "www.office.test."."""
        name = name.strip().lower()
        if name in ("@", ""):
            return self.name
        if name.endswith("."):
            return name.rstrip(".")
        return name if self.name and below(name, self.name) else f"{name}.{self.name}".rstrip(".")

    def add(self, name: str, value: str, type: str = "A", ttl: int = 3600) -> DnsRecord:
        """Add a record, and tell the copies. ``name`` and names in ``value`` count from the zone: "www", "10 mail" for MX."""
        if self.kind != "primary":
            raise ConfigurationError(f"{self.title} is a copy here. Change it on its primary server", zone=self.title)
        type = "AAAA" if type.upper() == "A" and ":" in value else type.upper()
        if type not in TYPES:
            raise ConfigurationError(f"DNS record type {type!r} is not supported")
        words = value.split()
        if type in ("NS", "CNAME", "PTR"):
            value = self._far(value)
        elif type in ("MX", "SRV") and words:
            value = " ".join([*words[:-1], self._far(words[-1])])
        elif type in ("A", "AAAA"):
            value = str(to_any(value))
        record = DnsRecord(self.whole(name), type, value, ttl)
        if not below(record.name, self.name):
            raise ConfigurationError(f"{record.name} is not in the zone {self.title}")
        record.encode()  # fail now rather than when someone asks
        here = self._names.get(record.name, {})
        if here and ("CNAME" in here or type == "CNAME") and self.at(record.name, type) != [record]:
            raise ConfigurationError(f"{record.name}: a CNAME cannot share a name with other records")
        self._keep(record)
        self.touched()
        return record

    def _far(self, name: str) -> str:
        """A name that something points at: whole when it ends in a dot, or when it has dots and is not in this zone."""
        return clean(name) if "." in name.rstrip(".") and not name.endswith(".") and name != "@" else self.whole(name)

    def remove(self, name: str, type: "str | None" = None, value: "str | None" = None) -> None:
        name = self.whole(name)
        gone = [r for r in self.records if r.name == name and r.type != "SOA" and type in (None, r.type) and value in (None, r.value)]
        if gone:
            self.records = [r for r in self.records if r not in gone]
            self.touched()

    def touched(self) -> None:
        """Something changed: count the serial number up, and tell the copies."""
        if self.soa:
            self.serial = self.serial % (2 ** 32 - 1) + 1
        if self.server:
            self.server.zone_changed(self)

    # --- asking it ------------------------------------------------------------------------------
    def find(self, name: str, type: str) -> Found:
        """What to answer. Aliases are followed for as long as they stay in this zone."""
        out, seen = Found(), set()
        while name not in seen:
            seen.add(name)
            for above in reversed(parents(name)):  # from the top down: where does somebody else take over?
                if above != self.name and below(above, self.name) and self.at(above, "NS"):
                    out.away = list(self.at(above, "NS"))
                    return out
            types = self._names.get(name)
            if types is None:
                if name in self._above:
                    return out  # nothing here, but there is something below it
                wild = self._wildcard(name)
                if wild is None:
                    out.rcode = NXDOMAIN
                    return out
                types = {t: [replace(r, name=name) for r in rows] for t, rows in self._names[wild].items()}
            if type == "ANY":
                out.answers += [r for rows in types.values() for r in rows]
                return out
            if type in types:
                out.answers += types[type]
                return out
            if "CNAME" not in types:
                return out
            out.answers += types["CNAME"]
            name = types["CNAME"][0].value
            if not below(name, self.name):
                return out
        return out

    def _wildcard(self, name: str) -> "str | None":
        """The *.something that stands for a name, which is the one right below the closest name that exists."""
        for above in parents(name)[1:]:
            if not below(above, self.name):
                return None
            star = f"*.{above}" if above else "*"
            if star in self._names:
                return star
            if above in self._names or above in self._above:
                return None
        return None

    def glue(self, records: "Iterable[DnsRecord]") -> "list[DnsRecord]":
        """The addresses of the computers that some records point at, if this zone knows them."""
        names = dict.fromkeys(r.value.split()[-1] for r in records if r.type in ("NS", "MX", "SRV") and r.value)
        return [r for name in names for type in ("A", "AAAA") for r in self.at(name, type)]


# --- zone files ---------------------------------------------------------------------------------------------
class ZoneFileError(ConfigurationError):
    """A zone file cannot be used. ``lines`` says what is wrong with it, as named-checkzone does."""

    code = "config.zone"

    def __init__(self, message: str = "", *, lines: "Iterable[str]" = (), **details: Any) -> None:
        super().__init__(message, **details)
        self.lines = list(lines) or [self.message]


@dataclass
class _Word:
    text: str
    line: int
    quoted: bool = False


def _lines(text: str) -> "Iterable[tuple[int, bool, list[_Word]]]":
    """The lines of a file, with what is in ( ) on one line: number, whether it starts with a space, and the words."""
    words: "list[_Word]" = []
    deep, number, began, indented = 0, 1, 1, False
    i, fresh = 0, True
    while i <= len(text):
        c = text[i] if i < len(text) else ""
        if fresh and c:
            if not deep:
                began, indented = number, c in " \t"
            fresh = False
        if c in ("\n", ""):
            if not deep or not c:
                if words:
                    yield began, indented, words
                words = []
            number, fresh, i = number + 1, True, i + 1
        elif c in " \t\r":
            i += 1
        elif c == ";":
            while i < len(text) and text[i] != "\n":
                i += 1
        elif c in "()":
            deep, i = max(deep + (1 if c == "(" else -1), 0), i + 1
        elif c == '"':
            end = i + 1
            while end < len(text) and text[end] not in '"\n':
                end += 2 if text[end] == "\\" else 1
            words.append(_Word(text[i + 1:end], number, True))
            i = end + 1
        else:
            end = i
            while end < len(text) and text[end] not in ' \t\r\n;()"':
                end += 2 if text[end] == "\\" else 1
            words.append(_Word(text[i:end], number))
            i = end


class _Reader:
    def __init__(self, zone: str, file: str, include: "Callable[[str], str | None]") -> None:
        self.zone, self.file, self.include = zone, file, include
        self.records: "list[DnsRecord]" = []
        self.notes: "list[str]" = []
        self.ttl: "int | None" = None
        self.owner: "str | None" = None
        self.types: "dict[str, dict[str, int]]" = {}

    def fail(self, why: str, *lines: str) -> "ZoneFileError":
        name = self.zone or "."
        return ZoneFileError(why, lines=[*self.notes, *lines, f"zone {name}/IN: loading from master file {self.file} failed: {why}",
                                         f"zone {name}/IN: not loaded due to errors."], zone=name)

    def near(self, line: int, word: str, why: str, file: str) -> "ZoneFileError":
        return self.fail(why, f"dns_rdata_fromtext: {file}:{line}: near {word if word == 'eol' else repr(word)}: {why}")

    def whole(self, name: str, origin: str) -> str:
        if name == "@":
            return origin
        return name[:-1].lower() if name.endswith(".") else f"{name}.{origin}".rstrip(".").lower()

    def read(self, text: str, origin: str, file: str, deep: int = 0) -> None:
        for number, indented, words in _lines(text):
            first = words[0].text.upper()
            if first.startswith("$") and not indented:
                rest = [w.text for w in words[1:]]
                if first == "$TTL" and len(rest) == 1:
                    try:
                        self.ttl = seconds(rest[0])
                    except ValueError:
                        raise self.fail("bad ttl", f"dns_master_load: {file}:{number}: bad ttl") from None
                elif first == "$ORIGIN" and len(rest) == 1:
                    origin = self.whole(rest[0], origin)
                elif first == "$INCLUDE" and rest:
                    inner = self.include(rest[0])
                    if inner is None or deep > 10:
                        raise self.fail("file not found", f"dns_master_load: {file}:{number}: {rest[0]}: file not found")
                    self.read(inner, self.whole(rest[1], origin) if rest[1:] else origin, rest[0], deep + 1)
                elif first == "$GENERATE" and len(rest) >= 4:
                    self._generate(rest, origin, file, number)
                else:
                    raise self.fail("syntax error", f"dns_master_load: {file}:{number}: unknown $ directive '{words[0].text}'" if first not in
                                    ("$TTL", "$ORIGIN", "$INCLUDE", "$GENERATE") else f"dns_master_load: {file}:{number}: unexpected end of line")
                continue
            if not indented:
                self.owner = self.whole(words.pop(0).text, origin)
            elif self.owner is None:
                raise self.fail("no owner", f"{file}:{number}: no current owner name")
            self._record(words, origin, file, number)

    def _generate(self, rest: "list[str]", origin: str, file: str, number: int) -> None:
        """$GENERATE 1-50 pc$ A 10.0.0.$ makes many records out of one line."""
        found = re.fullmatch(r"(\d+)-(\d+)(?:/(\d+))?", rest[0])
        if not found or int(found[2]) - int(found[1]) > 65535:
            raise self.fail("bad range", f"dns_master_load: {file}:{number}: $GENERATE: invalid range '{rest[0]}'")

        def put(text: str, n: int) -> str:
            def one(m: "re.Match[str]") -> str:
                offset, width, base = (m[1].split(",") + ["0", "d"])[:3] if m[1] else ("0", "0", "d")
                return format(n + int(offset or 0), base or "d").rjust(int(width or 0), "0")
            return re.sub(r"\$(?:\{([^}]*)\})?", one, text)
        for n in range(int(found[1]), int(found[2]) + 1, int(found[3] or 1)):
            self.owner = self.whole(put(rest[1], n), origin)
            self._record([_Word(put(w, n), number) for w in rest[2:]], origin, file, number)

    def _record(self, words: "list[_Word]", origin: str, file: str, number: int) -> None:
        ttl, line = None, number
        while words and not words[0].quoted:
            text, line = words[0].text, words[0].line
            if text.upper() in ("IN", "CH", "HS"):
                words.pop(0)
            elif ttl is None and re.fullmatch(r"\d+|(?:\d+[smhdw])+", text, re.I):
                ttl = seconds(words.pop(0).text)
            else:
                break
        if not words:
            raise self.fail("unexpected end of input", f"dns_master_load: {file}:{number}: unexpected end of line")
        type, name = words.pop(0).text.upper(), self.owner
        assert name is not None
        if type in UNUSUAL:
            self.notes.append(f"{file}:{line}: {type} records are not simulated, so this one is left out")
            return
        if type not in TYPES:
            raise self.fail("unknown class/type", f"{file}:{line}: unknown RR type '{type}'")
        value = self._value(type, words, origin, file, line)
        if not below(name, self.zone):
            self.notes.append(f"{file}:{line}: ignoring out-of-zone data ({name})")
            return
        if ttl is None:
            ttl = self.ttl
        if ttl is None:
            self.ttl = ttl = Soa.read(value).minimum if type == "SOA" else MINIMUM
            self.notes.append(f"{file}:{line}: no TTL specified; using SOA MINTTL instead")
        here = self.types.setdefault(name, {})
        if "CNAME" in here and type != "CNAME" or here and type == "CNAME" and "CNAME" not in here:
            raise self.fail("CNAME and other data", f"dns_master_load: {file}:{line}: {name}: CNAME and other data")
        record = DnsRecord(name, type, value, here.get(type, ttl))
        if type in here and here[type] != ttl:
            self.notes.append(f"{file}:{line}: TTL set to prior TTL ({here[type]})")
        if type in here and type in ALONE and all(r.value != value for r in self.records if r.name == name and r.type == type):
            raise self.fail("multiple RRs of singleton type", f"dns_master_load: {file}:{line}: {name}: multiple RRs of singleton type")
        here.setdefault(type, ttl)
        if record not in self.records[-50:]:
            self.records.append(record)

    def _value(self, type: str, words: "list[_Word]", origin: str, file: str, number: int) -> str:
        last = number  # where the last word stood, which is the line that BIND speaks of

        def take() -> str:
            if not words:
                raise self.near(number, "eol", "unexpected end of input", file)
            nonlocal last
            last = words[0].line
            return words.pop(0).text

        def whole_number(most: int) -> int:
            word = take()
            if not word.isdigit():
                raise self.near(number, word, "not a valid number", file)
            if int(word) > most:
                raise self.near(number, word, "out of range", file)
            return int(word)

        if type == "TXT":
            if not words:
                raise self.near(number, "eol", "unexpected end of input", file)
            texts, words[:] = [w.text if w.quoted else re.sub(r"\\(.)", r"\1", w.text) for w in words], []
            for text in texts:
                if len(text.encode()) > 255:
                    raise self.near(number, text[:20], "ran out of space", file)
            if len(texts) == 1 and '\\' not in texts[0]:
                return texts[0]
            return " ".join(f'"{t}"' for t in texts)
        if type == "SOA":
            parts: "list[str]" = []
            for n in range(7):
                if not words:
                    raise self.near(number, "eol", "unexpected end of input", file)
                word = words.pop(0)
                last = word.line
                if n < 2:
                    parts.append(self.whole(word.text, origin) or ".")
                    continue
                try:
                    parts.append(str(int(word.text) if n == 2 else seconds(word.text)))
                except ValueError:
                    raise self.near(word.line, word.text, "not a valid number", file) from None
            value = " ".join(parts)
        elif type in ("NS", "CNAME", "PTR"):
            value = self.whole(take(), origin)
        elif type in ("A", "AAAA"):
            word = take()
            if not is_any(word) or to_any(word).version != (4 if type == "A" else 6):
                raise self.near(number, word, "bad dotted quad" if type == "A" else "bad IPv6 address", file)
            value = str(to_any(word))
        elif type == "MX":
            value = f"{whole_number(65535)} {self.whole(take(), origin)}"
        elif type == "SRV":
            value = f"{whole_number(65535)} {whole_number(65535)} {whole_number(65535)} {self.whole(take(), origin) or '.'}"
        else:
            value = f'{whole_number(255)} {take().lower()} "{take()}"'
        if words:
            raise self.near(last, words[0].text, "extra input text", file)
        try:
            DnsRecord("x", type, value).encode()
        except SpectreError as exc:
            raise self.near(number, value, exc.message.removeprefix("DNS: "), file) from None
        return value


def read_zone(text: str, zone: str, file: str = "text", include: "Callable[[str], str | None]" = lambda _: None,
              ) -> "tuple[list[DnsRecord], list[str]]":
    """The records in a zone file, and remarks about it. Raises ZoneFileError when it cannot be used."""
    reader = _Reader(clean(zone), file, include)
    reader.read(text, clean(zone), file)
    return reader.records, reader.notes


def check_zone(zone: Zone, file: str, strict: bool = False, look_up: "Callable[[str], tuple[list[str], str]] | None" = None,
               siblings: bool = False) -> "list[str]":
    """What is wrong with a zone as a whole. Raises ZoneFileError when it cannot be used, and returns remarks otherwise.

    ``look_up`` finds the addresses and the real name of a computer outside the zone. Without it, such names are not checked.
    ``siblings`` also wants the addresses of name servers that belong to another part that was given away.
    """
    name, errors, notes = zone.title, [], []
    soas = zone.at(zone.name, "SOA")
    if len(soas) != 1:
        errors.append(f"zone {name}/IN: has {len(soas)} SOA records")
    servers = zone.at(zone.name, "NS")
    if soas and not servers:
        errors.append(f"zone {name}/IN: has no NS records")

    def address_of(owner: str, label: str, target: str, problems: "list[str]") -> None:
        if not below(target, zone.name) or zone.find(target, "A").away:
            return
        found = zone.find(target, "A")
        if found.answers and found.answers[0].type == "CNAME":
            problems.append(f"zone {name}/IN: {owner}{label} '{target}' is a CNAME (illegal)")
        elif not found.answers and not zone.find(target, "AAAA").answers:
            problems.append(f"zone {name}/IN: {owner}{label} '{target}' has no address records (A or AAAA)")

    said: "set[tuple[str, str]]" = set()

    def once(kind: str, target: str, *lines: str) -> None:
        if lines and (kind, target) not in said:
            said.add((kind, target))
            notes.extend(f"zone {name}/IN: {line}" for line in lines)

    def outside(record: DnsRecord, target: str) -> None:
        """Check a name that this zone does not decide about: one of another zone, or of a part that it has given away."""
        inside = below(target, zone.name)
        if not zone.find(target, "A").away if inside else record.type == "NS":
            return
        what = f"{record.name}/{record.type} '{target}'"
        glue = {r.value: r.type for type in ("A", "AAAA") for r in zone.at(target, type)}
        if record.type == "NS" and not glue:
            needed = below(target, record.name)
            if not needed and not siblings:
                return
            notes.append(f"zone {name}/IN: {what} has no {'REQUIRED' if needed else 'SIBLING'} GLUE address records (A or AAAA)")
        if not look_up:
            return
        try:
            addresses, real = look_up(target)
        except NameNotFoundError:
            return once("nothing", target, f"{what} (out of zone) has no addresses records (A or AAAA)")
        except DnsError:
            return once("failed", target, f"getaddrinfo({target}) failed: Temporary failure in name resolution")
        if real != target:
            once(record.type, target, f"{what} (out of zone) is a CNAME '{real}' (illegal)")
        if record.type == "NS":
            once("extra", target, *(f"{what} extra GLUE {type} record ({value})" for value, type in glue.items() if value not in addresses))
            once("missing", target, *(f"{what} missing GLUE {'AAAA' if ':' in a else 'A'} record ({a})" for a in addresses if a not in glue))
    if soas:
        for record in servers:
            address_of("", "NS", record.value, errors)
        for record in sorted(zone.records, key=lambda r: r.name.split(".")[::-1]):
            if record.type in ("MX", "SRV", "NS") and record.value.split()[-1] != "." and (record.type != "NS" or record.name != zone.name):
                address_of(f"{record.name}/", record.type, record.value.split()[-1], notes)
                outside(record, record.value.split()[-1])
            elif record.type in ("A", "AAAA") and not re.fullmatch(r"(\*\.)?[a-z0-9.-]*", record.name):
                if strict:
                    raise ZoneFileError("bad owner name (check-names)", zone=name, lines=[
                        f"{file}: {record.name}: bad owner name (check-names)", f"zone {name}/IN: loading from master file {file} failed: "
                        "bad owner name (check-names)", f"zone {name}/IN: not loaded due to errors."])
                notes.append(f"{file}: {record.name}: bad owner name (check-names)")
    if errors:
        raise ZoneFileError(errors[0].split(": ", 1)[1], lines=[*notes, *errors, f"zone {name}/IN: not loaded due to errors."], zone=name)
    return notes


def write_zone(zone: Zone, about: str = "") -> str:
    """The zone as a file, the way people write them."""
    out = [f"; {about}"] if about else []
    soa = zone.soa
    others = [r for r in zone.records if r.type != "SOA"]
    usual = max((r.ttl for r in others), key=[r.ttl for r in others].count, default=3600)
    out += [f"$ORIGIN {dotted(zone.name)}", f"$TTL {usual}"]

    def short(name: str) -> str:
        if name == zone.name:
            return "@"
        return name[:-len(zone.name) - 1] if zone.name and below(name, zone.name) else dotted(name)
    if soa:
        out += [f"@\tIN\tSOA\t{short(clean(soa.primary))} {short(clean(soa.mail))} (", *(
            f"\t\t\t{value:<12}; {text}" for value, text in (
                (soa.serial, "serial"), (soa.refresh, f"refresh ({spoken(soa.refresh)})"), (soa.retry, f"retry ({spoken(soa.retry)})"),
                (soa.expire, f"expire ({spoken(soa.expire)})"), (soa.minimum, f"minimum ({spoken(soa.minimum)})"))), "\t\t\t)"]
    last = zone.name if soa else None
    for record in others:
        words = record.value.split()
        value = short(record.value) if record.type in ("NS", "CNAME", "PTR") else " ".join([*words[:-1], short(words[-1])]) \
            if record.type in ("MX", "SRV") and words[-1] != "." else record.text
        owner = "" if record.name == last else short(record.name)
        out.append(f"{owner:<15}\t" + (f"{record.ttl}\t" if record.ttl != usual else "") + f"IN\t{record.type}\t{value}")
        last = record.name
    return "\n".join(out) + "\n"


__all__ = ["Soa", "Zone", "ZoneFileError", "check_zone", "read_zone", "reverse_zone", "write_zone"]
