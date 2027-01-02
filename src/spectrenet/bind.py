"""The DNS server of a Linux computer or a Mac as people know it: named.conf, zone files, rndc and a log.

``serve_dns`` in Python makes the files appear, and they say what the server does. Once somebody changes one of them, or
after "apt install bind9", it is the other way round: the files are read when the service starts, and with "rndc reload".
"""
from __future__ import annotations

import posixpath
import re
from collections import Counter
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any, Callable, Iterable

from .addresses import is_any, to_any
from .errors import ConfigurationError, ServiceError, SpectreError
from .files import Facts, Made, MemoryFiles
from .packets.dns import NOERROR, DnsRecord, dotted
from .people import Account
from .services.dns import ROOTS, DnsServer, clean, empty_zone, home_of
from .services.recursion import CODES
from .services.zones import Soa, Zone, ZoneFileError, below, check_zone, newer, read_zone, reverse_zone, write_zone

if TYPE_CHECKING:
    from .computer import System

VERSION = "9.18.30"
FULL_VERSION = f"BIND {VERSION} (Extended Support Version) <id:>"
RANKS = {"critical": 2, "error": 3, "warning": 4, "notice": 5, "info": 6, "debug": 7, "dynamic": 6}
CATEGORIES = {"client", "cname", "config", "database", "default", "delegation-only", "dispatch", "dnssec", "dnstap", "edns-disabled",
              "general", "lame-servers", "network", "notify", "nsid", "queries", "query-errors", "rate-limit", "resolver", "rpz",
              "rpz-passthru", "security", "serve-stale", "spill", "sslkeylog", "trust-anchor-telemetry", "unmatched", "update",
              "update-security", "xfer-in", "xfer-out", "zoneload"}
LARGEST = 5_000_000  # bytes in a log that has no limit of its own
PRIVATE = ("10.0.0.0/8", *(f"172.{n}.0.0/16" for n in range(16, 32)), "192.168.0.0/16", "169.254.0.0/16", "192.0.2.0/24", "198.51.100.0/24",
           "203.0.113.0/24", "0.0.0.0/8", "127.0.0.0/8")

YES_NO = {"recursion", "querylog", "empty-zones-enable", "auth-nxdomain", "minimal-any", "check-integrity", "provide-ixfr", "request-ixfr",
          "match-mapped-addresses", "flush-zones-on-shutdown", "dialup", "zone-statistics", "require-server-cookie", "answer-cookie",
          "request-nsid", "allow-new-zones", "memstatistics", "send-cookie", "stale-answer-enable", "stale-cache-enable", "synth-from-dnssec",
          "multi-master", "ixfr-from-differences", "inline-signing", "qname-minimization", "prefetch-enable"}
LISTS = {"allow-query", "allow-recursion", "allow-query-cache", "allow-transfer", "allow-notify", "allow-update", "allow-query-on",
         "allow-recursion-on", "allow-query-cache-on", "allow-update-forwarding", "blackhole", "listen-on", "listen-on-v6", "no-case-compress", "sortlist"}
PLACES = {"forwarders", "also-notify", "primaries", "masters"}
NO_EFFECT = {"dnssec-validation", "pid-file", "session-keyfile", "session-keyname", "session-keyalg", "dump-file", "statistics-file",
             "query-source", "query-source-v6", "transfer-source", "transfer-source-v6", "notify-source", "notify-source-v6", "max-cache-size",
             "tcp-clients", "recursive-clients", "version", "hostname", "server-id", "masterfile-format", "masterfile-style", "notify-delay",
             "minimal-responses", "rate-limit", "rrset-order", "check-names", "max-journal-size", "journal", "update-policy", "dnssec-policy",
             "auto-dnssec", "key-directory", "max-udp-size", "edns-udp-size", "nocookie-udp-size", "transfers-in", "transfers-out",
             "transfers-per-ns", "serial-query-rate", "startup-notify-rate", "transfer-format", "max-transfer-time-in", "max-transfer-idle-in",
             "max-transfer-time-out", "max-transfer-idle-out", "min-refresh-time", "max-refresh-time", "min-retry-time", "max-retry-time",
             "interface-interval", "geoip-directory", "bindkeys-file", "managed-keys-directory", "secroots-file", "recursing-file", "max-records",
             "resolver-query-timeout", "prefetch", "servfail-ttl", "max-stale-ttl", "stale-answer-ttl", "stale-answer-client-timeout", "cookie-secret",
             "cookie-algorithm", "disable-empty-zone", "deny-answer-addresses", "deny-answer-aliases", "response-policy", "port", "tcp-listen-queue",
             "reuseport", "automatic-interface-scan", "check-mx", "check-srv-cname", "check-mx-cname", "check-sibling", "check-spf", "check-wildcard",
             "check-dup-records", "serial-update-method", "zero-no-soa-ttl", "lame-ttl", "min-cache-ttl", "min-ncache-ttl", "files", "datasize",
             "stacksize", "coresize", "heartbeat-interval", "notify-to-soa", "max-zone-ttl", "request-expire", "tkey-gssapi-keytab", "try-tcp-refresh",
             "max-recursion-depth", "max-recursion-queries", "fetches-per-server", "fetches-per-zone", "fetch-quota-params"}
ALONE = {"directory", "forward", "notify", "max-cache-ttl", "max-ncache-ttl"}
OPTIONS = YES_NO | LISTS | PLACES | NO_EFFECT | ALONE
ZONE_TYPES = {"primary": "primary", "master": "primary", "secondary": "secondary", "slave": "secondary", "hint": "hint", "forward": "forward"}


class NamedConfError(ConfigurationError):
    """named.conf cannot be used. ``lines`` says where and why, as named-checkconf does."""

    code = "config.named"

    def __init__(self, message: str = "", *, lines: "Iterable[str]" = (), **details: Any) -> None:
        super().__init__(message, **details)
        self.lines = list(lines) or [self.message]


# --- reading named.conf ------------------------------------------------------------------------------------
@dataclass
class Word:
    text: str
    line: int
    file: str
    quoted: bool = False


@dataclass
class Statement:
    """``words`` and then maybe { } with more statements in it."""

    words: "list[Word]"
    block: "list[Statement] | None" = None
    more: "list[Statement]" = field(default_factory=list)  # a second block, as with "inet ... allow { } keys { }"

    @property
    def name(self) -> str:
        return self.words[0].text if self.words else ""

    @property
    def where(self) -> str:
        return f"{self.words[0].file}:{self.words[0].line}"

    def value(self, number: int = 1) -> str:
        return self.words[number].text if len(self.words) > number else ""


def _words(text: str, file: str) -> "list[Word]":
    out, line = [], 1
    pattern = re.compile(r'(?P<skip>[ \t\r]+|//[^\n]*|#[^\n]*|/\*.*?(?:\*/|\Z))|(?P<end>\n)|"(?P<text>(?:[^"\\\n]|\\.)*)"|(?P<mark>[{};])|'
                         r'(?P<word>(?:[^\s{};"/#]|/(?![/*]))+)|(?P<odd>.)', re.S)
    for found in pattern.finditer(text):
        if found["end"]:
            line += 1
        elif found["skip"]:
            line += found["skip"].count("\n")
        else:
            quoted = found["text"] is not None
            out.append(Word(found["text"] if quoted else found[0], line, file, quoted))
    return out


class _Parser:
    def __init__(self, read: "Callable[[str], str | None]") -> None:
        self.read = read

    def parse(self, file: str, text: str, deep: int = 0) -> "list[Statement]":
        words = _words(text, file)
        last = Word("", text.count("\n") + 1, file)
        out, at = self._block(words, 0, last, False)
        whole: "list[Statement]" = []
        for s in out:
            if s.name == "include" and s.block is None and len(s.words) == 2:
                inner = self.read(s.value())
                if inner is None or deep > 10:
                    raise NamedConfError("file not found", lines=[f"{s.where}: parsing failed: file not found" if inner is None else f"{s.where}: too many includes"])
                whole += self.parse(s.value(), inner, deep + 1)
            else:
                whole.append(s)
        return whole

    def _block(self, words: "list[Word]", at: int, last: Word, inside: bool) -> "tuple[list[Statement], int]":
        out: "list[Statement]" = []
        now: "list[Word]" = []
        block: "list[Statement] | None" = None
        more: "list[Statement]" = []

        def missing(word: Word) -> NamedConfError:
            return NamedConfError("unexpected token", lines=[f"{word.file}:{word.line}: missing ';' before '{word.text}'"])
        while at < len(words):
            word = words[at]
            mark = word.text if not word.quoted else ""
            if mark == "{":
                found, at = self._block(words, at + 1, last, True)
                if block is None:
                    block = found
                else:
                    more += found
                continue
            if mark == ";":
                if now or block is not None:
                    out.append(Statement(now, block, more))
                now, block, more = [], None, []
            elif mark == "}":
                if now or block is not None:
                    raise missing(word)
                if not inside:
                    raise NamedConfError("unexpected token", lines=[f"{word.file}:{word.line}: syntax error near '}}'"])
                return out, at + 1
            else:
                if block is not None and not (now and now[0].text in ("inet", "unix")):
                    raise missing(word)
                now.append(word)
            at += 1
        if inside:
            raise NamedConfError("unexpected token", lines=[f"{last.file}:{last.line}: '}}' expected near end of file"])
        if now or block is not None:
            raise NamedConfError("unexpected token", lines=[f"{last.file}:{last.line}: missing ';' before end of file"])
        return out, at


@dataclass
class Channel:
    """Where part of the log goes."""

    name: str
    kind: str = "syslog"  # or file, null, stderr
    path: str = ""
    severity: int = 6
    time: bool = False
    category: bool = False
    level: bool = False
    versions: int = 0
    size: int = 0


@dataclass
class ZoneConf:
    name: str
    kind: str
    where: str
    file: str = ""
    options: "dict[str, Any]" = field(default_factory=dict)


@dataclass
class NamedConf:
    """What named.conf and the files that it includes say."""

    options: "dict[str, Any]" = field(default_factory=dict)
    zones: "list[ZoneConf]" = field(default_factory=list)
    channels: "dict[str, Channel]" = field(default_factory=lambda: {
        "default_syslog": Channel("default_syslog"), "default_debug": Channel("default_debug", "null"), "default_stderr": Channel("default_stderr", "null"),
        "null": Channel("null", "null")})
    categories: "dict[str, list[str]]" = field(default_factory=dict)
    acls: "dict[str, tuple[str, ...]]" = field(default_factory=dict)
    tree: "list[Statement]" = field(default_factory=list)


def read_named_conf(read: "Callable[[str], str | None]", file: str = "/etc/bind/named.conf") -> NamedConf:
    """Read named.conf. ``read(path)`` gives the text of a file, or None. Raises NamedConfError."""
    text = read(file)
    if text is None:
        raise NamedConfError("file not found", lines=[f"open: {file}: file not found"])
    return _Reader(read).all(_Parser(read).parse(file, text))


def _wrong(s: "Statement | Word", why: str) -> NamedConfError:
    where = s.where if isinstance(s, Statement) else f"{s.file}:{s.line}"
    return NamedConfError("failure", lines=[f"{where}: {why}"])


class _Reader:
    def __init__(self, read: "Callable[[str], str | None]") -> None:
        self.read, self.conf = read, NamedConf()

    def all(self, tree: "list[Statement]") -> NamedConf:
        conf = self.conf
        conf.tree = tree
        seen: "dict[str, Statement]" = {}
        for s in tree:
            if s.name in ("options", "logging"):
                if s.name in seen:
                    raise _wrong(s, f"'{s.name}' redefined near '{s.name}'")
                seen[s.name] = s
            if s.name == "acl":
                conf.acls[s.value()] = ()
        for s in tree:
            if s.name == "acl":
                conf.acls[s.value()] = self._list(s)
        for s in tree:
            if s.name in ("options", "logging", "zone") and s.block is None:
                raise _wrong(s, "'{' expected near ';'")
            if s.name == "options":
                conf.options = self._options(s.block or [])
            elif s.name == "logging":
                self._logging(s.block or [])
            elif s.name == "zone":
                self._zone(s)
            elif s.name == "view":
                raise _wrong(s, "views are not simulated here. Put the zones outside of them")
            elif s.name not in ("acl", "key", "controls", "server", "trust-anchors", "managed-keys", "trusted-keys", "statistics-channels",
                                "primaries", "masters", "dnssec-policy", "http", "tls", "plugin"):
                raise _wrong(s, f"unknown option '{s.name}'")
        return conf

    def _list(self, s: Statement) -> "tuple[str, ...]":
        """An address match list, with names of other lists put in."""
        out: "list[str]" = []
        for entry in s.block or []:
            if entry.block is not None:
                out += self._list(entry)
                continue
            words = [w.text for w in entry.words]
            negated = words[0].startswith("!")
            text = words[0].lstrip("!") or (words[1] if len(words) > 1 else "")
            if text == "key":
                continue  # nobody has keys here
            if text in ("any", "none", "localhost", "localnets"):
                out.append(("!" if negated else "") + text if text != "none" else "!any")
            elif text in self.conf.acls:
                inner = self.conf.acls[text]
                out += [f"!{i}" if not i.startswith("!") else i[1:] for i in inner] if negated else inner
            else:
                out.append(("!" if negated else "") + self._network(entry, text))
        return tuple(out)

    def _network(self, s: Statement, text: str) -> str:
        import ipaddress
        address, slash, size = text.partition("/")
        if "." in address and re.fullmatch(r"[\d.]+", address) and slash:
            address += ".0" * (3 - address.count("."))
        if not is_any(address):
            raise _wrong(s, f"undefined ACL '{text}'")
        if not slash:
            return str(to_any(address))
        try:
            return str(ipaddress.ip_network(f"{address}/{size}"))
        except ValueError:
            raise _wrong(s, f"'{text}': address/prefix length mismatch '{size}'" if size.isdigit() else f"'{text}': invalid prefix length") from None

    def _places(self, s: Statement) -> "list[str]":
        out = []
        for entry in s.block or []:
            text = entry.name
            named = next((t for t in self.conf.tree if t.name in ("primaries", "masters") and t.value() == text), None)
            if named is not None and s.name in ("primaries", "masters", "also-notify"):
                out += self._places(named)
            elif not is_any(text):
                raise _wrong(entry, f"expected IP address near '{text}'")
            else:
                out.append(text)
        return out

    def _options(self, block: "list[Statement]") -> "dict[str, Any]":
        out: "dict[str, Any]" = {}
        for s in block:
            name = s.name
            if name not in OPTIONS:
                raise _wrong(s, f"unknown option '{name}'")
            if name in LISTS | PLACES:
                if s.block is None:
                    raise _wrong(s, f"'{{' expected near '{s.value() or ';'}'")
                out[name] = self._list(s) if name in LISTS else self._places(s)
                continue
            if name in NO_EFFECT:
                out[name] = " ".join(w.text for w in s.words[1:])
                continue
            if len(s.words) < 2:
                raise _wrong(s, "unexpected token near ';'")
            if len(s.words) > 2:
                raise _wrong(s.words[2], f"missing ';' before '{s.words[2].text}'")
            value = s.value()
            if name in YES_NO:
                if value.lower() not in ("yes", "no", "true", "false", "1", "0") and not (name in ("zone-statistics", "qname-minimization", "ixfr-from-differences")):
                    raise _wrong(s, f"boolean expected near '{value}'")
                out[name] = value.lower() in ("yes", "true", "1")
            elif name == "notify":
                if value not in ("yes", "no", "explicit", "primary-only", "master-only"):
                    raise _wrong(s, f"'{value}' unexpected")
                out[name] = value
            elif name == "forward":
                if value not in ("first", "only"):
                    raise _wrong(s, f"'{value}' unexpected")
                out[name] = value
            elif name.startswith("max-"):
                from .services.zones import seconds
                try:
                    out[name] = seconds(value)
                except ValueError:
                    raise _wrong(s, f"expected integer near '{value}'") from None
            else:
                out[name] = value
        return out

    def _zone(self, s: Statement) -> None:
        name = clean(s.value())
        label = f"zone '{name or '.'}'"
        before = next((z for z in self.conf.zones if z.name == name), None)
        if before:
            raise _wrong(s, f"{label}: already exists previous definition: {before.where}")
        rest = list(s.block or [])
        kind = next((e for e in rest if e.name == "type"), None)
        file = next((e for e in rest if e.name == "file"), None)
        if kind is None:
            raise _wrong(s, f"{label}: type not present")
        if kind.value() not in ZONE_TYPES:
            raise _wrong(kind, f"'{kind.value()}' unexpected")
        for entry in rest:
            if entry.name in ("type", "file") and len(entry.words) > 2:
                raise _wrong(entry.words[2], f"missing ';' before '{entry.words[2].text}'")
        options = self._options([e for e in rest if e.name not in ("type", "file")])
        zone = ZoneConf(name, ZONE_TYPES[kind.value()], s.where, file.value() if file else "", options)
        if zone.kind in ("primary", "hint") and not zone.file:
            raise _wrong(s, f"{label}: missing 'file' entry")
        if zone.kind == "secondary" and not (options.get("primaries") or options.get("masters")):
            raise _wrong(s, f"{label}: missing 'primaries' entry")
        self.conf.zones.append(zone)

    def _logging(self, block: "list[Statement]") -> None:
        conf = self.conf
        for s in block:
            if s.name == "channel":
                channel = Channel(s.value())
                for e in s.block or []:
                    if e.name == "file":
                        channel.kind, channel.path = "file", e.value()
                        words = [w.text for w in e.words[2:]]
                        for key, value in zip(words[::2], words[1::2]):
                            if key == "versions":
                                channel.versions = 99 if value == "unlimited" else int(value) if value.isdigit() else 0
                            elif key == "size":
                                size = re.fullmatch(r"(\d+)([kmg]?)", value, re.I)
                                if not size:
                                    raise _wrong(e, f"expected size near '{value}'")
                                channel.size = int(size[1]) * {"": 1, "k": 1024, "m": 1024 ** 2, "g": 1024 ** 3}[size[2].lower()]
                            elif key != "suffix":
                                raise _wrong(e, f"missing ';' before '{key}'")
                    elif e.name in ("syslog", "null", "stderr"):
                        channel.kind = "null" if e.name == "stderr" else e.name
                    elif e.name == "severity":
                        if e.value() not in RANKS:
                            raise _wrong(e, f"'{e.value()}' unexpected")
                        channel.severity = RANKS[e.value()]
                    elif e.name in ("print-time", "print-category", "print-severity"):
                        if e.name != "print-time" and e.value() not in ("yes", "no"):
                            raise _wrong(e, f"boolean expected near '{e.value()}'")
                        setattr(channel, {"print-time": "time", "print-category": "category", "print-severity": "level"}[e.name], e.value() != "no")
                    elif e.name != "buffered":
                        raise _wrong(e, f"unknown option '{e.name}'")
                conf.channels[channel.name] = channel
            elif s.name != "category":
                raise _wrong(s, f"unknown option '{s.name}'")
        for s in block:
            if s.name == "category":
                if s.value() not in CATEGORIES:
                    raise _wrong(s, f"undefined category: '{s.value()}'")
                wanted = [e.name for e in s.block or []]
                for channel_name in wanted:
                    if channel_name not in conf.channels:
                        raise _wrong(s, f"undefined channel: '{channel_name}'")
                conf.categories[s.value()] = wanted


def show_conf(tree: "list[Statement]", deep: int = 0) -> str:
    """As "named-checkconf -p" prints it."""
    out, tab = [], "\t" * deep
    for s in tree:
        words = " ".join(f'"{w.text}"' if w.quoted else w.text for w in s.words)
        if s.block is None:
            out.append(f"{tab}{words};")
        else:
            out += [f"{tab}{words} {{", *([show_conf(s.block, deep + 1)] if s.block else []), f"{tab}}};"]
    return "\n".join(out)


# --- the files that come with it ----------------------------------------------------------------------------
def _small(text: str, *records: str) -> str:
    return (f"; {text}\n$TTL\t604800\n@\tIN\tSOA\tlocalhost. root.localhost. (\n\t\t\t      2\t\t; Serial\n\t\t\t 604800\t\t; Refresh\n"
            "\t\t\t  86400\t\t; Retry\n\t\t\t2419200\t\t; Expire\n\t\t\t 604800 )\t; Negative Cache TTL\n;\n@\tIN\tNS\tlocalhost.\n"
            + "".join(f"{r}\n" for r in records))


def _hints() -> str:
    return "; where the root servers of the internet are\n" + "".join(
        f".{'':<24}3600000      NS    {letter.upper()}.ROOT-SERVERS.NET.\n{letter.upper()}.ROOT-SERVERS.NET.      3600000      A     {ip}\n" for letter, ip in ROOTS)


def _standard(base: str, cache: str) -> "dict[str, str]":
    zones = (("localhost", "db.local"), ("127.in-addr.arpa", "db.127"), ("0.in-addr.arpa", "db.0"), ("255.in-addr.arpa", "db.255"))
    return {
        "named.conf": f"// The main file of the DNS server named. Your own zones go in {base}/named.conf.local\n\n"
                      + "".join(f'include "{base}/named.conf.{part}";\n' for part in ("options", "local", "default-zones")),
        "named.conf.options": f'options {{\n\tdirectory "{cache}";\n\n\t// Ask these servers, and do not look for names from the root down:\n'
                              "\t// forwarders {\n\t// \t0.0.0.0;\n\t// };\n\n\tdnssec-validation auto;\n\n\tlisten-on-v6 { any; };\n};\n",
        "named.conf.local": "//\n// Your zones go here\n//\n\n// To answer for the reverse names of private networks as well:\n"
                            f'//include "{base}/zones.rfc1918";\n\n',
        "named.conf.default-zones": '// where the search for names starts\nzone "." {\n\ttype hint;\n\tfile "/usr/share/dns/root.hints";\n};\n\n'
                                    "// this computer itself, and broadcasts (RFC 1912)\n"
                                    + "".join(f'zone "{name}" {{\n\ttype master;\n\tfile "{base}/{file}";\n}};\n\n' for name, file in zones),
        "db.local": _small("this computer", "@\tIN\tA\t127.0.0.1", "@\tIN\tAAAA\t::1"), "db.127": _small("this computer", "1.0.0\tIN\tPTR\tlocalhost."),
        "db.0": _small("the network 0"), "db.255": _small("broadcasts"), "db.empty": _small("a zone with nothing in it"),
        "zones.rfc1918": "".join(f'zone "{reverse_zone(net)}" {{ type master; file "{base}/db.empty"; }};\n' for net in PRIVATE[:18]),
        "rndc.key": 'key "rndc-key" {\n\talgorithm hmac-sha256;\n\tsecret "c2ltdWxhdGVkLCBzbyBubyBzZWNyZXQgYXQgYWxsLi4uLg==";\n};\n',
    }


class Bind:
    """named on one computer."""

    def __init__(self, system: "System") -> None:
        self.system, self.device = system, system.device
        mac = system.os == "macos"
        self.base = "/opt/homebrew/etc/bind" if mac else "/etc/bind"
        self.cache = "/opt/homebrew/var/named" if mac else "/var/cache/bind"
        self.hints = "/usr/share/dns/root.hints"
        self.user = "user" if mac else "bind"
        self.conf = NamedConf()
        self.querylog = False
        self.log_path = ""  # where the questions go when Python set it up
        self.since = self.configured = 0.0
        self._made: "set[str]" = set()
        self._read: "dict[str, str]" = {}  # the text of each zone file when it was read last

    @property
    def main(self) -> str:
        return f"{self.base}/named.conf"

    @property
    def server(self) -> "DnsServer | None":
        return self.device.dns_server

    @property
    def by_file(self) -> bool:
        """Whether the files decide, and not Python."""
        return bool(self.device._files) and self.main in self.device.files.own.data

    def adopt(self, server: DnsServer) -> None:
        """A server was made: write its log, and show its files."""
        if self._note not in server.listeners:
            server.listeners.append(self._note)
            server.on_zones, server.on_copy = self.publish, self._keep_copy
        self.publish()

    def uninstall(self) -> None:
        """The package is removed. The files stay, as with "apt remove"."""
        if self.server:
            self.stop()
            if not self.by_file:
                self.settle()
            self.device.dns_server = None

    def to_dict(self) -> "dict[str, Any]":
        out: "dict[str, Any]" = {}
        if self.log_path:
            out["log"] = self.log_path
        if self.querylog:
            out["querylog"] = True
        return out

    def load(self, saved: "dict[str, Any]") -> None:
        """After a lab file was read: the server runs already, and the files are there."""
        if "log" in saved:
            self.log_questions(saved["log"])
        if self.by_file:
            for path in self._made:
                self.device.files.own.made.pop(path, None)
            self._made = set()
            try:
                self.conf = self.check()
            except (NamedConfError, ServiceError):
                pass  # somebody was in the middle of changing them
            for entry in self.conf.zones:
                if entry.kind == "primary":
                    data = self.device.files.kept(self._path(entry.file))
                    if data is not None:
                        self._read[self._path(entry.file)] = data.decode("utf-8", "replace")
        self.querylog = saved.get("querylog", False)

    # --- files -------------------------------------------------------------------------------------------
    def _folders(self, own: MemoryFiles) -> None:
        people = self.system.people
        if self.user not in people.all:
            people.groups.setdefault(self.user, 114)
            people.all[self.user] = Account(self.user, 110, [self.user], self.cache, "/usr/sbin/nologin", "", True, True, False)
        for path, mode in ((self.base, 0o755), (self.cache, 0o775), ("/usr/share/dns", 0o755)):
            if path not in own.folders:
                own.folders_to(path)
                own.facts[path] = Facts("root", self.user if path != "/usr/share/dns" else "root", mode, own.now())
        if self.hints not in own.data:
            own.data[self.hints] = _hints().encode()
            own.facts[self.hints] = Facts(changed=own.now())

    def _put(self, own: MemoryFiles, path: str, text: str) -> None:
        own.data[path] = text.encode()
        secret = path.endswith("rndc.key")
        own.facts[path] = Facts(self.user if secret else "root", self.user, 0o640 if secret else 0o644, own.now())

    def install(self) -> None:
        """What the package brings. Files that are there already stay as they are."""
        own = self.device.files.own
        self._folders(own)
        if self.server and not self.by_file:
            self.publish()
            self.settle()
            return
        for name, text in _standard(self.base, self.cache).items():
            if f"{self.base}/{name}" not in own.data:
                self._put(own, f"{self.base}/{name}", text)

    def publish(self, files: Any = None) -> None:
        """Show the files that say what the server does, for as long as nobody changed them."""
        files = files or self.device._files
        if files is None or self.server is None or self.main in files.own.data:
            return
        own = files.own
        self._folders(own)
        for path in self._made:
            own.made.pop(path, None)
        self._made = set()
        standard = _standard(self.base, self.cache)

        def show(path: str, read: "Callable[[], str]") -> None:
            own.made[path] = Made(read, lambda text, path=path: self.settle({path: text}), 0o640 if path.endswith("rndc.key") else 0o644,
                                  self.user if path.endswith("rndc.key") else "root", self.user)
            self._made.add(path)
        for name, text in standard.items():
            show(f"{self.base}/{name}", lambda text=text: text)
        show(f"{self.base}/named.conf.options", self.options_text)
        show(f"{self.base}/named.conf.local", self.local_text)
        show(f"{self.base}/named.conf.default-zones", self._default_zones_text)
        for zone in self._written():
            show(self._file_of(zone), lambda name=zone.name: write_zone(next((z for z in self._written() if z.name == name), Zone(name)),
                                                                       f"names in {name or 'the root of everything'}"))

    def settle(self, changes: "dict[str, str] | None" = None) -> None:
        """Somebody changes a file: from now on, the files decide."""
        own = self.device.files.own
        texts = {path: own.made[path].read() for path in sorted(self._made) if path in own.made}
        for path in self._made:
            own.made.pop(path, None)
        self._made = set()
        self._read = {}
        for path, text in texts.items():
            self._put(own, path, text)
            self._read[path] = text
        for path, text in (changes or {}).items():
            own.put(path, text.encode())

    def _file_of(self, zone: Zone) -> str:
        if zone.kind == "hint":
            return f"{self.base}/db.root.hints" if zone.file != self.hints or len(zone.records) != 26 else self.hints
        if zone.file:
            return posixpath.join(self.cache, zone.file)
        name = zone.name
        if name.endswith(".in-addr.arpa"):
            name = ".".join(reversed(name.removesuffix(".in-addr.arpa").split(".")))
        return f"{self.base}/db.{name or 'root'}"

    def _written(self) -> "list[Zone]":
        """The zones to write files for. What is in the simple table of names is put in zones, too."""
        server = self.server
        assert server
        out = [z for z in server.zones.values() if z.kind == "primary" and not z.automatic
               or z.kind == "hint" and self._file_of(z) != self.hints]
        groups: "dict[str, list[DnsRecord]]" = {}
        for record in server.records:
            groups.setdefault(home_of(record.name), []).append(record)
        own = next((str(a.ip) for i in self.device.stack.interfaces for a in i.addresses), "127.0.0.1")
        for name, rows in groups.items():
            zone = Zone(name)
            host = f"{self.device.hostname.lower()}.{name}" if re.fullmatch(r"[a-z0-9-]+", self.device.hostname.lower()) else f"ns1.{name}"
            reverse = name.endswith(".arpa")
            mine = "localhost" if reverse else host
            head = [DnsRecord(name, "SOA", Soa(mine, f"hostmaster.{name}" if not reverse else "root.localhost").value, 3600), DnsRecord(name, "NS", mine, 3600)]
            if not reverse and not any(r.name == host for r in rows):
                head.append(DnsRecord(host, "A" if ":" not in own else "AAAA", own, 3600))
            zone.records = [*head, *rows]
            out.append(zone)
        return out

    def options_text(self) -> str:
        """named.conf.options for the server as it is."""
        server = self.server
        assert server
        lines = [f'\tdirectory "{self.cache}";', ""]
        if server.forwarders:
            lines += ["\tforwarders {", *(f"\t\t{ip};" for ip in server.forwarders), "\t};"]
            if server.forward_only:
                lines.append("\tforward only;")
        recursive = server.recursive
        lines.append(f"\trecursion {'yes' if recursive else 'no'};")

        def rules(name: str, items: "Iterable[str]") -> str:
            return f"\t{name} {{ {' '.join(f'{i};' for i in items) or 'none;'} }};"
        if recursive:
            lines += [rules("allow-recursion", server.allow_recursion), "\tempty-zones-enable no;"]
        if server.allow_query != ("any",):
            lines.append(rules("allow-query", server.allow_query))
        lines.append(rules("allow-transfer", server.allow_transfer))
        if server.also_notify:
            lines.append(rules("also-notify", server.also_notify))
        if server.listen_on is not None:
            lines.append(rules("listen-on", server.listen_on))
        lines += ["\tdnssec-validation no;", "\tlisten-on-v6 { any; };"]
        out = "options {\n" + "\n".join(lines) + "\n};\n"
        if self.log_path:
            out += (f'\nlogging {{\n\tchannel questions {{\n\t\tfile "{self.log_path}" versions 3 size 5m;\n\t\tseverity info;\n\t\tprint-time yes;\n'
                    "\t\tprint-category yes;\n\t\tprint-severity yes;\n\t};\n\tcategory queries { questions; };\n};\n")
        return out

    def local_text(self) -> str:
        """named.conf.local for the server as it is."""
        server = self.server
        assert server
        out = ["//", "// The zones of this server", "//", ""]
        for zone in [*self._written(), *(z for z in (*server.zones.values(), *server.ahead.values()) if z.kind in ("secondary", "forward"))]:
            if zone.kind == "hint":
                continue
            out += [f'zone "{zone.title}" {{', f"\ttype {zone.kind};"]
            if zone.kind == "primary" or zone.file:
                out.append(f'\tfile "{self._file_of(zone) if zone.kind == "primary" else zone.file}";')
            if zone.primaries:
                out.append(f"\tprimaries {{ {' '.join(f'{ip};' for ip in zone.primaries)} }};")
            if zone.forwarders or zone.kind == "forward":
                out.append(f"\tforwarders {{ {' '.join(f'{ip};' for ip in zone.forwarders)} }};")
            if zone.also_notify:
                out.append(f"\talso-notify {{ {' '.join(f'{ip};' for ip in zone.also_notify)} }};")
            for name, items in (("allow-transfer", zone.allow_transfer), ("allow-query", zone.allow_query)):
                if items is not None:
                    out.append(f"\t{name} {{ {' '.join(f'{i};' for i in items) or 'none;'} }};")
            out += ["};", ""]
        return "\n".join(out)

    def _default_zones_text(self) -> str:
        text = _standard(self.base, self.cache)["named.conf.default-zones"]
        hint = self.server.zones.get("") if self.server else None
        if hint and hint.kind == "hint":
            return text.replace(self.hints, self._file_of(hint))
        return text[text.index("// this computer"):] if hint else text

    # --- reading them ---------------------------------------------------------------------------------------
    def text_of(self, path: str) -> "str | None":
        """A file, if named may read it. Raises ServiceError when it may not."""
        files = self.device.files
        data = files.kept(path)
        if data is None:
            return None
        try:
            files.as_user(self.system.people.all[self.user]).check(path, "r")
        except SpectreError:
            raise ServiceError("permission denied") from None
        return data.decode("utf-8", "replace")

    def _path(self, file: str, conf: "NamedConf | None" = None) -> str:
        return posixpath.join((conf or self.conf).options.get("directory", self.cache), file)

    def check(self, file: str = "") -> NamedConf:
        """Read the settings without using them."""
        conf = read_named_conf(self.text_of, file or self.main)
        folder = conf.options.get("directory")
        if folder and not self.device.files.is_folder(folder):
            s = next(e for t in conf.tree if t.name == "options" for e in t.block or [] if e.name == "directory")
            raise NamedConfError("file not found", lines=[f"{s.where}: change directory to '{folder}' failed: file not found", "", f"{s.where}: parsing failed: file not found"])
        return conf

    def read_primary(self, zone: ZoneConf, conf: "NamedConf | None" = None) -> "tuple[Zone, list[str]]":
        """One zone from its file, and remarks about it. Raises ZoneFileError."""
        made = Zone(zone.name, zone.kind, file=zone.file)
        path = self._path(zone.file, conf)
        label = f"zone {zone.name or '.'}/IN"
        try:
            text = self.text_of(path)
            if text is None:
                raise ServiceError("file not found")
        except ServiceError as exc:
            raise ZoneFileError(exc.message, lines=[f"{label}: loading from master file {zone.file} failed: {exc.message}",
                                                    f"{label}: not loaded due to errors."], zone=zone.name) from None
        made.records, notes = read_zone(text, zone.name, zone.file, lambda name: self.text_of(self._path(name, conf)))
        self._read[path] = text
        if zone.kind == "primary":
            notes += check_zone(made, zone.file, True)
        return made, notes

    # --- running --------------------------------------------------------------------------------------------------
    def _log_all(self, lines: "Iterable[str]", category: str = "general", severity: str = "error") -> None:
        for line in lines:
            if line:
                self._note(category, severity, line)

    def start(self) -> None:
        d = self.device
        if d._files is None and self.server:
            self.server.start()
            return
        if not self.by_file and self.system.packages.has("bind9") and not self.server:
            self.install()
        note = lambda text: self._note("general", "notice", text)  # noqa: E731
        self.conf = NamedConf()
        note(f"starting {FULL_VERSION}")
        note("running as: named -f -u bind" if self.user == "bind" else "running as: named -f")
        self.since = self.system.now
        if self.by_file:
            self._note("general", "info", f"loading configuration from '{self.main}'")
            try:
                conf = self.check()
                self._check_log(conf)
            except (NamedConfError, ServiceError) as exc:
                self._log_all(exc.lines if isinstance(exc, NamedConfError) else [exc.message])
                self._note("general", "critical", f"loading configuration: {exc.message}")
                self._note("general", "critical", "exiting (due to fatal error)")
                raise ServiceError("the control process exited with error code") from None
            if not d.dns_server:
                d.dns_server = DnsServer(d, recursion=True)
                self.adopt(d.dns_server)
            d.dns_server.start()
            self._listening()
            self._use(conf, True)
        else:
            assert self.server
            self.server.start()
            self._listening()
            for zone in self.server.zones.values():
                if zone.loaded and zone.kind != "hint":
                    self._note("zoneload", "info", f"zone {zone.title}/IN: loaded serial {zone.serial}")
                if zone.kind == "primary":
                    self.server._tell(zone)
        self.configured = self.system.now
        note("all zones loaded")
        note("running")

    def _listening(self) -> None:
        server = self.server
        assert server
        for iface in [None, *self.device.stack.interfaces]:
            for ip in ["127.0.0.1"] if iface is None else [str(a.ip) for a in iface.addresses]:
                if server._listens(to_any(ip)):
                    self._note("network", "info", f"listening on IPv4 interface {iface.name if iface else 'lo'}, {ip}#53")

    def stop(self) -> None:
        if self.server and self.server.running:
            self._note("general", "info", "shutting down")
            self._note("general", "notice", "exiting")
            self.server.close()

    def reload(self) -> None:
        """Read everything again, as "rndc reload" does. When something is wrong, the server goes on as it was."""
        if not self.server or not self.server.running:
            raise ServiceError("named is not running")
        if self.by_file:
            self._note("general", "info", f"loading configuration from '{self.main}'")
            try:
                conf = self.check()
                self._check_log(conf)
            except (NamedConfError, ServiceError) as exc:
                self._log_all(exc.lines if isinstance(exc, NamedConfError) else [exc.message])
                self._note("general", "error", f"reloading configuration failed: {exc.message}")
                raise
            self._note("general", "info", "reloading configuration succeeded")
            self._use(conf, False)
            self._note("general", "info", "reloading zones succeeded")
        self.configured = self.system.now
        self._note("general", "notice", "all zones loaded")
        self._note("general", "notice", "running")

    def boot(self) -> None:
        """The computer started again: what is in the files counts now."""
        if self.server and self.server.running and self.by_file:
            self.server.close()
            try:
                self.start()
            except SpectreError as exc:
                self.system.marks.failed["named"] = exc.message

    def _use(self, conf: NamedConf, fresh: bool) -> None:
        """Make the running server what the settings say."""
        server, o = self.server, conf.options
        assert server
        before = self.conf
        self.conf = conf
        if fresh or ("queries" in conf.categories) != ("queries" in before.categories):
            self.querylog = o.get("querylog", "queries" in conf.categories)
        server.recursion = o.get("recursion", True)
        server.forwarders = [to_any(ip) for ip in o.get("forwarders", ())]
        server.forward_only = o.get("forward") == "only"
        near = o.get("allow-recursion") or o.get("allow-query-cache") or o.get("allow-query") or ("localhost", "localnets")
        server.allow_recursion = o.get("allow-recursion", near)
        server.allow_query = o.get("allow-query", ("any",))
        server.allow_transfer = o.get("allow-transfer", ("any",))
        server.also_notify = list(o.get("also-notify", ()))
        server.notify = o.get("notify", "yes") not in ("no", "explicit")
        server.listen_on = o.get("listen-on")
        server.most_ttl, server.most_no = o.get("max-cache-ttl", 604800), o.get("max-ncache-ttl", 10800)
        server.records, server._groups = [], set()
        hooks, server.on_zones = server.on_zones, None
        wanted = {z.name for z in conf.zones}
        for name in [*server.zones, *server.ahead]:
            if name not in wanted:
                server.drop_zone(name)
        for entry in conf.zones:
            self._use_zone(entry, fresh)
        if server.recursion and o.get("empty-zones-enable", True) and not server.forward_only:
            for net in PRIVATE:
                name = reverse_zone(net)
                if name not in server.zones and name not in server.ahead and not any(below(name, z.name) and z.name for z in server.zones.values()):
                    server.put_zone(empty_zone(name))
        server.on_zones = hooks

    def _use_zone(self, entry: ZoneConf, fresh: bool) -> None:
        server, o = self.server, entry.options
        assert server
        old = None if fresh else server.zones.get(entry.name) if entry.kind != "forward" else server.ahead.get(entry.name)
        primaries = o.get("primaries") or o.get("masters") or []
        rules = {"also_notify": o.get("also-notify", ()), "allow_transfer": o.get("allow-transfer"), "allow_query": o.get("allow-query"),
                 "notify": None if "notify" not in o else o["notify"] not in ("no", "explicit")}
        zone: "Zone | None" = None
        if entry.kind == "forward":
            zone = Zone(entry.name, "forward", forwarders=o.get("forwarders", ()), forward_only=o.get("forward") == "only")
        elif entry.kind == "secondary":
            if old and old.kind == "secondary" and old.primaries == [str(to_any(p)) for p in primaries] and not fresh:
                zone = old
            else:
                zone = Zone(entry.name, "secondary", primaries=primaries, file=entry.file)
                self._kept_copy(zone)
        else:
            path = self._path(entry.file)
            data = self.device.files.kept(path)
            text = data.decode("utf-8", "replace") if data is not None else None
            if old and old.loaded and not fresh and not old.automatic and text == self._read.get(path) and "$INCLUDE" not in (text or ""):
                zone = old
            else:
                zone = self._load(entry, old)
        if zone is None:
            zone = Zone(entry.name, entry.kind, file=entry.file)
            zone.loaded = False
        zone.file = entry.file
        for key, value in rules.items():
            setattr(zone, key, list(value) if key == "also_notify" else value)  # type: ignore[arg-type]
        if zone is not old:
            server.put_zone(zone)

    def _load(self, entry: ZoneConf, old: "Zone | None") -> "Zone | None":
        """A primary zone from its file. With mistakes in it, what was there before stays."""
        try:
            zone, notes = self.read_primary(entry)
        except ZoneFileError as exc:
            self._log_all(exc.lines, "zoneload")
            return old if old and not old.automatic else None
        self._log_all(notes, severity="warning")
        if entry.kind == "hint":
            return zone
        label = f"zone {zone.title}/IN"
        if old and old.loaded and not old.automatic:
            if zone.serial == old.serial:
                self._note("zoneload", "error", f"{label}: zone serial ({zone.serial}) unchanged. zone may fail to transfer to secondaries.")
            elif not newer(zone.serial, old.serial):
                self._note("zoneload", "error", f"{label}: zone serial ({zone.serial}/{old.serial}) has gone backwards")
        self._note("zoneload", "info", f"{label}: loaded serial {zone.serial}")
        return zone

    def _kept_copy(self, zone: Zone) -> None:
        """A backup server starts with what it copied before it was switched off."""
        path = self._path(zone.file) if zone.file else ""
        data = self.device.files.kept(path) if path else None
        if data is None:
            return
        try:
            zone.records, _ = read_zone(data.decode("utf-8", "replace"), zone.name, zone.file)
            if not zone.soa:
                return
        except ZoneFileError as exc:
            self._log_all(exc.lines, "zoneload")
            return
        zone.loaded, zone.refreshed = True, max(self.device.files.own.facts_of(self.device.files.real(path)).changed, 0.0)
        self._note("zoneload", "info", f"zone {zone.title}/IN: loaded serial {zone.serial}")

    def _keep_copy(self, zone: Zone) -> None:
        if not zone.file or not self.device._files:
            return
        path = self._path(zone.file)
        files = self.device.files
        try:
            if self.by_file:
                files.as_user(self.system.people.all[self.user]).check(path, "w")
            else:
                files.own.folders_to(posixpath.dirname(path))
            files.own.put(files.real(path), write_zone(zone).encode())
            files.own.own(files.real(path), self.user, self.user)
        except SpectreError:
            self._note("general", "error", f"dumping master file: {posixpath.dirname(path)}/tmp-{'%08x' % (zone.serial % 2 ** 32)}: open: permission denied")

    # --- the log ---------------------------------------------------------------------------------------------------
    def _check_log(self, conf: NamedConf) -> None:
        """A log file needs a folder that named may write in."""
        for channel in conf.channels.values():
            if channel.kind == "file" and any(channel.name in names for names in conf.categories.values()):
                path, files = self._path(channel.path, conf), self.device.files
                why = "file not found" if not files.is_folder(posixpath.dirname(path)) else ""
                try:
                    files.as_user(self.system.people.all[self.user]).check(path, "w")
                except SpectreError:
                    why = why or "permission denied"
                if why:
                    raise NamedConfError(why, lines=[f"isc_stdio_open '{path}' failed: {why}", f"checking logging configuration failed: {why}"])

    def log_questions(self, path: str) -> None:
        """Write every question in a file, set up from Python."""
        own = self.device.files.own
        self._folders(own)
        folder = posixpath.dirname(path)
        own.folders_to(folder)
        own.own(folder, self.user, self.user)
        self.log_path, self.querylog = path, True
        self.conf.channels["questions"] = Channel("questions", "file", path, 6, True, True, True, 3, 5 * 1024 ** 2)
        self.conf.categories["queries"] = ["questions"]

    def _note(self, category: str, severity: str, text: str) -> None:
        if category == "queries" and not self.querylog:
            return
        names = self.conf.categories.get(category) or self.conf.categories.get("default") or ["default_syslog"]
        for name in names:
            channel = self.conf.channels[name]
            if RANKS[severity] > channel.severity or channel.kind == "null":
                continue
            prefix = (f"{severity}: " if channel.level else "")
            prefix = (f"{category}: " if channel.category else "") + prefix
            if channel.kind == "syslog":
                self.system.note("named", prefix + text, RANKS[severity])
                continue
            if channel.time:
                now = self.device.wall.date()
                prefix = f"{now:%d-%b-%Y %H:%M:%S}.{now.microsecond // 1000:03d} {prefix}"
            self._write(channel, f"{prefix}{text}\n".encode())

    def _write(self, channel: Channel, line: bytes) -> None:
        files = self.device.files
        own, path = files.own, files.real(self._path(channel.path))
        if posixpath.dirname(path) not in own.folders:
            return
        before = own.data.get(path, b"")
        if channel.size and len(before) + len(line) > channel.size:
            if channel.versions:
                for n in range(channel.versions - 1, 0, -1):
                    if f"{path}.{n - 1}" in own.data:
                        own.data[f"{path}.{n}"], own.facts[f"{path}.{n}"] = own.data[f"{path}.{n - 1}"], own.facts[f"{path}.{n - 1}"]
                own.data[f"{path}.0"], own.facts[f"{path}.0"] = before, own.facts_of(path)
                before = b""
            else:
                return  # without other versions, it is simply full
        elif len(before) > LARGEST:
            before = before[before.index(b"\n", len(before) // 2) + 1:]
        facts = own.facts_of(path) if path in own.data else Facts(self.user, self.user, 0o644)
        own.data[path] = before + line
        own.facts[path] = replace(facts, changed=own.now())

    # --- rndc ---------------------------------------------------------------------------------------------------------
    def control(self, words: "list[str]") -> "tuple[str, bool]":
        """What "rndc" does. Returns what it prints, and whether it worked."""
        server = self.server
        if not server or not server.running:
            return "rndc: connect failed: 127.0.0.1#953: connection refused", False
        what, rest = words[0], words[1:]
        self._note("general", "info", f"received control channel command '{' '.join(words)}'")

        def failed(why: str, more: str = "") -> "tuple[str, bool]":
            return f"rndc: '{what}' failed: {why}" + (f"\n{more}" if more else ""), False
        zone = server.zones.get(clean(rest[0])) if rest else None
        if zone is None and rest and what in ("reload", "refresh", "retransfer", "notify", "zonestatus", "freeze", "thaw", "sync"):
            return failed("not found", f"no matching zone '{rest[0]}' in any view")
        if what == "status":
            return self._status(server), True
        if what == "reload" and zone:
            return self._reload_zone(server, zone)
        if what in ("reload", "reconfig"):
            try:
                self.reload()
            except (NamedConfError, ServiceError) as exc:
                return failed(exc.message)
            return "server reload successful" if what == "reload" else "", True
        if what in ("refresh", "retransfer") and zone:
            if zone.kind != "secondary":
                return (f"rndc: '{what}' failed: failure\n{what}: inappropriate zone type: {zone.kind}", False)
            server.copies[zone.name].look(force=what == "retransfer")
            return "zone refresh queued" if what == "refresh" else "", True
        if what == "notify" and zone:
            server.send_notify(zone)
            return "zone notify queued", True
        if what == "zonestatus" and zone:
            return self._zone_status(zone), True
        if what in ("freeze", "thaw"):
            return failed("not dynamic") if zone else ("", True)
        if what in ("sync", "scan"):
            return "", True
        if what == "querylog":
            self.querylog = {"on": True, "off": False}.get(rest[0] if rest else "", not self.querylog)
            self._note("general", "info", f"query logging is now {'on' if self.querylog else 'off'}")
            return "", True
        if what in ("flush", "flushname", "flushtree"):
            name = clean(rest[0]) if rest else None
            if what != "flush" and name is None:
                return failed("unexpected end of input")
            server.recursor.flush(name if what != "flush" else None, what == "flushtree")
            self._note("general", "info", "flushing caches in all views succeeded" if what == "flush" else
                       f"flushing {'tree' if what == 'flushtree' else 'name'} '{rest[0]}' in all cache views succeeded")
            return "", True
        if what in ("dumpdb", "stats"):
            path = f"{self._path('')}{'named_dump.db' if what == 'dumpdb' else 'named.stats'}"
            files = self.device.files
            files.own.folders_to(files.real(posixpath.dirname(path)))
            files.own.put(files.real(path), (self._dump(server) if what == "dumpdb" else self._stats(server)).encode())
            files.own.own(files.real(path), self.user, self.user)
            self._note("general", "info", "dumpdb complete" if what == "dumpdb" else "dumpstats complete")
            return "", True
        if what in ("stop", "halt"):
            self.stop()
            return "", True
        self._note("general", "warning", f"unknown control channel command '{what}'")
        return failed("unknown command")

    def _reload_zone(self, server: DnsServer, zone: Zone) -> "tuple[str, bool]":
        entry = next((z for z in self.conf.zones if z.name == zone.name), None)
        if self.by_file and not entry and zone.kind == "primary":  # the files only count since somebody changed one
            self.reload()
            return "zone reload queued", True
        if zone.kind != "primary" or not entry:
            return ("zone reload up-to-date", True) if zone.kind == "primary" else ("zone refresh queued", True)
        data = self.device.files.kept(self._path(entry.file))
        if zone.loaded and data is not None and data.decode("utf-8", "replace") == self._read.get(self._path(entry.file)):
            return "zone reload up-to-date", True
        self._use_zone(entry, False)
        return "zone reload queued", True

    def _when(self, at: float) -> str:
        return f"{self.device.wall.date(at):%a, %d %b %Y %H:%M:%S} GMT"

    def _status(self, server: DnsServer) -> str:
        automatic = sum(z.automatic for z in server.zones.values())
        from .layout import KERNEL
        return "\n".join((
            f"version: {FULL_VERSION}", f"running on {self.device.hostname}: {'Linux x86_64' if self.system.os == 'linux' else 'Darwin arm64'} {KERNEL[self.system.os]}",
            f"boot time: {self._when(self.since)}", f"last configured: {self._when(self.configured)}", f"configuration file: {self.main}",
            f"CPUs found: {self.system.hardware.cores}", f"worker threads: {self.system.hardware.cores}", f"UDP listeners per interface: {self.system.hardware.cores}",
            f"number of zones: {len(server.zones) + len(server.ahead)} ({automatic} automatic)", "debug level: 0",
            f"xfers running: {sum(bool(c.busy) for c in server.copies.values())}", "xfers deferred: 0", "soa queries in progress: 0",
            f"query logging is {'ON' if self.querylog else 'OFF'}", f"recursive clients: {len(server.recursor.running)}/900/1000", "tcp clients: 0/150",
            "TCP high-water: 0", "server is up and running"))

    def _zone_status(self, zone: Zone) -> str:
        out = [f"name: {zone.title}", f"type: {zone.kind}"]
        if zone.file:
            out.append(f"files: {zone.file}")
        if zone.loaded:
            out += [f"serial: {zone.serial}", f"nodes: {len({r.name for r in zone.records})}", f"last loaded: {self._when(zone.changed)}"]
        if zone.kind == "secondary":
            out.append(f"next refresh: {self._when(zone.next_look)}")
            if zone.loaded and zone.soa:
                out.append(f"expires: {self._when(zone.refreshed + zone.soa.expire)}")
        return "\n".join([*out, "secure: no", "dynamic: no", "reconfigurable via modzone: no"])

    def _dump(self, server: DnsServer) -> str:
        """Everything in the cache, as "rndc dumpdb -cache" writes it."""
        engine, now = server.recursor, self.system.now
        out = [";", "; Start view _default", ";", ";", "; Cache dump of view '_default' (cache _default)", ";", "; using a 0 second stale ttl",
               f"$DATE {self.device.wall.date():%Y%m%d%H%M%S}"]
        for (name, type), known in sorted(engine.cache.items(), key=lambda item: (tuple(reversed(item[0][0].split("."))), item[0][1])):
            left = int(known.until - now)
            if left <= 0 or type == "ANY":
                continue
            if known.records:
                out += ["; authanswer" if type != "NS" else "; authauthority", *(f"{dotted(r.name):<23} {left}\tIN {r.type}\t{r.text}" for r in known.records)]
            else:
                out += ["; answer", f"{dotted(name):<23} {left}\t\\-{'ANY' if type == '*' else type}\t;-${'NXDOMAIN' if type == '*' else 'NXRRSET'}",
                        *(f"; {dotted(r.name)} SOA {r.text}" for r in known.soa or ())]
        for host, (until, addresses) in sorted(engine.glue.items()):
            if until > now:
                out += ["; glue", *(f"{dotted(host):<23} {int(until - now)}\t{'AAAA' if ':' in a else 'A'}\t{a}" for a in addresses)]
        return "\n".join([*out, ";", "; Dump complete"]) + "\n"

    def _stats(self, server: DnsServer) -> str:
        asked = Counter(q.type for q in server.questions)
        codes = Counter(CODES.get(q.rcode, "NOERROR") for q in server.questions if q.rcode >= NOERROR)
        stamp = int(self.device.wall.date().timestamp())
        return "\n".join([f"+++ Statistics Dump +++ ({stamp})", "++ Incoming Requests ++", f"{len(server.questions):>20} QUERY", "++ Incoming Queries ++",
                          *(f"{count:>20} {type}" for type, count in sorted(asked.items())), "++ Outgoing Rcodes ++",
                          *(f"{count:>20} {code}" for code, count in sorted(codes.items())), "++ Cache DB RRsets ++", "[View: default]",
                          f"{len(server.recursor.cache):>20} RRsets", f"--- Statistics Dump --- ({stamp})"]) + "\n"


__all__ = ["Bind", "NamedConf", "NamedConfError", "read_named_conf"]
