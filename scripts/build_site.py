"""Build the spectre-net website.

    python scripts/build_site.py                 # write the site to _site/
    python scripts/build_site.py --runtime       # the same, with Python for the lab terminal
    python scripts/build_site.py --check         # build into a temporary folder and fail on broken links

Standard library only, like the package. The Markdown and page shell began as the cindertrace site's builder. Pages
come from site/, docs/, the sections of README.md and the code itself; docs/website.md says which from where. Every
internal link and #anchor is checked at the end.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import hashlib
import html
import io
import json
import os
import re
import shutil
import sys
import tarfile
import tempfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "scripts"), str(ROOT / "site" / "play")]

import play  # noqa: E402  (the lab terminal's own file, which also records the landing page's traffic)
import site_reference  # noqa: E402
import spectrenet  # noqa: E402
from spectrenet.labs import LABS  # noqa: E402

SITE_SRC = ROOT / "site"
REPO = "https://github.com/EthicSyber/spectre-net"
PYPI = "https://pypi.org/project/spectre-net/"
SITE_URL = "https://ethicsyber.github.io/spectre-net/"
TAGLINE = "A network simulator in pure Python: switches, routers, firewalls and PCs that trade real packets."

# The lab terminal's Python: a WebAssembly build of CPython, taken from its npm release at a pinned
# version and checked against the release's published hash. Only the files below are served.
RUNTIME_VERSION = "314.0.8"
RUNTIME_URL = f"https://registry.npmjs.org/pyodide/-/pyodide-{RUNTIME_VERSION}.tgz"
RUNTIME_SHA512 = "74Wq1kXOC+CCEzAfxuRAO701nAcCMLjf8NrwvWpu8S41dVMXwXmLQ05dYB+F4e46AdnGo0oq7YHSVUpHsoarLQ=="
RUNTIME_FILES = ["pyodide.mjs", "pyodide.asm.mjs", "pyodide.asm.wasm", "python_stdlib.zip", "pyodide-lock.json",
                 "package.json"]
RUNTIME_NOTICE = f"""The lab terminal runs Python in the browser with Pyodide {RUNTIME_VERSION}
(https://pyodide.org), a WebAssembly build of CPython by the Pyodide contributors.

Pyodide is released under the Mozilla Public License 2.0 (https://mozilla.org/MPL/2.0/). The files in
this folder are unmodified copies from its npm release:
{RUNTIME_URL}
Source code: https://github.com/pyodide/pyodide/tree/{RUNTIME_VERSION}

CPython, which Pyodide contains, is under the Python Software Foundation License
(https://docs.python.org/3/license.html).
"""
CACHE = ROOT / ".cache" / "site"

# (section, [(slug, source, title in the sidebar), ...]); order is the sidebar's order. A source is a file, a section of
# the README after #, or a function of site_reference.
PAGES = [
    ("Start", [
        ("quickstart", "docs/quickstart.md", "Quick start"),
        ("labs", "README.md#Try it", "Labs to try"),
    ]),
    ("Guides", [
        ("python", "README.md#Use it from Python", "Use it from Python"),
        ("ipv6", "docs/ipv6.md", "IPv6"),
        ("systems", "docs/systems.md", "Linux, Windows and Mac"),
        ("saving", "docs/saving.md", "Save a configuration"),
        ("dns", "docs/dns.md", "DNS and its logs"),
        ("virtual", "docs/virtual.md", "Virtual machines"),
        ("cloud", "docs/cloud.md", "A cloud"),
        ("signing-in", "docs/signing-in.md", "Signing in"),
        ("port-logins", "docs/port-logins.md", "Logins on switch ports"),
        ("https", "docs/https.md", "HTTPS and certificates"),
        ("looking", "docs/looking.md", "Look at the network"),
        ("security", "docs/security.md", "Red ghosts"),
        ("games", "docs/games.md", "In a game"),
        ("names", "docs/names.md", "Your own names"),
        ("realism", "README.md#What behaves like the real thing", "What behaves like the real thing"),
        ("limits", "README.md#What is not modelled", "What is not modelled"),
        ("checked", "docs/checked.md", "What is checked"),
    ]),
    ("Reference", [
        ("api", "api()", "Library API"),
        ("events", "events()", "Events"),
        ("errors", "errors()", "Errors"),
        ("commands", "commands()", "Commands"),
    ]),
    ("Project", [
        ("inside", "README.md#Where things are", "Inside the code"),
        ("website", "docs/website.md", "This website"),
    ]),
]
# (slug, title, description, scripts)
GAMES = [
    ("arcade", "Games", "Three games played inside simulated networks: a race against red ghosts, a detective story and a season of storms.",
     "wires.js arcade.js"),
    ("shift", "The night shift", "A game played inside a simulated network: you are the good ghost, and you guard two buildings against the red ones.",
     "wires.js play/kit.js play/shift.js"),
    ("coldwire", "Cold wire", "A detective game in a simulated network: a red ghost has broken one thing, and you find it by asking the devices.",
     "wires.js arcade.js play/kit.js play/coldwire.js"),
    ("stormy", "Storm season", "A building game in a simulated network: lay cables between villages, and see whether they hold when lightning cuts some.",
     "wires.js arcade.js play/kit.js play/stormy.js"),
]
SOURCE_TO_SLUG = {src: slug for _, items in PAGES for slug, src, _ in items}
MISSING: list[str] = []  # links to things that don't exist, found while rewriting

# The hardware on the landing page: class, drawing, a word about it. Left out if this version doesn't have it.
HARDWARE = [
    ("PC", "pc", "Linux, Windows or macOS"), ("Switch", "switch", "VLANs, spanning tree"), ("Layer3Switch", "switch3", "Routes between VLANs"),
    ("Router", "router", "Cisco, Juniper, Arista, MikroTik"), ("Firewall", "firewall", "ASA style"), ("HomeRouter", "home", "NAT, Wi-Fi, port forwarding"),
    ("AccessPoint", "ap", "2.4 and 5 GHz"), ("WirelessController", "controller", "Runs the access points"), ("Laptop", "laptop", "Roams between them"),
    ("Smartphone", "smartphone", "Wi-Fi only"), ("Phone", "phone", "SIP calls you can rate"), ("Camera", "camera", "Streams over RTSP"),
    ("Printer", "printer", "Runs out of paper"), ("Hub", "hub", "Collisions included"), ("UnmanagedSwitch", "hub", "No settings at all"),
    ("MediaConverter", "converter", "Copper to fibre"), ("PowerInjector", "injector", "Power for one cable"), ("Microwave", "microwave", "Ruins 2.4 GHz"),
    ("LoadBalancer", "loadbalancer", "HAProxy style"), ("ProxyServer", "proxy", "Squid style"), ("Storage", "storage", "RAID, NFS, iSCSI"),
    ("Monitor", "monitor", "SNMP and logs"), ("Modem", "modem", "Cable, DSL or fibre"), ("HeadEnd", "headend", "The other end of the line"),
    ("CellTower", "tower", "4G and 5G"), ("MobileModem", "mobilemodem", "Moves between towers"), ("VpnGateway", "vpn", "WireGuard"),
    ("Internet", "internet", "36 cities, real distances"), ("Cloud", "cloud", "Machines and storage to rent"),
]
HARDWARE_NAMES = {"Layer3Switch": "Layer 3 switch", "HomeRouter": "Home router", "AccessPoint": "Access point",
                  "LoadBalancer": "Load balancer", "ProxyServer": "Proxy", "Storage": "Storage box", "Monitor": "Monitoring server",
                  "HeadEnd": "CMTS, DSLAM and OLT", "CellTower": "Mobile tower", "MobileModem": "Mobile modem",
                  "VpnGateway": "VPN gateway", "Internet": "The internet", "Cloud": "Cloud",
                  "WirelessController": "Wireless controller", "UnmanagedSwitch": "Unmanaged switch",
                  "MediaConverter": "Media converter", "PowerInjector": "Power injector", "Microwave": "Microwave oven"}
SCENES = [("Ping a server", [("pc1", "ping -c 2 www.office.lab")]), ("Open a web page", [("pc3", "curl http://www.office.lab/")]),
          ("Trace a route", [("pc2", "tracert -d www.office.lab")]),
          ("Ping with a cable cut", [("", "unplug sw1 core"), ("", "wait 60"), ("pc1", "ping -c 2 www.office.lab")]),
          ("Fool a computer", [("", "haunt gateway")], "haunted")]
EXAMPLE = """from spectrenet import Network, PC, Switch

net = Network(seed=1)
net.add(PC("ada", "10.0.0.1/24"))
net.add(PC("grace", "10.0.0.2/24", os="windows"))
sw = net.add(Switch("sw1"))
for name, port in ("ada", "g0/1"), ("grace", "g0/2"):
    sw.portfast(port)
    net.connect(name, f"sw1:{port}")

net.on("arp.learned", print)
print(net["ada"].ping("10.0.0.2"))"""


# --------------------------------------------------------------------------------------------
# Headings and anchors
# --------------------------------------------------------------------------------------------

def slugify(text: str) -> str:
    """The anchor GitHub gives a heading, so links written for GitHub work on the site too."""
    text = re.sub(r"<[^>]+>", "", text).strip().lower()
    text = re.sub(r"[^\w\- ]", "", text)
    return text.replace(" ", "-")


class Anchors:
    def __init__(self) -> None:
        self.seen: dict[str, int] = {}

    def make(self, text: str) -> str:
        base = slugify(text)
        n = self.seen.get(base, 0)
        self.seen[base] = n + 1
        return base if n == 0 else f"{base}-{n}"


# --------------------------------------------------------------------------------------------
# Syntax highlighting
# --------------------------------------------------------------------------------------------

PY_KW = ("and as assert async await break class continue def del elif else except finally for from "
         "global if import in is lambda nonlocal not or pass raise return try while with yield "
         "None True False").split()
SH_KW = ("if then else elif fi for while do done case esac in function return export source "
         "set unset local").split()

TOKEN_RES = {
    "python": [
        ("cm", r"#[^\n]*"),
        ("st", r'[rbfuRBFU]{0,2}"""[\s\S]*?"""|[rbfuRBFU]{0,2}\'\'\'[\s\S]*?\'\'\''
               r'|[rbfuRBFU]{0,2}"(?:\\.|[^"\\\n])*"|[rbfuRBFU]{0,2}\'(?:\\.|[^\'\\\n])*\''),
        ("dc", r"@[\w.]+"),
        ("nu", r"\b\d+(?:\.\d+)?\b"),
        ("kw", r"\b(?:" + "|".join(PY_KW) + r")\b"),
        ("fn", r"\b[A-Za-z_]\w*(?=\()"),
        ("op", r"[|&~]"),
    ],
    "bash": [
        ("cm", r"(?<![\w$])#[^\n]*"),
        ("st", r'"(?:\\.|[^"\\])*"|\'[^\']*\''),
        ("va", r"\$\{?\w+\}?"),
        ("kw", r"\b(?:" + "|".join(SH_KW) + r")\b"),
        ("fn", r"(?:(?<=^)|(?<=\n)|(?<=&& )|(?<=\| ))[\w.\-/]+"),
        ("fl", r"(?<=\s)--?[\w\-]+"),
    ],
    "text": [("pr", r"(?m:^(?:lab> ?|\w+@\w+:~\$ ?|\w+(?:\(config[\w-]*\))?[>#](?=\w)))")],
}
LANG_ALIASES = {"py": "python", "sh": "bash", "": "bash"}
LANG_LABELS = {"python": "Python", "bash": "Shell", "text": "Text"}
_COMPILED = {lang: re.compile("|".join(f"(?P<{name}>{rx})" for name, rx in parts))
             for lang, parts in TOKEN_RES.items()}


def highlight(code: str, lang: str) -> str:
    lang = LANG_ALIASES.get(lang, lang)
    rx = _COMPILED.get("python" if lang == "signature" else lang)
    if rx is None:
        return html.escape(code, quote=False)
    out, pos = [], 0
    for m in rx.finditer(code):
        if m.start() == m.end():
            continue
        out.append(html.escape(code[pos:m.start()], quote=False))
        out.append(f'<span class="t-{m.lastgroup}">{html.escape(m.group(), quote=False)}</span>')
        pos = m.end()
    out.append(html.escape(code[pos:], quote=False))
    return "".join(out)


def code_block(code: str, lang: str) -> str:
    lang = LANG_ALIASES.get(lang.lower(), lang.lower())
    label = LANG_LABELS.get(lang, lang)
    kind = lang
    return (f'<div class="code" data-lang="{html.escape(kind)}">'
            f'<div class="code-bar"><span>{html.escape(label)}</span>'
            f'<button class="copy" type="button" aria-label="Copy code">Copy</button></div>'
            f'<pre><code>{highlight(code, lang)}</code></pre></div>')


# --------------------------------------------------------------------------------------------
# Markdown
# --------------------------------------------------------------------------------------------

ALLOWED_TAGS = re.compile(r"&lt;(/?)(sub|sup|b|i|em|strong|kbd|br)\s*/?&gt;")
CALLOUTS = {"NOTE": "Note", "TIP": "Tip", "IMPORTANT": "Important", "WARNING": "Warning",
            "CAUTION": "Caution"}


class Page:
    """One rendered Markdown file: its HTML, title, table of contents and anchors."""

    def __init__(self, slug: str, source: str, rewrite) -> None:
        self.slug, self.source, self.rewrite = slug, source, rewrite
        self.anchors = Anchors()
        self.ids: set[str] = set()
        self.toc: list[tuple[int, str, str]] = []
        self.sections: list[dict] = []
        self.title = ""
        self.links: list[str] = []
        self.deep = True  # show the third level in the table of contents

    # ---- inline ----

    def inline(self, text: str) -> str:
        codes: list[str] = []

        def stash_code(m: re.Match) -> str:
            codes.append(f"<code>{html.escape(m.group(2).strip() if m.group(1) != '`' else m.group(2), quote=False)}</code>")
            return f"\x00{len(codes) - 1}\x00"

        text = re.sub(r"(`+)(.+?)\1", stash_code, text)
        text = html.escape(text, quote=False)
        text = ALLOWED_TAGS.sub(r"<\1\2>", text)

        def image(m: re.Match) -> str:
            alt, src = m.group(1), m.group(2)
            return f'<img src="{html.escape(self.rewrite(src, self), quote=True)}" alt="{alt}">'

        def link(m: re.Match) -> str:
            label, href = m.group(1), m.group(2)
            target = self.rewrite(href, self)
            self.links.append(target)
            ext = ' target="_blank" rel="noopener"' if target.startswith("http") else ""
            return f'<a href="{html.escape(target, quote=True)}"{ext}>{label}</a>'

        text = re.sub(r"!\[([^\]]*)\]\(([^)\s]+)\)", image, text)
        text = re.sub(r"\[((?:[^\[\]]|\[[^\]]*\])+)\]\(([^)\s]+)\)", link, text)
        text = re.sub(r"\*\*([\s\S]+?)\*\*", r"<strong>\1</strong>", text)
        text = re.sub(r"(?<![\w*])\*(?!\s)(.+?)(?<!\s)\*(?![\w*])", r"<em>\1</em>", text)
        text = re.sub(r"(?<![\w])_(?!\s)([^_]+?)(?<!\s)_(?![\w])", r"<em>\1</em>", text)
        text = text.replace(" \u2192 ", " &rarr; ")
        return re.sub(r"\x00(\d+)\x00", lambda m: codes[int(m.group(1))], text)

    # ---- blocks ----

    def render(self, md: str) -> str:
        return "\n".join(self.blocks(md.replace("\t", "    ").split("\n")))

    def heading(self, level: int, raw: str) -> str:
        inner = self.inline(raw.strip().rstrip("#").strip())
        plain = html.unescape(re.sub(r"<[^>]+>", "", inner))
        hid = self.anchors.make(plain)
        self.ids.add(hid)
        if level == 1 and not self.title:
            self.title = plain
            return f'<h1 id="{hid}">{inner}</h1>'
        if level in (2, 3) and (level == 2 or self.deep):
            self.toc.append((level, hid, inner))
        self.sections.append({"t": plain, "id": hid, "x": ""})
        return (f'<h{level} id="{hid}">{inner}'
                f'<a class="anchor" href="#{hid}" aria-label="Link to this section">#</a></h{level}>')

    def note_text(self, text: str) -> None:
        if self.sections and len(self.sections[-1]["x"]) < 180:
            plain = html.unescape(re.sub(r"<[^>]+>", "", text))
            self.sections[-1]["x"] = (self.sections[-1]["x"] + " " + plain).strip()[:180]

    def blocks(self, lines: list[str]) -> list[str]:
        out: list[str] = []
        i, n = 0, len(lines)
        while i < n:
            line = lines[i]
            stripped = line.strip()
            if not stripped:
                i += 1
                continue

            fence = re.match(r"^(\s*)(```+|~~~+)\s*([\w+-]*)", line)
            if fence:
                indent, mark, lang = len(fence.group(1)), fence.group(2), fence.group(3)
                body: list[str] = []
                i += 1
                while i < n and not lines[i].strip().startswith(mark):
                    body.append(lines[i][indent:] if lines[i][:indent].strip() == "" else lines[i])
                    i += 1
                i += 1
                out.append(code_block("\n".join(body), lang))
                continue

            h = re.match(r"^(#{1,6})\s+(.*)$", line)
            if h:
                out.append(self.heading(len(h.group(1)), h.group(2)))
                i += 1
                continue

            if re.match(r"^\s*(?:-{3,}|\*{3,}|_{3,})\s*$", line):
                out.append("<hr>")
                i += 1
                continue

            if line.startswith("    "):
                body = []
                while i < n and (lines[i].startswith("    ") or not lines[i].strip()):
                    body.append(lines[i][4:])
                    i += 1
                while body and not body[-1].strip():
                    body.pop()
                first = body[0] if body else ""
                out.append(code_block("\n".join(body), "python" if re.search(r"[=(]", first) else ""))
                continue

            if stripped.startswith("|") and i + 1 < n and re.match(r"^\s*\|?[\s:|-]+\|[\s:|-]*$", lines[i + 1]):
                rows = []
                while i < n and lines[i].strip().startswith("|"):
                    rows.append(lines[i])
                    i += 1
                out.append(self.table(rows))
                continue

            if stripped.startswith(">"):
                quoted = []
                while i < n and lines[i].strip().startswith(">"):
                    quoted.append(re.sub(r"^\s*>\s?", "", lines[i]))
                    i += 1
                out.append(self.quote(quoted))
                continue

            if re.match(r"^\s*(?:[-*+]|\d+[.)])\s+", line):
                i, rendered = self.list_block(lines, i)
                out.append(rendered)
                continue

            if re.match(r"^\s*<(?:p|div|picture|details|summary|table)\b", line, re.I):
                block = []
                while i < n and lines[i].strip():
                    block.append(lines[i])
                    i += 1
                out.append(self.html_block("\n".join(block)))
                continue

            para = []
            while i < n and lines[i].strip() and not self.starts_block(lines, i):
                para.append(lines[i].strip())
                i += 1
            text = self.inline("\n".join(para))
            text = re.sub(r"(?:\\|  )\n", "<br>\n", text)
            self.note_text(text)
            out.append(f"<p>{text}</p>")
        return out

    def starts_block(self, lines: list[str], i: int) -> bool:
        line = lines[i]
        s = line.strip()
        return bool(
            re.match(r"^(#{1,6})\s", line) or s.startswith("```") or s.startswith("~~~")
            or s.startswith(">") or re.match(r"^\s*(?:[-*+]|\d+[.)])\s+", line)
            or (s.startswith("|") and i + 1 < len(lines) and "-" in lines[i + 1] and lines[i + 1].strip().startswith("|"))
            or re.match(r"^\s*(?:-{3,}|\*{3,})\s*$", line)
        )

    def html_block(self, block: str) -> str:
        """Raw HTML from the README: keep it, but send its links through the same rewriting."""
        def fix(m: re.Match) -> str:
            target = self.rewrite(m.group(2), self)
            if m.group(1) == "href":
                self.links.append(target)
            return f'{m.group(1)}="{html.escape(target, quote=True)}"'
        return re.sub(r'(href|src|srcset)="([^"]+)"', fix, block)

    def split_row(self, row: str) -> list[str]:
        row = row.strip()
        if row.startswith("|"):
            row = row[1:]
        if row.endswith("|") and not row.endswith("\\|"):
            row = row[:-1]
        return [c.strip().replace("\\|", "|") for c in re.split(r"(?<!\\)\|", row)]

    def table(self, rows: list[str]) -> str:
        head = self.split_row(rows[0])
        aligns = []
        for spec in self.split_row(rows[1]):
            left, right = spec.startswith(":"), spec.endswith(":")
            aligns.append("center" if left and right else "right" if right else "")
        def cell(tag: str, text: str, k: int) -> str:
            a = aligns[k] if k < len(aligns) and aligns[k] else ""
            style = f' style="text-align:{a}"' if a else ""
            return f"<{tag}{style}>{self.inline(text)}</{tag}>"
        th = "".join(cell("th", c, k) for k, c in enumerate(head))
        body = []
        for r in rows[2:]:
            cells = self.split_row(r)
            body.append("<tr>" + "".join(cell("td", c, k) for k, c in enumerate(cells)) + "</tr>")
            self.note_text(" ".join(cells))
        return (f'<div class="table-wrap"><table><thead><tr>{th}</tr></thead>'
                f'<tbody>{"".join(body)}</tbody></table></div>')

    def quote(self, quoted: list[str]) -> str:
        m = re.match(r"^\[!(\w+)\]\s*$", quoted[0].strip()) if quoted else None
        if m and m.group(1).upper() in CALLOUTS:
            kind = m.group(1).upper()
            inner = "\n".join(self.blocks(quoted[1:]))
            return (f'<div class="callout callout-{kind.lower()}">'
                    f'<div class="callout-title">{CALLOUTS[kind]}</div>{inner}</div>')
        return f"<blockquote>{''.join(self.blocks(quoted))}</blockquote>"

    def list_block(self, lines: list[str], i: int) -> tuple[int, str]:
        first = re.match(r"^(\s*)([-*+]|\d+[.)])\s+", lines[i])
        base = len(first.group(1))
        ordered = first.group(2)[0].isdigit()
        start = int(re.match(r"\d+", first.group(2)).group()) if ordered else 1
        items: list[list[str]] = []
        loose = False
        n = len(lines)
        while i < n:
            line = lines[i]
            m = re.match(r"^(\s*)([-*+]|\d+[.)])\s+(.*)$", line)
            if m and len(m.group(1)) == base and (m.group(2)[0].isdigit() == ordered):
                content_indent = len(line) - len(m.group(3))
                items.append([m.group(3)])
                i += 1
                while i < n:
                    nxt = lines[i]
                    if not nxt.strip():
                        # a blank line continues the item only if indented content follows
                        j = i + 1
                        while j < n and not lines[j].strip():
                            j += 1
                        if j < n and (len(lines[j]) - len(lines[j].lstrip())) > base:
                            items[-1].extend([""] * (j - i))
                            loose = loose or not re.match(r"^\s*(?:[-*+]|\d+[.)])\s", lines[j])
                            i = j
                            continue
                        if j < n and re.match(r"^(\s*)([-*+]|\d+[.)])\s", lines[j]) and \
                                len(lines[j]) - len(lines[j].lstrip()) == base:
                            i = j
                            loose = True
                        break
                    indent = len(nxt) - len(nxt.lstrip())
                    if indent <= base and (re.match(r"^\s*(?:[-*+]|\d+[.)])\s", nxt) or self.starts_block(lines, i)):
                        break
                    cut = min(indent, content_indent)
                    items[-1].append(nxt[cut:] if indent > base else nxt.strip())
                    i += 1
                if i < n and not lines[i].strip():
                    break
            else:
                break
        tag = "ol" if ordered else "ul"
        attr = f' start="{start}"' if ordered and start != 1 else ""
        html_items = []
        for item in items:
            inner = self.blocks(item)
            if not loose and inner and inner[0].startswith("<p>"):
                inner[0] = inner[0][3:-4]
            html_items.append("<li>" + "\n".join(inner) + "</li>")
        return i, f"<{tag}{attr}>" + "".join(html_items) + f"</{tag}>"


# --------------------------------------------------------------------------------------------
# Links
# --------------------------------------------------------------------------------------------

def make_rewriter():
    """Map a link written for GitHub to its place on the site."""
    anchors = {f"README.md#{slugify(src.split('#')[1])}": slug for src, slug in SOURCE_TO_SLUG.items() if "#" in src}

    def rewrite(href: str, page: Page) -> str:
        if href.startswith(SITE_URL):
            return href.removeprefix(SITE_URL) or "index.html"
        if re.match(r"^[a-z]+:", href) or href.startswith("#"):
            return href
        path, _, frag = href.partition("#")
        base = ROOT / page.source.split("#")[0]
        resolved = os.path.normpath(base.parent / path)
        resolved = Path(resolved).relative_to(ROOT).as_posix()
        frag = f"#{frag}" if frag else ""
        if resolved + frag in anchors:
            return f"{anchors[resolved + frag]}.html"
        if resolved in SOURCE_TO_SLUG:
            return f"{SOURCE_TO_SLUG[resolved]}.html{frag}"
        if not (ROOT / resolved).exists():
            MISSING.append(f"{page.source}: {href} (no such file in the repository)")
        return f"{REPO}/{'tree' if (ROOT / resolved).is_dir() else 'blob'}/main/{resolved}{frag}"
    return rewrite


# --------------------------------------------------------------------------------------------
# Page shell
# --------------------------------------------------------------------------------------------

GITHUB_SVG = ('<svg viewBox="0 0 16 16" width="18" height="18" aria-hidden="true"><path fill="currentColor" '
              'd="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49'
              '-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 '
              '1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82'
              '-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 '
              '2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73'
              '.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.013 8.013 0 0016 8c0-4.42-3.58-8-8-8z"/></svg>')



def topbar(active: str) -> str:
    def nav(href: str, label: str, key: str) -> str:
        cur = ' aria-current="page"' if key == active else ""
        return f'<a href="{href}"{cur}>{label}</a>'
    return f"""<a class="skip" href="#main">Skip to the content</a>
<header class="topbar">
  <div class="topbar-inner">
    <button class="menu-toggle" type="button" aria-label="Open the docs menu" aria-controls="sidebar" aria-expanded="false"><span></span><span></span><span></span></button>
    <a class="brand" href="index.html" aria-label="spectre-net home"><img src="assets/img/icon-64.png" alt="" width="34" height="34"><span>spectre-net</span></a>
    <nav class="mainnav" aria-label="Main">
      {nav("play.html", "Lab", "lab")}
      {nav("arcade.html", "Games", "game")}
      {nav("quickstart.html", "Docs", "docs")}
      {nav("api.html", "API", "api")}
      <a href="{REPO}" target="_blank" rel="noopener" class="gh">{GITHUB_SVG}<span>GitHub</span></a>
    </nav>
    <button class="search-open" type="button" aria-label="Search the docs"><svg viewBox="0 0 20 20" width="18" height="18" aria-hidden="true"><path fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" d="M13 13l4.5 4.5M14.5 8.5a6 6 0 1 1-12 0 6 6 0 0 1 12 0z"/></svg><span>Search</span><kbd>/</kbd></button>
    <a class="version" href="{REPO}/releases" title="Releases">v{VERSION}</a>
  </div>
  <div class="bar-wire" aria-hidden="true"></div>
</header>"""


SEARCH = """<div class="search" role="dialog" aria-modal="true" aria-label="Search" hidden>
  <div class="search-box">
    <input type="search" placeholder="Search classes, events, commands..." aria-label="Search" autocomplete="off" spellcheck="false">
    <ol class="search-results"></ol>
    <p class="search-hint"><kbd>&uarr;</kbd><kbd>&darr;</kbd> to move, <kbd>Enter</kbd> to open, <kbd>Esc</kbd> to close</p>
  </div>
</div>"""


def shell(title: str, description: str, page: str, kind: str, active: str, body: str, scripts: str = "") -> str:
    """A whole page around its body."""
    title, description = html.escape(title), html.escape(description, quote=True)
    extra = "".join(f'<script src="assets/{name}" defer></script>\n' for name in scripts.split())
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<meta name="description" content="{description}">
<meta name="theme-color" content="#020208">
<meta property="og:title" content="{title}">
<meta property="og:description" content="{description}">
<meta property="og:image" content="{SITE_URL}assets/img/social-preview.jpg">
<meta property="og:url" content="{SITE_URL}{'' if page == 'index.html' else page}">
<meta name="twitter:card" content="summary_large_image">
<link rel="icon" type="image/png" href="assets/img/icon-64.png">
<link rel="apple-touch-icon" href="assets/img/icon.png">
<link rel="preload" href="assets/fonts/oxanium.woff2" as="font" type="font/woff2" crossorigin>
<link rel="stylesheet" href="assets/style.css">
<script src="assets/site.js" defer></script>
<script src="assets/search-index.js" defer></script>
{extra}</head>
<body class="{kind}">
{topbar(active)}
{body}
{SEARCH}
<footer class="footer">
  <div class="footer-inner">
    <div class="footer-brand"><img src="assets/img/icon-64.png" alt="" width="28" height="28">spectre-net</div>
    <nav aria-label="Footer">
      <a href="play.html">Lab terminal</a><a href="arcade.html">Games</a><a href="quickstart.html">Docs</a><a href="api.html">API</a>
      <a href="{REPO}" target="_blank" rel="noopener">GitHub</a><a href="{PYPI}" target="_blank" rel="noopener">PyPI</a>
    </nav>
    <p>Version {VERSION}, by <a href="https://github.com/EthicSyber" target="_blank" rel="noopener">EthicSyber</a>, under the <a href="{REPO}/blob/main/LICENSE" target="_blank" rel="noopener">MIT licence</a>. Contains no Cisco software, and is not connected with Cisco.</p>
  </div>
</footer>
</body>
</html>
"""


def sidebar(current: str) -> str:
    groups = []
    for section, items in PAGES:
        links = "".join(f'<li><a href="{slug}.html"{" aria-current=" + chr(34) + "page" + chr(34) if slug == current else ""}>{label}</a></li>'
                        for slug, _, label in items)
        groups.append(f'<div class="side-group"><p class="side-title">{section}</p><ul>{links}</ul></div>')
    return f'<aside class="sidebar" id="sidebar"><nav aria-label="Docs">{"".join(groups)}</nav></aside>'


def pager(slug: str) -> str:
    flat = [(s, label) for _, items in PAGES for s, _, label in items]
    k = [s for s, _ in flat].index(slug)
    before = f'<a class="prev" href="{flat[k-1][0]}.html"><small>Previous</small>{flat[k-1][1]}</a>' if k else "<span></span>"
    after = f'<a class="next" href="{flat[k+1][0]}.html"><small>Next</small>{flat[k+1][1]}</a>' if k + 1 < len(flat) else ""
    return f'<nav class="pager" aria-label="Pages">{before}{after}</nav>'


def doc_page(page: Page, body: str, section: str, label: str) -> str:
    toc = "".join(f'<li class="toc-l{level}"><a href="#{hid}">{text}</a></li>' for level, hid, text in page.toc)
    toc = f'<nav class="toc" aria-label="On this page"><p class="side-title">On this page</p><ol>{toc}</ol></nav>' if toc else ""
    made = page.source.endswith("()")
    source = "scripts/site_reference.py" if made else page.source.split("#")[0]
    text = re.search(r"<p>(.*?)</p>", body, re.S)
    about = html.unescape(re.sub(r"<[^>]+>|\s+", " ", text.group(1))).strip()[:180] if text else label
    return shell(f"{label} - spectre-net", re.sub(r" +", " ", about), f"{page.slug}.html", "doc", "api" if page.slug == "api" else "docs", f"""<div class="layout">
{sidebar(page.slug)}
<main class="content" id="main">
  <p class="crumbs"><span>{section}</span><span class="sep">/</span><span>{label}</span></p>
  <article class="prose">
{body}
  </article>
  <p class="edit"><a href="{REPO}/blob/main/{source}" target="_blank" rel="noopener">{GITHUB_SVG}{"Generated from the code" if made else "Edit this page on GitHub"}</a></p>
  {pager(page.slug)}
</main>
{toc}
</div>
<div class="scrim" hidden></div>""")


# --------------------------------------------------------------------------------------------
# Landing page and lab terminal: filled in by running the package
# --------------------------------------------------------------------------------------------

def fill(text: str, **values: str) -> str:
    for key, value in values.items():
        text = text.replace("{{" + key + "}}", value)
    left = re.search(r"\{\{\w+\}\}", text)
    if left:
        raise SystemExit(f"nothing to put in {left.group()}")
    return text


def home_page() -> str:
    screen = io.StringIO()
    with contextlib.redirect_stdout(screen):
        exec(EXAMPLE, {"__name__": "example"})  # noqa: S102  (our own example, run so that its output is true)
    rack = [(name, kind, text) for name, kind, text in HARDWARE if hasattr(spectrenet, name)]
    violet = ("pc", "laptop", "smartphone", "phone", "printer", "camera", "microwave")
    devices = "".join(f'<li><canvas data-kind="{kind}" data-tone="{"v" if kind in violet else "c"}" aria-hidden="true"></canvas>'
                      f"<b>{HARDWARE_NAMES.get(name, name)}</b><span>{text}</span></li>" for name, kind, text in rack)
    labs = "".join(f'<li><a href="play.html#{name}"><b>{name}</b><span>{html.escape((make.__doc__ or "").strip().splitlines()[0])}</span>'
                   f"<em>Open it</em></a></li>" for name, make in play.LABS.items())
    body = fill((SITE_SRC / "home.html").read_text(encoding="utf-8"), version=VERSION, devices=devices, labs=labs,
                device_count=str(len(rack)), example=code_block(EXAMPLE, "python") + code_block(screen.getvalue().rstrip(), "output"))
    return shell("spectre-net: see what moves through the wire", TAGLINE, "index.html", "home", "", body,
                 "wires.js scenes.js home.js")


def scenes() -> str:
    out = []
    for name, steps, *lab in SCENES:
        took = play.record(*(lab or ["office"]), steps)
        frames = [f for f in took["frames"] if f[3] not in ("STP", "CDP", "LLDP", "NDP")]
        out.append({"name": name, "line": took["line"], "net": took["net"], "frames": frames})
    return "window.SPECTRE_SCENES=" + json.dumps(out, separators=(",", ":")) + ";\n"


def package_json() -> str:
    """The package's source files, for the lab terminal."""
    src = ROOT / "src"
    return json.dumps({p.relative_to(src).as_posix(): p.read_text(encoding="utf-8")
                       for p in sorted((src / "spectrenet").rglob("*.py"))}, ensure_ascii=False, separators=(",", ":"))


def fetch_runtime() -> Path:
    """The runtime's release archive: from the cache, or downloaded once and checked against its hash."""
    CACHE.mkdir(parents=True, exist_ok=True)
    tgz = CACHE / f"pyodide-{RUNTIME_VERSION}.tgz"
    if not tgz.exists():
        print(f"downloading {RUNTIME_URL}")
        with urllib.request.urlopen(RUNTIME_URL, timeout=120) as resp:  # noqa: S310  (fixed https URL)
            data = resp.read()
        tmp = tgz.with_suffix(".part")
        tmp.write_bytes(data)
        tmp.replace(tgz)
    digest = base64.b64encode(hashlib.sha512(tgz.read_bytes()).digest()).decode()
    if digest != RUNTIME_SHA512:
        tgz.unlink()
        raise SystemExit(f"{RUNTIME_URL} doesn't match its published hash; not using it")
    return tgz


def install_runtime(dest: Path) -> None:
    with tarfile.open(fetch_runtime(), "r:gz") as tf:
        for name in RUNTIME_FILES:
            member = tf.getmember(f"package/{name}")
            data = tf.extractfile(member).read()
            (dest / name).write_bytes(data)


# --------------------------------------------------------------------------------------------
# Build
# --------------------------------------------------------------------------------------------

VERSION = spectrenet.__version__
PYTHON_PARTS = [("os=\"junos\"", "Other vendors"), ("LoadBalancer(", "Data centre"), ("Internet(", "Modems, VPNs and the internet"), ("Printer(", "Printers, cameras and simple boxes"), ("HomeRouter(", "Firewalls and home routers"), ("Phone(", "Phones"),
                ("router ospf", "Routing and IPv6"), ("Smartphone(", "Wi-Fi"), ("spanning_tree(", "Switches"), ("Network(seed", "A first network")]


def load_markdown(source: str) -> str:
    if source.endswith("()"):
        return getattr(site_reference, source[:-2])()
    path, _, section = source.partition("#")
    text = (ROOT / path).read_text(encoding="utf-8")
    if not section:
        return text
    found = re.search(rf"^## {re.escape(section)}\n(.*?)(?=^## |\Z)", text, re.M | re.S)
    if not found:
        raise SystemExit(f'{path} has no section "{section}" any more: change PAGES in scripts/build_site.py to match')
    body = found.group(1)
    if section == "Try it":  # a heading for each lab, and a way in
        body = re.sub(r"^In the `(\w+)` lab(?: \(`[^`]*`\))?(, |:)(.*?)(?=\n\n)",
                      lambda m: f"## {m[1]}\n\n[Open it in the lab terminal]({SITE_URL}play.html#{m[1]})"
                                + (f"\n\nA lab {m[3]}" if m[2] == ", " else ""), body, flags=re.M | re.S)
        body = body.replace("Inside the lab, `use pc1`", f"## office\n\n[Open it in the lab terminal]({SITE_URL}play.html#office)\n\nInside the lab, `use pc1`", 1)
        body = body.replace("A port that was shut down comes back", "To undo it: a port that was shut down comes back")
        return "# Labs to try\n\nEach sample network is a function in `spectrenet.labs` and a word after `spectre-net`.\n" + body
    if section == "Use it from Python":
        def name(m: re.Match) -> str:
            return next((f"## {title}\n\n" for mark, title in PYTHON_PARTS if mark in m.group()), "") + m.group()
        body = re.sub(r"^```python\n.*?^```", name, body, flags=re.M | re.S)
        body = body.replace("* **Time is simulated.**", "## Good to know\n\n* **Time is simulated.**", 1)
    return f"# {section}\n{body}"


def build(out: Path, runtime: bool = False) -> list[str]:
    MISSING.clear()
    if out.exists() and any(out.iterdir()) and not (out / ".nojekyll").exists():
        raise SystemExit(f"{out} holds something else than an earlier build, so it is left alone")
    if out.exists():
        shutil.rmtree(out)
    lab = out / "assets" / "play"
    (lab / "runtime").mkdir(parents=True)
    for name in ("style.css", "site.js", "wires.js", "home.js", "arcade.js"):
        shutil.copy(SITE_SRC / name, out / "assets" / name)
    shutil.copytree(SITE_SRC / "fonts", out / "assets" / "fonts")
    shutil.copytree(SITE_SRC / "img", out / "assets" / "img")
    for name in ("icon.png", "social-preview.jpg"):
        shutil.copy(ROOT / "assets" / name, out / "assets" / "img" / name)
    for name in ("ui.js", "worker.js", "kit.js", "shift.js", "coldwire.js", "stormy.js", "play.py", "ghosts.py", "warehouse.py", "shift.py",
                 "coldwire.py", "stormy.py"):
        shutil.copy(SITE_SRC / "play" / name, lab / name)
    (lab / "spectrenet.json").write_text(package_json(), encoding="utf-8")
    (lab / "runtime" / "NOTICE.txt").write_text(RUNTIME_NOTICE, encoding="utf-8")
    (out / "assets" / "scenes.js").write_text(scenes(), encoding="utf-8")
    (out / ".nojekyll").write_text("", encoding="utf-8")
    if runtime:
        install_runtime(lab / "runtime")

    rewrite = make_rewriter()
    pages: dict[str, Page] = {}
    search: list[dict] = [{"p": "Lab", "t": "Lab terminal", "u": "play.html", "x": "Use the sample networks in your browser, without installing anything."},
                          *({"p": "Games", "t": title, "u": f"{slug}.html", "x": text} for slug, title, text, _ in GAMES)]
    for section, items in PAGES:
        for slug, source, label in items:
            page = pages[slug] = Page(slug, source, rewrite)
            page.deep = slug != "commands"
            body = page.render(load_markdown(source))
            (out / f"{slug}.html").write_text(doc_page(page, body, section, label), encoding="utf-8")
            search.append({"p": label, "t": label, "u": f"{slug}.html", "x": ""})
            search += [{"p": label, "t": s["t"], "u": f"{slug}.html#{s['id']}", "x": s["x"]} for s in page.sections]
    for name, text in site_reference.MEANING.items():
        search.append({"p": "Events", "t": name, "u": "events.html", "x": text})
    (out / "assets" / "search-index.js").write_text(
        "window.SPECTRE_SEARCH=" + json.dumps(search, ensure_ascii=False, separators=(",", ":")) + ";\n", encoding="utf-8")

    home = Page("index", "README.md", rewrite)
    lost = """<main id="main" class="lost"><canvas aria-hidden="true"></canvas><h1>This one was lost on the wire</h1>
<p>There is no page at this address.</p><p class="cta"><a class="btn btn-primary" href="index.html">Home</a><a class="btn" href="play.html">Lab terminal</a></p></main>"""
    terminal = fill((SITE_SRC / "play.html").read_text(encoding="utf-8"), version=VERSION)
    # GitHub Pages shows 404.html at any depth, so its links have to start from the site's own address
    missing = shell("Page not found - spectre-net", TAGLINE, "404.html", "home", "", lost, "wires.js home.js")
    missing = missing.replace("<head>", f'<head>\n<base href="{SITE_URL}">', 1)
    for name, text in (("index", home_page()), ("404", missing),
                       ("play", shell("Lab terminal - spectre-net", "Use simulated Cisco-style switches, routers and PCs in your browser, and watch "
                                      "their packets cross the wires.", "play.html", "home", "lab", terminal, "wires.js scenes.js play/ui.js")),
                       *((slug, shell(f"{title} - spectre-net", text, f"{slug}.html", "home", "game",
                                      (SITE_SRC / f"{slug}.html").read_text(encoding="utf-8"), scripts))
                         for slug, title, text, scripts in GAMES)):
        (out / f"{name}.html").write_text(text, encoding="utf-8")
        if name != "404":
            home.links += re.findall(r'href="([^"]+)"', text)

    # every internal link must land on a page, and every #anchor on a heading
    broken = list(dict.fromkeys(MISSING))
    for page in [*pages.values(), home]:
        for target in page.links:
            path, _, frag = target.partition("#")
            if re.match(r"^[a-z]+:", target) or (not path and page is home):
                continue
            slug = path.removesuffix(".html") if path else page.slug
            if path == "play.html":
                if frag and frag not in play.LABS:
                    broken.append(f"{page.source}: {target} (no such lab)")
            elif path and not (out / path).exists():
                broken.append(f"{page.source}: {target} (no such page)")
            elif frag and slug in pages and frag not in pages[slug].ids:
                broken.append(f"{page.source}: {target} (no such heading)")
    return broken


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build the spectre-net website.")
    ap.add_argument("--out", type=Path, default=ROOT / "_site", help="output folder, which is replaced (default: _site)")
    ap.add_argument("--check", action="store_true", help="build into a temporary folder; fail on broken links")
    ap.add_argument("--runtime", action="store_true",
                    help="include Python for the lab terminal (downloaded once, about 6 MB, then kept in .cache/)")
    args = ap.parse_args(argv)
    with tempfile.TemporaryDirectory() if args.check else contextlib.nullcontext() as tmp:
        broken = build(Path(tmp) / "site" if tmp else args.out, args.runtime)
    for line in broken:
        print(f"broken link: {line}", file=sys.stderr)
    if broken:
        return 1
    print("every link works" if args.check else f"site written to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
