"""The Windows command line of a simulated PC next to the one of the real Windows this runs on.

Real output is kept in the folder that REALCHECK_OUTPUT names, to look at when something differs.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from spectrenet import PC, Network, Router

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="needs Windows")


def real(command: str) -> str:
    done = subprocess.run(command, shell=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
    text = done.stdout.decode("cp437", "replace").replace("\r", "")
    folder = os.environ.get("REALCHECK_OUTPUT")
    if folder:
        Path(folder).mkdir(parents=True, exist_ok=True)
        (Path(folder) / (re.sub(r"\W+", "_", command) + ".txt")).write_text(text, encoding="utf-8")
    return text


@pytest.fixture
def pc():
    net = Network()
    router = net.add(Router("r", {"g0/0": "10.0.0.1/24"}))
    router.configure("ip dhcp pool A\n network 10.0.0.0 255.255.255.0\n default-router 10.0.0.1\n dns-server 10.0.0.1")
    pc = net.add(PC("pc", "dhcp", os="windows"))
    net.connect(pc, "r:g0/0")
    net.run(30)
    pc.serve_http({"/": "x"})
    pc.ping("10.0.0.1", 1)
    return pc


def plain(text: str) -> str:
    """Without times and limits, which differ, and without spaces at the ends of lines."""
    text = re.sub(r"time[=<]\d+ms", "time", re.sub(r"= \d+ms", "= Nms", text))
    text = re.sub(r"(\d+|<1) ms", "N ms", re.sub(r"from \d+ to \d+", "from N to N", text))
    return "\n".join(re.sub(" +N ms", " N ms", line.rstrip()) for line in text.strip().splitlines())


def shape(line: str) -> str:
    """Where the columns of a table line stand: words become x, single spaces stay part of a word."""
    return re.sub(r"[^ ](?: ?[^ ])*", lambda m: "x" * len(m.group()), line.rstrip())


@pytest.mark.parametrize("command", [
    "ping -n 2 -4 127.0.0.1", "ping -n 0 127.0.0.1", "ping nothing.invalid", "tracert -d -h 2 127.0.0.1",
    "tracert nothing.invalid", "surely-no-such-command",
])
def test_the_same_words(pc, command):
    assert plain(pc.terminal().execute(command)) == plain(real(command))


def test_ipconfig(pc):
    """Every label we print must be one that Windows prints, with the same dots."""
    def labels(text):
        return {line[:line.index(" : ") + 3] if " : " in line else line for line in
                (line + " " for line in text.splitlines()) if re.search(r"\. ?: ", line)}
    ours, theirs = labels(pc.terminal().execute("ipconfig /all")), labels(real("ipconfig /all"))
    assert theirs and ours - theirs <= {label for label in ours if "IPv6" in label or "Lease" in label}
    assert pc.terminal().execute("ipconfig").splitlines()[:3] == real("ipconfig").splitlines()[:3]


def test_route_print(pc):
    ours, theirs = (text.splitlines() for text in (pc.terminal().execute("route print -4"), real("route print -4")))
    for line in ("Interface List", "IPv4 Route Table", "Active Routes:", "Persistent Routes:", "=" * 75,
                 "Network Destination        Netmask          Gateway       Interface  Metric",
                 "        127.0.0.0        255.0.0.0         On-link         127.0.0.1    331"):
        assert line in ours and line in theirs, "\n".join(theirs)


def test_arp_and_netstat(pc):
    ours, theirs = (text.splitlines() for text in (pc.terminal().execute("arp -a"), real("arp -a")))
    assert ours[2].rstrip() == theirs[2].rstrip()
    assert {shape(line)[:44] for line in ours[3:]} & {shape(line)[:44] for line in theirs[3:]} or \
        re.match(r"  \S+ +[0-9a-f-]{17} {5}\w+", ours[3])
    ours, theirs = (text.splitlines() for text in (pc.terminal().execute("netstat -an"), real("netstat -an")))
    assert [line.rstrip() for line in ours[:4]] == [line.rstrip() for line in theirs[:4]]
    listens = r"  TCP    0\.0\.0\.0:\d+ +0\.0\.0\.0:0              LISTENING"
    assert any(re.fullmatch(listens, x.rstrip()) for x in ours) and any(
        re.fullmatch(listens, x.rstrip()) for x in theirs)
