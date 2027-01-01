"""The same commands, typed on a real Linux computer and on a simulated PC in an identical network."""
from __future__ import annotations

import os
import re
import subprocess
import sys
import time

import pytest

from live import CLEAN
from spectrenet import PC, Network, Router

NAMES = {"www.lab": "10.0.2.10", "gw.lab": "10.0.1.1", "me.lab": "10.0.1.10"}

COMMANDS = """
ping -c 2 10.0.2.10
ping -c 2 -s 1000 www.lab
ping -c 1 -t 1 10.0.2.10
ping -c 1 -W 1 10.0.1.99
ping -c 2 10.0.1.98
ping -c 1 -M do -s 2000 10.0.2.10
ping
ping -c x 10.0.2.10
ping -t 256 10.0.2.10
ping no.lab
traceroute -n 10.0.2.10
traceroute 10.0.2.10
traceroute -m 0 10.0.2.10
arp -a
arp -n
arp 10.0.1.1
arp 10.0.1.55
arp -d 10.0.1.55
ip neigh
ip addr
ip addr show dev eth0
ip addr show nothing
ip -br addr
ip -br link
ip link
ip link set nothing up
ip addr add 10.0.1.10/24 dev eth0
ip addr del 10.0.1.12/24 dev eth0
ip addr add x dev eth0
ip addr add 10.0.1.11/24 dev nothing
ip route
ip route get 10.0.2.10
ip route get 10.0.1.5
ip foo
ip route add 10.5.0.0/16 via 10.0.1.1
ip route add 10.5.0.0/16 via 10.0.1.1
ip route add 10.6.0.0/16 via 10.77.0.1
ip route add 10.6.0.0/33 via 10.0.1.1
ip route add 10.6.1.1/16 via 10.0.1.1
ip route del 10.6.0.0/16
ip route add 10.7.7.7 via 10.0.1.1
ip route
route -n
route
netstat -rn
ifconfig
ifconfig eth0
ifconfig nothing
netstat -tln
netstat -uln
netstat -an
netstat
ss -tln
ss -tuln
ss -t
ss -u
hostname -I
uname
uname -s
nc -zv 10.0.2.10 80
nc -zv www.lab 80
nc -zv 10.0.2.10 81
curl -sS http://10.0.2.10:81/
curl -sS http://no.lab/
dig www.lab
dig no.lab
dig -x 10.0.2.10
dig www.lab +short
nslookup www.lab
nslookup no.lab
nslookup 10.0.2.10
host www.lab
host no.lab
host 10.0.2.10
ip route del default
ip route get 10.0.2.10
ping -c 1 10.0.2.10
nc -zv 10.0.2.10 80
traceroute 10.0.2.10
ip link set eth0 down
ip addr show eth0
ping -c 1 10.0.1.1
ip route
"""


def sh(*command: str) -> None:
    subprocess.run(command, check=True, capture_output=True, env=CLEAN)


def plain(text: str) -> str:
    """Take out what differs between any two computers: times, counters, hardware addresses."""
    for old, new in (
        (r"([0-9a-f]{2}:){5}[0-9a-f]{2}", "MAC"), (r"@if\d+(?=  )", lambda m: " " * len(m.group())),
        (r"@if\d+", ""),
        (r"Error: Peer netns reference is invalid.\n", ""), (r" link-netns \S+", ""), (r"qdisc \S+", "qdisc Q"),
        (r"= [\d./]+ ms", "= T ms"), (r"[\d.]+ ?ms\b", "T ms"), (r"uid \d+", "uid U"), (r"id: \d+", "id: N"),
        (r"\d+ msec", "T msec"), (r"packets \d+  bytes \d+ \(.*\)", "packets N  bytes N"),
        (r"DiG \S+", "DiG V"), (r"(LISTEN +0 +)\d+ *", r"\1N "), (r"REACHABLE|DELAY|STALE", "KNOWN"),
        # our DNS programs do not use the EDNS extension, and do not print the date
        (r"\n;; OPT PSEUDOSECTION:\n; EDNS.*", "\n"), (r"ADDITIONAL: 1", "ADDITIONAL: 0"), (r"\n;; WHEN.*", ""),
        (r"flags: qr aa", "flags: qr"), (r"\t\d+\tIN", "\tN\tIN"),
        (r"(?s)Active UNIX domain sockets.*", ""), (r"rcvd: \d+", "rcvd: N"), (r"(?m)^ *inet6 .*\n(       valid_lft.*\n)?", ""), (r" ::1/128", ""),
    ):
        text = re.sub(old, new, text)
    lines = [line.rstrip() for line in text.splitlines()]
    if any("incomplete" in line or "FAILED" in line for line in lines):
        lines.sort()  # Linux keeps its neighbours in no particular order
    return "\n".join(line for line in lines if line).strip()


@pytest.fixture
def linux():
    """Two computers and a router between them, all real Linux."""
    if sys.platform != "linux" or os.geteuid():
        pytest.skip("needs Linux and root, for network namespaces")
    names = {n: f"sn-cmd-{n}" for n in ("me", "gw", "www")}
    inside = {n: ["ip", "netns", "exec", space] for n, space in names.items()}
    for space in names.values():
        subprocess.run(["ip", "netns", "del", space], capture_output=True)
        sh("ip", "netns", "add", space)
        subprocess.run(["ip", "netns", "exec", space, "sysctl", "-qw", "net.ipv6.conf.all.disable_ipv6=1"],
                       capture_output=True)
        sh("ip", "-n", space, "link", "set", "lo", "up")
    for side, net, card in (("me", "10.0.1", "me0"), ("www", "10.0.2", "www0")):
        sh("ip", "link", "add", "eth0", "netns", names[side], "type", "veth", "peer", "name", card,
           "netns", names["gw"])
        for space, name, last in ((names[side], "eth0", 10), (names["gw"], card, 1)):
            sh("ip", "-n", space, "addr", "add", f"{net}.{last}/24", "brd", "+", "dev", name)
            sh("ip", "-n", space, "link", "set", name, "up")
        sh("ip", "-n", names[side], "route", "add", "default", "via", f"{net}.1")
    sh(*inside["gw"], "sysctl", "-qw", "net.ipv4.ip_forward=1")
    for where in inside.values():
        sh(*where, "sysctl", "-qw", "net.ipv4.icmp_ratelimit=0")  # so that traceroute gets every answer
    started = [subprocess.Popen([*inside[where], *command], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                env=CLEAN) for where, command in (
        ("www", ["python3", "-m", "http.server", "80"]), ("me", ["python3", "-m", "http.server", "80"]),
        ("www", ["dnsmasq", "--no-daemon", "--no-resolv", "--no-hosts", "--local=/lab/", "--local=/in-addr.arpa/",
                 *(f"--host-record={n},{ip}" for n, ip in NAMES.items())]))]
    time.sleep(1.5)

    def run(command: str) -> str:
        # resolv.conf belongs to this program alone, not to the whole computer, nor to checks that run at the same time
        settings = f"/run/sn-resolv-{os.getpid()}"
        done = subprocess.run([*inside["me"], "unshare", "-m", "sh", "-c",
                               f"echo nameserver 10.0.2.10 > {settings}; mount --bind {settings} "
                               f"$(readlink -f /etc/resolv.conf); exec stdbuf -oL {command}"],
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=60,
                              env={**CLEAN, "LC_ALL": "C"})
        return done.stdout

    yield run
    for program in started:
        program.terminate()
        program.wait()
    for space in names.values():
        subprocess.run(["ip", "netns", "del", space], capture_output=True)


@pytest.mark.needs("dnsmasq", "ifconfig", "traceroute", "nc", "dig", "curl", "ss")
def test_every_command_prints_what_linux_prints(linux):
    net = Network()
    net.add(Router("gw", {"g0/0": "10.0.1.1/24", "g0/1": "10.0.2.1/24"}))
    me = net.add(PC("me", "10.0.1.10/24", "10.0.1.1", dns="10.0.2.10", ipv6=False))
    www = net.add(PC("www", "10.0.2.10/24", "10.0.2.1", ipv6=False))
    net.connect(me, "gw:g0/0")
    net.connect(www, "gw:g0/1")
    www.serve_dns(dict(NAMES))
    www.serve_http({"/": "hello"})
    me.serve_http({"/": "hello"})
    net.run(5)
    me.ping("10.0.2.10", 2)  # the router, as Cisco gear does, loses what comes before it knows the neighbour
    net.run(5)
    shell, wrong = me.terminal(), []
    for command in COMMANDS.split("\n"):
        if not command:
            continue
        real, ours = plain(linux(command)), plain(shell.execute(command))
        if real != ours:
            wrong.append(f"$ {command}\n--- real\n{real}\n--- ours\n{ours}")
    assert not wrong, "\n\n".join(["", *wrong])
