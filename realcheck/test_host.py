"""The IP stack against the Linux kernel, and its programs."""
import re

import pytest

from spectrenet import PC, Router


@pytest.fixture
def pair(live):
    pc = live.add(PC("pc", "10.0.0.1/24"))
    real = live.host()
    live.wire(pc, real, address="10.0.0.2/24")
    live.run(0.2)
    return live, pc, real


def test_ping_both_ways(pair):
    live, pc, real = pair
    assert pc.ping("10.0.0.2", 3, interval=0.2).received == 3
    assert "3 received" in real.talk("ping -c 3 -i 0.2 10.0.0.1")


def test_big_ping_is_cut_up_and_put_together(pair):
    live, pc, real = pair
    assert pc.ping("10.0.0.2", 2, size=5000, interval=0.2).received == 2
    assert "2 received" in real.talk("ping -c 2 -i 0.2 -s 5000 10.0.0.1")


def test_linux_can_fetch_a_page_and_serve_one(pair):
    live, pc, real = pair
    page = "<p>" + "ghost " * 20000 + "</p>\n"
    pc.serve_http({"/": page})
    real.file("index.html", page)
    assert real.talk("curl -s http://10.0.0.1/") == page
    real.start("python3 -m http.server 80")
    live.run(1)
    got = pc.http_get("http://10.0.0.2/")
    assert got[0] == 200 and page in str(got[-1])


def test_closed_ports(pair):
    live, pc, real = pair
    assert re.search(r"after \d+ ms: Couldn.t connect to server", real.talk("curl -sS http://10.0.0.1:81/"))
    from spectrenet.errors import TcpRefusedError
    with pytest.raises(TcpRefusedError):
        pc.tcp_connect("10.0.0.2", 81)
    assert "refused" in real.talk("nc -zvu 10.0.0.1 9; nc -zv 10.0.0.1 9").lower()


def test_through_a_router(live):
    r = live.add(Router("r", {"g0/0": "10.1.0.1/24", "g0/1": "10.2.0.1/24"}))
    a, b = live.host("a"), live.host("b")
    live.wire("r:g0/0", a, address="10.1.0.2/24")
    live.wire("r:g0/1", b, address="10.2.0.2/24")
    a.run("ip route add default via 10.1.0.1")
    b.run("ip route add default via 10.2.0.1")
    live.run(0.5)
    a.talk("ping -c 1 -W 1 10.2.0.2")
    assert "2 received" in a.talk("ping -c 2 -i 0.2 10.2.0.2")
    trace = a.talk("traceroute -n -q 1 -w 1 10.2.0.2")
    assert re.findall(r"^ *\d+ +(\S+)", trace, re.M) == ["10.1.0.1", "10.2.0.2"], trace
    r["g0/1"].mtu = 1400
    out = a.talk("ping -c 2 -i 0.2 -M do -s 1450 10.2.0.2")
    assert "mtu = 1400" in out or "mtu=1400" in out, out
    out = a.talk("ping -c 1 -W 1 10.9.9.9")
    assert "Host Unreachable" in out or "Net Unreachable" in out, out
