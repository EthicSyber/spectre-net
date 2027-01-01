"""TCP when a line is full, when it loses things, and when several share it. Compared with Linux in realcheck."""
import pytest

from spectrenet import PC, Network, Router
from spectrenet.congestion import Cubic

MEGABIT = 1_000_000


def line(latency=0.01, **trouble):
    """Two computers on either side of a line of 10 Mbit/s."""
    net = Network(event_limit=10_000_000)
    r1, r2 = net.add(Router("r1", 2)), net.add(Router("r2", 2))
    net.connect("r1:g0/0", "r2:g0/0", latency=latency, **trouble)
    r1.configure("interface g0/0\n ip address 10.0.9.1 255.255.255.0\n no shutdown\ninterface g0/1\n"
                 " ip address 10.0.1.1 255.255.255.0\n no shutdown\nip route 10.0.2.0 255.255.255.0 10.0.9.2")
    r2.configure("interface g0/0\n ip address 10.0.9.2 255.255.255.0\n no shutdown\ninterface g0/1\n"
                 " ip address 10.0.2.1 255.255.255.0\n no shutdown\nip route 10.0.1.0 255.255.255.0 10.0.9.1")
    net.connect(net.add(PC("a", "10.0.1.2/24", "10.0.1.1")), "r1:g0/1")
    net.connect(net.add(PC("b", "10.0.2.2/24", "10.0.2.1")), "r2:g0/1")
    r1["g0/0"].fixed_speed = 10 * MEGABIT
    net.run(3)
    net["a"].ping("10.0.2.2", 3)
    return net


def send(net, size, port=5001):
    got = []

    def accept(conn):
        conn.on_data = lambda _, data: got.append((net.now, len(data)))
        conn.on_close = lambda c: c.close()
    net["b"].stack.tcp.listen(port, accept)
    conn = net["a"].stack.tcp.connect(net["a"].resolve("10.0.2.2"), port)
    conn.on_connect = lambda c: (c.send(bytes(size)), c.close())
    return conn, got


def test_it_fills_the_line_and_no_more():
    net = line()
    start, (_, got) = net.now, send(net, 4_000_000)
    net.run(10)
    assert sum(n for _, n in got) == 4_000_000
    rate = sum(n for when, n in got if start + 0.5 < when <= start + 2.5) * 8 / 2 / MEGABIT
    assert 8 < rate < 9.6, rate  # the rest of the 10 Mbit/s goes to headers


@pytest.mark.parametrize("loss", [0.01, 0.1])
def test_everything_arrives_in_order_on_a_bad_line(loss):
    net = line(loss=loss, jitter=0.002)
    got, text = bytearray(), bytes(range(256)) * 1000
    net["b"].stack.tcp.listen(5001, lambda c: setattr(c, "on_data", lambda _, d: got.extend(d)))
    conn = net["a"].stack.tcp.connect(net["a"].resolve("10.0.2.2"), 5001)
    conn.on_connect = lambda c: c.send(text)
    net.run(120)
    assert bytes(got) == text and conn.retransmissions and not conn.error


def test_two_share_a_line():
    net = line()
    flows = [send(net, 20_000_000, port) for port in (5001, 5002)]
    net.run(20)
    totals = [sum(n for when, n in got if when > net.now - 12) for _, got in flows]
    assert 0.3 < totals[0] / sum(totals) < 0.7, totals
    assert sum(totals) * 8 / 12 > 7 * MEGABIT


def test_the_window_shrinks_after_a_loss_and_grows_again():
    c = Cubic(1460)
    assert c.slow_start and c.window == 10 * 1460
    for step in range(1, 30):
        c.acknowledged(1460, step * 0.01, 0.05)
    high = c.window
    c.lost()
    assert 0.6 * high < c.window < 0.8 * high and not c.slow_start
    low = c.window
    for step in range(300):
        c.acknowledged(1460, 1 + step * 0.01, 0.05)
    assert c.window > low
    c.silent(20 * 1460)
    assert c.window == 1460
