"""TCP under pressure against the one in the Linux kernel: full lines, lost frames and sharing."""

import pytest

from spectrenet import PC, Router

SIZE = 3_000_000
SINK = ("import socket; s=socket.create_server(('', 5001)); c=s.accept()[0]; n=0\n"
        "while True:\n d=c.recv(65536)\n if not d: break\n n+=len(d)\nprint(n, flush=True)")


def path(live, **trouble):
    """Our PC, our router, and a real computer behind a cable of 20 Mbit/s."""
    r = live.add(Router("r1", 2))
    pc = live.add(PC("pc", "10.0.1.2/24", gateway="10.0.1.1"))
    r.configure("interface g0/0\n ip address 10.0.2.1 255.255.255.0\n no shutdown\n"
                "interface g0/1\n ip address 10.0.1.1 255.255.255.0\n no shutdown")
    live.connect(pc, "r1:g0/1")
    host = live.host("real")
    outside = live.wire("r1:g0/0", host, address="10.0.2.2/24")
    host.run("ip route add default via 10.0.2.1")
    host.run("ethtool -K eth0 gso off tso off gro off", check=False)
    r["g0/0"].fixed_speed = 20_000_000
    outside.ports[0].link.configure(latency=0.01, **trouble)
    live.run(1)
    pc.ping("10.0.2.2", 2)
    return pc, host


@pytest.mark.parametrize("loss", [0, 0.01, 0.05])
def test_sending_to_linux(live, loss):
    pc, host = path(live, loss=loss)
    host.file("sink.py", SINK)
    host.serve("python3 sink.py", 5001)
    conn = pc.stack.tcp.connect(pc.resolve("10.0.2.2"), 5001)
    conn.on_connect = lambda c: (c.send(bytes(SIZE)), c.close())
    start = live.now
    assert live.until(lambda: str(SIZE) in host.log, 60), (host.log, conn, conn.window, conn.retransmissions)
    took = live.now - start
    assert conn._sack and conn._scales[0], "Linux offers both"
    assert took < (4 if not loss else 30), took


@pytest.mark.parametrize("loss", [0, 0.01, 0.05])
def test_receiving_from_linux(live, loss):
    pc, host = path(live, loss=loss)
    got = bytearray()

    def accept(conn):
        conn.on_data = lambda _, data: got.extend(data)
        conn.on_close = lambda c: c.close()
    pc.stack.tcp.listen(5001, accept)
    start = live.now
    out = host.talk(f"python3 -c \"import socket; s=socket.create_connection((\\\"10.0.1.2\\\", 5001)); s.sendall(bytes({SIZE})); "
                    "s.shutdown(1); s.recv(1); import subprocess; print(1)\"", 60)
    assert len(got) == SIZE, out
    assert live.now - start < (4 if not loss else 30)


def test_a_full_receiver_stops_us_and_lets_us_go_on(live):
    pc, host = path(live)
    host.file("slow.py", SINK.replace("n=0\n", "n=0; import time; time.sleep(4)\n").replace(
        "s=socket.create_server(('', 5001))", "s=socket.create_server(('', 5001)); s.setsockopt(1, 8, 20000)"))
    host.serve("python3 slow.py", 5001)
    conn = pc.stack.tcp.connect(pc.resolve("10.0.2.2"), 5001)
    conn.on_connect = lambda c: (c.send(bytes(500_000)), c.close())
    live.run(3)
    assert conn.snd_wnd < conn.mss and conn.unsent > 400_000, conn.snd_wnd
    assert live.until(lambda: "500000" in host.log, 40), (host.log, conn.snd_wnd, conn.unsent)
