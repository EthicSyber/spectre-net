"""Hubs, unmanaged switches, media converters, printers, cameras, CDP and LLDP."""
import random

import pytest

from spectrenet import (PC, Camera, Hub, Layer3Switch, MediaConverter, Network, Printer, Router, Switch,
                        UnmanagedSwitch, errors)
from spectrenet.__main__ import Shell
from spectrenet.addresses import Mac, to_ip
from spectrenet.capture import describe
from spectrenet.labs import shop
from spectrenet.packets.discovery import Introduction, decode_cdp, decode_lldp


def star(middle, count=3, **options):
    net = Network(**options)
    net.add(middle)
    for n in range(1, count + 1):
        net.add(PC(f"p{n}", f"10.0.0.{n}/24"))
        net.connect(f"p{n}", middle)
    net.run(1)
    return net


def cli(device, *lines):
    t = device.terminal()
    t.execute("enable")
    return "\n".join(t.execute(line) for line in lines)


# --- hubs ------------------------------------------------------------------
def test_everyone_on_a_hub_hears_everything():
    heard = {}
    for kind in (Hub, UnmanagedSwitch):
        net = star(kind("box"))
        net["p1"].ping("10.0.0.2")
        with net.capture("p3", only="ICMP") as cap:
            assert net["p1"].ping("10.0.0.2", count=2).loss == 0
        heard[kind] = len(cap)
    assert heard == {Hub: 4, UnmanagedSwitch: 0}


def test_a_hub_runs_at_its_own_speed():
    times = {}
    for hub in (Hub("box", speed=10), Hub("box", speed=100)):
        net = star(hub, 2)
        net["p1"].ping("10.0.0.2")
        times[hub.speed] = min(net["p1"].ping("10.0.0.2", size=1400).rtts)
    assert times[10_000_000] > 0.0023 > times[100_000_000]
    with pytest.raises(errors.ConfigurationError):
        Hub("h", speed=1000)


def test_talking_at_once_collides_and_recovers():
    net = star(Hub("hub"), 6)
    collided = []
    net.on("frame.collision", collided.append)
    got = {n: [] for n in range(1, 7)}
    for n in got:
        net[f"p{n}"].stack.udp_open(9, lambda data, *_, n=n: got[n].append(data))
    for n in got:
        for m in got:
            if n != m:
                for k in range(5):
                    net[f"p{n}"].stack.send_udp(9, bytes([n, k]), to_ip(f"10.0.0.{m}"), 9)
    net.run()
    assert collided and net["hub"].collisions > 0
    for n, data in got.items():
        assert sorted(data) == sorted(bytes([m, k]) for m in got if m != n for k in range(5))
        assert all([d[1] for d in data if d[0] == m] == [0, 1, 2, 3, 4] for m in got if m != n)  # still in order


def test_only_one_device_talks_at_a_time():
    """A 10 Mbit/s hub cannot carry more than 10 Mbit/s in total."""
    net = star(Hub("hub"), 4)
    for n in range(1, 5):
        net[f"p{n}"].ping(f"10.0.0.{n % 4 + 1}", count=1)
        net[f"p{n}"].stack.udp_open(9, lambda *_: None)
    start, sent = net.now, 0
    for n in range(1, 5):
        for _ in range(100):
            net[f"p{n}"].stack.send_udp(9, bytes(1400), to_ip(f"10.0.0.{n % 4 + 1}"), 9)
            sent += 1400 * 8
    done = []
    net.on("frame.received", lambda e: done.append(net.now))
    net.run()
    assert sent / (done[-1] - start) < 10_000_000


def test_joined_hubs_share_one_segment_and_a_loop_jams_it():
    net = star(Hub("h1"), 2)
    net.add(Hub("h2"))
    net.add(PC("far", "10.0.0.9/24"))
    net.connect("far", "h2")
    link = net.connect("h1", "h2")
    assert net["h1"].segment is net["h2"].segment
    assert net["p1"].ping("10.0.0.9").loss == 0
    spare = net.connect("h1", "h2")
    assert "loop" in net["h1"].status()
    assert net["p1"].ping("10.0.0.2", count=2).loss == 1
    net.disconnect(spare)
    assert net["p1"].ping("10.0.0.9").loss == 0
    link.unplug()
    assert net["h1"].segment is not net["h2"].segment
    assert net["p1"].ping("10.0.0.2").loss == 0 and net["p1"].ping("10.0.0.9", count=1).loss == 1
    net.faults.power_off("h1")
    assert not net["p1"]["eth0"].is_up
    net.faults.clear()
    net.run(1)
    assert net["p1"].ping("10.0.0.9").loss == 0


def test_a_switch_notices_the_hub():
    net = Network()
    net.add(Switch("sw")).configure("spanning-tree mode rapid-pvst")
    net.add(Hub("hub"))
    net.connect("sw:g0/1", "hub")
    net.connect("sw:g0/2", "hub")  # both ends of the hub reach the same switch
    net.converge()
    out = cli(net["sw"], "show interfaces status", "show spanning-tree")
    assert "a-half a-10" in out and "Back BLK 100" in out and "Shr" in out
    net["sw"].channel(["g0/1", "g0/2"], mode="on")
    assert [m.reason for m in net["sw"]["po1"].members] == ["half duplex"] * 2


# --- unmanaged switches and media converters -------------------------------
def test_unmanaged_switch_passes_vlan_tags_and_spanning_tree():
    net = Network()
    net.add(UnmanagedSwitch("mini"))
    for n in (1, 2):
        sw = net.add(Switch(f"s{n}"))
        sw.configure("vlan 10\nspanning-tree mode rapid-pvst\ninterface range g0/1 - 2\n switchport mode trunk\n"
                     "interface g0/3\n switchport access vlan 10\n spanning-tree portfast")
        net.connect(f"s{n}:g0/1", "mini")
        net.add(PC(f"p{n}", f"10.0.0.{n}/24"))
        net.connect(f"p{n}", f"s{n}:g0/3")
    net.connect("s1:g0/2", "s2:g0/2")
    net.converge()
    assert net["p1"].ping("10.0.0.2").loss == 0
    blocked = [e for n in ("s1", "s2") for e in net[n].bridge.stp.instances[10].ports.values() if e.state == "blocking"]
    assert len(blocked) == 1


def test_a_loop_of_unmanaged_switches_storms():
    net = star(UnmanagedSwitch("mini"), 2, event_limit=20_000)
    net.connect("mini:g0/4", "mini:g0/5")
    with pytest.raises(errors.EventLimitError):
        net["p1"].ping("10.0.0.2")


@pytest.mark.parametrize("passing", [True, False])
def test_media_converters(passing):
    net = Network()
    net.add(PC("a", "10.0.0.1/24"))
    net.add(PC("b", "10.0.0.2/24"))
    for name in ("c1", "c2"):
        net.add(MediaConverter(name, link_fault_pass_through=passing))
    with pytest.raises(errors.LinkError, match="fibre") as caught:
        net.connect("a", "c1:g0/2")
    assert "converter" in caught.value.hint
    net.connect("a", "c1")
    fibre = net.connect("c1:g0/2", "c2:g0/2")
    net.connect("c2:g0/1", "b")
    assert net["a"].ping("10.0.0.2").loss == 0
    fibre.unplug()
    assert net["a"]["eth0"].is_up is net["b"]["eth0"].is_up is (not passing)
    fibre.plug()
    assert net["a"]["eth0"].is_up and net["a"].ping("10.0.0.2").loss == 0
    net.faults.power_off("b")
    assert net["a"]["eth0"].is_up is (not passing)
    net.faults.power_on("b")
    net.faults.power_off("c2")
    assert not net["b"]["eth0"].is_up
    net.faults.clear()
    assert net["b"].ping("10.0.0.1").loss == 0


def test_converters_in_a_ring_do_not_hang():
    net = Network()
    net.add(MediaConverter("c1"))
    net.add(MediaConverter("c2"))
    net.connect("c1:g0/2", "c2:g0/2")
    net.connect("c1:g0/1", "c2:g0/1")
    assert not net["c1"]["g0/1"].is_up


# --- printers and cameras --------------------------------------------------
def office_with(device, **pc):
    net = Network()
    net.add(UnmanagedSwitch("mini"))
    net.add(PC("pc", "10.0.0.1/24", **pc))
    net.add(device)
    net.connect("pc", "mini")
    net.connect(device, "mini")
    net.run(1)
    return net


def test_printing_pages_and_running_out_of_paper():
    net = office_with(Printer("prn", "10.0.0.5/24", paper=3))
    printed, stopped = [], []
    net.on("printer.printed", printed.append)
    net.on("printer.stopped", stopped.append)
    net["pc"].print_to("10.0.0.5", "one\ftwo", name="letter")
    net["pc"].print_to("10.0.0.5", "x" * 7000, name="report")
    assert [j.pages for j in net["prn"].jobs] == [2, 3] and net["prn"].printing.state == "printing"
    net.run(30)
    assert [e.name for e in printed] == ["printer.printed"] and printed[0].document == "letter"
    assert stopped and "out of paper" in net["pc"].http_get("http://10.0.0.5/")[1]
    net["prn"].refill()
    net.run(30)
    assert [j.state for j in net["prn"].jobs] == ["done", "done"] and net["prn"].printing.paper == 98


def test_printing_from_both_command_lines():
    net = office_with(Printer("prn", "10.0.0.5/24"))
    assert net["pc"].terminal().execute("lp -h 10.0.0.5 hello there") == "sent to 10.0.0.5 (1 file)"
    net["pc"].os = "windows"
    assert net["pc"].terminal().execute("lpr -S 10.0.0.5 \"<b>hi</b>\"") == ""
    assert [j.text for j in net["prn"].jobs] == ["hello there", "<b>hi</b>"]
    assert "&lt;b&gt;" in net["pc"].http_get("http://10.0.0.5/")[1]
    assert "lpr: " in net["pc"].terminal().execute("lpr -S 10.0.0.77 hi")
    net.faults.power_off("prn")
    assert [j.state for j in net["prn"].jobs][1] in ("cancelled", "done")
    net.faults.power_on("prn")
    net.run(1)
    net["pc"].print_to("10.0.0.5", "again")
    net.run(5)
    assert net["prn"].jobs[-1].state == "done"


def test_camera_streams_and_shows_loss():
    net = office_with(Camera("cam", "10.0.0.6/24"))
    good = net["pc"].watch_camera("rtsp://10.0.0.6/live", 10)
    assert good.lost == 0 and 480_000 < good.bits_per_second < 520_000
    assert not net["cam"].video.viewers
    net.faults.loss("cam", "mini", 0.2)
    poor = net["pc"].watch_camera("10.0.0.6", 10)
    assert 0.1 < poor.loss < 0.3
    net.faults.clear()
    assert "0% lost" in net["pc"].terminal().execute("ffplay -t 3 rtsp://10.0.0.6/live")
    assert net["pc"].watch_camera("10.0.0.6", 100).loss == 0  # longer than the camera's timeout
    assert not net["pc"].stack.udp_sockets


def test_camera_stops_when_its_viewer_vanishes():
    net = office_with(Camera("cam", "10.0.0.6/24"))
    conn = net["pc"].tcp_connect("10.0.0.6", 554)
    conn.send(b"SETUP x RTSP/1.0\r\nCSeq: 1\r\nTransport: RTP/AVP;unicast;client_port=6000\r\n\r\n"
              b"PLAY x RTSP/1.0\r\nCSeq: 2\r\n\r\n")
    net.run(1)
    assert net["cam"].video.viewers == [to_ip("10.0.0.1")] and "10.0.0.1" in net["cam"].status()
    net.faults.power_off("pc")
    net.run(70)
    assert not net["cam"].video.viewers


def test_too_many_cameras_for_a_hub():
    net = Network()
    net.add(Hub("hub"))
    net.add(PC("pc", "10.0.0.1/24"))
    net.connect("pc", "hub")
    for n in (5, 6):
        net.add(Camera(f"cam{n}", f"10.0.0.{n}/24", bitrate=6_000_000))
        net.connect(f"cam{n}", "hub")
    assert net["pc"].watch_camera("10.0.0.5", 2).loss == 0
    conn = net["pc"].tcp_connect("10.0.0.6", 554)
    conn.send(b"SETUP x RTSP/1.0\r\nCSeq: 1\r\nTransport: RTP/AVP;unicast;client_port=6000\r\n\r\n"
              b"PLAY x RTSP/1.0\r\nCSeq: 2\r\n\r\n")
    other, full = [], []
    net["pc"].stack.udp_open(6000, lambda data, *_: other.append(len(data) * 8))
    net.on("frame.dropped", lambda e: full.append(e) if "queue is full" in e.reason else None)
    start = net.now
    crowded = net["pc"].watch_camera("10.0.0.5", 4)
    assert crowded.bits_per_second * 4 + sum(other) < 10_000_000 * (net.now - start)
    assert full and net["hub"].collisions > 100


# --- CDP and LLDP ----------------------------------------------------------
def test_introductions_survive_the_wire():
    for protocol, decode in (("CDP", lambda raw: decode_cdp(raw + bytes(9), len(raw))), ("LLDP", decode_lldp)):
        for name in ("sw1", "sw10"):
            info = Introduction(protocol, name, "Gi0/1", "SIM" if protocol == "CDP" else "", "text",
                                ("router", "switch"), to_ip("10.0.0.1"), 10, 120, half_duplex=protocol == "CDP",
                                chassis=Mac(7 if protocol == "LLDP" else 0))
            assert decode(info.encode()) == info
    raw = Introduction("CDP", "x", "y").encode()
    with pytest.raises(errors.ChecksumError):
        decode_cdp(raw[:-1] + b"?", len(raw))
    rng = random.Random(1)
    for source in (raw, Introduction("LLDP", "x", "y").encode()):
        for _ in range(500):
            broken = bytearray(source)
            broken[rng.randrange(len(broken))] = rng.randrange(256)
            broken = bytes(broken[:rng.randrange(1, len(broken) + 1)])
            for decode in (lambda b: decode_cdp(b, len(b)), decode_lldp):
                try:
                    decode(broken)
                except errors.PacketError:
                    pass


def chain():
    net = Network()
    net.add(Router("r1", {"g0/0": "10.0.0.1/24"}))
    net.add(Layer3Switch("core"))
    net.add(Switch("sw1"))
    net.connect("r1", "core:g0/1")
    net.connect("core:g0/2", "sw1:g0/5")
    net.run(1)
    return net


def test_cdp_finds_neighbours_and_forgets_them():
    net = chain()
    out = cli(net["core"], "show cdp neighbors")
    lines = [line.split() for line in out.splitlines()]
    assert ["r1", "Gig", "0/1", "179", "R", "SIM-RTR", "Gig", "0/0"] in lines
    assert ["sw1", "Gig", "0/2", "179", "S", "I", "SIM-L2SW", "Gig", "0/5"] in lines
    detail = cli(net["core"], "show cdp entry r1")
    assert "10.0.0.1" in detail and "sw1" not in detail
    net.run(300)
    assert len(net["core"].discovery.neighbors("CDP")) == 2
    net["sw1"].configure("interface g0/5\n no cdp enable")
    net.run(200)
    assert [n.info.device for n in net["core"].discovery.neighbors("CDP")] == ["r1"]
    net["r1"].configure("no cdp run")
    assert cli(net["r1"], "show cdp neighbors") == "% CDP is not enabled"


def test_lldp_is_off_until_asked_and_says_goodbye():
    net = chain()
    assert "not enabled" in cli(net["core"], "show lldp neighbors")
    net["core"].configure("lldp run")
    net["sw1"].configure("lldp run")
    net.run(1)
    assert ["sw1", "Gi0/2", "120", "B", "Gi0/5"] in [
        x.split() for x in cli(net["core"], "show lldp neighbors").splitlines()
    ]
    assert net["sw1"].base_mac.cisco in cli(net["core"], "show lldp neighbors detail")
    net["sw1"].configure("no lldp run")
    net.run(1)
    assert net["core"].discovery.neighbors("LLDP") == []


def test_cdp_warns_about_different_native_vlans():
    net = chain()
    log = net["core"].terminal()
    net["core"].configure("interface g0/2\n switchport access vlan 30")
    net.run(61)
    assert "%CDP-4-NATIVE_VLAN_MISMATCH: Native VLAN mismatch discovered on GigabitEthernet0/2 (30), " \
           "with sw1 GigabitEthernet0/5 (1)." in log.execute("")


def test_an_unmanaged_switch_hides_between_neighbours():
    """CDP goes through it, so two far-apart devices look directly connected. LLDP does not."""
    net = Network()
    net.add(UnmanagedSwitch("mini"))
    for n in (1, 2, 3):
        net.add(Switch(f"s{n}")).configure("lldp run")
        net.connect(f"s{n}", "mini")
    net.run(1)
    found = net["s1"].discovery
    assert [n.info.device for n in found.neighbors("CDP")] == ["s2", "s3"] and not found.neighbors("LLDP")


def test_discovery_settings_round_trip():
    first = Layer3Switch("a")
    first.configure("no cdp run\nlldp run\ncdp timer 30\ncdp holdtime 90\nlldp timer 10\nlldp holdtime 40\n"
                    "interface g0/1\n no cdp enable\n no lldp transmit\n no lldp receive")
    second = Layer3Switch("a")
    second.configure(first.running_config)
    assert second.running_config == first.running_config and "no cdp enable" in first.running_config
    assert second.discovery.every == {"CDP": 30, "LLDP": 10}


# --- the lab, saving, and everything together ------------------------------
def test_shop_lab(tmp_path):
    net = shop()
    net.converge()
    for tried in (net, Network.load(net.save(tmp_path / "shop.json"))):
        tried.converge()
        for name in ("till1", "till2", "pc1", "pc2"):
            assert tried[name].ping("printer.shop.lab").loss == 0
        assert tried["pc2"].watch_camera("camera.shop.lab", 3).loss == 0
        lines = [x.split() for x in cli(tried["sw1"], "show cdp neighbors", "show lldp neighbors").splitlines()]
        assert any(x[:1] == ["sw2"] for x in lines) and any(x[:1] == ["r1"] for x in lines)
    assert [describe(f.raw)[0] for f in net.capture().frames] == []
    shell = Shell(net)
    assert "no command line" in shell.execute("use hub1") and "10 Mbit/s hub" in shell.execute("look hub1")
    for name in net.devices:
        assert shell.execute(f"look {name}")
    assert shell.execute("refill printer") == "Done." and "not a printer" in shell.execute("refill pc1")
    shell.execute(f"capture {tmp_path / 'x.pcap'} till1")
    net["pc1"].ping("10.2.0.10", count=1)
    assert "Wrote 0" not in shell.execute("capture stop")


def test_labs_without_a_version_mark_still_load():
    from spectrenet.lab import network_from_dict
    old = shop().to_dict()
    del old["spectrenet"]
    assert network_from_dict(old).devices.keys() == shop().devices.keys()
    for bad in ({}, {**old, "spectrenet": 2}, {"devices": []}, []):
        with pytest.raises(errors.ConfigurationError, match="not a spectre-net lab"):
            network_from_dict(bad)


def test_options_are_saved(tmp_path):
    net = Network()
    for device in (Hub("h", 4, speed=100), MediaConverter("c", link_fault_pass_through=False), UnmanagedSwitch("u", 16),
                   Printer("p", "10.0.0.2/24", paper=7), Camera("v", bitrate=2_000_000)):
        net.add(device)
    again = Network.load(net.save(tmp_path / "x.json"))
    assert again.to_dict() == net.to_dict()
    assert again["h"].speed == 100_000_000 and again["p"].printing.paper == 7 and len(again["u"].ports) == 16
    assert "eth0" in again["v"].dhcp_clients


def network_loop(net):
    parent = {}

    def find(x):
        while parent.setdefault(x, x) != x:
            x = parent[x]
        return x

    for c in net.links:
        if all(
            p.is_up and (not isinstance(p.device, Switch) or p.device.bridge.stp.forwarding(p, 1)) for p in (c.a, c.b)
        ):
            a, b = find(c.a.device.name), find(c.b.device.name)
            if a == b:
                return True
            parent[a] = b
    return False


@pytest.mark.parametrize("seed", range(10))
def test_random_faults_with_hubs_between_switches(seed):
    """Unmanaged switches never join old and rapid spanning tree here: that can really loop for a few seconds."""
    rng = random.Random(seed)
    net = Network(seed)
    names = ["s1", "s2", "s3", "s4"]
    kinds, modes = rng.choice([([Hub], ["rapid-pvst", "pvst"]), ([Hub, UnmanagedSwitch], ["rapid-pvst"]),
                               ([Hub, UnmanagedSwitch], ["pvst"])])
    for name in names:
        net.add(Switch(name)).spanning_tree(rng.choice(modes))
    for name in ("h1", "h2"):
        net.add(rng.choice(kinds)(name))
        for sw in rng.sample(names, 3):
            net.connect(sw, name)
    for a, b in zip(names, names[1:]):
        net.connect(a, b)
    for _ in range(10):
        cable = rng.choice(net.links)
        cable.unplug() if cable.plugged else cable.plug()
        for _ in range(15):
            net.run(rng.choice([0.0005, 0.01, 0.5, 5]))
            assert not network_loop(net)
    net.faults.clear()
    net.run(120)
    assert not network_loop(net) and len({net[n].bridge.stp.instances[1].root for n in names}) == 1
    entries = [e for n in names for e in net[n].bridge.stp.instances[1].ports.values()]
    assert all((e.state == "forwarding") == (e.role in ("root", "designated")) for e in entries)
