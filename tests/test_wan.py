"""Modems, PPP and PPPoE, serial lines, mobile internet, and the internet with its distances."""
import json

import pytest

from spectrenet import (PC, CellTower, HeadEnd, HomeRouter, Internet, MobileModem, Modem, Network, Router,
                        SpectreError, Switch)
from spectrenet.__main__ import Shell
from spectrenet.lab import network_from_dict, network_to_dict
from spectrenet.labs import world
from spectrenet.packets.ppp import Control, Pppoe, frame_serial, read_options, read_serial, write_options


def provider(kind="cable", metres=None):
    """A home behind a modem, and a server beyond the provider's router."""
    net = Network()
    isp = net.add(Router("isp", {"g0/0": "203.0.113.1/24", "g0/1": "198.51.100.1/24"}))
    isp.serve_dhcp("203.0.113.0/24", "203.0.113.1", exclude=[("203.0.113.1", "203.0.113.9")])
    net.add(PC("srv", "198.51.100.10/24", "198.51.100.1"))
    head = net.add(HeadEnd("head", kind))
    net.add(Modem("modem", kind))
    home, pc = net.add(HomeRouter("home")), net.add(PC("pc", "dhcp"))
    net.connect("isp:g0/0", "head:uplink")
    net.connect("isp:g0/1", "srv")
    net.connect("head:line1", "modem:line")
    net.connect("modem:lan", "home:wan")
    net.connect(home, pc)
    if metres:
        head.plan("line1", 100, 20, metres=metres)
    return net


def run(terminal, text):
    return [terminal.execute(line) for line in text.strip().splitlines()][-1]


def same(net):
    """The lab after saving and loading; nothing of its description may change."""
    before = network_to_dict(net)
    again = network_from_dict(json.loads(json.dumps(before)))
    after = network_to_dict(again)
    for data in (before, after):
        for device in data["devices"]:  # interfaces may be written in another order
            if "config" in device:
                device["config"] = sorted(device["config"].split("!\n"))
    assert after == before
    return again


# --- modems -----------------------------------------------------------------------------------
@pytest.mark.parametrize("kind", ["cable", "dsl", "fibre"])
def test_a_home_behind_a_modem_reaches_the_internet(kind):
    net = provider(kind)
    net.run(60)
    pc = net["pc"]
    pc.ping("198.51.100.10", count=1)
    assert pc.ping("198.51.100.10").received == 4
    assert "online" in net["modem"].status() and "modem" not in str(net["home"].status()).lower()
    again = same(net)
    again.run(60)
    again["pc"].ping("198.51.100.10", count=1)
    assert again["pc"].ping("198.51.100.10").received == 4


def test_a_modem_needs_time_and_the_right_kind_of_line():
    net = provider("cable")
    events = []
    net.on("modem.*", lambda e: events.append((e.name, e.time)))
    net.run(2)
    assert not events
    net.run(60)
    assert [name for name, _ in events] == ["modem.online"] and events[0][1] > 5
    net["head"].power_off()
    net.run(5)
    assert events[-1][0] == "modem.offline" and "online" not in net["modem"].status().split("Speed")[0]
    with pytest.raises(SpectreError):
        net.connect("head:line2", net.add(PC("other")))
    with pytest.raises(SpectreError):
        Modem("x", "carrier pigeon")


def test_long_telephone_wires_are_slower():
    speeds = []
    for metres in (300, 2500, 5000):
        net = provider("dsl", metres)
        net.run(90)
        speeds.append(net["head"].rates(net["head"]["line1"])[0])
    assert speeds[0] > speeds[1] > speeds[2]


# --- PPP and PPPoE ----------------------------------------------------------------------------
def test_ppp_messages_survive_the_wire():
    pppoe = Pppoe.decode(Pppoe(0x09, 0, b"\x01\x01\x00\x00").encode())
    assert pppoe.encode()[:6] == bytes([0x11, 0x09, 0, 0, 0, 4])
    options = {1: b"\x05\xd4", 5: b"abcd"}
    assert read_options(write_options(options)) == options
    control = Control(1, 7, write_options(options))
    assert Control.decode(control.encode() + b"padding") == control
    raw = frame_serial(b"\xff\x03", 0xC021, control.encode())
    assert read_serial(raw) == (b"\xff\x03", 0xC021, control.encode())
    with pytest.raises(SpectreError):
        read_serial(raw[:-1] + bytes([raw[-1] ^ 1]))
    for size in range(len(raw)):
        with pytest.raises(SpectreError):
            read_serial(raw[:size])


def dial_in(password="broad-way"):
    net = Network()
    isp = net.add(Router("isp", {"g0/0": None, "g0/1": "198.51.100.1/24"}))
    isp.serve_pppoe("g0/0", {"ny": "broad-way"}, "203.0.113.10", "203.0.113.20", address="203.0.113.1",
                    dns="198.51.100.10")
    srv = net.add(PC("srv", "198.51.100.10/24", "198.51.100.1"))
    srv.serve_dns({"www.example.com": "198.51.100.10"})
    srv.serve_http({"/": "x" * 5000})
    branch = net.add(Router("branch", ["g0/0", "g0/1"]))
    for device in (HeadEnd("head", "dsl"), Modem("modem", "dsl"), PC("pc", "10.2.0.10/24", "10.2.0.1")):
        net.add(device)
    run(branch.terminal(), f"""
enable
configure terminal
interface g0/0
pppoe-client dial-pool-number 1
no shutdown
interface dialer 1
encapsulation ppp
ip address negotiated
dialer pool 1
ppp chap hostname ny
ppp chap password {password}
ppp ipcp route default
ppp ipcp dns request
ip nat outside
interface g0/1
ip address 10.2.0.1 255.255.255.0
ip nat inside
no shutdown
exit
access-list 1 permit 10.2.0.0 0.0.0.255
ip nat inside source list 1 interface dialer 1 overload""")
    for a, b in (("isp:g0/0", "head:uplink"), ("isp:g0/1", "srv"), ("head:line1", "modem:line"),
                 ("modem:lan", "branch:g0/0"), ("branch:g0/1", "pc")):
        net.connect(a, b)
    return net


def test_a_branch_dials_in_with_pppoe_typed_at_the_terminal():
    net = dial_in()
    net.run(90)
    pc, branch = net["pc"], net["branch"]
    assert str(branch["Dialer1"].ip) == "203.0.113.10" and branch["Dialer1"].mtu == 1492
    pc.ping("198.51.100.10", count=1)
    assert pc.ping("198.51.100.10").received == 4
    assert not pc.ping("198.51.100.10", size=1472, dont_fragment=True).received  # 1500 bytes do not fit
    assert pc.ping("198.51.100.10", size=1464, dont_fragment=True).received
    assert pc.http_get("http://198.51.100.10/") == (200, "x" * 5000)
    assert branch.resolve("www.example.com") == branch.resolve("198.51.100.10")
    terminal = branch.terminal()
    terminal.execute("enable")
    assert "UP" in terminal.execute("show pppoe session")
    assert "Encapsulation PPP, LCP Open" in terminal.execute("show interfaces dialer 1")
    again = same(net)
    again.run(90)
    again["pc"].ping("198.51.100.10", count=1)
    assert again["pc"].ping("198.51.100.10").received == 4


def test_a_wrong_password_is_refused_and_a_lost_provider_is_found_again():
    net = dial_in("broad-weigh")
    refused = []
    net.on("ppp.refused", lambda e: refused.append(e.device))
    net.run(90)
    assert refused and net["branch"]["Dialer1"].ip is None
    net["branch"].configure("interface dialer 1\n ppp chap password broad-way")
    net.run(60)
    assert net["branch"]["Dialer1"].ip
    net["branch"].configure("interface dialer 1\n shutdown")
    assert net["branch"]["Dialer1"].ip is None
    net["branch"].configure("interface dialer 1\n no shutdown")
    net.run(10)
    assert net["branch"]["Dialer1"].ip
    net["isp"].power_off()
    net.run(120)
    assert net["branch"]["Dialer1"].ip is None and net["branch"].gateway is None
    net["isp"].power_on()
    net.run(90)
    net["pc"].ping("198.51.100.10", count=1)
    assert net["pc"].ping("198.51.100.10").received == 4


def test_a_home_router_can_log_in_too():
    net = dial_in()
    net.connect("head:line2", net.add(Modem("modem2", "dsl"))["line"])
    home = net.add(HomeRouter("home", user="ny", line_password="broad-way"))
    net.connect("modem2:lan", "home:wan")
    pc = net.add(PC("guest", "dhcp"))
    net.connect(home, pc)
    net.run(90)
    pc.ping("198.51.100.10", count=1)
    assert pc.ping("www.example.com").received == 4
    assert "203.0.113." in home.status()


# --- serial lines -----------------------------------------------------------------------------
def leased_line():
    net = Network()
    a = net.add(Router("a", {"s0/0/0": "10.9.0.1/30"}))
    b = net.add(Router("b", {"s0/0/0": "10.9.0.2/30"}))
    net.connect("a:s0/0/0", "b:s0/0/0", latency=0.004)
    return net, a, b


def test_both_ends_of_a_serial_line_must_agree():
    net, a, b = leased_line()
    net.run(30)
    assert a.ping("10.9.0.2").received == 4
    a.configure("interface s0/0/0\n encapsulation ppp")
    net.run(60)
    assert not a["s0/0/0"].is_up and not b["s0/0/0"].is_up
    b.configure("interface s0/0/0\n encapsulation ppp")
    net.run(30)
    assert a.ping("10.9.0.2").received == 4
    again = same(net)
    again.run(30)
    assert again["a"].ping("10.9.0.2").received == 4


def test_chap_on_a_serial_line():
    net, a, b = leased_line()
    b.configure("username a password on-the-wire\ninterface s0/0/0\n encapsulation ppp\n ppp authentication chap")
    a.configure("interface s0/0/0\n encapsulation ppp\n ppp chap hostname a\n ppp chap password wrong")
    net.run(60)
    assert not b["s0/0/0"].is_up
    a.configure("interface s0/0/0\n ppp chap password on-the-wire")
    net.run(60)
    assert a.ping("10.9.0.2").received == 4
    a.configure("interface s0/0/0\n shutdown")
    net.run(5)
    assert not b["s0/0/0"].is_up


# --- mobile internet --------------------------------------------------------------------------
def test_a_mobile_modem_moves_between_towers():
    net = Network()
    isp = net.add(Router("isp", {"g0/0": "100.64.0.1/24"}))
    isp.serve_dhcp("100.64.0.0/24", "100.64.0.1")
    masts = net.add(Switch("masts", 4))
    net.connect(isp["g0/0"], masts)
    for name, x in (("t1", 0), ("t2", 3000)):
        net.connect(masts, net.add(CellTower(name))["uplink"])
        net.place(name, x, 0)
    moves = []
    net.on("mobile.*", lambda e: moves.append(e.name))
    van, laptop = net.add(MobileModem("van")), net.add(PC("laptop", "dhcp"))
    net.place(van, 500, 0)
    net.connect(van["lan"], laptop)
    net.run(60)
    address = laptop["eth0"].ip
    assert address and van.online and "t1" in van.status()
    net.place(van, 2600, 0)
    net.run(3)
    assert "t2" in van.status() and laptop["eth0"].ip == address
    laptop.ping("100.64.0.1", count=1)
    assert laptop.ping("100.64.0.1").received == 4
    near = van.rates()
    net.place(van, 90_000, 0)
    net.run(5)
    assert not van.online and not laptop.ping("100.64.0.1").received and near[0] > 50
    assert moves == ["mobile.connected", "mobile.moved", "mobile.lost"]
    same(net)


# --- the internet -----------------------------------------------------------------------------
def cities(**places):
    net = Network()
    cloud = net.add(Internet("internet"))
    for number, (name, where) in enumerate(places.items(), 1):
        port = cloud.site(where, f"100.64.{number}.1/24")
        pc = net.add(PC(name, f"100.64.{number}.10/24", f"100.64.{number}.1", "192.0.2.53"))
        cloud.add_ip6(port.name, f"2001:db8:{number}::1/64")
        pc.add_ip6("eth0", f"2001:db8:{number}::10/64")
        pc.set_gateway(f"2001:db8:{number}::1")
        net.connect(port, pc)
    cloud.serve_names({"tokyo.example.com": "100.64.2.10"})
    net.run(5)
    return net, cloud


def test_distance_makes_the_delay():
    net, cloud = cities(lon="London", tok="Tokyo", nyc="New York")
    lon = net["lon"]
    far, near = lon.ping("tokyo.example.com"), lon.ping("100.64.3.10")
    assert 0.18 < far.rtts[-1] < 0.27 and 0.06 < near.rtts[-1] < 0.09
    assert abs(far.rtts[-1] - 2 * cloud.delay("London", "Tokyo")) < 0.005
    six = lon.ping("2001:db8:2::10")
    assert six.received and abs(six.rtts[-1] - far.rtts[-1]) < 0.005
    text = lon.terminal().execute("traceroute tokyo.example.com")
    assert "tyo1.backbone.example" in text and "100.64.2.10" in text


def test_a_cut_cable_sends_traffic_another_way():
    net, cloud = cities(lon="London", tok="Tokyo", nyc="New York")
    lon = net["lon"]
    before = lon.ping("100.64.3.10").rtts[-1]
    cloud.cut("London", "New York")
    pings = lon.ping("100.64.3.10", count=8)
    assert 0 < pings.received < 8 and pings.rtts[-1] > before  # lost until the routers notice
    assert cloud.way("London", "New York") != ["London", "New York"]
    again = same(net)
    assert again["internet"].way("London", "New York") == cloud.way("London", "New York")
    cloud.congest("London", "Paris", 0.5)
    assert lon.ping("100.64.3.10", count=30).received < 25
    net.faults.clear()
    net.run(10)
    assert lon.ping("100.64.3.10").rtts[-1] == pytest.approx(before)
    with pytest.raises(SpectreError):
        cloud.cut("London", "Tokyo")  # no cable runs straight between them
    with pytest.raises(SpectreError):
        cloud.site("Atlantis")


# --- the sample lab ---------------------------------------------------------------------------
@pytest.fixture(scope="module")
def planet():
    net = world()
    net.converge()
    return net


def test_everybody_reaches_everything(planet):
    for name, target in (("pc1", "files"), ("pc1", "10.2.0.1"), ("pc3", "10.1.0.20"), ("pc2", "files.corp.lab"),
                         ("anna", "files.corp.lab"), ("driver", "files.corp.lab"), ("pc2", "www.example.com"),
                         ("anna", "www.example.com"), ("driver", "www.example.com"), ("anna", "10.2.0.2")):
        planet[name].ping(target, count=1)
        assert planet[name].ping(target, count=2).received == 2, (name, target)
    assert planet["anna"].http_get("http://files.corp.lab/")[0] == 200


def test_the_lab_commands_for_the_internet():
    shell = Shell(world())
    shell.net.converge()
    assert "London > Amsterdam > Frankfurt > Paris" in shell.execute("cut London Paris")
    assert "fine" in shell.execute("mend london paris")
    assert "30%" in shell.execute('congest "New York" London 0.3')
    assert "There is no" in shell.execute("cut London Atlantis")
    assert "No cable" in shell.execute("cut London Tokyo")
    assert "tower2" in shell.execute("walk van 3000 0")
    assert "tower1" in shell.execute("map")
    for name in ("dslam", "ont", "van", "tower1", "internet", "ny", "vpn"):
        assert shell.execute(f"look {name}")


def test_the_lab_survives_saving(planet):
    again = same(planet)
    again.converge()
    again["anna"].ping("files.corp.lab", count=1)
    assert again["anna"].ping("files.corp.lab").received == 4
    again["pc2"].ping("files.corp.lab", count=1)
    assert again["pc2"].ping("files.corp.lab").received == 4


def test_recordings_of_every_kind_of_line(planet, tmp_path):
    recording = planet.capture()
    planet["pc3"].ping("10.1.0.20", count=1)
    planet["pc2"].ping("files.corp.lab", count=1)
    planet["anna"].ping("files.corp.lab", count=1)
    planet.run(30)
    recording.stop()
    kinds = {frame.protocol for frame in recording.frames}
    assert {"PPPOE", "PPP", "ESP", "IKE", "WIREGUARD", "ICMP"} <= kinds
    path = recording.save(tmp_path / "world.pcap") or tmp_path / "world.pcap"
    assert open(path, "rb").read(4) == b"\x0a\x0d\x0d\x0a"  # several kinds of line need the newer format
