"""Several addresses on one interface, and ports that were told how fast to be."""
import pytest

from spectrenet import PC, Network, Router, Switch
from spectrenet.errors import ConfigurationError, SpectreError, UnknownAddressError


@pytest.mark.parametrize("os", ["ios", "eos", "junos", "routeros"])
def test_every_vendor(os, tmp_path):
    net = Network()
    net.add(Switch("sw"))
    r = net.add(Router("r", 2, os=os))
    a, b = net.add(PC("a", "10.0.1.5/24", "10.0.1.1")), net.add(PC("b", "10.0.2.5/24", "10.0.2.1"))
    for one in (r, a, b):
        net.connect(one, "sw")
    port = next(iter(r.interfaces))
    r.set_ip(port, "10.0.1.1/24")
    r.interface(port).set_admin(True)
    for more in ("10.0.2.1/24", "10.0.1.2/24"):
        r.add_ip(port, more)
    net.run(40)
    assert a.ping("10.0.2.5", 4).received >= 3 and a.ping("10.0.1.2", 2).received == 2
    again = Network.load(net.save(tmp_path / "lab.json"))
    assert again["r"].running_config == r.running_config
    assert again["r"].interface(port).addresses == r.interface(port).addresses
    with pytest.raises(UnknownAddressError):
        r.remove_ip(port, "10.0.9.9")
    with pytest.raises(SpectreError):
        r.add_ip(port, "10.0.1.1/24")
    r.remove_ip(port, "10.0.1.1")
    assert str(r.interface(port).ip) in ("10.0.2.1", "10.0.1.2")
    assert a.ping("10.0.1.1", 1).received == 0


def test_cisco_commands():
    net = Network()
    r = net.add(Router("r", 2))
    r.configure("interface g0/0\n ip address 10.0.1.1 255.255.255.0\n ip address 10.0.2.1 255.255.255.0 secondary\n no shutdown")
    assert " ip address 10.0.2.1 255.255.255.0 secondary" in r.running_config
    r.configure("interface g0/0\n no ip address 10.0.2.1 255.255.255.0 secondary")
    assert "secondary" not in r.running_config


def test_computers(tmp_path):
    net = Network()
    pc = net.add(PC("pc", "10.0.1.5/24"))
    net.connect(pc, net.add(PC("other", "10.0.2.5/24")))
    net.run(1)
    run = pc.terminal().execute
    run("ip addr add 10.0.2.6/24 dev eth0")
    assert pc.ping("10.0.2.5", 1).received == 1
    assert "inet 10.0.1.5/24" in run("ip addr") and "inet 10.0.2.6/24" in run("ip addr")
    assert "10.0.1.5 10.0.2.6" in run("hostname -I")
    pc.set_speed("eth0", 10)
    again = Network.load(net.save(tmp_path / "lab.json"))["pc"]
    assert [str(a) for a in again.interface("eth0").addresses] == ["10.0.1.5/24", "10.0.2.6/24"]
    assert again["eth0"].bandwidth == 10_000_000
    run("ip addr del 10.0.1.5/24 dev eth0")
    assert str(pc.interface("eth0").ip) == "10.0.2.6"


def test_ospf_tells_about_all_of_them():
    net = Network()
    one, two = net.add(Router("r1", 2)), net.add(Router("r2", 2))
    net.connect("r1:g0/0", "r2:g0/0")
    one.configure("interface g0/0\n ip address 10.0.0.1 255.255.255.0\n no shutdown\ninterface loopback 0\n"
                  " ip address 10.1.0.1 255.255.255.0\n ip address 10.2.0.1 255.255.255.0 secondary\n"
                  "router ospf 1\n network 10.0.0.0 0.255.255.255 area 0")
    two.configure("interface g0/0\n ip address 10.0.0.2 255.255.255.0\n no shutdown\n"
                  "router ospf 1\n network 10.0.0.0 0.255.255.255 area 0")
    net.run(60)
    assert two.ping("10.2.0.1", 2).received and two.ping("10.1.0.1", 2).received


def test_speed():
    net = Network()
    r = net.add(Router("r", 2))
    net.connect("r:g0/0", net.add(PC("pc", "10.0.1.5/24")))
    r.configure("interface g0/0\n ip address 10.0.1.1 255.255.255.0\n speed 100\n no shutdown")
    net.run(1)
    assert " speed 100" in r.running_config
    assert r["g0/0"].bandwidth == 100_000_000
    r.configure("interface g0/0\n speed auto")
    assert "speed" not in r.running_config
    with pytest.raises(ConfigurationError):
        r.set_speed("g0/0", 7)
