"""IPv6: addresses that make themselves, neighbours, big packets, names and both kinds of terminal."""
from ipaddress import IPv6Address

import pytest

from spectrenet import PC, Network, Router, errors


def lab():
    """a - r1 - b, both networks with IPv4 and IPv6. a makes its own address; b has a fixed one."""
    net = Network()
    r = net.add(Router("r1", {"g0/0": "10.0.1.1/24", "g0/1": "10.0.2.1/24"}))
    r.configure("ipv6 unicast-routing\ninterface g0/0\n ipv6 address 2001:db8:1::1/64\n"
                "interface g0/1\n ipv6 address 2001:db8:2::1/64")
    net.add(PC("a", "10.0.1.10/24", "10.0.1.1", dns="10.0.2.10"))
    b = net.add(PC("b", "10.0.2.10/24", "10.0.2.1", ip6="2001:db8:2::10/64"))
    b.serve_dns({"www.x.lab": ["10.0.2.10", "2001:db8:2::10"]})
    b.serve_http()
    net.connect("a", "r1:g0/0")
    net.connect("b", "r1:g0/1")
    net.run(5)
    return net


def run(device, *lines):
    t = device.terminal()
    if device.kind == "router":
        t.execute("enable")
    return "\n".join(t.execute(line) for line in lines)


def test_a_pc_makes_its_own_address_and_finds_the_router():
    net = lab()
    addresses = [str(getattr(a, "ip", a)) for a in net["a"].ip6()]
    assert any(a.startswith("2001:db8:1:") for a in addresses) and any(a.startswith("fe80::") for a in addresses)
    assert str(net["a"].gateway6).startswith("fe80::")
    assert net["a"].ping("2001:db8:2::10").received == 4
    hops = str(net["a"].traceroute("2001:db8:2::10"))
    assert "2001:db8:1::1" in hops and "2001:db8:2::10" in hops


def test_a_second_owner_of_an_address_does_not_get_it():
    net, seen = lab(), []
    net.on("*", lambda e: seen.append(e.name) if "duplicate" in e.name else None)
    net["r1"].configure("interface g0/1\n ipv6 address 2001:db8:2::10/64")
    net.run(5)
    assert seen
    assert net["a"].http_get("http://[2001:db8:2::10]/")[0] == 200


def test_big_packets_find_the_size_that_fits():
    net = lab()
    net["r1"]["g0/1"].mtu = 1400
    net["b"].http_servers[80].pages["/big"] = "x" * 50000
    assert len(net["a"].http_get("http://[2001:db8:2::10]/big")[1]) == 50000
    result = net["a"].ping("2001:db8:2::10", size=1450)
    assert result.received >= 3  # the first is refused with "packet too big"


def test_names_lead_to_both_kinds_of_address():
    net = lab()
    found = {str(ip) for ip in net["a"].resolve_all("www.x.lab")}
    assert found == {"10.0.2.10", "2001:db8:2::10"}
    assert net["a"].reverse("2001:db8:2::10") == "www.x.lab"
    assert net["a"].http_get("http://www.x.lab/")[0] == 200


def test_errors_come_back_from_the_right_place():
    net = lab()
    assert net["a"].ping("2001:db8:2::99").received == 0
    reply = net["a"].ping("2001:db9::1").replies[0]
    assert reply.source == IPv6Address("2001:db8:1::1") and reply.status != "ok"


def test_linux_and_windows_commands():
    net = lab()
    out = run(net["a"], "ip -6 addr", "ip -6 route", "ping -6 -c 2 www.x.lab", "ip -6 neigh")
    assert "inet6 fe80::" in out and "default via fe80::" in out and "2 received" in out
    net["a"].os = "windows"
    out = run(net["a"], "ipconfig", "ping -6 www.x.lab")
    assert "IPv6 Address" in out and "Received = 4" in out


def test_router_commands_and_saving(tmp_path):
    net = lab()
    r = net["r1"]
    r.configure("ipv6 route 2001:db8:99::/48 2001:db8:2::10")
    out = run(r, "show ipv6 route", "show ipv6 interface brief", "show ipv6 neighbors", "ping 2001:db8:2::10")
    assert "S   2001:DB8:99::/48 [1/0]" in out and "2001:DB8:1::1" in out and "100 percent (5/5)" in out
    net.save(tmp_path / "lab.json")
    again = Network.load(tmp_path / "lab.json")
    assert again["r1"].running_config == r.running_config
    again.run(5)
    assert again["a"].ping("2001:db8:2::10").received >= 3


def test_routes_go_away_with_their_tunnel():
    net = lab()
    r = net["r1"]
    r.configure("interface tunnel 0\n ipv6 address 2001:db8:fe::1/64\nipv6 route 2001:db8:77::/64 tunnel 0\n"
                "no interface tunnel 0")
    assert "Tunnel0" not in r.running_config


@pytest.mark.parametrize("bad", ["2001:db8::/129", "2001:db8:::1/64", "fe80::zz/64"])
def test_bad_addresses_are_refused(bad):
    with pytest.raises(errors.SpectreError):
        PC("x", ip6=bad)
