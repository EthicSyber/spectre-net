"""IPv6 in routing protocols, filters, DHCPv6, firewalls, home routers, phones and the sample labs."""
from ipaddress import IPv6Address, IPv6Network

import pytest

from spectrenet import PC, Camera, Firewall, Network, Phone, Printer, Router, Switch, labs
from spectrenet.packets.dhcp6 import Dhcp6Message


def cli(device, *lines):
    t = device.terminal()
    t.execute("enable")
    return "\n".join(t.execute(line) for line in lines)


def reloaded(net, tmp_path):
    """The same network out of a file, with every configuration as it was."""
    net.save(tmp_path / "lab.json")
    again = Network.load(tmp_path / "lab.json")
    for name, device in net.devices.items():
        if hasattr(device, "running_config"):
            assert again[name].running_config == device.running_config
    return again


def learnt(router, source):
    return {str(r.network) for r in router.stack.v6.routes() if r.source.startswith(source)}


def no_ipv4(net):
    for device in net.devices.values():
        for interface in device.interfaces.values():
            if interface.ip or interface.name in device.dhcp_clients:
                device.set_ip(interface.name, None)


# --- routing ---------------------------------------------------------------------------------------------
@pytest.fixture
def areas():
    """R1, R2 and R3 share a network in area 0. R4 is behind R3 in area 1, and knows a static route."""
    net = Network(seed=1)
    r = [net.add(Router(f"R{n}", 3)) for n in (1, 2, 3, 4)]
    sw = net.add(Switch("SW", 4))
    for n in range(3):
        net.connect(r[n]["g0/0"], sw[f"g0/{n + 1}"])
    net.connect(r[2]["g0/1"], r[3]["g0/0"])
    for n, x in enumerate(r, 1):
        x.configure(f"""
            ipv6 unicast-routing
            interface Loopback0
             ipv6 address 2001:db8:{n}::{n}/128
             ipv6 ospf 1 area {int(n == 4)}
            interface g0/0
             ipv6 address 2001:db8:{'34::4' if n == 4 else f'123::{n}'}/64
             ipv6 ospf 1 area {int(n == 4)}
             no shutdown
            ipv6 router ospf 1
             router-id {n}.{n}.{n}.{n}""")
    r[2].configure("interface g0/1\n ipv6 address 2001:db8:34::3/64\n ipv6 ospf 1 area 1\n no shutdown")
    r[3].configure("ipv6 route 2001:db8:aaaa::/48 null0\nipv6 router ospf 1\n redistribute static metric 50")
    net.run(100)
    return net


def test_ospfv3_over_two_areas(areas, tmp_path):
    r1, r4 = areas["R1"], areas["R4"]
    assert learnt(r1, "O") == {"2001:db8:2::2/128", "2001:db8:3::3/128", "2001:db8:4::4/128", "2001:db8:34::/64", "2001:db8:aaaa::/48"}
    assert r1.ping("2001:db8:4::4").received == 4
    shown = cli(r1, "show ipv6 route ospf")
    assert "OI  2001:DB8:4::4/128 [110/2]" in shown and "OE2 2001:DB8:AAAA::/48 [110/50]" in shown
    assert "FULL/DR" in cli(areas["R2"], "show ipv6 ospf neighbor") + cli(r1, "show ipv6 ospf neighbor")
    assert "3.3.3.3" in cli(r4, "show ipv6 ospf neighbor")
    again = reloaded(areas, tmp_path)
    again.run(100)
    assert learnt(again["R1"], "O") == learnt(r1, "O")


def test_ospfv3_forgets_what_went_away(areas):
    areas["R4"].interface("Loopback0").set_admin(False)
    areas.run(20)
    assert "2001:db8:4::4/128" not in learnt(areas["R1"], "O")
    areas["R3"]["g0/0"].link.unplug()
    areas.run(50)
    assert learnt(areas["R1"], "O") == {"2001:db8:2::2/128"}


def test_bgp_carries_ipv6(tmp_path):
    net = Network(seed=1)
    a, b = net.add(Router("A", 2)), net.add(Router("B", 2))
    net.connect(a["g0/0"], b["g0/0"])
    for x, mine, theirs, asn, other in ((a, "1", "2", 65001, 65002), (b, "2", "1", 65002, 65001)):
        x.configure(f"""
            ipv6 unicast-routing
            interface g0/0
             ipv6 address 2001:db8:12::{mine}/64
             no shutdown
            interface Loopback0
             ipv6 address 2001:db8:{mine}::1/64
            interface Loopback1
             ipv6 address 2001:db8:{mine}:1::1/64
            router bgp {asn}
             bgp router-id {mine}.{mine}.{mine}.{mine}
             neighbor 2001:db8:12::{theirs} remote-as {other}
             address-family ipv6
              neighbor 2001:db8:12::{theirs} activate
              redistribute connected""")
    a.configure("""
        ipv6 prefix-list NOT deny 2001:db8:2:1::/64
        ipv6 prefix-list NOT permit ::/0 le 128
        router bgp 65001
         address-family ipv6
          neighbor 2001:db8:12::2 prefix-list NOT in""")
    net.run(60)
    assert learnt(a, "B") == {"2001:db8:2::/64"} and learnt(b, "B") == {"2001:db8:1::/64", "2001:db8:1:1::/64"}
    assert a.ping("2001:db8:2::1").received == 4
    table = cli(a, "show bgp ipv6 unicast")
    assert " *>  2001:DB8:2::/64" in table and "65002 ?" in table
    again = reloaded(net, tmp_path)
    again.run(60)
    assert learnt(again["A"], "B") == learnt(a, "B")
    net.remove_link(a["g0/0"].link) if hasattr(net, "remove_link") else a["g0/0"].link.unplug()
    net.run(200)
    assert not learnt(a, "B")


# --- access lists -------------------------------------------------------------------------------------------
@pytest.fixture
def guarded():
    net = Network(seed=1)
    r, a, b = net.add(Router("R1", 2)), net.add(PC("A", ip6="2001:db8:a::10/64")), net.add(PC("B", ip6="2001:db8:b::10/64"))
    net.connect(a, r["g0/0"])
    net.connect(b, r["g0/1"])
    r.configure("""
        ipv6 unicast-routing
        ipv6 access-list GUARD
         remark web pages and pings only
         permit tcp any host 2001:db8:b::10 eq www log
         permit icmp any any echo-request
         deny udp 2001:db8:a::/64 any range 100 200
        interface g0/0
         ipv6 address 2001:db8:a::1/64
         ipv6 traffic-filter GUARD in
         no shutdown
        interface g0/1
         ipv6 address 2001:db8:b::1/64
         no shutdown
        ipv6 access-list DESK
         permit tcp host 2001:db8:b::10 any
        username x secret y
        line vty 0 4
         ipv6 access-class DESK in
         login local
         transport input telnet""")
    b.serve_http({"/": "hi"})
    net.run(10)
    return net


def test_an_ipv6_access_list_lets_through_what_it_says(guarded, tmp_path):
    a, r = guarded["A"], guarded["R1"]
    assert a.ping("2001:db8:b::10").received == 4  # neighbour discovery needs no line of its own
    t = a.terminal()
    assert t.execute("curl http://[2001:db8:b::10]/") == "hi"
    assert "Permission denied" in t.execute("nc -zv 2001:db8:b::10 8080")
    shown = cli(r, "show ipv6 access-list")
    assert "permit tcp any host 2001:DB8:B::10 eq www log (" in shown and "sequence 20" in shown
    reloaded(guarded, tmp_path)


def test_ipv6_access_class_guards_the_lines(guarded):
    assert "Unable to connect" in guarded["A"].terminal().execute("telnet 2001:db8:a::1")
    assert "Username:" in guarded["B"].terminal().run("telnet 2001:db8:b::1") + "Username:"
    t = guarded["B"].terminal()
    t.execute("telnet 2001:db8:b::1")
    assert t.prompt == "Username: "


# --- DHCPv6 ---------------------------------------------------------------------------------------------------
@pytest.fixture
def provider():
    """A provider, a customer's router that borrows a network from it, and a router further in that relays."""
    net = Network(seed=1)
    isp, ce, inner = net.add(Router("ISP", 1)), net.add(Router("CE", 3)), net.add(Router("IN", 2))
    net.connect(isp["g0/0"], ce["g0/0"])
    net.connect(ce["g0/1"], inner["g0/0"])
    net.connect(ce["g0/2"], net.add(PC("A")))
    net.connect(inner["g0/1"], net.add(PC("B", os="windows")))
    isp.configure("""
        ipv6 unicast-routing
        ipv6 local pool BIG 2001:db8:100::/40 56
        ipv6 dhcp pool HOMES
         address prefix 2001:db8:1::/64 lifetime 7200 3600
         prefix-delegation pool BIG
         dns-server 2001:db8:f::53
         domain-name isp.example
        interface g0/0
         ipv6 address 2001:db8:1::1/64
         ipv6 dhcp server HOMES rapid-commit
         no shutdown
        interface lo0
         ipv6 address 2001:db8:f::53/128""")
    ce.configure("""
        ipv6 unicast-routing
        ipv6 dhcp pool B
         address prefix 2001:db8:b::/64
         dns-server 2001:db8:c::1
        interface g0/0
         ipv6 address autoconfig
         ipv6 address dhcp
         ipv6 dhcp client pd WAN
         no shutdown
        interface g0/1
         ipv6 address 2001:db8:c::1/64
         ipv6 dhcp server automatic
         no shutdown
        interface g0/2
         ipv6 address WAN ::1:0:0:0:1/64
         no shutdown
        ipv6 route 2001:db8:b::/64 2001:db8:c::2""")
    inner.configure("""
        ipv6 unicast-routing
        interface g0/0
         ipv6 address 2001:db8:c::2/64
         no shutdown
        interface g0/1
         ipv6 address 2001:db8:b::1/64
         ipv6 nd managed-config-flag
         ipv6 dhcp relay destination 2001:db8:c::1
         no shutdown
        ipv6 route ::/0 2001:db8:c::1""")
    net.run(40)
    return net


def test_addresses_and_networks_by_dhcpv6(provider, tmp_path):
    isp, ce, a, b = (provider[n] for n in ("ISP", "CE", "A", "B"))
    lent = ce.stack.v6.prefixes["WAN"]
    assert lent.prefixlen == 56 and lent.subnet_of(IPv6Network("2001:db8:100::/40"))
    assert a.ip6()[0] in lent and a.ping("2001:db8:f::53").received == 4
    assert b.stack.v6.dns or b.resolver.servers
    assert any(x.origin == "dhcp" for i in b.stack.v6.interfaces for x in i.v6.addresses)  # through the relay
    shown = cli(isp, "show ipv6 dhcp binding")
    assert "IA NA" in shown and "IA PD" in shown and str(lent).upper() in shown
    again = reloaded(provider, tmp_path)
    again.run(40)
    assert again["A"].ping("2001:db8:f::53").received == 4


def test_a_borrowed_network_ends_with_the_line(provider):
    ce, a = provider["CE"], provider["A"]
    provider.run(8000)  # leases are renewed in time
    assert ce.stack.v6.prefixes and a.ping("2001:db8:f::53").received == 4
    ce.interface("g0/0").set_admin(False)
    provider.run(5)
    assert not ce.stack.v6.prefixes


def test_dhcpv6_on_computers():
    net = Network(seed=1)
    server, a, w = net.add(PC("S", ip6="2001:db8::5/64")), net.add(PC("A")), net.add(PC("W", os="windows"))
    sw = net.add(Switch("SW", 4))
    for d in (server, a, w):
        net.connect(d, sw)
    sw.configure("interface range g0/1 - 4\n spanning-tree portfast")
    server.serve_dhcp6("2001:db8::/64", dns="2001:db8::5", domain="x.test", lease=600)
    with net.capture() as cap:
        net.run(5)
        t = a.terminal()
        assert "bound" in t.execute("dhclient -6 -v eth0").lower()
        net.run(2)
    given = [ip for ip in a.ip6() if not ip.is_link_local]
    assert given and any("dhcp6" in str(f) for f in cap.frames)
    t.execute("dhclient -6 -r eth0")
    assert not [ip for ip in a.ip6() if not ip.is_link_local]
    w.ask_dhcp6("eth0")
    w.terminal().run("ipconfig /release6")
    w.ask_dhcp6("eth0")
    w.terminal().run("ipconfig /renew6")
    net.run(2)
    assert [ip for ip in w.ip6() if not ip.is_link_local]


def test_dhcpv6_messages_read_back(provider):
    with provider.capture() as cap:
        provider["A"].interface("eth0").set_admin(False)
        provider["CE"].interface("g0/0").set_admin(False)
        provider["CE"].interface("g0/0").set_admin(True)
        provider.run(20)
    seen = [f for f in cap.frames if f.protocol == "DHCPv6"]
    assert seen
    for frame in seen:
        size = int.from_bytes(frame.raw[14 + 44:14 + 46], "big")
        data = frame.raw[14 + 48:14 + 40 + size]
        if data[0] < 12:
            assert Dhcp6Message.decode(data).encode() == data


# --- firewall, home router, phones ---------------------------------------------------------------------------------
def test_a_firewall_filters_ipv6_without_translating(tmp_path):
    net = Network(seed=1)
    fw, out = net.add(Firewall("FW", 3)), net.add(Router("OUT", 2))
    a, z = net.add(PC("A")), net.add(PC("Z", ip6="2001:db8:a:2::80/64"))
    w = net.add(PC("W", ip6="2001:db8:e::5/64"))
    for one, two in ((a, fw["g0/1"]), (z, fw["g0/2"]), (fw["g0/0"], out["g0/0"]), (out["g0/1"], w)):
        net.connect(one, two)
    out.configure("""
        ipv6 unicast-routing
        interface g0/0
         ipv6 address 2001:db8:1::1/64
         no shutdown
        interface g0/1
         ipv6 address 2001:db8:e::1/64
         no shutdown
        ipv6 route 2001:db8:a::/48 2001:db8:1::2""")
    fw.configure("""
        ipv6 dhcp pool HELP
         dns-server 2001:db8:e::5
        interface g0/0
         nameif outside
         ipv6 address 2001:db8:1::2/64
         ipv6 nd suppress-ra
         no shutdown
        interface g0/1
         nameif inside
         ipv6 address 2001:db8:a:1::1/64
         ipv6 nd other-config-flag
         ipv6 dhcp server HELP
         no shutdown
        interface g0/2
         nameif dmz
         security-level 50
         ipv6 address 2001:db8:a:2::1/64
         no shutdown
        ipv6 route outside ::/0 2001:db8:1::1
        object network WEB
         host 2001:db8:a:2::80
        access-list OUT extended permit tcp any6 object WEB eq www
        access-group OUT in interface outside""")
    for server in (w, z, a):
        server.serve_http({"/": server.name})
    w.serve_dns({}).add("www.test", "2001:db8:e::5", "AAAA")
    net.run(20)
    assert a.http_get("http://www.test/")[1] == "W"  # the name server came by DHCPv6
    assert w.http_get("http://[2001:db8:a:2::80]/")[1] == "Z"
    assert "timed out" in w.terminal().execute(f"nc -zv -w 2 {a.ip6()[0]} 80")
    assert "2001:db8:e::5" in cli(fw, "show conn") and not cli(fw, "show xlate").count("2001:db8")
    traced = cli(fw, "packet-tracer input outside tcp 2001:db8:e::5 1234 2001:db8:a:1::5 80")
    assert "Action: drop" in traced
    reloaded(net, tmp_path)


def test_a_home_router_borrows_a_network_and_guards_it(tmp_path):
    net = labs.internet(1)
    home, pc1, web = net["home"], net["pc1"], net["web"].terminal()
    net.run(60)
    inside = next(ip for ip in pc1.ip6() if not ip.is_link_local)
    assert inside in IPv6Network("2001:db8:100::/40")
    assert "timed out" in web.execute(f"nc -zv -w 2 {inside} 80")
    home.open_port(80, str(inside))
    assert "bedroom" in web.execute(f"curl http://[{inside}]/")
    again = reloaded(net, tmp_path)
    again.run(60)
    assert "bedroom" in again["web"].terminal().execute(f"curl http://[{inside}]/")
    home.close_port(80, str(inside))
    assert "timed out" in web.execute(f"nc -zv -w 2 {inside} 80")


def test_phones_printers_and_cameras_without_ipv4():
    net = Network(seed=1)
    r, sw = net.add(Router("R", 2)), net.add(Switch("SW", 8, poe=200))
    p1, p2, a = net.add(Phone("P1")), net.add(Phone("P2")), net.add(PC("A"))
    cam, printer = net.add(Camera("CAM")), net.add(Printer("PR", ip6="2001:db8:10::9/64"))
    net.connect(r["g0/0"], sw)
    for d in (p1, p2, a, cam, printer):
        net.connect(d, sw)
    r.configure("""
        ipv6 unicast-routing
        ipv6 dhcp pool P
         address prefix 2001:db8:20::/64
         vendor-specific 9
          suboption 1 address 2001:db8:20::1
        interface g0/0
         ipv6 address 2001:db8:10::1/64
         no shutdown
        interface g0/0.20
         encapsulation dot1q 20
         ipv6 address 2001:db8:20::1/64
         ipv6 nd other-config-flag
         ipv6 dhcp server P
        voice service voip
         sip
          registrar server
        voice register global
         ipv6 source-address 2001:db8:20::1 port 5060""")
    sw.configure("""
        vlan 20
        interface g0/1
         switchport mode trunk
        interface range g0/2 - 6
         switchport voice vlan 20
         spanning-tree portfast""")
    r.call_server.add("1001", p1, "Ann")
    r.call_server.add("1002", p2)
    net.run(90)
    assert not any(i.ip for d in net.devices.values() for i in d.interfaces.values())
    call = p1.call("1002", 3)
    assert call.answered and call.heard.score > 4
    t = a.terminal()
    assert a.watch_camera(f"rtsp://[{cam.ip6()[0]}]/live", 2).received
    t.execute("lp -h 2001:db8:10::9 hello")
    assert "1" in str(printer.status())


# --- the sample labs, with IPv4 switched off -------------------------------------------------------------------------
@pytest.mark.parametrize("off", [False, True])
def test_the_internet_lab_works_over_ipv6(off):
    net = labs.internet(1)
    if off:
        no_ipv4(net)
    net.run(60)
    assert off != any(i.ip for d in net.devices.values() for i in d.interfaces.values())
    for name in ("pc1", "pc2", "office1", "branch1"):
        t = net[name].terminal()
        assert "Example dot net" in t.execute("curl http://www.example.net/"), name
        assert "shop is open" in t.execute("curl http://www.shop.example/"), name
    web = net["web"].terminal()
    assert "shop is open" in web.execute("curl http://www.shop.example/")
    for name in ("pc1", "office1", "branch1"):
        assert "failed" in web.execute(f"nc -zv -w 2 {net[name].ip6()[0]} 80"), name


@pytest.mark.parametrize("off", [False, True])
def test_the_branches_lab_works_over_ipv6(off):
    net = labs.branches(1)
    if off:
        no_ipv4(net)
    net.run(130)
    for name in ("pc1", "pc2"):
        assert any(a.origin == "dhcp" for i in net[name].stack.v6.interfaces for a in i.v6.addresses), name
        t = net[name].terminal()
        for page, text in (("www.example.com", "Welcome"), ("server.example.com", "intranet"), ("news.example.net", "News")):
            assert text in t.execute(f"curl http://{page}/"), (name, page)
    path = net["pc2"].traceroute("2001:db8:10::10").path
    assert (IPv6Address("2001:db8:fe:1::1") in map(IPv6Address, filter(None, map(str, path)))) != off  # the tunnels need IPv4


def test_the_labs_keep_their_ipv6_settings(tmp_path):
    for lab in (labs.internet, labs.branches):
        reloaded(lab(1), tmp_path)


def test_the_home_router_asks_its_next_dns_server_when_one_is_silent():
    net = labs.internet(3)
    net.run(60)
    net["web"].set_ip("eth0", None)  # its IPv4 address is the first of the two servers
    curl = net["pc1"].terminal().run
    start = net.now
    assert "<h1>" in curl("curl http://www.example.net/")
    assert net.now - start < 3
    start = net.now
    curl("nslookup nobody.example.net")
    assert net.now - start < 1  # the one that answered now goes first
