"""Juniper, Arista and MikroTik: other command lines, and the habits that come with them."""
from __future__ import annotations

import json

import pytest

from spectrenet import PC, Layer3Switch, Network, Router, SpectreError, Switch
from spectrenet.errors import TcpTimeoutError
from spectrenet.lab import network_from_dict, network_to_dict
from spectrenet.labs import vendors


def cli(device, lines):
    return device.terminal().run(lines)


def reloaded(net):
    """Saving, loading and saving again must change nothing."""
    saved = network_to_dict(net)
    again = network_from_dict(json.loads(json.dumps(saved)))
    assert network_to_dict(again) == saved
    return again


# --- all of them together --------------------------------------------------------------------------
@pytest.fixture(scope="module")
def lab():
    net = vendors()
    net.run(90)
    return net


def test_four_vendors_make_one_network(lab):
    for name in ("pc1", "pc2", "pc3"):
        lab[name].ping("www.example.com", count=1)  # the first may be lost to ARP
        assert lab[name].ping("www.example.com", count=2).received == 2
        assert "Everything we make" in lab[name].http_get("http://files.corp.lab/")[1]
    assert lab["pc1"].traceroute("files.corp.lab").reached
    assert [str(a) for a in lab["pc3"].traceroute("files.corp.lab").path] == [
        "10.2.0.1", "10.255.0.1", "10.0.0.2", "10.0.30.10"]


def test_the_outside_sees_only_the_website(lab):
    assert "Everything we make" in lab["www"].http_get("http://203.0.113.80/")[1]
    assert not lab["www"].ping("203.0.113.80", count=1)
    with pytest.raises(TcpTimeoutError):
        lab["www"].tcp_connect("198.51.100.6", 80, timeout=3)  # the MikroTik says nothing


def test_each_vendor_tells_it_in_its_own_way(lab):
    assert "198.51.100.1          64500" in cli(lab["edge"], "show bgp summary")
    assert "O E2     0.0.0.0/0 [110/" in cli(lab["core"], "show ip route")
    assert "Et2(P)  Et3(P)" in cli(lab["core"], "show port-channel summary")
    assert "state=Full" in cli(lab["branch"], "/routing ospf neighbor print")
    assert "tagged=uplink" in cli(lab["access"], "/export")
    assert "203.0.113.0" in cli(lab["isp"], "enable\nshow ip bgp")
    seen = cli(lab["core"], "show lldp neighbors")
    assert "ge-0/0/1" in seen and "ether1" in seen


def test_the_lab_survives_saving(lab):
    net = reloaded(lab)
    net.run(120)
    net["pc3"].ping("10.0.10.100", count=1)
    assert net["pc3"].ping("10.0.10.100", count=2).received == 2


def test_an_uplink_cable_can_go():
    net = vendors()
    net.run(90)
    net["pc1"].ping("10.0.30.10")
    net.faults.unplug("access:ether1", "core")
    assert net["pc1"].ping("10.0.30.10", count=3).received >= 2


# --- names and errors ------------------------------------------------------------------------------
@pytest.mark.parametrize("make, os, port", [
    (Router, "ios", "GigabitEthernet0/0"), (Router, "junos", "ge-0/0/0"), (Router, "eos", "Ethernet1"),
    (Router, "routeros", "ether1"), (Switch, "junos", "ge-0/0/0"), (Layer3Switch, "eos", "Ethernet1")])
def test_ports_have_the_vendors_names(make, os, port):
    device = make("d", os=os)
    assert device.interface(port).name == port


def test_an_unknown_vendor_is_refused():
    with pytest.raises(SpectreError):
        Router("r", os="amiga")


@pytest.mark.parametrize("os, bad", [("junos", "set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.300/24"),
                                     ("routeros", "/ip address add address=10.0.0.300/24 interface=ether1"),
                                     ("eos", "interface Ethernet1\nip address 10.0.0.300/24")])
def test_wrong_settings_raise_from_python_and_print_at_the_prompt(os, bad):
    device = Router("r", os=os)
    with pytest.raises(SpectreError):
        device.configure(bad)
    first = {"junos": "configure\n", "eos": "enable\nconfigure terminal\n"}.get(os, "")
    assert cli(device, first + bad)  # an answer, not an exception


# --- Junos -----------------------------------------------------------------------------------------
def junos_pair():
    net = Network()
    r1, r2 = net.add(Router("r1", 2, os="junos")), net.add(Router("r2", {"g0/0": "10.0.0.2/30"}))
    net.connect("r1:ge-0/0/0", r2)
    net.run(1)
    return net, r1, r2


def test_junos_changes_nothing_until_commit():
    net, r1, r2 = junos_pair()
    t = r1.terminal()
    t.run("configure\nset interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/30\nset system host-name edge")
    assert not r2.ping("10.0.0.1", count=1)
    changes = t.execute("show | compare")
    assert "+   host-name edge;" in changes and "-   host-name r1;" in changes
    assert "configuration check succeeds" in t.execute("commit check")
    assert "commit complete" in t.execute("commit and-quit")
    assert t.prompt.endswith("root@edge> ")
    r2.ping("10.0.0.1", count=1)
    assert r2.ping("10.0.0.1", count=2).received == 2


def test_junos_rollback():
    _, r1, _ = junos_pair()
    t = r1.terminal()
    t.run("configure\nset interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/30\ncommit")
    t.run("set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24\n"
          "delete interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/30\ncommit")
    assert r1["ge-0/0/0"].address.network.prefixlen == 24
    t.run("rollback 1\ncommit")
    assert r1["ge-0/0/0"].address.network.prefixlen == 30
    t.run("set system host-name oops\nrollback")
    assert "oops" not in t.execute("show")


def test_junos_commit_confirmed_undoes_itself():
    net, r1, r2 = junos_pair()
    r1.configure("set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/30")
    t = r1.terminal()
    t.run("configure\ndelete interfaces ge-0/0/0 unit 0 family inet\ncommit confirmed 2")
    assert not r1["ge-0/0/0"].address
    net.run(121)
    assert str(r1["ge-0/0/0"].address).startswith("10.0.0.1")
    t.run("set system host-name kept\ncommit confirmed 2\ncommit")
    net.run(130)
    assert "host-name kept;" in r1.configuration


def test_junos_refuses_a_commit_that_makes_no_sense():
    _, r1, _ = junos_pair()
    t = r1.terminal()
    t.run("configure\nset routing-options autonomous-system 65001\nset protocols bgp group ext type external\n"
          "set protocols bgp group ext neighbor 10.0.0.2")
    assert "peer AS number" in t.execute("commit")
    t.execute("set protocols bgp group ext peer-as 65002")
    t.execute("set protocols bgp group ext export NOWHERE")
    assert "NOWHERE referenced but not defined" in t.execute("commit")
    assert "bgp" not in r1.configuration
    assert "syntax error" in t.execute("set foo bar")


def test_junos_text_comes_back_as_it_was():
    net = vendors()
    copy = Router("copy", 2, os="junos")
    copy.configure(cli(net["edge"], "show configuration | display set").split("\n", 1)[1])
    assert copy.configuration == net["edge"].configuration


def test_junos_routes_by_policy_and_speaks_ospf_and_bgp():
    net, r1, r2 = junos_pair()
    r1.configure("""
        set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/30
        set interfaces lo0 unit 0 family inet address 1.1.1.1/32
        set routing-options router-id 1.1.1.1
        set routing-options autonomous-system 65001
        set routing-options static route 172.16.0.0/16 discard
        set protocols ospf area 0 interface ge-0/0/0.0
        set policy-options policy-statement OUT term a from protocol static
        set policy-options policy-statement OUT term a then accept
        set protocols bgp group ext type external peer-as 65002 neighbor 10.0.0.2 export OUT""")
    r2.configure("""
        interface loopback 0
         ip address 2.2.2.2 255.255.255.255
        router ospf 1
         network 10.0.0.0 0.0.0.3 area 0
         network 2.2.2.2 0.0.0.0 area 0
        router bgp 65002
         neighbor 10.0.0.1 remote-as 65001""")
    net.run(90)
    assert "*[OSPF/10]" in cli(r1, "show route 2.2.2.2")
    assert "Full" in cli(r1, "show ospf neighbor")
    learnt = cli(r2, "enable\nshow ip route")
    assert "B     172.16.0.0" in learnt and "1.1.1.1" not in learnt  # the loopback matches no policy


def test_junos_zones_refuse_what_no_policy_allows():
    net = Network()
    fw = net.add(Router("fw", 2, os="junos"))
    a, b = net.add(PC("a", "10.0.1.5/24", "10.0.1.1")), net.add(PC("b", "10.0.2.5/24", "10.0.2.1"))
    b.serve_http({"/": "hello"})
    a.serve_http({"/": "hello"})
    net.connect("fw:ge-0/0/0", a)
    net.connect("fw:ge-0/0/1", b)
    fw.configure("""
        set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/24
        set interfaces ge-0/0/1 unit 0 family inet address 10.0.2.1/24
        set security zones security-zone in interfaces ge-0/0/0.0
        set security zones security-zone out interfaces ge-0/0/1.0""")
    net.run(1)
    assert not a.ping("10.0.2.5", count=2) and not a.ping("10.0.1.1", count=1)
    fw.configure("""
        set security zones security-zone in host-inbound-traffic system-services ping
        set security policies from-zone in to-zone out policy WEB match source-address any
        set security policies from-zone in to-zone out policy WEB match destination-address any
        set security policies from-zone in to-zone out policy WEB match application junos-http
        set security policies from-zone in to-zone out policy WEB then permit""")
    assert a.ping("10.0.1.1", count=2) and not a.ping("10.0.2.5", count=1)
    assert a.http_get("http://10.0.2.5/")[0] == 200
    assert "WEB/4" in cli(fw, "show security flow session")
    with pytest.raises(TcpTimeoutError):
        b.tcp_connect("10.0.1.5", 80, timeout=3)
    reloaded(net)


def test_junos_switch_with_vlans_and_an_irb():
    net = Network()
    sw = net.add(Layer3Switch("sw", 4, os="junos"))
    a, b = net.add(PC("a", "10.0.10.5/24", "10.0.10.1")), net.add(PC("b", "10.0.20.5/24", "10.0.20.1"))
    net.connect("sw:ge-0/0/0", a)
    net.connect("sw:ge-0/0/1", b)
    sw.configure("""
        set vlans red vlan-id 10 l3-interface irb.10
        set vlans blue vlan-id 20 l3-interface irb.20
        set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members red
        set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members blue
        set interfaces irb unit 10 family inet address 10.0.10.1/24
        set interfaces irb unit 20 family inet address 10.0.20.1/24""")
    net.run(40)
    a.ping("10.0.20.5", count=1)
    assert a.ping("10.0.20.5", count=2).received == 2
    assert "red" in cli(sw, "show vlans") and "ge-0/0/0.0" in cli(sw, "show ethernet-switching table")
    t = sw.terminal()
    t.run("configure\ndelete vlans blue\ndelete interfaces ge-0/0/1\ndelete interfaces irb unit 20\ncommit")
    assert 20 not in sw.bridge.vlans and "blue" not in sw.configuration
    reloaded(net)


# --- RouterOS --------------------------------------------------------------------------------------
def mikrotik_home():
    net = Network()
    r = net.add(Router("gw", 3, os="routeros"))
    srv = net.add(PC("srv", "198.51.100.1/24"))
    pc, web = net.add(PC("pc", "dhcp")), net.add(PC("web", "192.168.88.10/24", "192.168.88.1"))
    net.add(Switch("sw", 5, os="routeros"))
    net.connect("gw:ether1", srv)
    net.connect("gw:ether2", "sw:ether1")
    net.connect("sw:ether2", pc)
    net.connect("sw:ether3", web)
    web.serve_http({"/": "from the inside"})
    srv.serve_dns({"www.example.com": "198.51.100.1"})
    r.configure("""
        /ip address add address=198.51.100.2/24 interface=ether1
        /ip address add address=192.168.88.1/24 interface=ether2
        /ip pool add name=dhcp ranges=192.168.88.100-192.168.88.200
        /ip dhcp-server add name=defconf interface=ether2 address-pool=dhcp
        /ip dhcp-server network add address=192.168.88.0/24 gateway=192.168.88.1 dns-server=192.168.88.1
        /ip dns set servers=198.51.100.1 allow-remote-requests=yes
        /ip dns static add name=router.lan address=192.168.88.1
        /ip firewall filter
        add chain=input action=accept connection-state=established,related
        add chain=input action=accept protocol=icmp
        add chain=input action=drop in-interface=ether1 log=yes log-prefix=DROP
        add chain=forward action=accept connection-state=established,related
        add chain=forward action=drop connection-state=new connection-nat-state=!dstnat in-interface=ether1
        /ip firewall nat add chain=srcnat action=masquerade out-interface=ether1
        /ip firewall nat add chain=dstnat protocol=tcp dst-port=8080 in-interface=ether1 action=dst-nat \
to-addresses=192.168.88.10 to-ports=80""")
    net.run(40)
    return net


def test_routeros_as_a_home_router():
    net = mikrotik_home()
    assert net["pc"].ping("www.example.com", count=2).received == 2  # through its DNS and its NAT
    assert "192.168.88.1" in net["pc"].terminal().execute("nslookup router.lan")
    assert "from the inside" in net["srv"].http_get("http://198.51.100.2:8080/")[1]
    assert net["srv"].tcp_connect("198.51.100.2", 8080).state == "ESTABLISHED"
    with pytest.raises(TcpTimeoutError):
        net["srv"].tcp_connect("198.51.100.2", 22, timeout=3)
    shown = cli(net["gw"], "/ip firewall connection print where protocol=tcp\n/ip firewall filter print stats\n/log print")
    assert "192.168.88.10:80" in shown and "DROP" in shown
    again = reloaded(net)
    again.run(40)
    assert again["pc"].ping("www.example.com", count=2).received


def test_routeros_export_can_be_typed_in_again():
    net = mikrotik_home()
    copy = Router("copy", 3, os="routeros")
    copy.configure(net["gw"].configuration)
    assert copy.configuration.split("\n", 1)[1] == net["gw"].configuration.split("\n", 1)[1]


def test_routeros_order_of_rules_matters():
    net = mikrotik_home()
    gw = net["gw"]
    gw.configure("/ip firewall filter add chain=forward action=reject src-address=192.168.88.0/24")
    assert not net["pc"].ping("198.51.100.1", count=1)
    gw.configure("/ip firewall filter disable [find action=reject]")
    assert net["pc"].ping("198.51.100.1", count=1)
    gw.configure("/ip firewall filter add chain=forward action=drop protocol=icmp place-before=0")
    assert not net["pc"].ping("198.51.100.1", count=1)
    gw.configure("/ip firewall filter remove 0")
    assert net["pc"].ping("198.51.100.1", count=1)


def test_routeros_answers_mistakes_as_it_does():
    t = Router("r", os="routeros").terminal()
    assert "expected end of command" in t.execute("/ip address add foo=1")
    assert "bad command name" in t.execute("/pint")
    assert "input does not match any value of interface" in t.execute("/ip address add address=10.0.0.1/24 interface=ether9")
    assert not t.execute("/ip add add address=10.0.0.1/24 interface=ether1")
    assert "already have such address" in t.execute("/ip address add address=10.0.0.1/24 interface=ether1")
    assert t.execute("/ip address") == "" and "/ip/address" in t.prompt.replace(" ", "/")
    assert "10.0.0.1/24" in t.execute("print") and "Flags" not in t.execute("print count-only")


def test_routeros_bridge_filters_vlans_only_when_told():
    net = Network()
    sw = net.add(Switch("sw", 5, os="routeros"))
    a, b = net.add(PC("a", "10.0.0.1/24")), net.add(PC("b", "10.0.0.2/24"))
    net.connect("sw:ether1", a)
    net.connect("sw:ether2", b)
    sw.configure("/interface bridge port set [find interface=ether2] pvid=20")
    net.run(40)
    assert a.ping("10.0.0.2")
    sw.configure("/interface bridge set bridge vlan-filtering=yes")
    net.run(40)
    assert not a.ping("10.0.0.2", count=2)
    reloaded(net)


# --- between vendors -------------------------------------------------------------------------------
def test_vrrp_between_juniper_and_mikrotik():
    net = Network()
    a, b = net.add(Router("a", os="routeros")), net.add(Router("b", os="junos"))
    sw, pc = net.add(Switch("sw", 4, os="eos")), net.add(PC("pc", "10.0.0.9/24", "10.0.0.254"))
    for name in ("a:ether1", "b:ge-0/0/0", "pc"):
        net.connect(name, sw)
    a.configure("/ip address add address=10.0.0.1/24 interface=ether1\n"
                "/interface vrrp add name=vr interface=ether1 vrid=7 priority=200\n"
                "/ip address add address=10.0.0.254/32 interface=vr")
    b.configure("set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.2/24 vrrp-group 7 virtual-address 10.0.0.254")
    net.run(45)
    assert "backup" in cli(b, "show vrrp summary") and pc.ping("10.0.0.254", count=2)
    a.power_off()
    net.run(5)
    assert "master" in cli(b, "show vrrp summary")


@pytest.mark.parametrize("one, two", [("routeros", "eos"), ("junos", "routeros"), ("eos", "junos"), ("junos", "ios")])
def test_bundled_cables_between_vendors(one, two):
    bundle = {"routeros": """/interface bridge port remove [find interface=ether1]
                             /interface bridge port remove [find interface=ether2]
                             /interface bonding add name=bond1 mode=802.3ad slaves=ether1,ether2
                             /interface bridge port add bridge=bridge interface=bond1""",
              "eos": "interface Ethernet1-2\nchannel-group 1 mode active\ninterface Port-Channel1\nswitchport mode trunk",
              "ios": "interface range g0/1 - 2\nswitchport mode trunk\nchannel-group 1 mode active",
              "junos": """set interfaces ge-0/0/0 ether-options 802.3ad ae0
                          set interfaces ge-0/0/1 ether-options 802.3ad ae0
                          set interfaces ae0 aggregated-ether-options lacp active
                          set interfaces ae0 native-vlan-id 1
                          set interfaces ae0 unit 0 family ethernet-switching interface-mode trunk vlan members all"""}
    ports = {"routeros": "ether{}", "eos": "Ethernet{}", "ios": "g0/{}", "junos": "ge-0/0/{}"}
    net = Network()
    for name, os in (("s1", one), ("s2", two)):
        net.add(Switch(name, 4, os=os))
        pc = net.add(PC(f"pc-{name}", f"10.0.0.{name[1]}/24"))
        net.connect(pc, f"{name}:" + ports[os].format(2 if os == "junos" else 3))
    for n in (1, 2):
        net.connect(*(f"{name}:" + ports[os].format(n - 1 if os == "junos" else n) for name, os in (("s1", one), ("s2", two))))
    for name, os in (("s1", one), ("s2", two)):
        net[name].configure(bundle[os])
    net.run(60)
    assert net["pc-s1"].ping("10.0.0.2", count=3)
    net.faults.unplug("s1:" + ports[one].format(0 if one == "junos" else 1), "s2")
    assert net["pc-s1"].ping("10.0.0.2", count=3).received >= 2
    reloaded(net)


# --- EOS -------------------------------------------------------------------------------------------
def test_eos_reads_almost_like_ios():
    net = Network()
    r, pc = net.add(Router("leaf", 2, os="eos")), net.add(PC("pc", "10.0.0.5/24", "10.0.0.1"))
    net.connect("leaf:Ethernet1", pc)
    t = r.terminal()
    t.run("enable\nconfigure\ninterface et1\nip address 10.0.0.1/24\nno shutdown\nend")
    net.run(1)
    pc.ping("10.0.0.1", count=1)
    assert pc.ping("10.0.0.1", count=1)
    assert "ip address 10.0.0.1/24" in t.execute("show running-config")
    assert "Arista" in t.execute("show version") and "Invalid input" in t.execute("show cdp neighbors")
    copy = Router("copy", 2, os="eos")
    copy.configure(r.configuration)
    assert copy.configuration.split("\n", 2)[2] == r.configuration.split("\n", 2)[2]


def test_portfast_on_a_trunk_needs_the_word_trunk():
    net = Network()
    sw, pc = net.add(Switch("sw", 4)), net.add(PC("pc", "10.0.0.1/24"))
    other = net.add(PC("other", "10.0.0.2/24"))
    net.connect("sw:g0/1", pc)
    net.connect("sw:g0/2", other)
    sw.configure("interface range g0/1 - 2\n switchport mode trunk\n spanning-tree portfast")
    net.run(1)
    assert not pc.ping("10.0.0.2", count=1)
    sw.configure("interface range g0/1 - 2\n spanning-tree portfast trunk")
    net.run(1)
    assert pc.ping("10.0.0.2", count=1)
    assert "spanning-tree portfast trunk" in reloaded(net)["sw"].running_config
