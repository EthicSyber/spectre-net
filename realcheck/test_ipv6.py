"""IPv6 beyond addresses: OSPFv3, BGP, DHCPv6 and access lists against FRRouting, dhclient, dnsmasq and Linux."""
import re

import pytest

from spectrenet import PC, HomeRouter, Router

pytestmark = pytest.mark.needs("/proc/sys/net/ipv6")

FRR = "/usr/lib/frr/zebra"


def cli(device, *lines):
    t = device.terminal()
    t.execute("enable")
    return "\n".join(t.execute(line) for line in lines)


def learnt(router, source):
    return {str(r.network): r.metric for r in router.stack.v6.routes() if r.source.startswith(source)}


def real_routes(frr, kind):
    return {net: found[0]["metric"] for net, found in frr.json("show ipv6 route").items() if found[0]["protocol"] == kind}


def router(live, more=""):
    """Our router with a PC behind it, and a cable to a real computer."""
    r = live.add(Router("r1", 2))
    pc = live.add(PC("pc", ip6="2001:db8:1::5/64"))
    live.connect(pc, "r1:g0/1")
    r.configure(f"""
        ipv6 unicast-routing
        interface g0/0
         ipv6 address 2001:db8:a::1/64
         no shutdown
        interface g0/1
         ipv6 address 2001:db8:1::1/64
         no shutdown
        {more}""")
    host = live.host("real")
    live.wire("r1:g0/0", host, address="2001:db8:a::2/64")
    return r, pc, host


def behind(host):
    host.run("sysctl -qw net.ipv6.conf.all.forwarding=1; ip link add behind type bridge; ip link set behind up; "
             "ip addr add 2001:db8:2::1/64 dev behind nodad")


OSPF = """
        interface g0/0
         ipv6 ospf 1 area 0
        interface g0/1
         ipv6 ospf 1 area 0
        ipv6 router ospf 1
         router-id 1.1.1.1
"""


def ospf_pair(live, frr, ours="", theirs="", priority=1):
    r, pc, host = router(live, OSPF + ours)
    behind(host)
    real = frr(host, "ospf6d", f"""
        interface eth0
         ipv6 ospf6 area 0
         ipv6 ospf6 priority {priority}
        interface behind
         ipv6 ospf6 area 0
         ipv6 ospf6 cost 7
        router ospf6
         ospf6 router-id 2.2.2.2
        {theirs}""")
    return r, host, real


@pytest.mark.needs(FRR)
@pytest.mark.parametrize("priority", [0, 1, 200])
def test_ospfv3_neighbours_and_routes(live, frr, priority):
    r, host, real = ospf_pair(live, frr, priority=priority)
    assert live.until(lambda: learnt(r, "O") and "2001:db8:1::/64" in real_routes(real, "ospf6"), 80), (
        cli(r, "show ipv6 ospf neighbor"), real.show("show ipv6 ospf6 neighbor"), host.log[-2000:])
    assert learnt(r, "O") == {"2001:db8:2::/64": 8}
    assert "2 received" in host.talk("ping -c 1 -W 1 2001:db8:1::5; ping -c 2 -i 0.2 2001:db8:1::5")
    # Both must hold the same database, down to the checksum of every advertisement.
    ours = {(str(k[2]), e.header.seq & 0xFFFFFFFF, e.header.checksum) for k, e in r.ospf6.areas[next(iter(r.ospf6.areas))].items()}
    shown = real.show("show ipv6 ospf6 database detail")
    theirs = {(a, int(seq, 16), int(check, 16)) for a, seq, check in re.findall(
        r"Advertising Router: (\S+)\s+LS Sequence Number: (\S+)\s+CheckSum: (\S+)", shown)}
    assert ours and ours <= theirs, (ours, shown)  # theirs also has the advertisements that stay on one cable


@pytest.mark.needs(FRR)
def test_ospfv3_outside_routes_and_changes(live, frr):
    r, host, real = ospf_pair(live, frr, ours="""
         redistribute static
         default-information originate always
        ipv6 route 2001:db8:99::/48 null0""")
    assert live.until(lambda: {"::/0", "2001:db8:99::/48"} <= set(real_routes(real, "ospf6")), 80), real.show("show ipv6 route")
    assert live.until(lambda: "2001:db8:2::/64" in learnt(r, "O"), 60)
    host.run("ip addr del 2001:db8:2::1/64 dev behind; ip addr add 2001:db8:3::1/64 dev behind nodad")
    assert live.until(lambda: set(learnt(r, "O")) == {"2001:db8:3::/64"}, 30), cli(r, "show ipv6 route")


@pytest.mark.needs(FRR)
@pytest.mark.parametrize("asn", [65002, 65001])
def test_bgp_carries_ipv6_routes(live, frr, asn):
    r, pc, host = router(live, f"""
        router bgp 65001
         bgp router-id 1.1.1.1
         neighbor 2001:db8:a::2 remote-as {asn}
         address-family ipv6
          neighbor 2001:db8:a::2 activate
          network 2001:db8:1::/64""")
    behind(host)
    real = frr(host, "bgpd", f"""
        router bgp {asn}
         bgp router-id 2.2.2.2
         no bgp ebgp-requires-policy
         no bgp network import-check
         neighbor 2001:db8:a::1 remote-as 65001
         neighbor 2001:db8:a::1 timers connect 2
         address-family ipv6 unicast
         neighbor 2001:db8:a::1 activate
         network 2001:db8:2::/64""")
    assert live.until(lambda: "2001:db8:2::/64" in learnt(r, "B") and "2001:db8:1::/64" in real_routes(real, "bgp"), 60), (
        cli(r, "show bgp ipv6 unicast summary", "show bgp ipv6 unicast"), real.show("show bgp ipv6 unicast"), host.log[-1500:])
    assert "2 received" in host.talk("ping -c 1 -W 1 2001:db8:1::5; ping -c 2 -i 0.2 2001:db8:1::5")
    path = real.json("show bgp ipv6 unicast 2001:db8:1::/64")["paths"][0]
    assert path["aspath"]["string"] == ("Local" if asn == 65001 else "65001") and path["origin"] == "IGP"


# --- DHCPv6 -------------------------------------------------------------------------------------------------
POOL = """
        ipv6 local pool LENT 2001:db8:100::/40 56
        ipv6 dhcp pool DESKS
         address prefix 2001:db8:a::/64 lifetime 7200 3600
         prefix-delegation pool LENT
         dns-server 2001:db8:a::1
         domain-name lab.test
        interface g0/0
         ipv6 nd managed-config-flag
         ipv6 dhcp server DESKS
"""


@pytest.mark.needs("dhclient")
def test_dhclient_gets_an_address_and_a_network_from_our_router(live):
    r, _, host = router(live, POOL)
    host.file("show", "#!/bin/sh\nenv | grep -E '^(new_|reason)' >> " + str(host.dir) + "/seen\n", 0o755)
    host.run("touch seen")
    # Linux first makes sure that nobody else has its address, and dhclient stops when it can't use it yet.
    assert live.until(lambda: "fe80" in host.run("ip -6 addr show dev eth0 scope link -tentative"), 20)
    for wish in ("-N", "-P"):
        host.talk(f"timeout 25 dhclient -6 -1 -d {wish} -sf {host.dir}/show -lf {host.dir}/leases{wish} -pf {host.dir}/pid{wish} "
                  "eth0 & p=$!; for i in $(seq 40); do sleep 0.5; grep -q BOUND6 seen && break; done; sleep 0.5; kill $p", 30)
        seen = (host.dir / "seen").read_text()
        assert "reason=BOUND6" in seen, seen + host.log
        assert ("new_ip6_address=2001:db8:a:" if wish == "-N" else "new_ip6_prefix=2001:db8:1") in seen, seen
        assert "new_dhcp6_name_servers=2001:db8:a::1" in seen and "new_dhcp6_domain_search=lab.test." in seen, seen
        (host.dir / "seen").write_text("")
    shown = cli(r, "show ipv6 dhcp binding")
    assert "IA NA" in shown and "IA PD" in shown, shown


@pytest.mark.needs("/usr/sbin/dnsmasq")
def test_our_pc_and_router_use_dnsmasq(live):
    from spectrenet import Switch
    sw, pc, r = live.add(Switch("sw1", 4)), live.add(PC("pc")), live.add(Router("r1", 1))
    sw.configure("interface range g0/1 - 4\n spanning-tree portfast")
    live.connect(pc, sw)
    live.connect(r, sw)
    host = live.host("real")
    live.wire("sw1:g0/3", host, address="2001:db8:a::2/64")
    host.serve("dnsmasq -d -C /dev/null --port=0 --enable-ra --dhcp-range=2001:db8:a::100,2001:db8:a::1ff,64,1h "
               "--dhcp-option=option6:dns-server,[2001:db8:a::2] --dhcp-option=option6:domain-search,lab.test "
               f"--dhcp-leasefile={host.dir}/leases --log-dhcp", 547, "udp")
    r.configure("interface g0/0\n ipv6 enable\n ipv6 address dhcp\n no shutdown")

    def given(device):
        return [ip for ip in device.ip6() if 0x100 <= int(ip) & (1 << 64) - 1 <= 0x1FF]
    assert live.until(lambda: given(pc) and given(r), 60), host.log
    assert str(pc.stack.v6.dns[0] if pc.stack.v6.dns else pc.resolver.servers[0]) == "2001:db8:a::2"
    leases = (host.dir / "leases").read_text()
    assert str(given(pc)[0]) in leases and str(given(r)[0]) in leases, leases


@pytest.mark.needs("/usr/sbin/dnsmasq")
def test_our_router_passes_dhcpv6_on_to_dnsmasq(live):
    r, pc, host = router(live, """
        interface g0/1
         ipv6 nd managed-config-flag
         ipv6 dhcp relay destination 2001:db8:a::2""")
    host.run("ip route add 2001:db8:1::/64 via 2001:db8:a::1")
    host.serve("dnsmasq -d -C /dev/null --port=0 --dhcp-range=2001:db8:1::100,2001:db8:1::1ff,64,1h "
               f"--dhcp-leasefile={host.dir}/leases --log-dhcp", 547, "udp")
    assert live.until(lambda: any(0x100 <= int(ip) & (1 << 64) - 1 <= 0x1FF for ip in pc.ip6()), 60), host.log


@pytest.mark.needs("curl", "dhclient")
def test_a_home_router_protects_its_home(live):
    """A real computer on the internet's side reaches nothing but what was opened."""
    isp, home, pc = live.add(Router("isp", 2)), live.add(HomeRouter("home")), live.add(PC("pc"))
    isp.configure("""
        ipv6 unicast-routing
        ipv6 local pool LENT 2001:db8:100::/40 56
        ipv6 dhcp pool HOMES
         prefix-delegation pool LENT
        interface g0/0
         ipv6 address 2001:db8:a::1/64
         no shutdown
        interface g0/1
         ipv6 address 2001:db8:9::1/64
         ipv6 dhcp server HOMES
         no shutdown""")
    live.connect("home:wan", "isp:g0/1")
    live.connect(pc, "home:lan1")
    pc.serve_http({"/": "my own page"})
    host = live.host("real")
    live.wire("isp:g0/0", host, address="2001:db8:a::2/64")
    host.run("ip route add default via 2001:db8:a::1")
    assert live.until(lambda: any(str(ip).startswith("2001:db8:1") for ip in pc.ip6()), 60)
    inside = next(ip for ip in pc.ip6() if str(ip).startswith("2001:db8:1"))
    assert pc.ping("2001:db8:a::2").received == 4
    assert "my own page" not in host.talk(f"curl -s -m 3 http://[{inside}]/")
    home.open_port(80, str(inside))
    assert "my own page" in host.talk(f"curl -s -m 5 http://[{inside}]/")


@pytest.mark.needs("nc", "ping")
def test_linux_understands_why_an_access_list_refused(live):
    r, pc, host = router(live, """
        ipv6 access-list WEB
         permit tcp any host 2001:db8:1::5 eq www
         permit icmp any any echo-request
        interface g0/0
         ipv6 traffic-filter WEB in""")
    pc.serve_http({"/": "x"})
    host.run("ip route add 2001:db8:1::/64 via 2001:db8:a::1")
    out = host.talk("nc -vz -w 3 2001:db8:1::5 80; nc -vz -w 3 2001:db8:1::5 23; ping -c 1 -W 2 2001:db8:1::5")
    assert "80 port [tcp/http] succeeded" in out and "Permission denied" in out and "1 received" in out, out
