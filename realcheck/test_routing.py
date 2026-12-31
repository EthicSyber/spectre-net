"""OSPF, BGP, VRRP and router advertisements against FRRouting, keepalived and Linux."""
import pytest

from spectrenet import PC, Router

FRR = "/usr/lib/frr/zebra"


def cli(device, *lines):
    t = device.terminal()
    t.execute("enable")
    return "\n".join(t.execute(line) for line in lines)


def learnt(router, source):
    return {str(r.network): r.metric for r in router.stack.routes() if r.source.startswith(source)}


def real_routes(frr, kind):
    return {net: found[0]["metric"] for net, found in frr.json("show ip route").items()
            if found[0]["protocol"] == kind}


def ospf_pair(live, frr, ours="", theirs="", priority=1):
    """Our router and a real one on a shared network, each with something behind it."""
    r = live.add(Router("r1", {"g0/0": "10.0.0.1/24", "g0/1": "10.1.0.1/24"}))
    live.connect(live.add(PC("pc", "10.1.0.5/24", "10.1.0.1")), "r1:g0/1")
    r.configure(f"router ospf 1\n router-id 1.1.1.1\n network 10.0.0.0 0.255.255.255 area 0\n{ours}")
    host = live.host("frr")
    live.wire("r1:g0/0", host, address="10.0.0.2/24")
    host.run("ip link add behind type bridge; ip link set behind up; ip addr add 10.2.0.1/24 dev behind")
    real = frr(host, "ospfd", f"""
        interface eth0
         ip ospf priority {priority}
        router ospf
         ospf router-id 2.2.2.2
         network 10.0.0.0/8 area 0
        {theirs}""")
    return r, host, real


def bandwidth_cost(real):
    return real.json("show ip ospf interface")["interfaces"]["behind"]["cost"]


def full(real):
    return any("Full" in str(n) for n in real.json("show ip ospf neighbor").get("neighbors", {}).values())


@pytest.mark.needs(FRR)
@pytest.mark.parametrize("priority", [0, 1, 200])
def test_ospf_neighbours_and_routes(live, frr, priority):
    r, host, real = ospf_pair(live, frr, priority=priority)
    assert live.until(lambda: full(real) and learnt(r, "O"), 60), (
        cli(r, "show ip ospf neighbor"), real.show("show ip ospf neighbor"), host.log[-2000:])
    assert live.until(lambda: "10.1.0.0/24" in real_routes(real, "ospf"), 20)
    assert learnt(r, "O") == {"10.2.0.0/24": 1 + bandwidth_cost(real)}
    assert "2 received" in host.talk("ping -c 1 -W 1 10.1.0.5; ping -c 2 -i 0.2 10.1.0.5")
    # Both must hold the same database, down to the checksum of every advertisement.
    ours = {(k[0], str(k[1]), str(k[2]), e.header.seq & 0xFFFFFFFF, e.header.checksum)
            for k, e in r.ospf.areas[next(iter(r.ospf.areas))].items()}
    theirs = set()
    db = real.json("show ip ospf database")["areas"]["0.0.0.0"]
    for kind, name in ((1, "routerLinkStates"), (2, "networkLinkStates")):
        for lsa in db.get(name, []):
            theirs.add((kind, lsa["lsId"], lsa["advertisedRouter"], int(lsa["sequenceNumber"], 16),
                        int(lsa["checksum"], 16)))
    assert ours == theirs


@pytest.mark.needs(FRR)
def test_ospf_external_routes_and_a_stub_area(live, frr):
    r, host, real = ospf_pair(live, frr, ours=" redistribute static subnets\n default-information originate always\n"
                              "ip route 172.16.0.0 255.255.0.0 null0",
                              theirs="router ospf\n         redistribute static\n        ip route 172.20.0.0/16 blackhole")
    assert live.until(lambda: {"0.0.0.0/0", "172.16.0.0/16"} <= set(real_routes(real, "ospf")), 60), \
        real.show("show ip route")
    assert real_routes(real, "ospf")["172.16.0.0/16"] == 20
    assert real_routes(real, "ospf")["0.0.0.0/0"] == 1


@pytest.mark.needs(FRR)
def test_ospf_notices_a_real_change(live, frr):
    r, host, real = ospf_pair(live, frr)
    assert live.until(lambda: "10.2.0.0/24" in learnt(r, "O"), 60)
    host.run("ip addr del 10.2.0.1/24 dev behind; ip addr add 10.3.0.1/24 dev behind")
    assert live.until(lambda: set(learnt(r, "O")) == {"10.3.0.0/24"}, 20), cli(r, "show ip route")


def bgp_pair(live, frr, ours="", theirs="", asn=65002):
    r = live.add(Router("r1", {"g0/0": "10.0.0.1/24", "g0/1": "10.1.0.1/24"}))
    live.connect(live.add(PC("pc", "10.1.0.5/24", "10.1.0.1")), "r1:g0/1")
    host = live.host("frr")
    live.wire("r1:g0/0", host, address="10.0.0.2/24")
    host.run("ip addr add 10.2.0.1/24 dev lo")
    r.configure(f"router bgp 65001\n neighbor 10.0.0.2 remote-as {asn}\n network 10.1.0.0 mask 255.255.255.0\n{ours}")
    real = frr(host, "bgpd", f"""
        router bgp {asn}
         bgp router-id 2.2.2.2
         no bgp ebgp-requires-policy
         no bgp network import-check
         neighbor 10.0.0.1 remote-as 65001
         neighbor 10.0.0.1 timers connect 2
         address-family ipv4 unicast
         network 10.2.0.0/24
        {theirs}""")
    return r, host, real


@pytest.mark.needs(FRR)
@pytest.mark.parametrize("asn", [65002, 65001, 4200000001])
def test_bgp_swaps_routes(live, frr, asn):
    r, host, real = bgp_pair(live, frr, asn=asn)
    assert live.until(lambda: "10.2.0.0/24" in learnt(r, "B") and "10.1.0.0/24" in real_routes(real, "bgp"), 60), (
        cli(r, "show ip bgp summary", "show ip bgp"), real.show("show ip bgp"), host.log[-1500:])
    assert "2 received" in host.talk("ping -c 1 -W 1 10.1.0.5; ping -c 2 -i 0.2 10.1.0.5")
    path = real.json("show ip bgp 10.1.0.0/24")["paths"][0]
    assert path["aspath"]["string"] == ("Local" if asn == 65001 else "65001")
    assert path["metric"] == 0 and path["origin"] == "IGP"
    host.run("ip link set eth0 down")


@pytest.mark.needs(FRR)
def test_bgp_attributes(live, frr):
    r, host, real = bgp_pair(live, frr, theirs="""
         neighbor 10.0.0.1 route-map OUT out
        route-map OUT permit 10
         set metric 77
         set as-path prepend 65002 65002
        """, ours=" neighbor 10.0.0.2 route-map IN in\nroute-map IN permit 10\n set local-preference 250")
    assert live.until(lambda: "10.2.0.0/24" in learnt(r, "B"), 60), cli(r, "show ip bgp summary")
    out = cli(r, "show ip bgp")
    line = next(x for x in out.splitlines() if "10.2.0.0" in x)
    assert "77" in line and "250" in line and "65002 65002 65002" in line, out


@pytest.mark.needs("keepalived")
@pytest.mark.parametrize("priority,winner", [(50, "ours"), (200, "theirs")])
def test_vrrp_with_keepalived(live, priority, winner):
    r = live.add(Router("r1", {"g0/0": "10.0.0.1/24"}))
    r.configure("interface g0/0\n vrrp 7 ip 10.0.0.254\n vrrp 7 priority 100")
    host = live.host("keepalived")
    live.wire("r1:g0/0", host, address="10.0.0.2/24")
    host.file("k.conf", f"""
        global_defs {{
            vrrp_garp_master_delay 1
        }}
        vrrp_instance x {{
            state BACKUP
            interface eth0
            virtual_router_id 7
            priority {priority}
            advert_int 1
            version 2
            virtual_ipaddress {{
                10.0.0.254/32
            }}
        }}
        """)
    host.start("keepalived -n -l -f k.conf -p k.pid -r v.pid")
    live.run(8)
    has = "10.0.0.254" in host.run("ip addr show dev eth0")
    out = cli(r, "show vrrp brief")
    assert has == (winner == "theirs"), host.log[-1500:]
    assert ("Master " in out.splitlines()[1][:50]) == (winner == "ours"), out
    if winner == "theirs":
        for _, p in host.programs:
            p.terminate()
        assert live.until(lambda: "  Master  " in cli(r, "show vrrp brief"), 6)


@pytest.mark.needs("/proc/sys/net/ipv6")
def test_linux_makes_an_ipv6_address_from_our_router(live):
    r = live.add(Router("r1", 1))
    r.configure("ipv6 unicast-routing\ninterface g0/0\n ipv6 address 2001:db8:1::1/64\n no shutdown")
    host = live.host()
    host.run("sysctl -qw net.ipv6.conf.all.forwarding=0 net.ipv6.conf.default.accept_ra=1 "
             "net.ipv6.conf.default.addr_gen_mode=0")
    live.wire("r1:g0/0", host)
    assert live.until(lambda: "2001:db8:1:" in host.run("ip -6 addr show dev eth0"), 20)
    live.run(2)
    assert "default via fe80" in host.run("ip -6 route"), host.run("ip -6 route")
    assert "2 received" in host.talk("ping -6 -c 2 -i 0.3 2001:db8:1::1")


@pytest.mark.needs(FRR, "/proc/sys/net/ipv6")
def test_our_pc_makes_an_ipv6_address_from_a_real_router(live, frr):
    pc = live.add(PC("pc"))
    host = live.host("frr")
    live.wire(pc, host, address="2001:db8:2::1/64")
    host.run("sysctl -qw net.ipv6.conf.all.forwarding=1")
    real = frr(host, "", "")
    real.show("conf t")
    sh_config = ("conf t", "interface eth0", "ipv6 nd prefix 2001:db8:2::/64", "ipv6 nd ra-interval 3",
                 "no ipv6 nd suppress-ra")
    from live import sh
    sh(f"vtysh -N {host.ns} " + " ".join(f"-c '{c}'" for c in sh_config), check=False)
    assert live.until(lambda: any("2001:db8:2:" in str(a) for a in pc.ip6()), 20), host.log[-800:]
    live.run(2)
    assert pc.gateway6 is not None
    assert pc.ping("2001:db8:2::1", 2, interval=0.3).received == 2
