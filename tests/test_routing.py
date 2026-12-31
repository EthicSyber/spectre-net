"""OSPF, BGP, gateway failover, DHCP relay, tunnels and the commands for them."""
import random
from ipaddress import IPv4Address, IPv4Network

import pytest

from spectrenet import PC, Layer3Switch, Network, Router, Switch, errors
from spectrenet.capture import describe
from spectrenet.labs import branches
from spectrenet.packets import Ethernet

ROUTE = "show ip route"


def cli(device, *lines):
    t = device.terminal()
    t.execute("enable")
    return "\n".join(t.execute(line) for line in lines)


def routes(device, *sources):
    return {str(r.network): (r.source, r.metric) for r in device.stack.routes() if r.source.startswith(sources)}


def seconds_until(net, done, limit=60.0, step=0.1):
    start = net.now
    while not done():
        net.run(step)
        assert net.now - start < limit, "it never happened"
    return net.now - start


def router(net, name, *ports, config=""):
    r = net.add(Router(name, len(ports)))
    for n, address in enumerate(ports):
        if address:
            r.set_ip(f"g0/{n}", address)
        r[f"g0/{n}"].set_admin(True)
    r.configure(config)
    return r


# --- OSPF ----------------------------------------------------------------------
def triangle():
    """r1 - r2 - r3 - r1, with a PC behind r1 and one behind r3. The straight way r1 - r3 is dear."""
    net = Network()
    everything = "router ospf 1\n network 10.0.0.0 0.255.255.255 area 0\n"
    router(net, "r1", "10.0.12.1/24", "10.0.13.1/24", "10.1.0.1/24",
           config=everything + "interface g0/1\n ip ospf cost 50")
    router(net, "r2", "10.0.12.2/24", "10.0.23.2/24", config=everything)
    router(net, "r3", "10.0.23.3/24", "10.0.13.3/24", "10.3.0.1/24", config=everything)
    net.add(PC("p1", "10.1.0.5/24", "10.1.0.1"))
    net.add(PC("p3", "10.3.0.5/24", "10.3.0.1"))
    for a, b in (("r1:g0/0", "r2:g0/0"), ("r2:g0/1", "r3:g0/0"), ("r1:g0/1", "r3:g0/1"),
                 ("p1", "r1:g0/2"), ("p3", "r3:g0/2")):
        net.connect(a, b)
    return net


def test_ospf_takes_the_cheapest_way_and_heals():
    net = triangle()
    net.run(60)
    assert routes(net["r1"], "O") == {"10.0.23.0/24": ("O", 2), "10.3.0.0/24": ("O", 3)}
    assert net["p1"].ping("10.3.0.5").received >= 3  # the first may be lost to ARP on the way
    assert "10.0.12.2" in str(net["p1"].traceroute("10.3.0.5"))
    net.link("r2", "r3").unplug()
    assert seconds_until(net, lambda: routes(net["r1"], "O").get("10.3.0.0/24") == ("O", 51)) < 10
    assert net["p1"].ping("10.3.0.5").received == 4


def test_ospf_notices_a_silent_neighbour_by_its_dead_interval():
    net = triangle()
    net.run(60)
    lost = []
    net.on("ospf.neighbor", lambda e: lost.append(e.data["reason"]) if e.data["new"] == "DOWN" else None)
    net.link("r1", "r2").configure(loss=1.0)
    assert 25 < seconds_until(net, lambda: lost) <= 41
    assert "Dead" in lost[0]


def test_ospf_designated_router_by_priority_then_id():
    net = Network()
    net.add(Switch("sw"))
    for n, priority in ((1, 1), (2, 5), (3, 1), (4, 0)):
        router(net, f"r{n}", f"10.0.0.{n}/24", config=f"interface g0/0\n ip ospf priority {priority}\n"
                                                      "router ospf 1\n network 10.0.0.0 0.0.0.255 area 0")
        net.connect("sw", f"r{n}:g0/0")
    net.run(120)
    out = {n: cli(net[f"r{n}"], "show ip ospf interface brief") for n in range(1, 5)}
    assert " DR " in out[2] and " BDR " in out[3] and " DROTH " in out[1] and " DROTH " in out[4]
    table = cli(net["r1"], "show ip ospf neighbor")
    assert "FULL/DR" in table and "FULL/BDR" in table and "2WAY/DROTHER" in table


@pytest.mark.parametrize("change", ["ip ospf hello-interval 5", "ip ospf 1 area 7"])
def test_ospf_mismatch_keeps_neighbours_apart(change):
    net, seen = Network(), []
    for n in (1, 2):
        router(net, f"r{n}", f"10.0.0.{n}/24", config="router ospf 1\n network 10.0.0.0 0.0.0.255 area 0")
    net["r2"].configure(f"interface g0/0\n {change}")
    net.connect("r1:g0/0", "r2:g0/0")
    net.on("ospf.mismatch", seen.append)
    net.run(60)
    assert seen and "FULL" not in cli(net["r1"], "show ip ospf neighbor")


def areas():
    """r1 (area 0) - r2 (border) - r3 (area 1), r3 brings in a static route."""
    net = Network()
    router(net, "r1", "10.0.0.1/24", config="router ospf 1\n network 10.0.0.0 0.0.0.255 area 0\n"
                                            " default-information originate always")
    router(net, "r2", "10.0.0.2/24", "10.1.0.2/24", config="router ospf 1\n network 10.0.0.0 0.0.0.255 area 0\n"
                                                           " network 10.1.0.0 0.0.0.255 area 1")
    router(net, "r3", "10.1.0.3/24", "10.3.0.1/24", config="router ospf 1\n network 10.0.0.0 0.255.255.255 area 1")
    net.connect("r1:g0/0", "r2:g0/0")
    net.connect("r2:g0/1", "r3:g0/0")
    net.add(PC("pc", "10.3.0.5/24", "10.3.0.1"))
    net.connect("pc", "r3:g0/1")
    return net


def test_ospf_areas_and_outside_routes():
    net = areas()
    net["r3"].configure("ip route 172.16.5.0 255.255.255.0 10.3.0.9\nrouter ospf 1\n redistribute static subnets")
    net.run(120)
    assert routes(net["r1"], "O") == {"10.1.0.0/24": ("O IA", 2), "10.3.0.0/24": ("O IA", 3),
                                      "172.16.5.0/24": ("O E2", 20)}
    assert routes(net["r3"], "O")["0.0.0.0/0"] == ("O E2", 1)
    net["r3"].configure("no ip route 172.16.5.0 255.255.255.0 10.3.0.9")
    net.run(20)
    assert "172.16.5.0/24" not in routes(net["r1"], "O")


def test_ospf_totally_stubby_area_only_hears_of_a_way_out():
    net = areas()
    net["r2"].configure("router ospf 1\n area 1 stub no-summary")
    net["r3"].configure("router ospf 1\n area 1 stub")
    net.run(120)
    assert routes(net["r3"], "O") == {"0.0.0.0/0": ("O IA", 2)}
    assert "10.3.0.0/24" in routes(net["r1"], "O")


def test_ospf_shares_traffic_over_equal_ways():
    net = triangle()
    net["r1"].configure("interface g0/1\n ip ospf cost 2")
    net.run(60)
    ways = {str(r.next_hop) for r in net["r1"].stack.routes() if str(r.network) == "10.3.0.0/24"}
    assert ways == {"10.0.12.2", "10.0.13.3"}


def test_ospf_passive_interface_is_known_but_silent():
    net = triangle()
    net["r3"].configure("router ospf 1\n passive-interface g0/2")
    net.run(60)
    with net.capture("p3") as cap:
        net.run(60)
    assert not any("OSPF" in line for line in str(cap).splitlines())
    assert "10.3.0.0/24" in routes(net["r1"], "O")


def test_border_routers_deliver_the_same_key_in_each_area():
    """A border router's own advertisement has one name in every area; news in one must not hide the other."""
    net = Network()
    for name, ports in (("a", ("10.0.1.1/24", "10.0.2.1/24")), ("b", ("10.0.1.2/24", "10.0.3.2/24", "10.0.4.2/24")),
                        ("c", ("10.0.3.3/24", "10.0.5.3/24")), ("d", ("10.0.2.4/24", "10.0.4.4/24", "10.0.5.4/24"))):
        router(net, name, *ports, config="router ospf 1\n network 10.0.1.0 0.0.0.255 area 0\n"
                                         " network 10.0.3.0 0.0.0.255 area 0\n network 10.0.0.0 0.255.255.255 area 1")
    for a, b in (("a:g0/0", "b:g0/0"), ("b:g0/1", "c:g0/0"), ("a:g0/1", "d:g0/0"), ("b:g0/2", "d:g0/1"),
                 ("c:g0/1", "d:g0/2")):
        net.connect(a, b)
    net.run(120)
    for area in net["a"].ospf.areas:
        held = [{k: e.header.seq for k, e in net[n].ospf.areas[area].items()} for n in "abcd"
                if area in net[n].ospf.areas]
        assert all(h == held[0] for h in held)


@pytest.mark.parametrize("seed", range(8))
def test_ospf_agrees_with_the_shortest_paths_whatever_breaks(seed):
    rng, net = random.Random(seed), Network(seed)
    n = rng.randint(4, 7)
    rs, used, cables = [net.add(Router(f"r{i}", 8)) for i in range(n)], [0] * n, []
    pairs = {(rng.randrange(i), i) for i in range(1, n)} | {tuple(sorted(rng.sample(range(n), 2))) for _ in range(n)}
    for k, (a, b) in enumerate(sorted(pairs)):
        costs = rng.choice([1, 5, 10]), rng.choice([1, 5, 10])
        for side, (me, cost) in enumerate(zip((a, b), costs), 1):
            rs[me].configure(f"interface g0/{used[me]}\n ip address 10.{k}.0.{side} 255.255.255.0\n"
                             f" ip ospf 1 area 0\n ip ospf cost {cost}\n no shutdown")
        cables.append((a, b, *costs, net.connect(f"r{a}:g0/{used[a]}", f"r{b}:g0/{used[b]}")))
        used[a], used[b] = used[a] + 1, used[b] + 1
    for i, r in enumerate(rs):
        r.configure(f"interface loopback 0\n ip address 1.0.0.{i} 255.255.255.255\n ip ospf 1 area 0")
    net.run(100)
    for _ in range(3):
        far = [[0 if i == j else 10**9 for j in range(n)] for i in range(n)]
        for a, b, there, back, cable in cables:
            if cable.plugged:
                far[a][b], far[b][a] = there, back
        for k in range(n):
            far = [[min(far[i][j], far[i][k] + far[k][j]) for j in range(n)] for i in range(n)]
        for i in range(n):
            want = {f"1.0.0.{j}/32": ("O", far[i][j] + 1) for j in range(n) if j != i and far[i][j] < 10**9}
            assert {k: v for k, v in routes(rs[i], "O").items() if k.startswith("1.")} == want
        cable = rng.choice(cables)[4]
        (cable.unplug if cable.plugged else cable.plug)()
        net.run(100)


# --- BGP ------------------------------------------------------------------------
def two_providers():
    """Company 100 (a, b) buys from 200 and 300; both reach 400, which has 8.8.8.0/24."""
    net = Network()

    def bgp(asn, *peers, network=None):
        lines = [f"router bgp {asn}"] + [f" neighbor {ip} remote-as {other}" for ip, other in peers]
        lines += [f" neighbor {ip} next-hop-self" for ip, other in peers if other == asn]
        return "\n".join(lines + ([f" network {network} mask 255.255.255.0"] if network else []))

    router(net, "a", "10.0.0.1/24", "198.51.100.2/30",
           config=bgp(100, ("10.0.0.2", 100), ("198.51.100.1", 200), network="10.0.0.0"))
    router(net, "b", "10.0.0.2/24", "203.0.113.2/30",
           config=bgp(100, ("10.0.0.1", 100), ("203.0.113.1", 300), network="10.0.0.0"))
    router(net, "i2", "198.51.100.1/30", "192.0.2.1/30", config=bgp(200, ("198.51.100.2", 100), ("192.0.2.2", 400)))
    router(net, "i3", "203.0.113.1/30", "192.0.2.5/30", config=bgp(300, ("203.0.113.2", 100), ("192.0.2.6", 400)))
    router(net, "far", "192.0.2.2/30", "192.0.2.6/30", "8.8.8.1/24",
           config=bgp(400, ("192.0.2.1", 200), ("192.0.2.5", 300), network="8.8.8.0"))
    net.add(PC("web", "8.8.8.8/24", "8.8.8.1"))
    for a, b in (("a:g0/0", "b:g0/0"), ("a:g0/1", "i2:g0/0"), ("b:g0/1", "i3:g0/0"), ("i2:g0/1", "far:g0/0"),
                 ("i3:g0/1", "far:g0/1"), ("web", "far:g0/2")):
        net.connect(a, b)
    net.run(120)
    return net


def best(device, network):
    found = device.bgp.paths[IPv4Network(network)][0]
    return found and found.attributes.path


def test_bgp_carries_routes_between_companies_and_survives_a_provider():
    net = two_providers()
    assert best(net["a"], "8.8.8.0/24") == (200, 400)
    assert best(net["b"], "8.8.8.0/24") == (300, 400)
    assert net["web"].ping("10.0.0.1").received >= 3
    net.link("a", "i2").unplug()
    net.run(60)
    assert best(net["a"], "8.8.8.0/24") == (300, 400)
    assert net["web"].ping("10.0.0.1").received == 4
    table = cli(net["a"], "show ip bgp", ROUTE, "show ip bgp summary")
    assert "*>i" in table and "300 400 i" in table and "[200/0] via 10.0.0.2" in table


def test_bgp_policy_steers_both_directions():
    net = two_providers()
    net["b"].configure("route-map LIKED permit 10\n set local-preference 200\nrouter bgp 100\n"
                       " neighbor 203.0.113.1 route-map LIKED in")
    net["a"].configure("route-map LONGER permit 10\n set as-path prepend 100 100 100\nrouter bgp 100\n"
                       " neighbor 198.51.100.1 route-map LONGER out")
    cli(net["a"], "clear ip bgp * soft")
    cli(net["b"], "clear ip bgp * soft")
    net.run(90)
    assert best(net["a"], "8.8.8.0/24") == (300, 400)
    assert best(net["far"], "10.0.0.0/24") == (300, 100)


def test_bgp_prefix_list_filters():
    net = two_providers()
    net["i2"].configure("ip prefix-list NONE seq 5 deny 0.0.0.0/0 le 32\nrouter bgp 200\n"
                        " neighbor 198.51.100.2 prefix-list NONE out")
    cli(net["i2"], "clear ip bgp * soft")
    net.run(60)
    assert best(net["a"], "8.8.8.0/24") == (300, 400)


def test_bgp_refuses_a_wrong_company_number():
    net, seen = Network(), []
    router(net, "a", "10.0.0.1/24", config="router bgp 1\n neighbor 10.0.0.2 remote-as 2")
    router(net, "b", "10.0.0.2/24", config="router bgp 3\n neighbor 10.0.0.1 remote-as 1")
    net.connect("a:g0/0", "b:g0/0")
    net.on("bgp.notification", seen.append)
    net.run(60)
    assert seen and "Established" not in cli(net["a"], "show ip bgp neighbors")


# --- shared gateways and DHCP relay ------------------------------------------------
def office(protocol="standby", extra=""):
    net = Network()
    net.add(Switch("sw"))
    net.add(Switch("core"))
    for n, priority in ((2, 110), (3, 100)):
        router(net, f"r{n}", f"10.0.0.{n}/24", f"10.1.0.{n}/24", config=(
            f"interface g0/0\n {protocol} 1 ip 10.0.0.1\n {protocol} 1 priority {priority}\n"
            f" {protocol} 1 preempt\n ip helper-address 10.1.0.10\n" + (extra if n == 2 else "")))
        net.connect("sw", f"r{n}:g0/0")
        net.connect("core", f"r{n}:g0/1")
    server = net.add(PC("server", "10.1.0.10/24", "10.1.0.2"))
    server.serve_dhcp("10.0.0.0/24", "10.0.0.1").exclude("10.0.0.1", "10.0.0.9")
    net.add(PC("pc"))
    net.connect("server", "core")
    net.connect("pc", "sw")
    net.run(60)
    return net


@pytest.mark.parametrize(
    "protocol, mac, limit", [("standby", "00:00:0c:07:ac:01", 12), ("vrrp", "00:00:5e:00:01:01", 5)]
)
def test_shared_gateway_takes_over(protocol, mac, limit):
    net = office(protocol)
    pc = net["pc"]
    pc.set_ip("eth0", "10.0.0.50/24")
    pc.set_gateway("10.0.0.1")
    assert pc.ping("10.0.0.1").received >= 3
    assert mac in pc.terminal().execute("arp -a")
    net["r2"].power_off()
    assert seconds_until(net, lambda: pc.ping("10.0.0.1", count=1, timeout=0.5).received, step=0) <= limit
    assert mac in pc.terminal().execute("arp -a")
    net["r2"].power_on()
    net.run(60)
    assert ("Active" if protocol == "standby" else "Master") in cli(net["r2"], f"show {protocol} brief")


def test_shared_gateway_follows_a_tracked_interface():
    net = office(extra=" standby 1 track g0/1 20\n")

    def state(name):
        group, = net[name].gateways.all
        return group.state

    assert (state("r2"), state("r3")) == ("Active", "Standby")
    net.link("r2", "core").unplug()
    net.run(15)
    assert (state("r2"), state("r3")) == ("Standby", "Active")
    net.link("r2", "core").plug()
    net.run(60)
    assert (state("r2"), state("r3")) == ("Active", "Standby")


def test_dhcp_relay_finds_the_pool_for_the_asking_network():
    net = office()
    net["pc"].set_ip("eth0", "dhcp")
    net.run(10)
    assert net["pc"].interfaces["eth0"].ip == IPv4Address("10.0.0.10")


# --- tunnels ---------------------------------------------------------------------
def tunnel(keepalive=""):
    net = Network()
    router(net, "isp", "198.51.100.1/30", "203.0.113.1/30")
    for n, (outside, gateway, far) in enumerate((("198.51.100.2", "198.51.100.1", "203.0.113.2"),
                                                 ("203.0.113.2", "203.0.113.1", "198.51.100.2")), 1):
        router(net, f"r{n}", f"{outside}/30", f"10.{n}.0.1/24", config=(
            f"ip route 0.0.0.0 0.0.0.0 {gateway}\ninterface tunnel 0\n ip address 172.16.0.{n} 255.255.255.252\n"
            f" tunnel source g0/0\n tunnel destination {far}\n {keepalive}\n"
            "router ospf 1\n network 172.16.0.0 0.0.0.3 area 0\n network 10.0.0.0 0.255.255.255 area 0"))
        net.add(PC(f"p{n}", f"10.{n}.0.5/24", f"10.{n}.0.1"))
        net.connect(f"p{n}", f"r{n}:g0/1")
        net.connect(f"r{n}:g0/0", f"isp:g0/{n - 1}")
    net.run(60)
    return net


def test_tunnel_carries_private_networks_and_ospf():
    net = tunnel()
    assert routes(net["r1"], "O") == {"10.2.0.0/24": ("O", 1001)}
    with net.capture("isp") as cap:
        assert net["p1"].ping("10.2.0.5").received >= 3
        assert net["p1"].ping("10.2.0.5", size=3000).received == 4
    assert "GRE" in str(cap)
    assert net["r1"]["Tunnel0"].mtu == 1476


def test_tunnel_through_itself_is_shut_off_for_a_while():
    net, seen = tunnel(), []
    net.on("tunnel.recursion", seen.append)
    net["r1"].configure("ip route 203.0.113.2 255.255.255.255 172.16.0.2")
    net.run(30)
    assert seen and not net["r1"]["Tunnel0"].is_up
    net["r1"].configure("no ip route 203.0.113.2 255.255.255.255 172.16.0.2")
    net.run(60)
    assert net["r1"]["Tunnel0"].is_up and net["p1"].ping("10.2.0.5").received >= 3


def test_tunnel_keepalive_notices_a_dead_far_end_and_recovers():
    net = tunnel("keepalive 5 3")
    assert net["r1"]["Tunnel0"].is_up
    net.link("r2", "isp").unplug()
    assert seconds_until(net, lambda: not net["r1"]["Tunnel0"].is_up) <= 21
    net.link("r2", "isp").plug()
    assert seconds_until(net, lambda: net["r1"]["Tunnel0"].is_up) <= 11


# --- the command line, saving, and the wire ---------------------------------------
def test_commands_refuse_what_real_ones_do():
    net = Network()
    r = router(net, "r", "10.0.0.1/24")
    cli(r, "configure terminal", "router ospf 1")
    assert "%" in cli(r, "configure terminal", "router ospf 2")
    assert "%" in cli(r, "configure terminal", "router bgp 5", "exit", "router bgp 6")
    assert "%" in cli(r, "configure terminal", "interface g0/0", "standby 1 ip 10.9.0.1")
    two = r.terminal()
    two.execute("enable")
    two.execute("configure terminal")
    two.execute("router ospf 1")
    r.configure("no router ospf 1")
    assert "%" in two.execute("passive-interface default")
    net.add(Layer3Switch("l3", 2)).configure("ip routing\nrouter ospf 1")
    net["l3"].configure("no ip routing")
    assert net["l3"].ospf is None


def test_tracking_an_interface_that_is_made_later():
    net = Network()
    r = router(net, "r", "10.0.0.2/24", config="interface g0/0\n standby 1 ip 10.0.0.1\n standby 1 track tunnel 0")
    r.configure("interface tunnel 0")
    again = Router("again", 1)
    again.configure(r.running_config)
    assert "standby 1 track Tunnel0" in again.running_config


def test_saved_lines_in_conflict_are_left_out_with_a_warning(tmp_path):
    net = Network()
    r = router(net, "r", "10.0.0.2/24", config="interface g0/0\n standby 1 ip 10.0.0.1")
    r.configure("interface g0/0\n ip address 10.9.0.2 255.255.255.0")
    net.save(tmp_path / "lab.json")
    with pytest.warns(UserWarning, match="standby 1 ip"):
        again = Network.load(tmp_path / "lab.json")
    assert str(again["r"]["g0/0"].ip) == "10.9.0.2"
    with pytest.raises(errors.ConfigurationError):
        Router("x", 1).configure(r.running_config)


def test_branches_lab_heals_and_saves(tmp_path):
    net = branches()
    net.run(120)
    assert net["pc1"].ping("news.example.net").received >= 3
    assert net["pc2"].ping(net["pc1"].interfaces["eth0"].ip).received >= 3
    net.link("gw1", "isp1").unplug()
    net.run(30)
    assert net["pc1"].ping("news.example.net").received >= 3
    net.link("gw1", "isp1").plug()
    net.save(tmp_path / "lab.json")
    again = Network.load(tmp_path / "lab.json")
    for name in ("gw1", "gw2", "isp1", "isp2", "br1"):
        assert again[name].running_config == net[name].running_config
    again.run(120)
    assert again["pc2"].ping("news.example.net").received >= 3


def test_every_frame_on_the_wire_reads_back():
    net = branches()
    seen = set()
    with net.capture() as cap:
        net.run(90)
    for frame in cap.frames:
        raw = frame.raw
        assert Ethernet.decode(raw).encode() == raw
        text = describe(raw)[1] + describe(raw)[0]
        assert "BAD" not in text
        seen |= {word for word in ("OSPF", "BGP", "HSRP", "VRRP", "GRE", "ICMP6") if word in text}
    assert seen >= {"OSPF", "BGP", "HSRP", "VRRP", "GRE", "ICMP6"}
