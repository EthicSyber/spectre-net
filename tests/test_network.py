"""Devices, forwarding, ARP, TCP, DNS, DHCP, faults and saving."""
import json

import pytest

from spectrenet import PC, Layer3Switch, Network, Router, Switch, errors
from spectrenet.labs import office


def routed(**pc):
    """pc1 - sw1 - r1 - pc2"""
    net = Network()
    net.add(PC("pc1", "10.0.1.10/24", "10.0.1.1", **pc))
    net.add(PC("pc2", "10.0.2.10/24", "10.0.2.1"))
    net.add(Switch("sw1"))
    net.add(Router("r1", {"g0/0": "10.0.1.1/24", "g0/1": "10.0.2.1/24"}))
    net.connect("pc1", "sw1")
    net.connect("sw1", "r1:g0/0")
    net.connect("r1:g0/1", "pc2")
    net.converge()
    return net


def direct(**settings):
    net = Network(seed=3)
    net.add(PC("a", "10.0.0.1/24"))
    net.add(PC("b", "10.0.0.2/24"))
    net.connect("a", "b", **settings)
    return net


# --- reachability ----------------------------------------------------------
def test_ping_across_switch_and_router():
    net = routed()
    first = net["pc1"].ping("10.0.2.10")
    assert [r.ok for r in first.replies] == [False, True, True, True]  # the router ARPs, as Cisco gear does
    assert first.replies[1].ttl == 63
    assert net["pc1"].ping("10.0.2.10").loss == 0


def test_runs_are_repeatable():
    def run():
        net = routed()
        net.faults.loss("pc1", "sw1", 0.3)
        with net.capture() as cap:
            net["pc1"].ping("10.0.2.10", count=10)
        return cap.to_pcap()
    assert run() == run()


def test_traceroute_both_methods():
    net = routed()
    for method in ("udp", "icmp"):
        trace = net["pc1"].traceroute("10.0.2.10", method=method)
        assert trace.reached and list(map(str, trace.path)) == ["10.0.1.1", "10.0.2.10"]


def test_unreachable_cases():
    net = routed()
    pc1 = net["pc1"]
    assert {r.status for r in pc1.ping("10.0.1.99").replies} == {"unreachable"}
    away = pc1.ping("192.168.7.7").replies[-1]
    assert (away.status, str(away.source)) == ("unreachable", "10.0.1.1")
    pc1.set_gateway(None)
    with pytest.raises(errors.NoRouteError):
        pc1.ping("10.0.2.10")
    assert pc1.ping("127.0.0.1").loss == 0
    assert pc1.ping("10.0.1.10").loss == 0


def test_ttl_expires_at_the_router():
    reply = routed()["pc1"].ping("10.0.2.10", count=1, ttl=1).replies[0]
    assert (reply.status, str(reply.source)) == ("ttl_expired", "10.0.1.1")


def test_large_pings_fragment():
    net = routed()
    net["pc1"].ping("10.0.2.10")
    assert net["pc1"].ping("10.0.2.10", size=9000).loss == 0
    net["r1"]["g0/1"].mtu = 1000
    assert net["pc1"].ping("10.0.2.10", size=1400).loss == 0
    assert {r.status for r in net["pc1"].ping("10.0.2.10", size=1400, dont_fragment=True).replies} == {"too_big"}


def test_longest_prefix_and_floating_static_routes():
    net = Network()
    r = net.add(Router("r", {"g0/0": "10.0.1.1/24", "g0/1": "10.0.2.1/24"}))
    for n, port in ((1, "g0/0"), (2, "g0/1")):
        net.add(PC(f"p{n}", f"10.0.{n}.2/24"))
        net.connect(f"p{n}", r[port])
    r.add_route("172.16.0.0/16", "10.0.1.2")
    r.add_route("172.16.5.0/24", "10.0.2.2")
    r.add_route("172.16.0.0/16", "10.0.2.2", distance=200)

    def hop(ip):
        from spectrenet.addresses import to_ip
        return str(r.stack.lookup(to_ip(ip))[1])
    assert (hop("172.16.5.1"), hop("172.16.6.1")) == ("10.0.2.2", "10.0.1.2")
    net.faults.unplug("p1", "r")
    assert hop("172.16.6.1") == "10.0.2.2"


def test_arp_learns_and_notices_duplicates():
    net = direct()
    seen = []
    net.on("arp.*", seen.append)
    net["a"].ping("10.0.0.2", count=1)
    assert next(iter(net["a"].stack.arp_table.values())).mac == net["b"]["eth0"].mac
    net.faults.duplicate_ip("a", "b")
    net.run()
    assert "arp.conflict" in {e.name for e in seen}
    net.faults.clear()
    assert net["a"].ping("10.0.0.2").loss == 0


# --- configuration mistakes ------------------------------------------------
def test_mistakes_raise_clear_errors():
    net = routed()
    with pytest.raises(errors.DuplicateDeviceError):
        net.add(PC("pc1"))
    with pytest.raises(errors.InterfaceInUseError):
        net.connect("pc1:eth0", "sw1")
    with pytest.raises(errors.NoFreeInterfaceError):
        net.connect("pc1", "sw1")
    with pytest.raises(errors.UnknownInterfaceError):
        net["pc1"]["eth9"]
    with pytest.raises(errors.UnknownDeviceError):
        net["nobody"]
    with pytest.raises(errors.AddressOverlapError):
        net["r1"].set_ip("g0/1", "10.0.1.5/24")
    with pytest.raises(errors.InterfaceError):
        net["sw1"].set_ip("g0/3", "10.0.0.1/24")
    with pytest.raises(errors.LinkError):
        net.link("pc1", "pc2")
    with pytest.raises(errors.LinkError):
        net.faults.loss("pc1", "sw1", 1.5)
    with pytest.raises(errors.DeviceNotAttachedError):
        PC("x", "10.0.0.1/24").ping("10.0.0.1")
    with pytest.raises(errors.ConfigurationError):
        PC("bad name")
    with pytest.raises(errors.RouteError):
        net["r1"].remove_route("1.0.0.0/8")


def test_blocking_calls_inside_events_are_refused():
    net = direct()
    net.on("icmp.echo", lambda e: net["a"].ping("10.0.0.2"))
    with pytest.raises(errors.ReentrantRunError):
        net["a"].ping("10.0.0.2")


# --- TCP -------------------------------------------------------------------
@pytest.mark.parametrize("faults", [{}, {"loss": 0.15}, {"corrupt": 0.15}, {"duplicate": 0.5},
                                    {"jitter": 0.01}, {"loss": 0.1, "duplicate": 0.2, "jitter": 0.02}])
def test_tcp_delivers_everything_in_order(faults):
    net = direct(**faults)
    data = bytes(i * 7 % 251 for i in range(150_000))
    got, closed = bytearray(), []

    def accept(conn):
        conn.on_data = lambda c, chunk: got.extend(chunk)
        conn.on_close = lambda c: (closed.append(c), c.close())
    net["b"].stack.tcp.listen(9000, accept)
    conn = net["a"].tcp_connect("10.0.0.2", 9000)
    conn.send(data)
    conn.close()
    net.run()
    assert bytes(got) == data and len(closed) == 1 and conn.error is None
    assert conn.state in ("TIME_WAIT", "CLOSED")
    net.run(300)
    assert not net["a"].stack.tcp.connections and not net["b"].stack.tcp.connections


def test_tcp_failures():
    net = direct()
    with pytest.raises(errors.TcpRefusedError):
        net["a"].tcp_connect("10.0.0.2", 81)
    with pytest.raises(errors.TcpUnreachableError):
        net["a"].tcp_connect("10.0.0.77", 80)
    net["b"].stack.tcp.listen(80, lambda c: None)
    conn = net["a"].tcp_connect("10.0.0.2", 80)
    net.faults.unplug("a", "b")
    conn.send(b"anyone?")
    net.run()
    assert isinstance(conn.error, errors.TcpTimeoutError)
    with pytest.raises(errors.TcpTimeoutError):
        conn.send(b"x")
    with pytest.raises(errors.PortInUseError):
        net["b"].stack.tcp.listen(80, lambda c: None)


def test_tcp_sequence_numbers_wrap():
    net = direct()
    net.clock.random.randrange = lambda *a: 2**32 - 100
    net["b"].serve_http({"/": "x" * 5000})
    assert net["a"].http_get("http://10.0.0.2/") == (200, "x" * 5000)


def test_http_status():
    net = direct()
    net["b"].serve_http({"/": "home"}, port=8080)
    assert net["a"].http_get("http://10.0.0.2:8080/") == (200, "home")
    assert net["a"].http_get("10.0.0.2:8080/none")[0] == 404


# --- DNS -------------------------------------------------------------------
def test_dns_forward_reverse_alias_and_missing():
    net = direct()
    a, b = net["a"], net["b"]
    with pytest.raises(errors.DnsNotConfiguredError):
        a.resolve("web.lab")
    a.set_dns("10.0.0.2")
    with pytest.raises(errors.DnsTimeoutError):
        a.resolve("web.lab")
    dns = b.serve_dns({"web.lab": "10.0.0.2"})
    dns.add("www.lab", "web.lab", "CNAME")
    dns.add("loop1.lab", "loop2.lab", "CNAME")
    dns.add("loop2.lab", "loop1.lab", "CNAME")
    dns.add("lab", "10 web.lab", "MX")
    assert str(a.resolve("WWW.lab.")) == "10.0.0.2"
    assert a.reverse("10.0.0.2") == "web.lab"
    assert a.query("lab", "MX")[0].value == "10 web.lab"
    assert a.ping("www.lab").loss == 0
    for name in ("nope.lab", "loop1.lab"):
        with pytest.raises(errors.NameNotFoundError):
            a.resolve(name)
    with pytest.raises(errors.ConfigurationError):
        dns.add("www.lab", "10.0.0.9")
    a.resolver.domain = "lab"
    assert str(a.resolve("web")) == "10.0.0.2"


def test_dns_cache_expires():
    net = direct()
    net["a"].set_dns("10.0.0.2")
    dns = net["b"].serve_dns()
    dns.add("x.lab", "10.0.0.2", ttl=60)
    net["a"].resolve("x.lab")
    dns.remove("x.lab")
    assert str(net["a"].resolve("x.lab")) == "10.0.0.2"
    net.run(61)
    with pytest.raises(errors.NameNotFoundError):
        net["a"].resolve("x.lab")


def test_dns_forwarder():
    net = routed(dns="10.0.1.20")
    net.add(PC("ns", "10.0.1.20/24", "10.0.1.1"))
    net.connect("ns", "sw1")
    net.converge()
    net["ns"].serve_dns({"near.lab": "10.0.1.10"}, forwarder="10.0.2.10")
    net["pc2"].serve_dns({"far.test": "10.0.2.10"})
    assert str(net["pc1"].resolve("near.lab")) == "10.0.1.10"
    assert str(net["pc1"].resolve("far.test")) == "10.0.2.10"


# --- DHCP ------------------------------------------------------------------
def dhcp_lab(**pool):
    net = Network()
    srv = net.add(PC("srv", "10.0.0.1/24"))
    srv.serve_dhcp("10.0.0.0/24", router="10.0.0.1", dns="10.0.0.1", exclude=[("10.0.0.1", "10.0.0.9")], **pool)
    net.add(PC("c1", "dhcp"))
    net.connect("srv", "c1")
    return net


def test_dhcp_lease_renewal_and_release():
    net = dhcp_lab(lease=1000)
    net.run()
    c1 = net["c1"]
    assert str(c1["eth0"].address) == "10.0.0.10/24" and str(c1.gateway) == "10.0.0.1"
    assert list(map(str, c1.resolver.servers)) == ["10.0.0.1"]
    net.run(5000)
    assert str(c1["eth0"].ip) == "10.0.0.10"
    net["srv"].dhcp_server.close()
    net.run(1100)
    assert c1["eth0"].ip is None  # the lease ran out and nobody renewed it


def test_dhcp_runs_out_of_addresses():
    net = Network()
    net.add(PC("srv", "10.0.0.1/30")).serve_dhcp("10.0.0.0/30")
    net.add(Switch("sw"))
    net["sw"].configure("interface range g0/1 - 8\n spanning-tree portfast")
    for name in ("srv",):
        net.connect(name, "sw")
    for name in ("c1", "c2"):
        net.add(PC(name, "dhcp"))
        net.connect(name, "sw")
    net.converge()
    assert sorted(str(net[n]["eth0"].ip) for n in ("c1", "c2")) == ["10.0.0.2", "None"]


# --- switching -------------------------------------------------------------
def vlan_lab():
    net = Network()
    for name in ("s1", "s2"):
        sw = net.add(Switch(name))
        sw.trunk("g0/8")
        sw.access("g0/1", 10, portfast=True)
        sw.access("g0/2", 20, portfast=True)
    net.connect("s1:g0/8", "s2:g0/8")
    for n, (port, name) in enumerate((("s1:g0/1", "a10"), ("s1:g0/2", "a20"), ("s2:g0/1", "b10"), ("s2:g0/2", "b20")), 1):
        net.add(PC(name, f"10.0.0.{n}/24"))
        net.connect(port, name)
    net.converge()
    return net


def test_vlans_keep_traffic_apart_over_a_trunk():
    net = vlan_lab()
    with net.capture("s1:g0/8", only="ICMP") as cap:
        assert net["a10"].ping("10.0.0.3").loss == 0
    assert "vlan 10" in str(cap)
    assert net["a20"].ping("10.0.0.4").loss == 0
    assert net["a10"].ping("10.0.0.2").loss == 1
    net["s1"].trunk("g0/8", allowed=[20])
    net.converge()
    assert net["a10"].ping("10.0.0.3").loss == 1


def test_known_unicast_is_not_flooded():
    net = vlan_lab()
    net["a10"].ping("10.0.0.3")
    with net.capture("a20") as cap:
        net["a10"].ping("10.0.0.3")
    assert not [f for f in cap.frames if f.protocol != "STP"]
    macs = {m for v, m, p in net["s1"].bridge.entries()}
    assert net["b10"]["eth0"].mac in macs


def test_router_on_a_stick():
    net = Network()
    sw, r = net.add(Switch("sw")), net.add(Router("r", 1))
    sw.trunk("g0/8")
    r.configure("""interface g0/0
        no shutdown
        interface g0/0.10
        encapsulation dot1q 10
        ip address 10.0.10.1 255.255.255.0
        interface g0/0.20
        encapsulation dot1q 20
        ip address 10.0.20.1 255.255.255.0""")
    net.connect("sw:g0/8", "r")
    for vlan in (10, 20):
        sw.access(f"g0/{vlan // 10}", vlan, portfast=True)
        net.add(PC(f"p{vlan}", f"10.0.{vlan}.2/24", f"10.0.{vlan}.1"))
        net.connect(f"sw:g0/{vlan // 10}", f"p{vlan}")
    net.converge()
    assert net["p10"].ping("10.0.20.2")
    assert str(net["p10"].traceroute("10.0.20.2")) == "10.0.10.1 > 10.0.20.2"


def triangle(**options):
    net = Network(**options)
    for name in ("s1", "s2", "s3"):
        net.add(Switch(name))
    net.connect("s1", "s2")
    net.connect("s2", "s3")
    net.connect("s1", "s3")
    for n, sw in ((1, "s1"), (2, "s2"), (3, "s3")):
        net.add(PC(f"p{n}", f"10.0.0.{n}/24"))
        net.connect(f"p{n}", f"{sw}:g0/8")
    return net


def blocked(net):
    return [(sw.name, e.port.short) for sw in net.devices.values() if isinstance(sw, Switch)
            for i in sw.bridge.stp.instances.values() for e in i.ports.values() if e.state != "forwarding"]


def test_spanning_tree_waits_then_blocks_one_link():
    net = triangle()
    assert not net["p1"].ping("10.0.0.2", count=2)  # still listening and learning
    net.converge()
    assert len(blocked(net)) == 1
    assert [s for s in ("s1", "s2", "s3") if net[s].bridge.stp.instances[1].is_root] == ["s1"]
    for a in (1, 2, 3):
        for b in (1, 2, 3):
            assert net[f"p{a}"].ping(f"10.0.0.{b}").loss == 0


def test_spanning_tree_heals_and_returns():
    net = triangle()
    net.converge()
    assert net["p1"].ping("10.0.0.3").loss == 0
    net.faults.unplug("s1", "s3")
    net.converge()
    assert blocked(net) == [] and net["p1"].ping("10.0.0.3").loss == 0
    net.faults.clear()
    net.converge()
    assert len(blocked(net)) == 1 and net["p1"].ping("10.0.0.3").loss == 0
    net.faults.power_off("s1")  # the root dies
    net.converge()
    assert net["p2"].ping("10.0.0.3").loss == 0
    net.faults.clear()
    net.converge(120)
    assert net["s1"].bridge.stp.instances[1].is_root and net["p1"].ping("10.0.0.3").loss == 0


def test_root_priority_moves_the_root():
    net = triangle()
    net.converge()
    net["s3"].configure("spanning-tree vlan 1 root primary")
    net.converge()
    assert net["s3"].bridge.stp.instances[1].is_root
    assert len({net[s].bridge.stp.instances[1].root for s in ("s1", "s2", "s3")}) == 1


def test_a_loop_without_spanning_tree_storms_and_can_be_fixed():
    net = triangle(event_limit=20_000)
    for name in ("s1", "s2", "s3"):
        net[name].configure("no spanning-tree vlan 1")
    with pytest.raises(errors.EventLimitError) as caught:
        net["p1"].ping("10.0.0.2")
    assert "loop" in caught.value.hint
    net.faults.unplug("s1", "s3")
    net.run()
    assert net["p1"].ping("10.0.0.2").loss == 0


def test_two_cables_between_the_same_switch_ports():
    net = Network()
    net.add(Switch("s1"))
    net.connect("s1:g0/1", "s1:g0/2")
    net.converge()
    assert blocked(net) == [("s1", "Gi0/2")]


def test_bpduguard_shuts_the_port():
    net = Network()
    net.add(Switch("s1")).configure("interface g0/1\n spanning-tree portfast\n spanning-tree bpduguard enable")
    net.add(Switch("s2"))
    net.connect("s1:g0/1", "s2:g0/1")
    net.converge()
    assert net["s1"]["g0/1"].err_disabled and not net["s2"]["g0/1"].is_up


def test_layer3_switch_routes_between_vlans():
    net = Network()
    core = net.add(Layer3Switch("core"))
    for vlan in (10, 20):
        core.access(f"g0/{vlan // 10}", vlan, portfast=True)
        core.create_interface(f"vlan{vlan}")
        core.set_ip(f"vlan{vlan}", f"10.0.{vlan}.1/24")
        net.add(PC(f"p{vlan}", f"10.0.{vlan}.2/24", f"10.0.{vlan}.1"))
        net.connect(f"p{vlan}", f"core:g0/{vlan // 10}")
    net.run()
    net["p10"].ping("10.0.20.2")
    assert net["p10"].ping("10.0.20.2").loss == 0
    core.configure("no ip routing")
    assert net["p10"].ping("10.0.20.2").loss == 1


# --- faults, capture, saving -----------------------------------------------
def test_faults_do_what_they_say():
    net = direct()
    net.faults.loss("a", "b", 0.5)
    assert 0 < net["a"].ping("10.0.0.2", count=50).loss < 1
    net.faults.clear()
    net.faults.delay("a", "b", 0.1)
    assert net["a"].ping("10.0.0.2").rtts[0] == pytest.approx(0.2, abs=0.01)
    net.faults.clear()
    assert net["a"].ping("10.0.0.2").rtts[0] < 0.01
    net.faults.corrupt("a", "b", 1)
    assert net["a"].ping("10.0.0.2").loss == 1 and net["b"]["eth0"].counters["crc_errors"]
    net.faults.clear()
    net.faults.power_off("b")
    assert not net["a"]["eth0"].is_up
    net.faults.power_on("b")
    assert net["a"].ping("10.0.0.2").loss == 0


def test_capture_sees_the_conversation(tmp_path):
    net = direct()
    net.run()
    with net.capture("a", only="ARP,ICMP") as cap:
        net["a"].ping("10.0.0.2", count=1)
    text = str(cap)
    assert text.index("who-has 10.0.0.2") < text.index("is-at") < text.index("echo request") < text.index("echo reply")
    data = cap.save(tmp_path / "x.pcap").read_bytes()
    assert data[:4] == bytes.fromhex("4d3cb2a1") and len(cap) == 4


def test_labs_survive_saving(tmp_path):
    net = office()
    net.faults.loss("pc1", "sw1", 0.25)
    net.faults.unplug("pc3", "sw2")
    path = net.save(tmp_path / "lab.json")
    again = Network.load(path)
    assert again.to_dict() == net.to_dict()
    again.faults.clear()
    again.converge()
    assert again["pc3"].http_get("http://intranet.office.lab/")[0] == 200


@pytest.mark.parametrize("damage", [lambda d: d.pop("devices"), lambda d: d.update(spectrenet=99),
                                    lambda d: d["devices"][0].pop("mac"), lambda d: d["devices"][0].update(kind="toaster"),
                                    lambda d: d["links"][0].update(a="ghost:eth0"), lambda d: d.update(links=5)])
def test_damaged_lab_files(tmp_path, damage):
    data = json.loads(json.dumps(office().to_dict()))
    damage(data)
    path = tmp_path / "bad.json"
    path.write_text(json.dumps(data))
    with pytest.raises(errors.ConfigurationError):
        Network.load(path)
    path.write_text("{")
    with pytest.raises(errors.ConfigurationError):
        Network.load(path)


def test_office_survives_losing_a_link():
    net = office()
    net.converge()
    assert net["pc1"].http_get("http://www.office.lab/")[0] == 200
    net.faults.unplug("sw1", "core")
    net.converge()
    assert net["pc1"].ping("10.0.99.10")
