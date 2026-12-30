"""Access lists, NAT, the firewall and the home router."""
import random
from ipaddress import IPv4Address

import pytest

from spectrenet import PC, Firewall, HomeRouter, Layer3Switch, Network, Router, UnmanagedSwitch, errors
from spectrenet.__main__ import Shell
from spectrenet.access_lists import AccessList, Rule
from spectrenet.flows import flow_of, pick_port, rewrite, rewrite_error
from spectrenet.labs import internet
from spectrenet.packets import ICMP, TCP, UDP, Icmp, IPv4, TcpSegment, UdpDatagram
from spectrenet.terminal.rules import expected, parse_rule

A, B, C = (IPv4Address(t) for t in ("10.0.0.5", "198.51.100.10", "203.0.113.2"))


def cli(device, *lines):
    t = device.terminal()
    t.execute("enable")
    return "\n".join(t.execute(line) for line in lines)


def tcp(src=A, dst=B, sport=1000, dport=80, flags=TcpSegment.SYN):
    return IPv4(src, dst, TCP, TcpSegment(sport, dport, 1, 0, flags).encode(src, dst))


def udp(src=A, dst=B, sport=1000, dport=53, data=b"x"):
    return IPv4(src, dst, UDP, UdpDatagram(sport, dport, data).encode(src, dst))


def edge(config="", middle=None):
    """Two PCs at home, a router (or other box) with g0/0 inside and g0/1 outside, and a server on the internet."""
    net = Network()
    box = net.add(middle or Router("r", {"g0/0": "10.0.0.1/24", "g0/1": "203.0.113.2/28"}))
    net.add(UnmanagedSwitch("sw"))
    for n in (5, 6):
        net.add(PC(f"pc{n}", f"10.0.0.{n}/24", "10.0.0.1")).serve_http({"/": f"pc{n}"})
        net.connect(f"pc{n}", "sw")
    net.add(Router("isp", {"g0/0": "203.0.113.1/28", "g0/1": "198.51.100.1/24"}))
    net.add(PC("server", "198.51.100.10/24", "198.51.100.1")).serve_http({"/": "hello", "/big": "x" * 40000})
    net.connect("sw", f"{box.name}:g0/0")
    net.connect(f"{box.name}:g0/1", "isp:g0/0")
    net.connect("isp:g0/1", "server")
    box.configure(config)
    net.run(5)
    for name, target in (("pc5", "10.0.0.1"), ("pc6", "10.0.0.1"), (box.name, "203.0.113.1"), ("server", "198.51.100.1"),
                         ("isp", "198.51.100.10"), (box.name, "10.0.0.5"), (box.name, "10.0.0.6")):
        net[name].ping(target, count=2)  # Cisco gear drops the first packet while it waits for ARP
    return net


ROUTE = "ip route 0.0.0.0 0.0.0.0 203.0.113.1\n"
SIDES = ROUTE + "interface g0/0\nip nat inside\ninterface g0/1\nip nat outside\naccess-list 1 permit 10.0.0.0 0.0.0.255\n"
SHARED = SIDES + "ip nat inside source list 1 interface g0/1 overload\n"
WALL = """
interface g0/0
 nameif inside
 ip address 10.0.0.1 255.255.255.0
 no shutdown
interface g0/1
 nameif outside
 ip address 203.0.113.2 255.255.255.240
 no shutdown
route outside 0 0 203.0.113.1
object network LAN
 subnet 10.0.0.0 255.255.255.0
 nat (inside,outside) dynamic interface
"""


# --- rewriting packets -----------------------------------------------------
def test_rewritten_packets_have_the_checksums_a_fresh_one_would():
    rng = random.Random(1)
    for _ in range(300):
        src, dst, new_src, new_dst = (IPv4Address(rng.randrange(1 << 24, 220 << 24)) for _ in range(4))
        ports = [rng.randrange(1, 65536) for _ in range(4)]
        data = rng.randbytes(rng.randrange(40))
        for proto, make in ((UDP, lambda a, b: UdpDatagram(a, b, data)), (TCP, lambda a, b: TcpSegment(a, b, 7, 9, 16, 5, data))):
            before = IPv4(src, dst, proto, make(*ports[:2]).encode(src, dst))
            after = rewrite(before, src=(new_src, ports[2]), dst=(new_dst, ports[3]))
            assert after == IPv4(new_src, new_dst, proto, make(*ports[2:]).encode(new_src, new_dst))
            assert after.came_as is before
        echo = rewrite(IPv4(src, dst, ICMP, Icmp(8, 0, ports[0], 3, data).encode()), src=(new_src, ports[1]))
        assert Icmp.decode(echo.payload) == Icmp(8, 0, ports[1], 3, data)


def test_damaged_packets_stay_damaged():
    packet = udp()
    broken = IPv4(A, B, UDP, packet.payload[:-1] + b"y")
    after = rewrite(broken, src=(C, 5))
    with pytest.raises(errors.ChecksumError):
        UdpDatagram.decode(after.payload, after.src, after.dst)


def test_errors_are_translated_inside_too():
    sent = udp(src=C, sport=7)
    error = IPv4(B, C, ICMP, Icmp(3, 3, payload=sent.encode()[:28]).encode())
    after = rewrite_error(error, dst=A, about_src=(A, 1000))
    quoted = IPv4.decode(Icmp.decode(after.payload).payload, quoted=True)  # checks the quoted header's checksum
    assert after.dst == A and flow_of(quoted).src == (A, 1000)
    assert Icmp.decode(after.payload).payload == udp().encode()[:28]


def test_ports_are_kept_when_free_and_stay_in_range():
    assert pick_port(5000, {1}.__contains__) == 5000
    assert pick_port(5000, {5000}.__contains__) == 1024
    assert pick_port(80, {80, 1}.__contains__) == 2
    assert pick_port(600, set(range(512, 1024)).__contains__) is None


# --- access list rules -----------------------------------------------------
@pytest.mark.parametrize("text, short", [
    ("permit ip any any", None), ("deny tcp host 10.0.0.5 any eq www", None),
    ("permit tcp 10.0.0.0 0.0.0.255 gt 1023 host 1.2.3.4 range ftp-data ftp established log", None),
    ("permit udp any eq domain any neq 5000", None), ("deny icmp any any echo-reply", None),
    ("deny icmp any any 13 1", None), ("permit 89 any any", "permit ospf any any"),
    ("perm tc an 10.1.2.3 0.0.255.255 eq 80", "permit tcp any 10.1.0.0 0.0.255.255 eq www"),
    ("permit ip 1.2.3.4 0.0.0.0 1.1.1.1 255.255.255.255", "permit ip host 1.2.3.4 any"),
])
def test_rules_read_back_as_written(text, short):
    assert parse_rule(text).text() == (short or text)


def test_firewall_rules_use_netmasks():
    assert parse_rule("permit tcp 10.0.0.0 255.255.255.0 any eq https", firewall=True).text(firewall=True) == \
        "permit tcp 10.0.0.0 255.255.255.0 any eq https"
    with pytest.raises(errors.TerminalError, match="doesn't pair"):
        parse_rule("permit ip 10.0.0.1 255.255.255.0 any", firewall=True)


@pytest.mark.parametrize("text, kind", [
    ("permit", errors.IncompleteCommandError), ("permit tcp any", errors.IncompleteCommandError),
    ("permit tcp any any eq", errors.IncompleteCommandError), ("allow ip any any", errors.InvalidInputError),
    ("permit ip any any eq 80", errors.InvalidInputError), ("permit tcp any any eq 70000", errors.InvalidInputError),
    ("permit tcp any any e", errors.AmbiguousCommandError), ("permit icmp any any established", errors.InvalidInputError),
])
def test_bad_rules_are_refused(text, kind):
    if kind is errors.AmbiguousCommandError:
        assert expected(text) == ["eq", "established"]
        return
    with pytest.raises(kind):
        parse_rule(text)


def test_first_match_decides_and_the_end_denies():
    rules = AccessList("X")
    rules.add(parse_rule("deny tcp any any eq 23"))
    rules.add(parse_rule("permit tcp 10.0.0.0 0.0.0.255 any"))
    assert rules.permits(tcp()) and not rules.permits(tcp(dport=23)) and not rules.permits(udp())
    assert [r.hits for _, r in rules] == [1, 1]
    rules.add(parse_rule("permit udp any any"), 5)
    assert rules.permits(udp()) and list(rules)[0][0] == 5


def test_established_lets_only_answers_in():
    rule = parse_rule("permit tcp any any established")
    assert not rule.matches(tcp()) and rule.matches(tcp(flags=TcpSegment.ACK)) and rule.matches(tcp(flags=TcpSegment.RST))


def test_later_fragments_match_permits_but_not_denies_with_ports():
    parts = udp(data=bytes(3000)).fragments(1500)
    assert [parse_rule("permit udp any any eq 53").matches(p) for p in parts] == [True] * 3
    assert [parse_rule("deny udp any any eq 53").matches(p) for p in parts] == [True, False, False]
    assert not Rule(True, UDP, dport=parse_rule("permit udp any any eq 54").dport).matches(parts[0])


# --- access lists on devices -----------------------------------------------
def test_inbound_list_filters_and_tells_the_sender():
    net = edge(ROUTE + "access-list 101 deny icmp any any echo\naccess-list 101 permit ip any any\n"
               "interface g0/0\nip access-group 101 in")
    net["isp"].add_route("10.0.0.0/24", "203.0.113.2")
    cli(net["r"], "clear access-list counters")
    result = net["pc5"].ping("198.51.100.10", count=2)
    assert [r.text for r in result.replies] == ["Packet filtered"] * 2
    assert net["pc5"].http_get("http://198.51.100.10/")[1] == "hello"
    assert "10 deny icmp any any echo (2 matches)" in cli(net["r"], "show access-lists 101")


def test_outbound_list_spares_the_routers_own_packets():
    net = edge(ROUTE + "access-list 1 deny any\ninterface g0/1\nip access-group 1 out")
    assert net["pc5"].ping("198.51.100.10", count=1).received == 0
    assert net["r"].ping("198.51.100.10").received >= 3


def test_a_missing_list_blocks_nothing():
    net = edge(SHARED + "interface g0/0\nip access-group NOTHERE in")
    assert net["pc5"].ping("198.51.100.10").loss == 0


def test_a_switch_filters_between_vlans():
    net = Network()
    core = net.add(Layer3Switch("core"))
    core.configure("""vlan 10
        vlan 20
        interface vlan 10
         ip address 10.0.10.1 255.255.255.0
         ip access-group GUESTS out
        interface vlan 20
         ip address 10.0.20.1 255.255.255.0
        interface g0/1
         switchport access vlan 10
        interface g0/2
         switchport access vlan 20
        ip access-list extended GUESTS
         permit tcp any any eq 80
         permit icmp any any echo-reply""")
    for n in (1, 2):
        net.add(PC(f"p{n}", f"10.0.{n}0.5/24", f"10.0.{n}0.1")).serve_http({"/": "ok"})
        net.connect(f"p{n}", f"core:g0/{n}")
    net.converge()
    assert net["p2"].http_get("http://10.0.10.5/")[0] == 200
    assert net["p2"].ping("10.0.10.5", count=1).received == 0
    assert net["p1"].ping("10.0.20.5", count=1).received == 1
    assert "ip nat inside" not in cli(core, "conf t", "interface vlan 10", "ip nat ?")


def test_named_lists_at_the_command_line():
    r = edge()["r"]
    t = r.terminal()
    out = t.run("""enable
        configure terminal
        ip access-list extended WEB
        permit tcp any any eq www
        permit tcp any any eqq www
        15 deny ip any host 1.2.3.4
        10 permit udp any any
        no 10
        do show access-lists""")
    assert t.prompt == "r(config-ext-nacl)#" and "% Duplicate sequence number" in out
    assert out.count("^") == 2 and out.endswith("Extended IP access list WEB\n    15 deny ip any host 1.2.3.4")
    assert "ERROR" not in out and t.execute("permit tcp any any ?").split()[-1] == "<cr>"
    assert "already exists" in t.execute("ip access-list standard WEB")
    assert "%" in t.execute("ip access-list standard 101")


def test_logged_rules_reach_the_console_once_per_conversation():
    net = edge(ROUTE + "access-list 101 deny icmp any any log\naccess-list 101 permit ip any any\n"
               "interface g0/0\nip access-group 101 in")
    t = net["r"].terminal()
    net["pc5"].ping("198.51.100.10", count=3)
    assert t.execute("").count("%SEC-6-IPACCESSLOGDP: list 101 denied icmp 10.0.0.5 -> 198.51.100.10 (8/0)") == 1


# --- NAT on routers --------------------------------------------------------
def test_many_devices_share_one_address():
    net = edge(SHARED)
    seen = set()
    net.on("http.request", lambda e: seen.add(str(e.client)))
    for pc in ("pc5", "pc6"):  # both start with the same source port and the same ping number
        assert net[pc].http_get("http://198.51.100.10/big")[1] == "x" * 40000
        assert net[pc].ping("198.51.100.10", size=4000).loss == 0
    assert seen == {"203.0.113.2"}
    out = cli(net["r"], "show ip nat translations")
    assert "203.0.113.2:49152" in out and "10.0.0.6:49152" in out and "203.0.113.2:1024" in out


def test_the_router_and_its_clients_do_not_mix_up_answers():
    net = edge(SHARED)
    for _ in range(3):
        assert net["pc5"].ping("198.51.100.10", count=1).received == 1
        assert net["r"].ping("198.51.100.10").received >= 3
        assert net["pc6"].ping("198.51.100.10", count=1).received == 1
        assert net["r"].http_get("http://198.51.100.10/")[0] == 200


def test_traceroute_and_errors_find_their_way_back_through_nat():
    net = edge(SHARED)
    hops = [str(h.probes[0].source) for h in net["pc6"].traceroute("198.51.100.10").hops]
    assert hops == ["10.0.0.1", "203.0.113.1", "198.51.100.10"]
    result = net["pc5"].ping("8.8.8.8", count=1)  # the far router has no route
    assert result.replies[0].status == "unreachable" and str(result.replies[0].source) == "203.0.113.1"


def test_small_mtu_beyond_nat_is_reported_to_the_right_device():
    net = edge(SHARED + "interface g0/1\nip mtu 1000")
    reply = net["pc5"].ping("198.51.100.10", count=1, size=1400, dont_fragment=True).replies[0]
    assert reply.status == "too_big" and str(reply.source) == "10.0.0.1"
    assert net["pc5"].ping("198.51.100.10", count=1, size=1400).received == 1


def test_static_nat_works_both_ways():
    net = edge(SIDES + "ip nat inside source static 10.0.0.5 203.0.113.5")
    assert net["server"].http_get("http://203.0.113.5/")[1] == "pc5"
    assert net["server"].ping("203.0.113.5").loss == 0
    assert net["pc5"].ping("198.51.100.10").loss == 0
    assert net["pc6"].ping("198.51.100.10", count=1).received == 0  # nothing translates pc6
    assert "---  203.0.113.5            10.0.0.5" in cli(net["r"], "show ip nat translations")


def test_port_forwarding():
    net = edge(SHARED + "ip nat inside source static tcp 10.0.0.5 80 interface g0/1 8080\n"
               "ip nat inside source static tcp 10.0.0.6 80 203.0.113.6 80")
    assert net["server"].http_get("http://203.0.113.2:8080/")[1] == "pc5"
    assert net["server"].http_get("http://203.0.113.6/")[1] == "pc6"
    with pytest.raises(errors.TcpRefusedError):
        net["server"].http_get("http://203.0.113.2:8081/")
    assert net["server"].ping("203.0.113.6", count=1).received == 0


def test_a_pool_runs_out():
    net = edge(SIDES + "ip nat pool FEW 203.0.113.5 203.0.113.5 netmask 255.255.255.240\n"
               "ip nat inside source list 1 pool FEW")
    assert net["pc5"].ping("198.51.100.10").received >= 3
    assert net["pc6"].ping("198.51.100.10", count=1).received == 0
    assert "allocated 1 (100%)" in cli(net["r"], "show ip nat statistics")
    cli(net["r"], "clear ip nat translation *")
    assert net["pc6"].ping("198.51.100.10", count=1).received == 1


def test_a_shared_pool_and_timeouts():
    net = edge(SIDES + "ip nat pool P 203.0.113.5 203.0.113.6 prefix-length 28\n"
               "ip nat inside source list 1 pool P overload\nip nat translation icmp-timeout 5")
    assert net["pc5"].ping("198.51.100.10").received >= 3 and net["pc6"].ping("198.51.100.10").loss == 0
    assert cli(net["r"], "show ip nat translations").count("icmp") == 2
    net.run(6)
    assert cli(net["r"], "show ip nat translations") == ""


def test_inbound_lists_see_public_addresses_and_outbound_ones_too():
    net = edge(SIDES + """ip nat inside source static 10.0.0.5 203.0.113.5
        ip access-list extended IN
         permit tcp any host 203.0.113.5 eq www
         permit icmp any host 203.0.113.5 echo-reply
        ip access-list extended OUT
         permit ip host 203.0.113.5 any
        interface g0/1
         ip access-group IN in
         ip access-group OUT out""")
    assert net["server"].http_get("http://203.0.113.5/")[1] == "pc5"
    assert net["pc5"].ping("198.51.100.10").loss == 0
    assert net["server"].ping("203.0.113.5", count=1).received == 0


def test_nat_survives_an_address_change():
    net = edge(SHARED)
    assert net["pc5"].ping("198.51.100.10").loss == 0
    net["r"].set_ip("g0/1", "203.0.113.9/28")
    assert net["pc5"].ping("198.51.100.10", count=6).received >= 4
    assert "203.0.113.2" not in cli(net["r"], "show ip nat translations")


def test_nat_mistakes_are_explained():
    r = edge(SIDES)["r"]
    out = cli(r, "conf t", "ip nat inside source list 1 pool NOPE", "ip nat pool P 1.1.1.9 1.1.1.2 prefix-length 24",
              "no ip nat inside source static 1.1.1.1 2.2.2.2", "ip nat inside source static 10.0.0.5 203.0.113.5",
              "ip nat inside source static 10.0.0.6 203.0.113.5")
    assert "Pool NOPE not found" in out and "do not belong together" in out
    assert "Translation not found" in out and "similar static entry" in out


def test_configurations_load_back():
    config = SHARED + """ip nat pool P 203.0.113.5 203.0.113.6 prefix-length 28
        ip nat inside source list WEB pool P
        ip nat inside source static 10.0.0.9 203.0.113.9
        ip nat inside source static udp 10.0.0.5 53 interface g0/1 5353
        ip nat translation udp-timeout 77
        access-list 101 remark hello there
        access-list 101 permit tcp any any established log
        ip access-list standard FEW
         deny 10.0.0.9
         permit 10.0.0.0 0.0.0.15
         remark the end
        ip access-list extended WEB
         permit tcp any any range 80 90
        interface g0/0
         ip access-group 101 in
         ip access-group FEW out"""
    r = edge(config)["r"]
    text = r.running_config
    again = Router("again", 2)
    again.configure(text)
    assert again.running_config == text and "udp 10.0.0.5 53 interface GigabitEthernet0/1 5353" in text


# --- the firewall ----------------------------------------------------------
def walled(extra=""):
    return edge(WALL + extra, Firewall("fw"))


def test_inside_reaches_out_and_nobody_gets_in():
    net = walled()
    assert net["pc5"].http_get("http://198.51.100.10/big")[1] == "x" * 40000
    net["isp"].add_route("10.0.0.0/24", "203.0.113.2")
    for target in ("203.0.113.2", "10.0.0.5"):
        with pytest.raises(errors.TcpTimeoutError):  # silence, rather than "refused"
            net["server"].tcp_connect(target, 80, timeout=5)
    log = cli(net["fw"], "show logging")
    assert "%ASA-2-106001: Inbound TCP connection denied from 198.51.100.10/" in log
    assert "%ASA-7-710005: TCP request discarded" in log and "TCP FINs" in log


def test_ping_needs_inspection():
    net = walled()
    assert net["pc5"].ping("198.51.100.10", count=2).received == 0
    net["fw"].configure("fixup protocol icmp")
    assert net["pc5"].ping("198.51.100.10", count=2, size=3000).received == 2
    # and the firewall does not show up as a hop
    hops = [str(h.probes[0].source) for h in net["pc5"].traceroute("198.51.100.10").hops]
    assert hops == ["203.0.113.1", "198.51.100.10"]


def test_a_rule_can_let_ping_replies_in_without_inspection():
    net = walled("access-list X extended permit icmp any any echo-reply\naccess-group X in interface outside")
    assert net["pc5"].ping("198.51.100.10", count=2).received == 2
    assert net["server"].ping("203.0.113.2", count=2).received == 2  # its own nearest address answers


def test_rules_use_real_addresses_and_published_servers():
    net = walled("""object network WEB
         host 10.0.0.5
         nat (inside,outside) static 203.0.113.5
        object network OTHER
         host 10.0.0.6
         nat (inside,outside) static interface service tcp www 8080
        access-list IN extended permit tcp any object WEB eq www
        access-list IN extended permit tcp any host 10.0.0.6 eq www
        access-group IN in interface outside""")
    assert net["server"].http_get("http://203.0.113.5/")[1] == "pc5"
    assert net["server"].http_get("http://203.0.113.2:8080/")[1] == "pc6"
    with pytest.raises(errors.TcpTimeoutError):
        net["server"].tcp_connect("203.0.113.5", 81, timeout=5)
    out = cli(net["fw"], "show access-list", "show xlate", "show nat")
    assert "(hitcnt=1)" in out and "TCP PAT from inside:10.0.0.6 80-80 to outside:203.0.113.2 8080-8080" in out
    assert 'by access-group "IN"' in cli(net["fw"], "show logging")


def test_security_levels_between_equals():
    net = Network()
    fw = net.add(Firewall("fw"))
    for n, zone in enumerate(("red", "blue")):
        fw.zone(f"g0/{n}", zone, f"10.0.{n}.1/24", 50)
        net.add(PC(zone, f"10.0.{n}.5/24", f"10.0.{n}.1")).serve_http({"/": zone})
        net.connect(zone, f"fw:g0/{n}")
    net.run(1)
    with pytest.raises(errors.TcpTimeoutError):
        net["red"].tcp_connect("10.0.1.5", 80, timeout=5)
    fw.configure("same-security-traffic permit inter-interface")
    assert net["red"].http_get("http://10.0.1.5/")[1] == "blue"
    fw.interface("g0/0").level = 10
    with pytest.raises(errors.TcpTimeoutError):
        net["red"].tcp_connect("10.0.1.5", 80, timeout=5)
    assert net["blue"].http_get("http://10.0.0.5/")[1] == "red"


def test_connections_are_forgotten():
    net = walled("timeout conn 0:10:00")
    conn = net["pc5"].tcp_connect("198.51.100.10", 80)
    assert "flags UIO" in cli(net["fw"], "show conn")
    net.run(599)
    assert "1 in use" in cli(net["fw"], "show conn")
    net.run(2)
    assert "0 in use" in cli(net["fw"], "show conn")
    conn.send(b"GET / HTTP/1.1\r\n\r\n")
    net.run(3)
    assert not conn.received and "Deny TCP (no connection)" in cli(net["fw"], "show logging")


def test_packet_tracer_explains_without_sending():
    net = walled("access-list IN extended deny tcp any any eq 23\naccess-group IN in interface outside")
    with net.capture() as cap:
        out = cli(net["fw"], "packet-tracer input inside tcp 10.0.0.5 1000 198.51.100.10 80",
                  "packet-tracer input outside icmp 198.51.100.10 8 0 203.0.113.2",
                  "packet-tracer input inside tcp 10.0.0.5 1 10.0.0.1 80")
    assert len(cap) == 0 and "Dynamic translate 10.0.0.5/1000 to 203.0.113.2/1000" in out
    assert out.count("Action: allow") == 2 and out.count("Action: drop") == 1
    assert "0 in use" in cli(net["fw"], "show conn")


def test_firewall_by_dhcp_and_saved_labs(tmp_path):
    net = Network()
    isp = net.add(Router("isp", {"g0/0": "203.0.113.1/24", "g0/1": "198.51.100.1/24"}))
    isp.serve_dhcp("203.0.113.0/24", "203.0.113.1", exclude=[("203.0.113.1", "203.0.113.49")])
    net.add(Firewall("fw")).configure(WALL.replace("ip address 203.0.113.2 255.255.255.240", "ip address dhcp setroute")
                                      .replace("route outside 0 0 203.0.113.1", "") + """
        interface g0/2.30
         vlan 30
         nameif guests
         security-level 10
         ip address 10.0.30.1 255.255.255.0
        fixup protocol icmp
        dhcpd dns 198.51.100.10
        dhcpd address 10.0.0.50-10.0.0.60 inside
        dhcpd enable inside""")
    net.add(PC("pc", ip="dhcp"))
    net.add(PC("server", "198.51.100.10/24", "198.51.100.1"))
    net.connect("pc", "fw:g0/0")
    net.connect("fw:g0/1", "isp:g0/0")
    net.connect("isp:g0/1", "server")
    net.run(20)
    assert str(net["pc"]["eth0"].ip) == "10.0.0.50" and str(net["fw"]["g0/1"].ip) == "203.0.113.50"
    assert net["pc"].ping("198.51.100.10").received >= 2
    again = Network.load(net.save(tmp_path / "x.json"))
    assert again["fw"].running_config == net["fw"].running_config
    again.run(20)
    assert again["pc"].ping("198.51.100.10").received >= 2


def test_firewall_command_line_mistakes():
    t = walled()["fw"].terminal()
    out = t.run("""enable
        configure terminal
        access-list A extended permit tcp any object NOPE
        access-list A extended permit tcp any anyy
        access-group A in interface outside
        route nowhere 0 0 1.1.1.1
        interface g0/2
        nameif inside
        object network EMPTY
        nat (inside,outside) dynamic interface""")
    for text in ("ERROR: specified object <NOPE> does not exist", "ERROR: % Invalid input detected at '^' marker.",
                 "ERROR: access-list <A> does not exist", "ERROR: interface <nowhere> does not exist",
                 'ERROR: Name "inside" has already been assigned', "ERROR: The object needs a host or subnet first"):
        assert text in out
    with pytest.raises(errors.TerminalError):
        t.device.configure("nameif x")


def test_renaming_or_removing_a_zone_takes_its_settings_along():
    net = walled("dhcpd address 10.0.0.50-10.0.0.60 inside\ndhcpd enable inside")
    fw = net["fw"]
    fw.configure("interface g0/0\nnameif office")
    assert "nat (office,outside) dynamic interface" in fw.running_config and "dhcpd enable office" in fw.running_config
    assert net["pc5"].http_get("http://198.51.100.10/")[0] == 200
    fw.configure("interface g0/1\nno nameif")
    assert "nat (" not in fw.running_config and "route " not in fw.running_config
    Firewall("again").configure(fw.running_config)


# --- the home router -------------------------------------------------------
def test_home_network_works_out_of_the_box():
    net = internet()
    net.converge()
    home = net["home"]
    for name in ("pc1", "pc2"):
        assert net[name].http_get("http://www.example.net/")[0] == 200
        assert net[name].ping("www.example.net").loss == 0
    assert net["pc1"].ping("pc2").loss == 0  # by the name it gave when it asked for an address
    assert "pc1" in net["pc2"].http_get("http://192.168.1.1/")[1]
    assert net["web"].ping("203.0.113.100", count=1).received == 0
    home.answer_ping = True
    assert net["web"].ping("203.0.113.100", count=1).received == 1
    for port in (53, 80, 8080):
        with pytest.raises(errors.TcpTimeoutError):
            net["web"].tcp_connect("203.0.113.100", port, timeout=5)
    assert net["web"].resolve_all("www.example.net")  # and it does not answer strangers' name lookups
    with pytest.raises(errors.DnsError):
        net["web"].query("www.example.net", server="203.0.113.100")


def test_forwarded_ports():
    net = internet()
    net.converge()
    shell = Shell(net)
    assert shell.execute("forward home 8080 pc1 80") == "Done."
    assert "bedroom" in net["web"].http_get("http://203.0.113.100:8080/")[1]
    for pc in ("pc1", "pc2"):  # the public address works from inside too
        assert "bedroom" in net[pc].http_get("http://203.0.113.100:8080/")[1]
    assert "Forward   tcp port 8080 to 192.168.1.100:80" in shell.execute("look home")
    assert shell.execute("forward home 8080 off") == "Done."
    with pytest.raises(errors.TcpTimeoutError):
        net["web"].tcp_connect("203.0.113.100", 8080, timeout=5)
    assert "not a home router" in shell.execute("forward r1 1 pc1") and "different words" in shell.execute("forward home")
    assert "is not a device on the home network" in shell.execute("forward home 80 10.0.0.1")
    net["home"].expose("192.168.1.100")
    assert "bedroom" in net["web"].http_get("http://203.0.113.100/")[1]


def test_home_router_after_a_power_cut_and_a_saved_lab(tmp_path):
    net = internet()
    net.converge()
    net["home"].forward(2222, "192.168.1.100", 22)
    net.faults.power_off("home")
    net.run(5)
    assert net["pc1"]["eth0"].is_up is False
    net.faults.power_on("home")
    net.converge()
    assert net["pc1"].ping("www.example.net").loss == 0
    again = Network.load(net.save(tmp_path / "x.json"))
    assert again.to_dict()["devices"] == net.to_dict()["devices"]
    again.converge()
    assert again["pc2"].http_get("http://www.shop.example/")[0] == 200


def test_two_home_routers_in_a_row_cannot_use_the_same_network():
    net = Network()
    net.add(HomeRouter("first", wan=None))
    net.add(HomeRouter("second"))
    net.connect("second:wan", "first")
    net.run(120)
    assert "no address" in net["second"].status() and "overlaps" in net["second"].status()
    net["second"].set_lan("192.168.2.1/24")
    net["second"].dhcp_clients["wan"].start()
    net.add(PC("pc", ip="dhcp"))
    net.connect("pc", "second")
    net.run(60)
    assert net["pc"].ping("192.168.1.1").loss == 0  # hidden twice over


def test_home_router_has_sensible_limits():
    home = HomeRouter("home")
    with pytest.raises(errors.InterfaceError):
        home.set_ip("lan1", "10.0.0.1/24")
    for bad in ((0, "192.168.1.5"), (80, "192.168.1.1"), (80, "8.8.8.8")):
        with pytest.raises(errors.ConfigurationError):
            home.forward(*bad)
    with pytest.raises(errors.ConfigurationError, match="no command line"):
        home.terminal()


# --- the sample lab --------------------------------------------------------
def test_internet_lab_keeps_strangers_out():
    net = internet()
    net.converge()
    for pc in ("pc1", "office1", "branch1"):
        assert net[pc].http_get("http://www.example.net/")[0] == 200
        shop = "10.10.2.10" if pc == "office1" else "www.shop.example"
        assert "open" in net[pc].http_get(f"http://{shop}/")[1]
    with pytest.raises(errors.TcpUnreachableError):  # the branch's list allows web pages only
        net["branch1"].tcp_connect("www.example.net", 8080)
    for stranger in ("192.0.2.2", "192.0.2.10", "203.0.113.100"):
        with pytest.raises(errors.TransportError):
            net["web"].tcp_connect(stranger, 80, timeout=5)
    # the provider refuses private sender addresses
    net["home"].stack.send(ICMP, Icmp(8, 0, 1, 1).encode(), B, src=IPv4Address("192.168.1.1"))
    net.run(1)
    assert "192.168.0.0, wildcard bits 0.0.255.255 (1 match)" in cli(net["isp"], "show access-lists")
