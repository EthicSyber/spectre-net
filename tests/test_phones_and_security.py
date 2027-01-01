"""Power over Ethernet, IP phones, traffic priorities, and the security features of switches."""
import json
import random

import pytest

from spectrenet import (PC, Camera, Layer3Switch, Network, Phone, PowerInjector, Router, Switch, UnmanagedSwitch,
                        errors)
from spectrenet.__main__ import Shell
from spectrenet.addresses import BROADCAST_MAC, Mac, to_ip
from spectrenet.capture import describe
from spectrenet.lab import network_from_dict
from spectrenet.labs import phones
from spectrenet.packets import ARP_REPLY, ETH_ARP, ETH_IPV4, Arp, DhcpMessage, Ethernet, IPv4
from spectrenet.packets.dhcp import DISCOVER
from spectrenet.packets.discovery import Introduction, decode_cdp, decode_lldp
from spectrenet.packets.sip import Rtp, SipMessage, make_sdp, read_sdp


def cli(device, *lines):
    t = device.terminal()
    t.execute("enable")
    return "\n".join(t.execute(line) for line in lines)


def again(net):
    """Save, load, and check that nothing changed on the way."""
    data = json.loads(json.dumps(net.to_dict()))
    made = network_from_dict(data)
    assert made.to_dict() == data
    return made


def voice_net(count=2, *, voice=20, seed=0, **phone):
    """A PC as call server and DHCP server for phones on a PoE switch."""
    net = Network(seed)
    sw = net.add(Switch("sw1", 8, poe=100))
    sw.configure("interface range g0/1 - 8\n spanning-tree portfast")
    pbx = net.add(PC("pbx", "10.0.20.1/24"))
    pbx.serve_dhcp("10.0.20.0/24", tftp="10.0.20.1")
    net.connect(pbx, "sw1:g0/8")
    if voice:
        sw.access("g0/8", voice)
    for n in range(1, count + 1):
        net.add(Phone(f"phone{n}", **phone))
        if voice:
            sw.voice(f"g0/{n}", voice)
        net.connect(f"phone{n}", f"sw1:g0/{n}")
    pbx.serve_voice({f"100{n}": net[f"phone{n}"] for n in range(1, count + 1)})
    net.run(5)
    return net


# --- power -----------------------------------------------------------------
def test_a_powered_port_starts_a_phone_and_a_plain_one_does_not():
    net = Network()
    net.add(Switch("poe", 2, poe=30))
    net.add(Switch("plain", 2))
    net.connect("poe", net.add(Phone("a")))
    net.connect("plain", net.add(Phone("b")))
    net.connect("plain", net.add(Phone("c", adapter=True)))
    assert not net["a"].powered  # it takes a moment
    net.run(1)
    assert [net[n].powered for n in "abc"] == [True, False, True]
    net["b"].power_on()
    net.run(1)
    assert not net["b"].powered and net["b"].state == "no power"
    net.faults.unplug("a", "poe")
    assert not net["a"].powered
    net.faults.plug("a", "poe")
    net.run(1)
    assert net["a"].powered
    net["poe"].power_off()
    assert not net["a"].powered
    net["poe"].power_on()
    net.run(1)
    assert net["a"].powered


def test_the_power_budget_runs_out_and_is_shared_again():
    net = Network()
    sw = net.add(Switch("sw1", 4, poe=31))
    sw.configure("no cdp run")
    log = sw.terminal()
    for n in (1, 2, 3):
        net.connect(f"sw1:g0/{n}", net.add(Camera(f"cam{n}", adapter=False)))
    net.run(2)
    assert [net[f"cam{n}"].powered for n in (1, 2, 3)] == [True, True, False]
    assert (sw.supply.used, sw.supply.remaining) == (30.8, 0.2)
    assert "Gi0/3: inline power denied. Reason: insufficient power" in log.execute("")
    assert "power-deny" in cli(sw, "show power inline g0/3")
    net["cam1"].power_off()
    net.run(2)
    assert not net["cam1"].powered and net["cam3"].powered
    net["cam1"].power_on()  # now it is the one that has to wait
    net.run(2)
    assert not net["cam1"].powered
    sw.configure("interface g0/2\n power inline never")
    net.run(2)
    assert net["cam1"].powered and not net["cam2"].powered


def test_a_phone_says_what_it_needs_and_frees_the_rest():
    net = Network()
    sw = net.add(Switch("sw1", 4, poe=20))
    for n in (1, 2, 3):
        net.connect(f"sw1:g0/{n}", net.add(Phone(f"p{n}")))
    net.run(3)
    assert sw.supply.used == pytest.approx(18.9)  # three times 6.3, where the class would reserve 7 each
    assert all(net[f"p{n}"].powered for n in (1, 2, 3))


def test_static_power_is_kept_aside_and_limits_are_checked():
    net = Network()
    sw = net.add(Switch("sw1", 4, poe=40))
    sw.power_inline("g0/1", "static", 15.4)
    assert sw.supply.remaining == 24.6
    with pytest.raises(errors.ConfigurationError):
        sw.power_inline("g0/2", "static")
    sw.power_inline("g0/2", "auto", 7)
    net.connect("sw1:g0/2", net.add(Camera("cam", adapter=False)))
    net.run(2)
    assert not net["cam"].powered  # class 3 may take more than the port allows
    sw.power_inline("g0/2", "auto")
    net.run(2)
    assert net["cam"].powered
    with pytest.raises(errors.ConfigurationError):
        net.add(Switch("sw2")).power_inline("g0/1")
    with pytest.raises(errors.ConfigurationError):
        Switch("sw3", poe=-1)
    assert "does not supply power" in cli(net["sw2"], "conf t", "int g0/1", "power inline never")


def test_an_injector_and_a_poe_unmanaged_switch_power_things_too():
    net = Network()
    net.add(Switch("sw1", 4))
    net.connect("sw1", net.add(PowerInjector("inj")))
    net.connect("inj:g0/2", net.add(Phone("p1", "10.0.0.1/24")))
    net.connect("sw1", net.add(UnmanagedSwitch("mini", poe=20)))
    net.connect("mini", net.add(Camera("cam", "10.0.0.2/24", adapter=False)))
    net["sw1"].configure("interface range g0/1 - 4\n spanning-tree portfast")
    net.run(3)
    assert net["p1"].ping("10.0.0.2", count=2).received == 2
    assert "p1" in net["inj"].status()
    made = again(net)
    made.run(3)
    assert made["p1"].ping("10.0.0.2", count=2).received == 2


# --- phones ----------------------------------------------------------------
def test_a_phone_sets_itself_up_through_one_cable():
    net = voice_net()
    phone = net["phone1"]
    assert (phone.state, phone.number, phone.voice_vlan) == ("idle", "1001", 20)
    assert phone.lan.ip in net["pbx"].dhcp_server.pools["LAN"].network
    info = net["sw1"].discovery.neighbors("CDP")[0].info
    assert "phone" in info.capabilities and info.watts == 6.3
    assert "phone1           Gig 0/1           " in cli(net["sw1"], "show cdp neighbors")


def test_voice_is_tagged_and_marked_and_the_pc_behind_is_not():
    net = voice_net()
    for n in (1, 2):
        net.connect(f"phone{n}:pc", net.add(PC(f"pc{n}", f"10.0.10.{n}/24")))
        net["sw1"].access(f"g0/{n}", 10)
    net.run(1)
    with net.capture("phone1:eth0") as cap:
        assert net["pc1"].ping("10.0.10.2", count=2).received == 2
        call = net["phone1"].call("1002", 1)
    assert call and call.heard.loss == 0 and call.heard.score > 4.3
    frames = [Ethernet.decode(f.raw) for f in cap.frames]
    voice = [f for f in frames if f.ethertype == ETH_IPV4 and IPv4.decode(f.payload).dscp == 46]
    assert len(voice) > 90 and all((f.vlan, f.priority) == (20, 5) for f in voice)
    signalling = [f for f in cap.frames if f.protocol == "SIP"]
    assert all(IPv4.decode(Ethernet.decode(f.raw).payload).dscp == 24 for f in signalling)
    assert "vlan 20, p 3" in str(signalling[0])
    pings = [f for f in cap.frames if f.protocol == "ICMP"]
    assert pings and all(Ethernet.decode(f.raw).vlan is None for f in pings)
    assert net["pc1"].stack.arp_table and not any(ip == net["phone1"].lan.ip for _, ip in net["pc1"].stack.arp_table)
    assert {v for v, m, _ in net["sw1"].bridge.entries() if m == net["phone1"].lan.mac} == {20}


def test_the_voice_vlan_comes_by_lldp_too_and_can_change():
    net = voice_net()
    sw = net["sw1"]
    sw.configure("no cdp run\nlldp run")
    sw["g0/1"].set_admin(False)
    sw["g0/1"].set_admin(True)
    net.run(5)
    assert net["phone1"].voice_vlan == 20 and net["phone1"].state == "idle"
    sw.configure("cdp run\ninterface g0/1\n no switchport voice vlan\n switchport access vlan 20")
    net.run(5)
    assert net["phone1"].voice_vlan is None and net["phone1"].state == "idle"
    assert net["phone1"].call("1002", 1)


def test_phones_work_without_any_vlans():
    net = voice_net(voice=None)
    assert net["phone1"].voice_vlan is None
    assert net["phone1"].call("1002", 1)


def test_ways_a_call_can_fail():
    net = voice_net(3)
    a, b, c = (net[f"phone{n}"] for n in (1, 2, 3))
    assert a.call("1009").ended == "no such number"
    b.answer_after = None
    call = a.call("1002", ring_for=6)
    assert (call.answered, call.ended, bool(call)) == (False, "nobody answered", False)
    assert b.state == a.state == "idle" and b.calls[-1].ended == "the caller gave up"
    c.dial("1001")
    net.run(3)
    assert (a.state, c.state) == ("talking", "talking")
    assert b.call("1001").ended == "busy"
    with pytest.raises(errors.VoiceError):
        a.dial("1002")
    a.hang_up()
    net.run(1)
    assert c.calls[-1].ended == "the other side hung up" and c.calls[-1].seconds == pytest.approx(1, abs=0.1)
    net["sw1"].power_inline("g0/2", "never")
    net.run(1)
    assert a.call("1002").ended == "nobody answered"  # the server does not know yet
    net.run(120)
    assert a.call("1002").ended == "the phone is not connected"
    with pytest.raises(errors.VoiceError):
        b.dial("1001")
    with pytest.raises(errors.VoiceError):
        a.answer()
    with pytest.raises(errors.ConfigurationError):
        a.dial("reception")
    assert not net["pbx"].call_server.bridges and not a.sip.legs and not net["pbx"].call_server.endpoint.legs


def test_answering_by_hand_and_refusing():
    net = voice_net(answer_after=None)
    a, b = net["phone1"], net["phone2"]
    a.dial(b)
    net.run(3)
    assert (a.state, b.state) == ("calling", "ringing")
    b.answer()
    net.run(2)
    assert (a.state, b.state) == ("talking", "talking")
    b.hang_up()
    net.run(1)
    assert a.calls[-1].ended == "the other side hung up"
    a.dial(b)
    net.run(1)
    b.hang_up()
    net.run(1)
    assert a.calls[-1].ended == "refused" and a.state == b.state == "idle"


@pytest.mark.parametrize("seed", range(6))
def test_calls_get_through_on_a_bad_cable(seed):
    net = voice_net(seed=seed)
    net.faults.loss("sw1", "phone1", 0.2)
    net.faults.loss("sw1", "pbx", 0.2)
    net.run(120)
    call = net["phone1"].call("1002", 5)
    net.run(60)
    # a cable that loses one frame in five loses the questions for a MAC address too, and then the sound starts seconds late
    assert call.answered and 0.05 < call.heard.loss < 0.8 and call.heard.score < 3.5
    assert net["phone1"].state == net["phone2"].state == "idle"
    assert len(net["phone2"].calls) == 1 and not net["pbx"].call_server.bridges
    assert not net["pbx"].call_server.endpoint.legs and not net["phone1"].sip.legs and not net["phone2"].sip.legs


def test_a_phone_that_goes_dark_ends_its_call_and_comes_back():
    net = voice_net()
    a, b = net["phone1"], net["phone2"]
    a.dial(b)
    net.run(5)
    net.faults.unplug("phone2", "sw1")
    assert b.calls[-1].ended == "the network went away" and b.state == "no power"
    net.run(40)
    assert a.calls[-1].ended == "nothing was heard for too long" and a.state == "idle"
    net.faults.plug("phone2", "sw1")
    net.run(10)
    assert a.call(b, 1)
    a.dial(b)
    net.run(5)
    for phone in (a, b):  # both lose power, so nobody tells the server
        net.faults.unplug(phone.name, "sw1")
        net.faults.plug(phone.name, "sw1")
    net.run(1)
    assert net["pbx"].call_server.bridges
    net.run(100)
    assert not net["pbx"].call_server.bridges and not net["pbx"].call_server.endpoint.legs
    assert a.call(b, 1)


def test_phones_find_a_call_server_that_restarts():
    net = voice_net()
    net["pbx"].power_off()
    net.run(200)
    assert net["phone1"].state == "the call server did not answer"
    net["pbx"].power_on()
    net.run(100)
    assert net["phone1"].call("1002", 1)


def test_a_number_belongs_to_one_phone():
    net = voice_net()
    server = net["pbx"].call_server
    with pytest.raises(errors.ConfigurationError):
        server.add("1001")
    server.add("1005")  # for anyone who asks
    for port, name, number in ((5, "thief", "1001"), (6, "guest", "1005")):
        net["sw1"].voice(f"g0/{port}", 20)
        net.connect(f"sw1:g0/{port}", net.add(Phone(name, number=number, server="10.0.20.1")))
    net.connect("sw1:g0/7", net.add(Phone("nobody")))
    net["sw1"].voice("g0/7", 20)
    net.run(60)
    assert net["thief"].state == "the call server refused: forbidden"
    assert net["nobody"].state == "the call server has no number for this phone"
    assert net["guest"].call("1002", 1)
    assert net["phone1"].call("1005", 1)
    made = again(net)
    made.run(10)
    assert made["guest"].call("1002", 1) and made["phone2"].call("1001", 1)


def test_a_router_as_call_server():
    net = phones()
    net.converge()
    net.run(10)
    r1 = net["r1"]
    t = r1.terminal()
    t.execute("enable")
    assert "1003           10.3.20.102" in t.execute("show sip-ua status registrar")
    net["phone1"].dial("1003")
    net.run(4)
    assert "Total call-legs: 2" in t.execute("show call active voice compact")
    net["phone1"].hang_up()
    net.run(1)
    assert "Total call-legs: 0" in t.execute("show call active voice compact")
    # the spare phone gets a number of its own
    net.connect("sw2:g0/3", "spare")
    net.run(10)
    assert net["spare"].state == "the call server has no number for this phone"
    r1.configure(f"voice register dn 4\n number 1004\nvoice register pool 4\n id mac {net['spare'].lan.mac.cisco}\n"
                 " number 1 dn 4")
    net.run(30)
    assert net["spare"].call("1001", 1)
    assert "1004, REGISTERED" in t.execute("show voice register pool 4")
    for bad in ("voice register dn 5\n number 1001", "voice register dn 5\n number abc",
                f"voice register pool 5\n id mac {net['spare'].lan.mac.cisco}",
                "voice register global\n max-dn 4\n voice register dn 6"):
        with pytest.raises(errors.SpectreError):
            r1.configure(bad)
    r1.configure("voice service voip\n sip\n  no registrar server")
    net.run(150)
    assert net["phone1"].state == "the call server refused: method not allowed"


# --- priorities ------------------------------------------------------------
def busy_call(net):
    video = f"rtsp://{net['camera2']['eth0'].ip}/live"
    net["phone1"].dial("1003")
    net.run(5)
    net["pc1"].watch_camera(video, 5)
    net["phone1"].hang_up()
    net.run(1)
    return net["phone1"].calls[-1]


def test_voice_goes_first_only_once_the_switch_is_told_so():
    net = phones()
    net.converge()
    assert busy_call(net).heard.verdict == "unusable"
    net["sw2"].configure("mls qos\ninterface e0/1\n priority-queue out")
    assert busy_call(net).heard.verdict == "unusable"  # nobody believes the phone's markings yet
    net["sw2"].configure("interface g0/1\n mls qos trust device cisco-phone\n mls qos trust cos")
    good = busy_call(net).heard
    assert good.verdict == "clear" and good.loss == 0 and good.delay < 0.003
    assert "trust state: trust cos" in cli(net["sw2"], "show mls qos interface g0/1")
    assert net["sw2"]["e0/1"].counters["output_drops"] > 0


def test_markings_are_wiped_trusted_or_mapped():
    net = Network()
    sw = net.add(Switch("sw1", 3))
    sw.configure("interface range g0/1 - 3\n spanning-tree portfast")
    for n in (1, 2):
        net.connect(f"sw1:g0/{n}", net.add(PC(f"p{n}", f"10.0.0.{n}/24")))
    net["p1"].ping("10.0.0.2")

    def arrives():
        with net.capture("p2") as cap:
            net["p1"].stack.send_udp(9, b"hi", to_ip("10.0.0.2"), 9, dscp=46)
            net.run(1)
        return IPv4.decode(Ethernet.decode(next(f.raw for f in cap.frames if f.protocol == "UDP")).payload).dscp

    assert arrives() == 46
    sw.configure("mls qos")
    assert arrives() == 0
    sw.configure("interface g0/1\n mls qos trust dscp")
    assert arrives() == 46
    frame = Ethernet(BROADCAST_MAC, Mac(1), ETH_IPV4, IPv4(to_ip("10.0.0.9"), to_ip("10.0.0.2"), 99, b"x").encode(), 1, 5)
    sw.configure("interface g0/1\n mls qos trust cos\nmls qos map cos-dscp 0 8 16 24 32 46 48 56")
    marked = sw.bridge.qos.classify(sw["g0/1"], frame)
    assert IPv4.decode(marked.payload).dscp == 46 and marked.priority == 5
    assert "46" in cli(sw, "show mls qos maps cos-dscp")


# --- DHCP snooping ---------------------------------------------------------
def guarded(kind=Switch, extra=""):
    """A good DHCP server on g0/1, a rogue one on g0/2, clients on g0/3 and g0/4."""
    net = Network()
    sw = net.add(kind("sw1", 6))
    sw.configure("interface range g0/1 - 6\n spanning-tree portfast\n"
                 "ip dhcp snooping\nip dhcp snooping vlan 1\ninterface g0/1\n ip dhcp snooping trust\n"
                 " ip arp inspection trust\n" + extra)
    good, rogue = net.add(PC("good", "10.0.0.1/24")), net.add(PC("rogue", "10.0.0.2/24"))
    good.serve_dhcp("10.0.0.0/24", "10.0.0.1", exclude=[("10.0.0.1", "10.0.0.99")])
    rogue.serve_dhcp("10.0.0.0/24", "10.0.0.2", exclude=[("10.0.0.1", "10.0.0.199")])
    net.connect("sw1:g0/2", rogue)
    net.connect("sw1:g0/1", good, latency=0.001)  # the rogue is always quicker
    return net


def add_client(net, name, port):
    pc = net.add(PC(name, ip="dhcp"))
    net.connect(f"sw1:g0/{port}", pc)
    net.run(10)
    return pc


def test_snooping_stops_a_rogue_dhcp_server():
    net = guarded(extra="no ip dhcp snooping\n")
    assert str(add_client(net, "a", 3)["eth0"].ip) == "10.0.0.200"  # without it, the rogue wins
    net = guarded()
    asked = []
    net.on("frame.received", lambda e: e.device == "rogue" and describe(e.raw)[0] == "DHCP" and asked.append(e))
    log = net["sw1"].terminal()
    a = add_client(net, "a", 3)
    assert str(a["eth0"].ip) == "10.0.0.100" and str(a.gateway) == "10.0.0.1"
    assert not asked  # requests go to trusted ports only
    with net.capture("a", only="DHCP") as cap:
        add_client(net, "b", 4)
    assert not cap.frames  # and answers only to whoever asked
    table = cli(net["sw1"], "show ip dhcp snooping binding")
    assert "10.0.0.100" in table and "GigabitEthernet0/4" in table and "Total number of bindings: 2" in table
    offer = DhcpMessage(2, 5, a["eth0"].mac, your_ip=to_ip("10.0.0.250"), server_id=to_ip("10.0.0.2"))
    net["rogue"].dhcp_server.socket.send(offer.encode(), to_ip("255.255.255.255"), 68, interface=net["rogue"]["eth0"])
    net.run(1)
    assert "UNTRUSTED_PORT: DHCP_SNOOPING drop message on untrusted port, message type: DHCPOFFER" in log.execute("")


def test_snooping_catches_forged_and_flooded_requests():
    net = guarded(extra="interface g0/3\n ip dhcp snooping limit rate 5\n"
                        "errdisable recovery cause dhcp-rate-limit\nerrdisable recovery interval 60\n")
    a = add_client(net, "a", 3)
    sw, log = net["sw1"], net["sw1"].terminal()
    socket = a.dhcp_socket()

    def ask(mac, kind=DISCOVER, **more):
        socket.send(DhcpMessage(kind, 7, mac, **more).encode(), to_ip("255.255.255.255"), 67, interface=a["eth0"])
        net.run(0.01)

    ask(Mac(2 << 40 | 77))
    assert "MATCH_MAC_FAIL" in log.execute("")
    b = add_client(net, "b", 4)
    sw.configure("no ip dhcp snooping verify mac-address")
    ask(b["eth0"].mac, 7, client_ip=b["eth0"].ip)  # releasing somebody else's address
    assert net["good"].dhcp_server.bindings[b["eth0"].ip].mac == b["eth0"].mac
    net.run(2)
    for _ in range(8):
        ask(a["eth0"].mac)
    assert sw["g0/3"].err_reason == "dhcp-rate-limit"
    text = log.execute("")
    assert "DHCP Snooping received 6 DHCP packets on interface Gi0/3" in text
    assert "dhcp-rate-limit error detected on Gi0/3, putting Gi0/3 in err-disable state" in text
    assert "dhcp-rate-limit" in cli(sw, "show interfaces status err-disabled")
    net.run(61)
    assert sw["g0/3"].is_up and "Attempting to recover from dhcp-rate-limit" in log.execute("")


def test_a_router_ignores_marked_requests_until_told():
    net = Network()
    sw = net.add(Switch("sw1", 3))
    sw.configure("interface range g0/1 - 3\n spanning-tree portfast\nip dhcp snooping\nip dhcp snooping vlan 1\n"
                 "interface g0/1\n ip dhcp snooping trust")
    r1 = net.add(Router("r1", {"g0/0": "10.0.0.1/24"}))
    r1.configure("ip dhcp pool P\n network 10.0.0.0 255.255.255.0")
    net.connect("sw1:g0/1", "r1")
    a = net.add(PC("a", ip="dhcp"))
    net.connect("sw1:g0/2", a)
    with net.capture("r1", only="DHCP") as cap:
        net.run(30)
    assert a["eth0"].ip is None
    packet = Ethernet.decode(cap.frames[0].raw).payload
    assert DhcpMessage.decode(IPv4.decode(packet).payload[8:]).agent[:8] == bytes.fromhex("0106000400010001")
    sw.configure("no ip dhcp snooping information option")
    net.run(120)
    assert a["eth0"].ip
    sw.configure("ip dhcp snooping information option")
    r1.configure("ip dhcp relay information trust-all")
    b = net.add(PC("b", ip="dhcp"))
    net.connect("sw1:g0/3", b)
    with net.capture("b", only="DHCP") as cap:
        net.run(10)
    assert b["eth0"].ip
    assert not any(DhcpMessage.decode(IPv4.decode(Ethernet.decode(f.raw).payload).payload[8:]).agent for f in cap.frames)
    assert "trust-all" in r1.running_config


def test_a_layer_3_switch_can_snoop_on_its_own_dhcp_server():
    net = Network()
    core = net.add(Layer3Switch("core", 4))
    core.configure("ip routing\nip dhcp snooping\nip dhcp snooping vlan 1\nip arp inspection vlan 1\n"
                   "interface vlan 1\n ip address 10.0.0.1 255.255.255.0\n no shutdown\n"
                   "ip dhcp pool P\n network 10.0.0.0 255.255.255.0\n default-router 10.0.0.1\n"
                   "interface range g0/1 - 4\n spanning-tree portfast")
    for n in (1, 2):
        net.connect(core, net.add(PC(f"p{n}", ip="dhcp")))
    net.run(20)
    assert len(core.bridge.snooping.bindings()) == 2
    assert net["p1"].ping(net["p2"]["eth0"].ip, count=2).received == 2
    assert net["p1"].ping("10.0.0.1", count=2).received == 2


# --- ARP inspection and source guard ---------------------------------------
def forge(net, who, ip, as_mac=None):
    """Claim somebody else's address in an ARP reply to everyone."""
    port = net[who]["eth0"]
    port.send(BROADCAST_MAC, ETH_ARP, Arp(ARP_REPLY, as_mac or port.mac, to_ip(ip), BROADCAST_MAC, to_ip(ip)).encode())
    net.run(0.1)


def test_arp_inspection_stops_a_man_in_the_middle():
    for watching in (False, True):
        net = guarded(extra="ip arp inspection vlan 1\n" if watching else "")
        a, b = add_client(net, "a", 3), add_client(net, "b", 4)
        assert a.ping(b["eth0"].ip, count=2).received == 2
        assert a.ping("10.0.0.1", count=2).received == 2
        log = net["sw1"].terminal()
        forge(net, "b", "10.0.0.1")
        learned = a.stack.arp_table[a["eth0"], to_ip("10.0.0.1")].mac
        assert (learned == b["eth0"].mac) is not watching
        if watching:
            assert "%SW_DAI-4-DHCP_SNOOPING_DENY: 1 Invalid ARPs (Res) on Gi0/4, vlan 1." in log.execute("")
            assert net["rogue"].ping("10.0.0.1", count=1).received == 0  # its fixed address is not in the table


def test_fixed_addresses_need_an_arp_list_or_a_binding():
    net = guarded(extra="ip arp inspection vlan 1\n")
    add_client(net, "a", 3)
    sw, rogue = net["sw1"], net["rogue"]
    mac = rogue["eth0"].mac.cisco
    sw.configure(f"arp access-list FIXED\n permit ip host 10.0.0.2 mac host {mac}\n"
                 "ip arp inspection filter FIXED vlan 1")
    assert rogue.ping("10.0.0.1", count=1).received == 1
    log = sw.terminal()
    sw.configure(f"arp access-list FIXED\n no permit ip host 10.0.0.2 mac host {mac}\n deny ip any mac any")
    forge(net, "rogue", "10.0.0.2")
    assert "%SW_DAI-4-ACL_DENY" in log.execute("")
    sw.configure("no ip arp inspection filter FIXED vlan 1\nno arp access-list FIXED\n"
                 f"ip source binding {mac} vlan 1 10.0.0.2 interface g0/2")
    forge(net, "rogue", "10.0.0.2")
    assert not log.execute("")
    assert "static" in cli(sw, "show ip source binding") and "Vlan    Forwarded" in cli(sw, "show ip arp inspection")


def test_too_much_arp_shuts_the_port():
    net = guarded(extra="ip arp inspection vlan 1\n")
    add_client(net, "a", 3)
    for _ in range(20):
        net["a"].stack.announce(net["a"]["eth0"])
    net.run(0.5)
    assert net["sw1"]["g0/3"].err_reason == "arp-inspection"
    net = guarded(extra="ip arp inspection vlan 1\ninterface g0/3\n ip arp inspection limit none\n")
    add_client(net, "a", 3)
    for _ in range(20):
        net["a"].stack.announce(net["a"]["eth0"])
    net.run(0.5)
    assert net["sw1"]["g0/3"].is_up


def test_source_guard_drops_borrowed_addresses():
    net = guarded(extra="interface range g0/3 - 4\n ip verify source\n")
    a = add_client(net, "a", 3)
    assert a.ping("10.0.0.1", count=2).received == 2
    a.set_ip("eth0", "10.0.0.77/24")
    assert a.ping("10.0.0.1", count=1).received == 0
    assert "deny-all" in cli(net["sw1"], "show ip verify source")  # it gave its lease back
    a.set_ip("eth0", "dhcp")
    net.run(5)
    assert a.ping("10.0.0.1", count=2).received == 2
    assert "Gi0/3      ip           active       10.0.0.100" in cli(net["sw1"], "show ip verify source")


# --- storm control, mirroring, protected ports -----------------------------
def flood(net, who, count, over=1.0):
    port = net[who]["eth0"]
    for n in range(count):
        net.clock.after(n * over / count, port.send, BROADCAST_MAC, 0x9000, b"storm")


def three(extra="", **switch):
    net = Network()
    net.add(Switch("sw1", 4, **switch)).configure("interface range g0/1 - 4\n spanning-tree portfast\n" + extra)
    for n in (1, 2, 3):
        net.connect(f"sw1:g0/{n}", net.add(PC(f"p{n}", f"10.0.0.{n}/24")))
    net.run(0.5)
    net["p1"].ping("10.0.0.2")
    net.run(1 - net.now % 1)
    return net


def test_storm_control_holds_back_only_the_storm():
    net = three("interface g0/1\n storm-control broadcast level pps 100 50\n")
    log = net["sw1"].terminal()
    with net.capture("p2", only="ETH") as cap:
        flood(net, "p1", 1000, 0.9)
        net.run(0.95)
    assert len(cap) == 100
    assert "%STORM_CONTROL-3-FILTERED: A Broadcast storm detected on Gi0/1." in log.execute("")
    assert "Blocking" in cli(net["sw1"], "show storm-control")
    assert net["p1"].ping("10.0.0.2", count=1).received == 1  # unicast is not part of it
    net.run(2)
    assert "Forwarding" in cli(net["sw1"], "show storm-control")
    with net.capture("p2", only="ETH") as cap:
        flood(net, "p1", 1, 0.1)
        net.run(0.5)
    assert len(cap) == 1


def test_storm_control_can_shut_the_port_or_just_tell():
    net = three("interface g0/1\n storm-control broadcast level 0.01\n storm-control action shutdown\n")
    flood(net, "p1", 1000)
    net.run(1)
    assert net["sw1"]["g0/1"].err_reason == "storm-control"
    net["sw1"].configure("errdisable recovery cause all")
    net.run(301)
    assert net["sw1"]["g0/1"].is_up
    net = three("interface g0/1\n storm-control broadcast level pps 10\n storm-control action trap\n")
    seen = []
    net.on("storm.detected", seen.append)
    with net.capture("p2", only="ETH") as cap:
        flood(net, "p1", 100, 0.5)
        net.run(0.9)
    assert len(seen) == 1 and len(cap) == 100
    with pytest.raises(errors.ConfigurationError):
        net["sw1"].configure("interface g0/1\n storm-control broadcast level 10 20")


def test_mirroring_copies_one_port_to_another():
    net = three()
    with net.capture("p3", only="ICMP") as cap:
        net["p1"].ping("10.0.0.2", count=1)
    assert not cap.frames
    net["sw1"].configure("monitor session 1 source interface g0/1\nmonitor session 1 destination interface g0/3")
    with net.capture("p3", only="ICMP") as cap:
        assert net["p1"].ping("10.0.0.2", count=2).received == 2
    assert len(cap) == 4
    assert net["p3"].ping("10.0.0.1", count=1).received == 0  # the destination port only listens
    assert "monitoring" in cli(net["sw1"], "show interfaces status")
    with pytest.raises(errors.ConfigurationError):
        net["sw1"].configure("monitor session 2 source interface g0/3")
    with pytest.raises(errors.ConfigurationError):
        net["sw1"].configure("monitor session 2 destination interface g0/1")
    net["sw1"].configure("no monitor session 1")
    net.run(1)
    assert net["p3"].ping("10.0.0.1", count=1).received == 1


def test_mirroring_a_direction_a_vlan_and_the_tags():
    net = voice_net()
    probe = net.add(PC("probe"))
    net.connect("sw1:g0/7", probe)
    sw = net["sw1"]
    sw.configure("monitor session 3 source interface g0/1 rx\nmonitor session 3 destination interface g0/7")
    with net.capture("probe", only="RTP") as cap:
        net["phone1"].call("1002", 1)
    assert 45 < len(cap) < 60 and all(Ethernet.decode(f.raw).vlan is None for f in cap.frames)
    sw.configure("monitor session 3 destination interface g0/7 encapsulation replicate")
    with net.capture("probe") as cap:
        net["phone1"].call("1002", 1)
        net.run(60)
    assert {Ethernet.decode(f.raw).vlan for f in cap.frames if f.protocol == "RTP"} == {20}
    assert any(f.protocol == "CDP" for f in cap.frames)
    sw.configure("no monitor session 3\nmonitor session 4 source vlan 20 rx\n"
                 "monitor session 4 destination interface g0/7")
    with net.capture("probe", only="RTP") as cap:
        net["phone1"].call("1002", 1)
    assert 90 < len(cap) < 120
    again(net)


def test_protected_ports_do_not_talk_to_each_other():
    net = three("interface range g0/1 - 2\n switchport protected\n")
    assert net["p1"].ping("10.0.0.2", count=1).received == 0
    assert net["p1"].ping("10.0.0.3", count=1).received == 1
    assert "Protected: true" in cli(net["sw1"], "show interfaces g0/1 switchport")


def test_port_security_counts_a_phone_and_its_pc():
    net = voice_net()
    net["sw1"].access("g0/1", 10)
    net.connect("phone1:pc", net.add(PC("pc1", "10.0.10.1/24")))
    net["sw1"].port_security("g0/1", maximum=2, sticky=True)
    net["pc1"].stack.announce(net["pc1"]["eth0"])
    net.run(70)
    assert net["phone1"].call("1002", 1)
    assert "vlan voice" in net["sw1"].running_config
    text = cli(net["sw1"], "show port-security address")
    assert "20     " in text and "10     " in text
    made = again(net)
    made.run(10)
    assert made["phone1"].call("1002", 1)
    net["sw1"].configure("interface g0/2\n switchport port-security")
    net.connect("phone2:pc", net.add(PC("pc2", "10.0.10.2/24")))
    net.run(61)
    net["pc2"].stack.announce(net["pc2"]["eth0"])
    net.run(1)
    assert net["sw1"]["g0/2"].err_disabled  # room for one, and there are two


# --- queues, packets, saving and the prompt --------------------------------
def test_a_full_queue_drops_and_order_is_kept():
    net = Network()
    net.connect(net.add(PC("a", "10.0.0.1/24")), net.add(PC("b", "10.0.0.2/24")))
    net["a"].ping("10.0.0.2")
    got = []
    net["b"].stack.udp_open(9, lambda data, *_: got.append(int(data)))
    for n in range(700):
        net["a"].stack.send_udp(9, b"%d" % n, to_ip("10.0.0.2"), 9)
    net.run()
    assert got == list(range(501)) and net["a"]["eth0"].counters["output_drops"] == 199


def test_new_packet_fields_survive_the_wire():
    frame = Ethernet(Mac(2), Mac(1), ETH_IPV4, IPv4(to_ip("1.1.1.1"), to_ip("2.2.2.2"), 1, b"hello", dscp=46).encode(), 20, 5)
    back = Ethernet.decode(frame.encode())
    assert (back.vlan, back.priority, IPv4.decode(back.payload).dscp) == (20, 5, 46)
    for protocol, decode in (("CDP", lambda b: decode_cdp(b, len(b))), ("LLDP", decode_lldp)):
        for more in ({}, {"voice_vlan": 4000}, {"watts": 6.3}, {"voice_vlan": 1, "watts": 12.9, "vlan": 7}):
            info = Introduction(protocol, "phone1", "eth0", capabilities=("host", "phone"), **more)
            made = decode(info.encode())
            assert (made.voice_vlan, made.watts, made.vlan) == tuple(more.get(k) for k in ("voice_vlan", "watts", "vlan"))
            assert made.capabilities == ("host", "phone")
    message = DhcpMessage(DISCOVER, 1, Mac(1), tftp=(to_ip("10.0.0.1"),), agent=b"\1\2ab")
    assert DhcpMessage.decode(message.encode()) == message


def test_sip_reads_what_it_writes_and_survives_rubbish():
    headers = (("Via", "SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK1"), ("From", "<sip:1@a>;tag=x"), ("To", "<sip:2@a>"),
               ("Call-ID", "abc"), ("CSeq", "1 INVITE"))
    message = SipMessage("INVITE sip:2@a SIP/2.0", headers, make_sdp(to_ip("10.0.0.1"), 16384))
    assert SipMessage.decode(message.encode()) == message
    assert read_sdp(message.body) == (to_ip("10.0.0.1"), 16384)
    assert (message.method, message.status, message.parameter("Via", "branch")) == ("INVITE", 0, "z9hG4bK1")
    assert Rtp.decode(Rtp(0, 1, 2, 3, b"x").encode()) == Rtp(0, 1, 2, 3, b"x")
    rng, raw = random.Random(4), message.encode()
    for _ in range(3000):
        bad = bytearray(raw[:rng.randrange(len(raw) + 1)])
        for _ in range(rng.randrange(4)):
            if bad:
                bad[rng.randrange(len(bad))] = rng.randrange(256)
        try:
            made = SipMessage.decode(bytes(bad))
            made.sequence, made.status, made.method, made.reason, read_sdp(made.body)
        except errors.PacketError:
            pass


def test_phones_and_servers_shrug_off_rubbish():
    net = voice_net()
    pc = net.add(PC("pc", "10.0.20.99/24"))
    net.connect("sw1:g0/7", pc)
    net["sw1"].access("g0/7", 20)
    net.run(1)
    rng = random.Random(1)
    socket = pc.stack.udp_open(0, lambda *_: None)
    good = [b"INVITE sip:1001@x SIP/2.0", b"BYE sip:1 SIP/2.0", b"SIP/2.0 200 OK", b"REGISTER sip:x SIP/2.0", b"\0\1x\0octet\0",
            b"\0\3\0\1zz", b"SIP/2.0 180 Ringing", b"NOTIFY sip:x SIP/2.0", b"CANCEL sip:x SIP/2.0", b"ACK sip:x SIP/2.0"]
    rest = b"\r\nVia: x\r\nFrom: <sip:1002@x>\r\nTo: <sip:1001@x>\r\nCall-ID: %d\r\nCSeq: 1 INVITE\r\n\r\n"
    for n in range(200):
        data = rng.choice(good) + (rest % rng.randrange(3) if rng.random() < 0.8 else b"")
        socket.send(data, rng.choice([to_ip("10.0.20.1"), net["phone1"].lan.ip]), rng.choice([5060, 5060, 69]))
        net.run(0.05)
    net.run(60)
    assert net["phone1"].call("1002", 1)


SETTINGS = """ip dhcp snooping
ip dhcp snooping vlan 1-3,20
no ip dhcp snooping information option
no ip dhcp snooping verify mac-address
ip arp inspection vlan 1,20
ip arp inspection filter LIST vlan 20
errdisable recovery cause bpduguard
errdisable recovery cause storm-control
errdisable recovery interval 45
mls qos
mls qos map cos-dscp 0 8 16 24 32 46 48 56
arp access-list LIST
permit ip host 10.0.0.1 mac host 0200.0000.0001
deny ip any mac any
interface g0/1
switchport voice vlan 20
switchport protected
ip dhcp snooping limit rate 10
ip arp inspection limit rate 100
ip verify source
storm-control broadcast level 5.5 2
storm-control multicast level pps 100
storm-control action shutdown
mls qos trust cos
mls qos trust device cisco-phone
priority-queue out
power inline static max 15000
interface g0/2
ip dhcp snooping trust
ip arp inspection trust
switchport voice vlan 20
no spanning-tree portfast
power inline never
interface g0/3
ip arp inspection limit none
power inline auto max 7000
ip source binding 0200.0000.0001 vlan 1 10.0.0.1 interface g0/4
monitor session 1 source interface g0/1 both
monitor session 1 source interface g0/2 rx
monitor session 1 destination interface g0/5 encapsulation replicate
monitor session 2 source vlan 20 tx
monitor session 2 destination interface g0/6"""


def test_every_new_setting_is_written_down_and_read_back():
    net = Network()
    sw = net.add(Switch("sw1", 8, poe=60))
    sw.configure(SETTINGS)
    config = sw.running_config
    lines = [line.strip().replace("GigabitEthernet", "g") for line in config.splitlines()]
    missing = [line for line in SETTINGS.splitlines() if line not in lines]
    assert not missing
    assert again(net)["sw1"].running_config == config
    undo = [f"no {line}" for line in SETTINGS.splitlines() if line.startswith(("monitor session", "ip source"))]
    sw.configure("\n".join(["no monitor session 1", "no monitor session 2", undo[0]]))
    assert "monitor" not in sw.running_config and "source binding" not in sw.running_config


def test_every_show_command_works_on_a_busy_and_an_empty_switch():
    busy = phones()
    busy.converge()
    empty = Network()
    empty.add(Switch("sw1"))
    empty.add(Router("r1"))
    for net in (busy, empty):
        for name in ("sw1", "r1"):
            t = net[name].terminal()
            t.execute("enable")
            for command in t._tables["exec"]:
                line = command.pattern.replace("<iface>", "g0/1" if name == "sw1" else "g0/0")
                if not line.startswith("show") or "<" in line:
                    continue
                out = t.execute(line)
                assert "Invalid input" not in out and "Incomplete" not in out, line


def test_the_phones_lab_from_its_prompt():
    net = phones()
    net.converge()
    shell = Shell(net)
    assert "phone3 heard: clear" in shell.execute("call phone1 1003 2")
    assert "Phone: talking with 1002" in shell.execute("dial phone1 phone2")
    assert "phone2 heard: clear" in shell.execute("hangup phone1")
    assert shell.execute("hangup phone1") == "phone1 is not in a call."
    assert shell.execute("call pc1 1002") == "pc1 is not a phone"
    assert "none is coming" in shell.execute("power spare on")
    assert "(Reception)" in shell.execute("look phone1")
    assert "10.3.10.1 " not in cli(net["sw1"], "show ip dhcp snooping binding")
    assert net["pc1"].gateway == to_ip("10.3.10.1")
    made = again(net)
    made.converge()
    assert made["phone3"].call("1001", 2)
