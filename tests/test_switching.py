"""Port security, EtherChannel and rapid spanning tree."""
import pytest

from spectrenet import PC, Layer3Switch, Network, Switch, errors
from spectrenet.capture import describe
from spectrenet.packets import Ethernet
from spectrenet.packets.lacp import ACTIVE, AGGREGATE, SLOW_MAC, LacpInfo, Lacpdu
from spectrenet.packets.stp import IEEE_MAC, Bpdu

FAST_EDGE = "interface range g0/5 - 8\n spanning-tree portfast"


def cli(device, *lines):
    t = device.terminal()
    t.execute("enable")
    return "\n".join(t.execute(line) for line in lines)


def seconds_until(net, done, limit=60.0, step=0.01):
    start = net.now
    while not done():
        net.run(step)
        assert net.now - start < limit, "it never happened"
    return net.now - start


def states(net, name, vlan=1):
    return {e.port.short: (e.role, e.state) for e in net[name].bridge.stp.instances[vlan].ports.values()}


def looped(net):
    """Follow forwarding cables between switches; True when they form a loop."""
    for vlan in {v for d in net.devices.values() if isinstance(d, Switch) for v in d.bridge.stp.instances}:
        parent = {}

        def find(x):
            while parent.setdefault(x, x) != x:
                x = parent[x]
            return x

        for c in net.links:
            ends = [c.a, c.b]
            if not all(isinstance(p.device, Switch) and p.is_up for p in ends):
                continue
            logical = [p.member.channel if p.member and p.member.state == "bundled" else p for p in ends]
            if not all(p.device.bridge.stp.forwarding(p, vlan) for p in logical):
                continue
            if logical[0] is not ends[0] and ends[0] is not logical[0].bundled[0].port:
                continue  # count a bundle once
            a, b = (find(p.device.name) for p in ends)
            if a == b:
                return True
            parent[a] = b
    return False


# --- port security ---------------------------------------------------------
def secure_lab(**options):
    """Two PCs behind an unmanaged-style switch, all through one secured port."""
    net = Network()
    net.add(Switch("sw")).configure(FAST_EDGE)
    net.add(Switch("mini")).configure("interface range g0/1 - 8\n spanning-tree portfast\nno spanning-tree vlan 1")
    net.add(PC("good", "10.0.0.1/24", ipv6=False))
    net.add(PC("bad", "10.0.0.2/24", ipv6=False))
    net.add(PC("srv", "10.0.0.9/24", ipv6=False))
    net.connect("good", "mini:g0/1")
    net.connect("bad", "mini:g0/2")
    net.run(0.1)  # both PCs announce themselves when plugged in; let that pass before joining the switches
    net.connect("mini:g0/8", "sw:g0/5")
    net.connect("srv", "sw:g0/6")
    net["sw"].port_security("g0/5", **options)
    net.run(1)
    return net


def test_violation_shuts_the_port_and_can_be_reset():
    net = secure_lab()
    sw = net["sw"]
    log = sw.terminal()
    assert net["good"].ping("10.0.0.9").loss == 0
    assert net["bad"].ping("10.0.0.9", count=1).loss == 1
    assert sw["g0/5"].err_disabled and not net["good"].ping("10.0.0.9", count=1)
    out = log.execute("")
    assert "PSECURE_VIOLATION" in out and "psecure-violation error detected on Gi0/5" in out
    assert "Secure-shutdown" in cli(sw, "show port-security interface g0/5")
    sw.configure("interface g0/5\n shutdown\n no shutdown")
    net.run(1)
    assert net["good"].ping("10.0.0.9").loss == 0


@pytest.mark.parametrize("mode, counted", [("restrict", True), ("protect", False)])
def test_gentler_violation_modes_keep_the_port_up(mode, counted):
    net = secure_lab(violation=mode)
    assert net["good"].ping("10.0.0.9").loss == 0
    assert net["bad"].ping("10.0.0.9").loss == 1
    assert net["good"].ping("10.0.0.9").loss == 0
    assert bool(net["sw"]["g0/5"].security.violations) is counted


def test_maximum_static_and_sticky_addresses():
    net = secure_lab(maximum=2, sticky=True)
    assert net["good"].ping("10.0.0.9").loss == net["bad"].ping("10.0.0.9").loss == 0
    sw = net["sw"]
    mac = net["bad"]["eth0"].mac.cisco
    assert f"switchport port-security mac-address sticky {mac}" in sw.running_config
    assert "SecureSticky" in cli(sw, "show port-security address") and "STATIC" in cli(sw, "show mac address-table")
    net.faults.unplug("mini", "sw")
    net.faults.clear()
    assert len(sw["g0/5"].security.addresses) == 2  # sticky ones survive losing the cable
    with pytest.raises(errors.ConfigurationError, match="maximum limit"):
        sw["g0/5"].security.allow("0200.0000.0001")
    with pytest.raises(errors.ConfigurationError, match="less than"):
        sw["g0/5"].security.set_maximum(1)

    net = secure_lab(violation="restrict", allow=["0200.0000.0001"])
    assert net["good"].ping("10.0.0.9", count=1).loss == 1  # the only place is taken


def test_dynamic_addresses_age_and_leave_with_the_cable():
    net = secure_lab(violation="restrict")
    security = net["sw"]["g0/5"].security
    security.aging_minutes = 2
    net["good"].ping("10.0.0.9")
    assert net["bad"].ping("10.0.0.9", count=1).loss == 1
    net.run(121)
    assert net["bad"].ping("10.0.0.9", count=1).loss == 0
    net.faults.unplug("mini", "sw")
    assert not security.addresses


def test_a_secured_device_cannot_move_to_another_secured_port():
    net = secure_lab(sticky=True)
    net["good"].ping("10.0.0.9")
    net["sw"].port_security("g0/7")
    net.disconnect(net.link("good", "mini"))
    net.connect("good", "sw:g0/7")
    net.run(1)
    assert net["sw"]["g0/7"].err_disabled


def test_port_security_is_refused_where_it_makes_no_sense():
    sw = Switch("s")
    sw.trunk("g0/1")
    with pytest.raises(errors.ConfigurationError, match="trunk"):
        sw.port_security("g0/1")
    sw.port_security("g0/2")
    with pytest.raises(errors.ConfigurationError, match="port security"):
        sw.trunk("g0/2")
    with pytest.raises(errors.ConfigurationError, match="port security"):
        sw.channel(["g0/2"])
    with pytest.raises(errors.ConfigurationError, match="multicast"):
        sw.port_security("g0/3", allow=["0100.0000.0001"])


# --- EtherChannel ----------------------------------------------------------
def bundle(left="active", right="active", cables=2, kind=Switch, connect=True):
    net = Network()
    for n, (name, mode) in enumerate((("s1", left), ("s2", right)), 1):
        sw = net.add(kind(name, 12))
        sw.configure("interface range g0/11 - 12\n spanning-tree portfast")
        if mode:
            sw.channel([f"g0/{i}" for i in range(1, cables + 1)], 1, mode)
        net.add(PC(f"p{n}", f"10.0.0.{n}/24"))
        net.connect(f"p{n}", f"{name}:g0/12")
    if connect:
        for i in range(1, cables + 1):
            net.connect(f"s1:g0/{i}", f"s2:g0/{i}")
    return net


def members(net, name="s1", number=1):
    return [m.state for m in net[name][f"po{number}"].members]


@pytest.mark.parametrize("left, right, works", [
    ("active", "active", True), ("active", "passive", True), ("on", "on", True), ("passive", "passive", False)])
def test_channel_modes(left, right, works):
    net = bundle(left, right)
    net.converge()
    assert members(net) == members(net, "s2") == (["bundled"] * 2 if works else ["standalone"] * 2)
    assert net["p1"].ping("10.0.0.2").loss == 0 and not looped(net)
    if works:
        assert states(net, "s1")["Po1"][1] == states(net, "s2")["Po1"][1] == "forwarding"
        assert "Gi0/1" not in states(net, "s1")


def test_losing_one_cable_of_a_bundle_goes_unnoticed():
    net = bundle()
    net.converge()
    changes = []
    net.on("stp.state", changes.append)
    assert net["s1"]["po1"].bandwidth == 2_000_000_000
    for cable in ("g0/1", "g0/2"):
        net.faults.unplug(f"s1:{cable}", f"s2:{cable}")
        assert net["p1"].ping("10.0.0.2").loss == 0 and not changes
        net.faults.clear()
        net.run(5)
        assert members(net) == ["bundled"] * 2
    net.faults.unplug("s1:g0/1", "s2:g0/1")
    net.faults.unplug("s1:g0/2", "s2:g0/2")
    assert not net["s1"]["po1"].is_up and not net["p1"].ping("10.0.0.2", count=1)


def test_bundle_shares_conversations_between_cables():
    net = bundle()
    net["s1"].configure("port-channel load-balance src-dst-mac")
    for n in range(3, 9):
        net.add(PC(f"p{n}", f"10.0.0.{n}/24"))
        net.connect(f"p{n}", f"s1:g0/{n}")
    net.converge()
    used = set()
    net.on("frame.sent", lambda e: used.add(e.interface) if e.device == "s1" and "ICMP" in describe(e.raw)[0] else None)
    for n in range(3, 9):
        assert net[f"p{n}"].ping("10.0.0.2", count=2).loss == 0
    assert {"GigabitEthernet0/1", "GigabitEthernet0/2"} <= used


def test_mismatched_ports_are_suspended_until_fixed():
    net = bundle()
    net.converge()
    log = net["s1"].terminal()
    net["s1"].configure("interface g0/2\n switchport access vlan 20")
    assert members(net) == ["bundled", "suspended"]
    assert "Gi0/2 is not compatible with Po1 and will be suspended (access vlan mismatch)" in log.execute("")
    net.run(5)
    assert members(net, "s2") == ["bundled", "waiting"] and net["p1"].ping("10.0.0.2").loss == 0
    net["s1"].configure("interface g0/2\n switchport access vlan 1")
    net.run(5)
    assert members(net) == members(net, "s2") == ["bundled"] * 2


def test_settings_on_the_channel_reach_its_cables():
    net = bundle()
    for name in ("s1", "s2"):
        net[name].configure("vlan 10\ninterface port-channel 1\n switchport mode trunk\n"
                            "interface g0/12\n switchport access vlan 10")
    net.converge()
    assert net["s1"]["g0/1"].mode == "trunk" and members(net) == ["bundled"] * 2
    assert net["p1"].ping("10.0.0.2").loss == 0
    assert "Po1" in cli(net["s1"], "show interfaces trunk")


def test_only_eight_cables_are_used_and_a_spare_steps_in():
    net = bundle(cables=9)
    net.converge()
    assert sorted(members(net)) == ["bundled"] * 8 + ["standby"]
    assert members(net, "s2") == members(net)
    net.faults.unplug("s1:g0/1", "s2:g0/1")
    net.run(5)
    assert members(net) == ["down"] + ["bundled"] * 8


def test_cables_to_two_neighbours_do_not_bundle():
    net = bundle(connect=False)
    net.add(Switch("s3")).channel(["g0/1", "g0/2"])
    net.connect("s1:g0/1", "s2:g0/1")
    net.connect("s1:g0/2", "s3:g0/1")
    net.converge()
    assert sorted(members(net)) == ["bundled", "suspended"]


def test_on_mode_against_ordinary_ports_is_caught():
    net = bundle("on", None)
    log = net["s1"].terminal()
    net["s2"].configure("spanning-tree vlan 1 root primary")
    net.converge()
    assert net["s1"]["po1"].err_disabled and "channel-misconfig" in log.execute("")
    net["s2"].channel(["g0/1", "g0/2"], mode="on")
    net["s1"].configure("interface port-channel 1\n shutdown\n no shutdown")
    net.converge()
    assert net["p1"].ping("10.0.0.2").loss == 0


def test_a_silent_neighbour_is_forgotten():
    net = bundle()
    net.converge()
    for port in ("g0/1", "g0/2"):
        net["s2"].bridge.channels.leave(net["s2"][port])
    net.run(100)
    assert members(net) == ["standalone"] * 2 and not looped(net)
    net.converge()
    assert net["p1"].ping("10.0.0.2").loss == 0


def test_routed_channel():
    net = bundle(connect=False, kind=Layer3Switch, left=None, right=None)
    for n in (1, 2):
        net[f"s{n}"].configure(f"interface range g0/1 - 2\n no switchport\n channel-group 5 mode active\n"
                               f"interface port-channel 5\n ip address 10.9.0.{n} 255.255.255.0")
        net.connect(f"s1:g0/{n}", f"s2:g0/{n}")
    net.converge()
    assert "Po5(RU)" in cli(net["s1"], "show etherchannel summary")
    net["s1"].ping("10.9.0.2")
    assert net["s1"].ping("10.9.0.2").loss == 0
    net.faults.unplug("s1:g0/1", "s2:g0/1")
    assert net["s1"].ping("10.9.0.2").loss == 0


def test_removing_a_channel_shuts_its_cables():
    net = bundle()
    net.converge()
    net["s1"].configure("no interface port-channel 1")
    assert "Port-channel1" not in net["s1"].interfaces and not net["s1"]["g0/1"].admin_up
    with pytest.raises(errors.InterfaceError):
        net["s2"].configure("interface g0/3\n channel-group 1 mode on")
    with pytest.raises(errors.InterfaceError, match="physical"):
        net.connect("s2:po1", "s1:g0/3")


# --- rapid spanning tree ---------------------------------------------------
def ring(*modes, cables=1):
    net = Network()
    names = [f"s{n}" for n in range(1, len(modes) + 1)]
    for n, (name, mode) in enumerate(zip(names, modes), 1):
        net.add(Switch(name)).configure(FAST_EDGE)
        net[name].spanning_tree(mode)
        net.add(PC(f"p{n}", f"10.0.0.{n}/24"))
        net.connect(f"p{n}", f"{name}:g0/8")
    for a, b in zip(names, names[1:] + names[:1]):
        for _ in range(cables):
            net.connect(a, b)
    return net


RAPID = "rapid-pvst"


def settled(net):
    return all(e.state == "forwarding" for d in net.devices.values() if isinstance(d, Switch)
               for i in d.bridge.stp.instances.values() for e in i.ports.values()
               if e.role in ("root", "designated"))


@pytest.mark.parametrize("size", [3, 4, 6])
def test_rapid_ring_starts_and_heals_in_under_a_second(size):
    net = ring(*[RAPID] * size)
    assert seconds_until(net, lambda: settled(net)) < 1
    net.run(10)
    assert not looped(net) and net["p1"].ping("10.0.0.3").loss == 0
    used = next(c for c in net.links if isinstance(c.a.device, Switch) and isinstance(c.b.device, Switch)
                and c.a.device.name == "s1")
    used.unplug()
    net.run(1)  # the switches further away have not heard about it at once
    assert settled(net)
    assert net["p1"].ping("10.0.0.3").loss == 0
    used.plug()
    for _ in range(300):  # never a loop, not even for a moment
        net.run(0.001)
        assert not looped(net)
    net.run(5)
    assert settled(net) and net["p1"].ping("10.0.0.3").loss == 0


@pytest.mark.parametrize("size", [3, 4])
def test_rapid_topology_changes_die_down(size):
    net = ring(*[RAPID] * size)
    net.run(20)
    changing = [
        i.changing for d in net.devices.values() if isinstance(d, Switch) for i in d.bridge.stp.instances.values()
    ]
    assert not any(changing)


def test_rapid_survives_losing_the_root():
    net = ring(*[RAPID] * 4)
    net.run(10)
    net.faults.power_off("s1")
    assert seconds_until(net, lambda: settled(net) and net["s3"].bridge.stp.instances[1].root[1]
                         == net["s2"].base_mac.value) < 2
    assert net["p2"].ping("10.0.0.4").loss == 0 and not looped(net)
    net.faults.clear()
    net.run(5)
    assert net["s1"].bridge.stp.instances[1].is_root and settled(net) and not looped(net)


def test_rapid_notices_a_silent_neighbour_in_six_seconds():
    net = ring(RAPID, RAPID, RAPID)
    net.run(10)
    net.faults.loss("s2", "s1", 1.0)  # the cable looks fine but carries nothing
    took = seconds_until(net, lambda: states(net, "s2")["Gi0/1"][0] != "root")
    assert 3.9 <= took <= 6.1
    net.run(1)
    assert net["p2"].ping("10.0.0.1").loss == 0


@pytest.mark.parametrize("modes", [(RAPID, "pvst", RAPID), ("pvst", RAPID, "pvst"), ("pvst", RAPID, RAPID)])
def test_rapid_works_beside_the_older_version(modes):
    net = ring(*modes)
    net.converge()
    assert not looped(net) and settled(net)
    for n in (2, 3):
        assert net["p1"].ping(f"10.0.0.{n}").loss == 0
    assert "Peer(STP)" in "".join(cli(net[s], "show spanning-tree") for s in ("s1", "s2", "s3"))
    for name in ("s1", "s2", "s3"):
        net[name].spanning_tree(RAPID)
    net.run(5)
    assert settled(net) and "Peer(STP)" not in cli(net["s1"], "show spanning-tree")


def test_rapid_backup_port_and_ordinary_hosts():
    net = Network()
    net.add(Switch("s1")).spanning_tree(RAPID)
    net.connect("s1:g0/1", "s1:g0/2")
    net.add(PC("p", "10.0.0.1/24"))
    net.connect("p", "s1:g0/3")
    net.run(1)
    assert states(net, "s1")["Gi0/2"] == ("backup", "blocking")
    assert states(net, "s1")["Gi0/3"][1] == "blocking"  # without PortFast a PC still waits 30 seconds
    net.converge()
    assert states(net, "s1")["Gi0/3"][1] == "forwarding" and "Back BLK" in cli(net["s1"], "show spanning-tree")


def test_rapid_with_bundles_and_vlans():
    net = Network()
    for name in ("s1", "s2", "s3"):
        net.add(Switch(name)).configure("vlan 10\nspanning-tree mode rapid-pvst\ninterface range g0/1 - 4\n"
                                        " switchport mode trunk\ninterface g0/8\n switchport access vlan 10\n"
                                        " spanning-tree portfast")
    net["s2"].configure("spanning-tree vlan 10 root primary")
    for sw, near, far in (("s1", 1, 2), ("s2", 1, 2), ("s3", 1, 2)):
        net[sw].channel(["g0/1", "g0/2"], near)
        net[sw].channel(["g0/3", "g0/4"], far)
    for a, b in (("s1", "s2"), ("s2", "s3"), ("s3", "s1")):
        net.connect(f"{a}:g0/3", f"{b}:g0/1")
        net.connect(f"{a}:g0/4", f"{b}:g0/2")
    for n in (1, 2, 3):
        net.add(PC(f"p{n}", f"10.0.0.{n}/24"))
        net.connect(f"p{n}", f"s{n}:g0/8")
    net.run(10)
    assert settled(net) and not looped(net)
    assert net["s1"].bridge.stp.instances[1].is_root and net["s2"].bridge.stp.instances[10].is_root
    assert all(net["p1"].ping(f"10.0.0.{n}").loss == 0 for n in (2, 3))
    assert states(net, "s1")["Po1"][1] and {len(states(net, s)) for s in ("s1", "s2", "s3")} == {2}


@pytest.mark.parametrize("seed", range(12))
def test_random_faults_never_leave_a_loop(seed):
    import random
    rng = random.Random(seed)
    net = Network(seed)
    names = [f"s{n}" for n in range(1, 6)]
    for name in names:
        net.add(Switch(name)).spanning_tree(rng.choice([RAPID, RAPID, RAPID, "pvst"]))
    for a, b in list(zip(names, names[1:])) + [("s1", "s5"), ("s1", "s3"), ("s2", "s5"), ("s2", "s1")]:
        net.connect(a, b)
    for _ in range(12):
        cable = rng.choice(net.links)
        cable.unplug() if cable.plugged else cable.plug()
        if rng.random() < 0.2:
            sw = net[rng.choice(names)]
            sw.power_off() if sw.powered else sw.power_on()
        for _ in range(20):
            net.run(rng.choice([0.0005, 0.01, 0.5]))
            assert not looped(net)
    net.faults.clear()
    net.run(120)
    assert not looped(net) and settled(net)
    assert len({net[n].bridge.stp.instances[1].root for n in names}) == 1


# --- frames, files and terminals -------------------------------------------
def test_new_frames_survive_the_wire():
    bpdu = Bpdu((32769, 5), 4, (32769, 9), 0x8001, 1, topology_change=True, rapid=True, role="root", agreement=True,
                learning=True, forwarding=True)
    for b in (bpdu, Bpdu((1, 5), 0, (1, 5), 0x8101, rapid=True, proposal=True, vlan=10)):
        raw = b.encode()
        assert Bpdu.decode(raw + bytes(20), len(raw)) == b
    pdu = Lacpdu(LacpInfo(32768, 77, 1, 32768, 3, ACTIVE | AGGREGATE), LacpInfo(1, 2, 3, 4, 5, 6))
    assert len(pdu.encode()) == 110 and Lacpdu.decode(pdu.encode()) == pdu
    frame = Ethernet(SLOW_MAC, net_mac := Network().add(PC("x"))["eth0"].mac, 0x8809, pdu.encode())
    assert describe(frame.encode())[0] == "LACP"
    raw = bpdu.encode()
    assert "RSTP" in describe(Ethernet(IEEE_MAC, net_mac, len(raw), raw).encode())[1]


def test_new_settings_round_trip_and_save(tmp_path):
    net = bundle(kind=Layer3Switch)
    net["s1"].configure("""spanning-tree mode rapid-pvst
        port-channel load-balance src-dst-ip
        lacp system-priority 100
        interface g0/2
         lacp port-priority 5
         switchport access vlan 7
        interface g0/5
         switchport port-security maximum 3
         switchport port-security violation restrict
         switchport port-security aging time 5
         switchport port-security aging type inactivity
         switchport port-security mac-address 0200.0000.0001
         switchport port-security mac-address sticky
         switchport port-security mac-address sticky 0200.0000.0002
         switchport port-security
        interface range g0/6 - 7
         no switchport
         channel-group 3 mode on
        interface port-channel 3
         ip address 10.3.0.1 255.255.255.0
         shutdown""")
    net.converge()
    again = Network.load(net.save(tmp_path / "lab.json"))
    assert again["s1"].running_config == net["s1"].running_config
    for line in ("spanning-tree mode rapid-pvst", " channel-group 1 mode active", " channel-group 3 mode on",
                 " switchport port-security mac-address sticky 0200.0000.0002", " lacp port-priority 5"):
        assert line in net["s1"].running_config.splitlines()
    again.converge()
    assert members(again) == members(net)


def test_new_show_commands():
    net = bundle()
    net["s1"].port_security("g0/12", sticky=True)
    net.converge()
    net["p1"].ping("10.0.0.2")
    t = net["s1"].terminal()
    t.execute("enable")
    assert "1      Po1(SU)       LACP        Gi0/1(P)  Gi0/2(P)" in t.execute("show etherchannel summary")
    assert net["s2"].base_mac.cisco in t.execute("show lacp neighbor")
    assert "Members in this channel: Gi0/1 Gi0/2" in t.execute("show interfaces port-channel 1")
    assert "Gi0/12" in t.execute("show port-security") and "Secure-up" in t.execute("sh port-sec int g0/12")
    for line in ("show etherchannel load-balance", "show lacp sys-id", "show spanning-tree summary", "show vlan",
                 "show interfaces status", "show interfaces", "show ip interface brief", "show port-security address",
                 "clear port-security sticky"):
        assert "%" not in t.execute(line)
    t.execute("configure terminal")
    t.execute("interface range g0/3 - 4")
    assert "Creating a port-channel" in t.execute("channel-group 2 mode active")
    assert "Command rejected" in t.execute("channel-group 1 mode on")
    assert "physical port" in t.run("interface po1\nswitchport port-security")


def test_campus_lab_shows_all_three():
    from spectrenet.__main__ import Shell
    from spectrenet.labs import campus
    net = campus()
    net.converge()
    assert not looped(net) and settled(net)
    assert net["pc1"].http_get("http://www.campus.lab/")[0] == 200
    assert "Po1(SU)" in cli(net["core1"], "show etherchannel summary")
    shell = Shell(net)
    shell.execute("unplug sw1 core1")
    shell.execute("wait 1")
    assert net["pc1"].ping("www.campus.lab").loss == 0
    shell.execute("fix")
    shell.execute("wait 5")
    shell.execute("disconnect pc1 sw1")
    assert shell.execute("connect laptop sw1:g0/3") == "Done."
    shell.execute("wait 5")
    assert net["sw1"]["g0/3"].err_disabled and net["laptop"]["eth0"].ip is None
    assert net["pc2"].ping("10.1.99.10").loss == 0
