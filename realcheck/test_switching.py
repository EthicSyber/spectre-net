"""Spanning tree, bundled cables and neighbour discovery against the Linux bridge, Open vSwitch and lldpd."""
import json
import re
import time

import pytest

from spectrenet import PC, Router, Switch
from spectrenet.rapid import RapidInstance
from live import sh


def cli(device, *lines):
    t = device.terminal()
    t.execute("enable")
    return "\n".join(t.execute(line) for line in lines)


def bridge(live, priority=0x8000, cards=2, stp=1):
    host = live.host("bridge")
    host.run(f"ip link add br0 type bridge stp_state {stp} priority {priority}; ip link set br0 up")
    return host


def state(host, card):
    return json.loads(host.run(f"bridge -j -d link show dev {card}"))[0]["state"]


@pytest.mark.parametrize("priority,root", [(0x1000, "theirs"), (0xF000, "ours")])
def test_spanning_tree_breaks_a_loop_with_the_linux_bridge(live, priority, root):
    """Two cables between our switch and a real one: both must agree on the root and block exactly one end."""
    sw = live.add(Switch("sw1", 4))
    host = bridge(live, priority)
    for n in (1, 2):
        live.wire(f"sw1:g0/{n}", host, f"eth{n}")
        host.run(f"ip link set eth{n} master br0")
    live.run(33)
    ours = cli(sw, "show spanning-tree vlan 1")
    root_port = int(host.run("cat /sys/class/net/br0/bridge/root_port"))
    assert (root_port == 0) == (root == "theirs"), ours
    assert ("This bridge is the root" in ours) == (root == "ours"), ours
    roles = [line.split()[1:3] for line in ours.splitlines() if re.match(r"(Gi|Et|Fa)", line)]
    real = [state(host, "eth1"), state(host, "eth2")]
    if root == "theirs":
        assert sorted(roles) == [["Altn", "BLK"], ["Root", "FWD"]], ours
        assert real == ["forwarding", "forwarding"], real
    else:
        assert roles == [["Desg", "FWD"], ["Desg", "FWD"]], ours
        assert real == ["forwarding", "blocking"], real


def ovs(host):
    """Open vSwitch, with its own program moving the packets instead of the kernel."""
    d = host.dir
    sh(f"ovsdb-tool create {d}/conf.db /usr/share/openvswitch/vswitch.ovsschema")
    host.start(f"ovsdb-server {d}/conf.db --remote=punix:{d}/db.sock --unixctl={d}/db.ctl")
    time.sleep(0.5)
    host.run(f"ovs-vsctl --db=unix:{d}/db.sock --no-wait init")
    # the kernel sees what comes in too, and must not answer ARP questions on its own next to Open vSwitch
    host.run("sysctl -qw net.ipv4.conf.all.arp_ignore=1")
    host.start(f"env OVS_RUNDIR={d} ovs-vswitchd unix:{d}/db.sock --unixctl={d}/sw.ctl")
    time.sleep(1)
    return lambda command: host.run(f"ovs-vsctl --db=unix:{d}/db.sock {command}"), \
        lambda command: host.run(f"ovs-appctl -t {d}/sw.ctl {command}")


@pytest.mark.needs("ovs-vswitchd")
@pytest.mark.parametrize("priority,root", [(4096, "theirs"), (61440, "ours")])
def test_rapid_spanning_tree_with_open_vswitch(live, monkeypatch, priority, root):
    agreed, hear = set(), RapidInstance.receive

    def receive(self, entry, bpdu):
        if bpdu.agreement:
            agreed.add(entry.port.name)
        hear(self, entry, bpdu)
    monkeypatch.setattr(RapidInstance, "receive", receive)
    sw = live.add(Switch("sw1", 4))
    sw.spanning_tree("rapid-pvst")
    host = live.host("ovs")
    vsctl, appctl = ovs(host)
    vsctl("add-br br0 -- set bridge br0 datapath_type=netdev rstp_enable=true "
          f"other_config:rstp-priority={priority}")
    for n in (1, 2):
        live.wire(f"sw1:g0/{n}", host, f"eth{n}")
    live.clock.now_ns = live.clock.wall
    vsctl("add-port br0 eth1 -- add-port br0 eth2")
    start = live.now

    def settled():
        out = cli(sw, "show spanning-tree vlan 1")
        roles = sorted(line.split()[1] + line.split()[2] for line in out.splitlines() if re.match(r"Gi", line))
        real = appctl("rstp/show br0")
        states = sorted(re.findall(r"^\s+eth\d\s+(\w+)\s+(\w+)", real, re.M))
        if root == "theirs":
            return roles == ["AltnBLK", "RootFWD"] and states == [("Designated", "Forwarding")] * 2
        return roles == ["DesgFWD"] * 2 and states == [("Alternate", "Discarding"), ("Root", "Forwarding")]
    ok = live.until(settled, 40)
    assert ok, cli(sw, "show spanning-tree vlan 1") + "\n" + appctl("rstp/show br0")
    # Quite often Open vSwitch 3.3 hears our proposals on its spare port and never answers them. Then
    # the timers have to do it, on our side as on any other switch that waits for an agreement.
    assert live.now - start < 12 or len(agreed) < 2, f"took {live.now - start:.1f} s"


@pytest.mark.needs("ovs-vswitchd")
@pytest.mark.parametrize("ours,theirs,up", [("active", "active", True), ("active", "passive", True),
                                            ("passive", "active", True), ("passive", "passive", False)])
def test_lacp_with_open_vswitch(live, ours, theirs, up):
    sw = live.add(Switch("sw1", 4))
    sw.channel(["g0/1", "g0/2"], 1, ours)
    sw.portfast("Port-channel1")
    pc = live.add(PC("pc", "10.0.0.1/24"))
    live.connect(pc, "sw1:g0/3")
    sw.portfast("g0/3")
    host = live.host("ovs")
    vsctl, appctl = ovs(host)
    vsctl("add-br br0 -- set bridge br0 datapath_type=netdev")
    for n in (1, 2):
        live.wire(f"sw1:g0/{n}", host, f"eth{n}")
    vsctl(f"add-bond br0 bond0 eth1 eth2 lacp={theirs} other_config:lacp-time=fast")
    host.run("ip link set br0 up; ip addr add 10.0.0.2/24 dev br0")
    if not up:
        live.run(10)
        assert "negotiated" not in re.search(r"status: (.*)", appctl("lacp/show bond0")).group(1)
        assert "(P)" not in cli(sw, "show etherchannel summary")
        return
    done = live.until(lambda: "negotiated" in appctl("lacp/show bond0")
                      and cli(sw, "show etherchannel summary").count("(P)") == 2, 40)
    assert done, cli(sw, "show etherchannel summary") + appctl("lacp/show bond0")
    live.run(2)
    pc.ping("10.0.0.2", 1)
    assert pc.ping("10.0.0.2", 3, interval=0.2).received == 3


@pytest.mark.needs("lldpd")
@pytest.mark.parametrize("protocol,options,name", [
    ("LLDP", "", "box1"),
    ("CDPv2", "-ll -cccc", "box1"), ("CDPv2", "-ll -cccc", "box12"),  # CDP counts odd lengths in its own way
])
def test_neighbours_find_each_other_with_lldpd(live, protocol, options, name):
    sw = live.add(Switch("sw1", 4))
    sw.configure("lldp run\nlldp timer 5\ncdp timer 5")
    r = live.add(Router("r1", {"g0/0": "10.0.0.1/24"}))
    r.configure("lldp run\nlldp timer 5\ncdp timer 5")
    host = live.host("lldpd")
    live.wire("sw1:g0/1", host, "eth1", "10.0.0.9/24")
    live.wire("r1:g0/0", host, "eth2")
    host.file("empty.conf", "")
    host.run("mkdir -p run; chmod 777 run")
    host.start(f"lldpd -d {options} -u {host.dir}/run/s -O {host.dir}/empty.conf -I eth1,eth2")
    ctl = f"lldpcli -u {host.dir}/run/s -f json"
    live.run(3)
    host.run(f"lldpcli -u {host.dir}/run/s configure lldp tx-interval 5")
    host.run(f"lldpcli -u {host.dir}/run/s configure system hostname {name}")
    show = f"show {protocol[:4].rstrip('v').lower()} neighbors"

    def met():
        heard = json.loads(host.run(f"{ctl} show neighbors")).get("lldp", {}).get("interface", [])
        heard = {(card, about["via"], *about["chassis"]) for one in ([heard] if isinstance(heard, dict) else heard)
                 for card, about in one.items()}
        return heard == {("eth1", protocol, "sw1"), ("eth2", protocol, "r1")} \
            and re.search(rf"^{name}\b", cli(sw, show), re.M) is not None
    assert live.until(met, 40), (host.run(f"{ctl} show neighbors"), cli(sw, show), host.log[-1500:])
    detail = cli(sw, show + " detail")
    card = json.loads(host.run("ip -j link show eth1"))[0]["address"].replace(":", "")
    port = f"{card[:4]}.{card[4:8]}.{card[8:]}" if protocol == "LLDP" else "eth1"
    assert f"Port ID (outgoing port): {port}" in detail or f"Port id: {port}" in detail, detail
    assert ("Gi0/1" if protocol == "LLDP" else "GigabitEthernet0/1") in host.run(f"{ctl} show neighbors details")


@pytest.mark.needs("ovs-vswitchd")
def test_a_trunk_to_open_vswitch(live):
    """VLANs over one cable: each real computer reaches the simulated one in its own VLAN, and not the other."""
    sw = live.add(Switch("sw1", 4))
    sw.trunk("g0/1", native=1)
    host, far = live.host("ovs"), None
    vsctl, _ = ovs(host)
    vsctl("add-br br0 -- set bridge br0 datapath_type=netdev")
    live.wire("sw1:g0/1", host, "eth1")
    vsctl("add-port br0 eth1")
    host.run("ip link set br0 up; ip addr add 10.0.1.2/24 dev br0")
    for n, vlan in ((3, 10), (4, 20)):
        live.connect(live.add(PC(f"pc{vlan}", f"10.0.{vlan}.1/24")), f"sw1:g0/{n}")
        sw.access(f"g0/{n}", vlan, portfast=True)
        vsctl(f"add-port br0 v{vlan} tag={vlan} -- set interface v{vlan} type=internal")
        host.run(f"ip link set v{vlan} up; ip addr add 10.0.{vlan}.2/24 dev v{vlan}")
    sw.configure("interface vlan 1\n ip address 10.0.1.1 255.255.255.0\n no shutdown\n"
                 "interface g0/1\n description to the real switch")
    live.run(33)
    for vlan in (10, 20):
        live[f"pc{vlan}"].ping(f"10.0.{vlan}.2", 1)
        assert live[f"pc{vlan}"].ping(f"10.0.{vlan}.2", 2, interval=0.2).received == 2
    assert "2 received" in host.talk("ping -c 1 -W 1 10.0.1.1; ping -c 2 -i 0.2 10.0.1.1")  # untagged
    live["pc10"].set_ip("eth0", "10.0.20.9/24")
    assert live["pc10"].ping("10.0.20.2", 2, interval=0.2).received == 0
