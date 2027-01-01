"""The Cisco-style and PC command lines."""
from pathlib import Path

import pytest

from spectrenet import PC, Layer3Switch, Network, Router, Switch, errors
from spectrenet.__main__ import Shell, split_words
from spectrenet.labs import office


@pytest.fixture(scope="module")
def lab():
    net = office()
    net.converge()
    return net


def switch(kind=Switch):
    return Network().add(kind("sw1")).terminal()


def test_modes_and_prompts():
    t = switch()
    seen = [t.prompt]
    for line in ("en", "conf t", "hostname CORE", "int g0/1", "vlan 10", "exit", "end", "disable"):
        t.execute(line)
        seen.append(t.prompt)
    assert seen == ["sw1>", "sw1#", "sw1(config)#", "CORE(config)#", "CORE(config-if)#", "CORE(config-vlan)#",
                    "CORE(config)#", "CORE#", "CORE>"]
    t.execute("exit")
    assert t.closed


def test_error_messages():
    t = switch()
    assert t.execute("configure terminal").endswith("^\n% Invalid input detected at '^' marker.")
    t.execute("enable")
    assert t.execute("show") == "% Incomplete command."
    assert t.execute("c") == '% Ambiguous command:  "c"'
    marker = t.execute("show vlam").splitlines()[0]
    assert marker.index("^") == len("sw1#show ")
    t.execute("conf t")
    assert "Bad VLAN" in t.run("int g0/1\nswitchport trunk allowed vlan 5-2")
    assert t.execute("interface g9/9") == "% Invalid interface type and number"
    assert "Invalid input" in t.execute("vlan 5000")
    assert "network address" not in t.execute("no such thing")


def test_help_lists_next_words():
    t = switch()
    t.execute("enable")
    assert "address-table" in t.execute("show mac ?")
    assert t.execute("sh?") == "  show"
    assert "configure" in t.execute("?")


def test_commands_depend_on_the_device():
    router = Network().add(Router("r1")).terminal()
    assert "Invalid" in router.execute("show vlan")
    assert "Codes:" in router.execute("show ip route")
    t = switch()
    t.run("enable\nconfigure terminal\ninterface g0/1")
    assert "no routed ports" in t.execute("no switchport")
    assert "Invalid" in t.execute("ip address 10.0.0.1 255.255.255.0")


def test_configuration_round_trips():
    config = """hostname BIG
        vlan 10
         name STAFF
        vlan 30
         shutdown
        spanning-tree vlan 10 priority 8192
        no spanning-tree vlan 30
        interface range g0/1 - 2
         switchport mode trunk
         switchport trunk native vlan 99
         switchport trunk allowed vlan 10,20-22,99
        interface g0/3
         description desk 4
         switchport access vlan 10
         spanning-tree portfast
         spanning-tree bpduguard enable
         spanning-tree cost 7
         spanning-tree port-priority 64
         shutdown
        interface g0/4
         no switchport
         ip address 10.9.0.1 255.255.255.252
        interface loopback 0
         ip address 1.1.1.1 255.255.255.255
        interface vlan 10
         ip address 10.0.10.1 255.255.255.0
        ip route 0.0.0.0 0.0.0.0 10.9.0.2
        ip route 10.5.0.0 255.255.0.0 10.9.0.2 200
        ip dhcp excluded-address 10.0.10.1 10.0.10.9
        ip dhcp pool A
         network 10.0.10.0 255.255.255.0
         lease 0 12 30
        ip host box 10.0.0.9"""
    first = Layer3Switch("a")
    first.configure(config)
    second = Layer3Switch("b")
    second.configure(first.running_config)
    assert second.running_config == first.running_config
    for expected in ("switchport trunk allowed vlan 10,20-22,99", " lease 0 12 30", "description desk 4",
                     "ip route 10.5.0.0 255.255.0.0 10.9.0.2 200", "spanning-tree vlan 10 priority 8192"):
        assert expected in first.running_config


def test_configure_raises_and_names_the_line():
    with pytest.raises(errors.InvalidInputError, match="Line 2"):
        Switch("s").configure("vlan 10\nnonsense here")
    with pytest.raises(errors.InvalidIPError):
        Router("r").configure("interface g0/0\nip address 10.0.0.0 255.255.255.0")


def test_log_messages_reach_the_console():
    net = Network()
    net.add(Router("r1", {"g0/0": "10.0.0.1/24"}))
    net.add(PC("p", "10.0.0.2/24"))
    t = net["r1"].terminal()
    net.connect("p", "r1")
    assert "%LINK-3-UPDOWN: Interface GigabitEthernet0/0, changed state to up" in t.execute("")
    t.run("enable\nconfigure terminal\ninterface g0/0")
    assert "administratively down" in t.execute("shutdown")
    assert "administratively down" in t.execute("do show ip interface brief")


def test_first_cisco_ping_loses_one():
    net = Network()
    net.add(Router("r1", {"g0/0": "10.0.0.1/24"}))
    net.add(PC("p", "10.0.0.2/24"))
    net.connect("p", "r1")
    t = net["r1"].terminal()
    assert ".!!!!" in t.execute("ping 10.0.0.2") and "!!!!!" in t.execute("ping 10.0.0.2")
    assert "0 percent (0/5)" in t.execute("ping 99.0.0.1")
    assert "Unrecognized host" in t.execute("ping nowhere")


def test_show_commands_on_the_office(lab):
    core = lab["core"].terminal()
    core.execute("enable")
    assert "This bridge is the root" in core.execute("show spanning-tree vlan 10")
    assert "10.0.10.100" in core.execute("show ip dhcp binding")
    assert "S*    0.0.0.0/0 [1/0] via 10.0.0.2" in core.execute("show ip route")
    assert "STAFF" in core.execute("show vlan brief")
    assert "trunking" in core.execute("show interfaces trunk")
    for line in ("show version", "show clock", "show arp", "show interfaces", "show ip interface", "show hosts",
                 "show mac address-table", "show interfaces status", "show ip dhcp pool", "write", "show startup-config",
                 "show running-config", "show history", "show interfaces g0/1", "clear arp-cache"):
        assert "%" not in core.execute(line).replace("Building", "")


LINUX = ["ip addr", "ip link", "ip route", "ip neigh", "ip route get 10.0.99.10", "ifconfig", "ipconfig", "ipconfig /all",
         "arp", "arp -a", "route -n", "netstat -an", "ss -tuln", "host www.office.lab", "host 10.0.99.10",
         "dig www.office.lab", "dig -x 10.0.99.10 +short", "nslookup www", "cat /etc/hosts", "cat /etc/resolv.conf",
         "hostname", "hostname -I", "uname -a", "history", "help", "ipconfig /displaydns", "ipconfig /flushdns"]


WINDOWS = ["ipconfig", "ipconfig /all", "arp -a", "netstat -an", "route print", "nslookup www", "hostname", "ver", "help", "set",
           "netsh interface ip show config", "type C:\\Windows\\System32\\drivers\\etc\\hosts", "ipconfig /displaydns",
           "ipconfig /flushdns", "tasklist", "systeminfo", "net start", "dir"]


@pytest.mark.parametrize("name", ["pc1", "pc2"])
def test_pc_commands_all_work_on_both_systems(lab, name):
    t = lab[name].terminal()
    lab[name].ping("10.0.99.10")
    for line in LINUX if name == "pc1" else WINDOWS:
        out = t.execute(line)
        assert out and "not found" not in out and "recognized" not in out, line


def test_linux_and_windows_ping_differ(lab):
    linux, windows = lab["pc1"].terminal(), lab["pc2"].terminal()
    assert "3 packets transmitted" in linux.execute("ping -c 3 www.office.lab")
    assert "2 packets transmitted" in linux.execute("ping -n 2 10.0.99.10")
    out = windows.execute("ping -n 2 www.office.lab")
    assert "Pinging www.office.lab [10.0.99.10] with 32 bytes" in out and "Sent = 2" in out
    assert "TTL expired in transit." in windows.execute("ping -i 1 10.0.99.10")
    assert linux.execute("bogus") == "bogus: command not found"
    assert "'bogus' is not recognized" in windows.execute("bogus")


def test_both_traceroute_names(lab):
    for name in ("pc1", "pc2"):
        t = lab[name].terminal()
        said = t.execute("traceroute 10.0.99.10")
        assert ("30 hops max, 60 byte packets" if name == "pc1" else "not recognized") in said
        out = t.execute("tracert -d 10.0.99.10")
        assert "over a maximum of 30 hops" in out and "10.0.0.2" in out and "Trace complete." in out


def test_pc_can_be_configured_from_its_terminal():
    net = Network()
    a, b = net.add(PC("a")), net.add(PC("b", "10.0.0.2/24"))
    net.connect(a, b)
    t = a.terminal()
    assert t.execute("ping 10.0.0.2") == "ping: connect: Network is unreachable"
    assert t.execute("ip addr add 10.0.0.1/24 dev eth0") == ""
    assert t.execute("ip route add default via 10.0.0.2") == ""
    assert "0% packet loss" in t.execute("ping 10.0.0.2")
    assert "10.0.0.2 dev eth0 lladdr" in t.execute("ip neigh")
    t.execute("ip link set eth0 down")
    assert "NO-CARRIER" not in t.execute("ip link") and not b["eth0"].is_up
    t.execute("ifconfig eth0 10.0.0.5 netmask 255.255.255.0")
    assert "inet 10.0.0.5" in t.execute("ip addr") and b.ping("10.0.0.5").loss == 0
    assert "is the network address" in t.execute("ifconfig eth0 10.0.0.0/24")


def test_dhcp_commands():
    net = office()
    net.converge()
    t = net["pc1"].terminal()
    t.execute("ipconfig /release")
    assert net["pc1"]["eth0"].ip is None
    assert "10.0.10.100" in t.execute("ipconfig /renew")
    t.execute("dhclient -r")
    assert "bound to 10.0.10.100" in t.execute("dhclient -v eth0")
    net.faults.unplug("pc1", "sw1")
    assert "No DHCPOFFERS" in t.execute("dhclient eth0")


@pytest.mark.parametrize("name", ["pc1", "pc2", "core", "r1", "sw1"])
def test_odd_input_never_crashes_a_terminal(lab, name):
    t = lab[name].terminal()
    t.execute("enable")
    words = list(getattr(t, "commands", None) or ["show", "ping", "traceroute", "clear", "copy", "write", "do"])
    for word in words:
        if word == "exit":
            continue
        for tail in ("", " ?", " -", " /", " -z", " 999.1.1.1", " a b c d e", " -c x host", " show -1", " '", " é", " -n"):
            assert isinstance(t.execute(word + tail), str)


def test_windows_paths_at_the_lab_prompt(tmp_path, monkeypatch):
    monkeypatch.setattr("spectrenet.__main__.WINDOWS", True)
    monkeypatch.chdir(tmp_path)
    (tmp_path / "labs").mkdir()  # Windows looks for these folders; elsewhere the backslash is part of the name
    (tmp_path / "my labs").mkdir()
    shell = Shell(office())
    shell.execute(r"capture labs\new.pcap")
    assert shell.execute("capture stop").endswith(r" frames to labs\new.pcap")
    assert shell.execute(r'save "my labs\new.json"') == r"Saved to my labs\new.json"
    assert Path(r"labs\new.pcap").exists() and Path(r"my labs\new.json").exists()
    assert split_words(r"capture C:\Users\me\air.pcap air") == ["capture", r"C:\Users\me\air.pcap", "air"]


def test_a_backslash_is_an_escape_elsewhere(monkeypatch):
    monkeypatch.setattr("spectrenet.__main__.WINDOWS", False)
    assert split_words(r"save /tmp/my\ lab.json") == ["save", "/tmp/my lab.json"]  # what dragging a file in types
    assert split_words("join phone1 'The #1 Cafe' secret") == ["join", "phone1", "The #1 Cafe", "secret"]


def test_lab_shell(tmp_path):
    net = office()
    net.converge()
    shell = Shell(net)
    assert "core" in shell.execute("devices") and "sw1" in shell.execute("links")
    shell.execute("use pc1")
    assert shell.prompt.startswith("user@pc1")
    shell.execute("exit")
    assert shell.prompt == "lab> "
    shell.execute(f"capture {tmp_path / 'c.pcap'}")
    shell.execute("wait 5")
    assert "Wrote" in shell.execute("capture stop") and (tmp_path / "c.pcap").exists()
    assert "no device" in shell.execute("use ghost")
    assert "different words" in shell.execute("loss pc1 sw1 lots")
    assert "unplugged" in (shell.execute("unplug pc1 sw1"), shell.execute("links"))[1]
    shell.execute("fix")
    assert "unplugged" not in shell.execute("links")
    shell.execute(f"save {tmp_path / 'l.json'}")
    assert Network.load(tmp_path / "l.json").devices.keys() == net.devices.keys()
