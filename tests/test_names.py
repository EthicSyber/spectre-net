"""Other names for devices, commands and words."""
import re
from pathlib import Path

import pytest

import spectrenet
from spectrenet import Hub, Names, Network, PC, Switch
from spectrenet.__main__ import HELP, Shell
from spectrenet.errors import ConfigurationError
from spectrenet.lab import KINDS
from spectrenet.names import KIND_WORDS

WORLD = Names(devices={"switch": "relay", "PC": "oracle", "access point": "eye"},
              commands={"ping": "knock", "show mac address-table": "show souls", "show ip route": "reveal paths",
                        "use": "possess", "devices": "beings", "interface": "thread", "no shutdown": "awaken",
                        "/ip address print": "/auras"},
              words={"packet": "wisp"})


@pytest.fixture
def net():
    net = Network(names=WORLD)
    net.create("relay", "sw1", 8)
    net.create("Oracle", "bob", "10.0.0.1/24")
    net.create("pc", "switch", "10.0.0.2/24", os="windows")  # a device named like a word that changes
    net.connect("bob", "sw1")
    net.connect("switch", "sw1")
    net.converge()
    return net


def test_every_kind_can_be_renamed():
    assert set(KIND_WORDS) == set(KINDS)
    for kind, cls in KINDS.items():
        assert Names(devices={cls: "thing"}).devices == {kind: "thing"}
        assert Names().kind(cls.__name__) == Names().kind(KIND_WORDS[kind]) == kind
        assert Names().of(cls) == kind


def test_create_and_look_up(net):
    assert type(net["sw1"]) is Switch and type(net["bob"]) is PC and len(net["sw1"].ports) == 8
    assert net["sw1"].kind == "switch" and net.names.of(net["sw1"]) == net.names.of("Switch") == "relay"
    assert net.names.kind("RELAY") == net.names.kind("switch") == "switch"
    with pytest.raises(ConfigurationError) as caught:
        net.create("gizmo", "x")
    assert "relay" in caught.value.hint


def test_lab_prompt(net):
    shell = Shell(net)
    rows = shell.execute("beings").splitlines()
    assert [r.split()[:2] for r in rows] == [["sw1", "relay"], ["bob", "oracle"], ["switch", "oracle"]]
    assert shell.execute("devices").splitlines() == rows  # the usual command still works
    assert shell.execute("refill switch") == "switch is not a printer."
    text = shell.execute("help")
    assert "  possess NAME            open" in text and "  beings " in text and "an oracle behind a home router" in text
    assert "hears its eye" in text and "a tenth of the wisps" in text
    shell.execute("possess bob")
    assert shell.prompt.startswith("user@bob")


def test_pc_terminal(net):
    t = net["bob"].terminal()
    out = t.execute("knock -c 2 10.0.0.2")
    assert "2 wisps transmitted, 2 received, 0% wisp loss" in out
    assert "1 received" in t.execute("ping -c 1 10.0.0.2")
    assert t.execute("knock") == "knock: usage error: Destination address required"
    assert t.execute("echo ping | cat") == "ping" and t.execute("echo 'a | ping'") == "a | ping"
    assert "knock " in t.execute("help") and not re.search(r"^ping ", t.execute("help"), re.M)
    assert "knock -c 2 10.0.0.2" in t.execute("history")
    assert "Received = 4" in net["switch"].terminal().execute("knock 10.0.0.1")


@pytest.mark.parametrize("os", ["ios", "eos"])
def test_switch_terminal(net, os):
    t = net.add(Switch("sw2", os=os)).terminal()
    plain = Network().add(Switch("sw2", os=os)).terminal()
    for line in ("enable", "show mac address-table"):
        usual = plain.execute(line)
        assert t.execute(line) == usual
    assert t.execute("show souls") == t.execute("sh souls") == usual
    assert t.execute("sh so?").split() == ["souls"] and "souls" in t.execute("show ?").split()
    assert t.execute("kno?").split() == ["knock"] and t.execute("reveal ?").split() == ["paths"]
    assert "ping" not in t.execute("?").split() and "knock" in t.execute("?").split()
    t.execute("configure terminal")
    t.execute("thread vlan 1")
    t.execute("awaken")
    assert net["sw2"].interface("vlan1").admin_up
    t.execute("do show souls")
    t.execute("no thread vlan 1")
    assert "Vlan1" not in net["sw2"].interfaces
    assert "interface" not in t.execute("?").split() and "thread" in t.execute("?").split()


def test_errors_point_at_what_was_typed(net):
    t = net["sw1"].terminal()
    t.execute("enable")
    for line, wrong in (("show souls bogus", "bogus"), ("reveal paths bogus", "bogus")):
        assert t.execute(line).splitlines()[0].index("^") == len(t.prompt) + line.index(wrong)
    t = net.add(Switch("sw3", os="eos")).terminal()
    t.execute("enable")
    assert t.execute("show souls bogus") == "% Invalid input (at token 2: 'bogus')"


def test_other_vendors(net):
    mikrotik = net.create("router", "m", os="routeros").terminal()
    assert mikrotik.execute("/auras") == mikrotik.execute("/ip address print")
    assert mikrotik.execute("/auras x") == "expected end of command (line 1 column 8)"
    assert net.create("router", "j", os="junos").terminal().execute("kn?").split()[-1] == "knock"


def test_text():
    names = Names(devices={"switch": "relay", "pc": "oracle"}, commands={"use": "possess"},
                  words={"Cisco": "Vex", "switches": "relayfolk"})
    assert names.text("A switch. Switches, PCs and a PC") == "A relay. Relayfolk, oracles and an oracle"
    for same in ("the unmanaged switch", "a layer 3 switch", "switchport", "sw.switch.lab", "switch:g0/1", "spanning-switch"):
        assert names.text(same) == same
    assert names.text('Type "use NAME" on a CISCO') == 'Type "possess NAME" on a VEX'
    assert Names(devices={"pc": "hub", "hub": "pc"}).text("a hub near a PC") == "a pc near a hub"
    assert names.printed("A switch by Cisco") == "A switch by Vex"
    assert Names().text(HELP) == HELP and not Names()


@pytest.mark.parametrize("bad", [
    {"devices": {"toaster": "x"}}, {"devices": {"pc": ""}}, {"devices": {"pc": "a\nb"}}, {"devices": {"pc": 3}},
    {"devices": {"pc": "hub"}}, {"devices": {"pc": "Zed", "hub": "zed"}}, {"commands": {"ping": "x", "arp": "X"}},
])
def test_names_that_cannot_work(bad):
    names = Names(devices={"router": "gate"})
    with pytest.raises(ConfigurationError):
        names.rename(**bad)
    assert names.to_dict() == {"devices": {"router": "gate"}, "commands": {}, "words": {}}


def test_rename_while_running_and_put_back(net):
    net.names.rename(devices={"switch": None, Hub: "echo"}, commands={"ping": "sing"})
    assert net.names.of("switch") == "switch" and net.names.of("hub") == "echo"
    t = net["bob"].terminal()
    assert "1 received" in t.execute("sing -c 1 10.0.0.2") and "not found" in t.execute("knock 10.0.0.2")
    assert WORLD.of("switch") == "relay"  # a network has names of its own


def test_saved_with_the_network(net, tmp_path):
    again = Network.load(net.save(tmp_path / "world.json"))
    assert again.names.to_dict() == net.names.to_dict()
    assert again["sw1"].kind == "switch" and again["sw1"].running_config == net["sw1"].running_config
    assert "names" not in Network().to_dict()


def test_events_and_configuration_keep_their_words(net):
    seen = []
    net.on("*", seen.append)
    net["bob"].ping("10.0.0.2", count=1)
    assert {"frame.sent", "packet.received"} & {e.name for e in seen}
    net["sw1"].configure("interface g0/3\n shutdown")
    assert "interface GigabitEthernet0/3" in net["sw1"].running_config


def test_the_guide_and_the_example_run(tmp_path, monkeypatch, capsys):
    root = Path(__file__).parent.parent
    monkeypatch.chdir(tmp_path)
    code = "\n".join(re.findall(r"```python\n(.*?)```", (root / "docs/names.md").read_text(encoding="utf-8"), re.S))
    exec(compile(code, "names.md", "exec"), {})
    assert "coral\nswitch\n" in capsys.readouterr().out
    exec(compile((root / "examples/made_up_world.py").read_text(encoding="utf-8"), "world", "exec"), {"__name__": "__main__"})
    out = capsys.readouterr().out
    assert "0% bubble loss" in out and "kind: switch | called: coral" in out
    assert Network.load("reef.json").names.of("pc") == "shell"
    assert "Names" in spectrenet.__all__
