"""Logins on switch ports: 802.1X, MAC addresses, guests, and the commands for them."""
import pytest

from spectrenet import PC, Hub, Network, Phone, Switch
from spectrenet.errors import ConfigurationError, PortLoginError


@pytest.fixture
def office():
    """Port 2 asks for a login. Port 1 leads to the login server."""
    net = Network()
    sw, server, pc = net.add(Switch("sw")), net.add(PC("server", "10.0.0.5/24")), net.add(PC("pc", "10.0.0.1/24"))
    sw.configure("interface Vlan1\n ip address 10.0.0.2 255.255.255.0\n no shutdown")
    for n in range(1, 5):
        sw.portfast(f"Gi0/{n}")
    net.connect(server, "sw:Gi0/1")
    server.serve_radius({"anna": "secret"}, "key").add("bob", "pw", vlan=20)
    sw.bridge.add_vlan(20)
    sw.ask_radius("10.0.0.5", "key")
    net.run(3)
    return net, sw, server, pc


def plug(net, sw, device, port="Gi0/2", **settings):
    sw.port_login(port, **settings)
    net.connect(device, f"sw:{port}")
    net.run(1)
    return sw.interface(port)


def reaches(pc, ip="10.0.0.5"):
    return pc.ping(ip, 2, timeout=1).received > 0


def test_only_who_signs_in_gets_through(office):
    net, sw, _, pc = office
    plug(net, sw, pc)
    assert not reaches(pc)
    pc.sign_in("anna", "secret")
    assert reaches(pc)
    pc.sign_out()
    assert not reaches(pc)
    with pytest.raises(PortLoginError, match="Wrong name or password"):
        pc.sign_in("anna", "guess")
    assert not reaches(pc)


def test_a_login_can_choose_the_vlan(office):
    net, sw, _, pc = office
    port = plug(net, sw, pc)
    pc.sign_in("bob", "pw")
    assert (port.access_vlan, port.written_vlan) == (20, 1)
    assert "switchport access vlan" not in sw.running_config
    port.link.unplug()
    net.run(1)
    assert port.access_vlan == 1


def test_without_the_network_list_the_vlan_is_ignored(office):
    net, sw, _, pc = office
    sw.configure("no aaa authorization network default")
    port = plug(net, sw, pc)
    pc.sign_in("bob", "pw")
    assert port.access_vlan == 1


def test_a_printer_comes_in_by_its_address(office):
    net, sw, server, _ = office
    printer = net.add(PC("printer", "10.0.0.9/24"))
    server.radius_server.add_device(printer.interface("eth0").mac)
    plug(net, sw, printer, "Gi0/3", mab=True)
    net.run(60)
    assert not reaches(printer)  # first the switch waits for a login, three times 30 seconds
    net.run(40)
    assert reaches(printer)


def test_strangers_end_up_as_guests(office):
    net, sw, _, pc = office
    port = plug(net, sw, pc, guest_vlan=20)
    reaches(pc)
    net.run(100)
    assert port.access_vlan == 20
    pc.sign_in("anna", "secret")
    assert port.access_vlan == 1 and reaches(pc)


def test_a_wrong_password_leads_to_its_vlan(office):
    net, sw, _, pc = office
    port = plug(net, sw, pc, fail_vlan=20)
    with pytest.raises(PortLoginError):
        pc.sign_in("anna", "guess")
    net.run(5)
    assert port.access_vlan == 20
    pc.sign_in("anna", "secret")  # signs out first, or the switch would not listen
    assert port.access_vlan == 1 and reaches(pc)


def test_no_server(office):
    net, sw, server, pc = office
    port = plug(net, sw, pc, dead_vlan=20)
    server.power_off()
    with pytest.raises(PortLoginError):
        pc.sign_in("anna", "secret")
    net.run(30)
    assert port.access_vlan == 20


def test_a_second_computer_shuts_the_port(office):
    net, sw, _, pc = office
    hub, other = net.add(Hub("hub")), net.add(PC("other", "10.0.0.8/24"))
    net.connect(pc, "hub")
    net.connect(other, "hub")
    other.interface("eth0").admin_up = False
    port = plug(net, sw, hub)
    pc.sign_in("anna", "secret")
    other.interface("eth0").set_admin(True)
    reaches(other)
    assert port.err_reason == "security-violation"


@pytest.mark.parametrize("mode, in_too", [("multi-host", True), ("multi-auth", False)])
def test_several_on_one_port(office, mode, in_too):
    net, sw, _, pc = office
    hub, other = net.add(Hub("hub")), net.add(PC("other", "10.0.0.8/24"))
    other.interface("eth0").admin_up = False
    net.connect(pc, "hub")
    net.connect(other, "hub")
    plug(net, sw, hub, host_mode=mode)
    pc.sign_in("anna", "secret")
    other.interface("eth0").set_admin(True)
    assert reaches(pc)
    assert reaches(other) == in_too


def test_a_pc_behind_a_phone(office):
    net, sw, server, pc = office
    phone = net.add(Phone("phone", adapter=True))
    server.radius_server.add_device(phone.lan.mac, voice=True)
    sw.voice("Gi0/2", 30)
    plug(net, sw, phone, host_mode="multi-domain", mab=True)
    net.connect(pc, "phone:pc")
    pc.sign_in("anna", "secret")
    assert reaches(pc)
    net.run(120)
    found = sw.interface("Gi0/2").access.sessions
    assert found[phone.lan.mac].voice and not found[pc.interface("eth0").mac].voice
    pc.interface("eth0").link.unplug()  # the phone tells the switch
    net.run(1)
    assert pc.interface("eth0").mac not in sw.interface("Gi0/2").access.sessions


def test_dhcp_comes_after_the_login(office):
    net, sw, server, _ = office
    server.serve_dhcp("10.0.0.0/24", exclude=[("10.0.0.1", "10.0.0.50")])
    new = net.add(PC("new", "dhcp"))
    plug(net, sw, new)
    net.run(20)
    assert new.interface("eth0").ip is None
    new.sign_in("anna", "secret")
    assert new.interface("eth0").ip is not None


CONFIG = """aaa new-model
aaa authentication dot1x default group radius
aaa authorization network default group radius
dot1x system-auth-control
interface Gi0/3
 authentication event fail retry 1 action authorize vlan 20
 authentication event server dead action authorize vlan 20
 authentication event no-response action authorize vlan 20
 authentication host-mode multi-auth
 authentication order mab dot1x
 authentication violation restrict
 authentication timer reauthenticate 600
 authentication periodic
 mab
 dot1x pae authenticator
 dot1x timeout tx-period 10
 authentication port-control auto"""


def test_commands_and_configuration(office):
    net, sw, _, pc = office
    sw.configure(CONFIG)
    text = sw.running_config
    for line in CONFIG.splitlines():
        assert line.strip().replace("Gi0/3", "GigabitEthernet0/3") in text
    again = Switch("again")
    again.configure(text)
    assert again.running_config.replace("again", "sw") == text
    plug(net, sw, pc)
    pc.sign_in("anna", "secret")
    t = sw.terminal()
    t.execute("enable")
    assert "dot1x    DATA     Authz Success" in t.execute("show authentication sessions")
    out = t.execute("show authentication sessions interface gi0/2")
    assert "User-Name:  anna" in out and "Authc Success" in out
    assert "TxPeriod                  = 10" in t.execute("show dot1x interface gi0/3")
    assert "AUTHORIZED" in t.execute("show dot1x all summary")
    t.execute("clear authentication sessions")
    assert reaches(pc)  # the switch asks again, and the computer knows the answer
    t.execute("configure terminal")
    t.execute("interface gi0/2")
    assert "multi-auth" in t.execute("authentication host-mode ?")
    assert "rejected" in t.execute("switchport mode trunk")
    t.execute("no authentication port-control")
    assert reaches(pc)


def test_it_survives_saving(office, tmp_path):
    net, sw, _, pc = office
    plug(net, sw, pc)
    pc.sign_in("anna", "secret")
    net.save(tmp_path / "lab.json")
    new = Network.load(tmp_path / "lab.json")
    assert new["sw"].running_config == sw.running_config
    new.run(40)
    assert reaches(new["pc"])


def test_wpa_supplicant(office):
    net, sw, _, pc = office
    plug(net, sw, pc)
    t = pc.terminal()
    for line in ("network={", "key_mgmt=IEEE8021X", "eap=PWD", 'identity="anna"', 'password="secret"', "}"):
        t.execute(f"echo '{line}' >> wired.conf")
    assert "CTRL-EVENT-EAP-SUCCESS" in t.execute("wpa_supplicant -D wired -i eth0 -c wired.conf")
    assert "suppPortStatus=Authorized" in t.execute("wpa_cli -i eth0 status")
    assert reaches(pc)
    t.execute("wpa_cli -i eth0 logoff")
    assert not reaches(pc)


def test_other_makers_and_trunks_refuse(office):
    net, sw, *_ = office
    with pytest.raises(ConfigurationError):
        net.add(Switch("arista", os="eos")).port_login("Ethernet1")
    sw.trunk("Gi0/4")
    with pytest.raises(ConfigurationError, match="trunk"):
        sw.interface("Gi0/4").access.set(control="auto")
    plain = net.add(PC("plain", "10.0.0.77/24"))
    net.connect(plain, "sw:Gi0/5")
    net.run(35)
    with pytest.raises(PortLoginError, match="Nobody"):
        plain.sign_in("anna", "secret")
