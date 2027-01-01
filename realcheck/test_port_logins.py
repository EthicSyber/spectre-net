"""Logins on switch ports (802.1X) against wpa_supplicant, hostapd and FreeRADIUS."""
import pytest

from spectrenet import PC, Switch
from spectrenet.errors import PortLoginError

WIRED = """ctrl_interface={dir}/ctl
ap_scan=0
network={{
 key_mgmt=IEEE8021X
 eap={eap}
 identity="{user}"
 password="{password}"
 eapol_flags=0
}}
"""


def sign_in(host, user, password, eap="PWD"):
    host.file("wired.conf", WIRED.format(dir=host.dir, user=user, password=password, eap=eap))
    return host.start("wpa_supplicant -D wired -i eth0 -c wired.conf")


def status(host):
    return host.run(f"wpa_cli -p {host.dir}/ctl -i eth0 status", check=False)


@pytest.fixture
def desk(live):
    """A switch of ours, and a real computer on a port that asks for a login."""
    sw, host = live.add(Switch("sw")), live.host("real")
    live.wire("sw:Gi0/2", host, address="10.0.0.2/24")
    sw.configure("vlan 20\ninterface Vlan1\n ip address 10.0.0.3 255.255.255.0\n no shutdown")
    for port in ("Gi0/1", "Gi0/2"):
        sw.portfast(port)
    return sw, host


@pytest.fixture
def ours(live, desk):
    """Our own login server decides."""
    sw, host = desk
    server = live.add(PC("server", "10.0.0.5/24"))
    live.connect(server, "sw:Gi0/1")
    server.serve_radius({"anna": "correct horse"}, "between-us").add("bob", "battery staple", vlan=20)
    sw.ask_radius("10.0.0.5", "between-us")
    return sw, host, server


@pytest.mark.needs("wpa_supplicant", "wpa_cli")
def test_a_real_computer_signs_in(live, ours):
    sw, host, server = ours
    sw.port_login("Gi0/2")
    live.run(1)
    assert "1 received" not in host.talk("ping -c 1 -W 1 10.0.0.5 || true")
    sign_in(host, "anna", "correct horse")
    assert live.until(lambda: any(s.open for s in sw.interface("Gi0/2").access.sessions.values()))
    assert live.until(lambda: "suppPortStatus=Authorized" in status(host))
    assert "1 received" in host.talk("ping -c 1 -W 3 10.0.0.5")
    assert next(iter(sw.interface("Gi0/2").access.sessions.values())).user == "anna"


@pytest.mark.needs("wpa_supplicant", "wpa_cli")
def test_a_wrong_password_keeps_the_port_shut(live, ours):
    sw, host, server = ours
    sw.port_login("Gi0/2")
    sign_in(host, "anna", "wrong")
    assert live.until(lambda: "CTRL-EVENT-EAP-FAILURE" in host.log)
    assert "1 received" not in host.talk("ping -c 1 -W 1 10.0.0.5 || true")
    assert not any(s.open for s in sw.interface("Gi0/2").access.sessions.values())


@pytest.mark.needs("wpa_supplicant", "wpa_cli")
def test_the_login_chooses_the_vlan(live, ours):
    sw, host, _ = ours
    sw.port_login("Gi0/2")
    sign_in(host, "bob", "battery staple")
    assert live.until(lambda: sw.interface("Gi0/2").access_vlan == 20)


@pytest.mark.needs("hostapd")
def test_we_sign_in_at_a_real_switch_port(live):
    """hostapd plays the switch, with a login server inside."""
    pc, host = live.add(PC("pc", "10.0.0.1/24")), live.host("real")
    live.wire("pc:eth0", host, address="10.0.0.2/24")
    host.file("users", '"anna" PWD "correct horse"\n"carl" MD5 "old times"\n')
    host.file("hostapd.conf", "interface=eth0\ndriver=wired\nieee8021x=1\neap_server=1\neap_user_file=users\n"
                              "use_pae_group_addr=1\neap_reauth_period=0\nlogger_stdout=-1\nlogger_stdout_level=0\n")
    host.start("hostapd hostapd.conf")
    assert live.until(lambda: "AP-ENABLED" in host.log)
    with pytest.raises(PortLoginError):
        pc.sign_in("anna", "wrong")
    for user, password in (("anna", "correct horse"), ("carl", "old times")):
        pc.sign_in(user, password)
        assert pc.interface("eth0").supplicant.state == "authenticated"
        assert live.until(lambda: f"authenticated - EAP type: {52 if user == 'anna' else 0}" in host.log or
                          "authorizing port" in host.log)


@pytest.mark.needs("freeradius", "wpa_supplicant")
def test_our_switch_asks_freeradius(live, desk):
    """A login by password, and one by MAC address, each with a VLAN."""
    sw, host = desk
    real = live.host("freeradius")
    live.wire("sw:Gi0/1", real, address="10.0.0.5/24")
    d = real.dir
    real.run(f"cp -r /etc/freeradius/3.0 {d}/raddb; cd raddb; rm -f sites-enabled/*")
    real.file("raddb/sites-enabled/lab", """
        server lab {
            listen {
                type = auth
                ipaddr = *
                port = 1812
            }
            authorize {
                eap {
                    ok = return
                }
                files
                pap
            }
            authenticate {
                Auth-Type PAP {
                    pap
                }
                eap
            }
        }
        """)
    mac = host.run("cat /sys/class/net/eth0/address").strip().replace(":", "")
    vlan = "\tTunnel-Type = VLAN,\n\tTunnel-Medium-Type = IEEE-802,\n\tTunnel-Private-Group-Id = "
    real.file("raddb/mods-config/files/authorize",
              f'carl Cleartext-Password := "old times"\n{vlan}"20"\n\n{mac} Cleartext-Password := "{mac}"\n{vlan}"people"\n')
    real.file("raddb/clients.conf", "client sw {\n ipaddr = 10.0.0.3\n secret = between-us\n}\n")
    real.file("raddb/mods-enabled/eap", "eap {\n default_eap_type = md5\n md5 {\n }\n}\n")
    real.run("sed -i -E \"s/^\\s*(user|group) = freerad/#/\" raddb/radiusd.conf", check=False)
    real.serve(f"freeradius -X -d {d}/raddb", 1812, "udp")
    sw.configure("vlan 30\n name people")
    sw.ask_radius("10.0.0.5", "between-us")
    sw.port_login("Gi0/2", mab=True, order=("mab", "dot1x"))
    host.start("ping 10.0.0.9")  # so that the switch sees its address
    assert live.until(lambda: sw.interface("Gi0/2").access_vlan == 30), real.log
    sign_in(host, "carl", "old times", "MD5")
    assert live.until(lambda: sw.interface("Gi0/2").access_vlan == 20), real.log[-3000:]
    assert next(iter(sw.interface("Gi0/2").access.sessions.values())).user == "carl"
