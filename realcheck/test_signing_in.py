"""Signing in: SSH, Telnet, RADIUS, TACACS+ and TFTP against the programs people really use."""
import os
import re

import pytest
from live import sh

from spectrenet import PC, Router, Switch, remote
from spectrenet.errors import SignInError
from spectrenet.keys import fingerprint

QUIET = "-o StrictHostKeyChecking=no -o UserKnownHostsFile=known -F none"


def cli(device, *lines):
    t = device.terminal()
    t.execute("enable")
    t.execute("boss")
    return "\n".join(t.execute(line) for line in lines)


def said(live, session, line, answer):
    """Type a line, if there is one, and give a real server the time it needs to answer."""
    out = session.execute(line) if line else ""
    live.until(lambda: session.closed or answer in out + session._text + session._line)
    return out + session._text + session._line


@pytest.fixture
def desk(live):
    """A simulated router and PC, next to a real computer."""
    r = live.add(Router("r1", {"g0/0": "10.0.0.1/24"}))
    pc = live.add(PC("pc", "10.0.0.3/24", "10.0.0.1"))
    sw = live.add(Switch("sw1", 4))
    sw.configure("interface range g0/1 - 4\n spanning-tree portfast")
    live.connect(r, sw)
    live.connect(pc, sw)
    real = live.host("desk")
    live.wire("sw1:g0/4", real, address="10.0.0.2/24")
    r.configure("ip domain-name lab.test\ncrypto key generate rsa modulus 2048\nusername ada privilege 15 secret engine\n"
                "enable secret boss\nline vty 0 4\n login local\n transport input ssh telnet")
    live.run(1)
    return live, r, pc, real


@pytest.fixture
def ada(tmp_path):
    """An account on this computer, for as long as the check takes."""
    name = f"rc{os.getpid() % 100000}"
    # its home starts empty: GitHub's computers keep whole toolchains in /etc/skel, which is a lot to copy
    sh(f"useradd -m -k {tmp_path} -s /bin/bash {name}; printf '{name}:engine' | chpasswd")
    yield name
    sh(f"pkill -9 -u {name}; userdel -f -r {name}", check=False)  # it may still be signed in


# --- real clients, our devices ------------------------------------------------------------------------
@pytest.mark.needs("ssh")
def test_openssh_signs_in_to_our_router(desk):
    live, r, _, real = desk
    real.file("word", "#!/bin/sh\necho engine\n", 0o755)
    real.file("bad", "#!/bin/sh\necho wrong\n", 0o755)
    ask = "SSH_ASKPASS_REQUIRE=force SSH_ASKPASS=./{} ssh " + QUIET + " {} ada@10.0.0.1 {}"
    out = real.talk(ask.format("word", "-v", '"show ip interface brief"'))
    assert "GigabitEthernet0/0     10.0.0.1" in out, out
    assert "kex: algorithm: curve25519-sha256" in out and "Server host key: ssh-rsa" in out, out
    assert "Exit status 0" in out, out
    shown = cli(r, "show crypto key mypubkey rsa")
    assert "Key name: r1.lab.test" in shown
    out = real.talk("(sleep 2; printf 'show privilege\\r'; sleep 1; printf 'terminal length 0\\rexit\\r'; sleep 1) | "
                    + ask.format("word", "-tt", ""))
    assert "r1#show privilege" in out and "Current privilege level is 15" in out, out
    out = real.talk(ask.format("bad", "", '"show clock"'))
    assert "Permission denied" in out and "UTC" not in out, out


@pytest.mark.needs("ssh", "ssh-keygen")
def test_openssh_signs_in_to_our_pc_with_a_key(desk):
    live, _, pc, real = desk
    pc.serve_ssh({"ada": "engine"})
    real.run("ssh-keygen -q -t ed25519 -N \"\" -f key")
    sh(f"chmod 600 {real.dir}/key")
    pc.make_folder("/home/ada/.ssh")
    pc.write_file("/home/ada/.ssh/authorized_keys", (real.dir / "key.pub").read_text())
    out = real.talk(f"ssh {QUIET} -v -i key -o PasswordAuthentication=no ada@10.0.0.3 hostname")
    assert "\npc\n" in out.replace("\r", "") and "ssh-ed25519" in out, out
    found = re.search(r"Server host key: ssh-ed25519 (SHA256:\S+)", out)
    assert found and found[1] == re.search(r"SHA256:\S+", fingerprint(pc.logins.host_key().blob))[0]


@pytest.mark.needs("telnet")
def test_telnet_signs_in_to_our_router(desk):
    live, r, _, real = desk
    out = real.talk("(sleep 1; echo ada; sleep 1; echo engine; sleep 1; echo show users; sleep 1; echo exit; sleep 1)"
                    " | telnet 10.0.0.1")
    assert "Connected to 10.0.0.1" in out and "User Access Verification" in out, out
    assert re.search(r"\* +2 vty 0 +ada +idle +\S+ +10\.0\.0\.2", out), out


# --- our clients, real servers ---------------------------------------------------------------------------
@pytest.mark.needs("/usr/sbin/sshd", "ssh-keygen")
def test_our_pc_and_router_sign_in_to_openssh(desk, ada, monkeypatch):
    live, r, pc, real = desk
    monkeypatch.setattr(remote, "QUIET", 5.0)  # a busy computer can think for seconds before it answers
    real.run("ssh-keygen -q -t ed25519 -N \"\" -f host; ssh-keygen -q -t rsa -b 2048 -N \"\" -f host2")
    screen = pc.terminal()
    screen.run("ssh-keygen\n\n\n")
    real.file("allowed", pc.read_file("/home/user/.ssh/id_ed25519.pub"))
    os.makedirs("/run/sshd", exist_ok=True)
    real.file("sshd.conf", f"""
        HostKey {real.dir}/host
        AuthorizedKeysFile {real.dir}/allowed
        StrictModes no
        PasswordAuthentication yes
        UsePAM yes
        PidFile none
        """)
    real.serve(f"/usr/sbin/sshd -D -e -f {real.dir}/sshd.conf", 22)
    out = screen.run(f"ssh {ada}@10.0.0.2 'echo we are in; whoami'\nyes")
    assert "we are in" in out and f"\n{ada}" in out, out + real.log
    real_print = real.run("ssh-keygen -lf host.pub").split()[1]
    assert real_print in out, out
    session = r.ssh("10.0.0.2", ada, "engine")
    assert "42" in said(live, session, "echo $((6*7))", "42"), real.log
    session.close()
    with pytest.raises(SignInError):
        r.ssh("10.0.0.2", ada, "wrong")


@pytest.mark.needs("telnetd", "/usr/sbin/inetutils-inetd")
def test_our_pc_uses_a_real_telnet_server(desk, ada):
    live, _, pc, real = desk
    real.file("inetd.conf", "2323 stream tcp nowait root /usr/sbin/telnetd telnetd\n")
    real.serve(f"/usr/sbin/inetutils-inetd -d {real.dir}/inetd.conf", 2323)
    t = pc.terminal()
    out = t.run("telnet 10.0.0.2 2323")
    assert "Connected to 10.0.0.2" in out, out + real.log
    for line, answer in (("", "login:"), (ada, "assword:"), ("engine", "$ "), ("echo $((6*7))", "42")):
        out = said(live, t.away, line, answer)
        assert answer in out, out + real.log


# --- company logins --------------------------------------------------------------------------------------------
@pytest.mark.needs("radclient")
def test_radclient_asks_our_server(desk):
    live, _, pc, real = desk
    pc.serve_radius(secret="between-us").add("ada", "a password of more than sixteen letters", privilege=15)
    for word, verdict in (("a password of more than sixteen letters", "Access-Accept"), ("wrong", "Access-Reject")):
        real.file("ask", f'User-Name = "ada"\nUser-Password = "{word}"\nMessage-Authenticator = 0x00\n')
        out = real.talk("radclient -x -t 3 -r 2 -f ask 10.0.0.3 auth between-us")
        assert f"Received {verdict}" in out, out
        assert ('Cisco-AVPair = "shell:priv-lvl=15"' in out) == (verdict == "Access-Accept"), out


@pytest.mark.needs("freeradius")
def test_our_router_asks_freeradius(desk):
    live, r, pc, real = desk
    d = real.dir
    real.run(f"cp -r /etc/freeradius/3.0 {d}/raddb; cd raddb; rm -f sites-enabled/* mods-enabled/eap")
    real.file("raddb/sites-enabled/lab", """
        server lab {
            listen {
                type = auth
                ipaddr = *
                port = 1812
            }
            authorize {
                files
                pap
            }
            authenticate {
                Auth-Type PAP {
                    pap
                }
            }
        }
        """)
    real.file("raddb/clients.conf", "client r1 {\n ipaddr = 10.0.0.0/24\n secret = between-us\n require_message_authenticator = yes\n}\n")
    real.file("raddb/mods-config/files/authorize", 'grace Cleartext-Password := "a long password of 33 characters!"\n'
              '      Service-Type = NAS-Prompt-User,\n      Cisco-AVPair = "shell:priv-lvl=15"\n')
    real.run("sed -i -E \"s/^\\s*(user|group) = freerad/#/\" raddb/radiusd.conf", check=False)
    real.serve(f"freeradius -X -d {d}/raddb", 1812, "udp")
    r.configure("aaa new-model\naaa authentication login default group radius local\naaa authorization exec default group radius local\n"
                "radius server main\n address ipv4 10.0.0.2 auth-port 1812 acct-port 1813\n key between-us")
    session = pc.ssh("10.0.0.1", "grace", "a long password of 33 characters!")
    assert "level is 15" in session.execute("show privilege"), real.log[-3000:]
    session.close()
    with pytest.raises(SignInError):
        pc.ssh("10.0.0.1", "grace", "wrong")


@pytest.mark.needs("perl")
def test_a_real_client_asks_our_tacacs_server(desk):
    if "ok" not in sh("perl -MAuthen::TacacsPlus -e 'print q(ok)'", check=False):
        pytest.skip("Authen::TacacsPlus is not installed")
    live, _, pc, real = desk
    pc.serve_tacacs("between-us").add("ada", "engine", privilege=15)
    real.file("ask.pl", """
        use Authen::TacacsPlus;
        for my $word ("engine", "wrong") {
            my $t = new Authen::TacacsPlus(Host => "10.0.0.3", Key => "between-us", Timeout => 5) or die Authen::TacacsPlus::errmsg();
            print "$word: ", ($t->authen("ada", $word) ? "yes" : "no"), "\\n";
            print "pap $word: ", ($t->authen("ada", $word, &Authen::TacacsPlus::TAC_PLUS_AUTHEN_TYPE_PAP) ? "yes" : "no"), "\\n";
            $t->close();
        }
        """)
    out = real.talk("perl ask.pl")
    assert "engine: yes" in out.split("pap")[0] and "\nwrong: no" in out, out


# --- files ------------------------------------------------------------------------------------------------------
@pytest.mark.needs("tftp")
def test_tftp_client_uses_our_server(desk):
    live, _, pc, real = desk
    pc.serve_tftp()
    text = "hostname r9\n" * 300
    real.file("r9.cfg", text)
    out = real.talk("tftp 10.0.0.3 -m binary -c put r9.cfg")
    assert pc.read_file("/srv/tftp/r9.cfg") == text, out
    real.talk("tftp 10.0.0.3 -m binary -c get r9.cfg back.cfg")
    assert (real.dir / "back.cfg").read_text() == text


@pytest.mark.needs("/usr/sbin/in.tftpd")
def test_our_router_saves_to_a_real_tftp_server(desk):
    live, r, _, real = desk
    real.run("mkdir box; chmod 777 box")
    real.serve(f"/usr/sbin/in.tftpd -L -4 -a 10.0.0.2 -c -u root -s {real.dir}/box", 69, "udp")
    out = cli(r, "copy running-config tftp://10.0.0.2/r1.cfg", "", "")
    saved = (real.dir / "box" / "r1.cfg").read_text()
    assert "bytes copied" in out and "hostname r1" in saved, out
    (real.dir / "box" / "more.cfg").write_text("interface g0/0\n description from afar\n")
    out = cli(r, "copy tftp://10.0.0.2/more.cfg running-config", "", "")
    assert "description from afar" in r.running_config, out
