"""Passwords, accounts, Telnet, SSH, login servers, restarts and saving over TFTP."""
import json
import random

import pytest

from spectrenet import PC, Firewall, Network, Router, SpectreError, Switch
from spectrenet.__main__ import Shell
from spectrenet.errors import ConfigurationError, SignInError, TcpRefusedError
from spectrenet.keys import Ed25519, Rsa, signed_by
from spectrenet.lab import network_from_dict, network_to_dict
from spectrenet.labs import office
from spectrenet.logins import fits, hide, reveal, scramble
from spectrenet.ssh import SshClient, SshServer

LINES = "line vty 0 4\n login local\n transport input ssh telnet\n"
SSH = "ip domain-name lab.test\nusername ada privilege 15 secret engine\nusername eve secret looking\n" \
      "crypto key generate rsa modulus 1024\n" + LINES


def cli(device, *lines):
    t = device.terminal()
    return "\n".join(t.execute(line) for line in lines)


def reloaded(net):
    """Saving, loading and saving again must change nothing."""
    saved = network_to_dict(net)
    again = network_from_dict(json.loads(json.dumps(saved)))
    assert network_to_dict(again) == saved
    again.converge()
    return again


@pytest.fixture
def net():
    """Two PCs and r1 on one network, and r2 behind r1."""
    net = Network(3)
    net.add(PC("pc1", "10.0.0.5/24", "10.0.0.1"))
    net.add(PC("srv", "10.0.0.9/24", "10.0.0.1"))
    net.add(Router("r1", {"g0/0": "10.0.0.1/24", "g0/1": "10.9.0.1/24"}))
    net.add(Router("r2", {"g0/0": "10.9.0.2/24"})).configure("ip route 0.0.0.0 0.0.0.0 10.9.0.1")
    net.add(Switch("sw")).configure("spanning-tree mode rapid-pvst\ninterface range g0/1 - 3\n spanning-tree portfast")
    for name in ("pc1", "srv", "r1:g0/0"):
        net.connect(name, "sw")
    net.connect("r1:g0/1", "r2:g0/0")
    net.converge()
    return net


# --- secrets ----------------------------------------------------------------------------------------
def test_scrambled_passwords_are_the_usual_ones():
    # what "openssl passwd -6 -salt saltstring" and "openssl passwd -1 -salt abcd" say
    assert scramble("Hello world!", "saltstring", "6") == (
        "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uB"
        "nIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1")
    kept = "$1$abcd$UEXqFFpPEXv.ODevjeHae0"
    assert scramble("ghost", "abcd", "1") == kept and fits("ghost", kept) and not fits("Ghost", kept)
    assert reveal(hide("cisco", 7)) == "cisco" and reveal("0822455D0A16") == "cisco"


def test_keys_prove_what_they_should():
    ghost = Ed25519(bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"))
    assert ghost.public.hex() == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"  # RFC 8032
    for key in (ghost, Rsa(1024, b"seed")):
        signature = key.sign(b"boo")
        assert signed_by(key.blob, b"boo", signature) and not signed_by(key.blob, b"bop", signature)
    assert Rsa(1024, b"seed").blob == Rsa(1024, b"seed").blob != Rsa(1024, b"other").blob
    with pytest.raises(ConfigurationError):
        Rsa(100, b"seed")


@pytest.mark.parametrize("piece", [1, 7, 100000])
def test_ssh_ends_agree_whatever_the_pieces(piece):
    """The two ends without a network between them, given their bytes in small or large pieces."""
    dice, heard, ways = random.Random(5), [], {"server": [], "client": []}
    server = SshServer(lambda d: ways["client"].append(d), dice, Ed25519(b"k" * 32), 3, "")
    client = SshClient(lambda d: ways["server"].append(d), dice, "ada")
    server.on_login = lambda user, how, proof: server.welcome() if proof == "engine" else server.refuse()
    client.on_ask = lambda found: client.answer("engine")
    server.on_shell = lambda command: server.data(b"hello\n" * 9000)
    client.on_data = heard.append
    server.start(), client.start()
    while ways["server"] or ways["client"]:
        for name, end in (("server", server), ("client", client)):
            data, ways[name] = b"".join(ways[name]), []
            for n in range(0, len(data), piece):
                end.receive(data[n:n + piece])
    assert b"".join(heard) == b"hello\n" * 9000


def test_ssh_survives_nonsense():
    dice = random.Random(9)
    for n in range(300):
        said, over = [], []
        server = SshServer(said.append, dice, Ed25519(b"k" * 32), 3, "")
        server.on_end = over.append
        server.start()
        server.receive(b"SSH-2.0-x\r\n" * (n % 2) + dice.randbytes(dice.randrange(1, 300)))
        assert len(over) <= 1


# --- the console ----------------------------------------------------------------------------------------
def test_enable_asks_for_the_secret(net):
    r1 = net["r1"]
    r1.configure("enable secret boss")
    t = r1.terminal()
    t.execute("enable")
    assert t.prompt == "Password: " and t.hidden
    assert t.run("no\nno\nno") == "Password: \nPassword: \nPassword: \n% Bad secrets\n"[:-1] and t.prompt == "r1>"
    t.run("enable\nboss")
    assert t.prompt == "r1#" and not t.hidden
    assert "boss" not in r1.running_config and "enable secret 5 $1$" in r1.running_config
    r1.configure("no enable secret\nenable password open\nservice password-encryption")
    assert "enable password 7 " in r1.running_config and "open" not in r1.running_config
    assert cli(r1, "enable", "open", "show privilege").endswith("Current privilege level is 15")


def test_the_console_wants_to_know_who_is_there(net):
    r1 = net["r1"]
    r1.configure("username ada privilege 15 secret engine\nline con 0\n login local\nbanner motd #Keep out#")
    shell = Shell(net)
    assert "User Access Verification" in shell.execute("use r1") and shell.prompt == "Username: "
    shell.execute("ada")
    assert shell.hidden
    assert "% Login invalid" in shell.execute("no") and not shell.hidden
    shell.execute("exit")
    assert shell.prompt == "lab> "
    shell.execute("use r1"), shell.execute("ada"), shell.execute("engine")
    assert shell.prompt == "r1#"
    shell.execute("exit"), shell.execute("use r1")
    assert shell.prompt == "Username: "  # whoever comes next has to say it again


# --- Telnet ------------------------------------------------------------------------------------------------
def test_telnet_is_shut_until_a_password_is_set(net):
    assert "Password required, but none set" in cli(net["pc1"], "telnet 10.0.0.1")
    r1 = net["r1"]
    r1.configure("line vty 0 4\n password ghost\n login")
    out = net["pc1"].terminal().run("telnet 10.0.0.1\nghost\nshow users\nenable\nexit")
    assert "Connected to 10.0.0.1." in out and "10.0.0.5" in out and "% No password set" in out
    assert out.endswith("Connection closed by foreign host.")
    r1.configure("line vty 0 4\n transport input none")
    with pytest.raises(TcpRefusedError):
        net["pc1"].telnet("10.0.0.1")


def test_telnet_shows_the_password_to_anyone_and_ssh_does_not(net):
    net["r1"].configure(SSH)
    seen = []
    net.events.on("frame.received", lambda e: seen.append(e.raw))
    t = net["pc1"].telnet("10.0.0.1")
    t.execute("ada"), t.execute("engine")
    assert t.prompt == "r1#"
    assert b"engine" in b"".join(seen)
    t.close(), seen.clear()
    s = net["pc1"].ssh("10.0.0.1", "ada", "engine")
    assert "10.0.0.1" in s.execute("show ip interface brief")
    s.close()
    whole = b"".join(seen)
    assert b"engine" not in whole and b"GigabitEthernet" not in whole and b"curve25519-sha256" in whole


def test_sessions_inside_sessions(net):
    for name in ("r1", "r2"):
        net[name].configure("enable secret boss\nline vty 0 4\n password ghost\n login")
    t = net["pc1"].terminal()
    out = t.run("telnet 10.0.0.1\nghost\nenable\nboss\ntelnet 10.9.0.2\nghost")
    assert "Trying 10.9.0.2 ... Open" in out and t.prompt == "r2>"
    assert "10.9.0.1" in t.execute("show users")
    t.execute("^^x")
    assert t.prompt == "r1#" and "10.9.0.2" in t.execute("show sessions")
    t.execute("resume 1")
    assert t.prompt == "r2>"
    assert "[Connection to 10.9.0.2 closed by foreign host]" in t.execute("exit") and t.prompt == "r1#"
    t.run("telnet 10.9.0.2\nghost")
    net["r1"]["g0/1"].set_admin(False)
    t.execute("show clock")  # waits until TCP gives up on r2
    assert t.prompt == "r1#" and "GigabitEthernet0/0" in t.execute("show ip interface brief")


def test_a_quiet_line_is_closed_and_lines_run_out(net):
    net["r1"].configure("line vty 0 4\n password ghost\n login\n exec-timeout 1 30")
    first = net["pc1"].telnet("10.0.0.1")
    first.execute("ghost")
    more = [net["pc1"].telnet("10.0.0.1") for _ in range(4)]
    with pytest.raises(TcpRefusedError):
        net["pc1"].telnet("10.0.0.1")
    net.run(60)
    assert "vty 4" in first.execute("show users")
    net.run(45)
    assert all(s.closed for s in more) and not first.closed
    net.run(60)
    assert first.closed and not net["r1"].doors.desks


# --- SSH -------------------------------------------------------------------------------------------------------
def test_ssh_needs_a_key_first(net):
    r1, pc = net["r1"], net["pc1"]
    r1.configure("username ada privilege 15 secret engine\n" + LINES)
    assert "Connection refused" in cli(pc, "ssh ada@10.0.0.1")
    assert "Please define a domain-name first" in cli(r1, "enable", "configure terminal", "crypto key generate rsa modulus 1024")
    assert "SSH Disabled" in cli(r1, "show ip ssh")
    r1.configure("ip domain-name lab.test\ncrypto key generate rsa modulus 1024\nip ssh time-out 60\n"
                 "ip ssh authentication-retries 2\nip ssh version 2")
    assert "SSH Enabled - version 2.0\nAuthentication timeout: 60 secs; Authentication retries: 2" in cli(r1, "show ip ssh")
    t = pc.terminal()
    out = t.run("ssh ada@10.0.0.1\nmaybe\nyes\nno\nengine\nshow ssh\nexit")
    assert "can't be established" in out and "Please type 'yes', 'no'" in out and "Permission denied, please try again" in out
    assert "Session started       ada" in out and out.endswith("Connection to 10.0.0.1 closed.")
    assert "10.0.0.1 ssh-rsa " in pc.read_file("/home/user/.ssh/known_hosts")
    out = t.run("ssh ada@10.0.0.1 show clock\nengine")
    assert "established" not in out and "UTC" in out and t.prompt.startswith("user@pc1")


def test_a_changed_host_key_is_noticed(net):
    r1, pc = net["r1"], net["pc1"]
    r1.configure(SSH)
    t = pc.terminal()
    t.run("ssh ada@10.0.0.1 show clock\nyes\nengine")
    r1.configure("crypto key generate rsa modulus 768")
    out = t.execute("ssh ada@10.0.0.1")
    assert "REMOTE HOST IDENTIFICATION HAS CHANGED" in out and "Host key verification failed" in out
    out = t.run("ssh-keygen -R 10.0.0.1\nssh ada@10.0.0.1")
    assert "can't be established" in out


def test_rights_follow_the_account(net):
    net["r1"].configure(SSH)
    s = net["pc1"].ssh("10.0.0.1", "eve", "looking")
    assert s.prompt == "r1>" and "Invalid input" in s.execute("configure terminal")
    s.close()
    with pytest.raises(SignInError):
        net["pc1"].ssh("10.0.0.1", "eve", "engine")
    with pytest.raises(SignInError):
        net["pc1"].ssh("10.0.0.1", "nobody", "")
    refused = []
    net.events.on("login.refused", refused.append)
    with pytest.raises(SignInError):
        net["srv"].ssh("10.0.0.1", "ada", "wrong")
    assert [(e.user, e.source, e.protocol) for e in refused] == [("ada", "10.0.0.9", "ssh")]


def test_only_some_may_knock(net):
    net["r1"].configure(SSH + " access-class 10 in\naccess-list 10 permit 10.0.0.9")
    assert "Connection refused" in cli(net["pc1"], "ssh ada@10.0.0.1")
    net["srv"].ssh("10.0.0.1", "ada", "engine").close()
    again = reloaded(net)
    again["srv"].ssh("10.0.0.1", "ada", "engine").close()


def test_linux_computers_with_keys(net):
    pc, srv = net["pc1"], net["srv"]
    srv.serve_ssh({"ann": "secret"})
    t = pc.terminal()
    out = t.run("ssh ann@10.0.0.9\nyes\nsecret\nwhoami\necho boo > note.txt\nexit\nssh-keygen\n\n\n\nssh-copy-id ann@10.0.0.9\nsecret")
    assert "ann@srv:~$ whoami\nann" in out and "Number of key(s) added: 1" in out
    assert srv.read_file("/home/user/note.txt") == "boo\n"
    assert t.execute("ssh ann@10.0.0.9 cat note.txt") == "boo"  # no password any more
    assert "-----BEGIN OPENSSH PRIVATE KEY-----" in pc.read_file("/home/user/.ssh/id_ed25519")
    out = t.run("ssh ann@10.0.0.9\npasswd\nwrong\npasswd\nsecret\nnew one\nnew one\nexit")
    assert "Authentication token manipulation error" in out and "password updated successfully" in out
    srv.write_file("/home/user/.ssh/authorized_keys", "")
    srv.ssh("10.0.0.9", "ann", "new one").close()
    again = reloaded(net)
    again["pc1"].ssh("10.0.0.9", "ann", "new one").close()


def test_firewall_lets_managers_in_from_where_it_was_told():
    net = Network()
    fw = net.add(Firewall("fw"))
    fw.configure("interface g0/0\n nameif inside\n ip address 10.0.0.1 255.255.255.0\n no shutdown\n"
                 "interface g0/1\n nameif outside\n ip address 203.0.113.1 255.255.255.0\n no shutdown\n"
                 "username ada password engine privilege 15\nenable password boss\ncrypto key generate rsa modulus 1024\n"
                 "aaa authentication ssh console LOCAL\nssh 10.0.0.0 255.255.255.0 inside")
    net.add(PC("pc", "10.0.0.5/24"))
    net.add(PC("out", "203.0.113.5/24"))
    net.connect("pc", "fw:g0/0")
    net.connect("out", "fw:g0/1")
    net.converge()
    out = net["pc"].terminal().run("ssh ada@10.0.0.1\nyes\nengine\nenable\nboss\nshow curpriv\nexit")
    assert "Username : ada" in out and "Current privilege level : 15" in out
    with pytest.raises(SpectreError):
        net["out"].ssh("203.0.113.1", "ada", "engine")
    again = reloaded(net)
    again["pc"].ssh("10.0.0.1", "ada", "engine").close()


# --- other makers --------------------------------------------------------------------------------------------
MAKERS = {
    "eos": ("enable\nconfigure\nusername ada privilege 15 secret engine\nusername eve privilege 1 secret looking\n"
            "interface Ethernet1\nno switchport\nip address 10.0.0.1/24", "show users", "configure", "Invalid input"),
    "junos": ("configure\nset interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24\nset system services ssh\n"
              "set system login user ada class super-user authentication plain-text-password\nengine\nengine\n"
              "set system login user eve class read-only authentication plain-text-password\nlooking\nlooking\ncommit",
              "show system users", "configure", "permission denied"),
    "routeros": ("/ip/address/add address=10.0.0.1/24 interface=ether1\n/user/add name=ada group=full password=engine\n"
                 "/user/add name=eve group=read password=looking", "/ip/address/print",
                 "/ip/address/add address=1.1.1.1/24 interface=ether2", "not enough permissions"),
}


@pytest.mark.parametrize("os", list(MAKERS))
def test_other_makers_have_accounts_too(os):
    script, look, change, refusal = MAKERS[os]
    net = Network()
    net.add(PC("pc", "10.0.0.5/24"))
    r = net.add(Router("r1", os=os))
    net.connect("pc", r.ports[0])
    r.terminal().run(script)
    net.converge()
    for world in (net, reloaded(net)):
        s = world["pc"].ssh("10.0.0.1", "eve", "looking")
        assert "eve" in s.execute(look) or "10.0.0.1" in s.execute(look)
        assert refusal in s.execute(change)
        s.close()
        world["pc"].ssh("10.0.0.1", "ada", "engine").close()
        with pytest.raises(SignInError):
            world["pc"].ssh("10.0.0.1", "ada", "looking")
    t = r.terminal()
    assert t.prompt.strip().lower().endswith("login:")
    t.run("ada\nengine")
    assert "ada@" in t.prompt or os == "eos"
    assert "engine" not in r.configuration.replace("password=engine", "")


# --- login servers ----------------------------------------------------------------------------------------------
AAA = """
username local privilege 15 secret own
aaa new-model
aaa authentication login default group {0} local
aaa authorization exec default group {0} local
"""


@pytest.mark.parametrize("kind", ["radius", "tacacs+"])
def test_one_place_for_everybodys_logins(net, kind):
    r1, srv = net["r1"], net["srv"]
    server = srv.serve_radius(secret="between-us") if kind == "radius" else srv.serve_tacacs("between-us")
    server.add("ada", "engine", privilege=15)
    server.add("eve", "looking", privilege=1)
    r1.configure(SSH + AAA.format(kind) + ("radius server main\n address ipv4 10.0.0.9 auth-port 1812 acct-port 1813\n"
                                           if kind == "radius" else "tacacs server main\n address ipv4 10.0.0.9\n")
                 + " key between-us")
    for world in (net, reloaded(net)):
        pc = world["pc1"]
        for name, word, prompt in (("ada", "engine", "r1#"), ("eve", "looking", "r1>")):
            s = pc.ssh("10.0.0.1", name, word)
            assert s.prompt == prompt
            s.close()
        with pytest.raises(SignInError):
            pc.ssh("10.0.0.1", "ada", "nope")
        with pytest.raises(SignInError):
            pc.ssh("10.0.0.1", "local", "own")  # the server answers, and does not know them
        world["srv"].power_off()
        s = pc.ssh("10.0.0.1", "local", "own")  # nobody answers, so the device's own accounts count
        assert s.prompt == "r1#"


def test_wrong_shared_secret_counts_as_silence(net):
    net["srv"].serve_radius(secret="between-us").add("ada", "engine", privilege=15)
    net["r1"].configure(SSH + AAA.format("radius") + "radius server main\n address ipv4 10.0.0.9 auth-port 1812 acct-port 1813\n key other")
    with pytest.raises(SignInError):
        net["pc1"].ssh("10.0.0.1", "ada", "wrong")
    net["pc1"].ssh("10.0.0.1", "local", "own").close()


# --- restarting and saving ------------------------------------------------------------------------------------------
def test_reload_forgets_what_was_not_saved(net):
    r1 = net["r1"]
    t = r1.terminal()
    t.run("enable\nconfigure terminal\nhostname kept\nend\nwrite memory\nconfigure terminal\nhostname lost\nend")
    out = t.run("reload\nno\n\nenable\nshow running-config | include hostname")
    assert "System configuration has been modified" in out and out.endswith("hostname kept")
    net.run(5)
    net["pc1"].ping("10.9.0.2", count=2)
    assert net["pc1"].ping("10.9.0.2", count=2).received == 2


def test_reload_in_a_few_minutes_can_be_called_off(net):
    r1 = net["r1"]
    t = r1.terminal()
    t.run("enable\nwrite memory\nconfigure terminal\nhostname lost\nend")
    t.run("reload in 5\nno\n\nshow reload")
    net.run(200)
    assert r1.hostname == "lost"
    t.execute("reload cancel")
    net.run(400)
    assert r1.hostname == "lost"
    for line in ("reload in 5", "no", ""):
        t.execute(line)
    net.run(400)
    assert r1.hostname == "r1" and net["pc1"].ping("10.0.0.1", count=3).received


def test_reload_ends_the_sessions_and_passwords_stay(net):
    r1 = net["r1"]
    r1.configure(SSH)
    cli(r1, "enable", "write memory")
    s = net["pc1"].ssh("10.0.0.1", "ada", "engine")
    r1.reload()
    net.run(60)
    with pytest.raises(SpectreError):
        s.execute("show clock")
        s.execute("show clock")
    net["pc1"].ssh("10.0.0.1", "ada", "engine").close()


def test_configurations_go_to_a_tftp_server_and_come_back(net):
    r1, srv = net["r1"], net["srv"]
    srv.serve_tftp()
    r1.configure("interface g0/0\n description before")
    out = cli(r1, "enable", "copy running-config tftp:", "10.0.0.9", "")
    assert "bytes copied" in out and "description before" in srv.read_file("/srv/tftp/r1-confg")
    r1.configure("interface g0/0\n description after")
    assert "bytes copied" in cli(r1, "enable", "copy tftp://10.0.0.9/r1-confg running-config", "")
    assert "description before" in r1.running_config
    assert "Error opening" in cli(r1, "enable", "copy tftp://10.0.0.9/nothing running-config", "")
    reloaded(net)


@pytest.mark.parametrize("line,want,never", [
    ("show running-config | include ^hostname", "hostname r1", "interface"),
    ("show running-config | section line vty", "line vty 0 4\n login", "hostname"),
    ("show ip interface brief | exclude 0/1", "GigabitEthernet0/0", "GigabitEthernet0/1"),
    ("show running-config | begin line con", "line vty 0 4", "hostname"),
    ("show ip interface brief | count Gigabit", "= 2", "10.0.0.1"),
    ("show inventory", "SIM-RTR", "Invalid"),
    ("show interfaces description", "Gi0/0", "Invalid"),
    ("show protocols", "Internet Protocol routing is enabled", "Invalid"),
])
def test_everyday_commands(net, line, want, never):
    out = cli(net["r1"], "enable", line)
    assert want in out and never not in out


# --- the sample office -----------------------------------------------------------------------------------------------------
def test_the_whole_office_from_pc1():
    net = office()
    net.converge()
    t = net["pc1"].terminal()
    for name in ("core", "sw1", "sw2", "r1"):
        out = t.run(f"ssh admin@{name}\nyes\noffice\nconfigure terminal\ninterface vlan 77\ndescription {name}\nend\n"
                    "show version\nexit" if name != "r1" else "ssh admin@r1\nyes\noffice\nshow ip route\nexit")
        assert f"{name}#" in out and out.endswith(f"Connection to {name} closed."), out
    assert all("description" in net[name].running_config for name in ("core", "sw1", "sw2"))


def test_every_session_leaves_nothing_behind(net):
    net["r1"].configure(SSH)
    for _ in range(12):  # more than there are lines
        s = net["pc1"].ssh("10.0.0.1", "ada", "engine")
        s.close()
        net.run(1)
    assert not net["r1"].doors.desks
