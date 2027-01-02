"""DNS: zones, servers that find names from the root down, backup servers, BIND's files, the log, Windows and Cisco."""
import pytest

from spectrenet import PC, Network, Router, Switch
from spectrenet.errors import ConfigurationError
from spectrenet.labs import LABS
from spectrenet.packets.dns import DnsMessage, DnsQuestion, DnsRecord
from spectrenet.services.zones import Zone, ZoneFileError, check_zone, read_zone, write_zone


def office(**more):
    """A root server, one for office.test with a backup, one that finds names, and somebody who asks."""
    net = Network(seed=3)
    switch = net.add(Switch("sw"))
    switch.configure("interface range g0/1 - 8\n spanning-tree portfast")
    names = ("root", "ns1", "ns2", "res", "me")
    pcs = [net.add(PC(name, f"10.0.0.{n}/24", dns="10.0.0.4")) for n, name in enumerate(names, 1)]
    for pc in pcs:
        net.connect(pc, switch)
    root, ns1, ns2, res, me = pcs
    top = root.serve_dns().add_zone("", {"a.root": "10.0.0.1"}, ns="a.root.")
    for n in (1, 2):
        top.add("office.test.", f"ns{n}.office.test.", "NS")
        top.add(f"ns{n}.office.test.", f"10.0.0.{n + 1}")
    zone = ns1.serve_dns().add_zone("office.test", {"www": ["10.0.0.9", "10.0.0.10"], "mail": "10.0.0.8", "ns2": "10.0.0.3", "*.wild": "10.0.0.7"}, **more)
    zone.add("@", "ns2", "NS")
    zone.add("@", "10 mail", "MX")
    zone.add("alias", "www", "CNAME")
    ns2.serve_dns().add_zone("office.test", primaries="10.0.0.2")
    res.serve_dns(recursion=True).use_roots({"a.root": "10.0.0.1"})
    net.run(5)
    return net, zone, me.terminal().execute


def root_shell(pc):
    shell = pc.terminal().execute
    shell("sudo su")
    return shell


# --- zones ---------------------------------------------------------------------------------------------------------------
def test_a_zone_file_reads_back_as_it_was_written():
    text = ("$TTL 1h\n@ IN SOA ns1 h ( 7 1h 15m 1w 5m )\n  NS ns1\n  MX 10 mail.example.\n  TXT \"two words\" \"a \\\"b\\\"\"\n  CAA 0 issue \"ca.test\"\n"
            "ns1 300 A 10.0.0.1\n_sip._udp SRV 1 2 5060 ns1\n$GENERATE 1-3 pc$ A 10.0.1.$\n$ORIGIN deep.office.test.\na AAAA 2001:db8::1\n")
    records, notes = read_zone(text, "office.test")
    zone = Zone("office.test")
    zone.records = records
    assert not notes and not check_zone(zone, "x") and zone.serial == 7
    assert zone.at("a.deep.office.test", "AAAA") and zone.at("pc2.office.test", "A")[0].value == "10.0.1.2"
    again, _ = read_zone(write_zone(zone), "office.test")
    assert set(again) == set(records)


@pytest.mark.parametrize("line, why", [("www IN A 10.0.0.256", "bad dotted quad"), ("www IN AA 10.0.0.1", "unknown RR type 'AA'"), ("www IN MX mail", "near 'mail'"),
                                       ("www IN CNAME a\nwww IN A 10.0.0.1", "CNAME and other data")])
def test_mistakes_in_a_zone_file_are_named(line, why):
    with pytest.raises(ZoneFileError) as found:
        read_zone(f"$TTL 60\n@ SOA a h 1 1 1 1 1\n@ NS a\na A 10.0.0.1\n{line}\n", "office.test", "db.x")
    assert why in "\n".join(found.value.lines)


def test_messages_survive_the_wire():
    records = tuple(DnsRecord("x.test", t, v, 60) for t, v in (("A", "10.0.0.1"), ("MX", "10 mail.test"), ("SRV", "1 2 3 a.test"), ("CAA", '0 issue "ca"'),
                                                               ("SOA", "a.test h.test 1 2 3 4 5"), ("TXT", '"one" "two"')))
    message = DnsMessage(7, DnsQuestion("x.test", "ANY"), records, True, authoritative=True, authority=(DnsRecord("test", "NS", "a.test"),),
                         additional=(DnsRecord("a.test", "AAAA", "2001:db8::1"),), recurse=False, available=False, edns=1232, cookie=b"12345678")
    assert DnsMessage.decode(message.encode()) == message


# --- servers ----------------------------------------------------------------------------------------------------------------
def test_names_are_found_from_the_root_down_and_remembered():
    net, _, me = office()
    asked = []
    net["ns1"].dns_server.watchers.append(lambda *a: asked.append(a))
    net["ns2"].dns_server.watchers.append(lambda *a: asked.append(a))
    out = me("dig alias.office.test")
    assert "status: NOERROR" in out and "flags: qr rd ra;" in out and "CNAME\twww.office.test." in out and "10.0.0.9" in out and "10.0.0.10" in out
    count = len(asked)
    assert count and me("dig +short mail.office.test") == "10.0.0.8" and len(asked) > count
    count = len(asked)
    net.run(100)
    assert "\t3499\t" in me("dig alias.office.test +noall +answer") and len(asked) == count
    assert "NXDOMAIN" in me("dig nope.office.test") and me("dig +short x.wild.office.test") == "10.0.0.7"
    assert me("dig +trace www.office.test").count("Received") == 3


def test_a_backup_server_follows_and_takes_over():
    net, zone, me = office(refresh=100, retry=50, expire=300)
    copy = net["ns2"].dns_server.zones["office.test"]
    copied = []
    net.events.on("dns.copied", copied.append)
    assert copy.serial == zone.serial and len(copy) == len(zone)
    zone.add("new", "10.0.0.20")
    net.run(10)
    assert copy.at("new.office.test", "A") and copied and copied[-1].data["serial"] == zone.serial
    with pytest.raises(ConfigurationError):
        copy.add("x", "10.0.0.1")
    net["ns1"].power_off()
    assert me("dig +short new.office.test") == "10.0.0.20"
    net.run(400)
    assert "SERVFAIL" in me("dig @10.0.0.3 new.office.test")  # without news, a copy is only good for so long


def test_who_may_ask_and_copy():
    net, _, me = office(allow_transfer=["10.0.0.3"])
    assert "Transfer failed." in me("dig @10.0.0.2 office.test axfr") and "XFR size: 12 records" in me("dig @10.0.0.3 office.test axfr")
    assert "REFUSED" in me("dig @10.0.0.2 other.test")
    net["res"].dns_server.allow_recursion = ("10.0.0.2",)
    assert "REFUSED" in me("dig www.office.test")


# --- BIND's files --------------------------------------------------------------------------------------------------------------
def test_the_files_show_what_python_did_and_then_decide():
    net, _, me = office()
    shell = root_shell(net["ns1"])
    assert 'zone "office.test"' in shell("cat /etc/bind/named.conf.local") and "10 mail" in shell("cat /etc/bind/db.office.test")
    assert not shell("named-checkconf -z").count("not loaded")
    shell("echo 'printer IN A 10.0.0.30' >> /etc/bind/db.office.test")
    assert me("dig +short @10.0.0.2 printer.office.test") == ""
    assert "queued" in shell("rndc reload office.test") and me("dig +short @10.0.0.2 printer.office.test") == "10.0.0.30"
    net.run(5)
    assert not net["ns2"].dns_server.zones["office.test"].at("printer.office.test", "A")  # nobody raised the serial number
    assert "unchanged" in shell("journalctl -u named -n 20")
    shell("sed -i -E 's/[0-9]+ +; serial/2099010101 ; serial/' /etc/bind/db.office.test; rndc reload office.test")
    net.run(5)
    assert net["ns2"].dns_server.zones["office.test"].at("printer.office.test", "A")


def test_a_broken_configuration_keeps_the_server_from_starting():
    net, _, me = office()
    shell = root_shell(net["ns1"])
    shell("echo 'options { bogus' > /etc/bind/named.conf.options")
    assert "rndc: 'reload' failed" in shell("rndc reload") and me("dig +short @10.0.0.2 mail.office.test") == "10.0.0.8"
    assert "control process exited" in shell("systemctl restart named") and "failed" in shell("systemctl status named")
    assert "connection refused" in me("dig @10.0.0.2 mail.office.test") and "connection refused" in shell("rndc status")


def test_a_server_from_nothing_with_its_own_log():
    net, _, me = office()
    pc = net["me"]
    shell = root_shell(pc)
    pc.system.packages.add("bind9-utils")
    pc.system.packages.add("bind9")
    shell("cat > /etc/bind/named.conf.local <<'END'\nzone \"home.test\" { type primary; file \"/etc/bind/db.home\"; };\nlogging {\n  channel asked {\n"
          "    file \"/var/log/named/query.log\" versions 2 size 2k;\n    print-time yes;\n  };\n  category queries { asked; };\n};\nEND")
    shell("printf '$TTL 1h\\n@ SOA ns h 1 1h 1h 1w 1h\\n@ NS ns\\nns A 10.0.0.5\\n' > /etc/bind/db.home")
    shell("mkdir -p /var/log/named; chown bind:bind /var/log/named")
    assert not shell("systemctl restart named") and shell("dig +short @127.0.0.1 ns.home.test") == "10.0.0.5"
    assert "(ns.home.test): query: ns.home.test IN A +E(0)K (127.0.0.1)" in shell("cat /var/log/named/query.log")
    for _ in range(40):
        shell("dig +short @127.0.0.1 ns.home.test")
    assert {"query.log", "query.log.0", "query.log.1"} <= set(shell("ls /var/log/named").split())
    shell("rndc querylog off")
    before = shell("cat /var/log/named/query.log")
    shell("dig +short @127.0.0.1 ns.home.test")
    assert shell("cat /var/log/named/query.log") == before
    pc.restart()
    net.run(60)
    assert pc.terminal().execute("dig +short @127.0.0.1 ns.home.test") == "10.0.0.5"


def test_rndc_needs_root():
    net, _, _ = office()
    shell = net["ns1"].terminal().execute
    assert "permission denied" in shell("rndc status") and "up and running" in shell("sudo rndc status")
    assert shell("sudo su") == "" and shell("whoami") == "root"


def test_everything_survives_a_lab_file(tmp_path):
    net, _, _ = office()
    net["res"].system.names.log_questions("/var/log/named/query.log")
    root_shell(net["ns1"])("echo 'late IN A 10.0.0.44' >> /etc/bind/db.office.test; rndc reload")
    net.save(tmp_path / "lab.json")
    again = Network.load(tmp_path / "lab.json")
    again.run(5)
    me = again["me"].terminal().execute
    assert me("dig +short @10.0.0.2 late.office.test") == "10.0.0.44" and "10.0.0.9" in me("dig +short www.office.test")
    assert "www.office.test IN A" in again["res"].read_file("/var/log/named/query.log")
    assert again["ns2"].dns_server.zones["office.test"].next_look > 3000


# --- Windows, a router, and the tools ------------------------------------------------------------------------------------------
def test_a_dns_server_on_windows():
    net, _, _ = office()
    win = net.add(PC("win", "10.0.0.20/24", os="windows", dns="10.0.0.20"))
    net.connect(win, net["sw"])
    net.run(5)
    shell = win.terminal().execute
    shell("powershell")
    assert "DNS Server" in shell("Install-WindowsFeature DNS")
    for line in ("Add-DnsServerPrimaryZone -Name win.test -ZoneFile win.test.dns", "Add-DnsServerPrimaryZone -NetworkID 10.0.0.0/24 -ZoneFile back.dns",
                 "Add-DnsServerResourceRecordA -ZoneName win.test -Name www -IPv4Address 10.0.0.30 -CreatePtr",
                 "Add-DnsServerResourceRecord -MX -ZoneName win.test -Name . -MailExchange mail.win.test -Preference 5",
                 "Add-DnsServerForwarder -IPAddress 10.0.0.4", "Set-DnsServerDiagnostics -All $true"):
        assert shell(line) == "", line
    assert "www.win.test" in shell("nslookup 10.0.0.30") and "MX preference = 5, mail exchanger = mail.win.test" in shell("nslookup -type=mx win.test")
    assert "Non-authoritative answer" in shell("nslookup mail.office.test") and "mail.office.test" in shell("Show-DnsServerCache")
    log = win.read_file("C:\\Windows\\System32\\dns\\dns.log")
    assert "(4)mail(6)office(4)test(0)" in log and " Snd 10.0.0.20" in log
    assert "www" in win.read_file("C:\\Windows\\System32\\dns\\win.test.dns")
    assert "already exists" in shell("Add-DnsServerPrimaryZone -Name win.test -ZoneFile x")
    shell("Remove-DnsServerResourceRecord -ZoneName win.test -Name www -RRType A -Force")
    assert "Non-existent domain" in shell("nslookup www.win.test")


def test_a_router_answers_names():
    net, _, me = office()
    r1 = net.add(Router("r1", {"g0/0": "10.0.0.50/24"}))
    net.connect(r1, net["sw"])
    net.run(5)
    r1.configure("ip host printer.office.test 10.0.0.60\nip name-server 10.0.0.4\nip dns server")
    assert me("dig +short @10.0.0.50 printer.office.test") == "10.0.0.60" and me("dig +short @10.0.0.50 mail.office.test") == "10.0.0.8"
    shell = r1.terminal().execute
    shell("enable")
    assert "mail.office.test" in shell("show hosts") and "ip dns server" in shell("show running-config")
    shell("clear host *")
    assert "mail.office.test" not in shell("show hosts")
    r1.configure("no ip dns server")
    assert "connection refused" in me("dig @10.0.0.50 mail.office.test")


def test_nslookup_goes_on_asking():
    net, _, _ = office()
    t = net["me"].terminal()
    t.execute("nslookup")
    assert t.prompt == "> "
    t.execute("set type=mx")
    assert "mail exchanger = 10 mail.office.test." in t.execute("office.test")
    assert "Default server: 10.0.0.2" in t.execute("server 10.0.0.2")
    t.execute("exit")
    assert t.prompt != "> "


def test_the_lab_has_a_secret_and_a_mistake():
    net = LABS["dns"]()
    net.run(130)
    ada = net["ada"].terminal().execute
    assert "SERVFAIL" in ada("dig www.shop.test") and "found the way" in ada("curl http://www.office.test/")
    log = net["resolver"].terminal().execute("grep badname /var/log/named/query.log")
    assert log.count("10.0.0.") >= 2 and str(next(iter(net["kiosk"].interfaces.values())).ip) in log


def test_checkzone_looks_outside_the_zone():
    net = Network()
    pc, dns = net.add(PC("pc", "10.0.0.2/24", dns="10.0.0.1")), net.add(PC("dns", "10.0.0.1/24"))
    net.connect(pc, dns)
    dns.serve_dns().add_zone("example.net", {"here": "10.9.9.9"}).add("nick", "here", "CNAME")
    pc.system.packages.add("bind9-utils")
    shell = pc.terminal().execute
    shell("cat > zone <<'X'\n$TTL 1h\n@ IN SOA ns1 h 1 1 1 1 1\n IN NS ns1\n IN MX 1 here.example.net.\n IN MX 2 gone.example.net.\n IN MX 3 nick.example.net.\nns1 IN A 10.0.0.1\n"
          "branch IN NS ns.branch\nX")
    label = "zone office.test/IN: "
    glue = f"{label}branch.office.test/NS 'ns.branch.office.test' has no REQUIRED GLUE address records (A or AAAA)"
    assert shell("named-checkzone office.test zone").splitlines() == [
        f"{label}office.test/MX 'gone.example.net' (out of zone) has no addresses records (A or AAAA)",
        f"{label}office.test/MX 'nick.example.net' (out of zone) is a CNAME 'here.example.net' (illegal)", glue,
        f"{label}getaddrinfo(ns.branch.office.test) failed: Temporary failure in name resolution", f"{label}loaded serial 1", "OK"]
    assert shell("named-checkzone -i local office.test zone").splitlines() == [glue, f"{label}loaded serial 1", "OK"]
