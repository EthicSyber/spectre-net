"""DNS against BIND 9.18: the same configuration and zone files on both sides, and each as the other's server."""
import difflib
import re
import shutil
import time
from ipaddress import IPv4Address
from pathlib import Path

import pytest

from spectrenet import PC, Network

FOLDER = "/var/cache/bind/realcheck"  # where AppArmor lets named read and write
KEY = 'key "try" { algorithm hmac-sha256; secret "c2ltdWxhdGVkLCBhbmQgbm8gc2VjcmV0IGF0IGFsbA=="; };\n'
CONTROL = KEY + 'controls { inet 127.0.0.1 port 953 allow { 127.0.0.1; } keys { "try"; }; };\n'  # root without its powers cannot read rndc.key
CONF = CONTROL + f'''options {{
    directory "{FOLDER}";
    listen-on {{ any; }};
    listen-on-v6 {{ none; }};
    recursion no;
    dnssec-validation no;
    pid-file none;
    session-keyfile none;
    notify no;
    allow-transfer {{ 10.0.0.0/24; }};
}};
logging {{
    channel asked {{ file "{FOLDER}/query.log" versions 2 size 1m; print-time yes; print-category yes; print-severity yes; }};
    category queries {{ asked; }};
    category query-errors {{ asked; }};
}};
zone "office.test" {{ type primary; file "db.office"; }};
zone "0.0.10.in-addr.arpa" {{ type primary; file "db.10.0.0"; }};
zone "shut.test" {{ type primary; file "db.office"; allow-query {{ 192.0.2.1; }}; allow-transfer {{ none; }}; }};
'''
OFFICE = '''$TTL 1h
@       IN SOA ns1 hostmaster ( 2027010101 1h 15m 1w 5m )
        IN NS  ns1
        IN NS  ns2
        IN MX  10 mail
        IN MX  20 mail2.example.net.
        IN TXT "v=spf1 mx -all"
        IN CAA 0 issue "ca.example.net"
        IN A   10.0.0.9
ns1     IN A   10.0.0.2
ns2     IN A   10.0.0.3
mail    IN A   10.0.0.8
        IN AAAA 2001:db8::8
www     300 IN A 10.0.0.9
alias   IN CNAME www
out     IN CNAME www.example.net.
*.wild  IN A   10.0.0.7
a.deep  IN A   10.0.0.6
branch  IN NS  ns.branch
ns.branch IN A 10.0.0.5
_sip._udp IN SRV 1 2 5060 mail
text    IN TXT "first part" "second \\"part\\""
$GENERATE 1-3 pc$ A 10.0.0.10$
'''
BACK = '''$TTL 1h
@ IN SOA ns1.office.test. hostmaster.office.test. 7 1h 15m 1w 5m
  IN NS ns1.office.test.
8 IN PTR mail.office.test.
9 IN PTR www.office.test.
'''
S = "@10.0.0.2"
DIG = f"""dig {S} www.office.test
dig {S} alias.office.test
dig {S} alias.office.test txt
dig {S} out.office.test
dig {S} nope.office.test
dig {S} deep.office.test
dig {S} x.wild.office.test
dig {S} office.test mx
dig {S} office.test ns
dig {S} office.test soa
dig {S} office.test caa
dig {S} _sip._udp.office.test srv
dig {S} text.office.test txt
dig {S} x.branch.office.test
dig {S} branch.office.test ns
dig {S} other.test
dig {S} -x 10.0.0.9
dig {S} www.office.test +norec
dig {S} www.office.test +tcp
dig {S} www.office.test aaaa +noall +answer +comments
dig {S} office.test mx +short
dig {S} www.office.test +short alias.office.test +short
dig {S} www.office.test +noedns
dig {S} www.office.test +nocookie
dig {S} www.office.test +ttlunits +noall +answer
dig {S} www.office.test +nottlid +noclass +noall +answer
dig {S} www.office.test +nocmd +nostats +nocomments
dig {S} office.test soa +multiline +noall +answer
dig {S} office.test any +noall +answer
dig {S} office.test axfr
dig {S} office.test axfr +noall +answer
dig {S} shut.test axfr
dig {S} www.office.test mail.office.test aaaa
dig {S} WWW.office.test +noall +answer
dig {S} www.office.test TYPE65
dig {S} www.office.test +bogus
dig @10.0.0.2 -p 53 -t a -q www.office.test
dig -v"""
HOST = """host office.test 10.0.0.2
host www.office.test 10.0.0.2
host alias.office.test 10.0.0.2
host nope.office.test 10.0.0.2
host other.test 10.0.0.2
host -t soa office.test 10.0.0.2
host -t ns office.test 10.0.0.2
host -t txt text.office.test 10.0.0.2
host -t srv _sip._udp.office.test 10.0.0.2
host -t srv www.office.test 10.0.0.2
host -t caa office.test 10.0.0.2
host 10.0.0.8 10.0.0.2
host 10.0.0.77 10.0.0.2
host -l office.test 10.0.0.2
host -l shut.test 10.0.0.2
host -v -t a www.office.test 10.0.0.2"""
NSLOOKUP = """nslookup www.office.test 10.0.0.2
nslookup mail.office.test 10.0.0.2
nslookup alias.office.test 10.0.0.2
nslookup nope.office.test 10.0.0.2
nslookup other.test 10.0.0.2
nslookup 10.0.0.9 10.0.0.2
nslookup 10.0.0.77 10.0.0.2
nslookup -type=mx office.test 10.0.0.2
nslookup -type=soa office.test 10.0.0.2
nslookup -type=ns office.test 10.0.0.2
nslookup -type=txt text.office.test 10.0.0.2
nslookup -type=srv _sip._udp.office.test 10.0.0.2
nslookup -type=caa office.test 10.0.0.2
nslookup -type=aaaa www.office.test 10.0.0.2
nslookup -type=any office.test 10.0.0.2
nslookup -debug www.office.test 10.0.0.2"""


def plain(text):
    """Take out times, numbers that are drawn, and the order of records that take turns."""
    for old, new in ((r"id: \d+", "id: N"), (r"DiG \S+", "DiG V"), (r"\d+ (msec|ms)\b", r"T \1"), (r"COOKIE: [0-9a-f]+", "COOKIE: C"), (r"WHEN: .*", "WHEN"),
                     (r"@0x[0-9a-f]+", "@H"), (r"#(?!53\b)\d+", "#P"), (r"(?m)^\d\d-\w{3}-\d{4} [\d:.]+", "DATE"), (r"query\.c:\d+", "query.c:N"), ("WWW", "www"), (r"bytes \d+\)", "bytes N)"),
                     ):
        text = re.sub(old, new, text)
    blocks = re.split(r"(\n\s*\n)", text)
    return "\n".join("\n".join(sorted(b.splitlines())) if "SECTION" in b or "\tIN\t" in b or " mail" in b or "nameserver =" in b or "name server" in b or "XFR" in b else b for b in blocks).strip()


def differences(commands, ours, theirs):
    wrong = []
    for command in commands.splitlines():
        a, b = plain(theirs(command)), plain(ours(command))
        if a != b:
            wrong.append("\n".join(difflib.unified_diff(a.splitlines(), b.splitlines(), f"real {command}", f"ours {command}", lineterm="", n=1)))
    assert not wrong, "\n\n".join(wrong)


def ours(files, name="names"):
    """Our computer with BIND and the same files."""
    net = Network()
    pc = net.add(PC(name, "10.0.0.2/24"))
    pc.serve_dns()
    shell = pc.terminal().execute
    shell("sudo su")
    shell(f"mkdir -p {FOLDER} && chown bind:bind {FOLDER}")
    for file, text in files.items():
        shell(f"cat > {FOLDER}/{file} <<'END'\n{text}END")
    shell(f"cat > {FOLDER}/key <<'END'\n{KEY}END")
    shell(f"echo 'include \"{FOLDER}/named.conf\";' > /etc/bind/named.conf")
    out = shell("systemctl restart named")
    assert not out.strip(), out + shell("journalctl -u named -n 20")
    return net, pc, shell


@pytest.fixture
def folder():
    shutil.rmtree(FOLDER, ignore_errors=True)
    path = Path(FOLDER)
    path.mkdir(parents=True)
    path.chmod(0o777)
    yield path
    shutil.rmtree(FOLDER, ignore_errors=True)


def named(live, host, files, folder, how="-g"):
    for name, text in {**files, "key": KEY}.items():
        (folder / name).write_text(text)
    return host.serve(f"named {how} -c {FOLDER}/named.conf", 53)


@pytest.mark.needs("named", "dig", "host", "nslookup", "rndc")
def test_bind_and_its_tools_say_the_same(live, folder):
    files = {"named.conf": CONF, "db.office": OFFICE, "db.10.0.0": BACK}
    host = live.host("bind")
    live.wire(live.add(PC("other", "10.0.0.1/24")), host, address="10.0.0.2/24")
    named(live, host, files, folder, "-f")  # "-g" would leave the log files empty
    _, _, shell = ours(files)

    def real(command):
        return host.run(command, check=False)
    differences(DIG + "\n" + HOST + "\n" + NSLOOKUP, shell, real)
    # what everybody asked stands in the log, in the same words
    differences(f"cat {FOLDER}/query.log", shell, real)
    differences(f"""rndc -k {FOLDER}/key zonestatus nope.test
rndc -k {FOLDER}/key reload nope.test
rndc -k {FOLDER}/key reload office.test
rndc -k {FOLDER}/key bogus
rndc -k {FOLDER}/key querylog
rndc -k {FOLDER}/key flush
rndc -k {FOLDER}/key retransfer office.test""", shell, real)
    for where in (real, shell):
        status = where(f"rndc -k {FOLDER}/key status")
        assert "query logging is OFF" in status and "server is up and running" in status


MISTAKES = {
    "fine": OFFICE,
    "no-soa": "$TTL 1h\n@ IN NS ns1\nns1 IN A 10.0.0.1\n",
    "no-ns": "$TTL 1h\n@ IN SOA ns1 h 1 1 1 1 1\nns1 IN A 10.0.0.1\n",
    "no-address": "$TTL 1h\n@ IN SOA ns1 h 1 1 1 1 1\n  IN NS ns1\n",
    "bad-address": "$TTL 1h\n@ IN SOA ns1 h 1 1 1 1 1\n  IN NS ns1\nns1 IN A 10.0.0.256\n",
    "bad-type": "$TTL 1h\n@ IN SOA ns1 h 1 1 1 1 1\n  IN NS ns1\nns1 IN AA 10.0.0.1\n",
    "no-ttl": "@ IN SOA ns1 h 1 1 1 1 1\n  IN NS ns1\nns1 IN A 10.0.0.1\n",
    "alias-and-more": "$TTL 1h\n@ IN SOA ns1 h 1 1 1 1 1\n  IN NS ns1\nns1 IN A 10.0.0.1\nwww IN CNAME ns1\nwww IN A 10.0.0.4\n",
    "outside": "$TTL 1h\n@ IN SOA ns1 h 1 1 1 1 1\n  IN NS ns1\nns1 IN A 10.0.0.1\nwww.other.test. IN A 10.0.0.4\n",
    "no-dot": "$TTL 1h\n@ IN SOA ns1 h 1 1 1 1 1\n  IN NS ns1.office.test\nns1 IN A 10.0.0.1\n",
    "mail-to-nobody": "$TTL 1h\n@ IN SOA ns1 h 1 1 1 1 1\n  IN NS ns1\n  IN MX 10 mail\nns1 IN A 10.0.0.1\n",
    "open-bracket": "$TTL 1h\n@ IN SOA ns1 h ( 1 1 1 1 1\n  IN NS ns1\nns1 IN A 10.0.0.1\n",
    "short-soa": "$TTL 1h\n@ IN SOA ns1 h 1 1 1\n  IN NS ns1\nns1 IN A 10.0.0.1\n",
}
CONFS = {
    "fine": CONF,
    "no-semicolon": 'options {\n  directory "/var/cache/bind"\n  recursion no;\n};\n',
    "unknown-option": 'options {\n  recursoin no;\n};\n',
    "open": 'options {\n  recursion no;\n',
    "bad-yes": 'options {\n  recursion maybe;\n};\n',
    "twice": 'zone "a.test" { type primary; file "db.office"; };\nzone "a.test" { type primary; file "db.office"; };\n',
    "no-file": 'zone "a.test" { type primary; };\n',
    "no-type": 'zone "a.test" { file "db.office"; };\n',
    "no-primaries": 'zone "a.test" { type secondary; file "x"; };\n',
    "no-channel": 'logging { category queries { nowhere; }; };\n',
    "extra": 'options { recursion no; };\n};\n',
}


@pytest.mark.needs("named-checkzone", "named-checkconf")
def test_mistakes_in_files_are_found_in_the_same_words(live, folder):
    (folder / "db.office").write_text(OFFICE)
    _, _, shell = ours({"named.conf": 'options { directory "/var/cache/bind"; };\n', "db.office": OFFICE})
    host = live.host("files")
    commands = []
    for name, text in MISTAKES.items():
        (folder / f"zone.{name}").write_text(text)
        shell(f"cat > {FOLDER}/zone.{name} <<'END'\n{text}END")
        commands.append(f"cd {FOLDER}; named-checkzone office.test zone.{name}; echo $?")
    for name, text in CONFS.items():
        (folder / f"conf.{name}").write_text(text)
        shell(f"cat > {FOLDER}/conf.{name} <<'END'\n{text}END")
        commands.append(f"cd {FOLDER}; named-checkconf conf.{name}; echo $?")
    (folder / "db.10.0.0").write_text(BACK)
    shell(f"cat > {FOLDER}/db.10.0.0 <<'END'\n{BACK}END")
    commands += [f"cd {FOLDER}; named-checkconf -z conf.fine; echo $?", f"cd {FOLDER}; named-checkconf nofile; echo $?", f"cd {FOLDER}; named-checkzone office.test nofile; echo $?",
                 f"cd {FOLDER}; named-checkzone -D office.test db.office"]
    # without a DNS server on both sides: a computer on GitHub finds one even from in here
    differences("\n".join(commands), shell, lambda c: host.run(lonely(c), check=False))


def lonely(command, server="127.0.0.1"):
    """The same command, where only this DNS server is known. Every command has files of its own to mount."""
    settings = f"for f in resolv.conf nsswitch.conf; do mount --bind $PWD/$f $(readlink -f /etc/$f); done"
    return f'printf "nameserver {server}\\n" > resolv.conf; printf "passwd: files\\nhosts: files dns\\n" > nsswitch.conf; {settings}; {command}'


# names of other zones, and parts that are given away
ELSEWHERE = '''$TTL 1h
@ IN SOA ns1 h 1 1 1 1 1
  IN NS ns1
  IN NS gone.example.net.
  IN MX 10 gone.example.net.
  IN MX 10 nick.example.net.
  IN MX 10 six.example.net.
  IN MX 10 text.example.net.
  IN MX 10 mail.unknown.test.
ns1 IN A 10.0.0.1
aa IN MX 10 gone2.example.net.
b2 IN NS ns.branch
b3 IN NS nope.b3
b4 IN NS nobody
b5 IN NS alias
b6 IN NS nick.example.net.
b7 IN NS nick2.example.net.
c IN SRV 1 1 1 nick2.example.net.
d IN MX 1 nick2.example.net.
e IN MX 1 nick2.example.net.
alias IN CNAME ns1
branch IN NS ns.branch
branch IN NS same.branch
branch IN NS lost.branch
branch IN NS nick.branch
b8 IN NS nick.branch
branch IN NS here.example.net.
ns.branch IN A 10.0.0.5
same.branch IN A 10.0.0.5
zz IN MX 10 gone.example.net.
zz IN MX 10 gone2.example.net.
zz IN MX 10 x.branch
_s._tcp IN SRV 1 1 1 gone3.example.net.
_s._tcp IN SRV 1 1 1 nick.example.net.
'''


@pytest.mark.needs("named-checkzone", "named-checkconf")
def test_computers_outside_a_zone_are_looked_up(live, folder):
    def serve(pc):
        server = pc.serve_dns()
        zone = server.add_zone("example.net", {"here": "10.9.9.9", "six": "2001:db8::1"})
        zone.add("nick", "here", "CNAME")
        zone.add("nick2", "here", "CNAME")
        zone.add("text", "hello", "TXT")
        server.add_zone("branch.office.test", {"ns": "10.0.0.99", "same": "10.0.0.5"}).add("nick", "ns", "CNAME")
        return pc
    host = live.host("files")
    live.wire(serve(live.add(PC("dns", "10.0.0.1/24"))), host, address="10.0.0.2/24")
    net = Network()
    pc = net.add(PC("names", "10.0.0.2/24", dns="10.0.0.1"))
    net.connect(serve(net.add(PC("dns", "10.0.0.1/24"))), pc)
    pc.system.packages.add("bind9-utils")
    shell = pc.terminal().execute
    shell("sudo su")
    shell(f"mkdir -p {FOLDER}")
    conf = f'zone "office.test" {{ type primary; file "{FOLDER}/zone"; }};\n'
    for name, text in {"zone": ELSEWHERE, "zone2": OFFICE, "conf": conf}.items():
        (folder / name).write_text(text)
        shell(f"cat > {FOLDER}/{name} <<'END'\n{text}END")
    commands = f"""named-checkzone office.test {FOLDER}/zone; echo $?
named-checkzone office.test {FOLDER}/zone2; echo $?
named-checkzone -i local office.test {FOLDER}/zone; echo $?
named-checkzone -i full-sibling office.test {FOLDER}/zone; echo $?
named-checkzone -i local-sibling office.test {FOLDER}/zone; echo $?
named-checkconf -z {FOLDER}/conf; echo $?"""

    def in_any_order(run):  # of the records of one name
        return lambda command: "\n".join(sorted(run(command).splitlines()))
    for server in ("127.0.0.1", "10.0.0.1"):  # in this order, as ours remembers answers
        pc.resolver.servers = [IPv4Address(server)] if server != "127.0.0.1" else []
        differences(commands, in_any_order(shell), in_any_order(lambda c: host.talk(lonely(c, server))))


SMALL = (CONTROL.replace("{", "{{").replace("}", "}}") + 'options {{ directory "' + FOLDER + '"; listen-on {{ any; }}; listen-on-v6 {{ none; }}; dnssec-validation no; pid-file none; session-keyfile none; '
         'qname-minimization off; empty-zones-enable no; {options} }};\n{zones}')


@pytest.mark.needs("named", "dig")
def test_zones_are_copied_both_ways(live, folder):
    pc = live.add(PC("pc", "10.0.0.1/24"))
    host = live.host("bind")
    live.wire(pc, host, address="10.0.0.2/24")
    server = pc.serve_dns()
    mine = server.add_zone("ours.test", {"www": "10.0.0.20", "ns2": "10.0.0.2"}, also_notify=["10.0.0.2"])
    mine.add("@", "ns2", "NS")
    named(live, host, {"db.office": OFFICE, "named.conf": SMALL.format(options="recursion no; also-notify { 10.0.0.1; };", zones=(
        'zone "office.test" { type primary; file "db.office"; };\nzone "ours.test" { type secondary; primaries { 10.0.0.1; }; file "copy"; masterfile-format text; };\n'))}, folder)
    copy = server.add_zone("office.test", primaries="10.0.0.2")
    assert live.until(lambda: copy.loaded and "10.0.0.20" in host.talk("dig +short @10.0.0.2 www.ours.test"), 60), host.log
    assert copy.serial == 2027010101 and len(copy) == 24, copy.records
    # both tell the other one when something changes
    mine.add("new", "10.0.0.21")
    assert live.until(lambda: "10.0.0.21" in host.talk("dig +short @10.0.0.2 new.ours.test"), 30), host.log
    (folder / "db.office").write_text(OFFICE.replace("2027010101", "2027010102") + "new IN A 10.0.0.30\n")
    assert "queued" in host.talk(f"rndc -k {FOLDER}/key reload office.test")
    assert live.until(lambda: copy.serial == 2027010102 and copy.at("new.office.test", "A"), 30), host.log


@pytest.mark.needs("named", "dig")
def test_bind_finds_names_through_our_servers(live, folder):
    from spectrenet import Switch
    sw = live.add(Switch("sw"))
    root, office = live.add(PC("root", "10.0.0.1/24")), live.add(PC("office", "10.0.0.3/24"))
    host = live.host("bind")
    live.connect(root, sw)
    live.connect(office, sw)
    live.wire(sw, host, address="10.0.0.2/24")
    live.run(1)
    top = root.serve_dns().add_zone("", {"a.root": "10.0.0.1"}, ns="a.root.")
    top.add("office.test.", "ns.office.test.", "NS")
    top.add("ns.office.test.", "10.0.0.3")
    zone = office.serve_dns().add_zone("office.test", {"www": "10.0.0.20"}, ns="ns")
    zone.add("alias", "www", "CNAME")
    named(live, host, {"hints": ". 3600000 IN NS a.root.\na.root. 3600000 IN A 10.0.0.1\n", "named.conf": SMALL.format(
        options="recursion yes; allow-recursion { any; };", zones='zone "." { type hint; file "hints"; };\n')}, folder)
    live.until(lambda: False, 31)  # the ports of the switch wait for spanning tree
    assert host.talk("dig +short @10.0.0.2 alias.office.test") == "www.office.test.\n10.0.0.20\n", host.log
    assert "NXDOMAIN" in host.talk("dig @10.0.0.2 nope.office.test")


@pytest.mark.needs("named", "dig")
def test_our_resolver_finds_names_through_bind(live, folder):
    pc = live.add(PC("pc", "10.0.0.1/24", dns="10.0.0.1"))
    host = live.host("bind")
    live.wire(pc, host, address="10.0.0.2/24")
    host.run("ip addr add 10.0.0.3/24 dev eth0")
    top = ('$TTL 1d\n. IN SOA a.root. h. 1 1h 1h 1w 1h\n. IN NS a.root.\na.root. IN A 10.0.0.2\noffice.test. IN NS ns1.office.test.\nns1.office.test. IN A 10.0.0.3\n')
    (folder / "db.office").write_text(OFFICE)
    (folder / "second.conf").write_text(SMALL.format(options="recursion no;", zones='zone "office.test" { type primary; file "db.office"; };\n').replace("listen-on { any; }", "listen-on { 10.0.0.3; }").replace(CONTROL, "controls { };\n"))
    named(live, host, {"db.root": top, "named.conf": SMALL.format(options="recursion no;", zones='zone "." { type primary; file "db.root"; };\n').replace(
        "listen-on { any; }", "listen-on { 10.0.0.2; }")}, folder)
    host.start(f"named -g -c {FOLDER}/second.conf")
    assert live.until(lambda: "10.0.0.3:53" in host.run("ss -Hln sport = :53"), 30), host.log
    server = pc.serve_dns(recursion=True)
    server.use_roots({"a.root": "10.0.0.2"})
    shell = pc.terminal().execute
    assert shell("dig +short alias.office.test") == "www.office.test.\n10.0.0.9"
    assert "NXDOMAIN" in shell("dig nope.office.test") and "20 mail2.example.net." in shell("dig +short office.test mx")
    assert shell("dig +trace www.office.test").count("Received") == 3
    began = time.monotonic()
    assert shell("dig +short www.office.test") == "10.0.0.9" and time.monotonic() - began < 2  # remembered
