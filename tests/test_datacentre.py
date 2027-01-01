"""Load balancers, proxies, storage, monitoring, and the services below them: NTP, syslog, SNMP, NFS and iSCSI."""
import json
from collections import Counter

import pytest

from spectrenet import (PC, Firewall, LoadBalancer, Monitor, Network, ProxyServer, Router, SpectreError, Storage,
                        UnmanagedSwitch, errors)
from spectrenet.__main__ import Shell
from spectrenet.balancer import Server, read_config, write_config
from spectrenet.lab import network_from_dict, network_to_dict
from spectrenet.labs import datacentre
from spectrenet.packets.iscsi import Pdu
from spectrenet.packets.iscsi import split as split_iscsi
from spectrenet.packets.ntp import CLIENT, Ntp
from spectrenet.packets.rpc import RpcCall, frame, read_rpc
from spectrenet.packets.rpc import split as split_rpc
from spectrenet.packets.snmp import GET, INTEGER, OCTETS, Snmp, Value, oid
from spectrenet.packets.syslog import SyslogMessage


def room(*devices):
    """Everything on one switch."""
    net = Network()
    switch = net.add(UnmanagedSwitch("sw", 16))
    for number, device in enumerate(devices):
        net.add(device)
        net.connect(device, switch.ports[number])
    net.run(3)
    return net


def web(number, **options):
    pc = PC(f"web{number}", f"10.0.0.1{number}/24")
    pc.serve_http({"/": pc.name}, **options)
    return pc


# --- messages on the wire ---------------------------------------------------------------------
def test_messages_survive_the_wire():
    now = 1_767_225_600.25
    ntp = Ntp.decode(Ntp(CLIENT, 3, b"LOCL", sent=now, leap=0).encode())
    assert (ntp.mode, ntp.stratum, ntp.reference) == (CLIENT, 3, b"LOCL") and abs(ntp.sent - now) < 1e-6
    line = SyslogMessage(23, 5, "Jan  1 00:00:00 r1 hello")
    assert line.encode().startswith(b"<189>Jan") and SyslogMessage.decode(line.encode()) == line
    asked = Snmp("public", GET, 70000, ((oid("1.3.6.1.2.1.1.5.0"), Value(OCTETS, b"r1")),
                                        (oid("1.3.6.1.4.1.8072.1"), Value(INTEGER, -129))))
    raw = asked.encode()
    assert raw[:2] == bytes([0x30, len(raw) - 2]) and b"\x02\x01\x01\x04\x06public" in raw
    assert Snmp.decode(raw) == asked
    call = RpcCall(7, 100003, 3, 1, b"abcd", "pc")
    buffer = bytearray(frame(call.encode()) + b"\x80")
    assert read_rpc(split_rpc(buffer)) == call and split_rpc(buffer) is None
    pdu = Pdu(0x01, 0xC1, bytes(8), 9, (512, 1, 2, 3, 4, 5, 6), b"xyz")
    raw = bytearray(pdu.encode())
    assert len(raw) == 52 and split_iscsi(bytearray(raw[:50])) is None and split_iscsi(raw) == pdu


def test_broken_messages_are_refused():
    good = Snmp("public", GET, 1, ((oid("1.3.6.1.2.1"), Value(INTEGER, 1)),)).encode()
    for cut in range(len(good)):
        with pytest.raises(errors.PacketError):
            Snmp.decode(good[:cut])
    for text in (b"", b"no priority", b"<999>x"):
        with pytest.raises(errors.PacketError):
            SyslogMessage.decode(text)
    with pytest.raises(errors.PacketError):
        Ntp.decode(b"short")


# --- time ----------------------------------------------------------------------------------------
def test_clocks_are_wrong_until_somebody_tells_them_the_time():
    net = room(PC("master", "10.0.0.1/24"), PC("pc1", "10.0.0.2/24"), Router("r1", {"g0/0": "10.0.0.3/24"}))
    master, pc, r1 = net["master"], net["pc1"], net["r1"]
    assert pc.wall.date().year in (2025, 2026) and r1.wall.date().year == 1993
    assert r1.terminal().execute("show clock").startswith("*00:00:0")
    master.serve_time(stratum=1)
    r1.configure("ntp server 10.0.0.1")
    pc.sync_time("10.0.0.3")  # which learns it from the master, and passes it on
    net.run(300)
    assert abs(pc.wall.time - master.wall.time) < 0.02 and pc.time_service.stratum == 3
    assert "2026" in r1.terminal().execute("show clock") and "*" not in r1.terminal().execute("show clock")
    assert "synchronized, stratum 2, reference is 10.0.0.1" in r1.terminal().execute("show ntp status")
    assert "*~10.0.0.1" in r1.terminal().execute("show ntp associations")
    master.power_off()
    net.run(700)
    assert not r1.time_service.synchronized and r1.terminal().execute("show clock").startswith(".")
    r1.power_off(), r1.power_on()
    assert r1.wall.date().year == 1993  # no battery
    r1.terminal().run("enable\nclock set 12:30:00 31 December 2026")
    assert r1.wall.date().strftime("%d %b %H:%M") == "31 Dec 12:30"


def test_time_from_an_address_on_the_far_side():
    net = Network()
    r1, pc = net.add(Router("r1", {"g0/0": "10.0.0.1/24", "g0/1": "10.0.1.1/24"})), net.add(
        PC("pc", "10.0.1.5/24", "10.0.1.1"))
    net.connect("r1:g0/1", pc), net.connect("r1:g0/0", net.add(PC("x", "10.0.0.9/24")))
    r1.configure("ntp master 4\nsnmp-server community public RO")
    pc.sync_time("10.0.0.1")
    net.run(30)
    assert pc.time_service.stratum == 5
    assert pc.snmp_get("10.0.0.1", "sysName.0") == ["r1"]  # answered from the address that was asked


# --- logs -----------------------------------------------------------------------------------------
def test_logs_come_together_on_one_server():
    net = room(PC("logs", "10.0.0.1/24"), Router("r1", {"g0/0": "10.0.0.3/24", "g0/1": None}),
               PC("pc1", "10.0.0.2/24"), Firewall("fw", {"g0/0": None}))
    net.connect("r1:g0/1", net.add(PC("far")))
    server = net["logs"].serve_logs()
    seen = []
    net.on("syslog.received", seen.append)
    net["r1"].configure("logging host 10.0.0.1\ninterface g0/1\nno shutdown")
    net.run(1)  # a router drops the first packet to a new neighbour, while it asks for its MAC address
    net["r1"].configure("interface g0/1\nshutdown")
    net["pc1"].log_to("10.0.0.1")
    net["pc1"].terminal().execute("logger -p user.err -t backup the tape is full")
    net["fw"].configure("interface g0/0\nnameif inside\nsecurity-level 100\nip address 10.0.0.4 255.255.255.0\n"
                        "no shutdown\nlogging enable\nlogging host inside 10.0.0.1")
    net["fw"].log("%ASA-6-302013: Built nothing")
    net.run(1)
    net["fw"].log("%ASA-6-302013: Built something")
    net.run(1)
    down = server.find("changed state to", "10.0.0.3")
    assert down and down[0].message.facility_name == "local7" and "%LINK-5-CHANGED" in down[0].message.text
    tape = server.find("tape")[0]
    assert tape.message.severity == 3 and "pc1 backup: the tape is full" in tape.message.text
    assert server.find("ASA-6-302013", "10.0.0.4")[0].message.facility_name == "local4"
    assert len(seen) == len(server.entries) and "tape" in net["logs"].terminal().execute(
        "cat /var/log/syslog | grep tape")
    count = len(server.entries)
    net["r1"].configure("logging trap critical\ninterface g0/1\nno shutdown\nshutdown")  # an error and notifications
    net.run(1)
    assert len(server.entries) == count
    assert "logging trap critical" in net["r1"].running_config
    log = net["r1"].terminal().run("enable\nshow logging")
    assert "level critical" in log and "administratively down" in log


# --- SNMP -----------------------------------------------------------------------------------------
def test_snmp_looks_and_changes():
    net = room(Router("r1", {"g0/0": "10.0.0.3/24", "g0/1": None}), PC("pc1", "10.0.0.2/24"))
    r1, pc = net["r1"], net["pc1"]
    r1.configure("snmp-server community look\nsnmp-server community change rw\nsnmp-server location Attic")
    table = pc.snmp_walk("10.0.0.3", "ifTable", community="look")
    assert table["ifDescr.1"] == "STRING: GigabitEthernet0/0" and table["ifOperStatus.2"] == "INTEGER: 2"
    assert int(table["ifInOctets.1"].split()[1]) > 0
    assert pc.snmp_get("10.0.0.3", "sysLocation.0", "ifDescr.77", community="look") == ["Attic", None]
    pc.snmp_set("10.0.0.3", "sysLocation.0", "Cellar", "change")
    pc.snmp_set("10.0.0.3", "ifAdminStatus.2", 1, "change")
    assert r1["g0/1"].admin_up and "snmp-server location Cellar" in r1.running_config
    for name, value, community in (("sysName.0", "x", "change"), ("ifAdminStatus.2", 2, "look"),
                                   ("ifAdminStatus.2", 9, "change")):
        with pytest.raises(errors.SnmpError):
            pc.snmp_set("10.0.0.3", name, value, community)
    with pytest.raises(errors.SnmpError, match="Timeout"):
        pc.snmp_get("10.0.0.3", "sysName.0", community="guess")
    assert r1.agent.refused and "1 Unknown" not in r1.terminal().run("enable\nshow snmp").replace("6 Unknown", "")
    out = pc.terminal().execute("snmpwalk -v2c -c look 10.0.0.3 system | grep Location")
    assert out == "sysLocation.0 = STRING: Cellar"
    whole = pc.snmp_walk("10.0.0.3", "mib-2", community="look")
    assert len(whole) > 40 and list(whole) == list(dict.fromkeys(whole))


# --- the load balancer -----------------------------------------------------------------------------
def test_balancer_takes_turns_and_avoids_the_broken():
    lb = LoadBalancer("lb", "10.0.0.1/24")
    net = room(lb, web(1), web(2), web(3), PC("pc", "10.0.0.50/24"))
    lb.pool("shop", ["10.0.0.11", "10.0.0.12", "10.0.0.13"], check="/")
    lb.virtual("front", "shop")
    pc = net["pc"]
    assert Counter(pc.http_get("http://10.0.0.1/")[1] for _ in range(9)) == {"web1": 3, "web2": 3, "web3": 3}
    told = []
    net.on("balancer.server", told.append)
    net["web2"].http_servers[80].close()
    assert {pc.http_get("http://10.0.0.1/") for _ in range(6)} == {(200, "web1"), (200, "web3")}  # nobody notices
    net.run(10)
    assert [(e.server, e.state, e.left) for e in told] == [("shop2", "DOWN", 2)] and "refused" in told[0].reason
    net["web2"].http_servers[80].start()
    net.run(10)
    assert told[-1].state == "UP" and len(told) == 2
    net["web1"].http_servers[80].pages["/"] = (500, "broken")
    net.run(10)
    assert "wrong status, code: 500" in told[-1].reason
    for name in ("web2", "web3"):
        net[name].power_off()
    net.run(10)
    status, body = pc.http_get("http://10.0.0.1/")
    assert status == 503 and "No server is available" in body
    assert "DOWN" in lb.status() and net["pc"].http_get("http://10.0.0.1:8404/")[0] == 200


def test_balancer_weights_limits_and_backups():
    lb = LoadBalancer("lb", "10.0.0.1/24")
    net = room(lb, web(1, delay=0.5), web(2, delay=0.5), web(3), PC("pc", "10.0.0.50/24"))
    lb.pool("shop", [Server("a", "10.0.0.11", weight=3, maxconn=1), Server("b", "10.0.0.12", maxconn=1),
                     Server("c", "10.0.0.13", backup=True)])
    lb.virtual("front", "shop")
    pc, answers = net["pc"], []
    from spectrenet.packets.http import request
    from spectrenet.services.http import Fetch
    for _ in range(4):
        Fetch(pc, lb["eth0"].ip, 80, request("GET", "/", "x"), lambda m, e: answers.append(m.body))
    net.run(0.4)
    assert not answers and len(lb.balancer.backends["shop"].waiting) == 2
    net.run(2)
    assert Counter(answers) == {b"web1": 2, b"web2": 2}
    lb.balancer.backends["shop"].server("a").maxconn = 0
    assert Counter(pc.http_get("http://10.0.0.1/")[1] for _ in range(8)) == {"web1": 6, "web2": 2}
    lb.balancer.set_state("shop", "a", "maint"), lb.balancer.set_state("shop", "b", "drain")
    assert pc.http_get("http://10.0.0.1/")[1] == "web3"
    lb.balancer.set_state("shop", "b")
    assert pc.http_get("http://10.0.0.1/")[1] == "web2"


def test_balancer_keeps_clients_and_sorts_requests():
    api, lb = PC("api", "10.0.0.20/24"), LoadBalancer("lb", "10.0.0.1/24")
    api.serve_http({"/api/x": lambda message: message.get("X-Forwarded-For")}, 8080)
    net = room(lb, web(1), web(2), api, PC("pc", "10.0.0.50/24"))
    lb.pool("shop", ["10.0.0.11", "10.0.0.12"], cookie="SRV")
    lb.pool("api", ["10.0.0.20:8080"])
    lb.virtual("front", "shop", paths={"/api": "api"}, hosts={"api.example": "api"})
    pc = net["pc"]
    first = pc.http_request("http://10.0.0.1/")
    cookie = first.get("Set-Cookie").split(";")[0]
    assert {pc.http_request("http://10.0.0.1/", headers={"Cookie": cookie}).body for _ in range(5)} == {first.body}
    assert pc.http_get("http://10.0.0.1/api/x") == (200, "10.0.0.50")
    t = pc.terminal()
    t.execute("curl -c jar http://10.0.0.1/")
    assert len({t.execute("curl -b jar http://10.0.0.1/") for _ in range(4)}) == 1


def test_balancer_passes_any_protocol_on():
    lb, echo = LoadBalancer("lb", "10.0.0.1/24"), PC("echo", "10.0.0.20/24")
    net = room(lb, echo, PC("pc", "10.0.0.50/24"))
    echo.stack.tcp.listen(7, lambda c: setattr(c, "on_data", lambda conn, data: conn.send(data.upper())))
    lb.pool("echo", ["10.0.0.20:7"], mode="tcp", balance="source")
    lb.virtual("echo", "echo", 7)
    conn = net["pc"].tcp_connect("10.0.0.1", 7)
    conn.send(b"hello" * 5000)
    net.run(5)
    assert bytes(conn.received) == b"HELLO" * 5000
    assert lb.balancer.backends["echo"].server("echo1").current == 1
    conn.close()
    net.run(5)
    echo.power_off()
    with pytest.raises(errors.TransportError):
        late = net["pc"].tcp_connect("10.0.0.1", 7)
        late.send(b"anyone?")
        net.run(30)
        late.send(b"?")


def test_two_balancers_share_an_address():
    lbs = [LoadBalancer(f"lb{n}", f"10.0.0.{n}/24") for n in (1, 2)]
    net = room(*lbs, web(1), PC("pc", "10.0.0.50/24"))
    for lb, priority in zip(lbs, (110, 100)):
        lb.pool("shop", ["10.0.0.11"])
        lb.virtual("front", "shop", ip="10.0.0.100")
        lb.share_address("10.0.0.100", priority=priority)
    net.run(5)
    assert [lb.active for lb in lbs] == [True, False]
    assert net["pc"].http_get("http://10.0.0.100/")[1] == "web1"
    with pytest.raises(SpectreError):  # only the shared address has the shop
        net["pc"].http_get("http://10.0.0.1/")
    lbs[0].power_off()
    net.run(5)
    assert lbs[1].active and net["pc"].http_get("http://10.0.0.100/")[1] == "web1"
    assert "10.0.0.100/32" in lbs[1].terminal().execute("ip addr")
    lbs[0].power_on()
    net.run(5)
    assert [lb.active for lb in lbs] == [True, False]


def test_balancer_settings_file():
    lb = LoadBalancer("lb", "10.0.0.1/24")
    net = room(lb, web(1), web(2), PC("pc", "10.0.0.50/24"))
    lb.pool("shop", ["10.0.0.11"], check="/", cookie="SRV", balance="leastconn")
    lb.virtual("front", "shop", hosts={"shop.example": "shop"})
    text = lb.settings_text()
    assert write_config(*read_config(text)) == text
    t = lb.terminal()
    assert t.execute("cat /etc/haproxy/haproxy.cfg") == text.rstrip("\n")
    t.execute('echo "    server second 10.0.0.12:80 check" | sudo tee -a /etc/haproxy/haproxy.cfg')
    assert len(lb.balancer.backends["shop"].servers) == 1
    t.execute("systemctl reload haproxy")
    assert len({net["pc"].http_get("http://10.0.0.1/")[1] for _ in range(4)}) == 2
    t.execute("echo nonsense | sudo tee -a /etc/haproxy/haproxy.cfg")
    assert "failed: haproxy.cfg" in t.execute("systemctl reload haproxy")
    assert net["pc"].http_get("http://10.0.0.1/")[0] == 200  # still runs with the old settings
    assert "shop,second,UP" in t.execute('echo "show stat" | socat stdio /run/haproxy.sock')
    t.execute("systemctl stop haproxy")
    with pytest.raises(errors.TcpRefusedError):
        net["pc"].http_get("http://10.0.0.1/")
    for bad in ("frontend a\n bind *:80\n default_backend nowhere", "backend b\n balance magic",
                "backend b\n server x 10.0.0.1:99999", "backend b\nbackend b", "server x 10.0.0.1:80"):
        with pytest.raises(errors.ConfigurationError):
            read_config(bad)


# --- the proxy ------------------------------------------------------------------------------------
def test_proxy_keeps_copies_and_says_no():
    site = PC("site", "10.0.0.11/24")
    visits = []
    site.serve_http({"/": lambda: visits.append(1) or "news", "/fresh": "x"}, max_age=60)
    site.serve_http({"/": "never kept"}, 81)
    proxy = ProxyServer("proxy", "10.0.0.1/24", allow="10.0.0.50")
    net = room(proxy, site, PC("pc", "10.0.0.50/24"), PC("stranger", "10.0.0.51/24"))
    proxy.resolver.add_host("www.games.example", "10.0.0.11")
    proxy.block("games.example")
    for pc in (net["pc"], net["stranger"]):
        pc.set_proxy("10.0.0.1")
    pc = net["pc"]
    first, second = pc.http_request("http://10.0.0.11/"), pc.http_request("http://10.0.0.11/")
    assert (first.body, second.body, len(visits)) == (b"news", b"news", 1)
    assert "MISS" in first.get("X-Cache") and "HIT" in second.get("X-Cache")
    head = pc.http_request("http://10.0.0.11/", "HEAD")
    assert (head.body, head.get("Content-Length"), len(visits)) == (b"", "4", 1) and "HIT" in head.get("X-Cache")
    net.run(61)
    pc.http_get("http://10.0.0.11/")
    assert len(visits) == 2
    assert pc.http_get("http://10.0.0.11:81/")[1] == "never kept" and len(proxy.web.copies) == 1
    assert pc.http_get("http://www.games.example/")[0] == 403
    assert net["stranger"].http_get("http://10.0.0.11/")[0] == 403
    assert net["stranger"].http_get("http://10.0.0.11/", proxy="")[0] == 200
    assert pc.http_get("http://nowhere.example/")[0] == 503
    log = proxy.terminal().execute("cat /var/log/squid/access.log")
    assert "TCP_MEM_HIT/200" in log and "TCP_DENIED/403" in log and "HIER_DIRECT/10.0.0.11" in log
    pc.set_proxy("10.0.0.1", skip=["10.*"])
    before = proxy.web.misses + proxy.web.hits
    pc.http_get("http://10.0.0.11/fresh")
    assert proxy.web.misses + proxy.web.hits == before


def test_proxy_tunnels_and_settings():
    proxy, server = ProxyServer("proxy", "10.0.0.1/24"), PC("server", "10.0.0.11/24")
    net = room(proxy, server, PC("pc", "10.0.0.50/24"))
    server.stack.tcp.listen(443, lambda c: setattr(c, "on_data", lambda conn, data: conn.send(data[::-1])))
    conn = net["pc"].tcp_connect("10.0.0.1", 3128)
    conn.send(b"CONNECT 10.0.0.11:443 HTTP/1.1\r\nHost: 10.0.0.11\r\n\r\n")
    net.run(1)
    assert b" 200 " in conn.received
    conn.received.clear()
    conn.send(b"abc")
    net.run(1)
    assert bytes(conn.received) == b"cba"
    t = proxy.terminal()
    t.execute('echo "acl late url_regex /late" | sudo tee -a /etc/squid/squid.conf')
    t.execute("systemctl reload squid")
    assert "late" in proxy.web.settings.acls
    t.execute('echo "http_access allow nobody" | sudo tee -a /etc/squid/squid.conf')
    assert "squid.conf:" in t.execute("systemctl reload squid")
    t.execute("systemctl stop squid")
    out = net["pc"].terminal().execute("curl -x 10.0.0.1:3128 http://10.0.0.11/")
    assert out.startswith("curl: (7)")


# --- storage ---------------------------------------------------------------------------------------
def test_shared_folders():
    nas = Storage("nas", "10.0.0.1/24")
    net = room(nas, PC("a", "10.0.0.2/24"), PC("b", "10.0.0.3/24"), PC("c", "10.0.1.4/24"))
    nas.share("work", "10.0.0.0/24", files={"notes/today.txt": "tea"})
    nas.share("films", "10.0.0.2", read_only=True, files={"cat.txt": "meow"})
    a, b = net["a"], net["b"]
    a.mount("10.0.0.1:/work", "/mnt/work"), b.mount("10.0.0.1:/work", "/mnt/work")
    a.mount("10.0.0.1:/films", "/mnt/films")
    data = bytes(range(256)) * 1000
    a.write_file("/mnt/work/big.bin", data)
    assert b.read_bytes("/mnt/work/big.bin") == data
    assert {e.name for e in b.list_files("/mnt/work")} == {"notes", "big.bin"}
    b.remove_file("/mnt/work/big.bin")
    with pytest.raises(errors.NoFileError, match="/mnt/work/big.bin"):
        a.read_file("/mnt/work/big.bin")
    with pytest.raises(errors.FileError, match="not empty"):
        a.remove_file("/mnt/work/notes")
    with pytest.raises(errors.FileError, match="Read-only"):
        a.write_file("/mnt/films/dog.txt", "woof")
    with pytest.raises(errors.FileError, match="access denied"):
        b.mount("10.0.0.1:/films", "/mnt/films")
    with pytest.raises(errors.FileError, match="No such file"):
        b.mount("10.0.0.1:/nothing", "/mnt/x")
    assert a.find_shares("10.0.0.1") == {"/work": ["10.0.0.0/24"], "/films": ["10.0.0.2/32"]}
    a.power_off(), a.power_on()
    net.run(1)
    assert a.read_file("/mnt/work/notes/today.txt") == "tea"  # mounted again by itself
    nas.power_off()
    begun = net.now
    with pytest.raises(errors.StorageError):
        b.read_file("/mnt/work/notes/today.txt")
    assert 15 < net.now - begun < 60
    nas.power_on()
    assert b.read_file("/mnt/work/notes/today.txt") == "tea"


def test_network_disks():
    nas = Storage("nas", "10.0.0.1/24")
    net = room(nas, PC("db", "10.0.0.2/24"), PC("thief", "10.0.0.3/24"))
    name = nas.disk("data", 20, "10.0.0.2")
    db, t = net["db"], net["db"].terminal()
    assert db.find_disks("10.0.0.1") == [name] and net["thief"].find_disks("10.0.0.1") == []
    with pytest.raises(errors.ServiceError, match="authorization"):
        net["thief"].attach_disk("10.0.0.1", name)
    assert "/dev/sdb" in t.execute(f"iscsiadm -m node -T {name} -p 10.0.0.1 --login")
    assert "wrong fs type" in t.execute("mount /dev/sdb /data")
    t.execute("mkfs.ext4 /dev/sdb")
    assert t.execute("mount /dev/sdb /data") == ""
    db.write_file("/data/one", b"1" * 100_000)
    db.write_file("/data/two", b"2" * 300)
    db.write_file("/data/one", b"3" * 700)
    db.remove_file("/data/two")
    net.link("nas", "sw").unplug()
    net.run(5)
    net.link("nas", "sw").plug()
    db.write_file("/data/three", "3")
    db.power_off(), db.power_on()
    net.run(1)
    assert db.read_file("/data/one") == "3" * 700 and [e.name for e in db.list_files("/data")] == ["one", "three"]
    assert "/dev/sdb" in t.execute("df") and "50" not in t.execute("lsblk")
    assert "in use" in t.execute("iscsiadm -m node -u")
    with pytest.raises(errors.ConfigurationError):
        db.format_disk("/dev/sdb")
    t.execute("umount /data")
    assert "successful" in t.execute("iscsiadm -m node -u")
    net.run(1)
    assert not nas.iscsi.volumes["data"].users


def test_drives_fail_and_are_rebuilt():
    nas = Storage("nas", "10.0.0.1/24", drives=4, spares=1, size=100)
    net = room(nas, PC("pc", "10.0.0.2/24"))
    pc = net["pc"]
    nas.share("x", files={"a": "A" * 100_000})
    pc.mount("10.0.0.1:/x", "/x")
    assert nas.capacity == 300 * 10 ** 9
    nas.fail(2)
    assert nas.state == "rebuilding" and "blinking" in nas.status()
    net.run(nas.rebuild_time + 5)
    assert nas.state == "optimal" and nas.drives[4].state == "online"
    nas.fail(0)
    assert nas.state == "degraded" and pc.read_file("/x/a") == "A" * 100_000
    nas.replace(0)
    net.run(nas.rebuild_time / 2)
    nas.fail(1)  # before it was done
    assert nas.state == "failed"
    with pytest.raises(errors.StorageError):
        pc.read_file("/x/a")
    for drive in (1, 2):
        nas.replace(drive)
    assert nas.state == "optimal" and pc.list_files("/x") == []  # it works again, but the files are gone


@pytest.mark.parametrize("raid, drives, survives, lost_by", [
    (0, 3, [], [1]), (1, 2, [0], [0, 1]), (5, 3, [2], [0, 2]), (6, 5, [0, 1], [0, 1, 2]),
    (10, 4, [0, 2], [0, 1])])
def test_what_each_raid_level_survives(raid, drives, survives, lost_by):
    for broken, state in ((survives, "degraded" if survives else "optimal"), (lost_by, "failed")):
        nas = Storage("nas", "10.0.0.1/24", raid=raid, drives=drives)
        room(nas)
        for drive in broken:
            nas.fail(drive)
        assert nas.state == state


def test_a_full_box_says_so():
    nas = Storage("nas", "10.0.0.1/24", raid=0, drives=1, size=1)
    net = room(nas, PC("pc", "10.0.0.2/24"))
    with pytest.raises(errors.ConfigurationError):
        nas.disk("big", 2)
    nas.disk("all", 1)
    nas.share("x")
    net["pc"].mount("10.0.0.1:/x", "/x")
    with pytest.raises(errors.FileError, match="No space left"):
        net["pc"].write_file("/x/a", "a")


# --- the monitor -----------------------------------------------------------------------------------
def test_monitor_notices_and_tells():
    mon, r1 = Monitor("mon", "10.0.0.1/24"), Router("r1", {"g0/0": "10.0.0.3/24", "g0/1": None})
    net = room(mon, r1, web(1))
    r1.configure("snmp-server community public\nsnmp-server host 10.0.0.1 version 2c public\n"
                 "snmp-server enable traps")
    mon.watch("10.0.0.11", every=10), mon.watch("http://10.0.0.11/", "http", every=10, name="shop")
    mon.watch("10.0.0.11:80", "tcp", every=10), mon.watch("10.0.0.3", "snmp", every=10, name="router")
    net.run(60)
    assert {w.state for w in mon.watches.values()} == {"UP"} and not mon.alerts
    ports = {p.name: p for p in mon.watches["router"].ports.values()}
    assert ports["Gi0/0"].up and ports["Gi0/0"].rate_in > 100 and not ports["Gi0/1"].up
    net["web1"].http_servers[80].close()
    net.run(60)
    assert mon.watches["shop"].state == "DOWN" and mon.watches["10.0.0.11 ping"].state == "UP"
    assert any(a.name == "shop" and not a.solved for a in mon.alerts)
    net["web1"].http_servers[80].start()
    r1["g0/1"].set_admin(True), r1["g0/1"].set_admin(False)
    net.run(60)
    assert mon.watches["shop"].state == "UP" and 0 < mon.watches["shop"].health < 1
    r1.power_off(), r1.power_on()
    net.run(10)
    assert "coldStart" in {t.what for t in mon.traps}
    page = net["web1"].http_get("http://10.0.0.1/")[1]
    assert "4 checks" in page and "shop" in page
    with pytest.raises(errors.ConfigurationError):
        mon.watch("10.0.0.11", "smell")


# --- commands ---------------------------------------------------------------------------------------
def test_files_and_pipes_at_the_command_line():
    net = room(PC("pc", "10.0.0.2/24"), PC("win", "10.0.0.3/24", os="windows"))
    t = net["pc"].terminal()
    t.run("mkdir -p docs/old\necho one > docs/a.txt\necho two words >> docs/a.txt\ncp docs/a.txt docs/b.txt\ncd docs")
    assert t.prompt == "user@pc:~/docs$ " and t.execute("ls") == "a.txt  b.txt  old"
    assert t.execute("cat a.txt | grep two | wc -w") == "2" and t.execute("tail -n 1 b.txt") == "two words"
    assert "Is a directory" in t.execute("cat old") and "No such file" in t.execute("cat zzz")
    assert "Is a directory" in t.execute("rm /home/user/docs") and "not empty" in t.execute("rmdir /home/user/docs") and "Not a directory" in t.execute("cd a.txt")
    t.execute("echo '10.0.0.9 | printer' > note")
    assert t.execute("cat note") == "10.0.0.9 | printer"
    assert "Permission denied" in t.execute("echo 10.0.0.3 win.lab >> /etc/hosts")
    t.execute("echo 10.0.0.3 win.lab | sudo tee -a /etc/hosts")
    assert str(net["pc"].resolve("win.lab")) == "10.0.0.3"
    assert "Permission denied" in t.execute("echo x > /etc/resolv.conf")
    w = net["win"].terminal()
    w.execute(r"echo hello > C:\Users\user\x.txt")
    assert w.execute("type x.txt").rstrip() == "hello" and "x.txt" in w.execute("dir")
    assert w.execute("cd \\Windows") == "" and w.prompt == "C:\\Windows>"
    assert "IPv4" in w.execute("ipconfig | findstr IPv4")


def test_clock_and_service_commands():
    net = room(PC("srv", "10.0.0.1/24"), PC("pc", "10.0.0.2/24"), PC("win", "10.0.0.3/24", os="windows"))
    srv, t, w = net["srv"], net["pc"].terminal(), net["win"].terminal()
    srv.serve_time(1), srv.serve_http()
    assert t.execute("chronyc add server 10.0.0.1") == "200 OK"
    w.execute("w32tm /config /manualpeerlist:10.0.0.1 /syncfromflags:manual")
    net.run(30)
    assert "^* 10.0.0.1" in t.execute("chronyc sources") and "Stratum         : 2" in t.execute("chronyc tracking")
    assert "synchronized: yes" in t.execute("timedatectl") and "Source: 10.0.0.1" in w.execute("w32tm /query /status")
    assert t.execute("date").endswith("UTC 2026")
    assert "2027" in t.execute('date -s "2027-02-03 04:05:06"')
    s = srv.terminal()
    s.execute("systemctl stop nginx")
    assert "Couldn't connect" in t.execute("curl http://10.0.0.1/") and "inactive" in s.execute("systemctl status nginx")
    s.execute("systemctl start nginx")
    assert "srv" in t.execute("curl http://10.0.0.1/")
    assert "warp.service not found" in s.execute("systemctl start warp")


# --- all together -------------------------------------------------------------------------------------
def test_the_sample_data_centre(tmp_path):
    net = datacentre()
    net.converge()
    shell = Shell(net)

    def pc1(command):
        shell.execute("use pc1")
        out = shell.execute(command)
        shell.execute("exit")
        return out
    assert "Everything must go" in pc1("curl http://shop.lab/")
    assert "internet" in pc1("curl http://www.example.net/") and "403" in pc1("curl -i http://www.games.example/")
    assert pc1("curl -x '' http://www.example.net/").startswith("curl: (7)")  # only through the proxy
    recording = net.capture("web1")
    shell.execute("power lb1 off")
    shell.execute("power web2 off")
    assert "rebuilding" in shell.execute("fail nas 0") and "not a storage" in shell.execute("fail pc1 0")
    shell.execute("wait 130")
    assert pc1("curl http://shop.lab/who") in ("web1", "web3")
    board = shell.execute("look mon")
    assert "2 down" in board and "web2" in board
    assert {"HTTP", "NFS"} <= {f.protocol for f in recording.frames}
    net["db"].write_file("/data/orders", "42")
    shell.execute(f"save '{(tmp_path / 'dc.json').as_posix()}'")
    again = Network.load(tmp_path / "dc.json")
    assert network_to_dict(again) == network_to_dict(net)
    again.converge()
    assert again["db"].read_file("/data/orders") == "42" and again["nas"].state == "rebuilding"
    assert "Everything" in again["pc2"].http_get("http://shop.lab/")[1]


def test_saving_everything_a_server_can_be_told():
    lb = LoadBalancer("lb", "10.0.0.1/24")
    net = room(lb, web(1, delay=0.1, max_age=5), ProxyServer("proxy", "10.0.0.3/24"), Monitor("mon", "10.0.0.4/24"))
    lb.pool("x", ["10.0.0.11"], check="/")
    lb.virtual("x", "x")
    lb.terminal().execute("systemctl stop haproxy")
    pc = net["web1"]
    pc.enable_snmp("secret", "rw"), pc.serve_time(3), pc.sync_time("10.0.0.4"), pc.log_to("10.0.0.4")
    pc.serve_logs(), pc.set_proxy("10.0.0.3", ["*.lab"]), pc.write_file("/etc/x", b"\xff\0")
    pc.http_servers[80].close()
    net["proxy"].block("a.example"), net["mon"].watch("10.0.0.1")
    data = json.loads(json.dumps(network_to_dict(net)))
    again = network_from_dict(data)
    assert network_to_dict(again) == data
    assert not again["lb"].balancer.running and not again["web1"].http_servers[80].running
    assert again["web1"].read_bytes("/etc/x") == b"\xff\0"
