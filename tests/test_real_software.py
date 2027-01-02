"""What the comparison with real software (see docs/checked.md) taught us. These tests need none of it."""
import zlib
from dataclasses import replace

import pytest

from spectrenet import PC, Network, Router, Storage, Switch, UnmanagedSwitch, errors
from spectrenet.addresses import Mac
from spectrenet.packets.discovery import decode_cdp, decode_lldp
from spectrenet.packets.dns import DnsMessage, DnsQuestion
from spectrenet.packets.ike import IkeMessage
from spectrenet.packets.link import Ethernet
from spectrenet.packets.ntp import CLIENT, SERVER, Ntp
from spectrenet.packets.rpc import Xdr, opaque, u32, u64
from spectrenet.packets.snmp import GET, GET_BULK, INTEGER, NULL, OCTETS, SET, Snmp, Value, oid
from spectrenet.services.nfs import RpcClient
from test_vpn import sites


def office():
    """Two networks with a router between them, and DNS."""
    net = Network()
    net.add(Router("gw", {"g0/0": "10.0.1.1/24", "g0/1": "10.0.2.1/24"}))
    me = net.add(PC("me", "10.0.1.10/24", "10.0.1.1", dns="10.0.2.10", ipv6=False))
    www = net.add(PC("www", "10.0.2.10/24", "10.0.2.1", ipv6=False))
    net.connect(me, "gw:g0/0")
    net.connect(www, "gw:g0/1")
    www.serve_dns({"www.lab": "10.0.2.10", "gw.lab": "10.0.1.1"})
    www.serve_http({"/": "hello"})
    net.run(5)
    me.ping("10.0.2.10", 2)
    net.run(5)
    return net, me, me.terminal().execute


# --- what other programs put in their messages ----------------------------------------------------
def tlv(kind, value):
    return (kind << 9 | len(value)).to_bytes(2, "big") + value


@pytest.mark.parametrize("chassis,port,names", [
    (b"\4\2\0\0\0\0\1", b"\3\2\0\0\0\0\2", (Mac("02:00:00:00:00:01"), "02:00:00:00:00:02")),  # lldpd
    (b"\5\1\x0a\0\0\1", b"\5eth0", ("10.0.0.1", "eth0")),  # an IP phone
    (b"\7box", b"\7\x34", ("box", "4")),
])
def test_lldp_names_of_every_kind(chassis, port, names):
    heard = decode_lldp(tlv(1, chassis) + tlv(2, port) + tlv(3, b"\0\x78") + tlv(5, b"box") + tlv(0, b""))
    assert (heard.chassis, heard.port, heard.ttl) == (*names, 120)


def test_a_switch_shows_neighbours_that_use_mac_addresses_as_names():
    for name, shown in ((b"\4\2\0\0\0\0\1", "0200.0000.0001"), (b"\7box", "box")):
        sw = Network().add(Switch("sw", 2))
        sw.configure("lldp run")
        body = tlv(1, name) + tlv(2, b"\3\2\0\0\0\0\2") + tlv(3, b"\0\x78") + tlv(5, b"linux") + tlv(0, b"")
        frame = Ethernet(Mac("01:80:c2:00:00:0e"), Mac("02:00:00:00:00:02"), 0x88CC, body)
        assert sw.discovery.receive(sw.interface("g0/1"), frame)
        t = sw.terminal()
        t.execute("enable")
        assert f"Chassis id: {shown}" in t.execute("show lldp neighbors detail")
        assert "0200.0000.0002" in t.execute("show lldp neighbors")


@pytest.mark.parametrize("version,total", [(b"box", "4113"), (b"bo\xe9", "41a2"), (b"boxx", "c911")])
def test_cdp_counts_an_odd_last_byte_its_own_way(version, total):
    """The totals are what lldpd makes of the same bytes. Wireshark counts like that too."""
    fields = b"\0\1\0\7box" + b"\0\3\0\7eth" + b"\0\5" + (4 + len(version)).to_bytes(2, "big") + version
    data = b"\xaa\xaa\3\0\0\x0c\x20\0" + b"\2\xb4" + bytes.fromhex(total) + fields
    heard = decode_cdp(data, len(data))
    assert (heard.device, heard.port, heard.ttl) == ("box", "eth", 180)
    with pytest.raises(errors.ChecksumError):
        decode_cdp(data[:-1] + b"y", len(data))


@pytest.mark.parametrize("protocol", ["CDP", "LLDP"])
def test_a_changed_timer_counts_at_once(protocol):
    net = Network()
    r1, r2 = (net.add(Router(name, {"g0/0": f"10.0.0.{n}/24"})) for n, name in enumerate(("r1", "r2"), 1))
    for r in (r1, r2):
        r.configure("lldp run")
    net.connect(r1, r2)
    net.run(1)
    word = protocol.lower()
    r1.configure(f"{word} timer 5")
    r2.discovery.clear()
    net.run(4)
    assert not r2.discovery.neighbors(protocol)
    net.run(2)
    assert [n.info.device for n in r2.discovery.neighbors(protocol)] == ["r1"]
    r1.configure(f"{word} timer 20")  # the old timer must not go off as well
    r2.discovery.clear()
    net.run(19)
    assert not r2.discovery.neighbors(protocol)
    net.run(2)
    assert r2.discovery.neighbors(protocol)


def test_a_frame_tagged_with_vlan_0_is_untagged():
    raw = bytes(12) + b"\x81\0" + b"\xa0\0" + b"\x08\0" + bytes(50)
    frame = Ethernet.decode(raw + zlib.crc32(raw).to_bytes(4, "little"))
    assert (frame.vlan, frame.priority) == (None, 5)


def test_a_time_answer_repeats_the_stamp_of_the_question_exactly():
    asked = bytearray(Ntp(CLIENT).encode())
    asked[40:48] = b"\xe9\x12\x34\x56\x78\x9a\xbc\xdf"  # finer than a float can hold
    heard = Ntp.decode(bytes(asked))
    assert Ntp(SERVER, origin=heard.sent).encode()[24:32] == asked[40:48]


# --- services -------------------------------------------------------------------------------------
def test_dns_over_tcp_and_answers_too_long_for_udp():
    net, me, _ = office()
    server = net["www"].dns_server
    for n in range(100):
        server.add("many.lab", f"10.9.0.{n}", ptr=False)
    question = DnsMessage(7, DnsQuestion("many.lab", "A")).encode()
    heard = []
    socket = me.stack.udp_open(0, lambda data, *_: heard.append(DnsMessage.decode(data)))
    socket.send(question, net["www"].interface("eth0").ip, 53)
    net.run(1)
    assert heard[0].truncated and not heard[0].answers
    conn = me.tcp_connect("10.0.2.10", 53)
    conn.send(len(question).to_bytes(2, "big") + question)
    net.run(2)
    size = int.from_bytes(conn.received[:2], "big")
    answer = DnsMessage.decode(bytes(conn.received[2:]))
    assert len(conn.received) == size + 2 and len(answer.answers) == 100 and not answer.truncated


def test_dns_survives_types_it_does_not_know():
    net, me, _ = office()
    assert me.query("www.lab", "TYPE65") == ()
    assert DnsMessage.decode(DnsMessage(1, DnsQuestion("a.lab", "TYPE999")).encode()).question.type == "TYPE999"
    with pytest.raises(errors.PacketError):
        DnsMessage(1, DnsQuestion("a.lab", "TYPE70000")).encode()


def test_snmp_version_1():
    net, me, _ = office()
    router, heard = net["gw"], []
    router.configure("snmp-server community look ro")
    socket = me.stack.udp_open(0, lambda data, *_: heard.append(Snmp.decode(data)))

    def ask(name, pdu=GET, value=Value(NULL)):
        heard.clear()
        socket.send(Snmp("look", pdu, 5, ((oid(name), value),), version=0).encode(), router.interface("g0/0").ip, 161)
        net.run(1)
        return heard[0] if heard else None

    answer = ask("1.3.6.1.2.1.1.5.0")
    assert (answer.version, answer.error, answer.bindings[0][1].kind) == (0, 0, OCTETS)
    assert (ask("1.3.6.1.2.1.99.0").error, ask("1.3.6.1.2.1.99.0").index) == (2, 1)  # noSuchName
    assert ask("1.3.6.1.2.1.31.1.1.1.6.1").error == 2  # version 1 has no 64-bit counters
    assert ask("1.3.6.1.2.1.1.5.0", SET, Value(INTEGER, 1)).error == 2
    assert ask("1.3.6.1.2.1.1.5.0", GET_BULK) is None


def test_nfs_calls_that_real_clients_make():
    nas, pc, net = Storage("nas", "10.0.0.1/24"), PC("pc", "10.0.0.2/24"), Network()
    sw = net.add(UnmanagedSwitch("sw", 4))
    for number, device in enumerate((nas, pc)):
        net.connect(net.add(device), sw.ports[number])
    net.run(3)
    nas.share("work", "10.0.0.0/24", files={"a.txt": "123456", "b.txt": "x"})
    share = next(iter(nas.nfs.shares.values()))
    client = RpcClient(pc, pc.resolve("10.0.0.1"), 2049)

    def call(procedure, path, more=b""):
        found = []
        client.call(100003, 3, procedure, opaque(nas.nfs._handle(share, path)) + more, lambda *a: found.append(a))
        net.run(1)
        answer, error = found[0]
        assert not error
        return answer

    for procedure in (19, 20):  # what the server can do
        assert call(procedure, "/").u32() == 0
    assert call(16, "/", u64(0) + bytes(8) + u32(4096)).u32() == 0  # a plain list of files
    path = next(p for p in share.files.data if p.endswith("a.txt"))
    assert call(2, path, u32(0, 0, 0, 1) + u64(3) + u32(0, 0, 0)).u32() == 0  # cut it to three bytes
    assert share.files.get(path) == b"123"
    assert call(21, path, u64(0) + u32(0)).u32() == 0
    assert isinstance(call(1, path), Xdr)


def test_iscsi_commands_that_real_clients_send():
    nas, pc, net = Storage("nas", "10.0.0.1/24"), PC("pc", "10.0.0.2/24"), Network()
    sw = net.add(UnmanagedSwitch("sw", 4))
    for number, device in enumerate((nas, pc)):
        net.connect(net.add(device), sw.ports[number])
    net.run(3)
    pc.attach_disk("10.0.0.1", nas.disk("data", 20, "10.0.0.2"))
    disk = next(iter(pc.disks.sessions.values()))

    def scsi(cdb, size=0, data=b""):
        found = []
        disk.scsi(cdb, lambda *a: found.append(a), size, data)
        net.run(1)
        answer, error = found[0]
        if error:
            raise error
        return answer

    blocks = int.from_bytes(scsi(b"\x25", 8)[:4], "big")
    assert int.from_bytes(scsi(b"\x9e\x10" + bytes(8) + b"\0\0\0\x20", 32)[:8], "big") == blocks
    assert scsi(b"\x12\1\0\0\xff", 255)[3:] == b"\2\0\x80" and scsi(b"\x12\1\x80\0\xff", 255)[4:] == b"data"
    with pytest.raises(errors.StorageError):
        scsi(b"\x12\1\x99\0\xff", 255)
    place = (9).to_bytes(8, "big") + (1).to_bytes(4, "big")
    scsi(b"\x8a\0" + place, data=b"z" * 512)
    assert scsi(b"\x88\0" + place, 512) == b"z" * 512
    assert scsi(b"\x1a\0\x3f\0\xff", 255) and scsi(b"\x35") == b""


def test_a_vpn_peer_that_calls_while_we_call_is_not_ignored_for_long():
    net = sites()
    a = net["a"]
    net.link("b", "isp").unplug()
    a.configure("interface Tunnel0\n shutdown\n no shutdown")
    net.run(1, until=lambda: any(s.began and s.state == "INIT" for s in a.ike.sas))
    ours = next(s for s in a.ike.sas if s.began and s.state == "INIT")
    theirs = replace(IkeMessage.decode(ours.firsts[0]), first=b"\0\0\0\0\0\0\0\1")  # the lower number has to give way

    def call():
        a.ike._called(theirs, ours.peer, 500, ours.local, 500)
        return any(s.first == theirs.first for s in a.ike.sas)
    assert not call()
    net.run(3.5)
    assert call()


# --- the command line of a Linux computer -----------------------------------------------------------
@pytest.mark.parametrize("command,answer", [
    ("ping -c x 10.0.2.10", "ping: invalid argument: 'x'"),
    ("ping -t 256 10.0.2.10", "ping: invalid argument: '256': out of range: 0 <= value <= 255"),
    ("ping -t 0 10.0.2.10", "ping: cannot set unicast time-to-live: Invalid argument"),
    ("traceroute -m 0 10.0.2.10", "first hop out of range"),
    ("arp -a", "gw.lab (10.0.1.1) at MAC [ether] on eth0"),
    ("arp 10.0.1.55", "10.0.1.55 (10.0.1.55) -- no entry"),
    ("ip foo", 'Object "foo" is unknown, try "ip help".'),
    ("ip addr show nope", 'Device "nope" does not exist.'),
    ("ip -br addr show nope", 'Device "nope" does not exist.'),
    ("ip link set nope up", 'Cannot find device "nope"'),
    ("ip addr add x dev eth0", 'Error: any valid prefix is expected rather than "x".'),
    ("ip addr add 10.0.1.10/24 dev eth0", "Error: ipv4: Address already assigned."),
    ("ip addr del 10.0.1.12/24 dev eth0", "Error: ipv4: Address not found."),
    ("ip route add 10.6.0.0/33 via 10.0.1.1", 'Error: any valid prefix is expected rather than "10.6.0.0/33".'),
    ("ip route add 10.6.1.1/16 via 10.0.1.1", "Error: Invalid prefix for given prefix length."),
    ("ip route add 10.6.0.0/16 via 10.77.0.1", "Error: Nexthop has invalid gateway."),
    ("ip route add default via 10.0.1.1", "RTNETLINK answers: File exists"),
    ("ip route del 10.6.0.0/16", "RTNETLINK answers: No such process"),
    ("ip -br addr", "lo               UNKNOWN        127.0.0.1/8 ::1/128\neth0             UP             10.0.1.10/24"),
    ("ip -br link", "lo               UNKNOWN        MAC <LOOPBACK,UP,LOWER_UP>\n"
                    "eth0             UP             MAC <BROADCAST,MULTICAST,UP,LOWER_UP>"),
    ("ifconfig nope", "nope: error fetching interface information: Device not found"),
    ("route", "Kernel IP routing table\n"
              "Destination     Gateway         Genmask         Flags Metric Ref    Use Iface\n"
              "default         gw.lab          0.0.0.0         UG    0      0        0 eth0\n"
              "10.0.1.0        0.0.0.0         255.255.255.0   U     0      0        0 eth0"),
    ("netstat -rn", "Kernel IP routing table\n"
                    "Destination     Gateway         Genmask         Flags   MSS Window  irtt Iface\n"
                    "0.0.0.0         10.0.1.1        0.0.0.0         UG        0 0          0 eth0\n"
                    "10.0.1.0        0.0.0.0         255.255.255.0   U         0 0          0 eth0"),
    ("ss -tuln", "Netid State Recv-Q Send-Q Local Address:Port Peer Address:PortProcess"),
    ("uname", "Linux"),
    ("nc -zv 10.0.2.10 80", "Connection to 10.0.2.10 80 port [tcp/http] succeeded!"),
    ("nc -zv www.lab 80", "Connection to www.lab (10.0.2.10) 80 port [tcp/http] succeeded!"),
    ("nc -zv 10.0.2.10 81", "nc: connect to 10.0.2.10 port 81 (tcp) failed: Connection refused"),
    ("curl http://10.0.2.10:81/", "curl: (7) Failed to connect to 10.0.2.10 port 81 after 0 ms: "
                                  "Couldn't connect to server"),
    ("nslookup 10.0.2.10", "10.2.0.10.in-addr.arpa\tname = www.lab."),
    ("nslookup no.lab", "Server:\t\t10.0.2.10\nAddress:\t10.0.2.10#53\n\n** server can't find no.lab: NXDOMAIN"),
    ("nope", "nope: command not found"),
])
def test_linux_commands_in_the_words_of_linux(command, answer):
    _, me, shell = office()
    text = shell(command).replace(str(me.interface("eth0").mac), "MAC").replace("00:00:00:00:00:00", "MAC")
    for mac in (e.mac for e in me.stack.arp_table.values()):
        text = text.replace(str(mac), "MAC")
    assert text == answer


def test_ping_the_linux_way():
    net, me, shell = office()
    out = shell("ping -c 2 www.lab")
    assert "64 bytes from www.lab (10.0.2.10): icmp_seq=1 ttl=63" in out and "time 1000ms" in out
    assert "64 bytes from 10.0.2.10:" in shell("ping -n -c 1 www.lab")
    assert "ping: local error: message too long, mtu=1500" in shell("ping -c 1 -M do -s 2000 10.0.2.10")
    out = shell("ping -c 1 -W 1 10.0.1.99")
    assert out.endswith("100% packet loss, time 0ms")  # Linux does not count the waiting
    assert "(10.0.1.99) at <incomplete> on eth0" in shell("arp -a")
    out = shell("ping -c 2 10.0.1.98")
    assert out.count("From 10.0.1.10 icmp_seq=") == 2 and out.endswith("\npipe 2")
    assert "10.0.1.98 dev eth0 FAILED" in shell("ip neigh")
    assert "(incomplete)                              eth0" in shell("arp -n")
    assert shell("arp -d 10.0.1.98") == "" and "10.0.1.98" not in shell("ip neigh")
    net.run(120)
    assert "FAILED" not in shell("ip neigh")


def test_open_sockets_the_linux_way():
    net, me, shell = office()
    me.serve_http({"/": "x"})
    me.serve_dns({})
    conn = me.tcp_connect("10.0.2.10", 80)
    ours = conn.local[1]
    assert "(only servers)" in shell("netstat -tln") and "ESTABLISHED" not in shell("netstat -tln")
    out = shell("netstat -tn")
    assert "(w/o servers)" in out and "LISTEN" not in out and out.splitlines()[-1] == (
        f"tcp        0      0 {f'10.0.1.10:{ours}':<23} 10.0.2.10:80            ESTABLISHED")
    assert "10.0.2.10:http" in shell("netstat") and "udp" in shell("netstat -an")
    assert shell("ss -t") == ("State Recv-Q Send-Q Local Address:Port  Peer Address:PortProcess\n"
                              f"ESTAB 0      0          10.0.1.10:{ours}    10.0.2.10:http")
    listening = shell("ss -tuln").splitlines()
    assert listening[0] == "Netid State  Recv-Q Send-Q Local Address:Port Peer Address:PortProcess"
    assert listening[1].split()[:2] == ["udp", "UNCONN"] and listening[-1].split()[:2] == ["tcp", "LISTEN"]


def test_dig_and_ifconfig_the_linux_way():
    _, me, shell = office()
    out = shell("dig www.lab")
    assert ";; flags: qr aa rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 1" in out
    assert "\n;www.lab.\t\t\tIN\tA\n" in out and "\nwww.lab.\t\t300\tIN\tA\t10.0.2.10\n" in out
    assert "status: NXDOMAIN" in shell("dig no.lab") and shell("dig +short -x 10.0.2.10") == "www.lab."
    out = shell("ifconfig")
    assert "lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536" in out and " B)" in out
    shell("ifconfig eth0 down")
    assert "eth0" not in shell("ifconfig") and "eth0: flags=4098<BROADCAST,MULTICAST>" in shell("ifconfig -a")


def test_a_windows_computer_names_the_bad_option():
    pc = PC("pc", "10.0.0.2/24", os="windows")
    assert pc.terminal().execute("ping -n 0 10.0.0.1") == \
        "Bad value for option -n, valid range is from 1 to 10000."


def test_windows_tables_stand_where_windows_puts_them():
    net = Network()
    router = net.add(Router("r", {"g0/0": "10.0.0.1/24"}))
    router.configure("ip dhcp pool A\n network 10.0.0.0 255.255.255.0\n default-router 10.0.0.1")
    pc = net.add(PC("pc", "dhcp", os="windows"))
    net.connect(pc, "r:g0/0")
    net.run(30)
    shell = pc.terminal().execute
    lines = shell("ipconfig /all").splitlines()
    for line in ("   Host Name . . . . . . . . . . . . : pc", "   Primary Dns Suffix  . . . . . . . :",
                 "   Node Type . . . . . . . . . . . . : Hybrid", "   IP Routing Enabled. . . . . . . . : No",
                 "   Connection-specific DNS Suffix  . :", "   DHCP Enabled. . . . . . . . . . . : Yes",
                 "   IPv4 Address. . . . . . . . . . . : 10.0.0.2(Preferred)",
                 "   Subnet Mask . . . . . . . . . . . : 255.255.255.0",
                 "   Default Gateway . . . . . . . . . : 10.0.0.1"):
        assert line in lines
    assert any(line.startswith("   Lease Obtained. . . . . . . . . . : ") for line in lines)
    assert "   IPv4 Address. . . . . . . . . . . : 10.0.0.2" in shell("ipconfig").splitlines()
    lines = shell("route print").splitlines()
    assert "        127.0.0.0        255.0.0.0         On-link         127.0.0.1    331" in lines
    assert "          0.0.0.0          0.0.0.0         10.0.0.1         10.0.0.2     25" in lines
    assert lines[-2:] == ["Persistent Routes:", "  None"]
    assert shell("tracert -d 10.0.0.1").splitlines()[1:4] == [
        "Tracing route to 10.0.0.1 over a maximum of 30 hops", "", "  1    <1 ms    <1 ms    <1 ms  10.0.0.1"]
    assert "  2  10.0.0.1  reports: Destination host unreachable." in shell("tracert -d 10.5.0.1").splitlines()
