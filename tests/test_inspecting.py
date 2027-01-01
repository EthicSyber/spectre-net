"""tcpdump, nmap, iperf3, ethtool, and the Windows tools, at a PC's prompt."""
import pytest

from spectrenet import PC, Network, Switch
from spectrenet.errors import ConfigurationError
from spectrenet.sniff import read_pcap


@pytest.fixture
def office():
    net = Network()
    pc, server = net.add(PC("pc", "10.0.0.1/24")), net.add(PC("web", "10.0.0.2/24"))
    net.add(Switch("sw"))
    net.connect(pc, "sw")
    net.connect(server, "sw")
    server.serve_http({"/": "hello"})
    net.run(40)
    return net, pc.terminal(), server.terminal()


def test_tcpdump_in_the_background(office):
    _, pc, _ = office
    assert "[1]" in pc.execute("tcpdump -n icmp &")
    out = pc.execute("ping -c 1 10.0.0.2")
    assert "IP 10.0.0.1 > 10.0.0.2: ICMP echo request, id " in out
    assert "IP 10.0.0.2 > 10.0.0.1: ICMP echo reply, id " in out
    assert "Running" in pc.execute("jobs")
    assert "2 packets captured" in pc.execute("kill %1")
    assert pc.execute("jobs") == ""
    assert "ICMP" not in pc.execute("ping -c 1 10.0.0.2")


def test_tcpdump_to_a_file_and_back(office):
    net, pc, _ = office
    pc.execute("tcpdump -w web.pcap -c 3 tcp &")
    assert "3 packets captured" in pc.execute("curl http://10.0.0.2/")
    assert len(read_pcap(net["pc"].read_bytes("/home/user/web.pcap"))) == 3
    lines = pc.execute("tcpdump -nr web.pcap").splitlines()
    assert "Flags [S], " in lines[1] and "Flags [S.], " in lines[2] and "Flags [.], ack 1," in lines[3]
    assert "syntax error" in pc.execute("tcpdump -r web.pcap tcp and")


def test_tcpdump_stops_by_itself(office):
    _, pc, _ = office
    assert "0 packets captured" in pc.execute("timeout 3 tcpdump -n port 99")
    assert "No such device exists" in pc.execute("tcpdump -i nothing")


def test_a_restart_ends_the_jobs(office):
    net, pc, _ = office
    pc.execute("tcpdump -n &")
    net["pc"].power_off()
    net["pc"].power_on()
    assert pc.execute("") == pc.execute("jobs") == ""


def test_filters_say_what_is_wrong(office):
    _, pc, _ = office
    assert "unknown host 'nowhere'" in pc.execute("tcpdump host nowhere")
    assert "unknown port 'nothing'" in pc.execute("tcpdump port nothing")


def test_nmap(office):
    _, pc, _ = office
    out = pc.execute("nmap 10.0.0.2")
    assert "80/tcp open  http" in out and "closed tcp ports (reset)" in out and "MAC Address:" in out
    out = pc.execute("nmap -sn 10.0.0.0/29")
    assert "2 hosts up" in out
    assert "Host seems down" in pc.execute("nmap 10.0.0.6")
    assert "Failed to resolve" in pc.execute("nmap nowhere")


def test_scan_from_python(office):
    net, _, _ = office
    result = net["pc"].scan_ports("10.0.0.2", [79, 80, 81])
    assert result.open == [80] and result.ports[81] == "closed" and result.up


def test_iperf3(office):
    net, pc, server = office
    assert "Connection refused" in pc.execute("iperf3 -c 10.0.0.2")
    server.execute("iperf3 -s &")
    out = pc.execute("iperf3 -c 10.0.0.2 -t 2")
    speed = float(out.split("receiver")[0].split()[-2])
    assert 900 < speed < 950
    assert "Accepted connection from 10.0.0.1" in server.execute("")
    net["pc"].set_speed("eth0", 10)
    out = pc.execute("iperf3 -c 10.0.0.2 -t 2")
    assert 9 < float(out.split("receiver")[0].split()[-2]) < 9.6
    out = pc.execute("iperf3 -c 10.0.0.2 -t 1 -u -b 20M")
    assert float(out.split("receiver")[0].split("(")[-1].split("%")[0]) > 15  # twice what fits, and the card holds half a second of it


def test_iperf_from_python(office):
    net, _, _ = office
    net["web"].serve_speed_tests()
    with pytest.raises(ConfigurationError):
        net["pc"].measure_speed("10.0.0.2", parallel=0)
    assert net["pc"].measure_speed("10.0.0.2", seconds=1, rate=5e6).speed == pytest.approx(5e6, rel=0.25)  # whole blocks


def test_ethtool(office):
    _, pc, _ = office
    assert "Speed: 1000Mb/s" in pc.execute("ethtool eth0")
    pc.execute("ethtool -s eth0 speed 100 duplex full autoneg off")
    out = pc.execute("ethtool eth0")
    assert "Speed: 100Mb/s" in out and "Auto-negotiation: off" in out
    assert "rx_crc_errors: 0" in pc.execute("ethtool -S eth0")


def test_windows_tools(office):
    _, pc, _ = office
    assert "Trace complete." in pc.execute("pathping -n -q 5 10.0.0.2")
    assert "02-CF-" in pc.execute("getmac")
    assert "TcpTestSucceeded : True" in pc.execute("Test-NetConnection 10.0.0.2 -Port 80")
    assert "TcpTestSucceeded       : False" in pc.execute("tnc 10.0.0.2 -Port 81")
    assert "is not a port" in pc.execute("tnc 10.0.0.2 -Port 99999")


def test_recorded_on_the_wire_matches(office):
    """A recorder on the switch sees what tcpdump on the PC sees."""
    net, pc, _ = office
    tap = net.capture("pc:eth0", only="ICMP")
    pc.execute("tcpdump -n icmp &")
    out = pc.execute("ping -c 3 10.0.0.2")
    assert out.count("ICMP echo") == len(tap.frames) == 6
