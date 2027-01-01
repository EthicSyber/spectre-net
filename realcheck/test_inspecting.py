"""tcpdump, nmap, iperf3 and ethtool against the real ones."""
import re
import subprocess
import time

import pytest

from spectrenet import PC
from spectrenet.iperf import IperfServer
from spectrenet.labs import LABS
from spectrenet.sniff import Style, read_filter, read_pcap

FILTERS = ["tcp", "udp", "arp", "port 80", "udp and not port 53", "host 10.0.10.1", "src host 10.0.10.100 or dst host 10.0.10.1",
           "net 10.0.10.0/24", "port 80 or 443 or 53", "not arp and not stp", "portrange 50-90", "tcp[tcpflags] & (tcp-syn) != 0",
           "tcp[tcpflags] == tcp-syn", "icmp[icmptype] == 8", "ether multicast", "greater 200", "(tcp or udp) and port 53", "stp",
           "tcp or udp and port 80", "host", "foo bar", "tcp and", "and tcp", "port abc"]


@pytest.fixture(scope="module")
def recording(tmp_path_factory):
    """A morning in the office, and some IPv6 in the branches."""
    path = tmp_path_factory.mktemp("dump")
    made = []
    for lab, computer, lines in (("office", "pc1", ["ping -c 2 www.office.lab", "curl http://www.office.lab/", "nc -zv core 23",
                                                    "traceroute www.office.lab", "nslookup www.office.lab"]),
                                 ("branches", "pc1", ["ping -c 2 10.0.20.10"])):
        net = LABS[lab]()
        net.run(40)
        tap = net.capture(net[computer].stack.interfaces[0])
        for line in lines:
            net[computer].terminal().execute(line)
        net.run(5)
        made.append(path / f"{lab}.pcap")
        tap.save(made[-1])
    return made


def _real(file, *args):
    return subprocess.run(["tcpdump", "-n", "-r", str(file), *args], capture_output=True, text=True, errors="replace")


@pytest.mark.needs("tcpdump")
@pytest.mark.parametrize("options", ["", "e", "q", "S", "t", "x", "X"])
def test_tcpdump_reads_the_same(recording, options):
    style = Style(link=options == "e", quick=options == "q", absolute=options == "S", time=options if options == "t" else "",
                  dump=options if options in ("x", "X") else "")
    for file in recording:
        ours = "\n".join(style.show(f) for f in read_pcap(file.read_bytes())) + "\n"
        real = _real(file, *([f"-{options}"] if options else [])).stdout
        # CDP is shown in less detail here
        a, b = ([x for x in t.splitlines() if "CDP" not in x] for t in (ours, real))
        if options not in ("x", "X"):
            a, b = ([x for x in t if not x.startswith(("\t", " "))] for t in (a, b))
        assert a == b


@pytest.mark.needs("tcpdump")
@pytest.mark.parametrize("text", FILTERS)
def test_tcpdump_filters(recording, text):
    for file in recording:
        real = _real(file, "-t", text)
        frames = read_pcap(file.read_bytes())
        try:
            ours = sum(map(read_filter(text, lambda name: []), frames))
        except Exception as exc:
            assert real.returncode, text
            assert real.stderr.splitlines()[-1] == f"tcpdump: {exc}"
        else:
            assert ours == len([x for x in real.stdout.splitlines() if not x.startswith(("\t", " "))])


@pytest.fixture
def pair(live):
    """Our PC and a real computer on one cable."""
    pc = live.add(PC("pc", "10.0.0.1/24"))
    host = live.host("real")
    live.wire("pc:eth0", host, address="10.0.0.2/24")
    live.run(1)
    return pc, host


def _table(text):
    return re.findall(r"^(\d+/\w+) +(\S+) +(\S+)$", text, re.M)


@pytest.mark.needs("nmap")
def test_real_nmap_scans_us(pair):
    pc, host = pair
    pc.serve_http({"/": "x"})
    pc.stack.tcp.listen(8080, lambda conn: None)
    for kind in ("-sS", "-sT"):
        out = host.talk(f"nmap {kind} -n -p 20-90,443,8080 10.0.0.1", 60)
        assert _table(out) == [("80/tcp", "open", "http"), ("8080/tcp", "open", "http-proxy")]
        assert "71 closed tcp ports" in out


@pytest.mark.needs("nmap", "python3")
def test_we_scan_as_nmap_does(pair):
    pc, host = pair
    host.serve("python3 -m http.server 80", 80)
    host.serve("python3 -m http.server 8080", 8080)
    # the real one scans the same computer from inside
    for options in ("-p 20-90,443,8080", "", "-p 80,81", "-F"):
        ours = pc.terminal().execute(f"nmap -n {options} 10.0.0.2")
        real = host.run(f"nmap -n {options} 10.0.0.2")

        def plain(text):
            lines = [x for x in text.splitlines() if "latency" not in x and "MAC Address" not in x]
            return [re.sub(r"Nmap [\d.]+(SVN)?|at .*|in [\d.]+ seconds", "", x) for x in lines]
        assert plain(ours) == plain(real)


@pytest.mark.needs("iperf3")
def test_our_iperf3_with_a_real_server(pair):
    pc, host = pair
    host.serve("iperf3 -s", 5201)
    for options, unit in (("-t 1 -b 8M", "Retr"), ("-t 1 -b 8M -R", "Retr"), ("-t 1 -u -b 2M", "Jitter"), ("-t 1 -P 2 -b 4M", "[SUM]")):
        out = pc.terminal().execute(f"iperf3 -c 10.0.0.2 {options}")
        time.sleep(0.5)  # the real one gets ready again
        assert "iperf Done." in out and unit in out, out
        rate = float(re.findall(r"([\d.]+) Mbits/sec.*receiver", out)[-1])
        assert rate == pytest.approx(2 if "-u" in options else 8, rel=0.25), out


@pytest.mark.needs("iperf3")
def test_real_iperf3_with_our_server(pair):
    pc, host = pair
    IperfServer(pc)
    for options, want in (("-t 1 -b 8M", 8), ("-t 1 -b 8M -R", 8), ("-t 1 -u -b 2M", 2), ("-t 1 -u -b 2M -R", 2), ("-t 1 -P 2 -b 4M", 8)):
        out = host.talk(f"iperf3 -c 10.0.0.1 {options}", 30)
        assert "iperf Done." in out, out
        rate = float(re.findall(r"([\d.]+) Mbits/sec.*receiver", out)[-1])
        assert rate == pytest.approx(want, rel=0.25), out


@pytest.mark.needs("iperf3")
def test_iperf3_text_has_the_same_shape(pair):
    pc, host = pair
    host.serve("iperf3 -s", 5201)

    def shape(text):
        text = re.sub(r"[\d.]+ [KMG]?(Bytes|bits/sec)", lambda m: "#" * len(m[0]), text)
        text = re.sub(r"(port \d+|[\d.]+%)", "#", text)
        return [re.sub(r" +|\d+|#+", lambda m: " " if m[0][0] == " " else "#", x).rstrip() for x in text.splitlines()]
    for options in ("-t 2 -b 8M", "-t 2 -b 8M -R", "-t 2 -u -b 2M", "-t 2 -P 2 -b 4M"):
        ours = pc.terminal().execute(f"iperf3 -c 10.0.0.2 {options}")
        time.sleep(0.5)
        real = host.run(f"iperf3 -c 10.0.0.2 {options}")
        time.sleep(0.5)
        assert shape(ours) == shape(real)


@pytest.mark.needs("ethtool")
def test_ethtool_errors(pair):
    pc, host = pair
    ours = pc.terminal()
    for line in ("ethtool nothing", "ethtool -i nothing", "ethtool -S nothing", "ethtool -s nothing speed 100"):
        real = host.run(line + " 2>&1", check=False)
        assert sorted(ours.execute(line).split("\n")) == sorted(real.strip().split("\n"))
