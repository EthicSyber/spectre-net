# Look at the network

The tools people reach for when something is slow, closed or odd are on every simulated PC. They print what the real ones
print, and were compared with them.

## tcpdump: what goes by

```
spectre-net
lab> use pc1
user@pc1:~$ tcpdump -n not stp &
user@pc1:~$ curl http://www.office.lab/
user@pc1:~$ kill %1
```

With `&` it runs behind your back, and its lines show up after the next command. `jobs` lists what runs, `fg` brings it back and
`kill %1` ends it. Without `&` it listens for 10 seconds, as if you pressed Ctrl+C then. `-c 5` stops after five packets, and
`timeout 30 tcpdump` after 30 seconds.

| | |
|---|---|
| Which packets | `tcpdump port 80`, `host 10.0.99.10 and not arp`, `net 10.0.0.0/8`, `icmp`, `'tcp[tcpflags] & tcp-syn != 0'` |
| How much to say | `-n` no names, `-e` MAC addresses, `-v` more, `-q` less, `-X` the bytes, `-S` whole sequence numbers |
| A file | `-w web.pcap` and `-r web.pcap`. At `lab>`, `capture` makes one for Wireshark |

A switch only sends a PC what is meant for it. To see more, listen on a hub, or set up a mirror port on the switch.

## nmap: what is open

| Type | What it does |
|---|---|
| `nmap www.office.lab` | tries the usual ports: open, closed, or filtered when a firewall keeps silent |
| `nmap -sn 10.0.10.0/24` | only asks who is there |
| `nmap -p 22,80-90 core` | tries these ports |
| `nmap -sU -p 53,161 server` | asks over UDP, where silence can mean anything |
| `nmap -F server` | only the hundred most usual ports |
| `nmap -Pn fw` | does not ask first whether anybody is home |

From Python, `pc.scan_ports("10.0.99.10", [22, 80])` returns the same as data. The simulator can't reach a real network, so nothing
here touches one. Scan real networks only when they are yours or you were asked to.

## iperf3: how fast it is

`iperf3 -s &` on one computer, `iperf3 -c NAME` on another. `-R` turns the direction around, `-P 4` uses four connections, `-u -b 20M`
sends 20 Mbit/s over UDP and counts what gets lost, and `-t 30` takes longer.

From Python:

```python
from spectrenet import Network, PC

net = Network()
a, b = net.add(PC("a", "10.0.0.1/24")), net.add(PC("b", "10.0.0.2/24"))
net.connect(a, b)
b.serve_speed_tests()
a.set_speed("eth0", 100)
print(a.measure_speed("10.0.0.2", seconds=5).speed / 1e6)        # about 95 Mbit/s: the rest is headers
```

A test really sends 8 MB. When a fast line would take more, the report goes on at the speed reached until then.

TCP starts slowly, speeds up until something gets lost, and slows down, with the same rules as Linux (CUBIC). So two downloads
share a line, a long way takes longer to fill, and one lost packet in a hundred hurts more than it sounds.

## ethtool: the card itself

`ethtool eth0` shows the speed and whether the cable is in, `ethtool -S eth0` counts packets and damaged frames, and
`sudo ethtool -s eth0 speed 100 duplex full autoneg off` slows the card down.

## On Windows

| Type | What it does |
|---|---|
| `pathping www.office.lab` | traces the way, then asks every hop 100 times where packets get lost |
| `getmac /v` | the MAC address of each card |
| `Test-NetConnection www.office.lab -Port 443` | tries one port, and pings when that fails. `tnc` is short for it |

These three are written from what is known about them, and not compared with the real ones.
