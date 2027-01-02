![spectre-net: two simulated networks of routers, switches, servers and PCs, with small ghosts among them](https://raw.githubusercontent.com/EthicSyber/spectre-net/main/assets/banner.jpg)

[![PyPI](https://img.shields.io/pypi/v/spectre-net?color=22d3ee)](https://pypi.org/project/spectre-net/)
[![Python](https://img.shields.io/pypi/pyversions/spectre-net)](https://pypi.org/project/spectre-net/)
[![CI](https://github.com/EthicSyber/spectre-net/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/EthicSyber/spectre-net/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-a78bfa)](https://github.com/EthicSyber/spectre-net/blob/main/LICENSE)

# spectre-net

**[Website](https://ethicsyber.github.io/spectre-net/)** | **[Try it in your browser](https://ethicsyber.github.io/spectre-net/play.html)** | **[API](https://ethicsyber.github.io/spectre-net/api.html)**

spectre-net is a lightweight network simulator for Python. Build networks from simulated PCs, switches, routers and
other devices that exchange real packets, without touching your actual network. Use it in games, teaching tools,
network planning, or any project that needs a network that behaves like a real one.

Every packet is built and read byte by byte on a simulated clock, so nothing is scripted. It has no dependencies and
needs Python 3.10 or newer.

**Devices so far:** Linux PCs, Windows PCs and Macs with files and programs of their own, switches, layer 3 switches, routers, firewalls, home routers, hubs, unmanaged
switches, media converters, printers, cameras, IP phones, power injectors, Wi-Fi access points and their controllers,
laptops and smartphones, load balancers, proxies, storage boxes, monitoring servers, modems and the provider's end of
their lines, mobile towers, VPN gateways, and an internet with real distances. Switches and routers speak the command
line of Cisco (IOS), Arista (EOS), Juniper (Junos) or MikroTik (RouterOS).

## Try it

```
pip install spectre-net                # or "pip install ." in a copy of the source
spectre-net                          # opens a sample office: 3 PCs, 3 switches, a router and a server
spectre-net internet                 # a home, an office and a branch, with NAT and a firewall
spectre-net shop                     # hub, unmanaged switch, fibre converters, printer and camera
spectre-net phones                   # IP phones and cameras powered by their network cables, and a guarded switch
spectre-net branches                 # two gateways, two internet providers and a branch, with OSPF, BGP, tunnels and IPv6
spectre-net wireless                 # an office floor with three access points, to walk around with a laptop
spectre-net datacentre               # a web shop on three servers, with load balancers, a proxy, storage and monitoring
spectre-net world                    # five cities on one internet, with modems, a leased line, mobile internet and VPNs
spectre-net vendors                  # Cisco, Juniper, Arista and MikroTik in one network, each with its own command line
spectre-net systems                  # a Linux PC, a Windows PC, a Mac and two servers, with files, programs and services of their own
spectre-net dns                      # root servers, zones, a backup server and a DNS log with a secret in it
spectre-net virtual                  # virtual machines on Linux, Windows and a Mac, set up from the command line
spectre-net cloud                    # a shop on rented computers in a cloud, and the command "aws"
spectre-net campus                   # a bigger site with EtherChannel, rapid spanning tree and port security
python examples/made_up_world.py     # a world where everything has another name
python examples/break_things.py      # the same ideas from Python, in a copy of the source
```

Inside the lab, `use pc1` sits you down at a PC and `use core` at a switch. `exit` comes back to `lab>`.
Things to try:

| At | Type | What happens |
|---|---|---|
| `use pc1` | `traceroute www.office.lab`, `arp -a`, `nslookup 10.0.99.10` | Linux output |
| `use pc2` | `ipconfig /all`, `tracert www.office.lab` | Windows output |
| `use core` | `enable`, `show spanning-tree vlan 10`, `show ip route` | Cisco-style output |
| `use pc1` | `curl -v https://www.office.lab/`, then the same on `pc2` | a certificate that only one of them trusts. [HTTPS](docs/https.md) |
| `use pc1` | `tcpdump -n not stp &`, `curl http://www.office.lab/`, `kill %1` | every packet of a visit. [Look at the network](docs/looking.md) |
| `use pc1` | `nmap www.office.lab`, `nmap -sn 10.0.10.0/24` | which doors are open, and who is there |
| `use pc1` | `ssh admin@core`, `yes`, `office`, then `show users` | sign in to the switch from your desk; `sw1`, `sw2` and `r1` too |
| `lab>` | `unplug sw1 core`, then `wait 60` | spanning tree moves to the spare link |
| `lab>` | `capture lab.pcap`, do something, `capture stop` | a file for Wireshark |

In the `internet` lab (`spectre-net internet`), where three sites hide behind three kinds of box:

| At | Type | What happens |
|---|---|---|
| `use pc1` | `curl http://www.shop.example/`, `traceroute www.example.net` | out through a home router that shares one address |
| `lab>` | `look home`, then `forward home 8080 pc1 80` | open a port, then try `curl http://203.0.113.100:8080/` on `web` |
| `use fw` | `enable`, `show conn`, `show access-list`, `show logging` | what the firewall remembers, allows and refuses |
| `use fw` | `packet-tracer input outside tcp 198.51.100.10 1234 192.0.2.3 443` | why a packet would be refused |
| `use office1` | `ping www.example.net` | nothing, until you type `fixup protocol icmp` on `fw`, under `configure terminal` |
| `use branch1` | `curl -4 http://www.example.net/`, then `exit`, `use r1`, `enable`, `show ip nat translations` | address sharing on a router |
| `use isp` | `enable`, `show ipv6 dhcp binding` | the IPv6 network that the provider lent the home router. [IPv6](docs/ipv6.md) has more |

In the `phones` lab (`spectre-net phones`), where one cable brings a phone its power, its network and its number:

| At | Type | What happens |
|---|---|---|
| `lab>` | `look phone1`, `call phone1 1002` | what the phone knows, then a call and how it sounded at both ends |
| `use sw1` | `enable`, `show power inline`, `show cdp neighbors` | who draws power, and how much is left |
| `use sw1` | `show ip dhcp snooping binding`, `show ip arp inspection` | what the switch knows about each device; `visitor` runs a false DHCP server and gets nowhere |
| `use r1` | `enable`, `show voice register pool all`, `show sip-ua status registrar` | the router is the call server |
| `lab>` | `capture probe.pcap probe`, `call phone1 1002`, `capture stop` | a mirrored port sees the call; Wireshark can read its SIP and RTP |

A slow cable leads to `sw2`, and `camera2` behind it sends more than fits. So voice has to go first:

1. `dial phone1 1003`, `use pc1`, `ffplay -t 5 rtsp://10.3.10.50/live`, `exit`, `hangup phone1`. The call was unusable.
2. On `sw2`: `enable`, `configure terminal`, `mls qos`, `interface g0/1`, `mls qos trust cos`, `interface e0/1`,
   `priority-queue out`, `end`, `exit`.
3. Do step 1 again. The video still loses packets, and the call is clear.

In the `branches` lab (`spectre-net branches`), where routers find the way themselves:

| At | Type | What happens |
|---|---|---|
| `use gw1` | `enable`, `show ip route`, `show ip ospf neighbor`, `show ip bgp` | what it learnt, and from whom |
| `use gw1` | `show ipv6 route`, `show ipv6 ospf neighbor`, `show bgp ipv6 unicast` | the same for IPv6 |
| `use pc2` | `traceroute server.example.com`, `traceroute -4 server.example.com` | from the branch to head office through a tunnel, over IPv6 and over IPv4 |
| `lab>` | `unplug gw1 isp1`, `wait 30`, then `curl http://news.example.net/` on `pc1` | the other gateway and provider have taken over |
| `lab>` | `plug gw1 isp1`, `wait 60`, `power gw1 off`, `wait 60` | the same with a whole router gone |
| `use gw2` | `enable`, `show standby brief`, `show vrrp brief` | who answers for the shared gateway address |
| `use visitor` | `traceroute 203.0.113.10` | which provider the world comes in by |

In the `wireless` lab (`spectre-net wireless`), where devices have a place, in metres, and walls are in the way:

| At | Type | What happens |
|---|---|---|
| `lab>` | `map`, `walk laptop 26 8`, `walk laptop 44 12` | the laptop moves on to the next access point and keeps its address |
| `use desk1` | `wpa_supplicant -D wired -i eth0 -c wired.conf`, `curl http://server.office.lab/` | [sign in on a wall socket](docs/port-logins.md), which is a guest's until then |
| `use laptop` | `nmcli dev wifi`, `iw dev wlan0 link`, `ping -c 3 server` | what is in range, and how well |
| `use pc1` | `netsh wlan show interfaces` | the same on Windows |
| `lab>` | `leave phone1`, `join phone1 Guest wrong-password`, `join phone1 Guest welcome-in` | signing in fails, then works |
| `use wlc1` | `enable`, `show wireless client summary`, `show ap summary`, `show wlan summary` | the controller runs all three access points |
| `lab>` | `capture air.pcap air`, `join phone1 Guest welcome-in`, `capture stop` | everything in the air, for Wireshark |

Wireshark shows the recording encrypted. Under Preferences, Protocols, IEEE 802.11, Decryption keys, add a `wpa-pwd` key
`welcome-in:Guest`, and it reads what the phone says, as it would on a real "wpa2" network. It has to have seen the
phone join. With "wpa3" the password alone is not enough, which is the point of WPA3.

In the `datacentre` lab (`spectre-net datacentre`), where something can break without the shop closing:

| At | Type | What happens |
|---|---|---|
| `use pc1` | `curl http://shop.lab/who`, a few times | a different server answers each time |
| `lab>` | `look lb1`, `power web1 off`, `wait 10`, `look lb1` | the load balancer stops using a dead server |
| `lab>` | `power lb1 off`, `wait 5`, then `curl http://shop.lab/` on `pc1` | the second load balancer has the shared address now |
| `use pc1` | `curl http://www.example.net/`, `curl -I http://www.example.net/`, `curl http://www.games.example/` | the proxy keeps a copy, and refuses a site |
| `lab>` | `fail nas 2`, `look nas`, `replace nas 2`, `wait 4500`, `look nas` | a drive dies, the spare fills up in just over an hour, nothing is lost |
| `use web1` | `df -h`, `ls /var/www`, `echo "<h1>Sale</h1>" > /var/www/index.html` | all three servers show the new page |
| `use mon` | `tail /var/log/syslog`, `snmpwalk -v2c -c public 10.0.10.1 ifDescr` | everybody's logs, and what the switch tells about itself |
| `lab>` | `look mon` | what is up, how busy the switch is, and the latest alerts |

In the `world` lab (`spectre-net world`), where one company works from five cities:

| At | Type | What happens |
|---|---|---|
| `use pc1` | `traceroute www.example.com` | from London to Tokyo city by city, and how long the light takes |
| `use pc2` | `tracert files.corp.lab` | New York to London through an encrypted tunnel, which hides the way |
| `lab>` | `cut London "New York"`, `wait 10`, then the same `tracert` | the internet found another way, a little longer |
| `use anna` | `curl http://files.corp.lab/`, `wg`, `wg-quick down wg0` | working from home over WireGuard, and without it |
| `use hq` | `enable`, `show crypto ikev2 sa`, `show crypto ipsec sa`, `show interfaces s0/0/0` | the tunnel, its keys, and the leased line |
| `use ny` | `enable`, `show pppoe session`, `show interfaces dialer 1` | the login over the telephone line |
| `lab>` | `look dslam`, `power dsl off`, `power dsl on`, `wait 60`, `look dsl` | a modem starts again and finds its line |
| `lab>` | `map`, `walk van 3000 0`, `look van` | a van changes towers, and `driver` in it stays connected |
| `lab>` | `capture world.pcap internet`, `use pc2`, `ping files.corp.lab`, `exit`, `capture stop` | what the internet sees of it: only encrypted packets |

`congest "New York" London 0.1` fills a cable up, `mend London "New York"` repairs it, and `fix` undoes everything.

In the `systems` lab (`spectre-net systems`), where three people sit at three kinds of computer:

| At | Type | What happens |
|---|---|---|
| `use linux` | `ls -l`, `./backup.sh`, `awk -F, 'NR>1 {s+=$3} END {print s}' parts.csv` | files, a script and some arithmetic |
| `use linux` | `ssh ada@server.workshop.lab`, `yes`, `workshop`, `systemctl status nginx`, `sudo systemctl enable --now nginx` | the company's page was switched off, and now `curl http://intranet.workshop.lab/` finds it |
| `use linux` | `sudo apt update`, `sudo apt install -y cowsay`, `cowsay boo` | a program from `repo`, over the network |
| `use windows` | `dir`, `hello Ann`, `powershell`, `Import-Csv parts.csv` | the command prompt, a batch file and PowerShell |
| `use mac` | `cat todo.txt`, `brew install tree`, `networksetup -getinfo Ethernet` | the same on a Mac. [Linux, Windows and Mac](docs/systems.md) has more |
| `use r1` | `enable`, `dir nvram:`, `dir flash:`, `show archive` | where a router keeps its configuration. [Save a configuration](docs/saving.md) |

In the `dns` lab (`spectre-net dns`), a small internet of names with a root server, and an office that asks it:

| At | Type | What happens |
|---|---|---|
| `use ada` | `dig +trace www.office.test` | from the root server to the address, one server after the other |
| `use resolver` | `tail /var/log/named/query.log` | who asked for what. One computer asks for strange names |
| `use ns1` | `named-checkconf -z` | finds the mistake that keeps `www.shop.test` from working |
| `use ns2` | `dig @198.51.100.11 office.test axfr`, `journalctl -u named` | the whole zone, the way a backup server gets it |
| `use grace` | `nslookup -type=mx office.test` | the same from Windows. [DNS and its logs](docs/dns.md) has more |

In the `vendors` lab (`spectre-net vendors`), where every router and switch comes from another company:

| At | Type | What happens |
|---|---|---|
| `use edge` | `show interfaces terse`, `show route`, `show security flow session` | Juniper: what it has, knows and lets through |
| `use edge` | `configure`, `set system host-name border`, `show \| compare`, `commit` | nothing changes until you commit |
| `use edge` | `configure`, `delete interfaces ge-0/0/1`, `commit confirmed 2`, `exit`, `exit`, then `wait 130` | you locked everybody out, and it took the change back |
| `use branch` | `/ip route print`, `/ip firewall filter print stats`, `/export` | MikroTik: menus, rules that count, and the whole configuration |
| `use branch` | `/ip firewall filter add chain=forward protocol=icmp action=drop place-before=0`, then `ping www.example.com` on `pc3` | the first rule that matches wins; `/ip firewall filter remove 0` puts it right |
| `use core` | `show ip route`, `show port-channel summary`, `show lldp neighbors` | Arista: nearly Cisco, and not quite |
| `use pc3` | `traceroute files.corp.lab` | through a tunnel and three vendors, by routes they taught each other |
| `use www` | `curl http://203.0.113.80/`, `ping 203.0.113.80` | the outside may read the website and nothing else |

`?` helps in all of them. `exit` closes MikroTik's terminal too, where the real one only knows `/quit`.

In the `shop` lab (`spectre-net shop`), full of simple boxes:

| At | Type | What happens |
|---|---|---|
| `use till1` | `lpr -S printer Receipt 42`, `curl http://printer.shop.lab/` | print, and read the printer's panel |
| `use pc2` | `ffplay -t 5 rtsp://camera.shop.lab/live` | watch a camera and see how well the video arrives |
| `use sw1` | `enable`, `show cdp neighbors`, `show lldp neighbors` | the switches and the router find each other |
| `lab>` | `look hub1`, `look mini`, `look printer` | lights, collisions and panels of devices with no command line |
| `lab>` | `capture till1.pcap till1`, use `pc1`, `capture stop` | on a hub, a PC can record its neighbours' traffic |

In the `campus` lab:

| At | Type | What happens |
|---|---|---|
| `use core1` | `enable`, `show etherchannel summary`, `show lacp neighbor` | two cables working as one |
| `lab>` | `unplug sw1 core1`, then `wait 1` | rapid spanning tree has already moved to the spare link |
| `lab>` | `disconnect pc1 sw1`, `connect laptop sw1:g0/3`, `wait 5` | port security shuts the port |
| `use sw1` | `enable`, `show port-security interface g0/3` | who set it off |

A port that was shut down comes back with `shutdown` then `no shutdown` in its interface configuration.

In the `virtual` lab (`spectre-net virtual`), where computers have computers inside:

| At | Type | What happens |
|---|---|---|
| `use tower` | `virsh list --all`, `virsh start wiki` | a virtual machine that will not start, and the reason |
| `use tower` | `cat user-data`, then `virt-install` as in [Virtual machines](docs/virtual.md) | a new machine that sets itself up |
| `use win` | `powershell`, `Get-VMSwitch`, `New-VM …`, `vmconnect localhost web` | the same with Hyper-V |
| `use mac` | `multipass launch --name box`, `multipass shell box` | the same on a Mac, in two commands |

In the `cloud` lab (`spectre-net cloud`), where a small shop rents its computers:

| At | Type | What happens |
|---|---|---|
| `use laptop` | `aws ec2 describe-instances --output table`, `aws ec2 describe-security-groups --filters Name=group-name,Values=web` | what runs, and who may reach it |
| `use laptop` | `ssh -i shop.pem spectre@shop.lab.test` | a look at the rented computer from the inside |
| `use laptop` | `aws cloudtrail lookup-events --max-items 5` | who changed what |
| `use desk` | `aws s3 ls`, `aws iam list-users` | the same cloud from Windows, with fewer rights. [A cloud](docs/cloud.md) has more |

## Use it from Python

```python
from spectrenet import Network, PC, Switch

net = Network(seed=1)                      # the same seed always gives the same run
net.add(PC("a", "10.0.0.1/24"))
net.add(PC("b", "10.0.0.2/24", os="windows"))
net.add(Switch("sw1")).configure("interface range g0/1 - 8\n spanning-tree portfast")
net.connect("a", "sw1")
net.connect("b", "sw1:g0/5")
print(net["a"].ping("10.0.0.2"))           # 10.0.0.2: 4/4 replies, 0% loss
```

```python
net["sw1"].spanning_tree("rapid-pvst")
net["sw1"].channel(["g0/1", "g0/2"], number=1, mode="active")       # or "passive", or "on"
net["sw1"].port_security("g0/5", maximum=2, violation="restrict", sticky=True)
```

```python
from spectrenet import Camera, Hub, MediaConverter, Printer, UnmanagedSwitch

net.add(Hub("hub", speed=10))                                       # or 100
net.add(Printer("printer", "10.0.0.20/24", paper=50))               # leave the address out for DHCP
net.add(Camera("camera", "10.0.0.21/24", bitrate=2_000_000))
net["a"].print_to("10.0.0.20", "hello", name="letter")
print(net["a"].watch_camera("10.0.0.21", seconds=5))                       # loss, rate and jitter
```

```python
from spectrenet import Firewall, HomeRouter, Router

home = net.add(HomeRouter("home"))                                  # internet in "wan", devices in "lan1" to "lan4"
home.forward(8080, "192.168.1.100", 80)
fw = net.add(Firewall("fw"))
fw.zone("g0/0", "outside", "203.0.113.2/24")                        # trust level 0
fw.zone("g0/1", "inside", "10.0.0.1/24")                            # trust level 100
fw.configure("access-list IN extended permit tcp any host 10.0.0.5 eq www\naccess-group IN in interface outside")
```

```python
from spectrenet import Network, PC, Phone, Switch

net = Network()
sw = net.add(Switch("sw1", 8, poe=60))                              # 60 watts to share between its ports
sw.configure("interface range g0/1 - 8\n spanning-tree portfast")
for n in (1, 2):
    sw.access(f"g0/{n}", 10)
    sw.voice(f"g0/{n}", 20)                                         # the phone in VLAN 20, a PC behind it in VLAN 10
    net.connect(f"sw1:g0/{n}", net.add(Phone(f"phone{n}")))
    net.connect(f"phone{n}:pc", net.add(PC(f"pc{n}", f"10.0.10.{n}/24")))
server = net.add(PC("server", "10.0.20.1/24"))
sw.access("g0/8", 20)
net.connect("sw1:g0/8", server)
server.serve_dhcp("10.0.20.0/24", tftp="10.0.20.1")                 # tells phones where the call server is
server.serve_voice({"1001": net["phone1"], "1002": net["phone2"]})
net.run(5)
print(net["phone1"].call("1002", seconds=5))                        # or dial(), answer() and hang_up()
```

```python
from spectrenet import Network, PC, Router

net = Network()
for n in (1, 2):
    net.add(Router(f"r{n}", 2)).configure(f"""
        ipv6 unicast-routing
        interface g0/0
         ip address 10.0.0.{n} 255.255.255.252
         no shutdown
        interface g0/1
         ip address 10.{n}.0.1 255.255.255.0
         ipv6 address 2001:db8:{n}::1/64
         no shutdown
        router ospf 1
         network 10.0.0.0 0.255.255.255 area 0""")
    net.connect(net.add(PC(f"pc{n}", f"10.{n}.0.5/24", f"10.{n}.0.1")), f"r{n}:g0/1")
net.connect("r1:g0/0", "r2:g0/0")
net.on("ospf.neighbor", print)                                      # also "bgp.*", "gateway.*" and "tunnel.*"
net.run(60)                                                         # time to meet and swap routes
print(net["pc1"].ping("10.2.0.5"), net["pc1"].ip6())                # IPv6 addresses make themselves
```

```python
from spectrenet import AccessPoint, Laptop, Microwave, Network, PC, Smartphone, Switch

net = Network()
sw = net.add(Switch("sw1", 8))
sw.configure("interface range g0/1 - 8\n spanning-tree portfast")
server = net.add(PC("server", "10.0.0.2/24"))
net.connect(server, sw)
server.serve_dhcp("10.0.0.0/24", exclude=[("10.0.0.1", "10.0.0.9")])
server.serve_radius({"ada": "difference-engine"}, secret="between-us")    # who may log in to "Staff"
for n in (1, 2):
    ap = net.add(AccessPoint(f"ap{n}"))
    net.connect(ap, sw)
    net.place(ap, 40 * n, 0)                                        # metres
    ap.ssid("Guest", "welcome-in", security="wpa2-wpa3")            # or "open", "wpa2", "wpa3"
    ap.ssid("Staff", security="wpa2-enterprise")
    ap.login_server("10.0.0.2", "between-us")
net.wall(60, -10, 60, 10, "brick")
laptop = net.add(Laptop("laptop", "Staff", "difference-engine", user="ada"))
phone = net.add(Smartphone("phone", "Guest", "welcome-in"))
net.place(laptop, 42, 3)
net.place(phone, 45, 3)
net.run(20)
net.walk(laptop, 78, 3)                                             # at walking speed, while the clock runs
print(laptop.ping("10.0.0.2", count=30), laptop.wifi.network.host.name, laptop.wifi.signal)
net.place(net.add(Microwave("oven")), 46, 3)
net["oven"].start(60)                                               # bad for 2.4 GHz, harmless at 5 GHz
```

A `WirelessController` does the same for any number of `AccessPoint(..., managed=True)`, `HomeRouter("home",
wifi="Home", password="...")` is a home router with Wi-Fi, and `PC.add_wifi()` fits a wireless card to a PC.

```python
from spectrenet import LoadBalancer, Monitor, Network, PC, Storage, Switch

net = Network()
sw = net.add(Switch("sw1", 8))
sw.configure("interface range g0/1 - 8\n spanning-tree portfast")
nas = net.add(Storage("nas", "10.0.0.5/24", drives=4, spares=1))    # RAID 5, or raid=0, 1, 6 or 10
nas.share("web", "10.0.0.0/24", files={"index.html": "<h1>Hello</h1>\n"})
for n in (1, 2):
    web = net.add(PC(f"web{n}", f"10.0.0.1{n}/24"))
    web.mount("10.0.0.5:/web", "/var/www", later=True)              # attach_disk() is for disks of its own
    web.serve_http(root="/var/www")
lb = net.add(LoadBalancer("lb", "10.0.0.20/24"))
lb.pool("site", ["10.0.0.11", "10.0.0.12"], check="/")              # asks each server for "/" every 2 seconds
lb.virtual("www", "site")
mon = net.add(Monitor("mon", "10.0.0.30/24"))
mon.watch("http://10.0.0.20/", "http", name="site")                 # also "ping", "tcp" and "snmp"
for device in (nas, "web1", "web2", lb, mon):
    net.connect(device, sw)
net.run(30)
net.faults.power_off("web1")
nas.fail(0)
net.run(30)
print(net["web2"].http_get("http://10.0.0.20/"), mon.status(), nas.status(), sep="\n")
```

Any device can also `sync_time`, `log_to`, `enable_snmp` and `set_proxy`, and any PC can `serve_time` and `serve_logs`.
`ProxyServer` is the proxy.

```python
from spectrenet import HeadEnd, HomeRouter, Internet, Modem, Network, PC, Router, VpnGateway

net = Network()
cloud = net.add(Internet("internet"))                               # 36 cities, and the cables between them
cloud.serve_names({"vpn.example.com": "198.51.100.2"})              # a name server at 192.0.2.53
office = net.add(Router("office", {"g0/0": "198.51.100.2/24", "g0/1": "10.1.0.1/24"}))
office.set_gateway("198.51.100.1")
vpn = net.add(VpnGateway("vpn", "10.1.0.5/24", "10.1.0.1"))
office.configure("ip nat inside source static udp 10.1.0.5 51820 interface g0/0 51820\n"
                 "interface g0/0\n ip nat outside\ninterface g0/1\n ip nat inside")
net.connect(cloud.site("London", "198.51.100.1/24"), "office:g0/0")
net.connect("office:g0/1", vpn)

cable, modem = net.add(HeadEnd("cmts", "cable")), net.add(Modem("modem", "cable"))      # or "dsl", or "fibre"
home, laptop = net.add(HomeRouter("home")), net.add(PC("laptop", "dhcp"))
cloud.serve_dhcp("203.0.113.0/24", "203.0.113.1", "192.0.2.53")
net.connect(cloud.site("Tokyo", "203.0.113.1/24"), "cmts:uplink")
net.connect("cmts:line1", "modem:line")
net.connect("modem:lan", "home:wan")
net.connect(home, laptop)
net.converge()
vpn.client(laptop, endpoint="vpn.example.com", routes=["10.1.0.0/24"])     # keys and settings for both ends
net.run(10)
print(laptop.ping("10.1.0.5"), cloud.way("London", "Tokyo"))
cloud.cut("London", "New York")                                     # and mend(), and congest(a, b, loss)
```

`router.vpn("Tunnel0", source="g0/0", peer="203.0.113.9", key="...", address="10.255.0.1/30")` is one end of an
IPsec tunnel between two routers. `router.serve_pppoe(...)` and `router.dial(...)` are the two ends of a PPPoE login, and
`HomeRouter("home", user="anna", line_password="...")` logs in too. `MobileModem` and `CellTower` have a place, like
everything wireless. Routers take serial ports: `Router("r1", {"s0/0/0": "10.9.0.1/30"})`.

```python
from spectrenet import Network, PC, Layer3Switch, Router

net = Network()
juniper = net.add(Router("juniper", os="junos"))                    # ports ge-0/0/0, ge-0/0/1, ...
mikrotik = net.add(Router("mikrotik", os="routeros"))               # ether1, ether2, ...
arista = net.add(Layer3Switch("arista", 8, os="eos"))               # Ethernet1, Ethernet2, ...
pc, server = net.add(PC("pc", "dhcp")), net.add(PC("server", "10.2.0.9/24", "10.2.0.1"))
net.connect("juniper:ge-0/0/0", "mikrotik:ether1")
net.connect("mikrotik:ether2", pc)
net.connect("juniper:ge-0/0/1", "arista:Ethernet1")
net.connect("arista:Ethernet2", server)
juniper.configure("""
    set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/30
    set interfaces ge-0/0/1 unit 0 family inet address 10.0.0.5/30
    set protocols ospf area 0 interface all""")                     # committed at the end, or refused as a whole
mikrotik.configure("""
    /ip address add address=10.0.0.2/30 interface=ether1
    /ip address add address=10.1.0.1/24 interface=ether2
    /ip pool add name=desks ranges=10.1.0.100-10.1.0.199
    /ip dhcp-server add name=desks interface=ether2 address-pool=desks
    /ip dhcp-server network add address=10.1.0.0/24 gateway=10.1.0.1
    /routing ospf instance add name=main
    /routing ospf area add name=backbone instance=main
    /routing ospf interface-template add area=backbone networks=10.0.0.0/8""")
arista.configure("""
    interface Ethernet1
     no switchport
     ip address 10.0.0.6/30
    interface Vlan1
     ip address 10.2.0.1/24
    ip routing
    router ospf 1
     network 10.0.0.0/8 area 0""")
net.run(60)
print(pc.ping("10.2.0.9"))
print(juniper.configuration)                                        # in the vendor's own words
```

`os` works for `Switch`, `Layer3Switch` and `Router`. Python calls such as `access()`, `trunk()` and `serve_dhcp()` do the
same on all of them, and `net.save` keeps everything.

* **Time is simulated.** `net.run(5)` advances five seconds instantly, `net.step()` runs one event, and
  `net.converge()` lets a new lab settle for a minute. Ping, traceroute and lookups run the clock themselves.
  In a game loop, `start_ping`, `start_traceroute` and `start_http_get` return at once and call you when they are done.
* **The engine never prints.** Subscribe instead: `net.on("packet.dropped", handler)`, `"link.*"` or `"*"`.
  A game turns those events into animation, a lesson into explanations.
* **Break it:** `net.faults` has `unplug`, `loss`, `delay`, `corrupt`, `duplicate`, `duplicate_ip`,
  `power_off` and `clear`.
* **Sign in:** `pc.ssh("10.0.0.1", "ada", "engine").execute("show version")`, with accounts, SSH, Telnet, RADIUS and
  TACACS+: [signing in](docs/signing-in.md).
* **Use its disk:** `pc.write_file("/home/user/a.txt", "hello")`, `pc.read_file(...)`, `pc.list_files(...)`, `pc.add_user(...)` and
  `pc.system` for services and programs: [Linux, Windows and Mac](docs/systems.md).
* **Lock it:** `web.serve_https(pages, names=["www.lab"])` and `CertificateAuthority`: [HTTPS](docs/https.md).
  `switch.port_login("g0/2")` and `pc.sign_in("anna", "secret")`: [logins on switch ports](docs/port-logins.md).
* **Measure it:** `pc.measure_speed("10.0.0.2")` and `pc.scan_ports("10.0.0.2")`: [look at the network](docs/looking.md).
* **Rename it:** `Network(names=Names(devices={"switch": "relay"}, commands={"ping": "knock"}))` gives things the names
  of your own world, and everything works the same: [your own names](docs/names.md).
* **Keep it:** `net.save("lab.json")` and `Network.load("lab.json")`, with
  [device types of your own](docs/names.md#device-types-of-your-own) too. `net.capture().save("x.pcap")`.
* **Virtual machines** are in `pc.vms`, and a cloud is the device `Cloud`: [Virtual machines](docs/virtual.md) and [A cloud](docs/cloud.md).
* **Errors** are one single-inheritance tree under `SpectreError`, in `errors.py`.

## What behaves like the real thing

* Switch ports take 30 seconds to start forwarding unless they have PortFast.
  With `spanning-tree mode rapid-pvst`, links between switches settle in well under a second instead.
* A lost cable in an EtherChannel is not noticed by anything above it. Ports with different settings are suspended.
* An LACP port with no neighbour acts as an ordinary port. Mode `on` assumes a neighbour, and is shut if that is wrong.
* TCP speeds up until something gets lost and then slows down, by the same rules as Linux. Downloads share a line, and a full
  queue makes everybody wait.
* A switch port that asks for a login stays shut until somebody signs in. A printer waits 90 seconds until its address counts,
  and the VLAN from the login server is ignored without `aaa authorization network`.
* A certificate has to come from an authority the visitor trusts, carry the right name, and be valid by the visitor's own clock.
* An interface can have several IPv4 addresses. It answers on all and speaks with the one nearest to the other side.
* Port security keeps "sticky" addresses in the configuration and forgets the others when the cable comes out.
* Nobody gets into a new router over the network until it has a password, and SSH needs `crypto key generate rsa` first.
* Telnet shows every password to whoever records the traffic. SSH shows only who talks to whom.
* A device asks its own accounts only when no login server answers. A server that says no is believed.
* `reload` forgets whatever was not saved with `write memory`. `reload in 5` brings you back if you lock yourself out.
* Devices on a hub share its speed, hear each other's traffic and collide when they talk at once.
* An unmanaged switch cannot stop a loop. It passes CDP and spanning tree on, so switches either side look directly
  connected. If it joins old and rapid spanning tree switches, a loop can last some seconds after a change.
* Access lists try their rules in order and end with a hidden "deny". The sender is told "packet filtered".
* Routers apply the inbound list, then NAT, then routing, and the outbound list last. NAT keeps the source port when it
  is free, and ping, traceroute and error messages work through it.
* The firewall is in the style of a Cisco ASA. Connections start from a higher security level towards a lower one, and
  the other way needs an access list, which uses real addresses rather than translated ones. It refuses in silence, does
  not show up in a traceroute, and blocks ping replies until `inspect icmp` is on.
* A home router blocks everything from the internet except replies and forwarded ports. The public address also works
  from inside. It cannot connect if the network on its internet side uses the same addresses as the home.
* A PC behind NAT cannot watch a camera out on the internet, because the video arrives as something nobody asked for.
* Phones and cameras without an adapter only start on a port that gives power, about half a second after they are
  plugged in. When the budget runs out the last one stays dark until another lets go.
* A phone learns its voice VLAN by CDP or LLDP, gets an address by DHCP, fetches its settings by TFTP from the server in
  option 150 and registers with SIP. Sound goes straight from phone to phone, 50 packets a second each way.
* Call quality is an estimate from delay, jitter and loss, after ITU-T G.107.
* Each cable direction holds 500 waiting frames per priority. Without `mls qos` they leave in the order they came. With
  it, a switch wipes the markings from every port it was not told to trust.
* With DHCP snooping, a switch marks requests with option 82, and Cisco-style routers ignore those until
  `ip dhcp relay information trust-all`, a classic trap.
* ARP inspection refuses devices with a fixed address unless an `arp access-list` or `ip source binding` vouches for them.
* A mirror's destination port only sends copies. The device on it is cut off from the network.
* Fibre ports only take fibre cables, so copper devices need a media converter at each end.
* CDP is on and LLDP is off until `lldp run`. Neighbours stay listed until their hold time runs out.
* Cisco-style devices lose the first ping to a new neighbour while they do ARP. Linux and Windows PCs queue it.
* OSPF neighbours take up to 40 seconds to meet on a shared network, because they wait before choosing a designated
  router. A cut cable is routed around in about 5 seconds, and a silent neighbour is only missed after 40.
* OSPF areas have to touch area 0. If area 0 falls apart, some networks become unreachable although a cable still leads
  there, as in a real network without virtual links.
* BGP waits 30 seconds between batches of news to another company, and believes a silent neighbour for 3 minutes.
* A shared gateway moves within about 10 seconds with HSRP and 4 with VRRP. PCs notice nothing, because the hardware
  address moves too.
* A tunnel stays "up" when its far end is gone, unless `keepalive` is set. One whose route to the far end leads through
  itself shuts down for a while, a classic trap.
* IPv6 devices make their own addresses, check that nobody else has them, and learn their gateway from the router.
  Routers never cut IPv6 packets up. They say what fits, and the sender tries again.
* When a name has both kinds of address, PCs try IPv6 first.
* Nothing translates IPv6 addresses, so home routers and firewalls let in only answers, and what somebody opened.
* An IPv6 access list lets neighbours look for each other without being told, until somebody ends it with their own
  `deny ipv6 any any`.
* A provider lends each home an IPv6 network. When the line goes down, computers stop using its addresses.
* `scp` needs `-O` to copy from or to a router, because routers only know the older way.
* Everybody on a Wi-Fi channel takes turns. Two that start at the same moment collide, and nearby access points on the
  same channel share its speed. Speed follows the signal: distance and walls slow a client down before they cut it off.
* A client picks its own access point. It looks for a better one once its signal is weak, and moves only for a clear
  gain, so a laptop can hang on to a far one for a while.
* 5 GHz is faster than 2.4 GHz but stops sooner at walls. Microwave ovens only trouble 2.4 GHz.
* "wpa2" does the four-way handshake, "wpa3" the SAE exchange before it, and "wpa2-enterprise" asks a RADIUS server who
  may come in, which can also choose the VLAN. A wrong password fails the way it does on a real network. After three
  wrong ones in a row a device stops trying by itself.
* Managed access points find their controller by broadcast, or by an address they are given, and send all their clients'
  traffic to it through a CAPWAP tunnel. Without the controller they go off the air.
* A load balancer notices a dead server after three failed checks, 2 seconds apart, and trusts it again after two good
  ones. Requests in between fail or go elsewhere, and a server without a check is never missed.
* Two load balancers share an address with VRRP. A connection does not survive the move, a new one does.
* A proxy keeps a page as long as the web server allows. It sees names and addresses, so blocking works on those.
* A program that reads a shared folder waits while the storage box is away, and carries on when it returns. Several
  servers may use one share, but a network disk belongs to one: two would spoil each other's files.
* RAID 5 survives one lost drive and RAID 6 two. One more before the rebuild is done and everything is gone. A rebuild
  reads every drive, so it takes an hour or more.
* Clocks drift a little until they follow a time server, and log lines carry the sender's own idea of the time.
* Syslog and SNMP traps go over UDP, so the news that a cable came out is lost if it had to leave through that cable.
* SNMP version 2c sends its password, the "community", in plain text.
* On the internet, distance costs time: about 1 ms for every 150 km of cable, so London to Tokyo and back takes 0.22
  seconds. When a cable is cut, packets are lost for 3 seconds until the routers have found another way.
* A modem has to find its line, tune in and be let in before it passes anything, which takes from 3 to 20 seconds.
  DSL gets slower with every metre of wire. Cable customers share what their neighbours leave.
* PPPoE takes 8 bytes of every frame, so only 1492 fit. Routers shorten what TCP may send (`ip tcp adjust-mss`), and
  without that a web page can stop halfway.
* A serial line only works when both ends use the same encapsulation. With PPP one end can ask the other for a password.
* A mobile modem holds on to its tower until another is clearly better. It keeps its address when it moves.
* IPsec tunnels use IKEv2 with real key exchange and encryption (AES, SHA-2, Diffie-Hellman), get new keys every hour,
  notice a dead neighbour, and switch to UDP port 4500 when there is NAT in between. Both ends need matching settings.
* WireGuard stays silent until there is something to send, and says nothing to strangers. Behind NAT, a computer
  has to keep the way open with `PersistentKeepalive`. `wg` and `wg-quick` work as on Linux.
* Wireshark can decrypt recordings of both kinds of VPN when it is given the keys, as with real traffic.
* On Junos you edit a candidate, and `commit` checks it as a whole: a policy that does not exist or a neighbour without an
  AS number is refused. `commit confirmed` takes itself back after 10 minutes unless you commit again. The last 49
  configurations can be brought back with `rollback`.
* A Junos router forwards everything until you give it security zones. From then on it follows connections, and what no
  policy allows is refused, also towards the router itself.
* RouterOS bridges its switch ports, but ignores VLAN settings until `vlan-filtering=yes`. Its firewall tries rules in
  order and, unlike everybody else's, ends by accepting.
* Each vendor has its own defaults. A route learnt by OSPF counts as 110 on Cisco, Arista and MikroTik and as 10 on Junos,
  and one learnt by BGP from another company as 20 on Cisco and MikroTik, 170 on Junos and 200 on Arista. Lowest wins.
  Cisco's switches start with the old spanning tree, everybody else's with the rapid one, and the two work together.
* Router ports without an address start shut down, on Cisco-style devices. The others start with their ports on.
* Starting TTL is 64 on Linux, 128 on Windows and 255 on network gear.

## What is not modelled

OSPF virtual links, area ranges, not-so-stubby areas and passwords, and more than one OSPF process. BGP
communities, peer groups and confederations. RIP, EIGRP and IS-IS.

Of IPv6: HSRP version 2 and other shared gateways, multicast listener reports, redirects, BGP neighbours on link-local
addresses, translation (NAT64, NAT66), tunnels over IPv6, IPv6 over PPPoE, watching DHCPv6 and router advertisements on
switch ports, a DHCPv6 relay on the firewall, and NFS, iSCSI and the load balancer's servers over IPv6.

Time-based and reflexive access lists, access lists on switch ports, NAT of outside addresses, NAT on layer 3 switches,
firewall failover, TCP sequence checks on the firewall, UPnP, PAgP, MST, port security on trunks, VLAN access
maps, private VLANs, remote mirroring, policing, shaping and policy maps, encrypted calls, video calls,
transfer, hold and voicemail, calls through NAT, and Cisco's own phone protocol (SCCP).

Of 802.1X: certificates (EAP-TLS), PEAP, trunk ports, MACsec, access lists and redirects from the login server, and ports on any
switch but Cisco's. Of HTTPS: TLS 1.2 and older, visitors' certificates, revoked ones, and HTTPS on the load balancer. Of the
tools: `nmap` scripts, versions and operating systems, and `tcpdump` on a WireGuard tunnel.

Of signing in and copying: SFTP on routers and switches, SCP on any but Cisco's, SSH tunnels and agents, SSH version 1, any key exchange but curve25519 and any cipher but
aes128-ctr, accounting, command-by-command authorization, custom privilege levels for commands and login blocking. Output is not paged, and Tab does not complete over SSH. Wireless
controllers, access points and the appliances (load balancer, proxy, storage) have no sign-in of their own. Junos and
RouterOS devices ask no login servers. `reload` on Junos and RouterOS keeps everything, as theirs is saved at once.

Of the operating systems: windows, mice and desktops, and editors that fill the screen (ours go line by line). Programs are written
for the simulation, so nothing you download or compile runs, and Python does not either. Only the network part of the Windows registry,
no Windows firewall, no `iptables` or `nft` on computers, no Docker and no Kubernetes. Linux has no kernel modules, no LVM and no partitions to make. Hard links are
copies. Administrators need no `sudo` for network commands and `systemctl`, which the real ones do. Loops stop after 1000 rounds and
`awk` after a million steps.

Of DNS: signatures (DNSSEC), DNS over HTTPS or TLS, changes over the network (dynamic updates, and what Active Directory does with them), several views
in one `named.conf`, transfers of changes alone (IXFR), shortened questions (QNAME minimization) and the extra reasons in errors (EDE). `named.conf` is
checked for the settings that do something here and for the usual others, and `named-checkconf -p` keeps the order of your file. Names are always in small letters.

Of virtual machines: graphical consoles, sound and USB, machines inside machines, sharing folders with the host, moving a running machine, and how fast a host with too
many of them gets. Only Linux comes as a cloud image. A network for machines is up (`virbr0`) even when none runs, and one network card can be in one bridge.
Hyper-V does not take two machines of the same name.

Of the cloud: it has one region and the services `ec2`, `s3`, `iam`, `sts` and `cloudtrail`, with the commands that `aws <service> help` lists. Left out are network ACLs,
several network cards, extra volumes and snapshots, peering and private endpoints, roles and temporary keys, versions of files, uploads in parts, load balancers,
databases, functions, IPv6, Windows machines and the bill. The cloud understands the command `aws` in here, not programs that speak the real interface.

Of saved configurations: `copy running-config startup-config` does not ask for the file name, the flash holds no real operating system,
and there are no boot variables to set. Junos has no `inactive:` statements.

Of Wi-Fi: 6 GHz, radar on 5 GHz channels, power saving, fast roaming (802.11r), mesh, several streams to several clients
at once, WPA3 for company logins, and any login method but EAP-pwd. Radio is signal strength by distance and walls, on
one floor, without reflections. Beacons cost time on the air, but only recordings show them. CAPWAP control messages are
not encrypted and use a format of our own inside. On access points, `aaa` lines are kept but change nothing, VLANs are
bridged without `bridge-group` lines, and WPA3 is set from Python. `netsh wlan connect` takes `key=` and `user=`, which
the real one does not. Sign-in and encryption are there to learn from, not to protect real data.

Of the data centre: HTTP/2, load balancing below HTTP except plain TCP, SNMP version 3, syslog
over TCP, NTP passwords, Windows file sharing (SMB), Fibre Channel, NVMe, NFS version 4, file locks,
several paths to one disk, snapshots of shared disks, and moving virtual machines between hosts. The settings files of the load balancer and the
proxy take common HAProxy and Squid lines, not all.

Of the other vendors: IPv6, IPsec, PPPoE servers, serial lines, phones, PoE and wireless in their command lines. More than
one address per interface, routing instances (VRF) and a second OSPF or BGP process. Junos statements that are not on the
[command list](https://ethicsyber.github.io/spectre-net/commands.html) are refused rather than kept, and so are
RouterOS's. No Junos routers with aggregated interfaces, `groups` or `apply-groups`. No bridges with ports or bonding
on RouterOS routers (use `Switch` or `Layer3Switch`), no output, prerouting and postrouting chains, `mangle`, `queue`,
scripts, and `redirect` is missing. Removing something on RouterOS also removes what belonged to it. No software of
Juniper, Arista or MikroTik is inside.

Of the wide area: the way modems package data on the line itself (DOCSIS, ATM, GEM), mobile sign-in and roaming between
providers, the CDP of serial lines, PPP for IPv6, PPP over several lines, frame relay, MPLS and SD-WAN. RADIUS for PPPoE
logins. IPsec with certificates or IKE version 1, crypto maps, remote access to a router, IPsec on the firewall.
WireGuard on home routers and smartphones, and its defence against floods. OpenVPN. On the internet, cities have one
router each and the providers in it are not told apart. The encryption is real enough for Wireshark, but written to be
read, not to protect real data.

Cameras and phones send made-up data, not pictures or sound.
The Cisco-style terminals cover common commands, not all of IOS or ASA, and contain no Cisco software. Behaviour follows
the published standards. The protocols and the Linux commands were compared with real software such as FRRouting,
Open vSwitch, strongSwan and Ubuntu. What the vendors' own command lines print, and everything else that needs licensed
software or real equipment, was not: [what is checked, and what is assumed](docs/checked.md) has the whole list.

## Where things are

`clock` and `events` drive everything. `packets/` holds the wire formats, `interfaces` and `link` the ports and cables.
Layer 2 is `bridge`, `spanning_tree`, `rapid`, `channels` (EtherChannel) and `port_security`. `snooping` (DHCP snooping,
ARP inspection, source guard), `storm`, `mirror`, `qos`, `power` and `recovery` are the rest of a switch. Then come
`stack` (layer 3), `tcp` (layer 4) and `services/` (DNS, DHCP, web, printing, video, SIP, voice and TFTP). `discovery`
is CDP and LLDP. `stack6` is IPv6, `routing` holds the route tables, `ospf` and `bgp` fill them, `policy` has prefix
lists and route maps, `gateways` is HSRP and VRRP, and `tunnels` is GRE and the inside of IPsec. `flows` rewrites addresses and
ports,
`access_lists`, `nat`, `connections`, `firewall` and `home` build on it. `plain` holds hubs, unmanaged switches and
converters, and `appliances` holds printers and cameras, and `phones` the phone. `air` is the shared radio, `wlan` the
client's side of Wi-Fi and `wifi` the access point's, `ciphers` and `dragonfly` their mathematics, and `access_point`,
`controller` and `gadgets` the devices. `clocks`, `files` and `duties` give every device a clock, files and server jobs. `computer` is the operating system of a PC, with `layout` (what is on
a new disk), `people` (accounts), `daemons` (services), `packages`, `cron` and `net_settings` (netplan and the like). `archive` keeps older
configurations of a router. `vms` is the virtual machines in a computer, `virtual` their switches and cables, and `first_start` what cloud-init does. `cloud` is the cloud, with
`cloud_network`, `cloud_machines`, `cloud_storage` and `cloud_accounts`.
`balancer`, `servers`, `storage` and `monitor` are the data centre. `modems`, `mobile`, `ppp`, `pppoe` and `serial_line`
are the ways to the internet, which is `internet`. `ipsec`, `wireguard` and `vpn` are the VPNs, and `vpn_ciphers` their
mathematics. `logins` holds accounts and lines, `aaa` decides
who gets in, `ssh`, `telnet` and `keys` are the protocols, and `remote` is both ends of a session. `names` lets a world call things something else. `styles` knows how each vendor names things, `junos` and `routeros` turn their configurations into ours,
helped by `junos_schema`, `routeros_menus`, `junos_rules`, `routeros_rules`, `translate` and `stateful`. `devices` assembles them, and `terminal/` puts command lines on top: `shell`, `awk`, `cmd` and `powershell` are languages of their own there. Run the
tests with `pytest`.

## Versions

[CHANGELOG.md](CHANGELOG.md) says what is new and which names changed. Old names keep working until 2.0.

## Licence

MIT. See `LICENSE`.
