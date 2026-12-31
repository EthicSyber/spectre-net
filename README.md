![spectre-net: two simulated networks of routers, switches, servers and PCs, with small ghosts among them](https://raw.githubusercontent.com/EthicSyber/spectre-net/main/assets/banner.jpg)

[![PyPI](https://img.shields.io/pypi/v/spectre-net?color=22d3ee)](https://pypi.org/project/spectre-net/)
[![Python](https://img.shields.io/pypi/pyversions/spectre-net)](https://pypi.org/project/spectre-net/)
[![CI](https://github.com/EthicSyber/spectre-net/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/EthicSyber/spectre-net/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-a78bfa)](https://github.com/EthicSyber/spectre-net/blob/main/LICENSE)

# spectre-net

spectre-net is a lightweight network simulator for Python. Build networks from simulated PCs, switches, routers and
other devices that exchange real packets, without touching your actual network. Use it in games, teaching tools,
network planning, or any project that needs a network that behaves like a real one.

Every packet is built and read byte by byte on a simulated clock, so nothing is scripted. It has no dependencies and
needs Python 3.10 or newer.

**Devices so far:** Linux and Windows PCs, switches, layer 3 switches, routers, firewalls, home routers, hubs, unmanaged
switches, media converters, printers, cameras, IP phones and power injectors.

## Try it

```
pip install spectre-net                # or "pip install ." in a copy of the source
spectre-net                          # opens a sample office: 3 PCs, 3 switches, a router and a server
spectre-net internet                 # a home, an office and a branch, with NAT and a firewall
spectre-net shop                     # hub, unmanaged switch, fibre converters, printer and camera
spectre-net phones                   # IP phones and cameras powered by their network cables, and a guarded switch
spectre-net campus                   # a bigger site with EtherChannel, rapid spanning tree and port security
python examples/break_things.py      # the same ideas from Python, in a copy of the source
```

Inside the lab, `use pc1` sits you down at a PC and `use core` at a switch. `exit` comes back to `lab>`.
Things to try:

| At | Type | What happens |
|---|---|---|
| `use pc1` | `traceroute www.office.lab`, `arp -a`, `nslookup 10.0.99.10` | Linux output |
| `use pc2` | `ipconfig /all`, `tracert www.office.lab` | Windows output |
| `use core` | `enable`, `show spanning-tree vlan 10`, `show ip route` | Cisco-style output |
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
| `use r1` | `enable`, `show ip nat translations`, `show access-lists` | address sharing and filtering on a router |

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
print(net["a"].watch("10.0.0.21", seconds=5))                       # loss, rate and jitter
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

* **Time is simulated.** `net.run(5)` advances five seconds instantly, `net.step()` runs one event, and
  `net.converge()` lets a new lab settle for a minute. Ping, traceroute and lookups run the clock themselves.
* **The engine never prints.** Subscribe instead: `net.on("packet.dropped", handler)`, `"link.*"` or `"*"`.
  A game turns those events into animation, a lesson into explanations.
* **Break it:** `net.faults` has `unplug`, `loss`, `delay`, `corrupt`, `duplicate`, `duplicate_ip`,
  `power_off` and `clear`.
* **Keep it:** `net.save("lab.json")` and `Network.load("lab.json")`. `net.capture().save("x.pcap")`.
* **Errors** are one single-inheritance tree under `SpectreError`, in `errors.py`.

## What behaves like the real thing

* Switch ports take 30 seconds to start forwarding unless they have PortFast.
  With `spanning-tree mode rapid-pvst`, links between switches settle in well under a second instead.
* A lost cable in an EtherChannel is not noticed by anything above it. Ports with different settings are suspended.
* An LACP port with no neighbour acts as an ordinary port. Mode `on` assumes a neighbour, and is shut if that is wrong.
* Port security keeps "sticky" addresses in the configuration and forgets the others when the cable comes out.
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
* Router ports without an address start shut down.
* Starting TTL is 64 on Linux, 128 on Windows and 255 on network gear.

## What is not modelled

OSPF, IPv6, time-based and reflexive access lists, access lists on switch ports, NAT of outside addresses, NAT on layer
3 switches, VPNs, failover, TCP sequence checks on the firewall, UPnP, Wi-Fi, PAgP, MST, port security on trunks, VLAN
access maps, private VLANs, 802.1X, remote mirroring, policing, shaping and policy maps, encrypted calls, video calls,
transfer, hold and voicemail, calls through NAT, Cisco's own phone protocol (SCCP), passwords, DHCP relay, TCP
congestion control and more than one address per interface. Cameras and phones send made-up data, not pictures or sound.
The Cisco-style terminals cover common commands, not all of IOS or ASA, and contain no Cisco software. Behaviour follows
the published standards and has not been compared with real equipment.

## Where things are

`clock` and `events` drive everything. `packets/` holds the wire formats, `interfaces` and `link` the ports and cables.
Layer 2 is `bridge`, `spanning_tree`, `rapid`, `channels` (EtherChannel) and `port_security`. `snooping` (DHCP snooping,
ARP inspection, source guard), `storm`, `mirror`, `qos`, `power` and `recovery` are the rest of a switch. Then come
`stack` (layer 3), `tcp` (layer 4) and `services/` (DNS, DHCP, web, printing, video, SIP, voice and TFTP). `discovery`
is CDP and LLDP, `flows` rewrites addresses and ports, `access_lists`, `nat`, `connections`, `firewall` and `home` build
on it. `plain` holds hubs, unmanaged switches and converters, and `appliances` holds printers and cameras, and `phones`
the phone. `devices` assembles them, and `terminal/` puts command lines on top. Run the tests with `pytest`.

## Licence

MIT. See `LICENSE`.
