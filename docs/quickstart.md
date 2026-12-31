# Quick start

In ten minutes you will use a network that exists only in your computer's memory, break it, and build one of your own.
No Python at hand? The [lab terminal](https://ethicsyber.github.io/spectre-net/play.html) runs the same thing in your browser.

## Install

You need Python 3.10 or newer. There are no other dependencies.

```bash
pip install spectre-net
```

## Sit down at a PC

```bash
spectre-net
```

This switches on a sample office: three PCs, three switches, a router and a server. At `lab>` you are the person walking
around the building. `use` sits you down at a device, and `exit` gets you up again.

```text
lab> use pc1
user@pc1:~$ ping -c 2 www.office.lab
user@pc1:~$ traceroute www.office.lab
user@pc1:~$ exit
lab> use core
core>enable
core#show ip route
core#exit
```

`pc1` speaks Linux, `pc2` speaks Windows, and the switches and the router speak Cisco-style commands, `?` included. (In the
`vendors` lab they speak Juniper, Arista and MikroTik.)

## Break something

The office has a spare cable that spanning tree keeps blocked. Cut the one in use:

```text
lab> unplug sw1 core
lab> wait 60
lab> use pc1
user@pc1:~$ ping -c 4 www.office.lab
```

It still works, now by way of `sw2`. `fix` puts every cable back. [Labs to try](../README.md#try-it) has more of these for each of
the sample networks.

## Build your own

```python
from spectrenet import Network, PC, Router

net = Network(seed=1)
net.add(Router("r1", {"g0/0": "10.0.1.1/24", "g0/1": "10.0.2.1/24"}))
net.add(PC("ada", "10.0.1.10/24", gateway="10.0.1.1"))
net.add(PC("grace", "10.0.2.10/24", gateway="10.0.2.1", os="windows"))
net.connect("ada", "r1:g0/0")
net.connect("grace", "r1:g0/1")

print(net["ada"].ping("10.0.2.10"))
print(net["ada"].traceroute("10.0.2.10"))
print(net["grace"].terminal().run("arp -a"))
```

Time only passes when you let it. `ping` runs the clock until it is done, and `net.run(5)` lets five seconds go by, which
takes your computer a few milliseconds.

## See what happened

```python
with net.capture() as recording:
    net["ada"].ping("10.0.2.10", count=1)
print(recording)
recording.save("ping.pcap")   # open this one in Wireshark
```

## Where next

- [Use it from Python](../README.md#use-it-from-python) for switches, phones, routing, Wi-Fi and the rest.
- [Signing in](signing-in.md) to work on one device from another.
- [In a game](games.md) to turn events into animation.
- [Library API](https://ethicsyber.github.io/spectre-net/api.html) for every class and method.
