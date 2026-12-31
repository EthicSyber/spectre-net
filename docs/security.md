# Red ghosts

The [haunted lab](https://ethicsyber.github.io/spectre-net/play.html#haunted) is a small office without any defences, and
two intruders. `wraith` found a free wall socket. `phantom` is somewhere on the internet. Their traffic crosses the map as
red ghosts, and so does anything that falls into their hands.

Everything happens between simulated devices in your browser. The lab cannot reach a real network, and the attacks only
work on it.

To guard the same office against the clock, play [the night shift](https://ethicsyber.github.io/spectre-net/shift.html). Its
second building adds a broadcast storm, VLAN hopping, a worm, an HSRP takeover and false OSPF routes.

## How to play

1. Type `haunt` at the `lab>` prompt to see who is here, and `haunt gateway` to let one loose. It gets through, and tells
   you what it did and where to see the damage.
2. Sit down at a switch or router with `use sw1` or `use r1`, then `enable` and `configure terminal`, and set up a defence.
3. Let the same ghost loose again. It has to fail, **and** everybody else has to be able to work: the lab tries that too. A
   defence that also stops your own people does not count, and nor does pulling out the intruder's cable.

A socket that shut itself is opened again before each try. Each challenge has a hint with the commands. **Restart** gives you a fresh office.

## Inside the office

| `haunt` | Known as | What goes wrong | What stops it |
|---|---|---|---|
| `gateway` | ARP spoofing, a man in the middle | Computers believe anybody who says "I am the router", so everything passes through the intruder, passwords included. | DHCP snooping notes who was given which address. Dynamic ARP inspection refuses claims that do not match. |
| `host` | A rogue DHCP server | The first answer wins. The intruder hands out addresses with itself as the gateway and name server, and shows you a copy of your own login page. | DHCP snooping lets answers in only on ports you trust. |
| `hungry` | DHCP starvation | One computer pretends to be dozens and takes every free address. | Port security limits how many computers sit behind one socket. |
| `crown` | Taking over the spanning tree | A computer says it is the best switch there is, and the switches plan their paths around it. | BPDU guard shuts a desk socket that talks like a switch. |

## From outside

| `haunt` | Known as | What goes wrong | What stops it |
|---|---|---|---|
| `knock` | A port scan | The internet can reach the database and the admin page, not only the website. | An access list that permits what is needed. Everything else is refused. |
| `mask` | IP address spoofing | A packet from the internet carries a desk's address as its sender, and the server trusts desks. | Refuse your own addresses when they arrive from outside. |
| `sleeper` | Malware calling home | An infected computer sends files out. It starts from the inside, where nobody looks. | Take the computer off the network, or refuse the address it calls. |

## What is simplified

The website uses plain HTTP. With HTTPS, `gateway` would still catch the traffic but could not read the password. `mask`
relies on a server that trusts an address on its own, which nothing should do. The port scan tries seven ports, where a
real one tries thousands. Real switches also have a limited address table that an attacker can fill, and that is not
modelled.
