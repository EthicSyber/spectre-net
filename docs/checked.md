# What is checked, and what is assumed

spectre-net is written from published standards and public documentation. To see how close it comes, real programs were
put next to it: a simulated network is connected to a real one, and both have to understand each other. This page says
what was compared with what, what turned out to be wrong, and what nobody has compared yet.

Only software that anyone may use freely takes part. No Cisco, Juniper, Arista or MikroTik software was used, and no
text or code was copied from anywhere.

## Checked against real programs

The comparison ran on Ubuntu 24.04 on 31 December 2026, with the versions that Ubuntu ships.

| In the simulator | Compared with | What was compared |
| --- | --- | --- |
| Cables, ARP, IPv4, ICMP, UDP, TCP | the Linux network stack | ping both ways, large packets in fragments, web pages both ways, closed ports, a route with a small packet size on the way |
| Spanning tree (802.1D) | the Linux bridge | who becomes root, which port closes, with either side as root |
| Rapid spanning tree | Open vSwitch 3.3 | the same, and how fast the ports open |
| EtherChannel (LACP) | Open vSwitch | active and passive on both sides |
| VLANs on a trunk | Open vSwitch | tagged and native VLANs |
| LLDP and CDP version 2 | lldpd 1.0.18 | each side lists the other |
| OSPF | FRRouting 8.4 | who leads the segment, every entry and checksum of the database, costs, stub areas, routes from outside, a cable that breaks |
| BGP | FRRouting | neighbours inside and outside, 4-byte numbers, which route wins and why |
| OSPF version 3 | FRRouting | who leads the segment, every entry and checksum of the database, routes from outside, a network that changes |
| BGP for IPv6 | FRRouting | neighbours inside and outside, routes both ways |
| DHCPv6 | ISC dhclient, dnsmasq | addresses and lent networks from our router, addresses for our PC and router, our relay in front of a real server |
| IPv6 access lists and the home router | curl, netcat and ping on Linux | what passes, and what a refusal looks like to the sender |
| VRRP | keepalived 2.2 | who holds the shared address, and the takeover |
| DHCP | dnsmasq 2.91 and ISC dhclient | our PCs with a real server, a real client with our server |
| DNS | dig, nslookup, host, dnsmasq | names, addresses, unknown types, long answers over TCP |
| Time (NTP) | chrony 4.5 | server and client |
| Logs (syslog) and SNMP | rsyslog, Net-SNMP | reading, walking and setting values, versions 1 and 2c |
| Company Wi-Fi logins (RADIUS, EAP-pwd) | FreeRADIUS 3.2, eapol_test 2.10 | right and wrong passwords, from both sides |
| SSH | OpenSSH 9.6 | password and key, a single command and a whole session, host keys and their fingerprints, from both sides |
| Copying (SFTP and SCP, the newer and the older way) | OpenSSH | files, whole folders and mistakes, from both sides, with PCs and routers |
| Telnet | GNU inetutils 2.5 | client and server |
| Logins for routers and switches (RADIUS) | FreeRADIUS 3.2, radclient | right and wrong passwords, long ones, and the privilege level, from both sides |
| TACACS+ | the Perl client Authen::TacacsPlus | right and wrong passwords at our server |
| TFTP | tftp-hpa | reading and writing, from both sides |
| Scrambled passwords and SSH keys | OpenSSL 3.0, ssh-keygen | the same password and salt give the same text |
| Shared folders and network disks | libnfs, libiscsi | listing, reading, writing |
| IPsec (IKEv2) | strongSwan 5.9 | a tunnel started from either side |
| WireGuard | wireguard-go | a tunnel with traffic both ways |
| Load balancer and proxy | curl | pages through both |
| Cameras (RTSP) and calls (SIP) | FFmpeg, SIPp | a film, a registration and a whole call |
| Recordings of all nine sample labs | Wireshark 4.2 | no broken message and no wrong checksum |
| 80 Linux commands with their mistakes | the same commands on Ubuntu 24.04 | the text on the screen, word for word, without times and hardware addresses |
| Windows: `ping`, `tracert`, `ipconfig`, `route print`, `arp`, `netstat` | the same commands on a live Windows computer at GitHub | the messages word for word, the labels, headings and columns |

`ipconfig`, `route print` and `netstat` were also compared with published output of real Windows 10 and 11 computers.

## What was wrong

These differences were found this way and are fixed. A test keeps each of them from coming back.

* Our time servers rounded the asker's time stamp, so real computers threw every answer away.
* A frame with a priority but no VLAN (VLAN 0) was dropped. It counts as untagged.
* LLDP neighbours that call themselves by anything but a MAC address were ignored, and ports named after one looked garbled.
* A DNS question for a type we do not know stopped our server's answer. Long answers did not fit, and there was no DNS
  over TCP.
* CDP messages with an odd number of bytes were thrown away, because CDP has its own way of counting the last byte.
* A changed `cdp timer` or `lldp timer` only counted once the old one had run out.
* SNMP version 1 was not understood.
* Real clients of shared folders and network disks make calls that we refused.
* When two IPsec routers called each other at the same moment, the tunnel could take a minute to come up.
* About 25 Linux commands or their error messages looked different. `ss` printed what `netstat` prints, both showed
  listening ports without being asked, and unanswered neighbours were missing from `arp` and `ip neigh`.
* Our SSH client gave up when a real server was quick and sent two messages at once.
* Our SSH server hung up before the visitor could, so OpenSSH complained about it.
* On Windows, the dots of `ipconfig` stood in the wrong columns, and `route print` and `tracert` were laid out differently.

## Known differences that stay

* `ping` on Linux stops after four requests here. The real one goes on until you stop it.
* Every interface has one IPv4 address, so `ip addr add` refuses a second one.
* `dig` does not show the EDNS lines, because our DNS does not use that extension.
* `netstat` leaves out the sockets inside the computer, `route print` the IPv6 half, and `arp -a` on Windows the fixed
  entries for multicast.
* Open vSwitch 3.3 often does not answer a proposal on its spare port. Then the port opens after 30 seconds, not one.
* A simulated router says "Destination Host Unreachable" when it has no route. A Linux router says "Net". We believe
  that Cisco routers say "Host", and could not check it.

## Assumed

Nobody has compared these with the real thing. They follow standards, public manuals and what is generally known.

* What the command lines of routers, switches, firewalls and wireless controllers print, and which commands they take.
  That holds for the Cisco style and for every other vendor's.
* TACACS+ from the side of a router: only our own server was asked, because Ubuntu ships none.
* When which login method counts, privilege levels, and what `reload` keeps.
* HSRP, Rapid PVST+ with several VLANs between two vendors, port security, DHCP snooping, ARP inspection, source guard,
  storm control and PoE.
* How a firewall decides, and the inside of a home router.
* Radio: ranges, walls, speeds, roaming, WPA2 and WPA3 between a real card and ours, and CAPWAP.
* PPP, PPPoE, serial lines, GRE, modems, mobile networks, and the times and distances on the simulated internet.
* RAID rebuild times, printers, phones beyond the calls above, and the monitoring pages.
* Asking a real server for a whole IPv6 network: no free one in Ubuntu's list was at hand, so only ours lent us one.
* There is no simulated Mac, so there is nothing to compare with macOS.

## Run it yourself

The comparison lives in `realcheck/`. It needs Linux and root, because it builds small real networks inside the
computer. A check is skipped when its program is missing.

```
sudo apt install $(grep -v '^#' realcheck/programs.txt)
pip install -e . pytest
sudo env "PATH=$PATH" python -m pytest realcheck
```

On Windows, `python -m pytest realcheck/test_windows.py` compares the Windows commands. GitHub runs both under
Actions, Real software, Run workflow. The ordinary tests need none of this.
