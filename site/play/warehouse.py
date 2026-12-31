"""The warehouse: the second office of the night shift, with two gateways, five more ghosts and the wards against them.

``banshee`` brings a router of its own and plugs it into a free socket. ``pc2`` has caught something that looks for the
next computer. As in ``ghosts.py``, each attack is acted out with simulated frames, inside one ``Network`` object.
"""
from __future__ import annotations

from ipaddress import IPv4Address
from typing import Any

from ghosts import Haunting, _fetch, _heard, _work

from spectrenet import PC, Network, Router, Switch
from spectrenet.addresses import BROADCAST_MAC
from spectrenet.packets import ETH_IPV4, UDP, Ethernet, IPv4, UdpDatagram

GATEWAY, SERVER, CUSTOMER = "10.0.10.1", "192.0.2.5", "198.51.100.10"
ORDER = b"OPEN the vault"
STANDBY = "standby 1 ip 10.0.10.1\n standby 1 priority {}\n standby 1 preempt"


def warehouse(seed: int = 0) -> Network:
    """A warehouse with two gateways that watch over each other, and a vault on a VLAN of its own.

    ::

        pc1 ---\\                 /---- r1 ----\\
        pc2 ---- sw1 -----------+              edge ---- customer
        banshee -/ |                           /   \\
        pc3 ---- sw2 ---------------- r2 ----/      server
        vault ---/

    The desks are VLAN 10, the vault is VLAN 20 and nobody is supposed to reach it.
    """
    net = Network(seed)
    sw1, sw2 = net.add(Switch("sw1", 8)), net.add(Switch("sw2", 8))
    r1, r2, edge = net.add(Router("r1", 2)), net.add(Router("r2", 2)), net.add(Router("edge", 4))
    for n in (1, 2, 3):
        net.add(PC(f"pc{n}", f"10.0.10.{n + 10}/24", GATEWAY, ipv6=False)).serve_http({"/": "<h1>Shared files</h1>\n"}, 445)
    net.add(PC("vault", "10.0.20.5/24", ipv6=False))
    server = net.add(PC("server", f"{SERVER}/24", "192.0.2.1", ipv6=False))
    customer = net.add(PC("customer", f"{CUSTOMER}/24", "198.51.100.1", ipv6=False))
    net.add(Router("banshee", 1))
    for switch in (sw1, sw2):
        switch.configure("spanning-tree mode rapid-pvst\nvlan 10\n name DESKS\nvlan 20\n name VAULT\n"
                         "interface range g0/1 - 5\n switchport access vlan 10\n spanning-tree portfast\n"
                         "interface g0/7\n switchport mode trunk\n"
                         "interface g0/3\n switchport mode trunk\n switchport trunk native vlan 10\n spanning-tree portfast trunk")
    sw2.configure("interface g0/2\n switchport access vlan 20")
    for router, mine, priority, link in ((r1, "10.0.10.2", 110, "10.1.1.1"), (r2, "10.0.10.3", 100, "10.1.2.1")):
        router.configure(f"interface g0/0\n ip address {mine} 255.255.255.0\n {STANDBY.format(priority)}\n no shutdown\n"
                         f"interface g0/1\n ip address {link} 255.255.255.252\n no shutdown\n"
                         "router ospf 1\n network 10.0.0.0 0.255.255.255 area 0")
    edge.configure("interface g0/0\n ip address 10.1.1.2 255.255.255.252\n no shutdown\n"
                   "interface g0/1\n ip address 10.1.2.2 255.255.255.252\n no shutdown\n"
                   "interface g0/2\n ip address 192.0.2.1 255.255.255.0\n no shutdown\n"
                   "interface g0/3\n ip address 198.51.100.1 255.255.255.0\n no shutdown\n"
                   "router ospf 1\n passive-interface g0/2\n passive-interface g0/3\n"
                   " network 10.0.0.0 0.255.255.255 area 0\n network 192.0.2.0 0.0.0.255 area 0\n"
                   " network 198.51.100.0 0.0.0.255 area 0")
    net["banshee"].configure("interface g0/0\n ip address 10.0.10.66 255.255.255.0\n no shutdown")
    for a, b in (("pc1", "sw1:g0/1"), ("pc2", "sw1:g0/2"), ("banshee:g0/0", "sw1:g0/3"), ("pc3", "sw2:g0/1"),
                 ("vault", "sw2:g0/2"), ("sw1:g0/7", "sw2:g0/7"), ("sw1:g0/5", "r1:g0/0"), ("sw2:g0/5", "r2:g0/0"),
                 ("r1:g0/1", "edge:g0/0"), ("r2:g0/1", "edge:g0/1"), ("edge:g0/2", "server"), ("edge:g0/3", "customer")):
        net.connect(a, b)
    server.serve_http({"/": "<h1>Orders</h1>\n", "/orders": "<h1>40 boxes for Ada</h1>\n"})
    customer.serve_http({"/": "<h1>We need more boxes</h1>\n"})
    return net


# --- the attacks -----------------------------------------------------------------------------------
Told = "tuple[bool, str]"


def _card(net: Network) -> Any:
    return net["banshee"].interface("g0/0")


def _scream(net: Network) -> Told:
    card, pc1 = _card(net), net["pc1"]
    heard, stop = _heard(net, "frame.received", device="pc1")
    body = UdpDatagram(9, 9, b"boo" * 20).encode(IPv4Address("10.0.10.66"), IPv4Address("255.255.255.255"))
    packet = IPv4(IPv4Address("10.0.10.66"), IPv4Address("255.255.255.255"), UDP, body).encode()
    try:
        for _ in range(300):
            card.send(BROADCAST_MAC, ETH_IPV4, packet)
        net.run(1)
    finally:
        stop()
    loud = sum(b"boo" in e.raw for e in heard)
    if loud > 100:
        return True, f"banshee shouted 300 times to everybody in one second. {pc1.name} had to listen to {loud} of them."
    return False, f"banshee shouted to everybody, and the switch stopped it after {loud} frames."


def _map(net: Network) -> Told:
    box = net["banshee"]
    box.configure(f"interface Loopback0\n ip address {SERVER} 255.255.255.255\n"
                  "router ospf 1\n network 0.0.0.0 255.255.255.255 area 0")
    net.run(25)
    taken, stop = _heard(net, "frame.received", device="banshee")
    try:
        page = _fetch(net, "pc1", f"http://{SERVER}/orders")
    finally:
        stop()
        box.configure("no router ospf 1\nno interface Loopback0")
    if any(IPv4Address(SERVER).packed in e.raw and e.raw[12:14] == b"\x08\x00" for e in taken) and not page:
        return True, ("banshee introduced itself to the routers as one of them, and said the shortest way to the server leads "
                      "through its own box. They believed it. pc1 asked for its orders, and they went to banshee.")
    return False, "banshee sent the routers a false map. Nobody there was listening on the side of the desks."


def _usurp(net: Network) -> Told:
    box = net["banshee"]
    box.configure("interface g0/0\n " + STANDBY.format(250))
    net.run(14)
    taken, stop = _heard(net, "frame.received", device="banshee")
    try:
        page = _fetch(net, "pc1", f"http://{SERVER}/orders")
    finally:
        stop()
        box.configure("interface g0/0\n no standby 1")
    if any(IPv4Address(SERVER).packed in e.raw and e.raw[12:14] == b"\x08\x00" for e in taken) and not page:
        return True, ("banshee joined the two routers and claimed the highest rank, 250. r1 stepped back at once. Everything the "
                      "desks send to their gateway now ends at banshee.")
    return False, "banshee claimed to be the gateway with the highest rank. Its socket saw a second network card, and shut."


def _wander(net: Network) -> Told:
    if _fetch(net, "pc2", "http://10.0.10.11:445/"):
        return True, ("What sits on pc2 looked around the office, found the shared files of pc1 and helped itself. Both are "
                      "desks on one switch, so nobody stood in between.")
    return False, "What sits on pc2 tried to get into pc1. The switch passes nothing from one desk to the other."


def _forge(net: Network) -> Told:
    heard, stop = _heard(net, "frame.received", device="vault")
    ip = IPv4Address("10.0.20.66")
    body = UdpDatagram(4000, 4000, ORDER).encode(ip, IPv4Address("10.0.20.5"))
    try:
        _card(net).send_frame(Ethernet(net["vault"]["eth0"].mac, _card(net).mac, ETH_IPV4,
                                       IPv4(ip, IPv4Address("10.0.20.5"), UDP, body).encode(), 20))
        net.run(0.5)
    finally:
        stop()
    if any(ORDER in e.raw for e in heard):
        return True, ('banshee wrote "VLAN 20" on a frame itself, and the socket accepted it. The vault is on that VLAN, and '
                      "nobody at a desk should ever reach it. It got the order to open.")
    return False, 'banshee wrote "VLAN 20" on a frame itself. The socket is only for desks, and threw it away.'


def settle(net: Network) -> None:
    """Undo what an earlier attack left behind."""
    for port in [p for name in ("sw1", "sw2") for p in net[name].ports if p.err_disabled]:
        port.set_admin(False)
        port.set_admin(True)
    net.run(45)  # the routers forget banshee, and find each other again


DESKS1 = _work("pc1", f"http://{SERVER}/", "open the orders")
DESKS2 = _work("pc2", f"http://{SERVER}/", "open the orders")
DESKS3 = _work("pc3", f"http://{SERVER}/", "open the orders")
SHOP = _work("customer", f"http://{SERVER}/", "open your website")
SHARE = _work("pc3", "http://10.0.10.11:445/", "fetch a file from pc1")
OUT = _work("pc3", f"http://{CUSTOMER}/", "reach the internet")

HAUNTINGS = {h.name: h for h in (
    Haunting("scream", "The screamer", "a broadcast storm", _scream, (), "", "", "",
             "Storm control counts how much a socket shouts, and shuts it when it is too much."),
    Haunting("map", "The false map", "route injection into OSPF", _map, (), "", "", "",
             "Routers should only talk about routes with routers. On a side with desks, make them passive."),
    Haunting("usurp", "The usurper", "an HSRP takeover", _usurp, (), "", "", "",
             "The shared gateway has a network card address of its own. Port security sees that second address, and shuts the socket."),
    Haunting("wander", "The wanderer", "a worm on its way to the next desk", _wander, (), "", "", "",
             "Desks rarely need each other. Protected ports let them reach the routers and nothing else."),
    Haunting("forge", "The label forger", "VLAN hopping", _forge, (), "", "", "",
             "A desk's socket should be an access port. Only cables between switches carry VLAN labels."),
)}


SOCKET = "g0/3"  # where banshee plugs in, on either switch


def orders(device: str, before: "set[str]", after: "set[str]") -> str:
    """What to type into a device to get from one set of wards to another."""
    lines: "list[str]" = []
    new, old = after - before, before - after
    if "storm" in new:
        lines += [f"interface {SOCKET}", " storm-control broadcast level pps 50", " storm-control action shutdown"]
    if "storm" in old:
        lines += [f"interface {SOCKET}", " no storm-control broadcast level", " no storm-control action"]
    if "headcount" in old:
        lines += [f"interface {SOCKET}", " no switchport port-security"]
    if after & {"label", "headcount"} and not before & {"label", "headcount"}:
        lines += [f"interface {SOCKET}", " switchport mode access", " switchport access vlan 10"]
    if "headcount" in new:
        lines += [f"interface {SOCKET}", " switchport port-security"]
    if before & {"label", "headcount"} and not after & {"label", "headcount"}:
        lines += [f"interface {SOCKET}", " switchport mode trunk", " switchport trunk native vlan 10"]
    if "apart" in new | old:
        lines += ["interface range g0/1 - 2", " switchport protected" if "apart" in new else " no switchport protected"]
    if "bed" in new | old:
        lines += ["interface g0/2", " shutdown" if "bed" in new else " no shutdown"]
    if "passive" in new | old:
        lines += ["router ospf 1", " passive-interface g0/0" if "passive" in new else " no passive-interface g0/0"]
    return "\n".join(lines)
