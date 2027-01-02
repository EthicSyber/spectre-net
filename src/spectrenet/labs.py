"""Ready-made labs to try things on."""
from __future__ import annotations

from typing import Any

from .appliances import Camera, Printer
from .access_point import AccessPoint
from .certificates import CertificateAuthority
from .cloud import Cloud
from .controller import WirelessController
from .devices import PC, Laptop, Layer3Switch, Router, Switch
from .firewall import Firewall
from .gadgets import Microwave, Smartphone
from .home import HomeRouter
from .internet import Internet
from .mobile import CellTower, MobileModem
from .modems import HeadEnd, Modem
from .monitor import Monitor
from .network import Network
from .phones import Phone
from .plain import Hub, MediaConverter, UnmanagedSwitch
from .servers import LoadBalancer, ProxyServer
from .services.zones import write_zone
from .storage import Storage
from .vms import DiskImage
from .vpn import VpnGateway


REMOTE = """
ip domain-name {}
username admin privilege 15 secret {}
crypto key generate rsa modulus 1024
line vty 0 4
 login local
 transport input ssh
"""


def office(seed: int = 0) -> Network:
    """A small office with redundant switches, two VLANs and a server behind a router.

    ::

        pc1 (VLAN 10) --- sw1 ======= core ---- r1 ---- server
                            \\          /                (DNS, web)
        pc2 (VLAN 20) ------ sw2 -----+
        pc3 (VLAN 10) ------/

    The core routes between VLANs and hands out addresses. The three switches
    form a triangle, so spanning tree blocks one link until it is needed.

    Everything can be looked after from pc1: "ssh admin@core", and sw1, sw2 and r1 as well. The password is "office".
    """
    net = Network(seed)
    pc1 = net.add(PC("pc1", ip="dhcp"))
    pc2 = net.add(PC("pc2", ip="dhcp", os="windows"))
    pc3 = net.add(PC("pc3", ip="dhcp"))
    server = net.add(PC("server", ip="10.0.99.10/24", gateway="10.0.99.1", dns="10.0.99.10"))
    sw1, sw2 = net.add(Switch("sw1")), net.add(Switch("sw2"))
    core = net.add(Layer3Switch("core"))
    r1 = net.add(Router("r1", {"g0/0": "10.0.0.2/30", "g0/1": "10.0.99.1/24"}))

    vlans = "vlan 10\n name STAFF\nvlan 20\n name GUEST\n"
    trunks = "interface range g0/1 - 2\n switchport mode trunk\n"
    core.configure(vlans + trunks + """
        spanning-tree vlan 1 root primary
        spanning-tree vlan 10 root primary
        spanning-tree vlan 20 root primary
        interface g0/8
         no switchport
         ip address 10.0.0.1 255.255.255.252
        interface vlan 10
         ip address 10.0.10.1 255.255.255.0
        interface vlan 20
         ip address 10.0.20.1 255.255.255.0
        ip route 0.0.0.0 0.0.0.0 10.0.0.2
        ip name-server 10.0.99.10
        ip dhcp excluded-address 10.0.10.1 10.0.10.99
        ip dhcp excluded-address 10.0.20.1 10.0.20.99
        ip dhcp pool STAFF
         network 10.0.10.0 255.255.255.0
         default-router 10.0.10.1
         dns-server 10.0.99.10
         domain-name office.lab
        ip dhcp pool GUEST
         network 10.0.20.0 255.255.255.0
         default-router 10.0.20.1
         dns-server 10.0.99.10
         domain-name office.lab
        """)
    edge = "interface {}\n switchport mode access\n switchport access vlan {}\n spanning-tree portfast\n"
    sw1.configure(vlans + trunks + edge.format("g0/3", 10))
    sw2.configure(vlans + trunks + edge.format("g0/3", 20) + edge.format("g0/4", 10))
    r1.configure("ip route 10.0.0.0 255.255.0.0 10.0.0.1\nip name-server 10.0.99.10")

    for box, number in ((sw1, 2), (sw2, 3)):
        box.configure(f"interface vlan 10\n ip address 10.0.10.{number} 255.255.255.0\n no shutdown\n"
                      "ip default-gateway 10.0.10.1")
    for box in (sw1, sw2, core, r1):
        box.configure(REMOTE.format("office.lab", "office"))

    server.serve_dns({"www.office.lab": "10.0.99.10", "core.office.lab": "10.0.0.1", "r1.office.lab": "10.0.0.2",
                      "sw1.office.lab": "10.0.10.2", "sw2.office.lab": "10.0.10.3"})
    server.dns_server.add("intranet.office.lab", "www.office.lab", "CNAME")
    # the company signs its own certificates. pc1 and pc3 know that, and nobody has told pc2
    ca = CertificateAuthority("Office CA")
    server.serve_http({"/": "<h1>Office intranet</h1>\n", "/ca.pem": ca.certificate.pem})
    server.serve_https({"/": "<h1>Office intranet, in private</h1>\n"},
                       certificate=ca.issue("www.office.lab", "intranet.office.lab", "10.0.99.10"))
    pc1.trust(ca.certificate)
    pc3.trust(ca.certificate)

    net.connect("sw1:g0/1", "core:g0/1")
    net.connect("sw2:g0/1", "core:g0/2")
    net.connect("sw1:g0/2", "sw2:g0/2")
    net.connect(pc1, "sw1:g0/3")
    net.connect(pc2, "sw2:g0/3")
    net.connect(pc3, "sw2:g0/4")
    net.connect("core:g0/8", "r1:g0/0")
    net.connect("r1:g0/1", server)
    return net


def campus(seed: int = 0) -> Network:
    """Two core switches joined by a bundle, and two access switches that each reach both.

    ::

        pc1 --- sw1 ------- core1 ---- server
                   \\     /    ||
                    \\   /     ||  (two cables, one EtherChannel)
                     \\ /      ||
        pc2 --- sw2 --X----- core2          laptop (not plugged in)

    Rapid spanning tree heals a cut cable almost at once, and the PC ports
    accept only the first device they see. Plug the laptop into one to test it.
    """
    net = Network(seed)
    core1, core2 = net.add(Layer3Switch("core1")), net.add(Layer3Switch("core2"))
    sw1, sw2 = net.add(Switch("sw1")), net.add(Switch("sw2"))
    common = "spanning-tree mode rapid-pvst\nvlan 10\n name STAFF\nvlan 99\n name SERVERS\n"
    trunk = "interface range {}\n switchport mode trunk\n"
    edge = "interface {}\n switchport access vlan {}\n spanning-tree portfast\n"
    for core in (core1, core2):
        core.configure(common + trunk.format("g0/1 - 4") + "interface range g0/1 - 2\n channel-group 1 mode active")
    for access in (sw1, sw2):
        access.configure(common + trunk.format("g0/1 - 2") + edge.format("g0/3", 10) + """
             switchport port-security mac-address sticky
             switchport port-security""")
    core1.configure(edge.format("g0/8", 99) + """
        spanning-tree vlan 1 root primary
        spanning-tree vlan 10 root primary
        spanning-tree vlan 99 root primary
        interface vlan 10
         ip address 10.1.10.1 255.255.255.0
        interface vlan 99
         ip address 10.1.99.1 255.255.255.0
        ip dhcp excluded-address 10.1.10.1 10.1.10.99
        ip dhcp pool STAFF
         network 10.1.10.0 255.255.255.0
         default-router 10.1.10.1
         dns-server 10.1.99.10
         domain-name campus.lab""")
    core2.configure("spanning-tree vlan 1 root secondary\nspanning-tree vlan 10 root secondary\n"
                    "spanning-tree vlan 99 root secondary")
    server = net.add(PC("server", ip="10.1.99.10/24", gateway="10.1.99.1", dns="10.1.99.10"))
    server.serve_dns({"www.campus.lab": "10.1.99.10"})
    server.serve_http({"/": "<h1>Campus intranet</h1>\n"})
    for name in ("pc1", "pc2", "laptop"):
        net.add(PC(name, ip="dhcp"))

    for port in ("g0/1", "g0/2"):
        net.connect(f"core1:{port}", f"core2:{port}")
    for number, access in ((3, "sw1"), (4, "sw2")):
        net.connect(f"{access}:g0/1", f"core1:g0/{number}")
        net.connect(f"{access}:g0/2", f"core2:g0/{number}")
    net.connect("server", "core1:g0/8")
    net.connect("pc1", "sw1:g0/3")
    net.connect("pc2", "sw2:g0/3")
    return net


def shop(seed: int = 0) -> Network:
    """A shop full of simple boxes, with a warehouse at the far end of a fibre cable.

    ::

        till1, till2, pc1 --- hub1 ---- sw1 ---- r1 (hands out addresses)
              printer, camera --- mini ---/ \\---- server (DNS)
                                          |
                       conv1 ~~~ fibre ~~~ conv2 ---- sw2 ---- pc2
    """
    net = Network(seed)
    sw1, sw2 = net.add(Switch("sw1")), net.add(Switch("sw2"))
    for switch in (sw1, sw2):
        switch.configure("spanning-tree mode rapid-pvst\nlldp run\n"
                         "interface range g0/3 - 8\n spanning-tree portfast")
    r1 = net.add(Router("r1", {"g0/0": "10.2.0.1/24"}))
    r1.configure("""
        ip dhcp excluded-address 10.2.0.1 10.2.0.99
        ip dhcp pool SHOP
         network 10.2.0.0 255.255.255.0
         default-router 10.2.0.1
         dns-server 10.2.0.10
         domain-name shop.lab""")
    server = net.add(PC("server", ip="10.2.0.10/24", gateway="10.2.0.1", dns="10.2.0.10"))
    server.serve_dns({"printer.shop.lab": "10.2.0.20", "camera.shop.lab": "10.2.0.21", "server.shop.lab": "10.2.0.10"})
    net.add(Hub("hub1"))
    net.add(UnmanagedSwitch("mini"))
    net.add(MediaConverter("conv1"))
    net.add(MediaConverter("conv2"))
    net.add(Printer("printer", "10.2.0.20/24", "10.2.0.1", "10.2.0.10"))
    net.add(Camera("camera", "10.2.0.21/24", "10.2.0.1", "10.2.0.10"))
    for name in ("till1", "till2", "pc1", "pc2"):
        net.add(PC(name, ip="dhcp", os="windows" if name.startswith("till") else "linux"))

    net.connect("conv1:g0/2", "conv2:g0/2", latency=0.00002)
    net.connect("sw1:g0/1", "conv1:g0/1")
    net.connect("conv2:g0/1", "sw2:g0/1")
    net.connect("sw1:g0/3", "hub1")
    net.connect("sw1:g0/4", "mini")
    net.connect("sw1:g0/5", "r1:g0/0")
    net.connect("sw1:g0/6", "server")
    for name in ("till1", "till2", "pc1"):
        net.connect(name, "hub1")
    for name in ("printer", "camera"):
        net.connect(name, "mini")
    net.connect("pc2", "sw2:g0/3")
    return net


def internet(seed: int = 0) -> Network:
    """A home, an office and a branch, each hidden behind a different kind of box, and the internet between them.

    ::

        pc1, pc2 ------- home (home router) ---\\
        office1 -- inside \\                    \\
                           fw (firewall) ------ isp ---- web (www.example.net and DNS)
        shop ------- dmz  /                    /
        branch1 -------- r1 (router with NAT)-/

    Everyone can open http://www.example.net/. From outside, only the shop's
    web server (http://www.shop.example/) can be reached, through the firewall.
    office1 has to use the shop's own address, http://10.10.2.10/, because the
    public one leads out to the internet, as it does behind many real firewalls.

    IPv6 runs everywhere next to IPv4. The provider lends the home router a network of its own (DHCPv6), nothing
    is translated, and the shop's name leads to the shop from everywhere. All of it goes on working without IPv4.
    """
    net = Network(seed)
    isp = net.add(Router("isp", {"g0/0": "203.0.113.1/24", "g0/1": "192.0.2.1/29", "g0/2": "192.0.2.9/29",
                                 "g0/3": "198.51.100.1/24"}))
    isp.configure("""
        ip name-server 198.51.100.10
        ip dhcp excluded-address 203.0.113.1 203.0.113.99
        ip dhcp pool HOMES
         network 203.0.113.0 255.255.255.0
         default-router 203.0.113.1
         dns-server 198.51.100.10
        access-list 10 remark private addresses have no business here
        access-list 10 deny 10.0.0.0 0.255.255.255
        access-list 10 deny 172.16.0.0 0.15.255.255
        access-list 10 deny 192.168.0.0 0.0.255.255
        access-list 10 permit any
        interface range g0/0 - 2
         ip access-group 10 in
        ipv6 unicast-routing
        ipv6 local pool LENT 2001:db8:100::/40 56
        ipv6 dhcp pool HOMES6
         prefix-delegation pool LENT
         dns-server 2001:db8:e::10
        interface g0/0
         ipv6 address 2001:db8:1::1/64
         ipv6 nd other-config-flag
         ipv6 dhcp server HOMES6
        interface g0/1
         ipv6 address 2001:db8:2::1/64
        interface g0/2
         ipv6 address 2001:db8:3::1/64
        interface g0/3
         ipv6 address 2001:db8:e::1/64
        ipv6 route 2001:db8:a::/48 2001:db8:2::2
        ipv6 route 2001:db8:b::/48 2001:db8:3::2""")
    web = net.add(PC("web", "198.51.100.10/24", "198.51.100.1", ["198.51.100.10", "2001:db8:e::10"],
                     ip6="2001:db8:e::10/64"))
    names = web.serve_dns({"www.example.net": "198.51.100.10", "www.shop.example": "192.0.2.3"})
    names.add("www.example.net", "2001:db8:e::10", "AAAA")
    names.add("www.shop.example", "2001:db8:a:2::10", "AAAA")
    web.serve_http({"/": "<h1>Example dot net</h1>\n"})

    net.add(HomeRouter("home"))
    net.add(PC("pc1", ip="dhcp")).serve_http({"/": "<h1>Hello from my bedroom</h1>\n"})
    net.add(PC("pc2", ip="dhcp", os="windows"))

    fw = net.add(Firewall("fw"))
    fw.configure("""
        interface g0/0
         nameif outside
         ip address 192.0.2.2 255.255.255.248
         no shutdown
        interface g0/1
         nameif inside
         ip address 10.10.1.1 255.255.255.0
         no shutdown
        interface g0/2
         nameif dmz
         security-level 50
         ip address 10.10.2.1 255.255.255.0
         no shutdown
        route outside 0 0 192.0.2.1
        object network OFFICE
         subnet 10.10.1.0 255.255.255.0
         nat (inside,outside) dynamic interface
        object network SHOP
         host 10.10.2.10
         nat (dmz,outside) static 192.0.2.3
        access-list FROM-INTERNET remark customers reach the shop, and nothing else
        access-list FROM-INTERNET extended permit tcp any object SHOP eq www
        access-group FROM-INTERNET in interface outside
        dhcpd dns 198.51.100.10
        dhcpd address 10.10.1.100-10.10.1.150 inside
        dhcpd enable inside
        ipv6 dhcp pool OFFICE6
         dns-server 2001:db8:e::10
        interface g0/0
         ipv6 address 2001:db8:2::2/64
         ipv6 nd suppress-ra
        interface g0/1
         ipv6 address 2001:db8:a:1::1/64
         ipv6 nd other-config-flag
         ipv6 dhcp server OFFICE6
        interface g0/2
         ipv6 address 2001:db8:a:2::1/64
        ipv6 route outside ::/0 2001:db8:2::1
        object network SHOP6
         host 2001:db8:a:2::10
        access-list FROM-INTERNET extended permit tcp any6 object SHOP6 eq www""")
    net.add(PC("office1", ip="dhcp"))
    shop_server = net.add(PC("shop", "10.10.2.10/24", "10.10.2.1", ip6="2001:db8:a:2::10/64"))
    shop_server.serve_http({"/": "<h1>The shop is open</h1>\n"})

    r1 = net.add(Router("r1", {"g0/0": "10.20.0.1/24", "g0/1": "192.0.2.10/29"}))
    r1.configure("""
        ip route 0.0.0.0 0.0.0.0 192.0.2.9
        ip name-server 198.51.100.10
        ip dhcp excluded-address 10.20.0.1 10.20.0.99
        ip dhcp pool BRANCH
         network 10.20.0.0 255.255.255.0
         default-router 10.20.0.1
         dns-server 198.51.100.10
        ip access-list extended STAFF
         remark web pages, names, pings and addresses only
         permit udp any any eq bootps
         permit udp 10.20.0.0 0.0.0.255 any eq domain
         permit tcp 10.20.0.0 0.0.0.255 any eq www
         permit icmp 10.20.0.0 0.0.0.255 any echo
         deny ip any any log
        access-list 1 permit 10.20.0.0 0.0.0.255
        ip nat inside source list 1 interface g0/1 overload
        interface g0/0
         ip access-group STAFF in
         ip nat inside
        interface g0/1
         ip nat outside
        ipv6 unicast-routing
        ipv6 access-list STAFF6
         remark the same for IPv6, and never anybody from outside
         permit udp 2001:DB8:B:1::/64 any eq domain
         permit tcp 2001:DB8:B:1::/64 any eq www
         permit icmp 2001:DB8:B:1::/64 any echo-request
         permit icmp any any nd-ns
         permit icmp any any nd-na
         permit icmp any any router-solicitation
         deny ipv6 any any log
        ipv6 access-list FROM-INTERNET
         permit icmp any any
         permit tcp any any established
         permit udp any eq domain any
         deny ipv6 any any log
        interface g0/0
         ipv6 address 2001:db8:b:1::1/64
         ipv6 nd ra dns server 2001:db8:e::10
         ipv6 traffic-filter STAFF6 in
        interface g0/1
         ipv6 address 2001:db8:3::2/64
         ipv6 traffic-filter FROM-INTERNET in
        ipv6 route ::/0 2001:db8:3::1""")
    net.add(PC("branch1", ip="dhcp"))

    net.connect("web", "isp:g0/3")
    net.connect("home:wan", "isp:g0/0", latency=0.005)
    net.connect("fw:g0/0", "isp:g0/1", latency=0.002)
    net.connect("r1:g0/1", "isp:g0/2", latency=0.002)
    net.connect("pc1", "home:lan1")
    net.connect("pc2", "home:lan2")
    net.connect("office1", "fw:g0/1")
    net.connect("shop", "fw:g0/2")
    net.connect("branch1", "r1:g0/0")
    return net


def phones(seed: int = 0) -> Network:
    """Phones that get their power, network and number through one cable, on a switch that trusts nobody.

    ::

        pc1 -- phone1 (1001) --\\
        pc2 -- phone2 (1002) ---\\
        camera -----------------  sw1 (PoE) ------- r1 (call server, DHCP)
        visitor (rogue DHCP) ---/   |
        probe (gets copies) ---/    | a slow 10 Mbit/s cable
                                   sw2 (PoE) ------ phone3 (1003), camera2

    VLAN 10 holds the PCs and cameras, VLAN 20 the phones. sw1 refuses the
    visitor's DHCP answers and forged ARP. The probe sees what phone1's port
    carries. "spare" is a phone in a drawer.
    """
    net = Network(seed)
    r1 = net.add(Router("r1", 1))
    sw1 = net.add(Switch("sw1", 8, poe=60))
    sw2 = net.add(Switch("sw2", ["g0/1", "g0/2", "g0/3", "g0/4", "e0/1"], poe=30))
    for name in ("phone1", "phone2", "phone3", "spare"):
        net.add(Phone(name))
    for name in ("camera", "camera2"):
        fixed = ("10.3.10.50/24", "10.3.10.1") if name == "camera2" else ()
        net.add(Camera(name, *fixed, adapter=False, bitrate=12_000_000 if fixed else 500_000))
    for name in ("pc1", "pc2"):
        net.add(PC(name, ip="dhcp", os="windows" if name == "pc2" else "linux"))
    visitor = net.add(PC("visitor", "10.3.10.66/24"))
    visitor.serve_dhcp("10.3.10.0/24", router="10.3.10.66", dns="10.3.10.66", name="ROGUE")
    net.add(PC("probe"))

    lines = "".join(f"""
        voice register dn {n}
         number 100{n}
         name {name}
        voice register pool {n}
         id mac {net[f"phone{n}"].lan.mac.cisco}
         number 1 dn {n}""" for n, name in enumerate(("Reception", "Workshop", "Warehouse"), 1))
    r1.configure("""
        ip dhcp excluded-address 10.3.10.1 10.3.10.99
        ip dhcp excluded-address 10.3.20.1 10.3.20.99
        ip dhcp relay information trust-all
        ip dhcp pool PCS
         network 10.3.10.0 255.255.255.0
         default-router 10.3.10.1
        ip dhcp pool PHONES
         network 10.3.20.0 255.255.255.0
         default-router 10.3.20.1
         option 150 ip 10.3.20.1
        interface g0/0
         no shutdown
        interface g0/0.10
         encapsulation dot1q 10
         ip address 10.3.10.1 255.255.255.0
        interface g0/0.20
         encapsulation dot1q 20
         ip address 10.3.20.1 255.255.255.0
        voice service voip
         sip
          registrar server
        voice register global
         mode cme
         source-address 10.3.20.1""" + lines)
    shared = """
        spanning-tree mode rapid-pvst
        vlan 10
         name PCS
        vlan 20
         name PHONES
        ip dhcp snooping
        ip dhcp snooping vlan 10,20"""
    sw1.configure(shared + """
        ip arp inspection vlan 10,20
        errdisable recovery cause dhcp-rate-limit
        interface range g0/1 - 7
         switchport access vlan 10
         spanning-tree portfast
         ip dhcp snooping limit rate 15
         storm-control broadcast level pps 200
        interface range g0/1 - 2
         switchport voice vlan 20
        interface range g0/6 , g0/8
         switchport mode trunk
         no spanning-tree portfast
         ip dhcp snooping trust
         no ip dhcp snooping limit rate
         ip arp inspection trust
         no storm-control broadcast level
        monitor session 1 source interface g0/1
        monitor session 1 destination interface g0/7 encapsulation replicate""")
    sw2.configure(shared + """
        interface range g0/1 - 4
         switchport access vlan 10
         switchport voice vlan 20
         ip dhcp snooping limit rate 15
        interface e0/1
         switchport mode trunk
         ip dhcp snooping trust""")

    for port, name in enumerate(("phone1", "phone2", "camera", "visitor"), 1):
        net.connect(f"sw1:g0/{port}", name)
    net.connect("pc1", "phone1:pc")
    net.connect("pc2", "phone2:pc")
    net.connect("sw1:g0/6", "sw2:e0/1")
    net.connect("sw1:g0/7", "probe")
    net.connect("sw1:g0/8", "r1:g0/0")
    net.connect("sw2:g0/1", "phone3")
    net.connect("sw2:g0/2", "camera2")
    return net


def branches(seed: int = 0) -> Network:
    """A head office with two gateways and two internet providers, and a branch joined to it by tunnels.

    HSRP and VRRP share the gateway addresses, OSPF runs inside and over the
    tunnels, BGP talks to the providers, and one DHCP server serves both sites.
    IPv6 runs next to all of it: OSPFv3 inside and over the tunnels, BGP with the
    providers, and addresses from the same server by DHCPv6. Nothing needs IPv4: without
    it the tunnels are gone too, and the branch reaches the office straight through the provider.
    """
    net = Network(seed)
    gw1, gw2 = net.add(Router("gw1", 3)), net.add(Router("gw2", 3))
    isp1, isp2 = net.add(Router("isp1", 3)), net.add(Router("isp2", 3))
    br1 = net.add(Router("br1", 2))
    lan, dmz = net.add(Switch("lan", 6)), net.add(Switch("dmz", 4))
    server = net.add(PC("server", "10.10.0.10/24", "10.10.0.1", dns=["10.10.0.10", "2001:db8:10::10"], ip6="2001:db8:10::10/64"))
    pc1 = net.add(PC("pc1", dns="10.10.0.10"))
    pc2 = net.add(PC("pc2", dns="10.10.0.10"))
    www = net.add(PC("www", "203.0.113.10/24", "203.0.113.1", ip6="2001:db8:113::10/64"))
    visitor = net.add(PC("visitor", "100.64.0.10/24", "100.64.0.1", ip6="2001:db8:64::10/64"))

    names = server.serve_dns({"www.example.com": "203.0.113.10", "server.example.com": "10.10.0.10",
                              "news.example.net": "100.64.0.10"})
    for name, ip in (("www.example.com", "2001:db8:113::10"), ("server.example.com", "2001:db8:10::10"),
                     ("news.example.net", "2001:db8:64::10")):
        names.add(name, ip, "AAAA")
    for network in ("2001:db8:10::/64", "2001:db8:20::/64"):
        server.serve_dhcp6(network, dns="2001:db8:10::10", name="office" if ":10:" in network else "branch",
                           domain="example.com")
    server.serve_dhcp("10.10.0.0/24", router="10.10.0.1", dns="10.10.0.10",
                      exclude=[("10.10.0.1", "10.10.0.99")])
    server.serve_dhcp("10.20.0.0/24", router="10.20.0.1", dns="10.10.0.10", name="branch")
    server.serve_http({"/": "Head office intranet"})
    www.serve_http({"/": "Welcome to Example Ltd"})
    visitor.serve_http({"/": "News of the day"})
    pc1.set_ip("eth0", "dhcp")
    pc2.set_ip("eth0", "dhcp")

    for switch in (lan, dmz):
        switch.configure(f"""
            spanning-tree mode rapid-pvst
            interface range g0/3 - {len(switch.ports) - 1}
             spanning-tree portfast""")
    for n, gateway, priority, provider, outside, far in (
            (1, gw1, 110, 64601, "198.51.100.2", "198.51.100.1"),
            (2, gw2, 100, 64602, "198.51.100.10", "198.51.100.9")):
        outside6, far6 = f"2001:db8:51:{n}::2", f"2001:db8:51:{n}::1"
        gateway.configure(f"""
            ipv6 unicast-routing
            interface Loopback0
             ip address 10.255.0.{n} 255.255.255.255
            interface g0/0
             description Office network
             ip address 10.10.0.{n + 1} 255.255.255.0
             ipv6 address 2001:db8:10::{n}/64
             ipv6 nd managed-config-flag
             ipv6 ospf 1 area 0
             ip nat inside
             standby 1 ip 10.10.0.1
             standby 1 priority {priority}
             standby 1 preempt
             standby 1 track g0/1 20
             no shutdown
            interface g0/1
             description To the provider
             ip address {outside} 255.255.255.252
             ipv6 address {outside6}/64
             ipv6 nd ra suppress
             ip nat outside
             no shutdown
            interface g0/2
             description Public servers
             ip address 203.0.113.{n + 1} 255.255.255.0
             ipv6 address 2001:db8:113::{n}/64
             ipv6 ospf 1 area 0
             vrrp 1 ip 203.0.113.1
             vrrp 1 priority {priority}
             no shutdown
            interface Tunnel0
             description To the branch
             ip address 10.254.{n}.1 255.255.255.252
             ipv6 address 2001:db8:fe:{n}::1/64
             ipv6 ospf 1 area 0
             keepalive 5 3
             tunnel source g0/1
             tunnel destination 198.51.100.6
            track 1 interface g0/1 line-protocol
            interface g0/2
             vrrp 1 track 1 decrement 20
            router ospf 1
             router-id 10.255.0.{n}
             passive-interface g0/2
             network 10.0.0.0 0.255.255.255 area 0
             network 203.0.113.0 0.0.0.255 area 0
            router bgp 65010
             network 203.0.113.0 mask 255.255.255.0
             neighbor 10.255.0.{3 - n} remote-as 65010
             neighbor 10.255.0.{3 - n} update-source Loopback0
             neighbor 10.255.0.{3 - n} next-hop-self
             neighbor {far} remote-as {provider}
             neighbor {far} prefix-list OURS out
             neighbor {far6} remote-as {provider}
             no neighbor {far6} activate
             neighbor 2001:db8:10::{3 - n} remote-as 65010
             no neighbor 2001:db8:10::{3 - n} activate
             address-family ipv6
              network 2001:db8:10::/64
              network 2001:db8:113::/64
              neighbor {far6} activate
              neighbor {far6} prefix-list OURS6 out
              neighbor {far6} prefix-list NO-BRANCH6 in
              neighbor 2001:db8:10::{3 - n} activate
              neighbor 2001:db8:10::{3 - n} next-hop-self
            ip prefix-list OURS permit 203.0.113.0/24
            ipv6 prefix-list OURS6 permit 2001:db8:113::/64
            ipv6 prefix-list OURS6 permit 2001:db8:10::/64
            ipv6 prefix-list NO-BRANCH6 deny 2001:db8:20::/64
            ipv6 prefix-list NO-BRANCH6 permit ::/0 le 64
            ipv6 router ospf 1
             router-id 10.255.0.{n}
             passive-interface g0/2
            access-list 1 permit 10.10.0.0 0.0.0.255
            ip nat inside source list 1 interface g0/1 overload""")
    gw1.configure("""
        route-map FIRST permit 10
         set local-preference 200
        router bgp 65010
         neighbor 198.51.100.1 route-map FIRST in
         address-family ipv6
          neighbor 2001:db8:51:1::1 route-map FIRST in""")
    gw2.configure("""
        route-map LONGER permit 10
         set as-path prepend 65010 65010
        router bgp 65010
         neighbor 198.51.100.9 route-map LONGER out
         address-family ipv6
          neighbor 2001:db8:51:2::1 route-map LONGER out""")
    isp1.configure("""
        interface g0/0
         ip address 198.51.100.1 255.255.255.252
         no shutdown
        interface g0/1
         ip address 198.51.100.5 255.255.255.252
         no shutdown
        interface g0/2
         ip address 192.0.2.1 255.255.255.252
         no shutdown
        router bgp 64601
         redistribute connected
         neighbor 198.51.100.2 remote-as 65010
         neighbor 198.51.100.2 default-originate
         neighbor 192.0.2.2 remote-as 64602
        ipv6 unicast-routing
        interface g0/0
         ipv6 address 2001:db8:51:1::1/64
        interface g0/1
         ipv6 address 2001:db8:51:3::1/64
        interface g0/2
         ipv6 address 2001:db8:51:4::1/64
        ipv6 route 2001:db8:20::/64 2001:db8:51:3::2
        router bgp 64601
         bgp router-id 192.0.2.1
         neighbor 2001:db8:51:1::2 remote-as 65010
         no neighbor 2001:db8:51:1::2 activate
         neighbor 2001:db8:51:4::2 remote-as 64602
         no neighbor 2001:db8:51:4::2 activate
         address-family ipv6
          redistribute connected
          redistribute static
          neighbor 2001:db8:51:1::2 activate
          neighbor 2001:db8:51:1::2 default-originate
          neighbor 2001:db8:51:4::2 activate""")
    isp2.configure("""
        interface g0/0
         ip address 198.51.100.9 255.255.255.252
         no shutdown
        interface g0/1
         ip address 100.64.0.1 255.255.255.0
         no shutdown
        interface g0/2
         ip address 192.0.2.2 255.255.255.252
         no shutdown
        router bgp 64602
         redistribute connected
         neighbor 198.51.100.10 remote-as 65010
         neighbor 198.51.100.10 default-originate
         neighbor 192.0.2.1 remote-as 64601
        ipv6 unicast-routing
        interface g0/0
         ipv6 address 2001:db8:51:2::1/64
        interface g0/1
         ipv6 address 2001:db8:64::1/64
        interface g0/2
         ipv6 address 2001:db8:51:4::2/64
        router bgp 64602
         bgp router-id 192.0.2.2
         neighbor 2001:db8:51:2::2 remote-as 65010
         no neighbor 2001:db8:51:2::2 activate
         neighbor 2001:db8:51:4::1 remote-as 64601
         no neighbor 2001:db8:51:4::1 activate
         address-family ipv6
          redistribute connected
          neighbor 2001:db8:51:2::2 activate
          neighbor 2001:db8:51:2::2 default-originate
          neighbor 2001:db8:51:4::1 activate""")
    br1.configure("""
        ipv6 unicast-routing
        interface g0/0
         ip address 198.51.100.6 255.255.255.252
         ipv6 address 2001:db8:51:3::2/64
         ipv6 nd ra suppress
         ip nat outside
         no shutdown
        interface g0/1
         ip address 10.20.0.1 255.255.255.0
         ipv6 address 2001:db8:20::1/64
         ipv6 nd managed-config-flag
         ipv6 dhcp relay destination 2001:db8:10::10
         ipv6 ospf 1 area 0
         ip helper-address 10.10.0.10
         ip nat inside
         no shutdown
        interface Tunnel1
         ip address 10.254.1.2 255.255.255.252
         ipv6 address 2001:db8:fe:1::2/64
         ipv6 ospf 1 area 0
         keepalive 5 3
         tunnel source g0/0
         tunnel destination 198.51.100.2
        interface Tunnel2
         ip address 10.254.2.2 255.255.255.252
         ipv6 address 2001:db8:fe:2::2/64
         ipv6 ospf 1 area 0
         ipv6 ospf cost 2000
         keepalive 5 3
         tunnel source g0/0
         tunnel destination 198.51.100.10
         ip ospf cost 2000
        router ospf 1
         passive-interface g0/1
         network 10.0.0.0 0.255.255.255 area 0
        ip route 0.0.0.0 0.0.0.0 198.51.100.5
        access-list 1 permit 10.20.0.0 0.0.0.255
        ip nat inside source list 1 interface g0/0 overload
        ipv6 router ospf 1
         router-id 10.255.0.3
         passive-interface g0/1
        ipv6 route ::/0 2001:db8:51:3::1""")

    for port, name in enumerate(("gw1:g0/0", "gw2:g0/0", "server", "pc1"), 1):
        net.connect(f"lan:g0/{port}", name)
    for port, name in enumerate(("gw1:g0/2", "gw2:g0/2", "www"), 1):
        net.connect(f"dmz:g0/{port}", name)
    net.connect("gw1:g0/1", "isp1:g0/0", latency=0.002)
    net.connect("gw2:g0/1", "isp2:g0/0", latency=0.002)
    net.connect("br1:g0/0", "isp1:g0/1", latency=0.005)
    net.connect("isp1:g0/2", "isp2:g0/2", latency=0.010)
    net.connect("isp2:g0/1", "visitor")
    net.connect("br1:g0/1", "pc2")
    return net


DESK_LOGIN = """network={
    key_mgmt=IEEE8021X
    eap=PWD
    identity="grace"
    password="cobol-forever"
}
"""


def wireless(seed: int = 0) -> Network:
    """An office floor of 48 by 20 metres with three access points under one controller. Take the laptop for a walk.

    ::

              ap1  (8, 10)    |    ap2  (24, 10)    |    ap3  (40, 10)
        laptop, phone1        |   oven (kitchen)    |    pc1
                              |                     |
        core ---- wlc1        brick, x = 16         concrete, x = 32
          |---- ap1, ap2, ap3 (power from the switch)
          |---- server (company logins, web)        |---- www (the internet)

    "Staff" is for employees, who sign in with their own name (ada or grace); it leads to VLAN 10.
    "Guest" has one password for everyone, "welcome-in". It leads to VLAN 20, from where an access
    list only lets people out to the internet.

    The desk in the corner, desk1, hangs on a cable whose port asks for a login as well. Until somebody signs in there, it
    is a guest: "wpa_supplicant -D wired -i eth0 -c wired.conf" on desk1 does that as grace.
    """
    net = Network(seed)
    core = net.add(Layer3Switch("core", 9, poe=125))
    wlc = net.add(WirelessController("wlc1", 2))
    server = net.add(PC("server", ip="10.0.10.5/24", gateway="10.0.10.1", dns="10.0.10.5"))
    www = net.add(PC("www", ip="198.51.100.10/24", gateway="198.51.100.1"))
    aps = [net.add(AccessPoint(f"ap{n}", managed=True, adapter=False)) for n in (1, 2, 3)]
    laptop = net.add(Laptop("laptop", "Staff", "difference-engine", user="ada"))
    phone = net.add(Smartphone("phone1", "Guest", "welcome-in"))
    pc1 = net.add(Laptop("pc1", "Staff", "cobol-forever", user="grace", os="windows"))
    oven = net.add(Microwave("oven"))
    desk = net.add(PC("desk1", "dhcp"))
    desk.write_file("/home/user/wired.conf", DESK_LOGIN)
    core.configure("""
        ip routing
        aaa new-model
        aaa authentication dot1x default group radius
        aaa authorization network default group radius
        radius server LOGINS
         address ipv4 10.0.10.5 auth-port 1812 acct-port 1813
         key between-us
        dot1x system-auth-control
        vlan 10
         name STAFF
        vlan 20
         name GUEST
        interface range g0/1 - 4
         spanning-tree portfast
        interface g0/1
         switchport mode trunk
        interface g0/5
         switchport access vlan 10
         spanning-tree portfast
        interface g0/6
         switchport access vlan 20
         spanning-tree portfast
         authentication event fail retry 1 action authorize vlan 20
         authentication event no-response action authorize vlan 20
         dot1x pae authenticator
         dot1x timeout tx-period 5
         authentication port-control auto
        interface g0/9
         no switchport
         ip address 198.51.100.1 255.255.255.0
        interface vlan 1
         ip address 10.0.1.1 255.255.255.0
         no shutdown
        interface vlan 10
         ip address 10.0.10.1 255.255.255.0
        interface vlan 20
         ip address 10.0.20.1 255.255.255.0
         ip access-group GUESTS in
        ip dhcp excluded-address 10.0.1.1 10.0.1.20
        ip dhcp excluded-address 10.0.10.1 10.0.10.20
        ip dhcp excluded-address 10.0.20.1 10.0.20.20
        ip dhcp pool APS
         network 10.0.1.0 255.255.255.0
         default-router 10.0.1.1
        ip dhcp pool STAFF
         network 10.0.10.0 255.255.255.0
         default-router 10.0.10.1
         dns-server 10.0.10.5
         domain-name office.lab
        ip dhcp pool GUEST
         network 10.0.20.0 255.255.255.0
         default-router 10.0.20.1
        ip access-list extended GUESTS
         permit udp any any eq bootps
         deny ip any 10.0.0.0 0.255.255.255
         permit ip any any""")
    wlc.configure("""
        vlan 10
         name STAFF
        vlan 20
         name GUEST
        interface g0/1
         switchport mode trunk
        interface vlan 1
         ip address 10.0.1.2 255.255.255.0
         no shutdown
        ip default-gateway 10.0.1.1
        radius server LOGINS
         address ipv4 10.0.10.5 auth-port 1812 acct-port 1813
         key between-us
        aaa new-model
        aaa group server radius OFFICE
         server name LOGINS
        aaa authentication dot1x STAFF group OFFICE
        wlan staff 1 Staff
         security dot1x authentication-list STAFF
         no shutdown
        wlan guest 2 Guest
         no security wpa akm dot1x
         security wpa akm psk
         security wpa psk set-key ascii 0 welcome-in
         peer-blocking drop
         no shutdown
        wireless profile policy staff
         vlan 10
         no shutdown
        wireless profile policy guest
         vlan 20
         no shutdown
        wireless tag policy default-policy-tag
         wlan staff policy staff
         wlan guest policy guest""")
    logins = server.serve_radius(secret="between-us")
    logins.add("ada", "difference-engine", vlan=10)
    logins.add("grace", "cobol-forever", vlan=10)
    server.serve_dns({"server.office.lab": "10.0.10.5", "core.office.lab": "10.0.10.1",
                      "www.example.com": "198.51.100.10"})
    server.serve_http({"/": "<h1>Staff notice board</h1>"})
    www.serve_http({"/": "<h1>Hello from the internet</h1>"})
    net.connect(core["g0/1"], wlc["g0/1"])
    for number, ap in enumerate(aps, 2):
        net.connect(core[f"g0/{number}"], ap)
        net.place(ap, 16 * number - 24, 10)
    net.connect(core["g0/5"], server)
    net.connect(core["g0/6"], desk)
    net.connect(core["g0/9"], www)
    net.wall(16, 0, 16, 20, "brick")
    net.wall(32, 0, 32, 20, "concrete")
    for device, x, y in ((laptop, 4, 6), (phone, 10, 14), (pc1, 44, 6), (oven, 26, 5)):
        net.place(device, x, y)
    return net


def datacentre() -> Network:
    """A small data centre: a web shop on three servers behind two load balancers, with its files on a storage box.

    The shop is http://shop.lab/, at an address that lb1 and lb2 share. web1, web2 and web3 read its pages from
    a shared folder on nas, over a storage network of their own. db keeps its data on a network disk of the same
    box. Office PCs reach the internet only through proxy, which keeps copies and refuses games.example. mon
    watches everything, and collects the logs. Every clock follows infra.
    """
    net = Network()
    core = net.add(Layer3Switch("core", 24))
    san = net.add(Switch("san", 8))
    infra = net.add(PC("infra", "10.0.10.5/24", "10.0.10.1", "10.0.10.5"))
    lb1 = net.add(LoadBalancer("lb1", "10.0.10.11/24", "10.0.10.1", "10.0.10.5"))
    lb2 = net.add(LoadBalancer("lb2", "10.0.10.12/24", "10.0.10.1", "10.0.10.5"))
    webs = [net.add(PC(f"web{n}", f"10.0.10.2{n}/24", "10.0.10.1", "10.0.10.5", ports=2)) for n in (1, 2, 3)]
    db = net.add(PC("db", "10.0.10.31/24", "10.0.10.1", "10.0.10.5", ports=2))
    proxy = net.add(ProxyServer("proxy", "10.0.10.40/24", "10.0.10.1", "10.0.10.5", allow="10.0.0.0/8"))
    mon = net.add(Monitor("mon", "10.0.10.50/24", "10.0.10.1", "10.0.10.5"))
    nas = net.add(Storage("nas", "10.0.30.5/24", drives=4, spares=1))
    pc1 = net.add(PC("pc1", "10.0.20.10/24", "10.0.20.1", "10.0.10.5"))
    pc2 = net.add(PC("pc2", "10.0.20.11/24", "10.0.20.1", "10.0.10.5", os="windows"))
    www = net.add(PC("www", "198.51.100.10/24", "198.51.100.1"))
    core.configure("""
        ip routing
        spanning-tree mode rapid-pvst
        vlan 10
         name SERVERS
        vlan 20
         name OFFICE
        interface range g0/1 - 12
         switchport access vlan 10
         spanning-tree portfast
        interface range g0/13 - 20
         switchport access vlan 20
         spanning-tree portfast
        interface g0/24
         no switchport
         ip address 198.51.100.1 255.255.255.0
        interface vlan 10
         ip address 10.0.10.1 255.255.255.0
        interface vlan 20
         ip address 10.0.20.1 255.255.255.0
         ip access-group OFFICE in
        ip access-list extended OFFICE
         permit ip any 10.0.0.0 0.255.255.255
         permit icmp any any
        ntp server 10.0.10.5
        logging host 10.0.10.50
        snmp-server community public RO
        snmp-server community change-me RW
        snmp-server host 10.0.10.50 version 2c public
        snmp-server enable traps
        snmp-server location Room 1, rack 3""")
    san.configure("""
        spanning-tree mode rapid-pvst
        interface range g0/1 - 8
         spanning-tree portfast""")
    infra.serve_dns({"shop.lab": "10.0.10.100", "infra.lab": "10.0.10.5", "mon.lab": "10.0.10.50",
                     "proxy.lab": "10.0.10.40", "core.lab": "10.0.10.1", "www.example.net": "198.51.100.10",
                     "www.games.example": "198.51.100.10"})
    infra.serve_time(stratum=2)
    nas.share("shop", "10.0.30.0/24", files={
        "index.html": "<h1>Shop</h1>\n<p>Everything must go.</p>\n", "about.html": "<h1>About us</h1>\n"})
    disk = nas.disk("db", 50, "10.0.30.31", formatted=True)
    for number, web in enumerate(webs, 1):
        web.set_ip("eth1", f"10.0.30.2{number}/24")
        web.mount("10.0.30.5:/shop", "/var/www", later=True)
        web.serve_http({"/who": f"{web.name}\n"}, root="/var/www", delay=0.02, workers=4, max_age=30)
    db.set_ip("eth1", "10.0.30.31/24")
    db.mount(db.attach_disk("10.0.30.5", disk, later=True), "/data", later=True)
    for priority, balancer in ((110, lb1), (100, lb2)):
        balancer.pool("shop", [f"10.0.10.2{n}" for n in (1, 2, 3)], check="/", balance="leastconn")
        balancer.virtual("shop", "shop")
        balancer.share_address("10.0.10.100", priority=priority)
    proxy.block("games.example")
    www.serve_http({"/": "<h1>Hello from the internet</h1>\n"}, max_age=300)
    for pc in (pc1, pc2):
        pc.set_proxy("10.0.10.40", skip=[".lab", "10.*"])
    for device in (lb1, lb2, *webs, db, proxy, mon, pc1, pc2):
        device.sync_time("10.0.10.5")
    for device in (lb1, lb2, *webs, db, proxy):
        device.log_to("10.0.10.50")
    mon.watch("http://shop.lab/", "http", name="shop")
    for device in (lb1, lb2, *webs, db, proxy, infra):
        mon.watch(str(device["eth0"].ip), name=device.name)
    mon.watch("10.0.10.1", "snmp", name="core")
    for number, device in enumerate((infra, lb1, lb2, *webs, db, proxy, mon), 1):
        net.connect(core[f"g0/{number}"], device["eth0"])
    for number, device in enumerate((pc1, pc2), 13):
        net.connect(core[f"g0/{number}"], device)
    net.connect(core["g0/24"], www)
    for number, device in enumerate((*webs, db), 1):
        net.connect(san[f"g0/{number}"], device["eth1"])
    net.connect(san["g0/8"], nas)
    return net


def world() -> Network:
    """A company around the world, on one internet with real distances.

    ::

        London     hq --- files, vpn, pc1        fibre; a leased line to depot
        New York   ny --- pc2                    DSL with a login; an encrypted tunnel to hq
        Paris      home --- anna                 cable; anna works from home over the VPN
        Berlin     van --- driver                mobile internet, with two towers along the road
        Tokyo      web                           http://www.example.com/

    ny and hq keep an IPsec tunnel between them. The laptops of anna and driver connect to vpn with WireGuard.
    """
    net = Network()
    cloud = net.add(Internet("internet"))
    hq = net.add(Router("hq", ["g0/0", "g0/1", "s0/0/0"]))
    depot = net.add(Router("depot", ["g0/0", "s0/0/0"]))
    files = net.add(PC("files", "10.1.0.20/24", "10.1.0.1", "10.1.0.20"))
    vpn = net.add(VpnGateway("vpn", "10.1.0.5/24", "10.1.0.1", "10.1.0.20"))
    pc1, pc3 = net.add(PC("pc1", "dhcp")), net.add(PC("pc3", "dhcp"))
    office = net.add(Switch("sw1", 8))
    fibre, hq_modem = net.add(HeadEnd("olt", "fibre")), net.add(Modem("ont", "fibre"))
    ny, pc2 = net.add(Router("ny", ["g0/0", "g0/1"])), net.add(PC("pc2", "dhcp", os="windows"))
    provider = net.add(Router("bras", {"g0/0": "198.51.100.18/30", "g0/1": None}))
    copper, ny_modem = net.add(HeadEnd("dslam", "dsl")), net.add(Modem("dsl", "dsl"))
    cable, paris_modem = net.add(HeadEnd("cmts", "cable")), net.add(Modem("cable", "cable"))
    home, anna = net.add(HomeRouter("home")), net.add(PC("anna", "dhcp"))
    carrier = net.add(Router("carrier", {"g0/0": "198.51.100.22/30", "g0/1": "100.64.0.1/24"}))
    towers = [net.add(CellTower(f"tower{n}")) for n in (1, 2)]
    masts = net.add(Switch("sw2", 4))
    van, driver = net.add(MobileModem("van")), net.add(PC("driver", "dhcp"))
    web = net.add(PC("web", "203.0.113.80/24", "203.0.113.1", "192.0.2.53"))

    london = cloud.site("London", "198.51.100.1/28")
    new_york = cloud.site("New York", "198.51.100.17/30")
    paris = cloud.site("Paris", "198.51.100.65/26")
    berlin = cloud.site("Berlin", "198.51.100.21/30")
    tokyo = cloud.site("Tokyo", "203.0.113.1/24")
    cloud.serve_names({"www.example.com": "203.0.113.80", "vpn.example.com": "198.51.100.2",
                       "ny.example.com": "198.51.100.130"})
    cloud.add_route("198.51.100.128/27", "198.51.100.18")
    cloud.serve_dhcp("198.51.100.64/26", "198.51.100.65", "192.0.2.53")

    hq.configure("""
        ip dhcp pool OFFICE
         network 10.1.0.0 255.255.255.0
         default-router 10.1.0.1
         dns-server 10.1.0.20
         domain-name corp.lab
        ip dhcp excluded-address 10.1.0.1 10.1.0.99
        username depot password 0 on-the-wire
        interface g0/0
         description Fibre to the internet
         ip address 198.51.100.2 255.255.255.240
         ip nat outside
         no shutdown
        interface g0/1
         ip address 10.1.0.1 255.255.255.0
         ip nat inside
         no shutdown
        interface s0/0/0
         description Leased line to the depot
         ip address 10.9.0.1 255.255.255.252
         encapsulation ppp
         ppp authentication chap
         ip nat inside
         no shutdown
        access-list 1 permit 10.0.0.0 0.255.255.255
        ip nat inside source list 1 interface g0/0 overload
        ip nat inside source static udp 10.1.0.5 51820 interface g0/0 51820
        ip route 0.0.0.0 0.0.0.0 198.51.100.1
        ip route 10.3.0.0 255.255.255.0 10.9.0.2""")
    depot.configure("""
        ip dhcp pool DEPOT
         network 10.3.0.0 255.255.255.0
         default-router 10.3.0.1
         dns-server 10.1.0.20
         domain-name corp.lab
        interface g0/0
         ip address 10.3.0.1 255.255.255.0
         no shutdown
        interface s0/0/0
         ip address 10.9.0.2 255.255.255.252
         encapsulation ppp
         ppp chap hostname depot
         ppp chap password 0 on-the-wire
         no shutdown
        ip route 0.0.0.0 0.0.0.0 10.9.0.1""")
    provider.serve_pppoe("g0/1", {"ny@example.com": "broad-way"}, "198.51.100.130", "198.51.100.130",
                         address="198.51.100.129", dns="192.0.2.53")
    provider.set_gateway("198.51.100.17")
    provider.configure("ip route 198.51.100.128 255.255.255.224 Null0")  # whoever is not dialled in
    ny.dial("g0/0", "ny@example.com", "broad-way")
    ny.configure("""
        ip dhcp pool BRANCH
         network 10.2.0.0 255.255.255.0
         default-router 10.2.0.1
         dns-server 10.1.0.20
         domain-name corp.lab
        interface g0/1
         ip address 10.2.0.1 255.255.255.0
         ip nat inside
         no shutdown
        interface Dialer1
         ip nat outside
        access-list 1 permit 10.2.0.0 0.0.0.255
        ip nat inside source list 1 interface Dialer1 overload""")
    key = "seven-sisters-and-broadway"
    hq.vpn("Tunnel0", source="g0/0", peer="198.51.100.130", key=key, address="10.255.0.1/30")
    ny.vpn("Tunnel0", source="Dialer1", peer="198.51.100.2", key=key, address="10.255.0.2/30")
    hq.add_route("10.2.0.0/24", "10.255.0.2")
    ny.add_route("10.0.0.0/8", "10.255.0.1")
    carrier.serve_dhcp("100.64.0.0/24", "100.64.0.1", "192.0.2.53")
    carrier.set_gateway("198.51.100.21")
    carrier.configure("""
        interface g0/0
         ip nat outside
        interface g0/1
         ip nat inside
        access-list 1 permit 100.64.0.0 0.0.0.255
        ip nat inside source list 1 interface g0/0 overload""")
    for switch in (office, masts):
        switch.configure("spanning-tree mode rapid-pvst")
        for port in switch.ports:
            switch.portfast(port.name)
    files.serve_dns({"files.corp.lab": "10.1.0.20", "vpn.corp.lab": "10.1.0.5"}, forwarder="192.0.2.53")
    files.serve_http({"/": "<h1>Plans for next year</h1>\n"})
    web.serve_http({"/": "<h1>Hello from Tokyo</h1>\n"})
    copper.plan("line1", 50, 10, metres=900)

    net.connect(london, fibre["uplink"], latency=0.0002)
    net.connect(fibre["line1"], hq_modem["line"])
    net.connect(hq_modem["lan"], hq["g0/0"])
    net.connect(hq["g0/1"], office["g0/1"])
    for number, device in enumerate((files, vpn, pc1), 2):
        net.connect(office[f"g0/{number}"], device)
    net.connect(hq["s0/0/0"], depot["s0/0/0"], latency=0.004)
    net.connect(depot["g0/0"], pc3)
    net.connect(new_york, provider["g0/0"], latency=0.0002)
    net.connect(provider["g0/1"], copper["uplink"])
    net.connect(copper["line1"], ny_modem["line"])
    net.connect(ny_modem["lan"], ny["g0/0"])
    net.connect(ny["g0/1"], pc2)
    net.connect(paris, cable["uplink"], latency=0.0002)
    net.connect(cable["line1"], paris_modem["line"])
    net.connect(paris_modem["lan"], home["wan"])
    net.connect(home["lan1"], anna)
    net.connect(berlin, carrier["g0/0"], latency=0.0002)
    net.connect(carrier["g0/1"], masts["g0/1"])
    for number, tower in enumerate(towers, 2):
        net.connect(masts[f"g0/{number}"], tower["uplink"])
    net.connect(van["lan"], driver)
    net.connect(tokyo, web, latency=0.0002)
    for device, x in ((towers[0], 0), (towers[1], 3000), (van, 400)):
        net.place(device, x, 0)
    for laptop in (anna, driver):
        vpn.client(laptop, endpoint="vpn.example.com", routes=["10.0.0.0/8"], dns="10.1.0.20")
    return net


def vendors(seed: int = 0) -> Network:
    """One network, four vendors: each router and switch has the command line of its own kind.

    ::

        www --- isp ----- edge ----- core ===== access --- pc1 (VLAN 10), pc2 (VLAN 20)
              (Cisco)  (Juniper)  (Arista)    (MikroTik)
                |          :          +--- files (VLAN 30)
                +------ branch --- pc3
                      (MikroTik)

    edge talks BGP to the provider, hides the office behind one address and lets the outside reach the website of
    files. A GRE tunnel joins it to branch, and OSPF runs through all of it.
    """
    net = Network(seed)
    isp = net.add(Router("isp", 3))
    edge = net.add(Router("edge", 2, os="junos"))
    core = net.add(Layer3Switch("core", 4, os="eos"))
    access = net.add(Switch("access", 5, os="routeros"))
    branch = net.add(Router("branch", 2, os="routeros"))
    www = net.add(PC("www", "192.0.2.10/24", "192.0.2.1"))
    files = net.add(PC("files", "10.0.30.10/24", "10.0.30.1", "10.0.30.10"))
    pc1, pc2 = net.add(PC("pc1", "dhcp")), net.add(PC("pc2", "dhcp", os="windows"))
    pc3 = net.add(PC("pc3", "dhcp"))

    isp.configure("""
        interface g0/0
         ip address 192.0.2.1 255.255.255.0
         no shutdown
        interface g0/1
         ip address 198.51.100.1 255.255.255.252
         no shutdown
        interface g0/2
         ip address 198.51.100.5 255.255.255.252
         no shutdown
        router bgp 64500
         neighbor 198.51.100.2 remote-as 64510
         network 192.0.2.0 mask 255.255.255.0
         redistribute connected""")
    edge.configure("""
        set interfaces ge-0/0/0 description "To the provider"
        set interfaces ge-0/0/0 unit 0 family inet address 198.51.100.2/30
        set interfaces ge-0/0/1 description "To the office"
        set interfaces ge-0/0/1 unit 0 family inet address 10.0.0.1/30
        set interfaces gr-0/0/0 unit 0 tunnel source 198.51.100.2 destination 198.51.100.6
        set interfaces gr-0/0/0 unit 0 family inet address 10.255.0.1/30
        set interfaces lo0 unit 0 family inet address 10.255.255.1/32
        set routing-options router-id 10.255.255.1
        set routing-options autonomous-system 64510
        set routing-options static route 203.0.113.0/24 discard
        set routing-options static route 0.0.0.0/0 next-hop 198.51.100.1
        set policy-options policy-statement OUR-NETWORK term ours from protocol static
        set policy-options policy-statement OUR-NETWORK term ours from route-filter 203.0.113.0/24 exact
        set policy-options policy-statement OUR-NETWORK term ours then accept
        set policy-options policy-statement OUR-NETWORK term rest then reject
        set policy-options policy-statement DEFAULT-ROUTE term default from protocol static
        set policy-options policy-statement DEFAULT-ROUTE term default from route-filter 0.0.0.0/0 exact
        set policy-options policy-statement DEFAULT-ROUTE term default then accept
        set protocols bgp group PROVIDER type external
        set protocols bgp group PROVIDER peer-as 64500
        set protocols bgp group PROVIDER neighbor 198.51.100.1 export OUR-NETWORK
        set protocols ospf export DEFAULT-ROUTE
        set protocols ospf area 0 interface ge-0/0/1.0
        set protocols ospf area 0 interface gr-0/0/0.0 interface-type p2p
        set protocols ospf area 0 interface lo0.0 passive
        set security address-book global address WEBSITE 10.0.30.10/32
        set security zones security-zone inside interfaces ge-0/0/1.0
        set security zones security-zone inside interfaces gr-0/0/0.0
        set security zones security-zone inside interfaces lo0.0
        set security zones security-zone inside host-inbound-traffic system-services all
        set security zones security-zone inside host-inbound-traffic protocols all
        set security zones security-zone outside interfaces ge-0/0/0.0
        set security zones security-zone outside host-inbound-traffic system-services ping
        set security zones security-zone outside host-inbound-traffic protocols bgp
        set security policies from-zone inside to-zone inside policy OFFICES match source-address any
        set security policies from-zone inside to-zone inside policy OFFICES match destination-address any
        set security policies from-zone inside to-zone inside policy OFFICES match application any
        set security policies from-zone inside to-zone inside policy OFFICES then permit
        set security policies from-zone inside to-zone outside policy SURFING match source-address any
        set security policies from-zone inside to-zone outside policy SURFING match destination-address any
        set security policies from-zone inside to-zone outside policy SURFING match application any
        set security policies from-zone inside to-zone outside policy SURFING then permit
        set security policies from-zone outside to-zone inside policy VISITORS match source-address any
        set security policies from-zone outside to-zone inside policy VISITORS match destination-address WEBSITE
        set security policies from-zone outside to-zone inside policy VISITORS match application junos-http
        set security policies from-zone outside to-zone inside policy VISITORS then permit
        set security nat source pool OFFICE address 203.0.113.10/32
        set security nat source rule-set SHARE from zone inside
        set security nat source rule-set SHARE to zone outside
        set security nat source rule-set SHARE rule ALL match source-address 10.0.0.0/8
        set security nat source rule-set SHARE rule ALL then source-nat pool OFFICE
        set security nat static rule-set SHOW from zone outside
        set security nat static rule-set SHOW rule WEBSITE match destination-address 203.0.113.80/32
        set security nat static rule-set SHOW rule WEBSITE then static-nat prefix 10.0.30.10/32""")
    core.configure("""
        vlan 10
         name STAFF
        vlan 20
         name GUESTS
        vlan 30
         name SERVERS
        interface Ethernet1
         description To edge
         no switchport
         ip address 10.0.0.2/30
        interface Ethernet2-3
         channel-group 1 mode active
        interface Port-Channel1
         description To access
         switchport mode trunk
         switchport trunk allowed vlan 10,20
        interface Ethernet4
         switchport access vlan 30
        interface Vlan10
         ip address 10.0.10.1/24
        interface Vlan20
         ip address 10.0.20.1/24
        interface Vlan30
         ip address 10.0.30.1/24
        ip routing
        router ospf 1
         network 10.0.0.0/16 area 0
         passive-interface Vlan10
         passive-interface Vlan20
         passive-interface Vlan30""")
    core.serve_dhcp("10.0.10.0/24", "10.0.10.1", "10.0.30.10", name="STAFF", domain="corp.lab",
                    exclude=[("10.0.10.1", "10.0.10.99")])
    core.serve_dhcp("10.0.20.0/24", "10.0.20.1", "10.0.30.10", name="GUESTS", domain="corp.lab",
                    exclude=[("10.0.20.1", "10.0.20.99")])
    access.configure("""
        /interface bridge port remove [find interface=ether1]
        /interface bridge port remove [find interface=ether2]
        /interface bonding add name=uplink mode=802.3ad slaves=ether1,ether2 comment="To core"
        /interface bridge port add bridge=bridge interface=uplink frame-types=admit-only-vlan-tagged
        /interface bridge port set [find interface=ether3] pvid=10
        /interface bridge port set [find interface=ether4] pvid=20
        /interface bridge vlan
        add bridge=bridge vlan-ids=10 tagged=uplink
        add bridge=bridge vlan-ids=20 tagged=uplink
        /interface bridge set bridge vlan-filtering=yes""")
    branch.configure("""
        /interface ethernet
        set ether1 name=wan comment="To the provider"
        set ether2 name=lan
        /ip address
        add address=198.51.100.6/30 interface=wan
        add address=10.2.0.1/24 interface=lan
        /ip route add gateway=198.51.100.5
        /ip pool add name=desks ranges=10.2.0.100-10.2.0.199
        /ip dhcp-server add name=desks interface=lan address-pool=desks
        /ip dhcp-server network add address=10.2.0.0/24 gateway=10.2.0.1 dns-server=10.0.30.10 domain=corp.lab
        /interface gre add name=to-office local-address=198.51.100.6 remote-address=198.51.100.2
        /ip address add address=10.255.0.2/30 interface=to-office
        /routing ospf instance add name=corp router-id=10.255.255.2
        /routing ospf area add name=backbone instance=corp
        /routing ospf interface-template
        add area=backbone interfaces=to-office type=ptp cost=10
        add area=backbone interfaces=lan passive
        /ip firewall filter
        add chain=input connection-state=established,related comment="Answers may come in"
        add chain=input protocol=gre src-address=198.51.100.2 comment="The tunnel"
        add chain=input in-interface=wan protocol=icmp
        add chain=input in-interface=wan action=drop
        add chain=forward connection-state=established,related
        add chain=forward in-interface=wan action=drop comment="Nothing new from outside"
        /ip firewall nat add chain=srcnat out-interface=wan action=masquerade""")
    files.serve_dns({"files.corp.lab": "10.0.30.10", "www.example.com": "192.0.2.10"})
    files.serve_http({"/": "<h1>Everything we make</h1>\n"})
    www.serve_http({"/": "<h1>Hello from outside</h1>\n"})

    net.connect(www, isp["g0/0"])
    net.connect(isp["g0/1"], edge["ge-0/0/0"], latency=0.004)
    net.connect(isp["g0/2"], branch["wan"], latency=0.009)
    net.connect(edge["ge-0/0/1"], core["Ethernet1"])
    net.connect(core["Ethernet2"], access["ether1"])
    net.connect(core["Ethernet3"], access["ether2"])
    net.connect(core["Ethernet4"], files)
    net.connect(access["ether3"], pc1)
    net.connect(access["ether4"], pc2)
    net.connect(branch["lan"], pc3)
    return net


def systems(seed: int = 0) -> Network:
    """A workshop with a Linux PC, a Windows PC and a Mac, two Linux servers, and a router that keeps copies of its configuration.

    ::

        linux ----\\
        windows --- sw1 --- r1 --- sw2 --- server   (intranet with nginx, DNS, SSH, backups of r1)
        mac ------/                  \\---- repo     (what apt, brew and winget install from)

    Everybody has a disk, files and programs of their own, and what was not saved is gone after a restart. Somebody left
    the intranet switched off. Sign in to server with "ssh ada@server.workshop.lab" and the password "workshop", and start it.
    """
    net = Network(seed)
    linux, windows, mac = (net.add(PC(name, ip="dhcp", os=os)) for name, os in (("linux", "linux"), ("windows", "windows"), ("mac", "macos")))
    server = net.add(PC("server", "10.0.2.10/24", gateway="10.0.2.1", dns="10.0.2.10"))
    repo = net.add(PC("repo", "10.0.2.20/24", gateway="10.0.2.1", dns="10.0.2.10"))
    sw1, sw2 = net.add(Switch("sw1")), net.add(Switch("sw2"))
    r1 = net.add(Router("r1", {"g0/0": "10.0.1.1/24", "g0/1": "10.0.2.1/24"}))
    for switch in (sw1, sw2):
        switch.configure("interface range g0/1 - 8\n spanning-tree portfast")
    for pc, port in ((linux, "g0/1"), (windows, "g0/2"), (mac, "g0/3"), (r1["g0/0"], "g0/8")):
        net.connect(pc, sw1[port])
    for pc, port in ((server, "g0/1"), (repo, "g0/2"), (r1["g0/1"], "g0/8")):
        net.connect(pc, sw2[port])

    repo.serve_packages()
    server.serve_dns({"server.workshop.lab": "10.0.2.10", "intranet.workshop.lab": "10.0.2.10", "r1.workshop.lab": "10.0.1.1",
                      "packages.spectre.test": "10.0.2.20"})
    server.serve_ssh({"ada": "workshop"})
    server.serve_tftp()
    server.system.packages.add("nginx")
    server.system.start("nginx")
    server.write_file("/var/www/html/index.html", "<h1>Workshop intranet</h1>\n<p>You got it running again.</p>\n")
    server.system.stop("nginx")
    server.system.enable("nginx", False)
    linux.write_file("/home/user/backup.sh", BACKUP)
    linux.files.own.own("/home/user/backup.sh", mode=0o755)
    linux.write_file("/home/user/parts.csv", "part,shelf,pieces\nbolt,A1,120\nnut,A1,95\nwasher,B2,400\nspring,C3,12\n")
    windows.write_file("C:\\Users\\user\\hello.bat", "@echo off\r\nif \"%1\"==\"\" (echo Hello, %USERNAME%) else (echo Hello, %1)\r\n")
    windows.write_file("C:\\Users\\user\\parts.csv", "part,shelf,pieces\r\nbolt,A1,120\r\nnut,A1,95\r\nwasher,B2,400\r\nspring,C3,12\r\n")
    mac.write_file("/Users/user/todo.txt", "find out why nobody can open http://intranet.workshop.lab/\n")

    r1.configure("""
        ip name-server 10.0.2.10
        ip dhcp excluded-address 10.0.1.1 10.0.1.99
        ip dhcp pool DESKS
         network 10.0.1.0 255.255.255.0
         default-router 10.0.1.1
         dns-server 10.0.2.10
         domain-name workshop.lab
        archive
         path flash:r1-backup
         write-memory
        """ + REMOTE.format("workshop.lab", "workshop"))
    for device in (r1, sw1, sw2):
        device.save_configuration()
    return net


BACKUP = """#!/bin/bash
# keep a copy of every .csv file, with the date in its name
mkdir -p ~/backups
for file in ~/*.csv; do
  name=$(basename "$file" .csv)
  cp "$file" ~/backups/"$name-$(date +%F).csv" && echo "kept $name"
done
"""


def dns(seed: int = 0) -> Network:
    """A small internet of names: a root server, one for "test.", two that share office.test, and an office whose own DNS server asks them all.

    ::

        ada (Linux) ------\\                              /--- root   (a.root.test, the top)
        grace (Windows) --- sw1 --- r1 --- isp --- sw2 ------ tld    (test.)
        kiosk ------------/  |                             \\--- ns1, ns2   (office.test and shop.test, and their copies)
                        resolver                            \\-- web    (www.office.test, www.shop.test)

    resolver remembers answers and writes every question down, in /var/log/named/query.log. Something in the office asks for strange
    names every minute, and somebody made a mistake in the zone file of shop.test on ns1. All of Linux is open to "sudo".
    """
    net = Network(seed)
    ada, kiosk = net.add(PC("ada", ip="dhcp")), net.add(PC("kiosk", ip="dhcp"))
    grace = net.add(PC("grace", ip="dhcp", os="windows"))
    resolver = net.add(PC("resolver", "10.0.0.53/24", gateway="10.0.0.1", dns="127.0.0.1"))
    far = {name: net.add(PC(name, f"198.51.100.{last}/24", gateway="198.51.100.1", dns=f"198.51.100.{last}" if name != "web" else "198.51.100.11"))
           for name, last in (("root", 4), ("tld", 5), ("ns1", 11), ("ns2", 12), ("web", 80))}
    sw1, sw2 = net.add(Switch("sw1")), net.add(Switch("sw2"))
    r1, isp = net.add(Router("r1", {"g0/0": "10.0.0.1/24", "g0/1": "203.0.113.2/30"})), net.add(Router("isp", {"g0/0": "203.0.113.1/30", "g0/1": "198.51.100.1/24"}))
    for switch in (sw1, sw2):
        switch.configure("interface range g0/1 - 8\n spanning-tree portfast")
    for n, pc in enumerate((ada, grace, kiosk, resolver), 1):
        net.connect(pc, sw1[f"g0/{n}"])
    for n, pc in enumerate(far.values(), 1):
        net.connect(pc, sw2[f"g0/{n}"])
    net.connect(r1["g0/0"], sw1["g0/8"])
    net.connect(r1["g0/1"], isp["g0/0"])
    net.connect(isp["g0/1"], sw2["g0/8"])

    top = far["root"].serve_dns().add_zone("", {"a.root.test": "198.51.100.4"}, ns="a.root.test.", ttl=86400)
    top.add("test.", "ns.tld.test.", "NS", 86400)
    top.add("ns.tld.test.", "198.51.100.5", ttl=86400)
    test = far["tld"].serve_dns().add_zone("test", {"ns.tld": "198.51.100.5", "a.root": "198.51.100.4", "ns1.office": "198.51.100.11", "ns2.office": "198.51.100.12"},
                                           ns="ns.tld.test.", ttl=86400)
    for name in ("office", "shop"):
        for server in ("ns1", "ns2"):
            test.add(name, f"{server}.office.test.", "NS", 86400)

    first, second = far["ns1"].serve_dns(), far["ns2"].serve_dns()
    office_zone = first.add_zone("office.test", {"@": "198.51.100.80", "www": "198.51.100.80", "mail": "198.51.100.80", "ns2": "198.51.100.12"}, ttl=600)
    office_zone.add("@", "ns2", "NS", 600)
    office_zone.add("@", "10 mail", "MX", 600)
    office_zone.add("@", "v=spf1 mx -all", "TXT", 600)
    office_zone.add("intranet", "www", "CNAME", 600)
    second.add_zone("office.test", primaries="198.51.100.11")
    shop = first.add_zone("shop.test", {"@": "198.51.100.80", "www": "198.51.100.80"}, ns=["ns1.office.test.", "ns2.office.test."], ttl=600)
    second.add_zone("shop.test", primaries="198.51.100.11")
    wrong = write_zone(shop, "The web shop").replace("\tA\t198.51.100.80", "\tA\t198.51.100.8O")  # the letter O
    far["ns1"].write_file("/etc/bind/db.shop.test", wrong)
    far["ns1"].system.restart("named")

    resolver.serve_dns(recursion=True).use_roots({"a.root.test": "198.51.100.4"})
    resolver.system.names.log_questions("/var/log/named/query.log")
    web = far["web"]
    web.serve_http({"/": "<h1>Office and shop</h1>\n<p>You found the way here by name.</p>\n"})
    kiosk.write_file("/usr/local/bin/sync-clock", STRANGE)
    kiosk.files.own.own("/usr/local/bin/sync-clock", mode=0o755)
    kiosk.system.set_crontab("user", "* * * * * /usr/local/bin/sync-clock\n")
    ada.system.set_crontab("user", "*/5 * * * * curl -s http://www.office.test/ > /dev/null\n")

    r1.configure("""
        ip route 0.0.0.0 0.0.0.0 203.0.113.1
        ip name-server 10.0.0.53
        ip dhcp excluded-address 10.0.0.1 10.0.0.99
        ip dhcp pool DESKS
         network 10.0.0.0 255.255.255.0
         default-router 10.0.0.1
         dns-server 10.0.0.53
         domain-name office.test
        """)
    isp.configure("ip route 10.0.0.0 255.255.255.0 203.0.113.2")
    for device in (r1, isp, sw1, sw2):
        device.save_configuration()
    return net


STRANGE = """#!/bin/bash
# keeps the clock right
name=$(date +%d%H%M | md5sum | cut -c1-14)
host "$name.badname.test" > /dev/null
"""


def virtual(seed: int = 0) -> Network:
    """Three computers that can have computers inside: libvirt on Linux, Hyper-V on Windows, multipass on a Mac.

    ::

        tower (Linux) ----\\
        win (Windows) ----- home --- repo   (images of systems, packages, DNS)
        mac --------------/

    tower has a machine called wiki, which nobody can start since yesterday. Images to make new ones from are on tower in
    /var/lib/libvirt/images, on win in C:\\images, and on http://packages.spectre.test/images/.
    """
    net = Network(seed)
    home = net.add(HomeRouter("home"))
    repo = net.add(PC("repo", "192.168.1.10/24", "192.168.1.1", dns="192.168.1.10"))
    tower, win, mac = (net.add(PC(name, "dhcp", dns="192.168.1.10", os=os)) for name, os in (("tower", "linux"), ("win", "windows"), ("mac", "macos")))
    for pc in (tower, win, mac, repo):
        net.connect(pc, home)
    repo.serve_packages()
    repo.serve_dns({"packages.spectre.test": "192.168.1.10", "wiki.home.test": "192.168.1.50"})
    for package in ("libvirt-daemon-system", "libvirt-clients", "virtinst", "qemu-utils", "bridge-utils"):
        tower.system.packages.add(package)
    mac.system.packages.add("multipass")
    win.vms.enable()
    tower.vms.write_image("/var/lib/libvirt/images/spectre-linux-1-cloudimg-amd64.img", DiskImage(size=3758096384, os="linux", setup=True))
    win.files.own.folders_to("/C:/images")
    win.vms.write_image("/C:/images/spectre-linux-1.vhdx", DiskImage("vhdx", size=3758096384, os="linux", setup=True))
    tower.write_file("/home/user/user-data", FIRST_START)
    net.run(20)
    wiki = tower.vms.create("wiki", memory=1024, cpus=1, size=10)
    inside = wiki.computer
    assert inside is not None
    inside.clock.run(60, until=lambda: bool(wiki.ip))
    inside.system.packages.add("nginx")
    inside.system.start("nginx")
    inside.write_file("/var/www/html/index.html", "<h1>Wiki</h1>\n<p>You are reading a page from a computer inside a computer.</p>\n")
    wiki.shutdown()
    net.run(30, until=lambda: not wiki.running)
    tower.vms.networks["default"].autostart = False
    tower.vms.stop_network("default")
    return net


FIRST_START = """#cloud-config
# what a new machine does when it starts for the first time
users:
  - name: ada
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    lock_passwd: false
    plain_text_passwd: workshop
ssh_pwauth: true
packages:
  - nginx
runcmd:
  - echo "<h1>Hello from $(hostname)</h1>" > /var/www/html/index.html
"""


def cloud(seed: int = 0) -> Network:
    """A small shop that rents its computers from a cloud.

    ::

        laptop (Linux) ---\\                        /--- cloud   (networks, machines, buckets and accounts to rent)
                           home --- isp --- sw ----
        desk (Windows) ---/                        \\--- names   (DNS and packages)

    The command "aws" on both computers talks to the cloud: laptop has the keys of the owner, desk those of the intern. The
    shop runs on a machine called web, at http://shop.lab.test/, and since this morning nobody can open it.
    """
    net = Network(seed)
    home, isp, sw = net.add(HomeRouter("home")), net.add(Router("isp", {"g0/0": "203.0.113.1/24", "g0/1": "198.51.100.1/24"})), net.add(UnmanagedSwitch("sw"))
    laptop, desk = net.add(PC("laptop", "dhcp", dns="198.51.100.53")), net.add(PC("desk", "dhcp", dns="198.51.100.53", os="windows"))
    names = net.add(PC("names", "198.51.100.53/24", "198.51.100.1", dns="198.51.100.53"))
    sky = net.add(Cloud("cloud", "198.51.100.10/24", "198.51.100.1", dns="198.51.100.53"))
    net.connect(laptop, home)
    net.connect(desk, home)
    isp.configure("""
        ip dhcp excluded-address 203.0.113.1 203.0.113.9
        ip dhcp pool HOMES
         network 203.0.113.0 255.255.255.0
         default-router 203.0.113.1
         dns-server 198.51.100.53
        """)
    net.connect(home.wan, isp["g0/0"])
    for device in (isp["g0/1"], names, sky):
        net.connect(device, sw)
    names.serve_packages()
    names.serve_dns({"packages.spectre.test": "198.51.100.53"}, forwarder="198.51.100.10")
    net.run(30)

    def ask(service: str, action: str, **parameters: Any) -> "dict[str, Any]":
        return sky.call(service, action, source="203.0.113.10", **parameters)

    def tag(kind: str, name: str) -> "list[dict[str, Any]]":
        return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name}]}]
    vpc = ask("ec2", "CreateVpc", CidrBlock="10.0.0.0/16", TagSpecifications=tag("vpc", "shop"))["Vpc"]["VpcId"]
    front, back = (ask("ec2", "CreateSubnet", VpcId=vpc, CidrBlock=block, AvailabilityZone="us-east-1a", TagSpecifications=tag("subnet", name))["Subnet"]["SubnetId"]
                   for block, name in (("10.0.1.0/24", "front"), ("10.0.2.0/24", "back")))
    door = ask("ec2", "CreateInternetGateway", TagSpecifications=tag("internet-gateway", "shop"))["InternetGateway"]["InternetGatewayId"]
    ask("ec2", "AttachInternetGateway", InternetGatewayId=door, VpcId=vpc)
    table = ask("ec2", "CreateRouteTable", VpcId=vpc, TagSpecifications=tag("route-table", "front"))["RouteTable"]["RouteTableId"]
    ask("ec2", "CreateRoute", RouteTableId=table, DestinationCidrBlock="0.0.0.0/0", GatewayId=door)
    ask("ec2", "AssociateRouteTable", RouteTableId=table, SubnetId=front)
    ask("ec2", "ModifySubnetAttribute", SubnetId=front, MapPublicIpOnLaunch=True)
    group = ask("ec2", "CreateSecurityGroup", GroupName="web", Description="who may reach the shop", VpcId=vpc)["GroupId"]
    inner = ask("ec2", "CreateSecurityGroup", GroupName="stock", Description="only the shop may ask", VpcId=vpc)["GroupId"]
    for port in (22, 80):
        ask("ec2", "AuthorizeSecurityGroupIngress", GroupId=group, IpProtocol="tcp", FromPort=port, ToPort=port, CidrIp="0.0.0.0/0")
    ask("ec2", "AuthorizeSecurityGroupIngress", GroupId=inner, IpPermissions=[{"IpProtocol": "-1", "UserIdGroupPairs": [{"GroupId": group}]}])
    pair = ask("ec2", "CreateKeyPair", KeyName="shop")
    page = "<h1>The shop</h1>\\n<p>Open all day, on a rented computer.</p>"
    web = sky.launch("web", subnet=front, groups=[group], key="shop",
                     user_data=f"#!/bin/bash\napt-get update\napt-get install -y nginx\necho -e '{page}' > /var/www/html/index.html\n")
    sky.launch("stock", kind="t3.nano", subnet=back, groups=[inner], key="shop")
    address = ask("ec2", "AllocateAddress", Domain="vpc")
    ask("ec2", "AssociateAddress", AllocationId=address["AllocationId"], InstanceId=sky.machine("web").id)
    names.dns_server.add("shop.lab.test", address["PublicIp"])
    net.run(60, until=lambda: "nginx" in web.system.packages.names)
    ask("s3", "CreateBucket", Bucket="shop-backups")
    sky.s3.put("shop-backups", "orders/2025-12-31.csv", b"order,pieces\n1001,3\n1002,1\n")

    ask("iam", "CreateUser", UserName="intern")
    ask("iam", "AttachUserPolicy", UserName="intern", PolicyArn="arn:aws:iam::aws:policy/PowerUserAccess")
    key = ask("iam", "CreateAccessKey", UserName="intern")["AccessKey"]
    for pc, package, top, access, secret in ((laptop, "awscli", "/home/user", sky.access_key, sky.secret_key),
                                             (desk, "Amazon.AWSCLI", "C:\\Users\\user", key["AccessKeyId"], key["SecretAccessKey"])):
        pc.system.packages.add(package)
        pc.files.own.folders_to(pc.files.at(f"{top}/.aws"))
        pc.write_file(f"{top}/.aws/credentials", f"[default]\naws_access_key_id = {access}\naws_secret_access_key = {secret}\n")
        pc.write_file(f"{top}/.aws/config", "[default]\nregion = us-east-1\n")
    laptop.write_file("/home/user/shop.pem", pair["KeyMaterial"] + "\n")
    laptop.files.own.own("/home/user/shop.pem", mode=0o400)
    net.run(120)
    sky.call("ec2", "DescribeSecurityGroups", user="intern", source="203.0.113.10")
    sky.call("ec2", "RevokeSecurityGroupIngress", user="intern", source="203.0.113.10", GroupId=group, IpProtocol="tcp", FromPort=80, ToPort=80, CidrIp="0.0.0.0/0")
    isp.save_configuration()
    return net


LABS = {"office": office, "campus": campus, "shop": shop, "internet": internet, "phones": phones, "branches": branches,
        "wireless": wireless, "datacentre": datacentre, "world": world,
        "vendors": vendors, "systems": systems, "dns": dns, "virtual": virtual, "cloud": cloud}
