"""Ready-made labs to try things on."""
from __future__ import annotations

from .appliances import Camera, Printer
from .devices import PC, Layer3Switch, Router, Switch
from .firewall import Firewall
from .home import HomeRouter
from .network import Network
from .phones import Phone
from .plain import Hub, MediaConverter, UnmanagedSwitch


def office(seed: int = 0) -> Network:
    """A small office with redundant switches, two VLANs and a server behind a router.

    ::

        pc1 (VLAN 10) --- sw1 ======= core ---- r1 ---- server
                            \\          /                (DNS, web)
        pc2 (VLAN 20) ------ sw2 -----+
        pc3 (VLAN 10) ------/

    The core routes between VLANs and hands out addresses. The three switches
    form a triangle, so spanning tree blocks one link until it is needed.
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

    server.serve_dns({"www.office.lab": "10.0.99.10", "core.office.lab": "10.0.0.1", "r1.office.lab": "10.0.0.2"})
    server.dns_server.add("intranet.office.lab", "www.office.lab", "CNAME")
    server.serve_http({"/": "<h1>Office intranet</h1>\n"})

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
         ip access-group 10 in""")
    web = net.add(PC("web", "198.51.100.10/24", "198.51.100.1", "198.51.100.10"))
    web.serve_dns({"www.example.net": "198.51.100.10", "www.shop.example": "192.0.2.3"})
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
        dhcpd enable inside""")
    net.add(PC("office1", ip="dhcp"))
    shop_server = net.add(PC("shop", "10.10.2.10/24", "10.10.2.1"))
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
         ip nat outside""")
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


LABS = {"office": office, "campus": campus, "shop": shop, "internet": internet, "phones": phones}
