"""The haunted lab: a small office without defences, two intruders, and seven attacks to stop.

``haunt NAME`` at the ``lab>`` prompt lets one loose. It acts it out with simulated frames, says what came of it, and
afterwards does ordinary work to see whether the defence left people alone. Everything happens between the devices of
one ``Network`` object, which has no way out to a real one. ``play.py`` adds the lab to the lab terminal.
"""
from __future__ import annotations

import contextlib
from dataclasses import dataclass
from ipaddress import IPv4Address
from typing import Any, Callable, ContextManager

from spectrenet import PC, Network, Router, SpectreError, Switch
from spectrenet.__main__ import HELP, Shell
from spectrenet.addresses import BROADCAST_MAC, Mac
from spectrenet.packets import ARP_REPLY, ETH_ARP, ETH_IPV4, UDP, Arp, DhcpMessage, Ethernet, IPv4, UdpDatagram
from spectrenet.packets.dhcp import DISCOVER, OFFER, REQUEST
from spectrenet.packets.stp import IEEE_MAC, Bpdu
from spectrenet.plain import UnmanagedSwitch

GATEWAY, SERVER, CUSTOMER, PHANTOM = "10.0.10.1", "192.0.2.5", "198.51.100.10", "198.51.100.66"
SECRET, UNLOCK, REPORT = "boo-1031", b"UNLOCK the back door", "/drop?file=customers.xlsx"
DOORS = {22: "remote login", 80: "the website", 3306: "the database", 8080: "the admin page"}
EVERYONE, NOBODY = IPv4Address("255.255.255.255"), IPv4Address("0.0.0.0")

# Whose frames are drawn as red ghosts, in this lab and in two of the package's own
FOES = {"haunted": ("wraith", "phantom"), "phones": ("visitor",), "campus": ("laptop",),
        "warehouse": ("banshee",)}


def haunted(seed: int = 0) -> Network:
    """A small office with no defences at all, and two intruders: one on its wall socket, one on the internet.

    ::

        pc1 ----- sw1 ------ r1 ------ internet ---- customer
        wraith ---/ |         |            |
        pc2 ----- sw2       server      phantom

    The desks are 10.0.10.0/24 and get their addresses from r1. The server has the website, the staff pages, a
    database, and it opens the back door for anybody at a desk.
    """
    net = Network(seed)
    sw1, sw2 = net.add(Switch("sw1", 8)), net.add(Switch("sw2", 8))
    r1, internet = net.add(Router("r1", 3)), net.add(UnmanagedSwitch("internet"))
    net.add(PC("pc1", "dhcp", ipv6=False))
    net.add(PC("pc2", "dhcp", ipv6=False, os="windows"))
    server = net.add(PC("server", f"{SERVER}/24", "192.0.2.1", SERVER, ipv6=False))
    customer = net.add(PC("customer", f"{CUSTOMER}/24", "198.51.100.1", ipv6=False))
    net.add(PC("wraith", "10.0.10.66/24", GATEWAY, ipv6=False))
    phantom = net.add(PC("phantom", f"{PHANTOM}/24", "198.51.100.1", ipv6=False))
    for switch in (sw1, sw2):
        switch.configure("vlan 10\n name DESKS\ninterface range g0/1 - 8\n switchport access vlan 10\n"
                         "interface range g0/1 - 6\n spanning-tree portfast")
    sw1.configure("spanning-tree vlan 10 priority 4096\ninterface g0/8\n spanning-tree portfast")
    r1.configure("""
        interface g0/0
         description desks
         ip address 10.0.10.1 255.255.255.0
         ip nat inside
         no shutdown
        interface g0/1
         description server
         ip address 192.0.2.1 255.255.255.0
         no shutdown
        interface g0/2
         description internet
         ip address 198.51.100.1 255.255.255.0
         ip nat outside
         no shutdown
        access-list 1 permit 10.0.10.0 0.0.0.255
        ip nat inside source list 1 interface g0/2 overload
        ip dhcp relay information trust-all
        ip dhcp excluded-address 10.0.10.1 10.0.10.10
        ip dhcp excluded-address 10.0.10.31 10.0.10.255
        ip dhcp pool DESKS
         network 10.0.10.0 255.255.255.0
         default-router 10.0.10.1
         dns-server 192.0.2.5
         domain-name haunted.lab""")
    for a, b in (("pc1", "sw1:g0/1"), ("wraith", "sw1:g0/3"), ("sw2:g0/7", "sw1:g0/7"), ("sw1:g0/8", "r1:g0/0"),
                 ("pc2", "sw2:g0/1"), ("server", "r1:g0/1"), ("internet:g0/1", "r1:g0/2"),
                 ("internet:g0/2", "customer"), ("internet:g0/3", "phantom")):
        net.connect(a, b)
    server.serve_dns({"www.haunted.lab": SERVER, "staff.haunted.lab": SERVER})
    server.serve_http({"/": "<h1>Haunted House Cleaning</h1>\n", "/login": "<h1>Welcome back, Ada</h1>\n"})
    server.serve_http({"/": "<h1>Admin page</h1>\n"}, 8080)
    for port in (22, 3306):
        server.stack.tcp.listen(port, lambda conn: None)
    customer.serve_http({"/": "<h1>We need a cleaner</h1>\n"})
    phantom.serve_http({REPORT.partition("?")[0]: "thanks\n"})
    return net


# --- what the attacks need ---------------------------------------------------------------------------
def _heard(net: Network, name: str, **wanted: Any) -> "tuple[list, Callable[[], None]]":
    """Collect some events of one device. The second half of the answer stops it."""
    found: list = []
    return found, net.on(name, lambda e: found.append(e) if all(getattr(e, k, None) == v for k, v in wanted.items()) else None)


def _fetch(net: Network, who: str, url: str) -> str:
    """The page, or "" when it cannot be had."""
    with contextlib.suppress(SpectreError):
        status, body = net[who].http_get(url)
        return body if status == 200 else ""
    return ""


def _claim(net: Network, ip: str, to: str) -> None:
    """One forged ARP answer: "that address is me"."""
    card, victim = net["wraith"]["eth0"], net[to]["g0/0" if to == "r1" else "eth0"]
    card.send(victim.mac, ETH_ARP, Arp(ARP_REPLY, card.mac, IPv4Address(ip), victim.mac, victim.ip).encode())


def _renew(net: Network, who: str) -> str:
    """Give up the address and ask for a new one, as after switching the computer off and on."""
    client = net[who].dhcp_clients["eth0"]
    client.stop()
    net[who].resolver.cache.clear()  # or it would remember names that a false server gave it
    done: list = []
    client.start(done.append)
    net.clock.run(65, until=lambda: bool(done))
    return str(net[who]["eth0"].ip or "")


def _forget(net: Network, mac: str) -> None:
    """r1 lets go of the addresses it lent to these cards."""
    lent = net["r1"].dhcp_server
    for ip in [b.ip for b in lent.bindings.values() if str(b.mac).startswith(mac)] if lent else ():
        del lent.bindings[ip]


def _shut(net: Network) -> "list[Any]":
    """The switch ports that shut themselves."""
    return [p for name in ("sw1", "sw2") if name in net for p in net[name].ports if p.err_disabled]


def _tidy(net: Network) -> None:
    """Undo what an earlier attack left behind, but none of the visitor's work."""
    for port in _shut(net):  # somebody opens it again, so that every try is a real one
        port.set_admin(False)
        port.set_admin(True)
        net.run(1)
    wraith = net["wraith"]
    for device in net.devices.values():
        for key, entry in list(device.stack.arp_table.items()):
            if entry.mac == wraith["eth0"].mac and str(key[1]) != "10.0.10.66":
                del device.stack.arp_table[key]
    _forget(net, "02:66:")
    for who in ("pc1", "pc2"):
        client = net[who].dhcp_clients.get("eth0")
        if client and net[who]["eth0"].is_up and (not client.lease or str(client.lease.server_id) != GATEWAY):
            _renew(net, who)


# --- the attacks: each acts, then says whether it worked and what happened ------------------------------
Told = "tuple[bool, str]"


def _gateway(net: Network) -> Told:
    wraith = net["wraith"]
    card, pc1 = wraith["eth0"], net["pc1"]
    if not pc1["eth0"].ip:
        return False, "pc1 has no address, so there is nobody to fool."
    pc1.ping(GATEWAY, count=1)  # so that both know each other, as they would by now
    taken, stop = _heard(net, "frame.received", device="wraith")
    wraith.stack.forwarding, wraith.stack.decrement_ttl = True, False  # passes everything on, so that nobody notices
    try:
        _claim(net, GATEWAY, "pc1")
        _claim(net, str(pc1["eth0"].ip), "r1")
        net.run(0.5)
        page = _fetch(net, "pc1", f"http://staff.haunted.lab/login?user=ada&password={SECRET}")
    finally:
        stop()
        wraith.stack.forwarding, wraith.stack.decrement_ttl = False, True
    fooled = pc1.stack._arp_get(pc1["eth0"], IPv4Address(GATEWAY))
    if any(SECRET.encode() in e.raw for e in taken):
        return True, (f'wraith told pc1 "{GATEWAY} is me", and told r1 the same about pc1. Both believed it. Ada signed '
                      f"in to the staff pages, everything looked normal, and wraith read the password on its way "
                      f"through: {SECRET}.\npc1 now thinks the gateway is {fooled.mac if fooled else card.mac}, which "
                      "is wraith's card.")
    return False, "wraith claimed to be the gateway, and nobody heard it." + (
        " Ada signed in, and only the server saw the password." if page else "")


def _host(net: Network) -> Told:
    wraith = net["wraith"]
    me = str(wraith["eth0"].ip)
    wraith.serve_dhcp("10.0.10.0/24", router=me, dns=me, name="FREE", exclude=[("10.0.10.1", "10.0.10.199")])
    wraith.serve_dns({"staff.haunted.lab": me, "www.haunted.lab": me})
    trap = wraith.serve_http({"/": "<h1>Welcome back! Please sign in again.</h1>\n"})
    slow = net.link("sw1", "r1")
    before = slow.latency
    slow.configure(latency=0.005)  # the real server has other work to do, and the first answer wins
    try:
        got = _renew(net, "pc2")
        page = _fetch(net, "pc2", "http://staff.haunted.lab/")
    finally:
        slow.configure(latency=before)
        wraith.dhcp_server.close()
        wraith.dns_server.close()
        trap.close()
        wraith.dhcp_server = wraith.dns_server = None
    via = str(net["pc2"].gateway)
    if via == me:
        return True, (f"pc2 started up and asked the whole network for an address. wraith answered before r1 did. pc2 is "
                      f"now {got}, with {me} as its gateway and its name server. It opened staff.haunted.lab and got: "
                      f"{page.strip() or 'nothing'}")
    if not got:
        return False, "pc2 started up and asked for an address. wraith's answer never arrived."
    return False, f"wraith offered pc2 an address too, but pc2 only heard r1. It is {got}, with gateway {via}."


def _hungry(net: Network) -> Told:
    card, pc2 = net["wraith"]["eth0"], net["pc2"]
    pc2.dhcp_clients["eth0"].stop()  # it is lunchtime
    net.run(0.1)
    _forget(net, str(pc2["eth0"].mac))
    offers, stop = _heard(net, "frame.received", device="wraith")

    def ask(kind: int, mac: Mac, number: int, **more: Any) -> None:
        body = DhcpMessage(kind, 0x660000 + number, mac, hostname=f"ghost{number}", **more).encode()
        udp = UdpDatagram(68, 67, body).encode(NOBODY, EVERYONE)
        card.send(BROADCAST_MAC, ETH_IPV4, IPv4(NOBODY, EVERYONE, UDP, udp).encode(), mac)

    eaten = 0
    try:
        for number in range(24):
            mac = Mac(f"02:66:00:00:00:{number:02x}")
            offers.clear()
            ask(DISCOVER, mac, number)
            net.run(0.02)
            for event in offers:
                with contextlib.suppress(SpectreError):
                    offer = DhcpMessage.decode(IPv4.decode(Ethernet.decode(event.raw).payload).payload[8:])
                    if offer.kind == OFFER and offer.client_mac == mac:
                        ask(REQUEST, mac, number, requested_ip=offer.your_ip, server_id=offer.server_id)
                        net.run(0.02)
                        eaten += 1
                        break
    finally:
        stop()
    got = _renew(net, "pc2")
    said = f"wraith asked for address after address, each time as a different computer, and got {eaten}. "
    if got:
        return False, said + f"pc2 came back from lunch, asked for one, and got {got}."
    return True, said + "pc2 came back from lunch and asked for one. There was nothing left, so it is off the network."


def _root(net: Network) -> int:
    tree = net["sw1"].bridge.stp.instances.get(10)
    return tree.root[1] if tree else 0


def _crown(net: Network) -> Told:
    card = net["wraith"]["eth0"]
    me = (0, card.mac.value)
    for number in range(4):
        body = Bpdu(root=me, bridge=me, port=0x8001).encode()
        card.send_frame(Ethernet(IEEE_MAC, card.mac, len(body), body))
        net.run(2)
    if _root(net) == card.mac.value:
        return True, ("wraith said it is a switch, with the best priority there is. sw1 and sw2 believed it and made it the "
                      "root of their spanning tree. They now plan their paths around wraith's socket, and with a second "
                      "cable to sw2 it would have the traffic between them too.")
    return False, "wraith claimed the crown. sw1 is still the root of the spanning tree."


def _knock(net: Network) -> Told:
    phantom, found = net["phantom"], []
    for port in (21, 22, 23, 80, 443, 3306, 8080):
        with contextlib.suppress(SpectreError):
            phantom.tcp_connect(SERVER, port, timeout=2).close()
            found.append(port)
        net.run(0.05)
    extra = [f"{p} ({DOORS[p]})" for p in found if p != 80]
    if extra:
        return True, f"phantom knocked on seven doors of the server from the internet. These opened besides 80: {', '.join(extra)}."
    return False, "phantom knocked on seven doors of the server from the internet. " + (
        "Only 80 opened, the website, which is there for everybody." if found else "None opened, not even the website's.")


def _unlock(net: Network, send: Callable[[], None]) -> bool:
    """Whether the server opens the back door: it does for anyone who asks from a desk's address."""
    opened: list = []
    lock = net["server"].stack.udp_open(4000, lambda data, src, *_: opened.append(src) if str(src).startswith("10.0.10.") else None)
    try:
        send()
        net.run(0.5)
    finally:
        lock.close()
    return bool(opened)


def _mask(net: Network) -> Told:
    def send() -> None:
        net["phantom"].stack.send_udp(4000, UNLOCK, IPv4Address(SERVER), 4000, src=IPv4Address("10.0.10.11"))
    _fetch(net, "phantom", f"http://{SERVER}/")  # a look around first, after which r1 knows where the server is
    if _unlock(net, send):
        return True, ('phantom sent "unlock the back door" from the internet, with 10.0.10.11 as the sender. That is a desk, '
                      "so the server opened the door. r1 never wondered why a desk would come in from the internet.")
    return False, "phantom sent its order with a desk's address as the sender. It never reached the server."


def _sleeper(net: Network) -> Told:
    sent = 0
    for _ in range(3):
        sent += bool(_fetch(net, "pc2", f"http://{PHANTOM}{REPORT}")) if net["pc2"]["eth0"].ip else 0
        net.run(10)
    if sent:
        return True, (f"Somebody opened the wrong attachment on pc2. Every ten seconds it calls {PHANTOM} on the internet, and it "
                      f"handed over customers.xlsx {sent} times. It calls from the inside, so nothing stopped it.")
    return False, f"Something on pc2 tried to call {PHANTOM} three times. Nobody answered."


# --- ordinary work, which a defence must not break ---------------------------------------------------------
def _work(who: str, url: str, what: str) -> "Callable[[Network], str]":
    return lambda net: "" if _fetch(net, who, url) else f"{who} can no longer {what}"


def _back_door(net: Network) -> str:
    def send() -> None:
        with contextlib.suppress(SpectreError):
            net["pc1"].stack.send_udp(4000, UNLOCK, IPv4Address(SERVER), 4000)
    return "" if _unlock(net, send) else "pc1 can no longer open the back door"


STAFF1, STAFF2 = (_work(n, "http://staff.haunted.lab/", "open the staff pages") for n in ("pc1", "pc2"))
SITE = _work("customer", f"http://{SERVER}/", "open the website")
OUT = _work("pc1", f"http://{CUSTOMER}/", "reach the internet")


@dataclass(frozen=True)
class Haunting:
    name: str
    title: str
    known_as: str
    act: "Callable[[Network], tuple[bool, str]]"
    work: "tuple[Callable[[Network], str], ...]"
    task: str
    hint: str
    look: str
    defence: str  # said once it is held off


HAUNTINGS = {h.name: h for h in (
    Haunting("gateway", "The false gateway", "ARP spoofing, a man in the middle", _gateway, (STAFF1, STAFF2),
             "wraith pretends to be the router and reads a password on its way past. Make sw1 check who may claim which address.",
             "On sw1: ip dhcp snooping, ip dhcp snooping vlan 10, and ip dhcp snooping trust on g0/8 (towards r1). Then dhclient on "
             "pc1 and ipconfig /renew on pc2, so that sw1 sees who gets which address. Then ip arp inspection vlan 10, with ip arp "
             "inspection trust on g0/8.",
             "use pc1, then arp -a", "ARP believes everybody. Inspection compares each claim with the addresses that DHCP really gave out."),
    Haunting("host", "The generous stranger", "a rogue DHCP server", _host, (STAFF1, STAFF2),
             "wraith hands out addresses, with itself as the gateway. Let only r1 do that.",
             "On sw1: ip dhcp snooping, ip dhcp snooping vlan 10, then ip dhcp snooping trust on interface g0/8, where r1 is.",
             "use pc2, then ipconfig /all", "With DHCP snooping, answers may only come in where you trust them."),
    Haunting("hungry", "The hungry ghost", "DHCP starvation", _hungry, (STAFF1, STAFF2),
             "wraith takes every free address by pretending to be 24 computers. Allow one computer on its socket.",
             "On sw1, interface g0/3: switchport mode access, switchport port-security. One address is the default. A rate limit "
             "for DHCP snooping works too.",
             "use r1, enable, show ip dhcp binding", "Port security counts the computers behind a socket, and shuts it when there are too many."),
    Haunting("crown", "The false king", "taking over the spanning tree", _crown, (STAFF1, STAFF2),
             "wraith says it is the most important switch, and the others believe it. Shut any desk socket that talks like a switch.",
             "On sw1, interface g0/3: spanning-tree bpduguard enable",
             "use sw1, enable, show spanning-tree vlan 10", "BPDU guard belongs on every port where a switch has no business."),
    Haunting("knock", "Knocking on every door", "a port scan", _knock, (SITE, OUT),
             "phantom looks for open doors from the internet. Leave customers the website on port 80 and nothing else.",
             "On r1: ip access-list extended OUTSIDE, permit tcp any any established, permit tcp any host 192.0.2.5 eq 80. Then "
             "interface g0/2, ip access-group OUTSIDE in. Everything else is refused.",
             "use phantom, then curl http://192.0.2.5:8080/", "Allow what is needed and refuse the rest. \"established\" lets answers to your own people back in."),
    Haunting("mask", "The borrowed face", "IP address spoofing", _mask, (_back_door, SITE, OUT),
             "phantom writes a desk's address on its packets, and the back door opens. Refuse inside addresses that come from outside.",
             "On r1: ip access-list extended OUTSIDE, deny ip 10.0.0.0 0.255.255.255 any, permit ip any any. Then interface g0/2, "
             "ip access-group OUTSIDE in.",
             "use r1, enable, show ip interface brief", "A sender's address is only a claim. Your own addresses never arrive from the internet."),
    Haunting("sleeper", "The sleeper", "malware calling home", _sleeper, (STAFF1, OUT),
             "Something on pc2 calls phantom and hands over files. Cut that off, while pc1 keeps working.",
             "Either quarantine it: on sw2, interface g0/1, shutdown. Or on r1: ip access-list extended DESKS, deny ip any host "
             "198.51.100.66, permit ip any any, then interface g0/0, ip access-group DESKS in.",
             "use r1, enable, show ip nat translations", "Watch what leaves as well as what comes in, and take a sick computer off the network first."),
)}


class Ghosts(Shell):
    """The ``lab>`` prompt with one more command. ``hush`` keeps the ordinary work off the map."""

    def __init__(self, net: Network, hush: "Callable[[], ContextManager]" = contextlib.nullcontext) -> None:
        super().__init__(net)
        self.hush = hush
        self.held: "set[str]" = set()  # the attacks that failed at their latest try, without breaking anything

    def _run(self, word: str, args: "list[str]") -> str:
        if word != "haunt":
            out = super()._run(word, args)
            return out + "\n\nIn this lab only:\n  haunt [NAME]            let a red ghost loose, or see who there is" if out == HELP else out
        if not args:
            return "Red ghosts, let loose with haunt NAME:\n" + "\n".join(
                f"  {h.name:<10}{h.title}: {h.known_as}" + (" (held off)" if h.name in self.held else "")
                for h in HAUNTINGS.values())
        if args[0].lower() not in HAUNTINGS:
            return f"There is no ghost called {args[0]}. They are: {', '.join(HAUNTINGS)}."
        return self.haunt(HAUNTINGS[args[0].lower()])

    def haunt(self, ghost: Haunting) -> str:
        net, title = self.net, f"{ghost.title} ({ghost.known_as})"
        self.held.discard(ghost.name)
        for name in ("wraith",) if ghost.name in ("gateway", "host", "hungry", "crown") else ("phantom",):
            if name not in net:
                return f"{name} is gone, and there will be others. Press Restart to get it back."
            card = net[name]["eth0"]
            port = card.link.other(card) if card.link else None
            if port is None or not card.link.plugged or not net[name].powered or not port.admin_up or not port.device.powered:
                return (f"{name} is not connected, so it can do nothing. The next intruder finds another socket: connect it "
                        "again, and stop the attack itself.")
        with self.hush():
            _tidy(net)
        worked, story = ghost.act(net)
        for port in _shut(net):
            story += f"\n{port.device.name} {port.short} shut itself because of this ({port.err_reason})."
        if worked:
            return f"{title}\n{story}\n\nThe ghost got through. See for yourself: {ghost.look}."
        with self.hush():
            broken = [b for b in (check(net) for check in ghost.work) if b]
        if broken:
            return f"{title}\n{story}\n\nThe ghost was held off, but the defence is too strict: {' and '.join(broken)}."
        self.held.add(ghost.name)
        return f"{title}\n{story}\n\nThe ghost was held off, and everybody can still work. {ghost.defence}"


def is_foe(net: Network, lab: str, sender: str, raw: bytes) -> bool:
    """Whether a frame belongs to an intruder: sent by one, forged by one, or fallen into its hands."""
    foes = [net[n] for n in FOES.get(lab, ()) if n in net]
    if not foes:
        return False
    if sender in [f.name for f in foes]:
        return True
    try:
        frame = Ethernet.decode(raw)
    except SpectreError:
        return False
    cards = [i.mac for f in foes for i in f.interfaces.values()]
    if frame.src in cards or frame.src.packed[:2] == b"\x02\x66":
        return True
    if lab == "warehouse":  # what is on pc2 goes for the shared files of pc1, and banshee takes the gateway's own card
        worm = frame.ethertype == ETH_IPV4 and b"\x01\xbd" in raw[34:38] and bytes((10, 0, 10, 12)) in raw[26:34]
        return worm or cards and net["banshee"]["g0/0"].virtual.get(frame.dst) is not None
    if lab != "haunted" or frame.ethertype != ETH_IPV4:
        return False
    if UNLOCK in raw and sender in ("r1", "internet"):
        return True
    packet, homes = IPv4.decode(frame.payload), [i.ip for f in foes for i in f.interfaces.values()]
    return packet.src in homes or frame.dst in cards and packet.dst not in homes or str(packet.dst) == PHANTOM \
        and packet.proto == 6 and str(packet.src) != SERVER
