"""Cold wire: a small hotel in which a red ghost has broken one thing, and the detective who finds it.

The game (``coldwire.js``) keeps the candles and the drawing. This file breaks something in a real simulated network,
passes on what its devices answer when they are asked, and carries out repairs. A case is closed when everybody's work
goes well again, which the network finds out for itself.
"""
from __future__ import annotations

import json
import random
from dataclasses import dataclass
from typing import Any, Callable

import play  # first, because it listens in on every network that is made

from spectrenet import PC, Layer3Switch, Network, Router, SpectreError, Switch
from spectrenet.addresses import to_ip
from spectrenet.tools import Ping

STAFF, NEWS, SERVER, WEB = "staff.hotel.lab", "www.news.lab", "192.0.2.5", "198.51.100.10"
HOMES = {"pc1": ("10.0.10.11", "10.0.10.1"), "pc2": ("10.0.10.12", "10.0.10.1"),
         "pc3": ("10.0.20.11", "10.0.20.1"), "pc4": ("10.0.20.12", "10.0.20.1")}
CABLES = (("pc1", "sw1:g0/1"), ("pc2", "sw1:g0/2"), ("pc3", "sw2:g0/1"), ("pc4", "sw2:g0/2"), ("sw1:g0/7", "core:g0/1"),
          ("sw2:g0/7", "core:g0/2"), ("core:g0/8", "r1:g0/0"), ("r1:g0/1", "server"), ("r1:g0/2", "web"))
GUESTS = "<h1>Staff only: tonight's guests</h1>\n"
SHOWN = 90
HOTEL: dict[str, Any] = {}

# What puts each part back the way it should be: (device, repair) -> configuration
SOCKETS = {
    "sw1": "interface range g0/1 - 2\n switchport access vlan 10\ninterface g0/7\n switchport trunk allowed vlan 10,20",
    "sw2": "interface range g0/1 - 2\n switchport access vlan 20\ninterface g0/7\n switchport trunk allowed vlan 10,20",
    "core": "interface range g0/1 - 2\n switchport trunk allowed vlan 10,20",
}
OPEN = {"sw1": "interface range g0/1 - 7\n no shutdown", "sw2": "interface range g0/1 - 7\n no shutdown",
        "core": "interface range g0/1 - 2\n no shutdown\ninterface g0/8\n no shutdown",
        "r1": "interface range g0/0 - 2\n no shutdown"}
ROUTES = {"core": "ip route 0.0.0.0 0.0.0.0 10.0.0.2",
          "r1": "ip route 10.0.10.0 255.255.255.0 10.0.0.1\nip route 10.0.20.0 255.255.255.0 10.0.0.1"}


def hotel(seed: int = 0) -> Network:
    """A small hotel: two floors with a VLAN each, one switch that routes between them, and one way out."""
    net = Network(seed)
    for name, (ip, gateway) in HOMES.items():
        net.add(PC(name, f"{ip}/24", gateway, SERVER, ipv6=False))
    sw1, sw2, core = net.add(Switch("sw1", 8)), net.add(Switch("sw2", 8)), net.add(Layer3Switch("core", 8))
    r1 = net.add(Router("r1", {"g0/0": "10.0.0.2/30", "g0/1": "192.0.2.1/24", "g0/2": "198.51.100.1/24"}))
    server = net.add(PC("server", f"{SERVER}/24", "192.0.2.1", SERVER, ipv6=False))
    web = net.add(PC("web", f"{WEB}/24", "198.51.100.1", ipv6=False))
    for switch, ports in ((sw1, "g0/7"), (sw2, "g0/7"), (core, "g0/1 - 2")):
        switch.configure(f"spanning-tree mode rapid-pvst\nvlan 10\n name FIRST\nvlan 20\n name SECOND\ninterface range {ports}\n"
                         f" switchport mode trunk\n{SOCKETS[switch.name]}")
    for switch in (sw1, sw2):
        switch.configure("interface range g0/1 - 2\n switchport mode access\n spanning-tree portfast")
    core.configure("interface vlan 10\n ip address 10.0.10.1 255.255.255.0\ninterface vlan 20\n ip address 10.0.20.1 255.255.255.0\n"
                   "interface g0/8\n no switchport\n ip address 10.0.0.1 255.255.255.252\n" + ROUTES["core"])
    r1.configure(ROUTES["r1"])
    server.serve_dns({STAFF: SERVER, NEWS: WEB})
    server.website = server.serve_http({"/": GUESTS})  # type: ignore[attr-defined]
    web.serve_http({"/": "<h1>News: nothing happened</h1>\n"})
    for a, b in CABLES:
        net.connect(a, b)
    return net


# --- what can be broken ----------------------------------------------------------------------------
@dataclass(frozen=True)
class Fault:
    name: str
    level: int  # 1 is plain to see, 3 is well hidden
    device: str  # where the repair belongs; a cable is written a|b
    repair: str
    act: "Callable[[Network], object]"
    truth: str  # told once the case is closed


def _short(end: str) -> str:
    return end.partition(":")[0]


def _faults() -> "dict[str, Fault]":
    out: "list[Fault]" = []

    def add(name: str, level: int, device: str, repair: str, act: "Callable[[Network], object]", truth: str) -> None:
        out.append(Fault(name, level, device, repair, act, truth))

    def config(device: str, text: str) -> "Callable[[Network], object]":
        return lambda net: net[device].configure(text)

    for a, b in ((_short(a), _short(b)) for a, b in CABLES):
        add(f"cut-{a}-{b}", 1, f"{a}|{b}", "cable", lambda net, a=a, b=b: net.faults.unplug(a, b),
            f"The cable between {a} and {b} was bitten through. Its lights were out at both ends.")
        add(f"worn-{a}-{b}", 2, f"{a}|{b}", "cable", lambda net, a=a, b=b: net.faults.loss(a, b, 0.55),
            f"The cable between {a} and {b} was worn. Its lights were on, but it lost half of what it carried.")
    for name, (ip, gateway) in HOMES.items():
        far = gateway[:-1] + "254"
        add(f"gateway-{name}", 2, name, "gateway", lambda net, n=name, far=far: net[n].set_gateway(far),
            f"{name} had {far} as its gateway, where nobody lives. It could talk to its neighbours, and to nobody else.")
        add(f"names-{name}", 2, name, "names", lambda net, n=name: net[n].set_dns("192.0.2.53"),
            f"{name} asked 192.0.2.53 for names, and nobody answers there. Addresses worked all the time, only names did not.")
        floor = 20 if gateway == "10.0.10.1" else 10
        switch, port = ("sw1" if floor == 20 else "sw2"), 1 if name in ("pc1", "pc3") else 2
        add(f"floor-{name}", 2, switch, "vlans", config(switch, f"interface g0/{port}\n switchport access vlan {floor}"),
            f"The socket of {name} on {switch} was in VLAN {floor}, the other floor. The cable was fine, but its gateway is not there.")
        add(f"shut-{name}", 1, switch, "sockets", config(switch, f"interface g0/{port}\n shutdown"),
            f"The socket of {name} on {switch} had been shut by hand.")
    for name, twin in (("pc1", "pc2"), ("pc4", "pc3")):
        add(f"twin-{name}", 3, name, "address", lambda net, n=name, t=twin: net[n].set_ip("eth0", HOMES[t][0] + "/24"),
            f"{name} used the address of {twin}. Answers for one ended up at the other, depending on who spoke last.")
    for floor, vlan in (("sw1", 10), ("sw2", 20)):
        port = 1 if vlan == 10 else 2
        add(f"trunk-{floor}", 3, "core", "vlans", config("core", f"interface g0/{port}\n switchport trunk allowed vlan {30 - vlan}"),
            f"core no longer let VLAN {vlan} onto the cable to {floor}. The lights were on, and still a whole floor was cut off.")
        add(f"back-{floor}", 3, "r1", "routes", lambda net, v=vlan: net["r1"].remove_route(f"10.0.{v}.0/24"),
            f"r1 had forgotten the way back to 10.0.{vlan}.0. Questions arrived, and the answers got lost.")
        add(f"rule-{floor}", 3, "r1", "rules", config("r1", "ip access-list extended GHOST\n deny tcp 10.0." + str(vlan)
            + ".0 0.0.0.255 any eq 80\n permit ip any any\ninterface g0/0\n ip access-group GHOST in"),
            f"An access list on r1 refused web pages for 10.0.{vlan}.0, and nothing else. That is why ping told you all was well.")
    add("way-out", 2, "core", "routes", lambda net: net["core"].remove_route("0.0.0.0/0"),
        "core had lost its default route. It knew both floors, and nothing beyond them.")
    add("uplink", 1, "core", "sockets", config("core", "interface g0/8\n shutdown"), "Somebody had shut the socket of core that leads to r1.")
    add("record", 2, "server", "records", lambda net: net["server"].dns_server.records.clear() or
        net["server"].dns_server.add(STAFF, "192.0.2.55") or net["server"].dns_server.add(NEWS, WEB),
        f"The server gave out 192.0.2.55 for {STAFF}, one digit too many. The page was there all along, at 192.0.2.5.")
    add("asleep", 2, "server", "web", lambda net: net["server"].website.close(),
        "The web server on server had stopped. The computer answered ping, and nobody opened the door on port 80.")
    return {f.name: f for f in out}


FAULTS = _faults()


@dataclass(frozen=True)
class Case:
    title: str
    fault: str
    candles: int
    dark: bool = False  # only frames next to the lantern can be seen


CASES = (
    Case("The silent desk", "cut-pc1-sw1", 9),
    Case("The wrong floor", "floor-pc2", 9),
    Case("Half of everything", "worn-sw2-core", 9),
    Case("Nobody lives here", "gateway-pc3", 8),
    Case("One digit too many", "record", 8),
    Case("Asked, never answered", "back-sw2", 8),
    Case("The locked door", "rule-sw1", 8, True),
    Case("Two of a kind", "twin-pc4", 8, True),
    Case("Lights on, nobody home", "trunk-sw1", 7, True),
    Case("The sleeper", "asleep", 7, True),
)
REPAIRS = {
    "cable": ("Replace the cable", "A new cable, end to end."),
    "address": ("Set its address again", "The address that is in the hotel's books."),
    "gateway": ("Set its gateway again", "The way out of its own floor."),
    "names": ("Set its name server again", "Where it asks for names."),
    "vlans": ("Sort the VLANs", "Every socket back on its own floor, and both floors on the cables between switches."),
    "sockets": ("Open the shut sockets", "no shutdown, on every one in use."),
    "routes": ("Write the routes again", "Every way out and back, as in the books."),
    "rules": ("Tear up the access lists", "Nobody in the hotel ordered any."),
    "records": ("Correct the name records", "Which name belongs to which address."),
    "web": ("Wake the web server", "Start it again on port 80."),
}
PARTS = {**{n: ("address", "gateway", "names") for n in HOMES}, "sw1": ("vlans", "sockets"), "sw2": ("vlans", "sockets"),
         "core": ("vlans", "sockets", "routes"), "r1": ("sockets", "routes", "rules"), "server": ("records", "web"), "web": ()}
LOOKS: "dict[str, tuple[tuple[str, str, str], ...]]" = {
    "pc": (("Ping", "ping -c 5 {}", "place"), ("Trace the way", "traceroute -n {}", "place"), ("Open a page", "curl http://{}/", "page"),
           ("Look up a name", "nslookup {}", "page"), ("Read its settings", "ipconfig /all", "")),
    "switch": (("Look at its lights", "show interfaces status", ""), ("Read its VLANs", "show interfaces trunk", ""),
               ("Whom has it seen?", "show mac address-table", "")),
    "core": (("Look at its lights", "show interfaces status", ""), ("Read its VLANs", "show interfaces trunk", ""),
             ("Read its routes", "show ip route", "")),
    "router": (("Look at its lights", "show ip interface brief", ""), ("Read its routes", "show ip route", ""),
               ("Read its rules", "show access-lists", "")),
}
KIND = {"sw1": "switch", "sw2": "switch", "core": "core", "r1": "router"}
TARGETS = {**{n: ip for n, (ip, _) in HOMES.items()}, "server": SERVER, "web": WEB, "core": "10.0.0.1", "r1": "10.0.0.2"}


# --- what people want to do --------------------------------------------------------------------------
def _page(net: Network, who: str, name: str) -> bool:
    try:
        return net[who].http_get(f"http://{name}/")[0] == 200
    except SpectreError:
        return False


def _pings(net: Network) -> "dict[str, int]":
    """How many of 24 pings come back to everybody, while all of them talk at once."""
    got: "dict[str, int]" = {}
    for tries in (3, 12):  # a few first, because routers drop what they have no ARP entry for yet
        got = dict.fromkeys(HOMES, 0)
        for who in HOMES:
            def count(result: Any, who: str = who) -> None:
                got[who] += result.received
            for ip in (SERVER, WEB):
                Ping(net[who], to_ip(ip), count=tries, timeout=1, interval=0.2, on_done=count)
        net.run(5)
    return got


def complaints(net: Network) -> "list[tuple[str, str]]":
    """Everything that does not work, as people would put it."""
    out, pings = [], _pings(net)
    for who in HOMES:
        if 0 < pings[who] < 24 and pings[who] != 12:
            out.append((who, "Everything is slow, and half of it never arrives."))
            continue
        pages = [name for name in (STAFF, NEWS) if not _page(net, who, name)]
        if pages:
            out.append((who, f"{pages[0]} won't open." if len(pages) == 1 else "I can't open any page at all."))
        elif pings[who] < 24:
            out.append((who, "It works, and then it doesn't. My connection comes and goes."))
    return out


def _answer(**more: Any) -> str:
    tap = play.NET["tap"]
    frames = [f for f in play.frames_json(tap) if f[3] not in ("STP", "CDP", "LLDP")]
    tap.clear()
    net = play.picture(HOTEL["net"], "hotel")
    for link in net["links"]:  # the map is the hotel's plan. What became of a cable is for the detective to find out
        link["state"], link["ports"] = "", ""
    for node in net["nodes"]:
        node["ip"] = TARGETS.get(node["id"], "")
    return json.dumps({**more, "frames": frames[:SHOWN], "net": net}, default=str)


def about() -> str:
    return json.dumps({
        "cases": [{"title": c.title, "candles": c.candles, "dark": c.dark} for c in CASES],
        "repairs": {k: {"title": t, "text": s} for k, (t, s) in REPAIRS.items()}, "parts": PARTS,
        "looks": {name: LOOKS[KIND.get(name, "pc")] for name in PARTS}, "places": TARGETS, "pages": [STAFF, NEWS]})


def open_case(number: int, seed: int = 0) -> str:
    """Break something. Numbers past the last case give one at random."""
    dice = random.Random(seed)
    if number < len(CASES):
        case = CASES[number]
    else:
        case = Case("Another night", dice.choice([f.name for f in FAULTS.values() if f.level > 1]), 7, True)
    net = hotel(seed)
    net.converge()
    fault = FAULTS[case.fault]
    fault.act(net)
    net.run(400)  # long enough for ARP tables to forget how it was
    play.NET.update(net=net, lab="hotel", tap=play.TAPS[net], shell=None)
    HOTEL.update(net=net, fault=fault)
    with play.NET["tap"].hush():
        unhappy = complaints(net)
    who, what = unhappy[0] if number < len(CASES) else dice.choice(unhappy)
    play.NET["tap"].clear()
    return _answer(title=case.title, candles=case.candles, dark=case.dark, who=who, what=what)


def look(device: str, command: str) -> str:
    """Ask a device something, at its own command line."""
    net = HOTEL["net"]
    terminal = net[device].terminal()
    if device in KIND:
        terminal.execute("enable")
    prompt = terminal.prompt
    return _answer(line=f"{prompt}{'' if prompt.endswith(' ') or device in KIND else ' '}{command}", out=terminal.execute(command))


def repair(place: str, what: str) -> str:
    """Put one thing back as it should be, and see whether everybody is happy."""
    net, tap = HOTEL["net"], play.NET["tap"]
    if what not in (("cable",) if "|" in place else PARTS[place]):
        raise ValueError(f"{what} does not belong to {place}")
    typed = ""
    with tap.hush():
        if what == "cable":
            a, b = place.split("|")
            net.faults.plug(a, b)
            net.faults.loss(a, b, 0.0)
        elif what == "address":
            ip, gateway = HOMES[place]
            net[place].set_ip("eth0", f"{ip}/24")
            net[place].set_gateway(gateway)
        elif what == "gateway":
            net[place].set_gateway(HOMES[place][1])
        elif what == "names":
            net[place].set_dns(SERVER)
        elif what == "records":
            records = net[place].dns_server
            records.records.clear()
            records.add(STAFF, SERVER)
            records.add(NEWS, WEB)
        elif what == "web":
            net[place].website.close()
            net[place].website = net[place].serve_http({"/": GUESTS})
        else:
            typed = {"vlans": SOCKETS, "sockets": OPEN, "routes": ROUTES,
                     "rules": {"r1": "interface g0/0\n no ip access-group GHOST in\nno ip access-list extended GHOST"}}[what][place]
            net[place].configure(typed)
        net.run(400)
        left = complaints(net)
    fault = HOTEL["fault"]
    if not left:
        for who in ("pc1", "pc3"):
            _page(net, who, STAFF)
    return _answer(solved=not left, typed=typed, truth="" if left else fault.truth, where=fault.device if not left else "")


def give_up() -> str:
    """Where it was."""
    fault = HOTEL["fault"]
    return _answer(truth=fault.truth, where=fault.device, title=REPAIRS[fault.repair][0])
