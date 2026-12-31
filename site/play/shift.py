"""The night shift: the network behind the game on the website.

The game (``shift.js``) keeps the clock, the score and the player. This file keeps the office, and it is the real
simulator: a ward is a configuration typed into a switch or router, staff open real pages, and an attack is acted out
with simulated frames. Nobody here decides who wins. The devices do, and this file only reports it.

``open_shift``, ``cast``, ``job``, ``attack`` and ``move`` answer with JSON: what happened, and which frames crossed the
cables. The first office is the haunted lab, in ``ghosts.py``, and the second one is in ``warehouse.py``. Nothing here touches a real network.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

import play  # first, because it listens in on every network that is made
import ghosts
import warehouse
from ghosts import OUT, SITE, STAFF1, STAFF2, _back_door, _renew, _tidy

from spectrenet import SpectreError

HAUNTINGS = {**ghosts.HAUNTINGS, **warehouse.HAUNTINGS}
SOCKETS = {"sw1": "g0/3", "sw2": "g0/3"}  # where wraith or banshee can plug itself in
UPLINK = {"sw1": "g0/8", "sw2": "g0/7"}  # towards r1
SHOWN = 70  # frames drawn for one thing that happens

OFFICE: dict[str, Any] = {}


@dataclass(frozen=True)
class Ward:
    name: str
    title: str
    known_as: str
    cost: int
    where: "tuple[str, ...]"
    text: str
    group: str = ""  # of one group, only one can stand on a device
    both: bool = False  # typed into every device it belongs on at once
    office: str = "haunted"


WARDS = {w.name: w for w in (
    Ward("ledger", "Trusted voice", "DHCP snooping", 1, ("sw1", "sw2"),
         "Only the router may hand out addresses. Offers from any other socket are thrown away.", "check"),
    Ward("seal", "Truth seal", "ARP inspection", 2, ("sw1", "sw2"),
         "Checks every \"that address is me\" against the addresses that were really given out. Includes Trusted voice.", "check"),
    Ward("count", "Head count", "Port security", 1, ("sw1", "sw2"),
         "One computer on the free socket. A second one shuts it."),
    Ward("crown", "Crown guard", "BPDU guard", 1, ("sw1", "sw2"),
         "Shuts the free socket as soon as it talks like a switch."),
    Ward("sick", "Sickbed", "Quarantine", 1, ("sw2",),
         "Takes pc2 off the network. Nothing on it can call out, and nobody can work on it."),
    Ward("door", "Front door", "An access list", 2, ("r1",),
         "From the internet, only the website on port 80 and answers to your own people.", "door"),
    Ward("masks", "No masks", "Anti-spoofing", 1, ("r1",),
         "Refuses packets from the internet that carry an inside address.", "door"),
    Ward("slam", "Slam the door", "Block everything", 1, ("r1",),
         "Nothing comes in from the internet. Not customers either, and no answers.", "door"),
    Ward("calls", "No calls out", "Egress filtering", 1, ("r1",),
         "Desks may not reach the address that phantom listens on."),
    Ward("storm", "Hush", "Storm control", 1, ("sw1", "sw2"),
         "Shuts the free socket when it shouts more than 50 times a second.", office="warehouse"),
    Ward("label", "Plain socket", "Access mode", 1, ("sw1", "sw2"),
         "The free socket is for a desk. Frames that bring a VLAN label of their own are thrown away.", "label", office="warehouse"),
    Ward("headcount", "Head count", "Port security", 2, ("sw1", "sw2"),
         "One network card on the free socket. A second one shuts it. Includes Plain socket.", "label", office="warehouse"),
    Ward("apart", "Kept apart", "Protected ports", 1, ("sw1",),
         "pc1 and pc2 reach the routers, but not each other.", office="warehouse"),
    Ward("bed", "Sickbed", "Quarantine", 1, ("sw1",),
         "Takes pc2 off the network. Nothing on it gets out, and nobody can work on it.", office="warehouse"),
    Ward("passive", "Private talk", "Passive interface", 1, ("r1", "r2"),
         "The routers talk about routes with each other, and no longer on the side of the desks. Goes up on both.",
         both=True, office="warehouse"),
)}
DOORS = {
    "door": "permit tcp any any established\npermit tcp any host 192.0.2.5 eq 80",
    "masks": "deny ip 10.0.0.0 0.255.255.255 any\npermit ip any any",
    "slam": "deny ip any any",
}
CLUES = {  # what a ghost sounds like while it gets ready, and the ward that is meant for it
    "host": ("Somebody else is offering addresses to pc2.", "ledger"),
    "crown": ("A desk socket talks like a switch, and says it is the most important one.", "crown"),
    "hungry": ("One socket asks for address after address, under another name each time.", "count"),
    "gateway": ("A voice on the wire: \"The gateway? That is me.\"", "seal"),
    "mask": ("A packet from the internet says it was sent by a desk.", "masks"),
    "knock": ("Somebody on the internet is trying every door of the server.", "door"),
    "sleeper": ("Something on pc2 wants to call an address on the internet.", "calls"),
    "scream": ("Somebody at a desk socket is clearing its throat, very loudly.", "storm"),
    "forge": ("A frame from a desk socket carries the label of the vault's VLAN.", "label"),
    "wander": ("Something on pc2 is looking around for the next computer.", "apart"),
    "usurp": ("A voice among the gateways: \"My rank is 250. I will take it from here.\"", "headcount"),
    "map": ("A new router introduces itself on the side of the desks, and has a map with it.", "passive"),
}
BY = {"mask": "phantom", "knock": "phantom", "sleeper": "pc2", "wander": "pc2", **{g: "banshee" for g in ("scream", "forge", "usurp", "map")}}
AT = {"mask": "r1", "knock": "r1", "sleeper": "sw2", "wander": "sw1", "map": "r1"}  # where it is stopped, if not at the free socket


@dataclass(frozen=True)
class Night:
    title: str
    text: str
    sparks: int  # how much the wards that stand may cost together
    wind: float  # seconds between the first sign of a ghost and its attack
    meet: "tuple[str, ...]"  # ghosts that are new tonight
    wards: "tuple[str, ...]"  # wards that are new tonight
    jobs: "tuple[str, ...]"
    visits: "tuple[tuple[float, str, str], ...]"  # when, who, and the switch wraith is plugged into ("" if that is no matter)
    names: bool = True  # whether the page says who it is, or only what it hears
    office: str = "haunted"


NIGHTS = (
    Night("The free socket", "Somebody left a wall socket free on sw1, and wraith found it.", 2, 21, ("host", "crown"),
          ("ledger", "crown"), ("staff1", "staff2"), ((4, "host", "sw1"), (30, "crown", "sw1"), (54, "host", "sw1"))),
    Night("Two floors", "There is a free socket on sw2 as well. A ward only guards the switch it was put on, so watch where "
          "wraith plugs in.", 3, 17, ("hungry", "gateway"), ("seal", "count"), ("staff1", "staff2"),
          ((4, "hungry", "sw1"), (25, "gateway", "sw1"), (48, "crown", "sw2"), (68, "gateway", "sw2"))),
    Night("The internet wakes", "phantom comes in through r1. Your customers do too, so mind what you shut.", 3, 15,
          ("mask", "knock"), ("door", "masks", "slam"), ("staff1", "staff2", "shop", "out", "shop"),
          ((4, "mask", ""), (24, "knock", ""), (44, "host", "sw2"), (61, "mask", ""), (68, "crown", "sw2"),
           (86, "knock", ""))),
    Night("Something on pc2", "Somebody opened the wrong attachment. This one is already inside.", 4, 13.5, ("sleeper",),
          ("calls", "sick"), ("staff1", "staff2", "shop", "out", "door"),
          ((4, "sleeper", ""), (21, "gateway", "sw1"), (39, "knock", ""), (46, "hungry", "sw1"), (62, "sleeper", ""),
           (70, "crown", "sw2"), (86, "mask", ""), (92, "host", "sw2"))),
    Night("The witching hour", "All seven, and nobody tells you their names any more. Listen to what they do.", 5, 13, (), (),
          ("staff1", "staff2", "shop", "out", "door"),
          ((4, "crown", "sw2"), (14, "mask", ""), (27, "gateway", "sw1"), (40, "sleeper", ""), (47, "hungry", "sw1"),
           (62, "knock", ""), (68, "host", "sw2"), (83, "gateway", "sw2"), (90, "sleeper", ""), (100, "crown", "sw1"),
           (108, "knock", "")), False),
    Night("The warehouse", "A new building, with two gateways and a vault. banshee brought a router of its own, and there is "
          "a free socket on both switches.", 2, 16, ("scream", "forge"), ("storm", "label"), ("desk1", "desk2", "desk3", "site"),
          ((4, "scream", "sw1"), (23, "forge", "sw1"), (42, "scream", "sw2"), (60, "forge", "sw2")), office="warehouse"),
    Night("One of our own", "pc2 has caught something, and banshee wants to be the boss.", 4, 14.5, ("wander", "usurp"),
          ("apart", "bed", "headcount"), ("desk1", "desk2", "desk3", "share", "web"),
          ((4, "wander", ""), (22, "usurp", "sw2"), (42, "scream", "sw2"), (58, "wander", ""), (64, "usurp", "sw1"),
           (84, "forge", "sw1")), office="warehouse"),
    Night("The false map", "The routers trust every router they meet. Once more, nobody tells you who it is.", 5, 13, ("map",),
          ("passive",), ("desk1", "desk2", "desk3", "share", "site", "web"),
          ((4, "map", "sw1"), (22, "forge", "sw2"), (37, "wander", ""), (42, "usurp", "sw2"), (60, "map", "sw1"),
           (68, "scream", "sw1"), (84, "usurp", "sw1"), (90, "wander", ""), (102, "forge", "sw2")), False, "warehouse"),
)
JOBS = {
    "staff1": ("pc1", "open the staff pages", STAFF1),
    "staff2": ("pc2", "open the staff pages", STAFF2),
    "shop": ("customer", "open your website", SITE),
    "out": ("pc1", "reach the internet", OUT),
    "door": ("pc1", "open the back door", _back_door),
    "desk1": ("pc1", "open the orders", warehouse.DESKS1),
    "desk2": ("pc2", "open the orders", warehouse.DESKS2),
    "desk3": ("pc3", "open the orders", warehouse.DESKS3),
    "share": ("pc3", "fetch a file from pc1", warehouse.SHARE),
    "site": ("customer", "open your website", warehouse.SHOP),
    "web": ("pc3", "reach the internet", warehouse.OUT),
}


def _orders(device: str, before: "set[str]", after: "set[str]") -> str:
    """What to type into a device to get from one set of wards to another."""
    lines: "list[str]" = []

    def block(*text: str) -> None:
        lines.extend(text)

    if device in SOCKETS:
        port, up = SOCKETS[device], UPLINK[device]
        snooping, snooped = after & {"ledger", "seal"}, before & {"ledger", "seal"}
        if "seal" in before - after:
            block("no ip arp inspection vlan 10")
        if snooping and not snooped:
            block("ip dhcp snooping", "ip dhcp snooping vlan 10", "no ip dhcp snooping information option",
                  f"interface {up}", " ip dhcp snooping trust", " ip arp inspection trust")
        elif snooped and not snooping:
            block("no ip dhcp snooping")
        for ward, on, off in (("count", " switchport port-security", " no switchport port-security"),
                              ("crown", " spanning-tree bpduguard enable", " no spanning-tree bpduguard")):
            if (ward in after) != (ward in before):
                block(f"interface {port}", *([" switchport mode access"] if ward == "count" and ward in after else []),
                      on if ward in after else off)
        if ("sick" in after) != ("sick" in before):
            block("interface g0/1", " shutdown" if "sick" in after else " no shutdown")
    else:
        old, new = before & set(DOORS), after & set(DOORS)
        if old != new:
            if old:
                block("interface g0/2", " no ip access-group OUTSIDE in", "no ip access-list extended OUTSIDE")
            for ward in new:
                block("ip access-list extended OUTSIDE", *(f" {rule}" for rule in DOORS[ward].splitlines()),
                      "interface g0/2", " ip access-group OUTSIDE in")
        if ("calls" in after) != ("calls" in before):
            block(*(("ip access-list extended DESKS", " deny ip any host 198.51.100.66", " permit ip any any",
                     "interface g0/0", " ip access-group DESKS in") if "calls" in after else
                    ("interface g0/0", " no ip access-group DESKS in", "no ip access-list extended DESKS")))
    return "\n".join(lines)


def _answer(**more: Any) -> str:
    """The frames since the last answer, thinned out until they can be watched, and the network as it is now."""
    tap = play.NET["tap"]
    frames = [f for f in play.frames_json(tap) if f[6] or f[3] not in ("STP", "CDP", "LLDP", "NDP", "OSPF", "HSRP")]
    net = play.picture(OFFICE["net"], OFFICE["name"])
    tap.clear()
    return json.dumps({**more, "frames": frames[:SHOWN], "net": net, "wards": {d: sorted(w) for d, w in OFFICE["wards"].items()},
                       "socket": OFFICE["socket"]}, default=str)


def about() -> str:
    """What the page has to know before it starts."""
    return json.dumps({
        "wards": [vars(w) for w in WARDS.values()],
        "ghosts": {h.name: {"title": h.title, "known_as": h.known_as, "defence": h.defence, "clue": CLUES[h.name][0],
                            "ward": CLUES[h.name][1], "by": BY.get(h.name, "wraith"), "at": AT.get(h.name, ""),
                            "office": "warehouse" if h.name in warehouse.HAUNTINGS else "haunted"}
                   for h in HAUNTINGS.values()},
        "nights": [vars(n) for n in NIGHTS],
        "jobs": {name: {"who": who, "what": what} for name, (who, what, _) in JOBS.items()}})


def open_shift(socket: str = "sw1", office: str = "haunted") -> str:
    """A fresh office, a minute after it was switched on."""
    net = warehouse.warehouse() if office == "warehouse" else ghosts.haunted()
    net.converge()
    play.NET.update(net=net, lab=office, tap=play.TAPS[net], shell=None)
    OFFICE.update(net=net, name=office, socket="sw1", wards={d: set() for d in ("sw1", "sw2", "r1", "r2") if d in net})
    if socket != "sw1":
        _plug(socket)
    play.NET["tap"].clear()
    return _answer()


def _intruder() -> str:
    return "banshee" if OFFICE["name"] == "warehouse" else "wraith"


def _clean() -> None:
    (warehouse.settle if OFFICE["name"] == "warehouse" else _tidy)(OFFICE["net"])


def _plug(switch: str) -> None:
    net = OFFICE["net"]
    net.disconnect(net.link(_intruder(), OFFICE["socket"]))
    net.connect(_intruder(), f"{switch}:{SOCKETS[switch]}")
    OFFICE["socket"] = switch
    net.run(3)


def move(switch: str) -> str:
    """The intruder pulls its cable out and finds the free socket on another switch."""
    if switch != OFFICE["socket"]:
        with play.NET["tap"].hush():
            _clean()
            _plug(switch)
    return _answer()


def cast(device: str, name: str) -> str:
    """Put a ward up, or take it down again. Of one group, a new one takes the place of the old one."""
    net, ward, wards = OFFICE["net"], WARDS[name], OFFICE["wards"]
    if device not in ward.where or ward.office != OFFICE["name"]:
        raise ValueError(f"{name} does nothing on {device}")
    on, typed = name not in wards[device], ""
    for where in ward.where if ward.both else (device,):
        mine = wards[where]
        after = mine | {name} if on else mine - {name}
        if on and ward.group:
            after = {w for w in after if w == name or WARDS[w].group != ward.group}
        with play.NET["tap"].hush():
            typed = _type(net, where, mine, after)
        wards[where] = after
    return _answer(typed=typed, on=on)


def _type(net: Any, device: str, mine: "set[str]", after: "set[str]") -> str:
    if OFFICE["name"] == "warehouse":
        orders = warehouse.orders(device, mine, after)
        net[device].configure(orders)
        net.run(12 if "passive" in mine ^ after else 1)
        return orders
    orders = _orders(device, mine, after)
    net[device].configure(orders)
    net.run(1)
    if "seal" in after and "seal" not in mine:
        # sw1 and sw2 have to see who is given which address before they can check it
        for who in ("pc1", "pc2"):
            if net[who]["eth0"].is_up:
                _renew(net, who)
        net[device].configure("ip arp inspection vlan 10")
        orders += "\nip arp inspection vlan 10"
    if "sick" in mine - after:
        net.run(2)
        _renew(net, "pc2")
    return orders


def job(name: str) -> str:
    """Somebody does some work. Answers with "" when it went well, or with what went wrong."""
    who, _, act = JOBS[name]
    net = OFFICE["net"]
    try:
        wrong = act(net) if net[who]["eth0"].ip and net[who]["eth0"].is_up else f"{who} is off the network"
    except SpectreError as exc:
        wrong = f"{who}: {exc}"
    return _answer(wrong=wrong)


def attack(name: str) -> str:
    """Let a ghost loose, and see what the network makes of it."""
    net = OFFICE["net"]
    with play.NET["tap"].hush():
        _clean()
    worked, story = HAUNTINGS[name].act(net)
    if name == "hungry" and not net["pc2"]["eth0"].is_up:  # nobody is there to notice, so look at the socket instead
        worked = not any(p.err_disabled for p in net[OFFICE["socket"]].ports)
        story = "wraith asked for address after address, each time as a different computer, and " + (
            "took every one there was." if worked else "its socket shut.")
    shut = [f"{p.device.name} {p.short}" for d in ("sw1", "sw2") for p in net[d].ports if p.err_disabled]
    answer = _answer(worked=worked, story=story, shut=shut)
    if worked:  # somebody cleans up behind it, so that the work can go on
        with play.NET["tap"].hush():
            _clean()
            if name == "crown":
                net.run(40)  # until the switches have forgotten the false king and chosen again
        play.NET["tap"].clear()
    return answer
