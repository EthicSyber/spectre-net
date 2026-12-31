"""The night shift: the network behind the game on the website.

The game (``shift.js``) keeps the clock, the score and the player. This file keeps the office, and it is the real
simulator: a ward is a configuration typed into a switch or router, staff open real pages, and an attack is acted out
with simulated frames. Nobody here decides who wins. The devices do, and this file only reports it.

``open_shift``, ``cast``, ``job``, ``attack`` and ``move`` answer with JSON: what happened, and which frames crossed the
cables. The attacks are those of the haunted lab, in ``ghosts.py``. Nothing here touches a real network.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

import play  # first, because it listens in on every network that is made
from ghosts import HAUNTINGS, OUT, SITE, STAFF1, STAFF2, _back_door, _renew, _tidy, haunted

from spectrenet import SpectreError

SOCKETS = {"sw1": "g0/3", "sw2": "g0/3"}  # where wraith can plug itself in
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


WARDS = {w.name: w for w in (
    Ward("ledger", "Trusted voice", "DHCP snooping", 1, ("sw1", "sw2"),
         "Only the router may hand out addresses. Offers from any other socket are thrown away."),
    Ward("seal", "Truth seal", "ARP inspection", 2, ("sw1", "sw2"),
         "Checks every \"that address is me\" against the addresses that were really given out. Includes Trusted voice."),
    Ward("count", "Head count", "Port security", 1, ("sw1", "sw2"),
         "One computer on the free socket. A second one shuts it."),
    Ward("crown", "Crown guard", "BPDU guard", 1, ("sw1", "sw2"),
         "Shuts the free socket as soon as it talks like a switch."),
    Ward("sick", "Sickbed", "Quarantine", 1, ("sw2",),
         "Takes pc2 off the network. Nothing on it can call out, and nobody can work on it."),
    Ward("door", "Front door", "An access list", 2, ("r1",),
         "From the internet, only the website on port 80 and answers to your own people."),
    Ward("masks", "No masks", "Anti-spoofing", 1, ("r1",),
         "Refuses packets from the internet that carry an inside address."),
    Ward("slam", "Slam the door", "Block everything", 1, ("r1",),
         "Nothing comes in from the internet. Not customers either, and no answers."),
    Ward("calls", "No calls out", "Egress filtering", 1, ("r1",),
         "Desks may not reach the address that phantom listens on."),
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
}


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
)
JOBS = {
    "staff1": ("pc1", "open the staff pages", STAFF1),
    "staff2": ("pc2", "open the staff pages", STAFF2),
    "shop": ("customer", "open your website", SITE),
    "out": ("pc1", "reach the internet", OUT),
    "door": ("pc1", "open the back door", _back_door),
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
    frames = [f for f in play.frames_json(tap) if f[6] or f[3] not in ("STP", "CDP", "LLDP", "NDP")]
    if len(frames) > SHOWN:
        frames = frames[:SHOWN]
    net = play.picture(OFFICE["net"], "haunted")
    tap.clear()
    return json.dumps({**more, "frames": frames, "net": net, "wards": {d: sorted(w) for d, w in OFFICE["wards"].items()},
                       "socket": OFFICE["socket"]}, default=str)


def about() -> str:
    """What the page has to know before it starts."""
    return json.dumps({
        "wards": [vars(w) for w in WARDS.values()],
        "ghosts": {h.name: {"title": h.title, "known_as": h.known_as, "defence": h.defence, "clue": CLUES[h.name][0],
                            "ward": CLUES[h.name][1]} for h in HAUNTINGS.values()},
        "nights": [vars(n) for n in NIGHTS],
        "jobs": {name: {"who": who, "what": what} for name, (who, what, _) in JOBS.items()}})


def open_shift(socket: str = "sw1") -> str:
    """A fresh office, a minute after it was switched on."""
    net = haunted()
    net.converge()
    play.NET.update(net=net, lab="haunted", tap=play.TAPS[net], shell=None)
    OFFICE.update(net=net, socket="sw1", wards={"sw1": set(), "sw2": set(), "r1": set()})
    if socket != "sw1":
        _plug(socket)
    play.NET["tap"].clear()
    return _answer()


def _plug(switch: str) -> None:
    net = OFFICE["net"]
    net.disconnect(net.link("wraith", OFFICE["socket"]))
    net.connect("wraith", f"{switch}:{SOCKETS[switch]}")
    OFFICE["socket"] = switch
    net.run(3)


def move(switch: str) -> str:
    """wraith pulls its cable out and finds the free socket on another switch."""
    if switch != OFFICE["socket"]:
        with play.NET["tap"].hush():
            _tidy(OFFICE["net"])
            _plug(switch)
    return _answer()


def cast(device: str, ward: str) -> str:
    """Put a ward up, or take it down again. The router's front door can only be guarded one way at a time."""
    net, mine = OFFICE["net"], OFFICE["wards"][device]
    if device not in WARDS[ward].where:
        raise ValueError(f"{ward} does nothing on {device}")
    after = mine - {ward} if ward in mine else mine | {ward}
    if ward in DOORS and ward in after:
        after -= set(DOORS) - {ward}
    if ward in ("ledger", "seal") and ward in after:  # the seal does all that the ledger does
        after -= {"ledger", "seal"} - {ward}
    orders = _orders(device, mine, after)
    with play.NET["tap"].hush():
        net[device].configure(orders)
        net.run(1)
        if "seal" in after and "seal" not in mine:
            # sw1 and sw2 have to see who is given which address before they can check it
            for who in ("pc1", "pc2"):
                if net[who]["eth0"].is_up:
                    _renew(net, who)
            net[device].configure("ip arp inspection vlan 10")
            orders += "\nip arp inspection vlan 10"
        if ward == "sick" and ward not in after:
            net.run(2)
            _renew(net, "pc2")
    OFFICE["wards"][device] = after
    return _answer(typed=orders, on=ward in after)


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
        _tidy(net)
    worked, story = HAUNTINGS[name].act(net)
    if name == "hungry" and not net["pc2"]["eth0"].is_up:  # nobody is there to notice, so look at the socket instead
        worked = not any(p.err_disabled for p in net[OFFICE["socket"]].ports)
        story = "wraith asked for address after address, each time as a different computer, and " + (
            "took every one there was." if worked else "its socket shut.")
    shut = [f"{p.device.name} {p.short}" for d in ("sw1", "sw2") for p in net[d].ports if p.err_disabled]
    answer = _answer(worked=worked, story=story, shut=shut)
    if worked:  # somebody cleans up behind it, so that the work can go on
        with play.NET["tap"].hush():
            _tidy(net)
            if name == "crown":
                net.run(40)  # until the switches have forgotten the false king and chosen again
        play.NET["tap"].clear()
    return answer
