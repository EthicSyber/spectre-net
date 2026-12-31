"""Storm season: villages by the sea, a lighthouse, and the cables between them that a storm keeps cutting.

The game (``stormy.js``) keeps the coins and the drawing. Here the villages are real simulated switches with rapid spanning
tree, every house is a computer, and the lighthouse is a web server. Cut a cable, and the switches have to find another
way by themselves. A house has light when its page arrives.
"""
from __future__ import annotations

import json
import math
import random
from typing import Any

import play  # first, because it listens in on every network that is made

from spectrenet import PC, Network, SpectreError, Switch

# name: (x, y, the storm before which it joins, where its house stands next to it)
VILLAGES: "dict[str, tuple[float, float, int, tuple[float, float]]]" = {
    "light": (50, 46, 1, (0, 0)),
    "mill": (28, 24, 1, (-9, -10)),
    "harbour": (72, 26, 1, (9, -11)),
    "farm": (30, 70, 1, (-10, 9)),
    "church": (74, 70, 2, (10, 9)),
    "inn": (50, 88, 3, (10, 6)),
    "bridge": (50, 12, 4, (10, -7)),
    "school": (10, 48, 5, (-7, -14)),
    "tower": (91, 48, 6, (6, -14)),
}
LAMP = "10.0.0.1"
SOCKETS = 5  # cables a village can hold, its own house not counted
STORMS = 8
SHOWN = 80
SEA: dict[str, Any] = {}


def price(a: str, b: str) -> int:
    """Coins for a new cable, by its length."""
    (ax, ay, *_), (bx, by, *_) = VILLAGES[a], VILLAGES[b]
    return max(2, round(math.hypot((ax - bx) * 1.5, ay - by) / 9))


def _key(a: str, b: str) -> str:
    return "|".join(sorted((a, b)))


def _answer(**more: Any) -> str:
    net, tap = SEA["net"], play.NET["tap"]
    frames = [f for f in play.frames_json(tap) if f[3] in ("HTTP", "ICMP", "ARP") and "length 0" not in f[4]][:SHOWN]
    tap.clear()
    spots = {}
    for name in SEA["here"]:
        x, y, _, (dx, dy) = VILLAGES[name]
        spots[name] = (x, y)
        spots[f"house-{name}"] = (x + dx, y + dy)
    play.PLACES["sea"] = spots
    picture = play.picture(net, "sea")
    for node in picture["nodes"]:
        node["kind"] = "home" if node["id"].startswith("house-") else "tower" if node["id"] == "light" else "switch"
        node["house"], node["ip"] = node["id"].startswith("house-"), ""
    states = {_key(link["a"], link["b"]): link["state"] for link in picture["links"]}
    cables = [{"key": k, "a": k.split("|")[0], "b": k.split("|")[1], "cost": price(*k.split("|")), "cut": c["cut"], "new": c["new"],
               "resting": states.get(k) == "blocked"} for k, c in SEA["cables"].items()]
    return json.dumps({**more, "frames": frames, "net": picture, "cables": cables, "storm": SEA["storm"], "path": SEA["path"]}, default=str)


def about() -> str:
    names = list(VILLAGES)
    return json.dumps({"storms": STORMS, "sockets": SOCKETS,
                       "prices": {_key(a, b): price(a, b) for a in names for b in names if a < b}})


def _settle(village: str) -> None:
    net, number = SEA["net"], len(SEA["here"])
    switch = net.add(Switch(village, 8))
    switch.configure("spanning-tree mode rapid-pvst\ninterface g0/8\n spanning-tree portfast"
                     + ("\nspanning-tree vlan 1 priority 4096" if village == "light" else ""))
    if village == "light":  # the lamp itself, inside the lighthouse
        house = net.add(PC("lamp", f"{LAMP}/24", ipv6=False))
        house.serve_http({"/": "<h1>Light</h1>\n"})
    else:
        house = net.add(PC(f"house-{village}", f"10.0.0.{number + 10}/24", ipv6=False))
    net.connect(house, f"{village}:g0/8")
    SEA["here"].append(village)


def _forecast() -> "list[list[float]]":
    """The way the storm will take: a line across the map, which everybody can see before it comes."""
    dice, edge = SEA["dice"], SEA["dice"].random()
    if edge < 0.4:
        return [[-5, dice.uniform(5, 95)], [105, dice.uniform(5, 95)]]
    return [[dice.uniform(5, 95), -5], [dice.uniform(5, 95), 105]]


def open_sea(seed: int = 0) -> str:
    """A new season. The first villages stand, and no cable is laid yet."""
    net = Network(seed)
    SEA.update(net=net, here=[], cables={}, storm=1, dice=random.Random(seed), path=[])
    for name, (_, _, joins, _) in VILLAGES.items():
        if joins <= 1:
            _settle(name)
    net.converge()
    play.NET.update(net=net, lab="sea", tap=play.TAPS[net], shell=None)
    SEA["path"] = _forecast()
    play.NET["tap"].clear()
    return _answer()


def lay(a: str, b: str) -> str:
    """A new cable, or a cut one repaired."""
    net, key = SEA["net"], _key(a, b)
    if a == b or a not in SEA["here"] or b not in SEA["here"]:
        raise ValueError(f"no cable can go from {a} to {b}")
    with play.NET["tap"].hush():
        if key in SEA["cables"]:
            net.faults.plug(a, b)
            SEA["cables"][key]["cut"] = False
        else:
            for name in (a, b):
                if sum(name in k.split("|") for k in SEA["cables"]) >= SOCKETS:
                    return _answer(refused=f"{name} has no socket left.")
            net.connect(*(next(p for p in net[n].ports[:-1] if not p.link) for n in (a, b)))
            SEA["cables"][key] = {"cut": False, "new": True}
        net.run(4)
    return _answer(refused="")


def take(a: str, b: str) -> str:
    """Take a cable down again."""
    with play.NET["tap"].hush():
        SEA["net"].disconnect(SEA["net"].link(a, b))
        del SEA["cables"][_key(a, b)]
        SEA["net"].run(8)
    return _answer()


def lights() -> str:
    """Every house asks the lighthouse for its page. Those whose page arrives have light."""
    net, lit = SEA["net"], []
    for village in SEA["here"]:
        if village != "light":
            try:
                if net[f"house-{village}"].ping(LAMP, count=2, timeout=0.5, interval=0.1).received \
                        and net[f"house-{village}"].http_get(f"http://{LAMP}/")[0] == 200:
                    lit.append(village)
            except SpectreError:
                pass
    return _answer(lit=lit, dark=[v for v in SEA["here"] if v != "light" and v not in lit])


def _near(key: str) -> float:
    """How close the storm passes by a cable: the least distance between two stretches, 0 when they cross."""
    (px, py), (qx, qy) = SEA["path"]
    a, b = (VILLAGES[n] for n in key.split("|"))
    best = 1e9
    for i in range(41):
        x, y = a[0] + (b[0] - a[0]) * i / 40, a[1] + (b[1] - a[1]) * i / 40
        t = max(0.0, min(1.0, ((x - px) * (qx - px) + (y - py) * (qy - py)) / ((qx - px) ** 2 + (qy - py) ** 2)))
        best = min(best, math.hypot(x - px - t * (qx - px), y - py - t * (qy - py)))
    return best


WIDTH = 9.0  # how far to each side the storm reaches


def strikes() -> int:
    """How many cables tonight's storm wants to cut."""
    return min(4, 1 + SEA["storm"] // 4)


def strike() -> str:
    """One flash of lightning. It cuts a cable that the storm passes over, and the switches look for another way."""
    whole = [k for k, c in SEA["cables"].items() if not c["cut"] and _near(k) <= WIDTH]
    if not whole:
        return _answer(hit="")
    hit = SEA["dice"].choice(sorted(whole))
    SEA["cables"][hit]["cut"] = True
    with play.NET["tap"].hush():
        SEA["net"].faults.unplug(*hit.split("|"))
        SEA["net"].run(8)
    return _answer(hit=hit)


def next_storm() -> str:
    """The morning after: perhaps a new village, and the next forecast."""
    SEA["storm"] += 1
    joined = [n for n, v in VILLAGES.items() if v[2] == SEA["storm"] and n not in SEA["here"]]
    with play.NET["tap"].hush():
        for name in joined:
            _settle(name)
        SEA["net"].run(5)
    for cable in SEA["cables"].values():
        cable["new"] = False
    SEA["path"] = _forecast()
    return _answer(joined=joined)


def season() -> str:
    """The numbers the page shows before a storm."""
    risk = [k for k, c in SEA["cables"].items() if not c["cut"] and _near(k) <= WIDTH]
    return json.dumps({"strikes": strikes(), "risk": risk, "width": WIDTH})
