"""The lab terminal on the website: the real spectre-net, with a window into the wires.

The page's worker loads this file once and then calls ``open_lab``, ``run``, ``run_python`` and
``complete``. Each answers with JSON: what to print, the next prompt, the network as a drawing, and
the frames that crossed its cables meanwhile. ``scripts/build_site.py`` uses it too, to record the
traffic shown on the landing page. Nothing here touches a real network.
"""
from __future__ import annotations

import ast
import contextlib
import functools
import hashlib
import hmac
import io
import json
import os
import traceback
import weakref
from pathlib import Path
from typing import Any, Callable


def _pbkdf2(name: str, password: bytes, salt: bytes, rounds: int, size: int) -> bytes:
    """hashlib.pbkdf2_hmac, which Python in the browser lacks. Wi-Fi passwords need it."""
    out, base = b"", hmac.new(password, None, name)
    for block in range(1, size // base.digest_size + 2):
        turn = base.copy()
        turn.update(salt + block.to_bytes(4, "big"))
        last = turn.digest()
        total = int.from_bytes(last, "big")
        for _ in range(rounds - 1):
            turn = base.copy()
            turn.update(last)
            last = turn.digest()
            total ^= int.from_bytes(last, "big")
        out += total.to_bytes(base.digest_size, "big")
    return out[:size]


if not hasattr(hashlib, "pbkdf2_hmac"):
    hashlib.pbkdf2_hmac = _pbkdf2  # type: ignore[attr-defined]

import spectrenet  # noqa: E402
from spectrenet import Network, SpectreError  # noqa: E402
from spectrenet.__main__ import HELP, Shell  # noqa: E402
from spectrenet.capture import describe  # noqa: E402
from spectrenet.labs import LABS as SAMPLES  # noqa: E402
from spectrenet.terminal import CiscoTerminal, HostTerminal, JunosTerminal, RouterOsTerminal  # noqa: E402
from spectrenet.terminal.parser import complete as cisco_words  # noqa: E402

from ghosts import HAUNTINGS, Ghosts, haunted, is_foe, FOES  # noqa: E402

LABS = {**SAMPLES, "haunted": haunted}

SHOWN, KEPT = 160, 4000  # frames drawn for one command, and frames remembered while it runs
CHATTER = (b"\x01\x80\xc2", b"\x01\x00\x0c", b"\x01\x00\x5e", b"\x33\x33\x00")  # spanning tree, CDP, LLDP, hellos
QUIET = ("frame.sent", "frame.received", "packet.forwarded", "mac.learned", "link.up", "link.down", "ipv6.address",
         "capwap.member")

# Where the devices of each sample lab are drawn: x and y from 0 to 100. Anything else is laid out by arrange().
PLACES: dict[str, dict[str, tuple[float, float]]] = {
    "office": {"pc1": (8, 22), "sw1": (30, 22), "core": (55, 46), "sw2": (30, 72), "pc2": (8, 60), "pc3": (8, 88),
               "r1": (74, 46), "server": (93, 46)},
    "campus": {"pc1": (8, 24), "sw1": (31, 24), "pc2": (8, 76), "sw2": (31, 76), "core1": (64, 24), "core2": (64, 76),
               "server": (92, 24), "laptop": (92, 76)},
    "shop": {"till1": (7, 14), "till2": (7, 40), "pc1": (7, 66), "hub1": (26, 40), "sw1": (47, 40), "mini": (32, 72),
             "printer": (18, 91), "camera": (44, 91), "r1": (47, 12), "server": (70, 12), "conv1": (62, 62),
             "conv2": (78, 62), "sw2": (92, 40), "pc2": (92, 82)},
    "internet": {"pc1": (8, 12), "pc2": (8, 40), "home": (29, 26), "isp": (62, 46), "web": (92, 46), "fw": (38, 58),
                 "office1": (10, 66), "shop": (18, 90), "r1": (62, 86), "branch1": (90, 86)},
    "datacentre": {"lb1": (24, 12), "infra": (8, 22), "lb2": (42, 10), "proxy": (8, 46), "mon": (8, 70), "core": (52, 38),
                   "web1": (24, 64), "web2": (42, 64), "web3": (60, 64), "db": (78, 64), "san": (50, 90), "nas": (82, 90),
                   "pc1": (76, 14), "pc2": (93, 28), "www": (93, 50)},
    "world": {"internet": (48, 48), "olt": (37, 48), "ont": (27, 48), "hq": (16, 48), "depot": (16, 20), "pc3": (4, 20),
              "sw1": (16, 74), "files": (4, 62), "vpn": (4, 86), "pc1": (16, 95), "bras": (48, 16), "dslam": (60, 16),
              "dsl": (72, 16), "ny": (84, 16), "pc2": (96, 16), "cmts": (60, 48), "cable": (72, 48), "home": (84, 48),
              "anna": (96, 48), "carrier": (48, 78), "sw2": (59, 78), "tower1": (71, 67), "tower2": (71, 92),
              "van": (84, 80), "driver": (96, 80), "web": (34, 78)},
    "phones": {"r1": (50, 10), "sw1": (50, 44), "sw2": (76, 44), "phone1": (29, 22), "pc1": (8, 22),
               "phone2": (27, 50), "pc2": (8, 50), "visitor": (24, 82), "camera": (45, 86), "probe": (66, 86),
               "phone3": (93, 22), "camera2": (93, 68), "spare": (88, 92)},
    "branches": {"server": (6, 12), "pc1": (6, 44), "lan": (24, 28), "dmz": (24, 76), "www": (6, 76), "gw1": (45, 28),
                 "gw2": (45, 76), "isp1": (68, 28), "isp2": (68, 76), "br1": (86, 12), "pc2": (95, 42),
                 "visitor": (92, 76)},
    "haunted": {"pc1": (6, 14), "wraith": (6, 50), "pc2": (6, 88), "sw1": (30, 32), "sw2": (30, 88), "r1": (52, 32),
                "server": (52, 88), "internet": (74, 32), "customer": (94, 14), "phantom": (94, 62)},
    "warehouse": {"pc1": (5, 10), "pc2": (5, 38), "banshee": (17, 62), "pc3": (5, 90), "vault": (26, 100), "sw1": (32, 22), "sw2": (32, 76),
                  "r1": (55, 22), "r2": (55, 76), "edge": (75, 49), "server": (95, 78), "customer": (95, 20)},
    "hotel": {"pc1": (6, 8), "pc2": (6, 36), "pc3": (6, 64), "pc4": (6, 94), "sw1": (28, 22), "sw2": (28, 79), "core": (50, 50), "r1": (70, 50),
              "server": (94, 78), "web": (94, 22)},
    "vendors": {"www": (7, 14), "isp": (30, 14), "edge": (54, 14), "core": (76, 40), "files": (94, 14), "access": (54, 66),
                "pc1": (30, 52), "pc2": (30, 88), "branch": (7, 52), "pc3": (7, 88)},
    "systems": {"linux": (8, 16), "windows": (8, 50), "mac": (8, 84), "sw1": (32, 50), "r1": (54, 50), "sw2": (74, 50), "server": (94, 24), "repo": (94, 76)},
    "dns": {"ada": (8, 12), "grace": (8, 50), "kiosk": (8, 88), "sw1": (28, 50), "resolver": (28, 88), "r1": (46, 50), "isp": (62, 50), "sw2": (78, 50),
            "root": (62, 12), "tld": (78, 12), "web": (95, 12), "ns1": (95, 50), "ns2": (95, 88)},
    "virtual": {"tower": (24, 20), "wiki": (6, 20), "win": (24, 52), "mac": (24, 84), "home": (56, 52), "repo": (88, 52)},
    "cloud": {"laptop": (8, 24), "desk": (8, 76), "home": (28, 50), "isp": (44, 50), "sw": (60, 50), "names": (60, 88), "cloud": (78, 50), "web": (95, 24),
              "stock": (95, 76)},
    "wireless": {"core": (50, 88), "desk1": (8, 88), "wlc1": (68, 95), "server": (30, 95), "www": (90, 95)},
}
KINDS = {"layer3switch": "switch3", "unmanaged": "switch", "homerouter": "home", "wlc": "controller"}

NET: dict[str, Any] = {}
NS: dict[str, Any] = {}


class Tap:
    """Listens to everything one network does while a command runs."""

    def __init__(self, net: Network) -> None:
        self._net = weakref.ref(net)
        self.frames: list[tuple] = []
        self.notes: list[Any] = []
        self.count = 0
        self.lost: set[int] = set()
        self.deaf = False  # while something happens that is not worth showing
        net.on("*", self._hear)

    @property
    def net(self) -> Network:
        return self._net()  # type: ignore[return-value]

    def _hear(self, event: Any) -> None:
        if self.deaf:
            return
        if event.name == "frame.sent":
            self.count += 1
            if len(self.frames) < KEPT:
                self.frames.append((event.time, event.device, event.interface, event.raw))
        elif event.name == "frame.dropped" and event.reason == "lost on the wire":
            for i in range(len(self.frames) - 1, max(-1, len(self.frames) - 50), -1):
                if self.frames[i][3] is event.raw or self.frames[i][3] == event.raw:
                    self.lost.add(i)
                    break
        if event.name not in QUIET and len(self.notes) < 5000:
            self.notes.append(event)

    @contextlib.contextmanager
    def hush(self) -> Any:
        self.deaf, before = True, self.deaf
        try:
            yield
        finally:
            self.deaf = before

    def clear(self) -> None:
        self.frames, self.notes, self.count, self.lost = [], [], 0, set()


TAPS: "weakref.WeakKeyDictionary[Network, Tap]" = weakref.WeakKeyDictionary()
_build = Network.__init__


@functools.wraps(_build)
def _built(self: Network, *args: Any, **options: Any) -> None:
    """Listen from the start, so that a network made in Python shows its traffic too."""
    _build(self, *args, **options)
    TAPS[self] = Tap(self)


Network.__init__ = _built  # type: ignore[method-assign]


def _inside(net: Network) -> dict[str, tuple[str, Any]]:
    """The routers inside a cloud, which nobody sees: by their names, the cloud and the router."""
    return {space.router.name: (d.name, space.router) for d in net.devices.values() for space in getattr(d, "spaces", {}).values()}


def _ends(net: Network, device: str, interface: str, raw: bytes, inside: dict[str, tuple[str, Any]]) -> list[str]:
    """Who is at the other end of the cable, or in the air around this radio."""
    try:
        port = (inside[device][1] if device in inside else net[device]).interface(interface)
    except SpectreError:
        return []
    link = getattr(port, "link", None)
    if link:
        other = link.other(port).device.name
        return [inside[other][0] if other in inside else other]
    if device in inside:
        return []
    card = getattr(net[device], "wifi", None)
    if card is not None and card is port:
        return [card.network.radio.device.name] if card.network else []
    out = []
    for other in net.devices.values():
        card = getattr(other, "wifi", None)
        if card is None or not card.network or card.network.radio.device.name != device:
            continue
        if card.network.radio is not port and card.network.radio.name != getattr(port, "name", ""):
            continue
        if raw[0] & 1 or card.mac.packed == raw[:6]:
            out.append(other.name)
    return out


def _label(raw: bytes) -> tuple[str, str]:
    kind, text = describe(raw)
    if kind == "TCP" and "length 0" not in text and (".80:" in text or ".80 >" in text):
        kind = "HTTP"
    return kind, text


def frames_json(tap: Tap) -> list[list]:
    """Up to SHOWN frames: the ones worth watching first, then the background chatter if there is room."""
    foes = {i for i, f in enumerate(tap.frames) if is_foe(tap.net, NET["lab"], f[1], f[3])} if NET["lab"] in FOES else set()
    busy = [i for i, f in enumerate(tap.frames) if f[3][:3] not in CHATTER or i in foes]
    calm = [i for i, f in enumerate(tap.frames) if f[3][:3] in CHATTER and i not in foes]
    inside = _inside(tap.net)
    chosen = sorted(busy[:SHOWN] + calm[:max(0, min(40, SHOWN - len(busy)))])
    out = []
    for i in chosen:
        time, device, interface, raw = tap.frames[i]
        kind, text = _label(raw)
        for end in _ends(tap.net, device, interface, raw, inside):
            here = inside[device][0] if device in inside else device
            if here == end or not {here, end} <= set(tap.net.devices):
                continue
            out.append([round(time, 7), here, end, kind, text, 1 if i in tap.lost else 0, 1 if i in foes else 0])
    return out


def _by_radio(rows: list[list]) -> list[list]:
    """The same frames once more between a mobile modem and its tower, which no cable shows."""
    out = []
    for row in rows:
        here, there = (NET["net"].devices.get(name) for name in row[1:3])
        if getattr(here, "tower", None):
            out.append([row[0], here.tower.name, here.name, *row[3:]])
        out.append(row)
        if getattr(there, "tower", None):
            out.append([row[0], there.name, there.tower.name, *row[3:]])
    return out


def arrange(net: Network) -> dict[str, tuple[float, float]]:
    """Places for a network nobody drew: columns by distance from the busiest device."""
    near: dict[str, list[str]] = {name: [] for name in net.devices}
    inside = {name: seen for name, (seen, _) in _inside(net).items()}
    for link in net.links:
        a, b = (inside.get(port.device.name, port.device.name) for port in (link.a, link.b))
        if a != b and {a, b} <= set(near):
            near[a].append(b)
            near[b].append(a)
    left, spots, groups = set(near), {}, []
    while left:
        root = max(sorted(left), key=lambda n: len(near[n]))
        rows, seen, row = [], {root}, [root]
        while row:
            rows.append(row)
            following = []
            for name in row:
                for other in near[name]:
                    if other not in seen:
                        seen.add(other)
                        following.append(other)
            row = following
        left -= seen
        groups.append(rows)
    single = [rows[0][0] for rows in groups if len(rows) == 1]
    groups = [rows for rows in groups if len(rows) > 1]
    if single:
        groups.append([single])
    total, start = sum(max(map(len, rows)) for rows in groups) or 1, 0.0
    for rows in groups:
        height = 100 * max(map(len, rows)) / total
        for depth, row in enumerate(rows):
            x = 12 + 76 * (depth / (len(rows) - 1) if len(rows) > 1 else 0.5)
            for i, name in enumerate(row):
                spots[name] = (round(x, 1), round(start + height * (i + 0.5) / len(row), 1)) if len(rows) > 1 \
                    else (round(100 * (i + 0.5) / len(row), 1), round(start + height / 2, 1))
        start += height
    return spots


def _state(port: Any) -> str:
    """Whether spanning tree lets this port pass anything."""
    trees = getattr(getattr(port.device, "bridge", None), "stp", None)
    try:
        entries = [i.ports[port] for i in trees.instances.values() if port in i.ports]
    except (AttributeError, TypeError):
        return ""
    return "blocked" if entries and all(e.state == "blocking" for e in entries) else ""


def picture(net: Network, lab: str) -> dict[str, Any]:
    """The network as the page draws it."""
    spots = dict(PLACES.get(lab, {}))
    air = getattr(net, "air", None)
    floor = getattr(air, "spots", {}) if lab == "wireless" else {}
    for name, spot in floor.items():
        spots[name] = (4 + spot.x / 48 * 92, 2 + spot.y / 20 * 66)
    if any(name not in spots for name in net.devices):
        guess = arrange(net)
        spots = {**guess, **spots} if spots else guess
    nodes = []
    for device in net.devices.values():
        kind = KINDS.get(device.kind, device.kind)
        if device.name in ("server", "web", "www", "files") or kind == "pc" and getattr(device, "http_server", None):
            kind = "server"
        address = next((str(i.address) for i in device.stack.interfaces if i.address), "")
        x, y = spots[device.name]
        nodes.append({"id": device.name, "kind": kind, "x": x, "y": y, "on": bool(device.powered), "ip": address,
                      "foe": device.name in FOES.get(lab, ())})
    links, inside = [], {name: seen for name, (seen, _) in _inside(net).items()}
    for link in net.links:
        ends = [inside.get(port.device.name, port.device.name) for port in (link.a, link.b)]
        if ends[0] == ends[1] or not set(ends) <= set(net.devices):
            continue
        live = link.plugged and link.a.is_up and link.b.is_up
        state = "down" if not live else _state(link.a) or _state(link.b) or ("faulty" if link.loss else "")
        links.append({"a": ends[0], "b": ends[1], "state": state,
                      "ports": f"{link.a.short} - {link.b.short}"})
    for device in net.devices.values():
        card = getattr(device, "wifi", None)
        if card is not None and card.network and card.network.radio:
            links.append({"a": device.name, "b": card.network.radio.device.name, "state": "air",
                          "ports": f"{card.network.ssid.name}, {card.signal:.0f} dBm"})
        tower = getattr(device, "tower", None)
        if tower is not None:
            links.append({"a": device.name, "b": tower.name, "state": "air",
                          "ports": f"{device.type.upper()}, {device.signal:.0f} dBm"})
    walls = [[4 + w.x1 / 48 * 92, 2 + w.y1 / 20 * 66, 4 + w.x2 / 48 * 92, 2 + w.y2 / 20 * 66, w.material]
             for w in getattr(air, "walls", [])] if floor else []
    return {"lab": lab, "nodes": nodes, "links": links, "walls": walls, "now": round(net.now, 3)}


# --- challenges ----------------------------------------------------------------------------------
def _heard(name: str, **wanted: Any) -> Callable[[str, str], bool]:
    def check(line: str, out: str) -> bool:
        return any(e.name == name and all(str(e.data.get(k, getattr(e, "device", "") if k == "device" else None)) == v
                                          for k, v in wanted.items()) for e in NET["tap"].notes)
    return check


def _by(*words: str) -> bool:
    here = NET["shell"].current
    return bool(here) and here.device.name in words


def _held(ghost: str) -> Callable[[str, str], bool]:
    return lambda line, out: line.split()[:2] == ["haunt", ghost] and ghost in NET["shell"].held


def _cut(line: str, out: str) -> bool:
    net = NET["net"]
    return not net.link("sw1", "core").plugged and _by("pc1") and " 0% packet loss" in out and "10.0.99.10" in out


def _took_over(line: str, out: str) -> bool:
    return not NET["net"]["gw1"].powered and _by("pc1") and ("News of the day" in out or " 0% packet loss" in out)


def _shop_open(line: str, out: str) -> bool:
    return not NET["net"]["lb1"].powered and _by("pc1") and "shop.lab" in line and "<h1>" in out


def _way_round(line: str, out: str) -> bool:
    cloud = NET["net"]["internet"]
    return bool(cloud.cable("London", "New York").cut_at is not None and _by("pc2") and " (0% loss)" in out)


def _second_thoughts(line: str, out: str) -> bool:
    past = NET["net"]["edge"].front.history
    broken = any("198.51.100.2/30" not in str(tree) for _, tree in past[:-1])
    return broken and _by("pc1") and "ping" in line and "192.0.2.10" in out and " 100% packet loss" not in out


def _running_again(line: str, out: str) -> bool:
    server = NET["net"]["server"].system
    return server.is_enabled("nginx") and "curl" in line and "Workshop intranet" in out


def _three_languages(line: str, out: str) -> bool:
    return all(any(e.name.lower() == "notes.txt" for e in NET["net"][name].list_files(home)) for name, home in (
        ("linux", "/home/user"), ("windows", "C:\\Users\\user"), ("mac", "/Users/user")))


def _own_machine(line: str, out: str) -> bool:
    return any(m.running for m in NET["net"]["win"].vms)


def _keys_taken(line: str, out: str) -> bool:
    sky = NET["net"]["cloud"]
    return "intern" not in sky.store["users"] or all(k["Status"] == "Inactive" for k in sky.call("iam", "ListAccessKeys", UserName="intern")["AccessKeyMetadata"])


CHALLENGES = [
    ("office", "First contact", "From pc1, ping www.office.lab and watch the names, addresses and echoes cross the wire.",
     "use pc1, then ping www.office.lab",
     lambda line, out: _by("pc1") and "10.0.99.10" in out and " 0% packet loss" in out and "ping" in line),
    ("office", "Cut the wire", "Unplug the cable between sw1 and core, let spanning tree find the spare one, and reach "
     "www.office.lab from pc1 again.", "unplug sw1 core, wait 60, use pc1, ping www.office.lab", _cut),
    ("office", "Bottle the spectres", "Record some traffic into a file that Wireshark can open. The page offers it as a "
     "download.", "capture lab.pcap, then use pc1, ping something, exit, capture stop",
     lambda line, out: out.startswith("Wrote ") and not out.startswith("Wrote 0 ")),
    ("office", "Do not get up", "Stay at pc1. Sign in to sw1 from there, and give its port g0/8 the description printer. The "
     "name is admin and the password office.",
     "use pc1, ssh admin@sw1, yes, office, configure terminal, interface g0/8, description printer",
     lambda line, out: _by("pc1") and NET["net"]["sw1"]["g0/8"].description == "printer"),
    ("office", "Take a copy home", "Stay at pc1. Sign in to core, let it hand out files with ip scp server enable, and copy its "
     "running-config to pc1. The name is admin and the password office.",
     "use pc1, ssh admin@core, yes, office, configure terminal, ip scp server enable, end, exit, then "
     "scp -O admin@core:running-config core.txt, office",
     lambda line, out: _by("pc1") and "running-config" in out and "100%" in out),
    ("office", "Trust has to be earned", "pc2 does not trust the company's certificates. Fetch ca.pem from www.office.lab, put it where "
     "Windows keeps the ones it trusts, and open https://www.office.lab/ without -k.",
     "use pc2, curl -o ca.pem http://www.office.lab/ca.pem, certutil -addstore Root ca.pem, curl https://www.office.lab/",
     lambda line, out: _by("pc2") and "https://" in line and " -k" not in line and "--insecure" not in line and "<h1>" in out),
    ("internet", "A door in the wall", "Forward a port on the home router, so that web can open the page on pc1.",
     "forward home 8080 pc1 80, use web, curl http://203.0.113.100:8080/",
     lambda line, out: _by("web") and "curl" in line and "8080" in line and "<" in out),
    ("internet", "Goodbye, old addresses", "Take the IPv4 address off web, and still open http://www.example.net/ from pc1.",
     "use web, ip addr del 198.51.100.10/24 dev eth0, exit, use pc1, curl http://www.example.net/",
     lambda line, out: _by("pc1") and "curl" in line and "<h1>" in out and not NET["net"]["web"]["eth0"].ip),
    ("campus", "An uninvited guest", "Take pc1's cable, plug the laptop into its port, and make port security shut it.",
     "disconnect pc1 sw1, connect laptop sw1:g0/3, wait 5", _heard("security.violation")),
    ("datacentre", "The shop stays open", "Switch lb1 off, and still open http://shop.lab/ from pc1.",
     "power lb1 off, wait 5, use pc1, curl http://shop.lab/", _shop_open),
    ("world", "Cut the Atlantic", "Break the sea cable between London and New York, then ping files.corp.lab from pc2 and "
     "lose nothing.", 'cut London "New York", wait 10, use pc2, ping files.corp.lab', _way_round),
    ("world", "Change towers on the road", "Drive the van along the road until it changes towers. The VPN of driver "
     "stays up.", "place van 2600 0, wait 5, use driver, ping -c 2 files.corp.lab",
     lambda line, out: _by("driver") and " 0% packet loss" in out and NET["net"]["van"].tower.name == "tower2"),
    ("branches", "Lose a whole router", "Switch gw1 off, give the others a minute, and still reach the internet from pc1.",
     "power gw1 off, wait 60, use pc1, curl http://news.example.net/", _took_over),
    ("vendors", "Open for business", "The website needs a second public address. Give files 203.0.113.90 on edge, the Juniper router, "
     "in its rule-set SHOW, commit, and open http://203.0.113.90/ from www.",
     "use edge, configure, set security nat static rule-set SHOW rule SECOND match destination-address 203.0.113.90/32, "
     "set security nat static rule-set SHOW rule SECOND then static-nat prefix 10.0.30.10/32, commit, "
     "then use www, curl http://203.0.113.90/", lambda line, out: _by("www") and "203.0.113.90" in line and "<h1>" in out),
    ("vendors", "Second thoughts", "On edge, commit a change that cuts the internet off, then get everything back with rollback. "
     "The neighbours need a minute to believe it.",
     "use edge, configure, delete interfaces ge-0/0/0, commit, rollback 1, commit, wait 60 at the lab prompt, then use pc1, "
     "ping www.example.com",
     _second_thoughts),
    ("systems", "Nobody can open the intranet", "Sign in to server as ada, password workshop, find out why http://intranet.workshop.lab/ does "
     "not answer, and repair it so that it lasts through a restart. Then open the page from any desk.",
     "use linux, ssh ada@server.workshop.lab, yes, workshop, systemctl status nginx, sudo systemctl enable --now nginx, workshop, exit, "
     "curl http://intranet.workshop.lab/", _running_again),
    ("systems", "Three languages", "Leave a file called notes.txt in the home folder of linux, windows and mac.",
     "use linux, echo hello > notes.txt, exit, and the same on windows and mac", _three_languages),
    ("systems", "Saved is saved", "Give r1 the name gateway, and make it survive a restart.",
     "use r1, enable, configure terminal, hostname gateway, end, write memory, reload, y",
     lambda line, out: NET["net"]["r1"].boots > 0 and NET["net"]["r1"].hostname == "gateway"),
    ("dns", "Who asks for strange names?", "A computer in the office asks for a strange name every minute. Find it in the DNS log on resolver, and stop it.",
     "use resolver, tail /var/log/named/query.log, exit, use kiosk, ip a, crontab -l, crontab -r",
     lambda line, out: "sync-clock" not in "".join(NET["net"]["kiosk"].system.crontabs.values())),
    ("dns", "The shop has no address", "Nobody can open http://www.shop.test/. Its zone file on ns1 has a mistake. Find it, repair it, and open the page from ada.",
     "use ns1, named-checkconf -z, sudo sed -i 's/8O/80/' /etc/bind/db.shop.test, sudo rndc reload shop.test, exit, use ada, curl http://www.shop.test/",
     lambda line, out: _by("ada") and "curl" in line and "shop.test" in line and "<h1>" in out),
    ("dns", "One more name", "Give blog.office.test the address 198.51.100.80 on ns1, so that the backup server ns2 knows it as well. "
     "Its copy only changes when the serial number goes up.",
     "use ns1, echo 'blog IN A 198.51.100.80' | sudo tee -a /etc/bind/db.office.test, sudo nano /etc/bind/db.office.test for the serial number, "
     "sudo rndc reload office.test, exit, wait 5",
     lambda line, out: bool(NET["net"]["ns2"].dns_server.zones["office.test"].at("blog.office.test", "A"))),
    ("virtual", "The wiki will not start", "tower has a virtual machine called wiki, and it does not start any more. Find out why, start it, and read its page "
     "from tower.",
     "use tower, virsh start wiki, virsh net-list --all, virsh net-start default, virsh start wiki, sleep 30, virsh domifaddr wiki, curl http://192.168.122.2/",
     lambda line, out: _by("tower") and "curl" in line and "computer inside a computer" in out),
    ("virtual", "A machine of your own", "Make a virtual machine on win and start it. C:\\images has a disk with a system on it.",
     "use win, powershell, New-VHD -Path C:\\web.vhdx -ParentPath C:\\images\\spectre-linux-1.vhdx -Differencing, "
     "New-VM -Name web -MemoryStartupBytes 2GB -VHDPath C:\\web.vhdx -SwitchName \"Default Switch\", Start-VM web", _own_machine),
    ("cloud", "The shop is closed", "Nobody can open http://shop.lab.test/ since this morning, although its machine in the cloud runs. Open the shop again, and look at "
     "its page from laptop or desk.",
     "use laptop, aws ec2 describe-security-groups --filters Name=group-name,Values=web, aws ec2 authorize-security-group-ingress --group-id sg-... --protocol tcp --port 80 "
     "--cidr 0.0.0.0/0, curl http://shop.lab.test/",
     lambda line, out: _by("laptop", "desk") and "shop.lab.test" in line and "<h1>The shop</h1>" in out),
    ("cloud", "Who was that?", "Somebody closed the shop. The cloud keeps a list of who asked for what: find out who it was, and take their keys away.",
     "use laptop, aws cloudtrail lookup-events --lookup-attributes AttributeKey=EventName,AttributeValue=RevokeSecurityGroupIngress, "
     "aws iam list-access-keys --user-name intern, aws iam update-access-key --user-name intern --status Inactive --access-key-id AKIA...", _keys_taken),
    ("cloud", "A page without a computer", "Put a page in a bucket, make the bucket a web site, and open it with curl from desk.",
     "use laptop, echo '<h1>Mine</h1>' > index.html, aws s3 mb s3://my-pages, aws s3 cp index.html s3://my-pages/, "
     "aws s3 website s3://my-pages --index-document index.html, aws s3api delete-public-access-block --bucket my-pages, aws s3api put-bucket-policy with a policy "
     "for everybody (the guide has one), exit, use desk, curl http://my-pages.s3-website-us-east-1.cloud.spectre.test/",
     lambda line, out: _by("desk") and "curl" in line and ".s3-website-" in line and bool(out) and "<title>40" not in out and "curl: (" not in out),
    ("wireless", "Walk through walls", "Carry the laptop across the floor until it moves on to another access point.",
     "walk laptop 26 8, then walk laptop 44 12", _heard("wifi.roamed", device="laptop")),
    ("wireless", "Show your badge", "desk1 hangs on a cable, and its port asks for a login too. Sign in there as grace, and open the staff "
     "notice board at http://server.office.lab/.",
     "use desk1, wpa_supplicant -D wired -i eth0 -c wired.conf, curl http://server.office.lab/",
     lambda line, out: _by("desk1") and "curl" in line and "Staff notice board" in out),
    *(("haunted", h.title, f"{h.task} Let it loose with haunt {h.name}, before and after.", h.hint, _held(h.name))
      for h in HAUNTINGS.values()),
]


# Things to try, by lab: a label, then who types what. "" is the lab> prompt.
TOURS: dict[str, list[tuple[str, list[tuple[str, str]]]]] = {
    "office": [("Ping the server", [("pc1", "ping www.office.lab")]),
               ("Trace the route from Windows", [("pc2", "tracert www.office.lab")]),
               ("Open a web page", [("pc1", "curl http://www.office.lab/")]),
               ("Open a page in private", [("pc1", "curl -v https://www.office.lab/"), ("pc2", "curl https://www.office.lab/")]),
               ("Listen in with tcpdump", [("pc1", "tcpdump -n not stp &"), ("pc1", "curl http://www.office.lab/"), ("pc1", "kill %1")]),
               ("Which doors are open?", [("pc1", "nmap www.office.lab"), ("pc1", "nmap -sn 10.0.10.0/24")]),
               ("How fast is the line?", [("server", "iperf3 -s &"), ("pc1", "iperf3 -c www.office.lab -t 3")]),
               ("Read the switch's spanning tree", [("core", "enable"), ("core", "show spanning-tree vlan 10")]),
               ("Cut a cable, wait for the repair", [("", "unplug sw1 core"), ("", "wait 60"),
                                                     ("pc1", "ping www.office.lab")]),
               ("Put everything right", [("", "fix"), ("", "wait 60")])],
    "campus": [("Two cables working as one", [("core1", "enable"), ("core1", "show etherchannel summary")]),
               ("Cut an uplink, heal in a second", [("", "unplug sw1 core1"), ("", "wait 1"),
                                                    ("pc1", "ping www.campus.lab")]),
               ("Plug in a stranger", [("", "disconnect pc1 sw1"), ("", "connect laptop sw1:g0/3"), ("", "wait 5")]),
               ("Who set it off?", [("sw1", "enable"), ("sw1", "show port-security interface g0/3")])],
    "shop": [("Print a receipt", [("till1", "lpr -S printer Receipt 42"), ("", "look printer")]),
             ("Watch the camera", [("pc2", "ffplay -t 1 rtsp://camera.shop.lab/live")]),
             ("Meet the neighbours", [("sw1", "enable"), ("sw1", "show cdp neighbors")]),
             ("Look at the hub's lights", [("", "look hub1")])],
    "internet": [("Out through the home router", [("pc1", "curl http://www.shop.example/")]),
                 ("Trace a route across the internet", [("pc1", "traceroute www.example.net")]),
                 ("See what the provider lent the home", [("isp", "enable"), ("isp", "show ipv6 dhcp binding")]),
                 ("Let the internet in", [("", "forward home 8080 pc1 80"), ("web", "curl http://203.0.113.100:8080/")]),
                 ("Ask the firewall why", [("fw", "enable"),
                                           ("fw", "packet-tracer input outside tcp 198.51.100.10 1234 192.0.2.3 443")])],
    "datacentre": [("Ask the shop who is there", [("pc1", "curl http://shop.lab/who"), ("pc1", "curl http://shop.lab/who")]),
                   ("Look at the load balancer", [("", "look lb1")]),
                   ("Lose a web server", [("", "power web1 off"), ("", "wait 10"), ("", "look lb1")]),
                   ("Break a drive", [("", "fail nas 2"), ("", "look nas")]),
                   ("What the monitor sees", [("", "look mon")])],
    "world": [("Around the world", [("pc1", "traceroute www.example.com")]),
              ("Through the tunnel to New York", [("pc1", "ping -c 2 10.2.0.1"), ("hq", "enable"),
                                                  ("hq", "show crypto ipsec sa")]),
              ("Work from home", [("anna", "curl http://files.corp.lab/"), ("anna", "wg")]),
              ("Cut a sea cable", [("", 'cut London "New York"'), ("", "wait 10"), ("pc2", "tracert files.corp.lab"),
                                   ("ny", "traceroute 198.51.100.2")]),
              ("The login on the telephone line", [("ny", "enable"), ("ny", "show pppoe session")]),
              ("Look at the modems", [("", "look dslam"), ("", "look van")])],
    "phones": [("Call the next desk", [("", "call phone1 1002 1")]),
               ("Who draws power?", [("sw1", "enable"), ("sw1", "show power inline")]),
               ("What the phone knows", [("", "look phone1")]),
               ("Who is allowed on this switch", [("sw1", "enable"), ("sw1", "show ip dhcp snooping binding")])],
    "branches": [("Through the tunnel to head office", [("pc2", "traceroute server.example.com")]),
                 ("Meet the OSPF neighbours", [("gw1", "enable"), ("gw1", "show ip ospf neighbor")]),
                 ("Lose a gateway", [("", "power gw1 off"), ("", "wait 60"), ("pc1", "curl http://news.example.net/")]),
                 ("What BGP has learnt", [("gw2", "enable"), ("gw2", "show ip bgp")])],
    "vendors": [("The Juniper way", [("edge", "show interfaces terse"), ("edge", "show route"),
                                     ("edge", "show security flow session summary")]),
                ("Change it, compare it, commit it", [("edge", "configure"), ("edge", "set system host-name border"),
                                                      ("edge", "show | compare"), ("edge", "commit and-quit")]),
                ("The MikroTik way", [("branch", "/ip route print"), ("branch", "/ip firewall filter print stats"),
                                      ("branch", "/export")]),
                ("The Arista way", [("core", "show ip route"), ("core", "show port-channel summary"),
                                    ("core", "show lldp neighbors")]),
                ("Across four vendors", [("pc3", "traceroute files.corp.lab"), ("pc1", "curl http://www.example.com/")]),
                ("From the outside", [("www", "curl http://203.0.113.80/"), ("edge", "show security flow session")])],
    "systems": [("Look around on Linux", [("linux", "ls -l"), ("linux", "cat backup.sh"), ("linux", "./backup.sh"), ("linux", "ls -l backups")]),
                ("The same on Windows", [("windows", "dir"), ("windows", "type hello.bat"), ("windows", "hello Ann")]),
                ("PowerShell sorts a table", [("windows", 'powershell "Import-Csv parts.csv | Sort-Object { [int]$_.pieces } -Descending"')]),
                ("The same on a Mac", [("mac", "sw_vers"), ("mac", "cat todo.txt"), ("mac", "networksetup -getinfo Ethernet")]),
                ("Install something", [("linux", "sudo apt update"), ("linux", "sudo apt install -y cowsay"), ("linux", "cowsay boo")]),
                ("Where does a router keep its configuration?", [("r1", "enable"), ("r1", "dir nvram:"), ("r1", "dir flash:"),
                                                                 ("r1", "show archive")])],
    "dns": [("From the top to the address", [("ada", "dig +trace www.office.test")]),
            ("What one answer says", [("ada", "dig www.office.test"), ("ada", "host -t mx office.test"), ("grace", "nslookup www.office.test")]),
            ("Read the DNS log", [("", "wait 180"), ("resolver", "tail /var/log/named/query.log"),
                                  ("resolver", "awk '{print $7}' /var/log/named/query.log | cut -d'#' -f1 | sort | uniq -c")]),
            ("Look after a zone", [("ns1", "cat /etc/bind/named.conf.local"), ("ns1", "cat /etc/bind/db.office.test"), ("ns1", "sudo rndc zonestatus office.test")]),
            ("The backup server gets its copy", [("ns2", "dig @198.51.100.11 office.test axfr"), ("ns2", "journalctl -u named")])],
    "virtual": [("What runs where?", [("tower", "virsh list --all"), ("tower", "virsh net-list --all"), ("win", 'powershell "Get-VMSwitch"'), ("mac", "multipass list")]),
                ("A new machine on the Mac", [("mac", "multipass launch --name box"), ("mac", "multipass exec box -- ip a"), ("mac", "multipass exec box -- ping -c1 192.168.1.10"),
                                              ("mac", "multipass list")]),
                ("A new machine on Linux", [("tower", "cat user-data"), ("tower", "sudo qemu-img create -f qcow2 -b spectre-linux-1-cloudimg-amd64.img -F qcow2 "
                                                                                 "/var/lib/libvirt/images/web.qcow2 10G"),
                                            ("tower", "virsh net-start default"),
                                            ("tower", "virt-install --name web --memory 1024 --disk /var/lib/libvirt/images/web.qcow2 --import --osinfo spectre1 "
                                                      "--cloud-init user-data=user-data --noautoconsole"),
                                            ("", "wait 60"), ("tower", "virsh domifaddr web"), ("tower", "curl http://192.168.122.2/")]),
                ("What is in a disk image?", [("tower", "qemu-img info /var/lib/libvirt/images/wiki.qcow2"), ("tower", "virsh dumpxml wiki")])],
    "cloud": [("What do we rent?", [("laptop", "aws ec2 describe-instances --query 'Reservations[].Instances[].{Name:Tags[0].Value,State:State.Name,"
                                               "Public:PublicIpAddress,Private:PrivateIpAddress}' --output table"),
                                    ("laptop", "aws s3 ls"), ("laptop", "aws s3 ls s3://shop-backups --recursive")]),
              ("Who are you?", [("laptop", "aws sts get-caller-identity"), ("desk", "aws sts get-caller-identity"), ("desk", "aws iam list-users")]),
              ("The network of the shop", [("laptop", "aws ec2 describe-subnets --query 'Subnets[].[CidrBlock,Tags[0].Value,MapPublicIpOnLaunch]' --output text"),
                                           ("laptop", "aws ec2 describe-route-tables --query 'RouteTables[].Routes[].[DestinationCidrBlock,GatewayId]' --output text")]),
              ("Inside a rented machine", [("laptop", "ssh -o StrictHostKeyChecking=no -i shop.pem spectre@shop.lab.test ip a"),
                                           ("laptop", "ssh -i shop.pem spectre@shop.lab.test curl -s http://169.254.169.254/latest/meta-data/instance-type")])],
    "wireless": [("Where everything is", [("", "map")]),
                 ("Take the laptop for a walk", [("", "walk laptop 26 8"), ("", "walk laptop 44 12")]),
                 ("Sign in at a wall socket", [("desk1", "wpa_supplicant -D wired -i eth0 -c wired.conf"), ("core", "enable"),
                                               ("core", "show authentication sessions")]),
                 ("Networks in range", [("laptop", "nmcli dev wifi")]),
                 ("A wrong password, then the right one", [("", "leave phone1"), ("", "join phone1 Guest wrong-password"),
                                                           ("", "join phone1 Guest welcome-in")])],
    "haunted": [("Who haunts this office?", [("", "haunt")])]
    + [(f"Let loose: {h.title.lower()}", [("", f"haunt {h.name}")]) for h in HAUNTINGS.values()],
}


def challenges() -> list[dict[str, str]]:
    return [{"lab": lab, "title": title, "task": task, "hint": hint, "foe": lab == "haunted"}
            for lab, title, task, hint, _ in CHALLENGES if lab in LABS]


def _solved(line: str, out: str) -> list[int]:
    found, known = [], [c for c in CHALLENGES if c[0] in LABS]
    for i, (lab, *_, check) in enumerate(known):
        if lab == NET["lab"]:
            with contextlib.suppress(Exception):
                if check(line, out):
                    found.append(i)
    return found


# --- what the page calls ---------------------------------------------------------------------------
def _answer(out: str, line: str = "", **more: Any) -> str:
    tap, shell = NET["tap"], NET["shell"]
    notes = [[round(e.time, 4), e.device, e.name,
              " ".join(f"{k}={v}" for k, v in e.data.items() if k != "raw")[:160]] for e in tap.notes[-60:]]
    answer = {"out": out, "prompt": shell.prompt, "at": shell.current.device.name if shell.current else "",
              "cisco": _quick(shell.current), "hidden": shell.hidden, "net": picture(NET["net"], NET["lab"]),
              "frames": _by_radio(frames_json(tap)), "count": tap.count, "events": notes,
              "solved": _solved(line, out) if line else [], "files": _files(), **more}
    tap.clear()
    return json.dumps(answer, default=str)


def _quick(terminal: Any) -> bool:
    """Whether "?" answers at once here."""
    if not terminal or terminal.asking:
        return False
    return isinstance(terminal, (CiscoTerminal, JunosTerminal, RouterOsTerminal)) \
        or bool(terminal.away) and terminal.prompt.rstrip().endswith(("#", ">"))


def _files() -> list[str]:
    """New or changed files, such as recordings, for the page to offer as downloads."""
    fresh, seen = [], NET.setdefault("files", {})
    for path in sorted(Path(".").glob("*.*")):
        if path.suffix in (".pcap", ".json") and path.is_file():
            stamp = (path.stat().st_mtime_ns, path.stat().st_size)
            if seen.get(path.name) != stamp:
                seen[path.name] = stamp
                fresh.append(path.name)
    return fresh


def _enter(net: Network, lab: str) -> None:
    tap = TAPS[net]
    NET.update(net=net, lab=lab, shell=Ghosts(net, tap.hush) if lab == "haunted" else Shell(net), tap=tap)
    NS["net"] = net


def info() -> str:
    labs = [{"name": name, "text": (make.__doc__ or name).strip().splitlines()[0]} for name, make in LABS.items()]
    return json.dumps({"version": spectrenet.__version__, "labs": labs, "challenges": challenges(),
                       "tours": {lab: TOURS[lab] for lab in LABS if lab in TOURS}})


def open_lab(name: str = "office") -> str:
    """A fresh copy of a sample lab, a minute after it was switched on."""
    net = LABS[name]()
    net.converge()
    NS.clear()
    NS.update({k: getattr(spectrenet, k) for k in spectrenet.__all__ if not k.startswith("_")})
    NS.update(__name__="__lab__", LABS=LABS)
    _enter(net, name)
    NET["tap"].clear()
    return _answer("")


def run(line: str) -> str:
    """One line at the prompt."""
    shell = NET["shell"]
    try:
        out = shell.execute(line)
        if shell.done:
            shell.done = False
            out = "There is nothing to quit here. Pick another lab above, or press Restart."
    except Exception:  # noqa: BLE001  (a bug should not end the session)
        out = "Something went wrong inside the simulator:\n" + traceback.format_exc(limit=-2)
    clear = out.startswith("\x1b[H\x1b[2J")
    return _answer("" if clear else out, line, clear=clear)


def run_python(source: str) -> str:
    """Python with everything from spectrenet at hand, and the lab as ``net``."""
    screen = io.StringIO()
    with contextlib.redirect_stdout(screen), contextlib.redirect_stderr(screen):
        try:
            tree = ast.parse(source, "<lab>")
            last = tree.body.pop() if tree.body and isinstance(tree.body[-1], ast.Expr) else None
            exec(compile(tree, "<lab>", "exec"), NS)  # noqa: S102  (the visitor's own code, in their own browser)
            if last:
                value = eval(compile(ast.Expression(last.value), "<lab>", "eval"), NS)  # noqa: S307
                if value is not None:
                    print(repr(value) if type(value).__str__ is object.__str__ else value)
                    NS["_"] = value
        except SpectreError as exc:
            print(f"{type(exc).__name__}: {exc.message}" + (f"\n{exc.hint}" if exc.hint else ""))
        except SyntaxError as exc:
            print(f"SyntaxError: {exc.msg} (line {exc.lineno})")
        except BaseException as exc:  # noqa: BLE001
            lines = [f.lineno for f in traceback.extract_tb(exc.__traceback__) if f.filename == "<lab>"]
            print(f"{type(exc).__name__}: {exc}" + (f" (line {lines[-1]})" if lines else ""))
    net = NS.get("net")
    if isinstance(net, Network) and net is not NET["net"]:
        _enter(net, "yours")
    return _answer(screen.getvalue().rstrip("\n"))


def complete(line: str) -> str:
    """The words that could stand where the last one is being typed."""
    shell, (head, _, last) = NET["shell"], line.rpartition(" ")
    here = shell.current
    if here is None:
        words = sorted({row.split()[0] for row in HELP.splitlines()[1:] if row[:2] == "  " and row[2] != " "}) \
            if not head else list(HAUNTINGS) if head == "haunt" else list(NET["net"].devices)
        if not head and NET["lab"] == "haunted":
            words = sorted([*words, "haunt"])
    elif isinstance(here, CiscoTerminal):
        try:
            words = [w for w, _ in cisco_words(here._every_command()[here.mode], line) if w[0].islower()]
        except (SpectreError, KeyError):
            words = []
    elif isinstance(here, (JunosTerminal, RouterOsTerminal)):
        words = here.words(line)
    elif isinstance(here, HostTerminal) and not head:
        words = list(here.commands)
    else:
        words = [*NET["net"].devices, "www.office.lab"] if NET["lab"] == "office" else list(NET["net"].devices)
    return json.dumps([w for w in words if w.startswith(last.lower() if here is None or not head else last)][:60])


def record(lab: str, steps: list[tuple[str, str]]) -> dict[str, Any]:
    """Play some steps and keep the last answer: how the landing page gets its traffic."""
    answer = json.loads(open_lab(lab))
    before = answer["net"]
    for where, line in steps:
        while NET["shell"].current and NET["shell"].current.device.name != where:
            NET["shell"].execute("exit")
        if where and not NET["shell"].current:
            NET["shell"].execute(f"use {where}")
        prompt = NET["shell"].prompt
        answer = json.loads(run(line))
        answer["line"] = f"{prompt}{line}"
    return {k: answer[k] for k in ("out", "line", "frames", "count", "net")} | {"before": before}


def home(folder: str) -> None:
    """Where recordings and saved labs are written."""
    os.makedirs(folder, exist_ok=True)
    os.chdir(folder)
