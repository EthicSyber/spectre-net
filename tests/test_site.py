"""The website builds, its links work, and what it tells people to type does what it says.

Each check runs in a Python of its own, because the lab terminal's file listens in on every network that is made.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def _at(switch: str) -> list:
    return [(switch, "enable"), (switch, "configure terminal")]


SNOOP = [*_at("sw1"), ("sw1", "ip dhcp snooping"), ("sw1", "ip dhcp snooping vlan 10"), ("sw1", "interface g0/8"),
         ("sw1", "ip dhcp snooping trust")]
SOLUTIONS = {
    "First contact": [("pc1", "ping www.office.lab")],
    "Cut the wire": [("", "unplug sw1 core"), ("", "wait 60"), ("pc1", "ping www.office.lab")],
    "Bottle the spectres": [("", "capture lab.pcap"), ("pc1", "ping www.office.lab"), ("", "capture stop")],
    "The shop stays open": [("", "power lb1 off"), ("", "wait 5"), ("pc1", "curl http://shop.lab/")],
    "Cut the Atlantic": [("", 'cut London "New York"'), ("", "wait 10"), ("pc2", "ping files.corp.lab")],
    "Change towers on the road": [("", "place van 2600 0"), ("", "wait 5"), ("driver", "ping -c 2 files.corp.lab")],
    "A door in the wall": [("", "forward home 8080 pc1 80"), ("web", "curl http://203.0.113.100:8080/")],
    "An uninvited guest": [("", "disconnect pc1 sw1"), ("", "connect laptop sw1:g0/3"), ("", "wait 5")],
    "Lose a whole router": [("", "power gw1 off"), ("", "wait 60"), ("pc1", "curl http://news.example.net/")],
    "The false gateway": [*SNOOP, ("sw1", "end"), ("pc1", "dhclient"), ("pc2", "ipconfig /renew"), *_at("sw1"),
                          ("sw1", "ip arp inspection vlan 10"), ("sw1", "interface g0/8"), ("sw1", "ip arp inspection trust")],
    "The generous stranger": SNOOP,
    "The hungry ghost": [*_at("sw1"), ("sw1", "interface g0/3"), ("sw1", "switchport mode access"),
                         ("sw1", "switchport port-security")],
    "The false king": [*_at("sw1"), ("sw1", "interface g0/3"), ("sw1", "spanning-tree bpduguard enable")],
    "Knocking on every door": [*_at("r1"), ("r1", "ip access-list extended OUTSIDE"), ("r1", "permit tcp any any established"),
                               ("r1", "permit tcp any host 192.0.2.5 eq 80"), ("r1", "interface g0/2"),
                               ("r1", "ip access-group OUTSIDE in")],
    "The borrowed face": [*_at("r1"), ("r1", "ip access-list extended OUTSIDE"), ("r1", "deny ip 10.0.0.0 0.255.255.255 any"),
                          ("r1", "permit ip any any"), ("r1", "interface g0/2"), ("r1", "ip access-group OUTSIDE in")],
    "The sleeper": [*_at("sw2"), ("sw2", "interface g0/1"), ("sw2", "shutdown")],
    "Open for business": [("edge", "configure"),
                          ("edge", "set security nat static rule-set SHOW rule SECOND match destination-address 203.0.113.90/32"),
                          ("edge", "set security nat static rule-set SHOW rule SECOND then static-nat prefix 10.0.30.10/32"),
                          ("edge", "commit"), ("www", "curl http://203.0.113.90/")],
    "Second thoughts": [("edge", "configure"), ("edge", "delete interfaces ge-0/0/0"), ("edge", "commit"),
                        ("edge", "rollback 1"), ("edge", "commit"), ("", "wait 60"), ("pc1", "ping www.example.com")],
    "Walk through walls": [("", "walk laptop 26 8"), ("", "walk laptop 44 12")],
}
WRONG = ("Invalid input", "Incomplete command", "not found", "needs different words", "Something went wrong", "Lab commands:",
         "no command line", "There is no", "syntax error", "bad command name", "expected end")


def _python(*args: str, cwd: Path) -> None:
    done = subprocess.run([sys.executable, *args], cwd=cwd, capture_output=True, text=True, encoding="utf-8",
                          env={**os.environ, "PYTHONPATH": str(ROOT / "src"), "PYTHONUTF8": "1"})
    assert done.returncode == 0, done.stdout + done.stderr


def test_the_site_builds_and_every_link_works(tmp_path: Path) -> None:
    _python(str(ROOT / "scripts" / "build_site.py"), "--check", cwd=tmp_path)


def test_the_builder_leaves_other_folders_alone(tmp_path: Path) -> None:
    (tmp_path / "mine.txt").write_text("keep me")
    with pytest.raises(AssertionError, match="left alone"):
        _python(str(ROOT / "scripts" / "build_site.py"), "--out", str(tmp_path), cwd=tmp_path)
    assert (tmp_path / "mine.txt").read_text() == "keep me"


@pytest.mark.parametrize("what", ["challenges", "tours", "python", "shift"])
def test_the_lab_terminal(what: str, tmp_path: Path) -> None:
    _python(str(Path(__file__).resolve()), what, str(tmp_path), cwd=tmp_path)


@pytest.mark.parametrize("page", ["quickstart", "games"])
def test_the_code_in_the_docs_runs(page: str, tmp_path: Path) -> None:
    text = (ROOT / "docs" / f"{page}.md").read_text(encoding="utf-8")
    script = tmp_path / "example.py"
    script.write_text("\n".join(re.findall(r"^```python\n(.*?)^```", text, re.M | re.S)), encoding="utf-8")
    _python(str(script), cwd=tmp_path)


def _play(play, steps: list) -> dict:  # type: ignore[no-untyped-def]
    """Type some lines, each at the device it belongs to, as the page does."""
    answer: dict = {}
    for where, line in steps:
        shell = play.NET["shell"]
        while shell.current and shell.current.device.name != where:
            play.run("exit")
        if where and not shell.current:
            play.run(f"use {where}")
        answer = json.loads(play.run(line))
        assert not any(w in answer["out"] for w in WRONG), f"{line}: {answer['out']}"
    return answer


def _shift() -> None:
    """The game: every ghost gets through an open office, and its ward stops it without stopping anybody's work."""
    import shift  # type: ignore[import-not-found]

    def ask(what: str, *args: str) -> dict:  # type: ignore[type-arg]
        return json.loads(getattr(shift, what)(*args))

    def stuck() -> list:  # type: ignore[type-arg]
        return [name for name in shift.JOBS if ask("job", name)["wrong"]]

    assert set(shift.CLUES) == set(shift.HAUNTINGS) and ask("about")["nights"]
    for ghost, (_, name) in shift.CLUES.items():
        ward = shift.WARDS[name]
        for socket in ("sw1", "sw2"):
            where = socket if socket in ward.where else "r1"
            ask("open_shift", socket)
            answer = ask("attack", ghost)
            assert answer["worked"] and any(f[6] for f in answer["frames"]), (ghost, socket)
            answer = ask("cast", where, name)
            assert answer["on"] and answer["typed"] and answer["wards"][where] == [name]
            assert stuck() == []
            assert not ask("attack", ghost)["worked"], (ghost, socket)
            assert stuck() == []
            assert not ask("cast", where, name)["on"]
            assert ask("attack", ghost)["worked"], f"{name} was not taken down"
    ask("open_shift")
    ask("cast", "r1", "slam")
    assert stuck() == ["shop", "out"]
    assert ask("cast", "r1", "door")["wards"]["r1"] == ["door"] and stuck() == []  # one replaces the other
    ask("cast", "sw2", "sick")
    assert stuck() == ["staff2"]
    met: set = set()
    open_wards: set = set()
    for night in shift.NIGHTS:
        met |= set(night.meet)
        open_wards |= set(night.wards)
        for when, ghost, socket in night.visits:
            ward = shift.WARDS[shift.CLUES[ghost][1]]
            assert ghost in met and ward.name in open_wards and ward.cost <= night.sparks
            assert (socket in shift.SOCKETS) == ("sw1" in ward.where)
        assert list(night.visits) == sorted(night.visits)


def _main(what: str, folder: str) -> None:
    sys.path.insert(0, str(ROOT / "site" / "play"))
    import play  # type: ignore[import-not-found]

    play.home(folder)
    if what == "challenges":
        for i, challenge in enumerate(play.challenges()):
            opened = json.loads(play.open_lab(challenge["lab"]))
            assert opened["frames"] == [] and opened["solved"] == []
            ghost = challenge["foe"] and next(h.name for h in play.HAUNTINGS.values() if h.title == challenge["title"])
            if ghost:
                answer = _play(play, [("", f"haunt {ghost}")])  # it gets through as long as nobody does anything
                assert "The ghost got through" in answer["out"] and answer["solved"] == [], answer["out"]
                assert any(f[6] for f in answer["frames"]) and len(play.TAPS[play.NET["net"]].frames) == 0
            answer = _play(play, SOLUTIONS[challenge["title"]])
            if ghost:
                answer = _play(play, [("", f"haunt {ghost}")])
                assert "everybody can still work" in answer["out"], answer["out"]
            assert i in answer["solved"], challenge["title"]
    elif what == "tours":
        for lab, tours in json.loads(play.info())["tours"].items():
            for label, steps in tours:
                play.open_lab(lab)
                answer = _play(play, steps)
                assert answer["out"] or label == "Plug in a stranger", label
                names = {n["id"] for n in answer["net"]["nodes"]}
                assert names == set(play.NET["net"].devices)
                assert all({f[1], f[2]} <= names for f in answer["frames"])
    elif what == "shift":
        _shift()
    else:
        play.open_lab("office")
        answer = json.loads(play.run_python("net = Network()\nnet.add(PC('a', '10.0.0.1/24'))\nnet.add(PC('b', '10.0.0.2/24'))\n"
                                            "net.connect('a', 'b')\nnet['a'].ping('10.0.0.2')"))
        assert answer["out"] == "10.0.0.2: 4/4 replies, 0% loss" and answer["net"]["lab"] == "yours" and answer["frames"]
        assert "UnknownDeviceError" in json.loads(play.run_python("net['nobody']"))["out"]
        import hashlib
        args = ("sha1", b"welcome-in", b"Guest", 4096, 32)
        assert play._pbkdf2(*args) == hashlib.pbkdf2_hmac(*args)


if __name__ == "__main__":
    _main(*sys.argv[1:])
