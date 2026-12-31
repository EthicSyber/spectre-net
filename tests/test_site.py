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
SOLUTIONS = {
    "First contact": [("pc1", "ping www.office.lab")],
    "Cut the wire": [("", "unplug sw1 core"), ("", "wait 60"), ("pc1", "ping www.office.lab")],
    "Bottle the spectres": [("", "capture lab.pcap"), ("pc1", "ping www.office.lab"), ("", "capture stop")],
    "A door in the wall": [("", "forward home 8080 pc1 80"), ("web", "curl http://203.0.113.100:8080/")],
    "An uninvited guest": [("", "disconnect pc1 sw1"), ("", "connect laptop sw1:g0/3"), ("", "wait 5")],
    "Lose a whole router": [("", "power gw1 off"), ("", "wait 60"), ("pc1", "curl http://news.example.net/")],
    "Walk through walls": [("", "walk laptop 26 8"), ("", "walk laptop 44 12")],
}
WRONG = ("Invalid input", "Incomplete command", "not found", "needs different words", "Something went wrong", "Lab commands:",
         "no command line", "There is no")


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


@pytest.mark.parametrize("what", ["challenges", "tours", "python"])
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


def _main(what: str, folder: str) -> None:
    sys.path.insert(0, str(ROOT / "site" / "play"))
    import play  # type: ignore[import-not-found]

    play.home(folder)
    if what == "challenges":
        for i, challenge in enumerate(play.challenges()):
            opened = json.loads(play.open_lab(challenge["lab"]))
            assert opened["frames"] == [] and opened["solved"] == []
            answer = _play(play, SOLUTIONS[challenge["title"]])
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
