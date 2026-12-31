"""What other people's code relies on: names, their old forms, and a list that must not change by accident."""
from __future__ import annotations

import json
import sys
import warnings
from pathlib import Path

import pytest

from spectrenet import (PC, AccessPoint, Firewall, Internet, LoadBalancer, Microwave, Monitor, Network, Router, SpectreError,
                        Switch, VpnGateway)
from spectrenet.errors import ConfigurationError, NoRouteError, TcpRefusedError

ROOT = Path(__file__).resolve().parent.parent
LIST = Path(__file__).with_name("public_names.txt")


def public_names() -> str:
    """Every signature on the API page, every event with its fields, and every error code."""
    sys.path.insert(0, str(ROOT / "scripts"))
    try:
        import site_reference
    finally:
        sys.path.pop(0)
    out, wanted, owner = [], False, ""
    for line in site_reference.api().splitlines():
        if line.startswith(("### ", "#### ")):
            owner = line.lstrip("# ")
        elif line == "```signature":
            wanted, whole = True, ""
        elif wanted and line == "```":
            wanted = False
            out.append(f"{owner}: {whole}")
        elif wanted:
            whole += (" " if whole else "") + line.strip()
    out += [f"event {name}: {' '.join(sorted(fields))}".rstrip() for name, fields in site_reference._emits().items()]
    todo = [SpectreError]
    while todo:
        cls = todo.pop()
        if cls.__module__ == "spectrenet.errors":
            out.append(f"error {cls.__name__}: {cls.code}")
            todo += cls.__subclasses__()
    return "\n".join(sorted(out)) + "\n"


def test_public_names_only_change_on_purpose() -> None:
    """When this fails on purpose: python tests/test_public_names.py, and a line in CHANGELOG.md."""
    assert public_names().splitlines() == LIST.read_text(encoding="utf-8").splitlines()


def pair() -> Network:
    net = Network(seed=1)
    net.connect(net.add(PC("a", "10.0.0.1/24")), net.add(PC("b", "10.0.0.2/24")))
    net.run(3)
    return net


# --- old names ---------------------------------------------------------------------
@pytest.mark.parametrize(("make", "old", "new"), [
    (lambda **o: Router("x", **o), {"interfaces": 3}, {"ports": 3}),
    (lambda **o: Firewall("x", **o), {"interfaces": 3}, {"ports": 3}),
    (lambda **o: PC("x", **o), {"interfaces": 3}, {"ports": 3}),
    (lambda **o: Internet("x", **o), {"interfaces": 0}, {"ports": 0}),
    (lambda **o: AccessPoint("x", **o), {"address": "10.0.0.9/24"}, {"ip": "10.0.0.9/24"}),
    (lambda **o: VpnGateway("x", **o), {"share": False}, {"share_internet": False}),
])
def test_old_settings_still_work(make, old, new) -> None:
    def ports_and_addresses(device):
        return [(i.name, str(i.address)) for i in device.interfaces.values()]
    with pytest.warns(DeprecationWarning, match="is now called") as seen:
        before = make(**old)
    assert seen[0].filename == __file__  # the warning points at the line to change
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        assert ports_and_addresses(before) == ports_and_addresses(make(**new))
    with pytest.raises(TypeError, match="only one"):
        make(**old, **new)


def test_old_methods_still_work() -> None:
    net = pair()
    with pytest.warns(DeprecationWarning, match="watch_camera"), pytest.raises(SpectreError):
        net["a"].watch("10.0.0.2", 1)
    lb = net.add(LoadBalancer("lb", "10.0.0.3/24"))
    with pytest.warns(DeprecationWarning, match="share_address"):
        assert str(lb.share("10.0.0.100", priority=50).ip) == "10.0.0.100"
    assert Monitor("m", "10.0.0.4/24").watch_camera  # a monitor has both now


def test_old_event_names_still_work() -> None:
    net, old, new, everything = Network(), [], [], []
    with pytest.warns(DeprecationWarning, match="microwave.power"):
        stop = net.on("oven", old.append)
    net.on("microwave.*", new.append), net.on("*", everything.append)
    oven = net.add(Microwave("m"))
    oven.start(5)
    assert [e.name for e in old] == ["oven"] and [e.name for e in new] == ["microwave.power"] and old[0].on is True
    assert "microwave.power" in [e.name for e in everything]
    stop()
    oven.stop()
    assert len(old) == 1 and len(new) == 2
    with pytest.warns(DeprecationWarning):
        net.on("neighbour.*", old.append)
    net.connect(net.add(PC("a", ip6="2001:db8::1/64")), net.add(PC("b", ip6="2001:db8::2/64")))
    net.run(5)
    assert net["a"].ping("2001:db8::2", count=1)
    assert {e.name for e in old[1:]} == {"neighbour.learned"}


def test_old_event_fields_still_work() -> None:
    net, found = Network(), []
    net.on("neighbor.found", found.append)
    net.connect(net.add(Switch("sw1")), net.add(Switch("sw2")))
    net.run(5)
    event = next(e for e in found if e.device == "sw1")
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        assert event.neighbor == event.data["neighbor"] == "sw2" and "name=" not in str(event)
        assert event.data.get("nothing", 5) == 5
        with pytest.raises(AttributeError):
            _ = event.nothing
    with pytest.warns(DeprecationWarning, match="'neighbor'"):
        assert event.data["name"] == event.data.get("name") == "sw2"


# --- without waiting ---------------------------------------------------------------
def test_starting_things_without_waiting() -> None:
    net, got = pair(), []
    net["b"].serve_http({"/": "hello"})
    tell = lambda result, error: got.append((result, error))  # noqa: E731
    now = net.now
    net["a"].start_ping("10.0.0.2", tell, count=2)
    net["a"].start_traceroute("10.0.0.2", tell)
    net["a"].start_http_get("http://10.0.0.2/", tell)
    assert net.now == now and not got
    net.run(10)
    assert all(error is None for _, error in got) and len(got) == 3
    assert (200, "hello") in [r for r, _ in got]
    assert any(getattr(r, "received", 0) == 2 for r, _ in got) and any(getattr(r, "reached", False) for r, _ in got)


def test_starting_things_that_cannot_work() -> None:
    net, errors = pair(), []
    tell = lambda result, error: errors.append((result, type(error)))  # noqa: E731
    net["a"].resolver.add_host("away", "192.0.2.1")
    net["a"].start_ping("away", tell)
    net["a"].start_traceroute("192.0.2.1", tell)
    net["a"].start_http_get("http://10.0.0.2/", tell)  # nobody serves pages there
    net.run(10)
    assert errors == [(None, NoRouteError), (None, NoRouteError), (None, TcpRefusedError)]
    net["a"].start_ping("nowhere", tell)
    net.run(30)
    assert errors[-1][0] is None and issubclass(errors[-1][1], SpectreError)


def test_starting_from_an_event_handler() -> None:
    net, got = pair(), []
    stop = net.on("icmp.echo", lambda e: (stop(), net["b"].start_ping("10.0.0.1", lambda r, _: got.append(r), count=1)))
    assert net["a"].ping("10.0.0.2", count=1)
    net.run(5)
    assert got and got[0].received == 1


# --- types of your own -------------------------------------------------------------
class Drone(PC):
    kind = "drone"
    saved_fields = ("charge", "route")

    def __init__(self, name: str, *args, **options) -> None:
        super().__init__(name, *args, **options)
        self.charge, self.route = 100, []


class Junction(Switch):
    """Nothing new, only another class."""


class Relay(Router):
    saved_fields = ("secret",)
    secret = object()


def test_own_types_survive_saving(tmp_path: Path) -> None:
    net = Network()
    drone, junction = net.add(Drone("d", "10.0.0.1/24", os="windows")), net.add(Junction("j", 4))
    drone.charge, drone.route = 40, [[1, 2]]
    net.connect(drone, junction)
    junction.access("g0/1", 7)
    again = Network.load(net.save(tmp_path / "x.json"))
    assert type(again["d"]) is Drone and type(again["j"]) is Junction
    assert (again["d"].charge, again["d"].route, again["d"].os) == (40, [[1, 2]], "windows")
    assert again.to_dict() == net.to_dict()
    data = net.to_dict()
    data["devices"][0]["module"] = "a_file_with_another_name"
    path = tmp_path / "moved.json"
    path.write_text(json.dumps(data))
    assert type(Network.load(path)["d"]).__name__ == "Drone"


def test_own_types_that_cannot_be_kept(tmp_path: Path) -> None:
    net = Network()
    net.add(Relay("r"))
    path = tmp_path / "x.json"
    path.write_text("before")
    with pytest.raises(ConfigurationError, match="cannot be written"):
        net.save(path)
    assert path.read_text() == "before"
    net = Network()
    net.add(Drone("d"))
    data = net.to_dict()
    data["devices"][0]["type"] = "Submarine"
    path.write_text(json.dumps(data))
    with pytest.raises(ConfigurationError, match="Submarine") as caught:
        Network.load(path)
    assert "Import" in caught.value.hint


if __name__ == "__main__":
    sys.path.insert(0, str(ROOT / "src"))
    LIST.write_text(public_names(), encoding="utf-8")
