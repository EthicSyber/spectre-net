"""Where routers, switches and firewalls keep their configuration, and going back to another one."""
import pytest

from spectrenet import Firewall, Network, Router, Switch


def run(d, *lines: str) -> str:  # type: ignore[no-untyped-def]
    t, out = d.terminal(), ""
    for line in ("enable", *lines):
        out = t.execute(line)
    return out


def lone(d):  # type: ignore[no-untyped-def]
    net = Network(seed=1)
    other = net.add(Router("other"))
    net.add(d)
    net.connect(d, other)
    return d


@pytest.mark.parametrize("make, prefix", [(lambda: Router("r"), ()), (lambda: Switch("r"), ()), (lambda: Router("r", os="eos"), ()),
                                          (lambda: Firewall("r"), ("",))])
def test_what_is_not_saved_is_lost(make, prefix) -> None:  # type: ignore[no-untyped-def]
    d = lone(make())
    run(d, *prefix, "conf t", "hostname saved", "end", "copy running-config startup-config" if d.os == "ios" else "write")
    run(d, *prefix, "conf t", "hostname forgotten")
    assert d.hostname == "forgotten"
    d.reload()
    d.network.run(60)
    assert d.hostname == "saved" and d.powered


def test_where_cisco_keeps_it() -> None:
    d = lone(Router("r"))
    assert "No files" in run(d, "dir nvram:")
    assert run(d, "show startup-config") == "startup-config is not present"
    run(d, "write memory")
    assert "startup-config" in run(d, "dir nvram:") and "startup-config" not in run(d, "dir")
    assert "running-config" in run(d, "dir system:") and ".bin" in run(d, "dir")
    assert run(d, "show startup-config").startswith("Using ")
    assert "nvram:" in run(d, "show file systems")
    assert run(d, "more nvram:startup-config") == run(d, "more system:running-config")


def test_where_arista_keeps_it() -> None:
    d = lone(Router("r", os="eos"))
    run(d, "conf t", "interface Ethernet1", "ip address 10.1.1.1/24", "end", "write")
    assert "startup-config" in run(d, "dir flash:")
    assert "   ip address 10.1.1.1/24" in run(d, "more flash:startup-config")  # its own words, not Cisco's


def test_configure_replace_removes_what_was_added() -> None:
    for d in (lone(Router("r")), lone(Router("r", os="eos"))):
        run(d, "copy running-config flash:before", "")
        before = d.running_config
        run(d, "conf t", "hostname changed", "interface loopback 5", "ip address 5.5.5.5 255.255.255.255" if d.os == "ios" else "ip address 5.5.5.5/32")
        assert d.running_config != before
        assert "Rollback Done" in run(d, "configure replace flash:before force")
        assert d.running_config == before


def test_archive() -> None:
    d = lone(Router("r"))
    run(d, "conf t", "archive", "path flash:$h", "write-memory", "maximum 2", "end", "write memory")
    run(d, "write memory")
    run(d, "write memory")
    assert d.archive.names == ["flash:r-2", "flash:r-3"]
    assert "r-3 <- Most Recent" in run(d, "show archive") and "r-1" not in run(d, "dir")
    run(d, "conf t", "hostname other")
    assert run(d, "show archive config differences flash:r-3").splitlines()[1:] == ["-hostname r", "+hostname other"]
    run(d, "conf t", "archive", "time-period 10")
    d.network.run(700)
    assert d.archive.names[-1] == "flash:other-4"
    assert "archive\n path flash:$h\n maximum 2\n write-memory\n time-period 10" in d.running_config


def test_archive_on_a_server() -> None:
    from spectrenet import PC
    net = Network(seed=1)
    r, pc = net.add(Router("r")), net.add(PC("pc", "10.0.0.2/24"))
    net.connect(r, pc)
    r.configure("interface g0/0\n ip address 10.0.0.1 255.255.255.0\n no shutdown\narchive\n path tftp://10.0.0.2/r")
    pc.serve_tftp()
    net.run(2)
    assert run(r, "archive config") == ""
    files = pc.files.own.data
    assert b"hostname r" in next(data for name, data in files.items() if name.endswith("r-1"))


def test_junos_goes_back_and_reads_files() -> None:
    d = lone(Router("r", os="junos"))
    t = d.terminal()
    for line in ("configure", "set system host-name one", "commit", "set system host-name two", "commit", "save two.conf", "rollback 1", "commit"):
        out = t.execute(line)
    assert d.hostname == "one" and "complete" in out
    assert "load complete" in t.execute("load override two.conf")
    assert "+   host-name two;" in t.execute("show | compare")
    t.execute("load merge terminal")
    t.execute("system { name-server { 8.8.8.8; 9.9.9.9; } }")
    assert "load complete" in t.execute("\x04")
    t.execute("commit and-quit")
    assert d.hostname == "two" and "8.8.8.8" in t.execute("show configuration system")
    assert "juniper.conf.1.gz" in t.execute("file list /config")
    assert "host-name one;" in t.execute("file show /config/juniper.conf.1.gz")
    t.execute("request system configuration rescue save")
    for line in ("configure", "set system host-name three", "commit", "rollback rescue", "commit"):
        t.execute(line)
    assert d.hostname == "two"


def test_junos_says_what_is_wrong_in_a_file() -> None:
    t = lone(Router("r", os="junos")).terminal()
    t.execute("configure")
    t.execute("load merge terminal")
    t.execute("system { host-name x;")
    assert "syntax error" in t.execute("\x04")
    assert "No such file" in t.execute("load merge nothing.conf")


def test_routeros_export_backup_and_reset() -> None:
    d = lone(Router("r", os="routeros"))
    t = d.terminal()
    for line in ("/system identity set name=mk", "/export file=all", "/system backup save name=b", "/system identity set name=other"):
        t.execute(line)
    assert "all.rsc" in t.execute("/file print") and "b.backup" in t.execute("/file print")
    t.execute("/system reset-configuration")
    t.execute("y")
    assert d.hostname == "r" and "b.backup" in t.execute("/file print")
    t.execute("/system backup load name=b")
    t.execute("y")
    assert d.hostname == "mk"
    t.execute("/system reset-configuration run-after-reset=all.rsc")
    t.execute("y")
    assert d.hostname == "mk"


@pytest.mark.parametrize("os", ["ios", "eos", "junos", "routeros"])
def test_files_are_in_the_lab_file(os: str, tmp_path) -> None:  # type: ignore[no-untyped-def]
    d = lone(Router("r", os=os))
    d.shelf.put(d.shelf.at("note.txt" if os in ("junos", "routeros") else "flash:note.txt"), b"hello")
    if os in ("ios", "eos"):
        run(d, "write memory" if os == "ios" else "write")
    d.network.save(tmp_path / "a.json")
    again = Network.load(tmp_path / "a.json")
    e = again["r"]
    assert e.shelf.get(e.shelf.at("note.txt" if os in ("junos", "routeros") else "flash:note.txt")) == b"hello"
    assert e.saved_text == d.saved_text
    again.save(tmp_path / "b.json")
    assert (tmp_path / "a.json").read_text() == (tmp_path / "b.json").read_text()
