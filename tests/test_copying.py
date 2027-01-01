"""SFTP and SCP: from Python, at the prompt of a computer, and with "copy" on a router."""
import pytest

from spectrenet import PC, Network, Router, Switch
from spectrenet.errors import FileError, NoFileError, SignInError, SpectreError
from spectrenet.sftp import ScpSink, ScpSource, Step

BIG = bytes(range(256)) * 1200


def cli(t, *lines):
    return "\n".join(t.execute(line) for line in lines)


@pytest.fixture
def net():
    net = Network(seed=2)
    pc, srv = net.add(PC("pc", "10.0.0.2/24", ip6="fd00::2/64")), net.add(PC("srv", "10.0.0.3/24", ip6="fd00::3/64"))
    r, sw = net.add(Router("r1", {"g0/0": "10.0.0.1/24"})), net.add(Switch("sw", 4))
    for d in (pc, srv, r):
        net.connect(d, sw)
    sw.configure("interface range g0/1 - 4\n spanning-tree portfast")
    srv.serve_ssh({"ada": "engine"})
    r.configure("""
        ip domain-name lab.test
        crypto key generate rsa modulus 1024
        username ada privilege 15 secret engine
        username bob secret engine
        ip scp server enable
        line vty 0 4
         login local
         transport input ssh""")
    net.run(2)
    return net


@pytest.fixture
def screen(net):
    """pc's terminal, which knows both hosts and has a key for the server."""
    t = net["pc"].terminal()
    t.run("ssh-keygen\nssh ada@10.0.0.3 hostname\nyes\nengine\nssh-copy-id ada@10.0.0.3\nengine\nssh ada@10.0.0.1 show clock\nyes\nengine")
    for name, text in (("a.txt", "aaa"), ("b.txt", "bbb" * 9000)):
        net["pc"].write_file(f"/home/user/{name}", text)
    net["pc"].make_folder("/home/user/box")
    net["pc"].write_file("/home/user/box/deep", "x")
    return t


def test_sftp_from_python(net):
    pc, srv, heard = net["pc"], net["srv"], []
    net.on("copy.*", lambda e: heard.append((e.name, e.file, e.bytes, e.user)))
    with pc.sftp("10.0.0.3", "ada", "engine") as files:
        files.write("big.bin", BIG)
        assert files.read("big.bin") == BIG == srv.read_bytes("/home/user/big.bin")
        files.make_folder("d")
        files.write("d/a", "hello")
        files.rename("d/a", "d/b")
        files.go("d")
        assert files.folder == "/home/user/d" and [e.name for e in files.list()] == ["b"]
        assert files.look("../big.bin").size == len(BIG) and files.look("/home/user/d").folder
        for wrong, kind in ((lambda: files.read("nope"), NoFileError), (lambda: files.remove("/home/user/d"), FileError),
                            (lambda: files.write("/x/y", "z"), NoFileError), (lambda: files.make_folder("/home/user/d"), FileError)):
            with pytest.raises(kind):
                wrong()
        files.remove("b")
        files.remove("/home/user/d")
    assert files.closed and not srv.files.own.folders & {"/home/user/d"}
    assert ("copy.stored", "/home/user/big.bin", len(BIG), "ada") in heard and ("copy.read", "/home/user/big.bin", len(BIG), "ada") in heard
    with pytest.raises(SignInError):
        pc.sftp("10.0.0.3", "ada", "wrong")
    with pytest.raises(SignInError):
        pc.sftp("10.0.0.1", "ada", "engine")  # routers have no SFTP server


def test_sftp_on_a_bad_cable(net):
    net.faults.loss("srv", "sw", 0.03)
    with net["pc"].sftp("10.0.0.3", "ada", "engine") as files:
        files.write("big.bin", BIG)
        assert files.read("big.bin") == BIG


def test_sftp_when_the_cable_is_pulled(net):
    files = net["pc"].sftp("10.0.0.3", "ada", "engine")
    net["srv"]["eth0"].link.unplug()
    with pytest.raises(SpectreError):
        files.read("x")
    assert files.closed


@pytest.mark.parametrize("way", ["", "-O "])
def test_scp_at_the_prompt(net, screen, way):
    pc, srv = net["pc"], net["srv"]
    out = screen.execute(f"scp {way}a.txt b.txt ada@10.0.0.3:/tmp")
    assert out.count("100%") == 2 and srv.read_file("/tmp/b.txt") == "bbb" * 9000
    screen.execute(f"scp {way}*.txt ada@10.0.0.3:")
    assert srv.read_file("/home/user/a.txt") == "aaa"
    assert "100%" in screen.execute(f"scp {way}-r box ada@10.0.0.3:new") and srv.read_file("/home/user/new/deep") == "x"
    screen.execute(f"scp {way}-r box ada@10.0.0.3:new")  # the folder is there now, so this goes inside
    assert srv.read_file("/home/user/new/box/deep") == "x"
    screen.execute(f"scp {way}-r ada@10.0.0.3:new /tmp/back")
    assert pc.read_file("/tmp/back/box/deep") == "x"
    screen.execute(f"scp {way}ada@10.0.0.3:/tmp/b.txt /tmp/c.txt")
    assert pc.read_file("/tmp/c.txt") == "bbb" * 9000
    assert screen.execute(f"scp {way}ada@10.0.0.3:nope /tmp").endswith("nope: No such file or directory")
    assert "No such file" in screen.execute(f"scp {way}nope ada@10.0.0.3:") and "not a regular file" in screen.execute(f"scp {way}box ada@10.0.0.3:")
    assert "not a regular file" in screen.execute(f"scp {way}ada@10.0.0.3:new /tmp")


def test_scp_over_ipv6(net, screen):
    assert "can't be established" in screen.execute("scp a.txt ada@[fd00::3]:six")
    assert "100%" in screen.execute("yes") and net["srv"].read_file("/home/user/six") == "aaa"


def test_scp_needs_the_password_and_the_key(net):
    net["pc"].write_file("/home/user/a", "1")
    t = net["pc"].terminal()
    t.execute("scp a ada@10.0.0.3:")
    t.execute("yes")
    assert t.hidden and "try again" in t.execute("wrong")
    assert "100%" in t.execute("engine") and t.prompt.startswith("user@pc")


def test_sftp_at_the_prompt(net, screen):
    srv = net["srv"]
    srv.write_file("/home/user/notes.txt", "hi")
    assert screen.execute("sftp ada@10.0.0.3") == "Connected to 10.0.0.3." and screen.prompt == "sftp> "
    assert screen.execute("ls") == "notes.txt" and screen.execute("ls -l").startswith("-rw-r--r--")
    assert "100%" in cli(screen, "mkdir x", "cd x", "put a.txt", "put -r box") and srv.read_file("/home/user/x/box/deep") == "x"
    assert screen.execute("pwd") == "Remote working directory: /home/user/x"
    cli(screen, "rename a.txt b", "get b /tmp/b", "rm b")
    assert net["pc"].read_file("/tmp/b") == "aaa" and screen.execute("ls") == "box"
    assert "No such file" in screen.execute("get nope") and screen.execute("blah") == "Invalid command."
    assert "not a regular file" in screen.execute("get box") and "b.txt" in screen.execute("lls")
    assert screen.execute("bye") == "" and screen.prompt.startswith("user@pc")
    assert "Fetching" in screen.execute("sftp ada@10.0.0.3:notes.txt /tmp/n") and net["pc"].read_file("/tmp/n") == "hi"


def test_a_router_is_an_scp_server(net, screen):
    r = net["r1"]
    assert "subsystem request failed" in cli(screen, "scp a.txt ada@10.0.0.1:x", "engine")  # the newer way
    assert "100%" in cli(screen, "scp -O ada@10.0.0.1:running-config r1", "engine")
    assert "hostname r1" in net["pc"].read_file("/home/user/r1")
    net["pc"].write_file("/home/user/more", "interface g0/0\n description copied\n")
    cli(screen, "scp -O more ada@10.0.0.1:running-config", "engine")
    assert r["g0/0"].description == "copied"
    cli(screen, "scp -O a.txt ada@10.0.0.1:flash:a.txt", "engine")
    k = r.terminal()
    k.execute("enable")
    assert k.execute("more flash:a.txt") == "aaa" and "a.txt" in k.execute("dir")
    assert "Privilege denied" in cli(screen, "scp -O bob@10.0.0.1:running-config x", "engine")
    assert "ip scp server enable" in r.running_config
    r.configure("no ip scp server enable")
    assert "100%" not in cli(screen, "scp -O ada@10.0.0.1:running-config r2", "engine")


@pytest.mark.parametrize("way", ["scp", "sftp"])
def test_copy_on_a_router(net, way):
    k, srv = net["r1"].terminal(), net["srv"]
    k.execute("enable")
    k.execute(f"copy running-config {way}:")
    assert k.prompt == "Address or name of remote host []? "
    k.execute("10.0.0.3")
    assert k.prompt == "Destination username [r1]? "
    k.execute("ada")
    k.execute("")
    assert k.prompt == "Password: " and k.hidden
    assert "bytes copied" in k.execute("engine") and "hostname r1" in srv.read_file("/home/user/r1-confg")
    url = f"{way}://ada:engine@10.0.0.3"
    assert "[OK - " in k.execute(f"copy {url}/r1-confg flash:old") and "old" in k.execute("dir")
    assert "bytes copied" in k.execute("copy flash:old startup-config") and "hostname r1" in net["r1"].startup_config
    srv.write_file("/tmp/more", "interface g0/0\n description from afar\n")
    k.execute(f"copy {url}//tmp/more running-config")
    assert net["r1"]["g0/0"].description == "from afar"
    assert "No such file" in k.execute(f"copy {url}/none flash:x")
    assert "Permission denied" in k.execute(f"copy {way}://ada:bad@10.0.0.3/r1-confg flash:x")
    cli(k, "delete flash:old", "", "")
    assert "old" not in k.execute("dir") and "Unknown place" in k.execute("copy x y")


def test_scp_refuses_names_that_lead_elsewhere():
    """A server must not be able to write outside the folder that was asked for."""
    said, kept = [], []
    sink = ScpSink(said.append, lambda names, data, told: (kept.append(names), told("")))
    sink.start()
    for line in (b"C0644 1 ../evil\n", b"D0755 0 ..\n", b"C0644 1 /etc/x\n", b"rubbish\n"):
        sink.receive(line)
        assert said[-1].startswith(b"\1")
    sink.receive(b"C0644 1 good\nx\0")
    assert kept == [("good",)]


def test_scp_skips_a_folder_that_is_refused():
    sent, over = [], []
    source = ScpSource(sent.append, [Step("d"), Step("in", b"1"), Step(), Step("after", b"2")], over.append)
    source.receive(b"\0")
    source.receive(b"\1no\n")
    assert sent[-1] == b"C0644 1 after\n"
    source.receive(b"\0\0")
    assert over and "no" in str(over[0])
