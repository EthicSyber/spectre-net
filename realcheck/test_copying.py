"""SFTP and SCP against OpenSSH, in both directions."""
import os
import re

import pytest
from test_signing_in import QUIET, ada, cli, desk  # noqa: F401

ASK = "SSH_ASKPASS_REQUIRE=force SSH_ASKPASS=./word "
BIG = bytes(range(256)) * 700


@pytest.fixture
def real(desk):  # noqa: F811
    live, r, pc, host = desk
    host.file("word", "#!/bin/sh\necho engine\n", 0o755)
    (host.dir / "big.bin").write_bytes(BIG)
    host.run("mkdir -p box/deep; echo one > box/a; echo two > box/deep/b")
    pc.serve_ssh({"ada": "engine"})
    return desk


@pytest.mark.needs("scp", "sftp")
@pytest.mark.parametrize("way", ["", "-O"])
def test_openssh_scp_with_our_pc(real, way):
    live, _, pc, host = real
    out = host.talk(f"{ASK} scp {way} {QUIET} big.bin ada@10.0.0.3:; {ASK} scp {way} -r {QUIET} box ada@10.0.0.3:/tmp/new; echo $?")
    assert out.rstrip().endswith("0"), out
    assert pc.read_bytes("/home/ada/big.bin") == BIG
    assert pc.read_file("/tmp/new/a") == "one\n" and pc.read_file("/tmp/new/deep/b") == "two\n"
    out = host.talk(f"{ASK} scp {way} {QUIET} ada@10.0.0.3:big.bin back.bin; {ASK} scp {way} -r {QUIET} ada@10.0.0.3:/tmp/new again; "
                    f"{ASK} scp {way} {QUIET} ada@10.0.0.3:nothing x")
    assert (host.dir / "back.bin").read_bytes() == BIG, out
    assert (host.dir / "again/deep/b").read_text() == "two\n"
    assert "No such file or directory" in out and not (host.dir / "x").exists(), out


@pytest.mark.needs("sftp")
def test_openssh_sftp_with_our_pc(real):
    live, _, pc, host = real
    host.file("todo", "\n".join([
        "pwd", "put big.bin", "mkdir things", "put -r box things", "ls -l", "cd things/box", "ls", "rename a z", "get z got",
        "rm z", "-rm nothing", "-mkdir deep", "cd /tmp", "pwd", "df", "bye"]).replace("df\n", ""))
    out = host.talk(f"{ASK} sftp {QUIET} -o BatchMode=no -b todo ada@10.0.0.3")
    assert "Remote working directory: /home/ada" in out and "Remote working directory: /tmp" in out, out
    assert pc.read_bytes("/home/ada/big.bin") == BIG, out
    assert (host.dir / "got").read_text() == "one\n"
    assert [e.name for e in pc.list_files("/home/ada/things/box")] == ["deep"], out
    assert str(len(BIG)) in out, out


@pytest.mark.needs("scp")
def test_openssh_scp_with_our_router(real):
    live, r, _, host = real
    r.configure("ip scp server enable")
    out = host.talk(f"{ASK} scp -O {QUIET} ada@10.0.0.1:running-config here")
    assert "hostname r1" in (host.dir / "here").read_text(), out
    host.file("more", "interface g0/0\n description copied\n")
    out = host.talk(f"{ASK} scp -O {QUIET} more ada@10.0.0.1:running-config; {ASK} scp -O {QUIET} big.bin ada@10.0.0.1:flash:image; echo $?")
    assert "description copied" in r.running_config and out.rstrip().endswith("0"), out
    assert re.search(r" 179200 .* image\n", cli(r, "dir"))
    out = host.talk(f"{ASK} scp {QUIET} more ada@10.0.0.1:x")  # the newer way is not for routers
    assert "subsystem request failed" in out or "Connection closed" in out, out


@pytest.mark.needs("/usr/sbin/sshd", "ssh-keygen")
def test_our_pc_and_router_copy_with_openssh(real, ada):  # noqa: F811
    live, r, pc, host = real
    host.run("ssh-keygen -q -t ed25519 -N \"\" -f host")
    os.makedirs("/run/sshd", exist_ok=True)
    host.file("sshd.conf", f"HostKey {host.dir}/host\nPasswordAuthentication yes\nUsePAM yes\nPidFile none\n"
                           "Subsystem sftp internal-sftp\n")
    host.serve(f"/usr/sbin/sshd -D -e -f {host.dir}/sshd.conf", 22)
    home = f"/home/{ada}"
    with pc.sftp("10.0.0.2", ada, "engine") as files:
        assert files.folder == home
        files.write("big", BIG)
        assert files.read("big") == BIG and files.look("big").size == len(BIG)
        files.make_folder("things")
        files.rename("big", "things/big")
        assert [e.name for e in files.list("things")] == ["big"]
    pc.write_file("/home/user/a.txt", "from afar\n")
    t = pc.terminal()
    for way in ("", "-O "):
        out = t.run(f"scp {way}a.txt {ada}@10.0.0.2:copy{way.strip()}\n" + ("yes\n" if not way else "") + "engine")
        assert "100%" in out, out + host.log
        out = t.run(f"scp {way}-r {ada}@10.0.0.2:things /tmp/got{way.strip()}\nengine")
        assert "100%" in out and pc.read_bytes(f"/tmp/got{way.strip()}/big") == BIG, out
    assert open(f"{home}/copy").read() == open(f"{home}/copy-O").read() == "from afar\n"
    for way in ("scp", "sftp"):
        out = cli(r, f"copy running-config {way}://{ada}:engine@10.0.0.2/{way}.cfg")
        assert "bytes copied" in out and "hostname r1" in open(f"{home}/{way}.cfg").read(), out
        out = cli(r, f"copy {way}://{ada}:engine@10.0.0.2/{way}.cfg flash:{way}")
        assert "[OK" in out, out
    assert "No such file" in cli(r, f"copy scp://{ada}:engine@10.0.0.2/none flash:x")
