"""Virtual machines from the command line: qemu-img, virsh and virt-install next to the real ones (libvirt with QEMU, without KVM)."""
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

from spectrenet import PC, Network

pytestmark = pytest.mark.skipif(sys.platform != "linux" or hasattr(os, "geteuid") and os.geteuid() != 0, reason="needs Linux and root")

QEMU_IMG = """
qemu-img create -f qcow2 a.qcow2 10G
qemu-img create -f raw r.img 1G
qemu-img create r2.img 512M
qemu-img info a.qcow2
qemu-img info r.img
qemu-img create -f qcow2 -b a.qcow2 -F qcow2 b.qcow2
qemu-img create -f qcow2 -b a.qcow2 -F qcow2 c.qcow2 20G
qemu-img info b.qcow2
qemu-img create -f qcow2 -b none.qcow2 -F qcow2 x.qcow2
qemu-img create -f qcow2 -b a.qcow2 x.qcow2
qemu-img resize a.qcow2 20G
qemu-img resize a.qcow2 +5G
qemu-img resize a.qcow2 1G
qemu-img resize --shrink a.qcow2 1G
qemu-img convert -f raw -O qcow2 r.img r.qcow2
qemu-img info r.qcow2
qemu-img check r.qcow2
qemu-img snapshot -c one r.qcow2
qemu-img snapshot -d none r.qcow2
qemu-img info none.qcow2
qemu-img create -f qcow2 a.qcow2
qemu-img create -f nope x 1G
"""
VIRSH = """
virsh net-list --all
virsh net-start default
virsh net-destroy default
virsh net-list
virsh net-list --all
virsh net-start default
virsh net-info default
virsh net-dhcp-leases default
virt-install --name rc1 --memory 256 --vcpus 1 --disk size=3 --import --osinfo detect=on,require=off --noautoconsole --graphics none --virt-type qemu
virsh domstate rc1
virsh dominfo rc1
virsh domiflist rc1
virsh domblklist rc1
virsh domifaddr rc1
virsh vcpucount rc1
virsh start rc1
virsh suspend rc1
virsh domstate rc1
virsh domstate rc1 --reason
virsh resume rc1
virsh autostart rc1
virsh autostart --disable rc1
virsh snapshot-create-as rc1 s1 first
virsh snapshot-list rc1
virsh snapshot-revert rc1 s1
virsh snapshot-revert rc1 none
virsh snapshot-delete rc1 s1
virsh undefine rc1
virsh destroy rc1
virsh destroy rc1
virsh start none
virsh dominfo none
virsh shutdown rc1
virsh setmem rc1
virsh nope
virt-install --name rc1 --memory 256 --disk size=3 --import --osinfo detect=on,require=off --noautoconsole --graphics none --virt-type qemu
virt-install --name rc2 --memory 256 --disk size=3 --virt-type qemu
virt-install --memory 256 --disk none --import --osinfo detect=on,require=off --name rc1 --noautoconsole --graphics none --virt-type qemu
virsh pool-info default
virsh vol-list nope
virsh undefine rc1
virsh domstate rc1
virsh net-destroy default
virsh net-destroy default
virsh uri
"""
# what is different each time, or each computer
CHANGING = ((r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", "UUID"), (r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", "MAC"), (r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?: [+-]\d{4})?", "WHEN"),
            (r"\d\d:\d\d(?::\d\d)?\b", "TIME"), (r"vnet\d+", "vnet"), (r"(CPU time: +)[\d.]+s", r"\1N"), (r"(disk size: )[\d.]+ (?:[KMG]i)?B", r"\1N"), (r"(Security.*?: +).*", r"\1X"),
            (r"((?:Capacity|Allocation|Available): +).*", r"\1N"), (r"(?m)^( *)(?:Id: +)\d+", r"\1Id: N"), (r"(?m)^[ \d]+(?= rc\d|  )", " "), (r" +\n", "\n"), (r"-{5,}", "---"),
            (r"[\d.]+ [kKMG]?i?B/s", "FAST"), (r"(?m)^.*\r", ""), (r"  +", "  "))


def tidy(text):
    for pattern, new in CHANGING:
        text = re.sub(pattern, new, text)
    return text.strip()


def real(script, folder):
    python = next((p for p in ("/usr/bin/python3.12", "/usr/bin/python3") if os.path.exists(p)), "python3")
    out = []
    for line in script.strip().splitlines():
        command = line.replace("virt-install", f"{python} /usr/bin/virt-install", 1) if line.startswith("virt-install") else line
        done = subprocess.run(command, shell=True, cwd=folder, capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL, env={**os.environ, "LC_ALL": "C.UTF-8", "HOME": "/root"})
        out.append((line, tidy(done.stdout + done.stderr), done.returncode))
    return out


def simulated(script):
    net = Network()
    pc = net.add(PC("pc", "10.0.0.5/24"))
    for name in ("qemu-utils", "libvirt-daemon-system", "libvirt-clients", "virtinst"):
        pc.system.packages.add(name)
    net.run(5)
    terminal = pc.terminal()
    terminal.become("root")
    out = []
    for line in script.strip().splitlines():
        said = terminal.execute(line)
        out.append((line, tidy(said), int(terminal.execute("echo $?"))))
    return out


def _lines(command, text):
    """virt-install writes warnings and progress at the same time, so their order says nothing."""
    return sorted(line for line in text.splitlines() if line.strip()) if command.startswith("virt-install") else text


def differences(script, folder):
    return [f"$ {line}\n--- real [{code}]\n{text}\n--- ours [{ours_code}]\n{ours}" for (line, text, code), (_, ours, ours_code) in zip(real(script, folder), simulated(script))
            if (_lines(line, text), code) != (_lines(line, ours), ours_code)]


@pytest.fixture
def libvirt():
    """The real libvirt, with its network and its pool as they are after installing it."""
    for program in ("virsh", "libvirtd", "virtlogd", "virt-install", "qemu-system-x86_64"):
        if not shutil.which(program):
            pytest.skip(f"{program} is not installed")
    started = []
    if subprocess.run(["virsh", "uri"], capture_output=True).returncode:
        for program in ("virtlogd", "libvirtd"):
            started.append(subprocess.Popen([program], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        for _ in range(100):
            if not subprocess.run(["virsh", "uri"], capture_output=True).returncode:
                break
            time.sleep(0.2)
        else:
            pytest.skip("libvirt does not start here")

    def quiet(*words):
        subprocess.run(["virsh", *words], capture_output=True)
    quiet("net-start", "default")
    quiet("net-autostart", "default")
    if "default" not in subprocess.run(["virsh", "pool-list", "--all", "--name"], capture_output=True, text=True).stdout.split():
        Path("/var/lib/libvirt/images").mkdir(parents=True, exist_ok=True)
        quiet("pool-define-as", "default", "dir", "--target", "/var/lib/libvirt/images")
        quiet("pool-start", "default")
        quiet("pool-autostart", "default")
    yield
    quiet("destroy", "rc1")
    quiet("undefine", "rc1", "--remove-all-storage", "--snapshots-metadata")
    for disk in Path("/var/lib/libvirt/images").glob("rc[12]*.qcow2"):
        disk.unlink()
    for program in reversed(started):
        program.terminate()
        program.wait(20)


@pytest.mark.needs("qemu-img")
def test_disk_images(tmp_path):
    found = differences(QEMU_IMG, tmp_path)
    assert not found, "\n\n".join(found)


def test_virsh_and_virt_install(libvirt, tmp_path):
    found = differences(VIRSH, tmp_path)
    assert not found, "\n\n".join(found)
