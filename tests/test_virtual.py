"""Computers inside a computer: libvirt on Linux, Hyper-V on Windows, multipass, their networks, disks and snapshots."""
import json

import pytest

from spectrenet import PC, HomeRouter, Network
from spectrenet.errors import VirtualizationError
from spectrenet.labs import LABS
from spectrenet.lab import network_from_dict
from spectrenet.terminal.virsh import rounded, size_of


def says(t, line: str, *wanted: str, never: str = "\0") -> str:  # type: ignore[no-untyped-def]
    out = t.execute(line)
    for text in wanted:
        assert text in out, f"{line}: {out}"
    assert never not in out, f"{line}: {out}"
    return out


def house(os: str = "linux") -> "tuple[Network, PC, PC]":
    net = Network(seed=1)
    home, host, other = net.add(HomeRouter("home")), net.add(PC("host", "dhcp", os=os)), net.add(PC("other", "192.168.1.10/24", "192.168.1.1"))
    net.connect(host, home)
    net.connect(other, home)
    net.run(20)
    return net, host, other


def again(net: Network) -> Network:
    return network_from_dict(json.loads(json.dumps(net.to_dict())))


@pytest.fixture
def lab() -> Network:
    return LABS["virtual"]()


# --- from Python ---------------------------------------------------------------------------------------------------
def test_a_machine_is_a_computer_of_its_own() -> None:
    net, host, other = house()
    web = host.vms.create("web", memory=1024)
    net.run(30)
    assert web.state == "running" and web.ip == "192.168.122.2" and net["web"] is web.computer
    assert host.ping(web.ip) and net["web"].ping("192.168.1.10")
    assert not other.ping(web.ip)  # it hides behind its host
    net["web"].write_file("/root/note", "kept")
    web.shutdown()
    net.run(30)
    assert web.state == "shut off" and not host.ping(web.ip or "192.168.122.2")
    web.start()
    net.run(30)
    assert net["web"].read_file("/root/note") == "kept"


def test_snapshots_bring_back_what_was_there() -> None:
    net, host, _ = house()
    web = host.vms.create("web")
    net.run(30)
    net["web"].write_file("/root/note", "before")
    web.snapshot("one")
    net["web"].write_file("/root/note", "after")
    web.revert("one")
    assert net["web"].read_file("/root/note") == "before"
    with pytest.raises(VirtualizationError):
        web.revert("two")


def test_machines_go_off_with_their_host_and_survive_in_a_file() -> None:
    net, host, _ = house()
    heard = []
    net.on("vm.stopped", lambda e: heard.append(e.machine))
    web = host.vms.create("web")
    net.run(30)
    net["web"].write_file("/root/note", "kept")
    copy = again(net)
    copy.run(20)
    assert copy["host"].vms.of("libvirt")[0].running and copy["web"].read_file("/root/note") == "kept" and copy["web"].ping("192.168.1.10")
    host.power_off()
    assert not web.running and heard == ["web"]
    net.remove("host")
    assert "web" not in net


def test_sizes() -> None:
    assert [size_of(t) for t in ("10G", "512M", "1024", "x")] == [10 * 1024 ** 3, 512 * 1024 ** 2, 1024, None]
    assert [rounded(n) for n in (0, 200704, 1610612736, 21474836480)] == ["0 B", "196 KiB", "1.5 GiB", "20 GiB"]


# --- Linux -----------------------------------------------------------------------------------------------------------
def test_the_wiki_needs_its_network(lab: Network) -> None:
    t = lab["tower"].terminal()
    says(t, "virsh list --all", "wiki   shut off")
    says(t, "virsh start wiki", "error: Failed to start domain 'wiki'", "network 'default' is not active")
    says(t, "virsh net-start default", "Network default started")
    says(t, "virsh start wiki", "Domain 'wiki' started")
    says(t, "virsh start wiki; echo $?", "error: Domain is already active", "1")
    lab.run(30)
    says(t, "virsh domifaddr wiki", "192.168.122.2/24")
    says(t, "curl http://192.168.122.2/", "computer inside a computer")
    says(t, "virsh dominfo wiki", "State:          running", "Max memory:     1048576 KiB")
    says(t, "virsh shutdown wiki", "Domain 'wiki' is being shutdown")
    lab.run(20)
    says(t, "virsh domstate wiki", "shut off")


def test_a_cloud_image_sets_itself_up(lab: Network) -> None:
    t = lab["tower"].terminal()
    t.execute("virsh net-start default")
    says(t, "sudo qemu-img create -f qcow2 -b spectre-linux-1-cloudimg-amd64.img -F qcow2 /var/lib/libvirt/images/web.qcow2 10G", "backing_fmt=qcow2")
    says(t, "virt-install --name web --memory 1024 --disk /var/lib/libvirt/images/web.qcow2 --import --osinfo spectre1 --cloud-init user-data=user-data --noautoconsole",
         "Domain creation completed.")
    lab.run(60)
    says(t, "curl http://192.168.122.2/", "Hello from web")
    t.execute("ssh ada@192.168.122.2")
    t.execute("yes")
    t.execute("workshop")
    says(t, "sudo tail -1 /var/log/cloud-init-output.log", "Cloud-init v.", "finished at")
    t.execute("exit")
    t.execute("virsh destroy web")
    says(t, "virsh undefine web --remove-all-storage", "has been undefined", "removed")
    says(t, "virsh list --all", never="web")
    assert "web" not in lab


def test_install_from_a_disc_and_make_a_copy(lab: Network) -> None:
    t = lab["tower"].terminal()
    t.execute("virsh net-start default")
    t.execute("wget -q http://packages.spectre.test/images/spectre-linux-1-live-server-amd64.iso")
    says(t, "virt-install --name srv --memory 2048 --disk size=10 --cdrom spectre-linux-1-live-server-amd64.iso --osinfo spectre1 --noautoconsole --wait",
         "Domain has shutdown. Continuing.", "Domain creation completed.")
    says(t, "virt-clone --original srv --auto-clone", "ERROR")  # not while it runs
    lab.run(40)
    t.execute("virsh shutdown srv")
    lab.run(20)
    says(t, "virt-clone --original srv --auto-clone", "Clone 'srv-clone' created successfully.")
    says(t, "virsh domblklist srv-clone", "srv-clone.qcow2")


def test_a_bridge_puts_machines_on_the_real_network() -> None:
    net, host, other = house()
    t = host.terminal()
    for name in ("libvirt-daemon-system", "libvirt-clients", "virtinst", "qemu-utils", "bridge-utils"):
        host.system.packages.add(name)
    t.execute("sudo tee /etc/netplan/50-cloud-init.yaml > /dev/null <<X\nnetwork:\n  version: 2\n  ethernets:\n    eth0:\n      dhcp4: false\n  bridges:\n    br0:\n"
              "      interfaces: [eth0]\n      dhcp4: true\nX")
    t.execute("sudo netplan apply")
    net.run(10)
    says(t, "ip -br a", "br0")
    assert host.ping("192.168.1.10")
    web = host.vms.create("web", network="bridge:br0")
    net.run(40)
    assert web.ip.startswith("192.168.1.") and other.ping(web.ip)
    says(t, "brctl show", "br0", "eth0", "vnet")
    assert again(net)["host"].vms.of("libvirt")[0].nics[0].network == "bridge:br0"


def test_disk_images_know_their_base() -> None:
    t = house()[1].terminal()
    t.device.system.packages.add("qemu-utils")
    t.execute("mkdir d; qemu-img create -f qcow2 d/a.qcow2 10G; qemu-img create -f qcow2 -b a.qcow2 -F qcow2 d/b.qcow2")
    says(t, "qemu-img info d/b.qcow2", "virtual size: 10 GiB (10737418240 bytes)", "backing file: a.qcow2 (actual path: d/a.qcow2)", "file length: 192 KiB (197120 bytes)")
    says(t, "qemu-img create -f qcow2 -b none -F raw x 1G; echo $?", "Could not open backing image.", "1")
    says(t, "qemu-img resize d/a.qcow2 1G", "--shrink")


# --- Windows and everybody ---------------------------------------------------------------------------------------------
def test_hyper_v(lab: Network) -> None:
    t = lab["win"].terminal()
    t.execute("powershell")
    t.execute("New-VHD -Path C:\\web.vhdx -ParentPath C:\\images\\spectre-linux-1.vhdx -Differencing")
    says(t, 'New-VM -Name web -MemoryStartupBytes 2GB -VHDPath C:\\web.vhdx -SwitchName "Default Switch"', "web  Off")
    t.execute("Start-VM web")
    lab.run(30)
    says(t, "(Get-VMNetworkAdapter -VMName web).IPAddresses", "172.28.16.")
    t.execute("vmconnect localhost web")
    says(t, "ping -c1 192.168.1.10", "1 received")
    t.execute("^]")
    t.execute("Checkpoint-VM -Name web -SnapshotName before")
    says(t, "Get-VMSnapshot web", "before")
    t.execute("Stop-VM web")
    t.execute("Remove-VM web -Force")
    says(t, "Get-VM web", "unable to find a virtual machine")


def test_hyper_v_has_to_be_switched_on_first() -> None:
    net, host, _ = house("windows")
    t = host.terminal()
    t.execute("powershell")
    says(t, "Get-VM", "Hyper-V is not switched on here")
    host.vms.enable()
    says(t, "Get-VMSwitch", "Default Switch")


@pytest.mark.parametrize("os", ["linux", "macos", "windows"])
def test_multipass_works_everywhere(os: str) -> None:
    net, host, other = house(os)
    other.serve_packages()
    other.serve_dns({"packages.spectre.test": "192.168.1.10"})
    host.set_dns("192.168.1.10")
    host.system.packages.add("Canonical.Multipass" if os == "windows" else "multipass")
    if os == "windows":
        host.vms.enable()
    t = host.terminal()
    says(t, "multipass launch --name box", "Launched: box")
    says(t, "multipass exec box -- ping -c1 192.168.1.10", "1 received")
    says(t, "multipass list", "box", "Running")
    says(t, "multipass stop box")
    says(t, "multipass list", "Stopped")
    says(t, "multipass delete --purge box")
    says(t, "multipass list", "No instances found.")


def test_ssh_without_passwords() -> None:
    net, host, other = house()
    other.serve_ssh({"ada": "word"})
    other.files.own.folders_to("/etc/ssh/sshd_config.d")
    other.write_file("/etc/ssh/sshd_config.d/10-keys.conf", "PasswordAuthentication no\n")
    t = host.terminal()
    t.execute("ssh ada@192.168.1.10")
    says(t, "yes", "Permission denied (publickey).")
