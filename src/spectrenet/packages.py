"""Programs that can be added and removed: apt on Linux, Homebrew on a Mac, winget on Windows.

They come over the simulated network, as web pages from a computer with ``serve_packages()``. A computer finds it by the
name packages.spectre.test, or by what its list of sources says. Without one, installing fails as it would on a real
computer that is not on the internet.
"""
from __future__ import annotations

import json
import zlib
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Callable, Iterable

from .errors import ConfigurationError
from .files import Made

if TYPE_CHECKING:
    from .computer import System
    from .devices import Device


@dataclass(frozen=True)
class Package:
    name: str
    version: str
    size: int  # KB to fetch. Unpacked it is about three times that
    text: str
    commands: "tuple[str, ...]" = ()
    service: str = ""  # started right after installing
    there: bool = True  # on a new computer
    needs: "tuple[str, ...]" = ()
    removable: bool = True
    snap: bool = False  # comes from the snap store and not from apt


def _list(*rows: "tuple[Any, ...]", **more: Any) -> "dict[str, Package]":
    return {row[0]: Package(row[0], row[1], row[2], row[3], tuple(row[4].split()), **more) for row in rows}


LINUX = {
    **_list(("bash", "5.2.21-2", 794, "GNU Bourne Again SHell", "bash sh"),
            ("coreutils", "9.4-3", 1413, "GNU core utilities", "basename cat chgrp chmod chown cp cut date df dirname du echo env "
             "dd false head id install link ln ls md5sum mkdir mktemp mv nohup nproc printenv split pwd readlink realpath rm rmdir seq sha256sum "
             "comm expr fold sha1sum shuf sleep sort stat sync tac tail tee test touch tr true truncate uname uniq wc whoami who yes"),
            ("apt", "2.8.3", 1376, "commandline package manager", "apt apt-get apt-cache dpkg"),
            ("procps", "4.0.4-4", 708, "/proc file system utilities", "free kill pgrep pkill ps top uptime w watch sysctl"),
            ("systemd", "255.4-1", 3475, "system and service manager", "systemctl journalctl hostnamectl timedatectl loginctl "
             "resolvectl networkctl systemd-analyze reboot poweroff shutdown halt"),
            ("util-linux", "2.39.3-9", 1128, "miscellaneous system utilities", "dmesg fdisk lsblk lscpu mount umount su kill more "
             "last logger findmnt blkid fallocate"),
            ("passwd", "1:4.13", 845, "change and administer password and group data", "passwd useradd userdel usermod groupadd "
             "groupdel chpasswd gpasswd chage groups"),
            ("adduser", "3.137", 101, "add and remove users and groups", "adduser deluser addgroup delgroup"),
            ("sudo", "1.9.15p5-3", 947, "provide limited super user privileges to specific users", "sudo visudo"),
            ("iproute2", "6.1.0-1", 1121, "networking and traffic control tools", "ip ss"),
            ("netplan.io", "1.0.1-1", 69, "declarative network configuration", "netplan"),
            ("findutils", "4.9.0-5", 298, "utilities for finding files", "find xargs"),
            ("grep", "3.11-4", 162, "GNU grep, egrep and fgrep", "grep"), ("sed", "4.9-2", 193, "GNU stream editor", "sed"),
            ("mawk", "1.3.4", 128, "Pattern scanning and text processing language", "awk"), removable=False),
    **_list(("bind9-dnsutils", "9.18.30", 156, "Clients provided with BIND 9", "dig nslookup host"),
            ("chrony", "4.5-1", 316, "Versatile implementation of the Network Time Protocol", "chronyc"),
            ("cron", "3.0pl1-184", 84, "process scheduling daemon", "crontab"),
            ("cups-client", "2.4.7-1", 139, "printer client programs", "lp lpr"),
            ("curl", "8.5.0-2", 227, "command line tool for transferring data with URL syntax", "curl"),
            ("ethtool", "1:6.7-1", 229, "display or change Ethernet device settings", "ethtool"),
            ("ffmpeg", "7:6.1.1-3", 2000, "Tools for transcoding, streaming and playing of multimedia files", "ffplay"),
            ("iperf3", "3.16-1", 29, "Internet Protocol bandwidth measuring tool", "iperf3"),
            ("iputils-ping", "3:20240117", 44, "Tools to test the reachability of network hosts", "ping ping6"),
            ("isc-dhcp-client", "4.4.3-P1", 332, "DHCP client for automatically obtaining an IP address", "dhclient"),
            ("iw", "5.19-1", 97, "tool for configuring Linux wireless devices", "iw"),
            ("nano", "7.2-2", 282, "small, friendly text editor", "nano"),
            ("net-tools", "2.10-0.1", 204, "NET-3 networking toolkit", "ifconfig arp netstat route"),
            ("netcat-openbsd", "1.226-1", 44, "TCP/IP swiss army knife", "nc"),
            ("network-manager", "1.46.0", 2000, "network management framework", "nmcli"),
            ("nfs-common", "1:2.6.4-3", 249, "NFS support files common to client and server", "showmount"),
            ("nmap", "7.94", 1694, "The Network Mapper", "nmap"),
            ("open-iscsi", "2.1.9-3", 342, "iSCSI initiator tools", "iscsiadm"),
            ("openssh-client", "1:9.6p1-3", 906, "secure shell (SSH) client", "ssh scp sftp ssh-keygen ssh-copy-id"),
            ("openssh-server", "1:9.6p1-3", 509, "secure shell (SSH) server, for secure access from remote machines", ""),
            ("snapd", "2.63", 27000, "Daemon and tooling that enable snap packages", "snap"),
            ("snmp", "5.9.4", 176, "SNMP (Simple Network Management Protocol) applications", "snmpwalk snmpget snmpset"),
            ("socat", "1.8.0.0-4", 374, "multipurpose relay for bidirectional data transfer", "socat"),
            ("tcpdump", "4.99.4-3", 479, "command-line network traffic analyzer", "tcpdump"),
            ("telnet", "0.17", 3, "Telnet client", "telnet"),
            ("traceroute", "1:2.1.5-1", 49, "Traces the route taken by packets over an IPv4/IPv6 network", "traceroute traceroute6"),
            ("vim", "2:9.1.0016-1", 1880, "Vi IMproved - enhanced vi editor", "vim vi"),
            ("wget", "1.21.4-1", 334, "retrieves files from the web", "wget"),
            ("wireguard-tools", "1.0.2021-1", 89, "fast, modern, secure kernel VPN tunnel", "wg wg-quick"),
            ("wireless-tools", "30~pre9", 107, "Tools for manipulating Linux Wireless Extensions", "iwconfig"),
            ("wpasupplicant", "2:2.10-21", 1380, "client support for WPA and WPA2 (IEEE 802.11i)", "wpa_supplicant wpa_cli")),
    "nginx": Package("nginx", "1.24.0-2", 520, "small, powerful, scalable web/proxy server", (), "nginx", False),
    "bind9": Package("bind9", "9.18.30", 259, "Internet Domain Name Server", (), "named", False, ("bind9-utils",)),
    "bind9-utils": Package("bind9-utils", "9.18.30", 159, "Utilities for BIND 9", ("rndc", "named-checkconf", "named-checkzone"), "", False),
    "apache2": Package("apache2", "2.4.58-1", 1900, "Apache HTTP Server", ("apache2ctl",), "apache2", False),
    "qemu-utils": Package("qemu-utils", "1:8.2.2", 2121, "QEMU utilities", ("qemu-img",), "", False),
    "qemu-system-x86": Package("qemu-system-x86", "1:8.2.2", 11100, "QEMU full system emulation binaries (x86)", (), "", False, ("qemu-utils",)),
    "libvirt-clients": Package("libvirt-clients", "10.0.0-2", 435, "Programs for the libvirt library", ("virsh",), "", False),
    "libvirt-daemon-system": Package("libvirt-daemon-system", "10.0.0-2", 538, "Libvirt daemon configuration files", (), "libvirtd", False,
                                     ("libvirt-clients", "qemu-system-x86", "qemu-utils")),
    "virtinst": Package("virtinst", "1:4.1.0-3", 1030, "utilities to create and edit virtual machines", ("virt-install", "virt-clone"), "", False, ("libvirt-clients", "qemu-utils")),
    "bridge-utils": Package("bridge-utils", "1.7.1-1", 34, "Utilities for configuring the Linux Ethernet bridge", ("brctl",), "", False),
    "cpu-checker": Package("cpu-checker", "0.7-1", 7, "tools to help evaluate certain CPU (or BIOS) features", ("kvm-ok",), "", False),
    "multipass": Package("multipass", "1.14.1", 124000, "Instant Linux VMs", ("multipass",), "", False, snap=True),
    "awscli": Package("awscli", "2.22.0-1", 14200, "Unified command line interface to a cloud", ("aws",), "", False),
    "htop": Package("htop", "3.3.0-4", 171, "interactive processes viewer", ("htop",), "", False),
    "tree": Package("tree", "2.1.1-2", 47, "displays an indented directory tree, in color", ("tree",), "", False),
    "cowsay": Package("cowsay", "3.03", 18, "configurable talking cow", ("cowsay",), "", False),
}
MACOS = {
    "iperf3": Package("iperf3", "3.19", 180, "Update of iperf: measures TCP, UDP, and SCTP bandwidth", ("iperf3",), "", False),
    "nmap": Package("nmap", "7.98", 9000, "Port scanning utility for large networks", ("nmap",), "", False),
    "wget": Package("wget", "1.25.0", 1500, "Internet file retriever", ("wget",), "", False),
    "wireguard-tools": Package("wireguard-tools", "1.0.20250521", 90, "Tools for the WireGuard secure network tunnel",
                               ("wg", "wg-quick"), "", False),
    "ffmpeg": Package("ffmpeg", "8.0", 21000, "Play, record, convert, and stream audio and video", ("ffplay",), "", False),
    "bind": Package("bind", "9.20.13", 3900, "Implementation of the DNS protocols", ("rndc", "named-checkconf", "named-checkzone"), "", False),
    "telnet": Package("telnet", "303.141.1", 60, "User interface to the TELNET protocol", ("telnet",), "", False),
    "tree": Package("tree", "2.2.1", 60, "Display directories as trees (with optional color/HTML output)", ("tree",), "", False),
    "multipass": Package("multipass", "1.14.1", 124000, "Tool to launch and manage VMs", ("multipass",), "", False),
    "awscli": Package("awscli", "2.22.0", 21000, "Official command-line interface to a cloud", ("aws",), "", False),
    "htop": Package("htop", "3.4.1", 170, "Improved top (interactive process viewer)", ("htop",), "", False),
    "cowsay": Package("cowsay", "3.8.4", 30, "Apjanke's fork of the classic cowsay project", ("cowsay",), "", False),
}
WINDOWS = {
    "Insecure.Nmap": Package("Insecure.Nmap", "7.98", 34000, "Nmap", ("nmap",)),
    "Amazon.AWSCLI": Package("Amazon.AWSCLI", "2.22.0", 41000, "AWS Command Line Interface v2", ("aws",)),
    "ar51an.iPerf3": Package("ar51an.iPerf3", "3.19.1", 1900, "iperf3", ("iperf3",)),
    "Gyan.FFmpeg": Package("Gyan.FFmpeg", "8.0", 150000, "FFmpeg", ("ffplay",)),
    "WireGuard.WireGuard": Package("WireGuard.WireGuard", "0.5.3", 8000, "WireGuard", ("wg", "wg-quick")),
    "ISC.Bind": Package("ISC.Bind", "9.16.50", 12000, "BIND tools", ("dig",)),
    "GnuWin32.Grep": Package("GnuWin32.Grep", "2.5.4", 1500, "GnuWin32: Grep", ("grep",), "", False),
    "Canonical.Multipass": Package("Canonical.Multipass", "1.14.1", 110000, "Multipass", ("multipass",), "", False),
    "Amazon.AWSCLI": Package("Amazon.AWSCLI", "2.22.0", 40000, "AWS Command Line Interface", ("aws",), "", False),
    "JernejSimoncic.Wget": Package("JernejSimoncic.Wget", "1.21.4", 2500, "Wget", ("wget",), "", False),
}
CATALOGUES = {"linux": LINUX, "macos": MACOS, "windows": WINDOWS}

# where the programs are that come with the system, so that "which" and "ls /bin" find them
MAC_PLACES = {
    "/bin": "bash cat chmod cp date dd df echo ed hostname kill launchctl ln ls mkdir mv ps pwd rm rmdir sh sleep stty sync test zsh",
    "/sbin": "ifconfig mount ping reboot route shutdown halt umount dmesg md5",
    "/usr/bin": "awk base64 basename cmp column comm expr fold crontab curl cut dig diff dirname dscacheutil du dscl env file find grep egrep head host "
                "id groups killall last less log lp lpr man mktemp more nano nc nl nohup nslookup open paste pbcopy pbpaste pgrep "
                "pkill printenv printf readlink realpath rev say scp sed seq sftp snmpget snmpset snmpwalk sort split ssh ssh-copy-id ssh-keygen "
                "stat strings su sudo sw_vers tail tee top touch tr truncate uname uniq uptime vi vim vm_stat w watch wc which who whoami xargs yes passwd",
    "/usr/sbin": "arp chown diskutil ipconfig lsof netstat networksetup scutil sntp sysctl system_profiler systemsetup tcpdump traceroute traceroute6",
}


class Installed:
    """The packages on one computer."""

    def __init__(self, system: "System") -> None:
        self.system, self.catalogue = system, CATALOGUES[system.os]
        self.names = {name for name, p in self.catalogue.items() if p.there}
        self.asked: "set[str]" = set(self.names)  # wanted by somebody, and not only needed by something else
        self.listed = False  # whether "apt update" was done

    def has(self, name: str) -> bool:
        return name in self.names

    def command(self, name: str) -> bool:
        """Whether some installed package brings this command."""
        return any(name in self.catalogue[p].commands for p in self.names)

    def missing(self, command: str) -> "Package | None":
        """The package to install for a command, when it could be there and is not."""
        if self.command(command):
            return None
        return next((p for p in self.catalogue.values() if command in p.commands), None)

    def find(self, name: str) -> "Package | None":
        """By name, in any letters. On Windows also by the last part of it, or what it is called."""
        for key, p in self.catalogue.items():
            if name.lower() in (key.lower(), p.name.lower()) or self.system.os == "windows" and name.lower() in (
                    p.text.lower(), p.name.split(".")[-1].lower()):
                return p
        return None

    def add(self, *names: str) -> None:
        for name in names:
            if name not in self.catalogue:
                raise ConfigurationError(f"There is no package {name!r}")
            self.names.add(name)
            self.asked.add(name)
        self.show()
        if "bind9" in names or "bind" in names:
            self.system.names.install()
        if "libvirt-daemon-system" in self.names:
            people = self.system.people
            people.groups.setdefault("libvirt", 992)
            if "libvirt-daemon-system" in names:
                for account in people.all.values():
                    if "sudo" in account.groups and "libvirt" not in account.groups:
                        account.groups.append("libvirt")
            if self.system.device.network:
                self.system.device.vms.default_network()

    def drop(self, *names: str) -> None:
        for name in names:
            service = self.catalogue[name].service or {"openssh-server": "ssh", "chrony": "chrony"}.get(name, "")
            if service and service in self.system.services:
                self.system.stop(service)
        if "bind9" in names or "bind" in names:
            self.system.names.uninstall()
        self.names -= set(names)
        self.asked -= set(names)
        self.show()

    def show(self) -> None:
        """Put the programs where "which" and "ls /usr/bin" find them."""
        if self.system.os == "windows" or not self.system.device._files:
            return
        made = self.system.device.files.own.made
        for path in [p for p, m in made.items() if m.owner == "root" and m.mode == 0o755]:
            del made[path]
        made.update(self.programs())
        if "libvirt-daemon-system" in self.names:
            self.system.device.files.own.folders_to("/var/lib/libvirt/images")

    def programs(self) -> "dict[str, Made]":
        admin = ("useradd", "userdel", "usermod", "groupadd", "groupdel", "adduser", "deluser", "iscsiadm", "ethtool", "visudo",
                 "dhclient", "iw", "iwconfig", "netplan", "arp", "route", "ifconfig", "wpa_supplicant", "wpa_cli", "showmount",
                 "apache2ctl", "rndc", "chpasswd", "reboot", "poweroff", "shutdown", "halt", "sysctl", "fdisk", "blkid", "addgroup", "delgroup")
        out = {}
        if self.system.os == "macos":
            for place, names in MAC_PLACES.items():
                for command in names.split():
                    out[f"{place}/{command}"] = Made(lambda: "\x7fELF", mode=0o755, size=18000 + zlib.crc32(command.encode()) % 400000)
        for name in sorted(self.names):
            for command in self.catalogue[name].commands:
                place = "/opt/homebrew/bin" if self.system.os == "macos" else "/usr/sbin" if command in admin else "/usr/bin"
                out[f"{place}/{command}"] = Made(lambda: "\x7fELF", mode=0o755, size=18000 + zlib.crc32(command.encode()) % 400000)
        return out


# --- the other side ------------------------------------------------------------------------------------
def _filler(package: Package) -> "Callable[[], str]":
    return lambda: "x" * min(package.size * 1024, 400_000)


# systems to put on virtual machines: file, what it is, kind, size in MB
IMAGES = (("spectre-linux-1-cloudimg-amd64.img", "linux", "qcow2", 3584, "Spectre Linux 1, ready to start (for --import and --cloud-init)"),
          ("spectre-linux-1-cloudimg-amd64.vhdx", "linux", "vhdx", 30720, "the same, for Hyper-V"),
          ("spectre-linux-1-live-server-amd64.iso", "linux", "iso", 2600, "Spectre Linux 1, the installer"),
          ("windows-server-eval-x64.iso", "windows", "iso", 4800, "Windows Server, the installer"))


def _image(os: str, kind: str, size: int, text: str) -> "Callable[[], bytes]":
    def make() -> bytes:
        from .vms import MB, DiskImage
        return DiskImage(kind, size * MB, os, label=text.split(",")[0], setup=kind != "iso").pack()
    return make


def serve(device: "Device", port: int = 80) -> Any:
    """Make a device the place that packages come from. Its web pages go on working beside them."""
    pages: "dict[str, Any]" = {}
    for os, catalogue in CATALOGUES.items():
        pages[f"/{os}/list.json"] = json.dumps({p.name: [p.version, p.size] for p in catalogue.values()})
        for p in catalogue.values():
            pages[f"/{os}/{p.name}"] = _filler(p)
    pages["/spectre/dists/stable/InRelease"] = "Origin: spectre\nSuite: stable\n"
    for name, os, kind, size, text in IMAGES:
        pages[f"/images/{name}"] = _image(os, kind, size, text)
    pages["/images/"] = "<h1>System images</h1>\n" + "".join(f'<a href="{name}">{name}</a> {text}<br>\n' for name, _, _, _, text in IMAGES)
    server = device.http_servers.get(port)
    if server:
        server.hidden.update(pages)
    else:
        server = device.serve_http({"/": "<h1>Packages</h1>\n"}, port)
        server.hidden.update(pages)
    return server


def sizes(packages: "Iterable[Package]") -> "tuple[int, int]":
    """KB to fetch, and KB on the disk."""
    fetch = sum(p.size for p in packages)
    return fetch, fetch * 3


__all__ = ["Installed", "Package", "serve"]
