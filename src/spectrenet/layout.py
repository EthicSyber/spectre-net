"""What is on the disk of a new computer, and the files that show how things are right now."""
from __future__ import annotations

import posixpath
import re
from typing import TYPE_CHECKING, Callable

from .addresses import is_any, to_any
from .clocks import EPOCH
from .errors import ConfigurationError
from .files import Facts, FileSystem, Made, MemoryFiles

if TYPE_CHECKING:
    from .computer import System
    from .devices import PC
    from .people import Account

INSTALLED = EPOCH - 12 * 86400  # when the system was put on the disk
KERNEL = {"linux": "6.8.0-spectre", "macos": "25.2.0", "windows": "10.0.26200"}
SYSTEM_SIZE = {"linux": 4_300_000_000, "macos": 15_200_000_000, "windows": 21_400_000_000}
CERTIFICATES = "/usr/local/share/ca-certificates"
NETPLAN = "/etc/netplan/50-cloud-init.yaml"
PLIST = "/private/var/db/SystemConfiguration/preferences.plist"
MIRROR = "packages.spectre.test"  # .test never leads anywhere on the real internet

OS_RELEASE = '''PRETTY_NAME="Spectre Linux 1 (simulated)"
NAME="Spectre Linux"
VERSION_ID="1"
VERSION="1 (simulated)"
ID=spectre
ID_LIKE=debian
HOME_URL="https://github.com/EthicSyber/spectre-net"
'''
BASHRC = "# ~/.bashrc: what bash does when it starts\nalias ll='ls -l'\n"

# name, command, user, memory in KB, parent and number of the programs that always run
PROGRAMS = {
    "linux": [("systemd", "/sbin/init", "root", 13200, 0, 1), ("kthreadd", "[kthreadd]", "root", 0, 0, 2),
              ("rcu_sched", "[rcu_sched]", "root", 0, 2, 14), ("ksoftirqd/0", "[ksoftirqd/0]", "root", 0, 2, 16),
              ("kworker/0:1-events", "[kworker/0:1-events]", "root", 0, 2, 41), ("kswapd0", "[kswapd0]", "root", 0, 2, 88),
              ("jbd2/sda1-8", "[jbd2/sda1-8]", "root", 0, 2, 197)],
    "macos": [("launchd", "/sbin/launchd", "root", 15300, 0, 1), ("logd", "/usr/libexec/logd", "root", 21800, 1, 51),
              ("fseventsd", "/System/Library/Frameworks/CoreServices.framework/Support/fseventsd", "root", 6200, 1, 55),
              ("Finder", "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder", "user", 98000, 1, 71),
              ("Dock", "/System/Library/CoreServices/Dock.app/Contents/MacOS/Dock", "user", 64000, 1, 72)],
    "windows": [("System Idle Process", "", "SYSTEM", 8, 0, 0), ("System", "", "SYSTEM", 148, 0, 4),
                ("Registry", "", "SYSTEM", 38000, 4, 124), ("smss.exe", "", "SYSTEM", 1100, 4, 436),
                ("csrss.exe", "", "SYSTEM", 5200, 436, 580), ("wininit.exe", "", "SYSTEM", 6400, 436, 664),
                ("services.exe", "C:\\WINDOWS\\system32\\services.exe", "SYSTEM", 9800, 664, 736),
                ("winlogon.exe", "winlogon.exe", "SYSTEM", 11000, 436, 752),
                ("dwm.exe", '"dwm.exe"', "SYSTEM", 88000, 752, 1092),
                ("explorer.exe", "C:\\WINDOWS\\Explorer.EXE", "user", 142000, 752, 2412)],
}
BOOT_LOG = {
    "linux": ["kernel: Linux version {kernel} (spectre-net simulated kernel) #1 SMP",
              "kernel: Command line: BOOT_IMAGE=/boot/vmlinuz-{kernel} root=/dev/sda1 ro quiet",
              "kernel: smp: Brought up 1 node, {hw.cores} CPUs", "kernel: Memory: {hw.memory}GB available",
              "kernel: sd 0:0:0:0: [sda] Attached SCSI disk", "kernel: EXT4-fs (sda1): mounted filesystem r/w with ordered data mode",
              "systemd: Detected virtualization spectre-net.", "systemd: Hostname set to <{name}>.",
              "systemd: Reached target network.target - Network.", "systemd: Reached target multi-user.target - Multi-User System."],
    "macos": ["kernel: Darwin Kernel Version {kernel} (spectre-net simulated kernel)", "bootlog: BOOT_TIME",
              "launchd: *** launchd starting up ***", "loginwindow: Login Window Started"],
    "windows": ["Kernel-General: The operating system started.", "EventLog: The Event log service was started.",
                "Winlogon: User Logon Notification for Customer Experience Improvement Program"],
}


def _put(own: MemoryFiles, path: str, text: str, mode: int = 0o644, owner: str = "root", group: str = "root") -> None:
    own.data[path] = text.encode()
    own.facts[path] = Facts(owner, group, mode, INSTALLED)


def _folders(own: MemoryFiles, *paths: str, mode: int = 0o755, owner: str = "root", group: str = "root") -> None:
    for path in paths:
        steps = path.strip("/").split("/")
        for n in range(len(steps)):
            step = "/" + "/".join(steps[:n + 1])
            if step not in own.folders:
                own.folders.add(step)
                own.facts[step] = Facts("root", "wheel" if group in ("wheel", "admin") else "root", 0o755, INSTALLED)
        own.facts[path] = Facts(owner, group, mode, INSTALLED)


def furnish(system: "System", files: FileSystem) -> None:
    """Fill a new disk."""
    own = files.own
    own.size = system.hardware.disk * 10 ** 9
    own.system = SYSTEM_SIZE[system.os]
    own.facts["/"] = Facts("root", "wheel" if system.os == "macos" else "root", 0o755, INSTALLED)
    {"linux": _linux, "macos": _macos, "windows": _windows}[system.os](system, own)
    for account in list(system.people.all.values()):
        if not account.built_in:
            home(files, account, INSTALLED)


def home(files: FileSystem, account: "Account", when: float | None = None) -> None:
    """The home folder of one person."""
    own, top = files.own, files.real(account.home)
    when = own.now() if when is None else when
    if top in own.folders or not account.home or account.home == "/":
        return
    own.folders_to(posixpath.dirname(top))
    windows, mac = files.style == "windows", files.style == "macos"
    names = [""]
    if windows or mac:
        names += ["/Desktop", "/Documents", "/Downloads", "/Music", "/Pictures", "/Videos" if windows else "/Movies"]
        names += ["/AppData", "/AppData/Local", "/AppData/Local/Temp", "/AppData/Roaming"] if windows else ["/Library", "/Public"]
    for name in names:
        own.folders.add(top + name)
        own.facts[top + name] = Facts(account.name, account.group, 0o700 if windows or mac and name else 0o750, when)
    for name, text in {".bashrc": BASHRC, ".profile": "# ~/.profile: read when somebody signs in\n"}.items() \
            if files.style == "linux" else ():
        own.data[f"{top}/{name}"] = text.encode()
        own.facts[f"{top}/{name}"] = Facts(account.name, account.group, 0o644, when)


# --- files that show how things are -----------------------------------------------------------------
def hosts_text(d: "PC") -> str:
    r = d.resolver
    return "\n".join(["127.0.0.1\tlocalhost", *(f"{ip}\t{name}" for name, ip in [*r.hosts.items(), *r.hosts6.items()])]) + "\n"


def set_hosts(d: "PC", text: str) -> None:
    """Somebody changed /etc/hosts."""
    r = d.resolver
    r.hosts.clear()
    r.hosts6.clear()
    for line in text.splitlines():
        ip, *names = line.partition("#")[0].split() or [""]
        if names and is_any(ip) and not (to_any(ip).is_loopback and names[0] == "localhost"):
            for name in names:
                r.add_host(name, ip)


def _resolv(d: "PC") -> str:
    r = d.resolver
    rows = [*([f"search {r.domain}"] if r.domain else []), *(f"nameserver {s}" for s in r.in_use)]
    return "\n".join(rows or ["# no DNS server is set. With netplan, or for now: resolvectl dns eth0 ADDRESS"]) + "\n"


def _set_resolv(d: "PC", text: str) -> None:
    servers = re.findall(r"^\s*nameserver\s+(\S+)", text, re.M)
    with d.system.passing():
        d.set_dns(*(s for s in servers if is_any(s)))
    found = re.search(r"^\s*(?:search|domain)\s+(\S+)", text, re.M)
    d.resolver.domain = found[1] if found else ""


def _fstab(d: "PC") -> str:
    return "\n".join(["/dev/sda1 / ext4 defaults 0 1", *(
        f"{source} {spot} {'ext4' if source.startswith('/dev/') else 'nfs'} _netdev,x-systemd.automount 0 0"
        for spot, source in d.files.wanted.items())]) + "\n"


def _set_fstab(d: "PC", text: str) -> None:
    wanted = {}
    for line in text.splitlines():
        words = line.partition("#")[0].split()
        if len(words) >= 2 and words[1] not in ("/", "none", "swap"):
            wanted[d.files.place(words[1])] = words[0]
    d.files.wanted = wanted


def log_lines(d: "PC", test: "Callable[[str], bool] | None" = None) -> "list[str]":
    """Its own log, with the lines that others sent here. Nothing from while the log service was stopped."""
    gaps = d.journal.gaps
    lines = [(n.time, d.journal.line(n)) for n in d.journal.notes if (not test or test(n.tag))
             and not any(a <= n.time and (b is None or n.time < b) for a, b in gaps)]
    if d.log_server and not test:
        lines += [(e.time, str(e)) for e in d.log_server.entries]
    return [text for _, text in sorted(lines, key=lambda pair: pair[0])]


def _log(d: "PC", *tags: str) -> "Callable[[], str]":
    return lambda: "".join(f"{line}\n" for line in log_lines(d, (lambda tag: tag in tags) if tags else None))


def _passwd(system: "System") -> str:
    system.people.sync()
    groups = system.people.groups
    return "".join(f"{a.name}:x:{a.number}:{groups.get(a.group, a.number)}:{a.full}:{a.home}:{a.shell}\n"
                   for a in system.people.all.values())


def _shadow(system: "System") -> str:
    system.people.sync()
    logins, day = system.device.logins, int(INSTALLED // 86400)
    def kept(name: str) -> str:
        if name in logins.secrets:
            return logins.secrets[name]
        return logins.salted(logins.device.users[name]) if name in logins.device.users else "*"
    return "".join(f"{a.name}:{'!' * a.locked}{kept(a.name)}:{day}:0:99999:7:::\n" for a in system.people.all.values())


def _group(system: "System") -> str:
    people = system.people
    people.sync()
    return "".join(f"{name}:x:{number}:{','.join(people.members(name))}\n" for name, number in people.groups.items())


def _cpuinfo(system: "System") -> str:
    h = system.hardware
    return "\n".join(f"processor\t: {n}\nvendor_id\t: SpectreNet\nmodel name\t: {h.processor}\ncpu MHz\t\t: 3000.000\n"
                     f"cpu cores\t: {h.cores}\nbogomips\t: 6000.00\n" for n in range(h.cores))


def memory(system: "System") -> "tuple[int, int, int]":
    """All of it, what is used, and what holds copies of files, in KB."""
    total = system.hardware.memory * 1024 * 1024 * 97 // 100
    used = min(system.memory_used(system.processes()), total)
    return total, used, min((total - used) // 3, 1_900_000)


def _meminfo(system: "System") -> str:
    total, used, cached = memory(system)
    rows = (("MemTotal", total), ("MemFree", total - used - cached), ("MemAvailable", total - used), ("Buffers", cached // 20),
            ("Cached", cached - cached // 20), ("SwapTotal", 0), ("SwapFree", 0))
    return "".join(f"{name + ':':<16}{value:>8} kB\n" for name, value in rows)


def _linux(system: "System", own: MemoryFiles) -> None:
    d = system.device
    _folders(own, "/boot", "/dev", "/etc/apt/sources.list.d", "/etc/cron.d", "/etc/default", "/etc/netplan", "/etc/network",
             "/etc/ssh", "/etc/ssl/certs", "/etc/systemd/system", "/etc/skel", "/etc/wireguard", "/media", "/mnt", "/opt", "/proc",
             "/run", "/srv", "/sys", "/usr/bin", "/usr/lib/systemd/system", "/usr/local/bin", CERTIFICATES, "/usr/sbin",
             "/var/lib/dhcp", "/var/cache/apt/archives", "/var/backups")
    _folders(own, "/tmp", "/var/tmp", mode=0o1777)
    _folders(own, "/root", mode=0o700)
    _folders(own, "/var/log", mode=0o775, group="syslog")
    _folders(own, "/var/www")
    _folders(own, "/home")
    for name in ("bin", "lib", "sbin"):
        own.folders.add(f"/usr/{name}")
        own.links[f"/{name}"] = f"usr/{name}"
        own.facts[f"/{name}"] = Facts(mode=0o777, changed=INSTALLED)
    for path, text, *mode in (
        ("/etc/os-release", OS_RELEASE), ("/etc/issue", "Spectre Linux 1 \\n \\l\n"), ("/etc/shells", "/bin/sh\n/bin/bash\n"),
        ("/etc/nsswitch.conf", "passwd:         files systemd\nhosts:          files dns\n"),
        ("/etc/sudoers", "Defaults\tenv_reset\nroot\tALL=(ALL:ALL) ALL\n%sudo\tALL=(ALL:ALL) ALL\n", 0o440),
        ("/etc/ssh/sshd_config", "Port 22\nPermitRootLogin prohibit-password\nPubkeyAuthentication yes\n"
                                 "PasswordAuthentication yes\nSubsystem\tsftp\t/usr/lib/openssh/sftp-server\n"),
        ("/etc/ssh/ssh_config", "Host *\n    HashKnownHosts no\n"), ("/etc/systemd/resolved.conf", "[Resolve]\n#DNS=\n#Domains=\n"),
        ("/etc/crontab", "# The system's own table. Yours is changed with \"crontab -e\"\nSHELL=/bin/sh\n"),
        ("/etc/skel/.bashrc", BASHRC), ("/etc/skel/.profile", "# ~/.profile: read when somebody signs in\n"),
        ("/etc/apt/sources.list", f"deb http://{MIRROR}/spectre stable main\n"),
        ("/etc/services", "ssh\t\t22/tcp\ndomain\t\t53/tcp\ndomain\t\t53/udp\nhttp\t\t80/tcp\t\twww\nntp\t\t123/udp\nsnmp\t\t161/udp\n"
                          "https\t\t443/tcp\nsyslog\t\t514/udp\nnfs\t\t2049/tcp\n"),
        ("/boot/config-" + KERNEL["linux"], "CONFIG_SPECTRE=y\n")):
        _put(own, path, text, *mode)
    boot = {"/boot/vmlinuz-" + KERNEL["linux"]: 14_900_000, "/boot/initrd.img-" + KERNEL["linux"]: 71_000_000}
    own.made.update({path: Made(lambda: "", mode=0o600, size=size) for path, size in boot.items()})

    def set_name(text: str) -> None:
        name = text.strip()
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,62}", name):
            raise ConfigurationError(f"{name!r} is not a name for a computer")
        system.next_hostname = name

    own.made.update({
        "/etc/hosts": Made(lambda: hosts_text(d), lambda text: set_hosts(d, text)),
        "/etc/hostname": Made(lambda: (system.next_hostname or d.hostname) + "\n", set_name),
        "/etc/resolv.conf": Made(lambda: _resolv(d), lambda text: _set_resolv(d, text)),
        "/etc/fstab": Made(lambda: _fstab(d), lambda text: _set_fstab(d, text)),
        "/etc/passwd": Made(lambda: _passwd(system)), "/etc/group": Made(lambda: _group(system)),
        "/etc/shadow": Made(lambda: _shadow(system), mode=0o640, group="shadow"),
        NETPLAN: Made(system.netplan_text, system.write_netplan, 0o600),
        "/var/log/syslog": Made(_log(d), None, 0o640, "syslog", "adm"),
        "/var/log/auth.log": Made(_log(d, "sshd", "sudo", "su", "login", "passwd", "useradd", "userdel", "usermod", "groupadd"),
                                  None, 0o640, "syslog", "adm"),
        "/var/log/kern.log": Made(_log(d, "kernel"), None, 0o640, "syslog", "adm"),
        "/var/log/dpkg.log": Made(lambda: "".join(f"{x}\n" for x in system.logs.get("dpkg", []))),
        "/proc/cpuinfo": Made(lambda: _cpuinfo(system), mode=0o444), "/proc/meminfo": Made(lambda: _meminfo(system), mode=0o444),
        "/proc/version": Made(lambda: f"Linux version {KERNEL['linux']} (spectre-net simulated kernel) #1 SMP\n", mode=0o444),
        "/proc/uptime": Made(lambda: f"{system.now - system.booted:.2f} "
                                     f"{(system.now - system.booted) * system.hardware.cores * .97:.2f}\n", mode=0o444),
        "/proc/loadavg": Made(lambda: f"0.00 0.01 0.00 1/{len(system.processes()) + 60} {system._pid}\n", mode=0o444),
        "/proc/mounts": Made(lambda: "".join(f"{f.source} {spot} {f.kind} rw,relatime 0 0\n" for spot, f in d.files.mounts.items()),
                             mode=0o444),
        "/proc/cmdline": Made(lambda: f"BOOT_IMAGE=/boot/vmlinuz-{KERNEL['linux']} root=/dev/sda1 ro quiet\n", mode=0o444),
        "/proc/sys/net/ipv4/ip_forward": Made(lambda: f"{int(d.forwarding)}\n"),
        "/var/lib/dhcp/dhclient.leases": Made(lambda: _leases(d)),
    })
    _folders(own, "/proc/sys/net/ipv4")
    web = getattr(d, "web", None)
    if web is not None or getattr(d, "service", "") == "squid":
        _folders(own, "/var/log/squid")
        own.made["/var/log/squid/access.log"] = Made(lambda: "".join(f"{x}\n" for x in d.web.log))  # type: ignore[attr-defined]


def _leases(d: "PC") -> str:
    out = []
    for name, client in d.dhcp_clients.items():
        if client.lease:
            out.append(f'lease {{\n  interface "{name}";\n  fixed-address {client.lease.your_ip};\n'
                       f"  option dhcp-server-identifier {client.server};\n"
                       f"  expire {d.wall.date(client.expires):%w %Y/%m/%d %H:%M:%S};\n}}\n")
    return "".join(out)


def _macos(system: "System", own: MemoryFiles) -> None:
    d = system.device
    _folders(own, "/Applications", "/Applications/Safari.app", "/Applications/Utilities", "/Applications/Utilities/Terminal.app",
             mode=0o775, group="admin")
    _folders(own, "/Library/Preferences", "/Library/LaunchDaemons", "/Library/LaunchAgents", "/System/Library/LaunchDaemons", "/Users",
             "/Volumes", "/bin", "/dev", "/private/etc/ssh", "/private/etc/ssl", "/private/etc/wireguard", "/private/var/log",
             "/private/var/db/SystemConfiguration", "/sbin", "/usr/bin", "/usr/lib", "/usr/libexec", "/usr/local/bin", "/usr/sbin",
             group="wheel")
    _folders(own, "/opt/homebrew/bin", "/opt/homebrew/Cellar", mode=0o775, owner="user", group="admin")
    _folders(own, "/private/tmp", "/Users/Shared", mode=0o1777, group="wheel")
    _folders(own, "/private/var/root", mode=0o750, group="wheel")
    for name in ("etc", "tmp", "var"):
        own.links[f"/{name}"] = f"private/{name}"
        own.facts[f"/{name}"] = Facts("root", "wheel", 0o755, INSTALLED)
    own.links["/Library/Preferences/SystemConfiguration"] = "/private/var/db/SystemConfiguration"
    own.links["/Volumes/Macintosh HD"] = "/"
    _put(own, "/private/etc/ssh/sshd_config", "# Remote Login: sudo systemsetup -setremotelogin on\nUsePAM yes\n", group="wheel")
    _put(own, "/private/etc/shells", "/bin/bash\n/bin/sh\n/bin/zsh\n", group="wheel")
    _put(own, "/private/etc/sudoers", "root\t\tALL = (ALL) ALL\n%admin\t\tALL = (ALL) ALL\n", 0o440, group="wheel")
    own.made.update({
        "/private/etc/hosts": Made(lambda: "##\n# Host Database\n##\n" + hosts_text(d) + "255.255.255.255\tbroadcasthost\n",
                                   lambda text: set_hosts(d, text.replace("255.255.255.255\tbroadcasthost", "")), group="wheel"),
        "/private/etc/resolv.conf": Made(lambda: "#\n# macOS Notice\n#\n# This file is not consulted for DNS hostname resolution by "
                                                 "most\n# processes on this system. To see what is: scutil --dns\n#\n" + _resolv(d).replace(
                                                     "# no DNS server is set. With netplan, or for now: resolvectl dns eth0 ADDRESS\n", ""),
                                         group="wheel"),
        "/private/etc/passwd": Made(lambda: "##\n# User Database. People are in Open Directory: dscl . -list /Users\n##\n" + "".join(
            f"{a.name}:*:{a.number}:{system.people.groups.get(a.group, 0)}:{a.full}:{a.home}:{a.shell}\n"
            for a in system.people.all.values() if a.built_in), group="wheel"),
        "/private/var/log/system.log": Made(_log(d), None, 0o640, group="admin"),
        "/private/var/log/install.log": Made(lambda: "".join(f"{x}\n" for x in system.logs.get("install", [])), group="admin"),
        PLIST: Made(lambda: _plist(system), group="wheel"),
    })


def _plist(system: "System") -> str:
    """The network settings as macOS keeps them: what "networksetup" changes."""
    def value(v: object, deep: int) -> "list[str]":
        pad = "\t" * deep
        if isinstance(v, dict):
            return [f"{pad}<dict>", *(row for k, x in v.items() for row in (f"{pad}\t<key>{k}</key>", *value(x, deep + 1))), f"{pad}</dict>"]
        if isinstance(v, (list, tuple)):
            return [f"{pad}<array>", *(row for x in v for row in value(x, deep + 1)), f"{pad}</array>"]
        return [f"{pad}<string>{v}</string>"]

    s, services = system.network_settings(), {}
    router = next((via for net, via, _ in s.routes if net == "0.0.0.0/0"), "")
    for name, card in s.cards.items():
        four = [a for a in card.addresses if ":" not in a]
        ipv4 = {"ConfigMethod": "DHCP"} if card.dhcp else {"ConfigMethod": "Manual", "Addresses": [a.partition("/")[0] for a in four],
                                                           **({"Router": router} if router else {})} if four else {"ConfigMethod": "Off"}
        services[system.device.shown_name(name)] = {
            "Interface": {"DeviceName": system.device.device_name(name), "UserDefinedName": system.device.shown_name(name)},
            "IPv4": ipv4, "IPv6": {"ConfigMethod": "Automatic" if card.auto6 else "Off"},
            "DNS": {"ServerAddresses": s.dns} if s.dns else {}}
    return "\n".join(['<?xml version="1.0" encoding="UTF-8"?>', '<plist version="1.0">', *value(
        {"NetworkServices": services, "System": {"ComputerName": system.device.hostname}}, 0), "</plist>"]) + "\n"


def _windows(system: "System", own: MemoryFiles) -> None:
    d = system.device
    _folders(own, "/C:/Program Files/Common Files", "/C:/Program Files/Internet Explorer", "/C:/Program Files (x86)",
             "/C:/ProgramData/ssh", "/C:/Windows/System32/drivers/etc", "/C:/Windows/System32/config", "/C:/Windows/System32/OpenSSH",
             "/C:/Windows/System32/winevt/Logs", "/C:/Windows/System32/WindowsPowerShell/v1.0", "/C:/Windows/Temp", "/C:/Windows/Logs",
             "/C:/Users/Default")
    _folders(own, "/C:/Users/Public", "/C:/Users/Public/Documents", "/C:/Users/Public/Downloads", "/C:/PerfLogs", mode=0o777)
    _put(own, "/C:/Windows/win.ini", "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n")
    head = "# This file says which address belongs to which name, before DNS is asked.\n"
    own.made.update({
        "/C:/Windows/System32/drivers/etc/hosts": Made(
            lambda: head + hosts_text(d).replace("127.0.0.1\tlocalhost\n", "#\t127.0.0.1       localhost\n"),
            lambda text: set_hosts(d, text)),
        "/C:/Windows/System32/drivers/etc/services": Made(lambda: "domain  53/udp\nhttp  80/tcp\nhttps  443/tcp\nssh  22/tcp\n"),
    })


__all__ = ["furnish", "home", "log_lines", "memory"]
