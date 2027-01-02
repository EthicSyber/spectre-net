"""The services of a PC: programs that start with the computer and run without anybody in front of it.

Those that do something on the network here are tied to the part that does it, so that stopping "named" really stops the
answers, and ``serve_dns`` in Python makes "named" appear. The others only start, stop and show up.
"""
from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Callable

from .errors import ServiceError

if TYPE_CHECKING:
    from .computer import System


@dataclass
class Daemon:
    """One service. ``title`` is its long name, ``memory`` is in MB."""

    system: "System"
    name: str
    title: str
    command: str = ""
    user: str = "root"
    memory: int = 6
    enabled: bool = True  # unless somebody decided otherwise
    on_start: "Callable[[], Any] | None" = None
    on_stop: "Callable[[], Any] | None" = None
    on_reload: "Callable[[], Any] | None" = None
    check: "Callable[[], bool] | None" = None  # whether it runs, when something else knows
    also: "tuple[str, ...]" = ()  # other names for it
    essential: bool = False  # cannot be stopped
    returns: bool = False  # started again when it is killed
    config: str = ""
    own: bool = False

    @property
    def running(self) -> bool:
        return self.check() if self.check else self.name not in self.system.marks.off

    @property
    def program(self) -> str:
        """The name in a list of programs."""
        first = re.match(r'"([^"]+)"|(\S+)', self.command)
        return posixpath.basename((first[1] or first[2]).replace("\\", "/")).rstrip(":") if first else self.name

    @property
    def label(self) -> str:
        return f"{self.name}.service - {self.title}" if self.system.os == "linux" else self.title

    def start(self) -> None:
        if self.on_start:
            self.on_start()
        self.system.marks.off.discard(self.name)

    def stop(self) -> None:
        if self.on_stop:
            self.on_stop()
        self.system.marks.off.add(self.name)


def _ssh(system: "System") -> "dict[str, Any]":
    d = system.device

    def change(on: bool) -> None:
        for line in d.logins.lines.values():
            if line.remote:
                line.transport = line.transport | {"ssh"} if on else line.transport - {"ssh"}
        d.doors.sync()

    running = any("ssh" in line.transport for line in d.logins.lines.values() if line.remote)
    name = {"linux": "ssh", "macos": "com.openssh.sshd", "windows": "sshd"}[system.os]
    return {"check": lambda: any("ssh" in line.transport for line in d.logins.lines.values() if line.remote),
            "on_start": lambda: change(True), "on_stop": lambda: change(False), "returns": True,
            "enabled": running and name not in system.marks.started or name in system.marks.stopped}


def _web(system: "System") -> "dict[str, Any]":
    d = system.device

    def servers() -> "list[Any]":
        return [s for s in d.http_servers.values() if not any(getattr(p, "__self__", None) is d for p in s.pages.values())]

    def start() -> None:
        if not servers():
            root = "/C:/inetpub/wwwroot" if system.os == "windows" else "/var/www/html"
            d.files.own.folders_to(d.files.real(root))
            d.serve_http(root=root)
        for s in servers():
            if not s.running and s.port in d.stack.tcp.listeners:
                raise ServiceError(f"bind() to 0.0.0.0:{s.port} failed (98: Address already in use)")
            s.start()

    return {"check": lambda: any(s.running for s in servers()), "on_start": start,
            "on_stop": lambda: [s.close() for s in servers()]}


def _part(part: Any, **more: Any) -> "dict[str, Any]":
    """A service that is a part of the device with start() and close()."""
    return {"check": lambda: part.running, "on_start": part.start, "on_stop": part.close, **more}


def _bind(system: "System") -> "dict[str, Any]":
    names = system.names
    return {"check": lambda: bool(names.server and names.server.running), "on_start": names.start, "on_stop": names.stop,
            "on_reload": names.reload}


def _time(system: "System") -> "dict[str, Any]":
    service = system.device.time_service
    return {"on_start": service.start, "on_stop": service.reset}


def _names(system: "System") -> "dict[str, Any]":
    resolver = system.device.resolver

    def switch(off: bool) -> None:
        resolver.stopped = off
        resolver.cache.clear()
    return {"check": lambda: not resolver.stopped, "on_start": lambda: switch(False), "on_stop": lambda: switch(True)}


def _log(system: "System") -> "dict[str, Any]":
    journal = system.device.journal

    def switch(off: bool) -> None:
        if off:
            journal.gaps.append([system.now, None])
        elif journal.gaps:
            journal.gaps[-1][1] = system.now
        journal.paused = off
    return {"check": lambda: not journal.paused, "on_start": lambda: switch(False), "on_stop": lambda: switch(True)}


def usual(system: "System") -> "dict[str, Daemon]":
    """The services that this computer has because of its system and because of what it does."""
    make = {"linux": _linux, "macos": _macos, "windows": _windows}[system.os]
    return {s.name: s for s in make(system)}


def _linux(system: "System") -> "list[Daemon]":
    d, here = system.device, system.packages.has

    def new(name: str, title: str, command: str = "", **more: Any) -> Daemon:
        return Daemon(system, name, title, command, **more)

    out = [
        new("cron", "Regular background program processing daemon", "/usr/sbin/cron -f -P", memory=3, returns=True),
        new("dbus", "D-Bus System Message Bus", "@dbus-daemon --system --address=systemd: --nofork --nopidfile",
            user="messagebus", memory=5, essential=True),
        new("rsyslog", "System Logging Service", "/usr/sbin/rsyslogd -n -iNONE", user="syslog", also=("syslog",), returns=True,
            **_log(system)),
        new("systemd-journald", "Journal Service", "/usr/lib/systemd/systemd-journald", memory=16, essential=True),
        new("systemd-logind", "User Login Management", "/usr/lib/systemd/systemd-logind", memory=8, essential=True),
        new("systemd-networkd", "Network Configuration", "/usr/lib/systemd/systemd-networkd", user="systemd-network", memory=9,
            essential=True, config="/etc/netplan/50-cloud-init.yaml"),
        new("systemd-resolved", "Network Name Resolution", "/usr/lib/systemd/systemd-resolved", user="systemd-resolve",
            memory=13, config="/etc/systemd/resolved.conf", **_names(system)),
        new("systemd-udevd", "Rule-based Manager for Device Events and Files", "/usr/lib/systemd/systemd-udevd", memory=7,
            essential=True),
    ]
    if here("chrony"):
        out.append(new("chrony", "chrony, an NTP client/server", "/usr/sbin/chronyd -F 1", user="_chrony", memory=4,
                       also=("chronyd", "ntp", "ntpsec"), config="/etc/chrony/chrony.conf", **_time(system)))
    if here("openssh-server"):
        out.append(new("ssh", "OpenBSD Secure Shell server", "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups", memory=8,
                       also=("sshd",), config="/etc/ssh/sshd_config", **_ssh(system)))
    web = _web(system)
    if d.http_servers and any(s for s in d.http_servers.values()) or here("nginx") or here("apache2"):
        mine = any(not any(getattr(p, "__self__", None) is d for p in s.pages.values()) for s in d.http_servers.values())
        if here("apache2") and not here("nginx"):
            out.append(new("apache2", "The Apache HTTP Server", "/usr/sbin/apache2 -k start", memory=8, also=("httpd",), **web))
        elif mine or here("nginx"):
            out.append(new("nginx", "A high performance web server and a reverse proxy server",
                           "nginx: master process /usr/sbin/nginx -g daemon on; master_process on;", memory=7,
                           also=("apache2", "httpd"), **web))
    if d.dns_server or here("bind9"):
        out.append(new("named", "BIND Domain Name Server", "/usr/sbin/named -f -u bind", user="bind", memory=32, also=("bind9",),
                       config="/etc/bind/named.conf", **_bind(system)))
    if here("libvirt-daemon-system"):
        out.append(new("libvirtd", "libvirt legacy monolithic daemon", "/usr/sbin/libvirtd --timeout 120", memory=30, also=("libvirt-daemon", "virtqemud"),
                       config="/etc/libvirt/libvirtd.conf"))
    if d.dhcp_server:
        out.append(new("isc-dhcp-server", "ISC DHCP IPv4 server", "dhcpd -user dhcpd -group dhcpd -f -4 -pf /run/dhcp-server/dhcpd.pid",
                       memory=9, also=("dhcpd",), **_part(d.dhcp_server)))
    name = getattr(d, "service", "")
    if name:
        part = getattr(d, "balancer", None) or d.web  # type: ignore[attr-defined]
        title = {"haproxy": "HAProxy Load Balancer", "squid": "Squid Web Proxy Server"}[name]
        command = {"haproxy": "/usr/sbin/haproxy -Ws -f /etc/haproxy/haproxy.cfg -p /run/haproxy.pid",
                   "squid": "/usr/sbin/squid --foreground -sYC"}[name]
        out.append(new(name, title, command, memory=24, config=d.path, check=lambda: part.running,  # type: ignore[attr-defined]
                       on_start=part.start, on_stop=part.stop, on_reload=d.reload))  # type: ignore[attr-defined]
    for unit, text in system.unit_files().items():
        out.append(_unit(system, unit, text))
    return out


def _unit(system: "System", name: str, text: str) -> Daemon:
    """A service that somebody wrote a file for."""
    values = dict(re.findall(r"^\s*(\w+)\s*=\s*(.*?)\s*$", text, re.M))
    command = values.get("ExecStart", "").lstrip("-@+!")
    found: "list[Daemon]" = []

    def start() -> None:
        d, program = system.device, (command.split() or [""])[0]
        if not command:
            raise ServiceError(f"{name}.service: Service has no ExecStart= setting. Refusing.")
        kept, builtin = d.files.kept(program), posixpath.basename(program)
        if kept is None and not system.packages.command(builtin):
            raise ServiceError(f"{name}.service: Failed to locate executable {program}: No such file or directory")
        if kept is not None and not d.files.own.facts_of(d.files.real(program)).mode & 0o111:
            raise ServiceError(f"{name}.service: Failed to execute {program}: Permission denied")
        if name not in system.units_run:
            system.units_run.append(name)
        if values.get("Type") == "oneshot" or kept is not None and kept.startswith(b"#!"):
            terminal = d.terminal()
            terminal.become(values.get("User", "root"))  # type: ignore[attr-defined]
            for line in terminal.execute(command).splitlines():
                system.note(name, line)
            terminal.close()

    def stop() -> None:
        if name in system.units_run:
            system.units_run.remove(name)

    found.append(Daemon(system, name, values.get("Description", name), command, user=values.get("User", "root"), enabled=False,
                        on_start=start, on_stop=stop, check=lambda: name in system.units_run, own=True,
                        returns=values.get("Restart", "no") in ("always", "on-failure"),
                        config=f"/etc/systemd/system/{name}.service"))
    return found[0]


def _macos(system: "System") -> "list[Daemon]":
    d = system.device

    def new(name: str, title: str, command: str, **more: Any) -> Daemon:
        return Daemon(system, name, title, command, **more)

    out = [
        new("com.apple.configd", "Network settings", "/usr/libexec/configd", memory=9, essential=True,
            config="/Library/Preferences/SystemConfiguration/preferences.plist"),
        new("com.apple.mDNSResponder.reloaded", "Looks up names", "/usr/sbin/mDNSResponder", user="_mdnsresponder", memory=12,
            also=("com.apple.mDNSResponder",), returns=True, essential=True),
        new("com.apple.syslogd", "Log", "/usr/sbin/syslogd", memory=3, essential=True),
        new("com.apple.opendirectoryd", "Accounts", "/usr/libexec/opendirectoryd", memory=18, essential=True),
        new("com.apple.timed", "Sets the clock", "/usr/libexec/timed", memory=7, **_time(system)),
        new("com.apple.WindowServer", "The screen", "/System/Library/PrivateFrameworks/SkyLight.framework/Resources/WindowServer -daemon",
            memory=180, essential=True),
        new("com.vix.cron", "Regular tasks", "/usr/sbin/cron", memory=2),
        new("com.openssh.sshd", "Remote Login", "/usr/sbin/sshd -i", memory=6, also=("ssh", "sshd"), **_ssh(system)),
    ]
    if d.http_servers:
        out.append(new("org.apache.httpd", "Web server", "/usr/sbin/httpd -D FOREGROUND", memory=9, **_web(system)))
    if d.dns_server or system.packages.has("bind"):
        out.append(new("homebrew.mxcl.bind", "BIND Domain Name Server", "/opt/homebrew/opt/bind/sbin/named -f", memory=32,
                       also=("named",), config="/opt/homebrew/etc/bind/named.conf", **_bind(system)))
    return out


def _windows(system: "System") -> "list[Daemon]":
    d, host = system.device, "C:\\WINDOWS\\system32\\svchost.exe -k "

    def new(name: str, title: str, command: str, user: str = "SYSTEM", **more: Any) -> Daemon:
        return Daemon(system, name, title, command, user=user, **more)

    network, local = "NETWORK SERVICE", "LOCAL SERVICE"
    out = [
        new("BFE", "Base Filtering Engine", host + "LocalServiceNoNetworkFirewall -p", local, memory=14, essential=True),
        new("BITS", "Background Intelligent Transfer Service", host + "netsvcs -p", memory=11, enabled=True),
        new("CryptSvc", "Cryptographic Services", host + "NetworkService -p", network, memory=12),
        new("Dhcp", "DHCP Client", host + "LocalServiceNetworkRestricted -p", local, memory=9, essential=True),
        new("Dnscache", "DNS Client", host + "NetworkService -p", network, memory=11, essential=True),
        new("EventLog", "Windows Event Log", host + "LocalServiceNetworkRestricted -p", local, memory=18, essential=True),
        new("LanmanServer", "Server", host + "netsvcs -p", memory=9),
        new("LanmanWorkstation", "Workstation", host + "NetworkService -p", network, memory=8),
        new("mpssvc", "Windows Defender Firewall", host + "LocalServiceNoNetworkFirewall -p", local, memory=16, essential=True),
        new("RpcSs", "Remote Procedure Call (RPC)", host + "rpcss -p", network, memory=13, essential=True),
        new("SamSs", "Security Accounts Manager", "C:\\WINDOWS\\system32\\lsass.exe", memory=21, essential=True),
        new("Schedule", "Task Scheduler", host + "netsvcs -p", memory=15, essential=True),
        new("Spooler", "Print Spooler", "C:\\WINDOWS\\System32\\spoolsv.exe", memory=14),
        new("W32Time", "Windows Time", host + "LocalService", local, memory=7, **_time(system)),
        new("WinDefend", "Microsoft Defender Antivirus Service", '"C:\\ProgramData\\Microsoft\\Windows Defender\\MsMpEng.exe"',
            memory=180, essential=True),
        new("wuauserv", "Windows Update", host + "netsvcs -p", memory=10),
        new("sshd", "OpenSSH SSH Server", "C:\\WINDOWS\\System32\\OpenSSH\\sshd.exe", memory=8, also=("ssh",), **_ssh(system)),
    ]
    if d._vms and d._vms.feature in ("on", "leaving"):
        out += [new("vmms", "Hyper-V Virtual Machine Management", "C:\\WINDOWS\\system32\\vmms.exe", memory=36),
                new("vmcompute", "Hyper-V Host Compute Service", "C:\\WINDOWS\\system32\\vmcompute.exe", memory=9)]
    if d.http_servers:
        out.append(new("W3SVC", "World Wide Web Publishing Service", host + "iissvcs", memory=14, **_web(system)))
    if d.dns_server:
        out.append(new("DNS", "DNS Server", "C:\\WINDOWS\\system32\\dns.exe", memory=40, **_bind(system)))
    if d.dhcp_server:
        out.append(new("DHCPServer", "DHCP Server", host + "DHCPServer", network, memory=12, **_part(d.dhcp_server)))
    return out


__all__ = ["Daemon", "usual"]
