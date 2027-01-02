"""What a Mac has of its own: networksetup, launchctl, brew and others, and the BSD way that ping, ifconfig and netstat answer.

The words in its answers were written from what is known about macOS, and not compared with a real one.
"""
from __future__ import annotations

import posixpath
import re
from datetime import datetime, timezone
from ipaddress import ip_interface
from typing import TYPE_CHECKING, Any

from .. import layout
from ..addresses import is_any, to_any, to_any_network, to_ip
from ..errors import DhcpError, DnsError, NoRouteError, NoSourceAddressError, RouteError, ServiceError, NetworkError, SpectreError, TerminalError, WirelessError
from .shell import Exact
from .unix_files import human
from .unix_system import SystemCommands

if TYPE_CHECKING:
    from .host import HostTerminal
    from .unix_files import Table

VERSION, BUILD = "26.2", "25C56"


class MacCommands:
    SHARED = ("traceroute", "traceroute6", "nslookup", "dig", "host", "rndc", "named-checkconf", "named-checkzone", "wg", "wg-quick", "lp", "lpr", "ffplay", "nc", "curl", "wget", "nmap",
              "iperf3", "telnet", "ssh", "scp", "sftp", "ssh-keygen", "ssh-copy-id", "tcpdump", "snmpwalk", "snmpget", "snmpset",
              "showmount", "multipass", "aws", "df", "mount", "umount", "date", "jobs", "fg", "timeout", "logger")
    ABSENT = ("free", "tac", "tree_", "dir", "copy", "del", "findstr", "useradd", "watch")

    def __init__(self, terminal: "HostTerminal") -> None:
        self.t, self.d, self._system = terminal, terminal.device, SystemCommands(terminal)
        self._clip = ""

    @property
    def s(self) -> Any:
        return self.d.system

    def commands(self) -> "Table":
        shared = self._system.shared()
        del shared["nproc"]
        return {
            **shared,
            "ping": (self.ping, "send echo requests to a host (-c COUNT)"), "ping6": (lambda args: self.ping(args, True), "the same over IPv6"),
            "ifconfig": (self.ifconfig, "show or change interfaces until the next start (ifconfig en0)"),
            "ipconfig": (self.ipconfig, "one address, or the DHCP answer (ipconfig getifaddr en0, getpacket en0, set en0 DHCP)"),
            "netstat": (self.netstat, "connections and routes (netstat -rn, netstat -an)"),
            "arp": (self.arp, "show the IP to MAC table (arp -a), or delete an entry (sudo arp -d ADDRESS)"),
            "route": (self.route, "routes until the next start (route get HOST, sudo route add -net NETWORK GATEWAY)"),
            "networksetup": (self.networksetup, "network settings that stay (networksetup -getinfo Ethernet, -setdhcp, -setmanual, -setdnsservers)"),
            "scutil": (self.scutil, "names and DNS (scutil --dns, --get ComputerName, --set HostName NAME)"),
            "hostname": (self.hostname, "show this computer's name, or set it until the next start"),
            "dscacheutil": (self.dscacheutil, "forget or ask for names (-flushcache, -q host -a name NAME)"),
            "sw_vers": (self.sw_vers, "the version of macOS"), "uname": (self.uname, "show the system name (-a)"), "arch": (lambda _: "arm64", "the kind of processor"),
            "system_profiler": (self.profiler, "about this Mac (SPHardwareDataType, SPSoftwareDataType, SPNetworkDataType)"),
            "launchctl": (self.launchctl, "services (launchctl list, sudo launchctl bootout system/NAME, kickstart -k system/NAME)"),
            "systemsetup": (self.systemsetup, "settings such as Remote Login (sudo systemsetup -setremotelogin on)"),
            "brew": (self.brew, "programs: brew install, list, search, info, uninstall, services"),
            "diskutil": (self.diskutil, "disks (diskutil list, diskutil info /)"), "dscl": (self.dscl, "accounts (dscl . -list /Users, -read /Users/ann)"),
            "sysadminctl": (self.sysadminctl, "make or delete an account (sudo sysadminctl -addUser ann -password - -admin)"),
            "top": (self.top, "what runs, and how busy the Mac is (top -l 1)"), "vm_stat": (self.vm_stat, "how memory is used"),
            "log": (self.log, "the log (log show --last 10m)"), "dmesg": (self.dmesg, "what the system said while it started"),
            "sysctl": (self.sysctl, "settings of the kernel (sysctl hw.memsize)"), "lsof": (self.lsof, "which program has a port open (lsof -i)"),
            "open": (self.open, "open a file or a web page"), "pbcopy": (self.pbcopy, "copy what comes through a pipe"),
            "pbpaste": (lambda _: Exact(self._clip), "show what was copied"), "say": (lambda _: "", "say something aloud"),
            "zsh": (self._system.shell, "run a script (zsh FILE, zsh -c 'COMMANDS')"), "sntp": (self.sntp, "compare the clock with a time server (sntp SERVER)"),
            "md5": (self.md5, "the MD5 sum of a file"), "airport": (lambda args: self.networksetup(["-listpreferredwirelessnetworks", "en0"]), "Wi-Fi"),
            "stat": (self.stat, "everything about a file (stat -x FILE, stat -f %z FILE)"),
            "sfltool": (lambda _: "", "what starts when you sign in"),
        }

    # --- small things ------------------------------------------------------------------------------
    def _card(self, name: str) -> Any:
        """en0, as the system calls it."""
        found = next((i for i in self.d.interfaces.values() if name in (self.d.device_name(i.name), i.name)), None)
        if not found:
            raise self.t.plain(f"{self.t.running}: interface {name} does not exist")
        return found

    def _service(self, name: str) -> Any:
        """Ethernet or Wi-Fi, as people call it."""
        found = next((i for i in self.d.interfaces.values() if name.lower() == self.d.shown_name(i.name).lower()), None)
        if not found:
            raise self.t.plain(f"{name} is not a recognized network service.\n** Error: The parameters were not valid.", 4)
        return found

    def _root(self, text: str) -> None:
        if not self.t.account.almighty:
            raise self.t.plain(text)

    def sw_vers(self, args: "list[str]") -> str:
        rows = {"ProductName": "macOS", "ProductVersion": VERSION, "BuildVersion": BUILD}
        for key, value in rows.items():
            if any(a.lstrip("-").lower() == key.lower() for a in args):
                return value
        return "\n".join(f"{k}:\t\t{v}" for k, v in rows.items())

    def uname(self, args: "list[str]") -> str:
        kernel = layout.KERNEL["macos"]
        known = {"s": "Darwin", "n": self.d.hostname, "r": kernel, "v": f"Darwin Kernel Version {kernel}: spectre-net simulated kernel", "m": "arm64"}
        letters = "".join(a.lstrip("-") for a in args) or "s"
        return " ".join(v for k, v in known.items() if k in letters or "a" in letters) + (" arm" if "p" in letters else "")

    def hostname(self, args: "list[str]") -> str:
        names = [a for a in args if not a.startswith("-")]
        if not names:
            return self.d.hostname if "-s" not in args else self.d.hostname.partition(".")[0]
        self._root("hostname: sethostname: Operation not permitted")
        before = self.s.next_hostname or self.d.hostname
        self.d.hostname, self.s.next_hostname = names[0], before
        return ""

    def sntp(self, args: "list[str]") -> str:
        names = [a for a in args if not a.startswith("-")]
        if not names:
            raise TerminalError("usage: sntp SERVER")
        from ..packets.ntp import Ntp
        ip, clock, wall, got = self.t._lookup(names[0], 4), self.d.clock, self.d.wall, []
        socket = self.d.stack.udp_open(0, lambda data, *_: got.append((Ntp.decode(data), wall.time)))
        try:
            socket.send(Ntp(3, sent=wall.time, leap=3).encode(), ip, 123)
            clock.run(5, until=lambda: got)
        except NetworkError as exc:
            raise TerminalError(f"Exchange failed: {exc.message}") from None
        finally:
            socket.close()
        if not got:
            raise TerminalError("Exchange failed: Timeout")
        answer, now = got[0]
        if not answer.stratum:
            raise TerminalError("Exchange failed: Server not synchronized")
        offset = ((answer.received - answer.origin) + (answer.sent - now)) / 2
        return f"{offset:+.6f} +/- 0.001000 {names[0]} {ip}"

    def md5(self, args: "list[str]") -> str:
        import hashlib
        names = [a for a in args if not a.startswith("-")]
        if not names:
            return hashlib.md5(self.t.take_input().encode()).hexdigest()
        return "\n".join(f"MD5 ({n}) = {hashlib.md5(self.t.disk.read_bytes(n)).hexdigest()}" for n in names)

    def stat(self, args: "list[str]") -> str:
        form, names, queue = "", [], list(args)
        long = "-x" in queue
        while queue:
            arg = queue.pop(0)
            if arg == "-f" and queue:
                form = queue.pop(0)
            elif not arg.startswith("-"):
                names.append(arg)
        from .unix_files import rights
        out = []
        for name in names:
            try:
                e = self.t.disk.entry(name, last=False)
            except SpectreError:
                self.t.complain(f"stat: {name}: stat: No such file or directory")
                continue
            when = datetime.fromtimestamp(max(e.changed, 0), timezone.utc)
            people, letter = self.s.people, rights(e)
            uid = people.all[e.owner].number if e.owner in people.all else 0
            known = {"z": e.size, "p": f"{'40' if e.folder else '100'}{e.mode & 0o777:03o}", "Sp": letter, "N": name, "u": uid, "g": people.groups.get(e.group, 0), "Su": e.owner,
                     "Sg": e.group, "m": int(e.changed), "Sm": f"{when:%b} {when.day:>2} {when:%H:%M:%S %Y}", "Lp": f"{e.mode & 0o777:o}", "OLp": f"{e.mode & 0o777:o}",
                     "HT": "Directory" if e.folder else "Regular File", "l": 1}
            if form:
                out.append(re.sub(r"%(OLp|Lp|HT|S?[a-zA-Z])", lambda m: str(known.get(m[1], m[0])), form).replace("\\n", "\n"))
            elif long:
                stamp = f"{when:%a %b} {when.day:>2} {when:%H:%M:%S %Y}"
                out.append(f'  File: "{name}"\n  Size: {e.size:<12} FileType: {known["HT"]}\n  Mode: ({e.mode & 0o7777:04o}/{letter})         Uid: ({uid:>5}/{e.owner:>8})  '
                           f'Gid: ({known["g"]:>5}/{e.group:>8})\nDevice: 1,16   Inode: 142363    Links: 1\nAccess: {stamp}\nModify: {stamp}\nChange: {stamp}\n Birth: {stamp}')
            else:
                out.append(f'16777232 142363 {letter} 1 {e.owner} {e.group} 0 {e.size} "{known["Sm"]}" "{known["Sm"]}" "{known["Sm"]}" "{known["Sm"]}" 4096 8 0 {name}')
        return "\n".join(out)

    def pbcopy(self, _: "list[str]") -> str:
        self._clip = self.t.take_input()
        return ""

    def open(self, args: "list[str]") -> str:
        names = [a for a in args if not a.startswith("-")]
        if not names:
            raise self.t.plain("Usage: open [-e] [-t] [-a application] [filenames]")
        if "://" in names[0]:
            return self.t.inner(["curl", names[0]])
        if not self.t.disk.exists(names[0]):
            raise self.t.plain(f"The file {self.t.disk.path(names[0])} does not exist.")
        return "" if self.t.disk.is_folder(names[0]) else Exact(self.t.disk.read(names[0]))

    # --- the network ------------------------------------------------------------------------------------------
    def ping(self, args: "list[str]", six: bool = False) -> str:
        from .host import UsageError, _options, _whole
        opts, rest = _options(args, "csitWmSI", "noqQvD")
        if len(rest) != 1:
            raise self.t.plain("usage: ping [-c count] [-i wait] [-m ttl] [-s packetsize] [-t timeout] host", 64)
        count, size = _whole(opts.get("c", "4"), 1, 10000), _whole(opts.get("s", "56"), 0, 65507)
        try:
            interval = float(opts.get("i", 1))
        except ValueError:
            raise UsageError("invalid timing interval") from None
        try:
            target = self.d.resolve(rest[0], 6 if six else 4)
        except DnsError:
            self.t.status = 68
            return f"ping: cannot resolve {rest[0]}: Unknown host"
        wait = float(opts.get("t", 0)) if opts.get("t", "0").isdigit() else 0
        try:
            result = self.d.ping(target, min(count, int(wait / interval) or 1) if wait else count, size=size, ttl=int(opts["m"]) if "m" in opts else None,
                                 interval=interval, timeout=float(opts.get("W", 10000)) / 1000, dont_fragment="D" in opts)
        except (NoRouteError, NoSourceAddressError):
            self.t.status = 2
            return f"PING {rest[0]} ({target}): {size} data bytes\nping: sendto: No route to host"
        out = [f"PING {rest[0]} ({target}): {size} data bytes" if not six else f"PING6({size + 48}={40}+8+{size} bytes) {self.d.ip6()[0] if self.d.ip6() else '::'} --> {target}"]
        for r in result.replies:
            number = r.seq - 1
            if r.ok:
                out.append(f"{size + 8} bytes from {r.source}: icmp_seq={number} ttl={r.ttl} time={(r.rtt or 0) * 1000:.3f} ms" if not six else
                           f"{size + 8} bytes from {r.source}, icmp_seq={number} hlim={r.ttl} time={(r.rtt or 0) * 1000:.3f} ms")
            elif r.status == "no_route":
                out.append("ping: sendto: No route to host")
            elif r.status == "too_big" and not r.source:
                out.append("ping: sendto: Message too long")
            elif r.source:
                out.append(f"{size + 36} bytes from {r.source}: {r.text}")
            else:
                out.append(f"Request timeout for icmp_seq {number}")
        out += ["", f"--- {rest[0]} ping{'6' * six} statistics ---", f"{result.sent} packets transmitted, {result.received} packets received, {100 * result.loss:.1f}% packet loss"]
        if result.rtts:
            ms = [x * 1000 for x in result.rtts]
            mean = sum(ms) / len(ms)
            out.append(f"round-trip min/avg/max/{'std-dev' if six else 'stddev'} = {min(ms):.3f}/{mean:.3f}/{max(ms):.3f}/"
                       f"{max(sum(m * m for m in ms) / len(ms) - mean * mean, 0) ** .5:.3f} ms")
        else:
            self.t.status = 2
        return "\n".join(out)

    def ifconfig(self, args: "list[str]") -> str:
        d = self.d
        names = [a for a in args if a not in ("-a", "-l", "-u")]
        if "-l" in args:
            return " ".join(["lo0", *(d.device_name(i.name) for i in d.interfaces.values())])
        if len(names) >= 2:
            card = self._card(names[0])
            self._root(f"ifconfig: {'down' if 'down' in names else 'ioctl (SIOCAIFADDR)'}: permission denied")
            words = [w for w in names[1:] if w not in ("inet", "add")]
            with self.s.passing():
                if words[0] in ("up", "down"):
                    card.set_admin(words[0] == "up")
                elif words[0] == "ether":
                    raise TerminalError("the address of this card cannot be changed here")
                elif words[0] in ("delete", "-alias", "remove"):
                    for a in list(card.addresses):
                        if not words[1:] or str(a.ip) == words[1]:
                            d.remove_ip(card.name, str(a))
                elif is_any(words[0].partition("/")[0]):
                    mask = words[words.index("netmask") + 1] if "netmask" in words[:-1] else "255.255.255.0"
                    if mask.startswith("0x"):
                        mask = str(to_ip(int(mask, 16)))
                    whole = words[0] if "/" in words[0] else f"{words[0]}/{mask}"
                    (d.add_ip if "alias" in words else d.set_ip)(card.name, whole)
                else:
                    raise TerminalError(f"{words[0]}: bad value")
            return ""
        out = []
        for name in names[:1]:
            if name != "lo0":
                self._card(name)
        if not names or names == ["lo0"]:
            out += ["lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384", "\tinet 127.0.0.1 netmask 0xff000000", "\tinet6 ::1 prefixlen 128"]
        for i in sorted(d.interfaces.values(), key=lambda i: d.device_name(i.name)):
            name = d.device_name(i.name)
            if names and names[0] not in (name, i.name):
                continue
            flags = ["UP"] * i.admin_up + (["POINTOPOINT"] if i.point_to_point else ["BROADCAST", "SMART"]) + ["RUNNING"] * i.admin_up + ["SIMPLEX"] * (not i.point_to_point) + ["MULTICAST"]
            out.append(f"{name}: flags={'8863' if i.admin_up else '8822'}<{','.join(flags)}> mtu {i.mtu}")
            out += [f"\tether {i.mac}"] * (not i.point_to_point)
            out += [f"\tinet6 {a.ip}{'%' + name if a.ip.is_link_local else ''} prefixlen {a.prefix}{' scopeid 0x4' if a.ip.is_link_local else ' autoconf'}"
                    for a in (d.stack.v6.usable(i) if i.is_up else [])]
            out += [f"\tinet {a.ip} netmask 0x{int(a.netmask):08x} broadcast {a.network.broadcast_address}" for a in i.addresses]
            out.append("\tmedia: autoselect" + (f" ({'1000baseT' if getattr(i, 'speed', 1e9) >= 1e9 else '100baseTX'} <full-duplex>)" if i.is_up and not getattr(i, "wireless", False) else ""))
            out.append(f"\tstatus: {'active' if i.is_up else 'inactive'}")
        return "\n".join(out)

    def ipconfig(self, args: "list[str]") -> str:
        what, name = (args or [""])[0], (args[1:] or [""])[0]
        usage = self.t.plain("usage: ipconfig getifaddr|getoption|getpacket|getsummary INTERFACE, ipconfig set INTERFACE DHCP|NONE|MANUAL ADDRESS MASK, ipconfig ifcount")
        if what == "ifcount":
            return str(sum(not i.point_to_point for i in self.d.interfaces.values()))
        if what not in ("getifaddr", "getoption", "getpacket", "set", "getsummary") or not name:
            raise usage
        card = self._card(name)
        client = self.d.dhcp_clients.get(card.name)
        lease = client.lease if client else None
        if what == "getifaddr":
            self.t.status = int(not card.ip)
            return str(card.ip) if card.ip else ""
        if what == "set":
            self._root("ipconfig: set: permission denied")
            how = (args[2:] or [""])[0].upper()
            with self.s.passing():
                if how == "DHCP":
                    try:
                        self.t._lease(card.name)
                    except DhcpError:
                        return ""
                elif how == "NONE":
                    self.d.set_ip(card.name, None)
                elif how == "MANUAL" and len(args) >= 5:
                    self.d.set_ip(card.name, f"{args[3]}/{args[4]}")
                else:
                    raise usage
            return ""
        if not lease:
            self.t.status = 1
            return ""
        known = {"router": ", ".join(map(str, getattr(lease, "routers", None) or ([self.t._gateway_for(card)] if self.t._gateway_for(card) else []))),
                 "domain_name_server": ", ".join(map(str, lease.dns or ())), "subnet_mask": str(card.address.netmask) if card.address else "",
                 "server_identifier": str(client.server), "lease_time": hex(lease.lease or 0)}
        if what == "getoption":
            key = (args[2:] or [""])[0]
            self.t.status = int(not known.get(key))
            return known.get(key, "")
        return "\n".join(["op = BOOTREPLY", "htype = 1", "flags = 0x0", "hlen = 6", "hops = 0", f"xid = 0x{getattr(lease, 'xid', 0):x}", "secs = 0", "ciaddr = 0.0.0.0",
                          f"yiaddr = {lease.your_ip}", "siaddr = 0.0.0.0", "giaddr = 0.0.0.0", f"chaddr = {card.mac}", "options:", "dhcp_message_type (uint8): ACK 0x5",
                          f"server_identifier (ip): {client.server}", f"lease_time (uint32): {known['lease_time']}", f"subnet_mask (ip): {known['subnet_mask']}",
                          f"router (ip_mult): {{{known['router']}}}", f"domain_name_server (ip_mult): {{{known['domain_name_server']}}}", "end (none):"])

    def _routes(self) -> "list[tuple[str, str, str, str]]":
        out = []
        for stack in (self.d.stack, self.d.stack.v6):
            for r in stack.routes():
                found = stack._resolve(r)
                if not found:
                    continue
                net, six = r.network, r.network.version == 6
                octets = (net.prefixlen + 7) // 8
                text = "default" if not net.prefixlen else str(net) if six else ".".join(str(net.network_address).split(".")[:octets]) + f"/{net.prefixlen}" * (net.prefixlen < 32)
                name = self.d.device_name(found[0].name)
                out.append((text, str(r.next_hop) if r.next_hop else f"link#{[*self.d.interfaces].index(found[0].name) + 4}" if found[0].name in self.d.interfaces else "link#1",
                            ("UGScg" if not net.prefixlen else "UGSc") if r.next_hop else "UCS", name if not six else name + "\x006"))
        return out

    def netstat(self, args: "list[str]") -> str:
        letters = "".join(a[1:] for a in args if a.startswith("-"))
        if "r" in letters:
            four, six = [r for r in self._routes() if "\0" not in r[3]], [r for r in self._routes() if "\0" in r[3]]
            out = ["Routing tables", "", "Internet:", f"{'Destination':<19}{'Gateway':<19}{'Flags':<20}{'Netif':>5} Expire",
                   *(f"{a:<19}{b:<19}{c:<20}{n:>5}" for a, b, c, n in four), f"{'127':<19}{'127.0.0.1':<19}{'UCS':<20}{'lo0':>5}"]
            out += [f"{ip!s:<19}{e.mac!s:<19}{'UHLWIi':<20}{self.d.device_name(i.name):>5}   {max(0, round(1200 - self.d.clock.now + e.updated))}" for i, ip, e in self.t._neighbours()]
            if six:
                out += ["", "Internet6:", f"{'Destination':<40}{'Gateway':<32}{'Flags':<16}{'Netif':>5} Expire", *(f"{a:<40}{b:<32}{c:<16}{n[:-2]:>5}" for a, b, c, n in six)]
            return "\n".join(out)
        if "i" in letters:
            rows = [f"{'Name':<10} {'Mtu':<5} {'Network':<13} {'Address':<17} {'Ipkts':>9} {'Ierrs':>5} {'Opkts':>9} {'Oerrs':>5}  Coll"]
            for i in self.d.interfaces.values():
                c, name = i.counters, self.d.device_name(i.name)
                rows.append(f"{name:<10} {i.mtu:<5} {'<Link#4>':<13} {i.mac!s:<17} {c['rx_packets']:>9} {c['crc_errors']:>5} {c['tx_packets']:>9} {0:>5} {0:>5}")
                rows += [f"{name:<10} {i.mtu:<5} {str(a.network)[:13]:<13} {a.ip!s:<17} {c['rx_packets']:>9} {'-':>5} {c['tx_packets']:>9} {'-':>5} {'-':>5}" for a in i.addresses]
            return "\n".join(rows)

        def bsd(text: str) -> str:
            host, _, port = text.rpartition(":")
            return ("*" if host in ("0.0.0.0", "::", "[::]", "*", "") else host.strip("[]")) + "." + port
        rows = []
        for kind, here, there, state in self.t._sockets():
            if not (state == "LISTEN" or not state or kind.startswith("udp")) or "a" in letters or "l" in letters and False:
                version = "6" if "[" in here or here.count(":") > 1 else "4"
                rows.append(f"{kind[:3]}{version:<3} {0:>6} {0:>6}  {bsd(here):<22} {bsd(there):<22} {state if kind.startswith('tcp') else ''}".rstrip())
        return "\n".join(["Active Internet connections" + " (including servers)" * ("a" in letters),
                          f"{'Proto':<5} {'Recv-Q':>6} {'Send-Q':>6}  {'Local Address':<22} {'Foreign Address':<22} (state)", *rows])

    def arp(self, args: "list[str]") -> str:
        d, names = self.d, [a for a in args if not a.startswith("-")]
        if "-d" in args or "-s" in args:
            self._root("arp: writing to routing socket: not owner")
            if "-d" in args and ("-a" in args or not names):
                self.t._clear_arp()
                return ""
            out = self.t._arp([next(a for a in args if a in ("-d", "-s")), *names])
            return f"delete: cannot locate {names[0]}" if out else f"{names[0]} ({names[0]}) deleted" if "-d" in args else ""
        if not args:
            raise self.t.plain("usage: arp [-n] [-i interface] hostname\n       arp [-n] [-i interface] [-l] -a")
        known = self.t._neighbours()
        silent = list(d.stack.arp_unanswered())
        only = self.t._lookup(names[0], 4) if names else None
        look = {} if any("n" in a for a in args if a.startswith("-")) else self.t._names([*(ip for _, ip, _ in known), *(ip for _, ip in silent)])
        rows = [f"{look.get(ip, '?')} ({ip}) at {':'.join(x.lstrip('0') or '0' for x in str(e.mac).split(':'))} on {d.device_name(i.name)} ifscope"
                f"{' permanent' if e.static else ''} [ethernet]" for i, ip, e in known if only in (None, ip)]
        rows += [f"{look.get(ip, '?')} ({ip}) at (incomplete) on {d.device_name(i.name)} ifscope [ethernet]" for i, ip in silent if only in (None, ip)]
        if only and not rows:
            self.t.status = 1
            return f"{names[0]} ({only}) -- no entry"
        return "\n".join(rows)

    def route(self, args: "list[str]") -> str:
        words = [a for a in args if a not in ("-n", "-net", "-host", "-inet", "-v", "-q")]
        what = (words or [""])[0]
        if what not in ("get", "add", "delete", "flush", "change") or not words[1:]:
            raise self.t.plain("usage: route [-dnqtv] command [[modifiers] args]\n(route get HOST, sudo route add -net 10.1.0.0/16 GATEWAY, sudo route delete 10.1.0.0/16, netstat -rn)", 64)
        d = self.d
        if what == "get":
            ip = to_ip("0.0.0.0") if words[1] == "default" else self.t._lookup(words[1])
            if words[1] == "default":
                r = next((r for r in d.stack.routes() if not r.network.prefixlen), None)
                found = d.stack._resolve(r) if r else None
                if not found:
                    raise self.t.plain("route: writing to routing socket: not in table")
                card, hop, net = found[0], r.next_hop, r.network
            else:
                try:
                    card, hop = (d.stack.v6 if ip.version == 6 else d.stack).lookup(ip)[:2]
                except SpectreError:
                    raise self.t.plain("route: writing to routing socket: not in table") from None
                net = next((r.network for r in sorted(d.stack.routes(), key=lambda r: -r.network.prefixlen) if ip.version == 4 and ip in r.network), None)
                hop = None if hop == ip else hop
            out = [f"   route to: {ip if words[1] != 'default' else 'default'}", f"destination: {'default' if net is not None and not net.prefixlen else net.network_address if net is not None else ip}"]
            out += [f"       mask: {net.netmask if net.prefixlen else 'default'}"] * (net is not None)
            out += [f"    gateway: {hop}"] * bool(hop)
            return "\n".join([*out, f"  interface: {d.device_name(card.name)}", f"      flags: <UP,{'GATEWAY,' if hop else ''}DONE,{'STATIC,PRCLONING' if hop else 'CLONING'}>",
                              " recvpipe  sendpipe  ssthresh  rtt,msec    rttvar  hopcount      mtu     expire", f"       0         0         0         0         0         0      {card.mtu}         0"])
        self._root("route: must be root to alter routing table")
        text = "0.0.0.0/0" if words[1] == "default" else words[1]
        mask = args[args.index("-netmask") + 1] if "-netmask" in args[:-1] else ""
        network = str(to_any_network(text if "/" in text else f"{text}/{mask or ('24' if text.endswith('.0') else '32')}"))
        via = next((w for w in words[2:] if is_any(w) and w != mask), None)
        kind = "host" if "-host" in args else "net"
        with self.s.passing():
            try:
                if what in ("delete", "change"):
                    d.remove_route(network, None)
                if what in ("add", "change"):
                    if not via:
                        raise TerminalError("bad address: a gateway is missing")
                    if any(str(r.network) == network for r in d.stack.static_routes):
                        raise self.t.plain(f"route: writing to routing socket: File exists\nadd net {words[1]}: gateway {via}: File exists")
                    d.add_route(network, via)
            except RouteError:
                raise self.t.plain(f"route: writing to routing socket: not in table\ndelete {kind} {words[1]}: not in table") from None
        return f"{what} {kind} {words[1]}" + (f": gateway {via}" if via else "")

    def networksetup(self, args: "list[str]") -> str:
        d, what, rest = self.d, (args or [""])[0].lstrip("-").lower(), args[1:]
        cards = sorted((i for i in d.interfaces.values() if not i.point_to_point), key=lambda i: d.device_name(i.name))
        if what == "listallnetworkservices":
            return "\n".join(["An asterisk (*) denotes that a network service is disabled.", *(("*" * (not i.admin_up)) + d.shown_name(i.name) for i in cards)])
        if what == "listallhardwareports":
            return "\n".join(f"\nHardware Port: {d.shown_name(i.name)}\nDevice: {d.device_name(i.name)}\nEthernet Address: {i.mac}" for i in cards)
        if what == "listnetworkserviceorder":
            return "An asterisk (*) denotes that a network service is disabled.\n" + "\n".join(
                f"({n}) {d.shown_name(i.name)}\n(Hardware Port: {d.shown_name(i.name)}, Device: {d.device_name(i.name)})\n" for n, i in enumerate(cards, 1))
        if what == "getcomputername":
            return d.hostname
        wifi = d.wifi if what in ("getairportnetwork", "setairportnetwork", "getairportpower", "setairportpower", "listpreferredwirelessnetworks", "removepreferredwirelessnetwork") else None
        if wifi is None and ("airport" in what or "wireless" in what):
            raise self.t.plain(f"{rest[0] if rest else 'en0'} is not a Wi-Fi interface.\n** Error: Error obtaining wireless information.", 10)
        if what == "getairportnetwork":
            return f"Current Wi-Fi Network: {wifi.network.ssid}" if wifi.network else "You are not associated with an AirPort network."
        if what == "getairportpower":
            return f"Wi-Fi Power ({d.device_name(wifi.name)}): {'On' if wifi.admin_up else 'Off'}"
        if what == "listpreferredwirelessnetworks":
            return f"Preferred networks on {d.device_name(wifi.name)}:\n" + "\n".join(f"\t{ssid}" for ssid in wifi.profiles)
        if what == "setairportpower":
            wifi.set_admin(rest[-1].lower() == "on")
            return ""
        if what == "setairportnetwork":
            try:
                d.join(rest[1], rest[2] if rest[2:] else "")
            except WirelessError as exc:
                return f"Failed to join network {rest[1]}.\nError: {exc.message}"
            return ""
        if what == "removepreferredwirelessnetwork":
            wifi.profiles = [p for p in wifi.profiles if p.ssid != rest[1]]
            return f"Removed {rest[1]} from the preferred networks list"
        known = {"getinfo": 1, "getmacaddress": 1, "getdnsservers": 1, "setdnsservers": 2, "setdhcp": 1, "setmanual": 4, "setnetworkserviceenabled": 2, "getnetworkserviceenabled": 1,
                 "setcomputername": 1, "getwebproxy": 1, "setwebproxy": 3, "setwebproxystate": 2, "getadditionalroutes": 1, "setadditionalroutes": 1, "setv6off": 1,
                 "setv6automatic": 1, "getsearchdomains": 1, "setsearchdomains": 2}
        if what not in known:
            raise self.t.plain("networksetup: use -listallnetworkservices, -listallhardwareports, -getinfo Ethernet, -setdhcp Ethernet,\n-setmanual Ethernet ADDRESS MASK ROUTER, "
                               "-getdnsservers Ethernet, -setdnsservers Ethernet ADDRESS ...,\n-setadditionalroutes Ethernet NETWORK MASK ROUTER, -setairportnetwork en0 NAME PASSWORD, "
                               "-setcomputername NAME", 4)
        if len(rest) < known[what]:
            raise self.t.plain("** Error: The parameters were not valid.", 4)
        if what.startswith("set") and not self.t.boss:
            raise self.t.plain("** Error: Command requires admin privileges.", 14)
        if what == "setcomputername":
            d.hostname = rest[0]
            self.s.next_hostname = None
            return ""
        card = self._card(rest[0]) if what == "getmacaddress" and rest[0].startswith("en") else self._service(rest[0])
        if what == "getmacaddress":
            return f"Ethernet Address: {card.mac} (Hardware Port: {d.shown_name(card.name)})"
        if what == "getinfo":
            dhcp = card.name in d.dhcp_clients
            out = ["DHCP Configuration" if dhcp else "Manual Configuration"]
            if card.address:
                out += [f"IP address: {card.ip}", f"Subnet mask: {card.address.netmask}", f"Router: {self.t._gateway_for(card) or '(null)'}"]
            return "\n".join([*out, *["Client ID: "] * dhcp, f"IPv6: {'Automatic' if card.v6.autoconf else 'Off'}", "IPv6 IP address: none", "IPv6 Router: none",
                              f"{'Wi-Fi ID' if card.wireless else 'Ethernet Address'}: {card.mac}"])
        if what == "getdnsservers":
            servers = [] if d.resolver.from_dhcp else d.resolver.servers
            return "\n".join(map(str, servers)) or f"There aren't any DNS Servers set on {rest[0]}."
        if what == "setdnsservers":
            if rest[1].lower() == "empty":
                d.set_dns()
                lease = next((c.lease for c in d.dhcp_clients.values() if c.lease and c.lease.dns), None)
                if lease:
                    d.set_dns(*map(str, lease.dns))
                d.resolver.from_dhcp = True
            else:
                if not all(is_any(a) for a in rest[1:]):
                    raise self.t.plain(f"{next(a for a in rest[1:] if not is_any(a))} is not a valid IP address. No changes were saved.\n** Error: The parameters were not valid.", 4)
                d.set_dns(*rest[1:])
            return ""
        if what == "getsearchdomains":
            return d.resolver.domain or f"There aren't any Search Domains set on {rest[0]}."
        if what == "setsearchdomains":
            d.resolver.domain = "" if rest[1].lower() == "empty" else rest[1]
            return ""
        if what == "setdhcp":
            d.set_ip(card.name, "dhcp")
            d.clock.run(15, until=lambda: card.address is not None)
        elif what == "setmanual":
            if not all(map(is_any, rest[1:4])):
                raise self.t.plain("** Error: The parameters were not valid.", 4)
            d.set_ip(card.name, f"{rest[1]}/{rest[2]}")
            d.set_gateway(rest[3])
        elif what in ("setnetworkserviceenabled",):
            card.set_admin(rest[1].lower() == "on")
            d._lasting()
        elif what == "getnetworkserviceenabled":
            return "Enabled" if card.admin_up else "Disabled"
        elif what in ("setv6off", "setv6automatic"):
            card.v6.autoconf = what.endswith("automatic")
            d._lasting()
        elif what == "getwebproxy":
            p = d.proxy
            return f"Enabled: {'Yes' if p else 'No'}\nServer: {p[0] if p else ''}\nPort: {p[1] if p else 0}\nAuthenticated Proxy Enabled: 0"
        elif what == "setwebproxy":
            d.set_proxy(f"http://{rest[1]}:{rest[2]}")
        elif what == "setwebproxystate":
            if rest[1].lower() == "off":
                d.set_proxy(None)
        elif what == "getadditionalroutes":
            fixed = [r for r in d.stack.static_routes if r.next_hop and r.network.prefixlen]
            return "\n".join(f"{r.network.network_address} {r.network.netmask} {r.next_hop}" for r in fixed) or f"There are no additional IPv4 routes on {rest[0]}."
        else:
            for r in [r for r in d.stack.static_routes if r.next_hop and r.network.prefixlen]:
                d.remove_route(str(r.network), str(r.next_hop))
            for n in range(1, len(rest) - 2, 3):
                d.add_route(f"{rest[n]}/{rest[n + 1]}", rest[n + 2])
        return ""

    def scutil(self, args: "list[str]") -> str:
        d = self.d
        if args == ["--dns"]:
            out = ["DNS configuration", "", "resolver #1"]
            out += [f"  search domain[0] : {d.resolver.domain}"] * bool(d.resolver.domain)
            out += [f"  nameserver[{n}] : {s}" for n, s in enumerate(d.resolver.in_use)]
            first = next((i for i in d.interfaces.values() if i.is_up and i.address), None)
            out += [f"  if_index : 4 ({d.device_name(first.name)})", "  flags    : Request A records, Request AAAA records", "  reach    : 0x00020002 (Reachable,Directly Reachable Address)"] * bool(first)
            return "\n".join(out if d.resolver.in_use else ["No DNS configuration available"])
        if args[:1] == ["--get"] and args[1:2] and args[1] in ("ComputerName", "LocalHostName", "HostName"):
            return d.hostname
        if args[:1] == ["--set"] and len(args) == 3 and args[1] in ("ComputerName", "LocalHostName", "HostName"):
            self._root("This preferences setting requires root.")
            if args[1] != "ComputerName":
                d.hostname, self.s.next_hostname = args[2], None
            return ""
        if args[:1] == ["--nwi"]:
            out = ["Network information", "", "IPv4 network interface information"]
            return "\n".join(out + [f"     {d.device_name(i.name)} : flags      : 0x5 (IPv4,DNS)\n           address    : {i.ip}\n           reach      : 0x00000002 (Reachable)"
                                    for i in d.interfaces.values() if i.is_up and i.ip])
        if args[:1] == ["--proxy"]:
            return "<dictionary> {\n" + (f"  HTTPEnable : 1\n  HTTPPort : {d.proxy[1]}\n  HTTPProxy : {d.proxy[0]}\n" if d.proxy else "  HTTPEnable : 0\n") + "}"
        raise self.t.plain("usage: scutil --dns, scutil --nwi, scutil --proxy, scutil --get|--set ComputerName|LocalHostName|HostName [NAME]", 64)

    def dscacheutil(self, args: "list[str]") -> str:
        if "-flushcache" in args:
            self.d.resolver.cache.clear()
            return ""
        if args[:2] == ["-q", "host"] and "name" in args[:-1]:
            name = args[args.index("name") + 1]
            try:
                return f"name: {name}\nip_address: {self.d.resolve(name)}"
            except SpectreError:
                return ""
        if args[:2] == ["-q", "user"]:
            return "\n\n".join(f"name: {a.name}\npassword: ********\nuid: {a.number}\ngid: {self.s.people.groups.get(a.group, 0)}\ndir: {a.home}\nshell: {a.shell}\ngecos: {a.full}"
                               for a in self.s.people.all.values() if "name" not in args or a.name == args[-1])
        raise self.t.plain("usage: dscacheutil -flushcache, dscacheutil -q host -a name NAME, dscacheutil -q user")

    # --- services, accounts and programs ------------------------------------------------------------------------------
    def launchctl(self, args: "list[str]") -> str:
        words = [a for a in args if not a.startswith("-")]
        what, name = (words or [""])[0], (words[1:] or [""])[-1]
        pool = {p.service: p.pid for p in self.s.processes(self.t) if p.service}
        if what == "list" and not name:
            return "\n".join(["PID\tStatus\tLabel", *(f"{pool.get(n, '-')}\t0\t{n}" for n, s in sorted(self.s.services.items()) if s.running or self.s.is_enabled(n))])
        if what not in ("list", "print", "kickstart", "kill", "bootout", "bootstrap", "enable", "disable", "load", "unload", "start", "stop") or not name:
            raise self.t.plain("Usage: launchctl list, launchctl print system/NAME, sudo launchctl bootstrap|bootout|enable|disable|kickstart system/NAME", 64)
        label = posixpath.basename(name).removesuffix(".plist")
        label = {"ssh": "com.openssh.sshd"}.get(label, label)
        try:
            s = self.s.service(label)
        except ServiceError:
            self.t.status = 113
            return f'Could not find service "{label}" in domain for system'
        if what == "list":
            return f'{{\n\t"Label" = "{s.name}";\n\t"LastExitStatus" = 0;\n\t"PID" = {pool.get(s.name, 0)};\n\t"Program" = "{s.command.split()[0]}";\n}};'
        if what == "print":
            return (f"system/{s.name} = {{\n\tpath = /System/Library/LaunchDaemons/{s.name}.plist\n\tstate = {'running' if s.running else 'not running'}\n\n\tprogram = {s.command.split()[0]}\n"
                    + f"\tpid = {pool.get(s.name)}\n" * bool(pool.get(s.name)) + "}")
        if not self.t.account.almighty:
            self.t.status = 150
            return f"Could not {what} service: 1: Operation not permitted"
        if what in ("enable", "disable"):
            self.s.enable(s.name, what == "enable")
        elif what in ("bootstrap", "load", "start"):
            if s.running and what == "bootstrap":
                self.t.status = 5
                return "Bootstrap failed: 5: Input/output error"
            self.s.start(s.name)
        elif what == "kickstart":
            (self.s.restart if "-k" in args else self.s.start)(s.name)
        elif s.essential:
            self.t.status = 150
            return f"Boot-out failed: 150: Operation not permitted while System Integrity Protection is engaged"
        elif what != "kill" or not s.returns:
            self.s.stop(s.name)
        return ""

    def systemsetup(self, args: "list[str]") -> str:
        what, value = (args or [""])[0].lstrip("-").lower(), (args[1:] or [""])[0]
        self._root("You need administrator access to run this tool... exiting!")
        ssh, d = self.s.service("com.openssh.sshd"), self.d
        if what == "getremotelogin":
            return f"Remote Login: {'On' if ssh.running else 'Off'}"
        if what == "setremotelogin" and value in ("on", "off"):
            if value == "on":
                self.s.start(ssh.name)
                self.s.enable(ssh.name)
            elif "-f" not in args:
                self.t._ask("Do you really want to turn remote login off? If you do, you will lose this connection and can only turn it back on locally at the server (yes/no)? ",
                            lambda word: self._login_off() if word.strip().lower() in ("yes", "y") else "")
            else:
                return self._login_off()
            return ""
        if what == "getnetworktimeserver":
            return f"Network Time Server: {next(iter(d.time_service.sources), '(none)')}"
        if what == "setnetworktimeserver" and value:
            for name in list(d.time_service.sources):
                d.time_service.remove(name)
            d.sync_time(value)
            return f"setNetworkTimeServer: {value}"
        if what == "getcomputername":
            return f"Computer Name: {d.hostname}"
        if what == "gettimezone":
            return "Time Zone: GMT"
        raise self.t.plain("usage: systemsetup -getremotelogin, -setremotelogin on|off, -getcomputername, -gettimezone, -getnetworktimeserver")

    def _login_off(self) -> str:
        self.s.stop("com.openssh.sshd")
        self.s.enable("com.openssh.sshd", False)
        return ""

    def sysadminctl(self, args: "list[str]") -> str:
        people = self.s.people
        given = {a.lower(): args[n + 1] for n, a in enumerate(args[:-1]) if a.startswith("-")}
        now = self.d.wall.date()
        head = f"{now:%Y-%m-%d %H:%M:%S}.000 sysadminctl[{self.t.pid or 501}:1000] "
        self._root(head + "### Error: this needs an administrator. Use sudo.")
        if "-adduser" in given:
            name, word = given["-adduser"], given.get("-password", "")
            if people.find(name):
                raise self.t.plain(head + f"User {name} already exists")

            def make(secret: str) -> str:
                who = people.make(name, boss="-admin" in args, full=given.get("-fullname", ""))
                if secret:
                    self.d.add_user(name, secret, 15 if "-admin" in args else 1)
                self.s.make_home(who)
                return "\n".join([head + "Creating user record…", head + f"Assigning UID: {who.number} GID: 20", head + f"Creating home directory at {who.home}"])
            if word == "-":
                self.t._ask("User password:", make, True)
                return ""
            return make(word)
        if "-deleteuser" in given:
            name = given["-deleteuser"]
            who = people.find(name)
            if not who or who.built_in:
                raise self.t.plain(head + f"Unable to find user record for {name}")
            people.drop(name)
            if "-keepHome" not in args and self.d.files.is_folder(who.home):
                self.t._files._remove(who.home)
            return head + f"Killing all processes for UID {who.number}\n" + head + f"Deleting record for {name}"
        if "-resetpasswordfor" in given and "-newpassword" in given:
            self._system_password(given["-resetpasswordfor"], given["-newpassword"])
            return head + "Resetting password"
        raise self.t.plain("Usage: sysadminctl -addUser NAME [-fullName NAME] [-password PASSWORD or -] [-admin], -deleteUser NAME, -resetPasswordFor NAME -newPassword PASSWORD")

    def _system_password(self, name: str, word: str) -> None:
        who = self.s.people.find(name)
        if not who:
            raise TerminalError(f"Unable to find user record for {name}")
        self.d.add_user(name, word, 15 if self.s.people.boss(who) else 1)

    def dscl(self, args: "list[str]") -> str:
        people, words = self.s.people, [a for a in args if a not in (".", "/Local/Default")]
        people.sync()
        what, path = (words or [""])[0].lstrip("-"), (words[1:] or [""])[0]
        kind, _, name = path.strip("/").partition("/")
        pool = {"Users": people.all, "Groups": people.groups}.get(kind)
        if what in ("list", "ls") and pool is not None:
            extra = words[2] if words[2:] else ""
            return "\n".join(f"{n}" if not extra else f"{n:<24}{pool[n].number if extra == 'UniqueID' else pool[n].home if extra == 'NFSHomeDirectory' else pool[n].shell}" for n in sorted(pool))
        if what in ("read", "cat") and pool is not None and name:
            if name not in pool:
                raise self.t.plain("<dscl_cmd> DS Error: -14136 (eDSRecordNotFound)", 56)
            if kind == "Groups":
                return f"GroupMembership: {' '.join(people.members(name))}\nPrimaryGroupID: {people.groups[name]}\nRecordName: {name}"
            a = people.all[name]
            rows = {"NFSHomeDirectory": a.home, "PrimaryGroupID": people.groups.get(a.group, 0), "RealName": a.full or a.name, "RecordName": a.name, "UniqueID": a.number, "UserShell": a.shell}
            return "\n".join(f"{k}: {v}" for k, v in rows.items() if not words[2:] or k in words[2:])
        if what in ("append", "merge") and kind == "Groups" and len(words) >= 4 and words[2] == "GroupMembership":
            self._root("<dscl_cmd> DS Error: -14120 (eDSPermissionError)")
            who = people.find(words[3])
            if not who or name not in people.groups:
                raise self.t.plain("<dscl_cmd> DS Error: -14136 (eDSRecordNotFound)", 56)
            who.groups += [name] * (name not in who.groups)
            return ""
        raise self.t.plain("usage: dscl . -list /Users [UniqueID], dscl . -read /Users/NAME, dscl . -read /Groups/admin, sudo dscl . -append /Groups/admin GroupMembership NAME")

    def brew(self, args: "list[str]") -> str:
        installed = self.s.packages
        what, names = (args or [""])[0], [a for a in args[1:] if not a.startswith("-")]
        if self.t.account.almighty and what not in ("services", "--version"):
            raise self.t.plain("Error: Running Homebrew as root is extremely dangerous and no longer supported.")
        if what in ("--version", "-v"):
            return "Homebrew 5.0.0 (simulated)"
        if what in ("list", "ls", "leaves"):
            return "\n".join(f"{n} {installed.catalogue[n].version}" if "--versions" in args else n for n in sorted(installed.names))
        if what == "search":
            return "==> Formulae\n" + "\n".join(f"{n}{' ✔' if n in installed.names else ''}" for n in sorted(installed.catalogue) if not names or names[0] in n)
        if what in ("update", "upgrade", "outdated", "doctor", "cleanup"):
            return {"update": "Already up-to-date.", "doctor": "Your system is ready to brew."}.get(what, "")
        if what == "services":
            verb, name = (names or ["list"])[0], (names[1:] or [""])[0]
            own = {n.rpartition(".")[2]: s for n, s in self.s.services.items() if n.startswith("homebrew.")}
            if verb == "list":
                return "\n".join([f"{'Name':<8}{'Status':<9}User", *(f"{n:<8}{'started' if s.running else 'none':<9}root" for n, s in own.items())])
            if name not in own or verb not in ("start", "stop", "restart"):
                raise self.t.plain(f"Error: No available formula with the name \"{name}\"." if name else "Usage: brew services [list|start|stop|restart] NAME")
            getattr(self.s, verb)(own[name].name)
            return f"==> Successfully {'started' if verb != 'stop' else 'stopped'} `{name}` (label: {own[name].name})"
        if what not in ("install", "uninstall", "remove", "info", "reinstall") or not names:
            raise self.t.plain("Example usage:\n  brew search TEXT\n  brew info FORMULA\n  brew install FORMULA\n  brew uninstall FORMULA\n  brew list")
        out: "list[str]" = []
        for name in names:
            p = installed.find(name)
            if not p:
                raise self.t.plain(f"Warning: No available formula with the name \"{name}\".")
            there = p.name in installed.names
            if what == "info":
                out.append(f"==> {p.name}: stable {p.version}\n{p.text}\n" + (f"Installed\n/opt/homebrew/Cellar/{p.name}/{p.version}" if there else "Not installed"))
            elif what in ("uninstall", "remove"):
                if not there:
                    raise self.t.plain(f"Error: No such keg: /opt/homebrew/Cellar/{p.name}")
                installed.drop(p.name)
                out.append(f"Uninstalling /opt/homebrew/Cellar/{p.name}/{p.version}... ({human(p.size * 3000)})")
            elif there and what == "install":
                out.append(f"Warning: {p.name} {p.version} is already installed and up-to-date.")
            else:
                url = f"http://{layout.MIRROR}/macos/{p.name}"
                out.append(f"==> Fetching {p.name}\n==> Downloading {url}")
                try:
                    status, _ = self.d.http_get(url)
                    if status != 200:
                        raise TerminalError(f"The requested URL returned error: {status}")
                except SpectreError as exc:
                    self.t.complain("\n".join(out) + f"\ncurl: (6) Could not resolve host: {layout.MIRROR}\nError: {p.name}: Failed to download resource \"{p.name}\"\n"
                                    f"Download failed: {url}" if isinstance(exc, DnsError) else "\n".join(out) + f"\nError: {p.name}: {exc.message}")
                    return ""
                self.d.clock.run(2.0)
                installed.add(p.name)
                out.append(f"{'#' * 72} 100.0%\n==> Pouring {p.name}--{p.version}.arm64_tahoe.bottle.tar.gz\n🍺  /opt/homebrew/Cellar/{p.name}/{p.version}: {p.size % 90 + 9} files, {human(p.size * 3000)}B")
        return "\n".join(out)

    # --- about the computer --------------------------------------------------------------------------------------------------
    def profiler(self, args: "list[str]") -> str:
        h, d, up = self.s.hardware, self.d, int(self.s.now - self.s.booted)
        parts = {
            "SPHardwareDataType": "Hardware:\n\n    Hardware Overview:\n\n" + "\n".join(f"      {k}: {v}" for k, v in (
                ("Model Name", h.model), ("Chip", h.processor), ("Total Number of Cores", h.cores), ("Memory", f"{h.memory} GB"), ("Serial Number (system)", h.serial or "SPECTRE0001"))),
            "SPSoftwareDataType": "Software:\n\n    System Software Overview:\n\n" + "\n".join(f"      {k}: {v}" for k, v in (
                ("System Version", f"macOS {VERSION} ({BUILD})"), ("Kernel Version", f"Darwin {layout.KERNEL['macos']}"), ("Boot Volume", "Macintosh HD"), ("Boot Mode", "Normal"),
                ("Computer Name", d.hostname), ("User Name", f"{self.t.account.full or self.t.account.name} ({self.t.account.name})"), ("System Integrity Protection", "Enabled"),
                ("Time since boot", f"{up // 3600} hours, {up % 3600 // 60} minutes"))),
            "SPNetworkDataType": "Network:\n\n" + "\n".join(
                f"    {d.shown_name(i.name)}:\n\n      Type: {'AirPort' if i.wireless else 'Ethernet'}\n      Hardware: {'AirPort' if i.wireless else 'Ethernet'}\n      BSD Device Name: {d.device_name(i.name)}\n"
                f"      IPv4 Addresses: {i.ip or ''}\n      MAC Address: {i.mac}\n" for i in d.interfaces.values() if not i.point_to_point),
            "SPStorageDataType": f"Storage:\n\n    Macintosh HD:\n\n      Free: {(d.files.own.size - d.files.own.used) / 1e9:.2f} GB\n      Capacity: {d.files.own.size / 1e9:.2f} GB\n"
                                 "      Mount Point: /\n      File System: APFS"}
        if "-listDataTypes" in args:
            return "Available Datatypes:\n" + "\n".join(parts)
        wanted = [a for a in args if a in parts] or (list(parts) if not args else [])
        return "\n\n".join(parts[w].rstrip() for w in wanted) + "\n"

    def diskutil(self, args: "list[str]") -> str:
        own = self.d.files.own
        size, used = own.size / 1e9, own.used / 1e9
        what = (args or [""])[0]
        if what == "list":
            return (f"/dev/disk0 (internal, physical):\n   #:                       TYPE NAME                    SIZE       IDENTIFIER\n   0:      GUID_partition_scheme                        *{size:.1f} GB    disk0\n"
                    f"   1:                 Apple_APFS Container disk1         {size:.1f} GB    disk0s1\n\n/dev/disk1 (synthesized):\n   #:                       TYPE NAME                    SIZE       IDENTIFIER\n"
                    f"   0:      APFS Container Scheme -                      +{size:.1f} GB    disk1\n   1:                APFS Volume Macintosh HD            {used:.1f} GB    disk1s1")
        if what == "info":
            return "\n".join(f"   {k + ':':<26}{v}" for k, v in (("Device Identifier", "disk1s1"), ("Volume Name", "Macintosh HD"), ("Mounted", "Yes"), ("Mount Point", "/"),
                                                                 ("File System Personality", "APFS"), ("Disk Size", f"{size:.1f} GB"), ("Container Free Space", f"{size - used:.1f} GB")))
        raise self.t.plain("Usage: diskutil list, diskutil info /")

    def top(self, args: "list[str]") -> str:
        pool, now = self.s.processes(self.t), self.d.wall.date()
        total, used, cached = layout.memory(self.s)
        rows = sorted(pool, key=lambda p: -p.used)
        count = int(args[args.index("-n") + 1]) if "-n" in args[:-1] and args[args.index("-n") + 1].isdigit() else 20
        return "\n".join([f"Processes: {len(pool)} total, 1 running, {len(pool) - 1} sleeping, {len(pool) * 4} threads", f"{now:%Y/%m/%d %H:%M:%S}", "Load Avg: 0.04, 0.02, 0.00",
                          "CPU usage: 1.20% user, 1.10% sys, 97.70% idle", f"PhysMem: {used // 1024}M used ({cached // 2048}M wired), {(total - used) // 1024}M unused.", "",
                          f"{'PID':<6} {'COMMAND':<16} {'%CPU':<5} {'TIME':<9} {'#TH':<4} {'MEM':<6} {'PPID':<5} {'STATE':<9} USER",
                          *(f"{p.pid:<6} {p.name[:16]:<16} {0.0:<5} {int(p.used // 60):02d}:{p.used % 60:05.2f}  {4:<4} {str(p.memory // 1024) + 'M':<6} {p.parent:<5} {'sleeping':<9} {p.user}" for p in rows[:count])])

    def vm_stat(self, _: "list[str]") -> str:
        total, used, cached = (k // 16 for k in layout.memory(self.s))
        rows = (("Pages free", total - used - cached), ("Pages active", used // 2), ("Pages inactive", cached), ("Pages speculative", 0), ("Pages wired down", used - used // 2))
        return "\n".join(["Mach Virtual Memory Statistics: (page size of 16384 bytes)", *(f"{k + ':':<36}{str(v) + '.':>12}" for k, v in rows)])

    def log(self, args: "list[str]") -> str:
        if args[:1] not in (["show"], ["stream"]):
            raise self.t.plain("usage: log show [--last 10m] [--predicate 'eventMessage contains \"TEXT\"']", 64)
        since = None
        if "--last" in args[:-1]:
            found = re.fullmatch(r"(\d+)([mhd]?)|boot", args[args.index("--last") + 1])
            if not found:
                raise TerminalError("Invalid time")
            since = self.s.booted if not found[1] else self.s.now - int(found[1]) * {"m": 60, "h": 3600, "d": 86400, "": 1}[found[2]]
        text = re.search(r'contains(?:\[c\])?\s+"([^"]*)"', " ".join(args))
        name = re.search(r'process\s*==\s*"([^"]*)"', " ".join(args))
        rows = [f"{self.d.wall.date(n.time):%Y-%m-%d %H:%M:%S.%f}+0000 {'0x' + format(600 + k, 'x'):<11}{'Error' if n.severity <= 3 else 'Default':<12}{'0x0':<21}{0:<7}{0:<5}{n.tag}: {n.text}"
                for k, n in enumerate(self.d.journal.notes) if (since is None or n.time >= since) and (not text or text[1].lower() in n.text.lower()) and (not name or n.tag == name[1])]
        return "\n".join([f"{'Timestamp':<32}{'Thread':<11}{'Type':<12}{'Activity':<21}{'PID':<7}TTL", *rows])

    def dmesg(self, _: "list[str]") -> str:
        self._root("Unable to obtain kernel buffer: Operation not permitted\nusage: sudo dmesg")
        return "\n".join(f"[{max(n.time - self.s.booted, 0):12.6f}]: {n.text}" for n in self.d.journal.notes if n.tag == "kernel")

    def sysctl(self, args: "list[str]") -> str:
        h, k = self.s.hardware, layout.KERNEL["macos"]
        known = {"kern.ostype": "Darwin", "kern.osrelease": k, "kern.hostname": self.d.hostname, "kern.boottime": f"{{ sec = {int(self.d.wall.date(self.s.booted).timestamp())}, usec = 0 }}",
                 "hw.ncpu": h.cores, "hw.physicalcpu": h.cores, "hw.memsize": h.memory * 2 ** 30, "hw.model": h.model, "machdep.cpu.brand_string": h.processor,
                 "net.inet.ip.forwarding": int(self.d.forwarding), "net.inet.ip.ttl": self.d.default_ttl}
        words, out = [a for a in args if not a.startswith("-")], []
        for word in words or known:
            name, given, value = word.partition("=")
            found = [n for n in known if n == name or n.startswith(name + ".")]
            if not found:
                raise TerminalError(f"unknown oid '{name}'")
            if given:
                self._root(f"sysctl: {name}: Operation not permitted")
                if name != "net.inet.ip.forwarding":
                    raise TerminalError(f"oid '{name}' is read only")
                before, self.d.forwarding = known[name], value == "1"
                out.append(f"{name}: {before} -> {value}")
            else:
                out += [str(known[n]) if "-n" in args else f"{n}: {known[n]}" for n in found]
        return "\n".join(out)

    def lsof(self, args: "list[str]") -> str:
        return self._system.lsof(args)


__all__ = ["MacCommands"]
