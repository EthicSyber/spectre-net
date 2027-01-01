"""The command line of Arista's EOS. It grew up next to Cisco's, so only what differs is here."""
from __future__ import annotations

import re
from ipaddress import IPv4Address, IPv4Network
from typing import TYPE_CHECKING, Any, Callable

from ..errors import (AmbiguousCommandError, IncompleteCommandError, InvalidInputError, SpectreError, TerminalError)
from ..nat import Dynamic, Static
from ..services.dhcp import DhcpPool
from ..styles import shown_name
from . import arista_show as show
from . import access, everyday, ipv6, monitoring, ports, routing, show_routing, unix
from .cisco import ROUTED, SWITCHES, CiscoTerminal, parse_vlans
from .parser import Command
from .running_config import vlan_ranges

if TYPE_CHECKING:
    from ..access_lists import Rule


# Commands of the common tables that EOS lacks or writes another way
_MISSING = re.compile(r"(no )?(cdp|show cdp|clear cdp|show standby|standby|show etherchannel|show interfaces port-channel|"
                      r"ip nat|show ip nat|clear ip nat|ip access-group \S+ (in|out) vlan|access-list|no access-list|"
                      r"ip dhcp pool|ip dhcp excluded|ip dhcp relay information|show ip dhcp|lease|"
                      r"vrrp|show vrrp|show hosts|show startup-config|show version|show ip interface|"
                      r"show interfaces status|show vlan|show mac address-table|show arp|show ip arp|show ip route$|"
                      r"show ip bgp summary|show ip ospf neighbor$|show lldp neighbors$|show clock|show access-lists|"
                      r"ip default-gateway|encapsulation|spanning-tree mode|copy|write|"
                      r"ip host|ip ospf <process>|neighbor <ip> client|show running-config|show interfaces trunk|"
                      r"no switchport$|ping|traceroute|show switchport port-security|show mls|mls|priority-queue|"
                      r"line|service password|no service password|enable (secret|password)|no enable|banner|no banner|crypto|"
                      r"show crypto|ip ssh|no ip ssh|show ip ssh|show ssh|show line|clear line|aaa new-model|no aaa new-model|"
                      r"radius server|no radius server|tacacs server|no tacacs server|login|no login|username|"
                      r"show environment|show protocols|show processes|erase|dir|delete|"
                      r"power|show power|switchport voice|network)( |$|-)")


class AristaTerminal(CiscoTerminal):
    """Modes and abbreviations are as on IOS. Addresses may be written with a prefix length."""

    def _every_command(self) -> dict[str, list[Command]]:
        tables = self._commands()
        for more in (ports.commands(self, parse_vlans), ipv6.commands(self), routing.commands(self),
                     monitoring.commands(self), access.commands(self), everyday.commands(self)):
            for mode, table in more.items():
                tables[mode] = [*tables.get(mode, []), *table]
        kept = {mode: [c for c in table if not _MISSING.match(c.pattern)] for mode, table in tables.items()}
        for own in (self._own(), self._access()):
            for mode, table in own.items():
                kept[mode] = [*table, *kept.get(mode, [])]
        return kept

    # --- signing in --------------------------------------------------------------------
    @property
    def user_prompt(self) -> str:  # type: ignore[override]
        return f"{self.device.hostname} login: "

    wrong = "\nLogin incorrect"

    def _guarded(self) -> bool:
        """The console is open until somebody makes an account."""
        return bool(self.device.logins.names)

    def _header(self) -> str:
        return ""

    def _wrong(self, user: str) -> str:
        return self.wrong

    def _enter(self, privilege: int) -> str:
        super()._enter(1)
        self.rank = privilege
        return ""

    def _access(self) -> "dict[str, list[Command]]":
        """Accounts, and which ways in are open."""
        d, logins = self.device, self.device.logins

        def account(pattern: str) -> Command:
            words = [w for w in pattern.split() if w.startswith("<")][1:]

            def change(name: str, *values: Any) -> None:
                given = dict(zip(words, values))
                text = given.get("<word>", "") if "secret" in pattern else ""
                kind = pattern.split()[-2]
                logins.add(name, privilege=given.get("<privilege>", logins.privileges.get(name, 1)), secret=None if not text else
                           text if kind in ("5", "sha512") else logins.salted(text))
            return Command(pattern, change)

        accounts = [account(f"username <word> {rank}{role}secret {kind}<word>") for rank in ("", "privilege <privilege> ")
                    for role in ("", "role network-admin ", "role network-operator ") for kind in ("", "0 ", "5 ", "sha512 ")]

        def door(how: str, on: bool) -> None:
            for line in logins.lines.values():
                if line.remote:
                    line.transport = line.transport | {how} if on else line.transport - {how}
            d.doors.sync()

        def banner() -> str:
            rows: "list[str]" = []

            def more(line: str) -> None:
                if line.strip() == "EOF":
                    logins.banners["motd"] = "\n".join(rows)
                    return
                rows.append(line)
                self._ask("", more)
            self._ask("", more)
            return "Enter TEXT message. Type 'EOF' on its own line to end."

        def enable(text: str, ready: bool = False) -> None:
            logins.secret = text if ready else logins.salted(text)

        out = {"config": [
            *accounts, Command("username <word> privilege <privilege> nopassword", lambda n, p: logins.add(n, privilege=p)),
            Command("no username <word>", logins.remove), Command("banner motd", banner),
            Command("no banner motd", lambda: logins.banners.pop("motd", None) and None),
            *(Command(f"enable {word} <word>", enable) for word in ("password", "secret")),
            *(Command(f"enable {word} 0 <word>", enable) for word in ("password", "secret")),
            *(Command(f"enable {word} sha512 <word>", lambda text: enable(text, True)) for word in ("password", "secret")),
            Command("no enable password", lambda: setattr(logins, "secret", "")),
            *(Command(f"management {how}", lambda how=how: self._go(f"mgmt{how}")) for how in ("ssh", "telnet"))]}
        for how in ("ssh", "telnet"):
            out[f"mgmt{how}"] = [Command("exit", lambda: self._go("config")), Command("end", lambda: self._go("exec")),
                                 Command("shutdown", lambda how=how: door(how, False)),
                                 Command("no shutdown", lambda how=how: door(how, True)),
                                 Command("idle-timeout <number>", lambda n: [setattr(x, "timeout", n * 60) for x in
                                                                             logins.lines.values() if x.remote] and None)]
        return out

    # --- what it looks like --------------------------------------------------------
    @property
    def _usual_prompt(self) -> str:
        mode, name = self.mode, self.device.hostname
        if mode in ("user", "exec"):
            return name + (">" if mode == "user" else "#")
        where = {"if": self._names, "subif": self._names, "range": self._names, "vlan": lambda: f"vlan-{self.vlan}",
                 "ospf": lambda: "router-ospf", "bgp": lambda: "router-bgp", "dhcpserver": lambda: "dhcp-server",
                 "dhcpsubnet": lambda: "dhcp-subnet-ipv4", "mgmtssh": lambda: "mgmt-ssh",
                 "mgmttelnet": lambda: "mgmt-telnet", "routemap": lambda: "route-map",
                 "stdacl": lambda: f"std-acl-{self.access_list.name}",
                 "extacl": lambda: f"acl-{self.access_list.name}"}.get(mode, lambda: "")()
        return f"{name}(config{'-' * bool(where)}{where})#"

    def _names(self) -> str:
        names = [shown_name(self.device, i.name) for i in self.targets]
        short = [re.sub(r"^(\w\w)[A-Za-z-]*", r"\1", n) for n in names]
        numbers = [int(n[2:]) for n in short if n[2:].isdigit()]
        if len(numbers) > 1 and len(numbers) == len(short):
            return f"if-{short[0][:2]}{vlan_ranges(numbers)}"
        return "if-" + ",".join(short)

    def _error(self, line: str, error: SpectreError, prompt: str) -> str:
        if isinstance(error, AmbiguousCommandError):
            return f"% Ambiguous command (at token {self._at(line, error)})"
        if isinstance(error, IncompleteCommandError):
            return "% Incomplete command"
        if isinstance(error, InvalidInputError):
            return f"% Invalid input (at token {self._at(line, error)})"
        return f"% {error.message}"

    @staticmethod
    def _at(line: str, error: SpectreError) -> str:
        column, words = error.details.get("column", 0), list(re.finditer(r"\S+", line))
        for n, word in enumerate(words):
            if word.start() <= column < word.end():
                return f"{n}: '{word.group()}'"
        return f"{max(0, len(words) - 1)}: '{words[-1].group() if words else ''}'"

    # --- lines that stand for several things at once -----------------------------------
    def _run(self, line: str) -> str:
        if self.mode not in ("user", "exec"):
            many = re.fullmatch(r"\s*int[a-z]*\s+(?!range\b)([A-Za-z-]+)\s*(\d[\d/]*(?:[-,]\s*\d[\d/]*)+)\s*", line,
                                re.IGNORECASE)
            if many:
                return self._several(many.group(1), many.group(2)) or ""
            vlans = re.fullmatch(r"\s*(no\s+)?vlan\s+(\d+(?:[-,]\d+)+)\s*", line, re.IGNORECASE)
            if vlans and self.device.like != "router":
                for vlan in sorted(parse_vlans(vlans.group(2))):
                    self._vlan(vlan) if not vlans.group(1) else self.device.bridge.remove_vlan(vlan)
                return ""
        return super()._run(line)

    def _several(self, word: str, numbers: str) -> None:
        targets = []
        for part in numbers.replace(" ", "").split(","):
            start, _, end = part.partition("-")
            head, _, first = start.rpartition("/")
            last = end.rpartition("/")[2] or first
            if not first.isdigit() or not last.isdigit() or int(last) < int(first) or int(last) - int(first) > 250:
                raise TerminalError("Invalid interface range")
            for n in range(int(first), int(last) + 1):
                targets.append(self.device.create_interface(f"{word}{head}{'/' * bool(head)}{n}"))
        self.targets, self.mode = targets, "range"

    # --- the commands that differ ---------------------------------------------------
    def _own(self) -> dict[str, list[Command]]:
        d, each = self.device, self._each

        def shown(function: Callable[..., str]) -> Callable[..., str]:
            return lambda *args: function(d, *args)

        both = [
            Command("ping <word>", lambda n: unix.linux_ping(d, n)),
            Command("ping <word> repeat <count>", lambda n, c: unix.linux_ping(d, n, c)),
            Command("ping <word> size <size>", lambda n, s: unix.linux_ping(d, n, 5, s - 28)),
            Command("ping <word> source <iface>", lambda n, i: unix.linux_ping(d, n, source=self._own_address(i))),
            Command("ping <word> source <ip>", lambda n, ip: unix.linux_ping(d, n, source=self._mine(ip))),
            Command("traceroute <word>", lambda n: unix.linux_traceroute(d, n)),
            Command("show version", shown(show.version)), Command("show clock", shown(show.clock)),
            Command("show ip interface brief", shown(show.ip_interface_brief)),
            Command("show ip interface", shown(show.ip_interface)),
            Command("show ip interface <iface>", shown(show.ip_interface)),
            Command("show interfaces status", shown(show.interfaces_status)),
            Command("show interfaces description", shown(show.descriptions)),
            Command("show interfaces trunk", shown(show.trunks), SWITCHES),
            Command("show vlan", shown(show.vlan), SWITCHES), Command("show vlan brief", shown(show.vlan), SWITCHES),
            Command("show mac address-table", shown(show.mac_table), SWITCHES),
            Command("show ip arp", shown(show.arp)), Command("show arp", shown(show.arp)),
            Command("show ip route", shown(show.ip_route)),
            Command("show ip ospf neighbor", shown(show.ospf_neighbor), ROUTED),
            Command("show ip bgp summary", shown(show.bgp_summary), ROUTED),
            Command("show lldp neighbors", shown(show.lldp_neighbors)),
            Command("show port-channel summary", shown(show.port_channels), SWITCHES),
            Command("show port-channel dense", shown(show.port_channels), SWITCHES),
            Command("show vrrp", shown(show_routing.vrrp), ROUTED),
            Command("show vrrp brief", shown(show_routing.vrrp_brief), ROUTED),
            Command("show ip access-lists", shown(show.access_lists), ROUTED),
            Command("show ip access-lists <word>", shown(show.access_lists), ROUTED),
            Command("show hostname", lambda: f"Hostname: {d.hostname}\nFQDN:     {d.hostname}"
                    + (f".{d.resolver.domain}" if d.resolver.domain else "")),
            Command("show ip nat translation", shown(show.nat), "router"),
            Command("show dhcp server leases", shown(show.dhcp_leases), ROUTED),
        ]
        privileged = [
            *both, Command("show running-config", shown(show.running_config)),
            Command("show running-config interfaces <iface>", lambda n: show.running_config(d, d.interface(n).name)),
            Command("show startup-config", lambda: getattr(d, "startup_text", "") or "! No startup-config"),
            *(Command(words, self._keep) for words in ("copy running-config startup-config", "write", "write memory")),
        ]
        config = [
            Command("ip route <cidr> <ip>", self._via), Command("ip route <cidr> <ip> <distance>", self._via),
            Command("ip route <cidr> <iface>", lambda n, i: self._route_out(n.network_address, n.prefixlen, i)),
            Command("ip route <cidr> <iface> <ip>", lambda n, i, ip: self._route_out(n.network_address, n.prefixlen, i, ip)),
            Command("no ip route <cidr>", lambda n: self._no_route(n.network_address, n.prefixlen)),
            Command("no ip route <cidr> <ip>", lambda n, ip: self._no_route(n.network_address, n.prefixlen, ip)),
            Command("ip host <word> <ip>", lambda name, ip: d.resolver.add_host(name, str(ip))),
            Command("no ip host <word>", lambda name: d.resolver.hosts.pop(name.lower(), None) and None),
            Command("spanning-tree mode rapid-pvst", lambda: d.bridge.stp.set_mode("rapid-pvst"), SWITCHES),
            Command("ip access-list <word>", lambda n: self._enter_list(n, True), ROUTED),
            Command("no ip access-list <word>", self._no_list, ROUTED),
            Command("dhcp server", lambda: self._dhcp_server(), ROUTED),
        ]
        interface = [
            Command("ip address <hostcidr>", lambda i: self._address(i.ip, i.network.prefixlen)),
            Command("ip address <hostcidr> secondary", lambda i: self._address(i.ip, i.network.prefixlen, True)),
            Command("no ip address <hostcidr>", lambda i: self._no_address(i.ip, i.network.prefixlen)),
            Command("no ip address <hostcidr> secondary", lambda i: self._no_address(i.ip, i.network.prefixlen)),
            Command("no switchport", lambda: None if d.like == "router" else self._switchport(False)),
            Command("spanning-tree portfast edge", lambda: self._portfast(True), SWITCHES),
            Command("ip ospf area <area>", lambda area: self._ospf_here(area), ROUTED),
            Command("no ip ospf area", lambda: self._ospf_here(None), ROUTED),
            *self._vrrp_commands(), *self._nat_here(),
            Command("dhcp server ipv4", lambda: each(self._routed) or self._server() and None, ROUTED),
        ]
        return {
            "user": both, "exec": privileged, "config": config, "if": interface, "range": interface,
            "subif": [*interface, Command("encapsulation dot1q vlan <vlan>", self._encapsulation)],
            "ospf": [Command("network <cidr> area <area>", lambda n, a: self._ospf().add_network(n, a)),
                     Command("no network <cidr> area <area>", lambda n, a: self._ospf().remove_network(n, a)),
                     *(Command(f"redistribute {word}", lambda word=word: self._redistribute(word))
                       for word in ("connected", "static", "bgp"))],
            "bgp": [Command("network <cidr>", lambda n: self._advertise(n, True)),
                    Command("no network <cidr>", lambda n: self._advertise(n, False)),
                    Command("redistribute ospf", lambda: self._bgp_import()),
                    Command("no redistribute ospf", lambda: self._bgp_import(False)),
                    Command("aggregate-address <cidr>", lambda n: d.bgp.add_aggregate(n, False)),
                    Command("aggregate-address <cidr> summary-only", lambda n: d.bgp.add_aggregate(n, True))],
            "dhcpserver": [Command("exit", lambda: self._go("config")), Command("end", lambda: self._go("exec")),
                           Command("subnet <cidr>", self._subnet), Command("no subnet <cidr>", self._no_subnet),
                           Command("dns server ipv4 <line>", lambda text: self._server_dns(text))],
            "dhcpsubnet": [Command("exit", lambda: self._go("dhcpserver")), Command("end", lambda: self._go("exec")),
                           Command("range <ip> <ip>", self._dhcp_range),
                           Command("default-gateway <ip>", lambda ip: setattr(self.pool, "router", ip)),
                           Command("dns server <line>", self._dhcp_dns),
                           Command("lease time <days> days <hours> hours <minutes> minutes", self._lease)],
        }

    def _mine(self, ip: IPv4Address) -> IPv4Address:
        if not self.device.stack.is_local(ip):
            raise TerminalError(f"bind: Cannot assign requested address: {ip}")
        return ip

    def _keep(self) -> str:
        self.device.startup_config = self.device.running_config
        self.device.startup_text = show.running_config(self.device).replace("show running-config", "show startup-config", 1)
        return "Copy completed successfully."

    # --- routes ----------------------------------------------------------------------
    def _via(self, network: IPv4Network, via: IPv4Address, distance: int = 1) -> None:
        self.device.stack.add_route(network, via, distance=distance)

    def _ospf(self) -> Any:
        if not self.device.ospf:
            raise TerminalError("OSPF is no longer running")
        return self.device.ospf

    def _within(self, text: str) -> None:
        """Run a line the way the shared tables know it."""
        out = CiscoTerminal(self.device)
        try:
            out.configure(text, saved=True)
        finally:
            out.close()

    def _redistribute(self, source: str) -> None:
        bgp = f" {self.device.bgp.asn if self.device.bgp else 1}" if source == "bgp" else ""
        self._within(f"router ospf {self._ospf().number}\nredistribute {source}{bgp} subnets")

    def _ospf_here(self, area: IPv4Address | None) -> None:
        number = self.device.ospf.number if self.device.ospf else 1
        for iface in self.targets:
            self._within(f"interface {iface.name}\n" + (f"ip ospf {number} area {area}" if area is not None else
                                                        f"no ip ospf {number} area 0"))

    def _advertise(self, network: IPv4Network, on: bool) -> None:
        self._within(f"router bgp {self.device.bgp.asn}\n{'' if on else 'no '}network {network.network_address} "
                     f"mask {network.netmask}")

    def _bgp_import(self, on: bool = True) -> None:
        number = self.device.ospf.number if self.device.ospf else 1
        self._within(f"router bgp {self.device.bgp.asn}\n{'' if on else 'no '}redistribute ospf {number}")

    # --- access lists and NAT -----------------------------------------------------------
    def _read_rule(self, text: str, extended: bool, start: str = "", firewall: bool = False) -> "Rule":
        def spell(found: "re.Match[str]") -> str:
            try:
                network = IPv4Network(found.group())
            except ValueError:
                raise TerminalError(f"Invalid prefix {found.group()}") from None
            return f"{network.network_address} {network.hostmask}"
        return super()._read_rule(re.sub(r"\d+\.\d+\.\d+\.\d+/\d+", spell, text), extended, start, firewall)

    def _nat_here(self) -> list[Command]:
        if self.device.like != "router":
            return []
        nat = self.device.stack.gate.nat

        def outside(iface: Any) -> None:
            iface.nat = "outside"

        def dynamic(name: str) -> None:
            for iface in self.targets:
                outside(iface)
                nat.add_dynamic(Dynamic(name, interface=iface.name, overload=True))

        def static(local: IPv4Address, shown: IPv4Address) -> None:
            self._each(outside)
            nat.add_static(Static(local, shown))

        def forget(name: str) -> None:
            nat.remove_dynamic(name)
            self._tidy()

        return [Command("ip nat source dynamic access-list <word> overload", dynamic),
                Command("no ip nat source dynamic access-list <word>", forget),
                Command("ip nat source static <ip> <ip>", static),
                Command("no ip nat source static <ip> <ip>", lambda a, b: nat.remove_static(Static(a, b)))]

    def _tidy(self) -> None:
        nat = self.device.stack.gate.nat
        for iface in self.targets:
            if not nat.statics and not any(d.interface == iface.name for d in nat.dynamics):
                iface.nat = ""

    # --- shared gateways ------------------------------------------------------------------
    def _vrrp_commands(self) -> list[Command]:
        def put(tail: str, no: bool = False) -> Callable[..., None]:
            def run(number: int, *values: Any) -> None:
                for iface in self.targets:
                    self._routed(iface)
                    self._within(f"interface {iface.name}\n{'no ' * no}vrrp {number} "
                                 + " ".join([tail, *map(str, values)]))
            return run
        return [Command("vrrp <vrid> ipv4 <ip>", put("ip"), ROUTED), Command("no vrrp <vrid> ipv4 <ip>", put("ip", True),
                                                                             ROUTED),
                Command("vrrp <vrid> priority-level <rank>", put("priority"), ROUTED),
                Command("no vrrp <vrid> priority-level", put("priority", True), ROUTED),
                Command("vrrp <vrid> advertisement interval <rank>", put("timers advertise"), ROUTED),
                Command("vrrp <vrid> preempt", put("preempt"), ROUTED),
                Command("no vrrp <vrid> preempt", put("preempt", True), ROUTED),
                Command("vrrp <vrid> session description <line>", put("description"), ROUTED),
                Command("vrrp <vrid> tracked-object <iface> decrement <rank>", put("track"), ROUTED),
                Command("no vrrp <vrid>", put("", True), ROUTED)]

    # --- DHCP -----------------------------------------------------------------------------------
    def _dhcp_server(self) -> None:
        self._server()
        self.mode = "dhcpserver"

    def _subnet(self, network: IPv4Network) -> None:
        name = str(network).replace("/", "-")
        self.pool = self._server().pools.setdefault(name, DhcpPool(name, network))
        self.mode = "dhcpsubnet"

    def _no_subnet(self, network: IPv4Network) -> None:
        if self._server().pools.pop(str(network).replace("/", "-"), None) is None:
            raise TerminalError(f"Subnet {network} is not configured")

    def _server_dns(self, text: str) -> None:
        for pool in self._server().pools.values():
            self.pool = pool
            self._dhcp_dns(text)

    def _dhcp_range(self, low: IPv4Address, high: IPv4Address) -> None:
        if low not in self.pool.network or high not in self.pool.network or low > high:
            raise TerminalError(f"The range must lie inside {self.pool.network}")
        self._server().only(self.pool.network, [(low, high)])
