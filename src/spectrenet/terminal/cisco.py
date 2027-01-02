"""The Cisco-style command line for switches and routers."""
from __future__ import annotations

import re
import warnings
from datetime import timedelta
from ipaddress import IPv4Address, IPv4Network
from typing import TYPE_CHECKING, Any, Callable

from ..access_lists import AccessList, Rule, is_number
from ..addresses import to_ip
from ..errors import (AmbiguousCommandError, ConfigurationError, SpectreError, DnsError, IncompleteCommandError,
                      InterfaceError, InvalidInputError, NetworkError, TerminalError, UnknownInterfaceError)
from ..channels import BALANCE
from ..interfaces import Interface, Port, SubInterface, full_name
from ..nat import TIMEOUTS, Dynamic, Pool, Static
from ..packets import TCP, UDP
from ..port_security import VIOLATIONS, PortSecurity
from ..services.dhcp import DhcpPool
from ..snooping import ArpList
from ..tools import Ping, Traceroute
from . import access, dhcp6, dot1x, everyday, ipv6, keeping, messages, monitoring, ports, routing, show, show_routing, voice, vpn, wan
from . import wireless
from .base import Terminal
from .parser import Command, complete, match
from .rules import expected, parse_rule

if TYPE_CHECKING:
    from ..devices import CiscoDevice
    from ..events import Event

SWITCHES, ROUTED = "switch,layer3switch", "router,layer3switch"


def parse_vlans(text: str) -> set[int]:
    vlans: set[int] = set()
    for part in text.split(","):
        found = re.fullmatch(r"(\d+)(?:-(\d+))?", part.strip())
        low, high = (int(found.group(1)), int(found.group(2) or found.group(1))) if found else (0, 0)
        if not 1 <= low <= high <= 4094:
            raise TerminalError("Command rejected: Bad VLAN list")
        vlans.update(range(low, high + 1))
    return vlans


def error_text(line: str, error: SpectreError, prompt: str = "") -> str:
    if isinstance(error, AmbiguousCommandError):
        return f'% Ambiguous command:  "{line}"'
    if isinstance(error, IncompleteCommandError):
        return "% Incomplete command."
    if isinstance(error, InvalidInputError):
        return " " * (len(prompt) + error.details.get("column", 0)) + "^\n% Invalid input detected at '^' marker."
    return f"% {error.message}"


class CiscoTerminal(Terminal):
    """Modes, abbreviations, ``?`` help and error messages follow IOS.

    ``enable`` asks for a password when the device has one, and the console asks who you are when its line says so.
    """

    device: "CiscoDevice"
    quick_help = True
    keys = {"\x1a": "end", "\x04": "exit"}
    console_events = messages.CONSOLE + messages.DEBUG

    def __init__(self, device: "CiscoDevice") -> None:
        super().__init__(device)
        self.mode = "user"
        self.privilege = 1
        self.lines: list[Any] = []  # the lines being configured
        self.parked: list[Any] = []  # sessions on other devices that were left open
        self.monitoring = True  # whether console messages show up here
        self.targets: list[Interface] = []
        self.vlan = 0
        self.pool: DhcpPool | None = None
        self.access_list: AccessList | None = None
        self.arp_list: ArpList | None = None
        self.voice: Any = None  # the line or phone being configured
        self.step: Any = None  # the part of a route map or VPN being configured
        self.ring: Any = None  # the keys being configured
        self.debugging: set[str] = set()
        self._line = ""
        self._log: list[str] = []
        self._offs: list[Callable[[], None]] = []
        if device.network:
            self._offs = [device.network.on(pattern, self._logged) for pattern in self.console_events]
        self._tables = {mode: [c for c in table if c.on(device.like)] for mode, table in self._every_command().items()}
        if self._guarded():
            self._sign_in()

    def close(self) -> None:
        """Stop collecting console log messages."""
        super().close()
        for session in self.parked:
            session.close()
        self.parked = []
        for off in self._offs:
            off()
        self._offs = []

    @property
    def _usual_prompt(self) -> str:
        suffix = {"user": ">", "exec": "#", "config": "(config)#", "if": "(config-if)#",
                  "subif": "(config-subif)#", "range": "(config-if-range)#", "vlan": "(config-vlan)#",
                  "dhcp": "(dhcp-config)#", "dhcp6": "(config-dhcpv6)#", "dhcp6phones": "(config-dhcpv6-vs)#", "stdacl": "(config-std-nacl)#", "acl6": "(config-ipv6-acl)#", "extacl": "(config-ext-nacl)#",
                  "arpacl": "(config-arp-nacl)#", "voip": "(conf-voi-serv)#", "voipsip": "(conf-serv-sip)#",
                  "vglobal": "(config-register-global)#", "vdn": "(config-register-dn)#",
                  "vpool": "(config-register-pool)#", "ospf": "(config-router)#",
                  "bgp": "(config-router)#", "ospf6": "(config-rtr)#",
                  "bgp4": "(config-router-af)#", "bgp6": "(config-router-af)#", "routemap": "(config-route-map)#", "track": "(config-track)#",
                  **wireless.PROMPTS, **wan.PROMPTS, **vpn.PROMPTS, **access.PROMPTS, **keeping.PROMPTS}[self.mode]
        return self.device.hostname + suffix

    def _logged(self, event: "Event") -> None:
        if event.device != self.device.name or not self.monitoring:
            return
        stamp = show.stamp(self.device, event.time)
        self._log += [f"{stamp}: {line}" for line in messages.console(event, self.device, self.debugging)]
        del self._log[:-200]

    def debug(self, what: str, on: bool) -> str:
        """Extra console messages. An empty name means all of them."""
        if on:
            self.debugging.add(what)
        else:
            self.debugging -= {what} if what else set(self.debugging)
        name = {"ospf": "OSPF adjacency", "icmp": "ICMP packet"}.get(what, "All possible")
        return f"{name} debugging is {'on' if on else 'off'}" if what else "All possible debugging has been turned off"

    # --- running lines -----------------------------------------------------
    def _execute(self, line: str) -> str:
        """Console log messages that arrived since the last one come first."""
        prompt = self.prompt
        self.history.append(self._typed)
        try:
            out = self._run(line)
        except SpectreError as exc:
            out = self._error(line, exc, prompt)
        log, self._log = self._log, []
        return "\n".join(p for p in ("\n".join(log), out) if p)

    def _error(self, line: str, error: SpectreError, prompt: str) -> str:
        return error_text(line, error, prompt)

    def configure(self, commands: str, saved: bool = False) -> None:
        """Run configuration lines, raising on the first one that fails.

        With ``saved`` a line that conflicts with another is left out, as at a real power-up: a
        shared address, say, whose interface moved to another network after it was given.
        """
        self.mode, self._question, self._starting = "config", None, saved
        for number, line in enumerate(commands.splitlines(), 1):
            text = line.strip()
            if self._question:  # inside a banner
                self._reply(line)
                continue
            if not text or text.startswith("!") or text.startswith("version ") or text == "end":
                continue
            try:
                out = self._run(text)
            except InvalidInputError as exc:
                raise InvalidInputError(f"Line {number}: invalid input in {text!r}", **exc.details) from exc
            except TerminalError as exc:
                why = exc.message if type(exc) is TerminalError else type(exc).__doc__
                raise type(exc)(f"Line {number}: {text!r}: {why}") from exc
            except ConfigurationError as exc:
                if not saved or text.startswith("interface "):
                    raise
                warnings.warn(f"{self.device.name}: left out {text!r}: {exc.message}", stacklevel=3)
                continue
            if out.startswith("%") and not any(word in out for word in ("Warning", "Creating", "Login disabled", "NORTRID")):
                raise TerminalError(f"Line {number}: {text!r}: {out.lstrip('% ')}")
        self.mode, self._starting = "exec", False

    _starting = False  # reading the saved configuration

    def _run(self, line: str) -> str:
        if not self.device.powered and not self._starting:
            raise TerminalError("The device is switched off")
        if line.rstrip().endswith("?"):
            return self._help(line.rstrip()[:-1])
        if not line.strip() or line.strip().startswith("!"):
            return ""
        line, wish = everyday.parts(line)
        if wish:
            return everyday.filtered(self._run(line), wish)
        if self.mode not in ("user", "exec"):
            word, _, rest = line.strip().partition(" ")
            if word.lower() == "do" and rest:
                saved, self.mode = self.mode, "exec"
                try:
                    return self._run(rest)
                finally:
                    self.mode = saved
        self._line = line
        table = self._tables[self.mode]
        try:
            command, args = match(table, line)
        except (InvalidInputError, AmbiguousCommandError, IncompleteCommandError) as first:
            if self.mode in ("user", "exec", "config"):
                raise
            # IOS lets you type global commands from inside a submode
            try:
                command, args = match(self._tables["config"], line)
            except (InvalidInputError, AmbiguousCommandError, IncompleteCommandError) as second:
                if not isinstance(first, InvalidInputError) or not isinstance(second, InvalidInputError):
                    raise (first if not isinstance(first, InvalidInputError) else second) from None
                deeper = first.details["position"] >= second.details["position"]
                raise (first if deeper else second) from None
            if command.pattern not in ("exit", "end"):
                self.mode = "config"
        return command.handler(*args) or ""

    def _help(self, line: str) -> str:
        shown, wish = everyday.parts(line + " ")
        if wish:
            words = [w for w in everyday.FILTERS if w.startswith(wish.strip("? "))]
            return "\n".join(f"  {w}" for w in words) if " " not in wish and words else "  LINE  Regular Expression"
        tables = [self._tables[self.mode]]
        if self.mode not in ("user", "exec", "config"):
            tables.append(self._tables["config"])
        for commands in tables:
            words = complete(commands, line.lstrip())
            if words:
                return "\n".join(f"  {word}" for word, _ in words)
        return "% Unrecognized command"

    # --- the command tables ------------------------------------------------
    def _every_command(self) -> dict[str, list[Command]]:
        """The tables below, with those from the other files added."""
        tables = self._commands()
        for more in (
            ports.commands(self, parse_vlans),
            dot1x.commands(self),
            voice.commands(self),
            ipv6.commands(self), dhcp6.commands(self),
            routing.commands(self),
            wireless.commands(self),
            monitoring.commands(self),
            wan.commands(self),
            vpn.commands(self),
            access.commands(self),
            everyday.commands(self), keeping.commands(self),
        ):
            for mode, table in more.items():
                tables[mode] = [*tables.get(mode, []), *table]
        return tables

    def _commands(self) -> dict[str, list[Command]]:
        d, on_if = self.device, self._each

        def shown(function: Callable[..., str]) -> Callable[..., str]:
            return lambda *args: function(d, *args)

        both = [
            Command("ping <word>", self._ping), Command("ping <word> repeat <count>", lambda t, n: self._ping(t, n)),
            Command("ping <word> size <size>", lambda t, s: self._ping(t, 5, s)),
            Command("ping <word> source <iface>", lambda t, i: self._ping(t, source=self._own_address(i))),
            Command("ping <word> source <ip>", lambda t, ip: self._ping(t, source=ip)),
            Command("traceroute <word>", self._traceroute),
            Command("exit", self._logout), Command("logout", self._logout), Command("enable", self._enable),
            Command("enable <privilege>", self._enable),
            Command("show version", shown(show.version)), Command("show clock", shown(show.clock)),
            Command("show history", lambda: "\n".join(f"  {line}" for line in self.history[-20:])),
            Command("show arp", shown(show.arp)), Command("show ip arp", shown(show.arp)),
            Command("show ip interface brief", shown(show.ip_interface_brief)),
            Command("show ip interface", shown(show.ip_interface)),
            Command("show ip interface <iface>", shown(show.ip_interface)),
            Command("show interfaces", shown(show.interfaces)),
            Command("show interfaces <iface>", shown(show.interfaces)),
            Command("show interfaces status", shown(show.interfaces_status), SWITCHES),
            Command("show interfaces trunk", shown(show.interfaces_trunk), SWITCHES),
            Command("show cdp", lambda: show.discovery(d, "CDP")),
            Command("show cdp neighbors", shown(show.cdp_neighbors)),
            Command("show cdp neighbors detail", lambda: show.neighbor_detail(d, "CDP")),
            Command("show cdp entry <word>", lambda name: show.neighbor_detail(d, "CDP", name)),
            Command("show lldp", lambda: show.discovery(d, "LLDP")),
            Command("show lldp neighbors", shown(show.lldp_neighbors)),
            Command("show lldp neighbors detail", lambda: show.neighbor_detail(d, "LLDP")),
            Command("show ip route", shown(show_routing.ip_route)), Command("show hosts", shown(show.hosts)),
            Command("clear host *", lambda: d.dns_server.recursor.flush() if d.dns_server else d.resolver.cache.clear()),
            Command("show access-lists", shown(show.access_lists), ROUTED),
            Command("show access-lists <word>", shown(show.access_lists), ROUTED),
            Command("show ip access-lists", shown(show.access_lists), ROUTED),
            Command("show ip access-lists <word>", shown(show.access_lists), ROUTED),
            Command("show ip nat translations", shown(show.nat_translations), "router"),
            Command("show ip nat statistics", shown(show.nat_statistics), "router"),
            Command("show ip dhcp binding", shown(show.dhcp_binding), ROUTED),
            Command("show ip dhcp pool", shown(show.dhcp_pool), ROUTED),
            Command("show vlan", shown(show.vlan), SWITCHES), Command("show vlan brief", shown(show.vlan), SWITCHES),
            Command("show mac address-table", shown(show.mac_table), SWITCHES),
            Command("show interfaces port-channel <group>", lambda n: show.interfaces(d, f"Port-channel{n}"), SWITCHES),
            Command("show etherchannel summary", shown(show.etherchannel_summary), SWITCHES),
            Command("show etherchannel load-balance", shown(show.load_balance), SWITCHES),
            Command("show lacp neighbor", shown(show.lacp_neighbor), SWITCHES),
            Command("show lacp sys-id", lambda: f"{d.bridge.channels.system_priority}, {d.base_mac.cisco}", SWITCHES),
            Command("show port-security", shown(show.port_security), SWITCHES),
            Command("show port-security address", shown(show.port_security_address), SWITCHES),
            Command("show port-security interface <iface>", shown(show.port_security_interface), SWITCHES),
            Command("show spanning-tree summary", shown(show.spanning_tree_summary), SWITCHES),
            Command("show spanning-tree", shown(show.spanning_tree), SWITCHES),
            Command("show spanning-tree vlan <vlan>", shown(show.spanning_tree), SWITCHES),
        ]
        privileged = [
            *both, Command("disable", self._disable),
            Command("configure terminal", self._configure), Command("configure", self._configure),
            Command("show running-config", lambda: "Building configuration...\n\n" + d.running_config),
            Command("show startup-config", lambda: keeping.startup(d)),
            Command("copy running-config startup-config", self._save), Command("write", self._save),
            Command("write memory", self._save),
            Command("clear arp-cache", lambda: d.stack.arp_table.clear()),
            Command("clear access-list counters", self._clear_hits, ROUTED),
            Command("clear access-list counters <word>", self._clear_hits, ROUTED),
            Command("clear ip nat translation *", lambda: d.stack.gate.nat.clear(), "router"),
            Command("clear ip nat statistics", lambda: d.stack.gate.nat.counters.clear(), "router"),
            Command("clear cdp table", lambda: d.discovery.clear("CDP")),
            Command("clear lldp table", lambda: d.discovery.clear("LLDP")),
            Command("clear mac address-table", lambda: d.bridge.flush(), SWITCHES),
            Command("clear mac address-table dynamic", lambda: d.bridge.flush(), SWITCHES),
            *(Command(f"clear port-security {word}", lambda kinds=kinds: self._clear_secure(*kinds), SWITCHES)
              for word, kinds in (("all", ("dynamic", "sticky", "configured")), ("dynamic", ("dynamic",)),
                                  ("sticky", ("sticky",)), ("configured", ("configured",)))),
        ]
        config = [
            Command("end", lambda: self._go("exec")),
            Command("exit", lambda: self._go("exec")),
            Command("hostname <word>", self._hostname),
            *(
                command
                for name in ("CDP", "LLDP")
                for command in (
                    Command(f"{name.lower()} run", lambda name=name: d.discovery.set_running(name, True)),
                    Command(f"no {name.lower()} run", lambda name=name: d.discovery.set_running(name, False)),
                    Command(f"{name.lower()} timer <seconds>", lambda n, name=name: d.discovery.set_timer(name, n)),
                    Command(
                        f"{name.lower()} holdtime <holdtime>",
                        lambda n, name=name: d.discovery.hold.__setitem__(name, n),
                    ),
                )
            ),
            Command("interface <iface>", self._interface),
            Command("interface vlan <vlan>", lambda n: self._interface(f"Vlan{n}"), SWITCHES),
            Command("interface loopback <loop>", lambda n: self._interface(f"Loopback{n}")),
            Command("interface range <line>", self._range),
            Command("no interface <iface>", lambda n: d.remove_interface(n)),
            Command("no interface vlan <vlan>", lambda n: d.remove_interface(f"Vlan{n}"), SWITCHES),
            Command("no interface loopback <loop>", lambda n: d.remove_interface(f"Loopback{n}")),
            Command("ip route <ip> <mask> <ip>", self._route, ROUTED),
            Command("ip route <ip> <mask> <ip> <distance>", self._route, ROUTED),
            Command("ip route <ip> <mask> <iface>", self._route_out, ROUTED),
            Command("ip route <ip> <mask> <iface> <ip>", self._route_out, ROUTED),
            Command(
                "ip route <ip> <mask> <iface> <distance>",
                lambda n, m, i, dist: self._route_out(n, m, i, None, dist),
                ROUTED,
            ),
            Command("ip route <ip> <mask> <iface> <ip> <distance>", self._route_out, ROUTED),
            Command("no ip route <ip> <mask>", self._no_route, ROUTED),
            Command("no ip route <ip> <mask> <ip>", self._no_route, ROUTED),
            Command("ip routing", lambda: self._routing(True), ROUTED),
            Command("no ip routing", lambda: self._routing(False), ROUTED),
            Command("ip default-gateway <ip>", lambda ip: d.set_gateway(str(ip))),
            Command("no ip default-gateway", lambda: d.set_gateway(None)),
            Command("ip domain-name <word>", lambda w: setattr(d.resolver, "domain", w.lower())),
            Command("no ip domain-name", lambda: setattr(d.resolver, "domain", "")),
            Command("ip name-server <line>", lambda text: d.set_dns(*text.split())),
            Command("no ip name-server", lambda: d.set_dns()),
            Command("ip dns server", lambda: d.answer_names(True), ROUTED), Command("no ip dns server", lambda: d.answer_names(False), ROUTED),
            Command("ip host <word> <ip>", lambda name, ip: d.resolver.add_host(name, str(ip))),
            Command("no ip host <word>", lambda name: d.resolver.hosts.pop(name.lower(), None) and None),
            Command("no ip host <word> <ip>", lambda name, ip: d.resolver.hosts.pop(name.lower(), None) and None),
            Command("ip dhcp pool <word>", self._dhcp_pool, ROUTED),
            Command("no ip dhcp pool <word>", self._no_dhcp_pool, ROUTED),
            Command("ip dhcp relay information trust-all", lambda: self._trust_agents(True), ROUTED),
            Command("no ip dhcp relay information trust-all", lambda: self._trust_agents(False), ROUTED),
            Command("ip dhcp excluded-address <ip>", self._exclude, ROUTED),
            Command("ip dhcp excluded-address <ip> <ip>", self._exclude, ROUTED),
            *self._access_list_commands(),
            *self._nat_commands(),
            Command("vlan <vlan>", self._vlan, SWITCHES),
            Command("no vlan <vlan>", lambda v: d.bridge.remove_vlan(v), SWITCHES),
            Command("interface port-channel <group>", lambda n: self._interface(f"Port-channel{n}"), SWITCHES),
            Command("no interface port-channel <group>", lambda n: d.remove_interface(f"Port-channel{n}"), SWITCHES),
            *(
                Command(
                    f"port-channel load-balance {how}", lambda how=how: d.bridge.channels.set_balance(how), SWITCHES
                )
                for how in BALANCE
            ),
            Command("no port-channel load-balance", lambda: d.bridge.channels.set_balance("src-mac"), SWITCHES),
            Command("lacp system-priority <lacpprio>", lambda n: d.bridge.channels.set_system_priority(n), SWITCHES),
            Command("no lacp system-priority", lambda: d.bridge.channels.set_system_priority(32768), SWITCHES),
            Command("spanning-tree mode pvst", lambda: d.bridge.stp.set_mode("pvst"), SWITCHES),
            Command("spanning-tree mode rapid-pvst", lambda: d.bridge.stp.set_mode("rapid-pvst"), SWITCHES),
            Command("no spanning-tree mode", lambda: d.bridge.stp.set_mode("pvst"), SWITCHES),
            Command("spanning-tree vlan <vlan>", lambda v: d.bridge.stp.set_enabled(v, True), SWITCHES),
            Command("no spanning-tree vlan <vlan>", lambda v: d.bridge.stp.set_enabled(v, False), SWITCHES),
            Command(
                "spanning-tree vlan <vlan> priority <priority>", lambda v, p: d.bridge.stp.set_priority(v, p), SWITCHES
            ),
            Command("spanning-tree vlan <vlan> root primary", lambda v: self._stp_root(v, 24576), SWITCHES),
            Command("spanning-tree vlan <vlan> root secondary", lambda v: self._stp_root(v, 28672), SWITCHES),
        ]
        basic = [
            Command("exit", lambda: self._go("config")), Command("end", lambda: self._go("exec")),
            Command("description <line>", lambda text: on_if(lambda i: setattr(i, "description", text))),
            Command("no description", lambda: on_if(lambda i: setattr(i, "description", ""))),
            Command("shutdown", lambda: on_if(lambda i: i.set_admin(False))),
            Command("no shutdown", lambda: on_if(lambda i: i.set_admin(True))),
            Command("ip address <ip> <mask>", self._address),
            Command("ip address <ip> <mask> secondary", lambda ip, m: self._address(ip, m, True)),
            Command("no ip address <ip> <mask>", self._no_address),
            Command("no ip address <ip> <mask> secondary", self._no_address),
            Command("ip address dhcp", lambda: on_if(lambda i: d.set_ip(self._routed(i).name, "dhcp"))),
            Command("no ip address", lambda: on_if(lambda i: d.set_ip(i.name, None))),
            *(Command(f"{no}{words}", lambda on=not no, name=name: self._each_cable(lambda p: setattr(p, name, on)))
              for words, name in (("cdp enable", "cdp"), ("lldp transmit", "lldp_transmit"),
                                  ("lldp receive", "lldp_receive")) for no in ("", "no ")),
            *([Command(f"speed {n}", lambda n=n: self._each_cable(lambda p: d.set_speed(p.name, n))) for n in (10, 100, 1000)]
              + [Command(words, lambda: self._each_cable(lambda p: d.set_speed(p.name, None)))
                 for words in ("speed auto", "no speed")]
              + [Command(words, lambda: self._each_cable(lambda p: None))
                 for words in ("duplex auto", "duplex full", "no duplex")] if d.os == "ios" else []),
            Command("ip mtu <mtu>", lambda n: on_if(lambda i: setattr(i, "mtu", n))),
            *(Command(f"{no}ip access-group <word> {way}",
                      lambda name, on=not no, way=way: self._access_group(name if on else "", way), ROUTED)
              for way in ("in", "out") for no in ("", "no ")),
            *(Command(f"{no}ip nat {side}", lambda on=not no, side=side: self._nat_side(side, on), "router")
              for side in ("inside", "outside") for no in ("", "no ")),
        ]
        switchport = [
            Command(p, h, SWITCHES)
            for p, h in (
                ("switchport", lambda: self._switchport(True)),
                ("no switchport", lambda: self._switchport(False)),
                ("switchport mode access", lambda: self._mode("access")),
                ("switchport mode trunk", lambda: self._mode("trunk")),
                ("no switchport mode", lambda: self._mode("access")),
                ("switchport access vlan <vlan>", self._access_vlan),
                ("no switchport access vlan", lambda: self._access_vlan(1)),
                ("switchport trunk encapsulation dot1q", lambda: None),
                ("switchport trunk native vlan <vlan>", lambda v: self._port_set("native_vlan", v)),
                ("no switchport trunk native vlan", lambda: self._port_set("native_vlan", 1)),
                ("switchport trunk allowed vlan <word>", self._allowed),
                ("switchport trunk allowed vlan add <word>", lambda t: self._allowed(t, "add")),
                ("switchport trunk allowed vlan remove <word>", lambda t: self._allowed(t, "remove")),
                ("no switchport trunk allowed vlan", lambda: self._port_set("allowed_vlans", None)),
                ("spanning-tree portfast", lambda: self._portfast(True)),
                ("spanning-tree portfast trunk", lambda: self._portfast(True, trunk=True)),
                ("no spanning-tree portfast", lambda: self._portfast(False)),
                ("spanning-tree bpduguard enable", lambda: self._port_set("bpduguard", True)),
                ("no spanning-tree bpduguard", lambda: self._port_set("bpduguard", False)),
                ("spanning-tree cost <cost>", lambda n: self._stp_port("stp_cost", n)),
                ("no spanning-tree cost", lambda: self._stp_port("stp_cost", None)),
                ("spanning-tree port-priority <portprio>", self._port_priority),
                *(
                    (f"channel-group <group> mode {mode}", lambda n, mode=mode: self._channel_group(n, mode))
                    for mode in ("active", "passive", "on")
                ),
                ("no channel-group", lambda: self._each_cable(d.bridge.channels.leave)),
                (
                    "lacp port-priority <lacpprio>",
                    lambda n: self._each_cable(lambda p: d.bridge.channels.set_port_priority(p, n)),
                ),
                (
                    "no lacp port-priority",
                    lambda: self._each_cable(lambda p: d.bridge.channels.set_port_priority(p, 32768)),
                ),
                ("switchport port-security", lambda: self._secure(lambda s: s.set_enabled(True))),
                ("no switchport port-security", lambda: self._secure(lambda s: s.set_enabled(False))),
                ("switchport port-security maximum <securemax>", lambda n: self._secure(lambda s: s.set_maximum(n))),
                ("no switchport port-security maximum", lambda: self._secure(lambda s: s.set_maximum(1))),
                *(
                    (
                        f"switchport port-security violation {mode}",
                        lambda mode=mode: self._secure(lambda s: s.set_violation(mode)),
                    )
                    for mode in VIOLATIONS
                ),
                ("no switchport port-security violation", lambda: self._secure(lambda s: s.set_violation("shutdown"))),
                ("switchport port-security mac-address <mac>", lambda m: self._secure(lambda s: s.allow(m))),
                ("no switchport port-security mac-address <mac>", lambda m: self._secure(lambda s: s.forget(m))),
                ("switchport port-security mac-address sticky", lambda: self._secure(lambda s: s.set_sticky(True))),
                ("no switchport port-security mac-address sticky", lambda: self._secure(lambda s: s.set_sticky(False))),
                *(
                    (
                        f"switchport port-security mac-address {sticky}<mac>{end}",
                        lambda m, kind=sticky.strip() or "configured", on=bool(end): self._secure(
                            lambda s: s.allow(m, kind, on)
                        ),
                    )
                    for sticky, end in (("sticky ", ""), ("sticky ", " vlan voice"), ("", " vlan voice"))
                ),
                ("no switchport port-security mac-address sticky <mac>", lambda m: self._secure(lambda s: s.forget(m))),
                (
                    "switchport port-security aging time <aging>",
                    lambda n: self._secure(lambda s: setattr(s, "aging_minutes", n)),
                ),
                (
                    "no switchport port-security aging time",
                    lambda: self._secure(lambda s: setattr(s, "aging_minutes", 0)),
                ),
                *(
                    (
                        f"switchport port-security aging type {kind}",
                        lambda kind=kind: self._secure(lambda s: setattr(s, "aging_type", kind)),
                    )
                    for kind in ("absolute", "inactivity")
                ),
            )
        ]
        return {
            "user": both, "exec": privileged, "config": config,
            "if": basic + switchport, "range": basic + switchport,
            "subif": [*basic, Command("encapsulation dot1q <vlan>", self._encapsulation)],
            "stdacl": self._rule_commands(False), "extacl": self._rule_commands(True),
            "vlan": [
                Command("exit", lambda: self._go("config")), Command("end", lambda: self._go("exec")),
                Command("name <word>", lambda name: d.bridge.add_vlan(self.vlan, name) and None),
                Command("no name", lambda: d.bridge.add_vlan(self.vlan, f"VLAN{self.vlan:04d}") and None),
                Command("shutdown", lambda: self._vlan_state(True)),
                Command("no shutdown", lambda: self._vlan_state(False))],
            "dhcp": [
                Command("exit", lambda: self._go("config")), Command("end", lambda: self._go("exec")),
                Command("network <ip> <mask>", self._dhcp_network),
                Command("default-router <ip>", lambda ip: setattr(self.pool, "router", ip)),
                Command("dns-server <line>", self._dhcp_dns),
                Command("domain-name <word>", lambda w: setattr(self.pool, "domain", w)),
                Command("lease <days>", self._lease), Command("lease <days> <hours>", self._lease),
                Command("lease <days> <hours> <minutes>", self._lease)],
        }

    def _access_list_commands(self) -> list[Command]:
        def numbered(text: str) -> list[str]:
            return [w for w in ("remark",) if w.startswith(text)] + expected(text)

        out = [Command("access-list <aclnumber> remark <line>",
                       lambda n, text: self._open_list(n).remarks.append(text), ROUTED),
               Command("access-list <aclnumber> <line>",
                       lambda n, text: self._open_list(n).add(self._read_rule(text, bool(is_number(n)))),
                       ROUTED, numbered),
               Command("no access-list <aclnumber>", self._no_list, ROUTED)]
        for word, extended in (("standard", False), ("extended", True)):
            out += [Command(f"ip access-list {word} <word>", lambda n, e=extended: self._enter_list(n, e), ROUTED),
                    Command(f"no ip access-list {word} <word>", self._no_list, ROUTED)]
        return out

    def _rule_commands(self, extended: bool) -> list[Command]:
        out = [Command("exit", lambda: self._go("config")), Command("end", lambda: self._go("exec")),
               Command("remark <line>", lambda text: self.access_list.remarks.append(text)),
               Command("no <sequence>", lambda n: self.access_list.remove(n))]
        for word in ("permit", "deny"):
            def helper(text: str, word: str = word) -> list[str]:
                return expected(f"{word} {text}", extended)

            def read(text: str, word: str = word) -> Rule:
                return self._read_rule(text, extended, f"{word} ")
            out += [Command(f"{word} <line>", lambda text, read=read: self.access_list.add(read(text)), "", helper),
                    Command(f"<sequence> {word} <line>",
                            lambda n, text, read=read: self.access_list.add(read(text), n), "", helper),
                    Command(f"no {word} <line>", lambda text, read=read: self.access_list.remove(read(text)), "",
                            helper)]
        return out

    def _nat_commands(self) -> list[Command]:
        d, start = self.device, "ip nat inside source"
        if d.like != "router":
            return []
        nat = d.stack.gate.nat
        add, remove = nat.add_static, nat.remove_static
        out = [
            Command("ip nat pool <word> <ip> <ip> netmask <mask>",
                    lambda name, low, high, prefix: nat.add_pool(Pool(name, low, high, prefix))),
            Command("ip nat pool <word> <ip> <ip> prefix-length <prefix>",
                    lambda name, low, high, prefix: nat.add_pool(Pool(name, low, high, prefix))),
            Command("no ip nat pool <word>", nat.remove_pool),
            Command(f"{start} static <ip> <ip>", lambda a, b: add(Static(a, b))),
            Command(f"no {start} static <ip> <ip>", lambda a, b: remove(Static(a, b))),
            Command(f"no {start} list <word>", nat.remove_dynamic)]
        for word, proto in (("tcp", TCP), ("udp", UDP)):
            for no, change in (("", add), ("no ", remove)):
                def by_address(local: IPv4Address, port: int, shown: "IPv4Address | str", shown_port: int,
                               change: Any = change, proto: int = proto) -> None:
                    change(Static(local, shown, proto, port, shown_port))
                for end in ("", " extendable"):
                    out.append(Command(f"{no}{start} static {word} <ip> <port> <ip> <port>{end}", by_address))
                out.append(Command(f"{no}{start} static {word} <ip> <port> interface <iface> <port>", by_address))
        for end, overload in (("", False), (" overload", True)):
            out += [Command(f"{start} list <word> pool <word>{end}",
                            lambda acl, pool, o=overload: self._nat_pool(acl, pool, o)),
                    # IOS adds "overload" by itself when the address is an interface's
                    Command(f"{start} list <word> interface <iface>{end}",
                            lambda acl, name: nat.add_dynamic(
                                Dynamic(acl, interface=self._known(name), overload=True))),
                    Command(f"no {start} list <word> interface <iface>{end}",
                            lambda acl, _: nat.remove_dynamic(acl)),
                    Command(f"no {start} list <word> pool <word>{end}", lambda acl, _: nat.remove_dynamic(acl))]
        for name, default in TIMEOUTS.items():
            out += [Command(f"ip nat translation {name} <timeout>",
                            lambda n, name=name: nat.timeouts.__setitem__(name, n)),
                    Command(f"no ip nat translation {name}",
                            lambda name=name, default=default: nat.timeouts.__setitem__(name, default))]
        return out

    # --- exec commands -----------------------------------------------------
    def _go(self, mode: str) -> None:
        if self.mode not in ("user", "exec") and mode == "exec" and self.device.network:
            where = f"{self.line.name} ({self.source})" if self.line.remote else "console"
            self.device.emit("config.changed", by=self.user, where=where)
        self.mode = mode

    def _enable(self, level: int = 15) -> "str | None":
        if level < 15:
            self.privilege = level
            return self._go("user")
        logins = self.device.logins
        asks = logins.lists.get("enable default", []) if logins.aaa else []
        if self.privilege == 15 or asks == ["none"]:
            return self._inside()
        if not logins.guarded and not any(a.startswith("group") for a in asks):
            return "% No password set" if self.line.remote else self._inside()
        return self._ask_enable(3)

    def _inside(self) -> None:
        self.mode, self.privilege = "exec", 15

    def _disable(self) -> None:
        self.mode, self.privilege = "user", 1

    def _ask_enable(self, left: int) -> None:
        def answer(password: str) -> "str | None":
            good = self._opens(password)
            if good:
                return self._inside()
            if good is None:
                return "% Error in authentication."
            if left > 1:
                return self._ask_enable(left - 1)
            return "% Bad secrets" if self.device.logins.secret or self.device.logins.aaa else "% Bad passwords"
        self._ask("Password: ", answer, True)

    # --- signing in ----------------------------------------------------------
    def arrive(self, line: Any, source: str, how: str, user: "str | None" = None, answer: Any = None) -> str:
        self.monitoring = False  # until "terminal monitor"
        return super().arrive(line, source, how, user, answer)

    def _header(self) -> str:
        from ..aaa import ways
        found = ways(self.device, self.line)
        banner = self.device.logins.banners.get("login", "")
        if found == ["line"] and not self.line.password and self.line.remote:
            self._question, self.closed = None, True
            return "\nPassword required, but none set"
        return (f"{banner}\n" if banner else "") + "\nUser Access Verification\n"

    def _wrong(self, user: str) -> str:
        if self.device.logins.aaa:
            return "\n% Authentication failed\n"
        return "% Login invalid\n" if self.line.login == "local" else "" if self._question else "% Bad passwords\n"

    def _enter(self, privilege: int) -> str:
        self.privilege, self.mode = privilege, "exec" if privilege == 15 else "user"
        banner = self.device.logins.banners.get("exec", "")
        return banner + "\n" if banner and (self.line.remote or self.user) else ""

    def _monitor(self, on: bool) -> None:
        self.monitoring = on

    def _far(self, line: str) -> str:
        if line.strip() in ("^^x", "\x1ex") and self.away and not self.away.closed:  # Ctrl+Shift+6, then x
            self.parked.append(self.away)
            self.away = None
            return ""
        return super()._far(line)

    def _parting(self, session: Any) -> str:
        return self._goodbye

    def _logout(self) -> None:
        self.mode, self.privilege = "user", 1
        self._leave()

    def _configure(self) -> str:
        self.mode = "config"
        return "Enter configuration commands, one per line.  End with CNTL/Z."

    def _save(self) -> str:
        keeping.keep(self.device)
        return "Building configuration...\n[OK]"

    def _own_address(self, name: str) -> IPv4Address:
        iface = self.device.interface(name)
        if not iface.ip:
            raise TerminalError("Invalid source interface - Interface has no IP address")
        return iface.ip

    def _target(self, name: str, version: int | None = None) -> Any:
        try:
            return self.device.resolve(name, version)
        except DnsError:
            raise TerminalError("Unrecognized host or address, or protocol not running.") from None

    def _ping(self, name: str, count: int = 5, size: int = 100, *, version: int | None = None,
              source: IPv4Address | None = None) -> str:
        ip, device = self._target(name, version), self.device
        if source and not device.stack.is_local(source):
            raise TerminalError("Invalid source address- IP address not on any of our up interfaces")
        shown = ipv6.upper(ip) if ip.version == 6 else ip
        head = ("Type escape sequence to abort.\n"
                f"Sending {count}, {size}-byte ICMP Echos to {shown}, timeout is 2 seconds:\n"
                + (f"Packet sent with a source address of {source}\n" if source else ""))
        ping = Ping(device, ip, count=count, size=max(0, size - (48 if ip.version == 6 else 28)), timeout=2,
                    interval=None, src=source)
        device.clock.run(until=lambda: ping.done)
        marks = {"ok": "!", "timeout": ".", "unreachable": "U", "ttl_expired": "&", "too_big": "M", "no_route": "."}
        line = "".join(marks[r.status] for r in ping.result.replies)
        result = ping.result
        tail = f"Success rate is {100 * result.received // result.sent} percent ({result.received}/{result.sent})"
        if result.rtts:
            ms = [max(1, round(r * 1000)) for r in result.rtts]
            tail += f", round-trip min/avg/max = {min(ms)}/{round(sum(ms) / len(ms))}/{max(ms)} ms"
        return head + "\n".join(line[i:i + 70] for i in range(0, len(line), 70)) + "\n" + tail

    def _traceroute(self, name: str, *, version: int | None = None) -> str:
        ip = self._target(name, version)
        shown = ipv6.upper(ip) if ip.version == 6 else ip
        head = (
            f"Type escape sequence to abort.\nTracing the route to {shown}\nVRF info: (vrf in name/id, vrf out name/id)"
        )
        try:
            trace = Traceroute(self.device, ip, timeout=3)
        except NetworkError:
            return head + "\n  1  *  *  * "
        self.device.clock.run(until=lambda: trace.done)
        lines = [head]
        for hop in trace.result.hops:
            text, last = "", None
            for probe in hop.probes:
                if probe.source is None:
                    text += " * "
                    continue
                if probe.source != last:
                    text += f"{ipv6.upper(probe.source)} "
                    last = probe.source
                flag = "!A" if probe.flag == "!X" else probe.flag
                text += f"{flag} " if flag else f"{max(1, round((probe.rtt or 0) * 1000))} msec "
            lines.append(f"  {hop.ttl} {text}".rstrip())
        return "\n".join(lines)

    # --- global configuration ----------------------------------------------
    def _hostname(self, name: str) -> str | None:
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,62}", name):
            return "% Hostname contains one or more illegal characters."
        self.device.hostname = name
        return None

    def _interface(self, name: str) -> None:
        try:
            iface = self.device.create_interface(name)
        except UnknownInterfaceError:
            raise TerminalError("Invalid interface type and number") from None
        self.targets = [iface]
        self.mode = "subif" if isinstance(iface, SubInterface) else "if"

    def _range(self, text: str) -> None:
        targets = []
        for part in text.split(","):
            found = re.fullmatch(r"([a-z]+\s*(?:\d+/)*)(\d+)(?:\s*-\s*(\d+))?", part.strip(), re.IGNORECASE)
            if not found:
                raise TerminalError("Invalid interface range")
            low, high = int(found.group(2)), int(found.group(3) or found.group(2))
            if low > high or high - low > 250:
                raise TerminalError("Invalid interface range")
            for number in range(low, high + 1):
                name = full_name(f"{found.group(1)}{number}")
                if name not in self.device.interfaces:
                    raise TerminalError("Invalid interface type and number")
                targets.append(self.device.interfaces[name])
        self.targets, self.mode = targets, "range"

    def _route(self, network: IPv4Address, prefix: int, via: IPv4Address, distance: int = 1) -> None:
        self.device.stack.add_route(self._network(network, prefix), via, distance=distance)

    def _route_out(self, network: IPv4Address, prefix: int, name: str, via: IPv4Address | None = None,
                   distance: int = 1) -> None:
        iface = self.device.create_interface(name) if name == "Null0" else self.device.interface(name)
        self.device.stack.add_route(self._network(network, prefix), via, iface, distance)

    def _no_route(self, network: IPv4Address, prefix: int, via: IPv4Address | None = None) -> None:
        self.device.stack.remove_route(self._network(network, prefix), via, source="S")

    def _network(self, address: IPv4Address, prefix: int) -> IPv4Network:
        network = IPv4Network((address, prefix), strict=False)
        if network.network_address != address:
            raise TerminalError("Inconsistent address and mask")
        return network

    def _routing(self, on: bool) -> None:
        d = self.device
        d.stack.forwarding = on
        if not on:  # the routing protocols go with it
            if d.ospf:
                d.ospf.close()
            if d.bgp and not d.stack.v6.forwarding:
                d.bgp.close()
                d.bgp = None
            d.ospf = None

    def _server(self) -> Any:
        return self.device.dhcp_server or self.device.serve_dhcp()

    def _trust_agents(self, on: bool) -> None:
        self._server().trust_agents = on

    def _dhcp_pool(self, name: str) -> None:
        self.pool = self._server().pools.setdefault(name, DhcpPool(name))
        self.mode = "dhcp"

    def _no_dhcp_pool(self, name: str) -> str | None:
        server = self.device.dhcp_server
        if not server or server.pools.pop(name, None) is None:
            return f"% Pool {name} is not in the database."
        return None

    def _exclude(self, low: IPv4Address, high: IPv4Address | None = None) -> None:
        self._server().exclude(str(low), str(high) if high else None)

    def _dhcp_network(self, address: IPv4Address, prefix: int) -> None:
        self.pool.network = IPv4Network((address, prefix), strict=False)

    def _dhcp_dns(self, text: str) -> None:
        self.pool.dns = tuple(to_ip(t) for t in text.split())

    def _lease(self, days: int, hours: int = 0, minutes: int = 0) -> None:
        seconds = int(timedelta(days=days, hours=hours, minutes=minutes).total_seconds())
        if not seconds:
            raise TerminalError("The lease must be longer than zero")
        self.pool.lease = seconds

    def _vlan(self, vlan: int) -> None:
        self.device.bridge.add_vlan(vlan)
        self.vlan, self.mode = vlan, "vlan"

    def _vlan_state(self, down: bool) -> None:
        self.device.bridge.vlans[self.vlan].shutdown = down
        self.device.bridge.changed()

    def _stp_root(self, vlan: int, priority: int) -> None:
        self.device.bridge.stp.set_priority(vlan, priority)

    # --- access lists and NAT ----------------------------------------------
    def _read_rule(self, text: str, extended: bool, start: str = "", firewall: bool = False, six: bool = False) -> Rule:
        try:
            return parse_rule(start + text, extended, firewall, six)
        except InvalidInputError as exc:
            column = self._line.rstrip().rfind(text) + exc.details["column"] - len(start)
            raise InvalidInputError(self._line, column=column, position=99) from None

    def _open_list(self, name: str, extended: bool | None = None) -> AccessList:
        lists, numbered = self.device.access_lists, is_number(name)
        if extended is None:
            extended = bool(numbered)
        if name.isdigit() and numbered is not extended:
            raise TerminalError("Invalid access list name.")
        if name not in lists:
            lists[name] = AccessList(name, extended)
        elif lists[name].extended != extended:
            raise TerminalError("A named IP access list with this name already exists")
        return lists[name]

    def _enter_list(self, name: str, extended: bool) -> None:
        self.access_list = self._open_list(name, extended)
        self.mode = "extacl" if extended else "stdacl"

    def _no_list(self, name: str) -> None:
        self.device.access_lists.pop(name, None)

    def _clear_hits(self, name: str | None = None) -> None:
        for access_list in [*self.device.access_lists.values(), *self.device.access_lists6.values()]:
            if name in (None, access_list.name):
                for _, rule in access_list:
                    rule.hits = 0

    def _access_group(self, name: str, way: str) -> None:
        self._each(lambda i: setattr(self._routed(i), f"access_{way}", name))

    def _nat_side(self, side: str, on: bool) -> None:
        for iface in self.targets:
            if on:
                iface.nat = side
            elif iface.nat == side:
                iface.nat = ""
        self.device.stack.gate.nat.clear()

    def _known(self, name: str) -> str:
        return self.device.interface(name).name

    def _nat_pool(self, access_list: str, pool: str, overload: bool) -> None:
        nat = self.device.stack.gate.nat
        if pool not in nat.pools:
            raise TerminalError(f"Pool {pool} not found")
        nat.add_dynamic(Dynamic(access_list, pool=pool, overload=overload))

    # --- interface configuration -------------------------------------------
    def _each(self, action: Callable[[Interface], Any]) -> None:
        for iface in self.targets:
            action(iface)

    def _routed(self, iface: Interface) -> Interface:
        if isinstance(iface, Port) and iface.switched:
            raise InvalidInputError("ip address", column=0, position=1)
        return iface

    def _no_address(self, ip: IPv4Address, _: int) -> None:
        for iface in self.targets:
            if not iface.has_ip(ip):
                raise TerminalError("Invalid address")
            if iface.ip == ip and iface.secondary:
                raise TerminalError("Must delete secondary before deleting primary")
            self.device.remove_ip(iface.name, str(ip))

    def _address(self, ip: IPv4Address, prefix: int, more: bool = False) -> None:
        def assign(iface: Interface) -> None:
            self._routed(iface)
            if isinstance(iface, SubInterface) and iface.vlan is None:
                raise TerminalError("Configuring IP routing on a LAN subinterface is only allowed if that\n"
                                    "subinterface is already configured as part of an IEEE 802.10, IEEE 802.1Q,\n"
                                    "or ISL vLAN.")
            if more:
                if not iface.address:
                    raise TerminalError("Secondary address needs a primary one first")
                iface.secondary = [a for a in iface.secondary if a.ip != ip]
                self.device.add_ip(iface.name, f"{ip}/{prefix}")
            else:
                self.device.set_ip(iface.name, f"{ip}/{prefix}")
        self._each(assign)

    def _encapsulation(self, vlan: int) -> None:
        sub = self.targets[0]
        if any(isinstance(i, SubInterface) and i is not sub and i.parent is sub.parent and i.vlan == vlan
               for i in self.device.interfaces.values()):
            raise TerminalError(f"VLAN {vlan} is already in use on another subinterface")
        sub.vlan = vlan
        sub.refresh()

    def _switch_ports(self) -> list[Port]:
        for iface in self.targets:
            if not isinstance(iface, Port) or not iface.switched:
                raise TerminalError("Command rejected: not a switching port.")
        return self.targets

    def _switchport(self, on: bool) -> None:
        if self.device.kind != "layer3switch":
            if not on:
                raise InterfaceError("Command rejected: this switch has no routed ports.")
            return
        self._each(lambda i: self.device.set_switched(i.name, on))

    def _port_set(self, name: str, value: Any) -> None:
        for port in self._switch_ports():
            self.device.bridge.set_port(port, **{name: value})

    def _cables(self) -> list[Port]:
        for iface in self.targets:
            if not isinstance(iface, Port) or not iface.physical:
                raise TerminalError("Command rejected: this needs a physical port.")
        return self.targets

    def _each_cable(self, action: Callable[[Port], Any]) -> None:
        for port in self._cables():
            action(port)

    def _channel_group(self, number: int, mode: str) -> str | None:
        new = f"Port-channel{number}" not in self.device.interfaces
        for port in self._cables():
            self.device.bridge.channels.join(port, number, mode)
        return f"Creating a port-channel interface Port-channel {number}" if new else None

    def _secure(self, action: Callable[[PortSecurity], Any]) -> None:
        self._switch_ports()
        for port in self._cables():
            action(port.security)

    def _clear_secure(self, *kinds: str) -> None:
        for port in self.device.ports:
            port.security.clear(*kinds)

    def _mode(self, mode: str) -> None:
        self._port_set("mode", mode)

    def _access_vlan(self, vlan: int) -> str | None:
        note = None
        if vlan not in self.device.bridge.vlans:
            self.device.bridge.add_vlan(vlan)
            note = f"% Access VLAN does not exist. Creating vlan {vlan}"
        self._port_set("access_vlan", vlan)
        return note

    def _allowed(self, text: str, how: str = "set") -> None:
        everything = set(range(1, 4095))
        for port in self._switch_ports():
            now = everything if port.allowed_vlans is None else set(port.allowed_vlans)
            if how == "set" and text.lower() in ("all", "none"):
                now = everything if text.lower() == "all" else set()
            else:
                listed = parse_vlans(text)
                now = listed if how == "set" else now | listed if how == "add" else now - listed
            self.device.bridge.set_port(port, allowed_vlans=None if now == everything else frozenset(now))

    def _portfast(self, on: bool, trunk: bool = False) -> str | None:
        for port in self._switch_ports():
            self.device.portfast(port.name, on, trunk=trunk)
        return ("%Warning: portfast should only be enabled on ports connected to a single\n"
                " host. Connecting hubs, concentrators, switches, bridges, etc... to this\n"
                " interface  when portfast is enabled, can cause temporary bridging loops.\n"
                " Use with CAUTION") if on else None

    def _stp_port(self, name: str, value: Any) -> None:
        for port in self._switch_ports():
            setattr(port, name, value)
        for instance in self.device.bridge.stp.instances.values():
            instance.recompute()

    def _port_priority(self, value: int) -> None:
        if value % 16:
            raise TerminalError("Port Priority in increments of 16 is required")
        self._stp_port("stp_priority", value)
