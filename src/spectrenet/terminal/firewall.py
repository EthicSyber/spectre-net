"""The firewall's command line, in the style of a Cisco ASA."""
from __future__ import annotations

import re
import zlib
from ipaddress import IPv4Address, IPv4Network
from typing import TYPE_CHECKING, Any, Callable

from ..access_lists import port_text
from ..addresses import is_ip, to_ip
from ..errors import SpectreError, TerminalError
from ..firewall import TIMEOUTS, NetworkObject, Translate, connection_flags, duration
from ..flows import PROTOCOLS, SYN
from ..interfaces import Interface, Port, SubInterface
from ..packets import ICMP, TCP, UDP, Icmp, IPv4, TcpSegment, UdpDatagram
from . import access, monitoring, show, show_routing
from .base import table
from .cisco import CiscoTerminal, error_text
from .parser import Command
from .rules import expected

if TYPE_CHECKING:
    from ..firewall import Firewall


def _seconds(text: str) -> int:
    """"1:30:00" as seconds."""
    found = re.fullmatch(r"(\d{1,4}):([0-5]\d):([0-5]\d)", text)
    if not found:
        raise TerminalError("A time is written hours:minutes:seconds, such as 1:00:00")
    return int(found.group(1)) * 3600 + int(found.group(2)) * 60 + int(found.group(3))


class FirewallTerminal(CiscoTerminal):
    device: "Firewall"
    console_events = ()  # messages go to the log ("show logging") rather than the screen

    user_prompt, password_prompt = "Username: ", "Password: "

    def __init__(self, device: "Firewall") -> None:
        self.object: NetworkObject | None = None
        super().__init__(device)

    @property
    def _usual_prompt(self) -> str:
        suffix = {"user": ">", "exec": "#", "config": "(config)#", "if": "(config-if)#", "subif": "(config-subif)#",
                  "object": "(config-network-object)#", "policy": "(config-pmap)#",
                  "class": "(config-pmap-c)#"}[self.mode]
        return f"{self.device.hostname}{suffix} "

    def _error(self, line: str, error: SpectreError, prompt: str) -> str:
        text = error_text(line, error, prompt)
        return re.sub(r"(^|\n)% ", lambda m: f"{m.group(1)}ERROR: " + ("% " if "^" in text else ""), text, count=1)

    # --- who may use the firewall ------------------------------------------
    def _access(self) -> "tuple[list[Command], list[Command]]":
        d, logins = self.device, self.device.logins

        def may(how: str, on: bool, network: IPv4Address, prefix: int, zone: str) -> None:
            entry = (how, IPv4Network((network, prefix), strict=False), zone)
            self._zone(zone)
            if entry in d.managers:
                d.managers.remove(entry)
            if on:
                d.managers.append(entry)
            d.set_ways()

        def account(name: str, password: str, level: int = 2, scrambled: bool = False) -> None:
            logins.add(name, secret=password if scrambled else logins.salted(password), privilege=level)

        def console(way: str, on: bool) -> None:
            for name, line in logins.lines.items():
                if way == "serial" and name == "con0":
                    line.login = "local" if on else ""
                elif way == "enable":
                    (d.checked.add if on else d.checked.discard)(way)
                elif way in ("ssh", "telnet") and name.startswith("vty"):
                    (d.checked.add if on else d.checked.discard)(way)

        def key(bits: int = 2048) -> str:
            logins.make_key(bits)
            d.doors.sync()
            return "INFO: The name for the keys will be: <Default-RSA-Key>\nKeypair generation process begin. Please wait..."

        def enable(password: str, scrambled: bool = False) -> None:
            logins.secret = password if scrambled else logins.salted(password)

        config = [
            Command("enable password <word>", enable), Command("no enable password", lambda: setattr(logins, "secret", "")),
            Command("enable password <word> encrypted", lambda text: enable(text, True)),
            Command("username <word> password <word>", account),
            Command("username <word> password <word> privilege <privilege>", account),
            Command("username <word> password <word> encrypted privilege <privilege>",
                    lambda name, text, level: account(name, text, level, True)),
            Command("no username <word>", logins.remove),
            Command("crypto key generate rsa", key), Command("crypto key generate rsa modulus <number>", key),
            *(Command(f"{no}aaa authentication {way} console LOCAL".lower(), lambda way=way, on=not no: console(way, on))
              for way in ("ssh", "telnet", "serial", "enable") for no in ("", "no ")),
            *(Command(f"{no}{way} <netip> <netmask> <word>", lambda ip, mask, zone, way=way, on=not no: may(way, on, ip, mask, zone))
              for way in ("ssh", "telnet") for no in ("", "no ")),
            Command("telnet timeout <minutes>", lambda n: None), Command("ssh timeout <minutes>", lambda n: None),
            Command("ssh version <sshversion>", lambda n: None),
            Command("banner motd <line>", self._banner), Command("no banner motd", lambda: logins.banners.pop("motd", None) and None),
        ]
        return config, [Command("show ssh", lambda: "\n".join(f"{n.network_address} {n.netmask} {zone}" for how, n, zone in
                                                              d.managers if how == "ssh")),
                        Command("show ssh sessions", lambda: access.ssh_sessions(d)),
                        Command("show curpriv", lambda: f"Username : {self.user or 'enable_15'}\n"
                                                        f"Current privilege level : {self.privilege}")]

    def _banner(self, text: str) -> None:
        """Every line is a command of its own here."""
        banners = self.device.logins.banners
        banners["motd"] = "\n".join(p for p in (banners.get("motd", ""), text) if p)

    def _enable(self, level: int = 15) -> "str | None":
        logins = self.device.logins
        if not logins.guarded and not self.line.remote:
            return self._inside()

        own = "enable" in self.device.checked and self.user  # their own password again, and their own rights

        def answer(password: str, left: int = 3) -> "str | None":
            if own and logins.knows(own, password):
                self._inside()
                self.privilege = logins.level(own)
                return None
            if own:
                pass
            elif logins.opens(password) if logins.guarded else not password:
                return self._inside()
            if left > 1:
                self._ask("Password: ", lambda word: answer(word, left - 1), True)
                return "Invalid password"
            return "Access denied."
        self._ask("Password: ", answer, True)
        return None

    def _header(self) -> str:
        return ""

    def _wrong(self, user: str) -> str:
        return "Login incorrect"

    def _enter(self, privilege: int) -> str:
        super()._enter(1)  # everybody starts at the bottom, whatever they may do after "enable"
        return "Type help or '?' for a list of available commands."

    # --- the command tables ------------------------------------------------
    def _commands(self) -> dict[str, list[Command]]:
        d, connections = self.device, self.device.gate.connections

        def shown(function: Callable[..., str]) -> Callable[..., str]:
            return lambda *args: function(d, *args)

        access_config, access_exec = self._access()
        both = [
            Command("ping <word>", self._ping), Command("ping <word> repeat <count>", lambda t, n: self._ping(t, n)),
            Command("ping <word> size <size>", lambda t, s: self._ping(t, 5, s)),
            Command("traceroute <word>", self._traceroute),
            *(Command(word, self._logout) for word in ("exit", "logout", "quit")),
            Command("enable", self._enable),
            Command("show version", shown(show.version)), Command("show clock", shown(show.clock)),
            Command("show history", lambda: "\n".join(f"  {line}" for line in self.history[-20:])),
        ]
        privileged = [
            *both, Command("disable", self._disable), *access_exec,
            Command("configure terminal", self._configure),
            Command("show running-config", lambda: ": Saved\n:\n" + d.running_config),
            Command("show startup-config", lambda: d.startup_config or "No Configuration"),
            Command("copy running-config startup-config", self._save), Command("write memory", self._save),
            Command("show arp", shown(arp)), Command("show nameif", shown(nameif)),
            Command("show interface", shown(interface)), Command("show interface <iface>", shown(interface)),
            Command("show interface ip brief", shown(show.ip_interface_brief)),
            Command("show route", shown(show_routing.ip_route)),
            Command("show conn", shown(conn)), Command("show conn count", shown(conn_count)),
            Command("show xlate", shown(xlate)), Command("show nat", shown(nat)),
            Command("show access-list", shown(access_list)), Command("show access-list <word>", shown(access_list)),
            Command("show logging", shown(logging)), Command("clear logging buffer", lambda: (d.messages.clear(), d.journal.clear())[1]),
            Command("show dhcpd binding", shown(dhcp_binding)),
            Command("clear conn", lambda: self._clear(False)), Command("clear conn all", lambda: self._clear(False)),
            Command("clear xlate", lambda: self._clear(True)),
            Command("clear arp", lambda: d.stack.arp_table.clear()),
            Command("clear access-list <word> counters", self._clear_hits),
            Command("packet-tracer input <word> tcp <ip> <port> <ip> <port>",
                    lambda zone, *ends: self._trace(zone, TCP, *ends)),
            Command("packet-tracer input <word> udp <ip> <port> <ip> <port>",
                    lambda zone, *ends: self._trace(zone, UDP, *ends)),
            Command("packet-tracer input <word> icmp <ip> <icmpnumber> <icmpnumber> <ip>", self._trace_icmp),
        ]

        def rule_help(text: str) -> list[str]:
            words = [w for w in ("extended", "remark") if w.startswith(text)]
            return words or (expected(text.partition(" ")[2], firewall=True) if text.startswith("ext") else [])

        config = [
            *access_config,
            Command("end", lambda: self._go("exec")), Command("exit", lambda: self._go("exec")),
            Command("hostname <word>", self._hostname),
            Command("domain-name <word>", lambda name: setattr(d.resolver, "domain", name)),
            Command("no domain-name", lambda: setattr(d.resolver, "domain", "")),
            Command("interface <iface>", self._interface),
            Command("no interface <iface>", d.remove_interface),
            Command("access-list <word> remark <line>", lambda n, text: d.access_list(n).remarks.append(text)),
            Command("access-list <word> extended <line>", self._add_rule, "",
                    lambda text: expected(text, firewall=True)),
            Command("no access-list <word> extended <line>", self._remove_rule, "",
                    lambda text: expected(text, firewall=True)),
            Command("clear configure access-list <word>", self._remove_list),
            *(Command(f"{no}access-group <word> {way} interface <word>",
                      lambda name, zone, on=not no, way=way: self._group(name, zone, way, on))
              for way in ("in", "out") for no in ("", "no ")),
            Command("object network <word>", self._object), Command("no object network <word>", self._no_object),
            Command("route <word> <netip> <netmask> <ip>", self._zone_route),
            Command("route <word> <netip> <netmask> <ip> <distance>", self._zone_route),
            Command("no route <word> <netip> <netmask>", self._no_zone_route),
            Command("no route <word> <netip> <netmask> <ip>", self._no_zone_route),
            *(Command(f"{no}same-security-traffic permit {way}-interface",
                      lambda on=not no, way=way: setattr(d, f"same_security_{way}", on))
              for way in ("inter", "intra") for no in ("", "no ")),
            Command("policy-map global_policy", lambda: self._go("policy")),
            Command("fixup protocol icmp", self._fixup),
            Command("no fixup protocol icmp", lambda: setattr(d, "inspect_icmp", False)),
            *(Command(f"timeout {name} <word>",
                      lambda text, name=name: connections.timeouts.__setitem__(name, float(_seconds(text))))
              for name in TIMEOUTS),
            Command("dhcpd address <word> <word>", self._dhcp_range),
            Command("no dhcpd address <word> <word>", lambda _, zone: self._no_dhcp(zone, True)),
            Command("dhcpd dns <line>", lambda text: self._dhcp_option("dns", tuple(to_ip(t) for t in text.split()))),
            Command("dhcpd domain <word>", lambda word: self._dhcp_option("domain", word)),
            Command("dhcpd lease <timeout>", lambda n: self._dhcp_option("lease", n)),
            Command("dhcpd enable <word>", self._dhcp_enable),
            Command("no dhcpd enable <word>", self._no_dhcp),
        ]
        ends = [Command("exit", lambda: self._go("config")), Command("end", lambda: self._go("exec"))]
        basic = [
            *ends,
            Command("description <line>", lambda text: setattr(self.targets[0], "description", text)),
            Command("no description", lambda: setattr(self.targets[0], "description", "")),
            Command("shutdown", lambda: self.targets[0].set_admin(False)),
            Command("no shutdown", lambda: self.targets[0].set_admin(True)),
            Command("nameif <word>", self._nameif), Command("no nameif", lambda: d.name_zone(self.targets[0], "")),
            Command("security-level <level>", self._level),
            Command("ip address <ip> <mask>", self._address),
            Command("ip address dhcp", lambda: self._by_dhcp(False)),
            Command("ip address dhcp setroute", lambda: self._by_dhcp(True)),
            Command("no ip address", lambda: d.set_ip(self.targets[0].name, None)),
        ]
        translations = []
        for start, static in (("static", True), ("dynamic", False)):
            for end, mapped in (("<ip>", True), ("interface", False)):
                translations.append(Command(
                    f"nat <word> {start} {end}", lambda zones, ip=None, static=static: self._nat(zones, static, ip)))
                for word, proto in (("tcp", TCP), ("udp", UDP)) if static else ():
                    if mapped:
                        translations.append(Command(
                            f"nat <word> static <ip> service {word} <port> <port>",
                            lambda zones, ip, a, b, proto=proto: self._nat(zones, True, ip, proto, a, b)))
                    else:
                        translations.append(Command(
                            f"nat <word> static interface service {word} <port> <port>",
                            lambda zones, a, b, proto=proto: self._nat(zones, True, None, proto, a, b)))
        return {
            "user": both, "exec": privileged, "config": config, "if": basic,
            "subif": [*basic, Command("vlan <vlan>", self._encapsulation)],
            "object": [
                *ends, *translations,
                Command("host <ip>", lambda ip: self._object_network(IPv4Network((ip, 32)))),
                Command("subnet <netip> <netmask>",
                        lambda ip, prefix: self._object_network(self._network(ip, prefix))),
                Command("description <line>", lambda text: setattr(self.object, "description", text)),
                Command("no nat", lambda: self._no_nat())],
            "policy": [*ends, Command("class inspection_default", lambda: self._go("class"))],
            "class": [
                Command("exit", lambda: self._go("policy")), Command("end", lambda: self._go("exec")),
                Command("inspect icmp", lambda: setattr(d, "inspect_icmp", True)),
                Command("no inspect icmp", lambda: setattr(d, "inspect_icmp", False))],
        }

    # --- exec commands -----------------------------------------------------
    def _configure(self) -> None:
        self.mode = "config"

    def _clear(self, translated: bool) -> str:
        table_ = self.device.gate.connections
        chosen = [c for c in table_ if c.translated or not translated]
        for entry in chosen:
            table_.forget(entry, "cleared")
        return "" if translated else f"{len(chosen)} connection(s) deleted."

    def _trace_icmp(self, zone: str, src: IPv4Address, kind: int, code: int, dst: IPv4Address) -> str:
        return self._explain(zone, IPv4(src, dst, ICMP, Icmp(kind, code, 1).encode()))

    def _trace(self, zone: str, proto: int, src: IPv4Address, sport: int, dst: IPv4Address, dport: int) -> str:
        made = TcpSegment(sport, dport, 0, 0, SYN) if proto == TCP else UdpDatagram(sport, dport, b"")
        return self._explain(zone, IPv4(src, dst, proto, made.encode(src, dst)))

    def _explain(self, zone: str, packet: IPv4) -> str:
        """What would happen to a packet, without sending one."""
        iface = self._zone(zone)
        gate = self.device.gate
        found = gate.connections.find(packet)
        verdict = gate.judge(packet, iface)
        steps = [("FLOW-LOOKUP", True, "", f"Found flow with id {found[0].number}, using existing flow")] if found \
            else verdict.steps
        if not found and verdict.allowed:
            steps.append(("FLOW-CREATION", True, "", "" if verdict.for_itself else "New flow would be created"))
        out = []
        for number, (kind, passed, rule, note) in enumerate(steps, 1):
            out += [f"Phase: {number}", f"Type: {kind}", f"Result: {'ALLOW' if passed else 'DROP'}", "Config:",
                    *([rule] if rule else []), "Additional Information:", *([note] if note else []), ""]
        out += ["Result:", f"input-interface: {zone}", f"input-status: {'up' if iface.is_up else 'down'}"]
        if verdict.out:
            out += [f"output-interface: {verdict.out.zone}", f"output-status: {'up' if verdict.out.is_up else 'down'}"]
        allowed = bool(found) or verdict.allowed
        out.append(f"Action: {'allow' if allowed else 'drop'}")
        if not allowed:
            why = "(acl-drop) Flow is denied by configured rule" if verdict.code == "acl" \
                else f"({verdict.code}) {verdict.reason}"
            out.append(f"Drop-reason: {why}")
        return "\n".join(out)

    # --- configuration -----------------------------------------------------
    def _zone(self, name: str) -> Interface:
        if name not in self.device.zones:
            raise TerminalError(f"interface <{name}> does not exist")
        return self.device.zones[name]

    def _nameif(self, name: str) -> str | None:
        iface, new = self.targets[0], not self.targets[0].zone
        self.device.name_zone(iface, name)
        return f'INFO: Security level for "{name}" set to {iface.level} by default.' if new else None

    def _level(self, level: int) -> None:
        self.targets[0].level = level

    def _by_dhcp(self, route: bool) -> None:
        iface = self.targets[0]
        self.device.set_ip(iface.name, "dhcp")
        self.device.dhcp_clients[iface.name].default_route = route

    def _address(self, ip: IPv4Address, prefix: int) -> None:
        super()._address(ip, prefix)
        self.device.update_dhcp()

    def _firewall_rule(self, text: str) -> Any:
        rule = self._read_rule(text, True, firewall=True)
        for where in (rule.src, rule.dst):
            if where.object and where.object not in self.device.objects:
                raise TerminalError(f"specified object <{where.object}> does not exist")
        return rule

    def _add_rule(self, name: str, text: str) -> None:
        rule = self._firewall_rule(text)
        self.device.access_list(name).add(rule)

    def _remove_rule(self, name: str, text: str) -> None:
        lists = self.device.access_lists
        if name not in lists:
            raise TerminalError(f"access-list <{name}> does not exist")
        lists[name].remove(self._firewall_rule(text))
        if lists[name].empty:
            self._remove_list(name)

    def _remove_list(self, name: str) -> None:
        self.device.access_lists.pop(name, None)
        for iface in self.device.interfaces.values():  # an ASA removes the access-group with it
            iface.access_in = "" if iface.access_in == name else iface.access_in
            iface.access_out = "" if iface.access_out == name else iface.access_out

    def _group(self, name: str, zone: str, way: str, on: bool) -> None:
        if name not in self.device.access_lists:
            raise TerminalError(f"access-list <{name}> does not exist")
        setattr(self._zone(zone), f"access_{way}", name if on else "")

    def _object(self, name: str) -> None:
        self.object = self.device.objects.setdefault(name, NetworkObject(name))
        self.mode = "object"

    def _no_object(self, name: str) -> None:
        if name not in self.device.objects:
            raise TerminalError(f"object ({name}) does not exist")
        for entries in self.device.access_lists.values():
            if any(name in (rule.src.object, rule.dst.object) for _, rule in entries):
                raise TerminalError(f"unable to delete object ({name}). object is being used.")
        del self.device.objects[name]
        self.device.gate.connections.clear()

    def _object_network(self, network: IPv4Network) -> None:
        self.object.network = network
        self.device.gate.connections.clear()

    def _nat(self, zones: str, static: bool, mapped: IPv4Address | None = None, proto: int | None = None,
             real_port: int = 0, mapped_port: int = 0) -> None:
        found = re.fullmatch(r"\(([\w-]+),([\w-]+)\)", zones)
        if not found:
            raise TerminalError("The zones are written (real,mapped), such as (inside,outside)")
        for zone in found.groups():
            if zone != "any":
                self._zone(zone)
        if self.object.network is None:
            raise TerminalError("The object needs a host or subnet first")
        if mapped is None and found.group(2) == "any":
            raise TerminalError("\"interface\" needs a named zone to take the address from")
        if static and mapped is None and self.object.network.prefixlen != 32:
            raise TerminalError("A whole subnet cannot be published on one interface address")
        self.object.translate = Translate(found.group(1), found.group(2), static, mapped, proto, real_port, mapped_port)
        self.device.gate.connections.clear()

    def _no_nat(self) -> None:
        self.object.translate = None
        self.device.gate.connections.clear()

    def _zone_route(self, zone: str, network: IPv4Address, prefix: int, via: IPv4Address, distance: int = 1) -> None:
        iface = self._zone(zone)
        if not iface.address or via not in iface.address.network:
            raise TerminalError(f"Invalid next hop address {via}, it is not on the {zone} network")
        self.device.stack.add_route(self._network(network, prefix), via, iface, distance)

    def _no_zone_route(self, _: str, network: IPv4Address, prefix: int, via: IPv4Address | None = None) -> None:
        self._no_route(network, prefix, via)

    def _fixup(self) -> str:
        self.device.inspect_icmp = True
        return "INFO: converting 'fixup protocol icmp ' to MPF commands"

    def _dhcp_range(self, text: str, zone: str) -> None:
        iface, (low, _, high) = self._zone(zone), text.partition("-")
        if not is_ip(low) or not is_ip(high or low):
            raise TerminalError("The addresses are written first-last")
        first, last = to_ip(low), to_ip(high or low)
        if not iface.address or first not in iface.address.network or last not in iface.address.network:
            raise TerminalError(f"Address range subnet is not the same as {zone} interface subnet")
        if first > last or last > first + 255:
            raise TerminalError("The range must go upwards and hold at most 256 addresses")
        self.device.dhcp_ranges[zone] = first, last
        self.device.update_dhcp()

    def _dhcp_option(self, name: str, value: Any) -> None:
        self.device.dhcp_options[name] = value
        self.device.update_dhcp()

    def _dhcp_enable(self, zone: str) -> None:
        self._zone(zone)
        if zone not in self.device.dhcp_ranges:
            raise TerminalError(f"No address range is configured for {zone}")
        self.device.dhcp_enabled.add(zone)
        self.device.update_dhcp()

    def _no_dhcp(self, zone: str, range_too: bool = False) -> None:
        self.device.dhcp_enabled.discard(zone)
        if range_too:
            self.device.dhcp_ranges.pop(zone, None)
        self.device.update_dhcp()


# --- show commands ---------------------------------------------------------
def nameif(d: "Firewall") -> str:
    rows = [("Interface", "Name", "Security"),
            *((i.name, i.zone, i.level) for i in d.interfaces.values() if i.zone)]
    return table(rows, (25, 25, 8))


def interface(d: "Firewall", name: str | None = None) -> str:
    out = []
    for i in [d.interface(name)] if name else d.interfaces.values():
        state, protocol = show._status(i)
        out += [f'Interface {i.name} "{i.zone}", is {state}, line protocol is {protocol}',
                f"        MAC address {i.mac.cisco}, MTU {i.mtu}",
                f"        IP address {i.ip}, subnet mask {i.address.netmask}" if i.address
                else "        IP address unassigned"]
        if isinstance(i, Port):
            out += [f"        {i.counters['rx_packets']} packets input, {i.counters['rx_bytes']} bytes",
                    f"        {i.counters['tx_packets']} packets output, {i.counters['tx_bytes']} bytes"]
    return "\n".join(out)


def arp(d: "Firewall") -> str:
    now = d.clock.now
    return "\n".join(f"\t{i.zone or i.name} {ip} {e.mac.cisco} {int(now - e.updated)}"
                     for (i, ip), e in d.stack.arp_table.items() if now - e.updated <= d.arp_timeout)


def conn_count(d: "Firewall") -> str:
    table_ = d.gate.connections
    return f"{len(list(table_))} in use, {table_.peak} most used"


def conn(d: "Firewall") -> str:
    out, zones, now = [conn_count(d)], d.zones, d.clock.now
    for c in d.gate.connections:
        ends = [(c.goes_out, c.server_out), (c.came_in, c.client)]
        levels = [zones[z].level if z in zones else 0 for z, _ in ends]
        inbound = levels[1] < levels[0]
        if inbound:
            ends.reverse()
        sides = " ".join(f"{zone} {end[0]}:{end[1]}" for zone, end in ends)
        out.append(f"{PROTOCOLS.get(c.proto, str(c.proto)).upper()} {sides}, idle {duration(now - c.seen)}, "
                   f"bytes {c.bytes}, flags {connection_flags(c, inbound)}")
    return "\n".join(out)


def xlate(d: "Firewall") -> str:
    now, entries = d.clock.now, []
    for thing, how in d.gate._translations():
        if how.static:
            mapped = d.gate.mapped(thing, how, thing.network.network_address)
            ports = (f" {how.real_port}-{how.real_port}", f" {how.mapped_port}-{how.mapped_port}") if how.proto \
                else ("", "")
            size = "" if thing.network.prefixlen == 32 else f"/{thing.network.prefixlen}"
            entries.append(f"{PROTOCOLS[how.proto].upper() + ' PAT' if how.proto else 'NAT'} from "
                           f"{how.real_zone}:{thing.network.network_address}{size}{ports[0]} to "
                           f"{how.mapped_zone}:{mapped}{size}{ports[1]}\n    flags s{'r' if how.proto else ''} idle "
                           f"0:00:00 timeout 0:00:00")
    seen = set()
    for c in d.gate.connections:
        static = any(how.static and c.client[0] in thing.network and how.real_zone in ("any", c.came_in)
                     for thing, how in d.gate._translations())
        key = c.proto, c.client, c.client_out
        if c.client != c.client_out and not static and key not in seen:
            seen.add(key)
            entries.append(f"{PROTOCOLS.get(c.proto, str(c.proto)).upper()} PAT from {c.came_in}:{c.client[0]}/"
                           f"{c.client[1]} to {c.goes_out}:{c.client_out[0]}/{c.client_out[1]}\n    flags ri idle "
                           f"{duration(now - c.seen)} timeout 0:00:30")
    return "\n".join([f"{len(entries)} in use",
                      "Flags: i - dynamic, r - portmap, s - static", *entries])


def _nat_text(thing: NetworkObject) -> str:
    how = thing.translate
    service = ""
    if how.proto:
        service = f" service {PROTOCOLS[how.proto]} {port_text(how.real_port, how.proto, True)} " \
                  f"{port_text(how.mapped_port, how.proto, True)}"
    return f"nat ({how.real_zone},{how.mapped_zone}) {'static' if how.static else 'dynamic'} " \
           f"{how.mapped or 'interface'}{service}"


def nat(d: "Firewall") -> str:
    out = ["Auto NAT Policies (Section 2)"]
    for number, (thing, how) in enumerate(d.gate._translations(), 1):
        uses = [c for c in d.gate.connections if how.static and c.server_out[0] in thing.network
                or c.client[0] in thing.network and c.client != c.client_out]
        out += [f"{number} ({how.real_zone}) to ({how.mapped_zone}) source "
                f"{'static' if how.static else 'dynamic'} {thing.name} {how.mapped or 'interface'}",
                f"    connections now = {len(uses)}"]
    return "\n".join(out)


def access_list(d: "Firewall", name: str | None = None) -> str:
    out = []
    for entries in d.access_lists.values():
        if name not in (None, entries.name):
            continue
        out.append(f"access-list {entries.name}; {len(entries.rules)} elements")
        for number, (_, rule) in enumerate(entries, 1):
            text = f"access-list {entries.name} line {number} extended {rule.text(firewall=True)}"
            out.append(f"{text} (hitcnt={rule.hits}) 0x{zlib.crc32(text.encode()):08x}")
    return "\n".join(out)


def logging(d: "Firewall") -> str:
    return "\n".join(["Syslog logging: enabled", f"    Buffer logging: {len(d.messages)} messages logged",
                      *(f"{note.stamp.strip('*.').split('.')[0]}: {note.text}" for note in d.journal.notes)])


def dhcp_binding(d: "Firewall") -> str:
    rows = [("IP address", "Hardware address", "Lease expiration", "Type")]
    for b in d.dhcp_server.active() if d.dhcp_server else []:
        rows.append((b.ip, b.mac.cisco, f"{int(b.expires - d.clock.now)} seconds", "Automatic"))
    return table(rows, (18, 20, 20, 10))


# --- the running configuration ---------------------------------------------
def running_config(d: "Firewall") -> str:
    out = ["!", f"hostname {d.hostname}", *([f"domain-name {d.resolver.domain}"] if d.resolver.domain else []), "!"]
    for i in d.interfaces.values():
        out.append(f"interface {i.name}")
        if i.description:
            out.append(f" description {i.description}")
        if isinstance(i, SubInterface) and i.vlan:
            out.append(f" vlan {i.vlan}")
        if not i.admin_up:
            out.append(" shutdown")
        elif isinstance(i, Port):
            out.append(" no shutdown")
        out += [f" nameif {i.zone}", f" security-level {i.level}"] if i.zone else [" no nameif"]
        if i.name in d.dhcp_clients:
            out.append(" ip address dhcp" + " setroute" * d.dhcp_clients[i.name].default_route)
        else:
            out.append(f" ip address {i.ip} {i.address.netmask}" if i.address else " no ip address")
        out.append("!")
    out += [f"same-security-traffic permit {way}-interface" for way, on in (("inter", d.same_security_inter),
                                                                           ("intra", d.same_security_intra)) if on]
    for thing in d.objects.values():
        out.append(f"object network {thing.name}")
        if thing.network:
            out.append(f" host {thing.network.network_address}" if thing.network.prefixlen == 32 else
                       f" subnet {thing.network.network_address} {thing.network.netmask}")
        if thing.description:
            out.append(f" description {thing.description}")
    for entries in d.access_lists.values():
        for _, rule in entries:
            out += [f"access-list {entries.name} remark {text}" for text in rule.remarks]
            out.append(f"access-list {entries.name} extended {rule.text(firewall=True)}")
        out += [f"access-list {entries.name} remark {text}" for text in entries.remarks]
    for thing in d.objects.values():
        if thing.translate:
            out += ["!", f"object network {thing.name}", f" {_nat_text(thing)}"]
    out.append("!")
    for i in d.interfaces.values():
        out += [f"access-group {name} {way} interface {i.zone}"
                for name, way in ((i.access_in, "in"), (i.access_out, "out")) if name and i.zone]
    out += [f"route {r.interface.zone} {r.network.network_address} {r.network.netmask} {r.next_hop} {r.distance}"
            for r in d.stack.static_routes if r.source == "S" and r.interface]
    timeouts = d.gate.connections.timeouts
    out += [f"timeout {name} {duration(value)}" for name, value in timeouts.items() if value != TIMEOUTS[name]]
    if d.dhcp_options["dns"]:
        out.append("dhcpd dns " + " ".join(map(str, d.dhcp_options["dns"])))
    if d.dhcp_options["domain"]:
        out.append(f"dhcpd domain {d.dhcp_options['domain']}")
    if d.dhcp_options["lease"] != 3600:
        out.append(f"dhcpd lease {d.dhcp_options['lease']}")
    for zone, (low, high) in d.dhcp_ranges.items():
        out.append(f"dhcpd address {low}-{high} {zone}")
        if zone in d.dhcp_enabled:
            out.append(f"dhcpd enable {zone}")
    out += monitoring.running(d)
    logins = d.logins
    out += [f"enable password {logins.secret} encrypted"] if logins.secret else []
    out += [f"username {name} password {secret} encrypted privilege {logins.privileges.get(name, 2)}"
            for name, secret in logins.secrets.items()]
    out += ["aaa authentication serial console LOCAL"] if logins.lines["con0"].login else []
    out += [f"aaa authentication {way} console LOCAL" for way in ("ssh", "telnet", "enable") if way in d.checked]
    out += [f"{how} {network.network_address} {network.netmask} {zone}" for how, network, zone in d.managers]
    out += [f"banner motd {row}" for row in logins.banners.get("motd", "").splitlines()]
    out += ["!", "policy-map global_policy", " class inspection_default", *["  inspect icmp"] * d.inspect_icmp,
            "!", "end"]
    return "\n".join(out)
