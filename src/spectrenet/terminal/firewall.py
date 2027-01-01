"""The firewall's command line, in the style of a Cisco ASA."""
from __future__ import annotations

import re
import zlib
from ipaddress import IPv4Address, IPv4Network, IPv6Interface, IPv6Network, ip_network
from typing import TYPE_CHECKING, Any, Callable

from ..access_lists import port_text
from ..addresses import is_ip, to_ip
from ..errors import SpectreError, TerminalError
from ..firewall import TIMEOUTS, NetworkObject, Translate, connection_flags, duration
from ..flows import PROTOCOLS, SYN
from ..interfaces import Interface, Port, SubInterface
from ..packets import ICMP, ICMP6, TCP, UDP, Icmp, Icmp6, IPv4, IPv6, TcpSegment, UdpDatagram
from ..services.dhcp6 import Dhcp6Pool, Dhcp6Server
from . import access, dhcp6, ipv6, monitoring, show, show_routing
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
                  "object": "(config-network-object)#", "policy": "(config-pmap)#", "dhcp6": "(config-dhcpv6)#",
                  "class": "(config-pmap-c)#"}[self.mode]
        return f"{self.device.hostname}{suffix} "

    def _error(self, line: str, error: SpectreError, prompt: str) -> str:
        text = error_text(line, error, prompt)
        return re.sub(r"(^|\n)% ", lambda m: f"{m.group(1)}ERROR: " + ("% " if "^" in text else ""), text, count=1)

    # --- who may use the firewall ------------------------------------------
    def _access(self) -> "tuple[list[Command], list[Command]]":
        d, logins = self.device, self.device.logins

        def may(how: str, on: bool, network: Any, prefix: int, zone: str) -> None:
            entry = (how, ip_network((network, prefix), strict=False), zone)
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
            *(Command(f"{no}{way} <net6route> <word>", lambda net, zone, way=way, on=not no: may(way, on, net[0], net.prefixlen, zone))
              for way in ("ssh", "telnet") for no in ("", "no ")),
            Command("telnet timeout <minutes>", lambda n: None), Command("ssh timeout <minutes>", lambda n: None),
            Command("ssh version <sshversion>", lambda n: None),
            Command("banner motd <line>", self._banner), Command("no banner motd", lambda: logins.banners.pop("motd", None) and None),
        ]
        return config, [Command("show ssh", lambda: "\n".join(f"{_written(n)} {zone}" for how, n, zone in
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
            Command("show ipv6 interface", shown(interface6)), Command("show ipv6 interface <word>", shown(interface6)),
            Command("show ipv6 interface brief", lambda: ipv6.show_brief(d)),
            Command("show ipv6 neighbor", shown(neighbours6)), Command("show ipv6 route", lambda: ipv6.show_routes(d)),
            Command("show ipv6 dhcp pool", lambda: dhcp6.show_pools(d)),
            Command("clear ipv6 neighbors", d.stack.v6.clear_neighbours),
            Command("show conn", shown(conn)), Command("show conn count", shown(conn_count)),
            Command("show xlate", shown(xlate)), Command("show nat", shown(nat)),
            Command("show access-list", shown(access_list)), Command("show access-list <word>", shown(access_list)),
            Command("show logging", shown(logging)), Command("clear logging buffer", lambda: (d.messages.clear(), d.journal.clear())[1]),
            Command("show dhcpd binding", shown(dhcp_binding)),
            Command("clear conn", lambda: self._clear(False)), Command("clear conn all", lambda: self._clear(False)),
            Command("clear xlate", lambda: self._clear(True)),
            Command("clear arp", lambda: d.stack.arp_table.clear()),
            Command("clear access-list <word> counters", self._clear_hits),
            Command("packet-tracer input <word> tcp <peer> <port> <peer> <port>",
                    lambda zone, *ends: self._trace(zone, TCP, *ends)),
            Command("packet-tracer input <word> udp <peer> <port> <peer> <port>",
                    lambda zone, *ends: self._trace(zone, UDP, *ends)),
            Command("packet-tracer input <word> icmp <peer> <icmpnumber> <icmpnumber> <peer>", self._trace_icmp),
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
            Command("ipv6 dhcp pool <word>", self._open_pool6),
            Command("no ipv6 dhcp pool <word>", lambda name: d.dhcp6_server and d.dhcp6_server.pools.pop(name, None) and None),
            Command("ipv6 route <word> <net6route> <ip6>", self._zone_route6),
            Command("ipv6 route <word> <net6route> <ip6> <distance>", self._zone_route6),
            Command("no ipv6 route <word> <net6route>", lambda _, net: d.stack.v6.remove_route(net)),
            Command("no ipv6 route <word> <net6route> <ip6>", lambda _, net, via: d.stack.v6.remove_route(net, via)),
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
            *self._six(),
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
                Command("host <ip6>", lambda ip: self._object_network(IPv6Network(ip))),
                Command("subnet <net6route>", self._object_network),
                Command("subnet <netip> <netmask>",
                        lambda ip, prefix: self._object_network(self._network(ip, prefix))),
                Command("description <line>", lambda text: setattr(self.object, "description", text)),
                Command("no nat", lambda: self._no_nat())],
            "dhcp6": self._pool6(ends),
            "policy": [*ends, Command("class inspection_default", lambda: self._go("class"))],
            "class": [
                Command("exit", lambda: self._go("policy")), Command("end", lambda: self._go("exec")),
                Command("inspect icmp", lambda: setattr(d, "inspect_icmp", True)),
                Command("no inspect icmp", lambda: setattr(d, "inspect_icmp", False))],
        }

    def _open_pool6(self, name: str) -> None:
        d = self.device
        d.dhcp6_server = d.dhcp6_server or Dhcp6Server(d)
        self.pool = d.dhcp6_server.pools.setdefault(name, Dhcp6Pool(name))
        self.mode = "dhcp6"

    def _pool6(self, ends: list[Command]) -> list[Command]:
        """What computers that made their own address ask for: name servers, and the domain."""
        def dns(ip: Any, on: bool = True) -> None:
            self.pool.dns = tuple(x for x in self.pool.dns if x != ip) + (ip,) * on
        return [*ends, Command("dns-server <ip6>", dns), Command("no dns-server <ip6>", lambda ip: dns(ip, False)),
                Command("domain-name <word>", lambda name: setattr(self.pool, "domain", name)),
                Command("no domain-name", lambda: setattr(self.pool, "domain", ""))]

    def _serve6(self, name: str = "") -> None:
        d = self.device
        d.dhcp6_server = d.dhcp6_server or Dhcp6Server(d)
        d.dhcp6_server.interfaces.pop(self.targets[0].name, None)
        if name:
            d.dhcp6_server.interfaces[self.targets[0].name] = name

    def _six(self) -> list[Command]:
        """What an interface can be told about IPv6."""
        d, six = self.device, self.device.stack.v6

        def put(name: str, value: bool) -> None:
            setattr(self.targets[0].v6, name, value)
            six.advertise_soon()

        def address(value: IPv6Interface, eui64: bool = False) -> None:
            six.add_address(self.targets[0], value, eui64=eui64)

        def ask(what: str, value: Any) -> None:
            iface = self.targets[0]
            old = d.dhcp6_clients.get(iface.name)
            had = {"address": old.address, "prefix": old.prefix} if old else {"address": False, "prefix": ""}
            d.ask_dhcp6(iface.name, **{**had, what: value})

        def part(name: str, value: IPv6Interface, on: bool = True) -> None:
            iface = self.targets[0]
            iface.v6.from_prefix = [p for p in iface.v6.from_prefix if p != (name, value)] + [(name, value)] * on
            six.split_prefixes(iface)
        return [
            Command("ipv6 enable", lambda: six.set_enabled(self.targets[0], True)),
            Command("no ipv6 enable", lambda: six.set_enabled(self.targets[0], False)),
            Command("ipv6 address <net6>", address), Command("ipv6 address <net6> eui-64", lambda a: address(a, True)),
            Command("ipv6 address <ip6> link-local", lambda a: address(IPv6Interface((a, 64)))),
            Command("no ipv6 address", lambda: six.remove_address(self.targets[0])),
            Command("no ipv6 address <net6>", lambda a: six.remove_address(self.targets[0], a)),
            Command("ipv6 address autoconfig", lambda: six.set_autoconf(self.targets[0], True)),
            Command("no ipv6 address autoconfig", lambda: six.set_autoconf(self.targets[0], False)),
            Command("ipv6 address dhcp", lambda: ask("address", True)), Command("no ipv6 address dhcp", lambda: ask("address", False)),
            Command("ipv6 dhcp client pd <word>", lambda name: ask("prefix", name)),
            Command("no ipv6 dhcp client pd <word>", lambda _: ask("prefix", "")),
            Command("ipv6 dhcp server <word>", self._serve6), Command("no ipv6 dhcp server", self._serve6),
            Command("no ipv6 dhcp server <word>", lambda _: self._serve6()),
            Command("ipv6 address <word> <net6>", part), Command("no ipv6 address <word> <net6>", lambda n, a: part(n, a, False)),
            *(Command(f"{no}ipv6 nd {words}", lambda name=name, on=not no: put(name, on)) for words, name in (
                ("suppress-ra", "suppress"), ("managed-config-flag", "managed"), ("other-config-flag", "other"))
              for no in ("", "no ")),
        ]

    # --- exec commands -----------------------------------------------------
    def _configure(self) -> None:
        self.mode = "config"

    def _clear(self, translated: bool) -> str:
        table_ = self.device.gate.connections
        chosen = [c for c in table_ if c.translated or not translated]
        for entry in chosen:
            table_.forget(entry, "cleared")
        return "" if translated else f"{len(chosen)} connection(s) deleted."

    def _trace_icmp(self, zone: str, src: Any, kind: int, code: int, dst: Any) -> str:
        self._same_kind(src, dst)
        if src.version == 6:
            return self._explain(zone, IPv6(src, dst, ICMP6, Icmp6(kind, code, 1).encode(src, dst)))
        return self._explain(zone, IPv4(src, dst, ICMP, Icmp(kind, code, 1).encode()))

    def _same_kind(self, src: Any, dst: Any) -> None:
        if src.version != dst.version:
            raise TerminalError("Both addresses must be IPv4, or both IPv6")

    def _trace(self, zone: str, proto: int, src: Any, sport: int, dst: Any, dport: int) -> str:
        self._same_kind(src, dst)
        made = TcpSegment(sport, dport, 0, 0, SYN) if proto == TCP else UdpDatagram(sport, dport, b"")
        return self._explain(zone, (IPv6 if src.version == 6 else IPv4)(src, dst, proto, made.encode(src, dst)))

    def _explain(self, zone: str, packet: Any) -> str:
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

    def _object_network(self, network: "IPv4Network | IPv6Network") -> None:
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
        if self.object.network.version == 6:
            raise TerminalError("This firewall does not translate IPv6 addresses")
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

    def _zone_route6(self, zone: str, network: IPv6Network, via: Any, distance: int = 1) -> None:
        iface = self._zone(zone)
        if not via.is_link_local and not any(via in a.network for a in iface.v6.addresses):
            raise TerminalError(f"Invalid next hop address {via}, it is not on the {zone} network")
        self.device.stack.v6.add_route(network, via, iface, distance)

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


def _written(network: Any) -> str:
    return str(network) if network.version == 6 else f"{network.network_address} {network.netmask}"


def interface6(d: "Firewall", zone: str | None = None) -> str:
    out = []
    for i in d.interfaces.values():
        if not i.v6.active or not i.zone or zone not in (None, i.zone):
            continue
        state, protocol = show._status(i)
        link = d.stack.v6.links.get(i)
        out += [f"{i.zone} is {state}, line protocol is {protocol}",
                f"  IPv6 is enabled, link-local address is {link.ip if link else 'unassigned'}"]
        out.append("  Global unicast address(es):" if i.v6.addresses else "  No global unicast address is configured")
        marks = {"tentative": " [TENTATIVE]", "duplicate": " [DUPLICATE]"}
        out += [f"    {a.ip}, subnet is {a.network}{marks.get(a.state, '')}" for a in i.v6.addresses]
        out.append("  ND router advertisements are suppressed" if i.v6.suppress else
                   f"  ND router advertisements are sent every {i.v6.interval} seconds")
    return "\n".join(out)


def neighbours6(d: "Firewall") -> str:
    rows = [("IPv6 Address", "Age", "Link-layer Addr", "State", "Interface")]
    for (i, ip), n in d.stack.v6.neighbours.items():
        age = int(d.clock.now - n.confirmed)
        rows.append((ip, age // 60, n.mac.cisco, "REACH" if age < 30 and not n.probes else "STALE", i.zone or i.name))
    return table(rows, (40, 4, 16, 6, 12))


def _running6(d: "Firewall", i: Interface) -> list[str]:
    v6, client = i.v6, d.dhcp6_clients.get(i.name)
    out = [f"ipv6 address {v6.link_local} link-local"] if v6.link_local else []
    out += [f"ipv6 address {a.network} eui-64" if a.origin == "eui-64" else f"ipv6 address {a}"
            for a in v6.addresses if a.origin in ("manual", "eui-64")]
    out += ["ipv6 address autoconfig"] * v6.autoconf + ["ipv6 enable"] * v6.enabled
    if client:
        out += ["ipv6 address dhcp"] * client.address + [f"ipv6 dhcp client pd {client.prefix}"] * bool(client.prefix)
    out += [f"ipv6 address {name} {rest}" for name, rest in v6.from_prefix]
    server = d.dhcp6_server
    out += [f"ipv6 dhcp server {server.interfaces[i.name]}"] if server and i.name in server.interfaces else []
    return out + [f"ipv6 nd {words}" for words, on in (("suppress-ra", v6.suppress), ("managed-config-flag", v6.managed),
                                                       ("other-config-flag", v6.other)) if on]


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
        out += [f" {line}" for line in _running6(d, i)]
        out.append("!")
    out += [f"same-security-traffic permit {way}-interface" for way, on in (("inter", d.same_security_inter),
                                                                           ("intra", d.same_security_intra)) if on]
    for thing in d.objects.values():
        out.append(f"object network {thing.name}")
        if thing.network:
            out.append(f" host {thing.network.network_address}" if thing.network.num_addresses == 1 else
                       f" subnet {_written(thing.network)}")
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
    out += [line for line in dhcp6.running(d) if line != "!"]
    out += [f"ipv6 route {r.interface.zone} {r.network} {r.next_hop} {r.distance}"
            for r in d.stack.v6.static_routes if r.interface and r.interface.zone]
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
    out += [f"{how} {_written(network)} {zone}" for how, network, zone in d.managers]
    out += [f"banner motd {row}" for row in logins.banners.get("motd", "").splitlines()]
    out += ["!", "policy-map global_policy", " class inspection_default", *["  inspect icmp"] * d.inspect_icmp,
            "!", "end"]
    return "\n".join(out)
