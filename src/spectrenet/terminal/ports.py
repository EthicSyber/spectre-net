"""Commands for what a switch port can do besides switching: power, phones, protection, priorities and mirroring."""
from __future__ import annotations

from ipaddress import IPv4Address
from typing import TYPE_CHECKING, Any, Callable

from ..addresses import Mac
from ..errors import TerminalError
from ..interfaces import Port
from ..recovery import CAUSES
from ..snooping import ARP_RATE, ArpList
from ..storm import TRAFFIC, Level
from . import show_ports as show
from .parser import Command

if TYPE_CHECKING:
    from .cisco import CiscoTerminal

SWITCHES = "switch,layer3switch"


def commands(t: "CiscoTerminal", parse_vlans: Callable[[str], set[int]]) -> dict[str, list[Command]]:
    d = t.device
    if d.kind not in SWITCHES.split(","):
        return {}
    bridge = d.bridge
    guard, mirror, qos, recovery = bridge.snooping, bridge.mirror, bridge.qos, d.recovery

    def switch(target: Any, name: str) -> tuple[Callable[[], None], Callable[[], None]]:
        return lambda: setattr(target, name, True), lambda: setattr(target, name, False)

    def each(action: Callable[[Port], Any]) -> None:
        for port in t._switch_ports():
            action(port)

    def power(mode: str, milliwatts: int = 30000) -> None:
        for port in t._cables():
            if not d.supply:
                raise TerminalError("Command rejected: this switch does not supply power.")
            d.supply.set_mode(port, mode, milliwatts / 1000)

    def voice(vlan: int | None) -> str | None:
        new = vlan is not None and vlan not in bridge.vlans
        each(lambda p: d.voice(p.name, vlan))
        return f"% Voice VLAN does not exist. Creating vlan {vlan}" if new else None

    def rules(name: str) -> None:
        t.arp_list = guard.arp_lists.setdefault(name, ArpList(name))
        t.mode = "arpacl"

    def rule(add: bool, allow: bool, ip: IPv4Address | None = None, mac: Mac | None = None) -> None:
        entry = allow, ip, mac
        if entry in t.arp_list.rules:
            t.arp_list.rules.remove(entry)
        elif not add:
            raise TerminalError("There is no such rule")
        if add:
            t.arp_list.rules.append(entry)

    def filters(name: str, vlans: str, on: bool = True) -> None:
        for vlan in parse_vlans(vlans):
            if on:
                guard.arp_filters[vlan] = name
            elif guard.arp_filters.get(vlan) == name:
                del guard.arp_filters[vlan]

    def port(name: str) -> Port:
        found = d.interface(name)
        if not isinstance(found, Port):
            raise TerminalError("Command rejected: this needs a port.")
        return found

    def storm(traffic: str, rising: float, falling: float | None = None, unit: str = "percent") -> None:
        level = Level(rising, rising if falling is None else falling, unit)
        each(lambda p: bridge.storm.set_level(p, traffic, level))

    def storm_action(action: str) -> None:
        each(lambda p: setattr(p.guard, "storm_action", action))

    def interval(seconds: int) -> None:
        recovery.interval = seconds

    def trust(how: str) -> None:
        each(lambda p: setattr(p, "trust", how))

    def of_port(name: str, value: Any, *, guard: bool = False) -> Callable[..., None]:
        return lambda *args: each(lambda p: setattr(p.guard if guard else p, name, args[0] if args else value))

    def shown(function: Callable[..., str]) -> Callable[..., str]:
        return lambda *args: function(d, *args)

    snooping_on, snooping_off = switch(guard, "enabled")
    agent_on, agent_off = switch(guard, "agent")
    verify_on, verify_off = switch(guard, "verify_mac")
    qos_on, qos_off = switch(qos, "enabled")
    both = [Command(pattern, shown(function)) for pattern, function in (
        ("show power inline", show.power_inline), ("show power inline <iface>", show.power_inline),
        ("show ip dhcp snooping", show.dhcp_snooping), ("show ip dhcp snooping binding", show.snooping_bindings),
        ("show ip dhcp snooping statistics", show.snooping_statistics),
        ("show ip source binding", show.source_bindings), ("show ip verify source", show.verify_source),
        ("show ip arp inspection", show.arp_inspection), ("show ip arp inspection interfaces", show.arp_interfaces),
        ("show arp access-list", show.arp_lists), ("show storm-control", show.storm_control),
        ("show errdisable recovery", show.recovery), ("show interfaces status err-disabled", show.shut_ports),
        ("show monitor", show.monitor), ("show monitor session <session>", show.monitor),
        ("show mls qos", show.mls_qos), ("show mls qos interface <iface>", show.mls_qos_interface),
        ("show mls qos maps cos-dscp", show.cos_map),
        ("show interfaces switchport", show.switchport), ("show interfaces <iface> switchport", show.switchport))]
    config = [Command(pattern, handler) for pattern, handler in (
        ("ip dhcp snooping", snooping_on), ("no ip dhcp snooping", snooping_off),
        ("ip dhcp snooping vlan <word>", lambda w: guard.vlans.update(parse_vlans(w))),
        ("no ip dhcp snooping vlan <word>", lambda w: guard.vlans.difference_update(parse_vlans(w))),
        ("ip dhcp snooping information option", agent_on), ("no ip dhcp snooping information option", agent_off),
        ("ip dhcp snooping verify mac-address", verify_on), ("no ip dhcp snooping verify mac-address", verify_off),
        ("ip source binding <mac> vlan <vlan> <ip> interface <iface>",
         lambda mac, vlan, ip, name: guard.bind(mac, vlan, ip, port(name))),
        ("no ip source binding <mac> vlan <vlan> <ip> interface <iface>",
         lambda mac, vlan, _ip, _name: guard.unbind(mac, vlan)),
        ("ip arp inspection vlan <word>", lambda w: guard.inspected.update(parse_vlans(w))),
        ("no ip arp inspection vlan <word>", lambda w: guard.inspected.difference_update(parse_vlans(w))),
        ("ip arp inspection filter <word> vlan <word>", filters),
        ("no ip arp inspection filter <word> vlan <word>", lambda name, vlans: filters(name, vlans, False)),
        ("arp access-list <word>", rules),
        ("no arp access-list <word>", lambda name: guard.arp_lists.pop(name, None) and None),
        *((f"{no}errdisable recovery cause {cause}", lambda cause=cause, on=not no: recovery.set(cause, on))
          for cause in ("all", *CAUSES) for no in ("", "no ")),
        ("errdisable recovery interval <recovery>", interval),
        ("no errdisable recovery interval", lambda: interval(300)),
        *((f"monitor session <session> source {kind}{end}",
           lambda n, source, find=find, way=end.strip() or "both": mirror.add_source(n, find(source), way))
          for kind, find in (("interface <iface>", port), ("vlan <vlan>", int)) for end in ("", " both", " rx", " tx")),
        ("monitor session <session> destination interface <iface>",
         lambda n, name: mirror.set_destination(n, port(name))),
        ("monitor session <session> destination interface <iface> encapsulation replicate",
         lambda n, name: mirror.set_destination(n, port(name), True)),
        ("no monitor session <session>", mirror.remove),
        ("mls qos", qos_on), ("no mls qos", qos_off),
        ("mls qos map cos-dscp " + " ".join(["<dscp>"] * 8), lambda *values: qos.set_map(values)),
        ("no mls qos map cos-dscp", lambda: qos.set_map((0, 8, 16, 24, 32, 40, 48, 56))))]
    interface = [Command(pattern, handler) for pattern, handler in (
        ("power inline auto", lambda: power("auto")),
        ("power inline auto max <milliwatts>", lambda n: power("auto", n)),
        ("power inline static", lambda: power("static")),
        ("power inline static max <milliwatts>", lambda n: power("static", n)),
        ("power inline never", lambda: power("never")), ("no power inline", lambda: power("auto")),
        ("switchport voice vlan <vlan>", voice), ("no switchport voice vlan", lambda: voice(None)),
        ("switchport protected", of_port("protected", True)), ("no switchport protected", of_port("protected", False)),
        ("ip dhcp snooping trust", of_port("dhcp_trust", True, guard=True)),
        ("no ip dhcp snooping trust", of_port("dhcp_trust", False, guard=True)),
        ("ip dhcp snooping limit rate <rate>", of_port("dhcp_rate", None, guard=True)),
        ("no ip dhcp snooping limit rate", of_port("dhcp_rate", None, guard=True)),
        ("ip arp inspection trust", of_port("arp_trust", True, guard=True)),
        ("no ip arp inspection trust", of_port("arp_trust", False, guard=True)),
        ("ip arp inspection limit rate <rate>", of_port("arp_rate", None, guard=True)),
        ("ip arp inspection limit none", of_port("arp_rate", None, guard=True)),
        ("no ip arp inspection limit", of_port("arp_rate", ARP_RATE, guard=True)),
        ("ip verify source", of_port("verify_source", True, guard=True)),
        ("no ip verify source", of_port("verify_source", False, guard=True)),
        *((f"storm-control {traffic} level {pattern}", handler) for traffic in TRAFFIC for pattern, handler in (
            ("<percent>", lambda a, x=traffic: storm(x, a)),
            ("<percent> <percent>", lambda a, b, x=traffic: storm(x, a, b)),
            ("pps <pps>", lambda a, x=traffic: storm(x, a, None, "pps")),
            ("pps <pps> <pps>", lambda a, b, x=traffic: storm(x, a, b, "pps")))),
        *((f"no storm-control {traffic} level", lambda x=traffic: each(lambda p: bridge.storm.set_level(p, x, None)))
          for traffic in TRAFFIC),
        ("storm-control action shutdown", lambda: storm_action("shutdown")),
        ("storm-control action trap", lambda: storm_action("trap")),
        *((f"no storm-control action{end}", lambda: storm_action("filter")) for end in ("", " shutdown", " trap")),
        ("mls qos trust cos", lambda: trust("cos")), ("mls qos trust dscp", lambda: trust("dscp")),
        ("no mls qos trust", lambda: trust("")),
        ("mls qos trust device cisco-phone", of_port("trust_phone", True)),
        ("no mls qos trust device cisco-phone", of_port("trust_phone", False)),
        ("priority-queue out", of_port("priority_queue", True)),
        ("no priority-queue out", of_port("priority_queue", False)))]
    shape = "ip host <ip> mac host <mac>"
    arp = [Command("exit", lambda: t._go("config")), Command("end", lambda: t._go("exec")),
           *(Command(f"{no}{word} {pattern}", lambda *a, add=not no, allow=word == "permit": rule(add, allow, *a))
             for no in ("", "no ") for word in ("permit", "deny") for pattern in (shape, "ip any mac any"))]
    clears = [Command("clear ip dhcp snooping binding", guard.leases.clear),
              Command("clear ip dhcp snooping statistics", guard.counters.clear),
              Command("clear ip arp inspection statistics", guard.arp_counters.clear)]
    return {"user": both, "exec": both + clears, "config": config, "if": interface, "range": interface, "arpacl": arp}
