"""Commands for bigger networks: OSPF, BGP, rules about routes, shared gateways, DHCP relay and tunnels."""
from __future__ import annotations

import re
from ipaddress import IPv4Address, IPv4Network
from typing import TYPE_CHECKING, Any, Callable

from ..addresses import IP
from ..bgp import Bgp, Peer
from ..errors import InvalidInputError, TerminalError
from ..gateways import SharedGateway
from ..interfaces import Interface, full_name
from ..ospf import Imported, Ospf
from ..policy import PrefixList, PrefixRule, Step
from ..tunnels import Tunnel
from . import routing6
from . import show_routing as show
from .vpn import running_tunnel
from .parser import Command

if TYPE_CHECKING:
    from .cisco import CiscoTerminal

ROUTED = "router,layer3switch"
BGP_SOURCES, OSPF_SOURCES = ("connected", "static", "ospf <process>"), ("connected", "static", "bgp <asn>")


def _options(text: str, flags: tuple[str, ...], numbers: dict[str, tuple[int, int]]) -> dict[str, Any]:
    """Read words in any order: plain ones, and ones followed by a number."""
    words, out = text.lower().split(), {}
    while words:
        word = words.pop(0)
        full = [w for w in (*flags, *numbers) if w == word] or [w for w in (*flags, *numbers) if w.startswith(word)]
        if len(full) != 1:
            raise InvalidInputError(text, column=0, position=99)
        if full[0] in flags:
            out[full[0]] = True
            continue
        low, high = numbers[full[0]]
        if not words or not words[0].isdigit() or not low <= int(words[0]) <= high:
            raise InvalidInputError(text, column=0, position=99)
        out[full[0]] = int(words.pop(0))
    return out


def commands(t: "CiscoTerminal") -> dict[str, list[Command]]:
    d = t.device
    if d.like not in ROUTED.split(","):
        return {}
    out: dict[str, list[Command]] = {}
    for part in (_ospf(t), routing6.commands(t), _bgp(t), _policy(t), _gateways(t), _tunnels(t)):
        for mode, table in part.items():
            out.setdefault(mode, []).extend(table)
    for mode in ("if", "range"):
        out[mode] = out.get(mode, []) + out["anyif"]
    out["subif"] = out.pop("anyif")
    out["exec"] += out["user"]
    leave = [Command("exit", lambda: t._go("config")), Command("end", lambda: t._go("exec"))]
    for mode in ("ospf", "ospf6", "bgp", "routemap", "track"):
        out[mode] = leave + out.get(mode, [])
    return out


def _both_ways(pattern: str, action: Callable[[Any], None], default: Any, no: str | None = None) -> list[Command]:
    """"PATTERN <x>" sets a value and "no PATTERN" puts the default back."""
    words = no or pattern.split(" <")[0]
    return [Command(pattern, action), Command(f"no {words}", lambda: action(default)),
            *([Command(f"no {pattern}", lambda *_: action(default))] if words != pattern else [])]


# --- OSPF --------------------------------------------------------------------
def _ospf(t: "CiscoTerminal") -> dict[str, list[Command]]:
    d = t.device

    def process() -> Ospf:
        if not d.ospf:  # somebody else took it away meanwhile
            raise TerminalError("OSPF is no longer running")
        return d.ospf

    def enter(number: int) -> None:
        if not d.stack.forwarding:
            raise TerminalError("IP routing not enabled")
        if d.ospf and d.ospf.number != number:
            raise TerminalError(f"OSPF process {d.ospf.number} is running, and only one is simulated")
        if not d.ospf:
            d.ospf = Ospf(d, number)
            d.ospf.sync()
        t.mode = "ospf"

    def leave(number: int) -> None:
        if not d.ospf or d.ospf.number != number:
            raise TerminalError(f"There is no OSPF process {number}")
        d.ospf.close()
        d.ospf = None

    def router_id(ip: IPv4Address | None) -> str | None:
        o = process()
        o.configured_id = ip
        if any(link.neighbors for link in o.links.values()):
            return '% OSPF: Reload or use "clear ip ospf process" command, for this to take effect'
        o.restart()
        return None

    def passive(name: str | None, on: bool) -> None:
        o = process()
        if name is None:
            o.passive_default, o.passive = on, set()
        else:
            (o.passive.add if on != o.passive_default else o.passive.discard)(d.interface(name).name)
        o.sync()

    def redistribute(source: str, text: str = "") -> str | None:
        named = re.search(r"(?:^| )route-map (\S+)", text)
        text = text.replace(named.group(), "") if named else text
        found = _options(text, ("subnets",), {"metric": (0, 16777214), "metric-type": (1, 2)})
        process().redistribute[source] = Imported(found.get("metric"), found.get("metric-type", 2) == 2,
                                                  "subnets" in found, named.group(1) if named else "")
        process().sync()
        return None if "subnets" in found else "% Warning: Only classful networks will be redistributed"

    def stop(source: str) -> None:
        process().redistribute.pop(source, None)
        process().sync()

    def default(text: str = "") -> None:
        found = _options(text, ("always",), {"metric": (0, 16777214), "metric-type": (1, 2)})
        process().default = Imported(found.get("metric"), found.get("metric-type", 2) == 2)
        process().default_always = "always" in found
        process().sync()

    def no_default() -> None:
        process().default = None
        process().sync()

    def value(name: str) -> Callable[[Any], None]:
        def change(new: Any) -> None:
            setattr(process(), name, new)
            process().sync()
        return change

    def distance(new: int | None, external: bool = False) -> None:
        o = process()
        if not external:
            o.distance = new or d.style.ospf
        o.external_distance = new or d.style.ospf_external
        o._spf()

    def setting(name: str) -> Callable[[Any], None]:
        def change(new: Any) -> None:
            t._each(lambda i: setattr(t._routed(i).ospf, name, new))
            if d.ospf:
                d.ospf.sync()
        return change

    def on_interface(number: int, area: "IPv4Address | None") -> None:
        if d.ospf is None:
            mode = t.mode
            enter(number)
            t.mode = mode
        elif d.ospf.number != number:
            raise TerminalError(f"OSPF process {d.ospf.number} is running, and only one is simulated")
        setting("area")(area)

    def restart() -> None:
        if d.ospf:
            d.ospf.restart()

    router = [
        *_both_ways("router-id <ip>", router_id, None),
        Command("network <ip> <wildcard> area <area>",
                lambda ip, p, a: process().add_network(IPv4Network((ip, p), strict=False), a)),
        Command("no network <ip> <wildcard> area <area>",
                lambda ip, p, a: process().remove_network(IPv4Network((ip, p), strict=False), a)),
        *(Command(f"{no}passive-interface <iface>", lambda n, on=not no: passive(n, on)) for no in ("", "no ")),
        *(Command(f"{no}passive-interface default", lambda on=not no: passive(None, on)) for no in ("", "no ")),
        *_both_ways("auto-cost reference-bandwidth <mbits>", value("reference"), 100),
        *_both_ways("distance <distance>", distance, None),
        Command("distance ospf external <distance>", lambda n: distance(n, True)),
        Command("no distance ospf", lambda: distance(None)),
        Command("area <area> stub", lambda a: process().set_stub(a, True)),
        Command("area <area> stub no-summary", lambda a: process().set_stub(a, True, True)),
        Command("no area <area> stub", lambda a: process().set_stub(a, False)),
        Command("default-information originate", default), Command("default-information originate <line>", default),
        Command("no default-information originate", no_default),
        *(Command(f"{no}log-adjacency-changes", lambda: None) for no in ("", "no ")),
    ]
    for source in OSPF_SOURCES:
        name = source.split()[0]
        router += [Command(f"redistribute {source}", lambda *_, name=name: redistribute(name)),
                   Command(f"redistribute {source} <line>", lambda *a, name=name: redistribute(name, a[-1])),
                   Command(f"no redistribute {source}", lambda *_, name=name: stop(name))]
    interface = [
        Command("ip ospf <process> area <area>", on_interface),
        Command("no ip ospf <process> area <area>", lambda n, _: on_interface(n, None)),
        *_both_ways("ip ospf cost <ospfcost>", setting("cost"), None),
        *_both_ways("ip ospf priority <byte>", setting("priority"), 1),
        *_both_ways("ip ospf hello-interval <process>", setting("hello"), None),
        *_both_ways("ip ospf dead-interval <process>", setting("dead"), None),
        *(Command(f"ip ospf network {kind}", lambda kind=kind: setting("network")(kind))
          for kind in ("broadcast", "point-to-point")),
        Command("no ip ospf network", lambda: setting("network")("")),
        Command("ip ospf mtu-ignore", lambda: setting("mtu_ignore")(True)),
        Command("no ip ospf mtu-ignore", lambda: setting("mtu_ignore")(False)),
    ]
    both = [
        Command("show ip ospf", lambda: show.ospf(d)),
        Command("show ip ospf <process>", lambda _: show.ospf(d)),
        Command("show ip ospf neighbor", lambda: show.ospf_neighbor(d)),
        Command("show ip ospf neighbor detail", lambda: show.ospf_neighbor_detail(d)),
        Command("show ip ospf interface", lambda: show.ospf_interface(d)),
        Command("show ip ospf interface brief", lambda: show.ospf_interface_brief(d)),
        Command("show ip ospf interface <iface>", lambda name: show.ospf_interface(d, name)),
        Command("show ip ospf database", lambda: show.ospf_database(d)),
        Command("show ip ospf border-routers", lambda: show.ospf_border_routers(d)),
        Command("show ip protocols", lambda: show.protocols(d)),
        *(Command(f"show ip route {word}", lambda codes=codes: show.ip_route(d, codes)) for word, codes in (
            ("connected", ("C",)), ("static", ("S", "D")), ("ospf", ("O", "O IA", "O E1", "O E2")), ("bgp", ("B",)))),
        Command("show ip route <ip>", lambda ip: show.route_entry(d, ip)),
    ]
    privileged = [
        Command("clear ip ospf process", restart), Command("clear ip ospf <process> process", lambda _: restart()),
        *(Command(f"debug ip ospf {word}", lambda: t.debug("ospf", True)) for word in ("adj", "hello", "events")),
        *(Command(f"no debug ip ospf {word}", lambda: t.debug("ospf", False)) for word in ("adj", "hello", "events")),
        *(Command(words, lambda: t.debug("", False)) for words in ("undebug all", "no debug all")),
    ]
    return {"config": [Command("router ospf <process>", enter), Command("no router ospf <process>", leave)],
            "ospf": router, "anyif": interface, "user": both, "exec": privileged}


# --- BGP ---------------------------------------------------------------------
def _bgp(t: "CiscoTerminal") -> dict[str, list[Command]]:
    d = t.device

    def process() -> Bgp:
        if not d.bgp:
            raise TerminalError("BGP is no longer running")
        return d.bgp

    def enter(asn: int) -> None:
        if not d.stack.forwarding and not d.stack.v6.forwarding:
            raise TerminalError("IP routing not enabled")
        if d.bgp and d.bgp.asn != asn:
            raise TerminalError(f"BGP is already running; AS is {d.bgp.asn}")
        if not d.bgp:
            d.bgp = Bgp(d, asn)
        t.mode = "bgp"

    def leave(asn: int) -> None:
        if not d.bgp or d.bgp.asn != asn:
            raise TerminalError(f"There is no BGP process for AS {asn}")
        d.bgp.close()
        d.bgp = None

    def peer(ip: IP) -> Peer:
        if ip not in process().peers:
            raise TerminalError("Specify remote-as or peer-group commands first")
        return process().peers[ip]

    def router_id(ip: IPv4Address | None) -> None:
        process().configured_id = ip
        if ip is None:
            process().id = None
        process().sync()

    def classful(ip: IPv4Address) -> IPv4Network:
        first = int(ip) >> 24
        return IPv4Network((ip, 8 if first < 128 else 16 if first < 192 else 24), strict=False)

    def network(net: Any, on: bool) -> None:
        nets = process().networks
        if on and net not in nets:
            nets.append(net)
        elif not on:
            if net not in nets:
                raise TerminalError("There is no such network statement")
            nets.remove(net)
        process().scan()

    def redistribute(source: str, text: str = "") -> None:
        process().redistribute[source] = _options(text, (), {"metric": (0, 4294967295)}).get("metric")
        process().scan()

    def stop(source: str) -> None:
        process().redistribute.pop(source, None)
        process().scan()

    def value(name: str) -> Callable[[Any], None]:
        def change(new: Any) -> None:
            setattr(process(), name, new)
            process().scan()
            process()._install()
        return change

    def timers(keepalive: int, hold: int) -> None:
        if hold in (1, 2):
            raise TerminalError("The hold time must be 0 or at least 3 seconds")
        process().keepalive, process().hold = keepalive, hold

    def remove_aggregate(net: Any) -> None:
        process().aggregates.pop(net, None)
        process().scan()

    def each_setting(name: str, sync: bool = False) -> Callable[[IP, Any], None]:
        def change(ip: IP, new: Any) -> None:
            setattr(peer(ip), name, new)
            if sync:
                process().sync()
        return change

    def rule_setting(name: str, version: int) -> Callable[[IP, Any], None]:
        def change(ip: IP, new: Any) -> None:
            setattr(peer(ip).rules(version), name, new)
        return change

    def switch(words: str, name: str, version: int) -> list[Command]:
        change, on, off = rule_setting(name, version), True, False
        return [Command(f"neighbor <peer> {words}", lambda ip: change(ip, on)),
                Command(f"no neighbor <peer> {words}", lambda ip: change(ip, off))]

    def number(words: str, param: str, name: str, default: Any, version: int) -> list[Command]:
        change = rule_setting(name, version)
        return [Command(f"neighbor <peer> {words} <{param}>", change),
                Command(f"no neighbor <peer> {words}", lambda ip: change(ip, default)),
                Command(f"no neighbor <peer> {words} <{param}>", lambda ip, _: change(ip, default))]

    def neighbor_timers(ip: IP, keepalive: int | None, hold: int | None) -> None:
        if hold in (1, 2):
            raise TerminalError("The hold time must be 0 or at least 3 seconds")
        peer(ip).keepalive, peer(ip).hold = keepalive, hold

    def shutdown(ip: IP, down: bool) -> None:
        process().set_shutdown(peer(ip), down)

    def clear(who: str, soft: bool = False) -> None:
        if not d.bgp:
            raise TerminalError("BGP not active")
        peers = d.bgp.peers
        chosen = [p for p in peers.values() if who.lower() in ("*", str(p.ip), str(p.asn))]
        if not chosen:
            raise TerminalError("No such neighbor")
        d.bgp.clear(chosen, soft)

    def as_network(ip: IPv4Address, prefix: int) -> IPv4Network:
        return t._network(ip, prefix)

    router = [
        *_both_ways("bgp router-id <ip>", router_id, None),
        *(Command(f"{no}{words}", lambda: None) for no in ("", "no ") for words in ("synchronization", "auto-summary")),
        Command("bgp log-neighbor-changes", lambda: setattr(process(), "log_changes", True)),
        Command("no bgp log-neighbor-changes", lambda: setattr(process(), "log_changes", False)),
        *_both_ways("bgp default local-preference <number>", value("default_local_pref"), 100),
        *_both_ways("maximum-paths <paths>", value("maximum_paths"), 1),
        Command("timers bgp <seconds0> <seconds0>", timers), Command("no timers bgp", lambda: timers(60, 180)),
        Command("neighbor <peer> remote-as <asn>", lambda ip, asn: process().add_peer(ip, asn) and None),
        Command("no neighbor <peer>", lambda ip: process().remove_peer(ip)),
        Command("no neighbor <peer> remote-as <asn>", lambda ip, _: process().remove_peer(ip)),
        Command("neighbor <peer> description <line>", each_setting("description")),
        Command("no neighbor <peer> description", lambda ip: setattr(peer(ip), "description", "")),
        Command("neighbor <peer> shutdown", lambda ip: shutdown(ip, True)),
        Command("no neighbor <peer> shutdown", lambda ip: shutdown(ip, False)),
        Command("neighbor <peer> update-source <iface>",
                lambda ip, name: each_setting("source", True)(ip, d.interface(name))),
        Command("no neighbor <peer> update-source", lambda ip: each_setting("source", True)(ip, None)),
        Command("neighbor <peer> ebgp-multihop", lambda ip: each_setting("multihop", True)(ip, 255)),
        Command("neighbor <peer> ebgp-multihop <distance>", each_setting("multihop", True)),
        Command("no neighbor <peer> ebgp-multihop", lambda ip: each_setting("multihop", True)(ip, 1)),
        Command("neighbor <peer> timers <seconds0> <seconds0>", neighbor_timers),
        Command("no neighbor <peer> timers", lambda ip: neighbor_timers(ip, None, None)),
    ]
    sides = [Command(f"address-family {name}{end}", lambda mode=mode: t._go(mode))
             for name, mode in (("ipv4", "bgp4"), ("ipv6", "bgp6")) for end in ("", " unicast")]

    def family(version: int) -> list[Command]:
        """What can be set for a neighbour about the routes of one IP version."""
        out = [Command("neighbor <peer> activate", lambda ip: process().activate(peer(ip), version)),
               Command("no neighbor <peer> activate", lambda ip: process().activate(peer(ip), version, False)),
               *switch("next-hop-self", "next_hop_self", version), *switch("route-reflector-client", "client", version),
               *switch("default-originate", "default_originate", version),
               *number("weight", "weight", "weight", 0, version)]
        for words, stem in (("prefix-list", "list"), ("route-map", "map")):
            for way in ("in", "out"):
                change = rule_setting(f"{stem}_{way}", version)
                out += [Command(f"neighbor <peer> {words} <word> {way}", change),
                        Command(f"no neighbor <peer> {words} <word> {way}",
                                lambda ip, _, change=change: change(ip, ""))]
        return out

    four = [
        Command("network <ip>", lambda ip: network(classful(ip), True)),
        Command("network <ip> mask <mask>", lambda ip, m: network(as_network(ip, m), True)),
        Command("no network <ip>", lambda ip: network(classful(ip), False)),
        Command("no network <ip> mask <mask>", lambda ip, m: network(as_network(ip, m), False)),
        Command("aggregate-address <ip> <mask>", lambda ip, m: process().add_aggregate(as_network(ip, m), False)),
        Command("aggregate-address <ip> <mask> summary-only",
                lambda ip, m: process().add_aggregate(as_network(ip, m), True)),
        Command("no aggregate-address <ip> <mask>", lambda ip, m: remove_aggregate(as_network(ip, m))),
    ]
    for source in BGP_SOURCES:
        name = source.split()[0]
        four += [Command(f"redistribute {source}", lambda *_, name=name: redistribute(name)),
                   Command(f"redistribute {source} <line>", lambda *a, name=name: redistribute(name, a[-1])),
                   Command(f"no redistribute {source}", lambda *_, name=name: stop(name))]

    def redistribute6(source: str, text: str = "") -> None:
        found = _options(text, ("include-connected",), {"metric": (0, 4294967295)})
        process().redistribute6[source] = found.get("metric"), "include-connected" in found
        process().scan()

    def stop6(source: str) -> None:
        process().redistribute6.pop(source, None)
        process().scan()

    six = [
        Command("network <net6route>", lambda net: network(net, True)),
        Command("no network <net6route>", lambda net: network(net, False)),
        Command("aggregate-address <net6route>", lambda net: process().add_aggregate(net, False)),
        Command("aggregate-address <net6route> summary-only", lambda net: process().add_aggregate(net, True)),
        Command("no aggregate-address <net6route>", remove_aggregate),
        *_both_ways("maximum-paths <paths>", value("maximum_paths"), 1),
    ]
    for source in BGP_SOURCES:
        name = source.split()[0]
        six += [Command(f"redistribute {source}", lambda *_, name=name: redistribute6(name)),
                Command(f"redistribute {source} <line>", lambda *a, name=name: redistribute6(name, a[-1])),
                Command(f"no redistribute {source}", lambda *_, name=name: stop6(name))]
    back = [*sides, Command("exit-address-family", lambda: t._go("bgp")), Command("exit", lambda: t._go("bgp")),
            Command("end", lambda: t._go("exec"))]
    both = [
        Command("show ip bgp", lambda: show.bgp(d)), Command("show ip bgp summary", lambda: show.bgp_summary(d)),
        Command("show ip bgp <ip>", lambda ip: show.bgp_entry(d, ip)),
        Command("show ip bgp <ip> <mask>", lambda ip, m: show.bgp_entry(d, ip, m)),
        Command("show ip bgp <cidr>", lambda net: show.bgp_entry(d, net.network_address, net.prefixlen)),
        Command("show ip bgp neighbors", lambda: show.bgp_neighbors(d)),
        Command("show ip bgp neighbors <ip>", lambda ip: show.bgp_neighbors(d, ip)),
        Command("show ip bgp neighbors <ip> advertised-routes", lambda ip: show.bgp_advertised(d, ip)),
        Command("show ip bgp neighbors <ip> routes", lambda ip: show.bgp(d, ip)),
    ]
    for start in ("show bgp ipv6 unicast", "show ip bgp ipv6 unicast"):
        both += [Command(start, lambda: show.bgp(d, None, 6)),
                 Command(f"{start} summary", lambda: show.bgp_summary(d, 6)),
                 Command(f"{start} <net6route>",
                         lambda net: show.bgp_entry(d, net.network_address, net.prefixlen)),
                 Command(f"{start} <ip6>", lambda ip: show.bgp_entry(d, ip)),
                 Command(f"{start} neighbors", lambda: show.bgp_neighbors(d, None, 6)),
                 Command(f"{start} neighbors <peer>", lambda ip: show.bgp_neighbors(d, ip, 6)),
                 Command(f"{start} neighbors <peer> advertised-routes", lambda ip: show.bgp_advertised(d, ip, 6)),
                 Command(f"{start} neighbors <peer> routes", lambda ip: show.bgp(d, ip, 6))]
    privileged = []
    for who in ("<word>",):
        for start in ("clear ip bgp", "clear bgp ipv6 unicast"):
            privileged += [Command(f"{start} {who}", clear),
                           *(Command(f"{start} {who} {how}", lambda w: clear(w, True))
                             for how in ("soft", "soft in", "soft out", "in", "out"))]
    return {"config": [Command("router bgp <asn>", enter), Command("no router bgp <asn>", leave)], "bgp": [*router, *sides, *four, *family(4)],
            "bgp4": [*back, *four, *family(4)], "bgp6": [*back, *six, *family(6)], "user": both, "exec": privileged}


# --- rules about routes ------------------------------------------------------
def _policy(t: "CiscoTerminal") -> dict[str, list[Command]]:
    d, policy = t.device, t.device.policy

    def lists_of(version: int) -> dict[str, PrefixList]:
        return policy.prefix_lists if version == 4 else policy.prefix_lists6

    def rule(name: str, seq: int | None, permit: bool, net: Any, text: str = "", on: bool = True) -> None:
        lists = lists_of(net.version)
        found = _options(text, (), {"ge": (1, net.max_prefixlen), "le": (1, net.max_prefixlen)})
        entry = PrefixRule(permit, net, found.get("ge"), found.get("le"))
        if on:
            known = lists.get(name) or PrefixList()
            known.add(entry, seq)
            lists[name] = known
        elif name not in lists:
            raise TerminalError(f"There is no prefix-list {name}")
        else:
            lists[name].remove(entry, seq)
            if not lists[name].rules:
                del lists[name]

    def no_seq(name: str, seq: int, version: int = 4) -> None:
        lists = lists_of(version)
        if name not in lists:
            raise TerminalError(f"There is no prefix-list {name}")
        lists[name].remove(seq=seq)

    config = []
    for word, permit in (("permit", True), ("deny", False)):
        for no in ("", "no "):
            def plain(name: str, net: Any, text: str = "", permit: bool = permit, on: bool = not no) -> None:
                rule(name, None, permit, net, text, on)

            def numbered(name: str, seq: int, net: Any, text: str = "", permit: bool = permit,
                         on: bool = not no) -> None:
                rule(name, seq, permit, net, text, on)
            for end in ("", " <line>"):
                for start, param in (("ip", "cidr"), ("ipv6", "net6route")):
                    config += [Command(f"{no}{start} prefix-list <word> {word} <{param}>{end}", plain),
                               Command(f"{no}{start} prefix-list <word> seq <sequence> {word} <{param}>{end}", numbered)]
    config += [Command("no ip prefix-list <word>", lambda name: policy.prefix_lists.pop(name, None) and None),
               Command("no ip prefix-list <word> seq <sequence>", no_seq),
               Command("no ipv6 prefix-list <word>", lambda name: policy.prefix_lists6.pop(name, None) and None),
               Command("no ipv6 prefix-list <word> seq <sequence>", lambda name, seq: no_seq(name, seq, 6))]

    def enter(name: str, permit: bool = True, seq: int = 10) -> None:
        step = policy.route_maps.setdefault(name, {}).setdefault(seq, Step())
        step.permit = permit
        t.step, t.mode = step, "routemap"

    def drop(name: str, _: bool = True, seq: int | None = None) -> None:
        if name not in policy.route_maps or seq is not None and seq not in policy.route_maps[name]:
            raise TerminalError(f"Could not find route-map {name}")
        if seq is not None:
            del policy.route_maps[name][seq]
        if seq is None or not policy.route_maps[name]:
            del policy.route_maps[name]

    config += [Command("route-map <word>", enter), Command("no route-map <word>", drop)]
    for word, permit in (("permit", True), ("deny", False)):
        config += [Command(f"route-map <word> {word}", lambda name, p=permit: enter(name, p)),
                   Command(f"route-map <word> {word} <process>", lambda name, n, p=permit: enter(name, p, n)),
                   Command(f"no route-map <word> {word} <process>", lambda name, n, p=permit: drop(name, p, n))]

    def prepend(text: str) -> None:
        words = text.split()
        if not all(w.isdigit() and 1 <= int(w) <= 4294967295 for w in words):
            raise InvalidInputError(text, column=0, position=99)
        t.step.prepend = tuple(map(int, words))

    steps = []
    for start, kind in (("ip", "prefix_lists"), ("ipv6", "prefix_lists6")):
        def match_lists(text: str, kind: str = kind) -> None:
            names = getattr(t.step, kind)
            names += [name for name in text.split() if name not in names]

        def unmatch(name: str = "", kind: str = kind) -> None:
            setattr(t.step, kind, [n for n in getattr(t.step, kind) if name and n != name])
        steps += [Command(f"match {start} address prefix-list <line>", match_lists),
                  Command(f"no match {start} address prefix-list", unmatch),
                  Command(f"no match {start} address prefix-list <word>", unmatch)]
    steps += [
             Command("set as-path prepend <line>", prepend),
             Command("no set as-path prepend", lambda: setattr(t.step, "prepend", ())),
             Command("no set as-path prepend <line>", lambda _: setattr(t.step, "prepend", ()))]
    for source in ("connected", "static", "ospf", "bgp", "aggregate"):
        steps.append(Command(f"match source-protocol {source}", lambda s=source: setattr(t.step, "source", s)))
    steps.append(Command("no match source-protocol", lambda: setattr(t.step, "source", "")))
    for words, param, name in (("local-preference", "number", "local_pref"), ("metric", "number", "med"),
                               ("weight", "weight", "weight")):
        steps += _both_ways(f"set {words} <{param}>", lambda n, name=name: setattr(t.step, name, n), None)
    return {"config": config, "routemap": steps, "user": [
        Command("show ipv6 prefix-list", lambda: show.prefix_lists(d, None, 6)),
        Command("show ipv6 prefix-list <word>", lambda name: show.prefix_lists(d, name, 6)),
        Command("show ip prefix-list", lambda: show.prefix_lists(d)),
        Command("show ip prefix-list <word>", lambda name: show.prefix_lists(d, name)),
        Command("show route-map", lambda: show.route_maps(d)),
        Command("show route-map <word>", lambda name: show.route_maps(d, name))]}


# --- shared gateways and DHCP relay --------------------------------------------
def _gateways(t: "CiscoTerminal") -> dict[str, list[Command]]:
    d, gateways = t.device, t.device.gateways

    def change(protocol: str, action: Callable[..., Any]) -> Callable[..., None]:
        def run(number: int, *args: Any) -> None:
            t._each(lambda i: action(gateways.group(t._routed(i), protocol, number), *args))
            gateways.sync()
        return run

    def assign(protocol: str, name: str) -> Callable[..., None]:
        return change(protocol, lambda group, value: setattr(group, name, value))

    def remove(protocol: str) -> Callable[[int], None]:
        def run(number: int) -> None:
            for iface in t.targets:
                if (protocol, number) not in iface.gateways:
                    raise TerminalError(f"There is no group {number} on this interface")
                gateways.remove(iface.gateways[protocol, number])
        return run

    def no_ip(group: SharedGateway, *_: Any) -> None:
        gateways.set_ip(group, None)

    def no_track(group: SharedGateway, what: str) -> None:
        group.tracks.pop(what, None)

    def hsrp_timers(group: Any, hello: int, hold: int) -> None:
        if hold <= hello:
            raise TerminalError("Holdtime must be greater than the hello time")
        group.hello, group.hold = hello, hold

    def watched(name: str) -> str:
        """The interface to watch. One that is made by a command may come later, and counts as down until then."""
        made = full_name(name).startswith(("Tunnel", "Loopback", "Null", "Vlan", "Port-channel"))
        return full_name(name) if made else d.interface(name).name

    def follow(group: SharedGateway, what: str, cost: int = 10) -> None:
        group.tracks[what] = cost

    interface = []
    for word, protocol, param, usual in (("standby", "HSRP", "byte", False), ("vrrp", "VRRP", "vrid", True)):
        start = f"{word} <{param}>"

        def add(tail: str, action: Callable[..., None], start: str = start, no: bool = False) -> None:
            interface.append(Command(f"{'no ' if no else ''}{start}{tail}", action))
        add(" ip <ip>", change(protocol, gateways.set_ip))
        add(" ip", change(protocol, no_ip), no=True)
        add(" ip <ip>", change(protocol, no_ip), no=True)
        add("", remove(protocol), no=True)
        add(" priority <rank>", assign(protocol, "priority"))
        reset = assign(protocol, "priority")
        add(" priority", lambda n, reset=reset: reset(n, 100), no=True)
        preempt = assign(protocol, "preempt")
        add(" preempt", lambda n, preempt=preempt: preempt(n, True))
        add(" preempt", lambda n, preempt=preempt: preempt(n, False), no=True)
        track, untrack = change(protocol, follow), change(protocol, no_track)
        add(" track <trackid>", lambda n, x, track=track: track(n, str(x)))
        add(" track <trackid> decrement <rank>", lambda n, x, c, track=track: track(n, str(x), c))
        add(" track <trackid>", lambda n, x, untrack=untrack: untrack(n, str(x)), no=True)
        if protocol == "HSRP":
            add(" track <iface>", lambda n, i, track=track: track(n, watched(i)))
            add(" track <iface> <rank>", lambda n, i, c, track=track: track(n, watched(i), c))
            add(" track <iface>", lambda n, i, untrack=untrack: untrack(n, i), no=True)
            add(" timers <rank> <rank>", change(protocol, hsrp_timers))
            add(" timers", lambda n: change("HSRP", hsrp_timers)(n, 3, 10), no=True)
        else:
            add(" timers advertise <rank>", assign(protocol, "interval"))
            add(" timers advertise", lambda n: assign("VRRP", "interval")(n, 1), no=True)
        name = assign(protocol, "name")
        words = " name <word>" if protocol == "HSRP" else " description <line>"
        add(words, name)
        add(words.rsplit(" ", 1)[0], lambda n, name=name: name(n, ""), no=True)

    def helper(ip: IPv4Address, on: bool) -> None:
        def one(iface: Interface) -> None:
            helpers = t._routed(iface).helpers
            if on and ip not in helpers:
                helpers.append(ip)
            elif not on and ip in helpers:
                helpers.remove(ip)
        t._each(one)

    interface += [Command("ip helper-address <ip>", lambda ip: helper(ip, True)),
                  Command("no ip helper-address <ip>", lambda ip: helper(ip, False)),
                  Command("no ip helper-address", lambda: t._each(lambda i: i.helpers.clear()))]

    def tracked(number: int, name: str) -> None:
        gateways.tracked[number] = watched(name)
        t.mode = "track"

    return {
        "anyif": interface,
        "config": [Command("track <trackid> interface <iface> line-protocol", tracked),
                   Command("no track <trackid>", lambda n: gateways.tracked.pop(n, None) and None)],
        "user": [Command("show standby", lambda: show.standby(d)),
                 Command("show standby brief", lambda: show.standby_brief(d)),
                 Command("show standby <iface>", lambda name: show.standby(d, name)),
                 Command("show vrrp", lambda: show.vrrp(d)), Command("show vrrp brief", lambda: show.vrrp_brief(d)),
                 Command("show track", lambda: show.tracks(d))]}


# --- tunnels ---------------------------------------------------------------------
def _tunnels(t: "CiscoTerminal") -> dict[str, list[Command]]:
    d = t.device
    if d.like != "router":
        return {}

    def tunnel(name: str, value: Any) -> None:
        for iface in t.targets:
            if not isinstance(iface, Tunnel):
                raise InvalidInputError(t._line, column=0, position=1)
            setattr(iface, name, value)
            if d.network:
                iface.check()

    def keepalive(every: int | None, tries: int = 3) -> None:
        for iface in t.targets:
            if not isinstance(iface, Tunnel):
                raise TerminalError("Only tunnels have a keepalive here")
            iface.set_keepalive(every, tries)

    return {
        "config": [Command("interface tunnel <loop>", lambda n: t._interface(f"Tunnel{n}")),
                   Command("interface null 0", lambda: t._interface("Null0")),
                   Command("no interface tunnel <loop>", lambda n: d.remove_interface(f"Tunnel{n}"))],
        "if": [Command("tunnel source <iface>", lambda name: tunnel("source", d.interface(name))),
               Command("tunnel source <ip>", lambda ip: tunnel("source", ip)),
               Command("no tunnel source", lambda: tunnel("source", None)),
               Command("tunnel destination <ip>", lambda ip: tunnel("destination", ip)),
               Command("no tunnel destination", lambda: tunnel("destination", None)),
               Command("keepalive", lambda: keepalive(10)), Command("keepalive <rank>", lambda n: keepalive(n)),
               Command("keepalive <rank> <rank>", lambda n, tries: keepalive(n, tries)),
               Command("no keepalive", lambda: keepalive(None)),
               *_both_ways("tunnel key <number>", lambda n: tunnel("key", n), None)]}


# --- saving ------------------------------------------------------------------------
def running_interface(iface: Interface) -> list[str]:
    out = [f"ip helper-address {ip}" for ip in iface.helpers]
    o = iface.ospf
    device = iface.device
    if o.area is not None and device.ospf:
        out.append(f"ip ospf {device.ospf.number} area {show.area_text(o.area)}")
    if o.network:
        out.append(f"ip ospf network {o.network}")
    for words, value, usual in (("cost", o.cost, None), ("priority", o.priority, 1), ("hello-interval", o.hello, None),
                                ("dead-interval", o.dead, None)):
        if value != usual:
            out.append(f"ip ospf {words} {value}")
    if o.mtu_ignore:
        out.append("ip ospf mtu-ignore")
    out += routing6.running_interface(iface)
    for (protocol, number), group in sorted(iface.gateways.items()):
        start = f"{'standby' if protocol == 'HSRP' else 'vrrp'} {number}"
        if group.ip:
            out.append(f"{start} ip {group.ip}")
        if group.priority != 100:
            out.append(f"{start} priority {group.priority}")
        if protocol == "HSRP":
            if (group.hello, group.hold) != (3, 10):
                out.append(f"{start} timers {group.hello} {group.hold}")
            out += [f"{start} preempt"] if group.preempt else []
        else:
            if group.interval != 1:
                out.append(f"{start} timers advertise {group.interval}")
            out += [] if group.preempt else [f"no {start} preempt"]
        for what, cost in group.tracks.items():
            text = f" {cost}" if not what.isdigit() else f" decrement {cost}"
            out.append(f"{start} track {what}" + (text if cost != 10 else ""))
        if group.name:
            out.append(f"{start} {'name' if protocol == 'HSRP' else 'description'} {group.name}")
    if isinstance(iface, Tunnel):
        out += running_tunnel(iface)[:-1 if iface.protection else None]
        if iface.source:
            out.append(f"tunnel source {iface.source.name if isinstance(iface.source, Interface) else iface.source}")
        if iface.destination:
            out.append(f"tunnel destination {iface.destination}")
        if iface.keepalive:
            out.append(f"keepalive {iface.keepalive[0]} {iface.keepalive[1]}")
        if iface.key is not None:
            out.append(f"tunnel key {iface.key}")
    return out


def _redistributed(options: "Imported") -> str:
    return (f" metric {options.metric}" if options.metric is not None else "") + (
        "" if options.type2 else " metric-type 1") + (" subnets" if options.subnets else "") + (
        f" route-map {options.route_map}" if options.route_map else "")


def _family(p: Peer, version: int) -> list[str]:
    """What is set for a neighbour about the routes of one IP version."""
    rules, start = p.rules(version), f" neighbor {show.upper(p.ip)}"
    out = [f"{start} activate"] if version == 6 and 6 in p.families else \
        [f" no{start} activate"] if version == 4 and 4 not in p.families else []
    return out + [f"{start} {text}" for text, on in (
        ("route-reflector-client", rules.client), ("next-hop-self", rules.next_hop_self),
        ("default-originate", rules.default_originate), (f"weight {rules.weight}", rules.weight),
        (f"prefix-list {rules.list_in} in", rules.list_in), (f"prefix-list {rules.list_out} out", rules.list_out),
        (f"route-map {rules.map_in} in", rules.map_in), (f"route-map {rules.map_out} out", rules.map_out)) if on]


def running(d: Any) -> list[str]:
    """Everything that is not under an interface."""
    out: list[str] = []
    o, b = d.ospf, d.bgp
    out += routing6.running(d)
    if o:
        out += ["!", f"router ospf {o.number}"]
        if o.configured_id:
            out.append(f" router-id {o.configured_id}")
        if o.reference != 100:
            out.append(f" auto-cost reference-bandwidth {o.reference}")
        out += [f" area {show.area_text(a)} stub{' no-summary' if total else ''}" for a, total in o.stubs.items()]
        for source, how in o.redistribute.items():
            out.append(
                f" redistribute {source}{f' {b.asn}' if source == 'bgp' and b else ' 1' if source == 'bgp' else ''}"
                + _redistributed(how)
            )
        if o.passive_default:
            out.append(" passive-interface default")
        out += [f" {'no ' if o.passive_default else ''}passive-interface {name}" for name in sorted(o.passive)]
        out += [f" network {n.network_address} {n.hostmask} area {show.area_text(a)}" for n, a in o.networks]
        if o.default:
            out.append(" default-information originate" + " always" * o.default_always + _redistributed(o.default))
        if (o.distance, o.external_distance) != (d.style.ospf, d.style.ospf_external):
            out.append(f" distance {o.distance}")
            if o.external_distance != o.distance:
                out.append(f" distance ospf external {o.external_distance}")
    if b:
        out += ["!", f"router bgp {b.asn}"]
        if b.configured_id:
            out.append(f" bgp router-id {b.configured_id}")
        out.append(f" {'' if b.log_changes else 'no '}bgp log-neighbor-changes")
        if b.default_local_pref != 100:
            out.append(f" bgp default local-preference {b.default_local_pref}")
        if (b.keepalive, b.hold) != (60, 180):
            out.append(f" timers bgp {b.keepalive} {b.hold}")
        for p in b.peers.values():
            start = f" neighbor {show.upper(p.ip)}"
            out.append(f"{start} remote-as {p.asn}")
            out += [f"{start} {text}" for text, on in (
                (f"description {p.description}", p.description), ("shutdown", p.shutdown),
                (f"ebgp-multihop {p.multihop}", p.multihop != 1),
                (f"update-source {p.source.name if p.source else ''}", p.source),
                (f"timers {p.keepalive} {p.hold}", p.hold is not None)) if on]
        four = [f" network {n.network_address} mask {n.netmask}" for n in b.networks if n.version == 4]
        four += [f" aggregate-address {n.network_address} {n.netmask}{' summary-only' if only else ''}"
                 for n, only in b.aggregates.items() if n.version == 4]
        four += [f" redistribute {s}{f' {o.number if o else 1}' if s == 'ospf' else ''}"
                 + (f" metric {m}" if m is not None else "") for s, m in b.redistribute.items()]
        for p in b.peers.values():
            four += _family(p, 4)
        if b.maximum_paths != 1:
            four.append(f" maximum-paths {b.maximum_paths}")
        six = routing6.running_bgp(d, b)
        for p in b.peers.values():
            six += _family(p, 6)
        if six or any(4 not in p.families for p in b.peers.values()):  # only then is the other one named as well
            out += [" !", " address-family ipv4", *(f" {line}" for line in four), " exit-address-family"]
            out += [" !", " address-family ipv6", *(f" {line}" for line in six), " exit-address-family"] if six else []
        else:
            out += four
    for name, entries in d.policy.prefix_lists.items():
        out += ["!"] + [f"ip prefix-list {name} seq {seq} {entry}" for seq, entry in sorted(entries.rules.items())]
    for name, entries in d.policy.prefix_lists6.items():
        out += ["!"] + [f"ipv6 prefix-list {name} seq {seq} {show.upper(entry)}"
                        for seq, entry in sorted(entries.rules.items())]
    for name, steps in d.policy.route_maps.items():
        for seq, step in sorted(steps.items()):
            out += ["!", f"route-map {name} {'permit' if step.permit else 'deny'} {seq}", *show.step_lines(step, " ")]
    return out
