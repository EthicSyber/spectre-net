"""IPv6 commands of the Cisco-style command line, and what they show and save."""
from __future__ import annotations

import re
from ipaddress import IPv6Address, IPv6Interface, IPv6Network
from typing import TYPE_CHECKING, Any, Callable

from ..access_lists import AccessList6
from ..addresses import solicited_node
from ..errors import InvalidInputError, TerminalError
from ..interfaces import Interface, Port, SubInterface
from .base import table
from .parser import Command
from .rules import expected

if TYPE_CHECKING:
    from ..devices import CiscoDevice
    from .cisco import CiscoTerminal

ROUTED = "router,layer3switch"


def commands(t: "CiscoTerminal") -> dict[str, list[Command]]:
    from .show import access_lists6
    d, v6 = t.device, t.device.stack.v6

    def each(action: Callable[[Interface], Any]) -> Callable[..., None]:
        return lambda: t._each(lambda i: action(t._routed(i)))

    def settings(name: str, value: Any) -> None:
        t._each(lambda i: setattr(t._routed(i).v6, name, value))
        v6.advertise_soon()

    def address(iface: Interface, value: IPv6Interface, eui64: bool = False) -> None:
        t._routed(iface)
        if isinstance(iface, SubInterface) and iface.vlan is None:
            raise TerminalError("IPv6 needs \"encapsulation dot1q\" on this subinterface first")
        v6.add_address(iface, value, eui64=eui64)

    def link_local(value: IPv6Address) -> None:
        if not value.is_link_local:
            raise TerminalError("Invalid link-local address")
        t._each(lambda i: address(i, IPv6Interface((value, 64))))

    def route(network: IPv6Network, via: "IPv6Address | None" = None, name: str | None = None,
              distance: int = 1) -> None:
        if via is not None and via.is_link_local and name is None:
            raise TerminalError("Interface has to be specified for a link-local nexthop")
        out = d.create_interface(name) if name == "Null0" else d.interface(name) if name else None
        v6.add_route(network, via, out, distance)

    def remove_name(name: str) -> None:
        d.resolver.hosts6.pop(name.lower(), None)

    def advertised_dns(text: str) -> None:
        try:
            servers = tuple(IPv6Address(word) for word in text.split())
        except ValueError:
            raise InvalidInputError(text, column=0, position=99) from None
        settings("dns", servers)

    def stop() -> None:
        v6.set_forwarding(False)
        if d.ospf6:
            d.ospf6.close()
            d.ospf6 = None

    lists = d.access_lists6

    def open_list(name: str) -> None:
        if name in d.access_lists:
            raise TerminalError("Access list with this name already exists")
        t.access_list, t.mode = lists.setdefault(name, AccessList6(name)), "acl6"

    def numbered(text: str) -> tuple[str, int | None]:
        """A rule may end with its own number."""
        found = re.fullmatch(r"(.*\S)\s+seq(?:u(?:e(?:n(?:ce?)?)?)?)?\s+(\d{1,10})", text)
        return (found.group(1), int(found.group(2))) if found else (text, None)

    rules = [Command("exit", lambda: t._go("config")), Command("end", lambda: t._go("exec")),
             Command("remark <line>", lambda text: t.access_list.remarks.append(text)),
             Command("no sequence <sequence>", lambda n: t.access_list.remove(n))]
    for word in ("permit", "deny"):
        def helper(text: str, word: str = word) -> list[str]:
            return expected(f"{word} {text}", six=True)

        def add(text: str, number: int | None = None, word: str = word) -> None:
            text, own = numbered(text)
            t.access_list.add(t._read_rule(text, True, f"{word} ", six=True), own or number)

        def remove(text: str, word: str = word) -> None:
            t.access_list.remove(t._read_rule(numbered(text)[0], True, f"{word} ", six=True))
        rules += [Command(f"{word} <line>", add, "", helper), Command(f"no {word} <line>", remove, "", helper),
                  Command(f"sequence <sequence> {word} <line>", lambda n, text, add=add: add(text, n), "", helper)]

    def apply(way: str, name: str) -> None:
        t._each(lambda i: setattr(t._routed(i), f"access_{way}6", name))

    def leave_list(name: str) -> None:
        if lists.pop(name, None) is None:
            raise TerminalError(f"There is no IPv6 access list {name}")

    filters = []
    for way in ("in", "out"):
        filters += [Command(f"ipv6 traffic-filter <word> {way}", lambda name, way=way: apply(way, name), ROUTED),
                    Command(f"no ipv6 traffic-filter <word> {way}", lambda _, way=way: apply(way, ""), ROUTED),
                    Command(f"no ipv6 traffic-filter {way}", lambda way=way: apply(way, ""), ROUTED)]

    interface = [
        *filters,
        Command("ipv6 enable", each(lambda i: v6.set_enabled(i, True))),
        Command("no ipv6 enable", each(lambda i: v6.set_enabled(i, False))),
        Command("ipv6 address <net6>", lambda a: t._each(lambda i: address(i, a))),
        Command("ipv6 address <net6> eui-64", lambda a: t._each(lambda i: address(i, a, True))),
        Command("ipv6 address <ip6> link-local", link_local),
        Command("ipv6 address autoconfig", each(lambda i: v6.set_autoconf(i, True))),
        Command("no ipv6 address autoconfig", each(lambda i: v6.set_autoconf(i, False))),
        Command("no ipv6 address", each(lambda i: v6.remove_address(i))),
        Command("no ipv6 address <net6>", lambda a: t._each(lambda i: v6.remove_address(i, a))),
        Command("no ipv6 address <net6> eui-64", lambda a: t._each(lambda i: v6.remove_address(
            i, next((x.ip for x in i.v6.addresses if x.origin == "eui-64" and x.network == a.network), a.ip)))),
        Command("no ipv6 address <ip6> link-local", lambda a: t._each(lambda i: v6.remove_address(i, a))),
        Command("ipv6 mtu <mtu6>", lambda n: t._each(lambda i: setattr(i, "mtu", n))),
        Command("ipv6 nd ra suppress", lambda: settings("suppress", True), ROUTED),
        Command("no ipv6 nd ra suppress", lambda: settings("suppress", False), ROUTED),
        Command("ipv6 nd ra interval <rainterval>", lambda n: settings("interval", n), ROUTED),
        Command("no ipv6 nd ra interval", lambda: settings("interval", 200), ROUTED),
        Command("ipv6 nd ra lifetime <ralifetime>", lambda n: settings("lifetime", n), ROUTED),
        Command("no ipv6 nd ra lifetime", lambda: settings("lifetime", 1800), ROUTED),
        Command("ipv6 nd ra dns server <line>", advertised_dns, ROUTED),
        Command("no ipv6 nd ra dns server", lambda: settings("dns", ()), ROUTED),
        *(Command(f"{no}ipv6 nd {word}-config-flag", lambda name=name, on=not no: settings(name, on), ROUTED)
          for word, name in (("managed", "managed"), ("other", "other")) for no in ("", "no ")),
    ]
    config = [
        Command("ipv6 access-list <word>", open_list, ROUTED),
        Command("no ipv6 access-list <word>", leave_list, ROUTED),
        Command("ipv6 unicast-routing", lambda: v6.set_forwarding(True), ROUTED),
        Command("no ipv6 unicast-routing", stop, ROUTED),
        Command("ipv6 route <net6route> <ip6>", lambda n, via: route(n, via), ROUTED),
        Command("ipv6 route <net6route> <ip6> <distance>", lambda n, via, x: route(n, via, None, x), ROUTED),
        Command("ipv6 route <net6route> <iface>", lambda n, i: route(n, None, i), ROUTED),
        Command("ipv6 route <net6route> <iface> <distance>", lambda n, i, x: route(n, None, i, x), ROUTED),
        Command("ipv6 route <net6route> <iface> <ip6>", lambda n, i, via: route(n, via, i), ROUTED),
        Command("ipv6 route <net6route> <iface> <ip6> <distance>", lambda n, i, via, x: route(n, via, i, x), ROUTED),
        Command("no ipv6 route <net6route>", lambda n: v6.remove_route(n), ROUTED),
        Command("no ipv6 route <net6route> <ip6>", lambda n, via: v6.remove_route(n, via), ROUTED),
        Command("no ipv6 route <net6route> <iface> <ip6>", lambda n, _, via: v6.remove_route(n, via), ROUTED),
        Command("no ipv6 route <net6route> <iface>", lambda n, _: v6.remove_route(n), ROUTED),
        Command("ipv6 host <word> <ip6>", lambda name, ip: d.resolver.add_host(name, str(ip))),
        Command("no ipv6 host <word>", remove_name),
    ]
    both = [
        Command("ping ipv6 <word>", lambda name: t._ping(name, version=6)),
        Command("traceroute ipv6 <word>", lambda name: t._traceroute(name, version=6)),
        Command("show ipv6 interface", lambda: show_interface(d)),
        Command("show ipv6 interface brief", lambda: show_brief(d)),
        Command("show ipv6 interface <iface>", lambda name: show_interface(d, name)),
        Command("show ipv6 neighbors", lambda: show_neighbours(d)),
        Command("show ipv6 route", lambda: show_routes(d)),
        *(Command(f"show ipv6 route {word}", lambda codes=codes: show_routes(d, codes)) for word, codes in (
            ("connected", ("C",)), ("static", ("S",)), ("ospf", ("O", "O IA", "O E1", "O E2")), ("bgp", ("B",)))),
        Command("show ipv6 route <ip6>", lambda ip: show_route(d, ip)),
        Command("show ipv6 access-list", lambda: access_lists6(d), ROUTED),
        Command("show ipv6 access-list <word>", lambda name: access_lists6(d, name), ROUTED),
        Command("show ipv6 routers", lambda: show_routers(d)),
    ]
    return {"config": config, "if": interface, "range": interface, "subif": interface, "user": both, "acl6": rules,
            "exec": [*both, Command("clear ipv6 access-list counters", t._clear_hits, ROUTED),
                     Command("clear ipv6 neighbors", v6.clear_neighbours)]}


def upper(ip: Any) -> str:
    """IOS prints IPv6 addresses in capitals."""
    return str(ip).upper()


def _link(d: "CiscoDevice", iface: Interface) -> Any:
    return d.stack.v6.links.get(iface)


def show_brief(d: "CiscoDevice") -> str:
    from .show import _ordered, _status
    out = []
    for i in _ordered(d):
        status, protocol = _status(i)
        out.append(f"{i.name:<23}[{status}/{protocol.split()[0]}]")
        link = _link(d, i)
        found = [upper(link.ip)] if link else []
        found += [upper(a.ip) for a in i.v6.addresses]
        out += [f"    {text}" for text in found or ["unassigned"]]
    return "\n".join(out)


def show_interface(d: "CiscoDevice", name: str | None = None) -> str:
    from .show import _status
    out = []
    for i in [d.interface(name)] if name else d.stack.v6.interfaces:
        if not i.v6.active:
            continue
        status, protocol = _status(i)
        out.append(f"{i.name} is {status}, line protocol is {protocol.split()[0]}")
        link = _link(d, i)
        marks = {"tentative": " [TEN]", "duplicate": " [DUP]"}
        out.append(f"  IPv6 is {'enabled' if i.is_up else 'tentative'}, link-local address is "
                   + (upper(link.ip) + marks.get(link.state, "") if link else "unassigned"))
        out.append("  No Virtual link-local address(es):")
        if i.v6.autoconf:
            out.append("  Stateless address autoconfig enabled")
        out.append("  Global unicast address(es):" if i.v6.addresses else "  No global unicast address is configured")
        for a in i.v6.addresses:
            kind = {"eui-64": " [EUI]", "auto": " [EUI/CAL/PRE]", "prefix": " [CAL/PRE]"}.get(a.origin, "")
            out.append(f"    {upper(a.ip)}, subnet is {upper(a.network)}{kind}{marks.get(a.state, '')}")
        groups = ["FF02::1"] + ["FF02::2"] * d.stack.v6.forwarding
        groups += dict.fromkeys(upper(solicited_node(a.ip)) for a in [*i.v6.addresses, *([link] if link else [])])
        out += [f"  {word} access list {name}" for word, name in (("Input features: Access List\n  Inbound", i.access_in6),
                                                                 ("Output features: Access List\n  Outgoing", i.access_out6)) if name]
        out += ["  Joined group address(es):", *(f"    {g}" for g in groups), f"  MTU is {i.mtu} bytes",
                "  ND DAD is enabled, number of DAD attempts: 1"]
        if d.stack.v6.forwarding and i.has_neighbours:
            out += [f"  ND router advertisements are {'suppressed' if i.v6.suppress else 'sent every'}"
                    + ("" if i.v6.suppress else f" {i.v6.interval} seconds"),
                    f"  ND router advertisements live for {i.v6.lifetime} seconds",
                    "  Hosts use " + ("DHCP" if i.v6.managed else "stateless autoconfig") + " for addresses."]
            out += ["  Hosts use DHCP to obtain other configuration."] * i.v6.other
    return "\n".join(out)


def show_neighbours(d: "CiscoDevice") -> str:
    rows = [("IPv6 Address", "Age", "Link-layer Addr", "State", "Interface")]
    for (iface, ip), n in sorted(d.stack.v6.neighbours.items(), key=lambda e: (e[0][0].name, e[0][1])):
        age = int(d.clock.now - n.confirmed)
        state = "REACH" if age < 30 and not n.probes else "PROBE" if n.probes else "STALE"
        rows.append((upper(ip), "-" if n.static else age // 60, n.mac.cisco, state, iface.short))
    return table(rows, (40, 4, 16, 6, 12))


def show_routers(d: "CiscoDevice") -> str:
    now = d.clock.now
    return "\n".join(f"Router {upper(ip)} on {iface.name}, lifetime {int(until - now)} sec"
                     for (iface, ip), until in d.stack.v6.routers.items() if until > now)


def show_routes(d: "CiscoDevice", only: "tuple[str, ...] | None" = None) -> str:
    v6 = d.stack.v6
    routes = [r for r in v6.routes() if only is None or r.source in only]
    entries = []
    for r in routes:
        if r.source == "C":
            entries.append(
                (r.network, [f"C   {upper(r.network)} [0/0]", f"     via {r.interface.name}, directly connected"])
            )
            entries += [
                (IPv6Network(a.ip), [f"L   {upper(a.ip)}/128 [0/0]", f"     via {r.interface.name}, receive"])
                for a in r.interface.v6.addresses
                if a.network == r.network and a.prefix < 128 and a.state == "preferred"
            ]
        else:
            code = {"RA": "ND", "O IA": "OI", "O E1": "OE1", "O E2": "OE2"}.get(r.source, r.source)
            how = f"     via {upper(r.next_hop)}" if r.next_hop else f"     via {r.interface.name}, directly connected"
            how += f", {r.interface.name}" if r.next_hop and r.interface else ""
            if entries and entries[-1][0] == r.network:
                entries[-1][1].append(how)
            else:
                entries.append((r.network, [f"{code:<4}{upper(r.network)} [{r.distance}/{r.metric}]", how]))
    if only is None:
        entries.append((IPv6Network("ff00::/8"), ["L   FF00::/8 [0/0]", "     via Null0, receive"]))
    out = [f"IPv6 Routing Table - default - {len(entries)} entries",
           "Codes: C - Connected, L - Local, S - Static, B - BGP, ND - ND Default, NDp - ND Prefix",
           "       O - OSPF Intra, OI - OSPF Inter, OE1 - OSPF ext 1, OE2 - OSPF ext 2"]
    for _, text in entries:
        out += text
    return "\n".join(out)


def show_route(d: "CiscoDevice", ip: IPv6Address) -> str:
    """The way to one address."""
    found = d.stack.v6._matching(ip)
    if not found:
        return "% Route not found"
    r = found[0]
    known = {"C": "connected", "S": "static", "RA": "ND", "B": f"bgp {d.bgp.asn if d.bgp else ''}"}
    via = known.get(r.source, f"ospf {d.ospf6.number if d.ospf6 else ''}").strip()
    kind = {"O": ", type intra area", "O IA": ", type inter area", "O E1": ", type extern 1",
            "O E2": ", type extern 2"}.get(r.source, "")
    out = [f"Routing entry for {upper(r.network)}",
           f'  Known via "{via}", distance {r.distance}, metric {r.metric}{kind}',
           f"  Route count is {len(found)}/{len(found)}, share count 0", "  Routing paths:"]
    for way in found:
        out.append("    " + (f"{upper(way.next_hop)}" + (f", {way.interface.name}" if way.interface else "")
                             if way.next_hop else f"directly connected via {way.interface.name}"))
    return "\n".join(out)


def running_interface(iface: Interface) -> list[str]:
    if isinstance(iface, Port) and iface.switched:
        return []
    v6 = iface.v6
    out = [f"ipv6 address {upper(v6.link_local)} link-local"] if v6.link_local else []
    for a in v6.addresses:
        if a.origin == "eui-64":
            out.append(f"ipv6 address {upper(a.network)} eui-64")
        elif a.origin == "manual":
            out.append(f"ipv6 address {upper(a)}")
    if v6.autoconf:
        out.append("ipv6 address autoconfig")
    if v6.enabled:
        out.append("ipv6 enable")
    if v6.suppress:
        out.append("ipv6 nd ra suppress")
    if v6.interval != 200:
        out.append(f"ipv6 nd ra interval {v6.interval}")
    if v6.lifetime != 1800:
        out.append(f"ipv6 nd ra lifetime {v6.lifetime}")
    if v6.dns:
        out.append("ipv6 nd ra dns server " + " ".join(map(upper, v6.dns)))
    out += [f"ipv6 nd {word}-config-flag" for word, on in (("managed", v6.managed), ("other", v6.other)) if on]
    return out + [f"ipv6 traffic-filter {name} {way}" for name, way in ((iface.access_in6, "in"), (iface.access_out6, "out"))
                  if name]


def running_lists(d: "CiscoDevice") -> list[str]:
    out = []
    for access_list in d.access_lists6.values():
        out += ["!", f"ipv6 access-list {access_list.name}", *(f" {line}" for line in access_list.lines()), "!"]
    return out


def running_routes(d: "CiscoDevice") -> list[str]:
    out = []
    for r in d.stack.v6.static_routes:
        via = " ".join(v for v in (r.interface and r.interface.name, r.next_hop and upper(r.next_hop)) if v)
        out.append(f"ipv6 route {upper(r.network)} {via}" + (f" {r.distance}" if r.distance != 1 else ""))
    return out
