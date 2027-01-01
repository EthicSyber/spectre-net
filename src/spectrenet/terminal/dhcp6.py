"""DHCP for IPv6 on the Cisco-style command line: pools, networks given away, clients and relays."""
from __future__ import annotations

from ipaddress import IPv6Address, IPv6Interface, IPv6Network
from typing import TYPE_CHECKING, Any

from ..errors import InvalidInputError, TerminalError
from ..interfaces import Interface
from ..packets.dhcp6 import duid_of
from ..services.dhcp6 import MONTH, WEEK, Dhcp6Client, Dhcp6Pool, Dhcp6Server
from .ipv6 import ROUTED, upper
from .parser import Command
from .show import clock_text

if TYPE_CHECKING:
    from ..devices import CiscoDevice
    from .cisco import CiscoTerminal


def _seconds(text: str) -> int:
    if text == "infinite":
        return 0xFFFFFFFF
    if not text.isdigit() or not 60 <= int(text) <= 0xFFFFFFFF:
        raise InvalidInputError(text, column=0, position=99)
    return int(text)


def commands(t: "CiscoTerminal") -> dict[str, list[Command]]:
    d, v6 = t.device, t.device.stack.v6

    def server() -> Dhcp6Server:
        if not d.dhcp6_server:
            d.dhcp6_server = Dhcp6Server(d)
        return d.dhcp6_server

    def open_pool(name: str) -> None:
        t.pool, t.mode = server().pools.setdefault(name, Dhcp6Pool(name)), "dhcp6"

    def close_pool(name: str) -> None:
        if server().pools.pop(name, None) is None:
            raise TerminalError(f"Pool {name} is not in the database.")

    def prefix(network: "IPv6Network | None", valid: str = str(MONTH), preferred: str = str(WEEK)) -> None:
        long, short = _seconds(valid), _seconds(preferred)
        if short > long:
            raise TerminalError("Preferred lifetime must not be longer than the valid lifetime")
        t.pool.network, t.pool.valid, t.pool.preferred = network, long, short

    def dns(ip: IPv6Address, on: bool = True) -> None:
        t.pool.dns = tuple(x for x in t.pool.dns if x != ip) + (ip,) * on

    def phones(text: str) -> None:
        try:
            t.pool.tftp = tuple(map(IPv6Address, text.split()))
        except ValueError:
            raise InvalidInputError(text, column=0, position=99) from None

    def delegate(name: str, valid: str | None = None, preferred: str | None = None) -> None:
        t.pool.delegate = name
        if valid and preferred:
            prefix(t.pool.network, valid, preferred)

    def local(name: str, whole: IPv6Network, size: str) -> None:
        if not size.isdigit() or not whole.prefixlen <= int(size) <= 128:
            raise TerminalError("The assigned length must be at least that of the prefix, and at most 128")
        d.local_pools6[name] = whole, int(size)

    def serve(name: str = "", rapid: bool = False) -> None:
        for iface in t.targets:
            t._routed(iface)
            server().interfaces[iface.name] = "" if name == "automatic" else name
            server().rapid = server().rapid - {iface.name} | {iface.name} if rapid else server().rapid - {iface.name}

    def unserve() -> None:
        for iface in t.targets if d.dhcp6_server else ():
            d.dhcp6_server.interfaces.pop(iface.name, None)
            d.dhcp6_server.rapid.discard(iface.name)

    def relay(ip: IPv6Address, out: str = "") -> None:
        from ..services.dhcp6 import open_ports
        if ip.is_link_local and not out:
            raise TerminalError("Interface has to be specified for a link-local address")
        for iface in t.targets:
            entry = ip, d.interface(out).name if out else ""
            relays = t._routed(iface).v6.relays
            if entry not in relays:
                relays.append(entry)
        open_ports(d)

    def no_relay(ip: "IPv6Address | None" = None, _: str = "") -> None:
        for iface in t.targets:
            iface.v6.relays = [r for r in iface.v6.relays if ip not in (None, r[0])]

    def client(iface: Interface) -> Dhcp6Client | None:
        found = d.dhcp6_clients.get(iface.name)
        return found if found and not found.hinted else None

    def ask(address: "bool | None" = None, prefix: "str | None" = None, rapid: "bool | None" = None) -> None:
        for iface in t.targets:
            old = client(t._routed(iface))
            d.ask_dhcp6(iface.name, (old.address if old else False) if address is None else address,
                        (old.prefix if old else "") if prefix is None else prefix,
                        (old.rapid if old else False) if rapid is None else rapid)

    def part(name: str, value: IPv6Interface) -> None:
        for iface in t.targets:
            d.use_prefix(t._routed(iface).name, name, str(value))

    def no_part(name: str, value: IPv6Interface) -> None:
        for iface in t.targets:
            iface.v6.from_prefix = [p for p in iface.v6.from_prefix if p != (name, value)]
            v6.split_prefixes(iface)

    def clear(*_: Any) -> None:
        if d.dhcp6_server:
            d.dhcp6_server.reset()
            for net in [n for n, r in v6.delegated.items() if r.next_hop]:
                del v6.delegated[net]

    interface = [
        Command("ipv6 address dhcp", lambda: ask(address=True, rapid=False), ROUTED),
        Command("ipv6 address dhcp rapid-commit", lambda: ask(address=True, rapid=True), ROUTED),
        Command("no ipv6 address dhcp", lambda: ask(address=False), ROUTED),
        Command("ipv6 dhcp client pd <word>", lambda name: ask(prefix=name, rapid=False), ROUTED),
        Command("ipv6 dhcp client pd <word> rapid-commit", lambda name: ask(prefix=name, rapid=True), ROUTED),
        Command("no ipv6 dhcp client pd", lambda: ask(prefix=""), ROUTED),
        Command("no ipv6 dhcp client pd <word>", lambda _: ask(prefix=""), ROUTED),
        Command("ipv6 address <word> <net6>", part, ROUTED),
        Command("no ipv6 address <word> <net6>", no_part, ROUTED),
        Command("ipv6 dhcp server <word>", serve, ROUTED),
        Command("ipv6 dhcp server <word> rapid-commit", lambda name: serve(name, True), ROUTED),
        Command("no ipv6 dhcp server", unserve, ROUTED), Command("no ipv6 dhcp server <word>", lambda _: unserve(), ROUTED),
        Command("ipv6 dhcp relay destination <ip6>", relay, ROUTED),
        Command("ipv6 dhcp relay destination <ip6> <iface>", relay, ROUTED),
        Command("no ipv6 dhcp relay destination", no_relay, ROUTED),
        Command("no ipv6 dhcp relay destination <ip6>", no_relay, ROUTED),
        Command("no ipv6 dhcp relay destination <ip6> <iface>", no_relay, ROUTED),
    ]
    both = [Command("show ipv6 dhcp", lambda: "This device's DHCPv6 unique identifier(DUID): " + _duid(duid_of(d.base_mac)),
                    ROUTED),
            Command("show ipv6 dhcp binding", lambda: show_bindings(d), ROUTED),
            Command("show ipv6 dhcp pool", lambda: show_pools(d), ROUTED),
            Command("show ipv6 dhcp interface", lambda: show_interfaces(d), ROUTED),
            Command("show ipv6 dhcp interface <iface>", lambda name: show_interfaces(d, name), ROUTED),
            Command("show ipv6 general-prefix", lambda: show_prefixes(d), ROUTED)]
    return {
        "config": [Command("ipv6 dhcp pool <word>", open_pool, ROUTED), Command("no ipv6 dhcp pool <word>", close_pool, ROUTED),
                   Command("ipv6 local pool <word> <net6route> <word>", local, ROUTED),
                   Command("no ipv6 local pool <word>", lambda name: d.local_pools6.pop(name, None) and None, ROUTED)],
        "dhcp6": [Command("exit", lambda: t._go("config")), Command("end", lambda: t._go("exec")),
                  Command("address prefix <net6route>", prefix),
                  Command("address prefix <net6route> lifetime <word> <word>", prefix),
                  Command("no address prefix <net6route>", lambda _: prefix(None)), Command("no address prefix", lambda: prefix(None)),
                  Command("dns-server <ip6>", dns), Command("no dns-server <ip6>", lambda ip: dns(ip, False)),
                  Command("domain-name <word>", lambda name: setattr(t.pool, "domain", name)),
                  Command("no domain-name", lambda: setattr(t.pool, "domain", "")),
                  Command("no domain-name <word>", lambda _: setattr(t.pool, "domain", "")),
                  Command("vendor-specific 9", lambda: t._go("dhcp6phones")),
                  Command("no vendor-specific 9", lambda: setattr(t.pool, "tftp", ())),
                  Command("prefix-delegation pool <word>", delegate),
                  Command("prefix-delegation pool <word> lifetime <word> <word>", delegate),
                  Command("no prefix-delegation pool <word>", lambda _: setattr(t.pool, "delegate", ""))],
        "dhcp6phones": [Command("exit", lambda: t._go("dhcp6")), Command("end", lambda: t._go("exec")),
                        Command("suboption 1 address <line>", phones),
                        Command("no suboption 1", lambda: setattr(t.pool, "tftp", ()))],
        "if": interface, "range": interface, "subif": interface, "user": both,
        "exec": [*both, Command("clear ipv6 dhcp binding", clear, ROUTED), Command("clear ipv6 dhcp binding <word>", clear, ROUTED)],
    }


def _duid(value: bytes) -> str:
    return value.hex().upper()


def show_bindings(d: "CiscoDevice") -> str:
    out: list[str] = []
    before = None
    for b in sorted(d.dhcp6_server.active(), key=lambda b: (b.client, str(b.what))) if d.dhcp6_server else []:
        pool = d.dhcp6_server.pools.get(b.pool) or Dhcp6Pool(b.pool)
        if b.client != before:
            out += [f"Client: {upper(b.at)}", f"  DUID: {_duid(b.client)}"]
            before = b.client
        network = isinstance(b.what, IPv6Network)
        out += [f"  IA {'PD' if network else 'NA'}: IA ID 0x{b.number:08X}, T1 {pool.preferred // 2}, T2 {pool.preferred * 4 // 5}",
                f"    {'Prefix' if network else 'Address'}: {upper(b.what)}",
                f"            preferred lifetime {pool.preferred}, valid lifetime {pool.valid}",
                f"            expires at {clock_text(d, b.expires).rsplit('.', 1)[0]} ({int(b.expires - d.clock.now)} seconds)"]
    return "\n".join(out)


def show_pools(d: "CiscoDevice") -> str:
    out = []
    for pool in d.dhcp6_server.pools.values() if d.dhcp6_server else []:
        mine = [b for b in d.dhcp6_server.active() if b.pool == pool.name and b.client]
        out.append(f"DHCPv6 pool: {pool.name}")
        if pool.network:
            used = sum(isinstance(b.what, IPv6Address) for b in mine)
            out.append(f"  Address allocation prefix: {upper(pool.network)} valid {pool.valid} preferred {pool.preferred} "
                       f"({used} in use, 0 conflicts)")
        if pool.delegate:
            out += [f"  Prefix pool: {pool.delegate}",
                    f"               preferred lifetime {pool.preferred}, valid lifetime {pool.valid}"]
        out += [f"  DNS server: {upper(ip)}" for ip in pool.dns]
        if pool.domain:
            out.append(f"  Domain name: {pool.domain}")
        out.append(f"  Active clients: {len({b.client for b in mine})}")
    return "\n".join(out)


def _period(seconds: float) -> str:
    minutes, rest = divmod(max(0, int(seconds)), 60)
    hours, minutes = divmod(minutes, 60)
    days, hours = divmod(hours, 24)
    return f"{days}d{hours:02d}h" if days else f"{hours:02d}:{minutes:02d}:{rest:02d}"


def show_interfaces(d: "CiscoDevice", only: str | None = None) -> str:
    out: list[str] = []
    for i in [d.interface(only)] if only else d.stack.v6.interfaces:
        server = d.dhcp6_server
        c = d.dhcp6_clients.get(i.name)
        if server and (server.everywhere or i.name in server.interfaces):
            out += [f"{i.name} is in server mode", f"  Using pool: {server.interfaces.get(i.name) or 'automatic'}",
                    "  Preference value: 0", "  Hint from client: ignored",
                    f"  Rapid-Commit: {'enabled' if server.everywhere or i.name in server.rapid else 'disabled'}"]
        if i.v6.relays:
            out += [f"{i.name} is in relay mode", "  Relay destinations:"]
            out += [f"    {upper(ip)}" + (f" via {name}" if name else "") for ip, name in i.v6.relays]
        if c:
            state = {"BOUND": "OPEN", "INIT": "IDLE"}.get(c.state, c.state)
            out.append(f"{i.name} is in client mode")
            out += [f"  {word} State is {state}" for word, on in (("Prefix", c.prefix), ("Address", c.address)) if on]
            if c.lease:
                first, second = c._times()
                out += [f"  Renew will be sent in {_period(c.obtained + first - d.clock.now)}", "  List of known servers:",
                        f"    Reachable via address: {upper(c.reached)}", f"    DUID: {_duid(c.server)}", "    Preference: 0",
                        "    Configuration parameters:"]
                for prefixes in (False, True):
                    for g in c.granted(prefixes):
                        out += [f"      IA {'PD' if prefixes else 'NA'}: IA ID 0x{c.number:08X}, T1 {first}, T2 {second}",
                                f"        {'Prefix' if prefixes else 'Address'}: {upper(g.what)}" + "/128" * (not prefixes),
                                f"                preferred lifetime {g.preferred}, valid lifetime {g.valid}"]
                out += [f"      DNS server: {upper(ip)}" for ip in c.dns]
                out += [f"      Domain name: {c.lease.domain}"] * bool(c.lease.domain)
            out += [f"  Prefix name: {c.prefix}"] * bool(c.prefix)
            out.append(f"  Rapid-Commit: {'enabled' if c.rapid else 'disabled'}")
    return "\n".join(out)


def show_prefixes(d: "CiscoDevice") -> str:
    out = []
    for name, network in d.stack.v6.prefixes.items():
        out += [f"IPv6 Prefix {name}, acquired via DHCP PD", f"  {upper(network)} Valid lifetime"
                f" {next((g.valid for c in d.dhcp6_clients.values() for g in c.granted(True) if g.what == network), 0)}"]
        out += [f"   {i.name} (Address command)" for i in d.stack.v6.interfaces if any(n == name for n, _ in i.v6.from_prefix)]
    return "\n".join(out)


def running(d: "CiscoDevice") -> list[str]:
    out = []
    for pool in d.dhcp6_server.pools.values() if d.dhcp6_server else []:
        long = "" if (pool.valid, pool.preferred) == (MONTH, WEEK) else " lifetime " + " ".join(
            "infinite" if n == 0xFFFFFFFF else str(n) for n in (pool.valid, pool.preferred))
        out += ["!", f"ipv6 dhcp pool {pool.name}"]
        out += [f" address prefix {upper(pool.network)}{long}"] * bool(pool.network)
        out += [f" prefix-delegation pool {pool.delegate}{'' if pool.network else long}"] * bool(pool.delegate)
        out += [f" dns-server {upper(ip)}" for ip in pool.dns]
        out += [f" domain-name {pool.domain}"] * bool(pool.domain)
        out += [" vendor-specific 9", "  suboption 1 address " + " ".join(map(upper, pool.tftp))] * bool(pool.tftp)
    out += ["!"] * bool(out)
    return out + [f"ipv6 local pool {name} {upper(net)} {size}" for name, (net, size) in d.local_pools6.items()]


def running_interface(d: "CiscoDevice", iface: Interface) -> list[str]:
    client, server = d.dhcp6_clients.get(iface.name), d.dhcp6_server
    out = [f"ipv6 address {name} {upper(rest)}" for name, rest in iface.v6.from_prefix]
    if client and not client.hinted:
        quick = " rapid-commit" * client.rapid
        out += [f"ipv6 address dhcp{quick}"] * client.address + [f"ipv6 dhcp client pd {client.prefix}{quick}"] * bool(client.prefix)
    if server and iface.name in server.interfaces:
        out.append(f"ipv6 dhcp server {server.interfaces[iface.name] or 'automatic'}" + " rapid-commit" * (iface.name in server.rapid))
    elif server and server.everywhere and any(p.network in [a.network for a in iface.v6.addresses] for p in server.pools.values()):
        out.append("ipv6 dhcp server automatic rapid-commit")
    return out + [f"ipv6 dhcp relay destination {upper(ip)}" + (f" {name}" if name else "") for ip, name in iface.v6.relays]
