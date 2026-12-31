"""Commands for lines to a provider and between sites: PPPoE logins, dialers, and serial lines."""
from __future__ import annotations

from ipaddress import IPv4Address
from typing import TYPE_CHECKING, Any, Callable

from ..errors import InvalidInputError, TerminalError
from ..interfaces import Interface, Port, SubInterface
from ..ppp import PppInterface
from ..pppoe import Dialer, VirtualAccess, VirtualTemplate, pppoe_of
from ..serial_line import SerialPort
from .base import table
from .parser import Command

if TYPE_CHECKING:
    from ..devices import CiscoDevice
    from .cisco import CiscoTerminal

PROMPTS = {"bba": "(config-bba-group)#"}
CLOCK_RATES = (1200, 2400, 4800, 9600, 19200, 38400, 56000, 64000, 128000, 148000, 500000, 800000, 1000000, 1300000,
               2000000, 4000000, 8000000)


def commands(t: "CiscoTerminal") -> dict[str, list[Command]]:
    d = t.device
    if d.like != "router":
        return {}

    def on(kinds: Any, action: Callable[[Any], Any]) -> None:
        for iface in t.targets:
            if not isinstance(iface, kinds):
                raise InvalidInputError(t._line, column=0, position=1)
            action(iface)

    def put(kinds: Any, name: str, value: Any) -> None:
        def change(iface: Any) -> None:
            setattr(iface, name, value)
            _again(iface)
        on(kinds, change)

    def dial(number: int | None) -> None:
        """Log in through this port with whichever dialer has the same pool number."""
        for iface in t.targets:
            if not isinstance(iface, (Port, SubInterface)) or isinstance(iface, SerialPort):
                raise InvalidInputError(t._line, column=0, position=1)
            pppoe_of(d).drop_client(iface)
            iface.dial_pool = number or 0
        _match_up(d)

    def dialer_pool(number: int) -> None:
        on(Dialer, lambda i: setattr(i, "pool", number))
        _match_up(d)

    def serve(yes: bool) -> None:
        for iface in t.targets:
            if not isinstance(iface, (Port, SubInterface)) or isinstance(iface, SerialPort):
                raise InvalidInputError(t._line, column=0, position=1)
            lines = pppoe_of(d)
            (lines.serving.add if yes else lines.serving.discard)(iface.name)

    def group() -> None:
        pppoe_of(d)
        t.mode = "bba"

    def template(number: int) -> None:
        pppoe_of(d).template = number

    def user(name: str, password: str) -> None:
        d.users[name] = password

    def pool(name: str, low: IPv4Address, high: IPv4Address | None = None) -> None:
        high = high or low
        if high < low or int(high) - int(low) > 65535:
            raise TerminalError("Bad IP range, " + f"{low} - {high}")
        d.local_pools[name] = (low, high)

    def authentication(text: str) -> None:
        words = [w for w in text.lower().split() if w != "callin"]
        if not words or not set(words) <= {"chap", "pap"}:
            raise InvalidInputError(t._line, column=0, position=99)
        put((VirtualTemplate, Dialer, SerialPort), "auth", tuple(words))

    def borrow(name: str | None) -> None:
        source = d.interface(name) if name else None
        if source and any(source is i for i in t.targets):
            raise TerminalError("Cannot use an interface to number itself")
        on((VirtualTemplate, PppInterface), lambda i: setattr(i, "unnumbered", source))

    def negotiated(yes: bool) -> None:
        def change(iface: Dialer) -> None:
            d.set_ip(iface.name, None)
            iface.negotiated = yes
            _again(iface)
        on(Dialer, change)

    def encapsulation(how: str) -> None:
        def change(iface: Interface) -> None:
            if isinstance(iface, SerialPort) and iface.encapsulation != how:
                iface.set_encapsulation(how)
        on((SerialPort, Dialer, VirtualTemplate) if how == "ppp" else SerialPort, change)

    def rate(number: int) -> None:
        if number not in CLOCK_RATES:
            raise TerminalError("Unsupported clock rate. Try one of " + ", ".join(map(str, CLOCK_RATES)))
        on(SerialPort, lambda i: setattr(i, "clock_rate", number))

    def both(name: str, value: str) -> None:
        put((Dialer, SerialPort), name, value)

    def pap(name: str, password: str) -> None:
        both("pap_user", name)
        both("pap_password", password)

    def shape(name: str, value: Any) -> None:
        for iface in t.targets:
            setattr(t._routed(iface), name, value)

    def clear() -> None:
        for client in d.pppoe.clients if d.pppoe else []:
            client.stop()
            client.look()
        for line in list(d.pppoe.lines.values()) if d.pppoe else []:
            line.session.close("cleared")

    dns = "ppp ipcp dns"
    table_if = [
        Command("pppoe enable", lambda: serve(True)), Command("pppoe enable group global", lambda: serve(True)),
        Command("no pppoe enable", lambda: serve(False)),
        Command("pppoe-client dial-pool-number <byte>", dial),
        Command("pppoe-client dial-pool-number <byte> dial-on-demand", dial),
        Command("no pppoe-client dial-pool-number <byte>", lambda n: dial(None)),
        Command("no pppoe-client", lambda: dial(None)),
        Command("dialer pool <byte>", dialer_pool), Command("no dialer pool", lambda: dialer_pool(0)),
        Command("no dialer pool <byte>", lambda n: dialer_pool(0)),
        Command("dialer-group <byte>", lambda n: None), Command("dialer idle-timeout <seconds0>", lambda n: None),
        Command("ip address negotiated", lambda: negotiated(True)),
        Command("no ip address negotiated", lambda: negotiated(False)),
        Command("ip unnumbered <iface>", borrow), Command("no ip unnumbered", lambda: borrow(None)),
        Command("encapsulation ppp", lambda: encapsulation("ppp")),
        Command("encapsulation hdlc", lambda: encapsulation("hdlc")),
        Command("no encapsulation", lambda: encapsulation("hdlc")),
        Command("no encapsulation ppp", lambda: encapsulation("hdlc")),
        Command("clock rate <number>", rate),
        Command("no clock rate", lambda: on(SerialPort, lambda i: setattr(i, "clock_rate", 0))),
        Command("ppp authentication <line>", authentication, "", lambda text: [
            w for w in ("chap", "pap") if w.startswith(text)]),
        Command("no ppp authentication", lambda: put((VirtualTemplate, Dialer, SerialPort), "auth", ())),
        Command("ppp chap hostname <word>", lambda name: both("user", name)),
        Command("no ppp chap hostname", lambda: both("user", "")),
        Command("ppp chap password <word>", lambda word: both("password", word)),
        Command("ppp chap password 0 <word>", lambda word: both("password", word)),
        Command("no ppp chap password", lambda: both("password", "")),
        Command("ppp pap sent-username <word> password <word>", pap),
        Command("ppp pap sent-username <word> password 0 <word>", pap),
        Command("no ppp pap sent-username", lambda: pap("", "")),
        Command(f"{dns} request", lambda: put(Dialer, "want_dns", True)),
        Command(f"no {dns} request", lambda: put(Dialer, "want_dns", False)),
        Command(f"{dns} <ip>", lambda ip: put(VirtualTemplate, "dns", (ip,))),
        Command(f"{dns} <ip> <ip>", lambda a, b: put(VirtualTemplate, "dns", (a, b))),
        Command(f"no {dns}", lambda: put(VirtualTemplate, "dns", ())),
        Command("ppp ipcp route default", lambda: put(Dialer, "default_route", True)),
        Command("no ppp ipcp route default", lambda: put(Dialer, "default_route", False)),
        Command("peer default ip address pool <word>", lambda name: put(VirtualTemplate, "pool", name)),
        Command("no peer default ip address", lambda: put(VirtualTemplate, "pool", "")),
        Command("ip local-proxy-arp", lambda: shape("proxy_neighbours", True)),
        Command("no ip local-proxy-arp", lambda: shape("proxy_neighbours", False)),
        Command("ip tcp adjust-mss <mss>", lambda n: shape("adjust_mss", n)),
        Command("no ip tcp adjust-mss", lambda: shape("adjust_mss", 0)),
    ]
    shows = [Command("show pppoe session", lambda: show_sessions(d)),
             Command("show ip local pool", lambda: show_pools(d)),
             Command("show controllers <iface>", lambda name: controllers(d, name))]
    return {
        "user": shows, "exec": [*shows, Command("clear pppoe all", clear)],
        "if": table_if, "subif": table_if, "range": table_if,
        "config": [
            Command("interface dialer <byte>", lambda n: t._interface(f"Dialer{n}")),
            Command("no interface dialer <byte>", lambda n: d.remove_interface(f"Dialer{n}")),
            Command("interface virtual-template <byte>", lambda n: t._interface(f"Virtual-Template{n}")),
            Command("no interface virtual-template <byte>", lambda n: d.remove_interface(f"Virtual-Template{n}")),
            Command("username <word> password <word>", user), Command("username <word> password 0 <word>", user),
            Command("no username <word>", lambda name: d.users.pop(name, None) and None),
            Command("ip local pool <word> <ip>", pool), Command("ip local pool <word> <ip> <ip>", pool),
            Command("no ip local pool <word>", lambda name: d.local_pools.pop(name, None) and None),
            Command("dialer-list <byte> protocol ip permit", lambda n: None),
            Command("bba-group pppoe <word>", lambda name: group()),
            Command("no bba-group pppoe <word>", lambda name: template(0)),
            Command("ip route <ip> <mask> dialer <byte>", lambda n, m, x: t._route_out(n, m, f"Dialer{x}")),
        ],
        "bba": [Command("exit", lambda: t._go("config")), Command("end", lambda: t._go("exec")),
                Command("virtual-template <byte>", template), Command("no virtual-template", lambda: template(0))]}


def _again(iface: Any) -> None:
    """Let a connection start over with its new settings."""
    device = iface.device
    if not device.network:
        return
    if isinstance(iface, SerialPort) and iface.encapsulation == "ppp":
        iface.restart()
    for client in device.pppoe.clients if device.pppoe else []:
        if client.iface is iface:
            client.stop()
            client.look()


def _match_up(d: "CiscoDevice") -> None:
    """Every port with a dial pool number gets the dialer that has the same one."""
    lines = pppoe_of(d)
    dialers = {i.pool: i for i in d.interfaces.values() if isinstance(i, Dialer) and i.pool}
    for iface in list(d.interfaces.values()):
        number = iface.dial_pool
        now = next((c for c in lines.clients if c.port is iface), None)
        if now and now.iface is not dialers.get(number):
            lines.drop_client(iface)
            now = None
        if number in dialers and not now and not any(c.iface is dialers[number] for c in lines.clients):
            lines.client(iface, dialers[number])


# --- saving ------------------------------------------------------------------------------------
def running(d: "CiscoDevice") -> list[str]:
    out = [f"username {name} password 0 {password}" for name, password in d.users.items()]
    out += [f"ip local pool {name} {low}" + f" {high}" * (high != low) for name, (low, high) in d.local_pools.items()]
    if d.pppoe and d.pppoe.template:
        out += ["!", "bba-group pppoe global", f" virtual-template {d.pppoe.template}"]
    return out


def running_interface(d: "CiscoDevice", iface: Interface) -> list[str]:
    out = []
    if isinstance(iface, (PppInterface, VirtualTemplate)):
        out.append("encapsulation ppp") if isinstance(iface, Dialer) else None
        if iface.unnumbered:
            out.append(f"ip unnumbered {iface.unnumbered.name}")
    if isinstance(iface, SerialPort):
        if iface.encapsulation != "hdlc":
            out.append(f"encapsulation {iface.encapsulation}")
        if iface.clock_rate:
            out.append(f"clock rate {iface.clock_rate}")
    if isinstance(iface, Dialer) and iface.pool:
        out.append(f"dialer pool {iface.pool}")
    if isinstance(iface, (Dialer, SerialPort, VirtualTemplate)) and iface.auth:
        out.append("ppp authentication " + " ".join(iface.auth) + " callin" * isinstance(iface, Dialer))
    if isinstance(iface, (Dialer, SerialPort)):
        out += [f"ppp chap hostname {iface.user}"] * bool(iface.user)
        out += [f"ppp chap password 0 {iface.password}"] * bool(iface.password)
        if iface.pap_user:
            out.append(f"ppp pap sent-username {iface.pap_user} password 0 {iface.pap_password}")
    if isinstance(iface, Dialer):
        out += ["ppp ipcp dns request"] * iface.want_dns + ["ppp ipcp route default"] * iface.default_route
    if isinstance(iface, VirtualTemplate):
        out += [f"peer default ip address pool {iface.pool}"] * bool(iface.pool)
        out += ["ppp ipcp dns " + " ".join(map(str, iface.dns))] * bool(iface.dns)
    if iface.dial_pool:
        out.append(f"pppoe-client dial-pool-number {iface.dial_pool}")
    if d.pppoe and iface.name in d.pppoe.serving:
        out.append("pppoe enable group global")
    out += ["ip local-proxy-arp"] * iface.proxy_neighbours
    out += [f"ip tcp adjust-mss {iface.adjust_mss}"] * bool(iface.adjust_mss)
    return out


# --- show ------------------------------------------------------------------------------------
def show_sessions(d: "CiscoDevice") -> str:
    lines = d.pppoe
    if not lines or not (lines.lines or lines.clients):
        return "PPPoE is not in use"
    out = []
    if lines.clients:
        rows: list[tuple] = [("Uniq ID", "PPPoE", "RemMAC", "Port", "VT", "VA", "State"),
                             ("", "SID", "LocMAC", "", "", "VA-st", "Type")]
        for c in lines.clients:
            line = c.line
            rows += [("N/A", line.number if line else 0, line.mac.cisco if line else "0000.0000.0000", c.port.short,
                      c.iface.short, "", "UP" if c.state == "up" else "PADISNT" if c.state == "calling" else
                      "PADRSNT" if c.state == "asking" else "PPPNEG" if line else "DOWN"),
                     ("", "", c.port.mac.cisco, "", "", "UP" if c.state == "up" else "DOWN", "")]
        out.append(f"     {len(lines.clients)} client session{'s' * (len(lines.clients) != 1)}\n\n"
                   + table(rows, (9, 7, 16, 10, 7, 7, 10)))
    if lines.lines:
        rows = [("Uniq ID", "PPPoE", "RemMAC", "Port", "VT", "VA", "State"),
                ("", "SID", "LocMAC", "", "", "VA-st", "Type")]
        up = 0
        for n, line in sorted(lines.lines.items()):
            up += line.session.up
            rows += [(n, n, line.mac.cisco, line.port.short, lines.template, line.iface.short,
                      "PTA" if line.session.up else "LCP"),
                     ("", "", line.port.mac.cisco, "", "", "UP" if line.session.up else "DOWN", "")]
        out.append(f"     {up} session{'s' * (up != 1)} in LOCALLY_TERMINATED (PTA) State\n"
                   f"     {len(lines.lines)} session{'s' * (len(lines.lines) != 1)} total\n\n"
                   + table(rows, (9, 7, 16, 10, 7, 7, 10)))
    return "\n\n".join(out)


def show_pools(d: "CiscoDevice") -> str:
    rows: list[tuple] = [(" Pool", "Begin", "End", "Free", "In use")]
    for name, (low, high) in d.local_pools.items():
        used = sum(1 for i in d.interfaces.values() if isinstance(i, VirtualAccess) and i.peer and low <= i.peer <= high)
        rows.append((f" {name}", low, high, int(high) - int(low) + 1 - used, used))
    return table(rows, (25, 16, 16, 7, 7))


def controllers(d: "CiscoDevice", name: str) -> str:
    port = d.interface(name)
    if not isinstance(port, SerialPort):
        raise TerminalError(f"{port.name} has no controller that shows anything here")
    rate = f"clock rate {port.clock_rate}" if port.clock_rate else "no clock set, 1544000 bits a second"
    cable = "No serial cable attached" if not port.link else "V.35"
    return f"Interface {port.name}\nHardware is simulated serial\n{cable}, {rate}"


def interface_lines(iface: Interface) -> list[str]:
    """What "show interfaces" adds."""
    if isinstance(iface, SerialPort):
        if iface.encapsulation == "hdlc":
            return ["  Encapsulation HDLC, loopback not set", "  Keepalive set (10 sec)"]
        return [f"  Encapsulation PPP, LCP {_word(iface.session)}, loopback not set", "  Keepalive set (10 sec)"]
    if isinstance(iface, PppInterface):
        out = [f"  Encapsulation PPP, LCP {_word(iface.session)}"]
        if iface.unnumbered:
            out.insert(0, f"  Interface is unnumbered. Using address of {iface.unnumbered.name} ({iface.ip})")
        return out + ([f"  Peer address is {iface.peer}"] if iface.peer else [])
    return []


def _word(session: Any) -> str:
    if not session or not session.lcp.open:
        return "Closed"
    return "Open\n  Open: IPCP" if session.up else "Open"
