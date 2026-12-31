"""Commands of access points (in the style of Cisco's stand-alone ones) and of wireless controllers (Catalyst 9800)."""
from __future__ import annotations

from ipaddress import IPv4Address
from typing import TYPE_CHECKING, Any, Callable, Iterable

from ..access_point import AccessPoint, BridgedVlan, Offer
from ..addresses import Mac
from ..air import frequency
from ..controller import DEFAULT_TAG, PolicyProfile, WirelessController, Wlan
from ..errors import TerminalError
from ..interfaces import Interface
from ..services.radius import LoginServer
from ..wifi import RadioPort, Ssid, check_password
from .base import table
from .parser import Command

if TYPE_CHECKING:
    from ..devices import CiscoDevice
    from ..events import Event
    from .cisco import CiscoTerminal

PROMPTS = {"ssid": "(config-ssid)#", "radius": "(config-radius-server)#", "sgradius": "(config-sg-radius)#",
           "wlan": "(config-wlan)#", "wpolicy": "(config-wireless-policy)#", "wtag": "(config-policy-tag)#",
           "aptag": "(config-ap-tag)#"}
EVENTS = ("wifi.joined", "wifi.left", "wifi.denied", "wifi.channel", "capwap.*")
LEVELS = {n: 23 - 3 * (n - 1) for n in range(1, 9)}  # the controller's power levels, in dBm
SLOTS = {2.4: "24ghz", 5: "5ghz"}


def commands(t: "CiscoTerminal") -> dict[str, list[Command]]:
    if isinstance(t.device, AccessPoint):
        return _access_point(t, t.device)
    if isinstance(t.device, WirelessController):
        return _controller(t, t.device)
    return {}


def _leave(t: "CiscoTerminal") -> list[Command]:
    return [Command("exit", lambda: t._go("config")), Command("end", lambda: t._go("exec"))]


def _logins(t: "CiscoTerminal", d: "AccessPoint | WirelessController", apply: Callable[[], None],
            ) -> dict[str, list[Command]]:
    """Login servers, which both kinds set up the same way."""
    state: dict[str, Any] = {"group": ""}

    def server(name: str) -> None:
        t.voice, t.mode = d.login_servers.setdefault(name, LoginServer()), "radius"

    def no_server(name: str) -> None:
        if d.login_servers.pop(name, None) is None:
            raise TerminalError(f"There is no radius server {name}")
        for key, lines in d.aaa.items():  # it leaves its groups too
            d.aaa[key] = [entry for entry in lines if entry != f"server name {name}"]
        apply()

    def change(**settings: Any) -> None:
        for name, value in settings.items():
            setattr(t.voice, name, value)
        apply()

    def group(name: str) -> None:
        state["group"] = f"aaa group server radius {name}"
        d.aaa.setdefault(state["group"], [])
        t.mode = "sgradius"

    def note(text: str) -> None:
        d.aaa[f"aaa {text}"] = []

    def member(name: str) -> None:
        line = f"server name {name}"
        if name not in d.login_servers:
            raise TerminalError(f"There is no radius server {name}")
        d.aaa[state["group"]] = [entry for entry in d.aaa[state["group"]] if entry != line] + [line]

    return {
        "config": [
            Command("radius server <word>", server), Command("no radius server <word>", no_server),
            Command("aaa new-model", lambda: note("new-model")),
            Command("aaa group server radius <word>", group),
            Command("no aaa <line>", lambda text: d.aaa.pop(f"aaa {text}", None) and None),
            *(Command(f"aaa {what} <word> group <word>",
                      lambda name, servers, what=what: note(f"{what} {name} group {servers}"))
              for what in ("authentication login", "authentication dot1x", "authorization network"))],
        "radius": [*_leave(t),
                   Command("address ipv4 <ip>", lambda ip: change(address=ip)),
                   Command("address ipv4 <ip> auth-port <port> acct-port <port>",
                           lambda ip, a, b: _ports(change, ip, a)),
                   Command("key <word>", lambda key: change(secret=key)),
                   Command("key 0 <word>", lambda key: change(secret=key))],
        "sgradius": [*_leave(t), Command("server name <word>", member)]}


def _ports(change: Callable[..., None], ip: IPv4Address, login: int) -> None:
    if login != 1812:
        raise TerminalError("Login servers listen on port 1812 here")
    change(address=ip)


# --- access points ------------------------------------------------------------------------
def _access_point(t: "CiscoTerminal", d: AccessPoint) -> dict[str, list[Command]]:
    def offer(name: str) -> None:
        if d.managed:
            raise TerminalError("This access point gets its networks from a wireless controller.")
        Ssid(name)
        t.voice, t.mode = d.offers.setdefault(name, Offer(name)), "ssid"

    def change(**settings: Any) -> None:
        for name, value in settings.items():
            setattr(t.voice, name, value)
        d.apply()

    def password(text: str) -> None:
        change(password=check_password(text))

    def radios() -> list[RadioPort]:
        if not all(isinstance(i, RadioPort) for i in t.targets):
            raise TerminalError("Command rejected: this needs a radio (Dot11Radio).")
        return t.targets  # type: ignore[return-value]

    def attach(name: str) -> str:
        why = ""
        for port in radios():
            names = d.radios[port.name][0]
            if name not in names:
                names.append(name)
            why = why or d.missing(name, port.name)
        d.apply()
        return f"% Warning: {name} is not on the air yet: {why}." if why else ""

    def detach(name: str) -> None:
        for port in radios():
            if name not in d.radios[port.name][0]:
                raise TerminalError(f"{port.name} does not have SSID {name}")
            d.radios[port.name][0].remove(name)
        d.apply()

    def cipher(vlan: int | None, on: bool) -> None:
        for port in radios():
            (d.radios[port.name][1].add if on else d.radios[port.name][1].discard)(vlan)
        d.apply()

    def tune(channel: int | None, width: int | None = None) -> None:
        for port in radios():
            port.set_channel(channel if channel or port.auto else port.radio.channel, width)

    def wide(width: int) -> None:
        for port in radios():
            port.set_channel(None if port.auto else port.radio.channel, width)

    def power(dbm: float) -> None:
        for port in radios():
            port.set_power(dbm)

    def sub() -> list[BridgedVlan]:
        if not all(isinstance(i, BridgedVlan) for i in t.targets):
            raise TerminalError("Command rejected: this needs a subinterface.")
        return t.targets  # type: ignore[return-value]

    def tag(vlan: int, native: bool = False) -> None:
        for iface in sub():
            iface.vlan, iface.native = vlan, native
        d.apply()

    def group(number: int | None) -> None:
        for iface in sub():
            iface.group = number

    def seek(address: IPv4Address | None) -> None:
        if not d.tunnel:
            raise TerminalError("This access point works on its own.")
        d.controller = address
        d.tunnel.restart()

    def clear(mac: Mac) -> None:
        station = d.cells.find(mac)
        if not station:
            raise TerminalError(f"{mac.cisco} is not associated")
        station.network.dismiss(station, 2)

    both = [Command("show dot11 associations", lambda: associations(d)),
            Command("show dot11 bssid", lambda: bssid(d)),
            Command("show controllers <iface>", lambda name: controllers(d, name)),
            Command("show capwap client rcb", lambda: capwap(d))]
    more = _logins(t, d, d.apply)
    return {
        "user": both,
        "exec": [*both, Command("clear dot11 client <mac>", clear),
                 Command("capwap ap controller ip address <ip>", seek),
                 Command("no capwap ap controller ip address", lambda: seek(None))],
        "config": [*more["config"], Command("dot11 ssid <line>", offer), Command("no dot11 ssid <line>", d.remove_ssid),
                   Command("no interface <word>", d.remove_interface)],
        "radius": more["radius"], "sgradius": more["sgradius"],
        "ssid": [*_leave(t),
                 Command("vlan <vlan>", lambda v: change(vlan=v)), Command("no vlan", lambda: change(vlan=None)),
                 Command("authentication open", lambda: change(open=True, login="")),
                 Command("authentication open eap <word>", lambda name: change(open=True, login=name)),
                 Command("no authentication open", lambda: change(open=False, login="")),
                 *(Command(f"authentication key-management wpa version {number}",
                           lambda number=number: change(versions=number)) for number in ("2", "3", "2 3")),
                 Command("no authentication key-management", lambda: change(versions="")),
                 Command("wpa-psk ascii <word>", password), Command("wpa-psk ascii 0 <line>", password),
                 Command("no wpa-psk", lambda: change(password="")),
                 Command("mbssid guest-mode", lambda: change(shown=True)),
                 Command("guest-mode", lambda: change(shown=True)),
                 Command("no mbssid guest-mode", lambda: change(shown=False)),
                 Command("no guest-mode", lambda: change(shown=False)),
                 Command("max-associations <stations>", lambda n: change(limit=n))],
        "if": [Command("ssid <line>", attach), Command("no ssid <line>", detach),
               *(Command(f"{no}encryption mode ciphers aes-ccm", lambda on=not no: cipher(None, on))
                 for no in ("", "no ")),
               *(Command(f"{no}encryption vlan <vlan> mode ciphers aes-ccm", lambda v, on=not no: cipher(v, on))
                 for no in ("", "no ")),
               Command("channel <channel>", tune), Command("channel least-congested", lambda: tune(None)),
               Command("no channel", lambda: tune(None)),
               *(Command(f"channel width {width}", lambda width=width: wide(width)) for width in (20, 40, 80)),
               Command("power local <dbm>", power), Command("power local maximum", lambda: power(23)),
               Command("no power local", lambda: power(17)), Command("mbssid", radios),
               Command("station-role root", radios),
               Command("encapsulation dot1q <vlan>", tag),
               Command("encapsulation dot1q <vlan> native", lambda v: tag(v, True)),
               Command("bridge-group <byte>", group), Command("no bridge-group", lambda: group(None))]}


def associations(d: AccessPoint) -> str:
    out = []
    for port in d.cells.ports:
        busy = [n for n in port.networks if n.stations]
        if busy:
            out += ["", f"802.11 Client Stations on {port.name}:", ""]
        for network in busy:
            rows = [("MAC Address", "IP address", "Name", "Parent", "Signal", "State")]
            rows += [(s.mac.cisco, s.ip or "0.0.0.0", s.user or "-", "self", f"{s.level:.0f} dBm",
                      "Assoc" if s.state == "ready" else "Auth" if s.state == "authenticated" else "Keys")
                     for s in network.stations.values()]
            out += [f"SSID [{network.ssid.name}] :", "", table(rows, (15, 16, 16, 8, 9, 6)), ""]
    return "\n".join(out).strip("\n")


def bssid(d: AccessPoint) -> str:
    rows = [("Interface", "BSSID", "Guest", "SSID")]
    rows += [(p.name, n.bssid.cisco, "No" if n.ssid.hidden else "Yes", n.ssid.name)
             for p in d.cells.ports for n in p.networks if p.radio.on]
    return table(rows, (15, 16, 7, 32))


def controllers(d: AccessPoint, name: str) -> str:
    port = d.interface(name)
    if not isinstance(port, RadioPort):
        raise TerminalError("Only radios have more to tell here.")
    r = port.radio
    out = [f"interface {port.name}", f"Radio {'802.11ax 5' if port.band == 5 else '802.11ax 2.4'} GHz, "
           f"Base Address {port.mac.cisco}"]
    if not r.on:
        return "\n".join([*out, "The radio is off."])
    return "\n".join([
        *out, f"Configured Frequency: {'least congested' if port.auto else 'fixed'}",
        f"Current Frequency: {frequency(r.channel)} MHz  Channel {r.channel}, {r.width} MHz wide",
        f"Current power: {r.power:g} dBm", f"Channel load: {r.load:.0%}",
        f"Transmitted frames: {r.sent}, retries {r.retries}, lost {r.lost}"])


def capwap(d: AccessPoint) -> str:
    if not d.tunnel:
        return "This access point works on its own."
    state = {"idle": "No address", "searching": "Discovery", "joining": "Join", "running": "Run"}[d.tunnel.state]
    return "\n".join([f"OperationState                     : {state}", f"Name                               : {d.name}",
                      f"MwarName                           : {d.tunnel.told}",
                      f"MwarApMgrIp                        : {d.tunnel.address or '0.0.0.0'}",
                      "Link Encryption                    : Off (not simulated)"])


# --- controllers ------------------------------------------------------------------------------
def _controller(t: "CiscoTerminal", d: WirelessController) -> dict[str, list[Command]]:
    def wlan(profile: str, number: int | None = None, ssid: str | None = None) -> None:
        found = d.wlans.get(profile)
        if number is None and not found:
            raise TerminalError(f"WLAN profile {profile} does not exist. Give it an ID and a name: "
                                f"wlan {profile} 1 {profile}")
        if number is not None:
            Ssid(ssid)
            if any(w.id == number and w is not found for w in d.wlans.values()) or found and found.id != number:
                raise TerminalError("The WLAN ID is already in use, or the profile has another one")
            if not found:
                found = d.wlans[profile] = Wlan(profile, number, ssid)
            elif found.ssid != ssid:
                raise TerminalError(f"The SSID of {profile} is {found.ssid}. Remove the WLAN first to change it.")
        t.voice, t.mode = found, "wlan"

    def no_wlan(profile: str) -> None:
        if d.wlans.pop(profile, None) is None:
            raise TerminalError(f"There is no WLAN profile {profile}")
        for tag in d.tags.values():
            tag.pop(profile, None)
        d.push()

    def change(**settings: Any) -> None:
        if t.voice.enabled:
            raise TerminalError("WLAN needs to be disabled before performing this operation.")
        for name, value in settings.items():
            setattr(t.voice, name, value)

    def flag(name: str, value: Any, on: bool) -> None:
        now = getattr(t.voice, name)
        change(**{name: now | {value} if on else now - {value}})

    def enable(on: bool) -> None:
        if on and not t.voice.security:
            raise TerminalError("The security settings do not fit together. "
                                "For a password: no security wpa akm dot1x, security wpa akm psk, security wpa psk "
                                "set-key ascii 0 PASSWORD.")
        t.voice.enabled = on
        d.push()

    def policy(name: str) -> None:
        t.voice, t.mode = d.policies.setdefault(name, PolicyProfile(name, enabled=False)), "wpolicy"

    def no_policy(name: str) -> None:
        if any(name in tag.values() for tag in d.tags.values()) or d.policies.pop(name, None) is None:
            raise TerminalError("There is no such profile, or a policy tag still uses it")

    def policy_set(name: str, value: Any) -> None:
        if name == "vlan" and t.voice.enabled:
            raise TerminalError("Policy profile needs to be disabled before performing this operation.")
        setattr(t.voice, name, value)
        d.push()

    def tag(name: str) -> None:
        d.tags.setdefault(name, {})
        t.voice, t.mode = name, "wtag"

    def no_tag(name: str) -> None:
        if name == DEFAULT_TAG or name in d.ap_tags.values() or d.tags.pop(name, None) is None:
            raise TerminalError("There is no such tag, or an access point still uses it")

    def use(profile: str, name: str | None) -> None:
        if name is None:
            d.tags[t.voice].pop(profile, None)
        elif profile not in d.wlans or name not in d.policies:
            raise TerminalError("The WLAN profile or the policy profile does not exist")
        else:
            d.tags[t.voice][profile] = name
        d.push()

    def access_point(mac: Mac) -> None:
        t.voice, t.mode = mac, "aptag"

    def give(name: str | None) -> None:
        if name is None:
            d.ap_tags.pop(t.voice, None)
        elif name not in d.tags:
            raise TerminalError(f"There is no policy tag {name}")
        else:
            d.ap_tags[t.voice] = name
        d.push()

    def radio(name: str, band: float, **settings: Any) -> None:
        if not any(m.name == name for m in d.members.values()):
            raise TerminalError(f"AP {name} is not joined")
        plan = d.plans.get((name, band))
        now = {"channel": plan.channel, "width": plan.width, "power": plan.power} if plan else {}
        d.set_radio(name, band, **{**now, **settings})

    def manage(name: str) -> None:
        d.create_interface(name)
        d.management = name

    both = [Command("show wlan summary", lambda: wlans(d)), Command("show ap summary", lambda: aps(d)),
            Command("show wireless client summary", lambda: clients(d)),
            Command("show wireless client mac-address <mac> detail", lambda mac: client(d, mac)),
            Command("show wireless profile policy summary", lambda: policies(d)),
            Command("show wireless tag policy detailed <word>", lambda name: tag_detail(d, name)),
            Command("show ap tag summary", lambda: ap_tags(d)),
            *(Command(f"show ap dot11 {slot} summary", lambda band=band: radios(d, band))
              for band, slot in SLOTS.items())]
    more = _logins(t, d, d.push)
    ap: list[Command] = []
    for band, slot in SLOTS.items():
        start = f"ap name <word> dot11 {slot}"
        ap += [Command(f"{start} channel <channel>", lambda n, c, b=band: radio(n, b, channel=c)),
               Command(f"{start} channel auto", lambda n, b=band: radio(n, b, channel=None)),
               *(Command(f"{start} channel width {width}", lambda n, b=band, width=width: radio(n, b, width=width))
                 for width in (20, 40, 80)),
               Command(f"{start} txpower <txlevel>", lambda n, level, b=band: radio(n, b, power=float(LEVELS[level]))),
               Command(f"{start} txpower auto", lambda n, b=band: radio(n, b, power=17.0))]
    return {
        "user": both,
        "exec": [*both, *ap, Command("wireless client mac-address <mac> deauthenticate", d.dismiss)],
        "config": [*more["config"], Command("wlan <word>", wlan), Command("wlan <word> <wlanid> <line>", wlan),
                   Command("no wlan <word>", no_wlan), Command("wireless profile policy <word>", policy),
                   Command("no wireless profile policy <word>", no_policy), Command("wireless tag policy <word>", tag),
                   Command("no wireless tag policy <word>", no_tag), Command("ap <mac>", access_point),
                   Command("wireless management interface <iface>", manage),
                   Command("dot1x system-auth-control",
                           lambda: d.aaa.setdefault("dot1x system-auth-control", []) and None)],
        "radius": more["radius"], "sgradius": more["sgradius"],
        "wlan": [*_leave(t),
                 *(Command(f"{no}security wpa", lambda on=not no: change(wpa={2} if on else set(),
                                                                         keys={"dot1x"} if on else set()))
                   for no in ("", "no ")),
                 *(Command(f"{no}security wpa wpa{n}", lambda on=not no, n=n: flag("wpa", n, on))
                   for n in (2, 3) for no in ("", "no ")),
                 *(Command(f"{no}security wpa akm {way}", lambda on=not no, way=way: flag("keys", way, on))
                   for way in ("dot1x", "psk", "sae") for no in ("", "no ")),
                 Command("security wpa psk set-key ascii 0 <line>", lambda key: change(password=check_password(key))),
                 Command("no security wpa psk set-key", lambda: change(password="")),
                 Command("security wpa wpa2 ciphers aes", lambda: None),
                 Command("security dot1x authentication-list <word>", lambda name: change(login=name)),
                 Command("broadcast-ssid", lambda: change(hidden=False)),
                 Command("no broadcast-ssid", lambda: change(hidden=True)),
                 Command("peer-blocking drop", lambda: change(isolated=True)),
                 Command("no peer-blocking", lambda: change(isolated=False)),
                 *(Command(f"radio policy dot11 {slot}", lambda band=band: change(bands=(band,)))
                   for band, slot in SLOTS.items()),
                 Command("radio policy all", lambda: change(bands=(2.4, 5))),
                 Command("client association limit <stations>", lambda n: change(limit=n)),
                 Command("shutdown", lambda: enable(False)), Command("no shutdown", lambda: enable(True))],
        "wpolicy": [*_leave(t), Command("vlan <vlan>", lambda v: policy_set("vlan", v)),
                    Command("shutdown", lambda: policy_set("enabled", False)),
                    Command("no shutdown", lambda: policy_set("enabled", True))],
        "wtag": [*_leave(t), Command("wlan <word> policy <word>", use),
                 Command("no wlan <word>", lambda profile: use(profile, None))],
        "aptag": [*_leave(t), Command("policy-tag <word>", give), Command("no policy-tag", lambda: give(None))]}


def _signs(w: Wlan) -> str:
    if not w.wpa:
        return "[open]"
    return "[" + " + ".join(f"WPA{n}" for n in sorted(w.wpa)) + "]" + "".join(
        f"[{ {'dot1x': '802.1x', 'psk': 'PSK', 'sae': 'SAE'}[k]}]" for k in sorted(w.keys)) + "[AES]"


def wlans(d: WirelessController) -> str:
    rows = [("ID", "Profile Name", "SSID", "Status", "Security")]
    rows += [(w.id, w.profile, w.ssid, "UP" if w.enabled else "DOWN", _signs(w))
             for w in sorted(d.wlans.values(), key=lambda w: w.id)]
    head, *rest = table(rows, (6, 20, 28, 8, 30)).splitlines()
    return "\n".join([f"Number of WLANs: {len(d.wlans)}", "", head, "-" * 92, *rest])


def _count(what: str, number: int, rows: list[tuple], widths: tuple[int, ...]) -> str:
    head, *rest = table(rows, widths).splitlines()
    return "\n".join([f"Number of {what}: {number}", "", head, "-" * (sum(widths[:-1]) + 12), *rest])


def aps(d: WirelessController) -> str:
    rows = [("AP Name", "Slots", "AP Model", "Ethernet MAC", "IP Address", "State")]
    rows += [(m.name, len(m.radios), m.model, m.mac.cisco, m.address, "Registered") for m in d.members.values()]
    return _count("APs", len(d.members), rows, (18, 8, 14, 17, 17, 10))


def clients(d: WirelessController) -> str:
    names = {w.id: w for w in d.wlans.values()}
    rows = [("MAC Address", "AP Name", "ID", "SSID", "State", "Protocol", "Method")]
    for c in d.clients:
        w = names.get(c.wlan)
        way = "None" if not w or not w.wpa else "Dot1x" if c.user else "PSK/SAE"
        rows.append((c.mac.cisco, c.member.name, c.wlan, w.ssid if w else "", "Run",
                     f"11ax({'5' if c.band == 5 else '2.4'})", way))
    return _count("Clients", len(d.clients), rows, (16, 18, 5, 20, 8, 11, 8))


def client(d: WirelessController, mac: Mac) -> str:
    c = next((c for c in d.clients if c.mac == mac), None)
    if not c:
        raise TerminalError(f"Client {mac.cisco} is not here")
    w = next((w for w in d.wlans.values() if w.id == c.wlan), None)
    return "\n".join([
        f"Client MAC Address : {c.mac.cisco}", f"Client IPv4 Address : {c.ip or 'N/A'}",
        f"Client Username : {c.user or 'N/A'}", f"AP MAC Address : {c.member.mac.cisco}", f"AP Name: {c.member.name}",
        "Client State : Associated", f"Wireless LAN Id: {c.wlan}", f"Wireless LAN Name: {w.profile if w else ''}",
        f"BSSID : {c.bssid.cisco}", f"Connected For : {round(d.clock.now - c.since)} seconds",
        f"VLAN : {c.vlan}", f"Radio Signal Strength Indicator : {c.signal} dBm"])


def radios(d: WirelessController, band: float) -> str:
    slot = 0 if band == 2.4 else 1
    rows = [("AP Name", "Mac Address", "Slot", "Admin State", "Oper State", "Width", "Txpwr", "Channel")]
    for m in d.members.values():
        for theirs, on, channel, width, power in m.radios:
            if theirs == band:
                fixed = (plan := d.plans.get((m.name, band))) and plan.channel
                rows.append((m.name, m.mac.cisco, slot, "Enabled", "Up" if on else "Down", width, f"{power:g} dBm",
                             f"({channel}){'' if fixed else '*'}" if on else "-"))
    return table(rows, (18, 16, 6, 13, 12, 7, 9, 8)) + "\n\n* = chosen by the access point"


def policies(d: WirelessController) -> str:
    rows = [("Policy Profile Name", "VLAN", "Status")]
    rows += [(p.name, p.vlan, "ENABLED" if p.enabled else "DISABLED") for p in d.policies.values()]
    return _count("Policy Profiles", len(d.policies), rows, (34, 8, 10))


def tag_detail(d: WirelessController, name: str) -> str:
    if name not in d.tags:
        raise TerminalError(f"There is no policy tag {name}")
    rows = [("WLAN Profile Name", "Policy Name"), *d.tags[name].items()]
    return f"Policy Tag Name : {name}\n\n" + _count("WLAN-POLICY maps", len(rows) - 1, rows, (34, 34))


def ap_tags(d: WirelessController) -> str:
    rows = [("AP Name", "AP Mac", "Policy Tag Name")]
    rows += [(m.name, m.mac.cisco, d.ap_tags.get(m.mac, DEFAULT_TAG)) for m in d.members.values()]
    return _count("APs", len(d.members), rows, (18, 17, 34))


# --- the running configuration ------------------------------------------------------------------
def running(device: "CiscoDevice") -> list[str]:
    """What comes before the interfaces."""
    if not isinstance(device, (AccessPoint, WirelessController)):
        return []
    out = []
    for name, server in device.login_servers.items():
        out += ["!", f"radius server {name}"]
        out += [f" address ipv4 {server.address} auth-port 1812 acct-port 1813"] if server.address else []
        out += [f" key {server.secret}"] if server.secret else []
    for line, parts in device.aaa.items():
        out += ["!", line, *(f" {part}" for part in parts)]
    return out + (_running_ap(device) if isinstance(device, AccessPoint) else _running_controller(device))


def _running_ap(d: AccessPoint) -> list[str]:
    out = []
    for offer in d.offers.values():
        out += ["!", f"dot11 ssid {offer.name}"]
        out += [f" vlan {offer.vlan}"] if offer.vlan else []
        out.append(f" authentication open eap {offer.login}" if offer.open and offer.login else
                   " authentication open" if offer.open else " no authentication open")
        out += [f" authentication key-management wpa version {offer.versions}"] if offer.versions else []
        out += [f" wpa-psk ascii 0 {offer.password}"] if offer.password else []
        out += [" mbssid guest-mode"] if offer.shown else []
        out += [f" max-associations {offer.limit}"] if offer.limit != 255 else []
    return out


def running_interface(d: "CiscoDevice", iface: Interface) -> list[str]:
    if isinstance(iface, BridgedVlan):
        return ([f"encapsulation dot1Q {iface.vlan}" + " native" * iface.native] if iface.vlan else []) \
            + ([f"bridge-group {iface.group}"] if iface.group else [])
    if not isinstance(iface, RadioPort) or not isinstance(d, AccessPoint):
        return []
    names, ciphers = d.radios[iface.name]
    out = [f"encryption {f'vlan {v} ' if v else ''}mode ciphers aes-ccm" for v in sorted(ciphers, key=lambda v: v or 0)]
    out += [f"ssid {name}" for name in names if name in d.offers]
    r = iface.radio
    if not d.managed:
        out += [f"channel width {r.width}"] if r.width != (20 if iface.band == 2.4 else 40) else []
        out += [] if iface.auto else [f"channel {r.channel}"]
        out += [f"power local {r.power:g}"] if r.power != 17 else []
    return out


def _running_controller(d: WirelessController) -> list[str]:
    out = [f"wireless management interface {d.management}"] if d.management != "Vlan1" else []
    for w in d.wlans.values():
        out += ["!", f"wlan {w.profile} {w.id} {w.ssid}"]
        if not w.wpa and not w.keys:
            out.append(" no security wpa")
        else:
            out += [" no security wpa wpa2"] if 2 not in w.wpa else []
            out += [" security wpa wpa3"] if 3 in w.wpa else []
            out += [" no security wpa akm dot1x"] if "dot1x" not in w.keys else []
            out += [f" security wpa akm {way}" for way in ("psk", "sae") if way in w.keys]
        out += [f" security wpa psk set-key ascii 0 {w.password}"] if w.password else []
        out += [f" security dot1x authentication-list {w.login}"] if w.login else []
        out += [" no broadcast-ssid"] if w.hidden else []
        out += [" peer-blocking drop"] if w.isolated else []
        out += [f" radio policy dot11 {SLOTS[w.bands[0]]}"] if len(w.bands) == 1 else []
        out += [f" client association limit {w.limit}"] if w.limit != 255 else []
        out += [" no shutdown"] if w.enabled else []
    for p in d.policies.values():
        out += ["!", f"wireless profile policy {p.name}", " shutdown", f" vlan {p.vlan}"]
        out += [" no shutdown"] if p.enabled else []
    for name, uses in d.tags.items():
        out += ["!", f"wireless tag policy {name}", *(f" wlan {w} policy {p}" for w, p in uses.items())]
    for mac, name in d.ap_tags.items():
        out += ["!", f"ap {mac.cisco}", f" policy-tag {name}"]
    return out


# --- console messages -------------------------------------------------------------------------------
def messages(event: "Event", device: "CiscoDevice") -> "Iterable[str]":
    name = getattr(event, "interface", "")
    if event.name == "wifi.joined":
        port = device.interfaces.get(name)
        ssid = next((n.ssid for n in getattr(port, "networks", ()) if n.ssid.name == event.ssid), None)
        way = {"open": "NONE", "wpa2": "WPAv2 PSK", "wpa3": "WPAv3 SAE", "wpa2-wpa3": "WPA PSK/SAE",
               "wpa2-enterprise": "WPAv2"}[ssid.security if ssid else "open"]
        yield f"%DOT11-6-ASSOC: Interface {name}, Station   {event.mac.cisco} Associated KEY_MGMT[{way}]"
    elif event.name == "wifi.left":
        yield (f"%DOT11-6-DISASSOC: Interface {name}, Deauthenticating Station {event.mac.cisco} "
               f"Reason: {event.reason[:1].upper()}{event.reason[1:]}")
    elif event.name == "wifi.denied":
        yield f"%DOT11-7-AUTH_FAILED: Station {event.mac.cisco} Authentication failed: {event.reason}"
    elif event.name == "wifi.channel":
        yield f"%DOT11-6-FREQ_USED: Interface {name}, frequency {frequency(event.channel)} selected"
    elif event.name == "capwap.joined":
        yield f"%CAPWAP-5-JOINEDCONTROLLER: AP has joined controller {event.controller}"
    elif event.name == "capwap.lost":
        yield f"%CAPWAP-3-ERRORLOG: Lost the controller: {event.reason}"
    elif event.name == "capwap.member":
        yield (f"%CAPWAPAC_SMGR_TRACE_MESSAGE-5-AP_JOIN_DISJOIN: AP Event: AP Name: {event.ap}, "
               f"Session-IP: {event.ip} {'Joined' if event.state == 'joined' else 'Disjoined'}")
