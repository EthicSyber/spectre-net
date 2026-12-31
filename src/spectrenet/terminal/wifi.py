"""Wi-Fi on the PC command line: nmcli, iw and iwconfig as on Linux, and netsh wlan as on Windows."""
from __future__ import annotations

import re
from typing import TYPE_CHECKING

from ..air import frequency
from ..errors import NetworkNotHeardError, SignInError, TerminalError, WirelessError
from ..wlan import Heard, Profile, WlanPort
from .base import table

if TYPE_CHECKING:
    from ..devices import PC

SECURITY = {"open": "--", "wpa2": "WPA2", "wpa3": "WPA3", "wpa2-wpa3": "WPA2 WPA3", "wpa2-enterprise": "WPA2 802.1X"}
WINDOWS = {"open": ("Open", "None"), "wpa2": ("WPA2-Personal", "CCMP"), "wpa3": ("WPA3-Personal", "CCMP"),
           "wpa2-wpa3": ("WPA2-Personal", "CCMP"), "wpa2-enterprise": ("WPA2-Enterprise", "CCMP")}
STANDARDS = {3: "802.11g", 4: "802.11n", 5: "802.11ac", 6: "802.11ax"}


def _card(d: "PC") -> WlanPort:
    if not d.wifi:
        raise TerminalError("No Wi-Fi device found.")
    return d.wifi


def _seen(d: "PC", again: bool = False) -> list[Heard]:
    card = _card(d)
    if not card.ready:
        raise TerminalError("The Wi-Fi card is switched off")
    fresh = card.scanned_at >= 0 and d.clock.now - card.scanned_at < 30
    return card.scanned if fresh and not again else d.scan()


def _bars(quality: int) -> str:
    return "▂▄▆█"[:1 + (quality > 30) + (quality > 55) + (quality > 80)].ljust(4, "_")


def _match(word: str, *choices: str) -> str:
    """nmcli takes any beginning of a word."""
    return next((c for c in choices if word and c.startswith(word.lower())), "")


# --- Linux ------------------------------------------------------------------------
USAGE = ("Usage: nmcli device wifi [list | rescan | connect SSID [password PASSWORD] [hidden yes]]\n"
         "       nmcli device [status | disconnect wlan0]\n"
         "       nmcli connection [show | up NAME | down NAME | delete NAME]\n"
         "       nmcli connection add type wifi con-name NAME ssid SSID wifi-sec.key-mgmt wpa-eap 802-1x.eap pwd\n"
         "             802-1x.identity USER 802-1x.password PASSWORD\n       nmcli radio wifi [on | off]")


def nmcli(d: "PC", args: list[str]) -> str:
    kind = _match(args[0] if args else "", "device", "connection", "radio")
    rest = args[1:]
    if kind == "device":
        return _device(d, rest)
    if kind == "connection":
        return _connection(d, rest)
    if kind == "radio":
        card = _card(d)
        if rest[1:] in (["on"], ["off"]):
            card.set_admin(rest[1] == "on")
            return ""
        return "enabled" if card.admin_up else "disabled"
    return USAGE


def _device(d: "PC", args: list[str]) -> str:
    what = _match(args[0] if args else "status", "status", "wifi", "disconnect")
    if what == "status":
        rows = [("DEVICE", "TYPE", "STATE", "CONNECTION")]
        for i in d.interfaces.values():
            if isinstance(i, WlanPort):
                state = "connected" if i.is_up else "connecting" if i.state == "joining" else \
                    "disconnected" if i.ready else "unavailable"
                rows.append((i.name, "wifi", state, i.network.ssid.name if i.network else "--"))
            else:
                rows.append((i.name, "ethernet", "connected" if i.is_up else "unavailable",
                             "Wired connection" if i.is_up else "--"))
        return table(rows, (8, 10, 14, 32))
    if what == "disconnect":
        card = _card(d)
        if not card.network:
            raise TerminalError(f"Error: Device '{card.name}' ({card.name}) disconnecting failed: "
                                "This device is not active")
        card.leave()
        return f"Device '{card.name}' successfully disconnected."
    if what != "wifi":
        return USAGE
    rest = args[1:]
    word = _match(rest[0] if rest else "list", "list", "rescan", "connect")
    card = _card(d)
    if word == "rescan":
        _seen(d, again=True)
        return ""
    if word == "list":
        rows = [("IN-USE", "BSSID", "SSID", "CHAN", "RATE", "SIGNAL", "BARS", "SECURITY")]
        for h in _seen(d):
            mine = "*" if card.network and card.network.bssid == h.bssid else ""
            rate = {20: 286, 40: 573, 80: 1201}[h.width]
            rows.append((mine, str(h.bssid).upper(), h.ssid or "--", h.channel, f"{rate} Mbit/s", h.quality,
                         _bars(h.quality), SECURITY[h.security]))
        return table(rows, (8, 19, 24, 6, 13, 8, 6, 12))
    if word != "connect" or len(rest) < 2 or len(rest) % 2:
        return USAGE
    more = dict(zip(rest[2::2], rest[3::2]))
    old = next((p for p in card.profiles if p.ssid == rest[1]), None)
    if "password" in more or "hidden" in more or not old:
        old = Profile(rest[1], more.get("password", ""), hidden=more.get("hidden") == "yes")
    return _up(d, old)


def _up(d: "PC", p: Profile) -> str:
    card = _card(d)
    try:
        d.join(p.ssid, p.password, user=p.user, band=p.band, hidden=p.hidden)
    except NetworkNotHeardError:
        raise TerminalError(f"Error: No network with SSID '{p.ssid}' found.") from None
    except SignInError as exc:
        raise TerminalError(f"Error: Connection activation failed: Secrets were required, but not provided. "
                            f"({exc.message})") from None
    except WirelessError as exc:
        raise TerminalError(f"Error: Connection activation failed: {exc.message}") from None
    return f"Device '{card.name}' successfully activated with '{p.ssid}'."


def _connection(d: "PC", args: list[str]) -> str:
    what = _match(args[0] if args else "show", "show", "up", "down", "delete", "add")
    card = _card(d)
    if what == "show":
        rows = [("NAME", "TYPE", "DEVICE")]
        rows += [(p.ssid, "wifi", card.name if card.network and card.network.ssid.name == p.ssid else "--")
                 for p in card.profiles]
        return table(rows, (24, 10, 8))
    if what == "add":
        more = dict(zip(args[1::2], args[2::2]))
        if "ssid" not in more or more.get("type") != "wifi":
            return USAGE
        if more.get("802-1x.eap", "pwd") != "pwd":
            raise TerminalError("Error: only EAP-PWD is available here (802-1x.eap pwd)")
        card.know(Profile(more["ssid"], more.get("802-1x.password", more.get("wifi-sec.psk", "")),
                          more.get("802-1x.identity", ""), auto=False))
        return f"Connection '{more['ssid']}' successfully added."
    if len(args) != 2 or not what:
        return USAGE
    found = next((p for p in card.profiles if p.ssid == args[1]), None)
    if not found:
        raise TerminalError(f"Error: unknown connection '{args[1]}'.")
    if what == "up":
        return _up(d, found)
    if what == "down":
        if not card.network or card.network.ssid.name != args[1]:
            raise TerminalError(f"Error: '{args[1]}' is not an active connection.")
        card.leave()
        return f"Connection '{args[1]}' successfully deactivated."
    card.forget(args[1])
    return f"Connection '{args[1]}' successfully deleted."


def _rate(card: WlanPort, up: bool = True) -> str:
    there = card.network.radio
    speed = card.radio.speed_to(there) if up else there.speed_to(card.radio)
    if speed.megabits <= 6:
        return f"{speed.megabits:.1f} MBit/s"
    return f"{speed.megabits:.1f} MBit/s {speed.width}MHz HE-MCS {speed.step} HE-NSS {speed.streams}"


def iw(d: "PC", args: list[str]) -> str:
    card = _card(d)
    if args in ([], ["dev"]):
        out = ["phy#0", f"\tInterface {card.name}", f"\t\taddr {card.mac}"]
        out += [f"\t\tssid {card.network.ssid.name}"] if card.network else []
        out.append("\t\ttype managed")
        if card.network:
            r = card.network.radio
            out.append(f"\t\tchannel {r.channel} ({frequency(r.channel)} MHz), width: {card.radio.width} MHz")
        return "\n".join([*out, f"\t\ttxpower {card.radio.power:.2f} dBm"])
    if len(args) != 3 or args[0] != "dev" or args[1] != card.name:
        raise TerminalError(f"use: iw dev, iw dev {card.name} link or iw dev {card.name} scan")
    if args[2] == "link":
        if not card.network:
            return "Not connected."
        c = card.counters
        return "\n".join([
            f"Connected to {card.network.bssid} (on {card.name})", f"\tSSID: {card.network.ssid.name}",
            f"\tfreq: {frequency(card.network.radio.channel)}",
            f"\tRX: {c['rx_bytes']} bytes ({c['rx_packets']} packets)",
            f"\tTX: {c['tx_bytes']} bytes ({c['tx_packets']} packets)", f"\tsignal: {card.signal:.0f} dBm",
            f"\trx bitrate: {_rate(card, False)}", f"\ttx bitrate: {_rate(card)}"])
    if args[2] == "scan":
        out = []
        for h in _seen(d, again=True):
            mine = " -- associated" if card.network and card.network.bssid == h.bssid else ""
            out += [f"BSS {h.bssid}(on {card.name}){mine}", f"\tfreq: {frequency(h.channel)}",
                    f"\tsignal: {h.signal:.2f} dBm", f"\tSSID: {h.ssid}", f"\tDS Parameter set: channel {h.channel}"]
            if h.signs:
                suites = " ".join({"wpa2": "PSK", "wpa3": "SAE", "wpa2-enterprise": "IEEE 802.1X"}[s] for s in h.signs)
                out += ["\tRSN:\t * Version: 1", "\t\t * Pairwise ciphers: CCMP",
                        f"\t\t * Authentication suites: {suites}"]
            out += ["\tBSS Load:", f"\t\t * station count: {h.stations}", f"\t\t * channel utilisation: {h.load}/255"]
        return "\n".join(out)
    raise TerminalError(f"command not found: {args[2]}")


def iwconfig(d: "PC", _: list[str]) -> str:
    out = [f"{i.name:<10}no wireless extensions." for i in d.interfaces.values() if not isinstance(i, WlanPort)]
    card = d.wifi
    if card:
        if card.network:
            out += [f"{card.name:<10}IEEE 802.11  ESSID:\"{card.network.ssid.name}\"",
                    f"          Mode:Managed  Frequency:{frequency(card.network.radio.channel) / 1000:g} GHz  "
                    f"Access Point: {str(card.network.bssid).upper()}",
                    f"          Bit Rate={card.speed / 1e6:g} Mb/s   Tx-Power={card.radio.power:g} dBm",
                    f"          Link Quality={min(70, max(0, round(card.signal + 110)))}/70  "
                    f"Signal level={card.signal:.0f} dBm"]
        else:
            out += [f"{card.name:<10}IEEE 802.11  ESSID:off/any",
                    "          Mode:Managed  Access Point: Not-Associated"]
    return "\n\n".join(out[:-4] + ["\n".join(out[-4:])]) if card and card.network else "\n".join(out)


# --- Windows -----------------------------------------------------------------------
WLAN_USAGE = ("use: netsh wlan show interfaces, netsh wlan show networks [mode=bssid], netsh wlan show profiles,\n"
              'netsh wlan connect name="NETWORK" [key="PASSWORD"] [user=NAME], netsh wlan disconnect or\n'
              'netsh wlan delete profile name="NETWORK"')


def words(line: str) -> list[str]:
    """Split a Windows command line, where only double quotes keep words together."""
    return [w.replace('"', "") for w in re.findall(r'(?:"[^"]*"|\S)+', line)]


def netsh(d: "PC", args: list[str]) -> str:
    plain = [a.lower() for a in args if "=" not in a]
    more = {k.lower(): v for k, _, v in (a.partition("=") for a in args if "=" in a)}
    card = d.wifi
    if not card:
        raise TerminalError("There is no wireless interface on the system.")

    def field(label: str, value: object, indent: int = 4) -> str:
        return f"{'':<{indent}}{label:<{27 - indent}}: {value}"

    if plain[:1] == ["show"] and len(plain) > 1:
        what = _match(plain[1], "interfaces", "networks", "profiles")
        if what == "interfaces":
            out = ["", "There is 1 interface on the system:", "", field("Name", "Wi-Fi"),
                   field("Physical address", str(card.mac)),
                   field("State", "connected" if card.network else "disconnected")]
            if card.network:
                r, ssid = card.network.radio, card.network.ssid
                sign, cipher = WINDOWS[ssid.security]
                out += [field("SSID", ssid.name), field("BSSID", card.network.bssid),
                        field("Network type", "Infrastructure"),
                        field("Radio type", STANDARDS[min(r.standard, card.radio.standard)]),
                        field("Authentication", sign),
                        field("Cipher", cipher), field("Band", f"{r.band:g} GHz"), field("Channel", r.channel),
                        field("Receive rate (Mbps)", f"{r.speed_to(card.radio).megabits:g}"),
                        field("Transmit rate (Mbps)", f"{card.radio.speed_to(r).megabits:g}"),
                        field("Signal", f"{round(max(0.0, min(100.0, 2 * (card.signal + 100))))}%"),
                        field("Profile", ssid.name)]
            return "\n".join(out)
        if what == "networks":
            names: dict[str, list[Heard]] = {}
            for h in _seen(d):
                names.setdefault(h.ssid, []).append(h)
            out = ["", "Interface name : Wi-Fi", f"There are {len(names)} networks currently visible."]
            for n, (name, heard) in enumerate(names.items(), 1):
                sign, cipher = WINDOWS[heard[0].security]
                out += ["", f"SSID {n} : {name}", field("Network type", "Infrastructure"),
                        field("Authentication", sign),
                        field("Encryption", cipher)]
                for k, h in enumerate(heard if more.get("mode", "").lower() == "bssid" else [], 1):
                    out += [field(f"BSSID {k}", h.bssid), field("Signal", f"{h.quality}%", 9),
                            field("Radio type", STANDARDS[h.standard], 9), field("Channel", h.channel, 9)]
            return "\n".join(out)
        if what == "profiles":
            return "\n".join(["", "Profiles on interface Wi-Fi:", "", "User profiles", "-------------",
                              *(f"    All User Profile     : {p.ssid}" for p in card.profiles)])
    if plain == ["disconnect"]:
        card.leave()
        return 'Disconnection request was completed successfully for interface "Wi-Fi".'
    name = more.get("name") or more.get("ssid")
    if plain == ["connect"] and name:
        old = next((p for p in card.profiles if p.ssid == name), None)
        if not old and "key" not in more and not any(h.ssid == name and not h.signs for h in _seen(d)):
            raise TerminalError(f'There is no profile "{name}" assigned to the specified interface. '
                                f'Give its password with key="...".')
        if "key" in more or not old:
            old = Profile(name, more.get("key", ""), more.get("user", ""), more.get("hidden") == "yes")
        try:
            d.join(old.ssid, old.password, user=old.user, band=old.band, hidden=old.hidden)
        except NetworkNotHeardError:
            raise TerminalError("The specified network is not available to connect.") from None
        return "Connection request was completed successfully."
    if plain == ["delete", "profile"] and name:
        if not any(p.ssid == name for p in card.profiles):
            raise TerminalError(f'Profile "{name}" is not found on any interface.')
        card.forget(name)
        return f'Profile "{name}" is deleted from interface "Wi-Fi".'
    raise TerminalError(WLAN_USAGE)
