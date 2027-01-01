"""wpa_supplicant and wpa_cli on a PC, for signing in on a switch port (802.1X). Wi-Fi has nmcli."""
from __future__ import annotations

import re
from typing import TYPE_CHECKING, Callable

from ..dot1x import EVERYBODY
from ..errors import PortLoginError, SpectreError
from ..interfaces import Port

if TYPE_CHECKING:
    from .host import HostTerminal
    from .server import ServerCommands

METHODS = {"PWD": 52, "MD5": 4}


class WiredCommands:
    def __init__(self, terminal: "HostTerminal", files: "ServerCommands") -> None:
        self.t, self.d, self.files = terminal, terminal.device, files

    def commands(self) -> "dict[str, tuple[Callable[[list[str]], str], str]]":
        return {"wpa_supplicant": (self.supplicant, "sign in on a switch port (-D wired -i eth0 -c FILE, and -B to stay quiet)"),
                "wpa_cli": (self.cli, "how that login is doing (status, logoff, logon, terminate)")}

    def supplicant(self, args: "list[str]") -> str:
        from .host import _options
        opts, rest = _options(args, "Dic", "B")
        if rest or "i" not in opts or "c" not in opts:
            return "usage:\n  wpa_supplicant -D wired -i <ifname> -c <config file> [-B]"
        port = self._card(opts["i"])
        if port is None:
            return f"Successfully initialized wpa_supplicant\nCould not read interface {opts['i']} flags: No such device"
        if opts.get("D", "wired") != "wired":
            return f"Successfully initialized wpa_supplicant\n{opts['i']}: Unsupported driver '{opts['D']}'"
        try:
            text = self.d.read_bytes(self.files.path(opts["c"])).decode("utf-8", "replace")
        except SpectreError:
            return f"Successfully initialized wpa_supplicant\nFailed to open config file '{opts['c']}', error: No such file or directory"
        found = re.search(r"network\s*=\s*\{(.*?)\n\s*\}", text, re.S)
        values = dict(re.findall(r'^\s*(\w+)\s*=\s*"?(.*?)"?\s*$', found.group(1), re.M)) if found else {}
        if not values.get("identity") or "IEEE8021X" not in values.get("key_mgmt", "IEEE8021X"):
            return "Successfully initialized wpa_supplicant\n" + (
                "Line 1: there is no network with key_mgmt=IEEE8021X, an identity and a password in the file")
        start = f"Successfully initialized wpa_supplicant\n{port.name}: Associated with {EVERYBODY}"
        try:
            self.d.sign_in(values["identity"], values.get("password", ""), port.name)
        except PortLoginError as exc:
            failed = port.supplicant and port.supplicant.state == "held"
            if "B" in opts:
                return "Successfully initialized wpa_supplicant"
            return start + (f"\n{port.name}: CTRL-EVENT-EAP-STARTED EAP authentication started\n"
                            f"{port.name}: CTRL-EVENT-EAP-FAILURE EAP authentication failed" if failed else
                            f"\n{port.name}: {exc.message}")
        if "B" in opts:
            return "Successfully initialized wpa_supplicant"
        if not port.is_up:
            return start
        return "\n".join([start, f"{port.name}: CTRL-EVENT-EAP-STARTED EAP authentication started",
                          f"{port.name}: CTRL-EVENT-EAP-SUCCESS EAP authentication completed successfully",
                          f"{port.name}: CTRL-EVENT-CONNECTED - Connection to {EVERYBODY} completed [id=0 id_str=]"])

    def _card(self, name: str) -> "Port | None":
        found = self.d.interfaces.get(name)
        return found if isinstance(found, Port) and found.physical and not found.wireless else None

    def cli(self, args: "list[str]") -> str:
        from .host import _options
        opts, rest = _options(args, "ip", "")
        ports = [p for p in self.d.ports if p.supplicant and opts.get("i", p.name) == p.name]
        if not ports:
            return "Failed to connect to non-global ctrl_ifname: " + opts.get("i", "(nil)") + "  error: No such file or directory"
        port, what = ports[0], rest[0] if rest else "status"
        start = "" if "i" in opts else f"Selected interface '{port.name}'\n"
        login = port.supplicant
        if what == "status":
            good = login.state == "authenticated"
            pae = {"authenticated": "AUTHENTICATED", "authenticating": "AUTHENTICATING", "held": "HELD", "unasked": "AUTHENTICATED",
                   "connecting": "CONNECTING"}.get(login.state, "DISCONNECTED")
            rows = [f"bssid={EVERYBODY}", "freq=0", "ssid=", "id=0", "mode=station", "pairwise_cipher=NONE", "group_cipher=NONE",
                    "key_mgmt=IEEE 802.1X (no WPA)", f"wpa_state={'COMPLETED' if good else 'ASSOCIATED'}",
                    *([f"ip_address={port.ip}"] if port.ip else []), f"address={port.mac}", f"Supplicant PAE state={pae}",
                    f"suppPortStatus={'Authorized' if good or login.state == 'unasked' else 'Unauthorized'}",
                    f"EAP state={'SUCCESS' if good else 'FAILURE' if login.state == 'held' else 'IDLE'}"]
            return start + "\n".join(rows)
        if what in ("logoff", "disconnect"):
            login.leave()
        elif what in ("logon", "reconnect", "reassociate"):
            login.begin()
        elif what == "terminate":
            self.d.sign_out(port.name)
        else:
            return f"Unknown command '{what}'"
        return start + "OK"
