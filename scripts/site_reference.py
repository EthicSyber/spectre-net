"""The reference pages of the website, as Markdown made from the code itself.

``api()``, ``events()``, ``errors()`` and ``commands()`` read signatures, docstrings, ``emit`` calls and command
tables, so they always describe the version being built. NOTES adds words where a docstring would only repeat the name.
"""
from __future__ import annotations

import ast
import inspect
import re
from pathlib import Path
from typing import Any

import spectrenet
from spectrenet import errors as errors_module
from spectrenet import tools
from spectrenet.__main__ import HELP
from spectrenet.capture import CapturedFrame, describe
from spectrenet.devices import CiscoDevice
from spectrenet.duties import Duties
from spectrenet.errors import SpectreError
from spectrenet.faults import Faults
from spectrenet.link import Link
from spectrenet.junos_schema import SCHEMA, Leaf, Many
from spectrenet.copying import FileSession
from spectrenet.remote import RemoteTerminal
from spectrenet.routeros_menus import MENUS
from spectrenet.terminal import FirewallTerminal, Terminal
from spectrenet.terminal.powershell import PowerShell

PACKAGE = Path(spectrenet.__file__).parent

GROUPS = [
    ("The network", "Everything starts with a `Network`. Devices are added to it, cabled together, and run on its clock.",
     ["Network", "Names", "Faults", "Link"]),
    ("Shared by every device", "Ping, DNS, addresses and services work the same way on anything that has an IP stack.",
     ["Device", "CiscoDevice"]),
    ("Computers", "", ["PC", "Laptop", "Smartphone"]),
    ("Switches and routers", "", ["Switch", "Layer3Switch", "Router"]),
    ("Firewalls and home routers", "", ["Firewall", "HomeRouter"]),
    ("Wireless", "", ["AccessPoint", "WirelessController", "Microwave"]),
    ("Data centre", "", ["LoadBalancer", "ProxyServer", "Storage", "Monitor"]),
    ("The cloud", "", ["Cloud"]),
    ("Modems, VPN and the internet", "", ["Internet", "Modem", "HeadEnd", "MobileModem", "CellTower", "VpnGateway"]),
    ("Phones, printers and cameras", "", ["Phone", "Printer", "Camera"]),
    ("Simple boxes", "They have no command line. `status()` shows what you would see by looking at them.",
     ["Hub", "UnmanagedSwitch", "MediaConverter", "PowerInjector"]),
    ("Recordings, results and terminals", "", ["Capture", "CapturedFrame", "Event", "PingResult", "PingReply",
                                               "TraceResult", "Terminal", "RemoteTerminal", "FileSession"]),
]
ELSEWHERE = {"Faults": Faults, "Link": Link, "CiscoDevice": CiscoDevice, "CapturedFrame": CapturedFrame,
             "PingResult": tools.PingResult, "PingReply": tools.PingReply, "TraceResult": tools.TraceResult,
             "Terminal": Terminal, "RemoteTerminal": RemoteTerminal, "FileSession": FileSession}

NOTES = {
    "CapturedFrame": "One recorded frame: when, on which device and port, and its bytes. `str()` gives a tcpdump-style line.",
    "Event": "What handlers of `Network.on` receive. The fields of an event can be read as attributes, such as "
             "`event.interface`. See [Events](https://ethicsyber.github.io/spectre-net/events.html).",
    "Faults": "Everything that can go wrong, as `net.faults`. Ends are written as in `Network.link`.",
    "PingResult": "What `ping` returns. It counts as true when at least one reply came back.",
    "PingReply": "One line of a ping. `status` is `ok`, `timeout`, `unreachable`, `ttl_expired`, `too_big` or `no_route`.",
    "TraceResult": "What `traceroute` returns: a list of `hops`, and whether the target was `reached`.",
    "Terminal": "A command line, from `device.terminal()`. It returns text and never prints.",
    "Network.add": "Put a device in the network and return it. Names must be unique. `mac` sets its base MAC address.",
    "Network.remove": "Take a device out, with its cables.",
    "Network.disconnect": "Take a cable away for good. To only pull it out, use `net.faults.unplug`.",
    "Network.now": "Simulated seconds since the network was made.",
    "Network.step": "Run one event. False when nothing is left to do.",
    "Network.on": "Call `handler(event)` for one event name, a family such as `\"wifi.*\"`, or `\"*\"`. Returns a function that "
                  "unsubscribes.",
    "Network.load": "Open a lab that was saved with `save`.",
    "Network.to_dict": "The whole lab as plain data, as `save` writes it.",
    "Faults.unplug": "Pull a cable out.", "Faults.plug": "Put a cable back.",
    "Faults.duplicate": "Deliver this share of frames twice.", "Faults.power_off": "Switch a device off.",
    "Faults.power_on": "Switch a device on.",
    "Link.settings": "The current fault settings.", "Link.other": "The port at the other end.",
    "Link.unplug": "Pull it out.", "Link.plug": "Put it back.",
    "Device.interface": "Find an interface by its full or short name, such as `\"g0/1\"` or `\"eth0\"`.",
    "Device.free_port": "The first port without a cable.",
    "Device.power_off": "Switch it off. What it learnt is gone, and its settings stay.",
    "Device.add_route": "Send traffic for a network by way of another router.",
    "Device.remove_route": "Take that route away.",
    "Device.gateway": "The IPv4 default gateway.", "Device.gateway6": "The IPv6 default gateway.",
    "Device.set_dns": "Choose the DNS servers to ask.",
    "Device.serve_http": "Start a web server. `pages` maps paths to text.",
    "Firewall.access_list": "Find an access list, or start one.",
    "Firewall.running_config": "The configuration as text.", "Firewall.zones": "The named interfaces.",
    "HomeRouter.remove_forward": "Close a forwarded port again.",
    "Phone.hang_up": "End the call.", "Phone.voice_vlan": "The VLAN the switch gave it for calls.",
    "Printer.jobs": "What it was asked to print.",
    "Microwave.start": "Heat something for a while.", "Microwave.stop": "Open the door.",
    "Microwave.running": "Whether it is on.",
    "AccessPoint.radio": "The radio for 2.4 or 5 GHz.", "AccessPoint.remove_ssid": "Take a network off the air.",
    "WirelessController.clients": "Everybody connected through its access points.",
    "Capture.stop": "Stop recording, and return the recording.",
    "PingResult.sent": "How many requests went out.", "PingResult.received": "How many were answered.",
    "PingResult.loss": "The share without an answer, from 0 to 1.", "PingResult.rtts": "Round-trip times in seconds.",
    "PingReply.ok": "Whether it was answered.", "CapturedFrame.protocol": "Such as `\"ARP\"` or `\"TCP\"`.",
    "TraceResult.path": "The address at each hop, or None where nobody answered.",
    "Terminal.prompt": "The text in front of the cursor.", "Terminal.close": "Hang up what was started here.",
    "Terminal.hidden": "Whether it waits for a password, which should not show while it is typed.",
    "RemoteTerminal.closed": "Whether the session is over.", "RemoteTerminal.prompt": "The text in front of the cursor there.",
    "RemoteTerminal.fingerprint": "The fingerprint of the other side's SSH key.",
}
# Called by the engine rather than by you.
INSIDE = {"attached", "neighbor_heard", "address_bound", "addresses_changed", "routes_changed", "relay_dhcp", "port_shut",
          "sending", "urgent", "cable_power", "station_ready", "station_gone", "radio_changed", "bridge_frame", "missing",
          "apply", "native_vlan", "like", "push", "to_members", "update_dhcp", "level", "busy_until", "recent_ping_ids",
          "snmp_agent", "describe", "far_end_ready", "impair", "transmit", "deliver", "lan",
          "admits", "set_ways", "swap", "arrive", "wait", "sign_in", "prove", "trust", "reach", "read", "greeting", "finish",
          "hears_dhcp6", "router_advised", "dhcp6_bound", "use_prefix", "shelf", "copies"}
SAME = {"terminal", "status", "power_on", "set_ip", "free_port", "power_off"}  # described once, on Device


def _type(text: Any) -> str:
    if text is inspect.Parameter.empty:
        return ""
    text = text if isinstance(text, str) else getattr(text, "__name__", str(text))
    text = text.replace('"', "").replace("'", "")
    return {"D": "Device", "End": "Device | Port | str"}.get(text, text)


def signature(name: str, thing: Any) -> str:
    """``name(a: str, b: int = 1) -> Result``, broken over lines when it is long."""
    found = inspect.signature(thing)
    parts, star = [], False
    for p in found.parameters.values():
        if p.name == "self":
            continue
        if p.kind is p.KEYWORD_ONLY and not star:
            parts.append("*")
            star = True
        star = star or p.kind is p.VAR_POSITIONAL
        kind, text = _type(p.annotation), {p.VAR_POSITIONAL: "*", p.VAR_KEYWORD: "**"}.get(p.kind, "") + p.name
        text += f": {kind}" if kind else ""
        if p.default is not p.empty:
            default = "..." if "factory" in repr(p.default) else repr(p.default)
            text += f" = {default}" if kind else f"={default}"
        parts.append(text)
    end = _type(found.return_annotation)
    end = f" -> {end}" if end and end != "None" else ""
    line = f"{name}({', '.join(parts)}){end}"
    return line if len(line) <= 88 else f"{name}(\n" + "".join(f"    {p},\n" for p in parts).replace("*,\n", "*,\n") + f"){end}"


def prose(text: str) -> str:
    """A docstring as Markdown: ``code`` marks become `code`, and drawings after :: become blocks."""
    text = re.sub(r"``(.+?)``", r"`\1`", text)
    out, drawing = [], False
    for line in text.splitlines():
        if line.rstrip().endswith("::"):
            out += [line.rstrip()[:-1] if line.strip() != "::" else "", "", "```text"]
            drawing = True
        elif drawing and line.strip() and not line.startswith(" "):
            out += ["```", "", line]
            drawing = False
        else:
            out.append(line[4:] if drawing else line)
    return "\n".join(out + ["```"] * drawing).strip()


def _table(text: str) -> str:
    """Docstrings line some settings up in columns; keep those as a block."""
    return re.sub(r"((?:^\S[^\n]* {3,}\S[^\n]*\n?)+)", lambda m: f"```text\n{m[1].rstrip()}\n```\n", text, flags=re.M)


def _class(name: str, thing: type, known: set[str]) -> list[str]:
    generated = (thing.__doc__ or "").startswith(name + "(")
    about = NOTES.get(name) or ("" if generated else _table(prose(inspect.getdoc(thing) or "")))
    code = [] if name in ELSEWHERE else ["```signature", signature(name, thing), "```", ""]  # you never make those yourself
    out = [f"### {name}", "", *code, about, ""]
    parent = next((c.__name__ for c in thing.__mro__[1:] if c.__name__ in known), "")
    if parent:
        out += [f"Also does everything a [{parent}](#{parent.lower()}) does.", ""]
    for key, value in ({**vars(Duties), **vars(thing)} if name == "Device" else vars(thing)).items():
        plain = value.__func__ if isinstance(value, (staticmethod, classmethod)) else value
        if key.startswith("_") or key in INSIDE and name != "FileSession" or key in SAME and name not in ("Device", "Faults"):
            continue
        words = NOTES.get(f"{name}.{key}")
        if isinstance(plain, property):
            words = words or prose(inspect.getdoc(plain) or "")
            kind = _type(inspect.signature(plain.fget).return_annotation)
            code = f"{key}: {kind}" if kind else key
        elif inspect.isfunction(plain):
            words = words or prose(plain.__doc__ and inspect.cleandoc(plain.__doc__) or "")
            code = signature(key, plain)
        else:
            continue
        if words:
            out += [f"#### {name}.{key}", "", "```signature", code, "```", "", words, ""]
    return out


def api() -> str:
    names = {n: getattr(spectrenet, n) for n in spectrenet.__all__ if inspect.isclass(getattr(spectrenet, n))}
    names.update(ELSEWHERE)
    known, out = set(names), [
        "# Library API", "", f"Version {spectrenet.__version__}, generated from the code. Devices, `Network`, `Capture`, `Event` "
        "and `SpectreError` can be imported straight from `spectrenet`:", "",
        "```python", "from spectrenet import Network, PC, Switch", "```", "",
        "`SpectreError` and everything under it are on the [Errors](https://ethicsyber.github.io/spectre-net/errors.html) page. "
        "Names in quotes work wherever a device is wanted, and `\"sw1:g0/1\"` names a port.", ""]
    listed = {n for _, _, members in GROUPS for n in members}
    rest = [n for n in names if n not in listed and n != "SpectreError"]
    for title, text, members in [*GROUPS, ("More", "", rest)]:
        members = [n for n in members if n in names]
        if members:
            out += [f"## {title}", "", text, ""]
            for name in members:
                out += _class(name, names[name], known)
    out += ["## Reading a frame", "", "`from spectrenet.capture import describe`", "", "### describe", "", "```signature",
            signature("describe", describe), "```", "", prose(describe.__doc__ or ""), ""]
    out += ["## What you can rely on", "", "Names on this page, on [Events](https://ethicsyber.github.io/spectre-net/events.html) and "
            "on [Errors](https://ethicsyber.github.io/spectre-net/errors.html) are for you to use. Everything else you find in the code "
            "belongs to the engine and may change in any version. A name that has to change keeps working for a while and gives a "
            "`DeprecationWarning`. The [changelog](https://github.com/EthicSyber/spectre-net/blob/main/CHANGELOG.md) lists them.", ""]
    return "\n".join(out)


# --- events ----------------------------------------------------------------------------------------
FAMILIES = [
    ("Frames and packets", ("frame", "packet", "icmp")), ("Cables, ports and power", ("link", "device", "fault", "power", "port", "microwave")),
    ("Switching", ("mac", "stp", "channel", "security", "snooping", "guard", "storm", "cdp", "neighbor")),
    ("Addresses and names", ("arp", "ndp", "dhcp", "dhcp6", "dns", "ipv6", "router")),
    ("Routing", ("ospf", "bgp", "gateway", "tunnel")), ("Filtering and address translation", ("acl", "filter", "nat", "firewall", "connection")),
    ("Connections and services", ("tcp", "tls", "http", "tftp", "copy", "printer", "camera")),
    ("Signing in", ("login", "ssh", "radius", "tacacs", "dot1x", "config")),
    ("Phones", ("phone", "voice")), ("Wireless", ("wifi", "capwap")),
    ("Data centre", ("balancer", "proxy", "storage", "nfs", "iscsi", "monitor", "snmp", "syslog", "ntp")),
    ("Virtual machines and the cloud", ("vm", "cloud")),
    ("Modems, VPN and the internet", ("modem", "ppp", "mobile", "internet", "vpn")),
]
MEANING = {
    "frame.sent": "A frame left a port, or an antenna. `raw` holds its bytes.", "frame.received": "A frame arrived.",
    "frame.dropped": "A frame was thrown away. `reason` says why.", "frame.collision": "Two devices on a hub spoke at once.",
    "packet.forwarded": "A router passed a packet on.", "packet.dropped": "An IP packet was thrown away. `reason` says why.",
    "login.accepted": "Somebody signed in to a device. `line` is where, `by` who decided.",
    "login.refused": "A name or a password was wrong.", "ssh.enabled": "A device can be reached with SSH now.",
    "config.changed": "Somebody left configuration mode.", "tacacs.verdict": "A TACACS+ server let somebody in, or did not.",
    "tacacs.ignored": "A TACACS+ message with the wrong secret, or from a stranger.",
    "tftp.stored": "A TFTP server got a file.",
    "icmp.echo": "Somebody was pinged.", "link.up": "An interface came up.", "link.down": "An interface went down.",
    "device.power": "A device was switched on or off.", "fault.unplugged": "A cable was pulled out.",
    "fault.plugged": "A cable was put back.", "fault.changed": "A cable's loss, delay or damage was changed.",
    "power.granted": "A port gave a device its power.", "power.denied": "The power budget was not enough, or the port refused.",
    "power.removed": "A port stopped giving power.", "port.recovering": "A port that was shut for a fault is tried again.",
    "microwave.power": "A microwave oven started or stopped.", "mac.learned": "A switch learnt where a device is.",
    "stp.state": "Spanning tree changed what a port may do.", "stp.root": "A switch now believes in another root bridge.",
    "stp.topology_change": "Spanning tree told the switches to forget old addresses.",
    "stp.bpduguard": "A switch appeared on a port meant for PCs, and the port was shut.",
    "stp.dispute": "A neighbour's spanning tree messages contradict our own.", "stp.native_mismatch": "The two ends disagree about the native VLAN.",
    "channel.joined": "A cable became part of a bundle.", "channel.left": "A cable left its bundle.",
    "channel.suspended": "A cable may not join its bundle, for the `reason` given.",
    "channel.misconfig": "A bundle was shut because the other end is not one.", "security.violation": "Port security met a stranger.",
    "snooping.dropped": "DHCP snooping threw a message away.", "guard.rate": "Too many DHCP or ARP messages on one port, which was shut.",
    "storm.detected": "More broadcast traffic than allowed.", "cdp.native_mismatch": "CDP noticed different native VLANs.",
    "neighbor.found": "CDP or LLDP found a neighbour.", "neighbor.lost": "A CDP or LLDP neighbour went quiet.",
    "arp.learned": "A device learnt which MAC address belongs to an IP address.", "arp.failed": "Nobody answered an ARP request.",
    "arp.conflict": "Somebody else uses our address.", "arp.refused": "ARP inspection refused a message.",
    "dhcp.leased": "A server gave an address out.", "dhcp.bound": "A client has its address.", "dhcp.failed": "No server answered.",
    "dhcp.refused": "A server said no.", "dhcp.expired": "A lease ran out.", "dhcp.released": "A client gave its address back.",
    "dhcp.exhausted": "The pool is empty.", "dhcp.relayed": "A router passed a request on to a server elsewhere.",
    "dhcp6.leased": "A DHCPv6 server gave out an address or a network.", "dhcp6.bound": "A client has what it asked for.",
    "dhcp6.failed": "No DHCPv6 server answered.", "dhcp6.refused": "A DHCPv6 server said no.", "dhcp6.expired": "A DHCPv6 lease ran out.",
    "dhcp6.released": "A client gave its IPv6 address or network back.", "dhcp6.exhausted": "The DHCPv6 pool is empty.",
    "dhcp6.relayed": "A router passed a DHCPv6 message on, in either direction.",
    "copy.stored": "Somebody put a file here over SSH.", "copy.read": "Somebody fetched a file over SSH.",
    "dhcp.untrusted_relay": "A server ignored a request that a switch had marked.",
    "dns.query": "A DNS server was asked.", "dns.failed": "A DNS server could not answer.",
    "dns.transfer": "A DNS server handed a whole zone over.", "dns.copied": "A backup DNS server got a new copy of a zone.", "ipv6.address": "An IPv6 address is ready for use.",
    "ipv6.duplicate": "An IPv6 address was already taken.", "ipv6.conflict": "Somebody else claims our IPv6 address.",
    "ndp.learned": "The IPv6 counterpart of `arp.learned`.", "ndp.failed": "An IPv6 neighbour did not answer.",
    "ndp.lost": "A known IPv6 neighbour stopped answering.", "router.found": "An IPv6 router introduced itself.",
    "router.lost": "An IPv6 router withdrew.", "ospf.neighbor": "An OSPF neighbour changed state.",
    "ospf.elected": "A shared network chose its designated routers.", "ospf.routes": "OSPF worked its routes out again.",
    "ospf.mismatch": "A neighbour's OSPF settings do not fit ours.", "ospf.duplicate_id": "Two routers use the same OSPF id.",
    "bgp.neighbor": "A BGP session came up or went down.", "bgp.state": "A BGP session moved to another state.",
    "bgp.notification": "BGP said why it is closing a session.", "gateway.state": "HSRP or VRRP changed who answers for the shared address.",
    "gateway.mismatch": "Two gateways of one group use different addresses.", "tunnel.recursion": "A tunnel's route to its far end leads through itself.",
    "acl.denied": "An access list refused a packet.", "acl.logged": "A rule with `log` matched.", "nat.created": "A new address translation.",
    "firewall.denied": "A firewall or home router refused something.", "firewall.log": "A line in the firewall's log.",
    "filter.logged": "A term of a Junos firewall filter with `log` or `syslog` matched.",
    "firewall.rule": "A RouterOS rule with `log=yes`, or a Junos policy with `log`, matched.",
    "connection.opened": "A firewall or home router started following a connection.", "connection.closed": "It stopped following one.",
    "tcp.state": "A TCP connection moved to another state.", "tcp.retransmit": "TCP sent something again.",
    "tls.established": "An encrypted connection (HTTPS) is ready. `server` is the name that was asked for.",
    "tls.failed": "An encrypted connection did not come about. `reason` says why, such as a certificate nobody trusts.",
    "http.request": "A web server was asked for a page.", "tftp.request": "A TFTP server was asked for a file.",
    "dot1x.started": "A switch port asks a new device who it is, by `method`.",
    "dot1x.accepted": "A switch port let a device in. `vlan` is set when the login chose one.",
    "dot1x.refused": "A way to sign in came to nothing. `reason` says why.",
    "dot1x.ended": "A device on a switch port is out again.",
    "dot1x.violation": "One device too many on a port that asks for logins.",
    "dot1x.signed_in": "A computer signed in on its switch port.", "dot1x.sign_in_failed": "The switch port refused a computer.",
    "radius.verdict": "A login server decided.", "radius.ignored": "A RADIUS message had the wrong secret.",
    "printer.job": "A printer received a document.", "printer.printed": "A document is finished.", "printer.stopped": "Out of paper or toner.",
    "camera.playing": "Somebody watches a camera.", "camera.stopped": "Somebody stopped watching.",
    "phone.voice_vlan": "A phone learnt its voice VLAN.", "phone.ready": "A phone has its number.", "phone.calling": "A phone dials.",
    "phone.ringing": "A phone rings.", "phone.talking": "A call was answered.", "phone.over": "A call ended.",
    "voice.registered": "A phone signed on at the call server.", "voice.unregistered": "A phone's registration ran out.",
    "voice.call": "The call server connects two numbers.", "wifi.scan": "A client finished listening for networks.",
    "wifi.joining": "A client picked an access point.", "wifi.connected": "A client is online.", "wifi.failed": "Joining did not work.",
    "wifi.disconnected": "A client lost its network, or left it.", "wifi.roamed": "A client moved to another access point.",
    "wifi.joined": "An access point let a client in.", "wifi.left": "An access point lost a client.", "wifi.denied": "An access point refused a client.",
    "wifi.bad_key": "A client used the wrong password.", "wifi.channel": "A radio moved to another channel.",
    "capwap.joined": "An access point found its controller.", "capwap.lost": "An access point lost its controller.",
    "capwap.member": "A controller gained or lost an access point.",
    "balancer.server": "A load balancer began or stopped using a server.", "proxy.request": "A proxy fetched a page, or had a copy.",
    "proxy.denied": "A proxy refused a page.", "storage.failed": "A drive died.", "storage.rebuilt": "A new drive is filled.",
    "nfs.mounted": "A computer opened a shared folder.", "nfs.refused": "A computer may not use a shared folder.",
    "iscsi.refused": "A computer may not use a network disk.", "monitor.alert": "Something watched stopped answering.",
    "monitor.recovered": "It answers again.", "monitor.trap": "A device sent an SNMP trap.",
    "snmp.refused": "An SNMP message had the wrong community.", "syslog.received": "A log server received a line.",
    "ntp.synchronized": "A clock follows a time server.", "ntp.stepped": "A clock was set right in one go.",
    "ntp.lost": "A clock lost its time server.", "modem.online": "A modem reached the provider. `down` and `up` are in Mbit/s.",
    "modem.offline": "A modem lost its line.", "ppp.up": "A PPP login succeeded.", "ppp.down": "A PPP session ended.",
    "ppp.refused": "A provider refused a name or password.", "mobile.connected": "A mobile modem found a tower.",
    "mobile.moved": "It moved on to another tower.", "mobile.lost": "No tower is in reach.",
    "internet.cut": "A cable between two cities was cut.", "internet.mended": "It works again.",
    "vm.started": "A virtual machine was switched on.", "vm.stopped": "A virtual machine went off. `reason` says why.",
    "cloud.machine": "A rented machine has a new `state`.", "cloud.asked": "Somebody asked the cloud for something. `error` is empty when it was done.",
    "cloud.refused": "A security group threw a packet away.",
    "vpn.up": "An encrypted tunnel is ready.", "vpn.down": "An encrypted tunnel ended.", "vpn.rekeyed": "A tunnel has new keys.",
    "vpn.moved": "The other end has a new address.", "vpn.refused": "Somebody with the wrong key or settings was turned away.",
    "vpn.failed": "The other end did not agree.",
}


def _emits() -> dict[str, set[str]]:
    """Every event name in the code, with the fields it carries."""
    found: dict[str, set[str]] = {}
    for path in PACKAGE.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "emit" and node.args):
                continue
            first = node.args[0]
            names = [n.value for n in ([first.body, first.orelse] if isinstance(first, ast.IfExp) else [first])
                     if isinstance(n, ast.Constant) and isinstance(n.value, str)]
            fields = {k.arg for k in node.keywords if k.arg}
            for name in names:
                found.setdefault(name, set()).update(fields)
    for name in ("fault.unplugged", "fault.plugged", "fault.changed"):
        found.setdefault(name, {"link"})
    for name in ("channel.joined", "channel.left", "channel.suspended"):
        found.setdefault(name, {"interface", "channel", "reason"})
    found.setdefault("packet.dropped", set()).add("reason")
    return found


def events() -> str:
    found = _emits()
    out = ["# Events", "", "The engine never prints or draws. It reports, and you subscribe:", "", "```python",
           'stop = net.on("wifi.*", print)      # one name, a family, or "*"', "net.run(30)", "stop()", "```", "",
           "Every event has a `name`, a `time` in simulated seconds and the name of the `device` it happened on. The fields below "
           "can be read as attributes, such as `event.interface`.", ""]
    left = dict(found)
    for title, families in [*FAMILIES, ("More", None)]:
        rows = [n for n in sorted(left) if families is None or n.split(".")[0] in families]
        if not rows:
            continue
        out += [f"## {title}", "", "| Event | What happened | Fields |", "|---|---|---|"]
        for name in rows:
            fields = " ".join(f"`{f}`" for f in sorted(left.pop(name)))
            out.append(f"| `{name}` | {MEANING.get(name, '')} | {fields} |")
        out.append("")
    return "\n".join(out)


# --- errors ----------------------------------------------------------------------------------------
def errors() -> str:
    out = ["# Errors", "", "Every error spectre-net raises is a `SpectreError`. Each class has exactly one parent, so catching a "
           "branch catches everything below it and nothing else.", "", "```python",
           "from spectrenet import Network, SpectreError", "", "net = Network()", "try:", '    net["pc9"]',
           "except SpectreError as error:", "    print(error.message)     # what went wrong",
           "    print(error.hint)        # what might help, or None", "    print(error.code)        # stable, for your own messages",
           "    print(error.to_dict())   # all of it, for a front end", "```", ""]

    def row(cls: type, depth: int) -> None:
        text = (cls.__doc__ or "").strip().splitlines()[0]
        out.append(f"| {chr(160) * 4 * depth}`{cls.__name__}` | {prose(text)} | `{cls.code}` |")
        for child in cls.__subclasses__():
            if child.__module__ == errors_module.__name__:
                row(child, depth + 1)

    out += ["Import the specific ones from `spectrenet.errors`.", ""]
    for branch in SpectreError.__subclasses__():
        if branch.__module__ == errors_module.__name__:
            out += [f"## {branch.__name__}", "", "| Class | Meaning | Code |", "|---|---|---|"]
            row(branch, 0)
            out.append("")
    return "\n".join(out)


# --- commands --------------------------------------------------------------------------------------
MODES = {"user": "Before `enable`", "exec": "After `enable`", "config": "`configure terminal`", "if": "`interface NAME`",
         "range": "`interface range`", "subif": "`interface g0/0.10`", "vlan": "`vlan N`", "dhcp": "`ip dhcp pool NAME`",
         "stdacl": "`ip access-list standard NAME`", "extacl": "`ip access-list extended NAME`", "arpacl": "`arp access-list NAME`",
         "voip": "`voice service voip`", "voipsip": "`sip`, under `voice service voip`", "vglobal": "`voice register global`",
         "vdn": "`voice register dn N`", "vpool": "`voice register pool N`", "ospf": "`router ospf N`", "bgp": "`router bgp N`", "ospf6": "`ipv6 router ospf N`",
         "bgp4": "`address-family ipv4`, under `router bgp N`", "bgp6": "`address-family ipv6`, under `router bgp N`",
         "acl6": "`ipv6 access-list NAME`", "dhcp6": "`ipv6 dhcp pool NAME`", "dhcp6phones": "`vendor-specific 9`, in an IPv6 pool",
         "routemap": "`route-map NAME`", "track": "`track N`", "object": "`object network NAME`", "policy": "`policy-map NAME`",
         "class": "`class NAME`, under a policy map", "bba": "`bba-group pppoe NAME`", "ikeproposal": "`crypto ikev2 proposal NAME`",
         "ikepolicy": "`crypto ikev2 policy NAME`", "keyring": "`crypto ikev2 keyring NAME`", "keypeer": "`peer NAME`, in a keyring",
         "ikeprofile": "`crypto ikev2 profile NAME`", "transform": "`crypto ipsec transform-set NAME ...`",
         "ipsecprofile": "`crypto ipsec profile NAME`", "dhcpserver": "`dhcp server`", "dhcpsubnet": "`subnet NETWORK`, under `dhcp server`"}
SHORT = {"switch": "switches", "layer3switch": "layer 3 switches", "router": "routers", "ap": "access points", "wlc": "controllers"}


def _patterns(tables: dict[str, Any], kinds: dict[str, str]) -> list[str]:
    out, before = [], {c.pattern for c in tables.get("user", [])}
    for mode, commands in tables.items():
        rows: dict[str, set[str]] = {}
        for command in commands:
            if mode == "exec" and command.pattern in before:
                continue
            rows.setdefault(command.pattern, set()).update(k for k in command.only.split(",") if k)
        if not rows:
            continue
        lines = []
        for pattern in sorted(rows):
            only = ", ".join(kinds.get(k, k) for k in sorted(rows[pattern]))
            lines.append(f"{pattern:<58}  {only}".rstrip() if only else pattern)
        out += [f"### {MODES.get(mode, f'`{mode}`')}", "", "```text", *lines, "```", ""]
    return out


def _statements(level: dict[str, Any], depth: int = 0) -> list[str]:
    """What Junos can be told, as a tree. ``<name>`` is yours to fill in, and [ ] takes several values."""
    out = []
    for key, below in level.items():
        name = "    " * depth + re.sub(r"\*([\w-]+)", r"<\1>", key)
        if isinstance(below, (Leaf, Many)):
            value = str(below) if "|" in below or below in ("p2p", "self") else f"<{below}>"
            out.append(f"{name} {f'[ {value} ]' if isinstance(below, Many) else value}")
        else:
            out += [name, *_statements(below or {}, depth + 1)]
    return out


def _menus() -> list[str]:
    out = []
    for path, menu in sorted(MENUS.items()):
        line = path.replace("/", " ").strip()
        out.append(f"/{line}")
        row = "   "
        for name, prop in menu.props.items():
            choices = f"{name}={prop.more.replace(',', '|')}" if prop.kind == "enum" else f"{name}="
            if len(row) + len(choices) > 104:
                out.append(row)
                row = "   "
            row += f" {choices}"
        out.append(row)
    return out


def _vendors() -> list[str]:
    net = spectrenet.Network()
    make = {os: [net.add(cls(f"{os}{n}", os=os)) for n, cls in enumerate((spectrenet.Router, spectrenet.Switch,
                                                                           spectrenet.Layer3Switch))]
            for os in ("ios", "eos", "junos")}

    def patterns(os: str) -> dict[str, set[str]]:
        found: dict[str, set[str]] = {}
        for device in make[os]:
            for mode, table in device.terminal()._every_command().items():
                found.setdefault(mode, set()).update(c.pattern for c in table)
        return found
    ios, eos = patterns("ios"), patterns("eos")
    out = ["## On Arista switches and routers", "", "Any router or switch made with `os=\"eos\"`. Most commands are those of the "
           "Cisco list above. These are new or written another way. Addresses may be written as `10.0.0.1/24`.", ""]
    for mode, found in eos.items():
        if mode in ("range", "subif"):  # the same as one interface
            continue
        new = sorted(found - ios.get(mode, set()) - (eos["user"] if mode == "exec" else set()))
        if new:
            out += [f"### Arista, {MODES.get(mode, f'`{mode}`')}", "", "```text", *new, "```", ""]
    out += ["CDP and HSRP are Cisco's own, so they are not there: use LLDP and VRRP. IPsec, PPPoE, call server and power commands are not either.", "",
            "## On Juniper switches and routers", "", "Any router or switch made with `os=\"junos\"`. Nothing you `set` counts until you "
            "`commit`. Any output can go through `| match`, `| except`, `| find`, `| count` and `| last`.", ""]
    tables = [d.terminal() for d in make["junos"]]
    out += ["### Looking around", "", "```text", *sorted({c.pattern for t in tables for c in t.table}), "```", "",
            "### After `configure`", "", "```text", *sorted({c.pattern for t in tables for c in t.config_table}), "```", "",
            "`show | compare` prints what `commit` would change, and `show | display set` prints the lines to type.", "",
            "### What can be set", "", "```text", *_statements(SCHEMA), "```", "",
            "## On MikroTik switches and routers", "", "Any router or switch made with `os=\"routeros\"`. Every menu knows `print`, with "
            "`detail`, `stats`, `count-only` and `where NAME=VALUE`, and `export`. Lists also know `add`, `set`, `remove`, `enable`, "
            "`disable`, `comment`, `find` and, for firewall rules, `move`. `/ping`, `/tool traceroute` and `/quit` work anywhere.", "",
            "### Menus and what can be set in them", "", "```text", *_menus(), "```", ""]
    return out


def commands() -> str:
    router = spectrenet.Router("r1")
    net = spectrenet.Network()
    net.add(router)
    firewall = net.add(spectrenet.Firewall("fw"))
    out = ["# Commands", "", "What the terminals understand, generated from the code. On network gear, words can be shortened as "
           "long as they stay unambiguous, and `?` shows what may follow.", "",
           "## At the lab prompt", "", "`spectre-net` and the lab terminal on this site start here, at `lab>`.", "",
           "```text", *HELP.splitlines()[1:], "```", "",
           "## On computers", "", "Each system knows its own commands. [Linux, Windows and Mac](docs/systems.md) explains them.", ""]
    for title, os, said in (("Linux", "linux", "Those of Windows at the end are there so that nobody gets stuck."),
                            ("Windows: the command prompt", "windows", "`powershell` opens the other one."),
                            ("Mac", "macos", "")):
        terminal = net.add(spectrenet.PC(os, os=os)).terminal()
        out += [f"### {title}", "", *([said, ""] if said else []), "| Command | What it does |", "|---|---|"]
        out += [f"| `{name}` | {text.replace('|', chr(92) + '|')} |" for name, (_, text) in sorted(terminal.commands.items(), key=lambda x: x[0].lower())]
        out += [""]
    cmdlets = sorted(n[4:].replace("_", "-") for n in dir(PowerShell) if n.startswith("_do_"))
    out += ["### Windows: PowerShell", "", "```text", *(", ".join(cmdlets[n:n + 5]) for n in range(0, len(cmdlets), 5)), "```", "",
            "Programs such as `ping` and `ipconfig` work there too, and so do short names such as `ls`, `cat` and `cd`.", ""]
    out += ["## On switches, routers and access points", "", "In the style of Cisco IOS, which they use unless told otherwise. Words in `<angle brackets>` are yours to fill in. "
            "Where a command exists only on some devices, they are named beside it.", ""]
    out += _patterns(router.terminal()._every_command(), SHORT)  # type: ignore[attr-defined]
    out += ["## On firewalls", "", "In the style of a Cisco ASA.", ""]
    out += _patterns(FirewallTerminal(firewall)._every_command(), SHORT)
    out += _vendors()
    return "\n".join(out)
