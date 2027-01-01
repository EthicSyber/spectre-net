"""Console messages for power, protection and phones, in the words IOS uses."""
from __future__ import annotations

from typing import TYPE_CHECKING

from ..interfaces import short_name
from . import wireless
from .show import clock_text

if TYPE_CHECKING:
    from ..devices import CiscoDevice
    from ..events import Event

EVENTS = ("power.*", "snooping.dropped", "arp.refused", "guard.rate", "storm.detected", "port.recovering",
          "voice.registered", "voice.unregistered", "ospf.neighbor", "ospf.duplicate_id", "ospf.mismatch",
          "bgp.neighbor", "bgp.notification", "gateway.*", "tunnel.recursion", "ipv6.duplicate",
          "vpn.up", "vpn.down", "vpn.refused", "vpn.failed", "ppp.up", "ppp.down", "ppp.refused", "dot1x.*")


def _shut(port: str, cause: str) -> str:
    return f"%PM-4-ERR_DISABLE: {cause} error detected on {port}, putting {port} in err-disable state"


def _routing(event: "Event", debugging: "set[str] | frozenset[str]") -> list[str]:
    name = getattr(event, "interface", "")
    protocol = "OSPFv3" if getattr(getattr(event, "ip", None), "version", 4) == 6 else "OSPF"
    if event.name == "ospf.neighbor":
        text = (f"Process {event.process}, Nbr {event.id} on {name} from {event.old} to {event.new}, {event.reason}")
        if "FULL" in (event.old, event.new) or event.new == "DOWN" and event.old not in ("INIT", "DOWN"):
            return [f"%{protocol}-5-ADJCHG: {text}"]
        return [f"{protocol}-{event.process} ADJ   {short_name(name)}: {event.id} from {event.old} to {event.new}, "
                f"{event.reason}"] if "ospf" in debugging else []
    if event.name == "ospf.duplicate_id":
        return [
            f"%{protocol}-4-DUP_RTRID_NBR: {protocol} detected duplicate router-id {event.id} from {event.ip} on interface {name}"
        ]
    if event.name == "ospf.mismatch":
        return [f"OSPF HELLO {short_name(name)}: Mismatched parameters from {event.ip}: {event.reason}"] \
            if "ospf" in debugging else []
    if event.name == "bgp.neighbor":
        return [f"%BGP-5-ADJCHANGE: neighbor {event.neighbor} {'Up' if event.up else 'Down ' + event.reason}"]
    if event.name == "bgp.notification":
        if (event.code, event.subcode) == (6, 7):  # both sides called at once; nothing is wrong
            return []
        way = "sent to" if event.sent else "received from"
        return [
            f"%BGP-3-NOTIFICATION: {way} neighbor {event.neighbor} {event.code}/{event.subcode} ({event.text}) 0 bytes"
        ]
    if event.name == "gateway.state":
        if event.protocol == "VRRP":
            return [f"%VRRP-6-STATECHANGE: {short_name(name)} Grp {event.group} state {event.old} -> {event.new}"]
        if {event.old, event.new} & {"Active", "Standby"}:
            return [f"%HSRP-5-STATECHANGE: {name} Grp {event.group} state {event.old} -> {event.new}"]
        return []
    if event.name == "gateway.mismatch":
        if event.protocol == "HSRP":
            return [f"%HSRP-4-DIFFVIP1: {name} Grp {event.group} active routers virtual IP address {event.theirs} is "
                    f"different to the locally configured address {event.ours}"]
        return []
    if event.name == "tunnel.recursion":
        return [f"%TUN-5-RECURDOWN: {name} temporarily disabled due to recursive routing"]
    return [f"%IPV6_ND-4-DUPLICATE: Duplicate address {str(event.ip).upper()} on {name}"]


def _lines(event: "Event") -> list[str]:
    """VPNs and logins."""
    if event.name in ("vpn.up", "vpn.down"):
        return [f"%CRYPTO-5-IKEV2_SESSION_STATUS: Crypto tunnel v2 is {event.name[4:].upper()}. "
                f"Peer {event.peer}:{event.port} Id: {event.identity}"]
    if event.name == "vpn.refused":
        return [f"%IKEV2-3-NEG_ABORT: Negotiation aborted due to ERROR: {event.reason} (peer {event.peer})"]
    if event.name == "vpn.failed":
        return [f"%IKEV2-3-NEG_ABORT: Negotiation aborted due to ERROR: {event.reason} (peer {event.peer})"]
    if event.name == "ppp.refused":
        return [f"%PPP-4-AUTHFAIL: Login of {event.user} failed"]
    who = event.interface
    return [f"%DIALER-6-BIND: Interface {short_name(who)} is logged in" if event.name == "ppp.up" else
            f"%DIALER-6-UNBIND: Interface {short_name(who)} is logged out: {event.reason}"]


def _logins(event: "Event") -> list[str]:
    """Logins on ports (802.1X)."""
    port = short_name(event.interface)
    who = f"client ({event.mac.cisco}) on Interface {port}"
    if event.name == "dot1x.started":
        return [f"%AUTHMGR-5-START: Starting '{event.method}' for {who}"]
    if event.name == "dot1x.accepted":
        first = {"dot1x": "%DOT1X-5-SUCCESS", "mab": "%MAB-5-SUCCESS"}.get(event.method)
        out = [f"{first}: Authentication successful for {who}"] if first else []
        if event.vlan:
            out.append(f"%AUTHMGR-5-VLANASSIGN: VLAN {event.vlan} assigned to Interface {port}")
        return [*out, f"%AUTHMGR-5-SUCCESS: Authorization succeeded for {who}"]
    if event.name == "dot1x.refused":
        first = {"dot1x": "%DOT1X-5-FAIL", "mab": "%MAB-5-FAIL"}.get(event.method)
        return [f"{first}: Authentication failed for {who}"] if first else \
            [f"%AUTHMGR-5-FAIL: Authorization failed or unapplied for {who}"]
    if event.name == "dot1x.violation":
        out = [f"%AUTHMGR-5-SECURITY_VIOLATION: Security violation on the interface {event.interface}, "
               f"new MAC address ({event.mac.cisco}) is seen."]
        return [*out, _shut(port, "security-violation")] if event.action == "shutdown" else out
    return []


def lines(event: "Event", device: "CiscoDevice", debugging: "set[str] | frozenset[str]" = frozenset()) -> list[str]:
    if event.name.startswith(("vpn.", "ppp.")):
        return _lines(event)
    if event.name.split(".")[0] in ("ospf", "bgp", "gateway", "tunnel", "ipv6"):
        return _routing(event, debugging)
    name = getattr(event, "interface", "")
    port = short_name(name)
    if event.name.startswith("dot1x."):
        return _logins(event)
    if event.name == "power.granted":
        return [f"%ILPOWER-7-DETECT: Interface {port}: Power Device detected: IEEE PD",
                f"%ILPOWER-5-POWER_GRANTED: Interface {port}: Power granted"]
    if event.name == "power.denied":
        return [f"%ILPOWER-5-ILPOWER_POWER_DENY: Interface {port}: inline power denied. Reason: {event.reason}"]
    if event.name == "power.removed":
        return [f"%ILPOWER-5-IEEE_DISCONNECT: Interface {port}: PD removed"]
    if event.name == "snooping.dropped":
        if event.reason == "untrusted server":
            return ["%DHCP_SNOOPING-5-DHCP_SNOOPING_UNTRUSTED_PORT: DHCP_SNOOPING drop message on untrusted port, "
                    f"message type: DHCP{event.kind}, MAC sa: {event.mac.cisco}"]
        if event.reason == "address mismatch":
            return ["%DHCP_SNOOPING-5-DHCP_SNOOPING_MATCH_MAC_FAIL: DHCP_SNOOPING drop message because the chaddr "
                    f"doesn't match source mac, message type: DHCP{event.kind}, chaddr: {event.client.cisco}, "
                    f"MAC sa: {event.mac.cisco}"]
        return [f"%DHCP_SNOOPING-5-DHCP_SNOOPING_NONZERO_GIADDR: DHCP_SNOOPING drop message on untrusted port "
                f"({event.reason}), message type: DHCP{event.kind}, MAC sa: {event.mac.cisco}"]
    if event.name == "arp.refused":
        why = "ACL_DENY" if event.by_list else "DHCP_SNOOPING_DENY"
        return [f"%SW_DAI-4-{why}: 1 Invalid ARPs ({'Req' if event.request else 'Res'}) on {port}, vlan {event.vlan}."
                f"([{event.mac.cisco}/{event.ip}/{event.target_mac.cisco}/{event.target_ip}/{clock_text(device, event.time)}])"]
    if event.name == "guard.rate":
        if event.what == "ARP":
            return [f"%SW_DAI-4-PACKET_RATE_EXCEEDED: {event.count} packets received in 1 seconds on {port}.",
                    _shut(port, "arp-inspection")]
        return ["%DHCP_SNOOPING-4-DHCP_SNOOPING_ERRDISABLE_WARNING: DHCP Snooping received "
                f"{event.count} DHCP packets on interface {port}", _shut(port, "dhcp-rate-limit")]
    if event.name == "storm.detected":
        what = event.traffic.capitalize()
        if event.action == "shutdown":
            return [_shut(port, "storm-control"),
                    f"%STORM_CONTROL-3-SHUTDOWN: A packet storm was detected on {port}. "
                    "The interface has been disabled."]
        end = " A packet filter action has been applied on the interface." if event.action == "filter" else ""
        return [f"%STORM_CONTROL-3-{'FILTERED' if end else 'TRAP'}: A {what} storm detected on {port}.{end}"]
    if event.name == "port.recovering":
        return [f"%PM-4-ERR_RECOVER: Attempting to recover from {event.reason} err-disable state on {port}"]
    state = "REGISTER" if event.name == "voice.registered" else "UNREGISTER"
    return [f"%SIPPHONE-6-{state}: VOICE REGISTER POOL-{event.number} has {state.lower()}ed. IP:{event.ip}"]


CONSOLE = ("link.*", "arp.conflict", "stp.bpduguard", "stp.native_mismatch", "stp.dispute", "security.violation",
           "channel.*", "cdp.native_mismatch", "acl.logged", "ntp.*", "login.*", "ssh.enabled", *EVENTS, *wireless.EVENTS)
DEBUG = ("icmp.echo",)  # only for whoever asked for it with "debug"
_EXACT = {name for name in CONSOLE if not name.endswith("*")} | {"config.changed"}
_FAMILIES = {name.split(".")[0] for name in CONSOLE if name.endswith("*")}


def wanted(name: str) -> bool:
    """Whether an event gives a console message at all."""
    return name in _EXACT or name.split(".")[0] in _FAMILIES


def console(event: "Event", device: "CiscoDevice", debugging: "set[str] | frozenset[str]" = frozenset()) -> list[str]:
    """What a router or switch writes on its console about an event."""
    name = getattr(event, "interface", "")
    if event.name in ("link.up", "link.down"):
        state = event.name[5:]
        if name.startswith(("Vlan", "Loopback", "Port-channel", "Tunnel", "Null")) or "." in name \
                or name.startswith("Serial") and state == "down" and getattr(device.interfaces.get(name), "carrier", False):
            out = [f"%LINEPROTO-5-UPDOWN: Line protocol on Interface {name}, changed state to {state}"]
        elif state == "down" and not event.admin_up:
            out = [f"%LINK-5-CHANGED: Interface {name}, changed state to administratively down",
                   f"%LINEPROTO-5-UPDOWN: Line protocol on Interface {name}, changed state to down"]
        else:
            out = [f"%LINK-3-UPDOWN: Interface {name}, changed state to {state}",
                   f"%LINEPROTO-5-UPDOWN: Line protocol on Interface {name}, changed state to {state}"]
    elif event.name == "acl.logged":
        action = "permitted" if event.permitted else "denied"
        if event.src.version == 6:
            ports = event.proto in ("tcp", "udp")
            ends = [f"{ip}({port})" if ports else str(ip) for ip, port in (
                (event.src, event.sport), (event.dst, event.dport))]
            kind = {"icmp6": "DP"}.get(event.proto, "P" if ports else "NP")
            about = f" ({event.icmp[0]}/{event.icmp[1]})" if kind == "DP" else ""
            out = [f"%IPV6_ACL-6-ACCESSLOG{kind}: list {event.access_list} {action} "
                   f"{'icmpv6' if kind == 'DP' else event.proto} {ends[0].upper()} -> {ends[1].upper()}{about}, 1 packet"]
        elif not event.extended:
            out = [f"%SEC-6-IPACCESSLOGS: list {event.access_list} {action} {event.src} 1 packet"]
        elif event.proto == "icmp":
            out = [f"%SEC-6-IPACCESSLOGDP: list {event.access_list} {action} icmp {event.src} -> {event.dst} "
                   f"({event.icmp[0]}/{event.icmp[1]}), 1 packet"]
        elif event.proto in ("tcp", "udp"):
            out = [f"%SEC-6-IPACCESSLOGP: list {event.access_list} {action} {event.proto} "
                   f"{event.src}({event.sport}) -> {event.dst}({event.dport}), 1 packet"]
        else:
            out = [f"%SEC-6-IPACCESSLOGNP: list {event.access_list} {action} {event.proto} "
                   f"{event.src} -> {event.dst}, 1 packet"]
    elif event.name == "arp.conflict":
        out = [f"%IP-4-DUPADDR: Duplicate address {event.ip} on {name}, sourced by {event.mac.cisco}"]
    elif event.name == "stp.bpduguard":
        out = [f"%SPANTREE-2-BLOCK_BPDUGUARD: Received BPDU on port {short_name(name)} with BPDU Guard "
               "enabled. Disabling port.",
               f"%PM-4-ERR_DISABLE: bpduguard error detected on {short_name(name)}, "
               f"putting {short_name(name)} in err-disable state"]
    elif event.name == "security.violation":
        out = [f"%PORT_SECURITY-2-PSECURE_VIOLATION: Security violation occurred, caused by MAC address "
               f"{event.mac.cisco} on port {name}."]
        if event.action == "shutdown":
            out.insert(0, f"%PM-4-ERR_DISABLE: psecure-violation error detected on {short_name(name)}, "
                          f"putting {short_name(name)} in err-disable state")
    elif event.name == "channel.misconfig":
        out = [f"%PM-4-ERR_DISABLE: channel-misconfig error detected on {short_name(name)}, "
               f"putting {short_name(name)} in err-disable state"]
    elif event.name == "channel.joined":
        out = [f"%EC-5-BUNDLE: Interface {name} joined port-channel {event.channel}"]
    elif event.name == "channel.left":
        out = [f"%EC-5-UNBUNDLE: Interface {name} left the port-channel {event.channel}"]
    elif event.name == "channel.suspended":
        out = [f"%EC-5-CANNOT_BUNDLE2: {short_name(name)} is not compatible with {event.channel} and will be "
               f"suspended ({event.reason})"]
    elif event.name == "cdp.native_mismatch":
        out = [f"%CDP-4-NATIVE_VLAN_MISMATCH: Native VLAN mismatch discovered on {name} ({event.local}), "
               f"with {event.neighbor} {event.remote_port} ({event.remote})."]
    elif event.name == "stp.dispute":
        out = [f"%SPANTREE-2-BLOCK_DISPUTE: Blocking {short_name(name)} on VLAN{event.vlan:04d}. "
               "The neighbour does not hear this switch."]
    elif event.name == "ntp.synchronized":
        out = [f"%NTP-6-PEERREACH: Peer {event.server} is reachable"]
    elif event.name == "ntp.lost":
        out = [f"%NTP-4-PEERUNREACH: Peer {event.server} is unreachable"]
    elif event.name == "ntp.stepped":
        out = []
    elif event.name == "config.changed":
        by = " by ".join(p for p in (event.where.split()[0], event.by) if p)
        place = event.where.partition(" ")[2]
        out = [f"%SYS-5-CONFIG_I: Configured from console by {by}" + (f" {place}" if place else "")]
    elif event.name == "ssh.enabled":
        out = [f"%SSH-5-ENABLED: SSH {'2.0' if device.logins.version == 2 else '1.99'} has been enabled"]
    elif event.name in ("login.accepted", "login.refused"):
        good, port = event.name == "login.accepted", {"ssh": 22, "telnet": 23}.get(event.protocol, 0)
        about = f"[user: {event.user}] [Source: {event.source or '0.0.0.0'}] [localport: {port}]"
        out = [] if ("success" if good else "failure") not in device.logins.logged else [
            f"%SEC_LOGIN-5-LOGIN_SUCCESS: Login Success {about}" if good else
            f"%SEC_LOGIN-4-LOGIN_FAILED: Login failed {about} [Reason: Login Authentication Failed]"]
    elif event.name == "icmp.echo":
        out = [f"ICMP: echo reply sent, src {event.dst}, dst {event.src}"] if "icmp" in debugging else []
    elif event.name.startswith(("wifi.", "capwap.")):
        out = list(wireless.messages(event, device))
    elif event.name != "stp.native_mismatch":
        out = lines(event, device, debugging)
    else:
        out = [f"%SPANTREE-2-RECV_PVID_ERR: Received BPDU with inconsistent peer vlan id {event.remote} "
               f"on {name} VLAN{event.local}."]
    return out
