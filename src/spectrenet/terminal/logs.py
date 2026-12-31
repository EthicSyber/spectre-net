"""What Junos and RouterOS write in their logs about an event."""
from __future__ import annotations

from ipaddress import IPv4Address
from typing import TYPE_CHECKING

from ..flows import PROTOCOLS

if TYPE_CHECKING:
    from ..devices import CiscoDevice
    from ..events import Event

NAMES = ("link.up", "link.down", "ospf.neighbor", "bgp.neighbor", "gateway.state", "arp.conflict", "filter.logged",
         "firewall.rule", "stp.root", "dhcp.bound", "neighbor.found")


def note(event: "Event", device: "CiscoDevice") -> list[tuple[int, str, str]]:
    """(severity, tag, text) for each line. Most events give none."""
    if event.name not in NAMES:
        return []
    return (_junos if device.os == "junos" else _routeros)(event, device)


def _junos(e: "Event", d: "CiscoDevice") -> list[tuple[int, str, str]]:
    name = getattr(e, "interface", "")
    if e.name in ("link.up", "link.down"):
        up = e.name == "link.up"
        admin = d.interfaces[name].admin_up if name in d.interfaces else True
        index = 500 + list(d.interfaces).index(name) if name in d.interfaces else 500
        return [(4, "mib2d[2101]", f"SNMP_TRAP_LINK_{'UP' if up else 'DOWN'}: ifIndex {index}, ifAdminStatus "
                 f"{'up(1)' if admin else 'down(2)'}, ifOperStatus {'up(1)' if up else 'down(2)'}, ifName {d.shown_name(name, False)}")]
    if e.name == "ospf.neighbor":
        words = {"INIT": "Init", "2WAY": "2Way", "EXSTART": "ExStart", "EXCHANGE": "Exchange", "LOADING": "Loading",
                 "FULL": "Full", "DOWN": "Down"}
        if "FULL" not in (e.old, e.new):
            return []
        area = d.ospf.links[d.interfaces[name]].area if d.ospf and d.interfaces.get(name) in d.ospf.links else IPv4Address(0)
        word = "UP" if e.new == "FULL" else "DOWN"
        return [(5, "rpd[2077]", f"RPD_OSPF_NBR{word}: OSPF neighbor {e.ip if hasattr(e, 'ip') else e.id} (realm ospf-v2 "
                 f"{d.shown_name(name)} area {area}) state changed from {words.get(e.old, e.old)} to {words.get(e.new, e.new)}")]
    if e.name == "bgp.neighbor":
        kind = "Internal" if d.bgp and e.neighbor in d.bgp.peers and d.bgp.peers[e.neighbor].asn == d.bgp.asn else "External"
        asn = d.bgp.peers[e.neighbor].asn if d.bgp and e.neighbor in d.bgp.peers else 0
        states = ("OpenConfirm", "Established (event RecvKeepAlive)") if e.up else ("Established", f"Idle ({e.reason})")
        return [(4, "rpd[2077]", f"RPD_BGP_NEIGHBOR_STATE_CHANGED: BGP peer {e.neighbor} ({kind} AS {asn}) changed state "
                 f"from {states[0]} to {states[1]} (instance master)")]
    if e.name == "gateway.state":
        return [(5, "vrrpd[2090]", f"VRRPD_NEW_{e.new.upper()}: Interface {d.shown_name(name)} group {e.group} changed "
                 f"from {e.old.lower()} to {e.new.lower()}")]
    if e.name == "arp.conflict":
        return [(3, "/kernel", f"KERN_ARP_DUPLICATE_ADDR: duplicate IP address {e.ip} sent from address: {e.mac} "
                 f"({d.shown_name(name)})")]
    if e.name == "filter.logged":
        action = {"accept": "A", "discard": "D"}.get(e.action, "R")
        return [(6, "/kernel", f"FW: {d.shown_name(name)} {action} {PROTOCOLS.get(e.proto, e.proto)} {e.src[0]} {e.dst[0]} "
                 f"{e.src[1]} {e.dst[1]}")]
    return []


def _routeros(e: "Event", d: "CiscoDevice") -> list[tuple[int, str, str]]:
    name = d.shown_name(getattr(e, "interface", "") or "")
    if e.name == "link.up":
        port = d.interfaces.get(e.interface)
        speed = getattr(port, "speed", 1_000_000_000) // 1_000_000
        text = f"{speed // 1000}G" if speed >= 1000 else f"{speed}M"
        return [(6, "interface,info", f"{name} link up (speed {text}, full duplex)")]
    if e.name == "link.down":
        return [(6, "interface,info", f"{name} link down")]
    if e.name == "ospf.neighbor":
        if "FULL" not in (e.old, e.new):
            return []
        return [(6, "route,ospf,info", f"ospf-instance-1 {{ version: 2 router-id: {d.ospf.id if d.ospf else ''} }} "
                 f"neighbor {{ router-id: {e.id} state: {e.new.title()} }} state change to {e.new.title()}")]
    if e.name == "bgp.neighbor":
        return [(6, "route,bgp,info", f"{'Established' if e.up else 'Disconnected'} {{r_id: {d.bgp.id if d.bgp else ''}, "
                 f"r_ip: {e.neighbor}}}")]
    if e.name == "gateway.state":
        return [(6, "vrrp,info", f"vrrp{e.group} now {e.new.upper()}")]
    if e.name == "dhcp.bound":
        return [(6, "dhcp,info", f"dhcp-client on {name} got IP address {getattr(e, 'ip', '')}")]
    if e.name == "firewall.rule":
        flow = f"{e.src[0]}:{e.src[1]}->{e.dst[0]}:{e.dst[1]}" if e.src[1] else f"{e.src[0]}->{e.dst[0]}"
        return [(6, "firewall,info", f"{e.prefix + ' ' if e.prefix else ''}{e.chain}: in:{e.in_interface} out:{e.out_interface}, "
                 f"proto {str(PROTOCOLS.get(e.proto, e.proto)).upper()}, {flow}, len {e.length}")]
    return []
