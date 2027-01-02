"""Build the running configuration of a Cisco-style device from its current state."""
from __future__ import annotations

from typing import TYPE_CHECKING, Iterable

from ..flows import PROTOCOLS
from ..interfaces import Interface, Null, Port, PortChannel, SubInterface, Svi
from ..nat import TIMEOUTS
from ..power import MOST
from ..pppoe import Dialer, VirtualAccess, VirtualTemplate
from ..qos import COS_TO_DSCP
from ..recovery import CAUSES
from ..snooping import ARP_RATE
from ..storm import TRAFFIC
from ..services.dns import RouterNames
from ..tunnels import Tunnel

if TYPE_CHECKING:
    from ..devices import CiscoDevice


def vlan_ranges(vlans: Iterable[int]) -> str:
    """{1, 2, 3, 10} becomes "1-3,10"."""
    parts: list[list[int]] = []
    for vlan in sorted(vlans):
        if parts and vlan == parts[-1][-1] + 1:
            parts[-1] = [parts[-1][0], vlan]
        else:
            parts.append([vlan])
    return ",".join("-".join(map(str, p)) for p in parts) or "none"


def running_config(device: "CiscoDevice", access: bool = True) -> str:
    from . import access as who
    from . import dhcp6, ipv6, monitoring, routing, vpn, wan, wireless
    lines = ["!", "version 15.2", "!", f"hostname {device.hostname}", "!"]
    lines += who.running(device) if access else []
    lines += device.archive.running()
    bridge = getattr(device, "bridge", None)
    if device.like == "layer3switch" and device.stack.forwarding:
        lines += ["ip routing", "!"]
    if device.like == "router" and not device.stack.forwarding:
        lines += ["no ip routing", "!"]
    if device.resolver.domain:
        lines.append(f"ip domain-name {device.resolver.domain}")
    if device.resolver.servers and not device.resolver.from_dhcp:
        lines.append("ip name-server " + " ".join(map(str, device.resolver.servers)))
    if isinstance(device.dns_server, RouterNames):
        lines.append("ip dns server")
    lines += [f"ip host {name} {ip}" for name, ip in device.resolver.hosts.items()]
    lines += [f"ipv6 host {name} {ipv6.upper(ip)}" for name, ip in device.resolver.hosts6.items()]
    if device.stack.v6.forwarding:
        lines.append("ipv6 unicast-routing")
    server = device.dhcp_server
    if server:
        if server.trust_agents:
            lines.append("ip dhcp relay information trust-all")
        for low, high in server.excluded:
            lines.append(f"ip dhcp excluded-address {low}" + (f" {high}" if high != low else ""))
        for pool in server.pools.values():
            lines += ["!", f"ip dhcp pool {pool.name}"]
            if pool.network:
                lines.append(f" network {pool.network.network_address} {pool.network.netmask}")
            if pool.router:
                lines.append(f" default-router {pool.router}")
            if pool.dns:
                lines.append(" dns-server " + " ".join(map(str, pool.dns)))
            if pool.domain:
                lines.append(f" domain-name {pool.domain}")
            if pool.tftp:
                lines.append(" option 150 ip " + " ".join(map(str, pool.tftp)))
            if pool.lease != 86400:
                days, rest = divmod(pool.lease, 86400)
                lines.append(f" lease {days} {rest // 3600} {rest % 3600 // 60}")
    lines += dhcp6.running(device)
    for name, on in (("CDP", device.style.cdp), ("LLDP", device.style.lldp)):
        if device.discovery.running[name] != on:
            lines.append(f"{'no ' if on else ''}{name.lower()} run")
    for name, every, hold in (("CDP", 60, 180), ("LLDP", 30, 120)):
        if device.discovery.every[name] != every:
            lines.append(f"{name.lower()} timer {device.discovery.every[name]}")
        if device.discovery.hold[name] != hold:
            lines.append(f"{name.lower()} holdtime {device.discovery.hold[name]}")
    if bridge:
        lines += ["!", f"spanning-tree mode {bridge.stp.mode}"]
        if bridge.channels.balance != "src-mac":
            lines.append(f"port-channel load-balance {bridge.channels.balance}")
        if bridge.channels.system_priority != 32768:
            lines.append(f"lacp system-priority {bridge.channels.system_priority}")
        lines += [f"no spanning-tree vlan {v}" for v in sorted(bridge.stp.disabled)]
        lines += [f"spanning-tree vlan {v} priority {p}" for v, p in sorted(bridge.stp.priorities.items())]
        for vlan in sorted(bridge.vlans.values(), key=lambda v: v.id):
            if vlan.id == 1:
                continue
            lines += ["!", f"vlan {vlan.id}"]
            if vlan.name != f"VLAN{vlan.id:04d}":
                lines.append(f" name {vlan.name}")
            if vlan.shutdown:
                lines.append(" shutdown")
    if bridge:
        lines += _protection(device)
    lines += wireless.running(device)
    if device.like not in ("switch", "ap"):
        from .voice import running
        lines += running(device)
    if device.like == "router":
        lines += [*wan.running(device), *vpn.running(device)]
    lines.append("!")
    # port-channels come first, so that loading this never copies their settings onto the cables;
    # tunnels come last, because they name the interface they start from
    for iface in sorted(
        device.interfaces.values(), key=lambda i: 2 if isinstance(i, (Tunnel, Dialer, VirtualTemplate)) else
        1 - isinstance(i, PortChannel)
    ):
        if isinstance(iface, (Null, VirtualAccess)) or iface.name == "Capwap0":
            continue
        lines += [f"interface {iface.name}", *(" " + line for line in _interface(device, iface)), "!"]
    for route in device.stack.static_routes:
        if route.source != "S":
            continue
        if device.like in ("switch", "ap") and route.network.prefixlen == 0 and route.next_hop:
            lines.append(f"ip default-gateway {route.next_hop}")
            continue
        via = " ".join(str(v) for v in (route.interface and route.interface.name, route.next_hop) if v)
        lines.append(f"ip route {route.network.network_address} {route.network.netmask} {via}"
                     + (f" {route.distance}" if route.distance != 1 else ""))
    lines += ipv6.running_routes(device)
    lines += [f"track {n} interface {name} line-protocol" for n, name in sorted(device.gateways.tracked.items())]
    lines += routing.running(device)
    if bridge:
        lines += _late(device)
    return "\n".join([*lines, *_nat(device), *_access_lists(device), *ipv6.running_lists(device), *monitoring.running(device),
                      *(who.running_end(device, always=device.os == "ios") if access else []), "!", "end"])


def _nat(device: "CiscoDevice") -> list[str]:
    if device.like != "router":
        return []
    nat, start = device.stack.gate.nat, "ip nat inside source"
    out = [f"ip nat translation {name} {seconds}" for name, seconds in nat.timeouts.items()
           if seconds != TIMEOUTS[name]]
    out += [f"ip nat pool {p.name} {p.first} {p.last} prefix-length {p.prefix}" for p in nat.pools.values()]
    for rule in nat.dynamics:
        to = f"interface {rule.interface}" if rule.interface else f"pool {rule.pool}"
        out.append(f"{start} list {rule.access_list} {to}" + " overload" * rule.overload)
    for s in nat.statics:
        shown = f"interface {s.shown}" if isinstance(s.shown, str) else str(s.shown)
        ports = (f"{PROTOCOLS[s.proto]} ", f" {s.local_port}", f" {s.shown_port}") if s.proto else ("", "", "")
        out.append(f"{start} static {ports[0]}{s.local}{ports[1]} {shown}{ports[2]}")
    return out


def _access_lists(device: "CiscoDevice") -> list[str]:
    out = []
    for access_list in device.access_lists.values():
        numbered = access_list.name.isdigit()
        start = f"access-list {access_list.name} " if numbered else " "
        if not numbered:
            out += ["!", f"ip access-list {'extended' if access_list.extended else 'standard'} {access_list.name}"]
        for _, rule in access_list:
            out += [f"{start}remark {text}" for text in rule.remarks]
            out.append(start + rule.text(access_list.extended))
        out += [f"{start}remark {text}" for text in access_list.remarks]
        out += ["!"] * (not numbered)
    return out


def _interface(device: "CiscoDevice", iface: Interface) -> list[str]:
    from . import dhcp6, dot1x, ipv6, routing, vpn, wan, wireless
    out = []
    if iface.description:
        out.append(f"description {iface.description}")
    if isinstance(iface, SubInterface) and iface.vlan:
        out.append(f"encapsulation dot1Q {iface.vlan}")
    if isinstance(iface, Port) and iface.switched:
        if iface.written_vlan != 1:
            out.append(f"switchport access vlan {iface.written_vlan}")
        if iface.native_vlan != 1:
            out.append(f"switchport trunk native vlan {iface.native_vlan}")
        if iface.allowed_vlans is not None:
            out.append(f"switchport trunk allowed vlan {vlan_ranges(iface.allowed_vlans)}")
        if iface.voice_vlan:
            out.append(f"switchport voice vlan {iface.voice_vlan}")
        if iface.protected:
            out.append("switchport protected")
        if iface.mode == "trunk":
            out.append("switchport mode trunk")
        if iface.portfast:
            out.append("spanning-tree portfast trunk" if iface.portfast_trunk else "spanning-tree portfast")
        elif iface.voice_vlan:
            out.append("no spanning-tree portfast")
        if iface.bpduguard:
            out.append("spanning-tree bpduguard enable")
        if iface.stp_cost is not None:
            out.append(f"spanning-tree cost {iface.stp_cost}")
        if iface.stp_priority != 128:
            out.append(f"spanning-tree port-priority {iface.stp_priority}")
        out += _security(iface) + _guard(iface) + dot1x.running_port(iface)
    else:
        if isinstance(iface, Port) and device.like == "layer3switch":
            out.append("no switchport")
        out += wireless.running_interface(device, iface)
        if iface.name in device.dhcp_clients:
            out.append("ip address dhcp")
        elif getattr(iface, "negotiated", False):
            out.append("ip address negotiated")
        elif iface.address:
            out += [f"ip address {a.ip} {a.netmask}" + " secondary" * (a is not iface.address) for a in iface.addresses]
        elif not getattr(iface, "unnumbered", None):
            out.append("no ip address")
        out += ipv6.running_interface(iface) + dhcp6.running_interface(device, iface) + wan.running_interface(device, iface) + routing.running_interface(iface)
        out += [f"ip access-group {name} {way}" for name, way in ((iface.access_in, "in"), (iface.access_out, "out"))
                if name]
        if iface.nat:
            out.append(f"ip nat {iface.nat}")
    if isinstance(iface, Port):
        out += [f"no {words}" for words, on in (("cdp enable", iface.cdp), ("lldp transmit", iface.lldp_transmit),
                                                ("lldp receive", iface.lldp_receive)) if not on]
    if isinstance(iface, Port) and iface.fixed_speed:
        out.append(f"speed {iface.fixed_speed // 1_000_000}")
    if isinstance(iface, Port) and device.supply and iface.physical:
        o = device.supply.outlet(iface)
        limit = f" max {round(o.maximum * 1000)}" if o.maximum != MOST and o.mode != "never" else ""
        out += [f"power inline {o.mode}{limit}"] if o.mode != "auto" or limit else []
    if isinstance(iface, Port) and iface.lacp_priority != 32768:
        out.append(f"lacp port-priority {iface.lacp_priority}")
    if isinstance(iface, Port) and iface.member:
        out.append(f"channel-group {iface.member.channel.number} mode {iface.member.mode}")
    if iface.mtu != vpn.usual_mtu(iface):
        out.append(f"ip mtu {iface.mtu}")
    if isinstance(iface, Tunnel) and iface.protection:  # last, when everything it needs is there
        out += vpn.running_tunnel(iface)[-1:]
    default_down = isinstance(iface, Port) and device.like == "router" or isinstance(iface, Svi) and iface.vlan == 1
    if not iface.admin_up:
        out.append("shutdown")
    elif default_down:
        out.append("no shutdown")
    return out


def _security(port: Port) -> list[str]:
    s, start = port.security, "switchport port-security"
    if s.is_default:
        return []
    out = [f"{start} maximum {s.maximum}"] if s.maximum != 1 else []
    if s.violation != "shutdown":
        out.append(f"{start} violation {s.violation}")
    if s.aging_minutes:
        out.append(f"{start} aging time {s.aging_minutes}")
    if s.aging_type != "absolute":
        out.append(f"{start} aging type {s.aging_type}")
    if s.sticky:
        out.append(f"{start} mac-address sticky")
    for mac, entry in s.addresses.items():
        if entry.kind != "dynamic":
            out.append(f"{start} mac-address {'sticky ' if entry.kind == 'sticky' else ''}{mac.cisco}"
                       + " vlan voice" * entry.voice)
    return [*out, start] if s.enabled else out


def _protection(device: "CiscoDevice") -> list[str]:
    """Global settings from ports.py that the interfaces do not depend on."""
    s, qos, recovery = device.bridge.snooping, device.bridge.qos, device.recovery
    out = ["dot1x system-auth-control"] if device.bridge.dot1x.on else []
    out += ["ip dhcp snooping"] if s.enabled else []
    if s.vlans:
        out.append(f"ip dhcp snooping vlan {vlan_ranges(s.vlans)}")
    if not s.agent:
        out.append("no ip dhcp snooping information option")
    if not s.verify_mac:
        out.append("no ip dhcp snooping verify mac-address")
    if s.inspected:
        out.append(f"ip arp inspection vlan {vlan_ranges(s.inspected)}")
    for name in dict.fromkeys(s.arp_filters.values()):
        out.append(f"ip arp inspection filter {name} vlan "
                   f"{vlan_ranges(v for v, n in s.arp_filters.items() if n == name)}")
    out += ["errdisable recovery cause all"] if recovery.causes == set(CAUSES) else \
        [f"errdisable recovery cause {cause}" for cause in sorted(recovery.causes)]
    if recovery.interval != 300:
        out.append(f"errdisable recovery interval {recovery.interval}")
    if qos.enabled:
        out.append("mls qos")
    if qos.cos_to_dscp != COS_TO_DSCP:
        out.append("mls qos map cos-dscp " + " ".join(map(str, qos.cos_to_dscp)))
    for rules in s.arp_lists.values():
        out += ["!", f"arp access-list {rules.name}"]
        for allow, ip, mac in rules.rules:
            where = f"ip host {ip} mac host {mac.cisco}" if ip else "ip any mac any"
            out.append(f" {'permit' if allow else 'deny'} {where}")
    return out


def _late(device: "CiscoDevice") -> list[str]:
    """Global settings that name interfaces, so they come after them."""
    out = [f"ip source binding {b.mac.cisco} vlan {b.vlan} {b.ip} interface {b.port.name}"
           for b in device.bridge.snooping.configured.values()]
    for s in device.bridge.mirror.sessions.values():
        start = f"monitor session {s.number}"
        out += [f"{start} source interface {p.name} {way}" for p, way in s.ports.items()]
        out += [f"{start} source vlan {v} {way}" for v, way in s.vlans.items()]
        if s.destination:
            out.append(f"{start} destination interface {s.destination.name}" + " encapsulation replicate" * s.replicate)
    return out


def _guard(port: Port) -> list[str]:
    g, out = port.guard, []
    if g.dhcp_trust:
        out.append("ip dhcp snooping trust")
    if g.dhcp_rate:
        out.append(f"ip dhcp snooping limit rate {g.dhcp_rate}")
    if g.arp_trust:
        out.append("ip arp inspection trust")
    if g.arp_rate != ARP_RATE:
        out.append(f"ip arp inspection limit {f'rate {g.arp_rate}' if g.arp_rate else 'none'}")
    if g.verify_source:
        out.append("ip verify source")
    for traffic in TRAFFIC:
        level = g.storm.get(traffic)
        if level:
            numbers = f"{level.rising:g}" + (f" {level.falling:g}" if level.falling != level.rising else "")
            out.append(f"storm-control {traffic} level {'pps ' if level.unit == 'pps' else ''}{numbers}")
    if g.storm_action != "filter":
        out.append(f"storm-control action {g.storm_action}")
    if port.trust:
        out.append(f"mls qos trust {port.trust}")
    if port.trust_phone:
        out.append("mls qos trust device cisco-phone")
    if port.priority_queue:
        out.append("priority-queue out")
    return out
