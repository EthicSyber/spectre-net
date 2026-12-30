"""Output of the "show" commands for power, voice, protection, priorities and mirroring on switches."""
from __future__ import annotations

from typing import TYPE_CHECKING

from ..interfaces import Port
from ..recovery import CAUSES
from ..storm import TRAFFIC
from .base import table
from .running_config import vlan_ranges

if TYPE_CHECKING:
    from ..devices import Switch


def _ports(d: "Switch", name: str | None = None) -> list[Port]:
    return [p for p in ([d.interface(name)] if name else d.ports) if isinstance(p, Port) and p.physical]


def _word(on: bool) -> str:
    return "enabled" if on else "disabled"


def power_inline(d: "Switch", name: str | None = None) -> str:
    if not d.supply:
        return "% This switch does not supply power"
    widths = (10, 7, 11, 8, 20, 6, 4)
    rows = [("Interface", "Admin", "Oper", "Power", "Device", "Class", "Max"), ("", "", "", "(Watts)", "", "", ""),
            ("-" * 9, "-" * 6, "-" * 10, "-" * 7, "-" * 19, "-" * 5, "-" * 4)]
    for port in _ports(d, name):
        o = d.supply.outlet(port)
        heard = next((n.info.platform for n in d.discovery.neighbors("CDP") if n.port is port), "Ieee PD")
        oper = {"denied": "power-deny"}.get(o.state, o.state)
        rows.append((port.short, o.mode if o.mode != "never" else "off", oper, f"{o.watts:.1f}",
                     heard if o.load else "n/a", o.load.power_class if o.load else "n/a", f"{o.maximum:.1f}"))
    return (f"Available:{d.supply.budget:.1f}(w)  Used:{d.supply.used:.1f}(w)  "
            f"Remaining:{d.supply.remaining:.1f}(w)\n\n"
            + table(rows, widths))


def switchport(d: "Switch", name: str | None = None) -> str:
    out = []
    for port in [d.interface(name)] if name else d.bridge.ports:
        if not isinstance(port, Port) or not port.switched:
            out.append(f"Name: {port.short}\nSwitchport: Disabled")
            continue

        def label(vlan: int | None) -> str:
            known = d.bridge.vlans.get(vlan)
            return "none" if vlan is None else f"{vlan} ({known.name if known else 'Inactive'})"
        trunk = port.mode == "trunk"
        out.append("\n".join([
            f"Name: {port.short}", "Switchport: Enabled",
            f"Administrative Mode: {'trunk' if trunk else 'static access'}",
            f"Operational Mode: {'down' if not port.is_up else 'trunk' if trunk else 'static access'}",
            f"Access Mode VLAN: {label(port.access_vlan)}", f"Trunking Native Mode VLAN: {label(port.native_vlan)}",
            f"Voice VLAN: {label(port.voice_vlan)}",
            f"Trunking VLANs Enabled: {'ALL' if port.allowed_vlans is None else vlan_ranges(port.allowed_vlans)}",
            f"Protected: {str(port.protected).lower()}"]))
    return "\n\n".join(out)


# --- protection ------------------------------------------------------------
def dhcp_snooping(d: "Switch") -> str:
    s = d.bridge.snooping
    running = vlan_ranges(v for v in s.vlans if v in d.bridge.vlans) if s.enabled else "none"
    rows = [("Interface", "Trusted", "Rate limit (pps)"), ("-" * 23, "-" * 7, "-" * 16)]
    rows += [(p.name, "yes" if p.guard.dhcp_trust else "no", p.guard.dhcp_rate or "unlimited") for p in d.bridge.ports
             if p.guard.dhcp_trust or p.guard.dhcp_rate]
    return "\n".join([
        f"Switch DHCP snooping is {_word(s.enabled)}", "DHCP snooping is configured on following VLANs:",
        vlan_ranges(s.vlans), "DHCP snooping is operational on following VLANs:", running,
        f"Insertion of option 82 is {_word(s.agent)}", "Option 82 on untrusted port is not allowed",
        f"Verification of hwaddr field is {_word(s.verify_mac)}",
        "DHCP snooping trust/rate is configured on the following Interfaces:", "", table(rows, (25, 11, 16))])


def _bindings(d: "Switch", found: list) -> str:
    rows = [("MacAddress", "IpAddress", "Lease(sec)", "Type", "VLAN", "Interface"),
            ("-" * 18, "-" * 15, "-" * 10, "-" * 13, "-" * 4, "-" * 20)]
    for b in found:
        left = "infinite" if b.expires is None else f"{b.expires - d.clock.now:.0f}"
        rows.append((str(b.mac).upper(), b.ip, left, "static" if b.expires is None else "dhcp-snooping", b.vlan,
                     b.port.name))
    return f"{table(rows, (20, 17, 12, 15, 6, 20))}\nTotal number of bindings: {len(found)}"


def snooping_bindings(d: "Switch") -> str:
    return _bindings(d, d.bridge.snooping.bindings())


def source_bindings(d: "Switch") -> str:
    return _bindings(d, [*d.bridge.snooping.bindings(), *d.bridge.snooping.configured.values()])


def snooping_statistics(d: "Switch") -> str:
    c = d.bridge.snooping.counters
    return (f" Packets Forwarded                                     = {c['forwarded']}\n"
            f" Packets Dropped                                       = {c['dropped']}\n"
            " Packets Dropped From untrusted ports                  = " + str(c["dropped"]))


def verify_source(d: "Switch") -> str:
    s = d.bridge.snooping
    rows = [("Interface", "Filter-type", "Filter-mode", "IP-address", "Vlan"),
            ("-" * 9, "-" * 11, "-" * 11, "-" * 15, "-" * 5)]
    for p in d.bridge.ports:
        if not p.guard.verify_source:
            continue
        known = [b for b in (*s.bindings(), *s.configured.values()) if b.port is p]
        rows += [(p.short, "ip", "active", b.ip, b.vlan) for b in known] or [(p.short, "ip", "active", "deny-all", "")]
    return table(rows, (11, 13, 13, 17, 5))


def arp_inspection(d: "Switch") -> str:
    s = d.bridge.snooping
    rows = [("Vlan", "Configuration", "Operation", "ACL Match"), ("----", "-" * 13, "-" * 9, "-" * 9)]
    count = [("Vlan", "Forwarded", "Dropped"), ("----", "-" * 9, "-" * 7)]
    for vlan in sorted(s.inspected):
        rows.append((vlan, "Enabled", "Active" if d.bridge.usable(vlan) else "Inactive", s.arp_filters.get(vlan, "")))
        count.append((vlan, s.arp_counters[vlan, "forwarded"], s.arp_counters[vlan, "dropped"]))
    return f"{table(rows, (8, 17, 12, 16))}\n\n{table(count, (8, 14, 10))}"


def arp_interfaces(d: "Switch") -> str:
    rows = [("Interface", "Trust State", "Rate (pps)"), ("-" * 15, "-" * 11, "-" * 10)]
    rows += [(p.short, "Trusted" if p.guard.arp_trust else "Untrusted",
              "None" if p.guard.arp_trust or p.guard.arp_rate is None else p.guard.arp_rate) for p in d.bridge.ports]
    return table(rows, (17, 13, 10))


def arp_lists(d: "Switch") -> str:
    return "\n".join(line for a in d.bridge.snooping.arp_lists.values()
                     for line in (f"ARP access list {a.name}", *(f"    {arp_rule(r)}" for r in a.rules)))


def arp_rule(rule: tuple) -> str:
    allow, ip, mac = rule
    where = f"ip host {ip} mac host {mac.cisco}" if ip else "ip any mac any"
    return f"{'permit' if allow else 'deny'} {where}"


def storm_control(d: "Switch") -> str:
    rows = [("Interface", "Filter State", "Upper", "Lower", "Current", "Traffic"),
            ("-" * 9, "-" * 13, "-" * 11, "-" * 11, "-" * 11, "-" * 9)]
    for p in d.bridge.ports:
        for traffic in TRAFFIC:
            level = p.guard.storm.get(traffic)
            if not level:
                continue
            meter = d.bridge.storm.meter(p, traffic)
            state = "Link Down" if not p.is_up else "Blocking" if meter.blocking else "Forwarding"

            def show(value: float, pps: bool = level.unit == "pps") -> str:
                return f"{value:g} pps" if pps else f"{value:.2f}%"
            rows.append((p.short, state, show(level.rising), show(level.falling), show(max(meter.amount, meter.last)),
                         traffic))
    return table(rows, (11, 15, 13, 13, 13, 9))


def recovery(d: "Switch") -> str:
    r = d.recovery
    rows = [("ErrDisable Reason", "Timer Status"), ("-" * 17, "-" * 14)]
    rows += [(cause, _word(cause in r.causes).capitalize()) for cause in CAUSES]
    out = [table(rows, (29, 14)), "", f"Timer interval: {r.interval} seconds", "",
           "Interfaces that will be enabled at the next timeout:"]
    waiting = [(p.short, p.err_reason, f"{t.when / 1e9 - d.clock.now:.0f}") for p, t in r.waiting.items()
               if t.active and p.err_disabled]
    if waiting:
        out += ["", table([("Interface", "Errdisable reason", "Time left(sec)"), ("-" * 9, "-" * 17, "-" * 14),
                           *waiting], (12, 21, 14))]
    return "\n".join(out)


def shut_ports(d: "Switch") -> str:
    return table([("Port", "Name", "Status", "Reason"),
                  *((p.short, p.description[:18], "err-disabled", p.err_reason) for p in d.ports if p.err_disabled)],
                 (10, 19, 13, 20))


# --- mirroring and priorities ----------------------------------------------
def monitor(d: "Switch", number: int | None = None) -> str:
    out = []
    for s in d.bridge.mirror.sessions.values():
        if number not in (None, s.number):
            continue
        lines = [f"Session {s.number}", "---------", "Type                   : Local Session"]
        for title, sources in (("Source Ports", {p.short: way for p, way in s.ports.items()}),
                               ("Source VLANs", {str(v): way for v, way in s.vlans.items()})):
            if sources:
                lines.append(f"{title:<23}:")
                for way, words in (("both", "Both"), ("rx", "RX Only"), ("tx", "TX Only")):
                    names = [name for name, w in sources.items() if w == way]
                    if names:
                        lines.append(f"    {words:<19}: {','.join(names)}")
        if s.destination:
            lines += [f"Destination Ports      : {s.destination.short}",
                      f"    Encapsulation      : {'Replicate' if s.replicate else 'Native'}",
                      "          Ingress      : Disabled"]
        out.append("\n".join(lines))
    return "\n\n".join(out) or "No SPAN configuration is present in the system."


def mls_qos(d: "Switch") -> str:
    return f"QoS is {_word(d.bridge.qos.enabled)}\nQoS ip packet dscp rewrite is enabled"


def mls_qos_interface(d: "Switch", name: str) -> str:
    port, qos = d.interface(name), d.bridge.qos
    if not isinstance(port, Port):
        return "% QoS works on ports only"
    wants = "cos" if port.trust_phone and not port.trust else port.trust
    return "\n".join([
        port.name, f"trust state: {f'trust {qos.trusts(port)}' if qos.trusts(port) else 'not trusted'}",
        f"trust mode: {f'trust {wants}' if wants else 'not trusted'}",
        f"trust enabled flag: {'ena' if port.trust or port.trust_phone else 'dis'}", "COS override: dis",
        f"default COS: 0\npass-through: none\ntrust device: {'cisco-phone' if port.trust_phone else 'none'}",
        f"priority queue: {'out' if port.priority_queue else 'none'}"])


def cos_map(d: "Switch") -> str:
    values = d.bridge.qos.cos_to_dscp
    return ("   Cos-dscp map:\n        cos:   " + "  ".join(f"{n}" for n in range(8))
            + "\n     --------------------------------\n"
            "       dscp:  " + " ".join(f"{v:>2}" for v in values))
