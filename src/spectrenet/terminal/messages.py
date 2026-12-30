"""Console messages for power, protection and phones, in the words IOS uses."""
from __future__ import annotations

from typing import TYPE_CHECKING

from ..interfaces import short_name
from .show import clock_text

if TYPE_CHECKING:
    from ..events import Event

EVENTS = ("power.*", "snooping.dropped", "arp.refused", "guard.rate", "storm.detected", "port.recovering",
          "voice.registered", "voice.unregistered")


def _shut(port: str, cause: str) -> str:
    return f"%PM-4-ERR_DISABLE: {cause} error detected on {port}, putting {port} in err-disable state"


def lines(event: "Event") -> list[str]:
    name = getattr(event, "interface", "")
    port = short_name(name)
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
                f"([{event.mac.cisco}/{event.ip}/{event.target_mac.cisco}/{event.target_ip}/{clock_text(event.time)}])"]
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
