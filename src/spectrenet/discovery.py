"""Neighbour discovery: who is plugged into each port, learned with CDP and LLDP."""
from __future__ import annotations

from dataclasses import dataclass, replace
from typing import TYPE_CHECKING

from .errors import PacketDecodeError
from .interfaces import Port, Svi
from .packets import Ethernet
from .packets.discovery import CDP_MAC, ETH_LLDP, LLDP_MAC, Introduction, decode_cdp, decode_lldp

if TYPE_CHECKING:
    from .clock import Timer
    from .devices import Device


@dataclass
class Neighbor:
    """``info`` is what it said, ``port`` is where we heard it."""
    port: Port
    info: Introduction
    expires: float


class Discovery:
    def __init__(self, device: "Device", platform: str, capabilities: tuple[str, ...], *,
                 cdp: bool = True, lldp: bool = False) -> None:
        self.device, self.platform, self.capabilities = device, platform, capabilities
        self.running = {"CDP": cdp, "LLDP": lldp}
        self.every = {"CDP": 60, "LLDP": 30}
        self.hold = {"CDP": 180, "LLDP": 120}
        self._table: dict[tuple, Neighbor] = {}
        self._timers: dict[str, Timer] = {}

    # --- settings ----------------------------------------------------------
    def start(self) -> None:
        for protocol in self.running:
            self._wait(protocol)

    def set_timer(self, protocol: str, seconds: int) -> None:
        """Say hello every so many seconds, counted from now."""
        self.every[protocol] = seconds
        if self.device.network:
            self._wait(protocol)

    def set_running(self, protocol: str, on: bool) -> None:
        if on == self.running[protocol]:
            return
        if not on and protocol == "LLDP":
            for port in self.device.ports:
                self._send(protocol, port, ttl=0)  # LLDP says goodbye; CDP entries simply run out
        self.running[protocol] = on
        if on:
            self.announce(protocol)
        else:
            self.clear(protocol)

    def clear(self, protocol: str | None = None) -> None:
        self._table = {k: n for k, n in self._table.items() if protocol not in (None, n.info.protocol)}

    # --- sending -----------------------------------------------------------
    def _wait(self, protocol: str) -> None:
        if protocol in self._timers:
            self._timers[protocol].cancel()
        self._timers[protocol] = self.device.clock.after(self.every[protocol], self._tick, protocol, background=True)

    def _tick(self, protocol: str) -> None:
        if self.device.network:
            self._wait(protocol)
            self.announce(protocol)

    def announce(self, protocol: str) -> None:
        for port in self.device.ports:
            self._send(protocol, port)

    def interface_changed(self, port: Port) -> None:
        if port.is_up:
            for protocol in self.running:
                self._send(protocol, port)

    def describe(self, protocol: str, port: Port) -> Introduction:
        address = port.ip or next((i.ip for i in sorted(
            self.device.interfaces.values(), key=lambda i: not isinstance(i, Svi)) if i.ip and i.is_up), None)
        vlan = (port.access_vlan if port.mode == "access" else port.native_vlan) if port.switched else None
        voice = port.voice_vlan if port.switched and port.mode == "access" else None
        return Introduction(protocol, self.device.hostname, port.name if protocol == "CDP" else port.short,
                            self.platform, f"spectre-net simulated {self.device.kind}", self.capabilities, address,
                            vlan, self.hold[protocol], self.device.base_mac, port.half_duplex, voice,
                            self.device.watts if self.device.feed else None)

    def _send(self, protocol: str, port: Port, ttl: int | None = None) -> None:
        if not (self.running[protocol] and port.is_up and (port.cdp if protocol == "CDP" else port.lldp_transmit)) \
                or port.monitoring:
            return
        info = self.describe(protocol, port)
        payload = (info if ttl is None else replace(info, ttl=ttl)).encode()
        if protocol == "CDP":
            port.send_frame(Ethernet(CDP_MAC, port.mac, len(payload), payload))
        else:
            port.send_frame(Ethernet(LLDP_MAC, port.mac, ETH_LLDP, payload))

    # --- receiving ---------------------------------------------------------
    def receive(self, port: Port, frame: Ethernet) -> bool:
        """True when the frame was a neighbour's introduction, which never goes any further."""
        if frame.dst not in (CDP_MAC, LLDP_MAC):
            return False
        protocol = "CDP" if frame.dst == CDP_MAC else "LLDP"
        if not self.running[protocol] or not (port.cdp if protocol == "CDP" else port.lldp_receive):
            return True
        try:
            info = decode_cdp(frame.payload, frame.ethertype) if protocol == "CDP" else decode_lldp(frame.payload)
        except PacketDecodeError as exc:
            self.device.emit("frame.dropped", interface=port.name, reason=str(exc), raw=b"")
            return True
        who = info.device if protocol == "CDP" else info.chassis
        key = protocol, port, who, info.port
        if not info.ttl:
            if self._table.pop(key, None):
                self.device.emit("neighbor.lost", interface=port.name, protocol=protocol, port=info.port)
            return True
        self.neighbors(protocol)  # lets go of anything that ran out
        if key not in self._table:
            self.device.emit("neighbor.found", interface=port.name, protocol=protocol, neighbor=info.device, port=info.port)
        self._table[key] = Neighbor(port, info, self.device.clock.now + info.ttl)
        self.device.neighbor_heard(port, info)
        ours = self.describe(protocol, port).vlan
        if protocol == "CDP" and None not in (ours, info.vlan) and ours != info.vlan:
            self.device.emit("cdp.native_mismatch", interface=port.name, local=ours, remote=info.vlan,
                             neighbor=info.device, remote_port=info.port)
        return True

    def neighbors(self, protocol: str) -> list[Neighbor]:
        now = self.device.clock.now
        self._table = {k: n for k, n in self._table.items() if n.expires > now}
        return sorted((n for n in self._table.values() if n.info.protocol == protocol),
                      key=lambda n: (n.port.index, n.info.device))
