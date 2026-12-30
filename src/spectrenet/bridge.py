"""Layer 2 switching: VLANs, MAC learning and flooding."""
from __future__ import annotations

from dataclasses import dataclass, replace
from typing import TYPE_CHECKING

from .addresses import Mac
from .channels import Channels
from .errors import ConfigurationError, PacketDecodeError, VlanError
from .interfaces import Port, PortChannel, Svi, check_vlan
from .packets import Ethernet
from .packets.stp import IEEE_MAC, PVST_MAC, Bpdu
from .spanning_tree import SpanningTree

if TYPE_CHECKING:
    from .devices import Device

MAC_AGING = 300.0


@dataclass
class Vlan:
    id: int
    name: str
    shutdown: bool = False


@dataclass
class MacEntry:
    port: Port
    seen: float


class Bridge:
    def __init__(self, device: "Device") -> None:
        self.device = device
        self.vlans: dict[int, Vlan] = {1: Vlan(1, "default")}
        self.mac_table: dict[tuple[int, Mac], MacEntry] = {}
        self.stp = SpanningTree(self)
        self.channels = Channels(self)

    @property
    def ports(self) -> list[Port]:
        """Switch ports that stand on their own. A bundled port is represented by its port-channel."""
        return [i for i in self.device.interfaces.values() if isinstance(i, Port) and i.switched
                and (i.member is None or i.member.state == "standalone")]

    # --- configuration -----------------------------------------------------
    def add_vlan(self, vlan: int, name: str | None = None) -> Vlan:
        if 1002 <= check_vlan(vlan) <= 1005:
            raise VlanError(f"VLAN {vlan} is reserved")
        entry = self.vlans.setdefault(vlan, Vlan(vlan, f"VLAN{vlan:04d}"))
        if name:
            if any(v.name == name and v.id != vlan for v in self.vlans.values()):
                raise VlanError(f"Another VLAN is already called {name}")
            entry.name = name
        self.changed()
        return entry

    def remove_vlan(self, vlan: int) -> None:
        if vlan == 1:
            raise VlanError("Default VLAN 1 may not be deleted")
        if self.vlans.pop(vlan, None) is None:
            raise VlanError(f"VLAN {vlan} does not exist")
        self.flush(vlan=vlan)
        self.changed()

    def set_port(self, port: Port, **settings: object) -> None:
        """Change port settings. Settings on a port-channel apply to its cables too."""
        if settings.get("mode") == "trunk" and port.security.enabled:
            raise ConfigurationError(f"Command rejected: port security is enabled on {port.name}.")
        targets = [port] + ([m.port for m in port.members] if isinstance(port, PortChannel) else [])
        for target in targets:
            if settings.get("access_vlan", target.access_vlan) != target.access_vlan:
                target.security.clear("dynamic")
            for name, value in settings.items():
                setattr(target, name, value)
            self.flush(port=target)
        self.changed()

    def set_access(self, port: Port, vlan: int) -> None:
        self.add_vlan(vlan) if check_vlan(vlan) not in self.vlans else None
        self.set_port(port, mode="access", access_vlan=vlan)

    def set_trunk(self, port: Port, allowed: "set[int] | None" = None, native: int = 1) -> None:
        self.set_port(port, mode="trunk", native_vlan=check_vlan(native),
                      allowed_vlans=None if allowed is None else frozenset(map(check_vlan, allowed)))

    def changed(self) -> None:
        """Call after changing VLANs or port settings directly."""
        if self.device.network:
            self.channels.refresh()
            self.stp.sync()
            for iface in list(self.device.interfaces.values()):
                if isinstance(iface, Svi):
                    iface.refresh()

    def usable(self, vlan: int) -> bool:
        return vlan in self.vlans and not self.vlans[vlan].shutdown

    def vlan_active(self, vlan: int) -> bool:
        """An SVI comes up once some port is forwarding in its VLAN."""
        return self.usable(vlan) and any(
            p.is_up and p.carries(vlan) and self.stp.forwarding(p, vlan) for p in self.ports)

    # --- MAC table ---------------------------------------------------------
    def secured(self, vlan: int, mac: Mac) -> Port | None:
        """The port this address is tied to by port security, if any."""
        for port in self.ports:
            if port.security.enabled and port.access_vlan == vlan and port.is_up:
                port.security.expire()
                if mac in port.security.addresses:
                    return port
        return None

    def lookup(self, vlan: int, mac: Mac) -> Port | None:
        secured = self.secured(vlan, mac)
        if secured:
            return secured
        entry = self.mac_table.get((vlan, mac))
        if entry and self.device.clock.now - entry.seen > MAC_AGING:
            del self.mac_table[vlan, mac]
            return None
        return entry.port if entry else None

    def entries(self) -> list[tuple[int, Mac, Port]]:
        found = [(v, m, self.lookup(v, m)) for v, m in list(self.mac_table)]
        found += [(p.access_vlan, m, p) for p in self.ports if p.security.active for m in p.security.addresses]
        return sorted({(v, m, p) for v, m, p in found if p}, key=lambda e: (e[0], e[1].value))

    def flush(self, *, vlan: int | None = None, port: Port | None = None, mac: Mac | None = None,
              keep: Port | None = None, older_than: float = -1) -> None:
        """Forget learned addresses, on every port but ``keep``."""
        now = self.device.network.clock.now if self.device.network else 0
        for key, entry in list(self.mac_table.items()):
            if vlan in (None, key[0]) and port in (None, entry.port) and mac in (None, key[1]) \
                    and entry.port is not keep and now - entry.seen > older_than:
                del self.mac_table[key]

    # --- frames ------------------------------------------------------------
    def receive(self, port: Port, frame: Ethernet) -> None:
        if frame.dst in (IEEE_MAC, PVST_MAC):
            try:
                self.stp.receive(port, Bpdu.decode(frame.payload, frame.ethertype), frame.vlan)
            except PacketDecodeError as exc:
                self._drop(port, str(exc))
            return
        if port.mode == "access":
            vlan = port.access_vlan
            if frame.vlan not in (None, vlan):
                self._drop(port, f"tagged for VLAN {frame.vlan} on an access port")
                return
        else:
            vlan = frame.vlan or port.native_vlan
            if not port.carries(vlan):
                self._drop(port, f"VLAN {vlan} is not allowed on this trunk")
                return
        if not self.usable(vlan):
            self._drop(port, f"VLAN {vlan} does not exist or is shut down")
            return
        state = self.stp.state(port, vlan)
        if port.security.enabled:
            if state in ("learning", "forwarding") and not frame.src.is_group \
                    and not port.security.admit(frame.src):
                self._drop(port, f"port security: {frame.src} is not allowed here")
                return
        elif state in ("learning", "forwarding") and not frame.src.is_group \
                and not self.secured(vlan, frame.src):
            old = self.mac_table.get((vlan, frame.src))
            self.mac_table[vlan, frame.src] = MacEntry(port, self.device.clock.now)
            if not old or old.port is not port:
                self.device.emit("mac.learned", vlan=vlan, mac=frame.src, interface=port.name)
        if state != "forwarding":
            self._drop(port, f"spanning tree is {state}")
            return
        self.forward(port, vlan, replace(frame, vlan=None))

    def forward(self, came_in: Port | None, vlan: int, frame: Ethernet) -> None:
        """Send a frame on in one VLAN. ``came_in`` is None for the switch's own frames."""
        if came_in is not None:
            svi = self.device.interfaces.get(f"Vlan{vlan}")
            if svi and svi.is_up and (frame.dst.is_group or frame.dst == svi.mac):
                svi.counters["rx_packets"] += 1
                self.device.stack.receive(svi, frame.ethertype, frame.payload,
                                          broadcast=frame.dst.is_group)
            if frame.dst == self.device.base_mac:
                return
        known = None if frame.dst.is_group else self.lookup(vlan, frame.dst)
        for port in [known] if known else self.ports:
            if port is came_in or not port.is_up or not port.carries(vlan) \
                    or not self.stp.forwarding(port, vlan):
                continue
            tagged = port.mode == "trunk" and vlan != port.native_vlan
            port.send_frame(replace(frame, vlan=vlan if tagged else None))

    def _drop(self, port: Port, reason: str) -> None:
        self.device.emit("frame.dropped", interface=port.name, reason=reason, raw=b"")

    def interface_changed(self, port: Port) -> None:
        if not port.is_up:
            self.flush(port=port)
            port.security.clear("dynamic")
        self.changed()

    def reset(self) -> None:
        self.mac_table.clear()
        self.stp.reset()
