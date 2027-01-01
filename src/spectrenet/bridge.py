"""Layer 2 switching: VLANs, MAC learning and flooding."""
from __future__ import annotations

from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Callable

from .addresses import Mac
from .channels import Channels
from .dot1x import EVERYBODY, Authenticator
from .mirror import Mirror
from .errors import ConfigurationError, PacketDecodeError, VlanError
from .interfaces import Port, PortChannel, Svi, check_vlan
from .packets import Ethernet
from .packets.dot11 import ETH_EAPOL
from .packets.stp import IEEE_MAC, PVST_MAC, Bpdu
from .qos import Qos
from .snooping import Snooping
from .spanning_tree import SpanningTree
from .storm import StormControl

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
        self.snooping, self.storm = Snooping(self), StormControl(self)
        self.qos, self.mirror = Qos(self), Mirror(self)
        self.dot1x = Authenticator(self)

    @property
    def ports(self) -> list[Port]:
        """Switch ports that stand on their own. A bundled port is represented by its port-channel."""
        return [i for i in self.device.interfaces.values() if isinstance(i, Port) and i.switched
                and not i.monitoring and (i.member is None or i.member.state == "standalone")]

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
        if settings.get("mode") == "trunk" and port.access.control != "force-authorized":
            raise ConfigurationError(f"Command rejected: {port.name} asks for logins (802.1X).")
        targets = [port] + ([m.port for m in port.members] if isinstance(port, PortChannel) else [])
        for target in targets:
            if any(settings.get(name, getattr(target, name)) != getattr(target, name)
                   for name in ("access_vlan", "voice_vlan")):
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
            if port.security.enabled and port.carries(vlan) and port.is_up:
                port.security.expire()
                if port.security.holds(mac, vlan):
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
        found += [(p.security.vlan(e), m, p) for p in self.ports if p.security.active
                  for m, e in p.security.addresses.items()]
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
        if frame.dst == EVERYBODY or frame.ethertype == ETH_EAPOL:
            self.dot1x.receive(port, frame)
            return
        if port.access.active and not port.access.admit(frame.src, frame.vlan or port.access_vlan):
            self._drop(port, "nobody has signed in on this port")
            return
        if port.mode == "access":
            vlan = frame.vlan or port.access_vlan
            if not port.carries(vlan):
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
        if port.guard.storm and not self.storm.admit(port, frame):
            self._drop(port, "storm control")
            return
        state = self.stp.state(port, vlan)
        if port.security.enabled:
            if state in ("learning", "forwarding") and not frame.src.is_group \
                    and not port.security.admit(frame.src, vlan):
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
        frame = self.qos.classify(port, replace(frame, vlan=None))
        checked = self.snooping.admit(port, vlan, frame)
        if checked is None:
            self._drop(port, "DHCP snooping, ARP inspection or source guard")
            return
        self._deliver(vlan, frame)
        self._send_on(port, vlan, *checked)

    def forward(self, came_in: None, vlan: int, frame: Ethernet) -> None:
        """Send one of the switch's own frames into a VLAN."""
        checked = self.snooping.admit(came_in, vlan, frame)
        if checked:
            self._send_on(came_in, vlan, *checked)

    def _deliver(self, vlan: int, frame: Ethernet) -> None:
        """Hand a frame to the switch itself, if it is for its interface in this VLAN."""
        svi = self.device.interfaces.get(f"Vlan{vlan}")
        if svi and svi.is_up and (frame.dst.is_group or frame.dst == svi.mac or frame.dst in svi.virtual):
            svi.counters["rx_packets"] += 1
            self.device.stack.receive(svi, frame.ethertype, frame.payload, broadcast=frame.dst.is_group)

    def _send_on(self, came_in: Port | None, vlan: int, frame: Ethernet,
                 allowed: "Callable[[Port], bool] | None" = None) -> None:
        """Out of the port where the receiver lives, or all of them if nobody knows."""
        svi = self.device.interfaces.get(f"Vlan{vlan}")
        if came_in is not None and (frame.dst == self.device.base_mac or svi and frame.dst in svi.virtual):
            return
        known = None if frame.dst.is_group else self.lookup(vlan, frame.dst)
        ways: dict[bool, Ethernet] = {}  # with and without a tag, made once for all ports
        for port in [known] if known else self.ports:
            if port is came_in or not port.is_up or not port.carries(vlan) \
                    or not self.stp.forwarding(port, vlan) or not port.access.lets(vlan):
                continue
            if allowed and not allowed(port) or came_in is not None and came_in.protected and port.protected:
                continue
            tagged = vlan != (port.native_vlan if port.mode == "trunk" else port.access_vlan)
            if tagged not in ways:
                ways[tagged] = replace(frame, vlan=vlan if tagged else None)
            port.send_frame(ways[tagged])

    def _drop(self, port: Port, reason: str) -> None:
        self.device.emit("frame.dropped", interface=port.name, reason=reason, raw=b"")

    def interface_changed(self, port: Port) -> None:
        if not port.is_up:
            self.flush(port=port)
            port.security.clear("dynamic")
        self.dot1x.interface_changed(port)
        self.changed()

    def reset(self) -> None:
        self.mac_table.clear()
        self.stp.reset()
        self.snooping.reset()
        self.storm.reset()
        self.dot1x.reset()
