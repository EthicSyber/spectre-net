"""Port mirroring ("monitor session", SPAN): copy what some ports carry to a port with a capture tool on it."""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING

from .errors import ConfigurationError
from .packets import Ethernet
from .packets.discovery import CDP_MAC, LLDP_MAC
from .packets.lacp import SLOW_MAC
from .packets.stp import IEEE_MAC, PVST_MAC

if TYPE_CHECKING:
    from .bridge import Bridge
    from .interfaces import Port

WAYS = ("both", "rx", "tx")
_BETWEEN_SWITCHES = (CDP_MAC, LLDP_MAC, SLOW_MAC, IEEE_MAC, PVST_MAC)


@dataclass
class Session:
    """``ports`` and ``vlans`` map each source to "both", "rx" or "tx", as the switch sees it."""

    number: int
    ports: "dict[Port, str]" = field(default_factory=dict)
    vlans: dict[int, str] = field(default_factory=dict)
    destination: "Port | None" = None
    replicate: bool = False  # keep VLAN tags, and copy CDP, spanning tree and the like too


class Mirror:
    def __init__(self, bridge: "Bridge") -> None:
        self.bridge = bridge
        self.sessions: dict[int, Session] = {}

    def session(self, number: int) -> Session:
        return self.sessions.setdefault(number, Session(number))

    def add_source(self, number: int, source: "Port | int", way: str = "both") -> None:
        if way not in WAYS:
            raise ConfigurationError(f"The direction must be one of {', '.join(WAYS)}")
        if not isinstance(source, int) and source.monitoring:
            raise ConfigurationError(f"{source.name} is already a monitor destination")
        session = self.session(number)
        if session.vlans if not isinstance(source, int) else session.ports:
            raise ConfigurationError("A session copies either ports or VLANs, not both")
        if isinstance(source, int):
            session.vlans[source] = way
        else:
            session.ports[source] = way

    def set_destination(self, number: int, port: "Port", replicate: bool = False) -> None:
        if any(port in s.ports for s in self.sessions.values()):
            raise ConfigurationError(f"{port.name} is already a monitor source")
        if not port.physical or port.member:
            raise ConfigurationError(f"{port.name} cannot be a monitor destination")
        if any(s.destination is port and s.number != number for s in self.sessions.values()):
            raise ConfigurationError(f"{port.name} is already the destination of another session")
        session = self.session(number)
        if session.destination is not port:
            self._release(session)
        session.destination, session.replicate, port.monitoring = port, replicate, True
        self.bridge.flush(port=port)
        self.bridge.changed()

    def _release(self, session: Session) -> None:
        if session.destination:
            session.destination.monitoring = False
            session.destination = None
            self.bridge.changed()

    def remove(self, number: int) -> None:
        if number in self.sessions:
            self._release(self.sessions.pop(number))

    def forget(self, port: "Port") -> None:
        """A port-channel is gone."""
        for session in self.sessions.values():
            session.ports.pop(port, None)

    def copy(self, port: "Port", frame: Ethernet, way: str) -> None:
        """Called for every frame that enters ("rx") or leaves ("tx") the switch."""
        for session in self.sessions.values():
            out = session.destination
            if out is None or port is out or not out.is_up:
                continue
            if not session.replicate and frame.dst in _BETWEEN_SWITCHES:
                continue
            wanted = session.ports.get(port)
            if wanted is None and session.vlans and port.switched:
                vlan = frame.vlan or (port.access_vlan if port.mode == "access" else port.native_vlan)
                wanted = session.vlans.get(vlan)
            if wanted in ("both", way):
                out.send_raw((frame if session.replicate else replace(frame, vlan=None)).encode())
