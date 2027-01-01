"""Settings of a switch port that asks for logins, and who is on it. The asking itself is in dot1x.py."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from .addresses import Mac
from .clock import Timer
from .errors import ConfigurationError

if TYPE_CHECKING:
    from .interfaces import Port

CONTROLS = ("force-authorized", "auto", "force-unauthorized")
HOST_MODES = ("single-host", "multi-host", "multi-domain", "multi-auth")
VIOLATIONS = ("shutdown", "restrict", "protect", "replace")
WAITING, PASSED, REFUSED = "waiting", "passed", "refused"


@dataclass(eq=False)
class PortSession:
    """One device on a port that asks to be let in."""

    port: "Port"
    mac: Mac
    number: int
    began: float
    method: str = ""  # "dot1x" or "mab"; or what let it in without a login: "fail", "no-response" or "dead"
    state: str = WAITING
    open: bool = False  # its traffic may pass
    user: str = ""
    vlan: "int | None" = None  # given by the login server, or by the rule that let it in
    voice: bool = False
    mark: bytes = b""
    tried: "dict[str, str]" = field(default_factory=dict)  # how each method ended
    failures: int = 0
    timers: "dict[str, Timer]" = field(default_factory=dict)

    @property
    def key(self) -> "PortSession":
        return self

    def stop(self, *names: str) -> None:
        for name in names or tuple(self.timers):
            timer = self.timers.pop(name, None)
            if timer:
                timer.cancel()


class PortAccess:
    """Settings of one port, and who is on it."""

    def __init__(self, port: "Port") -> None:
        self.port = port
        self.control = "force-authorized"
        self.authenticator = False  # "dot1x pae authenticator"
        self.mab = False
        self.host_mode = "single-host"
        self.violation = "shutdown"
        self.order: "tuple[str, ...]" = ("dot1x", "mab")
        self.open = False  # "authentication open": ask, but let everything through
        self.fail_vlan: "int | None" = None
        self.fail_next = False  # a wrong password leads to the next method
        self.retries = 2
        self.guest_vlan: "int | None" = None  # for those who never answer
        self.dead_vlan: "int | None" = None  # while no login server answers
        self.periodic = False
        self.again_every = 3600
        self.restart = 60
        self.quiet = 60
        self.ask_every = 30
        self.ask_again = 2
        self.sessions: "dict[Mac, PortSession]" = {}
        self.guest = False  # open for anybody, in the guest VLAN
        self._asking: "Timer | None" = None
        self._asked = 0
        self._silent = False  # nobody answered since the cable went in

    @property
    def is_default(self) -> bool:
        fresh = PortAccess(self.port)
        return all(getattr(self, name) == value for name, value in vars(fresh).items() if name in _SETTINGS)

    @property
    def active(self) -> bool:
        return self.control != "force-authorized" and self.port.switched and self.port.device.bridge.dot1x.on

    def set(self, **settings: Any) -> None:
        """Change settings. Whoever is on the port has to sign in again."""
        if settings.get("control", self.control) != "force-authorized" and (
                self.port.mode == "trunk" or self.port.member or not self.port.physical):
            raise ConfigurationError(f"Command rejected: {self.port.name} is "
                                     f"{'a trunk port' if self.port.mode == 'trunk' else 'part of an EtherChannel'}.")
        for name, allowed in (("control", CONTROLS), ("host_mode", HOST_MODES), ("violation", VIOLATIONS)):
            if name in settings and settings[name] not in allowed:
                raise ConfigurationError(f"The choice must be one of {', '.join(allowed)}")
        for name, value in settings.items():
            if name not in _SETTINGS:
                raise ConfigurationError(f"A port login has no setting called {name!r}")
            if name in ("retries", "again_every", "restart", "quiet", "ask_every", "ask_again") and not 1 <= value <= 65535:
                raise ConfigurationError("The number must be from 1 to 65535")
            setattr(self, name, value)
        self.port.device.bridge.dot1x.begin(self.port)

    # --- who is here ---------------------------------------------------------------
    def lets(self, vlan: int) -> bool:
        """Whether the switch may send anything of this VLAN out of the port."""
        if not self.active or self.open or self.guest:
            return True
        if self.control == "force-unauthorized":
            return False
        return any(s.open for s in self.sessions.values()) or self._phone(vlan)

    def _phone(self, vlan: int) -> bool:
        """A phone that introduced itself may use the voice VLAN, unless it has to sign in as well."""
        discovery = self.port.device.discovery
        return vlan == self.port.voice_vlan and self.host_mode in ("single-host", "multi-host") and discovery is not None \
            and any(n.port is self.port and "phone" in n.info.capabilities for p in ("CDP", "LLDP") for n in discovery.neighbors(p))

    def admit(self, mac: Mac, vlan: int) -> bool:
        """Whether a frame from this address may come in. Somebody new is asked who they are."""
        if not self.active:
            return True
        if self.control == "force-unauthorized":
            return False
        if self._phone(vlan) or self.guest and mac not in self.sessions:
            return True
        session = self.sessions.get(mac)
        if session is None:
            if self.host_mode == "multi-host" and any(s.open for s in self.sessions.values()):
                return True
            most = {"single-host": 1, "multi-host": 1, "multi-domain": 2}.get(self.host_mode, 1000)
            if len(self.sessions) >= most and not self.open:
                if self.violation != "replace":
                    self.port.device.bridge.dot1x.violated(self.port, mac)
                    return False
                self.port.device.bridge.dot1x.end(next(iter(self.sessions.values())), "another device took its place")
            session = self.port.device.bridge.dot1x.meet(self.port, mac)
        return session.open or self.open


_SETTINGS = ("control", "authenticator", "mab", "host_mode", "violation", "order", "open", "fail_vlan", "fail_next", "retries",
             "guest_vlan", "dead_vlan", "periodic", "again_every", "restart", "quiet", "ask_every", "ask_again")
