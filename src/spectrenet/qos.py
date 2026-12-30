"""Traffic priorities on a switch ("mls qos"): whose markings to believe, and what goes out first."""
from __future__ import annotations

from dataclasses import replace
from typing import TYPE_CHECKING

from .errors import ConfigurationError
from .packets import ETH_IPV4, Ethernet, IPv4

if TYPE_CHECKING:
    from .bridge import Bridge
    from .interfaces import Port

VOICE, SIGNALLING = 46, 24  # DSCP values: "expedited forwarding" and class selector 3
COS_TO_DSCP = (0, 8, 16, 24, 32, 40, 48, 56)
FIRST = 5  # the class of service that a priority queue sends before anything else


class Qos:
    """Off until ``enabled``: markings pass through untouched and every port is first in, first out.

    Once it is on, markings from a port are wiped unless the port trusts them.
    """

    def __init__(self, bridge: "Bridge") -> None:
        self.bridge = bridge
        self.enabled = False
        self.cos_to_dscp = COS_TO_DSCP

    def set_map(self, values: "tuple[int, ...]") -> None:
        if len(values) != 8 or not all(0 <= v <= 63 for v in values):
            raise ConfigurationError("The map needs eight DSCP values from 0 to 63")
        self.cos_to_dscp = tuple(values)

    def trusts(self, port: "Port") -> str:
        """What is believed on this port now: "cos", "dscp" or ""."""
        if port.trust_phone:
            found = self.bridge.device.discovery.neighbors("CDP")
            if not any(n.port is port and "phone" in n.info.capabilities for n in found):
                return ""
        return port.trust or ("cos" if port.trust_phone else "")

    def classify(self, port: "Port", frame: Ethernet) -> Ethernet:
        """Mark a frame that just came in the way the rest of the switch should see it."""
        if not self.enabled:
            return frame
        trust = self.trusts(port)
        if frame.ethertype != ETH_IPV4 or len(frame.payload) < 20:
            return replace(frame, priority=frame.priority if trust else 0)
        old = frame.payload[1] >> 2
        new = old if trust == "dscp" else self.cos_to_dscp[frame.priority] if trust == "cos" else 0
        payload = frame.payload if new == old else replace(IPv4.decode(frame.payload), dscp=new).encode()
        return replace(frame, payload=payload, priority=new >> 3)

    def mark(self, frame: Ethernet) -> Ethernet:
        """The same for a frame this switch routed or made itself."""
        if self.enabled and frame.ethertype == ETH_IPV4 and len(frame.payload) >= 20:
            return replace(frame, priority=frame.payload[1] >> 5)
        return frame

    def urgent(self, port: "Port", frame: Ethernet) -> bool:
        return self.enabled and port.priority_queue and frame.priority == FIRST
