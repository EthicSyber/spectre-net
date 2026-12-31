"""The routing table, for IPv4 and IPv6 alike: which way a packet should leave."""
from __future__ import annotations

import zlib
from dataclasses import dataclass, field
from ipaddress import IPv4Network, IPv6Network
from typing import TYPE_CHECKING, Any, Iterable, Union

from .addresses import IP
from .errors import NoRouteError, RouteError

if TYPE_CHECKING:
    from .devices import Device
    from .interfaces import Interface

Net = Union[IPv4Network, IPv6Network]


@dataclass(frozen=True)
class Route:
    network: Net
    source: str  # C connected, S static, D from DHCP, RA from a router's advertisement, "O", "O IA", "O E2", "B"
    next_hop: IP | None = None
    interface: "Interface | None" = None
    distance: int = 0
    metric: int = 0
    since: float = field(default=0.0, compare=False)  # when a routing protocol learned it


class RoutingTable:
    """Configured and learned routes. Of several for one network, the lowest distance is used."""

    def __init__(self, device: "Device") -> None:
        self.device = device
        self.static_routes: list[Route] = []
        self.learned: dict[str, list[Route]] = {}  # what each routing protocol found

    def connected(self) -> list[Route]:
        raise NotImplementedError

    def is_local(self, ip: IP) -> bool:
        raise NotImplementedError

    def add_route(self, network: Net, next_hop: IP | None = None, interface: "Interface | None" = None,
                  distance: int = 1, source: str = "S") -> None:
        if next_hop is None and interface is None:
            raise RouteError("A route needs a next hop or an outgoing interface")
        if next_hop is not None and self.is_local(next_hop):
            raise RouteError(f"{next_hop} is this device's own address, so it cannot be the next hop")
        if not 1 <= distance <= 255:
            raise RouteError(f"Distance {distance} is not between 1 and 255")
        self.static_routes = [r for r in self.static_routes
                              if (r.network, r.next_hop, r.interface) != (network, next_hop, interface)]
        self.static_routes.append(Route(network, source, next_hop, interface, distance))
        self.device.routes_changed()

    def remove_route(self, network: Net, next_hop: IP | None = None, source: str | None = None) -> None:
        keep = [r for r in self.static_routes if r.network != network
                or next_hop not in (None, r.next_hop) or source not in (None, r.source)]
        if len(keep) == len(self.static_routes):
            raise RouteError(f"There is no such route to {network}")
        self.static_routes = keep
        self.device.routes_changed()

    def learn(self, protocol: str, routes: "Iterable[Route]") -> bool:
        """Replace everything one routing protocol taught us. True when that changed something."""
        before = {r: r for r in self.learned.get(protocol, [])}
        now = [before.get(r, r) for r in routes]  # an unchanged route keeps its age
        self.learned[protocol] = now
        if len(now) == len(before) and all(r in before for r in now):
            return False
        self.device.routes_changed()
        return True

    def _extra(self) -> list[Route]:
        return self.static_routes + [r for group in self.learned.values() for r in group]

    def routes(self) -> list[Route]:
        """The routes in use now: usable ones, at the best distance for each network."""
        best: dict[Net, list[Route]] = {}
        for route in self.connected():
            best.setdefault(route.network, []).append(route)
        for route in sorted(self._extra(), key=lambda r: r.distance):
            if route.distance >= 255:
                continue
            current = best.setdefault(route.network, [])
            if (not current or current[0].distance == route.distance) and self._resolve(route):
                current.append(route)
        return sorted((r for group in best.values() for r in group),
                      key=lambda r: (int(r.network.network_address), r.network.prefixlen))

    def _resolve(self, route: Route, depth: int = 0) -> "tuple[Interface, IP | None] | None":
        """The interface and neighbour a route leads to, following next hops through other routes."""
        if route.interface:
            return (route.interface, route.next_hop) if route.interface.is_up else None
        if route.next_hop is None or depth > 8:
            return None
        options = [r for r in self.connected() + self._extra()
                   if r is not route and route.next_hop in r.network and r.network.prefixlen > 0]
        for option in sorted(options, key=lambda r: (-r.network.prefixlen, r.distance)):
            if option.source == "C":
                return option.interface, route.next_hop
            found = self._resolve(option, depth + 1)
            if found:
                return found[0], found[1] or route.next_hop
        return None

    def via(self, dst: IP) -> Route | None:
        """The route a packet would take."""
        found = self._matching(dst)
        return found[0] if found else None

    def _matching(self, dst: IP, avoid: "Interface | None" = None) -> list[Route]:
        matches = [r for r in self.routes() if dst in r.network and (avoid is None or r.interface is not avoid)]
        longest = max((r.network.prefixlen for r in matches), default=0)
        return [r for r in matches if r.network.prefixlen == longest]

    def lookup(self, dst: IP, avoid: "Interface | None" = None) -> "tuple[Interface, IP]":
        """Longest prefix match: the outgoing interface and the neighbour to send to.

        Among equally good routes each destination sticks to one, as routers share out traffic.
        A VPN has to avoid itself, or its packets would go around for ever.
        """
        ways = [found for found in map(self._resolve, self._matching(dst, avoid)) if found]
        ways = [way for way in ways if not way[0].wireless] or ways  # a cable is better than the air
        if not ways:
            raise NoRouteError(f"{self.device.name} has no route to {dst}", device=self.device.name, dst=dst)
        interface, hop = ways[zlib.crc32(dst.packed) % len(ways)] if len(ways) > 1 else ways[0]
        return interface, hop or dst

    def describe(self) -> list[dict[str, Any]]:
        """The table as plain data."""
        return [{"network": str(r.network), "source": r.source, "next_hop": str(r.next_hop) if r.next_hop else None,
                 "interface": r.interface.name if r.interface else None, "distance": r.distance, "metric": r.metric}
                for r in self.routes()]
