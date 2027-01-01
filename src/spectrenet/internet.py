"""The internet as one device: cities, the cables between them, distance, and what happens when a cable breaks."""
from __future__ import annotations

import heapq
import math
from dataclasses import dataclass, replace
from functools import partial
from ipaddress import IPv4Address, IPv6Address
from typing import TYPE_CHECKING, Any, Iterable

from .addresses import IP
from .devices import Router
from .errors import ConfigurationError, NoRouteError
from .interfaces import Interface, Port
from .packets import Icmp, Icmp6, IPv4, IPv6
from .renamed import settings
from .stack import IPStack
from .stack6 import IPv6Stack

if TYPE_CHECKING:
    from .services.dns import DnsServer

CITIES: "dict[str, tuple[float, float, str]]" = {  # degrees north and east, and the short name of its airport
    "London": (51.5, -0.1, "lon"), "Paris": (48.9, 2.4, "par"), "Amsterdam": (52.4, 4.9, "ams"),
    "Frankfurt": (50.1, 8.7, "fra"), "Berlin": (52.5, 13.4, "ber"), "Madrid": (40.4, -3.7, "mad"),
    "Lisbon": (38.7, -9.1, "lis"), "Milan": (45.5, 9.2, "mil"), "Marseille": (43.3, 5.4, "mrs"),
    "Stockholm": (59.3, 18.1, "sto"), "Warsaw": (52.2, 21.0, "waw"), "Istanbul": (41.0, 29.0, "ist"),
    "Cairo": (30.0, 31.2, "cai"), "Lagos": (6.5, 3.4, "los"), "Nairobi": (-1.3, 36.8, "nbo"),
    "Johannesburg": (-26.2, 28.0, "jnb"), "Dubai": (25.2, 55.3, "dxb"), "Mumbai": (19.1, 72.9, "bom"),
    "Singapore": (1.35, 103.8, "sin"), "Hong Kong": (22.3, 114.2, "hkg"), "Tokyo": (35.7, 139.7, "tyo"),
    "Seoul": (37.6, 127.0, "sel"), "Sydney": (-33.9, 151.2, "syd"), "Auckland": (-36.8, 174.8, "akl"),
    "New York": (40.7, -74.0, "nyc"), "Toronto": (43.7, -79.4, "yyz"), "Chicago": (41.9, -87.6, "chi"),
    "Dallas": (32.8, -96.8, "dfw"), "Miami": (25.8, -80.2, "mia"), "Los Angeles": (34.1, -118.2, "lax"),
    "San Francisco": (37.8, -122.4, "sfo"), "Seattle": (47.6, -122.3, "sea"), "Mexico City": (19.4, -99.1, "mex"),
    "Bogota": (4.7, -74.1, "bog"), "Sao Paulo": (-23.5, -46.6, "gru"), "Buenos Aires": (-34.6, -58.4, "eze"),
}
CABLES = (
    "London-Paris", "London-Amsterdam", "Amsterdam-Frankfurt", "Paris-Frankfurt", "Frankfurt-Berlin",
    "Amsterdam-Berlin", "Paris-Madrid", "Madrid-Lisbon", "London-Lisbon", "Frankfurt-Milan", "Milan-Marseille",
    "Paris-Marseille", "Berlin-Warsaw", "Berlin-Stockholm", "Amsterdam-Stockholm", "Frankfurt-Istanbul",
    "Milan-Istanbul", "Marseille-Cairo", "Cairo-Dubai", "Istanbul-Dubai", "Dubai-Mumbai", "Marseille-Mumbai",
    "Cairo-Nairobi", "Lisbon-Lagos", "Lagos-Johannesburg", "Nairobi-Johannesburg", "Mumbai-Singapore",
    "Singapore-Hong Kong", "Hong Kong-Tokyo", "Hong Kong-Seoul", "Seoul-Tokyo", "Singapore-Sydney",
    "Sydney-Auckland", "Tokyo-Seattle", "Tokyo-Los Angeles", "Sydney-Los Angeles", "Auckland-Los Angeles",
    "Seattle-San Francisco", "San Francisco-Los Angeles", "Los Angeles-Dallas", "San Francisco-Chicago",
    "Seattle-Chicago", "Dallas-Chicago", "Dallas-Miami", "Chicago-New York", "Chicago-Toronto", "Toronto-New York",
    "New York-Miami", "New York-London", "New York-Paris", "Miami-Sao Paulo", "Miami-Bogota", "Dallas-Mexico City",
    "Bogota-Sao Paulo", "Sao Paulo-Buenos Aires", "Lisbon-Sao Paulo",
)
KM_A_SECOND = 200_000.0  # light in glass
DETOUR = 1.3  # cables never go straight
NOTICE = 3.0  # seconds before the routers send traffic around a broken cable
NAMES = IPv4Address("192.0.2.53")  # where everybody can ask for names
DOMAIN = "backbone.example"


def kilometres(a: str, b: str) -> float:
    """As the crow flies."""
    (lat1, lon1, _), (lat2, lon2, _) = CITIES[a], CITIES[b]
    p1, p2, turn = math.radians(lat1), math.radians(lat2), math.radians(lon2 - lon1)
    half = math.sin((p2 - p1) / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(turn / 2) ** 2
    return 2 * 6371 * math.asin(math.sqrt(half))


def city(name: str) -> str:
    """The full name of a city, from any clear beginning of it or its airport's letters."""
    text = name.strip().lower().replace("_", " ").replace("-", " ")
    found = [c for c in CITIES if text in (c.lower(), CITIES[c][2], c.lower().replace(" ", ""))] or [
        c for c in CITIES if text and c.lower().startswith(text)]
    if len(found) != 1:
        raise ConfigurationError(f"There is no single city called {name!r} here", hint=f"There are {', '.join(CITIES)}.")
    return found[0]


@dataclass
class Cable:
    a: str
    b: str
    cut_at: float | None = None
    loss: float = 0.0  # share of the packets that a full cable throws away
    extra: float = 0.0  # seconds spent in queues

    @property
    def delay(self) -> float:
        return kilometres(self.a, self.b) * DETOUR / KM_A_SECOND

    def __str__(self) -> str:
        return f"{self.a} - {self.b}"


class _Cloud(IPStack):
    """Forwards like any router, but between two cities that takes time, and every city on the way is a hop."""

    device: "Internet"

    def __init__(self, device: "Internet", **options: Any) -> None:
        super().__init__(device, **options)  # type: ignore[arg-type]
        self.v6 = _Cloud6(self)

    def is_local(self, ip: IP) -> bool:
        return super().is_local(ip) or self.device.city_of(ip) is not None

    def _forward(self, packet: IPv4, came_in: Interface) -> None:
        def expired(where: str) -> None:
            self.drop("TTL expired", packet)
            self.send_icmp_error(packet, Icmp(Icmp.TIME_EXCEEDED), self.device.address_of(where))
        self.device.carry(packet, came_in, self, super()._forward, expired)

    def _deliver(self, packet: Any, iface: Interface | None) -> None:
        """Something for the internet's own routers. The way there and back is spent before the answer."""
        wait = self.device.away(packet.dst, iface) if iface else 0.0
        if wait:
            self.device.clock.after(2 * wait, super()._deliver, packet, iface)
        else:
            super()._deliver(packet, iface)


class _Cloud6(IPv6Stack):
    def _forward(self, packet: IPv6, came_in: Interface, split: bool = False) -> None:
        def expired(where: str) -> None:
            self.partner.drop("hop limit reached", packet)
            self.send_error(packet, Icmp6(Icmp6.TIME_EXCEEDED), self.partner.device.address_of(where, 6))
        self.partner.device.carry(packet, came_in, self, partial(super()._forward, split=split), expired)

    def is_local(self, ip: IPv6Address) -> bool:
        return super().is_local(ip) or self.partner.device.city_of(ip) is not None


class Internet(Router):
    """Joins sites all over the world. ``site`` makes a connection in one city, and a cable goes in there.

    Distance costs time, as on the real internet: about 1 ms for every 150 km. ``cut`` breaks a cable between
    two cities, after which traffic takes another way once the routers have noticed.
    """

    kind = "internet"
    introduction = ("SIM-NET", ("router",))
    queue_while_arping = True
    stack_type = _Cloud

    @settings(interfaces="ports")
    def __init__(self, name: str, ports: "int | list[str]" = 0, *, places: "dict[str, str] | None" = None,
                 cut: "Iterable[str]" = (), busy: "dict[str, list[float]] | None" = None) -> None:
        self.places: dict[str, str] = {}  # port, and the city where it is
        self.cables = {tuple(text.split("-")): Cable(*text.split("-")) for text in CABLES}
        self._numbers = {c: n for n, c in enumerate(CITIES, 1)}
        self._ways: "dict[tuple[str, str], list[str]]" = {}
        self._last: "dict[tuple[str, str], float]" = {}
        super().__init__(name, ports)
        self.stack.v6.forwarding = True
        for port, where in (places or {}).items():
            self.places[self.interface(port).name] = city(where)
        for text in cut:
            self.cable(*text.split("-")).cut_at = -NOTICE
        for text, (loss, extra) in (busy or {}).items():
            self.congest(*text.split("-"), loss, extra)

    @property
    def like(self) -> str:
        return "router"

    @property
    def options(self) -> dict[str, Any]:
        return {"places": dict(self.places),
                "cut": [f"{c.a}-{c.b}" for c in self.cables.values() if c.cut_at is not None],
                "busy": {f"{c.a}-{c.b}": [c.loss, c.extra] for c in self.cables.values() if c.loss or c.extra}}

    # --- connecting to it -----------------------------------------------------------------------
    def site(self, where: str, address: str | None = None, *, port: str | None = None) -> Port:
        """A new connection in a city, such as ``site("Paris", "203.0.113.1/24")``. Put a cable in the port it gives."""
        where = city(where)
        made = self.add_port(port or f"g0/{len(self.ports)}")
        self.places[made.name] = where
        made.description = where
        if address:
            self.set_ip(made.name, address)
        made.set_admin(True)
        return made

    def serve_names(self, records: "dict[str, str] | None" = None) -> "DnsServer":
        """Answer questions about names at 192.0.2.53, everywhere without delay as big DNS services do."""
        loop = self.create_interface("Loopback53")
        self.set_ip(loop.name, f"{NAMES}/32")
        server = self.serve_dns(records)
        for name, (_, _, short) in CITIES.items():
            server.add(f"ae1.{short}1.{DOMAIN}", str(self.address_of(name)))
        return server

    def address_of(self, where: str, version: int = 4) -> IP:
        """The address with which the router in a city shows itself in a traceroute."""
        number = self._numbers[where]
        return IPv4Address(f"198.18.{number}.1") if version == 4 else IPv6Address(f"2001:db8:ffff:{number:x}::1")

    def city_of(self, ip: IP) -> str | None:
        """The city whose router has this address."""
        number = int(ip) >> 8 & 0xFF if ip.version == 4 else int(ip) >> 64 & 0xFFFF
        name = list(CITIES)[number - 1] if 0 < number <= len(CITIES) else None
        return name if name and self.address_of(name, ip.version) == ip else None

    # --- the way through ----------------------------------------------------------------------------
    def cable(self, a: str, b: str) -> Cable:
        a, b = city(a), city(b)
        found = self.cables.get((a, b)) or self.cables.get((b, a))
        if not found:
            near = sorted({x for pair in self.cables if a in pair for x in pair} - {a})
            raise ConfigurationError(f"No cable runs straight between {a} and {b}",
                                     hint=f"From {a} there are cables to {', '.join(near)}.")
        return found

    def cut(self, a: str, b: str) -> Cable:
        """Break the cable between two cities. For three seconds, traffic is lost before it goes another way."""
        cable = self.cable(a, b)
        if cable.cut_at is None:
            cable.cut_at = self.clock.now
            self.emit("internet.cut", cable=str(cable))
            self.clock.after(NOTICE, self._ways.clear, background=True)
        return cable

    def mend(self, a: str, b: str) -> Cable:
        """Repair a cable, or end the crowding on it."""
        cable = self.cable(a, b)
        if cable.cut_at is not None:
            self.emit("internet.mended", cable=str(cable))
        cable.cut_at, cable.loss, cable.extra = None, 0.0, 0.0
        self._ways.clear()
        return cable

    def congest(self, a: str, b: str, loss: float = 0.05, delay: float = 0.05) -> Cable:
        """Fill the cable between two cities: a share of the packets is lost, and the others wait."""
        if not 0 <= loss <= 1 or not 0 <= delay <= 10:
            raise ConfigurationError("The loss must be from 0 to 1, and the delay from 0 to 10 seconds")
        cable = self.cable(a, b)
        cable.loss, cable.extra = loss, delay
        return cable

    def mend_all(self) -> None:
        for a, b in self.cables:
            self.mend(a, b)

    def way(self, a: str, b: str) -> list[str]:
        """The cities from one to another, along the quickest cables. Empty when nothing leads there."""
        a, b = city(a), city(b)
        if (a, b) not in self._ways:
            self._ways[a, b] = self._search(a, b)
        return self._ways[a, b]

    def _search(self, a: str, b: str) -> list[str]:
        now = self.clock.now if self.network else 0.0
        todo: "list[tuple[float, str, list[str]]]" = [(0.0, a, [a])]
        done = set()
        while todo:
            took, here, path = heapq.heappop(todo)
            if here == b:
                return path
            if here in done:
                continue
            done.add(here)
            for pair, cable in self.cables.items():
                if here in pair and (cable.cut_at is None or now < cable.cut_at + NOTICE):
                    there = pair[1] if pair[0] == here else pair[0]
                    heapq.heappush(todo, (took + cable.delay, there, [*path, there]))
        return []

    def delay(self, a: str, b: str) -> float:
        """Seconds from one city to another, one way."""
        path = self.way(a, b)
        return sum(self.cable(x, y).delay for x, y in zip(path, path[1:]))

    def away(self, ip: IP, iface: Interface) -> float:
        """How far one of its own addresses is from whoever asks through ``iface``."""
        here = self.places.get(iface.name)
        there = self.city_of(ip) or next((self.places.get(i.name) for i in self.interfaces.values() if i.ip == ip), None)
        return self.delay(here, there) if here and there else 0.0

    def carry(self, packet: Any, came_in: Interface, stack: Any, on: Any, expired: Any) -> None:
        """Take a packet across the world, and hand it to ``on`` at the other end."""
        here = self.places.get(came_in.name)
        try:
            there = self.places.get(stack.lookup(packet.dst)[0].name)
        except NoRouteError:
            there = None
        if not here or not there or here == there:
            on(packet, came_in)
            return
        path = self.way(here, there)
        if not path:
            stack.device.stack.drop("no cable leads there any more", packet)
            if packet.dst.version == 4:
                stack.send_icmp_error(packet, Icmp(Icmp.UNREACHABLE, Icmp.HOST), came_in.ip)
            return
        took = 0.0
        for n, (a, b) in enumerate(zip(path, path[1:]), 1):
            if packet.ttl <= n:
                break  # it dies in city number n, counted from one
            cable = self.cable(a, b)
            if cable.cut_at is not None or cable.loss and self.clock.random.random() < cable.loss:
                stack.device.stack.drop(f"lost between {a} and {b}", packet)
                return
            took += cable.delay + cable.extra * self.clock.random.random() * (cable.extra > 0)
        if packet.ttl <= 1:
            on(packet, came_in)
        elif packet.ttl <= len(path):
            self.clock.after(2 * took, expired, path[packet.ttl - 1])
        else:
            now = self.clock.now
            self._last[here, there] = arrives = max(now + took, self._last.get((here, there), 0.0))
            self.clock.after(arrives - now, self._arrived, replace(packet, ttl=packet.ttl - len(path) + 1), came_in, on)

    def _arrived(self, packet: Any, came_in: Interface, on: Any) -> None:
        if self.powered:
            on(packet, came_in)

    def remove_interface(self, name: str) -> None:
        super().remove_interface(name)
        self.places.pop(name, None)

    def status(self) -> str:
        out = []
        for name, where in self.places.items():
            port = self.interfaces[name]
            far = port.link.other(port).device.name if port.link else "nothing connected"
            out.append(f"{port.short:<8}{where:<15}{str(port.address or ''):<20}{far}".rstrip())
        for c in self.cables.values():
            if c.cut_at is not None:
                out.append(f"Cut       {c}")
            elif c.loss or c.extra:
                out.append(f"Crowded   {c}: {c.loss:.0%} lost, up to {c.extra * 1000:.0f} ms slower")
        return "\n".join(out) or "Nobody is connected"
