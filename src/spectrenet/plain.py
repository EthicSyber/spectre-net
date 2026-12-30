"""Boxes with nothing to configure: hubs, unmanaged switches and media converters."""
from __future__ import annotations

from collections import deque
from typing import TYPE_CHECKING, Any, Iterator

from .addresses import Mac
from .clock import NS, Timer
from .devices import Device
from .errors import ConfigurationError
from .interfaces import Interface, Port, full_name
from .packets import Ethernet
from .packets.stp import IEEE_MAC
from .power import MOST, PowerSupply

if TYPE_CHECKING:
    from .link import Link

SLOT_BITS, GAP_BITS, JAM_BITS, MAX_TRIES = 512, 96, 48, 16  # from IEEE 802.3
QUEUE = 100  # frames a device can hold while it waits for its turn
MAC_AGING = 300.0


class PlainDevice(Device):
    """No address, no command line. ``status()`` reads its lights."""

    def terminal(self) -> Any:
        raise ConfigurationError(f"{self.name} has no command line",
                                 hint=f'It just passes frames on. From lab>, "look {self.name}" shows its lights.')

    def _lights(self, *extra: str) -> str:
        rows = [f"{p.short:<9}{'up' if p.is_up else 'down':<6}{p.speed // 1_000_000:>6}M  "
                f"in {p.counters['rx_packets']:<8}out {p.counters['tx_packets']:<8}".rstrip() for p in self.ports]
        return "\n".join([*extra, *rows])


# --- hubs ------------------------------------------------------------------
class _Station:
    """One device's turn-taking on a shared cable."""

    def __init__(self, port: Port) -> None:
        self.port = port
        self.queue: deque[bytes] = deque()
        self.tries = 0
        self.timer: Timer | None = None


class Segment:
    """Everything joined by hubs shares one cable, and only one device can talk at a time (CSMA/CD).

    A device listens first and waits while it hears another. Two that start too
    close together to hear each other collide: both stop, wait a random time,
    which grows with every failure, and give up on a frame after 16 tries.
    """

    def __init__(self, hubs: "list[Hub]", looped: bool = False) -> None:
        self.hubs, self.looped = hubs, looped
        self.clock = hubs[0].clock
        self.speed = min(h.speed for h in hubs)
        self.stations: dict[Port, _Station] = {}
        self.sending: _Station | None = None
        self.started = self.free_at = 0  # nanoseconds
        self.finish: Timer | None = None

    def _ns(self, bits: int) -> int:
        return bits * NS // self.speed

    def _later(self, station: _Station, when: int) -> None:
        station.timer = self.clock.after(max(0, when - self.clock.now_ns) / NS, self._try, station)

    def transmit(self, port: Port, raw: bytes) -> None:
        station = self.stations.setdefault(port, _Station(port))
        if len(station.queue) >= QUEUE:
            port.device.emit("frame.dropped", interface=port.name, reason="too busy: the queue is full", raw=raw)
            return
        station.queue.append(raw)
        if len(station.queue) == 1:
            self._try(station)

    def _try(self, station: _Station) -> None:
        now, port = self.clock.now_ns, station.port
        if not port.is_up or port.link is None:
            for raw in station.queue:
                port.device.emit("frame.dropped", interface=port.name, reason="link went down", raw=raw)
            station.queue.clear()
            return
        if self.looped:
            self._collide([station])
        elif self.sending:
            other = self.sending.port.link
            # how long a signal takes to get from one device to the other
            blind = min(self._ns(SLOT_BITS), round((port.link.latency + (other.latency if other else 0)) * NS))
            if now - self.started < blind:
                self._collide([self.sending, station])
            else:
                self._later(station, self.free_at)
        elif now < self.free_at:
            self._later(station, self.free_at)
        else:
            length = self._ns((len(station.queue[0]) + 8) * 8)
            self.sending, self.started = station, now
            self.free_at = now + length + self._ns(GAP_BITS)
            self.finish = self.clock.after(length / NS, self._sent, station)

    def _collide(self, stations: list[_Station]) -> None:
        if self.finish:
            self.finish.cancel()
        self.sending = None
        self.free_at = self.clock.now_ns + self._ns(JAM_BITS + GAP_BITS)
        for hub in self.hubs:
            hub.collisions += 1
        for station in stations:
            port = station.port
            station.tries += 1
            port.counters["collisions"] += 1
            port.device.emit("frame.collision", interface=port.name, tries=station.tries, raw=station.queue[0])
            wait = self.clock.random.randrange(2 ** min(station.tries, 10))
            if station.tries >= MAX_TRIES:
                port.device.emit("frame.dropped", interface=port.name, reason="too many collisions",
                                 raw=station.queue.popleft())
                station.tries = 0
            if station.queue:
                self._later(station, self.free_at + wait * self._ns(SLOT_BITS))

    def _sent(self, station: _Station) -> None:
        self.sending, station.tries = None, 0
        raw = station.queue.popleft()
        self._spread(station.port, raw, 0.0)
        if station.queue:
            self._later(station, self.free_at)

    def _spread(self, sender: Port, raw: bytes, delay: float) -> None:
        """Along one cable, and on through any hub at the other end."""
        link = sender.link
        if link is None or not sender.is_up:
            return
        receiver = link.other(sender)
        for extra, copy in link.impair(sender, raw):
            if isinstance(receiver.device, Hub):
                hub = receiver.device
                hub.note(receiver, "received", copy)
                for port in hub.ports:
                    if port is not receiver and port.is_up:
                        hub.note(port, "sent", copy)
                        self._spread(port, copy, delay + extra)
            else:
                self.clock.after(delay + extra, link.deliver, receiver, copy)

    def close(self) -> Iterator[tuple[Port, bytes]]:
        """Stop, handing back the frames that were still waiting."""
        if self.finish:
            self.finish.cancel()
        for station in self.stations.values():
            if station.timer:
                station.timer.cancel()
            yield from ((station.port, raw) for raw in station.queue)


class Hub(PlainDevice):
    """Repeats everything it hears out of every other port, so all its devices share one cable's speed."""

    kind = "hub"
    shared = True

    def __init__(self, name: str, ports: "int | list[str]" = 8, *, speed: int = 10) -> None:
        super().__init__(name)
        if speed not in (10, 100):
            raise ConfigurationError(f"Hubs run at 10 or 100 megabits per second, not {speed}")
        self.speed = speed * 1_000_000
        self.collisions = 0
        self.segment: Segment | None = None
        kind = "e" if speed == 10 else "fa"
        for port_name in [f"{kind}0/{n}" for n in range(1, ports + 1)] if isinstance(ports, int) else ports:
            self.add_port(port_name)

    @property
    def options(self) -> dict[str, Any]:
        return {"speed": self.speed // 1_000_000}

    def attached(self) -> None:
        self.segment = Segment([self])
        super().attached()

    def note(self, port: Port, what: str, raw: bytes) -> None:
        way = "rx" if what == "received" else "tx"
        port.counters[f"{way}_packets"] += 1
        port.counters[f"{way}_bytes"] += len(raw)
        self.emit("frame." + what, interface=port.name, raw=raw)

    def interface_changed(self, iface: Interface) -> None:
        super().interface_changed(iface)
        if isinstance(iface, Port) and iface.link and isinstance(iface.link.other(iface).device, Hub):
            self._regroup()

    def _regroup(self) -> None:
        """A cable between hubs came or went: work out again which hubs share a segment."""
        hubs = [d for d in self.network.devices.values() if isinstance(d, Hub)] if self.network else []
        waiting = [item for s in {id(h.segment): h.segment for h in hubs if h.segment}.values() for item in s.close()]
        left = list(hubs)
        while left:
            group, cables, queue = [], set(), [left[0]]
            while queue:
                hub = queue.pop()
                if hub in group:
                    continue
                group.append(hub)
                for port in hub.ports:
                    if port.is_up and isinstance(port.link.other(port).device, Hub):
                        cables.add(port.link)
                        queue.append(port.link.other(port).device)
            segment = Segment(group, looped=len(cables) >= len(group))
            for hub in group:
                hub.segment = segment
                left.remove(hub)
        for port, raw in waiting:
            hub = port.link.other(port).device if port.link else None
            if isinstance(hub, Hub):
                hub.segment.transmit(port, raw)

    def status(self) -> str:
        looped = self.segment is not None and self.segment.looped
        note = ["The hubs are cabled in a loop, so nothing gets through."] if looped else []
        return self._lights(f"{self.speed // 1_000_000} Mbit/s hub, {self.collisions} collisions", *note)


# --- unmanaged switches ----------------------------------------------------
class Learner(Device):
    """Remembers which port each address was last seen on."""

    def __init__(self, name: str) -> None:
        super().__init__(name)
        self.mac_table: dict[Mac, tuple[Port, float]] = {}

    def lookup(self, mac: Mac) -> Port | None:
        port, seen = self.mac_table.get(mac, (None, 0.0))
        return port if port and self.clock.now - seen <= MAC_AGING else None

    def learn(self, port: Port, frame: Ethernet) -> bool:
        """Note the sender. False means the frame was only for the other end of the cable."""
        if IEEE_MAC.value < frame.dst.value <= IEEE_MAC.value + 0x0F:
            self.emit("frame.dropped", interface=port.name, reason="reserved for the next device only", raw=b"")
            return False
        if not frame.src.is_group:
            if self.lookup(frame.src) is not port:
                self.emit("mac.learned", vlan=None, mac=frame.src, interface=port.name)
            self.mac_table[frame.src] = port, self.clock.now
        return True

    def interface_changed(self, iface: Interface) -> None:
        super().interface_changed(iface)
        if not iface.is_up:
            self.mac_table = {m: e for m, e in self.mac_table.items() if e[0] is not iface}


class UnmanagedSwitch(Learner, PlainDevice):
    """Learns addresses like any switch, but has no VLANs, no spanning tree and no settings.

    VLAN tags and spanning tree frames pass straight through. LLDP and LACP frames
    stop here, as the standard says they must. It cannot protect itself from a loop.
    ``poe`` is how many watts it can share between phones and cameras over their cables.
    """

    kind = "unmanaged"

    def __init__(self, name: str, ports: "int | list[str]" = 5, *, poe: float | None = None) -> None:
        super().__init__(name)
        for port_name in [f"g0/{n}" for n in range(1, ports + 1)] if isinstance(ports, int) else ports:
            self.add_port(port_name)

        if poe:
            self.supply = PowerSupply(self, poe)

    @property
    def options(self) -> dict[str, Any]:
        return {"poe": self.supply.budget} if self.supply else {}

    def handle_frame(self, port: Port, frame: Ethernet) -> None:
        if not self.learn(port, frame):
            return
        known = None if frame.dst.is_group else self.lookup(frame.dst)
        for out in [known] if known else self.ports:
            if out is not port and out.is_up:
                out.send_frame(frame)

    def status(self) -> str:
        known = sum(self.lookup(m) is not None for m in self.mac_table)
        return self._lights(f"unmanaged switch, {known} addresses learned")


# --- media converters ------------------------------------------------------
class _ConverterPort(Port):
    @property
    def ready(self) -> bool:
        return super().ready and (not self.device.link_fault_pass_through or self.device.far_end_ready(self))


class MediaConverter(PlainDevice):
    """Joins a copper cable (g0/1) to a fibre one (g0/2).

    With ``link_fault_pass_through`` a fault on one side takes the other side
    down too, so the devices at both ends notice. Without it they cannot tell.
    """

    kind = "converter"

    def __init__(self, name: str, ports: "list[str] | None" = None, *, link_fault_pass_through: bool = True) -> None:
        super().__init__(name)
        self.link_fault_pass_through = link_fault_pass_through
        self._looking = False
        for index, port_name in enumerate(ports or ["g0/1", "g0/2"]):
            port_name = full_name(port_name)
            self.interfaces[port_name] = _ConverterPort(self, port_name, index)
        self.copper, self.fibre = self.ports
        self.fibre.medium = "fibre"

    @property
    def options(self) -> dict[str, Any]:
        return {"link_fault_pass_through": self.link_fault_pass_through}

    def _opposite(self, port: Interface) -> Port:
        return self.fibre if port is self.copper else self.copper

    def far_end_ready(self, port: Port) -> bool:
        other = self._opposite(port)
        link: "Link | None" = other.link
        if self._looking or not link or not link.plugged or not other.admin_up:
            return False
        self._looking = True  # converters joined in a ring would otherwise ask each other for ever
        try:
            return link.other(other).ready
        finally:
            self._looking = False

    def interface_changed(self, iface: Interface) -> None:
        super().interface_changed(iface)
        self._opposite(iface).refresh()

    def receive(self, port: Port, raw: bytes) -> None:
        port.counters["rx_packets"] += 1
        port.counters["rx_bytes"] += len(raw)
        self.emit("frame.received", interface=port.name, raw=raw)
        self._opposite(port).send_raw(raw)

    def status(self) -> str:
        way = "on" if self.link_fault_pass_through else "off"
        return self._lights(f"media converter, link fault pass-through {way} (Gi0/1 copper, Gi0/2 fibre)")


class PowerInjector(MediaConverter):
    """Adds power to one cable, for a phone or camera on a switch without PoE.

    The switch goes in g0/1 and the device in g0/2. Data passes straight through.
    """

    kind = "injector"

    def __init__(self, name: str, ports: "list[str] | None" = None) -> None:
        super().__init__(name, ports)
        self.fibre.medium = "copper"
        self.supply = PowerSupply(self, MOST, [self.fibre])

    options: dict[str, Any] = {}

    def status(self) -> str:
        outlet = self.supply.outlet(self.fibre)
        return self._lights(f"power injector, {outlet.watts:g} W to {outlet.load.name if outlet.load else 'nothing'}")
