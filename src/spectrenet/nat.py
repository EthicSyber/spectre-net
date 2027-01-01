"""Network address translation as routers do it: static, pools, and many devices sharing one address."""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from ipaddress import IPv4Address
from typing import TYPE_CHECKING, Any, Iterator

from .access_lists import AccessList, describe
from .errors import ConfigurationError
from .flows import FIN, RST, SYN, Endpoint, Flow, Gate, flow_of, is_error, is_request, pick_port, \
    quoted_flow, rewrite, rewrite_error, tcp_flags
from .packets import ICMP, TCP, UDP, Icmp, Icmp6, IPv4

if TYPE_CHECKING:
    from .devices import Device
    from .interfaces import Interface

TIMEOUTS = {"timeout": 86400, "tcp-timeout": 86400, "udp-timeout": 300, "icmp-timeout": 60, "dns-timeout": 60,
            "finrst-timeout": 60}
UNREACHABLE_GAP = 0.5  # IOS sends at most one "unreachable" every half second


@dataclass(frozen=True)
class Static:
    """One inside address, or one port of it, always reachable at the same outside address."""

    local: IPv4Address
    shown: "IPv4Address | str"  # an address, or the name of the interface whose address to use
    proto: int | None = None
    local_port: int = 0
    shown_port: int = 0


@dataclass(frozen=True)
class Pool:
    name: str
    first: IPv4Address
    last: IPv4Address
    prefix: int

    def __contains__(self, ip: IPv4Address) -> bool:
        return self.first <= ip <= self.last

    def __iter__(self) -> Iterator[IPv4Address]:
        return (IPv4Address(n) for n in range(int(self.first), int(self.last) + 1))


@dataclass(frozen=True)
class Dynamic:
    """Translate whatever an access list permits, to a pool or to an interface's address."""

    access_list: str
    pool: str = ""
    interface: str = ""
    overload: bool = False


@dataclass
class Translation:
    """``remote`` is None when the whole address is translated, for anyone."""

    proto: int | None
    shown: Endpoint
    local: Endpoint
    remote: Endpoint | None
    expires: float = 0.0
    closing: bool = False


class Nat:
    def __init__(self, device: "Device") -> None:
        self.device = device
        self.statics: list[Static] = []
        self.pools: dict[str, Pool] = {}
        self.dynamics: list[Dynamic] = []
        self.timeouts = dict(TIMEOUTS)
        self.counters: Counter[str] = Counter()
        self._outward: dict[tuple, Translation] = {}
        self._inward: dict[tuple, Translation] = {}

    # --- configuration -----------------------------------------------------
    def add_static(self, new: Static) -> None:
        for old in self.statics:
            if old == new:
                return
            if old.shown == new.shown and (None in (old.proto, new.proto)
                                           or (old.proto, old.shown_port) == (new.proto, new.shown_port)):
                raise ConfigurationError(f"similar static entry ({old.local} -> {old.shown}) already exists")
        self.statics.append(new)

    def remove_static(self, static: Static) -> None:
        if static not in self.statics:
            raise ConfigurationError("Translation not found")
        self.statics.remove(static)
        self.clear(lambda t: t.local[0] == static.local)

    def add_pool(self, pool: Pool) -> None:
        if pool.first > pool.last or int(pool.first) >> 32 - pool.prefix != int(pool.last) >> 32 - pool.prefix:
            raise ConfigurationError(f"Pool {pool.name}: the start and end addresses do not belong together")
        self.pools[pool.name] = pool

    def remove_pool(self, name: str) -> None:
        if any(d.pool == name for d in self.dynamics):
            raise ConfigurationError(f"Pool {name} in use, cannot destroy")
        if self.pools.pop(name, None) is None:
            raise ConfigurationError(f"Pool {name} not found")

    def add_dynamic(self, new: Dynamic) -> None:
        self.dynamics = [d for d in self.dynamics if d.access_list != new.access_list] + [new]
        self.clear(lambda t: not self._static_for(t))

    def remove_dynamic(self, access_list: str) -> None:
        keep = [d for d in self.dynamics if d.access_list != access_list]
        if len(keep) == len(self.dynamics):
            raise ConfigurationError("Dynamic mapping not found")
        self.dynamics = keep
        self.clear(lambda t: not self._static_for(t))

    @property
    def configured(self) -> bool:
        return bool(self.statics or self.dynamics)

    # --- the table ---------------------------------------------------------
    def active(self) -> list[Translation]:
        now = self.device.clock.now
        gone = [t for t in self._outward.values() if t.expires <= now]
        for translation in gone:
            self._forget(translation)
        self.counters["expired"] += len(gone)
        return list(self._outward.values())

    def clear(self, only=lambda t: True) -> None:  # noqa: ANN001
        for translation in list(self._outward.values()):
            if only(translation):
                self._forget(translation)

    def _keys(self, t: Translation) -> tuple[tuple, tuple]:
        if t.remote is None:
            return (None, t.local[0]), (None, t.shown[0])
        # an echo carries one identifier, so the far end answers with the translated one
        far = (t.remote[0], t.shown[1]) if t.proto == ICMP else t.remote
        return (t.proto, t.local, t.remote), (t.proto, t.shown, far)

    def _forget(self, t: Translation) -> None:
        out, back = self._keys(t)
        self._outward.pop(out, None)
        self._inward.pop(back, None)

    def _remember(self, t: Translation) -> Translation:
        self.counters["created"] += 1
        if self.counters["created"] % 256 == 0:
            self.active()  # sweep out what has timed out
        out, back = self._keys(t)
        for table, key in ((self._outward, out), (self._inward, back)):
            if key in table:
                self._forget(table[key])
        self._outward[out] = self._inward[back] = t
        self.counters["peak"] = max(self.counters["peak"], len(self._outward))
        self.device.emit("nat.created", proto=t.proto, shown=t.shown, local=t.local, remote=t.remote)
        return t

    def _live(self, t: Translation | None) -> Translation | None:
        if t and t.expires <= self.device.clock.now:
            self._forget(t)
            self.counters["expired"] += 1
            return None
        return t

    def _touch(self, t: Translation, packet: IPv4) -> None:
        flags = tcp_flags(packet)
        t.closing = not flags & SYN and (t.closing or bool(flags & (FIN | RST)))
        name = "timeout"
        if t.remote is not None:
            name = {TCP: "finrst-timeout" if t.closing else "tcp-timeout", ICMP: "icmp-timeout",
                    UDP: "dns-timeout" if t.remote[1] == 53 else "udp-timeout"}.get(t.proto, "timeout")
        t.expires = self.device.clock.now + self.timeouts[name]
        self.counters["hits"] += 1

    # --- addresses ---------------------------------------------------------
    def _shown(self, static: Static) -> IPv4Address | None:
        if isinstance(static.shown, str):
            iface = self.device.interfaces.get(static.shown)
            return iface.ip if iface else None
        return static.shown

    def owns(self, ip: IPv4Address) -> bool:
        return any(static.shown == ip for static in self.statics) or \
            any(ip in self.pools[d.pool] for d in self.dynamics if d.pool in self.pools)

    def _static_for(self, t: Translation) -> bool:
        return any(s.local == t.local[0] and self._shown(s) == t.shown[0] for s in self.statics)

    def _taken_ports(self, proto: int, ip: IPv4Address, local: Endpoint) -> set[int]:
        taken = {t.shown[1] for t in self._outward.values()
                 if t.proto == proto and t.shown[0] == ip and t.local != local}
        taken |= {s.shown_port for s in self.statics if s.proto == proto and self._shown(s) == ip}
        stack = self.device.stack
        if stack.is_local(ip):
            taken |= stack.ports_in_use(proto)
        return taken

    def _extended(self, flow: Flow, shown: Endpoint) -> Translation:
        return self._remember(Translation(flow.proto, shown, flow.src, flow.dst))

    def _new(self, flow: Flow, packet: IPv4, out: "Interface") -> "Translation | str | None":
        """Make an entry for a new conversation. None means leave it alone, and text says why it cannot go."""
        for static in self.statics:
            shown = self._shown(static)
            if static.local != packet.src or shown is None:
                continue
            if static.proto is None:
                return self._extended(flow, (shown, flow.src[1]))
            if (static.proto, static.local_port) == (flow.proto, flow.src[1]):
                return self._extended(flow, (shown, static.shown_port))
        for rule in self.dynamics:
            access_list: AccessList | None = self.device.access_lists.get(rule.access_list)
            if access_list is None or rule.interface not in ("", out.name) or not access_list.permits(packet):
                continue
            self.counters["misses"] += 1
            if rule.interface:
                choices = [out.ip] if out.ip else []
            else:
                choices = list(self.pools.get(rule.pool, ()))
            if not rule.overload:
                used = {t.shown[0] for t in self.active()} | {self._shown(s) for s in self.statics}
                free = next((ip for ip in choices if ip not in used), None)
                if free is None:
                    return f"no address left in the NAT pool {rule.pool}"
                return self._remember(Translation(None, (free, 0), (packet.src, 0), None))
            if flow.proto not in (TCP, UDP, ICMP):
                return "NAT cannot share an address for a protocol without ports"
            self.active()
            for ip in choices:
                port = next((t.shown[1] for t in self._outward.values() if t.proto == flow.proto
                             and t.local == flow.src and t.shown[0] == ip), None)
                if port is None:
                    port = pick_port(flow.src[1], self._taken_ports(flow.proto, ip, flow.src).__contains__)
                if port is not None:
                    return self._extended(flow, (ip, port))
            return "no port left for NAT"
        return None

    # --- packets -----------------------------------------------------------
    def outward(self, packet: IPv4, out: "Interface") -> "IPv4 | str":
        """Inside to outside. Text is the reason for dropping it."""
        if is_error(packet):
            about = quoted_flow(packet)
            shown = self._shown_for(about.proto, about.dst, about.src)
            if shown is None:
                return packet
            return rewrite_error(packet, src=shown[0] if packet.src == about.dst[0] else None, about_dst=shown)
        flow = flow_of(packet)
        found: Translation | str | None = self._live(self._outward.get(tuple(flow))) \
            or self._live(self._outward.get((None, packet.src))) or self._new(flow, packet, out)
        if found is None or isinstance(found, str):
            return found or packet
        self._touch(found, packet)
        return rewrite(packet, src=(found.shown[0], found.shown[1] if found.remote else flow.src[1]))

    def _shown_for(self, proto: int, local: Endpoint, remote: Endpoint) -> Endpoint | None:
        found = self._live(self._outward.get((proto, local, remote)))
        if found:
            return found.shown
        whole = self._live(self._outward.get((None, local[0])))
        if whole:
            return whole.shown[0], local[1]
        static = next((s for s in self.statics if s.proto is None and s.local == local[0]), None)
        shown = self._shown(static) if static else None
        return (shown, local[1]) if shown else None

    def _local_for(self, proto: int, shown: Endpoint, remote: Endpoint,
                   asking: bool = False) -> "tuple[Endpoint, Translation | None] | None":
        # a ping from outside is never the answer to one from inside, even if it has the same number
        found = None if asking else self._live(self._inward.get((proto, shown, remote)))
        if found:
            return found.local, found
        for static in self.statics:
            if self._shown(static) == shown[0] and static.proto == proto and static.shown_port == shown[1]:
                return (static.local, static.local_port), None
        for static in self.statics:
            if static.proto is None and self._shown(static) == shown[0]:
                return (static.local, shown[1]), None
        whole = self._live(self._inward.get((None, shown[0])))
        return ((whole.local[0], shown[1]), whole) if whole else None

    def inward(self, packet: IPv4) -> "IPv4 | str":
        """Outside to inside."""
        error = is_error(packet)
        flow = quoted_flow(packet).back if error else flow_of(packet)
        found = self._local_for(flow.proto, flow.dst, flow.src, is_request(packet))
        if found is None:
            if self.owns(packet.dst) and not self.device.stack.is_local(packet.dst):
                return "no translation for this address"
            return packet
        local, translation = found
        if error:
            return rewrite_error(packet, dst=local[0], about_src=local)
        if translation is None:
            translation = self._remember(Translation(flow.proto, flow.dst, local, flow.src))
        self._touch(translation, packet)
        return rewrite(packet, dst=local)


class RouterGate(Gate):
    """Access lists and NAT, in the order IOS applies them.

    Coming in: the inbound list sees the addresses on the wire, then outside
    addresses become inside ones. Going out: inside addresses become outside
    ones, then the outbound list sees the result.
    """

    def __init__(self, device: "Device") -> None:
        self.device = device
        self.nat = Nat(device)
        self._told: float | None = None
        self._tokens6, self._told6 = 10.0, 0.0  # IOS sends ten ICMPv6 errors at once, then one every 0.1 seconds
        self._logged: dict[tuple, float] = {}

    both = True

    def arriving(self, packet: IPv4, iface: "Interface") -> IPv4 | None:
        if packet.src.version == 6:
            return packet if self._allowed6(packet, iface, iface.access_in6, iface) else None
        if iface.access_in and not self._allowed(packet, iface, iface.access_in, iface):
            return None
        if iface.nat != "outside" or not self.nat.configured:
            return packet
        whole = self.device.stack.whole(packet)
        return self._settle(packet, self.nat.inward(whole)) if whole else None

    def leaving(self, packet: IPv4, came_in: "Interface", iface: "Interface") -> IPv4 | None:
        if packet.src.version == 6:
            return packet if self._allowed6(packet, came_in, iface.access_out6, iface) else None
        original = packet
        inside = came_in.nat == "inside" or self.device.os == "eos" and came_in.nat != "outside"
        if inside and iface.nat == "outside" and self.nat.configured:
            whole = self.device.stack.whole(packet)
            changed = self._settle(packet, self.nat.outward(whole, iface)) if whole else None
            if changed is None:
                return None
            packet = changed
        if iface.access_out and not self._allowed(packet, came_in, iface.access_out, iface, original):
            return None
        return packet

    def _settle(self, packet: IPv4, result: "IPv4 | str") -> IPv4 | None:
        if isinstance(result, str):
            self.device.stack.drop(result, packet)
            return None
        return result

    def _allowed(self, packet: IPv4, came_in: "Interface", name: str, iface: "Interface",
                 original: IPv4 | None = None) -> bool:
        access_list = self.device.access_lists.get(name)
        if access_list is None or not access_list.rules:
            return True  # as on IOS, a list that does not exist yet blocks nothing
        rule = access_list.find(packet)
        permitted = rule is not None and rule.permit
        if rule and rule.log:
            self._log(packet, access_list, permitted)
        if not permitted:
            self.device.emit("acl.denied", access_list=name, interface=iface.name, **describe(packet))
            self.device.stack.drop(f"denied by access list {name} on {iface.name}", packet)
            self._refuse(original or packet, came_in)
        return permitted

    def _allowed6(self, packet: Any, came_in: "Interface", name: str, iface: "Interface") -> bool:
        access_list = self.device.access_lists6.get(name)
        if access_list is None or not access_list.rules:
            return True
        permitted, rule = access_list.decide(packet)
        if rule and rule.log:
            self._log(packet, access_list, permitted)
        if not permitted:
            self.device.emit("acl.denied", access_list=name, interface=iface.name, **describe(packet))
            self.device.stack.drop(f"denied by access list {name} on {iface.name}", packet)
            now = self.device.clock.now
            self._tokens6, self._told6 = min(10.0, self._tokens6 + (now - self._told6) * 10), now
            if self._tokens6 >= 1:
                self._tokens6 -= 1
                self.device.stack.v6.send_error(packet, Icmp6(Icmp6.UNREACHABLE, Icmp6.PROHIBITED), None, came_in)
        return permitted

    def _refuse(self, packet: IPv4, came_in: "Interface") -> None:
        now = self.device.clock.now
        if came_in.address and packet.dst == came_in.address.network.broadcast_address:
            return
        if self._told is None or now - self._told >= UNREACHABLE_GAP:
            self._told = now
            self.device.stack.send_icmp_error(packet, Icmp(Icmp.UNREACHABLE, Icmp.PROHIBITED), came_in.ip)

    def _log(self, packet: IPv4, access_list: AccessList, permitted: bool) -> None:
        """The first packet of a conversation is logged at once, and again after five minutes."""
        about, now = describe(packet), self.device.clock.now
        key = (access_list.name, permitted, *about.values())
        if now - self._logged.get(key, -300.0) >= 300:
            self._logged[key] = now
            self.device.emit("acl.logged", access_list=access_list.name, extended=access_list.extended,
                             permitted=permitted, **about)

    def answers_for(self, ip: IPv4Address, iface: "Interface") -> bool:
        return iface.nat == "outside" and self.nat.owns(ip)

    def port_in_use(self, port: int) -> bool:
        return any(t.shown[1] == port and self.device.stack.is_local(t.shown[0]) for t in self.nat._outward.values())

    def address_gone(self, ip: IPv4Address) -> None:
        self.nat.clear(lambda t: t.shown[0] == ip)

    def reset(self) -> None:
        self.nat.clear()
        self._told = None
        self._logged.clear()
