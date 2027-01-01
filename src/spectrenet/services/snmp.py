"""SNMP: every device keeps a tree of numbers about itself, and lets others look."""
from __future__ import annotations

from bisect import bisect_right
from typing import TYPE_CHECKING, Any, Callable, Iterable

from ..errors import NetworkError, PacketError, SnmpError, SpectreError
from ..interfaces import Interface, Loopback, Null, Port, PortChannel, Svi
from ..packets.snmp import (ADDRESS, COUNTER, COUNTER64, END_OF_MIB, ERRORS, GAUGE, GET, GET_BULK, GET_NEXT, INTEGER,
                            NO_INSTANCE, NULL, OCTETS, OID, RESPONSE, SET, SNMP_PORT, TICKS, TRAP, TRAP_PORT, Name, Snmp,
                            Value, dotted, oid)

if TYPE_CHECKING:
    from ..devices import Device

NAMES = {
    "sysDescr": "1.3.6.1.2.1.1.1", "sysObjectID": "1.3.6.1.2.1.1.2", "sysUpTime": "1.3.6.1.2.1.1.3",
    "sysContact": "1.3.6.1.2.1.1.4", "sysName": "1.3.6.1.2.1.1.5", "sysLocation": "1.3.6.1.2.1.1.6",
    "sysServices": "1.3.6.1.2.1.1.7", "ifNumber": "1.3.6.1.2.1.2.1",
    **{name: f"1.3.6.1.2.1.2.2.1.{n}" for n, name in (
        (1, "ifIndex"), (2, "ifDescr"), (3, "ifType"), (4, "ifMtu"), (5, "ifSpeed"), (6, "ifPhysAddress"),
        (7, "ifAdminStatus"), (8, "ifOperStatus"), (10, "ifInOctets"), (11, "ifInUcastPkts"), (14, "ifInErrors"),
        (16, "ifOutOctets"), (17, "ifOutUcastPkts"))},
    **{name: f"1.3.6.1.2.1.31.1.1.1.{n}" for n, name in (
        (1, "ifName"), (6, "ifHCInOctets"), (10, "ifHCOutOctets"), (15, "ifHighSpeed"), (18, "ifAlias"))},
    "ipForwarding": "1.3.6.1.2.1.4.1", "ipAdEntAddr": "1.3.6.1.2.1.4.20.1.1",
    "ipAdEntIfIndex": "1.3.6.1.2.1.4.20.1.2", "ipAdEntNetMask": "1.3.6.1.2.1.4.20.1.3",
    "system": "1.3.6.1.2.1.1", "interfaces": "1.3.6.1.2.1.2", "ifTable": "1.3.6.1.2.1.2.2",
    "ifXTable": "1.3.6.1.2.1.31.1.1", "ip": "1.3.6.1.2.1.4", "mib-2": "1.3.6.1.2.1",
    "snmpTrapOID": "1.3.6.1.6.3.1.1.4.1",
    "coldStart": "1.3.6.1.6.3.1.1.5.1", "linkDown": "1.3.6.1.6.3.1.1.5.3", "linkUp": "1.3.6.1.6.3.1.1.5.4",
    "authenticationFailure": "1.3.6.1.6.3.1.1.5.5",
}
_NUMBERS = {name: oid(text) for name, text in NAMES.items()}
_BACK = {number: name for name, number in _NUMBERS.items()}
ENTERPRISE = oid("1.3.6.1.4.1.8072.9999.9999")  # set aside for experiments, so nobody takes us for a real product
MOST = 40  # answers in one datagram


def number(text: str) -> Name:
    """A name such as "ifDescr.3", or numbers, as an object identifier."""
    head, _, rest = text.split("::")[-1].partition(".")
    if head in _NUMBERS:
        return _NUMBERS[head] + (tuple(oid("1.3." + rest)[2:]) if rest else ())
    return oid(text)


def label(name: Name) -> str:
    """The other way round: ("ifDescr.3")."""
    for size in range(len(name), 0, -1):
        if name[:size] in _BACK:
            return ".".join([_BACK[name[:size]], *map(str, name[size:])])
    return "." + dotted(name)


def show(value: Value) -> str:
    """A value the way the snmpget command prints it."""
    kind, v = value.kind, value.value
    if kind == INTEGER:
        return f"INTEGER: {v}"
    if kind == OCTETS:
        if all(32 <= b < 127 or b in (10, 13) for b in v):
            return f"STRING: {v.decode()}"
        return "Hex-STRING: " + " ".join(f"{b:02X}" for b in v)
    if kind == TICKS:
        seconds, rest = divmod(v, 100)
        days, seconds = divmod(seconds, 86400)
        clock = f"{seconds // 3600}:{seconds // 60 % 60:02d}:{seconds % 60:02d}.{rest:02d}"
        return f"Timeticks: ({v}) " + (f"{days} days, " if days else "") + clock
    names = {COUNTER: "Counter32", GAUGE: "Gauge32", COUNTER64: "Counter64", ADDRESS: "IpAddress", OID: "OID"}
    if kind in names:
        return f"{names[kind]}: {label(v) if kind == OID else v}"
    return {END_OF_MIB: "No more variables left in this MIB View (It is past the end of the MIB tree)",
            NO_INSTANCE: "No Such Instance currently exists at this OID"}.get(
        kind, "No Such Object available on this agent at this OID")


class Agent:
    """Answers questions on UDP port 161. ``communities`` are its passwords: "ro" may look, "rw" may change."""

    def __init__(self, device: "Device") -> None:
        self.device = device
        self.communities: dict[str, str] = {}
        self.contact = self.location = ""
        self.trap_hosts: dict[str, str] = {}  # where to send news, and with which community
        self.traps = False
        self.questions = self.refused = 0
        self.started = 0.0
        self._ident = 0
        self.socket = device.stack.udp_open(SNMP_PORT, self._receive)

    # --- the tree -----------------------------------------------------------------
    @property
    def ports(self) -> list[tuple[int, Interface]]:
        """Interfaces with a number that stays the same."""
        out = []
        for iface in self.device.interfaces.values():
            if isinstance(iface, Null):
                continue
            if isinstance(iface, Svi):
                index = 1000 + iface.vlan
            elif isinstance(iface, PortChannel):
                index = 5000 + iface.index
            elif isinstance(iface, Port) and iface.physical:
                index = iface.index + 1
            else:
                index = 6000 + len(out)
            out.append((index, iface))
        return sorted(out, key=lambda pair: pair[0])

    def tree(self) -> list[tuple[Name, Value, "Callable[[Any], None] | None"]]:
        """Everything there is to know, in order. The last part sets the value, where that is allowed."""
        d, out = self.device, []

        def put(name: str, index: "tuple[int, ...]", kind: int, value: Any, change: Any = None) -> None:
            out.append((_NUMBERS[name] + index, Value(kind, value), change))

        put("sysDescr", (0,), OCTETS, d.describe().encode())
        put("sysObjectID", (0,), OID, ENTERPRISE)
        put("sysUpTime", (0,), TICKS, round((d.clock.now - self.started) * 100) % 2 ** 32)
        put("sysContact", (0,), OCTETS, self.contact.encode(), lambda v: setattr(self, "contact", v.decode()))
        put("sysName", (0,), OCTETS, d.hostname.encode())
        put("sysLocation", (0,), OCTETS, self.location.encode(), lambda v: setattr(self, "location", v.decode()))
        put("sysServices", (0,), INTEGER, 6 if d.forwarding else 2 if hasattr(d, "bridge") else 72)
        ports = self.ports
        put("ifNumber", (0,), INTEGER, len(ports))
        for n, i in ports:
            c, speed = i.counters, i.speed if isinstance(i, Port) else i.bandwidth
            kind = 24 if isinstance(i, Loopback) else 71 if i.wireless else 53 if isinstance(i, Svi) else \
                161 if isinstance(i, PortChannel) else 131 if i.name.startswith("Tunnel") else 6
            put("ifIndex", (n,), INTEGER, n)
            put("ifDescr", (n,), OCTETS, i.name.encode())
            put("ifType", (n,), INTEGER, kind)
            put("ifMtu", (n,), INTEGER, i.mtu)
            put("ifSpeed", (n,), GAUGE, min(speed, 2 ** 32 - 1))
            put("ifPhysAddress", (n,), OCTETS, i.mac.packed)
            put("ifAdminStatus", (n,), INTEGER, 1 if i.admin_up else 2, lambda v, i=i: i.set_admin(v == 1))
            put("ifOperStatus", (n,), INTEGER, 1 if i.is_up else 2)
            for name, key in (("ifInOctets", "rx_bytes"), ("ifInUcastPkts", "rx_packets"), ("ifInErrors", "crc_errors"),
                              ("ifOutOctets", "tx_bytes"), ("ifOutUcastPkts", "tx_packets")):
                put(name, (n,), COUNTER, c[key] % 2 ** 32)
            put("ifName", (n,), OCTETS, i.short.encode())
            put("ifHCInOctets", (n,), COUNTER64, c["rx_bytes"])
            put("ifHCOutOctets", (n,), COUNTER64, c["tx_bytes"])
            put("ifHighSpeed", (n,), GAUGE, speed // 1_000_000)
            put("ifAlias", (n,), OCTETS, i.description.encode())
            for a in i.addresses:
                where = tuple(a.ip.packed)
                put("ipAdEntAddr", where, ADDRESS, a.ip)
                put("ipAdEntIfIndex", where, INTEGER, n)
                put("ipAdEntNetMask", where, ADDRESS, a.netmask)
        put("ipForwarding", (0,), INTEGER, 1 if d.stack.forwarding else 2)
        return sorted(out, key=lambda row: row[0])

    # --- answering ------------------------------------------------------------------
    def _receive(self, data: bytes, src: Any, sport: int, _iface: Any) -> None:
        try:
            asked = Snmp.decode(data)
        except PacketError:
            return
        old = asked.version == 0
        if asked.pdu not in (GET, GET_NEXT, SET) and (old or asked.pdu != GET_BULK):
            return
        right = self.communities.get(asked.community)
        if right is None:  # a wrong password gets no answer at all
            self.refused += 1
            self.device.emit("snmp.refused", source=src, community=asked.community)
            self.trap("authenticationFailure")
            return
        self.questions += 1
        error, index, tree = 0, 0, self.tree()
        names = [row[0] for row in tree]

        def after(name: Name) -> tuple[Name, Value]:
            at = bisect_right(names, name)
            return (tree[at][0], tree[at][1]) if at < len(tree) else (name, Value(END_OF_MIB))

        def exact(name: Name) -> tuple[Name, Value]:
            at = bisect_right(names, name) - 1
            return (name, tree[at][1]) if at >= 0 and names[at] == name else (name, Value(NO_INSTANCE))

        wanted = [name for name, _ in asked.bindings]
        if asked.pdu == GET:
            out = [exact(name) for name in wanted]
        elif asked.pdu == GET_NEXT:
            out = [after(name) for name in wanted]
        elif asked.pdu == GET_BULK:
            plain = max(0, asked.error)
            out, rows = [after(name) for name in wanted[:plain]], wanted[plain:]
            for _ in range(max(0, asked.index)):
                if not rows or len(out) + len(rows) > MOST:
                    break
                found = [after(name) for name in rows]
                out += found
                rows = [name for name, _ in found]
                if all(value.kind == END_OF_MIB for _, value in found):
                    break
        else:
            out = list(asked.bindings)
            error, index = self._set(asked, tree, right)
        if old:  # version 1 has fewer words for what is wrong, and no 64-bit counters
            missing = next((n for n, (_, v) in enumerate(out, 1) if v.missing or v.kind == COUNTER64), 0)
            error, index = (2, missing) if missing else ({6: 2, 17: 2, 7: 3, 10: 3}.get(error, error), index)
            out = asked.bindings if error else out
        reply = Snmp(asked.community, RESPONSE, asked.ident, tuple(out), error, index, asked.version)
        try:
            self.socket.answer(reply.encode(), src, sport)
        except NetworkError as exc:
            self.device.stack.drop(str(exc), dst=src)

    @staticmethod
    def _set(asked: Snmp, tree: list, right: str) -> tuple[int, int]:
        """Check all of it first, then change all of it or nothing."""
        rows, todo = {row[0]: row for row in tree}, []
        for at, (name, value) in enumerate(asked.bindings, 1):
            row = rows.get(name)
            if right != "rw":
                return 6, at
            if not row or not row[2]:
                return 17, at
            if value.kind != row[1].kind:
                return 7, at
            if value.kind == INTEGER and value.value not in (1, 2):
                return 10, at
            todo.append((row[2], value.value))
        for change, value in todo:
            change(value)
        return 0, 0

    # --- news -------------------------------------------------------------------------
    def trap(self, what: str, *facts: tuple[str, int, Value]) -> None:
        """Tell the monitoring station without being asked. Nobody confirms it, so it may get lost."""
        if not self.traps or not self.trap_hosts:
            return
        uptime = round((self.device.clock.now - self.started) * 100) % 2 ** 32
        pairs = [(_NUMBERS["sysUpTime"] + (0,), Value(TICKS, uptime)),
                 (_NUMBERS["snmpTrapOID"] + (0,), Value(OID, _NUMBERS[what])),
                 *((_NUMBERS[name] + (index,), value) for name, index, value in facts)]
        self._ident += 1
        for host, community in self.trap_hosts.items():
            raw = Snmp(community, TRAP, self._ident, tuple(pairs)).encode()

            def found(ips: list, error: SpectreError | None, raw: bytes = raw) -> None:
                if not error:
                    try:
                        self.socket.send(raw, ips[0], TRAP_PORT)
                    except NetworkError:
                        pass
            self.device.resolver.resolve(host, found)

    def link_changed(self, iface: Interface) -> None:
        index = next((n for n, i in self.ports if i is iface), None)
        if index:
            self.trap("linkUp" if iface.is_up else "linkDown", ("ifIndex", index, Value(INTEGER, index)),
                      ("ifDescr", index, Value(OCTETS, iface.name.encode())),
                      ("ifOperStatus", index, Value(INTEGER, 1 if iface.is_up else 2)))

    def boot(self) -> None:
        self.started = self.device.clock.now
        # wait until the switch forwards, or nobody hears it
        self.device.clock.after(2, self.trap, "coldStart", background=True)


class Question:
    """One request, repeated until it is answered. ``on_done(message, error)`` gets the outcome."""

    def __init__(self, device: "Device", ip: Any, message: Snmp, on_done: Callable, timeout: float = 1.0,
                 tries: int = 6, background: bool = False) -> None:
        self.device, self.ip, self.message, self.on_done = device, ip, message, on_done
        self.timeout, self.left, self.background = timeout, tries, background
        self.socket = device.stack.udp_open(0, self._receive)
        self._timer: Any = None
        self._ask()

    def _ask(self) -> None:
        if not self.left:
            self._finish(None, SnmpError(f"Timeout: No Response from {self.ip}"))
            return
        self.left -= 1
        self._timer = self.device.clock.after(self.timeout, self._ask, background=self.background)
        try:
            self.socket.send(self.message.encode(), self.ip, SNMP_PORT)
        except NetworkError as exc:
            self._finish(None, exc)

    def _receive(self, data: bytes, src: Any, *_: Any) -> None:
        try:
            reply = Snmp.decode(data)
        except PacketError:
            return
        if src == self.ip and reply.pdu == RESPONSE and reply.ident == self.message.ident:
            self._finish(reply, None)

    def _finish(self, reply: Snmp | None, error: SpectreError | None) -> None:
        self._timer.cancel()
        self.socket.close()
        if reply and reply.error:
            what = ERRORS.get(reply.error, str(reply.error))
            error = SnmpError(f"Error in packet: {what}", reason=what)
        self.on_done(reply, error)


def ask(device: "Device", ip: Any, community: str, pdu: int, bindings: "Iterable[tuple[Name, Value]]", on_done: Callable,
        rows: int = 0, **options: Any) -> Question:
    ident = device.clock.random.randrange(1, 2 ** 31)
    return Question(device, ip, Snmp(community, pdu, ident, tuple(bindings), 0, rows), on_done, **options)


def fetch(device: "Device", ip: Any, community: str, names: "Iterable[str]", on_done: Callable, **options: Any) -> None:
    """The values under some names, table and all. ``on_done(rows, error)`` gets a dict of identifier to value."""
    rows: dict[Name, Value] = {}
    left = [number(name) for name in names]

    def walk(root: Name, start: Name) -> None:
        def answered(reply: Snmp | None, error: SpectreError | None) -> None:
            if error:
                on_done(rows, error)
                return
            last = start
            for name, value in reply.bindings:
                if name[:len(root)] != root or value.missing or name <= last:
                    following()
                    return
                rows[name], last = value, name
            if reply.bindings:
                walk(root, last)
            else:
                following()
        ask(device, ip, community, GET_BULK, [(start, Value(NULL))], answered, 20, **options)

    def following() -> None:
        if left:
            root = left.pop(0)
            walk(root, root)
        else:
            on_done(rows, None)
    following()
