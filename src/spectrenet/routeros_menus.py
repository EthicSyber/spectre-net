"""The menus of RouterOS that are simulated, with what can be set in each."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from typing import Any

from .flows import PROTOCOLS
from .stateful import NUMBERS

UNITS = {"w": 604800, "d": 86400, "h": 3600, "m": 60, "s": 1}


class ValueProblem(ValueError):
    """The text cannot be a value of this kind."""


@dataclass(frozen=True)
class Prop:
    kind: str
    default: str = ""
    more: str = ""  # the choices, or the limits
    hidden: bool = False  # left out of an export unless asked for


@dataclass(frozen=True)
class Menu:
    props: dict[str, Prop]
    need: tuple[str, ...] = ()
    single: bool = False  # settings, rather than a list of items
    fixed: bool = False  # the items are there: nothing can be added or removed
    ordered: bool = False  # the first rule that matches counts
    prefix: str = ""  # of the name an item gets when nobody chooses one
    columns: tuple[str, ...] = field(default=())
    detail: bool = False  # "print" shows everything there is to say about each item


def _props(text: str) -> dict[str, Prop]:
    """Each word is NAME:KIND(CHOICES)=DEFAULT."""
    out = {}
    for word in text.split():
        name, kind, more, default = re.fullmatch(r"([\w.-]+):([a-z*]+)(?:\(([^)]*)\))?(?:=(.*))?", word).groups()  # type: ignore[union-attr]
        out[name] = Prop(kind.rstrip("*"), default or "", more or "", kind.endswith("*"))
    return out


def _menu(props: str, need: str = "", columns: str = "", **more: Any) -> Menu:
    if not more.get("single"):
        props += " comment:text disabled:bool=no"
    return Menu(_props(props), tuple(need.split()), columns=tuple(columns.split()), **more)


_RULE = ("src-address:nets dst-address:nets src-address-list:name! dst-address-list:name! "
         "protocol:proto src-port:ports dst-port:ports in-interface:iface! out-interface:iface! "
         "in-interface-list:name! out-interface-list:name! connection-state:states connection-nat-state:nat "
         "icmp-options:text dst-address-type:enum(local,!local) log:bool=no log-prefix:text").replace("name!", "maybe") \
    .replace("iface!", "maybe")

MENUS: dict[str, Menu] = {
    "/interface/bridge": _menu("name:name protocol-mode:enum(rstp,stp,none)=rstp priority:priority=0x8000 "
                               "vlan-filtering:bool=no", prefix="bridge", detail=True),
    "/interface/ethernet": _menu("default-name:fixed name:name mtu:int(68,1500)=1500", fixed=True,
                                 columns="name mtu mac-address"),
    "/interface/gre": _menu("name:name local-address:ip=0.0.0.0 remote-address:ip", "remote-address", prefix="gre-tunnel",
                            columns="name actual-mtu local-address remote-address"),
    "/interface/vlan": _menu("name:name vlan-id:int(1,4094) interface:iface mtu:int(68,1500)=1500", "interface vlan-id",
                             prefix="vlan", columns="name mtu vlan-id interface"),
    "/interface/bonding": _menu("name:name slaves:ifaces mode:enum(802.3ad,balance-rr,balance-xor,active-backup)=balance-rr",
                                "slaves", prefix="bonding", columns="name mode slaves"),
    "/interface/vrrp": _menu("name:name interface:iface vrid:int(1,255)=1 priority:int(1,254)=100 interval:time=1s "
                             "preemption-mode:bool=yes", "interface", prefix="vrrp",
                             columns="name interface vrid priority interval"),
    "/interface/pppoe-client": _menu("name:name interface:iface user:text password:text* add-default-route:bool=no "
                                     "use-peer-dns:bool=no", "interface user", prefix="pppoe-out",
                                     columns="name interface user"),
    "/interface/list": _menu("name:name", "name", columns="name"),
    "/ip/pool": _menu("name:name ranges:ranges", "ranges", prefix="pool", columns="name ranges"),
    "/ip/dhcp-server": _menu("name:name interface:iface address-pool:name=static-only lease-time:time=30m", "interface",
                             prefix="dhcp", columns="name interface address-pool lease-time"),
    "/routing/ospf/instance": _menu("name:name version:enum(2)=2 router-id:rid=main "
                                    "redistribute:words(connected,static,bgp) "
                                    "originate-default:enum(never,always,if-installed)=never", prefix="ospf-instance-",
                                    detail=True),
    "/routing/ospf/area": _menu("name:name instance:name area-id:ip=0.0.0.0 type:enum(default,stub)=default no-summaries:flag",
                                "instance", prefix="ospf-area-", detail=True),
    "/snmp/community": _menu("name:name addresses:nets=::/0 read-access:bool=yes write-access:bool=no", "name",
                             columns="name addresses read-access write-access"),
    "/interface/bridge/port": _menu("bridge:iface interface:iface pvid:int(1,4094)=1 path-cost:int(1,200000000) "
                                    "priority:priority=0x80 edge:enum(auto,yes,no,no-discover,yes-discover)=auto "
                                    "bpdu-guard:bool=no horizon:text=none frame-types:enum(admit-all,"
                                    "admit-only-vlan-tagged,admit-only-untagged-and-priority-tagged)=admit-all",
                                    "bridge interface", columns="interface bridge pvid priority horizon"),
    "/interface/bridge/vlan": _menu("bridge:iface vlan-ids:vlans tagged:ifaces untagged:ifaces", "bridge vlan-ids",
                                    columns="bridge vlan-ids current-tagged current-untagged"),
    "/interface/list/member": _menu("list:name interface:iface", "list interface", columns="list interface"),
    "/ip/address": _menu("address:address interface:iface network:ip", "address interface", columns="address network interface"),
    "/ip/dhcp-client": _menu("interface:iface add-default-route:enum(yes)=yes use-peer-dns:enum(yes)=yes", "interface",
                             columns="interface use-peer-dns add-default-route status address"),
    "/ip/dhcp-relay": _menu("name:name interface:iface dhcp-server:ips", "interface dhcp-server", prefix="relay",
                            columns="name interface dhcp-server"),
    "/ip/dhcp-server/network": _menu("address:net gateway:ip dns-server:ips domain:text", "address",
                                     columns="address gateway dns-server domain"),
    "/ip/dns": _menu("servers:ips allow-remote-requests:bool=no", single=True),
    "/ip/dns/static": _menu("name:text address:ip ttl:time=1d", "name address", columns="name address ttl"),
    "/ip/firewall/address-list": _menu("list:name address:nets", "list address", columns="list address"),
    "/ip/firewall/filter": _menu(
        "chain:name action:enum(accept,drop,reject,log,passthrough,jump,return,fasttrack-connection,add-src-to-address-list,"
        "add-dst-to-address-list)=accept jump-target:name reject-with:enum(icmp-network-unreachable,"
        "icmp-admin-prohibited,tcp-reset)=icmp-network-unreachable address-list:name address-list-timeout:time " + _RULE,
        "chain", ordered=True, detail=True),
    "/ip/firewall/nat": _menu("chain:name action:enum(accept,masquerade,src-nat,dst-nat,log,passthrough,jump,return)=accept "
                              "jump-target:name to-addresses:ranges to-ports:port " + _RULE, "chain", ordered=True, detail=True),
    "/ip/route": _menu("dst-address:net=0.0.0.0/0 gateway:gateway distance:int(1,255)=1 blackhole:flag",
                       columns="dst-address gateway distance"),
    "/routing/ospf/interface-template": _menu(
        "area:name interfaces:ifaces networks:nets cost:int(1,65535)=1 priority:int(0,255)=128 type:enum(broadcast,ptp)=broadcast "
        "passive:flag hello-interval:time=10s dead-interval:time=40s", "area", detail=True),
    "/routing/bgp/connection": _menu(
        "name:name as:int(1,65535) router-id:ip local.role:enum(ebgp,ibgp,ibgp-rr) local.address:ip remote.address:ip "
        "remote.as:int(1,65535) multihop:bool=no hold-time:time=3m nexthop-choice:enum(default,force-self)=default "
        "output.redistribute:words(connected,static,ospf) output.network:name "
        "output.default-originate:enum(never,always,if-installed)=never", "as remote.address local.role", prefix="bgp", detail=True),
    "/user": _menu("name:name group:enum(full,read,write)=full password:text*", "name", columns="name group"),
    "/ip/service": _menu("name:name port:int(1,65535)", fixed=True, columns="name port"),
    "/snmp": _menu("enabled:bool=no contact:text location:text", single=True),
    "/system/identity": _menu("name:name=MikroTik", single=True),
    "/system/logging/action": _menu("name:name target:enum(remote)=remote remote:ip", "name remote",
                                    columns="name target remote"),
    "/system/logging": _menu("topics:text=info action:name", "action", columns="topics action"),
    "/system/ntp/client": _menu("enabled:bool=no servers:ips", single=True),
}
VIEWS = ("/interface", "/ip/arp", "/ip/neighbor", "/ip/dhcp-server/lease", "/ip/firewall/connection", "/interface/bridge/host",
         "/routing/ospf/neighbor", "/routing/ospf/interface", "/routing/ospf/lsa", "/routing/bgp/session", "/log",
         "/system/resource", "/system/clock", "/routing/route")
NAMES = {"maybe", "iface", "ifaces"}  # kinds that can hold the name of an interface


def seconds(text: str) -> float:
    """1m30s, 00:01:30 or 90."""
    if re.fullmatch(r"\d+", text):
        return float(text)
    found = re.fullmatch(r"(?:(\d+)w)?(?:(\d+)d)?(?:(\d+):(\d+):(\d+))?", text)
    if found and text:
        w, d, h, m, s = (int(g or 0) for g in found.groups())
        return float(w * 604800 + d * 86400 + h * 3600 + m * 60 + s)
    if not re.fullmatch(r"(\d+(ms|[wdhms]))+", text):
        raise ValueProblem(text)
    return sum(int(n) * UNITS.get(unit, 0.001) for n, unit in re.findall(r"(\d+)(ms|[wdhms])", text))


def span(value: float) -> str:
    """The way back: 90 becomes 1m30s."""
    if value < 1:
        return f"{round(value * 1000)}ms" if value else "0s"
    out, left = "", int(value)
    for unit, size in UNITS.items():
        out, left = out + (f"{left // size}{unit}" if left >= size else ""), left % size
    return out


def nets(text: str) -> "list[IPv4Network]":
    """An address, a network or a range, as networks."""
    from ipaddress import summarize_address_range
    low, dash, high = text.partition("-")
    if dash:
        return list(summarize_address_range(IPv4Address(low), IPv4Address(high)))
    return [IPv4Interface(text).network]


def ports(text: str) -> "list[tuple[int, int]]":
    return [(int(low), int(high or low)) for low, _, high in (part.partition("-") for part in text.split(","))]


def spans(text: str) -> "list[tuple[IPv4Address, IPv4Address]]":
    """What a pool holds: "10.0.0.10-10.0.0.20,10.0.0.30"."""
    out = []
    for part in text.split(","):
        if "/" in part:
            network = IPv4Network(part)
            out.append((network[0], network[-1]))
        else:
            low, _, high = part.partition("-")
            out.append((IPv4Address(low), IPv4Address(high or low)))
    return out


def vlans(text: str) -> "list[int]":
    out: set[int] = set()
    for low, high in ports(text):
        if not 1 <= low <= high <= 4094:
            raise ValueProblem(text)
        out.update(range(low, high + 1))
    return sorted(out)


def proto(text: str) -> int:
    name = text.lower()
    return NUMBERS[name] if name in NUMBERS else int(text)


def checked(prop: Prop, text: str) -> str:
    """The value the way it is kept, or a ValueProblem."""
    try:
        return _checked(prop, text)
    except ValueProblem:
        raise
    except (ValueError, KeyError):
        raise ValueProblem(text) from None


def _checked(prop: Prop, text: str) -> str:
    kind, choices = prop.kind, prop.more.split(",")
    if kind in ("bool", "flag"):
        if text not in ("yes", "no", "true", "false"):
            raise ValueProblem(text)
        return "yes" if text in ("yes", "true") else "no"
    if kind == "enum":
        found = [c for c in choices if c == text] or [c for c in choices if c.startswith(text) and text]
        if len(found) != 1:
            raise ValueProblem(text)
        return found[0]
    if kind == "int":
        if not int(choices[0]) <= int(text) <= int(choices[1]):
            raise ValueProblem(text)
        return str(int(text))
    if kind == "priority":
        return f"0x{int(text, 0):X}"
    if kind == "words":
        if text and not set(text.split(",")) <= set(choices):
            raise ValueProblem(text)
        return text
    if not text:
        return text
    if kind == "address":
        return str(IPv4Interface(text))
    if kind == "net":
        return str(IPv4Interface(text).network)
    if kind == "ip" or kind == "rid" and text != "main":
        return str(IPv4Address(text))
    if kind == "ips":
        return ",".join(str(IPv4Address(t)) for t in text.split(","))
    if kind == "nets" and ":" not in text:
        no, text = text[:1] == "!", text.lstrip("!")
        for part in text.split(","):
            nets(part)
        return "!" * no + text.replace("/32", "")
    if kind == "ranges":
        if any(low > high for low, high in spans(text)):
            raise ValueProblem(text)
    if kind == "vlans":
        vlans(text)
    if kind == "time":
        return span(seconds(text))
    if kind == "ports" and not all(0 <= low <= high <= 65535 for low, high in ports(text.lstrip("!"))):
        raise ValueProblem(text)
    if kind == "port" and not 0 <= int(text) <= 65535:
        raise ValueProblem(text)
    if kind == "proto":
        number = proto(text.lstrip("!"))
        if not 0 <= number <= 255:
            raise ValueProblem(text)
        return "!" * (text[0] == "!") + PROTOCOLS.get(number, text.lstrip("!").lower())
    if kind in ("states", "nat"):
        wanted = {"states": {"established", "related", "new", "invalid", "untracked"}, "nat": {"srcnat", "dstnat"}}[kind]
        if not set(text.lstrip("!").split(",")) <= wanted:
            raise ValueProblem(text)
    if kind == "name" and re.search(r"[\s\"=]", text):
        raise ValueProblem(text)
    return text
