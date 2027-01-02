"""The networks inside a cloud: a router for every private network, its subnets, firewalls and ways out.

A private network (VPC) has a router of its own that nobody can sign in to. Every subnet is a switch on that. What the
router does with a packet comes from the route table of the subnet: to the internet with the public address of the machine,
through a NAT gateway, or nowhere. Security groups are checked at the cable of each machine, so they also work between
two machines of the same subnet.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Interface, IPv4Network, ip_address, ip_network
from typing import TYPE_CHECKING, Any

from .addresses import Mac
from .connections import Connections
from .devices import Device
from .errors import PacketError
from .flows import Flow, Gate, flow_of, is_error, quoted_flow, rewrite, rewrite_error
from .interfaces import Interface, Port
from .link import Link
from .packets import ETH_IPV4, ICMP, TCP, UDP, DnsRecord, Ethernet, IPv4
from .packets.http import HttpMessage, response
from .services import DhcpPool, DnsServer
from .services.dhcp import DhcpServer
from .services.http import HttpService
from .stack import IPStack
from .virtual import SwitchPort, Tap, VirtualSwitch

if TYPE_CHECKING:
    from .cloud import Cloud

METADATA = IPv4Address("169.254.169.254")
NAMES = IPv4Address("169.254.169.253")
IDLE = {TCP: 432000.0, UDP: 180.0, ICMP: 30.0}  # seconds that a security group remembers a conversation
WORDS = {"tcp": TCP, "udp": UDP, "icmp": ICMP}


@dataclass(eq=False)
class CloudCard:
    """The network card of one machine in the cloud."""

    machine: str  # its id
    subnet: str
    ip: IPv4Address
    mac: Mac
    groups: "list[str]"
    public: "IPv4Address | None" = None
    checked: bool = True  # only takes and sends packets with its own address
    tap: "Tap | None" = None
    flows: "dict[Flow, float]" = field(default_factory=dict)
    parts: "dict[tuple[Any, ...], float]" = field(default_factory=dict)  # packets in pieces, of which the first was fine


class _Stack(IPStack):
    """Also answers at the addresses that every machine of the cloud finds the same things at."""

    def is_local(self, ip: Any) -> bool:
        space = self.device.space  # type: ignore[attr-defined]
        return super().is_local(ip) or space is not None and ip in (METADATA, NAMES, space.resolver)


class _Router(Device):
    """The router of one private network. It is not a device of the lab."""

    forwarding = True
    kind = "router"
    stack_type = _Stack
    space: "CloudSpace | None" = None

    def handle_frame(self, port: Port, frame: Ethernet) -> None:
        if self.space is None or port is self.space.outside:
            super().handle_frame(port, frame)
            return
        for switch in self.space.switches.values():
            if port in switch.taps:
                switch.heard(port, frame)


class _Subnet(VirtualSwitch):
    """Asks the security groups about everything that a machine sends or gets."""

    def __init__(self, space: "CloudSpace", name: str) -> None:
        super().__init__(space.router, name)
        self.space = space

    def heard(self, port: Port, frame: Ethernet) -> bool:
        card = self.space.card_of(port)
        if card is None or not self.space.passes(card, frame, False):
            return True
        return super().heard(port, frame)

    def forward(self, came_in: "Port | None", frame: Ethernet) -> None:
        if frame.ethertype not in (ETH_IPV4, 0x0806):
            return
        known = self.where(frame.dst)
        for tap in list(self.taps):
            if tap is came_in or known in self.taps and not frame.dst.is_group and tap is not known:
                continue
            if frame.ethertype == ETH_IPV4 and frame.dst.is_group and came_in is not None:
                continue  # there are no broadcasts between machines
            card = self.space.card_of(tap)
            if card and tap.is_up and self.space.passes(card, frame, True):
                tap.send_frame(frame)


class _Names(DnsServer):
    """Knows the machines of the cloud by their private addresses, and asks the cloud's own DNS servers about the rest."""

    cookies, follows = False, True

    def __init__(self, space: "CloudSpace") -> None:
        self.space = space
        super().__init__(space.router)

    @property
    def asker(self) -> Device:
        return self.space.cloud

    @property
    def forwarder(self) -> Any:
        return next(iter(self._upstreams()), None)

    @forwarder.setter
    def forwarder(self, _: Any) -> None:
        """It always follows the cloud."""

    def _upstreams(self) -> "list[Any]":
        return [ip for ip in self.space.cloud.resolver.in_use if not self.space.cloud.stack.is_local(ip)]

    def _find(self, name: str, type: str) -> "list[DnsRecord]":
        return super()._find(name, type) or self.space.cloud._lookup(name, type, self.space)


class _Gate(Gate):
    """The route tables, and the change between private and public addresses."""

    def __init__(self, space: "CloudSpace") -> None:
        self.space = space
        self.shared = Connections(space.router, {"conn": 350.0, "half-closed": 60.0, "embryonic": 30.0, "udp": 180.0, "icmp": 30.0})

    def answers_for(self, ip: IPv4Address, iface: Interface) -> bool:
        return iface is not self.space.outside and ip == self.space.resolver

    def reset(self) -> None:
        self.shared.clear("power off")

    def _lost(self, why: str, packet: IPv4) -> None:
        self.space.router.stack.drop(why, packet)

    def arriving(self, packet: IPv4, iface: Interface) -> "IPv4 | None":
        space, stack = self.space, self.space.router.stack
        whole = stack.whole(packet)
        if whole is None:
            return None
        if iface is space.outside:
            return self._inward(whole)
        if whole.src == IPv4Address(0) or whole.dst.is_multicast or int(whole.dst) == 0xFFFFFFFF:
            return whole  # DHCP
        if stack.is_local(whole.dst):
            port = flow_of(whole).dst[1]
            good = whole.proto == UDP and port in (53, 67) or whole.proto == TCP and port == (80 if whole.dst == METADATA else 53)
            return whole if good else None  # the router itself does not answer anybody
        if any(whole.dst in net for net in space.networks):
            if space.card_at(whole.dst) is None:
                self._lost("no machine has this address", whole)
                return None
            return whole
        card = space.card_at(whole.src)
        if card is None:
            self._lost("nobody here has the address that it comes from", whole)
            return None
        return self._outward(whole, card)

    def _outward(self, packet: IPv4, card: CloudCard) -> "IPv4 | None":
        kind, target = self.space.way(card.subnet, packet.dst)
        if kind == "internet" and card.public:
            if is_error(packet):
                about = quoted_flow(packet)
                return rewrite_error(packet, src=card.public, about_dst=(card.public, about.dst[1]))
            return rewrite(packet, src=(card.public, flow_of(packet).src[1]))
        if kind == "nat":
            found = self.shared.find_error(packet) if is_error(packet) else self.shared.find(packet)
            if found:
                return (self.shared.carry_error if is_error(packet) else self.shared.carry)(found[0], packet, found[1])
            if not is_error(packet):
                flow = flow_of(packet)
                borrowed = self.shared.borrow(flow, target)
                if borrowed:
                    return self.shared.carry(self.shared.add(flow, borrowed, flow.dst, "private", "public"), packet, True)
        self._lost({"internet": f"{card.machine} has no public address, and an internet gateway needs one",
                    "blackhole": "the route leads to something that is gone", "nat": "the NAT gateway has no port left"}
                   .get(kind, f"the route table of {card.subnet} has no way to {packet.dst}"), packet)
        return None

    def _inward(self, packet: IPv4) -> "IPv4 | None":
        space = self.space
        card = next((c for c in space.cards if c.public == packet.dst), None)
        if card:
            if not space.gateway:
                self._lost("the network has no internet gateway", packet)
                return None
            if is_error(packet):
                return rewrite_error(packet, dst=card.ip, about_src=(card.ip, quoted_flow(packet).src[1]))
            return rewrite(packet, dst=(card.ip, flow_of(packet).dst[1]))
        found = self.shared.find_error(packet) if is_error(packet) else self.shared.find(packet)
        if found and not found[1]:
            return (self.shared.carry_error if is_error(packet) else self.shared.carry)(found[0], packet, False)
        self._lost("nobody in this network has this address", packet)
        return None


class CloudSpace:
    """One private network while it has machines in it."""

    def __init__(self, cloud: "Cloud", vpc: str, number: int) -> None:
        self.cloud, self.vpc, self.number = cloud, vpc, number
        router = self.router = _Router(f"{cloud.name}-{vpc}"[:63])
        router.space = self
        router.network, router.base_mac = cloud.network, Mac(0x0A0000000000 | number << 8)
        self.switches: "dict[str, _Subnet]" = {}
        self.cards: "list[CloudCard]" = []
        far = f"100.64.{number >> 6}.{(number & 63) * 4 + 1}"
        self.near = IPv4Address(far) + 1
        self.inside = cloud.interfaces[f"space{number}"] = Tap(cloud, f"space{number}", Mac(0x0A0000800000 | number << 8))
        self.outside = router.interfaces["outside"] = Tap(router, "outside", Mac(0x0A0000C00000 | number << 8))
        link = Link(cloud.network, self.inside, self.outside, latency=0.0002)  # type: ignore[arg-type]
        self.inside.link = self.outside.link = link
        cloud.stack.set_address(self.inside, IPv4Interface(f"{far}/30"))
        router.stack.set_address(self.outside, IPv4Interface(f"{self.near}/30"))
        router.stack.add_route(IPv4Network("0.0.0.0/0"), IPv4Address(far), None, 1)
        self.gate = router.stack.gate = _Gate(self)
        self.dhcp = DhcpServer(router)
        self.names = _Names(self)
        self.metadata = HttpService(router, self._metadata)
        for port in (self.inside, self.outside):
            port.refresh()

    # --- what the settings say ------------------------------------------------------------------------------
    @property
    def about(self) -> "dict[str, Any]":
        return self.cloud.store["vpcs"][self.vpc]

    @property
    def networks(self) -> "list[IPv4Network]":
        return [IPv4Network(self.about["CidrBlock"])]

    @property
    def resolver(self) -> IPv4Address:
        """The address after the router's own in the whole network, where machines ask for names."""
        return self.networks[0].network_address + 2

    @property
    def gateway(self) -> str:
        """The internet gateway, if there is one."""
        return next((g["InternetGatewayId"] for g in self.cloud.store["gateways"].values()
                     if any(a["VpcId"] == self.vpc for a in g["Attachments"])), "")

    def way(self, subnet: str, ip: IPv4Address) -> "tuple[str, Any]":
        """Where the route table of a subnet sends packets for an address."""
        table = self.cloud._table_of(subnet)
        fits = [(ip_network(r["DestinationCidrBlock"]).prefixlen, r) for r in table["Routes"] if ip in ip_network(r["DestinationCidrBlock"])]
        if not fits:
            return "none", None
        route = max(fits, key=lambda f: f[0])[1]
        target = route.get("GatewayId") or route.get("NatGatewayId") or ""
        if target == "local":
            return "local", None
        if target.startswith("igw-"):
            return ("internet", None) if target == self.gateway else ("blackhole", None)
        nat = self.cloud.store["nats"].get(target)
        if nat and nat["State"] == "available" and self.way(nat["SubnetId"], ip)[0] == "internet":
            return "nat", IPv4Address(nat["NatGatewayAddresses"][0]["PublicIp"])
        return "blackhole", None

    # --- machines -----------------------------------------------------------------------------------------------
    def card_at(self, ip: IPv4Address) -> "CloudCard | None":
        return next((c for c in self.cards if c.ip == ip), None)

    def card_of(self, tap: Port) -> "CloudCard | None":
        return next((c for c in self.cards if c.tap is tap), None)

    def plug(self, card: CloudCard, port: Port) -> None:
        if card.subnet not in self.switches:
            self._add_subnet(card.subnet)
        self.dhcp.fixed[card.mac] = card.ip
        self.cards.append(card)
        name = f"tap-{card.machine}"
        card.tap = self.switches[card.subnet].plug(port, name, Mac(0xFE0000000000 | card.mac.value & 0xFFFFFFFFFF))

    def _add_subnet(self, subnet: str) -> None:
        net = IPv4Network(self.cloud.store["subnets"][subnet]["CidrBlock"])
        switch = self.switches[subnet] = _Subnet(self, subnet)
        own = switch.own = SwitchPort(switch, subnet, Mac(0x0A0000400000 | self.number << 8 | len(self.switches)))
        self.router.interfaces[subnet] = own
        self.router.stack.set_address(own, IPv4Interface(f"{net.network_address + 1}/{net.prefixlen}"))
        own.refresh()
        self.dhcp.add_pool(DhcpPool(subnet, net, net.network_address + 1, (self.resolver,), self.cloud._inner_domain, lease=3600))
        self.dhcp.only(net, [])

    def unplug(self, card: CloudCard) -> None:
        if card in self.cards:
            self.cards.remove(card)
        if card.tap:
            self.switches[card.subnet].unplug(card.tap)
            card.tap = None
        self.dhcp.fixed.pop(card.mac, None)
        self.dhcp.bindings.pop(card.ip, None)

    def close(self) -> None:
        for switch in self.switches.values():
            switch.close()
        self.dhcp.close()
        self.names.close()
        self.metadata.close()
        self.gate.shared.clear("closed")
        self.router.powered = False
        self.cloud.stack.set_address(self.inside, None)
        if self.inside.link:
            self.inside.link.unplug()
            self.inside.link = self.outside.link = None
        self.cloud.interfaces.pop(self.inside.name, None)
        self.router.network = None

    # --- security groups --------------------------------------------------------------------------------------------
    def passes(self, card: CloudCard, frame: Ethernet, inbound: bool) -> bool:
        if frame.ethertype != ETH_IPV4:
            return frame.ethertype == 0x0806
        try:
            packet = IPv4.decode(frame.payload)
        except PacketError:
            return False
        now, other = self.router.clock.now, packet.src if inbound else packet.dst
        ends = flow_of(packet)
        if packet.proto == UDP and not packet.offset and {ends.src[1], ends.dst[1]} <= {67, 68}:
            return True
        if card.checked and card.ip != (packet.dst if inbound else packet.src):
            return False
        if other in (METADATA, NAMES, self.resolver):
            return True  # the rules do not count for these
        key = packet.src, packet.dst, packet.proto, packet.ident
        if packet.offset:
            return now - card.parts.get(key, -60.0) < 30
        if is_error(packet):
            try:
                about = quoted_flow(packet)
            except PacketError:
                return False
            good = about in card.flows or about.back in card.flows
        else:
            good = any(now - card.flows.get(f, -1e9) < IDLE.get(packet.proto, 180.0) for f in (ends, ends.back))
        if not good:
            good = any(_fits(rule, packet, ends, other, self) for name in card.groups
                       for rule in self.cloud.store["groups"].get(name, {}).get("IpPermissions" if inbound else "IpPermissionsEgress", ()))
        if not good:
            self.cloud.emit("cloud.refused", machine=card.machine, src=packet.src, dst=packet.dst, proto=packet.proto, port=ends.dst[1],
                            inbound=inbound)
            return False
        if not is_error(packet):
            if len(card.flows) > 5000:
                card.flows = {f: t for f, t in card.flows.items() if now - t < 600}
            card.flows[ends.back if ends.back in card.flows else ends] = now
        if packet.more_fragments:
            card.parts[key] = now
        return True

    # --- what a machine can ask about itself ------------------------------------------------------------------------
    def _metadata(self, message: HttpMessage, who: Any) -> HttpMessage:
        card = self.card_at(ip_address(str(who)))
        machine = self.cloud.machines.get(card.machine) if card else None
        if not card or not machine:
            return response(404, _sorry(404, "Not Found"), {"Content-Type": "text/html"})
        path = message.target.partition("?")[0]
        token = self.cloud.noise("token", machine.id)[:28].hex().upper() + "=="
        if path.rstrip("/").endswith("/api/token"):
            if message.method != "PUT":
                return response(405, _sorry(405, "Not Allowed"))
            if not message.get("X-aws-ec2-metadata-token-ttl-seconds").isdigit():
                return response(400, _sorry(400, "Bad Request"))
            return response(200, token, {"Content-Type": "text/plain"})
        given = message.get("X-aws-ec2-metadata-token")
        if given != token and (given or machine.facts["MetadataOptions"]["HttpTokens"] == "required"):
            return response(401, _sorry(401, "Unauthorized"))
        tree = machine.metadata()
        parts = [p for p in path.split("/") if p]
        if not parts:
            return response(200, "latest", {"Content-Type": "text/plain"})
        here: Any = {"latest": tree, **{"2021-07-15": tree}}
        for part in parts:
            if not isinstance(here, dict) or part not in here:
                return response(404, _sorry(404, "Not Found"), {"Content-Type": "text/html"})
            here = here[part]
        if isinstance(here, dict):
            here = "\n".join(n + "/" * isinstance(v, dict) for n, v in sorted(here.items()))
        return response(200, here, {"Content-Type": "text/plain", "Server": "EC2ws"})


def _sorry(number: int, why: str) -> str:
    return (f'<?xml version="1.0" encoding="iso-8859-1"?>\n<html>\n <head>\n  <title>{number} - {why}</title>\n </head>\n'
            f" <body>\n  <h1>{number} - {why}</h1>\n </body>\n</html>\n")


def _fits(rule: "dict[str, Any]", packet: IPv4, ends: Flow, other: IPv4Address, space: CloudSpace) -> bool:
    """Whether one rule of a security group lets a packet through."""
    wanted = rule["IpProtocol"]
    if wanted != "-1":
        if packet.proto != WORDS.get(wanted, int(wanted) if wanted.isdigit() else -1):
            return False
        low, high = rule.get("FromPort", -1), rule.get("ToPort", -1)
        if packet.proto == ICMP:
            if low not in (-1, packet.payload[0]) or high not in (-1, packet.payload[1]):
                return False
        elif low != -1 and not low <= ends.dst[1] <= high:
            return False
    if any(other in ip_network(r["CidrIp"]) for r in rule.get("IpRanges", ())):
        return True
    peer = space.card_at(other)
    return bool(peer) and any(p["GroupId"] in peer.groups for p in rule.get("UserIdGroupPairs", ()))  # type: ignore[union-attr]


def identity(about: "dict[str, Any]") -> str:
    """The identity document of a machine."""
    return json.dumps(about, indent=2)


__all__ = ["CloudCard", "CloudSpace", "METADATA"]
