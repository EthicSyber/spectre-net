"""Machines, networks and firewalls of a cloud: what the "ec2" part of its command line can ask for.

Everything is kept as the answers show it, so that describing something is only a matter of finding it. Names that start
with a "_" are the cloud's own notes, and nobody gets to see them.
"""
from __future__ import annotations

import json
import re
from base64 import b64decode, b64encode
from ipaddress import IPv4Address, IPv4Network, ip_network
from typing import TYPE_CHECKING, Any

from .addresses import Mac
from .cloud_network import CloudCard
from .computer import STARTUP
from .errors import CloudError
from .keys import Ed25519, Rsa

if TYPE_CHECKING:
    from .cloud import Cloud
    from .devices import PC

TYPES = {  # processors and memory in MB
    "t2.nano": (1, 512), "t2.micro": (1, 1024), "t2.small": (1, 2048), "t2.medium": (2, 4096), "t3.nano": (2, 512), "t3.micro": (2, 1024),
    "t3.small": (2, 2048), "t3.medium": (2, 4096), "t3.large": (2, 8192), "t3.xlarge": (4, 16384), "m5.large": (2, 8192), "m5.xlarge": (4, 16384),
    "m5.2xlarge": (8, 32768), "c5.large": (2, 4096), "c5.xlarge": (4, 8192), "r5.large": (2, 16384),
}
STATES = {"pending": 0, "running": 16, "shutting-down": 32, "terminated": 48, "stopping": 64, "stopped": 80}
START, STOP, GONE = 6.0, 5.0, 3600.0  # seconds to get a place to run, to shut down, and until nobody remembers it
IDS = {  # what the numbers of things start with, where they are, their name in an error, and the error for one that is not there
    "vpcs": ("vpc", "VpcId", "The vpc ID '{}' does not exist", "InvalidVpcID.NotFound"),
    "subnets": ("subnet", "SubnetId", "The subnet ID '{}' does not exist", "InvalidSubnetID.NotFound"),
    "gateways": ("igw", "InternetGatewayId", "The internetGateway ID '{}' does not exist", "InvalidInternetGatewayID.NotFound"),
    "tables": ("rtb", "RouteTableId", "The routeTable ID '{}' does not exist", "InvalidRouteTableID.NotFound"),
    "nats": ("nat", "NatGatewayId", "NAT gateway {} was not found", "NatGatewayNotFound"),
    "addresses": ("eipalloc", "AllocationId", "The allocation ID '{}' does not exist", "InvalidAllocationID.NotFound"),
    "groups": ("sg", "GroupId", "The security group '{}' does not exist", "InvalidGroup.NotFound"),
    "instances": ("i", "InstanceId", "The instance ID '{}' does not exist", "InvalidInstanceID.NotFound"),
    "volumes": ("vol", "VolumeId", "The volume '{}' does not exist.", "InvalidVolume.NotFound"),
    "images": ("ami", "ImageId", "The image id '[{}]' does not exist", "InvalidAMIID.NotFound"),
    "pairs": ("key", "KeyPairId", "The key pair '{}' does not exist", "InvalidKeyPair.NotFound"),
}
KINDS = {"vpc": "vpcs", "subnet": "subnets", "igw": "gateways", "rtb": "tables", "nat": "nats", "eipalloc": "addresses", "sg": "groups",
         "i": "instances", "vol": "volumes", "ami": "images", "key": "pairs"}
WORDS = {"vpcs": "vpc", "subnets": "subnet", "gateways": "internet-gateway", "tables": "route-table", "nats": "natgateway",
         "addresses": "elastic-ip", "groups": "security-group", "instances": "instance", "volumes": "volume", "images": "image", "pairs": "key-pair"}
FILTERS = {  # names of filters that do not follow from the name of a field
    "availability-zone": "Placement.AvailabilityZone|AvailabilityZone", "cidr": "CidrBlock", "cidrBlock": "CidrBlock", "isDefault": "IsDefault",
    "attachment.vpc-id": "Attachments.VpcId", "attachment.state": "Attachments.State", "association.main": "Associations.Main",
    "association.subnet-id": "Associations.SubnetId", "association.route-table-association-id": "Associations.RouteTableAssociationId",
    "route.destination-cidr-block": "Routes.DestinationCidrBlock", "route.gateway-id": "Routes.GatewayId", "route.nat-gateway-id": "Routes.NatGatewayId",
    "instance-state-name": "State.Name", "instance-state-code": "State.Code", "ip-address": "PublicIpAddress", "dns-name": "PublicDnsName",
    "instance.group-id": "SecurityGroups.GroupId", "instance.group-name": "SecurityGroups.GroupName", "ip-permission.from-port": "IpPermissions.FromPort",
    "ip-permission.to-port": "IpPermissions.ToPort", "ip-permission.protocol": "IpPermissions.IpProtocol", "ip-permission.cidr": "IpPermissions.IpRanges.CidrIp",
    "attachment.instance-id": "Attachments.InstanceId", "attachment.device": "Attachments.Device", "status": "State", "is-public": "Public",
    "processor-info.supported-architecture": "ProcessorInfo.SupportedArchitectures", "default-for-az": "DefaultForAz", "zone-name": "ZoneName",
    "resource-id": "ResourceId", "resource-type": "ResourceType", "key": "Key", "value": "Value", "state": "State.Name|State",
    "instance-state.name": "State.Name", "free-tier-eligible": "FreeTierEligible",
}


def _camel(name: str) -> str:
    return "".join(w[:1].upper() + w[1:] for w in name.split("-"))


def values_at(thing: Any, path: str) -> "list[str]":
    """Everything at a place such as "Attachments.VpcId", through lists too."""
    here = [thing]
    for part in path.split("."):
        here = [x for h in here for x in (h if isinstance(h, list) else [h]) if isinstance(x, dict)]
        here = [h[part] for h in here if part in h]
    flat = [x for h in here for x in (h if isinstance(h, list) else [h])]
    return [str(x).lower() if isinstance(x, bool) else str(x) for x in flat if not isinstance(x, (dict, list))]


def matches(thing: "dict[str, Any]", filters: "list[dict[str, Any]]") -> bool:
    """Whether something fits all filters. Each has a Name, and Values of which one must fit, with * and ?."""
    for one in filters:
        name, wanted = one.get("Name", ""), [str(v) for v in one.get("Values", [])]
        tags = {t["Key"]: t["Value"] for t in thing.get("Tags", ())}
        if name.startswith("tag:"):
            found = [tags[name[4:]]] if name[4:] in tags else []
        elif name == "tag-key":
            found = list(tags)
        else:
            found = [v for path in FILTERS.get(name, _camel(name)).split("|") for v in values_at(thing, path)]
        if not any(re.fullmatch(re.escape(w).replace(r"\*", ".*").replace(r"\?", "."), v) for w in wanted for v in found):
            return False
    return True


class CloudMachine:
    """One virtual machine of the cloud. ``facts`` is how the cloud describes it, and ``computer`` is the PC that it is."""

    def __init__(self, cloud: "Cloud", facts: "dict[str, Any]", card: CloudCard) -> None:
        self.cloud, self.facts, self.card = cloud, facts, card
        self.computer: "PC | None" = None
        self._timers: "list[Any]" = []

    def __repr__(self) -> str:
        return f"<CloudMachine {self.id} {self.state}>"

    @property
    def id(self) -> str:
        return self.facts["InstanceId"]  # type: ignore[no-any-return]

    @property
    def state(self) -> str:
        return self.facts["State"]["Name"]  # type: ignore[no-any-return]

    def become(self, state: str) -> "dict[str, Any]":
        """Change the state, and return what an answer says about that."""
        before, self.facts["State"] = self.facts["State"], {"Code": STATES[state], "Name": state}
        if before["Name"] != state:
            self.cloud.emit("cloud.machine", machine=self.id, state=state)
        return {"CurrentState": self.facts["State"], "InstanceId": self.id, "PreviousState": before}

    def later(self, seconds: float, action: Any, *args: Any) -> None:
        self._timers.append(self.cloud.clock.after(seconds, action, *args))

    def quiet(self) -> None:
        for timer in self._timers:
            timer.cancel()
        self._timers.clear()

    # --- on and off --------------------------------------------------------------------------------------------
    def plug(self) -> None:
        if self.computer and self.card.tap is None:
            self.computer.ports[0].given_mac = self.card.mac
            self.cloud.space(self.facts["VpcId"]).plug(self.card, self.computer.ports[0])
            self.cloud._publish()

    def unplug(self) -> None:
        space = self.cloud.spaces.get(self.facts["VpcId"])
        if space and self.card in space.cards:
            space.unplug(self.card)
        self.cloud._publish()

    def begin(self) -> None:
        """Start it. It runs some seconds later, and its system needs a few more."""
        self.quiet()
        self.facts["LaunchTime"], self.facts["StateTransitionReason"] = self.cloud.stamp(), ""
        self.facts.pop("StateReason", None)
        self.facts["_up"] = self.cloud.clock.now + START
        self.cloud._settle_address(self)
        self.later(START, self._run)

    def _run(self) -> None:
        self.become("running")
        self.plug()
        if self.computer:
            self.computer.switched_on = True
            self.later(STARTUP[self.computer.os], self.wake)

    def wake(self) -> None:
        if self.computer and self.computer.switched_on and not self.computer.powered:
            self.computer.power_on()
        first = self.facts.pop("_first", None)
        if first and self.computer:
            from .first_start import first_start
            first_start(self.computer, first)

    def end(self, final: str = "stopped", why: str = "User initiated") -> None:
        """Shut it down, to start it again later or for good."""
        self.quiet()
        code = "Client.UserInitiatedShutdown: User initiated shutdown" if why == "User initiated" else "Client.InstanceInitiatedShutdown: Instance initiated shutdown"
        self.facts["StateTransitionReason"] = f"{why} ({self.cloud.wall.date():%Y-%m-%d %H:%M:%S} GMT)"
        self.facts["StateReason"] = {"Code": code.partition(":")[0], "Message": code}
        self.later(STOP, self._ended, final)

    def _ended(self, final: str) -> None:
        self.become(final)
        if self.computer and self.computer.powered:
            self.computer.power_off()
        if self.computer:
            self.computer.switched_on = False
        self.unplug()
        self.cloud._settle_address(self)
        if final == "terminated":
            self.gone()

    def gone(self) -> None:
        """Its computer and disk go away. The cloud remembers the name for an hour."""
        net, computer, self.computer = self.cloud.network, self.computer, None
        if computer:
            computer.guest = None
            if net and computer.name in net:
                net.remove(computer)
        self.cloud.ec2.forget(self)
        self.later(GONE, self.cloud.forget, self)

    def detach(self) -> None:
        """Somebody took the computer out of the lab."""
        self.quiet()
        self.unplug()
        if self.computer:
            self.computer.guest, self.computer = None, None
        if self.cloud.network:
            self.become("terminated")
            self.gone()

    def went_off(self) -> None:
        """The system was shut down from the inside, or starts again."""
        if self.state == "running" and self.cloud.powered and self.cloud.network:
            self.later(0, self._check)

    def _check(self) -> None:
        if self.state == "running" and self.computer and not self.computer.switched_on:
            final = "terminated" if self.facts["_ending"] == "terminate" else "stopped"
            self.become("shutting-down" if final == "terminated" else "stopping")
            self.end(final, "Instance initiated")

    # --- what it can ask about itself ------------------------------------------------------------------------------
    def metadata(self) -> "dict[str, Any]":
        f, cloud = self.facts, self.cloud
        zone = f["Placement"]["AvailabilityZone"]
        mac = str(self.card.mac)
        about: "dict[str, Any]" = {
            "ami-id": f["ImageId"], "ami-launch-index": str(f["AmiLaunchIndex"]), "hostname": f["PrivateDnsName"], "instance-action": "none",
            "instance-id": self.id, "instance-life-cycle": "on-demand", "instance-type": f["InstanceType"], "local-hostname": f["PrivateDnsName"],
            "local-ipv4": f["PrivateIpAddress"], "mac": mac, "placement": {"availability-zone": zone, "region": cloud.region},
            "reservation-id": f["_reservation"], "security-groups": "\n".join(g["GroupName"] for g in f["SecurityGroups"]),
            "services": {"domain": cloud.domain, "partition": "aws"},
            "network": {"interfaces": {"macs": {mac: {
                "device-number": "0", "interface-id": f["NetworkInterfaces"][0]["NetworkInterfaceId"], "local-ipv4s": f["PrivateIpAddress"], "mac": mac,
                "security-group-ids": "\n".join(self.card.groups), "subnet-id": self.card.subnet, "vpc-id": f["VpcId"],
                "subnet-ipv4-cidr-block": cloud.store["subnets"][self.card.subnet]["CidrBlock"],
                "vpc-ipv4-cidr-block": cloud.store["vpcs"][f["VpcId"]]["CidrBlock"]}}}},
        }
        if f.get("PublicIpAddress"):
            about["public-ipv4"], about["public-hostname"] = f["PublicIpAddress"], f["PublicDnsName"]
        pair = next((k for k in cloud.store["pairs"].values() if k["KeyName"] == f.get("KeyName")), None)
        if pair:
            about["public-keys"] = {"0": {"openssh-key": pair["_public"]}}
        document = json.dumps({"accountId": cloud.account, "architecture": "x86_64", "availabilityZone": zone, "imageId": f["ImageId"],
                               "instanceId": self.id, "instanceType": f["InstanceType"], "pendingTime": f["LaunchTime"].replace("+00:00", "Z"),
                               "privateIp": f["PrivateIpAddress"], "region": cloud.region, "version": "2017-09-30"}, indent=2)
        return {"meta-data": about, "dynamic": {"instance-identity": {"document": document}},
                **({"user-data": self.facts["_user_data"]} if self.facts.get("_user_data") else {})}


class Machines:
    """The calls. Every method with a capital letter is one, and gets the parameters and the user who asks."""

    def __init__(self, cloud: "Cloud") -> None:
        self.cloud, self.store = cloud, cloud.store

    # --- finding and making ----------------------------------------------------------------------------------------
    def new_id(self, kind: str) -> str:
        return f"{IDS[kind][0]}-0{self.cloud.noise(kind).hex()[:16]}"

    def find(self, kind: str, name: "str | None") -> "dict[str, Any]":
        word, field, text, code = IDS[kind]
        found = self.store[kind].get(name or "")
        if not found:
            if name is None:
                raise CloudError(f"The request must contain the parameter {field[:1].lower() + field[1:]}", name="MissingParameter")
            if kind in ("instances", "vpcs", "groups", "images") and not re.fullmatch(word + r"-([0-9a-f]{8}|[0-9a-f]{17})", name):
                raise CloudError(f'Invalid id: "{name}"' + f' (expecting "{word}-...")' * (kind != "instances"),
                                 name={"instances": "InvalidInstanceID.Malformed", "groups": "InvalidGroupId.Malformed", "images": "InvalidAMIID.Malformed"}.get(
                                     kind, "InvalidVpcID.Malformed"))
            raise CloudError(text.format(name), name=code)
        return found  # type: ignore[no-any-return]

    def _tags(self, p: "dict[str, Any]", kind: str) -> "list[dict[str, str]]":
        """The tags that something new gets."""
        out = []
        for spec in p.get("TagSpecifications") or []:
            wanted = spec.get("ResourceType")
            if wanted not in WORDS.values() and wanted != "network-interface":
                raise CloudError(f"'{wanted}' is not a valid taggable resource type for this operation.", name="InvalidParameterValue")
            if wanted == WORDS[kind]:
                out += [{"Key": str(t["Key"]), "Value": str(t.get("Value", ""))} for t in spec.get("Tags", [])]
        return out

    def _list(self, kind: str, p: "dict[str, Any]", ids: str, rows: "list[dict[str, Any]] | None" = None) -> "list[dict[str, Any]]":
        for name in p.get(ids) or []:
            self.find(kind, name)
        found = list(self.store[kind].values()) if rows is None else rows
        wanted = p.get(ids)
        return [r for r in found if (not wanted or r[IDS[kind][1]] in wanted) and matches(r, p.get("Filters") or [])]

    def _network(self, text: Any, name: str = "cidrBlock") -> IPv4Network:
        try:
            net = ip_network(text or "", strict=False)
        except ValueError:
            net = None  # type: ignore[assignment]
        if not isinstance(net, IPv4Network) or "/" not in str(text):
            raise CloudError(f"Value ({text}) for parameter {name} is invalid. This is not a valid CIDR block.", name="InvalidParameterValue")
        return net

    def _default_vpc(self) -> "dict[str, Any]":
        found = next((v for v in self.store["vpcs"].values() if v["IsDefault"]), None)
        if not found:
            raise CloudError("No default VPC for this user. GroupName is only supported for EC2-Classic and default VPC.", name="VPCIdNotSpecified")
        return found  # type: ignore[no-any-return]

    # --- private networks ---------------------------------------------------------------------------------------------
    def CreateVpc(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        net = self._network(p.get("CidrBlock"))
        if not 16 <= net.prefixlen <= 28:
            raise CloudError(f"The CIDR '{p['CidrBlock']}' is invalid.", name="InvalidVpc.Range")
        return {"Vpc": self._make_vpc(net, self._tags(p, "vpcs"), False)}

    def _make_vpc(self, net: IPv4Network, tags: "list[Any]", default: bool) -> "dict[str, Any]":
        name = self.new_id("vpcs")
        vpc = self.store["vpcs"][name] = {
            "OwnerId": self.cloud.account, "InstanceTenancy": "default", "Ipv6CidrBlockAssociationSet": [],
            "CidrBlockAssociationSet": [{"AssociationId": "vpc-cidr-assoc-0" + self.cloud.noise("assoc").hex()[:16], "CidrBlock": str(net),
                                         "CidrBlockState": {"State": "associated"}}],
            "IsDefault": default, "Tags": tags, "VpcId": name, "State": "available", "CidrBlock": str(net),
            "DhcpOptionsId": "dopt-0" + self.cloud.noise("dhcp", fixed=True).hex()[:16], "_names": {"EnableDnsSupport": True, "EnableDnsHostnames": default}}
        self._make_table(name, main=True)
        group = self._make_group("default", "default VPC security group", name, [])
        group["IpPermissions"].append({"IpProtocol": "-1", "UserIdGroupPairs": [{"UserId": self.cloud.account, "GroupId": group["GroupId"]}],
                                       "IpRanges": [], "Ipv6Ranges": [], "PrefixListIds": []})
        return vpc  # type: ignore[no-any-return]

    def CreateDefaultVpc(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        if any(v["IsDefault"] for v in self.store["vpcs"].values()):
            raise CloudError("A Default VPC already exists for this account in this region.", name="DefaultVpcAlreadyExists")
        vpc = self._make_vpc(IPv4Network("172.31.0.0/16"), [], True)
        for number, zone in enumerate(self.cloud.zones):
            self._make_subnet(vpc, IPv4Network(f"172.31.{number * 16}.0/20"), zone, [], True)
        gateway = self.CreateInternetGateway({})["InternetGateway"]
        gateway["Attachments"].append({"State": "available", "VpcId": vpc["VpcId"]})
        next(t for t in self.store["tables"].values() if t["VpcId"] == vpc["VpcId"])["Routes"].append(
            {"DestinationCidrBlock": "0.0.0.0/0", "GatewayId": gateway["InternetGatewayId"], "Origin": "CreateRoute", "State": "active"})
        return {"Vpc": vpc}

    def DescribeVpcs(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        return {"Vpcs": self._list("vpcs", p, "VpcIds")}

    def DescribeVpcAttribute(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        vpc, name = self.find("vpcs", p["VpcId"]), _camel_first(p["Attribute"])
        if name not in vpc["_names"]:
            raise CloudError(f"Value ({p['Attribute']}) for parameter attribute is invalid. Unknown attribute.", name="InvalidParameterValue")
        return {name: {"Value": vpc["_names"][name]}, "VpcId": p["VpcId"]}

    def ModifyVpcAttribute(self, p: "dict[str, Any]", user: str = "") -> None:
        vpc = self.find("vpcs", p["VpcId"])
        for name in vpc["_names"]:
            if name in p:
                value = p[name]
                vpc["_names"][name] = bool(value.get("Value") if isinstance(value, dict) else value)

    def DeleteVpc(self, p: "dict[str, Any]", user: str = "") -> None:
        name = p["VpcId"]
        self.find("vpcs", name)
        if any(s["VpcId"] == name for s in self.store["subnets"].values()) or any(
                a["VpcId"] == name for g in self.store["gateways"].values() for a in g["Attachments"]) or any(
                g["VpcId"] == name and g["GroupName"] != "default" for g in self.store["groups"].values()) or any(
                t["VpcId"] == name and not any(a["Main"] for a in t["Associations"]) for t in self.store["tables"].values()):
            raise CloudError(f"The vpc '{name}' has dependencies and cannot be deleted.", name="DependencyViolation")
        for kind in ("tables", "groups"):
            for key in [k for k, v in self.store[kind].items() if v["VpcId"] == name]:
                del self.store[kind][key]
        self.cloud.close_space(name)
        del self.store["vpcs"][name]

    def CreateSubnet(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        vpc, net = self.find("vpcs", p.get("VpcId")), self._network(p.get("CidrBlock"))
        if not net.subnet_of(IPv4Network(vpc["CidrBlock"])) or not 16 <= net.prefixlen <= 28:
            raise CloudError(f"The CIDR '{p['CidrBlock']}' is invalid.", name="InvalidSubnet.Range")
        mine = [s for s in self.store["subnets"].values() if s["VpcId"] == vpc["VpcId"]]
        if any(net.overlaps(IPv4Network(s["CidrBlock"])) for s in mine):
            raise CloudError(f"The CIDR '{p['CidrBlock']}' conflicts with another subnet", name="InvalidSubnet.Conflict")
        zone = p.get("AvailabilityZone") or self.cloud.zones[0]
        if zone not in self.cloud.zones:
            raise CloudError(f"Value ({zone}) for parameter availabilityZone is invalid. Subnets can currently only be created in the following availability "
                             f"zones: {', '.join(self.cloud.zones)}.", name="InvalidParameterValue")
        return {"Subnet": self._make_subnet(vpc, net, zone, self._tags(p, "subnets"), False)}

    def _make_subnet(self, vpc: "dict[str, Any]", net: IPv4Network, zone: str, tags: "list[Any]", default: bool) -> "dict[str, Any]":
        name = self.new_id("subnets")
        made = self.store["subnets"][name] = {
            "AvailabilityZoneId": f"use1-az{self.cloud.zones.index(zone) + 1}", "OwnerId": self.cloud.account, "AssignIpv6AddressOnCreation": False,
            "Ipv6CidrBlockAssociationSet": [], "Tags": tags, "SubnetArn": self.arn("subnets", name), "Ipv6Native": False,
            "PrivateDnsNameOptionsOnLaunch": {"HostnameType": "ip-name", "EnableResourceNameDnsARecord": False, "EnableResourceNameDnsAAAARecord": False},
            "SubnetId": name, "State": "available", "VpcId": vpc["VpcId"], "CidrBlock": str(net), "AvailableIpAddressCount": net.num_addresses - 5,
            "AvailabilityZone": zone, "DefaultForAz": default, "MapPublicIpOnLaunch": default}
        return made  # type: ignore[no-any-return]

    def arn(self, kind: str, name: str) -> str:
        return f"arn:aws:ec2:{self.cloud.region}:{self.cloud.account}:{WORDS[kind]}/{name}"

    def _used(self, subnet: str) -> "set[IPv4Address]":
        """The addresses of a subnet that are taken, without the five that the cloud keeps."""
        out = {m.card.ip for m in self.cloud.machines.values() if m.card.subnet == subnet and m.state != "terminated"}
        return out | {IPv4Address(n["NatGatewayAddresses"][0]["PrivateIp"]) for n in self.store["nats"].values()
                      if n["SubnetId"] == subnet and n["State"] in ("pending", "available")}

    def DescribeSubnets(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        for name, about in self.store["subnets"].items():
            about["AvailableIpAddressCount"] = IPv4Network(about["CidrBlock"]).num_addresses - 5 - len(self._used(name))
        return {"Subnets": self._list("subnets", p, "SubnetIds")}

    def ModifySubnetAttribute(self, p: "dict[str, Any]", user: str = "") -> None:
        about, value = self.find("subnets", p["SubnetId"]), p.get("MapPublicIpOnLaunch")
        if value is not None:
            about["MapPublicIpOnLaunch"] = bool(value.get("Value") if isinstance(value, dict) else value)

    def DeleteSubnet(self, p: "dict[str, Any]", user: str = "") -> None:
        name = p["SubnetId"]
        about = self.find("subnets", name)
        if self._used(name):
            raise CloudError(f"The subnet '{name}' has dependencies and cannot be deleted.", name="DependencyViolation")
        for table in self.store["tables"].values():
            table["Associations"] = [a for a in table["Associations"] if a.get("SubnetId") != name]
        self.cloud.close_space(about["VpcId"], only_empty=True)
        del self.store["subnets"][name]

    # --- ways out ------------------------------------------------------------------------------------------------------
    def CreateInternetGateway(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        name = self.new_id("gateways")
        made = self.store["gateways"][name] = {"Attachments": [], "InternetGatewayId": name, "OwnerId": self.cloud.account, "Tags": self._tags(p, "gateways")}
        return {"InternetGateway": made}

    def DescribeInternetGateways(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        return {"InternetGateways": self._list("gateways", p, "InternetGatewayIds")}

    def AttachInternetGateway(self, p: "dict[str, Any]", user: str = "") -> None:
        name, vpc = p["InternetGatewayId"], p["VpcId"]
        gateway = self.find("gateways", name)
        self.find("vpcs", vpc)
        if gateway["Attachments"]:
            raise CloudError(f"resource {name} is already attached to network {gateway['Attachments'][0]['VpcId']}", name="Resource.AlreadyAssociated")
        if any(a["VpcId"] == vpc for g in self.store["gateways"].values() for a in g["Attachments"]):
            raise CloudError(f"Network {vpc} already has an internet gateway attached", name="InvalidParameterValue")
        gateway["Attachments"].append({"State": "available", "VpcId": vpc})
        self._review()

    def DetachInternetGateway(self, p: "dict[str, Any]", user: str = "") -> None:
        name, vpc = p["InternetGatewayId"], p["VpcId"]
        gateway = self.find("gateways", name)
        if not any(a["VpcId"] == vpc for a in gateway["Attachments"]):
            raise CloudError(f"resource {name} is not attached to network {vpc}", name="Gateway.NotAttached")
        if any(m.card.public for m in self.cloud.machines.values() if m.facts.get("VpcId") == vpc) or any(
                n["VpcId"] == vpc and n["State"] == "available" for n in self.store["nats"].values()):
            raise CloudError(f"Network {vpc} has some mapped public address(es). Please unmap those public address(es) before detaching the gateway.",
                             name="DependencyViolation")
        gateway["Attachments"] = []
        self._review()

    def DeleteInternetGateway(self, p: "dict[str, Any]", user: str = "") -> None:
        name = p["InternetGatewayId"]
        if self.find("gateways", name)["Attachments"]:
            raise CloudError(f"The internetGateway '{name}' has dependencies and cannot be deleted.", name="DependencyViolation")
        del self.store["gateways"][name]
        self._review()

    def _review(self) -> None:
        """Routes that lead to something that is gone are marked."""
        for table in self.store["tables"].values():
            for route in table["Routes"]:
                target, nat = route.get("GatewayId", ""), self.store["nats"].get(route.get("NatGatewayId", ""))
                if target.startswith("igw-"):
                    there = any(a["VpcId"] == table["VpcId"] for a in self.store["gateways"].get(target, {}).get("Attachments", ()))
                    route["State"] = "active" if there else "blackhole"
                elif "NatGatewayId" in route:
                    route["State"] = "active" if nat and nat["State"] in ("available", "pending") else "blackhole"

    def _make_table(self, vpc: str, main: bool = False, tags: "list[Any] | None" = None) -> "dict[str, Any]":
        name = self.new_id("tables")
        table = self.store["tables"][name] = {
            "Associations": [], "PropagatingVgws": [], "RouteTableId": name,
            "Routes": [{"DestinationCidrBlock": self.store["vpcs"][vpc]["CidrBlock"], "GatewayId": "local", "Origin": "CreateRouteTable", "State": "active"}],
            "Tags": tags or [], "VpcId": vpc, "OwnerId": self.cloud.account}
        if main:
            table["Associations"].append({"Main": True, "RouteTableAssociationId": "rtbassoc-0" + self.cloud.noise("rtbassoc").hex()[:16],
                                          "RouteTableId": name, "AssociationState": {"State": "associated"}})
        return table  # type: ignore[no-any-return]

    def CreateRouteTable(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        self.find("vpcs", p["VpcId"])
        return {"RouteTable": self._make_table(p["VpcId"], tags=self._tags(p, "tables"))}

    def DescribeRouteTables(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        return {"RouteTables": self._list("tables", p, "RouteTableIds")}

    def DeleteRouteTable(self, p: "dict[str, Any]", user: str = "") -> None:
        if self.find("tables", p["RouteTableId"])["Associations"]:
            raise CloudError(f"The routeTable '{p['RouteTableId']}' has dependencies and cannot be deleted.", name="DependencyViolation")
        del self.store["tables"][p["RouteTableId"]]

    def AssociateRouteTable(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        name, subnet = p["RouteTableId"], p.get("SubnetId")
        table, about = self.find("tables", name), self.find("subnets", subnet)
        if table["VpcId"] != about["VpcId"]:
            raise CloudError(f"Route table {name} and subnet {subnet} belong to different networks", name="InvalidParameterValue")
        for other in self.store["tables"].values():
            for known in other["Associations"]:
                if known.get("SubnetId") == subnet:
                    if other is table:
                        return {"AssociationId": known["RouteTableAssociationId"], "AssociationState": {"State": "associated"}}
                    raise CloudError("the specified association for route table " + name + " conflicts with an existing association",
                                     name="Resource.AlreadyAssociated")
        made = "rtbassoc-0" + self.cloud.noise("rtbassoc").hex()[:16]
        table["Associations"].append({"Main": False, "RouteTableAssociationId": made, "RouteTableId": name, "SubnetId": subnet,
                                      "AssociationState": {"State": "associated"}})
        return {"AssociationId": made, "AssociationState": {"State": "associated"}}

    def _association(self, name: str) -> "tuple[dict[str, Any], dict[str, Any]]":
        for table in self.store["tables"].values():
            for known in table["Associations"]:
                if known["RouteTableAssociationId"] == name:
                    return table, known
        raise CloudError(f"The association ID '{name}' does not exist", name="InvalidAssociationID.NotFound")

    def DisassociateRouteTable(self, p: "dict[str, Any]", user: str = "") -> None:
        table, known = self._association(p["AssociationId"])
        if known["Main"]:
            raise CloudError("cannot disassociate the main route table association " + p["AssociationId"], name="InvalidParameterValue")
        table["Associations"].remove(known)

    def ReplaceRouteTableAssociation(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        table, known = self._association(p["AssociationId"])
        new = self.find("tables", p["RouteTableId"])
        table["Associations"].remove(known)
        known["RouteTableId"], known["RouteTableAssociationId"] = p["RouteTableId"], "rtbassoc-0" + self.cloud.noise("rtbassoc").hex()[:16]
        new["Associations"].append(known)
        return {"NewAssociationId": known["RouteTableAssociationId"], "AssociationState": {"State": "associated"}}

    def CreateRoute(self, p: "dict[str, Any]", user: str = "", replace: bool = False) -> "dict[str, Any] | None":
        table = self.find("tables", p["RouteTableId"])
        net = self._network(p.get("DestinationCidrBlock"), "destinationCidrBlock")
        known = next((r for r in table["Routes"] if r["DestinationCidrBlock"] == str(net)), None)
        if replace and not known:
            raise CloudError(f"There is no route defined for '{net}' in the route table. Use CreateRoute instead.", name="InvalidParameterValue")
        if known and known.get("GatewayId") == "local" or net.subnet_of(IPv4Network(table["Routes"][0]["DestinationCidrBlock"])):
            raise CloudError(f"The destination CIDR block {net} is equal to or more specific than one of this VPC's CIDR blocks. This route can target only an "
                             "interface or an instance.", name="InvalidParameterValue")
        if known and not replace:
            raise CloudError(f"The route identified by {net} already exists.", name="RouteAlreadyExists")
        gateway, nat = p.get("GatewayId"), p.get("NatGatewayId")
        if gateway:
            about = self.find("gateways", gateway)
            if not any(a["VpcId"] == table["VpcId"] for a in about["Attachments"]):
                raise CloudError(f"route table {table['RouteTableId']} and network gateway {gateway} belong to different networks", name="InvalidParameterValue")
        elif nat:
            if self.find("nats", nat)["VpcId"] != table["VpcId"]:
                raise CloudError(f"route table {table['RouteTableId']} and network interface {nat} belong to different networks", name="InvalidParameterValue")
        else:
            raise CloudError("The request must contain exactly one of gatewayId, natGatewayId, networkInterfaceId, vpcPeeringConnectionId, "
                             "egressOnlyInternetGatewayId, transitGatewayId, localGatewayId or instanceId", name="MissingParameter")
        route = {"DestinationCidrBlock": str(net), **({"GatewayId": gateway} if gateway else {"NatGatewayId": nat}), "Origin": "CreateRoute", "State": "active"}
        if known:
            table["Routes"][table["Routes"].index(known)] = route
        else:
            table["Routes"].append(route)
        self._review()
        return None if replace else {"Return": True}

    def ReplaceRoute(self, p: "dict[str, Any]", user: str = "") -> None:
        self.CreateRoute(p, user, True)

    def DeleteRoute(self, p: "dict[str, Any]", user: str = "") -> None:
        table, net = self.find("tables", p["RouteTableId"]), p["DestinationCidrBlock"]
        known = next((r for r in table["Routes"] if r["DestinationCidrBlock"] == net), None)
        if not known:
            raise CloudError(f"no route with destination-cidr-block {net} in route table {p['RouteTableId']}", name="InvalidRoute.NotFound")
        if known.get("GatewayId") == "local":
            raise CloudError(f"cannot remove local route {net} in route table {p['RouteTableId']}", name="InvalidParameterValue")
        table["Routes"].remove(known)

    # --- public addresses -------------------------------------------------------------------------------------------------
    def AllocateAddress(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        name, ip = self.new_id("addresses"), str(self.cloud.free_public())
        self.store["addresses"][name] = {"AllocationId": name, "Domain": "vpc", "Tags": self._tags(p, "addresses"), "PublicIp": ip,
                                         "PublicIpv4Pool": "amazon", "NetworkBorderGroup": self.cloud.region}
        return {"AllocationId": name, "PublicIpv4Pool": "amazon", "NetworkBorderGroup": self.cloud.region, "Domain": "vpc", "PublicIp": ip}

    def DescribeAddresses(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        rows = self._list("addresses", p, "AllocationIds")
        for ip in p.get("PublicIps") or []:
            if not any(r["PublicIp"] == ip for r in rows):
                raise CloudError(f"Address '{ip}' not found.", name="InvalidAddress.NotFound")
        return {"Addresses": [r for r in rows if not p.get("PublicIps") or r["PublicIp"] in p["PublicIps"]]}

    def AssociateAddress(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        name = p.get("AllocationId") or next((a["AllocationId"] for a in self.store["addresses"].values() if a["PublicIp"] == p.get("PublicIp")), None)
        address, machine = self.find("addresses", name), self.cloud.machines.get(self.find("instances", p.get("InstanceId"))["InstanceId"])
        if machine.state not in ("pending", "running", "stopped"):  # type: ignore[union-attr]
            raise CloudError(f"The instance '{machine.id}' is not in a valid state for this operation.", name="IncorrectInstanceState")  # type: ignore[union-attr]
        if not any(a["VpcId"] == machine.facts["VpcId"] for g in self.store["gateways"].values() for a in g["Attachments"]):  # type: ignore[union-attr]
            raise CloudError(f"Network {machine.facts['VpcId']} is not attached to any internet gateway", name="Gateway.NotAttached")  # type: ignore[union-attr]
        if address.get("_nat") or address.get("InstanceId") not in (None, machine.id) and p.get("AllowReassociation") is False:  # type: ignore[union-attr]
            raise CloudError(f"resource {name} is already associated with associate-id {address.get('AssociationId', '')}", name="Resource.AlreadyAssociated")
        for other in self.store["addresses"].values():
            if other.get("InstanceId") == machine.id:  # type: ignore[union-attr]
                self._free_address(other)
        self._free_address(address)
        facts = machine.facts  # type: ignore[union-attr]
        address.update(InstanceId=facts["InstanceId"], AssociationId="eipassoc-0" + self.cloud.noise("eipassoc").hex()[:16],
                       NetworkInterfaceId=facts["NetworkInterfaces"][0]["NetworkInterfaceId"], NetworkInterfaceOwnerId=self.cloud.account,
                       PrivateIpAddress=facts["PrivateIpAddress"])
        self.cloud._settle_address(machine)  # type: ignore[arg-type]
        return {"AssociationId": address["AssociationId"]}

    def _free_address(self, address: "dict[str, Any]") -> None:
        machine = self.cloud.machines.get(address.pop("InstanceId", ""))
        for name in ("AssociationId", "NetworkInterfaceId", "NetworkInterfaceOwnerId", "PrivateIpAddress", "_nat"):
            address.pop(name, None)
        if machine:
            machine.facts.pop("_auto", None)
            self.cloud._settle_address(machine)

    def DisassociateAddress(self, p: "dict[str, Any]", user: str = "") -> None:
        name = p.get("AssociationId")
        found = next((a for a in self.store["addresses"].values() if a.get("AssociationId") == name or p.get("PublicIp") == a["PublicIp"]), None)
        if not found:
            raise CloudError(f"The association ID '{name}' does not exist", name="InvalidAssociationID.NotFound")
        self._free_address(found)

    def ReleaseAddress(self, p: "dict[str, Any]", user: str = "") -> None:
        address = self.find("addresses", p.get("AllocationId"))
        if "AssociationId" in address:
            raise CloudError(f"Address {address['PublicIp']} is in use.", name="InvalidIPAddress.InUse")
        del self.store["addresses"][p["AllocationId"]]

    def CreateNatGateway(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        subnet = self.find("subnets", p["SubnetId"])
        if not p.get("AllocationId"):
            raise CloudError("The request must include the AllocationId parameter.", name="MissingParameter")
        address = self.find("addresses", p["AllocationId"])
        if "AssociationId" in address:
            raise CloudError(f"Elastic IP address [{p['AllocationId']}] is already associated", name="Resource.AlreadyAssociated")
        name, private = self.new_id("nats"), self._free_ip(subnet)
        card, link = "eni-0" + self.cloud.noise("eni").hex()[:16], "eipassoc-0" + self.cloud.noise("eipassoc").hex()[:16]
        good = any(a["VpcId"] == subnet["VpcId"] for g in self.store["gateways"].values() for a in g["Attachments"])
        made = self.store["nats"][name] = {
            "CreateTime": self.cloud.stamp(), "NatGatewayAddresses": [{"AllocationId": p["AllocationId"], "NetworkInterfaceId": card, "PrivateIp": str(private),
                                                                       "PublicIp": address["PublicIp"], "AssociationId": link, "IsPrimary": True, "Status": "succeeded"}],
            "NatGatewayId": name, "State": "pending", "SubnetId": p["SubnetId"], "VpcId": subnet["VpcId"], "Tags": self._tags(p, "nats"),
            "ConnectivityType": "public"}
        if good:
            address.update(AssociationId=link, NetworkInterfaceId=card, NetworkInterfaceOwnerId=self.cloud.account, PrivateIpAddress=str(private), _nat=name)
        self.cloud.clock.after(30.0 if good else 5.0, self._nat_ready, name, good)
        return {"ClientToken": self.cloud.uuid("token"), "NatGateway": made}

    def _nat_ready(self, name: str, good: bool) -> None:
        nat = self.store["nats"].get(name)
        if nat and nat["State"] == "pending":
            nat["State"] = "available" if good else "failed"
            if not good:
                nat["FailureCode"], nat["FailureMessage"] = "Gateway.NotAttached", f"Network {nat['VpcId']} has no Internet gateway attached"
            self._review()
            self.cloud._publish()

    def DescribeNatGateways(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        return {"NatGateways": self._list("nats", {**p, "Filters": p.get("Filter") or p.get("Filters")}, "NatGatewayIds")}

    def DeleteNatGateway(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        nat = self.find("nats", p["NatGatewayId"])
        nat["State"], nat["DeleteTime"] = "deleting", self.cloud.stamp()
        self.cloud.clock.after(30.0, self._nat_gone, p["NatGatewayId"])
        self._review()
        self.cloud._publish()
        return {"NatGatewayId": p["NatGatewayId"]}

    def _nat_gone(self, name: str) -> None:
        nat = self.store["nats"].get(name)
        if nat:
            nat["State"] = "deleted"
            for address in self.store["addresses"].values():
                if address.get("_nat") == name:
                    self._free_address(address)
            self.cloud.clock.after(GONE, self.store["nats"].pop, name, None, background=True)

    # --- security groups ------------------------------------------------------------------------------------------------------
    def _make_group(self, name: str, text: str, vpc: str, tags: "list[Any]") -> "dict[str, Any]":
        made = self.new_id("groups")
        everywhere = [{"IpProtocol": "-1", "UserIdGroupPairs": [], "IpRanges": [{"CidrIp": "0.0.0.0/0"}], "Ipv6Ranges": [], "PrefixListIds": []}]
        group = self.store["groups"][made] = {"GroupId": made, "IpPermissionsEgress": everywhere, "Tags": tags, "VpcId": vpc,
                                              "SecurityGroupArn": self.arn("groups", made), "OwnerId": self.cloud.account, "GroupName": name,
                                              "Description": text, "IpPermissions": []}
        return group  # type: ignore[no-any-return]

    def CreateSecurityGroup(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        vpc, name = self.find("vpcs", p["VpcId"]) if p.get("VpcId") else self._default_vpc(), p["GroupName"]
        if name.startswith("sg-"):
            raise CloudError(f"Invalid value '{name}' for groupName. Group names may not be in the format sg-*", name="InvalidParameterValue")
        if name == "default" or any(g["GroupName"] == name and g["VpcId"] == vpc["VpcId"] for g in self.store["groups"].values()):
            raise CloudError(f"The security group '{name}' already exists for VPC '{vpc['VpcId']}'" if name != "default" else "Cannot use reserved security "
                             "group name: default", name="InvalidGroup.Duplicate" if name != "default" else "InvalidGroup.Reserved")
        made = self._make_group(name, p["Description"], vpc["VpcId"], self._tags(p, "groups"))
        return {"GroupId": made["GroupId"], **({"Tags": made["Tags"]} if made["Tags"] else {}), "SecurityGroupArn": made["SecurityGroupArn"]}

    def _group(self, p: "dict[str, Any]") -> "dict[str, Any]":
        if p.get("GroupId"):
            return self.find("groups", p["GroupId"])
        if not p.get("GroupName"):
            raise CloudError("The request must contain the parameter groupName or groupId", name="MissingParameter")
        vpc = self._default_vpc()["VpcId"]
        found = next((g for g in self.store["groups"].values() if g["GroupName"] == p["GroupName"] and g["VpcId"] == vpc), None)
        if not found:
            raise CloudError(f"The security group '{p['GroupName']}' does not exist in default VPC '{vpc}'", name="InvalidGroup.NotFound")
        return found  # type: ignore[no-any-return]

    def DescribeSecurityGroups(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        if p.get("GroupNames"):  # names only count in the default network
            named = [self._group({"GroupName": n})["GroupId"] for n in p["GroupNames"]]
            p = {**p, "GroupIds": [*(p.get("GroupIds") or []), *named]}
        return {"SecurityGroups": self._list("groups", p, "GroupIds")}

    def DeleteSecurityGroup(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        group = self._group(p)
        name = group["GroupId"]
        if group["GroupName"] == "default":
            raise CloudError(f'the specified group: "{name}" name: "default" cannot be deleted by a user', name="CannotDelete")
        if any(name in m.card.groups for m in self.cloud.machines.values() if m.state != "terminated") or any(
                x["GroupId"] == name for g in self.store["groups"].values() if g is not group for rule in (*g["IpPermissions"], *g["IpPermissionsEgress"])
                for x in rule["UserIdGroupPairs"]):
            raise CloudError(f"resource {name} has a dependent object", name="DependencyViolation")
        del self.store["groups"][name]
        return {"Return": True, "GroupId": name}

    def _rules(self, p: "dict[str, Any]", group: "dict[str, Any]") -> "list[dict[str, Any]]":
        """Rules from the short form (one port) and the long one."""
        rules = [dict(r) for r in p.get("IpPermissions") or []]
        if p.get("IpProtocol") or p.get("CidrIp") or p.get("SourceGroupName") or p.get("SourceGroupId"):
            rules.append({"IpProtocol": p.get("IpProtocol") or "-1", **({"FromPort": p["FromPort"], "ToPort": p.get("ToPort", p["FromPort"])} if "FromPort" in p else {}),
                          "IpRanges": [{"CidrIp": p["CidrIp"]}] if p.get("CidrIp") else [],
                          "UserIdGroupPairs": [{"GroupId": p["SourceGroupId"]}] if p.get("SourceGroupId") else [{"GroupName": p["SourceGroupName"]}]
                          if p.get("SourceGroupName") else []})
        if not rules:
            raise CloudError("The request must contain the parameter ipPermissions", name="MissingParameter")
        out = []
        for rule in rules:
            word = str(rule.get("IpProtocol", "-1")).lower()
            word = {"6": "tcp", "17": "udp", "1": "icmp", "all": "-1"}.get(word, word)
            if word not in ("-1", "tcp", "udp", "icmp") and not (word.isdigit() and int(word) < 256):
                raise CloudError(f"Invalid value '{word}' for IP protocol. Unknown protocol.", name="InvalidPermission.Malformed")
            made: "dict[str, Any]" = {"IpProtocol": word}
            if word in ("tcp", "udp", "icmp"):
                if rule.get("FromPort") is None:
                    raise CloudError("Invalid value 'Must specify both from and to ports with TCP/UDP.' for portRange.", name="InvalidParameterValue")
                low, high = int(rule["FromPort"]), int(rule.get("ToPort", rule["FromPort"]))
                if word != "icmp" and (not -1 <= low <= 65535 or not -1 <= high <= 65535 or low > high):
                    raise CloudError(f"Invalid TCP/UDP port range ({low}:{high})" if low > high else f"Invalid value '{max(low, high)}' for portRange.",
                                     name="InvalidParameterValue")
                made.update(FromPort=low, ToPort=high)
            made["UserIdGroupPairs"], made["IpRanges"] = [], []
            for pair in rule.get("UserIdGroupPairs") or []:
                other = self.find("groups", pair["GroupId"]) if pair.get("GroupId") else next(
                    (g for g in self.store["groups"].values() if g["GroupName"] == pair.get("GroupName") and g["VpcId"] == group["VpcId"]), None)
                if not other:
                    raise CloudError(f"The security group '{pair.get('GroupName')}' does not exist", name="InvalidGroup.NotFound")
                made["UserIdGroupPairs"].append({**({"Description": pair["Description"]} if pair.get("Description") else {}),
                                                 "UserId": self.cloud.account, "GroupId": other["GroupId"]})
            for place in rule.get("IpRanges") or []:
                try:
                    net = ip_network(place["CidrIp"])
                except (ValueError, KeyError):
                    raise CloudError(f"CIDR block {place.get('CidrIp')} is malformed", name="InvalidParameterValue") from None
                made["IpRanges"].append({**({"Description": place["Description"]} if place.get("Description") else {}), "CidrIp": str(net)})
            if rule.get("Ipv6Ranges") and not made["IpRanges"] and not made["UserIdGroupPairs"]:
                continue  # machines here only have IPv4 addresses
            made["Ipv6Ranges"], made["PrefixListIds"] = [], []
            out.append(made)
        return out

    def _authorize(self, p: "dict[str, Any]", field: str) -> "dict[str, Any]":
        group, shown = self._group(p), []
        for rule in self._rules(p, group):
            known = next((r for r in group[field] if _ports(r) == _ports(rule)), None)
            for kind, key in (("IpRanges", "CidrIp"), ("UserIdGroupPairs", "GroupId")):
                for one in rule[kind]:
                    if known and any(k[key] == one[key] for k in known[kind]):
                        word, low, high = _ports(rule)
                        where = "ALL" if word == "-1" else f"{word.upper()}, from port: {low}, to port: {high}"
                        raise CloudError(f'the specified rule "peer: {one[key]}, {where}, ALLOW" already exists', name="InvalidPermission.Duplicate")
                    shown.append({"SecurityGroupRuleId": "sgr-0" + self.cloud.noise("sgr").hex()[:16], "GroupId": group["GroupId"], "GroupOwnerId": self.cloud.account,
                                  "IsEgress": field != "IpPermissions", "IpProtocol": rule["IpProtocol"], "FromPort": rule.get("FromPort", -1), "ToPort": rule.get("ToPort", -1),
                                  **({"CidrIpv4": one["CidrIp"]} if kind == "IpRanges" else {"ReferencedGroupInfo": {"GroupId": one["GroupId"], "UserId": self.cloud.account}}),
                                  **({"Description": one["Description"]} if one.get("Description") else {})})
            if known:
                known["IpRanges"] += rule["IpRanges"]
                known["UserIdGroupPairs"] += rule["UserIdGroupPairs"]
            else:
                group[field].append(rule)
        return {"Return": True, "SecurityGroupRules": shown}

    def _revoke(self, p: "dict[str, Any]", field: str) -> "dict[str, Any]":
        group = self._group(p)
        for rule in self._rules(p, group):
            known = next((r for r in group[field] if _ports(r) == _ports(rule)), None)
            for kind, key in (("IpRanges", "CidrIp"), ("UserIdGroupPairs", "GroupId")):
                for one in rule[kind]:
                    found = next((k for k in known[kind] if k[key] == one[key]), None) if known else None
                    if not found:
                        raise CloudError("The specified rule does not exist in this security group.", name="InvalidPermission.NotFound")
                    known[kind].remove(found)  # type: ignore[index]
            if known and not known["IpRanges"] and not known["UserIdGroupPairs"]:
                group[field].remove(known)
        return {"Return": True}

    def AuthorizeSecurityGroupIngress(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        return self._authorize(p, "IpPermissions")

    def AuthorizeSecurityGroupEgress(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        return self._authorize(p, "IpPermissionsEgress")

    def RevokeSecurityGroupIngress(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        return self._revoke(p, "IpPermissions")

    def RevokeSecurityGroupEgress(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        return self._revoke(p, "IpPermissionsEgress")

    # --- keys -----------------------------------------------------------------------------------------------------------------
    def _pair(self, name: str, public: str, print_: str, kind: str, tags: "list[Any]") -> "dict[str, Any]":
        if any(k["KeyName"] == name for k in self.store["pairs"].values()):
            raise CloudError(f"The keypair '{name}' already exists.", name="InvalidKeyPair.Duplicate")
        made = self.new_id("pairs")
        pair = self.store["pairs"][made] = {"KeyPairId": made, "KeyType": kind, "Tags": tags, "CreateTime": self.cloud.stamp(), "KeyName": name,
                                            "KeyFingerprint": print_, "_public": public}
        return pair  # type: ignore[no-any-return]

    def CreateKeyPair(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        from hashlib import md5, sha1
        from .key_files import private_file, public_line
        name, kind = p["KeyName"], p.get("KeyType") or "rsa"
        if kind not in ("rsa", "ed25519"):
            raise CloudError(f"Invalid value '{kind}' for keyType.", name="InvalidParameterValue")
        seed = self.cloud.noise("pair", name)
        key: Any = Rsa(2048, seed) if kind == "rsa" else Ed25519(seed)
        mark = sha1(key.blob + seed).hexdigest() if kind == "rsa" else md5(key.blob).hexdigest()
        known = self._pair(name, public_line(key, name), ":".join(mark[i:i + 2] for i in range(0, len(mark), 2)), kind, self._tags(p, "pairs"))
        return {"KeyPairId": known["KeyPairId"], **({"Tags": known["Tags"]} if known["Tags"] else {}), "KeyName": name,
                "KeyFingerprint": known["KeyFingerprint"], "KeyMaterial": private_file(key, name).rstrip("\n")}

    def ImportKeyPair(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        from hashlib import md5
        material = p.get("PublicKeyMaterial", "")
        try:
            text = b64decode(material, validate=True).decode().strip()
            kind, blob = text.split()[:2]
            raw = b64decode(blob, validate=True)
        except ValueError:
            kind, text, raw = "", "", b""
        if kind not in ("ssh-rsa", "ssh-ed25519"):
            raise CloudError("Key is not in valid OpenSSH public key format", name="InvalidKey.Format")
        mark = md5(raw).hexdigest()
        known = self._pair(p["KeyName"], text, ":".join(mark[i:i + 2] for i in range(0, 32, 2)), "rsa" if kind == "ssh-rsa" else "ed25519", self._tags(p, "pairs"))
        return {"KeyFingerprint": known["KeyFingerprint"], "KeyName": known["KeyName"], "KeyPairId": known["KeyPairId"]}

    def DescribeKeyPairs(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        for name in p.get("KeyNames") or []:
            self._named_pair(name)
        return {"KeyPairs": [k for k in self._list("pairs", p, "KeyPairIds") if not p.get("KeyNames") or k["KeyName"] in p["KeyNames"]]}

    def _named_pair(self, name: str) -> "dict[str, Any]":
        found = next((k for k in self.store["pairs"].values() if k["KeyName"] == name), None)
        if not found:
            raise CloudError(f"The key pair '{name}' does not exist", name="InvalidKeyPair.NotFound")
        return found  # type: ignore[no-any-return]

    def DeleteKeyPair(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        found = next((k for k in self.store["pairs"].values() if k["KeyName"] == p.get("KeyName") or k["KeyPairId"] == p.get("KeyPairId")), None)
        if found:
            del self.store["pairs"][found["KeyPairId"]]
        return {"Return": True, **({"KeyPairId": found["KeyPairId"]} if found else {})}

    # --- images ------------------------------------------------------------------------------------------------------------------
    def DescribeImages(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        names = {"self": self.cloud.account, "amazon": "amazon", "spectre": "amazon"}
        owners = [names.get(o, o) for o in p.get("Owners") or []]
        return {"Images": [i for i in self._list("images", p, "ImageIds") if not owners or i["OwnerId"] in owners or i.get("ImageOwnerAlias") in owners]}

    def CreateImage(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        from .vms import frozen
        machine = self._machine(p["InstanceId"])
        if machine.state not in ("running", "stopped") or not machine.computer:
            raise CloudError(f"Instance '{machine.id}' is not in a state from which an image can be made.", name="IncorrectState")
        if any(i["Name"] == p["Name"] and i["OwnerId"] == self.cloud.account for i in self.store["images"].values()):
            other = next(i["ImageId"] for i in self.store["images"].values() if i["Name"] == p["Name"])
            raise CloudError(f"AMI name {p['Name']} is already in use by AMI {other}", name="InvalidAMIName.Duplicate")
        name = self.new_id("images")
        self.store["images"][name] = image_facts(name, self.cloud.account, p["Name"], p.get("Description", ""), self.cloud.stamp(), self._tags(p, "images"),
                                                 _state=frozen(machine.computer), _size=machine.facts["_size"], State="pending")
        if not p.get("NoReboot") and machine.state == "running" and machine.computer.powered:
            machine.computer.restart()
        self.cloud.clock.after(60.0, self._image_ready, name)
        return {"ImageId": name}

    def _image_ready(self, name: str) -> None:
        if name in self.store["images"]:
            self.store["images"][name]["State"] = "available"

    def DeregisterImage(self, p: "dict[str, Any]", user: str = "") -> None:
        if self.find("images", p["ImageId"])["OwnerId"] != self.cloud.account:
            raise CloudError(f"You do not have permission to access the image id {p['ImageId']}", name="AuthFailure")
        del self.store["images"][p["ImageId"]]

    # --- machines ------------------------------------------------------------------------------------------------------------------
    def _machine(self, name: str) -> CloudMachine:
        self.find("instances", name)
        return self.cloud.machines[name]

    def _free_ip(self, subnet: "dict[str, Any]", wanted: "str | None" = None) -> IPv4Address:
        net, used = IPv4Network(subnet["CidrBlock"]), self._used(subnet["SubnetId"])
        kept = {net.network_address + n for n in range(4)} | {net.broadcast_address}
        if wanted:
            try:
                ip = IPv4Address(wanted)
            except ValueError:
                raise CloudError(f"Invalid IPv4 address: {wanted}", name="InvalidParameterValue") from None
            if ip not in net or ip in kept:
                raise CloudError("Address does not fall within the subnet's address range" if ip not in net else f"Address {ip} is in subnet's reserved address range",
                                 name="InvalidParameterValue")
            if ip in used:
                raise CloudError(f"Address {ip} is in use.", name="InvalidIPAddress.InUse")
            return ip
        free = net.num_addresses - 5 - len(used)
        if free < 1:
            raise CloudError(f"The specified subnet does not have enough free addresses to satisfy the request.", name="InsufficientFreeAddressesInSubnet")
        start = int.from_bytes(self.cloud.noise("ip")[:4], "big")
        for n in range(net.num_addresses):
            ip = net.network_address + (start + n) % net.num_addresses
            if ip not in used and ip not in kept:
                return ip
        raise AssertionError

    def RunInstances(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        if not p.get("ImageId"):
            raise CloudError("The request must contain the parameter ImageId", name="MissingParameter")
        image = self.find("images", p["ImageId"])
        if image["State"] != "available":
            raise CloudError(f"The image id '[{p['ImageId']}]' is not available", name="InvalidAMIID.Unavailable")
        kind = p.get("InstanceType") or "m1.small"
        if kind == "m1.small":
            kind = "t2.small"
        if kind not in TYPES:
            raise CloudError(f"Invalid value '{kind}' for InstanceType.", name="InvalidParameterValue")
        least, most = int(p.get("MinCount") or 1), int(p.get("MaxCount") or 1)
        if not 1 <= least <= most:
            raise CloudError(f"Value ({least}) for parameter minCount is invalid. It must be from 1 to maxCount.", name="InvalidParameterValue")
        running = sum(m.state in ("pending", "running") for m in self.cloud.machines.values())
        if running + least > self.cloud.limit:
            raise CloudError(f"You have requested more vCPU capacity than your current vCPU limit of {self.cloud.limit} allows for the instance bucket that "
                             "the specified instance type belongs to.", name="VcpuLimitExceeded")
        most = min(most, self.cloud.limit - running)
        pair = self._named_pair(p["KeyName"]) if p.get("KeyName") else None
        cards = p.get("NetworkInterfaces") or []
        card = cards[0] if cards else {}
        if cards and (p.get("SubnetId") or p.get("SecurityGroupIds")):
            raise CloudError("Network interfaces and an instance-level subnet ID or security groups may not be specified on the same request",
                             name="InvalidParameterCombination")
        wanted = card.get("SubnetId") or p.get("SubnetId")
        if wanted:
            subnet = self.find("subnets", wanted)
        else:
            vpc = self._default_vpc()["VpcId"]
            zone = (p.get("Placement") or {}).get("AvailabilityZone")
            subnet = next((s for s in self.store["subnets"].values() if s["VpcId"] == vpc and zone in (None, s["AvailabilityZone"])), None)
            if not subnet:
                raise CloudError(f"No default subnet for availability zone: '{zone}'.", name="MissingInput")
        groups = [self.find("groups", g) for g in card.get("Groups") or p.get("SecurityGroupIds") or []]
        for name in p.get("SecurityGroups") or []:
            groups.append(next((g for g in self.store["groups"].values() if g["GroupName"] == name and g["VpcId"] == subnet["VpcId"]), None)
                          or self._group({"GroupName": name}))
        groups = groups or [g for g in self.store["groups"].values() if g["VpcId"] == subnet["VpcId"] and g["GroupName"] == "default"]
        if any(g["VpcId"] != subnet["VpcId"] for g in groups):
            raise CloudError(f"Security group {groups[0]['GroupId']} and subnet {subnet['SubnetId']} belong to different networks.", name="InvalidParameter")
        data = p.get("UserData", "")
        try:
            data = b64decode(data, validate=True).decode("utf-8", "replace") if data else ""
        except ValueError:
            raise CloudError("Invalid BASE64 encoding of user data", name="InvalidUserData.Malformed") from None
        size = image["_size"]
        for entry in p.get("BlockDeviceMappings") or []:
            size = int((entry.get("Ebs") or {}).get("VolumeSize") or size)
            if size < image["_size"]:
                raise CloudError(f"Volume of size {size}GB is smaller than snapshot '{image['BlockDeviceMappings'][0]['Ebs']['SnapshotId']}', expect size >= "
                                 f"{image['_size']}GB", name="InvalidBlockDeviceMapping")
        public = card.get("AssociatePublicIpAddress", p.get("AssociatePublicIpAddress"))
        reservation = "r-0" + self.cloud.noise("r").hex()[:16]
        made = []
        for number in range(most):
            ip = self._free_ip(subnet, card.get("PrivateIpAddress") or p.get("PrivateIpAddress"))
            made.append(self._launch(p, image, kind, subnet, groups, pair, ip, data, size, subnet["MapPublicIpOnLaunch"] if public is None else public, reservation, number))
        return {"ReservationId": reservation, "OwnerId": self.cloud.account, "Groups": [], "Instances": [m.facts for m in made]}

    def _launch(self, p: "dict[str, Any]", image: "dict[str, Any]", kind: str, subnet: "dict[str, Any]", groups: "list[Any]", pair: "dict[str, Any] | None",
                ip: IPv4Address, data: str, size: int, public: bool, reservation: str, number: int) -> CloudMachine:
        cloud = self.cloud
        name, now = self.new_id("instances"), cloud.stamp()
        mac = Mac(0x0A << 40 | 1 << 39 | int.from_bytes(cloud.noise("mac")[:4], "big"))
        dns = f"ip-{str(ip).replace('.', '-')}.{cloud._inner_domain}"
        shown = [{"GroupId": g["GroupId"], "GroupName": g["GroupName"]} for g in groups]
        volume, tags = self.new_id("volumes"), self._tags(p, "instances")
        attachment = "eni-attach-0" + cloud.noise("attach").hex()[:16]
        facts: "dict[str, Any]" = {
            "Architecture": "x86_64",
            "BlockDeviceMappings": [{"DeviceName": "/dev/sda1", "Ebs": {"AttachTime": now, "DeleteOnTermination": True, "Status": "attached", "VolumeId": volume}}],
            "ClientToken": cloud.uuid("token"), "EbsOptimized": False, "EnaSupport": True, "Hypervisor": "xen",
            "NetworkInterfaces": [{
                "Attachment": {"AttachTime": now, "AttachmentId": attachment, "DeleteOnTermination": True, "DeviceIndex": 0, "Status": "attached", "NetworkCardIndex": 0},
                "Description": "", "Groups": shown, "Ipv6Addresses": [], "MacAddress": str(mac), "NetworkInterfaceId": "eni-0" + cloud.noise("eni").hex()[:16],
                "OwnerId": cloud.account, "PrivateDnsName": dns, "PrivateIpAddress": str(ip),
                "PrivateIpAddresses": [{"Primary": True, "PrivateDnsName": dns, "PrivateIpAddress": str(ip)}],
                "SourceDestCheck": True, "Status": "in-use", "SubnetId": subnet["SubnetId"], "VpcId": subnet["VpcId"], "InterfaceType": "interface"}],
            "RootDeviceName": "/dev/sda1", "RootDeviceType": "ebs", "SecurityGroups": shown, "SourceDestCheck": True, "Tags": tags, "VirtualizationType": "hvm",
            "CpuOptions": {"CoreCount": max(1, TYPES[kind][0] // 2), "ThreadsPerCore": min(2, TYPES[kind][0])},
            "MetadataOptions": {"State": "applied", "HttpTokens": (p.get("MetadataOptions") or {}).get("HttpTokens", "optional"), "HttpPutResponseHopLimit": 1,
                                "HttpEndpoint": "enabled", "HttpProtocolIpv6": "disabled", "InstanceMetadataTags": "disabled"},
            "InstanceId": name, "ImageId": image["ImageId"], "State": {"Code": 0, "Name": "pending"}, "PrivateDnsName": dns, "PublicDnsName": "",
            "StateTransitionReason": "", **({"KeyName": pair["KeyName"]} if pair else {}), "AmiLaunchIndex": number, "ProductCodes": [], "InstanceType": kind,
            "LaunchTime": now, "Placement": {"GroupName": "", "Tenancy": "default", "AvailabilityZone": subnet["AvailabilityZone"]},
            "Monitoring": {"State": "disabled"}, "SubnetId": subnet["SubnetId"], "VpcId": subnet["VpcId"], "PrivateIpAddress": str(ip),
            "_reservation": reservation, "_auto": bool(public), "_user_data": data, "_size": size, "_ending": p.get("InstanceInitiatedShutdownBehavior") or "stop",
            "_first": {"source": "DataSourceEc2Local", "user_data": data, "hostname": dns.partition(".")[0], "user": cloud.user, "keys": [pair["_public"]] if pair else []}}
        self.store["instances"][name] = facts
        self.store["volumes"][volume] = {
            "Iops": max(3000, 0), "Tags": self._tags(p, "volumes"), "VolumeType": "gp3", "MultiAttachEnabled": False, "Throughput": 125, "VolumeId": volume, "Size": size,
            "SnapshotId": image["BlockDeviceMappings"][0]["Ebs"]["SnapshotId"], "AvailabilityZone": subnet["AvailabilityZone"], "State": "in-use", "CreateTime": now,
            "Attachments": [{"DeleteOnTermination": True, "VolumeId": volume, "InstanceId": name, "Device": "/dev/sda1", "State": "attached", "AttachTime": now}],
            "Encrypted": False}
        machine = cloud.machines[name] = CloudMachine(cloud, facts, CloudCard(name, subnet["SubnetId"], ip, mac, [g["GroupId"] for g in groups]))
        machine.computer = self._computer(machine, image, next((t["Value"] for t in tags if t["Key"] == "Name"), name))
        cloud.emit("cloud.machine", machine=name, state="pending")
        machine.begin()
        return machine

    def _computer(self, machine: CloudMachine, image: "dict[str, Any]", wanted: str) -> "PC":
        from .devices import PC
        from .lab import _device_from_dict
        net = self.cloud.network
        name = re.sub(r"[^A-Za-z0-9_-]", "-", wanted)[:50]
        name = name if re.match("[A-Za-z]", name) else f"vm-{name}"
        name = next(n for n in (name, *(f"{name}-{x}" for x in range(2, 10000))) if n not in net)  # type: ignore[operator]
        if image.get("_state"):
            state = {**json.loads(json.dumps(image["_state"])), "ports": ["eth0"], "interfaces": {"eth0": {"address": "dhcp", "up": True}}}
            computer: Any = _device_from_dict({**state, "name": name, "kind": "pc", "powered": False})
            computer.logins.key = None
        else:
            computer = PC(name, ipv6=False)
            computer.set_ip("eth0", "dhcp")
        computer.switched_on = computer.powered = False
        computer.guest = machine
        made = net.add(computer)  # type: ignore[union-attr]
        fit(made, machine.facts)
        return made  # type: ignore[no-any-return]

    def forget(self, machine: CloudMachine) -> None:
        """Its disk and its addresses are free again."""
        facts = machine.facts
        for name in [n for n, v in self.store["volumes"].items() if v["Attachments"] and v["Attachments"][0]["InstanceId"] == machine.id]:
            del self.store["volumes"][name]
        for address in self.store["addresses"].values():
            if address.get("InstanceId") == machine.id:
                self._free_address(address)
        facts.update(BlockDeviceMappings=[], NetworkInterfaces=[], SecurityGroups=[], PrivateDnsName="", PublicDnsName="")
        machine.card.public = None
        for name in ("SubnetId", "VpcId", "PrivateIpAddress", "PublicIpAddress", "_first"):
            facts.pop(name, None)

    def DescribeInstances(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        out: "dict[str, dict[str, Any]]" = {}
        for facts in self._list("instances", p, "InstanceIds"):
            row = out.setdefault(facts["_reservation"], {"ReservationId": facts["_reservation"], "OwnerId": self.cloud.account, "Groups": [], "Instances": []})
            row["Instances"].append(facts)
        return {"Reservations": list(out.values())}

    def DescribeInstanceStatus(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        out = []
        for facts in self._list("instances", p, "InstanceIds"):
            machine = self.cloud.machines[facts["InstanceId"]]
            if machine.state != "running" and not p.get("IncludeAllInstances"):
                continue
            up = self.cloud.clock.now - facts.get("_up", 0.0)
            word = "not-applicable" if machine.state != "running" else "initializing" if up < 60 else \
                "ok" if machine.computer and machine.computer.powered else "impaired"
            check = {"Details": [{"Name": "reachability", "Status": {"ok": "passed", "impaired": "failed"}.get(word, word)}], "Status": word} \
                if machine.state == "running" else {"Status": word}
            system = {"Details": [{"Name": "reachability", "Status": "passed" if up >= 60 else "initializing"}], "Status": "ok" if up >= 60 else "initializing"} \
                if machine.state == "running" else {"Status": word}
            out.append({"AvailabilityZone": facts["Placement"]["AvailabilityZone"], "InstanceId": machine.id, "InstanceState": facts["State"],
                        "InstanceStatus": check, "SystemStatus": system})
        return {"InstanceStatuses": out}

    def StartInstances(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        machines = [self._machine(n) for n in p["InstanceIds"]]
        for m in machines:
            if m.state not in ("stopped", "running", "pending"):
                raise CloudError(f"The instance '{m.id}' is not in a state from which it can be started.", name="IncorrectInstanceState")
        out = []
        for m in machines:
            out.append(m.become("pending" if m.state == "stopped" else m.state))
            if out[-1]["PreviousState"]["Name"] == "stopped":
                m.begin()
        return {"StartingInstances": out}

    def StopInstances(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        machines = [self._machine(n) for n in p["InstanceIds"]]
        for m in machines:
            if m.state not in ("running", "stopping", "stopped"):
                raise CloudError(f"The instance '{m.id}' is not in a state from which it can be stopped.", name="IncorrectInstanceState")
        out = []
        for m in machines:
            out.append(m.become("stopping" if m.state == "running" else m.state))
            if out[-1]["PreviousState"]["Name"] == "running":
                m.end()
        return {"StoppingInstances": out}

    def RebootInstances(self, p: "dict[str, Any]", user: str = "") -> None:
        machines = [self._machine(n) for n in p["InstanceIds"]]
        for m in machines:
            if m.state != "running":
                raise CloudError(f"The instance '{m.id}' is not in the 'running' state.", name="IncorrectState")
        for m in machines:
            if m.computer and m.computer.powered:
                m.computer.restart()

    def TerminateInstances(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        machines = [self._machine(n) for n in p["InstanceIds"]]
        for m in machines:
            if m.facts.get("_kept"):
                raise CloudError(f"The instance '{m.id}' may not be terminated. Modify its 'disableApiTermination' instance attribute and try again.",
                                 name="OperationNotPermitted")
        out = []
        for m in machines:
            before = m.state
            out.append(m.become(before if before in ("terminated", "shutting-down") else "terminated" if before == "stopped" else "shutting-down"))
            if before == "stopped":
                m.gone()
            elif before not in ("terminated", "shutting-down"):
                m.end("terminated")
        return {"TerminatingInstances": out}

    def ModifyInstanceAttribute(self, p: "dict[str, Any]", user: str = "") -> None:
        machine = self._machine(p["InstanceId"])

        def value(name: str) -> Any:
            return p[name].get("Value") if isinstance(p.get(name), dict) else p.get(name)
        if p.get("Groups"):
            groups = [self.find("groups", g) for g in p["Groups"]]
            shown = [{"GroupId": g["GroupId"], "GroupName": g["GroupName"]} for g in groups]
            machine.card.groups = [g["GroupId"] for g in groups]
            machine.facts["SecurityGroups"] = machine.facts["NetworkInterfaces"][0]["Groups"] = shown
        if value("InstanceType"):
            if machine.state != "stopped":
                raise CloudError(f"The instance '{machine.id}' is not in the 'stopped' state.", name="IncorrectInstanceState")
            if value("InstanceType") not in TYPES:
                raise CloudError(f"Invalid value '{value('InstanceType')}' for InstanceType.", name="InvalidInstanceAttributeValue")
            machine.facts["InstanceType"] = value("InstanceType")
            fit(machine.computer, machine.facts)
        if value("SourceDestCheck") is not None:
            machine.card.checked = machine.facts["SourceDestCheck"] = machine.facts["NetworkInterfaces"][0]["SourceDestCheck"] = bool(value("SourceDestCheck"))
        if value("DisableApiTermination") is not None:
            machine.facts["_kept"] = bool(value("DisableApiTermination"))
        if value("InstanceInitiatedShutdownBehavior"):
            machine.facts["_ending"] = value("InstanceInitiatedShutdownBehavior")

    def GetConsoleOutput(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        machine = self._machine(p["InstanceId"])
        computer = machine.computer
        text = ""
        if computer and computer.powered:
            terminal: Any = computer.terminal()
            terminal.become("root")
            text = terminal.execute("dmesg") + "\n"
            terminal.close()
        if computer and (log := computer.files.own.data.get("/var/log/cloud-init-output.log")):
            text += log.decode("utf-8", "replace")
        if computer and computer.powered:
            text += f"\n{computer.hostname} login: "
        return {"InstanceId": machine.id, **({"Output": b64encode(text.encode()).decode()} if text else {}), "Timestamp": self.cloud.stamp()}

    def DescribeInstanceTypes(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        for name in p.get("InstanceTypes") or []:
            if name not in TYPES:
                raise CloudError(f"The following supplied instance types do not exist: [{name}]", name="InvalidInstanceType")
        rows = []
        for name, (cpus, memory) in TYPES.items():
            threads = 1 if cpus == 1 else 2
            rows.append({"InstanceType": name, "CurrentGeneration": not name.startswith("t2"), "FreeTierEligible": name in ("t2.micro", "t3.micro"),
                         "SupportedRootDeviceTypes": ["ebs"], "SupportedVirtualizationTypes": ["hvm"], "BareMetal": False,
                         "ProcessorInfo": {"SupportedArchitectures": ["x86_64"], "SustainedClockSpeedInGhz": 3.0},
                         "VCpuInfo": {"DefaultVCpus": cpus, "DefaultCores": cpus // threads, "DefaultThreadsPerCore": threads}, "MemoryInfo": {"SizeInMiB": memory}})
        return {"InstanceTypes": [r for r in rows if (not p.get("InstanceTypes") or r["InstanceType"] in p["InstanceTypes"]) and matches(r, p.get("Filters") or [])]}

    # --- disks, names and places ------------------------------------------------------------------------------------------------------
    def DescribeVolumes(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        return {"Volumes": self._list("volumes", p, "VolumeIds")}

    def _tagged(self, name: str) -> "dict[str, Any]":
        kind = KINDS.get(name.partition("-")[0])
        if not kind:
            raise CloudError(f"The ID '{name}' is not valid", name="InvalidID")
        return self.find(kind, name)

    def CreateTags(self, p: "dict[str, Any]", user: str = "") -> None:
        for thing in [self._tagged(r) for r in p["Resources"]]:
            for tag in p["Tags"]:
                thing["Tags"] = [t for t in thing["Tags"] if t["Key"] != tag["Key"]] + [{"Key": str(tag["Key"]), "Value": str(tag.get("Value", ""))}]

    def DeleteTags(self, p: "dict[str, Any]", user: str = "") -> None:
        for thing in [self._tagged(r) for r in p["Resources"]]:
            gone = {t["Key"]: t.get("Value") for t in p.get("Tags") or thing["Tags"]}
            thing["Tags"] = [t for t in thing["Tags"] if t["Key"] not in gone or gone[t["Key"]] not in (None, t["Value"])]

    def DescribeTags(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        rows = [{"Key": t["Key"], "ResourceId": name, "ResourceType": WORDS[kind], "Value": t["Value"]}
                for kind in WORDS for name, thing in self.store[kind].items() for t in thing.get("Tags", ())]
        return {"Tags": [r for r in rows if matches(r, p.get("Filters") or [])]}

    def DescribeRegions(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        return {"Regions": [{"OptInStatus": "opt-in-not-required", "RegionName": self.cloud.region, "Endpoint": f"ec2.{self.cloud.region}.{self.cloud.domain}"}]}

    def DescribeAvailabilityZones(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        rows = [{"OptInStatus": "opt-in-not-required", "Messages": [], "RegionName": self.cloud.region, "ZoneName": zone, "ZoneId": f"use1-az{n}",
                 "GroupName": self.cloud.region, "NetworkBorderGroup": self.cloud.region, "ZoneType": "availability-zone", "State": "available"}
                for n, zone in enumerate(self.cloud.zones, 1)]
        return {"AvailabilityZones": [r for r in rows if matches(r, p.get("Filters") or [])]}


def _camel_first(name: str) -> str:
    return name[:1].upper() + name[1:]


def _ports(rule: "dict[str, Any]") -> "tuple[str, int, int]":
    return rule["IpProtocol"], rule.get("FromPort", -1), rule.get("ToPort", -1)


def image_facts(name: str, owner: str, title: str, text: str, when: str, tags: "list[Any]", **more: Any) -> "dict[str, Any]":
    size = more.get("_size", 8)
    return {"Architecture": "x86_64", "CreationDate": when.replace("+00:00", ".000Z"), "ImageId": name, "ImageLocation": f"{owner}/{title}", "ImageType": "machine",
            "Public": owner == "amazon", "OwnerId": owner, "PlatformDetails": "Linux/UNIX", "State": "available",
            "BlockDeviceMappings": [{"DeviceName": "/dev/sda1", "Ebs": {"DeleteOnTermination": True, "SnapshotId": name.replace("ami-", "snap-"), "VolumeSize": size,
                                                                        "VolumeType": "gp3", "Encrypted": False}}],
            "Description": text, "EnaSupport": True, "Hypervisor": "xen", **({"ImageOwnerAlias": "amazon"} if owner == "amazon" else {}), "Name": title,
            "RootDeviceName": "/dev/sda1", "RootDeviceType": "ebs", "Tags": tags, "VirtualizationType": "hvm", **more}


def fit(computer: "PC | None", facts: "dict[str, Any]") -> None:
    """Give the computer the processors, the memory and the disk that its type has."""
    if computer:
        hardware, (cpus, memory) = computer.system.hardware, TYPES[facts["InstanceType"]]
        hardware.cores, hardware.memory = cpus, memory // 1024 if memory % 1024 == 0 else memory / 1024  # type: ignore[assignment]
        hardware.maker, hardware.model, hardware.disk = "Spectre Cloud", facts["InstanceType"], facts["_size"]
        computer.files.own.size, computer.files.own.system = facts["_size"] * 1024 ** 3, 1_700_000_000


__all__ = ["CloudMachine", "Machines", "TYPES", "image_facts", "matches"]
