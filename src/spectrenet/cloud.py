"""A public cloud as one device of the network: machines to rent, private networks, firewalls, storage and accounts.

It is used from any computer with the ``aws`` command, and works the way Amazon's cloud does, because that is the one whose
commands most people know. It is not connected to that one. Machines are ordinary Linux computers of the lab, in networks
that only exist inside the cloud, and the internet reaches those that have a public address.
"""
from __future__ import annotations

import json
import re
import uuid
from base64 import b64decode, b64encode
from hashlib import sha256
from ipaddress import IPv4Address, IPv4Network, ip_network
from typing import TYPE_CHECKING, Any, Callable

from .appliances import Appliance
from .certificates import public_authority
from .cloud_accounts import Accounts
from .cloud_machines import CloudMachine, Machines, image_facts
from .cloud_network import CloudCard, CloudSpace
from .cloud_storage import Buckets
from .addresses import Mac
from .errors import CloudError, ConfigurationError
from .flows import Gate
from .packets import DnsRecord, IPv4
from .packets.http import HttpMessage, response
from .services import DnsServer
from .services.http import HttpService

if TYPE_CHECKING:
    from .interfaces import Interface
    from .routing import Route

DOMAIN = "cloud.spectre.test"
SERVICES = ("ec2", "s3", "iam", "sts", "cloudtrail")
KEPT = 500  # calls that the history remembers
READS = ("Describe", "Get", "List", "Head", "Lookup")


class _Edge(Gate):
    """Takes what is for the public addresses of the cloud, and nothing that only wants to pass through."""

    def __init__(self, cloud: "Cloud") -> None:
        self.cloud = cloud

    def answers_for(self, ip: IPv4Address, iface: "Interface") -> bool:
        return iface.lasting and ip in self.cloud.public_addresses

    def arriving(self, packet: IPv4, iface: "Interface") -> "IPv4 | None":
        stack = self.cloud.stack
        if iface.lasting and not stack.is_local(packet.dst) and not packet.dst.is_multicast and int(packet.dst) != 0xFFFFFFFF \
                and not iface.is_broadcast(packet.dst) and packet.dst not in self.cloud.public_addresses:
            stack.drop("nobody in the cloud has this address", packet)
            return None
        return packet


class Cloud(Appliance):
    """Give it an address that the rest of the network can reach. ``public`` is where its machines get their public addresses
    from, by default the upper half of its own network. ``access_key`` and ``secret_key`` are those of its owner.
    """

    kind = "cloud"
    platform = "SIM-CLOUD"

    def __init__(self, name: str, ip: "str | None" = "dhcp", gateway: "str | None" = None, dns: "str | list[str] | None" = None, *,
                 public: "str | None" = None, region: str = "us-east-1", domain: str = DOMAIN, user: str = "spectre", limit: int = 20) -> None:
        if not re.fullmatch(r"[a-z]{2}-[a-z]+-\d", region):
            raise ConfigurationError(f"{region!r} is not the name of a region", hint="They look like us-east-1.")
        try:
            self.public = ip_network(public) if public else None
        except ValueError:
            raise ConfigurationError(f"{public!r} is not a network", hint="Write it like 198.51.100.128/25.") from None
        self.region, self.domain, self.user, self.limit = region, domain, user, limit
        self.zones = [region + letter for letter in "abc"]
        self.store: "dict[str, dict[str, Any]]" = {kind: {} for kind in (
            "vpcs", "subnets", "gateways", "tables", "nats", "addresses", "groups", "pairs", "instances", "volumes", "images",
            "users", "people", "policies", "buckets")}
        self.trail: "list[dict[str, Any]]" = []
        self.machines: "dict[str, CloudMachine]" = {}
        self.spaces: "dict[str, CloudSpace]" = {}
        self.public_addresses: "dict[IPv4Address, CloudSpace]" = {}
        self.counter = 0
        self._waiting: "dict[str, Any] | None" = None
        self._ready = False
        super().__init__(name, ip, gateway, dns)
        self.stack.forwarding, self.stack.gate = True, _Edge(self)
        certificate = public_authority().issue(*(f"{star}{part}{domain}" for part in ("", f"{region}.", f"s3.{region}.", "s3.") for star in ("", "*.")))
        self.http_servers[80].close()
        self.http_servers = {80: HttpService(self, self._web, 80), 443: HttpService(self, self._web, 443, certificate=certificate)}
        self.names = DnsServer(self)
        self.accounts, self.ec2, self.s3 = Accounts(self), Machines(self), Buckets(self)

    @property
    def options(self) -> "dict[str, Any]":
        return {"public": str(self.public) if self.public else None, "region": self.region, "domain": self.domain, "user": self.user, "limit": self.limit}

    # --- things that look random, and are the same in every run ----------------------------------------------------------
    def noise(self, *about: object, fixed: bool = False) -> bytes:
        number = 0 if fixed else self.counter + 1
        self.counter += not fixed
        return sha256(repr((self.network.seed if self.network else 0, self.name, number, *about)).encode()).digest()

    def letters(self, what: str, about: str, size: int, fixed: bool = False) -> str:
        number = int.from_bytes(self.noise(what, about, fixed=fixed), "big")
        out = ""
        for _ in range(size):
            number, digit = divmod(number, 32)
            out += "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[digit]
        return out

    def secret(self, *about: object) -> str:
        return b64encode(self.noise(*about, fixed=True)[:30]).decode()

    def uuid(self, *about: object) -> str:
        return str(uuid.UUID(bytes=self.noise(*about)[:16], version=4))

    @property
    def account(self) -> str:
        """The number of the account."""
        return f"{int.from_bytes(self.noise('account', fixed=True)[:8], 'big') % 9 * 10 ** 11 + 10 ** 11 + int.from_bytes(self.noise('account', fixed=True)[8:16], 'big') % 10 ** 11}"

    @property
    def access_key(self) -> str:
        return "AKIA" + self.letters("key", "owner", 16, fixed=True)

    @property
    def secret_key(self) -> str:
        return self.secret("secret", "owner")

    def stamp(self) -> str:
        return f"{self.wall.date():%Y-%m-%dT%H:%M:%S+00:00}"

    @property
    def _inner_domain(self) -> str:
        """Where its machines have their names inside."""
        return "ec2.internal" if self.region == "us-east-1" else f"{self.region}.compute.internal"

    # --- asking it for something ------------------------------------------------------------------------------------------
    def call(self, service: str, action: str, *, user: str = "", source: str = "", **parameters: Any) -> "dict[str, Any]":
        """Do what ``aws`` would ask for, such as ``call("ec2", "RunInstances", ImageId="ami-...")``. Without a ``user`` the
        owner of the cloud asks. Raises CloudError with what the cloud says when it does not want to."""
        places: "dict[str, Any]" = {"ec2": self.ec2, "s3": self.s3, "iam": self.accounts, "sts": self.accounts}
        work: "Callable[..., Any] | None" = self._look_up_events if (service, action) == ("cloudtrail", "LookupEvents") else \
            getattr(places.get(service), action, None) if re.fullmatch(r"[A-Z]\w+", action) else None
        if work is None or (service == "sts") != (action == "GetCallerIdentity"):
            raise CloudError(f"The action {action} is not valid for this web service.", name="InvalidAction")
        if not self.network or not self.powered:
            raise ConfigurationError(f"{self.name} is not running in a network")
        error: "CloudError | None" = None
        try:
            if service == "s3":
                self.s3.check(user, action, parameters)
            elif service != "sts":
                self.accounts.check(user, f"{service}:{action}", self._resources(service, parameters))
            if service == "ec2" and parameters.pop("DryRun", False):
                raise CloudError("Request would have succeeded, but DryRun flag is set.", name="DryRunOperation")
            out = work(parameters, user)
        except KeyError as exc:
            error = CloudError(f"The request must contain the parameter {exc.args[0]}", name="MissingParameter")
        except (TypeError, ValueError, AttributeError):
            error = CloudError("The request is not well formed: one of the parameters has the wrong shape.", name="MalformedQueryString")
        except CloudError as exc:
            error = exc
        if service != "s3" or action not in ("HeadObject", "ListObjectsV2", "CopyObject", "DeleteObject"):
            self._remember(service, action, user, source, error)
        if error:
            raise error
        return _shown(out or {})  # type: ignore[no-any-return]

    def _resources(self, service: str, p: "dict[str, Any]") -> "list[str]":
        """What a policy can name for this call."""
        if service == "iam":
            kind, name = next(((k, p[f"{k.title()}Name"]) for k in ("group", "user") if f"{k.title()}Name" in p), ("", ""))
            return [self.accounts.arn(f"{kind}/{name}")] if kind else [p["PolicyArn"]] if "PolicyArn" in p else ["*"]
        if service == "ec2":
            for field, kind in (("InstanceIds", "instances"), ("InstanceId", "instances"), ("GroupId", "groups"), ("RouteTableId", "tables"), ("SubnetId", "subnets"),
                                ("VpcId", "vpcs")):
                if p.get(field):
                    names = p[field] if isinstance(p[field], list) else [p[field]]
                    return [self.ec2.arn(kind, n) for n in names]
        return ["*"]

    def _remember(self, service: str, action: str, user: str, source: str, error: "CloudError | None") -> None:
        name, now = user or "root", self.stamp()
        arn = self.accounts.users[user]["Arn"] if user in self.accounts.users else self.accounts.arn("root")
        key = self.access_key if not user else next((k["AccessKeyId"] for k in self.accounts.users.get(user, {}).get("_keys", ())), "")
        number = self.uuid("event")
        about = {"eventVersion": "1.11", "userIdentity": {"type": "IAMUser" if user else "Root", "arn": arn, "accountId": self.account, "accessKeyId": key,
                                                          **({"userName": user} if user else {})},
                 "eventTime": now.replace("+00:00", "Z"), "eventSource": f"{service}.{self.domain}", "eventName": action, "awsRegion": self.region,
                 "sourceIPAddress": source or "internal", **({"errorCode": error.details["name"], "errorMessage": error.message} if error else {}),
                 "eventID": number, "readOnly": action.startswith(READS)}
        self.trail.append({"EventId": number, "EventName": action, "ReadOnly": str(action.startswith(READS)).lower(), "AccessKeyId": key, "EventTime": now,
                           "EventSource": f"{service}.{self.domain}", "Username": name, "Resources": [], "CloudTrailEvent": json.dumps(about, separators=(",", ":"))})
        del self.trail[:-KEPT]
        self.emit("cloud.asked", service=service, action=action, user=name, client=source, error=error.details["name"] if error else "")

    def _look_up_events(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        """The history of calls, the newest first."""
        rows = list(reversed(self.trail))
        for one in p.get("LookupAttributes") or []:
            field = one.get("AttributeKey")
            if field not in ("EventId", "EventName", "ReadOnly", "Username", "EventSource", "AccessKeyId", "ResourceName", "ResourceType"):
                raise CloudError(f"Invalid lookup attribute: {field}", name="InvalidLookupAttributesException")
            rows = [r for r in rows if r.get(field) == one.get("AttributeValue")]
        return {"Events": rows[:int(p.get("MaxResults") or 50)]}

    # --- on the web ------------------------------------------------------------------------------------------------------------
    def _web(self, message: HttpMessage, client: Any) -> HttpMessage:
        """Requests of the command line, files of buckets, and a page about the cloud itself."""
        host = message.get("Host").partition(":")[0].lower()
        inside = host[:-len(self.domain) - 1] if host.endswith("." + self.domain) else ""
        path = message.target.partition("?")[0]
        if inside.endswith(f"s3-website-{self.region}"):
            return self.s3.website(inside.partition(f".s3-website-{self.region}")[0], path)
        scope = re.search(r"Credential=[^/]+/\d+/([\w-]+)/(\w+)/", message.get("Authorization"))
        if message.get("X-Amz-Target") and scope:
            return self._asked(message, scope[2], scope[1], str(client))
        place = re.fullmatch(rf"(?:(.+)\.)?s3(?:\.{self.region})?", inside)
        if place:
            bucket = place[1]
            if not bucket:
                bucket, _, path = path.lstrip("/").partition("/")
            if bucket:
                return self.s3.answer(message, bucket, path)
        if inside and not place or message.method == "POST":
            return response(400, _error("MissingAction", "The request is missing an action or a required parameter."), {"Content-Type": "application/json"})
        return response(200, self.page(), {"Server": "spectre-net", "Content-Type": "text/html"})

    def _asked(self, message: HttpMessage, service: str, region: str, client: str) -> HttpMessage:
        try:
            user = self.accounts.caller(message, service, message.body)
            action = message.get("X-Amz-Target").rpartition(".")[2]
            if service not in ("iam", "sts") and region != self.region:
                raise CloudError(f"Credential should be scoped to a valid region.", name="SignatureDoesNotMatch", status=403)
            try:
                parameters = json.loads(message.body or b"{}")
            except ValueError:
                raise CloudError("The body of the request is not JSON", name="MalformedQueryString") from None
            return response(200, json.dumps(self.call(service, action, user=user, source=client, **parameters)), {"Content-Type": "application/x-amz-json-1.1"})
        except CloudError as exc:
            return response(exc.details.get("status", 400), _error(exc.details["name"], exc.message), {"Content-Type": "application/x-amz-json-1.1"})

    def status(self) -> str:
        running = sum(m.state == "running" for m in self.machines.values())
        where = self["eth0"].ip
        return "\n".join([f"Region: {self.region}", f"Address: {where or 'none'}", f"Names: {self.domain}", f"Machines: {running} running, {len(self.machines)} in all",
                          f"Private networks: {len(self.store['vpcs'])}", f"Buckets: {len(self.store['buckets'])}", f"Public addresses in use: {len(self.taken_public())}"])

    def terminal(self) -> Any:
        raise ConfigurationError(f"{self.name} has no command line of its own",
                                 hint='Use the "aws" command on a computer. It is in the package awscli, and "aws configure" asks for the keys.')

    # --- public addresses and names -----------------------------------------------------------------------------------------------
    @property
    def pool(self) -> IPv4Network:
        """Where public addresses come from."""
        if self.public:
            return self.public
        own = self["eth0"].address
        if own is None or own.network.prefixlen > 29:
            raise CloudError("There are not enough public addresses. Give the cloud an address, or a network of public ones.", name="InsufficientAddressCapacity")
        return list(own.network.subnets(1))[1]

    def taken_public(self) -> "set[str]":
        return {a["PublicIp"] for a in self.store["addresses"].values()} | {str(m.card.public) for m in self.machines.values() if m.card.public}

    def free_public(self) -> IPv4Address:
        pool, taken, own = self.pool, self.taken_public(), {i.ip for i in self.interfaces.values()}
        gateway = self.gateway
        for ip in pool.hosts() if pool.prefixlen < 31 else pool:
            if str(ip) not in taken and ip not in own and ip != gateway:
                return ip
        raise CloudError("The address pool is empty.", name="InsufficientAddressCapacity")

    def public_name(self, ip: object) -> str:
        where = "compute-1" if self.region == "us-east-1" else f"{self.region}.compute"
        return f"ec2-{str(ip).replace('.', '-')}.{where}.{self.domain}"

    def _settle_address(self, machine: CloudMachine) -> None:
        """Work out which public address a machine has now, and tell everybody."""
        facts, card = machine.facts, machine.card
        kept = next((a["PublicIp"] for a in self.store["addresses"].values() if a.get("InstanceId") == machine.id), None)
        if kept:
            card.public = IPv4Address(kept)
        elif machine.state in ("pending", "running", "stopping", "shutting-down") and facts.get("_auto"):
            if card.public is None or str(card.public) in {a["PublicIp"] for a in self.store["addresses"].values()}:
                card.public = self.free_public()
        else:
            card.public = None
        for name in ("PublicIpAddress",):
            facts.pop(name, None)
        facts["PublicDnsName"] = ""
        rows = [*facts["NetworkInterfaces"], *(r for c in facts["NetworkInterfaces"] for r in c["PrivateIpAddresses"])]
        for row in rows:
            row.pop("Association", None)
        if card.public:
            facts["PublicIpAddress"], facts["PublicDnsName"] = str(card.public), self.public_name(card.public)
            for row in rows:
                row["Association"] = {"IpOwnerId": self.account if kept else "amazon", "PublicDnsName": self.public_name(card.public), "PublicIp": str(card.public)}
        self._publish()

    def _publish(self) -> None:
        """Lead every public address to the private network that has it, and give it a name."""
        from .routing import Route
        found: "dict[IPv4Address, CloudSpace]" = {}
        for space in self.spaces.values():
            found.update({c.public: space for c in space.cards if c.public})
            found.update({IPv4Address(n["NatGatewayAddresses"][0]["PublicIp"]): space for n in self.store["nats"].values()
                          if n["VpcId"] == space.vpc and n["State"] == "available"})
        self.public_addresses = found
        self.stack.learn("cloud", [Route(ip_network(f"{ip}/32"), "S", space.near, None, 1) for ip, space in found.items()])
        self._name_all()

    def _name_all(self) -> None:
        own = self["eth0"].ip
        self.names.drop_zone(self.domain)
        if not own or not self._ready:
            return
        records: "dict[str, Any]" = {"@": str(own), "ns1": str(own), **{f"{s}.{self.region}": str(own) for s in SERVICES}, "iam": str(own), "sts": str(own), "s3": str(own),
                                     f"*.s3.{self.region}": str(own), "*.s3": str(own), f"*.s3-website-{self.region}": str(own)}
        records.update({self.public_name(ip)[:-len(self.domain) - 1]: str(ip) for ip in self.public_addresses})
        self.names.add_zone(self.domain, records, ttl=60)

    def _lookup(self, name: str, kind: str, space: CloudSpace) -> "list[DnsRecord]":
        """What a machine of a private network hears when it asks for a name."""
        name = name.rstrip(".").lower()
        card = next((c for c in space.cards if name == f"ip-{str(c.ip).replace('.', '-')}.{self._inner_domain}"
                     or c.public and name == self.public_name(c.public)), None)
        if card:
            return [DnsRecord(name, "A", str(card.ip), 60)] if kind == "A" else []
        if kind == "PTR" and name.endswith(".in-addr.arpa"):
            ip = ".".join(reversed(name.split(".")[:4]))
            return [DnsRecord(name, "PTR", f"ip-{ip.replace('.', '-')}.{self._inner_domain}", 60)] if any(str(c.ip) == ip for c in space.cards) else []
        if name != self.domain and not name.endswith("." + self.domain):
            return []
        if self.domain not in self.names.zones:
            self._name_all()
        zone = self.names.zones.get(self.domain)
        rows = zone.records if zone else []
        for option in (name, *(f"*.{name.split('.', n)[n]}" for n in range(1, name.count(".") + 1))):
            fits = [DnsRecord(name, r.type, r.value, r.ttl) for r in rows if r.name == option and r.type == kind]
            if fits:
                return fits
        return []

    # --- private networks ------------------------------------------------------------------------------------------------------------
    def _table_of(self, subnet: str) -> "dict[str, Any]":
        """The route table that counts for a subnet: its own, or the main one of the network."""
        vpc = self.store["subnets"][subnet]["VpcId"]
        mine = [t for t in self.store["tables"].values() if t["VpcId"] == vpc]
        return next((t for t in mine if any(a.get("SubnetId") == subnet for a in t["Associations"])), None) or next(
            t for t in mine if any(a["Main"] for a in t["Associations"]))

    def space(self, vpc: str) -> CloudSpace:
        if vpc not in self.spaces:
            number = next(n for n in range(1, 4000) if not any(s.number == n for s in self.spaces.values()))
            self.spaces[vpc] = CloudSpace(self, vpc, number)
        return self.spaces[vpc]

    def close_space(self, vpc: str, only_empty: bool = False) -> None:
        space = self.spaces.get(vpc)
        if space and not (only_empty and space.cards):
            del self.spaces[vpc]
            space.close()
            self._publish()

    def forget(self, machine: CloudMachine) -> None:
        self.machines.pop(machine.id, None)
        self.store["instances"].pop(machine.id, None)

    # --- as a device ---------------------------------------------------------------------------------------------------------------------
    def attached(self) -> None:
        super().attached()
        if self._waiting is None and not self.store["images"]:
            name = "ami-0" + self.noise("image", fixed=True).hex()[:16]
            self.store["images"][name] = image_facts(name, "amazon", "spectre-linux-1-x86_64", "Spectre Linux 1, for cloud machines", "2026-01-01T00:00:00+00:00", [],
                                                     _size=8)
            self.ec2.CreateDefaultVpc({})
        self._ready = True
        self._name_all()

    @property
    def image(self) -> str:
        """The id of the image that comes with the cloud."""
        return next(n for n, i in self.store["images"].items() if i["OwnerId"] == "amazon")

    def machine(self, name: str) -> CloudMachine:
        """A machine by its id, the value of its Name tag, or the name of its computer in the lab."""
        for m in self.machines.values():
            if name == m.id or m.computer and m.computer.name == name or any(t["Key"] == "Name" and t["Value"] == name for t in m.facts["Tags"]) and m.state != "terminated":
                return m
        raise CloudError(f"The instance ID '{name}' does not exist", name="InvalidInstanceID.NotFound")

    def launch(self, name: str, *, kind: str = "t3.micro", subnet: "str | None" = None, groups: "list[str] | None" = None, key: "str | None" = None,
               user_data: str = "", **more: Any) -> "Any":
        """Rent a machine, wait until it runs, and return its computer."""
        out = self.call("ec2", "RunInstances", ImageId=self.image, InstanceType=kind, **({"SubnetId": subnet} if subnet else {}), **({"SecurityGroupIds": groups} if groups else {}),
                        **({"KeyName": key} if key else {}), UserData=b64encode(user_data.encode()).decode(),
                        TagSpecifications=[{"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": name}]}], **more)
        machine = self.machines[out["Instances"][0]["InstanceId"]]
        self.clock.run(60, until=lambda: machine.computer is not None and machine.computer.powered and machine.computer["eth0"].ip is not None)
        return machine.computer

    def addresses_changed(self) -> None:
        super().addresses_changed()
        if self._ready:
            self._name_all()

    def address_bound(self, iface: "Interface", lease: Any) -> None:
        super().address_bound(iface, lease)
        self._name_all()

    def leaving(self) -> None:
        for machine in list(self.machines.values()):
            machine.quiet()
            machine.unplug()
            computer, machine.computer = machine.computer, None
            if computer and self.network and computer.name in self.network:
                computer.guest = None
                self.network.remove(computer)
        for vpc in list(self.spaces):
            self.close_space(vpc)
        super().leaving()

    def power_off(self) -> None:
        was = self.powered
        super().power_off()
        if was:
            for machine in self.machines.values():
                if machine.computer and machine.computer.powered:
                    machine.computer.power_off()
                    machine.facts["_back"] = True

    def power_on(self) -> None:
        was = self.powered
        super().power_on()
        if self.powered and not was:
            for machine in self.machines.values():
                if machine.facts.pop("_back", False) and machine.computer and machine.state == "running":
                    machine.computer.power_on()

    # --- in lab files ----------------------------------------------------------------------------------------------------------------------
    def to_dict(self) -> "dict[str, Any]":
        store = {kind: {name: dict(thing) for name, thing in things.items()} for kind, things in self.store.items()}
        now = self.clock.now
        for facts in store["instances"].values():
            if "_up" in facts:
                facts["_up"] -= now
        for bucket in store["buckets"].values():
            bucket["_objects"] = {k: {**o, "_data": b64encode(o["_data"]).decode()} for k, o in bucket["_objects"].items()}
        cards = {m.id: [m.computer.name if m.computer else "", m.card.subnet, str(m.card.ip), str(m.card.mac), m.card.groups, str(m.card.public or ""), m.card.checked]
                 for m in self.machines.values()}
        return json.loads(json.dumps({"store": store, "trail": self.trail, "counter": self.counter, "cards": cards}))  # type: ignore[no-any-return]

    def load(self, data: "dict[str, Any]") -> None:
        """Keep the settings until every device of the lab is there."""
        self._waiting = data
        for kind in self.store:
            self.store[kind].clear()
            self.store[kind].update(data["store"].get(kind, {}))
        for bucket in self.store["buckets"].values():
            for o in bucket["_objects"].values():
                o["_data"] = b64decode(o["_data"])
        self.trail, self.counter = data["trail"], data["counter"]

    def go_on(self) -> None:
        data, self._waiting = self._waiting, None
        if not data:
            return
        net = self.network
        for name, (computer, subnet, ip, mac, groups, public, checked) in data["cards"].items():
            card = CloudCard(name, subnet, IPv4Address(ip), Mac(mac), groups, IPv4Address(public) if public else None, checked)
            machine = self.machines[name] = CloudMachine(self, self.store["instances"][name], card)
            if computer and net and computer in net:
                machine.computer = net[computer]  # type: ignore[assignment]
                machine.computer.guest = machine  # type: ignore[union-attr, assignment]
            state = machine.state
            if state in ("running", "stopping", "shutting-down"):
                machine.plug()
                if machine.computer and not machine.computer.powered and machine.computer.switched_on:
                    machine.later(5.0, machine.wake)
            if state == "pending":
                machine.begin()
            elif state in ("stopping", "shutting-down"):
                machine.later(3.0, machine._ended, "stopped" if state == "stopping" else "terminated")
            elif state == "terminated":
                machine.later(600.0, self.forget, machine)
        for name, nat in self.store["nats"].items():
            if nat["State"] in ("pending", "deleting"):
                self.clock.after(15.0, *((self.ec2._nat_ready, name, True) if nat["State"] == "pending" else (self.ec2._nat_gone, name)))  # type: ignore[arg-type]
        for name, image in self.store["images"].items():
            if image["State"] == "pending":
                self.clock.after(30.0, self.ec2._image_ready, name)
        self._publish()


def _shown(value: Any) -> Any:
    """A copy without the cloud's own notes."""
    if isinstance(value, dict):
        return {k: _shown(v) for k, v in value.items() if not k.startswith("_")}
    return [_shown(v) for v in value] if isinstance(value, list) else value


def _error(name: str, text: str) -> str:
    return json.dumps({"Error": {"Code": name, "Message": text}})


__all__ = ["Cloud"]
