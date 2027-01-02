"""Save a whole network to one JSON file, and load it again.

Configuration is saved: devices, addresses, cables, services and faults.
What devices learned while running (ARP, MAC tables, leases) is not, just as
real equipment forgets it when switched off.
"""
from __future__ import annotations

import json
from ipaddress import IPv4Address, IPv6Address, IPv6Network
from pathlib import Path
from typing import Any

from . import lab_duties
from .access_point import AccessPoint
from .addresses import Mac
from .appliances import Appliance, Camera, Printer
from .cloud import Cloud
from .controller import RadioPlan, WirelessController
from .devices import KINDS as MAIN_KINDS
from .devices import PC, CiscoDevice, Device, Switch
from .errors import SpectreError, ConfigurationError
from .firewall import Firewall
from .gadgets import Microwave, Smartphone
from .home import HomeRouter
from .interfaces import Interface
from .internet import Internet
from .keys import Rsa
from .link import Link
from .mobile import CellTower, MobileModem
from .modems import HeadEnd, Modem
from .monitor import Monitor
from .names import Names
from .network import Network
from .phones import Phone
from .plain import Hub, MediaConverter, PlainDevice, PowerInjector, UnmanagedSwitch
from .servers import LoadBalancer, ProxyServer
from .services import Dhcp6Pool, DhcpPool
from .services.dns import RouterNames
from .storage import Storage
from .vpn import VpnGateway
from .wlan import Profile
from .wireguard import WgPort
from .services.voice import Line, PhoneEntry

VERSION = 1
KINDS = {**MAIN_KINDS, **{c.kind: c for c in (Hub, UnmanagedSwitch, MediaConverter, Printer, Camera, Phone, Firewall,
                                           HomeRouter, PowerInjector, Smartphone, Microwave, AccessPoint,
                                           WirelessController, LoadBalancer, ProxyServer, Storage, Monitor, Modem, HeadEnd,
                                           CellTower, MobileModem, VpnGateway, Internet, Cloud)}}


def network_to_dict(net: Network) -> dict[str, Any]:
    return {
        "spectrenet": VERSION,
        "seed": net.seed,
        "event_limit": net.clock.event_limit,
        "devices": [_device_to_dict(d) for d in net.devices.values()],
        "links": [{"a": f"{c.a.device.name}:{c.a.name}", "b": f"{c.b.device.name}:{c.b.name}",
                   "plugged": c.plugged, **c.settings} for c in net.links],
        "places": {name: list(net.air.where(name)) for name in net.devices if name in net.air.spots},
        "walls": [[w.x1, w.y1, w.x2, w.y2, w.material] for w in net.air.walls],
        **({"names": net.names.to_dict()} if net.names else {}),
    }


def _device_to_dict(device: Device) -> dict[str, Any]:
    base = next((c for c in type(device).__mro__ if KINDS.get(vars(c).get("kind", "")) is c), None)
    if base is None:
        raise ConfigurationError(f"{device.name} is a {type(device).__name__}, which cannot be saved",
                                 hint="Build a type of your own on one that spectre-net has, such as PC or Switch.")
    data: dict[str, Any] = {"name": device.name, "kind": base.kind, "mac": str(device.base_mac),
                            "powered": device.switched_on, "ports": [p.name for p in device.ports]}
    if type(device) is not base:
        data["type"], data["module"] = type(device).__name__, type(device).__module__
        data["fields"] = {name: getattr(device, name) for name in device.saved_fields}
    if isinstance(device, (PlainDevice, Appliance, HomeRouter, AccessPoint, Internet)):
        data["options"] = device.options
    if isinstance(device, Switch) and device.supply:
        data["poe"] = device.supply.budget
    if isinstance(device, CiscoDevice):
        data["config"] = device.running_config
        if device.os != "ios":
            data["os"], data["style"] = device.os, device.front.saved()
        if device.startup_config is not None:
            data["startup_config"] = device.startup_config
            data["saved_at"] = device.saved_at
            if device.startup_text:
                data["startup_text"] = device.startup_text
        files = device.shelf.saved()
        if files:
            data["files"] = files
        if device.archive.names:
            data["archived"] = [device.archive.last, *device.archive.names]
        if device.logins.key:
            data["ssh_key"] = [device.logins.key.bits, device.logins.key.seed.hex()]
        if isinstance(device, WirelessController):
            data["radios"] = [[*key, plan.channel, plan.width, plan.power] for key, plan in device.plans.items()]
    elif isinstance(device, PC):
        data.update(
            hostname=device.hostname,
            os=device.os,
            interfaces={
                i.name: {
                    "address": "dhcp" if i.name in device.dhcp_clients else str(i.address) if i.address else None,
                    **({"more": [str(a) for a in i.secondary]} if i.secondary else {}),
                    **({"mac": str(i.given_mac)} if getattr(i, "given_mac", None) else {}),
                    **({"speed": i.fixed_speed} if getattr(i, "fixed_speed", None) else {}),
                    **({"login": [i.supplicant.user, i.supplicant.password]} if getattr(i, "supplicant", None) else {}),
                    "up": i.admin_up,
                    "ipv6": _ipv6(device, i),
                }
                for i in device.interfaces.values() if i.lasting and not isinstance(i, WgPort)
            },
            routes=[
                {"network": str(r.network), "via": str(r.next_hop), "distance": r.distance}
                for r in device.stack.static_routes
                if r.source == "S" and r.next_hop
            ]
            + [
                {
                    "network": str(r.network),
                    "via": str(r.next_hop) + (f"%{r.interface.name}" if r.interface else ""),
                    "distance": r.distance,
                }
                for r in device.stack.v6.static_routes
                if r.next_hop
            ],
            dns=[] if device.resolver.from_dhcp else [str(s) for s in device.resolver.servers],
            domain=device.resolver.domain,
            hosts={name: str(ip) for name, ip in device.resolver.hosts.items()},
            hosts6={name: str(ip) for name, ip in device.resolver.hosts6.items()},
        )
        if device.dhcp6_server:
            data["dhcp6_server"] = {
                "pools": [{"name": p.name, "network": str(p.network) if p.network else None, "dns": [str(s) for s in p.dns],
                           "domain": p.domain, "valid": p.valid, "preferred": p.preferred, "delegate": p.delegate,
                           "tftp": [str(s) for s in p.tftp]}
                          for p in device.dhcp6_server.pools.values()],
                "local": {name: [str(net), size] for name, (net, size) in device.local_pools6.items()}}
        if device.wifi:
            card = device.wifi
            data["wifi"] = {"wish": card.wish, "profiles": [
                [p.ssid, p.password, p.user, p.hidden, p.band, p.auto] for p in card.profiles]}
        if device.dhcp_server:
            data["dhcp_server"] = {
                "pools": [{"name": p.name, "network": str(p.network),
                           "router": str(p.router) if p.router else None,
                           "dns": [str(s) for s in p.dns], "domain": p.domain, "lease": p.lease,
                           "tftp": [str(s) for s in p.tftp]}
                          for p in device.dhcp_server.pools.values() if p.network],
                "excluded": [[str(a), str(b)] for a, b in device.dhcp_server.excluded]}
    if device.dns_server and not isinstance(device, HomeRouter) and getattr(device, "os", "") != "routeros" \
            and not isinstance(device.dns_server, RouterNames):
        data["dns_server"] = device.dns_server.to_dict()
    if device.radius_server:
        server = device.radius_server
        data["radius_server"] = {"secret": server.secret, "clients": {str(ip): s for ip, s in server.clients.items()},
                                 "users": [[name, p.password, p.vlan, p.privilege] for name, p in server.users.items()],
                                 "phones": [name for name, p in server.users.items() if p.voice]}
    if device.tacacs_server:
        tacacs = device.tacacs_server
        data["tacacs_server"] = {"secret": tacacs.secret, "enable": tacacs.enable,
                                 "users": [[name, a.password, a.privilege] for name, a in tacacs.users.items()]}
    if device.call_server and not isinstance(device, CiscoDevice):
        server = device.call_server
        data["call_server"] = {
            "address": str(server.address) if server.address else None,
            "address6": str(server.address6) if server.address6 else None,
            "lines": {str(tag): [line.number, line.name] for tag, line in server.lines.items()},
            "phones": [[str(p.mac) if p.mac else None, {str(b): t for b, t in p.lines.items()}]
                       for p in server.phones.values()]}
    if not isinstance(device, HomeRouter):
        data.update(lab_duties.web_servers(device))
    if isinstance(device, PC):
        data.update(lab_duties.to_dict(device))
    if isinstance(device, Cloud):
        data["cloud"] = device.to_dict()
    return data


def _ipv6(device: Device, iface: Interface) -> dict[str, Any]:
    v6, client = iface.v6, device.dhcp6_clients.get(iface.name)
    asked = {"dhcp": [client.address, client.prefix, client.rapid]} if client and not client.hinted else {}
    parts = {"parts": [[name, str(rest)] for name, rest in v6.from_prefix]} if v6.from_prefix else {}
    return {**asked, **parts, "auto": v6.autoconf, "enabled": v6.enabled,
            "addresses": [f"{v6.link_local}/64"] * bool(v6.link_local)
            + [str(a) for a in v6.addresses if a.origin not in ("auto", "dhcp", "prefix")]}


def network_from_dict(data: dict[str, Any]) -> Network:
    # the earliest labs lack the "spectrenet" mark, but hold the same things as version 1
    early = isinstance(data, dict) and "spectrenet" not in data and {"seed", "devices", "links"} <= data.keys()
    if not isinstance(data, dict) or not early and data.get("spectrenet") != VERSION:
        raise ConfigurationError("This is not a spectre-net lab, or it is from another version")
    try:
        net = Network(data.get("seed", 0), data.get("event_limit", 200_000),
                      names=Names(**data.get("names", {})))
        for entry in data["devices"]:
            net.add(_device_from_dict(entry), mac=entry["mac"])
        for name, (x, y) in data.get("places", {}).items():
            net.place(name, x, y)
        for wall in data.get("walls", []):
            net.wall(*wall)
        for entry in data["links"]:
            link = net.connect(entry["a"], entry["b"], **{k: entry[k] for k in Link.SETTINGS if k in entry})
            if not entry.get("plugged", True):
                link.unplug()
        for entry in data["devices"]:
            if not entry.get("powered", True):
                net[entry["name"]].power_off()
        for device in list(net.devices.values()):
            if isinstance(device, PC) and device._vms:
                device._vms.go_on()
            if isinstance(device, Cloud):
                device.go_on()
        return net
    except SpectreError:
        raise
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        raise ConfigurationError(f"The lab file is damaged: {type(exc).__name__} {exc}") from exc


def _device_from_dict(data: dict[str, Any]) -> Device:
    kind = KINDS.get(data["kind"])
    if kind is None:
        raise ConfigurationError(f"Unknown kind of device: {data['kind']!r}")
    if "type" in data:
        own = Device.own_types.get(f"{data.get('module')}.{data['type']}") or next(  # its file may have moved since
            (c for c in reversed(Device.own_types.values()) if c.__name__ == data["type"]), None)
        if own is None or not issubclass(own, kind):
            raise ConfigurationError(f"{data['name']} is a {data['type']}, a type of device that is not known here",
                                     hint=f"Import the module that defines class {data['type']} before you load the lab.")
        kind = own
    device = _build(kind, data)
    for name, value in data.get("fields", {}).items():
        setattr(device, name, value)
    return device


def _build(kind: "type[Device]", data: dict[str, Any]) -> Device:
    device: Device
    if issubclass(kind, (Modem, HeadEnd, CellTower, MobileModem)):
        return kind(data["name"], **data["options"])
    if issubclass(kind, PlainDevice):
        return kind(data["name"], data["ports"], **data["options"])
    if issubclass(kind, HomeRouter):
        return kind(data["name"], ports=[p for p in data["ports"] if p != "wan"], **data["options"])
    if issubclass(kind, PC):
        if issubclass(kind, Appliance):
            device = kind(data["name"], None, **data["options"])
        elif issubclass(kind, Smartphone):
            device = kind(data["name"])
        else:
            device = kind(data["name"], os=data["os"], **({"vpn": None} if issubclass(kind, VpnGateway) else {}))
            device.interfaces.clear()
            device.dhcp_clients.clear()
            for name in data["ports"]:
                device.add_port(name)
            if "wifi" in data:
                device.add_wifi(next(n for n in data["interfaces"] if n not in data["ports"]))
        if "wifi" in data:
            card = device.wifi
            card.profiles = [Profile(*p) for p in data["wifi"]["profiles"]]
            card.wish = data["wifi"]["wish"]
        device.hostname = data["hostname"]
        for name, settings in data["interfaces"].items():
            device.interface(name).admin_up = settings["up"]
            device.set_ip(name, settings["address"])
            for address in settings.get("more", []):
                device.add_ip(name, address)
            if "mac" in settings:
                device.interface(name).given_mac = Mac(settings["mac"])
            if "speed" in settings:
                device.interface(name).fixed_speed = settings["speed"]
            if "login" in settings:
                device.sign_in(*settings["login"], interface=name)
            if "ipv6" in settings:  # labs from before 0.6.0 lack it, and get what a new PC has
                iface, saved = device.interface(name), settings["ipv6"]
                iface.v6.autoconf, iface.v6.enabled = saved["auto"], saved["enabled"]
                for address in saved["addresses"]:
                    device.add_ip6(name, address)
                for part in saved.get("parts", []):
                    device.use_prefix(name, *part)
                if "dhcp" in saved:
                    device.ask_dhcp6(name, *saved["dhcp"])
        for route in data["routes"]:
            device.add_route(route["network"], route["via"], route["distance"])
        device.set_dns(*data["dns"])
        device.resolver.domain = data["domain"]
        for name, ip in data["hosts"].items():
            device.resolver.add_host(name, ip)
        for name, ip in data.get("hosts6", {}).items():
            device.resolver.add_host(name, ip)
        if "dhcp_server" in data:
            server = device.serve_dhcp(exclude=data["dhcp_server"]["excluded"])
            for pool in data["dhcp_server"]["pools"]:
                server.add_pool(DhcpPool.make(**pool))
        if "dhcp6_server" in data:
            server6 = device.serve_dhcp6()
            for pool in data["dhcp6_server"]["pools"]:
                server6.pools[pool["name"]] = Dhcp6Pool(**{
                    **pool, "network": IPv6Network(pool["network"]) if pool["network"] else None,
                    "dns": tuple(map(IPv6Address, pool["dns"])),
                    "tftp": tuple(map(IPv6Address, pool.get("tftp", [])))})
            device.local_pools6 = {n: (IPv6Network(net), size) for n, (net, size) in data["dhcp6_server"]["local"].items()}
    else:
        extra = {"poe": data["poe"]} if data.get("poe") else data.get("options", {})
        if "os" in data:
            extra = {**extra, "os": data["os"]}
        device = kind(data["name"], data["ports"], **extra)
        device.configure(data["config"], saved=True)
        if "os" in data:
            device.front.load(data["style"])
        device.startup_config, device.startup_text = data.get("startup_config"), data.get("startup_text", "")
        device.saved_at = data.get("saved_at", 0.0)
        device.shelf.load(data.get("files", {}))
        device.archive.last, *device.archive.names = data.get("archived", [0])
        if "ssh_key" in data:
            device.logins.key = Rsa(int(data["ssh_key"][0]), bytes.fromhex(data["ssh_key"][1]))
        for name, band, *plan in data.get("radios", []):
            device.plans[name, band] = RadioPlan(*plan)
    if "dns_server" in data:
        device.serve_dns(forwarder=data["dns_server"]["forwarder"]).load(data["dns_server"])
    if "radius_server" in data:
        saved = data["radius_server"]
        server = device.serve_radius(secret=saved["secret"])
        server.clients = {IPv4Address(ip): secret for ip, secret in saved["clients"].items()}
        for name, *settings in saved["users"]:
            server.add(name, *settings)
        for name in saved.get("phones", []):
            server.users[name].voice = True
    if "tacacs_server" in data:
        saved = data["tacacs_server"]
        tacacs = device.serve_tacacs(saved["secret"], saved["enable"])
        for name, *settings in saved["users"]:
            tacacs.add(name, *settings)
    if "call_server" in data:
        saved, voice = data["call_server"], device.serve_voice()
        voice.set_address(saved["address"])
        voice.set_address6(IPv6Address(saved["address6"]) if saved.get("address6") else None)
        voice.lines = {int(tag): Line(*line) for tag, line in saved["lines"].items()}
        voice.phones = {n: PhoneEntry(Mac(mac) if mac else None, {int(b): t for b, t in lines.items()})
                        for n, (mac, lines) in enumerate(saved["phones"], 1)}
    lab_duties.load_web_servers(device, data)
    if isinstance(device, PC):
        lab_duties.from_dict(device, data)
    if "cloud" in data:
        device.load(data["cloud"])
    return device


def reborn(device: CiscoDevice) -> None:
    """Make a device what it was when it was new, but with the ports it has."""
    blank(device, device)


def blank(device: CiscoDevice, like: CiscoDevice) -> None:
    extra: "dict[str, Any]" = {"poe": like.supply.budget} if isinstance(like, Switch) and like.supply else {}
    if like.os != "ios":
        extra["os"] = like.os
    type(like).__init__(device, like.name, [p.name for p in like.ports], **extra)


def save(net: Network, path: "str | Path") -> Path:
    path = Path(path)
    try:
        text = json.dumps(network_to_dict(net), indent=2)
    except (TypeError, ValueError) as exc:
        raise ConfigurationError(f"The lab cannot be written down: {exc}",
                                 hint="Everything in saved_fields must be text, numbers, lists or dictionaries.") from exc
    path.write_text(text + "\n", encoding="utf-8")
    return path


def load(path: "str | Path") -> Network:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ConfigurationError(f"Cannot read the lab file {path}: {exc}") from exc
    return network_from_dict(data)
