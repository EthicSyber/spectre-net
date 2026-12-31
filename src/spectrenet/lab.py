"""Save a whole network to one JSON file, and load it again.

Configuration is saved: devices, addresses, cables, services and faults.
What devices learned while running (ARP, MAC tables, leases) is not, just as
real equipment forgets it when switched off.
"""
from __future__ import annotations

import json
from ipaddress import IPv4Address
from pathlib import Path
from typing import Any

from .addresses import Mac
from .appliances import Appliance, Camera, Printer
from .devices import KINDS as MAIN_KINDS
from .devices import PC, CiscoDevice, Device, Switch
from .errors import SpectreError, ConfigurationError
from .firewall import Firewall
from .home import HomeRouter
from .interfaces import Interface
from .link import Link
from .network import Network
from .phones import Phone
from .plain import Hub, MediaConverter, PlainDevice, PowerInjector, UnmanagedSwitch
from .services import DhcpPool
from .services.voice import Line, PhoneEntry

VERSION = 1
KINDS = {**MAIN_KINDS, **{c.kind: c for c in (Hub, UnmanagedSwitch, MediaConverter, Printer, Camera, Phone, Firewall,
                                           HomeRouter, PowerInjector)}}


def network_to_dict(net: Network) -> dict[str, Any]:
    return {
        "spectrenet": VERSION,
        "seed": net.seed,
        "event_limit": net.clock.event_limit,
        "devices": [_device_to_dict(d) for d in net.devices.values()],
        "links": [{"a": f"{c.a.device.name}:{c.a.name}", "b": f"{c.b.device.name}:{c.b.name}",
                   "plugged": c.plugged, **c.settings} for c in net.links],
    }


def _device_to_dict(device: Device) -> dict[str, Any]:
    data: dict[str, Any] = {"name": device.name, "kind": device.kind, "mac": str(device.base_mac),
                            "powered": device.switched_on, "ports": [p.name for p in device.ports]}
    if isinstance(device, (PlainDevice, Appliance, HomeRouter)):
        data["options"] = device.options
    if isinstance(device, Switch) and device.supply:
        data["poe"] = device.supply.budget
    if isinstance(device, CiscoDevice):
        data["config"] = device.running_config
        if device.startup_config is not None:
            data["startup_config"] = device.startup_config
    elif isinstance(device, PC):
        data.update(
            hostname=device.hostname,
            os=device.os,
            interfaces={
                i.name: {
                    "address": "dhcp" if i.name in device.dhcp_clients else str(i.address) if i.address else None,
                    "up": i.admin_up,
                    "ipv6": _ipv6(i),
                }
                for i in device.interfaces.values()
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
        if device.dhcp_server:
            data["dhcp_server"] = {
                "pools": [{"name": p.name, "network": str(p.network),
                           "router": str(p.router) if p.router else None,
                           "dns": [str(s) for s in p.dns], "domain": p.domain, "lease": p.lease,
                           "tftp": [str(s) for s in p.tftp]}
                          for p in device.dhcp_server.pools.values() if p.network],
                "excluded": [[str(a), str(b)] for a, b in device.dhcp_server.excluded]}
    if device.dns_server and not isinstance(device, HomeRouter):
        data["dns_server"] = {
            "forwarder": str(device.dns_server.forwarder) if device.dns_server.forwarder else None,
            "records": [[r.name, r.type, r.value, r.ttl] for r in device.dns_server.records]}
    if device.call_server and not isinstance(device, CiscoDevice):
        server = device.call_server
        data["call_server"] = {
            "address": str(server.address) if server.address else None,
            "lines": {str(tag): [line.number, line.name] for tag, line in server.lines.items()},
            "phones": [[str(p.mac) if p.mac else None, {str(b): t for b, t in p.lines.items()}]
                       for p in server.phones.values()]}
    if device.http_servers and not isinstance(device, (Appliance, HomeRouter)):
        data["http_servers"] = {str(port): s.pages for port, s in device.http_servers.items()}
    return data


def _ipv6(iface: Interface) -> dict[str, Any]:
    v6 = iface.v6
    return {"auto": v6.autoconf, "enabled": v6.enabled,
            "addresses": [f"{v6.link_local}/64"] * bool(v6.link_local)
            + [str(a) for a in v6.addresses if a.origin != "auto"]}


def network_from_dict(data: dict[str, Any]) -> Network:
    # the earliest labs lack the "spectrenet" mark, but hold the same things as version 1
    early = isinstance(data, dict) and "spectrenet" not in data and {"seed", "devices", "links"} <= data.keys()
    if not isinstance(data, dict) or not early and data.get("spectrenet") != VERSION:
        raise ConfigurationError("This is not a spectre-net lab, or it is from another version")
    try:
        net = Network(data.get("seed", 0), data.get("event_limit", 200_000))
        for entry in data["devices"]:
            net.add(_device_from_dict(entry), mac=entry["mac"])
        for entry in data["links"]:
            link = net.connect(entry["a"], entry["b"], **{k: entry[k] for k in Link.SETTINGS if k in entry})
            if not entry.get("plugged", True):
                link.unplug()
        for entry in data["devices"]:
            if not entry.get("powered", True):
                net[entry["name"]].power_off()
        return net
    except SpectreError:
        raise
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        raise ConfigurationError(f"The lab file is damaged: {type(exc).__name__} {exc}") from exc


def _device_from_dict(data: dict[str, Any]) -> Device:
    kind = KINDS.get(data["kind"])
    if kind is None:
        raise ConfigurationError(f"Unknown kind of device: {data['kind']!r}")
    device: Device
    if issubclass(kind, PlainDevice):
        return kind(data["name"], data["ports"], **data["options"])
    if issubclass(kind, HomeRouter):
        return kind(data["name"], ports=[p for p in data["ports"] if p != "wan"], **data["options"])
    if issubclass(kind, PC):
        if issubclass(kind, Appliance):
            device = kind(data["name"], None, **data["options"])
        else:
            device = PC(data["name"], os=data["os"], interfaces=0)
            for name in data["ports"]:
                device.add_port(name)
        device.hostname = data["hostname"]
        for name, settings in data["interfaces"].items():
            device.interface(name).admin_up = settings["up"]
            if settings["address"]:
                device.set_ip(name, settings["address"])
            if "ipv6" in settings:  # labs from before 0.6.0 lack it, and get what a new PC has
                iface, saved = device.interface(name), settings["ipv6"]
                iface.v6.autoconf, iface.v6.enabled = saved["auto"], saved["enabled"]
                for address in saved["addresses"]:
                    device.add_ip6(name, address)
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
    else:
        extra = {"poe": data["poe"]} if data.get("poe") else {}
        device = kind(data["name"], data["ports"], **extra)
        device.configure(data["config"], saved=True)
        device.startup_config = data.get("startup_config")
    if "dns_server" in data:
        server = device.serve_dns(forwarder=data["dns_server"]["forwarder"])
        for name, type_, value, ttl in data["dns_server"]["records"]:
            server.add(name, value, type_, ttl, ptr=False)
    if "call_server" in data:
        saved, voice = data["call_server"], device.serve_voice()
        voice.set_address(IPv4Address(saved["address"]) if saved["address"] else None)
        voice.lines = {int(tag): Line(*line) for tag, line in saved["lines"].items()}
        voice.phones = {n: PhoneEntry(Mac(mac) if mac else None, {int(b): t for b, t in lines.items()})
                        for n, (mac, lines) in enumerate(saved["phones"], 1)}
    for port, pages in data.get("http_servers", {}).items():
        device.serve_http(pages, int(port))
    return device


def save(net: Network, path: "str | Path") -> Path:
    path = Path(path)
    path.write_text(json.dumps(network_to_dict(net), indent=2) + "\n", encoding="utf-8")
    return path


def load(path: "str | Path") -> Network:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ConfigurationError(f"Cannot read the lab file {path}: {exc}") from exc
    return network_from_dict(data)
