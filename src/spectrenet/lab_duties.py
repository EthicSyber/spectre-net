"""Saving and loading what computers do besides their main job, and everything in a data centre."""
from __future__ import annotations

import base64
from typing import Any

from .certificates import Certificate
from .devices import PC
from .errors import ConfigurationError
from .files import BLOCK, MemoryFiles
from .monitor import Monitor
from .servers import LoadBalancer, ProxyServer
from .services.http import HttpServer
from .storage import GB, Drive, Storage
from .wireguard import text_of, up, wg_ports

OPTIONS = {"delay": 0.0, "workers": 8, "root": "", "max_age": None}


def _pack(data: bytes) -> Any:
    """Text as it is, and anything else in base64."""
    try:
        return data.decode()
    except UnicodeDecodeError:
        return {"base64": base64.b64encode(data).decode()}


def _unpack(data: Any) -> bytes:
    return data.encode() if isinstance(data, str) else base64.b64decode(data["base64"])


def _files(files: MemoryFiles) -> dict[str, Any]:
    return {"files": {path: _pack(data) for path, data in files.data.items()}, "folders": sorted(files.folders)}


def _set_files(files: MemoryFiles, saved: dict[str, Any]) -> None:
    files.folders |= set(saved["folders"])
    files.data = {path: _unpack(data) for path, data in saved["files"].items()}


def web_servers(device: Any) -> dict[str, Any]:
    pages, options = {}, {}
    for port, server in device.http_servers.items():
        if any(getattr(page, "__self__", None) is device for page in server.pages.values()):
            continue  # its own status page, which comes with the device
        if any(map(callable, server.pages.values())):
            raise ConfigurationError(f"{device.name} has a web page made by a function, which cannot be saved")
        pages[str(port)] = server.pages
        changed = {k: getattr(server, k) for k, usual in OPTIONS.items() if getattr(server, k) != usual}
        if not server.running:
            changed["running"] = False
        if server.certificate:
            own = server.certificate
            changed["certificate"] = "".join([own.pem, own.key.pem, *(c.pem for c in own.chain)])
        if changed:
            options[str(port)] = changed
    trusted = [c.pem for c in device.trusted]
    return {**({"http_servers": pages} if pages else {}), **({"http_options": options} if options else {}),
            **({"trusted": trusted} if trusted else {})}


def load_web_servers(device: Any, data: dict[str, Any]) -> None:
    device.trust(*data.get("trusted", []))
    for port, pages in data.get("http_servers", {}).items():
        options = dict(data.get("http_options", {}).get(port, {}))
        running = options.pop("running", True)
        if "certificate" in options:
            options["certificate"] = Certificate.read(options["certificate"])
        server: HttpServer = device.serve_http(pages, int(port), **options)
        if not running:
            server.close()


def to_dict(device: PC) -> dict[str, Any]:
    """Only what differs from a new computer."""
    d, out = device, {}
    times, journal = d.time_service, d.journal
    if times.sources or times.serving:
        out["time"] = {"servers": list(times.sources), "serve": times.serving, "stratum": times.master}
    if journal.hosts or journal.level != 6:
        out["log"] = {"hosts": journal.hosts, "level": journal.level}
    if d.log_server and not isinstance(d, Monitor):
        out["log_server"] = True
    if d.agent:
        a = d.agent
        out["snmp"] = {"communities": a.communities, "contact": a.contact, "location": a.location,
                       "trap_hosts": a.trap_hosts, "traps": a.traps}
    if d.proxy or d.no_proxy:
        out["proxy"] = {"server": list(d.proxy) if d.proxy else None, "skip": d.no_proxy}
    if d.disks.known:
        out["disks"] = {name: [str(ip), target] for name, (ip, target) in d.disks.known.items()}
    if d._files:
        new = MemoryFiles()
        if d.files.wanted:
            out["mounts"] = d.files.wanted
        if d.files.own.data or d.files.own.folders != new.folders:
            out["files"] = _files(d.files.own)
    if d.tftp_server:
        out["tftp"] = d.tftp_folder
    logins, doors = d.logins, sorted(d.logins.lines["vty0"].transport)
    if logins.names or doors:
        out["logins"] = {"users": d.users, "secrets": logins.secrets, "privileges": logins.privileges, "ways": doors,
                         "banners": logins.banners}
    if wg_ports(d):
        out["wireguard"] = {i.name: text_of(i) for i in wg_ports(d)}
    if isinstance(d, LoadBalancer):
        out["service"] = {"config": d.settings_text(), "running": d.balancer.running}
        out["shared"] = [[g.iface.name, g.number, str(g.ip), g.priority] for g in d.gateways.all if g.ip]
    elif isinstance(d, ProxyServer):
        out["service"] = {"config": d.settings_text(), "running": d.web.running}
    elif isinstance(d, Monitor):
        out["watches"] = [[w.target, w.kind, w.name, w.every, w.community] for w in d.watches.values()]
    elif isinstance(d, Storage):
        out["storage"] = {
            "drives": [[drive.state, drive.done] for drive in d.drives], "order": d._order, "lost": d.lost,
            "shares": [{"name": s.name, "clients": [str(n) for n in s.clients], "read_only": s.read_only,
                        **_files(s.files)} for s in d.nfs.shares.values()],
            "disks": [{"name": v.name, "size": v.blocks * BLOCK // GB, "clients": [str(n) for n in v.clients],
                       "pieces": {str(n): _pack(bytes(p)) for n, p in v.pieces.items()}}
                      for v in d.iscsi.volumes.values()]}
    return out


def from_dict(device: PC, data: dict[str, Any]) -> None:
    from .addresses import to_any
    d = device
    if "time" in data:
        saved = data["time"]
        if saved["serve"]:
            d.serve_time(saved["stratum"])
        d.sync_time(*saved["servers"])
    if "log" in data:
        d.log_to(*data["log"]["hosts"])
        d.journal.level = data["log"]["level"]
    if data.get("log_server"):
        d.serve_logs()
    if "snmp" in data:
        agent = d.snmp_agent()
        for name, value in data["snmp"].items():
            setattr(agent, name, value)
    if "proxy" in data:
        server = data["proxy"]["server"]
        d.proxy, d.no_proxy = (server[0], server[1]) if server else None, data["proxy"]["skip"]
    d.disks.known = {name: (to_any(ip), target) for name, (ip, target) in data.get("disks", {}).items()}
    if "mounts" in data:
        d.files.wanted = dict(data["mounts"])
    if "service" in data:
        d.reload(data["service"]["config"])  # type: ignore[attr-defined]
        if not data["service"]["running"]:
            (d.balancer if isinstance(d, LoadBalancer) else d.web).stop()  # type: ignore[attr-defined]
    if "files" in data:
        _set_files(d.files.own, data["files"])
    if "tftp" in data:
        d.serve_tftp(data["tftp"])
    if "logins" in data:
        saved = data["logins"]
        d.users, d.logins.secrets, d.logins.privileges = dict(saved["users"]), saved["secrets"], saved["privileges"]
        d.logins.banners = saved["banners"]
        for line in d.logins.lines.values():
            if line.remote:
                line.transport = frozenset(saved["ways"])
    for name, text in data.get("wireguard", {}).items():
        up(d, name, text)
    for name, group, ip, priority in data.get("shared", []):
        d.share_address(ip, priority=priority, group=group, interface=name)  # type: ignore[attr-defined]
    for target, kind, name, every, community in data.get("watches", []):
        d.watch(target, kind, name=name, every=every, community=community)  # type: ignore[attr-defined]
    if isinstance(d, Storage) and "storage" in data:
        saved = data["storage"]
        for entry in saved["shares"]:
            share = d.share(entry["name"], entry["clients"], read_only=entry["read_only"])
            _set_files(share.files, entry)
        for entry in saved["disks"]:
            d.disk(entry["name"], entry["size"], entry["clients"])
            d.iscsi.volumes[entry["name"]].pieces = {int(n): bytearray(_unpack(p)) for n, p in entry["pieces"].items()}
        d.drives = [Drive(*drive) for drive in saved["drives"]]
        d._order, d.lost = saved["order"], saved["lost"]
