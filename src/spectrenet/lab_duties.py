"""Saving and loading what computers do besides their main job, and everything in a data centre."""
from __future__ import annotations

import base64
from typing import Any

from . import layout
from .certificates import Certificate
from .computer import System
from .devices import PC
from .errors import ConfigurationError
from .files import BLOCK, Facts, FileSystem, MemoryFiles
from .net_settings import Card, NetSettings
from .monitor import Monitor
from .people import Account
from .servers import LoadBalancer, ProxyServer
from .services.http import HttpServer, HttpService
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


def _fresh(d: PC) -> MemoryFiles:
    """The disk of this computer, as it was when it was new."""
    new = FileSystem(d)
    layout.furnish(d.system, new)
    return new.own


def _own_files(d: PC) -> dict[str, Any]:
    """What is different from a new disk."""
    own, new, out = d.files.own, _fresh(d), {}
    data = {path: _pack(text) for path, text in own.data.items() if new.data.get(path) != text}
    folders = sorted(own.folders - new.folders)
    facts = {path: [f.owner, f.group, f.mode, f.changed] for path, f in sorted(own.facts.items()) if new.facts.get(path) != f}
    links = {path: to for path, to in own.links.items() if new.links.get(path) != to}
    gone = sorted([*(new.folders - own.folders), *(new.data.keys() - own.data.keys()), *(new.links.keys() - own.links.keys())])
    for name, some in (("files", data), ("folders", folders), ("facts", facts), ("links", links), ("gone", gone)):
        if some:
            out[name] = some
    return out


def _set_own_files(d: PC, saved: dict[str, Any]) -> None:
    own = d.files.own
    for path in saved.get("gone", []):
        own.folders.discard(path)
        for table in (own.data, own.links, own.facts):
            table.pop(path, None)  # type: ignore[attr-defined]
    own.folders |= set(saved.get("folders", []))
    own.data.update({path: _unpack(data) for path, data in saved.get("files", {}).items()})
    own.links.update(saved.get("links", {}))
    own.facts.update({path: Facts(*some) for path, some in saved.get("facts", {}).items()})


def _old_files(d: PC, saved: dict[str, Any]) -> None:
    """Files from a lab of before 0.16.0, when everybody's were in /home/user and nothing had an owner."""
    for path in saved["folders"]:
        d.files.own.folders_to(d.files.real(path))
    for path, data in saved["files"].items():
        if d.files.real(path) not in d.files.own.made:
            d.files.keep(path, _unpack(data))


def _system(d: PC) -> dict[str, Any]:
    """Accounts, services, packages and settings, where they are not those of a new computer."""
    s, new = d.system, System(d)
    s.people.sync()
    out: dict[str, Any] = {}
    fresh = {a.name: a for a in new.people.all.values()}
    accounts = [[a.name, a.number, a.groups, a.home, a.shell, a.full, a.built_in, a.locked] for a in s.people.all.values()
                if fresh.get(a.name) != a]
    marks = s.marks
    for name, value in (
            ("accounts", accounts), ("gone", [n for n in fresh if n not in s.people.all]),
            ("groups", {n: g for n, g in s.people.groups.items() if new.people.groups.get(n) != g}),
            ("hardware", {k: v for k, v in vars(s.hardware).items() if vars(new.hardware)[k] != v}),
            ("added", sorted(s.packages.names - new.packages.names)), ("removed", sorted(new.packages.names - s.packages.names)),
            ("asked", sorted(s.packages.asked - new.packages.asked)), ("listed", s.packages.listed),
            ("off", sorted(n for n in marks.off if n not in s.own_services)),
            ("stopped", sorted(marks.stopped)), ("started", sorted(marks.started)), ("enabled", marks.enabled),
            ("units", s.units_run), ("netplan", s.netplan), ("next_hostname", s.next_hostname), ("crontabs", s.crontabs),
            ("variables", s.variables), ("unresolved", d.resolver.stopped), ("unlogged", d.journal.paused),
            ("saved", _settings(s.saved) if s.saved else None)):
        if value:
            out[name] = value
    return out


def _settings(s: NetSettings) -> dict[str, Any]:
    return {"cards": {name: vars(card) for name, card in s.cards.items()}, "routes": [list(r) for r in s.routes], "dns": s.dns,
            "domain": s.domain}


def _set_system(d: PC, saved: dict[str, Any]) -> None:
    s, people = d.system, d.system.people
    for name in saved.get("gone", []):
        people.all.pop(name, None)
        if s.os == "linux":
            people.groups.pop(name, None)
    people.groups.update(saved.get("groups", {}))
    for name, number, groups, home, shell, full, built_in, locked in saved.get("accounts", []):
        people.all[name] = Account(name, number, groups, home, shell, full, built_in, locked, s.os == "windows")
    for name, value in saved.get("hardware", {}).items():
        setattr(s.hardware, name, value)
    s.packages.names = s.packages.names - set(saved.get("removed", [])) | set(saved.get("added", []))
    s.packages.asked = s.packages.asked - set(saved.get("removed", [])) | set(saved.get("asked", []))
    s.packages.listed = saved.get("listed", False)
    marks = s.marks
    marks.off, marks.stopped, marks.started = (set(saved.get(k, [])) for k in ("off", "stopped", "started"))
    marks.enabled, s.units_run = dict(saved.get("enabled", {})), list(saved.get("units", []))
    s.netplan, s.next_hostname = saved.get("netplan", ""), saved.get("next_hostname", "")
    s.crontabs, s.variables = dict(saved.get("crontabs", {})), dict(saved.get("variables", {}))
    d.resolver.stopped, d.journal.paused = saved.get("unresolved", False), saved.get("unlogged", False)
    if d.journal.paused:
        d.journal.gaps.append([0.0, None])
    if "saved" in saved:
        old = saved["saved"]
        s.saved = NetSettings({n: Card(**c) for n, c in old["cards"].items()}, [tuple(r) for r in old["routes"]], old["dns"],
                              old["domain"])


def web_servers(device: Any) -> dict[str, Any]:
    pages, options = {}, {}
    for port, server in device.http_servers.items():
        if isinstance(server, HttpService):
            continue  # a part of the device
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
    out["system"] = _system(d)  # also when it is empty: it tells these labs from older ones
    if d._files:
        if d.files.wanted:
            out["mounts"] = d.files.wanted
        own = _own_files(d)
        if own:
            out["disk"] = own
    if d._system and (names := d.system.names.to_dict()):
        out["names"] = names
    if d._vms and d._vms.used:
        out["vms"] = d._vms.to_dict()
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


def _shared_home(d: PC, name: str) -> Account:
    account = d.system.people.make(name, boss=d.logins.level(name) >= 15, home=d.files.home)
    user = d.system.people.all["user"]
    account.number, account.groups = user.number, [user.group, *account.groups]
    return account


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
    if "logins" in data:
        saved = data["logins"]
        d.users, d.logins.secrets, d.logins.privileges = dict(saved["users"]), saved["secrets"], saved["privileges"]
        if "system" not in data:  # from before everybody had a home of their own
            for name in d.logins.names:
                if not d.system.people.all.get(name):
                    d.system.people.all[name] = _shared_home(d, name)
    if "system" in data:
        _set_system(d, data["system"])
    if "disk" in data:
        _set_own_files(d, data["disk"])
    elif "files" in data:
        _old_files(d, data["files"])
    d.system.packages.show()
    d.system.names.load(data.get("names", {}))
    if "vms" in data:
        d.vms.load(data["vms"])
    if "tftp" in data:
        d.serve_tftp(data["tftp"])
    if "logins" in data:
        saved = data["logins"]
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
