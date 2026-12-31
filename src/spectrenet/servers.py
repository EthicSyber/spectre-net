"""Machines that stand in front of others: load balancers and web proxies. Both are Linux computers."""
from __future__ import annotations

import html
from typing import Any, Iterable

from . import balancer as haproxy
from .addresses import to_any, to_ip, to_network
from .balancer import Backend, Balancer, Frontend, Server
from .devices import PC
from .errors import ConfigurationError
from .gateways import Gateways, Vrrp
from .renamed import warn
from .services import proxy as squid
from .services.proxy import WebProxy, domain

STATS_PORT = 8404


class _Service(PC):
    """A computer with one main program, whose settings are in a file."""

    service = ""  # the name of the program, for systemctl
    path = ""

    def _save(self) -> None:
        folder = self.path.rpartition("/")[0]
        self.files.own.folders_to(folder)
        self.files.own.put(self.path, self.settings_text().encode())

    def settings_text(self) -> str:
        raise NotImplementedError

    def reload(self, text: str | None = None) -> None:
        """Read the settings file again, or use this text instead. When there is a mistake, nothing changes."""
        raise NotImplementedError


class LoadBalancer(_Service):
    """Spreads clients over several servers, in the style of HAProxy, and keeps away from broken ones.

    Set it up with ``pool`` and ``virtual``. ``share`` gives two of them one address, so that one can fail.
    """

    kind = "loadbalancer"
    service, path = "haproxy", "/etc/haproxy/haproxy.cfg"

    def __init__(self, name: str, ip: str | None = None, gateway: str | None = None,
                 dns: "str | list[str] | None" = None, **options: Any) -> None:
        self.gateways: "Gateways | None" = None
        super().__init__(name, ip, gateway, dns, **options)
        self.gateways = Gateways(self)  # type: ignore[arg-type]
        self.balancer = Balancer(self)
        self.serve_http({"/": self.page}, STATS_PORT)
        self._save()

    # --- setting it up ---------------------------------------------------------------------
    def pool(self, name: str, servers: "Iterable[str | Server]" = (), *, mode: str = "http", balance: str = "roundrobin",
             check: str = "", every: float = 2.0, rise: int = 2, fall: int = 3, cookie: str = "") -> Backend:
        """A group of servers, such as ["10.0.2.11", "10.0.2.12:8080"]. ``check`` is a page that must work; without
        it, being able to connect is enough. ``cookie`` keeps each client at one server. To set weights, a backup or
        a limit on sessions, give Server objects.
        """
        made = []
        for n, server in enumerate(servers, 1):
            if isinstance(server, str):
                host, port = _place(server, 80)
                server = Server(f"{name}{n}", host, port)
            made.append(server)
        backend = Backend(name, mode, balance, made, check, float(every), rise, fall, cookie)
        self._apply(self.balancer.frontends, {**self.balancer.backends, name: backend})
        return backend

    def virtual(self, name: str, pool: str, port: int = 80, ip: str | None = None, *,
                paths: "dict[str, str] | None" = None, hosts: "dict[str, str] | None" = None,
                forwarded: bool = True) -> Frontend:
        """What clients see: a port, on one address or on all of them. ``paths`` and ``hosts`` send some requests
        to other pools, such as {"/api": "api"} or {"shop.example": "shop"}.
        """
        mode = self.balancer.backends[pool].mode if pool in self.balancer.backends else "http"
        rules = [(kind, what, to) for kind, table in (("path", paths), ("host", hosts))
                 for what, to in (table or {}).items()]
        frontend = Frontend(name, port, to_any(ip) if ip else None, mode, pool, rules, forwarded)
        self._apply({**self.balancer.frontends, name: frontend}, self.balancer.backends)
        return frontend

    def _apply(self, frontends: "dict[str, Frontend]", backends: "dict[str, Backend]") -> None:
        running = self.balancer.running
        self.balancer.set(list(frontends.values()), list(backends.values()))
        if not running:
            self.balancer.stop()
        self._save()

    def settings_text(self) -> str:
        return haproxy.write_config(list(self.balancer.frontends.values()), list(self.balancer.backends.values()))

    def reload(self, text: str | None = None) -> None:
        frontends, backends = haproxy.read_config(self.files.own.get(self.path).decode("utf-8", "replace")
                                                  if text is None else text)
        self.balancer.set(frontends, backends)
        if text is not None:
            self.files.own.put(self.path, text.encode())

    def share_address(self, ip: str, *, priority: int = 100, group: int = 1, interface: str = "eth0") -> Vrrp:
        """Share an address with another load balancer (VRRP, as keepalived does). The highest priority has it."""
        if not 1 <= priority <= 254:
            raise ConfigurationError("The priority goes from 1 to 254")
        shared = self.gateways.group(self.interface(interface), "VRRP", group)
        shared.priority = priority
        self.gateways.set_ip(shared, to_ip(ip))
        return shared

    def share(self, ip: str, **options: Any) -> Vrrp:
        warn("LoadBalancer.share", "share_address")
        return self.share_address(ip, **options)

    @property
    def active(self) -> bool:
        """Whether it holds a shared address now."""
        return any(group.state == group.leading for group in self.gateways.all)

    # --- running --------------------------------------------------------------------------------
    def addresses_changed(self) -> None:
        if self.gateways:
            self.gateways.sync()

    def _duties_begin(self) -> None:
        super()._duties_begin()
        if self.balancer.running:
            self.balancer.start()

    def _duties_end(self) -> None:
        super()._duties_end()
        self.balancer.reset()
        self.gateways.reset()

    def status(self) -> str:
        rows = [f"{'Pool':<14}{'Server':<14}{'State':<8}{'Now':>5}{'Total':>8}{'Errors':>8}{'Waiting':>9}"]
        rows += [f"{a:<14}{b:<14}{c:<8}{d:>5}{e:>8}{f:>8}{g:>9}" for a, b, c, d, e, f, g in self.balancer.stats()]
        rows += [f"Shared address {g.ip}: {g.state}" for g in self.gateways.all]
        return "\n".join(rows)

    def page(self) -> str:
        return f"<h1>Statistics for {html.escape(self.hostname)}</h1>\n<pre>\n{html.escape(self.status())}\n</pre>\n"


class ProxyServer(_Service):
    """Fetches web pages for others, in the style of Squid. It keeps copies, writes a log, and can say no.

    ``allow`` are the networks that may use it; none means everybody.
    """

    kind = "proxy"
    service, path = "squid", "/etc/squid/squid.conf"

    def __init__(self, name: str, ip: str | None = None, gateway: str | None = None,
                 dns: "str | list[str] | None" = None, *, allow: "str | Iterable[str]" = (), **options: Any) -> None:
        super().__init__(name, ip, gateway, dns, **options)
        self.web = WebProxy(self)
        self.web.start()
        networks = [str(to_network(n if "/" in n else n + "/32")) for n in ([allow] if isinstance(allow, str) else allow)]
        if networks:
            self.web.settings.acls["localnet"] = "src", networks
            self.web.settings.access = [(True, ["localnet"]), (False, ["all"])]
        self._save()

    def block(self, *domains: str) -> None:
        """Refuse these sites and everything below them."""
        s = self.web.settings
        names = [domain(d) for d in domains]
        if "blocked" not in s.acls:
            s.acls["blocked"] = "dstdomain", []
            s.access.insert(0, (False, ["blocked"]))
        values = s.acls["blocked"][1]
        values += [d for d in names if d not in values]
        self._save()

    def settings_text(self) -> str:
        return squid.write_config(self.web.settings)

    def reload(self, text: str | None = None) -> None:
        self.web.use(squid.read_config(self.files.own.get(self.path).decode("utf-8", "replace")
                                       if text is None else text))
        if text is not None:
            self.files.own.put(self.path, text.encode())

    def _duties_end(self) -> None:
        super()._duties_end()
        self.web.copies.clear()

    def status(self) -> str:
        w = self.web
        asked = w.hits + w.misses
        return "\n".join([
            f"Proxy: port {w.settings.port}, {'running' if w.running else 'stopped'}",
            f"Requests: {asked + w.denied}, {w.hits} from the cache"
            + (f" ({w.hits / asked:.0%})" if asked else "") + f", {w.denied} refused",
            f"Cache: {len(w.copies)} pages, {w.used} bytes", *(f"  {line}" for line in list(w.log)[-5:])])


def _place(text: str, port: int) -> tuple[str, int]:
    """"10.0.0.5:8080" or "[2001:db8::5]:80" or only a host."""
    if text.count(":") > 1 and not text.startswith("["):
        return text, port
    host, _, number = text.partition("]:") if text.startswith("[") else text.partition(":")
    if number and not number.isdigit():
        raise ConfigurationError(f"{text!r} is not a host and port")
    return host.strip("[]"), int(number or port)
