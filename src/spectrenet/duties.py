"""Things any device can do besides its main job: keep time, keep a log, answer a monitor, use files and the web."""
from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any, Callable

from .addresses import to_any
from .clocks import WallClock
from .certificates import Certificate, CertificateAuthority, public_authority, self_signed
from .errors import ConfigurationError, NetworkError, ProxyError, ServiceError, SpectreError, TransportError
from .files import Entry, FileSystem, tidy
from .packets.http import HTTP_PORT, HTTPS_PORT, PROXY_PORT, HttpMessage, is_secure, request, split_url
from .packets.snmp import SET, Value
from .services.http import Fetch, HttpServer
from .services.iscsi import Disks
from .services.nfs import NfsFiles
from .services.ntp import TimeService
from .services.snmp import Agent, ask, fetch, label, number, show
from .services.syslog import Journal, LogServer
from .services.tftp import TftpServer
from .tls import Trust

if TYPE_CHECKING:
    from .addresses import IP

# events that a computer writes in its log, and who writes them
HOST_LOG: "dict[str, tuple[str, int, Callable[[dict], str]]]" = {
    "link.up": ("kernel", 6, lambda e: f"{e['interface']}: Link is Up"),
    "link.down": ("kernel", 6, lambda e: f"{e['interface']}: Link is Down"),
    "ntp.synchronized": ("chronyd", 6, lambda e: f"Selected source {e['server']}"),
    "ntp.lost": ("chronyd", 4, lambda e: "Can't synchronise: no selectable sources"),
    "ntp.stepped": ("chronyd", 4, lambda e: f"System clock wrong by {e['offset']:.6f} seconds"),
    "balancer.server": ("haproxy", 1, lambda e: f"Server {e['backend']}/{e['server']} is {e['state']}, reason: "
                                                f"{e['reason']}. {e['left']} active servers left."),
    "vpn.up": ("wireguard", 6, lambda e: f"{e['interface']}: Keypair created for peer {e['identity']}"),
    "vpn.down": ("wireguard", 6, lambda e: f"{e['interface']}: Keypairs destroyed for peer {e['identity']}"),
    "gateway.state": ("Keepalived_vrrp", 6, lambda e: f"(VI_{e['group']}) Entering {e['new'].upper()} STATE"),
    "nfs.mounted": ("rpc.mountd", 6, lambda e: f"authenticated mount request from {e['client']} for {e['share']}"),
    "nfs.refused": ("rpc.mountd", 4, lambda e: f"refused mount request from {e['client']} for {e['share']}: "
                                               "unmatched host"),
    "iscsi.refused": ("target", 4, lambda e: f"refused login of {e['client']} to {e['target']}"),
    "storage.failed": ("storage", 2, lambda e: f"drive {e['drive']} failed, array is {e['state']}"),
    "storage.rebuilt": ("storage", 5, lambda e: f"rebuild finished, array is {e['state']}"),
    "monitor.alert": ("monitor", 3, lambda e: f"{e['watch']} is DOWN: {e['reason']}"),
    "monitor.recovered": ("monitor", 5, lambda e: f"{e['watch']} is UP again"),
}


class Duties:
    """Mixed into every device."""

    battery = True  # whether its clock runs on without power

    def _start_duties(self) -> None:
        self.wall = WallClock(self, self.battery)
        self.time_service = TimeService(self)
        self.journal = Journal(self)
        self.log_server: LogServer | None = None
        self.agent: Agent | None = None
        self.http_servers: dict[int, HttpServer] = {}
        self.proxy: "tuple[str, int] | None" = None  # where web pages are asked for, instead of at their servers
        self.no_proxy: list[str] = []
        self.trusted: "list[Certificate]" = []  # authorities that its owner believes, besides the public one
        self.disks = Disks(self)
        self._files: FileSystem | None = None
        self.tftp_server: TftpServer | None = None
        self.tftp_folder = ""

    def _duties_begin(self) -> None:
        """The device started."""
        self.time_service.start()
        if self.agent:
            self.agent.boot()

    def _duties_end(self) -> None:
        """The power went off."""
        self.time_service.reset()
        self.wall.power_lost()
        for server in self.http_servers.values():
            server.reset()
        self.disks.reset()
        if not self.battery:
            self.journal.clear()
        if self._files:
            self._files.reset()

    def _note(self, name: str, data: dict[str, Any]) -> None:
        """Write an event down, if it is worth it."""
        if name in HOST_LOG:
            tag, severity, words = HOST_LOG[name]
            self.journal.add(words(data), severity, tag)

    def describe(self) -> str:
        """What it says it is, when a monitor asks."""
        return f"spectre-net simulated {self.kind}"

    def _wait(self, start: "Callable[[Callable], Any]") -> Any:
        """Start something that calls back with a result or an error, and run the clock until it did."""
        found: list[tuple[Any, SpectreError | None]] = []
        start(lambda result, error: found.append((result, error)))
        if not found:
            self.clock.run(until=lambda: bool(found))
        if not found:
            raise ServiceError(f"{self.name} never got an answer")
        if found[0][1]:
            raise found[0][1]
        return found[0][0]

    # --- time and logs --------------------------------------------------------------
    def sync_time(self, *servers: str) -> None:
        """Set the clock by these time servers, from now on. The first answer takes a few seconds."""
        for server in servers:
            self.time_service.add(str(server))

    def serve_time(self, stratum: int | None = None) -> None:
        """Tell others the time. ``stratum`` makes this device a source of its own: 1 is the best, 15 the worst."""
        if stratum is not None and not 1 <= stratum <= 15:
            raise ConfigurationError("The stratum of a time server must be from 1 to 15")
        self.time_service.serve(stratum)

    def log_to(self, *servers: str) -> None:
        """Send log lines to these servers too."""
        self.journal.hosts += [str(s) for s in servers if str(s) not in self.journal.hosts]

    def serve_logs(self) -> LogServer:
        """Collect the log lines of other devices."""
        if not self.log_server:
            self.log_server = LogServer(self)
        return self.log_server

    # --- monitoring -------------------------------------------------------------------
    def enable_snmp(self, community: str = "public", rights: str = "ro") -> Agent:
        """Let others look ("ro") or also change things ("rw"), if they know the community."""
        if rights not in ("ro", "rw"):
            raise ConfigurationError("SNMP rights are 'ro' or 'rw'")
        self.snmp_agent().communities[community] = rights
        return self.agent

    def snmp_agent(self) -> Agent:
        """The part that answers monitors. Without communities it answers nobody."""
        if not self.agent:
            self.agent = Agent(self)
            self.agent.started = self.clock.now if self.network else 0.0
        return self.agent

    def snmp_walk(self, target: "str | IP", *names: str, community: str = "public") -> dict[str, str]:
        """Everything under some names, such as "ifTable". Returns names and values as text."""
        ip = self.resolve(target)
        rows = self._wait(lambda done: fetch(self, ip, community, names or ("system",), done))
        return {label(name): show(value) for name, value in rows.items()}

    def snmp_get(self, target: "str | IP", *names: str, community: str = "public") -> list[Any]:
        """Some values, such as "sysName.0" or "ifOperStatus.3". One that is missing gives None."""
        from .packets.snmp import GET, NULL
        ip = self.resolve(target)
        wanted = [(number(name), Value(NULL)) for name in names]
        reply = self._wait(lambda done: ask(self, ip, community, GET, wanted, done))
        return [None if v.missing else v.value.decode("utf-8", "replace") if isinstance(v.value, bytes) else v.value
                for _, v in reply.bindings]

    def snmp_set(self, target: "str | IP", name: str, value: "int | str", community: str = "private") -> None:
        """Change something from afar, such as "ifAdminStatus.3" to 2, which shuts a port."""
        from .packets.snmp import INTEGER, OCTETS
        ip = self.resolve(target)
        new = Value(INTEGER, value) if isinstance(value, int) else Value(OCTETS, value.encode())
        self._wait(lambda done: ask(self, ip, community, SET, [(number(name), new)], done))

    # --- files ------------------------------------------------------------------------
    @property
    def files(self) -> FileSystem:
        if self._files is None:
            self._files = FileSystem(self)
        return self._files

    def read_file(self, path: str) -> str:
        """A file as text. It may be on another machine that is mounted here."""
        return self.read_bytes(path).decode("utf-8", "replace")

    def read_bytes(self, path: str) -> bytes:
        """A file as it is."""
        return self._wait(lambda done: self.files.read(path, done))

    def write_file(self, path: str, data: "bytes | str") -> None:
        """Make a file, or replace it. Its folder must exist."""
        raw = data.encode() if isinstance(data, str) else data
        self._wait(lambda done: self.files.write(path, raw, done))

    def remove_file(self, path: str) -> None:
        """Delete a file, or an empty folder."""
        self._wait(lambda done: self.files.remove(path, done))

    def make_folder(self, path: str) -> None:
        """Make a folder. The one it is in must exist."""
        self._wait(lambda done: self.files.make_folder(path, done))

    def list_files(self, path: str = "/") -> list[Entry]:
        """What is in a folder: entries with a ``name``, a ``size``, and whether it is a ``folder``."""
        return self._wait(lambda done: self.files.list(path, done))

    def mount(self, source: str, spot: str, *, keep: bool = True, later: bool = False) -> None:
        """Use a shared folder ("10.0.0.5:/web") or a network disk ("/dev/sdb") as if it were a folder here.

        With ``keep`` it comes back by itself after a restart. With ``later``, and before the device is part of
        a network, this only notes down what to mount, and the first use of the folder does it.
        """
        later = later or self.network is None
        if not later:
            self._wait(lambda done: self.files.mount(source, spot, done))
        if keep or later:
            self.files.wanted[self.files.place(spot)] = source

    def umount(self, spot: str) -> None:
        """Stop using what is mounted in this folder."""
        place = self.files.place(spot)
        wanted = self.files.wanted.pop(place, None)
        if place in self.files.mounts or not wanted:
            self.files.detach(spot)

    def find_shares(self, server: "str | IP") -> dict[str, list[str]]:
        """The folders a storage box shares, and who may use each."""
        ip = self.resolve(server)
        return dict(self._wait(lambda done: NfsFiles.shares(self, ip, done)))

    def find_disks(self, server: "str | IP") -> list[str]:
        """The network disks a storage box offers this device."""
        ip = self.resolve(server)
        return self._wait(lambda done: self.disks.discover(ip, done))

    def attach_disk(self, server: "str | IP", target: str, *, later: bool = False) -> str:
        """Log in to a network disk. Returns the name it has here, such as "/dev/sdb".

        With ``later``, and before the device is part of a network, this only notes it down, and the first
        use logs in.
        """
        if later or self.network is None:
            name = self.disks.name_for(to_any(server), target)
            self.disks.known[name] = to_any(server), target
            return name
        ip = self.resolve(server)
        return self._wait(lambda done: self.disks.login(ip, target, done)).name

    def format_disk(self, name: str) -> None:
        """Make an empty file system on a network disk. Everything on it is lost."""
        from .files import DiskFiles
        if any(m.source == name for m in self.files.mounts.values()):
            raise ConfigurationError(f"{name} is mounted", hint="Unmount it first.")

        def ready(done: Callable) -> None:
            self.disks.find(name, lambda disk, error: done(None, error) if error else DiskFiles.make(disk, done))
        self._wait(ready)

    # --- the web -----------------------------------------------------------------------
    def serve_http(self, pages: "dict[str, Any] | None" = None, port: int = 80, **options: Any) -> HttpServer:
        """Start a web server. Options: ``delay`` in seconds for each page, ``workers``, ``root`` (a folder with
        files to serve), ``max_age`` (how long others may keep a page)."""
        self.http_servers[port] = HttpServer(self, pages, port, **options)
        return self.http_servers[port]

    def serve_https(self, pages: "dict[str, Any] | None" = None, port: int = HTTPS_PORT, *,
                    names: "str | list[str] | tuple[str, ...]" = (), certificate: Certificate | None = None,
                    **options: Any) -> HttpServer:
        """Start an encrypted web server. Give the ``names`` and addresses people reach it by, and the public
        authority signs a certificate for them, which every device believes. Or bring your own ``certificate``, see
        ``CertificateAuthority``. With neither, the server signs its own, and visitors get a warning."""
        if names and certificate:
            raise ConfigurationError("Give names or a certificate, not both")
        if names:
            certificate = public_authority().issue(*([names] if isinstance(names, str) else names))
        return self.serve_http(pages, port, certificate=certificate or self_signed(
            re.sub(r"[^a-z0-9_.-]+", "-", self.hostname.lower()).strip(".-") or self.kind), **options)

    def trust(self, *who: "Certificate | CertificateAuthority | str") -> None:
        """Believe the certificates that these authorities sign. Takes authorities, certificates or their text."""
        for one in who:
            for certificate in Certificate.read_all(one) if isinstance(one, str) else [
                    one.certificate if isinstance(one, CertificateAuthority) else one]:
                if certificate not in self.trusted:
                    self.trusted.append(Certificate(certificate.der))

    def _trust(self, host: str, verify: bool = True, also: "tuple[Certificate, ...]" = ()) -> Trust:
        return Trust(host, (public_authority().certificate, *self.trusted, *also), verify)

    def serve_tftp(self, folder: str = "/srv/tftp") -> TftpServer:
        """Keep files for others, such as copies of router configurations. Anybody may read and write there."""
        def find(name: str) -> "bytes | None":
            return self.files.kept(f"{folder}/{tidy(name)}")

        def store(name: str, data: bytes) -> bool:
            self.files.own.put(self.files.real(f"{folder}/{tidy(name)}"), data)
            return True

        if self.tftp_server:
            self.tftp_server.close()
        self.files.own.folders_to(self.files.real(folder))
        self.tftp_server = TftpServer(self, find, store)  # type: ignore[arg-type]
        self.tftp_folder = folder
        return self.tftp_server

    def set_proxy(self, server: str | None, skip: "list[str] | tuple[str, ...]" = ()) -> None:
        """Ask a proxy for web pages, except for hosts whose name or address ends or starts as given in ``skip``."""
        if not server:
            self.proxy, self.no_proxy = None, []
            return
        self.proxy, self.no_proxy = proxy_address(server), [s.strip().lower() for s in skip if s.strip()]

    def _skips_proxy(self, host: str) -> bool:
        host = host.lower()
        return any(host == s or host.endswith("." + s.lstrip("*.")) or s.endswith("*") and host.startswith(s[:-1])
                   for s in self.no_proxy)

    def http_request(self, url: str, method: str = "GET", body: "bytes | str" = b"", *,
                     headers: "dict[str, str] | None" = None, proxy: "str | None" = None, verify: bool = True,
                     trust: "tuple[Certificate, ...]" = (), timeout: float = 300.0, connect_timeout: "float | None" = None) -> HttpMessage:
        """Ask a web server for something and return its whole answer. ``proxy=""`` goes there directly.
        For https, ``verify=False`` takes any certificate, and ``trust`` adds authorities for this one time.
        ``timeout`` and ``connect_timeout`` are in seconds."""
        message, where, port, through, secure = self._web_question(url, method, body, headers, proxy, verify, trust)
        start = self.clock.now
        try:
            ips = self.resolve_all(where)
        except SpectreError as exc:
            if through:
                raise ProxyError(f"Could not resolve proxy: {where}") from exc
            raise
        for last, ip in enumerate(ips, 1 - len(ips)):
            self._settle(ip)
            gone = self.clock.now - start  # looking for the name counts too
            left = {"timeout": max(0.01, timeout - gone), "connect_timeout": max(0.01, connect_timeout - gone) if connect_timeout else None}
            try:
                return self._wait(lambda done, ip=ip, left=left: Fetch(self, ip, port, message, done, **left, **secure))
            except (NetworkError, TransportError) as exc:
                if last:
                    continue
                if through:
                    raise ProxyError(f"The proxy {where} port {port} cannot be reached: {exc.message}") from exc
                raise
        raise ServiceError("nothing to ask")

    def _web_question(self, url: str, method: str = "GET", body: "bytes | str" = b"",
                      headers: "dict[str, str] | None" = None, proxy: "str | None" = None, verify: bool = True,
                      trust: "tuple[Certificate, ...]" = ()) -> "tuple[HttpMessage, str, int, bool, dict[str, Any]]":
        """What to send, the host and port to send it to, whether that is a proxy, and what https needs."""
        parts, secure = split_url(url, secure=True), is_secure(url)
        if not parts:
            raise ConfigurationError(f"{url!r} is not an http:// or https:// address")
        host, port, path = parts
        through = proxy_address(proxy) if proxy else self.proxy if proxy is None and not self._skips_proxy(host) \
            else None
        name = host if port == (HTTPS_PORT if secure else HTTP_PORT) else f"{host}:{port}"
        message = request(method, f"http://{name}{path}" if through and not secure else path, name,
                          body.encode() if isinstance(body, str) else body, headers)
        options = {"trust": self._trust(host, verify, trust), "tunnel": f"{host}:{port}" if through else ""} if secure else {}
        where, port = through or (host.strip("[]"), port)
        return message, where, port, bool(through), options

    def http_get(self, url: str, **options: Any) -> tuple[int, str]:
        """Fetch ``http://host[:port]/path`` or its https form, and return the status and body. IPv6 addresses go in [brackets]."""
        answer = self.http_request(url, **options)
        return answer.status, answer.body.decode("utf-8", "replace")

    def start_http_get(self, url: str, on_done: "Callable[[tuple[int, str] | None, SpectreError | None], Any]",
                       **options: Any) -> None:
        """Like ``http_get``, but returns at once. ``on_done(result, error)`` gets the status and body when they are here.

        For game loops and event handlers, where the clock already runs.
        """
        message, where, port, through, secure = self._web_question(url, **options)

        def failed(error: SpectreError) -> None:
            on_done(None, ProxyError(f"The proxy {where} port {port} cannot be reached: {error.message}")
                    if through and isinstance(error, (NetworkError, TransportError)) else error)

        def found(ips: "list[IP]", error: SpectreError | None) -> None:
            if error:
                on_done(None, ProxyError(f"Could not resolve proxy: {where}") if through else error)
                return
            ip, *others = ips

            def answered(reply: Any, problem: SpectreError | None) -> None:
                if not problem:
                    on_done((reply.status, reply.body.decode("utf-8", "replace")), None)
                elif others and isinstance(problem, (NetworkError, TransportError)):
                    found(others, None)
                else:
                    failed(problem)
            Fetch(self, ip, port, message, answered, timeout=300.0, **secure)
        self.resolver.resolve(where, found)


def proxy_address(text: str) -> tuple[str, int]:
    parts = split_url(text)
    if not parts or parts[2] != "/":
        raise ConfigurationError(f"{text!r} is not a proxy, which looks like http://10.0.0.5:3128")
    port = parts[1] if ":" in text.removeprefix("http://").rpartition("]")[2] else PROXY_PORT
    where = parts[0].strip("[]")
    return str(to_any(where)) if ":" in where else where, port
