"""curl and wget, and which certificates a computer believes."""
from __future__ import annotations

import re
import time
from typing import TYPE_CHECKING, Callable

from ..addresses import is_any
from ..certificates import REASONS, Certificate
from ..errors import (CertificateError, ConfigurationError, DnsError, NetworkError, ProxyError, SpectreError, TcpRefusedError,
                      TcpTimeoutError, TcpUnreachableError, TerminalError, TlsError, TransportError)
from ..packets.http import HTTP_PORT, HTTPS_PORT, HttpMessage, is_secure, split_url
from ..tls import SUITE_NAME
from ..files import claimed
from ..layout import CERTIFICATES as LOCAL

if TYPE_CHECKING:
    from .host import HostTerminal
    from .server import ServerCommands

LONG = {"--proxy": "-x", "--cookie": "-b", "--cookie-jar": "-c", "--header": "-H", "--data": "-d", "--request": "-X",
        "--output": "-o", "--head": "-I", "--include": "-i", "--insecure": "-k", "--verbose": "-v", "--silent": "-s",
        "--show-error": "-S", "--max-time": "-m", "--connect-timeout": "-~"}
MORE = """
More details here: https://curl.se/docs/sslcerts.html

curl failed to verify the legitimacy of the server and therefore could not
establish a secure connection to it. To learn more about this situation and
how to fix it, please visit the web page mentioned above."""
SCHANNEL = {"wrong name": "SNI or certificate check failed: SEC_E_WRONG_PRINCIPAL (0x80090322) - The target principal name "
                          "is incorrect.",
            "expired": "SEC_E_CERT_EXPIRED (0x80090328) - The received certificate has expired.",
            "": "SEC_E_UNTRUSTED_ROOT (0x80090325) - The certificate chain was issued by an authority that is not trusted."}
NUMBERS = {"self-signed": 18, "self-signed chain": 19, "unknown issuer": 20, "expired": 10, "not yet valid": 9}
INSTALLED = "/etc/ssl/certs"


def _date(when: float) -> str:
    t = time.gmtime(when)
    return time.strftime("%b ", t) + f"{t.tm_mday:2d}" + time.strftime(" %H:%M:%S %Y GMT", t)


class WebCommands:
    def __init__(self, terminal: "HostTerminal", files: "ServerCommands") -> None:
        self.t, self.d = terminal, terminal.device
        self.read, self.write, self.path = files.read, files.write, files.path

    def commands(self) -> "dict[str, tuple[Callable[[list[str]], str], str]]":
        return {
            "curl": (self._curl, "fetch a web page (-i headers, -v details, -k any certificate, -x proxy, -o file)"),
            "wget": (self.wget, "save a web page in a file (-O file, -q quiet, --no-check-certificate)"),
            "update-ca-certificates": (self.update, f"believe the certificates in {LOCAL}"),
            "certutil": (self.certutil, "the same, Windows style (certutil -addstore Root FILE)"),
        }

    def _curl(self, args: "list[str]") -> str:
        out = self.curl(args)
        short = "".join(a[1:] for a in args if re.fullmatch("-[a-zA-Z]+", a))
        quiet = ("s" in short or "--silent" in args) and "S" not in short and "--show-error" not in args and "v" not in short
        if quiet and (failed := re.match(r"curl: \((\d+)\)", out)):
            raise self.t.plain("", int(failed[1]))
        return out

    def curl(self, args: "list[str]") -> str:
        options: "dict[str, list[str]]" = {}
        flags, urls, queue = "", [], list(args)
        while queue:
            arg = queue.pop(0)
            arg = LONG.get(arg, arg)
            if arg == "--cacert":
                options.setdefault(arg, []).append(queue.pop(0) if queue else "")
            elif re.fullmatch("-[a-zA-Z]*[xbcHdXom~]", arg):
                flags, arg = flags + arg[1:-1], "-" + arg[-1]
                if not queue:
                    return f"curl: option {'--connect-timeout' if arg == '-~' else arg}: requires parameter"
                options.setdefault(arg[1], []).append(queue.pop(0))
            elif arg.startswith("-"):
                flags += arg.lstrip("-") if not arg.startswith("--") else ""
            else:
                urls.append(arg)
        if len(urls) != 1:
            return "curl: try 'curl http://host/path'"
        url = urls[0]
        parts = split_url(url, secure=True)
        if not parts:
            return "curl: (3) URL rejected: only http:// and https:// addresses are supported"
        host, port, path = parts
        headers = {}
        for line in options.get("H", []):
            name, _, value = line.partition(":")
            headers[name.strip()] = value.strip()
        cookies = []
        for text in options.get("b", []):
            try:
                cookies += [text] if "=" in text else [
                    "=".join(line.split("\t")[5:7]) for line in self.read(text).splitlines()
                    if line.count("\t") == 6 and line.split("\t")[0] == host]
            except TerminalError:
                pass  # curl goes on without cookies too
        if cookies:
            headers["Cookie"] = "; ".join(cookies)
        body = "&".join(options.get("d", []))
        method = options.get("X", ["HEAD" if "I" in flags else "POST" if body else "GET"])[-1].upper()
        start = self.d.clock.now
        also: "tuple[Certificate, ...]" = ()
        if "--cacert" in options:
            name = options["--cacert"][-1]
            try:
                also = tuple(Certificate.read_all(self.read(name)))
            except SpectreError:
                pass
            if not also:
                return f"curl: (77) error setting certificate file: {name}"
        loud = "v" in flags
        limits: "dict[str, float | None]" = {}
        for name in "m~":
            text = options.get(name, ["0"])[-1]
            if not re.fullmatch(r"\d+(\.\d*)?|\.\d+", text):
                return f"curl: option {'--max-time' if name == 'm' else '--connect-timeout'}: expected a proper numerical parameter"
            limits[name] = float(text) or None

        def told(text: str, certificate: "Certificate | None" = None, answer: "HttpMessage | None" = None) -> str:
            return self._verbose(parts, method, headers, certificate, answer, is_secure(url), text) if loud else text

        def since() -> int:
            return round((self.d.clock.now - start) * 1000)

        try:
            answer = self.d.http_request(url, method, body, headers=headers, proxy=options.get("x", [None])[-1],
                                         verify="k" not in flags, trust=also, timeout=limits["m"] or 300.0, connect_timeout=limits["~"])
        except CertificateError as exc:
            return told(self._untrusted(exc, host), exc.details["certificate"])
        except TlsError as exc:
            return f"curl: (35) {self._broken(exc)}"
        except ProxyError as exc:
            if "status" in exc.details:
                return f"curl: (56) {exc.message}"
            if isinstance(exc.__cause__, (TransportError, NetworkError)):
                return f"curl: (7) {exc.message}"
            return f"curl: (5) {exc.message}"
        except DnsError:
            return f"curl: (6) Could not resolve host: {host.strip('[]')}"
        except TcpRefusedError:
            return (f"curl: (7) Failed to connect to {host.strip('[]')} port {port} after {since()} ms: "
                    "Couldn't connect to server")
        except (TransportError, NetworkError) as exc:
            if isinstance(exc, (TcpTimeoutError, TcpUnreachableError, NetworkError)):
                number = 28 if isinstance(exc, TcpTimeoutError) else 7
                if number == 28 and any(limit and since() >= limit * 1000 for limit in limits.values()):
                    return f"curl: (28) Connection timed out after {since()} milliseconds"
                return (f"curl: ({number}) Failed to connect to {host.strip('[]')} port {port} after {since()} ms: "
                        + ("Connection timed out" if number == 28 else "Couldn't connect to server"))
            return f"curl: (52) {exc.message}"
        if "c" in options:
            rows = [value.partition(";")[0].partition("=") for name, value in answer.headers
                    if name.lower() == "set-cookie"]
            if rows:
                self.write(options["c"][-1], "".join(f"{host}\tFALSE\t/\tFALSE\t0\t{k}\t{v}\n" for k, _, v in rows))
        text = answer.body.decode("utf-8", "replace")
        if "o" in options or "O" in flags:
            self._keep(options["o"][-1] if "o" in options else path.partition("?")[0].rpartition("/")[2], answer.body)
            text = ""
        if "i" in flags or "I" in flags:
            head = "\n".join([answer.start, *(f"{k}: {v}" for k, v in answer.headers)])
            text = f"{head}\n\n{text}"
        return told(text, getattr(answer.conn, "certificate", None), answer)

    def _untrusted(self, exc: CertificateError, host: str) -> str:
        reason = exc.details["reason"]
        if self.t.windows:
            return "curl: (60) schannel: " + SCHANNEL.get(reason, SCHANNEL[""]) + MORE
        if reason == "wrong name":
            return f"curl: (60) SSL: no alternative certificate subject name matches target host name '{host.strip('[]')}'{MORE}"
        return f"curl: (60) SSL certificate problem: {REASONS[reason]}{MORE}"

    def _broken(self, exc: TlsError) -> str:
        if self.t.windows:
            return ("schannel: next InitializeSecurityContext failed: SEC_E_INVALID_TOKEN (0x80090308) - "
                    "The token supplied to the function is invalid")
        reason = exc.details["reason"]
        if reason == "not tls":
            return "error:0A00010B:SSL routines::wrong version number"
        number = exc.details.get("alert")
        if number:
            return f"error:0A000{1000 + int(number):03X}:SSL routines::{'sslv3' if number in (40, 42) else 'tlsv1'} alert {reason}"
        return f"error:0A000126:SSL routines::{reason}"

    def _verbose(self, parts: "tuple[str, int, str]", method: str, headers: "dict[str, str]",
                 certificate: "Certificate | None", answer: "HttpMessage | None", secure: bool, text: str) -> str:
        """What -v adds: the lines with a star, and the headers that went out (>) and came in (<)."""
        host, port, path = parts
        bare = host.strip("[]")
        try:
            ip = answer.conn.remote[0] if answer else self.d.resolve(bare)
        except SpectreError:
            return text
        out = [] if is_any(bare) else [f"* Host {bare}:{port} was resolved."]
        out += [f"*   Trying {f'[{ip}]' if ip.version == 6 else ip}:{port}...",
                f"* Connected to {bare} ({ip}) port {answer.conn.remote[1] if answer else port}"]
        if secure:
            out += ["* ALPN: curl offers http/1.1", "* TLSv1.3 (OUT), TLS handshake, Client hello (1):",
                    *(f"* TLSv1.3 (IN), {what}:" for what in (
                        "TLS handshake, Server hello (2)", "TLS handshake, Encrypted Extensions (8)",
                        "TLS handshake, Certificate (11)", "TLS handshake, CERT verify (15)"))]
        if secure and not answer:
            return "\n".join([*out, "* TLSv1.3 (OUT), TLS alert, " + ("unknown CA (560):" if "issuer" in text or "self" in text
                                                                      else "certificate problem (554):"), "* Closing connection", text])
        if certificate:
            trust = self.d._trust(host)
            problem = certificate.problem(self.d.wall.time, trust.roots)
            match = certificate.covers(host)
            out += ["* TLSv1.3 (IN), TLS handshake, Finished (20):", "* TLSv1.3 (OUT), TLS handshake, Finished (20):",
                    f"* SSL connection using TLSv1.3 / {SUITE_NAME} / X25519 / id-ecPublicKey",
                    "* ALPN: server accepted http/1.1", "* Server certificate:", f"*  subject: CN={certificate.subject}",
                    f"*  start date: {_date(certificate.begins)}", f"*  expire date: {_date(certificate.ends)}",
                    *([] if not match else [f'*  subjectAltName: host "{bare}" matched cert\'s "{bare}"']),
                    f"*  issuer: CN={certificate.issuer}",
                    "*  SSL certificate verify ok." if not problem else
                    f"*  SSL certificate verify result: {REASONS[problem]} ({NUMBERS[problem]}), continuing anyway."]
        assert answer is not None
        name = host if port == (HTTPS_PORT if secure else HTTP_PORT) else f"{host}:{port}"
        sent = {"Host": name, "User-Agent": "spectre-net", **headers}
        out += [f"> {method} {path} HTTP/1.1", *(f"> {k}: {v}" for k, v in sent.items()), ">",
                f"< {answer.start}", *(f"< {k}: {v}" for k, v in answer.headers), "<"]
        return "\n".join([*out, *([text] if text else []), "* Closing connection"])

    def wget(self, args: "list[str]") -> str:
        target, quiet, check, urls, queue = "", False, True, [], list(args)
        while queue:
            arg = queue.pop(0)
            if arg in ("-O", "-qO"):
                quiet = quiet or arg == "-qO"
                if not queue:
                    return "wget: option requires an argument -- 'O'"
                target = queue.pop(0)
            elif arg.startswith(("-O", "-qO")):
                quiet, target = quiet or arg[1] == "q", arg.partition("O")[2]
            elif arg in ("-q", "--quiet"):
                quiet = True
            elif arg == "--no-check-certificate":
                check = False
            elif arg.startswith("-"):
                return f"wget: unrecognized option '{arg}'"
            else:
                urls.append(arg)
        if not urls:
            return "wget: missing URL\nUsage: wget [OPTION]... [URL]..."
        return "\n".join(filter(None, (self._wget(url, target, quiet, check) for url in urls)))

    def _wget(self, url: str, target: str, quiet: bool, check: bool) -> str:
        url = url if "://" in url else f"http://{url}"
        parts = split_url(url, secure=True)
        if not parts:
            return f"{url}: Unsupported scheme." if "://" in url and not url.startswith("http") else f"{url}: Invalid host name."
        host, port, path = parts
        bare, now = host.strip("[]"), lambda: time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(self.d.wall.time))
        usual = HTTPS_PORT if is_secure(url) else HTTP_PORT
        url = f"{'https' if is_secure(url) else 'http'}://{host}{f':{port}' * (port != usual)}{path}"
        out = [f"--{now()}--  {url}"]

        def end(*lines: str) -> str:
            return "" if quiet else "\n".join([*out, *lines])
        where, door = self.d.proxy if self.d.proxy and not self.d._skips_proxy(host) else (bare, port)
        try:
            ips = self.d.resolve_all(where)
        except DnsError:
            return end(f"Resolving {where} ({where})... failed: Name or service not known.",
                       f"wget: unable to resolve host address '{where}'")
        if not is_any(where):
            out.append(f"Resolving {where} ({where})... {', '.join(map(str, ips))}")
        shown = f"{f'[{where}]' if ':' in where else where}:{door}" if is_any(where) else \
            f"{where} ({where})|{ips[0]}|:{door}"
        trying, begun = f"Connecting to {shown}... ", self.d.clock.now
        try:
            answer = self.d.http_request(url, headers={"User-Agent": "Wget/1.21.4"}, verify=check)
        except CertificateError as exc:
            found, reason = exc.details["certificate"], exc.details["reason"]
            why = {"self-signed": "Self-signed certificate encountered.", "self-signed chain": "Self-signed certificate encountered.",
                   "expired": "Issued certificate has expired.", "not yet valid": "Issued certificate not yet valid.",
                   "unknown issuer": "Unable to locally verify the issuer's authority."}.get(reason)
            lines = [f"ERROR: cannot verify {bare}'s certificate, issued by 'CN={found.issuer}':", f"  {why}"] if why else []
            if not found.covers(host):
                lines.append(f"{'    ' if why else ''}ERROR: " + (
                    f"certificate common name '{found.subject}' doesn't match requested host name '{bare}'."
                    if not found.names or is_any(bare) else
                    f"no certificate subject alternative name matches\n\trequested host name '{bare}'."))
            return end(trying + "connected.", *lines, f"To connect to {bare} insecurely, use `--no-check-certificate'.")
        except TlsError as exc:
            return end(trying + "connected.", "OpenSSL: " + self._broken(exc), "Unable to establish SSL connection.")
        except (TransportError, NetworkError, ProxyError) as exc:
            cause = exc.__cause__ if isinstance(exc.__cause__, SpectreError) else exc
            if "status" in exc.details:
                return end(trying + "connected.", f"Proxy tunneling failed: {exc.message.rpartition(' ')[2]}",
                           "Unable to establish SSL connection.")
            reason = "Connection refused" if isinstance(cause, TcpRefusedError) else \
                "Connection timed out" if isinstance(cause, TcpTimeoutError) else \
                "No route to host" if isinstance(cause, TcpUnreachableError) else \
                "Network is unreachable" if isinstance(cause, NetworkError) else ""
            return end(f"{trying}failed: {reason}." if reason else f"{trying}connected.\nHTTP request sent, awaiting response... "
                                                                  "No data received.")
        said, kind = answer.start.partition(" ")[2], answer.get("Content-Type")
        out += [trying + "connected.", f"{'Proxy' if where != bare and not is_secure(url) else 'HTTP'} request sent, awaiting response... {said}"]
        if answer.status >= 400:
            return end(f"{now()} ERROR {answer.status}: {said.partition(' ')[2]}.")
        self._wait_for(answer.body)
        size, took = claimed(answer.body)[0], max(self.d.clock.now - begun, 1e-6)
        text = answer.body.decode("utf-8", "replace")
        name = target or path.partition("?")[0].rpartition("/")[2] or "index.html"
        if name == "-":
            return text if quiet else end(f"Length: {size}" + f" [{kind}]" * bool(kind), "Saving to: 'STDOUT'", "", text, "",
                                          f"{now()} ({_speed(size / took)}) - written to stdout [{size}/{size}]")
        number, free = 0, name
        while not target and self._there(free):
            number += 1
            free = f"{name}.{number}"
        self.t.disk.write_bytes(free, answer.body)
        return end(f"Length: {size}{_short(size)}" + f" [{kind}]" * bool(kind), f"Saving to: '{free}'", "",
                   f"{free[:20]:<20}100%[===================>] {_units(size):>7}  --.-KB/s    in {_took(took)}", "",
                   f"{now()} ({_speed(size / took)}) - '{free}' saved [{size}/{size}]")

    def _wait_for(self, body: bytes) -> None:
        """An image that stands for a much longer one takes as long as that would."""
        more = claimed(body)[0] - len(body)
        if more > 0:
            self.d.clock.run(more / 1.1e8)

    def _keep(self, name: str, body: bytes) -> None:
        self._wait_for(body)
        self.t.disk.write_bytes(name, body)

    def _there(self, name: str) -> bool:
        try:
            self.read(name)
            return True
        except SpectreError:
            return False

    # --- whom to believe -------------------------------------------------------------------
    def update(self, _: "list[str]") -> str:
        files, added, removed = self.d.files.own, 0, 0
        wanted = {path[len(LOCAL) + 1:-4].replace("/", "_"): data for path, data in files.data.items()
                  if path.startswith(LOCAL + "/") and path.endswith(".crt")}
        out = [f"Updating certificates in {INSTALLED}..."]
        for path in [p for p in files.data if p.startswith(INSTALLED + "/") and p.endswith(".pem")]:
            name = path[len(INSTALLED) + 1:-4]
            if wanted.get(name) != files.data[path]:
                for old in Certificate.read_all(files.data.pop(path).decode()):
                    self.d.trusted = [c for c in self.d.trusted if c != old]
                removed += name not in wanted
        for name, data in wanted.items():
            path = f"{INSTALLED}/{name}.pem"
            if path in files.data:
                continue
            try:
                found = Certificate.read_all(bytes(data).decode("utf-8", "replace"))
            except ConfigurationError:
                found = []
            if len(found) != 1:
                out.append(f"rehash: warning: skipping {name}.pem,it does not contain exactly one certificate or CRL")
                continue
            self.d.trust(*found)
            files.folders_to(INSTALLED)
            files.put(path, bytes(data))
            added += 1
        return "\n".join([*out, f"{added} added, {removed} removed; done.", "Running hooks in /etc/ca-certificates/update.d...",
                          "done."])

    def certutil(self, args: "list[str]") -> str:
        words = [a for a in args if a.lower() not in ("-f", "-user", "-enterprise")]
        what = words[0].lower().replace("/", "-") if words else ""
        if len(words) != 3 or what not in ("-addstore", "-delstore") or words[1].lower() != "root":
            raise TerminalError("use: certutil -addstore Root FILE, or certutil -delstore Root NAME")
        out = ['Root "Trusted Root Certification Authorities"']
        if what == "-addstore":
            try:
                found = Certificate.read_all(self.read(words[2].strip('"')))
            except TerminalError:
                found = None
            if not found:
                return "\n".join([*out, "CertUtil: -addstore command FAILED: " + (
                    "0x80070002 (WIN32: 2 ERROR_FILE_NOT_FOUND)\nCertUtil: The system cannot find the file specified."
                    if found is None else "0x80092009 (-2146885623 CRYPT_E_NO_MATCH)\nCertUtil: Cannot find the requested object.")])
            for one in found:
                again = one in self.d.trusted
                self.d.trust(one)
                out += ["Signature matches Public Key"] * one.signed_by(one)
                out.append(f'Certificate "{one.subject}" {"already in store" if again else "added to store"}.')
        else:
            name = words[2].strip('"')
            self.d.trusted = [c for c in self.d.trusted if name.lower() not in c.subject.lower()]
        return "\n".join([*out, f"CertUtil: {what} command completed successfully."])


def _units(n: float) -> str:
    for unit in ("", "K", "M"):
        if n < 1024:
            return f"{n:.0f}{unit}" if not unit or n >= 100 else f"{n:.2f}{unit}"
        n /= 1024
    return f"{n:.2f}G"


def _short(size: int) -> str:
    return f" ({_units(size)})" if size >= 1024 else ""


def _speed(rate: float) -> str:
    for unit in ("B/s", "KB/s", "MB/s"):
        if rate < 1024:
            break
        rate /= 1024
    else:
        unit = "GB/s"
    return f"{rate:.{0 if rate >= 99.5 else 1 if rate >= 9.95 else 2}f} {unit}"


def _took(seconds: float) -> str:
    return "0s" if seconds < 0.001 else f"{seconds:.3f}s" if seconds < 0.1 else f"{seconds:.1f}s"
