"""HTTPS and certificates against OpenSSL, curl and wget."""
import re
import time

import pytest

from spectrenet import PC
from spectrenet.certificates import CertificateAuthority, self_signed
from spectrenet.errors import CertificateError

DAY = 86400
pytestmark = pytest.mark.needs("openssl", "curl", "wget")


@pytest.fixture
def pair(live):
    """Our computer and a real one on one cable. Real programs go by the real time, so ours does too."""
    pc = live.add(PC("pc", "10.0.0.1/24"))
    host = live.host("real")
    live.wire("pc:eth0", host, address="10.0.0.2/24")
    live.run(1)
    pc.wall.set(time.time())
    return pc, host


def authority(name="Office CA"):
    return CertificateAuthority(name, begins=time.time() - DAY)


def issue(ca, *names, days=30, ago=1):
    return ca.issue(*names, days=days, begins=time.time() - ago * DAY)


def test_openssl_reads_our_certificates(pair):
    _, host = pair
    ca = authority()
    mid = ca.sub("Middle CA", begins=time.time() - DAY)
    own, far = issue(ca, "www.example.net", "10.0.0.1", "2001:db8::1"), issue(mid, "shop.example.net")
    for name, text in (("ca", ca.certificate.pem), ("own", own.pem), ("key", own.key.pem), ("mid", mid.certificate.pem),
                       ("far", far.pem)):
        host.file(f"{name}.pem", text)
    assert "own.pem: OK" in host.run("openssl verify -x509_strict -CAfile ca.pem -verify_hostname www.example.net own.pem")
    assert "own.pem: OK" in host.run("openssl verify -x509_strict -CAfile ca.pem -verify_ip 2001:db8::1 own.pem")
    assert "far.pem: OK" in host.run("openssl verify -x509_strict -CAfile ca.pem -untrusted mid.pem far.pem")
    assert "Key is valid" in host.run("openssl pkey -in key.pem -noout -check")
    shown = host.run("openssl x509 -in own.pem -noout -fingerprint -sha256")
    assert own.fingerprint in shown


def test_real_browsers_visit_our_server(pair):
    pc, host = pair
    ca = authority()
    mid = ca.sub("Middle CA", begins=time.time() - DAY)
    big = "0123456789" * 30_000
    pc.serve_https({"/": "hello\n", "/big": big}, certificate=issue(mid, "10.0.0.1"))
    pc.serve_https({"/": "hello\n"}, 444, certificate=self_signed("pc", begins=time.time() - DAY))
    host.file("ca.pem", ca.certificate.pem)
    assert host.talk("curl -sS --cacert ca.pem https://10.0.0.1/") == "hello\n"
    assert host.talk("curl -sS --cacert ca.pem https://10.0.0.1/big", 60).strip() == big
    assert host.talk("wget -qO- --ca-certificate=ca.pem https://10.0.0.1/") == "hello\n"
    assert "verify ok" in host.talk("curl -svS --cacert ca.pem https://10.0.0.1/ 2>&1")
    assert "400 The plain" in host.talk("curl -s http://10.0.0.1:443/ 2>&1").replace("Bad Request</h1>\n", "") or \
        "HTTPS port" in host.talk("curl -s http://10.0.0.1:443/")
    out = host.talk("echo | openssl s_client -connect 10.0.0.1:443 -CAfile ca.pem -servername shop.example 2>&1")
    assert "TLSv1.3" in out and "Verify return code: 0 (ok)" in out


def test_openssl_changes_its_keys(pair):
    """KeyUpdate in the middle of a connection."""
    pc, host = pair
    pc.serve_https({"/": "hello\n"}, certificate=self_signed("10.0.0.1", begins=time.time() - DAY))
    host.file("ask.sh", "(sleep 1; echo K; sleep 1; printf 'GET / HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n'; sleep 1)")
    assert "hello" in host.talk("sh ask.sh | openssl s_client -connect 10.0.0.1:443 2>&1", 15)


@pytest.mark.parametrize("key", ["ec -pkeyopt ec_paramgen_curve:P-256", "rsa:2048", "ed25519"])
def test_our_browser_visits_openssl(pair, key):
    pc, host = pair
    host.run(f"openssl req -x509 -newkey {key} -nodes -keyout key.pem -out cert.pem -subj /CN=real -days 2 "
             "-addext subjectAltName=IP:10.0.0.2,DNS:*.real.lab")
    host.file("page", "the page\n")
    host.serve("openssl s_server -key key.pem -cert cert.pem -port 443 -WWW", 443)
    with pytest.raises(CertificateError, match="self-signed"):
        pc.http_get("https://10.0.0.2/page")
    pc.trust((host.dir / "cert.pem").read_text())
    assert pc.http_get("https://10.0.0.2/page") == (200, "the page\n")
    pc.resolver.add_host("www.real.lab", "10.0.0.2")
    pc.resolver.add_host("a.b.real.lab", "10.0.0.2")
    assert pc.http_get("https://www.real.lab/page")[0] == 200
    with pytest.raises(CertificateError, match="not for a.b.real.lab"):
        pc.http_get("https://a.b.real.lab/page")


def test_our_browser_gets_a_large_page(pair):
    pc, host = pair
    host.run("openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -subj /CN=real -days 2")
    host.file("page", "0123456789" * 30_000)
    host.serve("openssl s_server -key key.pem -cert cert.pem -port 443 -WWW", 443)
    assert len(pc.http_get("https://10.0.0.2/page", verify=False)[1]) == 300_000


def same(text):
    text = re.sub(r"OpenSSL/\S+: |\d\d:\d\d:\d\d|\d{4}-\d\d-\d\d|[\d.]+ [KMG]?B/s|[‘’`']", "", text)
    return [line.strip() for line in text.splitlines() if line.strip() and "%" not in line]


CASES = {"self-signed": 443, "expired": 444, "too early": 445, "wrong name": 446, "unknown": 447, "not encrypted": 80}


@pytest.mark.parametrize("case", CASES)
def test_complaints_are_the_same(live, pair, case):
    """Our curl and wget say what the real ones say about the same server."""
    pc, host = pair
    ca, now = authority(), time.time()
    other = live.add(PC("other", "10.0.0.1/24"))
    twin = live.add(PC("twin", "10.0.0.3/24"))
    live.connect(other, twin)
    other.wall.set(now), twin.wall.set(now)
    certificates = {443: self_signed("10.0.0.1", begins=now - DAY), 444: issue(ca, "10.0.0.1", days=2, ago=5),
                    445: issue(ca, "10.0.0.1", ago=-3), 446: issue(ca, "www.example.net"),
                    447: issue(authority("Stranger"), "10.0.0.1")}
    port = CASES[case]
    for server in (pc, other):
        server.serve_http({"/": "x"})
        for number, one in certificates.items():
            server.serve_https({"/": "x"}, number, certificate=one)
    host.file("ca.pem", ca.certificate.pem)
    twin.write_file("/home/user/ca.pem", ca.certificate.pem)
    twin.trust(ca)
    terminal = twin.terminal()
    for real, ours in ((f"curl -sS --cacert ca.pem https://10.0.0.1:{port}/", None),
                       (f"wget -O x --ca-certificate=ca.pem https://10.0.0.1:{port}/", f"wget -O x https://10.0.0.1:{port}/")):
        assert same(terminal.execute(ours or real)) == same(host.talk(f"LC_ALL=C.UTF-8 {real} 2>&1"))
