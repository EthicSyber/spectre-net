"""HTTPS: certificates, who is believed, and what can go wrong."""
import pytest

from spectrenet import PC, Capture, CertificateAuthority, Monitor, Network, ProxyServer, Switch
from spectrenet.certificates import Certificate, self_signed
from spectrenet.clocks import EPOCH
from spectrenet.errors import CertificateError, ConfigurationError, ProxyError, TlsError

DAY = 86400


@pytest.fixture
def net():
    net = Network()
    net.add(Switch("sw"))
    for name, ip in (("web", "10.0.0.1/24"), ("pc", "10.0.0.2/24")):
        net.connect(net.add(PC(name, ip)), "sw")
    net["pc"].resolver.add_host("www.lab", "10.0.0.1")
    net.run(40)
    return net


def test_a_server_with_a_public_certificate(net):
    web, pc = net["web"], net["pc"]
    web.serve_https({"/": "hello", "/big": "x" * 200_000}, names=["www.lab", "10.0.0.1"])
    assert pc.http_get("https://www.lab/") == pc.http_get("https://10.0.0.1/") == (200, "hello")
    assert len(pc.http_get("https://www.lab/big")[1]) == 200_000
    got = []
    pc.start_http_get("https://www.lab/", lambda *a: got.append(a))
    net.run(1)
    assert got == [((200, "hello"), None)]
    assert pc.http_request("https://www.lab/", "HEAD").body == b""


def test_nobody_on_the_way_can_read_it(net):
    net["web"].serve_https({"/": "top secret"}, names="www.lab")
    with Capture(net) as tap:
        net["pc"].http_get("https://www.lab/")
    assert not any(b"secret" in f.raw or b"GET" in f.raw for f in tap.frames)
    assert "TLS: Client Hello (www.lab)" in str(tap) and "TLS: Application Data" in str(tap)
    assert any(f.protocol == "TLS" for f in tap.frames)


def test_who_is_believed(net, tmp_path):
    web, pc, office = net["web"], net["pc"], CertificateAuthority("Office CA")
    web.serve_https({"/": "1"}, 1001)
    web.serve_https({"/": "2"}, 1002, certificate=office.issue("www.lab"))
    web.serve_https({"/": "3"}, 1003, certificate=office.sub("Branch CA").issue("www.lab"))
    web.serve_https({"/": "4"}, 1004, names="other.lab")
    web.serve_https({"/": "5"}, 1005, names="*.lab")

    def problem(port, **options):
        with pytest.raises(CertificateError) as error:
            pc.http_get(f"https://www.lab:{port}/", **options)
        return error.value.details["reason"]
    assert [problem(p) for p in range(1001, 1005)] == ["self-signed", "unknown issuer", "unknown issuer", "wrong name"]
    assert pc.http_get("https://www.lab:1005/")[1] == "5"
    assert pc.http_get("https://www.lab:1001/", verify=False)[1] == "1"
    assert pc.http_get("https://www.lab:1002/", trust=(office.certificate,))[1] == "2"
    pc.trust(office)
    assert pc.http_get("https://www.lab:1002/")[1] + pc.http_get("https://www.lab:1003/")[1] == "23"
    again = Network.load(net.save(tmp_path / "lab.json"))
    again.run(40)
    assert again["pc"].http_get("https://www.lab:1003/")[1] == "3"


def test_certificates_end_and_clocks_go_wrong(net):
    web, pc = net["web"], net["pc"]
    web.serve_https({"/": "x"}, names="www.lab")
    for when, reason in ((EPOCH + 400 * DAY, "expired"), (EPOCH - 400 * DAY, "not yet valid")):
        pc.wall.set(when)
        with pytest.raises(CertificateError) as error:
            pc.http_get("https://www.lab/")
        assert error.value.details["reason"] == reason


def test_http_and_https_mixed_up(net):
    web, pc = net["web"], net["pc"]
    web.serve_http({"/": "plain"})
    web.serve_https({"/": "x"}, names="www.lab")
    with pytest.raises(TlsError, match="not TLS"):
        pc.http_get("https://www.lab:80/")
    status, text = pc.http_get("http://www.lab:443/")
    assert status == 400 and "HTTPS port" in text
    with pytest.raises(ConfigurationError, match="not both"):
        web.serve_https(names="a.lab", certificate=self_signed("a.lab"))
    with pytest.raises(ConfigurationError, match="private key"):
        web.serve_https(certificate=Certificate.read(self_signed("a.lab").pem))
    for bad in ("nothing", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"):
        with pytest.raises(ConfigurationError):
            Certificate.read(bad)


def test_through_a_proxy(net):
    proxy = net.add(ProxyServer("proxy", "10.0.0.3/24"))
    net.connect(proxy, "sw")
    net.run(40)
    net["web"].serve_https({"/": "hello"}, names="10.0.0.1")
    pc = net["pc"]
    pc.set_proxy("http://10.0.0.3:3128")
    assert pc.http_get("https://10.0.0.1/") == (200, "hello")
    assert "TCP_TUNNEL/200" in proxy.web.log[-1] and "CONNECT 10.0.0.1:443" in proxy.web.log[-1]
    with pytest.raises(ProxyError, match="403"):
        pc.http_get("https://10.0.0.1:8443/")


def test_a_monitor_watches_it(net):
    eye = net.add(Monitor("eye", "10.0.0.4/24"))
    net.connect(eye, "sw")
    net.run(40)
    net["web"].serve_https({"/": "hello"}, names="10.0.0.1")
    net["web"].serve_https({"/": "hello"}, 444)
    eye.watch("https://10.0.0.1/", "http", name="good")
    eye.watch("https://10.0.0.1:444/", "http", name="bad")
    net.run(100)
    assert [a.name for a in eye.alerts] == ["bad"] and "self-signed" in str(eye.alerts[0])


def test_the_terminal(net):
    web, pc, office = net["web"], net["pc"], CertificateAuthority("Office CA")
    web.serve_https({"/": "hello", "/a.txt": "text"}, certificate=office.issue("www.lab"))
    pc.write_file("/home/user/ca.crt", office.certificate.pem)
    run = pc.terminal().execute
    assert "unable to get local issuer certificate" in run("curl https://www.lab/")
    assert "Unable to locally verify the issuer" in run("wget https://www.lab/")
    assert "issuer: CN=Office CA" in run("curl -v --cacert ca.crt https://www.lab/")
    assert run("curl -k https://www.lab/").endswith("hello")
    run("sudo cp ca.crt /usr/local/share/ca-certificates/office.crt")
    assert "1 added, 0 removed" in run("sudo update-ca-certificates")
    assert run("curl -sS https://www.lab/").endswith("hello")
    assert "'a.txt' saved [4/4]" in run("wget https://www.lab/a.txt") and run("cat a.txt").endswith("text")
    assert "'a.txt.1' saved" in run("wget https://www.lab/a.txt")
    run("sudo rm /usr/local/share/ca-certificates/office.crt")
    assert "0 added, 1 removed" in run("sudo update-ca-certificates")
    assert "curl: (60)" in run("curl https://www.lab/")


def test_windows(net):
    web, office = net["web"], CertificateAuthority("Office CA")
    web.serve_https({"/": "hello"}, certificate=office.issue("10.0.0.1"))
    pc = net.add(PC("win", "10.0.0.9/24", os="windows"))
    net.connect(pc, "sw")
    net.run(40)
    pc.write_file("/home/user/ca.crt", office.certificate.pem)
    run = pc.terminal().execute
    assert "SEC_E_UNTRUSTED_ROOT" in run("curl https://10.0.0.1/")
    assert '"Office CA" added to store' in run("certutil -addstore Root ca.crt")
    assert run("curl https://10.0.0.1/").endswith("hello")
    run('certutil -delstore Root "Office CA"')
    assert "curl: (60)" in run("curl https://10.0.0.1/")
