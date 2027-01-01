# HTTPS and certificates

Web servers in the simulator speak HTTPS, with TLS 1.3, real keys and real certificates. A recording shows who talks to whom
and nothing of what they say, and a real `curl` or browser understands the other end.

## Try it in the sample office

```
spectre-net
lab> use pc1
user@pc1:~$ curl https://www.office.lab/
<h1>Office intranet, in private</h1>
```

The office signs its own certificates. `pc1` knows its authority, and `pc2`, the Windows computer, does not, so there the same
command ends with `The certificate chain was issued by an authority that is not trusted`. Two ways out:

* `curl -k https://www.office.lab/` looks the other way. It is still encrypted, but you can't be sure by whom.
* `curl -o ca.pem http://www.office.lab/ca.pem`, then `certutil -addstore Root ca.pem`, makes `pc2` trust the office for good.

On Linux the second way is `sudo cp ca.pem /usr/local/share/ca-certificates/office.crt` and `sudo update-ca-certificates`.
`curl -v` shows the handshake and the certificate, and `curl --cacert ca.pem` trusts somebody for one visit.

## From Python

```python
from spectrenet import CertificateAuthority, Network, PC

net = Network()
web = net.add(PC("web", "10.0.0.1/24"))
pc = net.add(PC("pc", "10.0.0.2/24"))
net.connect(web, pc)

web.serve_https({"/": "hello"}, names=["10.0.0.1"])              # signed by a public authority that every device knows
print(pc.http_get("https://10.0.0.1/"))                          # (200, 'hello')

office = CertificateAuthority("Office CA")
web.serve_https({"/": "staff only"}, 8443, certificate=office.issue("10.0.0.1", days=90))
pc.trust(office)                                                 # without this: CertificateError
print(pc.http_get("https://10.0.0.1:8443/"))
```

* With neither `names` nor a `certificate`, the server signs its own, and visitors refuse it unless they ask with `verify=False`.
* `office.sub("Branch CA")` is an authority below another one. The server sends both certificates along.
* `issue(..., days=1, begins=...)` makes one that runs out, or that is not valid yet. Devices go by their own clock, so one with a
  wrong clock refuses good certificates too.
* `certificate.pem` and `certificate.key.pem` are texts that OpenSSL reads.

What can go wrong raises `CertificateError` or `TlsError`, with the reason: an unknown authority, a date, or another name than the
one you asked for. Both are in the tree under `SpectreError`.

## What to expect

* A page takes one more round trip than with HTTP, for the handshake. On a line around the world you can feel it.
* A proxy only learns the name of the server. The browser asks it with `CONNECT` and talks through it, so it keeps no copies.
* The events `tls.established` and `tls.failed` tell you about each connection.
* A monitor can watch `https://` addresses, and raises an alert when the certificate runs out.

Left out: TLS 1.2 and older, certificates of visitors, revoked certificates, resumed sessions, HTTP/2, and HTTPS on the load
balancer. The encryption is real, but written to be read, not to protect real data.
