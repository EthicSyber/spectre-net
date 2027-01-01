# Changelog

## 0.15.0

**New**

- [HTTPS](docs/https.md) with TLS 1.3 and real certificates: `serve_https`, `CertificateAuthority`, `trust`, `curl https://`, `wget`,
  `update-ca-certificates` and `certutil`. Compared with OpenSSL, curl and wget.
- [Logins on switch ports](docs/port-logins.md) (802.1X): `port_login`, `ask_radius` and `sign_in`, `add_device` for printers and phones,
  guest and other VLANs, the Cisco-style commands, and `wpa_supplicant` on PCs. Compared with wpa_supplicant, hostapd and FreeRADIUS.
- [Tools on every PC](docs/looking.md): `tcpdump`, `nmap`, `iperf3`, `ethtool`, and on Windows `pathping`, `getmac` and
  `Test-NetConnection`. `scan_ports`, `measure_speed` and `serve_speed_tests` from Python. Programs run in the background with `&`.
- TCP slows down when a line is full, with the rules of Linux (CUBIC), selective acknowledgements and window scaling.
- Several IPv4 addresses per interface on all devices: `add_ip`, `remove_ip`, `ip addr add`, and `secondary` on Cisco-style ones.
- `set_speed` and `speed 100` make a port slower.
- In the sample labs, the `office` server has HTTPS, and `wireless` has `desk1`, whose port asks for a login.
- Events `tls.established`, `tls.failed`, `dot1x.started`, `dot1x.accepted`, `dot1x.refused`, `dot1x.ended`, `dot1x.violation`,
  `dot1x.signed_in` and `dot1x.sign_in_failed`. Errors `TlsError`, `CertificateError` and `PortLoginError`.

**Changed**

- Large downloads over slow or lossy lines take as long as they would in reality, which is often longer than before.
- OSPF announces every address of a loopback interface.

## 0.14.0

**New**

- [IPv6 everywhere](docs/ipv6.md): OSPF version 3, BGP for IPv6, access lists, DHCPv6 with relays and networks lent to
  customers, and IPv6 on firewalls, home routers, phones, printers and cameras.
- The sample labs `internet` and `branches` run IPv6 next to IPv4, and go on working without IPv4.
- [Copying files](docs/signing-in.md#copy-files) over SSH: `scp` and `sftp` on computers, `pc.sftp(...)` from Python, `copy` to and
  from `scp:` and `sftp:` on routers and switches, and `ip scp server enable`. Compared with OpenSSH.
- Routers and switches have flash memory: `copy ... flash:NAME`, `dir`, `more` and `delete`.
- `serve_dhcp6`, `ask_dhcp6`, `HomeRouter.open_port` and `close_port`, `ip6=` and `gateway6=` for phones, printers and cameras.
- Events `dhcp6.leased`, `dhcp6.bound`, `dhcp6.failed`, `dhcp6.refused`, `dhcp6.expired`, `dhcp6.released`, `dhcp6.exhausted`,
  `dhcp6.relayed`, `copy.stored` and `copy.read`.

**Changed**

- Home routers, firewalls, phones, printers and cameras have IPv6 switched on, as most are sold today. A home router only
  uses it when the provider offers it, and `ipv6=False` turns it off.
- In the sample labs `internet` and `branches`, names lead to IPv6 addresses first. `curl -4` and `ping -4` show the IPv4 way.

**Fixed**

- A single command over SSH waits for its answer when a real computer needs a moment to think.
- A home router asks its next DNS server when the first one stays silent.

## 0.13.0

**New**

- [Signing in](docs/signing-in.md): accounts, passwords and lines on Cisco, Arista, Juniper and MikroTik devices, firewalls
  and PCs. `add_user`, `serve_ssh`, `ssh` and `telnet` from Python, `ssh`, `telnet` and `ssh-keygen` at the prompt.
- Telnet and SSH over the simulated network, from any device to any other, and compared with OpenSSH.
- Company logins for routers and switches: `serve_tacacs`, and `serve_radius` with a `privilege` for each person.
- `reload`, `reload in`, `copy` to and from a TFTP server (`serve_tftp`), `| include`, `| exclude`, `| begin`, `| section`
  and `| count`, `show inventory`, `show interfaces description`, `show users`, `show line` and more.
- The sample office can be looked after from `pc1`: `ssh admin@core`, password `office`.
- Events `login.accepted`, `login.refused`, `ssh.enabled`, `config.changed`, `tacacs.verdict`, `tacacs.ignored` and
  `tftp.stored`.

**Changed**

- A device answers `show running-config` with its `line` settings too.
- `enable` asks for a password when there is one. A terminal that waits for a password says so in `terminal.hidden`.

## 0.12.0

**New**

- Names of your own for devices, commands and words: `Names`, `Network(names=...)`, `net.names` and `net.create`.
- `start_ping`, `start_traceroute` and `start_http_get` return at once and call you when they are done. They work in game
  loops and event handlers.
- `net.save` keeps device types of your own, with the attributes in their `saved_fields`.
- Editors and type checkers see the type hints.
- Tested on Python 3.14 and 3.15 too.

**Better**

- Large networks no longer freeze when all PCs look for an IPv6 router at the same moment. They now ask at slightly
  different times, as real computers do.

**Renamed.** The old names still work and give a `DeprecationWarning`. They go away in 2.0.

| Before | Now |
| --- | --- |
| `PC.watch()` | `PC.watch_camera()` |
| `LoadBalancer.share()` | `LoadBalancer.share_address()` |
| `interfaces=` of `Router`, `Firewall`, `PC`, `VpnGateway`, `Internet` | `ports=` |
| `address=` of `AccessPoint` | `ip=` |
| `share=` of `VpnGateway` | `share_internet=` |
| events `neighbour.learned`, `neighbour.failed`, `neighbour.lost` | `ndp.learned`, `ndp.failed`, `ndp.lost` |
| event `firewall.logged` | `firewall.rule` |
| event `oven` | `microwave.power` |
| `came_in`, `goes_out` of `connection.*` and `firewall.rule` | `in_interface`, `out_interface` |
| `name` of `printer.job` and `printer.printed` | `document` |
| `name` of `tftp.request` | `file` |
| `name` of `neighbor.found` | `neighbor` |
| `name` of `monitor.alert` and `monitor.recovered` | `watch` |

A handler for `"*"`, or for a family such as `"firewall.*"`, gets the new event names.
