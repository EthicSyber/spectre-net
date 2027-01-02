# Changelog

## 0.18.0

**New**

- [Virtual machines](docs/virtual.md) from the command line: `virsh`, `virt-install`, `virt-clone` and `qemu-img` on Linux, Hyper-V in PowerShell on Windows, and
  `multipass` on all three systems. Every machine is a whole computer with a disk, a console, snapshots and a network card. In Python they are in `pc.vms`.
- Networks for them: NAT, isolated, bridges on the real card (`ip link add br0 type bridge`, `brctl`, `bridges:` in netplan), and virtual switches on Windows.
- cloud-init: accounts, keys, packages, files and commands for the first start of a machine.
- [A cloud](docs/cloud.md), the device `Cloud`: private networks, route tables, internet and NAT gateways, security groups, machines, key pairs, images, public addresses, buckets with
  files and web sites, people with policies, and a log of who asked for what.
- The command `aws` on Linux, Windows and a Mac, with `configure`, profiles, `--query`, and JSON, YAML, text and table output. Requests are signed and go over HTTPS.
- The sample labs `virtual` and `cloud`, with five challenges on the website.
- Events `vm.started`, `vm.stopped`, `cloud.machine`, `cloud.asked` and `cloud.refused`. Errors `VirtualizationError` and `CloudError`.
- `http_request` takes `timeout` and `connect_timeout`, and `curl` knows `--connect-timeout`.
- `PasswordAuthentication no` in `/etc/ssh/sshd_config` or `sshd_config.d` is obeyed.

**Fixed**

- The shell took `{a,b}` apart inside quotes when they began in the middle of a word, and did not expand braces inside braces.
- `named-checkzone` looks up computers outside the zone, as the real one does, and says so when they have no address. It also compares the addresses of name
  servers in parts that were given away, and knows `-i`.
- `curl -m` is obeyed, and `curl -s` keeps quiet about failures.


## 0.17.0

**New**

- [DNS and its logs](docs/dns.md): zones, root servers, referrals, caching and backup servers that copy zones and hear of changes (`add_zone`,
  `use_roots`, `serve_dns(recursion=True)`). SRV, CAA and SOA records, EDNS, and answers over TCP when they are long.
- A DNS log of who asked for what: in `/var/log/named/query.log` or the journal on Linux, in `dns.log` on Windows, and in `dns_server.questions`.
- BIND's files on Linux and Mac: `/etc/bind/named.conf` and zone files decide what the server does. `rndc`, `named-checkconf` and `named-checkzone`.
- A DNS server on Windows: `Install-WindowsFeature DNS` and the DnsServer commands of PowerShell for zones, records, forwarders, the cache and the log.
- `dig`, `host` and `nslookup` say what the real ones say, compared with BIND 9.18 line by line: `+trace`, `+multiline`, `axfr`, `-type=`, several questions at once,
  and `nslookup` on its own, which keeps asking.
- `ip dns server` and `clear host *` on Cisco routers and switches.
- The sample lab `dns`, with three challenges on the website.
- Events `dns.transfer` and `dns.copied`.

**Changed**

- `dig` also shows the EDNS lines and who is in charge, as the real one does.
- A server with `recursion=True` or zones says REFUSED where it may not answer. `serve_dns` with names and a `forwarder` works as before.

**Fixed**

- `sudo su` and `sudo bash` stayed who they were. Now they become root until `exit`.
- `resolvectl query` and `apt` say again that a name does not exist or that no server answered.
- `pgrep '*'` stopped the terminal with a Python error.
- `no ip host NAME ADDRESS` works, and parameters of PowerShell commands may have digits in their names.

## 0.16.0

**New**

- [Operating systems](docs/systems.md): computers run a simulated Linux, Windows or macOS (`PC(..., os="macos")`), with a disk, files that belong
  to somebody, accounts, `sudo`, services, processes, logs, `cron` and a restart. `pc.system` has all of it from Python.
- A real shell on Linux and Mac: scripts, variables, arrays, loops, functions, pipes, `sed`, `awk`, `find` and about 200 commands. Compared with
  bash and the GNU tools, script by script.
- Windows has a command prompt with batch files and PowerShell with objects, and its own `sc`, `net`, `reg`, `icacls`, `netsh` and `winget`.
- Programs come over the network: `serve_packages`, `apt`, `brew` and `winget`. `nginx` and `apache2` can be installed and serve `/var/www/html`.
- Network settings live in files, such as `/etc/netplan` and `/etc/hosts`, and count again after a restart.
- [Saved configurations](docs/saving.md): `dir` for `flash:`, `nvram:` and `system:`, `show file systems`, `show bootvar`, `mkdir`, `rename`, `verify`,
  `archive`, `show archive config differences` and `configure replace` in Cisco style, and `flash:startup-config` on Arista.
- Juniper: `load`, `save`, the rescue configuration, `file list`, `file show`, `file copy`, `show system rollback`, `request system zeroize`. MikroTik: `/export file=`, `/import`,
  `/system backup`, `/system reset-configuration` and `/file`.
- `save_configuration` and `start_over` on routers and switches, `restart` on computers.
- The sample lab `systems`, with three challenges on the website.

**Changed**

- Each system only knows its own commands: `ls` is none on Windows, and `ip` is none on a Mac. Linux still takes the Windows names of some.
- Files that belong to the system need `sudo`, as in `echo "10.0.0.9 box" | sudo tee -a /etc/hosts`. From Python, `write_file` may do everything.
- Somebody who signs in over SSH has a home folder of their own, such as `/home/ada`, instead of sharing `/home/user`.
- Files on routers and switches are kept in lab files, and so is what Juniper devices can roll back to.
- A Cisco-style firewall forgets what was not saved when it is reloaded, like a router.
- `show system commit` on Juniper starts with the configuration that counts now.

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
