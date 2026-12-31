# Changelog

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
