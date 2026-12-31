# Changelog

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
