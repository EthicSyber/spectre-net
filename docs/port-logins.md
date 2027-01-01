# Logins on switch ports

A free wall socket is an open door. With 802.1X a switch keeps a port shut until whoever is on it has signed in, and lets a login
server decide. The same login can choose the VLAN.

## Try it in the wireless office

```
spectre-net wireless
lab> wait 30
lab> use desk1
user@desk1:~$ ping -c 1 10.0.10.5
user@desk1:~$ wpa_supplicant -D wired -i eth0 -c wired.conf
user@desk1:~$ curl http://server.office.lab/
<h1>Staff notice board</h1>
```

Nobody has signed in at `desk1` yet, so its port puts it with the guests, who only get to the internet. The file `wired.conf` holds
the login of grace. After it `desk1` is in the staff VLAN, with a new address. `wpa_cli status` shows how it stands, and
`wpa_cli logoff` signs out. On `core`, `show authentication sessions` lists who is on which port.

## Set it up

Three parts: a switch that asks, a computer that answers, and a login server that knows the people.

```python
from spectrenet import Network, PC, Switch

net = Network()
sw = net.add(Switch("sw1"))
server, pc = net.add(PC("server", "10.0.0.5/24")), net.add(PC("pc", "10.0.0.10/24"))
net.connect(server, "sw1:g0/1")
net.connect(pc, "sw1:g0/2")
sw.configure("interface vlan 1\n ip address 10.0.0.2 255.255.255.0\n no shutdown\n"
             "interface range g0/1 - 8\n spanning-tree portfast")

logins = server.serve_radius({"anna": "correct horse"}, secret="between-us")
logins.add("bob", "battery staple", vlan=20)                      # his computer goes to VLAN 20, wherever he sits
sw.ask_radius("10.0.0.5", "between-us")                           # the switch has to reach it, so it needs an address
sw.port_login("g0/2")
net.run(5)

print(pc.ping("10.0.0.5", 1).received)                            # 0
pc.sign_in("anna", "correct horse")                               # a wrong password raises PortLoginError
print(pc.ping("10.0.0.5", 1).received)                            # 1
```

The same on the switch, in the style of Cisco IOS:

```
aaa new-model
aaa authentication dot1x default group radius
aaa authorization network default group radius
radius server LOGIN
 address ipv4 10.0.0.5 auth-port 1812 acct-port 1813
 key between-us
dot1x system-auth-control
interface GigabitEthernet0/2
 authentication port-control auto
 dot1x pae authenticator
```

Without the `authorization network` line the switch ignores the VLAN that comes with a login, a classic trap. `aaa new-model` also
changes who may use the switch itself: Telnet and SSH ask for a local account from then on.

## Printers, guests and phones

| For | Python | On the port |
|---|---|---|
| A printer, which can't sign in | `port_login("g0/3", mab=True)` and `logins.add_device(printer["eth0"].mac)` | `mab` |
| Somebody who never answers | `guest_vlan=20` | `authentication event no-response action authorize vlan 20` |
| A wrong password | `fail_vlan=20` | `authentication event fail action authorize vlan 20` |
| No login server answers | `dead_vlan=20` | `authentication event server dead action authorize vlan 20` |
| A phone with a PC behind it | `host_mode="multi-domain", mab=True` and `add_device(phone.lan.mac, voice=True)` | `authentication host-mode multi-domain` |
| Several computers on a hub | `host_mode="multi-auth"`, where each signs in, or `"multi-host"`, where one is enough | `authentication host-mode ...` |

* The switch first asks for a login three times, 30 seconds apart. So a printer waits a minute and a half, unless you set
  `authentication order mab dot1x` or a shorter `dot1x timeout tx-period`.
* A MAC address is no secret. Whoever copies the printer's gets in as the printer.
* On a port for one computer, a second one shuts it (`authentication violation shutdown`). `errdisable recovery cause security-violation`
  opens it again after a while.
* When a PC behind a phone leaves, the switch can't see it. The phone tells it.
* Ports in a VLAN chosen by a login show it in `show vlan brief`, and not in the configuration.
* `authentication open` asks for logins and lets everything through, to find out who would be locked out.

`net.on("dot1x.*", print)` tells you who came in, who was refused, and why.

The login itself is EAP-pwd. Computers also answer a server that wants MD5. Certificates (EAP-TLS) and PEAP are left out, and so are
trunk ports, MACsec, and access lists sent by the login server. Only switches in the style of Cisco ask for logins on ports.
