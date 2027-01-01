# Signing in

Routers, switches, firewalls and PCs can have accounts and passwords, and you can work on one from another, over the
simulated network. The sessions are real: Telnet sends what you type as it is, and SSH agrees on keys and encrypts, so a
recording of either looks in Wireshark as it should.

## Try it in the sample office

```
spectre-net
lab> use pc1
user@pc1:~$ ssh admin@core
Are you sure you want to continue connecting (yes/no/[fingerprint])? yes
admin@core's password:
core#
```

The password is `office`, and it does not show while you type. `sw1`, `sw2` and `r1` let the same account in, so you never
have to get up from `pc1`. `exit` hangs up. From one device you can go on to the next: `ssh -l admin sw1` on a Cisco-style
one. There, `^^x` (typed as three characters) goes back without hanging up, and `resume` returns.

## Set up a router or switch

```python
from spectrenet import Network, PC, Router

net = Network()
r1 = net.add(Router("r1", {"g0/0": "10.0.0.1/24"}))
pc = net.add(PC("pc", "10.0.0.5/24"))
net.connect(pc, r1)
r1.configure("""
    enable secret boss
    username ada privilege 15 secret engine
    username eve secret looking
    ip domain-name lab.test
    crypto key generate rsa modulus 1024
    line con 0
     login local
    line vty 0 4
     login local
     transport input ssh""")
net.converge()

session = pc.ssh("10.0.0.1", "ada", "engine")
print(session.execute("show ip interface brief"))
session.close()
```

`r1.add_user("ada", "engine")` and `r1.serve_ssh()` do the same from Python on every vendor's devices, and
`pc.serve_ssh({"ada": "engine"})` opens a PC. `telnet=True` opens the old way in too. A wrong password raises
`SignInError`.

Until you set a password, a console stays open and nobody gets in over the network, as on real devices.

| | Accounts | Ways in |
|---|---|---|
| Cisco | `username ada privilege 15 secret engine`, `enable secret`, `line vty 0 4` with `password` and `login`, or `login local` | `transport input ssh telnet`, after `crypto key generate rsa` |
| Arista | `username ada privilege 15 secret engine` | SSH is on. `management telnet`, `no shutdown` |
| Juniper | `set system login user ada class super-user authentication plain-text-password` | `set system services ssh` |
| MikroTik | `/user add name=ada group=full password=engine` | both are on. `/ip service disable telnet` |
| Firewall | `username ada password engine privilege 15`, `aaa authentication ssh console LOCAL` | `ssh 10.0.0.0 255.255.255.0 inside` |
| Linux | `sudo adduser ada`, `passwd` | `sudo systemctl start ssh` |
| Windows | `net user ada engine /add` | `net start sshd` |
| Mac | `sudo sysadminctl -addUser ada -password engine` | `sudo systemsetup -setremotelogin on` |

`access-class 10 in` on the lines lets only some addresses knock. After ten quiet minutes a session is closed, and
`exec-timeout` changes that. A Linux PC can sign in with a key instead of a password: `ssh-keygen`, then
`ssh-copy-id ada@server`.

## One place for everybody's logins

```python
from spectrenet import Network, PC, Router, Switch

net = Network()
sw = net.add(Switch("sw1"))
sw.configure("interface range g0/1 - 3\n spanning-tree portfast")
r1 = net.add(Router("r1", {"g0/0": "10.0.0.1/24"}))
pc, server = net.add(PC("pc", "10.0.0.5/24")), net.add(PC("server", "10.0.0.9/24"))
for device in (r1, pc, server):
    net.connect(device, sw)
server.serve_tacacs("between-us").add("ada", "engine", privilege=15)      # or serve_radius(secret="between-us")
r1.serve_ssh({"spare": "wheel"})
r1.configure("""
    aaa new-model
    aaa authentication login default group tacacs+ local
    aaa authorization exec default group tacacs+ local
    tacacs server main
     address ipv4 10.0.0.9
     key between-us""")
net.on("login.*", print)
net.converge()
pc.ssh("10.0.0.1", "ada", "engine").close()
server.power_off()
pc.ssh("10.0.0.1", "spare", "wheel").close()                              # nobody answers, so the router's own accounts count
```

The accounts on the device only count when no server answers. If a server says no, it is no.

## Start again

`reload` starts a Cisco-style or Arista device again, which takes half a minute, and forgets what `write memory` did not
save. [Save a configuration](saving.md) has where each vendor keeps it, and how to go back to an older one. Before a change that could lock you out, type `reload in 5`. If all went well, `reload cancel`. `device.reload()` does
it from Python.

`copy running-config tftp:` keeps a copy on a PC that runs `serve_tftp()`, and `copy tftp: running-config` brings it back.

## Copy files

A computer that lets people in with SSH also lets them copy files. `scp` copies, and `sftp` opens a prompt of its own with
`ls`, `cd`, `get` and `put`.

```
scp notes.txt ada@server:               to ada's home folder there
scp -r ada@server:/var/www backup       a whole folder, to here
scp notes.txt ada@[2001:db8::5]:/tmp    an IPv6 address needs the brackets
sftp ada@server
```

From Python, with the same rules about passwords:

```python
from spectrenet import Network, PC

net = Network()
pc, server = net.add(PC("pc", "10.0.0.5/24")), net.add(PC("server", "10.0.0.9/24"))
net.connect(pc, server)
server.serve_ssh({"ada": "engine"})
net.on("copy.*", print)
with pc.sftp("10.0.0.9", "ada", "engine") as files:
    files.write("notes.txt", "remember the milk")
    print(files.list(), files.read("notes.txt"))
```

Routers and switches copy too: `copy running-config scp://ada:engine@10.0.0.9/r1.cfg`, or only `copy running-config scp:`, which
asks for the rest. `sftp:` and `tftp:` work the same way, and `flash:NAME` is the device's [own memory](saving.md), with `dir`, `more` and
`delete`. To fetch from a router instead, type `ip scp server enable` there and use an account with privilege 15:

```
scp -O ada@10.0.0.1:running-config r1.cfg
```

The `-O` asks for the older way of copying, the only one that routers know. Without it `scp` says "subsystem request failed",
as it does in front of many real devices. Copying a file to `running-config` adds its lines to what is there.

## About the passwords

Passwords are kept the way real devices keep them, and the encryption is real enough for OpenSSH and Wireshark. It is there
to learn from, not to protect real data. Do not use a password here that you use elsewhere.
