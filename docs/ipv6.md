# IPv6

Everything that works with IPv4 works with IPv6 too, on Cisco-style devices, firewalls, home routers, computers, phones,
printers and cameras. Two of the sample labs, `internet` and `branches`, go on working when IPv4 is switched off.

Computers need no settings. They make an address from what the router tells them, and when a name has both kinds of
address they try IPv6 first. `curl -4` and `ping -4` ask for the old kind.

## Routers that find each other

OSPF version 3 is switched on per interface. BGP keeps its neighbours in one place and asks which of them should hear
about IPv6.

```python
from spectrenet import Network, PC, Router

net = Network()
for n in (1, 2):
    r = net.add(Router(f"r{n}", 2))
    r.configure(f"""
        ipv6 unicast-routing
        interface g0/0
         ipv6 address 2001:db8:0::{n}/64
         ipv6 ospf 1 area 0
         no shutdown
        interface g0/1
         ipv6 address 2001:db8:{n}::1/64
         ipv6 ospf 1 area 0
         no shutdown
        ipv6 router ospf 1
         router-id {n}.{n}.{n}.{n}""")
    net.connect(net.add(PC(f"pc{n}")), f"r{n}:g0/1")
net.connect("r1:g0/0", "r2:g0/0")
net.run(60)
print(net["pc1"].ping(net["pc2"].ip6()[0]))
print(net["r1"].terminal().run("enable\nshow ipv6 route ospf\nshow ipv6 ospf neighbor"))
```

A router without any IPv4 address needs a `router-id`, because that is still written like an IPv4 address.

```
router bgp 65010
 bgp router-id 1.1.1.1
 neighbor 2001:db8:51::1 remote-as 64601
 address-family ipv6
  neighbor 2001:db8:51::1 activate
  network 2001:db8:10::/64
```

`show bgp ipv6 unicast`, `show bgp ipv6 unicast summary` and `show ipv6 route` tell what came of it.

## Addresses from a server

A router tells computers in its advertisements where to ask. With `ipv6 nd managed-config-flag` they ask for an address as
well, with `ipv6 nd other-config-flag` only for name servers and the like.

```
ipv6 dhcp pool DESKS
 address prefix 2001:db8:10::/64
 dns-server 2001:db8:10::53
 domain-name example.com
interface g0/0
 ipv6 nd managed-config-flag
 ipv6 dhcp server DESKS
```

`ipv6 dhcp relay destination ADDRESS` passes the questions on to a server elsewhere, and a PC becomes that server with
`pc.serve_dhcp6("2001:db8:10::/64", dns="2001:db8:10::53")`. On a PC, `dhclient -6` and `ipconfig /renew6` ask again.

Providers lend whole networks to their customers. The provider keeps a pool:

```
ipv6 local pool LENT 2001:db8:100::/40 56
ipv6 dhcp pool HOMES
 prefix-delegation pool LENT
```

A `HomeRouter` borrows one by itself. A router does it with `ipv6 dhcp client pd WAN` on the side of the provider, and
`ipv6 address WAN ::1:0:0:0:1/64` on the side of the home. When the line goes down, the computers lose those addresses again.

## Who may pass

```
ipv6 access-list STAFF
 permit tcp 2001:db8:b::/64 any eq www
 permit udp 2001:db8:b::/64 any eq domain
 deny ipv6 any any log
interface g0/0
 ipv6 traffic-filter STAFF in
```

Looking for neighbours is allowed without a line for it, until you write `deny ipv6 any any` yourself. Then it needs
`permit icmp any any nd-ns` and `permit icmp any any nd-na` above that, a classic trap. `ipv6 access-class NAME in` guards the
lines people sign in on.

Nothing is translated, so every computer has an address that the whole internet can reach. What keeps strangers out is the
firewall, or the home router, which lets in only answers. `home.open_port(80, "2001:db8:100::5")` makes an exception.

## Try it in the sample labs

`spectre-net internet`, then `use pc1` and `traceroute -6 www.example.net`. The same page opens from everywhere by its name.
Compare `show ip nat translations` on r1 before and after `curl -4 http://www.example.net/`: only IPv4 needs them.

`spectre-net branches`, then `use pc2` and `traceroute -6 server.example.com`. It goes through a tunnel to
`gw1`. Type `exit`, `unplug gw1 isp1` and `wait 60`, and trace it again: OSPF has moved to the slower tunnel to `gw2`.
`plug gw1 isp1` and `wait 90` bring the quick way back.
