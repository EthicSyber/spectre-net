# DNS and its logs

DNS turns names into addresses. Here it works the way it does outside: root servers, servers for each zone, backup servers with copies,
servers that remember answers, and a log of every question.

`spectre-net dns` opens a small internet of names:

```text
lab> use ada
user@ada:~$ dig +trace www.office.test
.                86337  IN  NS  a.root.test.
test.            86400  IN  NS  ns.tld.test.
office.test.     86400  IN  NS  ns1.office.test.
www.office.test. 600    IN  A   198.51.100.80
```

Each line is the answer of another server. That one server asked them all, and the office's own `resolver` does the same for everybody else.

## Look through a DNS log

`resolver` writes down who asked for what:

```text
user@resolver:~$ tail -2 /var/log/named/query.log
01-Jan-2026 00:04:53.367 queries: info: client @0x7f21f3b0c197 10.0.0.102#49160 (7c2a408d96f7e3.badname.test): query: 7c2a408d96f7e3.badname.test IN A + (10.0.0.53)
01-Jan-2026 00:05:00.012 queries: info: client @0x7f59bc001b37 10.0.0.100#49155 (www.office.test): query: www.office.test IN A + (10.0.0.53)
```

After `client` come the address and port of the one who asked. After `query:` comes what they wanted. `+` means "find it out for me", `-` means
"only what you know", `E` is EDNS, `T` is TCP and `K` is a cookie. The address at the end is the server's own.

Ordinary tools read it:

```bash
awk '{print $7}' query.log | cut -d'#' -f1 | sort | uniq -c    # how many questions from whom
grep badname query.log                                         # everything about one name
tail -f query.log                                              # what comes in now
```

A computer that asks for a new, meaningless name every minute is a classic sign of malware. Which one is it, and what on it does that?

## Turn the log on

| Server | How | Where it goes |
|---|---|---|
| Linux, for now | `sudo rndc querylog on` | `journalctl -u named`, `/var/log/syslog` |
| Linux, for good | `logging { … }` in `/etc/bind/named.conf.local`, below | a file of your choice |
| Windows | `Set-DnsServerDiagnostics -All $true` | `C:\Windows\System32\dns\dns.log` |
| Python | `pc.system.names.log_questions("/var/log/named/query.log")` | that file |

```text
logging {
    channel asked {
        file "/var/log/named/query.log" versions 3 size 5m;
        print-time yes;
        print-category yes;
        print-severity yes;
    };
    category queries { asked; };
};
```

On Linux, make the folder first, because `named` may not: `sudo mkdir /var/log/named`, `sudo chown bind:bind /var/log/named`, then `sudo rndc reload`.

## Look after a zone on Linux

`sudo apt install bind9` makes a computer a DNS server. In Python, `pc.serve_dns()` does, and its files appear in `/etc/bind`:

| File | What it is |
|---|---|
| `/etc/bind/named.conf` | reads in the next three |
| `/etc/bind/named.conf.options` | who may ask, and where to ask further |
| `/etc/bind/named.conf.local` | your zones |
| `/etc/bind/db.office.test` | the names in one zone |
| `/var/cache/bind` | copies of zones from other servers |

On a Mac, `brew install bind` puts them in `/opt/homebrew/etc/bind`.

A zone file holds one record per line:

```text
$TTL 3600
@     IN  SOA  ns1 hostmaster ( 2027010101 3600 900 604800 300 )
      IN  NS   ns1
      IN  MX   10 mail
ns1   IN  A    10.0.0.2
mail  IN  A    10.0.0.8
www   IN  CNAME mail
```

Names without a dot at the end belong to the zone. Forgetting that dot is the most popular mistake. The long number is the serial number: **raise it
with every change**, or the backup servers keep their old copy.

```bash
named-checkconf -z                                    # look for mistakes in everything
named-checkzone office.test /etc/bind/db.office.test  # or in one file
sudo rndc reload office.test                          # read it again
sudo rndc status                                      # also flush, querylog, zonestatus, retransfer, notify, dumpdb
journalctl -u named                                   # what the server says about it
```

A mistake in a zone file takes only that zone away. One in `named.conf` keeps the whole server from starting.

From the first change you make by hand, the files decide. Until then they show what Python set up.

## Look after a zone on Windows

In PowerShell:

```powershell
Install-WindowsFeature DNS -IncludeManagementTools
Add-DnsServerPrimaryZone -Name office.test -ZoneFile office.test.dns
Add-DnsServerResourceRecordA -ZoneName office.test -Name www -IPv4Address 10.0.0.9
Get-DnsServerResourceRecord -ZoneName office.test
Add-DnsServerForwarder -IPAddress 10.0.0.53
Show-DnsServerCache
Set-DnsServerDiagnostics -All $true
Get-Content C:\Windows\System32\dns\dns.log -Tail 5
```

The role also installs on the simulated Windows 11, where the real one wants Windows Server.

## On a Cisco router

```text
ip name-server 10.0.0.53
ip host printer.office.test 10.0.0.20
ip dns server
```

The router answers for the `ip host` lines, asks `10.0.0.53` about the rest and remembers. `show hosts` shows what it knows, `clear host *` forgets it.

## Ask

| | Linux and Mac | Windows |
|---|---|---|
| An address | `host www.office.test`, `dig www.office.test +short` | `nslookup www.office.test`, `Resolve-DnsName` |
| Where mail goes | `host -t mx office.test` | `nslookup -type=mx office.test` |
| A certain server | `dig @10.0.0.2 www.office.test` | `nslookup www.office.test 10.0.0.2` |
| The name of an address | `dig -x 10.0.0.9` | `nslookup 10.0.0.9` |
| Every step | `dig +trace www.office.test` | |
| The whole zone | `dig @10.0.0.2 office.test axfr` | |

What an error means: `NXDOMAIN` is "no such name", `SERVFAIL` is "I could not find out", `REFUSED` is "not for you", and a timeout means that no server answered at all.

## From Python

```python
from spectrenet import Network, PC, Switch

net = Network(seed=1)
switch = net.add(Switch("switch"))
ns1, ns2, resolver, ada = (net.add(PC(name, f"10.0.0.{n}/24", dns="10.0.0.3")) for n, name in enumerate(("ns1", "ns2", "resolver", "ada"), 1))
for pc in (ns1, ns2, resolver, ada):
    net.connect(pc, switch)

server = ns1.serve_dns()
root = server.add_zone("", {"a.root": "10.0.0.1"}, ns="a.root.")           # the top of everything
root.add("office.test.", "ns1.office.test.", "NS")                         # who knows more about office.test
root.add("ns1.office.test.", "10.0.0.1")
zone = server.add_zone("office.test", {"www": "10.0.0.9", "ns2": "10.0.0.2"})
zone.add("@", "ns2", "NS")
ns2.serve_dns().add_zone("office.test", primaries="10.0.0.1")              # a backup server

names = resolver.serve_dns(recursion=True)                                 # finds everything from the root down
names.use_roots({"a.root": "10.0.0.1"})
resolver.system.names.log_questions("/var/log/named/query.log")

net.run(40)
print(ada.terminal().execute("dig +short www.office.test"))
print(names.questions[-1].query, names.questions[-1].client)
print(resolver.read_file("/var/log/named/query.log"))
```

`serve_dns({"www.office.test": "10.0.0.9"}, forwarder="10.0.0.53")` is still enough for a small network. The
[events](https://ethicsyber.github.io/spectre-net/events.html) `dns.query`, `dns.transfer` and `dns.copied` tell a program what happens.

Compared with BIND 9.18 and its tools, command by command. What is left out stands in the README under "What is not modelled".
