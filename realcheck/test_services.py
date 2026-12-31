"""DHCP, DNS, time, SNMP, logs, company logins, storage, VPNs, calls and video against the programs people really use."""
import re

import pytest

from spectrenet import PC, Camera, LoadBalancer, Network, Phone, ProxyServer, Router, Storage, VpnGateway


def cli(device, *lines):
    t = device.terminal()
    t.execute("enable")
    return "\n".join(t.execute(line) for line in lines)


@pytest.fixture
def pair(live):
    pc = live.add(PC("pc", "10.0.0.1/24"))
    real = live.host()
    live.wire(pc, real, address="10.0.0.2/24")
    live.run(0.2)
    return live, pc, real


# --- addresses and names -----------------------------------------------------------
@pytest.mark.needs("dhclient")
def test_dhclient_gets_an_address_from_our_router(live):
    r = live.add(Router("r1", {"g0/0": "10.0.0.1/24"}))
    r.configure("ip dhcp excluded-address 10.0.0.1 10.0.0.49\nip dhcp pool LAN\n network 10.0.0.0 255.255.255.0\n"
                " default-router 10.0.0.1\n dns-server 10.0.0.1\n domain-name lab.test\n lease 1")
    host = live.host("dhclient")
    live.wire("r1:g0/0", host)
    host.file("script", "#!/bin/sh\nset | grep -E '^(reason|new_)' >> " + str(host.dir) + "/got\n"
              '[ "$reason" = BOUND ] && ip addr add $new_ip_address/24 dev eth0\nexit 0\n', 0o755)
    out = host.talk(f"dhclient -1 -v -sf {host.dir}/script -lf {host.dir}/l -pf {host.dir}/p -cf /dev/null eth0")
    assert "bound to 10.0.0.50" in out, out
    got = (host.dir / "got").read_text()
    for fact in ("new_routers='10.0.0.1'", "new_domain_name='lab.test'", "new_domain_name_servers='10.0.0.1'",
                 "new_subnet_mask='255.255.255.0'", "new_dhcp_lease_time='86400'"):
        assert fact in got, got
    assert "10.0.0.50" in cli(r, "show ip dhcp binding")
    host.talk(f"dhclient -r -sf {host.dir}/script -lf {host.dir}/l -pf {host.dir}/p -cf /dev/null eth0")
    live.run(0.5)
    assert "10.0.0.50" not in cli(r, "show ip dhcp binding")


@pytest.mark.needs("dnsmasq")
@pytest.mark.parametrize("os", ["linux", "windows"])
def test_our_pc_gets_an_address_and_names_from_dnsmasq(live, os):
    pc = live.add(PC("pc", os=os))
    host = live.host("dnsmasq")
    live.wire(pc, host, address="10.0.0.2/24")
    host.start(f"dnsmasq -d -C /dev/null -R -h -u root -i eth0 --bind-interfaces --dhcp-range=10.0.0.80,10.0.0.90,2h -l {host.dir}/leases "
               "--dhcp-option=3,10.0.0.2 --domain=lab.test --local=/lab.test/ --address=/www.lab.test/10.9.8.7 "
               "--host-record=files.lab.test,10.0.0.77 --cname=alias.lab.test,files.lab.test "
               "--mx-host=lab.test,mail.lab.test,10 --log-dhcp")
    live.run(1)
    pc.set_ip("eth0", "dhcp")
    assert live.until(lambda: pc["eth0"].ip, 15), host.log
    assert str(pc["eth0"].address).startswith(("10.0.0.8", "10.0.0.90")) and str(pc.gateway) == "10.0.0.2"
    lease = pc.dhcp_clients["eth0"]
    assert 7100 < lease.expires - live.now <= 7200
    assert str(pc.resolve("www.lab.test")) == "10.9.8.7"
    assert str(pc.resolve("alias.lab.test")) == "10.0.0.77"
    assert pc.reverse("10.0.0.77") == "files.lab.test"
    assert "pc" in (host.dir / "leases").read_text()
    from spectrenet.errors import NameNotFoundError
    with pytest.raises(NameNotFoundError):
        pc.resolve("nothing.lab.test")


@pytest.mark.needs("dig")
def test_dig_nslookup_and_host_ask_our_server(pair):
    live, pc, real = pair
    pc.serve_dns({"www.lab.test": "10.0.0.7", "a.lab.test": "10.0.0.8"}).add("www.lab.test", "2001:db8::7", "AAAA")
    out = real.talk("dig @10.0.0.1 www.lab.test")
    assert "status: NOERROR" in out and re.search(r"www\.lab\.test\.\s+\d+\s+IN\s+A\s+10\.0\.0\.7", out), out
    assert "WARNING" not in out.replace(";; WARNING: recursion requested but not available", ""), out
    assert "2001:db8::7" in real.talk("dig +short AAAA @10.0.0.1 www.lab.test")
    assert "www.lab.test." in real.talk("dig +short -x 10.0.0.7 @10.0.0.1")
    assert "NXDOMAIN" in real.talk("dig @10.0.0.1 no.lab.test")
    assert "10.0.0.8" in real.talk("nslookup a.lab.test 10.0.0.1")
    assert "has address 10.0.0.7" in real.talk("host www.lab.test 10.0.0.1")
    assert "NOERROR" in real.talk("dig @10.0.0.1 www.lab.test TYPE65") and "SOA" in real.talk("dig @10.0.0.1 lab.test SOA")
    pc.dns_server.add("long.lab.test", "ghost " * 400, "TXT")
    long = real.talk("dig +tries=1 @10.0.0.1 long.lab.test TXT")
    assert "retrying in TCP mode" in long and long.replace('" "', "").count("ghost") == 400, long
    tcp = real.talk("dig +tcp +tries=1 +time=2 @10.0.0.1 www.lab.test")
    assert "10.0.0.7" in tcp, tcp


# --- time, SNMP and logs ---------------------------------------------------------------
@pytest.mark.needs("chronyd")
def test_time_both_ways_with_chrony(pair):
    live, pc, real = pair
    pc.serve_time(3)
    out = real.talk("chronyd -Q -t 8 -f /dev/null 'server 10.0.0.1 iburst'", 15)
    assert re.search(r"System clock wrong by -?\d+", out), out
    real.file("c.conf", f"local stratum 2\nallow all\nbindcmdaddress /\npidfile {real.dir}/pid\ndriftfile {real.dir}/d\n")
    real.start("chronyd -x -d -u root -f c.conf")
    live.run(1)
    r = live.add(PC("other", "10.0.0.3/24"))
    assert r
    pc.time_service.serve(None)
    pc.sync_time("10.0.0.2")
    assert live.until(lambda: pc.time_service.chosen, 60), real.log
    import time
    assert abs(pc.wall.time - time.time()) < 0.05


@pytest.mark.needs("snmpwalk")
def test_snmp_both_ways(live):
    r = live.add(Router("r1", {"g0/0": "10.0.0.1/24", "g0/1": "10.1.0.1/24"}))
    r.configure("snmp-server community look ro\nsnmp-server community change rw\nsnmp-server location Attic")
    real = live.host("snmp")
    live.wire("r1:g0/0", real, address="10.0.0.2/24")
    for version in ("1", "2c"):
        walk = real.talk(f"snmpwalk -v{version} -On -c look 10.0.0.1 .1.3.6.1.2.1")
        assert "Attic" in walk and "GigabitEthernet0/1" in walk and "Timeout" not in walk and "rror" not in walk, walk[-800:]
    assert len(real.talk("snmpbulkwalk -v2c -On -c look 10.0.0.1 .1.3.6.1.2.1").splitlines()) == len(walk.splitlines())
    assert "Timeout" in real.talk("snmpget -v2c -r0 -t1 -c wrong 10.0.0.1 .1.3.6.1.2.1.1.5.0")
    assert "Cellar" in real.talk("snmpset -v2c -c change 10.0.0.1 .1.3.6.1.2.1.1.6.0 s Cellar")
    assert "Cellar" in real.talk("snmpget -v2c -c look 10.0.0.1 .1.3.6.1.2.1.1.6.0")
    refused = real.talk("snmpset -v2c -c look 10.0.0.1 .1.3.6.1.2.1.1.6.0 s Roof")
    assert "noAccess" in refused or "No Access" in refused or "noAccess" in refused.replace(" ", ""), refused
    real.file("d.conf", "rocommunity public\nsysLocation Basement\nsysName real\nagentaddress udp:161\n")
    real.start("snmpd -f -Lo -C -c d.conf -p p")
    live.run(1.5)
    pc = live.add(PC("pc", "10.1.0.2/24", "10.1.0.1"))
    live.connect(pc, "r1:g0/1")
    real.run("ip route add 10.1.0.0/24 via 10.0.0.1")
    found = pc.snmp_walk("10.0.0.2", "system")
    assert "Basement" in str(found) and "Linux" in str(found), found


@pytest.mark.needs("rsyslogd")
def test_logs_reach_rsyslog(live):
    r = live.add(Router("r1", {"g0/0": "10.0.0.1/24", "g0/1": None}))
    real = live.host("rsyslog")
    live.wire("r1:g0/0", real, address="10.0.0.2/24")
    real.file("r.conf", f"""
        module(load="imudp")
        input(type="imudp" port="514")
        template(name="t" type="string" string="%syslogfacility-text%|%syslogseverity-text%|%msg%\\n")
        *.* action(type="omfile" file="{real.dir}/out" template="t")
        """)
    real.start(f"rsyslogd -n -f r.conf -x -i {real.dir}/pid")
    live.run(1.5)
    live.connect(live.add(PC("pc", "10.1.0.2/24")), "r1:g0/1")
    r.configure("logging host 10.0.0.2")
    live.run(0.5)
    r.configure("interface g0/1\n no shutdown")
    live.run(1)
    r.configure("interface g0/1\n shutdown")
    live.run(2)
    out = (real.dir / "out").read_text()
    assert re.search(r"local7\|(notice|err)\|.*(LINK|SYS)-\d-", out), out


# --- company logins -------------------------------------------------------------------------
@pytest.mark.needs("eapol_test")
@pytest.mark.parametrize("password,verdict", [("difference-engine", "SUCCESS"), ("wrong", "FAILURE")])
def test_a_real_client_logs_in_with_eap_pwd(pair, password, verdict):
    live, pc, real = pair
    pc.serve_radius({"ada": "difference-engine"}, secret="between-us")
    real.file("e.conf", f"""
        network={{
            key_mgmt=WPA-EAP
            eap=PWD
            identity="ada"
            password="{password}"
        }}
        """)
    out = real.talk("eapol_test -c e.conf -a 10.0.0.1 -s between-us -t 8")
    assert out.rstrip().endswith(verdict), out[-1500:]
    if verdict == "SUCCESS":
        assert "MPPE keys OK: 1  mismatch: 0" in out, out[-1500:]


@pytest.mark.needs("freeradius")
def test_our_wifi_asks_freeradius(live):
    from spectrenet import AccessPoint, Laptop, Switch
    sw = live.add(Switch("sw1", 4))
    sw.configure("interface range g0/1 - 4\n spanning-tree portfast")
    ap = live.add(AccessPoint("ap1", address="10.0.0.5/24"))
    live.connect(ap, sw)
    real = live.host("freeradius")
    live.wire("sw1:g0/4", real, address="10.0.0.2/24")
    d = real.dir
    real.run(f"cp -r /etc/freeradius/3.0 {d}/raddb; cd raddb; "
             "rm -f sites-enabled/* mods-enabled/eap")
    real.file("raddb/sites-enabled/lab", """
        server lab {
            listen {
                type = auth
                ipaddr = *
                port = 1812
            }
            authorize {
                files
                eap
            }
            authenticate {
                eap
            }
        }
        """)
    real.file("raddb/mods-enabled/eap", """
        eap {
            default_eap_type = pwd
            timer_expire = 60
            ignore_unknown_eap_types = no
            cisco_accounting_username_bug = no
            max_sessions = 100
            pwd {
                group = 19
                server_id = radius.lab.test
                fragment_size = 1020
            }
        }
        """)
    real.file("raddb/clients.conf", "client ap {\n ipaddr = 10.0.0.0/24\n secret = between-us\n}\n")
    real.run("printf \"ada Cleartext-Password := \\\"difference-engine\\\"\\n\" > raddb/mods-config/files/authorize")
    real.run("sed -i -E \"s/^\\s*(user|group) = freerad/#/\" raddb/radiusd.conf", check=False)
    real.start(f"freeradius -X -d {d}/raddb")
    live.run(3)
    ap.ssid("Staff", security="wpa2-enterprise")
    ap.login_server("10.0.0.2", "between-us")
    live.place(ap, 0, 0)
    laptop = live.add(Laptop("laptop", "Staff", "difference-engine", user="ada"))
    live.place(laptop, 3, 0)
    laptop.set_ip("wlan0", "10.0.0.6/24")
    assert live.until(lambda: laptop.wifi.is_up, 40), real.log[-3000:]
    laptop.ping("10.0.0.2", 1)
    assert laptop.ping("10.0.0.2", 2, interval=0.2).received == 2


# --- storage ----------------------------------------------------------------------------------
@pytest.mark.needs("nfs-ls", "iscsi-inq")
def test_nfs_and_iscsi_clients(live):
    nas = live.add(Storage("nas", "10.0.0.1/24", drives=4))
    nas.share("web", "10.0.0.0/24", files={"index.html": "<h1>Hello</h1>\n", "a/b.txt": "deep"})
    target = nas.disk("db", 1, "10.0.0.0/24")
    real = live.host("nfs")
    live.wire(nas, real, address="10.0.0.2/24")
    live.run(0.5)
    out = real.talk("nfs-ls nfs://10.0.0.1/web")
    assert "index.html" in out and "15" in out, out
    out = real.talk(f"nfs-cat nfs://10.0.0.1/web/index.html")
    assert out == "<h1>Hello</h1>\n", out
    real.file("new.txt", "ghost\n" * 20000)
    real.talk("nfs-cp new.txt nfs://10.0.0.1/web/new.txt")
    assert real.talk("nfs-cat nfs://10.0.0.1/web/new.txt") == "ghost\n" * 20000
    out = real.talk("iscsi-ls -s iscsi://10.0.0.1")
    name = re.search(r"Target:(\S+)", out)
    assert name and "Lun:" in out, (out, target)
    out = real.talk(f"iscsi-inq iscsi://10.0.0.1/{name.group(1)}/0")
    assert "DIRECT_ACCESS" in out, out
    out = real.talk(f"iscsi-readcapacity16 iscsi://10.0.0.1/{name.group(1)}/0")
    assert re.search(r"Total size:\s*1000000000|Total size:\s*1073741824", out), out


# --- VPNs ----------------------------------------------------------------------------------------
@pytest.mark.needs("wireguard-go", "wg")
def test_wireguard(live):
    vpn = live.add(VpnGateway("vpn", "10.0.0.1/24"))
    real = live.host("wireguard")
    live.wire(vpn, real, address="10.0.0.2/24")
    from spectrenet.wireguard import public_key
    private = real.run("wg genkey").strip()
    laptop = live.add(PC("spare", "10.9.9.9/24"))
    conf = vpn.client(laptop, endpoint="10.0.0.1")
    t = vpn.terminal()
    ours = re.search(r"public key: (\S+)", t.execute("wg")).group(1)
    port = re.search(r"listening port: (\d+)", t.execute("wg")).group(1)
    t.execute(f"wg set wg0 peer {public_key(private)} allowed-ips 10.8.0.77/32")
    inside = re.search(r"inet (10\.8\.0\.\d+)", t.execute("ip addr show wg0")).group(1)
    real.file("key", private + "\n", 0o600)
    real.start("env WG_PROCESS_FOREGROUND=1 LOG_LEVEL=verbose wireguard-go -f wg0")
    live.run(1)
    real.run(f"wg set wg0 private-key key peer {ours} allowed-ips 10.8.0.0/24 endpoint 10.0.0.1:{port}; "
             "ip addr add 10.8.0.77/24 dev wg0; ip link set wg0 up")
    out = real.talk(f"ping -c 3 -i 0.3 {inside}")
    assert "3 received" in out, out + real.log[-1500:] + t.execute("wg")
    assert vpn.ping("10.8.0.77", 2, interval=0.2).received == 2
    assert "latest handshake" in real.run("wg")


IKE = """
crypto ikev2 keyring KEYS
 peer other
  address 203.0.113.2
  pre-shared-key seven-sisters
crypto ikev2 profile IKE
 match identity remote address 203.0.113.2 255.255.255.255
 authentication remote pre-share
 authentication local pre-share
 keyring local KEYS
crypto ipsec transform-set AES esp-aes 256 esp-sha256-hmac
 mode tunnel
crypto ipsec profile HIDE
 set transform-set AES
 set ikev2-profile IKE
interface Tunnel0
 ip address 10.255.0.1 255.255.255.252
 tunnel source g0/0
 tunnel destination 203.0.113.2
 tunnel mode ipsec ipv4
 tunnel protection ipsec profile HIDE
ip route 10.2.0.0 255.255.255.0 Tunnel0
"""


@pytest.mark.needs("swanctl")
@pytest.mark.parametrize("starter", ["ours", "theirs"])
def test_ipsec_with_strongswan(live, starter):
    r = live.add(Router("r1", {"g0/0": "203.0.113.1/24", "g0/1": "10.1.0.1/24"}))
    pc = live.add(PC("pc", "10.1.0.5/24", "10.1.0.1"))
    live.connect(pc, "r1:g0/1")
    real = live.host("strongswan")
    live.wire("r1:g0/0", real, address="203.0.113.2/24")
    d = real.dir
    real.run("ip addr add 10.2.0.1/32 dev lo")
    real.file("strongswan.conf", f"""
        charon-systemd {{
            load = random nonce aes sha1 sha2 hmac pem pkcs1 x509 gmp curve25519 openssl kdf kernel-libipsec kernel-netlink socket-default vici updown
            install_routes = no
            plugins {{ vici {{ socket = unix://{d}/vici }} }}
            filelog {{ stderr {{ default = 1
              ike = 2
              cfg = 2 }} }}
        }}
        swanctl {{ load = pem pkcs1 x509 random }}
        """)
    real.run("mkdir -p sw")
    real.file("sw/swanctl.conf", """
        connections {
          x {
            version = 2
            encap = yes
            local_addrs = 203.0.113.2
            remote_addrs = 203.0.113.1
            proposals = aes256-sha512-modp2048,aes256-sha256-modp2048,aes256-sha256-ecp256,aes256-sha384-ecp384,aes256-sha512-ecp384,aes128-sha256-modp2048,aes256-sha512-modp1536,aes256-sha256-ecp384
            local { auth = psk
              id = 203.0.113.2 }
            remote { auth = psk
              id = 203.0.113.1 }
            children { x { local_ts = 0.0.0.0/0
                remote_ts = 0.0.0.0/0
                esp_proposals = aes256-sha256
                mode = tunnel
                updown = /bin/true } }
          }
        }
        secrets { ike { secret = seven-sisters } }
        """)
    real.start(f"env STRONGSWAN_CONF={d}/strongswan.conf SWANCTL_DIR={d}/sw charon-systemd")
    live.run(2)
    ctl = f"STRONGSWAN_CONF={d}/strongswan.conf SWANCTL_DIR={d}/sw swanctl"
    print(real.run(f"{ctl} --load-all --uri unix://{d}/vici --file {d}/sw/swanctl.conf", check=False))
    if starter == "theirs":  # our first messages get lost, and later ones find that the tunnel is up
        real.run("nft add table ip t; nft add chain ip t in \"{ type filter hook input priority 0; }\"; "
                 "nft add rule ip t in udp dport 500 @th,128,64 0 counter drop")
        r.configure(IKE)
        print(real.talk(f"{ctl} --initiate --child x --timeout 8 --uri unix://{d}/vici", 10))
    else:
        r.configure(IKE)
    done = live.until(lambda: "READY" in cli(r, "show crypto ikev2 sa"), 30)
    log = real.log
    assert done, log[-3500:]
    real.run("ip link set ipsec0 up; ip route add 10.1.0.0/24 dev ipsec0 src 10.2.0.1")
    live.run(1)
    real.talk("ping -c 1 -W 1 -I 10.2.0.1 10.1.0.5")
    out = real.talk("ping -c 3 -i 0.3 -I 10.2.0.1 10.1.0.5")
    assert "3 received" in out, (out, cli(r, "show crypto ipsec sa"), real.run("ip -s xfrm state"), log[-2500:])
    assert pc.ping("10.2.0.1", 2, interval=0.2).received == 2


# --- web, video and calls ----------------------------------------------------------------------------
def test_curl_through_our_proxy_and_load_balancer(live):
    from spectrenet import Switch
    sw = live.add(Switch("sw1", 8))
    sw.configure("interface range g0/1 - 8\n spanning-tree portfast")
    for n in (1, 2):
        web = live.add(PC(f"web{n}", f"10.0.0.1{n}/24"))
        web.serve_http({"/": f"server {n}"})
        live.connect(web, sw)
    lb = live.add(LoadBalancer("lb", "10.0.0.20/24"))
    lb.pool("site", ["10.0.0.11", "10.0.0.12"], check="/")
    lb.virtual("www", "site")
    proxy = live.add(ProxyServer("proxy", "10.0.0.30/24"))
    live.connect(lb, sw)
    live.connect(proxy, sw)
    real = live.host("curl")
    live.wire("sw1:g0/8", real, address="10.0.0.2/24")
    live.run(3)
    assert {real.talk("curl -s http://10.0.0.20/").strip() for _ in range(4)} == {"server 1", "server 2"}
    out = real.talk("curl -si -x http://10.0.0.30:3128 http://10.0.0.11/")
    assert "200 OK" in out and "server 1" in out and "X-Cache" in out, out


@pytest.mark.needs("ffprobe")
def test_ffmpeg_asks_our_camera_for_video(live):
    cam = live.add(Camera("cam", "10.0.0.1/24"))
    real = live.host("ffmpeg")
    live.wire(cam, real, address="10.0.0.2/24")
    live.run(1)
    out = real.talk("timeout 6 ffprobe -v debug -rtsp_transport udp rtsp://10.0.0.1/live", 10)
    assert "RTSP/1.0 200" in out or "SDP:" in out, out[-2500:]
    assert "h264" in out.lower() or "Video" in out, out[-2500:]


@pytest.mark.needs("sipp")
def test_a_real_sip_client_registers_and_calls(live):
    server = live.add(PC("server", "10.0.0.1/24"))
    from spectrenet import Switch
    sw = live.add(Switch("sw1", 4, poe=60))
    sw.configure("interface range g0/1 - 4\n spanning-tree portfast")
    live.connect(server, sw)
    phone = live.add(Phone("phone1"))
    live.connect(phone, sw)
    server.serve_dhcp("10.0.0.0/24", tftp="10.0.0.1", exclude=[("10.0.0.1", "10.0.0.99")])
    server.serve_voice({"1001": phone, "1002": None})
    real = live.host("sipp")
    live.wire("sw1:g0/4", real, address="10.0.0.2/24")
    assert live.until(lambda: phone.status().startswith("Phone: idle"), 60), phone.status()
    real.file("call.xml", CALL)
    live.on("phone.ringing", lambda e: live.clock.after(0.5, phone.answer))
    quality = []
    live.on("phone.over", lambda e: quality.append(e))
    out = real.talk("sipp 10.0.0.1:5060 -sf call.xml -s 1001 -i 10.0.0.2 -m 1 -timeout 12 -trace_err -trace_msg; "
                    "echo code $?; cat *.log")
    assert "code 0" in out, out[-5000:]
    assert quality, "the phone should have noticed the end of the call"


def _sip(method, uri, to, seq, more="", body=""):
    return f"""<send retrans="500"><![CDATA[

{method} sip:{uri} SIP/2.0
Via: SIP/2.0/UDP [local_ip]:[local_port];branch=[branch]
From: <sip:1002@[remote_ip]>;tag=a[call_number]
To: {to}
Call-ID: [call_id]
CSeq: {seq} {method}
Contact: <sip:1002@[local_ip]:[local_port]>
Max-Forwards: 70
{more}Content-Length: [len]

{body}]]></send>"""


SDP = """v=0
o=- 1 1 IN IP4 [local_ip]
s=-
c=IN IP4 [local_ip]
t=0 0
m=audio [media_port] RTP/AVP 0
a=rtpmap:0 PCMU/8000
"""
TO = "<sip:1001@[remote_ip]>"
CALL = f"""<?xml version="1.0" encoding="ISO-8859-1" ?>
<!DOCTYPE scenario SYSTEM "sipp.dtd">
<scenario name="sign in, call, hang up">
{_sip("REGISTER", "[remote_ip]", "<sip:1002@[remote_ip]>", 1, "Expires: 120" + chr(10))}
<recv response="100" optional="true"/><recv response="200"/>
{_sip("INVITE", "1001@[remote_ip]", TO, 2, "Content-Type: application/sdp" + chr(10), SDP)}
<recv response="100" optional="true"/><recv response="180" optional="true"/><recv response="200" rrs="true"/>
{_sip("ACK", "1001@[remote_ip]", TO + "[peer_tag_param]", 2).replace(' retrans="500"', "")}
<pause milliseconds="1500"/>
{_sip("BYE", "1001@[remote_ip]", TO + "[peer_tag_param]", 3)}
<recv response="200"/>
</scenario>
"""
