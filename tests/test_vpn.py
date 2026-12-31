"""IPsec between routers, WireGuard on computers, and the arithmetic below them."""
import json
from ipaddress import IPv4Address

import pytest

from spectrenet import PC, HomeRouter, Network, Router, SpectreError, VpnGateway
from spectrenet import vpn_ciphers as ciphers
from spectrenet.lab import network_from_dict, network_to_dict
from spectrenet.packets.ike import EspPacket, IkeMessage, Offer, read_offers, unchain, write_offers
from spectrenet.wireguard import public_key, read_key, split_endpoint

SETTINGS = """
crypto ikev2 keyring KEYS
 peer other
  address {peer}
  pre-shared-key {key}
crypto ikev2 profile IKE
 match identity remote address {name} 255.255.255.255
 authentication remote pre-share
 authentication local pre-share
 keyring local KEYS
crypto ipsec transform-set AES esp-aes 256 esp-sha256-hmac
 mode {mode}
crypto ipsec profile HIDE
 set transform-set AES
 set ikev2-profile IKE
interface Tunnel0
 ip address {address} 255.255.255.252
 tunnel source g0/0
 tunnel destination {peer}
 {kind}
 tunnel protection ipsec profile HIDE
"""
VTI = "tunnel mode ipsec ipv4"


def sites(mode="tunnel", kind=VTI, keys=("k", "k"), behind_nat=False, configure=True):
    """Two offices, p behind a and q behind b, with a router between them."""
    net = Network()
    a = net.add(Router("a", {"g0/0": "192.168.0.2/24" if behind_nat else "203.0.113.1/24", "g0/1": "10.1.0.1/24"}))
    b = net.add(Router("b", {"g0/0": "198.51.100.1/24", "g0/1": "10.2.0.1/24"}))
    net.add(Router("isp", {"g0/0": "203.0.113.254/24", "g0/1": "198.51.100.254/24"}))
    net.connect("b:g0/0", "isp:g0/1")
    net.connect("a:g0/1", net.add(PC("p", "10.1.0.10/24", "10.1.0.1")))
    net.connect("b:g0/1", net.add(PC("q", "10.2.0.10/24", "10.2.0.1")))
    if behind_nat:
        nat = net.add(Router("nat", {"g0/0": "203.0.113.1/24", "g0/1": "192.168.0.1/24"}))
        nat.set_gateway("203.0.113.254")
        nat.configure("interface g0/0\n ip nat outside\ninterface g0/1\n ip nat inside\n"
                      "access-list 1 permit any\nip nat inside source list 1 interface g0/0 overload")
        net.connect("nat:g0/0", "isp:g0/0")
        net.connect("a:g0/0", "nat:g0/1")
    else:
        net.connect("a:g0/0", "isp:g0/0")
    a.set_gateway("192.168.0.1" if behind_nat else "203.0.113.254")
    b.set_gateway("198.51.100.254")
    if configure:
        a.configure(SETTINGS.format(peer="198.51.100.1", name="198.51.100.1", key=keys[0], mode=mode, kind=kind,
                                    address="10.255.0.1"))
        b.configure(SETTINGS.format(peer="203.0.113.1", name="192.168.0.2" if behind_nat else "203.0.113.1",
                                    key=keys[1], mode=mode, kind=kind, address="10.255.0.2"))
        a.add_route("10.2.0.0/24", "10.255.0.2")
        b.add_route("10.1.0.0/24", "10.255.0.1")
    net.reasons = []
    net.on("vpn.failed", lambda e: net.reasons.append(e.data["reason"]))
    return net


def reaches(net, a="p", target="10.2.0.10"):
    net[a].ping(target, count=1)
    return net[a].ping(target).received == 4


def privileged(device, line):
    terminal = device.terminal()
    terminal.execute("enable")
    return terminal.execute(line)


# --- arithmetic, against the published examples -----------------------------------------------
def test_x25519_of_rfc_7748():
    point = b"\x09" + bytes(31)
    assert ciphers.x25519(point, point).hex() == "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079"
    a, b = bytes(range(32)), bytes(range(1, 33))
    assert ciphers.x25519(a, ciphers.x25519(b)) == ciphers.x25519(b, ciphers.x25519(a))


def test_chacha20_poly1305_of_rfc_8439():
    text = (b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, "
            b"sunscreen would be it.")
    key, nonce = bytes(range(0x80, 0xA0)), bytes.fromhex("070000004041424344454647")
    extra = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    hidden = ciphers.seal(key, nonce, text, extra)
    assert hidden[:16].hex() == "d31a8d34648e60db7b86afbc53ef7ec2"
    assert hidden[-16:].hex() == "1ae10b594f09e26a7e902ecbd0600691"
    assert ciphers.unseal(key, nonce, hidden, extra) == text
    assert ciphers.unseal(key, nonce, hidden[:-1] + b"\0", extra) is None


def test_aes_of_nist_and_the_curve():
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    start, text = bytes(range(16)), bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")
    aes = ciphers.AesCbc(key)
    assert aes.encrypt(start, text).hex() == "7649abac8119b246cee98e9b12e9197d"
    assert aes.decrypt(start, aes.encrypt(start, text * 3)) == text * 3
    ours, theirs = (ciphers.exchange(19, bytes([n]) * 32) for n in (1, 2))
    assert ours.shared(theirs.public) == theirs.shared(ours.public)
    one = ciphers.exchange(19, bytes(32))
    assert one.public[:32].hex() == "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
    for group in (14, 15):
        assert ciphers.prime(group).bit_length() == {14: 2048, 15: 3072}[group]


def test_broken_vpn_packets_are_refused():
    offers = (Offer(3, ((1, 12, 256), (3, 12, 0), (5, 0, 0)), b"abcd"),)
    raw = write_offers(offers)
    assert read_offers(raw) == offers
    message = IkeMessage(b"12345678", b"87654321", 34, 0, 0, ((40, b"nonce"), (33, raw)))
    wire = message.encode()
    assert IkeMessage.decode(wire).encode() == wire
    for size in range(28):
        with pytest.raises(SpectreError):
            IkeMessage.decode(wire[:size])
    for size in range(1, len(raw)):
        with pytest.raises(SpectreError):
            read_offers(raw[:size])
    with pytest.raises(SpectreError):
        unchain(33, b"\0\0\0\x02")
    with pytest.raises(SpectreError):
        EspPacket.decode(b"1234567")


# --- IPsec ------------------------------------------------------------------------------------
@pytest.mark.parametrize("mode, kind, nat", [("tunnel", VTI, False), ("transport", "", False), ("tunnel", VTI, True),
                                             ("transport", "", True)])
def test_offices_behind_a_protected_tunnel(mode, kind, nat):
    net = sites(mode, kind, behind_nat=nat)
    net.run(20)
    recording = net.capture("isp")
    assert reaches(net) and reaches(net, "q", "10.1.0.10")
    assert net["p"].ping("10.2.0.10", size=1472).received == 4
    recording.stop()
    seen = b"".join(bytes(frame.raw) for frame in recording.frames)
    assert IPv4Address("10.2.0.10").packed not in seen  # the provider sees nothing of what is inside
    assert "ESP" in {frame.protocol for frame in recording.frames}
    text = privileged(net["b"], "show crypto ikev2 sa")
    assert "READY" in text and ("/4500" in text) == nat
    assert "UP-ACTIVE" in privileged(net["a"], "show crypto session")
    again = network_from_dict(json.loads(json.dumps(network_to_dict(net))))
    assert again["a"].running_config == net["a"].running_config
    again.run(20)
    assert reaches(again)


def test_ospf_runs_through_a_protected_tunnel():
    net = sites("transport", "")
    for name in ("a", "b"):
        net[name].configure("router ospf 1\n network 10.0.0.0 0.255.255.255 area 0")
    net["a"].remove_route("10.2.0.0/24")
    net["b"].remove_route("10.1.0.0/24")
    net.run(90)
    assert "10.2.0.0/24 [110/" in privileged(net["a"], "show ip route")
    assert reaches(net)


def test_settings_that_do_not_match_keep_it_down():
    net = sites(keys=("k", "other"))
    net.run(60)
    assert not reaches(net) and not net["a"]["Tunnel0"].is_up and any("key" in reason for reason in net.reasons)
    net["b"].configure("crypto ikev2 keyring KEYS\n peer other\n  pre-shared-key k")
    net.run(60)
    assert reaches(net)
    net = sites()
    net["b"].configure("crypto ipsec transform-set AES esp-aes 128 esp-sha-hmac\n mode tunnel")
    net.run(60)
    assert not reaches(net) and "different transform sets" in net.reasons


def test_keys_are_renewed_and_a_dead_peer_is_noticed():
    net = sites(configure=False)
    for name, peer, end in (("a", "198.51.100.1", 1), ("b", "203.0.113.1", 2)):
        net[name].vpn("Tunnel0", source="g0/0", peer=peer, key="k", address=f"10.255.0.{end}/30")
        net[name].add_route(f"10.{3 - end}.0.0/24", f"10.255.0.{3 - end}")
    net.run(20)
    assert reaches(net)
    first = net["a"].ike.sas[0].children[0].ours
    net.run(3600)
    assert net["a"].ike.sas[0].children[0].ours != first and reaches(net)
    net["b"].power_off()
    net.run(60)
    assert not net["a"]["Tunnel0"].is_up
    net["b"].power_on()
    net.run(60)
    assert reaches(net)


# --- WireGuard --------------------------------------------------------------------------------
def road():
    """A company behind one home router and laptops behind another."""
    net = Network()
    isp = net.add(Router("isp", {"g0/0": "203.0.113.1/24", "g0/1": "198.51.100.1/24", "g0/2": "192.0.2.1/24"}))
    isp.serve_dhcp("198.51.100.0/24", "198.51.100.1", "192.0.2.10")
    web = net.add(PC("web", "192.0.2.10/24", "192.0.2.1"))
    web.serve_dns({"vpn.example.com": "203.0.113.2"})
    office = net.add(HomeRouter("office", "10.1.0.1/24", wan="203.0.113.2/24", gateway="203.0.113.1"))
    vpn = net.add(VpnGateway("vpn", "10.1.0.5/24", "10.1.0.1"))
    files = net.add(PC("files", "10.1.0.20/24", "10.1.0.1"))
    files.serve_dns({"files.corp.lab": "10.1.0.20"}, forwarder="192.0.2.10")
    home, laptop = net.add(HomeRouter("home")), net.add(PC("laptop", "dhcp"))
    for a, b in (("isp:g0/2", web), ("isp:g0/0", "office:wan"), (office, vpn), (office, files),
                 ("isp:g0/1", "home:wan"), (home, laptop)):
        net.connect(a, b)
    office.forward(51820, "10.1.0.5", protocol="udp")
    net.run(20)
    return net, vpn, laptop


def test_working_from_home():
    net, vpn, laptop = road()
    vpn.client(laptop, endpoint="vpn.example.com", routes=["10.1.0.0/24"], dns="10.1.0.20")
    assert reaches(net, "laptop", "files.corp.lab") and reaches(net, "laptop", "vpn.example.com") is not None
    way = [str(hop.address) for hop in laptop.traceroute("10.1.0.20").hops]
    assert way == ["10.8.0.1", "10.1.0.20"]
    net.run(600)
    assert laptop.ping("10.1.0.20").received == 4  # the opening in both home routers was kept
    again = network_from_dict(json.loads(json.dumps(network_to_dict(net))))
    assert network_to_dict(again) == network_to_dict(net)
    again.run(30)
    assert reaches(again, "laptop", "files.corp.lab")
    laptop.power_off()
    net.run(5)
    laptop.power_on()
    net.run(30)
    assert reaches(net, "laptop", "10.1.0.20")


def test_the_vpn_may_start_before_the_network_does():
    """The endpoint's name is looked up outside the tunnel, even when the VPN brings its own name server."""
    net, vpn, laptop = road()
    laptop.power_off()
    vpn.client(laptop, endpoint="vpn.example.com", dns="10.1.0.20")
    laptop.power_on()
    net.run(60)
    assert laptop.resolver.from_dhcp and laptop.resolver.in_use == [IPv4Address("10.1.0.20")]
    assert reaches(net, "laptop", "files.corp.lab") and reaches(net, "laptop", "192.0.2.10")
    assert laptop.traceroute("192.0.2.10").hops[0].address == IPv4Address("10.8.0.1")  # everything goes through it
    laptop.terminal().execute("wg-quick down wg0")
    assert laptop.resolver.in_use == [IPv4Address("192.168.1.1")] and laptop.ping("192.0.2.10").received
    assert not laptop.ping("10.1.0.20").received


def test_wg_at_the_terminal():
    net, vpn, laptop = road()
    vpn.client(laptop, endpoint="203.0.113.2", routes=["10.1.0.0/24"])
    assert reaches(net, "laptop", "10.1.0.20")
    terminal = laptop.terminal()
    text = terminal.execute("wg")
    assert "latest handshake" in text and "private key: (hidden)" in text and "10.1.0.0/24" in text
    assert "[Interface]" in terminal.execute("cat /etc/wireguard/wg0.conf")
    assert "wg0" in terminal.execute("ip route")
    terminal.execute("wg-quick down wg0")
    assert not laptop.ping("10.1.0.20").received
    terminal.execute("wg-quick up wg0")
    assert reaches(net, "laptop", "10.1.0.20")
    key = terminal.execute("wg genkey").strip()
    assert len(read_key(key)) == 32 and len(read_key(public_key(key))) == 32


def test_a_stranger_gets_no_answer():
    net, vpn, laptop = road()
    vpn.client(laptop, endpoint="203.0.113.2", routes=["10.1.0.0/24"])
    vpn.wg.peers.clear()
    net.run(10)
    assert not laptop.ping("10.1.0.20").received
    assert "latest handshake" not in laptop.terminal().execute("wg")


@pytest.mark.parametrize("text", ["", "host", "host:", "host:x", "host:70000"])
def test_bad_endpoints(text):
    with pytest.raises(SpectreError):
        split_endpoint(text)
