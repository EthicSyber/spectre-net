"""Wi-Fi: ciphers, signing in, roaming, controllers, home routers, commands and recordings of the air."""
import json
import random
import struct
from ipaddress import IPv4Address

import pytest

from spectrenet import (PC, AccessPoint, HomeRouter, Laptop, Layer3Switch, Microwave, Network, Router, Smartphone,
                        Switch, WirelessController, errors)
from spectrenet.__main__ import Shell
from spectrenet.ciphers import Aes, cmac, passphrase_key, unwrap, wrap
from spectrenet.dragonfly import Sae
from spectrenet.lab import network_from_dict, network_to_dict
from spectrenet.labs import wireless

LOGINS = {"ada": "lovelace1", "bob": "builder123"}


def cli(device, *lines):
    t = device.terminal()
    t.execute("enable")
    return "\n".join(t.execute(line) for line in lines)


def office(aps=2, gap=40, **ssids):
    """A switch, a server that hands out addresses and checks logins, and access points in a row."""
    net = Network()
    sw = net.add(Switch("sw1", 8))
    server = net.add(PC("server", "10.0.0.2/24"))
    for port in range(1, 9):
        sw.portfast(f"g0/{port}")
    server.serve_dhcp("10.0.0.0/24", exclude=[("10.0.0.1", "10.0.0.20")])
    server.serve_radius(LOGINS, "s3cret")
    net.connect(server, sw)
    for n in range(aps):
        ap = net.add(AccessPoint(f"ap{n + 1}"))
        net.connect(ap, sw)
        net.place(ap, n * gap, 0)
        ap.login_server("10.0.0.2", "s3cret")
        for name, options in (ssids or {"Office": {"password": "password1"}}).items():
            ap.ssid(name, **options)
    net.converge()
    return net


def managed(aps=2, gap=45):
    """The same with a controller, and with staff and guests in different VLANs."""
    net = Network()
    core = net.add(Layer3Switch("core", 12))
    server = net.add(PC("server", "10.0.0.2/24", gateway="10.0.0.1"))
    wlc = net.add(WirelessController("wlc1", 2))
    for port in range(1, 13):
        core.portfast(f"g0/{port}")
    for vlan, net_ in ((1, "10.0.0"), (20, "10.0.20"), (30, "10.0.30")):
        for device in (core, wlc):
            if vlan > 1:
                device.bridge.add_vlan(vlan)
        core.create_interface(f"Vlan{vlan}").set_admin(True)
        core.set_ip(f"Vlan{vlan}", f"{net_}.1/24")
        core.serve_dhcp(f"{net_}.0/24", router=f"{net_}.1", name=f"v{vlan}", exclude=[(f"{net_}.1", f"{net_}.20")])
    server.serve_radius({"ada": "lovelace1"}, "s3cret").add("bob", "builder123", vlan=30)
    net.connect(server, core)
    net.connect("wlc1:g0/1", "core:g0/12")
    core.trunk("g0/12")
    wlc.trunk("g0/1")
    wlc.interface("Vlan1").set_admin(True)
    wlc.set_ip("Vlan1", "10.0.0.5/24")
    wlc.set_gateway("10.0.0.1")
    wlc.login_server("10.0.0.2", "s3cret")
    wlc.wlan("Staff", security="wpa2-enterprise", vlan=20)
    wlc.wlan("Guest", vlan=30, isolated=True)
    for n in range(aps):
        ap = net.add(AccessPoint(f"ap{n + 1}", managed=True))
        net.connect(ap, core)
        net.place(ap, n * gap, 0)
    net.converge()
    return net


# --- ciphers: the examples from the standards ------------------------------------------
def test_ciphers_match_published_examples():
    aes = Aes(bytes(range(16)))  # FIPS 197
    plain = bytes.fromhex("00112233445566778899aabbccddeeff")
    assert aes.encrypt(plain).hex() == "69c4e0d86a7b0430d8cdb78070b4c55a"
    assert aes.decrypt(aes.encrypt(plain)) == plain
    wrapped = wrap(bytes(range(16)), plain)  # RFC 3394
    assert wrapped.hex() == "1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5"
    assert unwrap(bytes(range(16)), wrapped) == plain
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")  # RFC 4493
    assert cmac(key, b"").hex() == "bb1d6929e95937287fa37d129b756746"
    assert cmac(key, bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")).hex() == "070a16b46b4d4144f79bdd9dd04a287c"
    # IEEE 802.11, "PSK test vectors"
    assert passphrase_key("password", "IEEE").hex() == \
        "f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e"


@pytest.mark.parametrize("theirs, works", [("open sesame", True), ("open sesamE", False)])
def test_wpa3_exchange_agrees_only_on_the_same_password(theirs, works):
    rng, a, b = random.Random(5), bytes(6), bytes([1] * 6)
    me, you = Sae("open sesame", a, b, rng), Sae(theirs, b, a, rng)
    me.hear_commit(*you.offer)
    you.hear_commit(*me.offer)
    assert me.check(1, you.confirm(1)) is works
    assert (me.pmk == you.pmk) is works


# --- signing in ----------------------------------------------------------------------------
KINDS = {"open": ("", ""), "wpa2": ("password1", ""), "wpa3": ("password1", ""), "wpa2-wpa3": ("password1", ""),
         "wpa2-enterprise": ("lovelace1", "ada")}


@pytest.mark.parametrize("security", KINDS)
def test_every_kind_of_network_can_be_joined(security):
    password, user = KINDS[security]
    net = office(1, Lab={"password": "" if user else password, "security": security})
    laptop = net.add(Laptop("laptop"))
    laptop.join("Lab", password, user=user)
    assert str(laptop.wifi.address) == "10.0.0.22/24"
    assert laptop.ping("10.0.0.2", count=5).received == 5
    assert net["server"].ping("10.0.0.22", size=1400).received
    if security != "open":
        with pytest.raises(errors.SignInError, match="[Ww]rong"):
            laptop.join("Lab", "not the password", user=user)
        assert laptop.wifi.network is None and not laptop.wifi.is_up


def test_joining_explains_what_is_missing():
    net = office(1, Office={"password": "password1"}, Corp={"security": "wpa2-enterprise"},
                 Secret={"password": "password2", "hidden": True})
    laptop = net.add(Laptop("laptop"))
    with pytest.raises(errors.NetworkNotHeardError, match="Nowhere"):
        laptop.join("Nowhere")
    with pytest.raises(errors.SignInError):
        laptop.join("Office")
    with pytest.raises(errors.SignInError):
        laptop.join("Corp", "lovelace1")
    with pytest.raises(errors.NetworkNotHeardError):
        laptop.join("Secret", "password2")  # it does not say its name, so one has to know that it is hidden
    assert "Secret" not in {h.ssid for h in laptop.scan()}
    laptop.join("Secret", "password2", hidden=True)
    assert laptop.ping("10.0.0.2").received
    with pytest.raises(errors.ConfigurationError):
        laptop.join("Office", "short")
    with pytest.raises(errors.InterfaceError):
        net["server"].join("Office", "password1")


def test_login_server_down_and_wrong_secret():
    net = office(1, Corp={"security": "wpa2-enterprise"})
    laptop = net.add(Laptop("laptop"))
    net["ap1"].login_server("10.0.0.2", "a different secret")
    with pytest.raises(errors.WirelessError):
        laptop.join("Corp", "lovelace1", user="ada")
    net["ap1"].login_server("10.0.0.2", "s3cret")
    laptop.join("Corp", "lovelace1", user="ada")
    assert laptop.ping("10.0.0.2").received


def test_a_known_network_is_joined_by_itself_until_the_user_leaves():
    net = office(1)
    laptop = net.add(Laptop("laptop", "Office", "password1"))
    net.run(10)
    assert laptop.wifi.address
    laptop.power_off()
    laptop.power_on()
    net.run(10)
    assert laptop.wifi.network
    laptop.leave()
    net.place(laptop, 3, 3)
    net.run(60)
    assert laptop.wifi.network is None
    assert network_from_dict(network_to_dict(net))["laptop"].wifi.wish == ""
    laptop.join("Office", "password1")
    assert laptop.ping("10.0.0.2").received


def test_it_stops_asking_after_three_wrong_passwords():
    net = office(1)
    tries = []
    net.on("wifi.failed", lambda e: tries.append(e.time))
    net.add(Laptop("laptop", "Office", "password9"))
    net.run(600)
    assert len(tries) == 3


# --- moving about ------------------------------------------------------------------------------
@pytest.mark.parametrize("security", ["wpa2", "wpa3", "wpa2-enterprise"])
def test_walking_from_one_access_point_to_the_next_keeps_the_connection(security):
    password, user = KINDS[security]
    net = office(2, Lab={"password": "" if user else password, "security": security})
    laptop = net.add(Laptop("laptop", "Lab", password, user=user))
    net.place(laptop, 2, 2)
    net.run(10)
    first, address = laptop.wifi.network.host.name, laptop.wifi.address
    net.walk(laptop, 38, 2)
    result = laptop.ping("10.0.0.2", count=40)
    assert (first, laptop.wifi.network.host.name) == ("ap1", "ap2")
    assert result.received >= 39 and laptop.wifi.roams == 1 and laptop.wifi.address == address
    # the switch learned where it went, and the old access point has forgotten it
    assert net["server"].ping(str(address.ip)).received
    assert not net["ap1"].cells.stations and len(net["ap2"].cells.stations) == 1


def test_out_of_range_and_back():
    net = office(1)
    laptop = net.add(Laptop("laptop", "Office", "password1"))
    net.run(10)
    signals = []
    for distance in (1, 5, 10, 20, 40):
        net.place(laptop, distance, 0)
        net.run(5)
        signals.append(laptop.wifi.signal)
    assert signals == sorted(signals, reverse=True)
    net.place(laptop, 2000, 0)
    net.run(5)
    assert laptop.wifi.network is None
    net.place(laptop, 5, 0)
    net.run(10)
    assert laptop.ping("10.0.0.2").received


def test_walls_weaken_the_signal_most_at_5_ghz():
    net = office(1)
    laptop = net.add(Laptop("laptop"))
    net.place(laptop, 10, 0)
    before = {h.band: h.signal for h in laptop.scan()}
    net.wall(5, -5, 5, 5, "concrete")
    lost = {h.band: before[h.band] - h.signal for h in laptop.scan()}
    assert lost[5] > lost[2.4] > 5
    with pytest.raises(errors.ConfigurationError, match="cheese"):
        net.wall(0, 0, 1, 1, "cheese")


@pytest.mark.parametrize("action", ["power", "channel", "password"])
def test_changes_at_the_access_point(action):
    net = office(1)
    ap, laptop = net["ap1"], net.add(Laptop("laptop", "Office", "password1"))
    net.run(10)
    if action == "power":
        ap.power_off()
        net.run(3)
        assert laptop.wifi.network is None
        ap.power_on()
    elif action == "channel":
        ap.radio(5).set_channel(149 if ap.radio(5).radio.channel != 149 else 36)
    else:
        ap.ssid("Office", "password2")
        net.run(5)
        assert laptop.wifi.network is None
        laptop.join("Office", "password2")
    net.run(40)
    assert laptop.ping("10.0.0.2").received


def test_a_station_the_access_point_does_not_know_is_told_so():
    net = office(1)
    laptop = net.add(Laptop("laptop", "Office", "password1"))
    net.run(10)
    network = laptop.wifi.network
    network.remove(network.stations[laptop.wifi.mac], "test")
    laptop.ping("10.0.0.2", count=5)
    assert laptop.wifi.mac in laptop.wifi.network.stations and laptop.ping("10.0.0.2").received


# --- the shared medium -----------------------------------------------------------------------------
def rate(net, laptop, size=600_000):
    start = net.now
    assert len(laptop.http_get("http://10.0.0.2/")[1]) == size
    return size * 8 / (net.now - start) / 1e6


def test_microwave_ovens_and_neighbours_slow_2_4_ghz_down():
    net = office(1)
    net["server"].serve_http({"/": "x" * 600_000})
    laptop, oven = net.add(Laptop("laptop")), net.add(Microwave("oven"))
    net.place(laptop, 4, 0)
    net.place(oven, 3, 1)
    laptop.join("Office", "password1", band=2.4)
    quiet = rate(net, laptop)
    oven.start(300)
    noisy = rate(net, laptop)
    oven.stop()
    laptop.join("Office", "password1", band=5)
    fast = rate(net, laptop)
    oven.start(300)
    assert noisy < 0.8 * quiet and fast > quiet
    assert rate(net, laptop) > 0.9 * fast  # an oven does not reach 5 GHz


def test_two_senders_share_the_air():
    net = office(1)
    laptops = [net.add(Laptop(f"l{n}", "Office", "password1")) for n in range(6)]
    net.run(20)
    net["server"].serve_http({"/": "x" * 100_000})
    alone = net.now
    assert len(laptops[0].http_get("http://10.0.0.2/")[1]) == 100_000
    alone = net.now - alone
    radio = laptops[0].wifi.network.radio
    before, start, got = radio.lost, net.now, []
    for laptop in laptops:
        socket = laptop.stack.tcp.connect(IPv4Address("10.0.0.2"), 80)
        socket.on_data = lambda _, data: got.append(len(data))
        socket.on_connect = lambda conn: conn.send(b"GET / HTTP/1.0\r\n\r\n")
    net.run(20)
    assert sum(got) > 600_000 and radio.lost == before
    assert alone < net.now - start


def test_access_points_choose_different_channels():
    net = office(3, gap=15)
    assert sorted(net[f"ap{n}"].radio(2.4).radio.channel for n in (1, 2, 3)) == [1, 6, 11]
    assert len({net[f"ap{n}"].radio(5).radio.channel for n in (1, 2, 3)}) == 3


# --- controller ------------------------------------------------------------------------------------------
def test_controller_configures_access_points_and_puts_people_into_vlans():
    net = managed()
    wlc = net["wlc1"]
    assert {m.name for m in wlc.members.values()} == {"ap1", "ap2"}
    ada = net.add(Laptop("ada", "Staff", "lovelace1", user="ada"))
    bob = net.add(Laptop("bob", "Staff", "builder123", user="bob"))
    guests = [net.add(Smartphone(f"guest{n}", "Guest")) for n in (1, 2)]
    net.run(20)
    assert str(ada.wifi.ip).startswith("10.0.20.")
    assert str(bob.wifi.ip).startswith("10.0.30.")  # the login server sent this person elsewhere
    assert str(guests[0].wifi.ip).startswith("10.0.30.")
    assert ada.ping("10.0.0.2", size=3000).received
    assert not guests[0].ping(str(guests[1].wifi.ip)).received  # guests are kept apart
    assert sorted((c.user, c.vlan) for c in wlc.clients if c.user) == [("ada", 20), ("bob", 30)]
    wlc.dismiss(ada.wifi.mac)
    net.run(10)
    assert ada.ping("10.0.0.2").received


def test_roaming_between_managed_access_points():
    net = managed()
    ada = net.add(Laptop("ada", "Staff", "lovelace1", user="ada"))
    net.place(ada, 1, 1)
    net.run(20)
    net.walk(ada, 45, 1)
    assert ada.ping("10.0.0.2", count=36).received >= 35
    assert [c.member.name for c in net["wlc1"].clients] == ["ap2"]


def test_access_points_wait_for_their_controller():
    net = managed()
    ada = net.add(Laptop("ada", "Staff", "lovelace1", user="ada"))
    net.run(20)
    net["wlc1"].power_off()
    net.run(120)
    assert ada.wifi.network is None and not net["ap1"].cells.networks
    net["wlc1"].power_on()
    net.run(90)
    assert ada.ping("10.0.0.2").received


def test_guest_and_staff_on_a_stand_alone_access_point():
    net = managed(aps=0)
    ap = net.add(AccessPoint("solo"))
    link = net.connect(ap, net["core"])
    net["core"].trunk(link.b.name)
    ap.ssid("Shop", "password1", vlan=20)
    ap.ssid("Visitors", vlan=30)
    a, b = net.add(Laptop("a", "Shop", "password1")), net.add(Laptop("b", "Visitors"))
    net.run(60)
    assert (str(a.wifi.ip)[:8], str(b.wifi.ip)[:8]) == ("10.0.20.", "10.0.30.")
    assert a.ping(str(b.wifi.ip)).received  # through the layer 3 switch


@pytest.mark.parametrize("seed", range(6))
def test_any_office_recovers_from_a_bad_day(seed):
    rng = random.Random(seed)
    net = managed(3) if seed % 2 else office(3, Staff={"security": "wpa2-enterprise"}, Guest={})
    clients = [net.add(Laptop(f"l{n}", "Staff", "lovelace1", user="ada") if n % 2 else Smartphone(f"l{n}", "Guest"))
               for n in range(5)]
    net.run(20)
    for _ in range(12):
        what, ap, client = rng.randrange(5), net[f"ap{rng.randint(1, 3)}"], rng.choice(clients)
        if what < 2:
            net.walk(client, rng.uniform(-10, 100), rng.uniform(-10, 10), rng.uniform(1, 8))
        elif what == 2:
            ap.power_off() if ap.powered else ap.power_on()
        elif what == 3:
            client.power_off() if client.powered else client.power_on()
        else:
            net.faults.loss(ap.name, "core" if seed % 2 else "sw1", rng.choice((0, 0.3)))
        net.run(rng.uniform(0, 15))
    net.faults.clear()
    for n, device in enumerate(clients + [net[f"ap{n}"] for n in (1, 2, 3)]):
        if device in clients:
            net.place(device, n * 12, 2)
        if not device.powered:
            device.power_on()
    net.run(300)
    aps = [net[f"ap{n}"] for n in (1, 2, 3)]
    for client in clients:
        assert client.ping("10.0.0.2", count=4).received >= 3, client.status()
        assert sum(ap.cells.find(client.wifi.mac) is not None for ap in aps) == 1
    if seed % 2:
        assert {c.mac for c in net["wlc1"].clients} == {c.wifi.mac for c in clients}


# --- at home ----------------------------------------------------------------------------------------------
def test_home_router_with_wifi():
    net = Network()
    isp = net.add(Router("isp", {"g0/0": "203.0.113.1/24"}))
    isp.serve_dhcp("203.0.113.0/24", router="203.0.113.1", exclude=[("203.0.113.1", "203.0.113.9")])
    box = net.add(HomeRouter("box", wifi="Home", password="sesame123"))
    net.connect("box:wan", "isp:g0/0")
    pc = net.add(PC("pc", "dhcp"))
    net.connect(pc, box)
    phone = net.add(Smartphone("phone", "Home", "sesame123"))
    laptop = net.add(Laptop("laptop", "Home", "sesame123"))
    net.converge()
    assert phone.ping("203.0.113.1").received and phone.ping(str(laptop.wifi.ip)).received
    assert pc.ping(str(phone.wifi.ip)).received
    assert "Home" in box.status() and "Home" in phone.status()
    # on its dock the laptop prefers the cable, and goes back to Wi-Fi without it
    net.connect("laptop:eth0", box)
    net.run(10)
    assert laptop.stack.lookup(IPv4Address("203.0.113.1"))[0].name == "eth0"
    net.faults.unplug("laptop", "box")
    net.run(1)
    assert laptop.ping("203.0.113.1").received
    box.set_wifi("Home", "another one")
    net.run(20)
    assert phone.wifi.network is None
    phone.join("Home", "another one")
    assert phone.ping("203.0.113.1").received
    copy = network_from_dict(json.loads(json.dumps(network_to_dict(net))))
    copy.converge()
    assert copy["phone"].ping("203.0.113.1").received
    net.remove(box)
    net.run(5)
    assert phone.wifi.network is None


def test_radios_take_no_cable():
    net = office(1)
    net.add(Laptop("laptop"))
    with pytest.raises(errors.SpectreError, match="radio"):
        net.connect("laptop:wlan0", "sw1")


# --- commands ------------------------------------------------------------------------------------------------
SHOP = """
    radius server MAIN
     address ipv4 10.0.0.2 auth-port 1812 acct-port 1813
     key s3cret
    dot11 ssid Shop Floor
     authentication open
     authentication key-management wpa version 2
     wpa-psk ascii 0 correct horse
     mbssid guest-mode
    dot11 ssid Corp
     authentication open eap eap_methods
     authentication key-management wpa version 2
     guest-mode
    interface Dot11Radio0
     encryption mode ciphers aes-ccm
     ssid Shop Floor
     channel 11
     power local 10
    interface Dot11Radio1
     encryption mode ciphers aes-ccm
     ssid Corp"""


def test_access_point_commands_and_running_config():
    net = office(0)
    ap = net.add(AccessPoint("ap1"))
    net.connect(ap, net["sw1"])
    ap.configure(SHOP)
    net.converge()
    shop, corp = net.add(Laptop("l1")), net.add(Laptop("l2"))
    shop.join("Shop Floor", "correct horse")
    corp.join("Corp", "lovelace1", user="ada")
    assert (shop.wifi.radio.band, shop.wifi.radio.channel, corp.wifi.radio.band) == (2.4, 11, 5)
    shown = cli(ap, "show dot11 associations", "show dot11 bssid", "show controllers", "show running-config")
    assert shop.wifi.mac.cisco in shown and corp.wifi.mac.cisco in shown and "Shop Floor" in shown
    copy = AccessPoint("ap1")
    copy.configure(ap.running_config, saved=True)
    assert copy.running_config == ap.running_config
    cli(ap, f"clear dot11 client {shop.wifi.mac.cisco}")
    net.run(20)
    assert shop.wifi.network
    cli(ap, "configure terminal", "interface dot11radio 1", "shutdown")
    net.run(10)
    assert corp.wifi.network is None


def test_controller_commands_and_the_sample_lab():
    net = wireless()
    net.run(60)
    wlc = net["wlc1"]
    shown = cli(wlc, "show wlan summary", "show ap summary", "show wireless client summary", "show ap dot11 5ghz summary")
    for word in ("Staff", "Guest", "ap1", "ap2", "ap3", "Dot1x", net["laptop"].wifi.mac.cisco):
        assert word in shown
    assert net["phone1"].ping("198.51.100.10").received
    assert not net["phone1"].ping("10.0.10.5").received  # guests only get out
    cli(wlc, "ap name ap1 dot11 5ghz channel 48", "ap name ap1 dot11 5ghz txpower 5")
    net.run(20)
    assert net["ap1"].radio(5).radio.channel == 48
    cli(wlc, "configure terminal", "wlan guest 2 Guest", "shutdown")
    net.run(10)
    assert net["phone1"].wifi.network is None
    cli(wlc, "configure terminal", "no radius server LOGINS")
    data = json.loads(json.dumps(network_to_dict(net)))
    copy = network_from_dict(data)  # the access points run on power from their cable, which is not plugged in yet
    assert json.loads(json.dumps(network_to_dict(copy))) == data
    copy.run(60)
    assert len(copy["wlc1"].members) == 3


def test_linux_and_windows_commands():
    net = office(1, Office={"password": "password1"}, Corp={"security": "wpa2-enterprise"})
    linux, windows = net.add(Laptop("l1")), net.add(Laptop("l2", os="windows"))
    t = linux.terminal()
    assert "Office" in t.execute("nmcli dev wifi")
    assert "Error" in t.execute("nmcli dev wifi connect Office password wrongwrong")
    assert "success" in t.execute("nmcli dev wifi connect Office password password1")
    assert "SSID: Office" in t.execute("iw dev wlan0 link") and "Office" in t.execute("iwconfig")
    assert "SSID: Corp" in t.execute("iw dev wlan0 scan")
    t.execute("nmcli dev disconnect wlan0")
    assert linux.wifi.network is None
    w = windows.terminal()
    assert "Office" in w.execute("netsh wlan show networks")
    assert "success" in w.execute("netsh wlan connect name=Corp user=ada key=lovelace1")
    shown = w.execute("netsh wlan show interfaces")
    assert "WPA2-Enterprise" in shown and "connected" in shown
    w.execute("netsh wlan disconnect")
    assert windows.wifi.network is None


def test_lab_commands(tmp_path):
    shell = Shell(wireless())
    shell.net.run(60)
    assert "ap2" in shell.execute("walk laptop 26 8")
    assert "phone1" in shell.execute("map") and "concrete" in shell.execute("map")
    file = tmp_path / "air.pcap"
    shell.execute(f"capture {file} air")
    shell.execute("heat oven")
    shell.execute("leave phone1")
    assert shell.net["phone1"].wifi.network is None
    assert "Guest" in shell.execute("join phone1 Guest welcome-in")
    shell.execute("capture stop")
    assert file.read_bytes()[:4] == bytes.fromhex("4d3cb2a1") and len(file.read_bytes()) > 1000


# --- recordings ------------------------------------------------------------------------------------------------
def test_recording_the_air_holds_real_frames():
    net = office(1)
    laptop = net.add(Laptop("laptop"))
    with net.capture_air() as air:
        laptop.join("Office", "password1")
        laptop.ping("10.0.0.2", count=2)
    text = "\n".join(map(str, air.frames))
    for word in ("Beacon", "Authentication", "Assoc", "EAPOL", "Office"):
        assert word in text
    assert text.count("EAPOL") >= 4 and "10.0.0.2" not in text  # what is said is encrypted
    raw = air.to_pcap()
    magic, _, _, _, _, _, kind = struct.unpack_from("<IHHiIII", raw)
    assert (magic, kind) == (0xA1B23C4D, 127)
    at, count = 24, 0
    while at < len(raw):
        _, _, kept, length = struct.unpack_from("<IIII", raw, at)
        assert kept == length and raw[at + 16:at + 18] == b"\0\0"
        at, count = at + 16 + kept, count + 1
    assert count == len(air.frames)


def test_a_laptops_own_recording_is_readable():
    net = office(1)
    laptop = net.add(Laptop("laptop", "Office", "password1"))
    net.run(10)
    with net.capture("laptop") as frames:
        laptop.ping("10.0.0.2")
    assert "10.0.0.2" in "\n".join(map(str, frames.frames))


def test_the_same_seed_gives_the_same_day():
    def day():
        net, seen = wireless(3), []
        net.on("wifi.*", lambda e: seen.append((e.time, e.device, e.name)))
        net.run(30)
        net.walk("laptop", 40, 5)
        net.run(40)
        return seen
    assert day() == day() and day()
