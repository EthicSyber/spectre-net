"""Errors, clock, events, addresses and packet formats."""
import inspect
import random
from ipaddress import IPv4Address as IP

import pytest

from spectrenet import errors
from spectrenet.addresses import Mac, to_host_interface, to_ip
from spectrenet.clock import Clock
from spectrenet.events import EventBus
from spectrenet.packets import (Arp, DhcpMessage, DnsMessage, DnsQuestion, DnsRecord, Ethernet, Icmp, IPv4,
                                TcpSegment, UdpDatagram)
from spectrenet.packets.stp import Bpdu

A, B = IP("10.0.0.1"), IP("10.0.0.2")
M1, M2 = Mac("02:00:00:00:00:01"), Mac("02:00:00:00:00:02")


def test_every_error_has_one_parent_and_its_own_code():
    classes = {c for _, c in inspect.getmembers(errors, inspect.isclass) if issubclass(c, Exception)}
    assert len(classes) > 40
    for cls in classes:
        assert issubclass(cls, errors.SpectreError)
        assert len(cls.__bases__) == 1
        assert cls.__doc__
    assert len({c.code for c in classes}) == len(classes)


def test_error_details():
    error = errors.InvalidIPError("bad", value="x", hint="try again")
    assert error.to_dict() == {"type": "InvalidIPError", "code": "config.address.ip", "message": "bad",
                               "hint": "try again", "details": {"value": "x"}}
    assert str(errors.TcpRefusedError()) == "Connection refused."


def test_clock_order_cancel_and_background():
    clock, seen = Clock(), []
    clock.after(2, seen.append, "b")
    clock.after(1, seen.append, "a")
    clock.after(1, seen.append, "a2")
    clock.after(1.5, seen.append, "never").cancel()
    clock.after(100, seen.append, "background", background=True)
    clock.run()
    assert seen == ["a", "a2", "b"] and clock.now == 2
    clock.run(98)
    assert seen[-1] == "background" and clock.now == 100


def test_clock_refuses_misuse():
    clock = Clock(event_limit=50)
    with pytest.raises(errors.SchedulingError):
        clock.after(-1, print)
    with pytest.raises(errors.SchedulingError):
        clock.after(float("nan"), print)
    clock.after(0, clock.run)
    with pytest.raises(errors.ReentrantRunError):
        clock.run()

    def again():
        clock.after(0, again)
    again()
    with pytest.raises(errors.EventLimitError):
        clock.run()


def test_a_busy_network_can_run_for_hours():
    clock = Clock(event_limit=100)

    def tick():
        clock.after(1, tick)
    tick()
    clock.run(7200)
    assert clock.now == 7200 and clock.events_run == 7200


def test_event_patterns():
    bus, seen = EventBus(), []
    off = bus.on("packet.*", lambda e: seen.append(e.reason))
    bus.emit("packet.dropped", 0, "r1", {"reason": "x"})
    bus.emit("frame.sent", 0, "r1", {})
    off()
    bus.emit("packet.dropped", 0, "r1", {"reason": "y"})
    assert seen == ["x"]


@pytest.mark.parametrize("text", ["02:00:00:00:00:01", "02-00-00-00-00-01", "0200.0000.0001", "020000000001"])
def test_mac_formats(text):
    assert Mac(text) == M1


@pytest.mark.parametrize("bad", ["", "02:00", "02:00:00:00:00:0g", "02:00-00:00:00:01", 1 << 48, None])
def test_bad_mac(bad):
    with pytest.raises(errors.InvalidMacError):
        Mac(bad)


@pytest.mark.parametrize("bad", ["10.0.0.1", "10.0.0.0/24", "10.0.0.255/24", "10.0.0.1/33", "127.0.0.1/8",
                                 "224.0.0.1/24", "0.0.0.0/0", "nonsense"])
def test_bad_host_address(bad):
    with pytest.raises(errors.InvalidIPError):
        to_host_interface(bad)
    with pytest.raises(errors.InvalidIPError):
        to_ip("300.1.1.1")


def test_link_layer_round_trip():
    for vlan in (None, 10):
        frame = Ethernet(M1, M2, 0x0800, b"x" * 100, vlan)
        assert Ethernet.decode(frame.encode()) == frame
    assert len(Ethernet(M1, M2, 0x0806, b"").encode()) == 64
    arp = Arp(1, M1, A, Mac(0), B)
    assert Arp.decode(arp.encode()) == arp


def test_internet_and_transport_round_trip():
    ip = IPv4(A, B, 17, b"hello", ttl=9, ident=77, dont_fragment=True)
    assert IPv4.decode(ip.encode()) == ip
    icmp = Icmp(8, 0, 5, 6, b"odd")
    assert Icmp.decode(icmp.encode()) == icmp
    udp = UdpDatagram(1000, 53, b"abc")
    assert UdpDatagram.decode(udp.encode(A, B), A, B) == udp
    tcp = TcpSegment(1, 2, 2**32 - 1, 7, 18, 100, b"data", 1460)
    assert TcpSegment.decode(tcp.encode(A, B), A, B) == tcp


def test_fragments_rebuild():
    whole = IPv4(A, B, 17, bytes(range(256)) * 16)
    parts = whole.fragments(576)
    assert all(p.size <= 576 for p in parts)
    again = [q for p in parts for q in p.fragments(300)]  # a second, smaller link
    assert b"".join(p.payload for p in again) == whole.payload
    assert [p.more_fragments for p in again] == [True] * (len(again) - 1) + [False]


def test_dns_round_trip_and_compression():
    records = (DnsRecord("a.lab", "CNAME", "b.lab"), DnsRecord("b.lab", "A", "10.0.0.1", 60),
               DnsRecord("b.lab", "MX", "10 mail.lab"), DnsRecord("b.lab", "TXT", "hi there"))
    message = DnsMessage(9, DnsQuestion("a.lab"), records, True, 0, True)
    assert DnsMessage.decode(message.encode()) == message
    head = bytes.fromhex("000181800001000100000000") + b"\x01a\x03lab\x00\x00\x01\x00\x01"
    packed = head + b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x0a\x00\x00\x01"
    assert DnsMessage.decode(packed).answers == (DnsRecord("a.lab", "A", "10.0.0.1", 60),)
    with pytest.raises(errors.MalformedPacketError):
        DnsMessage.decode(bytes.fromhex("000181800001000000000000") + b"\xc0\x0c\x00\x01\x00\x01")


def test_dhcp_and_stp_round_trip():
    dhcp = DhcpMessage(2, 5, M1, your_ip=A, server_id=B, netmask=IP("255.0.0.0"), router=B, dns=(A, B),
                       lease=60, domain="lab")
    assert DhcpMessage.decode(dhcp.encode()) == dhcp
    for vlan in (None, 10):
        bpdu = Bpdu((4096, 5), 4, (32768, 9), 0x8001, 1.0, topology_change=True, vlan=vlan)
        wire = bpdu.encode()
        assert Bpdu.decode(wire + b"\0" * 8, len(wire)) == bpdu


def test_damage_is_always_noticed():
    raw = Ethernet(M1, M2, 0x0800, IPv4(A, B, 1, Icmp(8).encode()).encode()).encode()
    for i in range(len(raw)):
        with pytest.raises(errors.ChecksumError):
            Ethernet.decode(raw[:i] + bytes([raw[i] ^ 1]) + raw[i + 1:])


def test_random_bytes_only_raise_packet_errors():
    rng = random.Random(1)
    seeds = [IPv4(A, B, 1, b"x").encode(), Arp(1, M1, A, M2, B).encode(),
             DnsMessage(1, DnsQuestion("a.b"), (DnsRecord("a.b", "TXT", "t"), DnsRecord("a.b", "MX", "1 m.b"))).encode(),
             DhcpMessage(1, 1, M1, dns=(A,), lease=1).encode(), TcpSegment(1, 2, 3, 4, 2, mss=9).encode(A, B)]
    decoders = [Ethernet.decode, IPv4.decode, Arp.decode, Icmp.decode, DnsMessage.decode, DhcpMessage.decode,
                lambda d: UdpDatagram.decode(d, A, B), lambda d: TcpSegment.decode(d, A, B),
                lambda d: TcpSegment._read_options(d), lambda d: Bpdu.decode(d, len(d))]
    for _ in range(4000):
        data = bytearray(rng.choice(seeds)) if rng.random() < 0.8 else bytearray(rng.randbytes(rng.randrange(80)))
        for _ in range(rng.randrange(4)):
            if data:
                data[rng.randrange(len(data))] = rng.randrange(256)
        data = data[:rng.randrange(len(data) + 1)] if rng.random() < 0.4 else data
        for decode in decoders:
            try:
                decode(bytes(data))
            except errors.PacketError:
                pass
