"""MAC, IPv4 and IPv6 address handling, with Spectre errors instead of ValueError."""
from __future__ import annotations

import re
from functools import lru_cache
from ipaddress import IPv4Address, IPv4Interface, IPv4Network, IPv6Address, IPv6Interface, IPv6Network
from typing import Union

from .errors import InvalidIPError, InvalidMacError

LIMITED_BROADCAST = IPv4Address("255.255.255.255")
UNSPECIFIED = IPv4Address("0.0.0.0")
UNSPECIFIED6 = IPv6Address("::")
ALL_NODES, ALL_ROUTERS = IPv6Address("ff02::1"), IPv6Address("ff02::2")
IP = Union[IPv4Address, IPv6Address]


class Mac:
    """A 48-bit hardware address. Accepts aa:bb:.., aa-bb-.., aabb.ccdd.eeff."""

    __slots__ = ("value",)

    def __init__(self, value: "Mac | str | int | bytes") -> None:
        if isinstance(value, Mac):
            number = value.value
        elif isinstance(value, bytes) and len(value) == 6:
            number = int.from_bytes(value, "big")
        elif isinstance(value, int) and not isinstance(value, bool) and 0 <= value < 1 << 48:
            number = value
        elif isinstance(value, str) and re.fullmatch(
                r"([0-9a-fA-F]{2}([:-]))(?:[0-9a-fA-F]{2}\2){4}[0-9a-fA-F]{2}"
                r"|(?:[0-9a-fA-F]{4}\.){2}[0-9a-fA-F]{4}|[0-9a-fA-F]{12}", value):
            number = int(re.sub(r"[:.\-]", "", value), 16)
        else:
            raise InvalidMacError(f"{value!r} is not a MAC address", value=value)
        object.__setattr__(self, "value", number)

    def __setattr__(self, *_: object) -> None:
        raise AttributeError("Mac is immutable")

    @property
    def packed(self) -> bytes:
        return self.value.to_bytes(6, "big")

    @property
    def is_group(self) -> bool:
        """Broadcast or multicast."""
        return bool(self.value >> 40 & 1)

    @property
    def cisco(self) -> str:
        h = f"{self.value:012x}"
        return f"{h[:4]}.{h[4:8]}.{h[8:]}"

    @property
    def windows(self) -> str:
        return str(self).replace(":", "-").upper()

    def __str__(self) -> str:
        return ":".join(f"{b:02x}" for b in self.packed)

    def __repr__(self) -> str:
        return f"Mac('{self}')"

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Mac) and other.value == self.value

    def __hash__(self) -> int:
        return hash(self.value)


BROADCAST_MAC = Mac("ff:ff:ff:ff:ff:ff")


def group_mac(ip: IP) -> Mac:
    """The multicast MAC address that carries a multicast IP address."""
    if ip.version == 6:
        return Mac(0x333300000000 | int(ip) & 0xFFFFFFFF)
    return Mac(0x01005E000000 | int(ip) & 0x7FFFFF)


@lru_cache(4096)
def solicited_node(ip: IPv6Address) -> IPv6Address:
    """The group in which the holder of an address listens for "who has this address?"."""
    return IPv6Address(int(IPv6Address("ff02::1:ff00:0")) | int(ip) & 0xFFFFFF)


def from_mac(network: IPv6Network, mac: Mac) -> IPv6Address:
    """The address a device gives itself in a /64 (EUI-64, RFC 4291)."""
    raw = mac.packed
    tail = bytes([raw[0] ^ 2]) + raw[1:3] + b"\xff\xfe" + raw[3:]
    return IPv6Address(network.network_address.packed[:8] + tail)


def without_zone(ip: IP) -> IP:
    """fe80::1%eth0 becomes fe80::1."""
    return IPv6Address(ip.packed) if ip.version == 6 and ip.scope_id else ip


def in_url(ip: "IP | str") -> str:
    """How an address is written where a port may follow."""
    return f"[{ip}]" if ":" in str(ip) else str(ip)


def endpoint(ip: IP, port: int) -> str:
    return f"[{ip}]:{port}" if ip.version == 6 else f"{ip}:{port}"


def to_ip(value: "IPv4Address | str") -> IPv4Address:
    if isinstance(value, IPv4Interface):
        return value.ip
    if isinstance(value, IPv4Address):
        return value
    try:
        if isinstance(value, (bool, int)):
            raise ValueError
        return IPv4Address(value)
    except ValueError:
        raise InvalidIPError(f"{value!r} is not an IPv4 address", value=value) from None


def is_ip(value: str) -> bool:
    try:
        to_ip(value)
        return True
    except InvalidIPError:
        return False


def to_network(value: "IPv4Network | str") -> IPv4Network:
    try:
        return IPv4Network(value)
    except ValueError as exc:
        raise InvalidIPError(f"{value!r} is not an IPv4 network: {exc}", value=value) from None


def to_host_interface(value: "IPv4Interface | str") -> IPv4Interface:
    """An address with its prefix, checked to be one a host may really use."""
    try:
        if isinstance(value, str) and "/" not in value:
            raise ValueError("the prefix length is missing, such as /24")
        iface = IPv4Interface(value)
    except ValueError as exc:
        raise InvalidIPError(f"{value!r} is not an address with a prefix: {exc}", value=value) from None
    ip, net = iface.ip, iface.network
    if ip.is_multicast or ip.is_loopback or ip in (UNSPECIFIED, LIMITED_BROADCAST):
        raise InvalidIPError(f"{ip} cannot be assigned to an interface", value=value)
    if net.prefixlen < 31 and ip in (net.network_address, net.broadcast_address):
        kind = "network" if ip == net.network_address else "broadcast"
        raise InvalidIPError(f"{ip} is the {kind} address of {net}", value=value)
    return iface


# --- IPv6, and either kind -------------------------------------------------
def to_ip6(value: "IPv6Address | str") -> IPv6Address:
    if isinstance(value, IPv6Interface):
        return value.ip
    if isinstance(value, IPv6Address):
        return value
    try:
        if not isinstance(value, str):
            raise ValueError
        return IPv6Address(value)
    except ValueError:
        raise InvalidIPError(f"{value!r} is not an IPv6 address", value=value) from None


def is_ip6(value: str) -> bool:
    try:
        to_ip6(value)
        return True
    except InvalidIPError:
        return False


def to_any(value: "IP | str") -> IP:
    return to_ip6(value) if isinstance(value, IPv6Address) or ":" in str(value) else to_ip(value)


def is_any(value: str) -> bool:
    return is_ip(value) or is_ip6(value)


def to_interface6(value: "IPv6Interface | str") -> IPv6Interface:
    try:
        return IPv6Interface(value)
    except ValueError as exc:
        raise InvalidIPError(f"{value!r} is not an IPv6 address with a prefix: {exc}", value=value) from None


def to_network6(value: "IPv6Network | str") -> IPv6Network:
    try:
        return IPv6Network(value)
    except ValueError as exc:
        raise InvalidIPError(f"{value!r} is not an IPv6 network: {exc}", value=value) from None


def to_any_network(value: "IPv4Network | IPv6Network | str") -> "IPv4Network | IPv6Network":
    return to_network6(value) if ":" in str(value) else to_network(value)


def to_host_interface6(value: "IPv6Interface | str") -> IPv6Interface:
    """An address with its prefix, checked to be one a host may really use."""
    try:
        if isinstance(value, str) and "/" not in value:
            raise ValueError("the prefix length is missing, such as /64")
        iface = IPv6Interface(value)
    except ValueError as exc:
        raise InvalidIPError(f"{value!r} is not an IPv6 address with a prefix: {exc}", value=value) from None
    if iface.ip.is_multicast or iface.ip.is_loopback or iface.ip == UNSPECIFIED6 or iface.ip.scope_id:
        raise InvalidIPError(f"{iface.ip} cannot be assigned to an interface", value=value)
    return iface
