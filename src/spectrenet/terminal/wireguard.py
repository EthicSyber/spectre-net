"""The wg and wg-quick commands."""
from __future__ import annotations

import re
from typing import TYPE_CHECKING

from ..errors import ConfigurationError, NoFileError, TerminalError
from ..wireguard import FOLDER, WgPeer, WgPort, change, down, new_key, public_key, show_key, text_of, up, wg_ports

if TYPE_CHECKING:
    from .host import HostTerminal

PEER_WORDS = {"endpoint": "endpoint", "allowed-ips": "allowedips", "persistent-keepalive": "persistentkeepalive"}


def _port(t: "HostTerminal", name: str) -> WgPort:
    iface = t.device.interfaces.get(name)
    if not isinstance(iface, WgPort):
        raise TerminalError(f"Unable to access interface {name}: No such device")
    return iface


def _size(count: int) -> str:
    for unit, size in (("GiB", 1 << 30), ("MiB", 1 << 20), ("KiB", 1 << 10)):
        if count >= size:
            return f"{count / size:.2f} {unit}"
    return f"{count} B"


def _ago(seconds: int) -> str:
    parts = [(seconds // 3600, "hour"), (seconds // 60 % 60, "minute"), (seconds % 60, "second")]
    text = ", ".join(f"{n} {word}{'s' * (n != 1)}" for n, word in parts if n)
    return f"{text} ago" if text else "Now"


def _show(iface: WgPort) -> str:
    out = [f"interface: {iface.name}", f"  public key: {show_key(iface.public)}", "  private key: (hidden)",
           f"  listening port: {iface.listening}"]
    now = iface.device.clock.now
    for p in sorted(iface.peers.values(), key=lambda p: -(p.handshake_at if p.handshake_at is not None else -1)):
        out += ["", f"peer: {p.key}"]
        out += ["  preshared key: (hidden)"] * any(p.psk)
        if p.where:
            out.append(f"  endpoint: [{p.where[0]}]:{p.where[1]}" if p.where[0].version == 6 else
                       f"  endpoint: {p.where[0]}:{p.where[1]}")
        out.append(f"  allowed ips: {', '.join(map(str, p.allowed)) or '(none)'}")
        if p.handshake_at is not None:
            out.append(f"  latest handshake: {_ago(int(now - p.handshake_at))}")
        if p.received or p.sent:
            out.append(f"  transfer: {_size(p.received)} received, {_size(p.sent)} sent")
        if p.keepalive:
            out.append(f"  persistent keepalive: every {p.keepalive} second{'s' * (p.keepalive != 1)}")
    return "\n".join(out)


def _part(iface: WgPort, what: str) -> str:
    each = iface.peers.values()
    rows = {
        "public-key": lambda: [show_key(iface.public)], "private-key": lambda: [show_key(iface.private)],
        "listen-port": lambda: [str(iface.listening)], "peers": lambda: [p.key for p in each],
        "endpoints": lambda: [f"{p.key}\t" + (f"{p.where[0]}:{p.where[1]}" if p.where else "(none)") for p in each],
        "allowed-ips": lambda: [f"{p.key}\t{' '.join(map(str, p.allowed)) or '(none)'}" for p in each],
        "latest-handshakes": lambda: [f"{p.key}\t{int(iface.device.wall.at(p.handshake_at or 0)) if p.sessions else 0}"
                                      for p in each],
        "transfer": lambda: [f"{p.key}\t{p.received}\t{p.sent}" for p in each],
        "persistent-keepalive": lambda: [f"{p.key}\t{p.keepalive or 'off'}" for p in each]}
    if what not in rows:
        raise TerminalError(f"Invalid argument: {what}")
    return "\n".join(rows[what]())


def wg(t: "HostTerminal", args: list[str]) -> str:
    d = t.device
    if args[:1] == ["genkey"]:
        return new_key(d)
    if args[:1] == ["genpsk"]:
        return show_key(d.clock.random.randbytes(32))
    if args[:1] == ["pubkey"]:
        if t.stdin is None:
            raise TerminalError('pubkey reads a private key, as in "echo KEY | wg pubkey"')
        return public_key(t.stdin)
    if not args or args == ["show"] or args == ["show", "all"]:
        return "\n\n".join(_show(i) for i in wg_ports(d))
    if args[0] == "show" and args[1] == "interfaces":
        return " ".join(i.name for i in wg_ports(d))
    if args[0] == "show" and len(args) in (2, 3):
        iface = _port(t, args[1])
        return _part(iface, args[2]) if len(args) == 3 else _show(iface)
    if args[0] == "showconf" and len(args) == 2:
        return text_of(_port(t, args[1]), quick=False)
    if args[0] == "set" and len(args) > 2:
        return _set(_port(t, args[1]), args[2:])
    raise TerminalError("Usage: wg [show [IFACE [PART]] | showconf IFACE | set IFACE ... | genkey | genpsk | pubkey]")


def _set(iface: WgPort, words: list[str]) -> str:
    peer: WgPeer | None = None
    while words:
        word = words.pop(0)
        if word == "remove" and peer:
            peer.stop()
            iface.peers.pop(peer.public, None)
            peer = None
            continue
        if not words:
            raise TerminalError(f"Invalid argument: {word}")
        value = words.pop(0)
        if word == "peer":
            peer = iface.with_key(value)
        elif word in PEER_WORDS and peer:
            change(peer, {PEER_WORDS[word]: value})
        elif word == "listen-port" and value.isdigit() and int(value) < 65536:
            iface.close()
            iface.wanted = int(value)
            iface.refresh()
        else:
            raise TerminalError(f"Invalid argument: {word}")
    if iface.is_up:
        iface.open()
    return ""


def wg_quick(t: "HostTerminal", args: list[str]) -> str:
    d = t.device
    if len(args) != 2 or args[0] not in ("up", "down", "save", "strip"):
        raise TerminalError("Usage: wg-quick [ up | down | save | strip ] [ CONFIG_FILE | INTERFACE ]")
    action, name = args
    path = name if "/" in name else f"{FOLDER}/{name}.conf"
    name = re.sub(r"\.conf$", "", name.rpartition("/")[2])
    if action == "save":
        d.write_file(f"{FOLDER}/{name}.conf", text_of(_port(t, name)))
        return ""
    if action == "down":
        iface = d.interfaces.get(name)
        if not isinstance(iface, WgPort):
            raise TerminalError(f"`{name}' is not a WireGuard interface")
        down(d, name)
        return f"[#] ip link delete dev {name}"
    if action == "up" and name in d.interfaces:
        raise TerminalError(f"`{name}' already exists")
    try:
        text = d.read_file(t._more.path(path))
    except NoFileError:
        raise TerminalError(f"`{path}' does not exist") from None
    if action == "strip":
        return "\n".join(line for line in text.splitlines() if not re.match(r"\s*(Address|DNS|MTU|Post|Pre|Table)", line))
    try:
        iface = up(d, name, text)
    except ConfigurationError as exc:
        raise TerminalError(exc.message) from None
    out = [f"[#] ip link add {name} type wireguard", f"[#] wg setconf {name} /dev/fd/63"]
    out += [f"[#] ip -{6 if ':' in a else 4} address add {a} dev {name}" for a in iface.addresses]
    out.append(f"[#] ip link set mtu {iface.mtu} up dev {name}")
    out += [f"[#] resolvconf -a tun.{name} -m 0 -x"] * bool(iface.dns)
    for table in (d.stack, d.stack.v6):
        out += [f"[#] ip -{r.network.version} route add {r.network} dev {name}" for r in table.static_routes
                if r.interface is iface]
    if iface.sharing:
        out.append(f"[#] iptables -t nat -A POSTROUTING -s {iface.address.network} -j MASQUERADE")
    return "\n".join(out)
