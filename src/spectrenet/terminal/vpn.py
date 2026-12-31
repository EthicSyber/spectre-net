"""Commands for site-to-site VPNs: IKEv2, IPsec and the tunnels they protect."""
from __future__ import annotations

from ipaddress import IPv4Address, IPv4Network
from typing import TYPE_CHECKING, Any, Callable

from ..errors import InvalidInputError, TerminalError
from ..ipsec import HASHES, IKE_LIFE, Ike, IkeProfile, IpsecProfile, Known, Proposal, Sa, TransformSet
from ..tunnels import MTU, Tunnel
from ..vpn_ciphers import GROUPS
from .base import table
from .parser import Command

if TYPE_CHECKING:
    from ..devices import CiscoDevice
    from .cisco import CiscoTerminal

PROMPTS = {"ikeproposal": "(config-ikev2-proposal)#", "ikepolicy": "(config-ikev2-policy)#",
           "keyring": "(config-ikev2-keyring)#", "keypeer": "(config-ikev2-keyring-peer)#",
           "ikeprofile": "(config-ikev2-profile)#", "transform": "(cfg-crypto-trans)#",
           "ipsecprofile": "(ipsec-profile)#"}
AES = {"aes-cbc-128": 128, "aes-cbc-192": 192, "aes-cbc-256": 256}
SIGNS = {"esp-sha-hmac": "sha1", "esp-sha256-hmac": "sha256", "esp-sha512-hmac": "sha512"}


def ike_of(d: "CiscoDevice") -> Ike:
    """The router's IKE, started on first use."""
    if d.ike is None:
        d.ike = Ike(d)
    return d.ike


def commands(t: "CiscoTerminal") -> dict[str, list[Command]]:
    d = t.device
    if d.like != "router":
        return {}

    def enter(mode: str, table_name: str, make: Callable[[str], Any]) -> Callable[[str], None]:
        def go(name: str) -> None:
            t.step = getattr(ike_of(d).settings, table_name).setdefault(name, make(name))
            t.mode = mode
        return go

    def forget(table_name: str) -> Callable[[str], None]:
        def go(name: str) -> None:
            if d.ike and getattr(d.ike.settings, table_name).pop(name, None) is None:
                raise TerminalError(f"{name} does not exist")
            changed()
        return go

    def changed() -> None:
        """Give waiting tunnels another try with the new settings."""
        if d.ike:
            d.ike._pauses.clear()
            d.ike.look()

    def put(name: str, value: Any) -> None:
        setattr(t.step, name, value)
        changed()

    def words(name: str, known: Callable[[str], Any]) -> Callable[[str], None]:
        def read(text: str) -> None:
            found = [known(w) for w in text.lower().split()]
            if None in found:
                raise InvalidInputError(t._line, column=t._line.lower().find(text.lower()), position=99)
            put(name, list(dict.fromkeys(found)))
        return read

    def known_group(word: str) -> int | None:
        return int(word) if word.isdigit() and int(word) in GROUPS else None

    def policy(name: str) -> None:
        t.step = ike_of(d).settings.policies.setdefault(name, [])
        t.mode = "ikepolicy"

    def keyring(name: str) -> None:
        t.step = ike_of(d).settings.keyrings.setdefault(name, {})
        t.ring, t.mode = t.step, "keyring"

    def peer(name: str) -> None:
        t.step = t.ring.setdefault(name, Known(name))
        t.mode = "keypeer"

    def no_peer(name: str) -> None:
        t.ring.pop(name, None)
        t.mode = "keyring"

    def add_proposal(name: str) -> None:
        if name not in t.step:
            t.step.append(name)
        changed()

    def match(ip: IPv4Address, prefix: int = 32) -> None:
        if not int(ip) and prefix == 32:
            prefix = 0  # "0.0.0.0" means anybody
        net = IPv4Network((ip, prefix), strict=False)
        if net not in t.step.matches:
            t.step.matches.append(net)
        changed()

    def transform(name: str, cipher: str, bits: int = 128, sign: str = "") -> None:
        found = ike_of(d).settings.transforms.setdefault(name, TransformSet(name))
        found.bits, found.hash = bits, SIGNS[sign]
        t.step, t.mode = found, "transform"
        changed()

    def life(seconds: int) -> None:
        if not 120 <= seconds <= 86400:
            raise InvalidInputError(t._line, column=0, position=99)
        put("life", seconds)

    def tunnels() -> list[Tunnel]:
        for iface in t.targets:
            if not isinstance(iface, Tunnel):
                raise InvalidInputError(t._line, column=0, position=1)
        return t.targets  # type: ignore[return-value]

    def mode(how: str) -> None:
        for tunnel in tunnels():
            tunnel.set_mode(how)

    def protect(name: str) -> None:
        for tunnel in tunnels():
            if d.ike:
                for sa in [s for s in d.ike.sas if s.tunnel is tunnel]:
                    d.ike.close(sa)
            if name:
                ike_of(d)
            tunnel.protection = name
            if d.network:
                tunnel.check()

    def profile_mode(transport: bool) -> None:
        put("transport", transport)

    leave = [Command("exit", lambda: t._go("config")), Command("end", lambda: t._go("exec"))]
    transforms = [
        Command(f"crypto ipsec transform-set <word> esp-aes {bits}{' ' * bool(bits)}{sign}".replace("  ", " "),
                lambda name, bits=bits, sign=sign: transform(name, "aes", int(bits or 128), sign))
        for bits in ("", "128", "192", "256") for sign in SIGNS]
    shows = [Command("show crypto ikev2 sa", lambda: show_ike(d)),
             Command("show crypto ikev2 sa detailed", lambda: show_ike(d, True)),
             Command("show crypto ipsec sa", lambda: show_ipsec(d)),
             Command("show crypto session", lambda: show_session(d)),
             Command("show crypto ikev2 proposal", lambda: show_proposals(d))]
    ring_table = [Command("peer <word>", peer), Command("no peer <word>", no_peer)]
    return {
        "user": shows,
        "exec": [*shows, Command("clear crypto session", lambda: d.ike and d.ike.clear()),
                 Command("clear crypto ikev2 sa", lambda: d.ike and d.ike.clear()),
                 Command("clear crypto sa", lambda: d.ike and d.ike.clear())],
        "config": [
            Command("crypto ikev2 proposal <word>", enter("ikeproposal", "proposals", Proposal)),
            Command("no crypto ikev2 proposal <word>", forget("proposals")),
            Command("crypto ikev2 policy <word>", policy), Command("no crypto ikev2 policy <word>", forget("policies")),
            Command("crypto ikev2 keyring <word>", keyring),
            Command("no crypto ikev2 keyring <word>", forget("keyrings")),
            Command("crypto ikev2 profile <word>", enter("ikeprofile", "profiles", IkeProfile)),
            Command("no crypto ikev2 profile <word>", forget("profiles")), *transforms,
            Command("no crypto ipsec transform-set <word>", forget("transforms")),
            Command("crypto ipsec profile <word>", enter("ipsecprofile", "ipsec", IpsecProfile)),
            Command("no crypto ipsec profile <word>", forget("ipsec"))],
        "ikeproposal": [*leave, Command("encryption <line>", words("bits", AES.get), "", lambda text: [*AES]),
                        Command("integrity <line>", words("hashes", lambda w: w if w in HASHES else None), "",
                                lambda text: [*HASHES]),
                        Command("group <line>", words("groups", known_group), "", lambda text: [*map(str, GROUPS)])],
        "ikepolicy": [*leave, Command("proposal <word>", add_proposal),
                      Command("no proposal <word>", lambda name: t.step.remove(name) if name in t.step else None)],
        "keyring": [*leave, *ring_table],
        "keypeer": [Command("exit", lambda: t._go("keyring")), leave[1], *ring_table,
                    Command("address <ip>", lambda ip: put("network", IPv4Network((ip, 32 * bool(int(ip)))))),
                    Command("address <ip> <mask>", lambda ip, m: put("network", IPv4Network((ip, m), strict=False))),
                    Command("pre-shared-key <word>", lambda key: put("key", key)),
                    Command("pre-shared-key 0 <word>", lambda key: put("key", key)),
                    Command("no pre-shared-key", lambda: put("key", ""))],
        "ikeprofile": [
            *leave, Command("match identity remote address <ip>", match),
            Command("match identity remote address <ip> <mask>", match),
            Command("no match identity remote", lambda: put("matches", [])),
            Command("identity local address <ip>", lambda ip: put("local", ip)),
            Command("no identity local", lambda: put("local", None)),
            Command("authentication remote pre-share", lambda: put("remote_auth", True)),
            Command("authentication local pre-share", lambda: put("local_auth", True)),
            Command("no authentication remote pre-share", lambda: put("remote_auth", False)),
            Command("no authentication local pre-share", lambda: put("local_auth", False)),
            Command("keyring local <word>", lambda name: put("keyring", name)),
            Command("dpd <seconds0> <rank> periodic", lambda every, again: put("dpd", (max(10, every), max(2, again)))),
            Command("no dpd", lambda: put("dpd", None))],
        "transform": [*leave, Command("mode transport", lambda: profile_mode(True)),
                      Command("mode tunnel", lambda: profile_mode(False))],
        "ipsecprofile": [*leave, Command("set transform-set <word>", lambda name: put("transform", name)),
                         Command("set ikev2-profile <word>", lambda name: put("ike", name)),
                         Command("set security-association lifetime seconds <number>", life)],
        "if": [Command("tunnel mode gre ip", lambda: mode("gre")), Command("no tunnel mode", lambda: mode("gre")),
               Command("tunnel mode ipsec ipv4", lambda: mode("ipsec")),
               Command("tunnel protection ipsec profile <word>", protect),
               Command("no tunnel protection ipsec profile", lambda: protect("")),
               Command("no tunnel protection ipsec profile <word>", lambda name: protect(""))]}


# --- saving ------------------------------------------------------------------------------------
def running(d: "CiscoDevice") -> list[str]:
    if not d.ike:
        return []
    s, out = d.ike.settings, []
    for p in s.proposals.values():
        out += ["!", f"crypto ikev2 proposal {p.name}"]
        out += [f" encryption {' '.join(f'aes-cbc-{b}' for b in p.bits)}"] * bool(p.bits)
        out += [f" integrity {' '.join(p.hashes)}"] * bool(p.hashes)
        out += [f" group {' '.join(map(str, p.groups))}"] * bool(p.groups)
    for name, proposals in s.policies.items():
        out += ["!", f"crypto ikev2 policy {name}", *(f" proposal {p}" for p in proposals)]
    for name, ring in s.keyrings.items():
        out += ["!", f"crypto ikev2 keyring {name}"]
        for k in ring.values():
            out.append(f" peer {k.name}")
            out += [f"  address {_net(k.network)}"] * bool(k.network)
            out += [f"  pre-shared-key 0 {k.key}"] * bool(k.key)
    for p in s.profiles.values():
        out += ["!", f"crypto ikev2 profile {p.name}"]
        out += [f" match identity remote address {n.network_address} {n.netmask}" for n in p.matches]
        out += [f" identity local address {p.local}"] * bool(p.local)
        out += [" authentication remote pre-share"] * p.remote_auth + [" authentication local pre-share"] * p.local_auth
        out += [f" keyring local {p.keyring}"] * bool(p.keyring)
        out += [f" dpd {p.dpd[0]} {p.dpd[1]} periodic"] if p.dpd else []
    for x in s.transforms.values():
        sign = next(word for word, name in SIGNS.items() if name == x.hash)
        out += ["!", f"crypto ipsec transform-set {x.name} esp-aes {f'{x.bits} ' if x.bits != 128 else ''}{sign}",
                f" mode {'transport' if x.transport else 'tunnel'}"]
    for i in s.ipsec.values():
        out += ["!", f"crypto ipsec profile {i.name}"]
        out += [f" set security-association lifetime seconds {i.life}"] * (i.life != 3600)
        out += [f" set transform-set {i.transform}"] * bool(i.transform)
        out += [f" set ikev2-profile {i.ike}"] * bool(i.ike)
    return out


def _net(net: IPv4Network) -> str:
    return f"{net.network_address}" + f" {net.netmask}" * (net.prefixlen != 32)


def running_tunnel(tunnel: Tunnel) -> list[str]:
    return ["tunnel mode ipsec ipv4"] * (tunnel.mode == "ipsec") \
        + [f"tunnel protection ipsec profile {tunnel.protection}"] * bool(tunnel.protection)


def usual_mtu(iface: Any) -> int:
    return MTU[iface.mode] if isinstance(iface, Tunnel) else 1492 if iface.name.startswith("Dialer") else 1500


# --- show ------------------------------------------------------------------------------------
def _sas(d: "CiscoDevice") -> list[Sa]:
    return [sa for sa in d.ike.sas] if d.ike else []


def show_ike(d: "CiscoDevice", more: bool = False) -> str:
    out = []
    for n, sa in enumerate(_sas(d), 1):
        rows = [("Tunnel-id", "Local", "Remote", "fvrf/ivrf", "Status"),
                (n, f"{sa.local}/{sa.via}", f"{sa.peer}/{sa.port}", "none/none",
                 "READY" if sa.state == "READY" else "IN-NEG")]
        out.append(table(rows, (10, 23, 23, 21, 8)))
        bits, name, group = sa.chosen
        if bits:
            signs = "PSK" if sa.state == "READY" else "Unknown - 0"
            out.append(f"      Encr: AES-CBC, keysize: {bits}, PRF: {name.upper()}, Hash: {name.upper()}"
                       f"{'96' if name == 'sha1' else ''}, DH Grp:{group}, Auth sign: {signs}, Auth verify: {signs}")
            out.append(f"      Life/Active Time: {IKE_LIFE}/{int(d.clock.now - sa.since)} sec")
        if more:
            ours, theirs = (sa.first, sa.second) if sa.began else (sa.second, sa.first)
            dpd = f"configured for {sa.profile.dpd[0]} seconds, retry {sa.profile.dpd[1]}" \
                if sa.profile and sa.profile.dpd else "is not enabled"
            out += [f"      Local spi: {ours.hex().upper()}       Remote spi: {theirs.hex().upper()}",
                    f"      Remote id: {sa.identity or 'not known yet'}", f"      DPD {dpd}",
                    f"      NAT-T is {'' if sa.natted else 'not '}detected",
                    f"      Initiator of SA : {'Yes' if sa.began else 'No'}"]
        out.append("")
    return " IPv4 Crypto IKEv2  SA\n\n" + "\n".join(out).rstrip() if out else ""


def show_ipsec(d: "CiscoDevice") -> str:
    out = []
    for i in d.interfaces.values():
        if not isinstance(i, Tunnel) or not i.protection:
            continue
        c = d.ike.child_for(i)
        n = c.counters if c else {}
        ends = ("0.0.0.0/0.0.0.0/0/0",) * 2 if i.mode == "ipsec" else (
            f"{i.source_ip}/255.255.255.255/47/0", f"{i.destination}/255.255.255.255/47/0")
        out += [f"interface: {i.name}", f"    Crypto map tag: {i.name}-head-0, local addr {i.source_ip}", "",
                f"   local  ident (addr/mask/prot/port): ({ends[0]})",
                f"   remote ident (addr/mask/prot/port): ({ends[1]})",
                f"   current_peer {i.destination} port {c.sa.port if c else 500}",
                f"    #pkts encaps: {n.get('encaps', 0)}, #pkts encrypt: {n.get('encaps', 0)}, "
                f"#pkts digest: {n.get('encaps', 0)}",
                f"    #pkts decaps: {n.get('decaps', 0)}, #pkts decrypt: {n.get('decaps', 0)}, "
                f"#pkts verify: {n.get('decaps', 0)}",
                f"    #send errors 0, #recv errors {n.get('errors', 0) + n.get('replayed', 0)}", "",
                f"     local crypto endpt.: {i.source_ip}, remote crypto endpt.: {i.destination}",
                f"     current outbound spi: 0x{c.theirs:X}({c.theirs})" if c else
                "     current outbound spi: 0x0(0)"]
        for way, spi in (("inbound", c.ours), ("outbound", c.theirs)) if c else ():
            sign = next(word for word, name in SIGNS.items() if name == c.transform.hash)
            mode = "Transport" if c.transform.transport and i.mode == "gre" else "Tunnel"
            out += ["", f"     {way} esp sas:", f"      spi: 0x{spi:X}({spi})",
                    f"        transform: esp-{f'{c.transform.bits}-' if c.transform.bits != 128 else ''}aes {sign} ,",
                    f"        in use settings ={{{mode}{' UDP-Encaps' if c.sa.natted else ''}, }}",
                    f"        sa timing: remaining key lifetime (sec): {max(0, int(c.until - d.clock.now))}",
                    "        replay detection support: Y", "        Status: ACTIVE(ACTIVE)"]
        out.append("")
    return "\n".join(out).rstrip()


def show_session(d: "CiscoDevice") -> str:
    out = ["Crypto session current status", ""]
    for i in d.interfaces.values():
        if not isinstance(i, Tunnel) or not i.protection:
            continue
        sa = next((s for s in d.ike.sas if s.tunnel is i), None)
        up = sa is not None and sa.state == "READY"
        why = d.ike.failures.get(i, "")
        state = "UP-ACTIVE" if up else "DOWN-NEGOTIATING" if sa else "DOWN"
        out += [f"Interface: {i.name}", f"Session status: {state}",
                f"Peer: {i.destination} port {sa.port if sa else 500}"]
        if up:
            out += [f"  Session ID: {d.ike.sas.index(sa) + 1}",
                    f"  IKEv2 SA: local {sa.local}/{sa.via} remote {sa.peer}/{sa.port} Active"]
        elif why:
            out.append(f"  Last failure: {why}")
        ends = "ip 0.0.0.0/0.0.0.0 0.0.0.0/0.0.0.0" if i.mode == "ipsec" else \
            f"47 host {i.source_ip} host {i.destination}"
        out += [f"  IPSEC FLOW: permit {ends}", f"        Active SAs: {2 * len(sa.children) if up else 0}, "
                "origin: crypto map", ""]
    return "\n".join(out).rstrip()


def show_proposals(d: "CiscoDevice") -> str:
    from ..ipsec import DEFAULT
    out = []
    for p in [DEFAULT, *(d.ike.settings.proposals.values() if d.ike else ())]:
        out += [f" IKEv2 proposal: {p.name}" + "" if p.complete else f" IKEv2 proposal: {p.name} (incomplete)",
                "     Encryption : " + " ".join(f"AES-CBC-{b}" for b in p.bits),
                "     Integrity  : " + " ".join(h.upper() for h in p.hashes),
                "     PRF        : " + " ".join(h.upper() for h in p.hashes),
                "     DH Group   : " + " ".join(f"DH_GROUP_{g}" for g in p.groups)]
    return "\n".join(out)


def tunnel_text(iface: Tunnel) -> list[str]:
    """How "show interfaces" describes the kind of tunnel."""
    kind = "IPSEC/IP" if iface.mode == "ipsec" else "GRE/IP"
    return [f"  Tunnel protocol/transport {kind}"]


def protection_text(iface: Tunnel) -> list[str]:
    return [f'  Tunnel protection via IPSec (profile "{iface.protection}")'] * bool(iface.protection)
