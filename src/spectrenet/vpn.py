"""A VPN gateway: one computer in the office through which people at home or on the road get in."""
from __future__ import annotations

from typing import TYPE_CHECKING

from .addresses import to_any, to_host_interface, to_ip
from .devices import PC
from .errors import ConfigurationError
from .renamed import settings
from .wireguard import FOLDER, PORT, WgPort, new_key, public_key, show_key, split_endpoint, text_of, up

if TYPE_CHECKING:
    from .addresses import IP

NAME = "wg0"


class VpnGateway(PC):
    """A Linux machine with WireGuard. ``client`` lets one more computer in.

    ``vpn`` is its address inside the VPN with the size of that network. Clients use the gateway's own address in
    the office, unless ``share_internet`` is False: then the office's router needs a route back to the VPN's network.
    """

    kind = "vpn"
    forwarding = True

    @settings(interfaces="ports", share="share_internet")
    def __init__(self, name: str, ip: str | None = None, gateway: str | None = None,
                 dns: "str | list[str] | None" = None, *, vpn: str | None = "10.8.0.1/24", port: int = PORT,
                 share_internet: bool = True, os: str = "linux", ports: int = 1) -> None:
        super().__init__(name, ip, gateway, dns, os=os, ports=ports)
        if vpn:
            inner = to_host_interface(vpn)
            text = f"[Interface]\nAddress = {inner}\nListenPort = {port}\nPrivateKey = {new_key(self)}\n"
            if share_internet:
                text += f"PostUp = iptables -t nat -A POSTROUTING -s {inner.network} -j MASQUERADE\n"
            self.files.own.folders_to(FOLDER)
            up(self, NAME, text)
            self._keep()

    @property
    def wg(self) -> WgPort:
        found = self.interfaces.get(NAME)
        if not isinstance(found, WgPort):
            raise ConfigurationError(f"The VPN of {self.name} is not running", hint="Start it with wg-quick up wg0.")
        return found

    def _keep(self) -> None:
        """Write the settings down, so that they are still there after "wg-quick down" and "up"."""
        self.files.own.data[f"{FOLDER}/{NAME}.conf"] = text_of(self.wg).encode()

    def client(self, computer: PC, *, routes: "list[str] | None" = None, endpoint: str | None = None,
               dns: "str | list[str] | None" = None, keepalive: int = 25) -> "IP":
        """Set up both ends for one more computer, and connect it. Returns its address in the VPN.

        ``routes`` are the networks it reaches through the VPN, or None for the whole internet too. ``endpoint`` is
        where this gateway is found from outside, such as "203.0.113.10" or "vpn.example.com:51820".
        """
        wg, inner = self.wg, self.wg.address
        taken = {inner.ip, *(n.network_address for p in wg.peers.values() for n in p.allowed)}
        free = next((ip for ip in inner.network.hosts() if ip not in taken), None)
        if free is None:
            raise ConfigurationError(f"{inner.network} has no address left")
        if NAME in computer.interfaces:
            raise ConfigurationError(f"{computer.name} already has a VPN", hint="Stop it with wg-quick down wg0.")
        if endpoint is None:
            if not self["eth0"].ip:
                raise ConfigurationError(f"{self.name} has no address yet", hint="Say where it is with endpoint=...")
            endpoint = str(self["eth0"].ip)
        try:
            split_endpoint(endpoint)
        except ConfigurationError:
            endpoint = f"{endpoint}:{wg.wanted or PORT}"
        private = new_key(computer)
        text = [f"[Interface]\nAddress = {free}/32\nPrivateKey = {private}"]
        if dns:
            text.append("DNS = " + ", ".join(str(to_ip(d)) for d in ([dns] if isinstance(dns, str) else dns)))
        allowed = ["0.0.0.0/0"] if routes is None else [str(inner.network), *routes]
        text.append(f"\n[Peer]\nPublicKey = {show_key(wg.public)}\nAllowedIPs = {', '.join(allowed)}\n"
                    f"Endpoint = {endpoint}" + f"\nPersistentKeepalive = {keepalive}" * bool(keepalive) + "\n")
        made = "\n".join(text)
        up(computer, NAME, made)
        computer.files.own.folders_to(FOLDER)
        computer.files.own.data[f"{FOLDER}/{NAME}.conf"] = made.encode()
        peer = wg.with_key(public_key(private))
        wg.allow(peer, [f"{free}/32"])
        self._keep()
        return to_any(str(free))
