"""Things that run on devices: DNS, DHCP and a small web server."""
from .dhcp import DhcpClient, DhcpPool, DhcpServer
from .dhcp6 import Dhcp6Client, Dhcp6Pool, Dhcp6Server
from .dns import DnsServer, Resolver
from .http import HttpServer

__all__ = ["DhcpClient", "DhcpPool", "DhcpServer", "Dhcp6Client", "Dhcp6Pool", "Dhcp6Server", "DnsServer", "Resolver", "HttpServer"]
