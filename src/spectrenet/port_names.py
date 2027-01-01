"""What ports are called, after the public list that IANA keeps."""
from __future__ import annotations

BOTH = {7: "echo", 9: "discard", 13: "daytime", 17: "qotd", 19: "chargen", 37: "time", 53: "domain", 88: "kerberos", 111: "sunrpc",
        123: "ntp", 161: "snmp", 389: "ldap", 443: "https", 636: "ldaps", 1645: "datametrics", 1812: "radius", 1813: "radius-acct",
        2049: "nfs", 3478: "stun", 5060: "sip", 5061: "sips"}
TCP_NAMES = BOTH | {
    20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 43: "whois", 49: "tacacs", 70: "gopher", 79: "finger", 80: "http",
    81: "hosts2-ns", 82: "xfer", 110: "pop3", 113: "auth", 119: "nntp", 135: "epmap", 139: "netbios-ssn", 143: "imap2", 162: "snmp-trap",
    179: "bgp", 445: "microsoft-ds", 465: "submissions", 512: "exec", 513: "login", 514: "shell", 515: "printer", 548: "afpovertcp",
    554: "rtsp", 587: "submission", 631: "ipp", 860: "iscsi", 873: "rsync", 993: "imaps", 995: "pop3s", 1080: "socks", 1433: "ms-sql-s",
    1521: "ncube-lm", 1720: "h323hostcall", 1723: "pptp", 1883: "mqtt", 2000: "cisco-sccp", 2082: "infowave", 3128: "ndl-aas",
    3260: "iscsi-target", 3306: "mysql", 3389: "ms-wbt-server", 3690: "svn", 5000: "commplex-main", 5201: "targus-getdata1",
    5222: "xmpp-client", 5269: "xmpp-server", 5432: "postgresql", 5671: "amqps", 5672: "amqp", 5900: "rfb", 5985: "wsman",
    6379: "redis", 6443: "sun-sr-https", 6514: "syslog-tls", 6697: "ircs-u", 8000: "irdmi", 8008: "http-alt", 8080: "http-alt",
    8081: "sunproxyadmin", 8443: "pcsync-https", 8883: "secure-mqtt", 9000: "cslistener", 9090: "websm", 9100: "pdl-datastream",
    9418: "git", 10000: "ndmp", 11211: "memcache", 27017: "mongodb"}
UDP_NAMES = BOTH | {
    67: "bootps", 68: "bootpc", 69: "tftp", 137: "netbios-ns", 138: "netbios-dgm", 162: "snmp-trap", 500: "isakmp", 514: "syslog",
    520: "route", 546: "dhcpv6-client", 547: "dhcpv6-server", 1194: "openvpn", 1701: "l2f", 1900: "ssdp", 1985: "hsrp", 4500: "ipsec-nat-t",
    4789: "vxlan", 5246: "capwap-control", 5247: "capwap-data", 5353: "mdns"}

# nmap has older names of its own for some
NMAP_TCP = {135: "msrpc", 143: "imap", 465: "smtps", 548: "afp", 1521: "oracle", 3128: "squid-http", 3260: "iscsi", 5000: "upnp",
            5900: "vnc", 8000: "http-alt", 8008: "http", 8080: "http-proxy", 8081: "blackice-icecap", 8443: "https-alt", 9090: "zeus-admin",
            9100: "jetdirect", 10000: "snet-sensor-mgmt", 27017: "mongod", 11211: "memcache", 6443: "sun-sr-https", 111: "rpcbind",
            88: "kerberos-sec", 162: "snmptrap"}
NMAP_UDP = {67: "dhcps", 68: "dhcpc", 111: "rpcbind", 162: "snmptrap", 4500: "nat-t-ike", 1701: "L2TP", 1900: "upnp", 5353: "zeroconf",
            88: "kerberos-sec", 1985: "hsrp"}


def port_name(port: int, proto: str = "tcp") -> str:
    """The name of a port, or its number."""
    return (TCP_NAMES if proto == "tcp" else UDP_NAMES).get(port, str(port))
