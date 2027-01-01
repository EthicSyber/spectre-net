"""SIP messages (RFC 3261), the short SDP bodies that go with them (RFC 4566), and RTP packets (RFC 3550)."""
from __future__ import annotations

import re
import struct
from dataclasses import dataclass, replace
from ipaddress import IPv4Address, IPv6Address

from ..errors import MalformedPacketError
from ._util import need, pack

SIP_PORT = 5060


@dataclass(frozen=True)
class SipMessage:
    """A request ("INVITE sip:1002@10.0.0.1 SIP/2.0") or a response ("SIP/2.0 200 OK")."""

    start: str
    headers: tuple[tuple[str, str], ...] = ()
    body: str = ""

    @property
    def method(self) -> str:
        """Empty for a response."""
        return "" if self.start.startswith("SIP/") else self.start.split(" ", 1)[0]

    @property
    def status(self) -> int:
        """0 for a request."""
        return int(self.start.split()[1]) if self.start.startswith("SIP/") else 0

    @property
    def reason(self) -> str:
        return self.start.split(" ", 2)[2] if self.status else ""

    def get(self, name: str) -> str:
        return next((v for n, v in self.headers if n.lower() == name.lower()), "")

    def parameter(self, header: str, name: str) -> str:
        found = re.search(rf";{name}=([^;>\s]+)", self.get(header))
        return found.group(1) if found else ""

    @property
    def sequence(self) -> tuple[int, str]:
        number, _, method = self.get("CSeq").partition(" ")
        return int(number), method

    def with_header(self, name: str, value: str) -> "SipMessage":
        kept = tuple(h for h in self.headers if h[0].lower() != name.lower())
        return replace(self, headers=(*kept, (name, value)))

    def encode(self) -> bytes:
        body = self.body.encode()
        lines = [self.start, *(f"{n}: {v}" for n, v in self.headers), f"Content-Length: {len(body)}", "", ""]
        return "\r\n".join(lines).encode() + body

    @classmethod
    def decode(cls, data: bytes) -> "SipMessage":
        head, gap, body = data.partition(b"\r\n\r\n")
        lines = head.decode("utf-8", "replace").split("\r\n")
        if not gap or not re.fullmatch(r"SIP/2\.0 [1-6]\d\d .*|[A-Z]+ \S+ SIP/2\.0", lines[0]):
            raise MalformedPacketError("SIP: not a request or a response")
        headers = []
        for line in lines[1:]:
            name, colon, value = line.partition(":")
            if not colon:
                raise MalformedPacketError("SIP: a header has no value")
            if name.lower() != "content-length":
                headers.append((name.strip(), value.strip()))
            elif not value.strip().isdigit() or int(value) > len(body):
                raise MalformedPacketError("SIP: the body is not as long as it says")
        made = cls(lines[0], tuple(headers), body.decode("utf-8", "replace"))
        if not re.fullmatch(r"\d{1,10} [A-Z]+", made.get("CSeq")) \
                or not all(made.get(n) for n in ("Via", "From", "To", "Call-ID")):
            raise MalformedPacketError("SIP: a required header is missing")
        return made


def user_of(uri: str) -> str:
    """The number in "Ann <sip:1001@10.0.0.1>;tag=5"."""
    found = re.search(r"sip:([^@>;\s]+)@", uri)
    return found.group(1) if found else ""


def make_sdp(ip: "IPv4Address | IPv6Address", port: int) -> str:
    """Where to send the sound, and in which form: G.711 u-law, 20 ms at a time."""
    return (f"v=0\r\no=- 0 0 IN IP{ip.version} {ip}\r\ns=call\r\nc=IN IP{ip.version} {ip}\r\nt=0 0\r\n"
            f"m=audio {port} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=ptime:20\r\n")


def read_sdp(text: str) -> "tuple[IPv4Address | IPv6Address, int] | None":
    ip = re.search(r"(?m)^c=IN IP([46]) ([\d.:a-fA-F]+)", text)
    port = re.search(r"(?m)^m=audio (\d{1,5}) RTP/AVP", text)
    if not ip or not port or not 0 < int(port.group(1)) < 65536:
        return None
    try:
        return (IPv6Address if ip.group(1) == "6" else IPv4Address)(ip.group(2)), int(port.group(1))
    except ValueError:
        return None


@dataclass(frozen=True)
class Rtp:
    kind: int  # 0 is G.711 u-law sound, 96 the cameras' video
    seq: int
    stamp: int
    source: int
    payload: bytes = b""

    def encode(self) -> bytes:
        return pack("RTP", "!BBHII", 0x80, self.kind, self.seq & 0xFFFF, self.stamp & 0xFFFFFFFF,
                    self.source) + self.payload

    @classmethod
    def decode(cls, data: bytes) -> "Rtp":
        need("RTP", data, 12)
        first, kind, seq, stamp, source = struct.unpack("!BBHII", data[:12])
        if first != 0x80:
            raise MalformedPacketError("RTP: not version 2")
        return cls(kind & 0x7F, seq, stamp, source, data[12:])
