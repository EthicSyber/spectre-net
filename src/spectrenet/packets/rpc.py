"""Remote procedure calls (RFC 5531) and their way to write numbers and text (XDR, RFC 4506), as NFS uses them."""
from __future__ import annotations

import struct
from dataclasses import dataclass

from ..errors import MalformedPacketError, TruncatedPacketError

PORTMAP, NFS, MOUNT = 100000, 100003, 100005  # program numbers
NFS_CALLS = {1: "getattr", 2: "setattr", 3: "lookup", 4: "access", 6: "read", 7: "write", 8: "create", 9: "mkdir",
             12: "remove", 13: "rmdir", 14: "rename", 16: "readdir", 17: "readdirplus", 18: "fsstat", 19: "fsinfo",
             20: "pathconf", 21: "commit"}
PORTMAP_PORT, NFS_PORT, MOUNT_PORT = 111, 2049, 20048


def u32(*values: int) -> bytes:
    return struct.pack(f"!{len(values)}I", *values)


def u64(value: int) -> bytes:
    return struct.pack("!Q", value)


def opaque(data: "bytes | str") -> bytes:
    raw = data.encode() if isinstance(data, str) else data
    return u32(len(raw)) + raw + bytes(-len(raw) % 4)


class Xdr:
    """Reads values one after the other."""

    def __init__(self, data: bytes) -> None:
        self.data, self.at = data, 0

    def take(self, size: int) -> bytes:
        if self.at + size > len(self.data):
            raise TruncatedPacketError("RPC: the message ends too early")
        self.at += size
        return self.data[self.at - size:self.at]

    def u32(self) -> int:
        return int.from_bytes(self.take(4), "big")

    def u64(self) -> int:
        return int.from_bytes(self.take(8), "big")

    def opaque(self) -> bytes:
        size = self.u32()
        data = self.take(size)
        self.take(-size % 4)
        return data

    def text(self) -> str:
        return self.opaque().decode("utf-8", "replace")

    def rest(self) -> bytes:
        return self.take(len(self.data) - self.at)


@dataclass(frozen=True)
class RpcCall:
    ident: int
    program: int
    version: int
    procedure: int
    body: bytes = b""
    machine: str = ""

    def encode(self) -> bytes:
        who = opaque(u32(0) + opaque(self.machine) + u32(0, 0, 0))  # user and group 0, no others
        return (u32(self.ident, 0, 2, self.program, self.version, self.procedure, 1) + who + u32(0, 0) + self.body)


@dataclass(frozen=True)
class RpcReply:
    ident: int
    body: bytes = b""
    status: int = 0  # 1 is an unknown program, 3 an unknown procedure, 4 garbage

    def encode(self) -> bytes:
        return u32(self.ident, 1, 0, 0, 0, self.status) + self.body


def read_rpc(data: bytes) -> "RpcCall | RpcReply":
    x = Xdr(data)
    ident, kind = x.u32(), x.u32()
    if kind == 1:
        if x.u32():
            raise MalformedPacketError("RPC: the call was denied")
        x.u32(), x.opaque()
        status = x.u32()
        return RpcReply(ident, x.rest(), status)
    if kind or x.u32() != 2:
        raise MalformedPacketError("RPC: neither a call nor a reply")
    program, version, procedure, flavour, who = x.u32(), x.u32(), x.u32(), x.u32(), Xdr(x.opaque())
    x.u32(), x.opaque()
    machine = ""
    if flavour == 1:
        who.u32()
        machine = who.text()
    return RpcCall(ident, program, version, procedure, x.rest(), machine)


def frame(message: bytes) -> bytes:
    """Over TCP every message starts with its length."""
    return u32(0x80000000 | len(message)) + message


def split(buffer: bytearray) -> bytes | None:
    """Take one whole message off the front of a buffer."""
    if len(buffer) < 4:
        return None
    size = int.from_bytes(buffer[:4], "big") & 0x7FFFFFFF
    if size > 2 ** 21:
        raise MalformedPacketError("RPC: impossible length")
    if len(buffer) < 4 + size:
        return None
    message = bytes(buffer[4:4 + size])
    del buffer[:4 + size]
    return message
