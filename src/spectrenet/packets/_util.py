from __future__ import annotations

import struct

from ..errors import PacketEncodeError, TruncatedPacketError


def pack(layer: str, fmt: str, *values: object) -> bytes:
    try:
        return struct.pack(fmt, *values)
    except struct.error as exc:
        raise PacketEncodeError(f"{layer}: a field is out of range ({exc})") from None


def need(layer: str, data: bytes, size: int) -> None:
    if len(data) < size:
        raise TruncatedPacketError(f"{layer}: need {size} bytes, got {len(data)}",
                                   needed=size, got=len(data))
