"""A very small web server, so there is something to fetch over TCP."""
from __future__ import annotations

from typing import TYPE_CHECKING

from ..tcp import TcpConnection

if TYPE_CHECKING:
    from ..devices import Device

REASONS = {200: "OK", 400: "Bad Request", 404: "Not Found"}


class HttpServer:
    def __init__(self, device: "Device", pages: dict[str, str] | None = None, port: int = 80) -> None:
        self.device, self.port = device, port
        self.pages = pages if pages is not None else {"/": f"<h1>{device.name}</h1>\n"}
        self._buffers: dict[TcpConnection, bytes] = {}
        device.stack.tcp.listen(port, self._accept)

    def close(self) -> None:
        self.device.stack.tcp.unlisten(self.port)

    def _accept(self, conn: TcpConnection) -> None:
        self._buffers[conn] = b""
        conn.on_data = self._data
        conn.on_close = self._closed

    def _closed(self, conn: TcpConnection) -> None:
        self._buffers.pop(conn, None)
        conn.close()

    def _data(self, conn: TcpConnection, data: bytes) -> None:
        if conn not in self._buffers:
            return
        self._buffers[conn] += data
        if b"\r\n\r\n" not in self._buffers[conn]:
            return
        line = self._buffers.pop(conn).split(b"\r\n")[0].decode("latin-1").split()
        if len(line) != 3 or line[0] != "GET":
            status, body = 400, "Bad request\n"
        elif line[1] in self.pages:
            status, body = 200, self.pages[line[1]]
            body = body() if callable(body) else body
        else:
            status, body = 404, "Not found\n"
        self.device.emit("http.request", client=conn.remote[0], path=line[1] if len(line) > 1 else "",
                         status=status)
        raw = body.encode()
        conn.send(f"HTTP/1.1 {status} {REASONS[status]}\r\nServer: spectre-net\r\n"
                  f"Content-Length: {len(raw)}\r\nConnection: close\r\n\r\n".encode() + raw)
        conn.close()
