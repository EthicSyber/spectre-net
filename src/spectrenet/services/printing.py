"""Printing over TCP port 9100, the way most network printers accept it."""
from __future__ import annotations

import re
from dataclasses import dataclass
from ipaddress import IPv4Address
from typing import TYPE_CHECKING

from ..clock import Timer
from ..tcp import TcpConnection

if TYPE_CHECKING:
    from ..devices import Device

PORT, SECONDS_PER_PAGE, BYTES_PER_PAGE = 9100, 2.0, 3000


@dataclass
class PrintJob:
    number: int
    name: str
    client: IPv4Address
    text: str
    pages: int
    printed: int = 0
    state: str = "waiting"  # waiting, printing, done or cancelled


class PrintServer:
    """Prints one job at a time and stops when the paper or toner runs out."""

    def __init__(self, device: "Device", paper: int, toner: int) -> None:
        self.device, self.paper, self.toner = device, paper, toner  # toner is counted in pages
        self.jobs: list[PrintJob] = []
        self._timer: Timer | None = None
        device.stack.tcp.listen(PORT, self._accept)

    @property
    def current(self) -> PrintJob | None:
        return next((j for j in self.jobs if j.state in ("waiting", "printing")), None)

    @property
    def state(self) -> str:
        if self.current and not self.paper:
            return "out of paper"
        if self.current and not self.toner:
            return "out of toner"
        return "printing" if self.current else "ready"

    def _accept(self, conn: TcpConnection) -> None:
        conn.on_close = self._finished

    def _finished(self, conn: TcpConnection) -> None:
        """The sender closing the connection marks the end of the document."""
        conn.close()
        text = bytes(conn.received).decode("utf-8", "replace")
        if conn.error or not text:
            return
        found = re.match(r'@PJL JOB NAME="([^"]*)"\r\n', text)
        text = text[found.end():] if found else text
        pages = sum(max(1, -(-len(part.encode()) // BYTES_PER_PAGE)) for part in text.split("\f"))
        job = PrintJob(len(self.jobs) + 1, found.group(1) if found else "document", conn.remote[0], text, pages)
        self.jobs.append(job)
        self.device.emit("printer.job", number=job.number, document=job.name, client=job.client, pages=pages)
        self.resume()

    def resume(self) -> None:
        job = self.current
        if not job or self._timer and self._timer.active or not self.device.powered:
            return
        if not self.paper or not self.toner:
            self.device.emit("printer.stopped", reason=self.state, number=job.number)
            return
        job.state = "printing"
        self._timer = self.device.clock.after(SECONDS_PER_PAGE, self._page, job)

    def _page(self, job: PrintJob) -> None:
        self.paper, self.toner, job.printed = self.paper - 1, self.toner - 1, job.printed + 1
        if job.printed == job.pages:
            job.state = "done"
            self.device.emit("printer.printed", number=job.number, document=job.name, pages=job.pages)
        self.resume()

    def power_lost(self) -> None:
        if self._timer:
            self._timer.cancel()
        for job in self.jobs:
            if job.state != "done":
                job.state = "cancelled"


def print_document(device: "Device", printer: str, text: str, name: str) -> None:
    """Send a document and wait until the printer has all of it. Printing itself takes longer."""
    conn = device.tcp_connect(printer, PORT)
    safe = re.sub(r'["\r\n]', " ", name)
    conn.send(f'@PJL JOB NAME="{safe}"\r\n{text}'.encode())
    conn.close()
    device.clock.run(until=lambda: conn.state in ("FIN_WAIT_2", "TIME_WAIT", "CLOSED"))
    if conn.error:
        raise conn.error
