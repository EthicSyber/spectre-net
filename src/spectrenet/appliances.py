"""Things with an address and a job but no command line: printers and cameras."""
from __future__ import annotations

import html
from typing import Any

from .addresses import in_url
from .devices import PC
from .discovery import Discovery
from .errors import ConfigurationError
from .services.printing import PrintServer
from .services.rtsp import RtspServer


class Appliance(PC):
    """Gets its address by DHCP unless given one, answers ping, and has a status page."""

    kind = "appliance"
    platform = ""

    def __init__(self, name: str, ip: str | None = "dhcp", gateway: str | None = None,
                 dns: "str | list[str] | None" = None, *, ip6: str | None = None,
                 gateway6: str | None = None) -> None:
        super().__init__(name, ip, gateway, dns, ip6=ip6, gateway6=gateway6)
        self.discovery = Discovery(self, self.platform, ("host",), cdp=False, lldp=True)
        self.serve_http({"/": self.page})  # type: ignore[dict-item]

    @property
    def options(self) -> dict[str, Any]:
        return {}

    def page(self) -> str:
        rows = "".join(f"<p>{html.escape(line)}</p>\n" for line in self.status().splitlines())
        return f"<h1>{html.escape(self.name)}</h1>\n{rows}"

    def status(self) -> str:
        raise NotImplementedError

    def terminal(self) -> Any:
        raise ConfigurationError(f"{self.name} has no command line",
                                 hint=f'From lab>, "look {self.name}" shows its panel. '
                                      f"From a PC, open its status page with curl.")


class Printer(Appliance):
    """Accepts documents on TCP port 9100. ``jobs`` holds what it was asked to print."""

    kind = "printer"
    platform = "SIM-PRINTER"

    def __init__(self, name: str, ip: str | None = "dhcp", gateway: str | None = None,
                 dns: "str | list[str] | None" = None, *, paper: int = 100, toner: int = 1000,
                 ip6: str | None = None, gateway6: str | None = None) -> None:
        super().__init__(name, ip, gateway, dns, ip6=ip6, gateway6=gateway6)
        self.printing = PrintServer(self, paper, toner)

    @property
    def options(self) -> dict[str, Any]:
        return {"paper": self.printing.paper, "toner": self.printing.toner}

    @property
    def jobs(self) -> list:
        return self.printing.jobs

    def refill(self, paper: int = 100, toner: int = 1000) -> None:
        """Top up, and carry on with any job that was waiting for it."""
        self.printing.paper, self.printing.toner = max(self.printing.paper, paper), max(self.printing.toner, toner)
        self.printing.resume()

    def power_off(self) -> None:
        super().power_off()
        self.printing.power_lost()

    def status(self) -> str:
        p = self.printing
        return "\n".join([f"Printer: {p.state}", f"Paper: {p.paper} sheets", f"Toner: {p.toner} pages left",
                          *(f"Job {j.number}: {j.name} from {j.client}, {j.printed}/{j.pages} pages, {j.state}"
                            for j in p.jobs[-5:])])


class Camera(Appliance):
    """Streams made-up video over RTSP to anyone who asks. ``bitrate`` is in bits per second.

    With ``adapter=False`` it takes its power from the network cable, so it needs a PoE port.
    """

    kind = "camera"
    platform = "SIM-CAMERA"
    power_class, watts = 3, 9.0

    def __init__(self, name: str, ip: str | None = "dhcp", gateway: str | None = None,
                 dns: "str | list[str] | None" = None, *, bitrate: int = 500_000,
                 adapter: bool = True, ip6: str | None = None, gateway6: str | None = None) -> None:
        if not 10_000 <= bitrate <= 100_000_000:
            raise ConfigurationError("A camera's bitrate must be from 10 thousand to 100 million bits per second")
        super().__init__(name, ip, gateway, dns, ip6=ip6, gateway6=gateway6)
        self.video = RtspServer(self, bitrate)
        self.adapter = self.powered = adapter

    @property
    def options(self) -> dict[str, Any]:
        return {"bitrate": self.video.bitrate, "adapter": self.adapter}

    def power_off(self) -> None:
        self.video.stop_all()
        super().power_off()

    def status(self) -> str:
        viewers = ", ".join(map(str, self.video.viewers)) or "nobody"
        where = self["eth0"].ip or next((in_url(ip) for ip in self.ip6("eth0") if not ip.is_link_local), self.name)
        return f"Camera: rtsp://{where}/live at {self.video.bitrate // 1000} kbit/s\nWatching: {viewers}"
