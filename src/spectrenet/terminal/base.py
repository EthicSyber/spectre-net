"""What every terminal shares. Terminals return text; they never print."""
from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from ..devices import Device


class Terminal:
    def __init__(self, device: "Device") -> None:
        self.device = device
        self.history: list[str] = []
        self.closed = False

    @property
    def prompt(self) -> str:
        raise NotImplementedError

    def execute(self, line: str) -> str:
        """Run one line and return its output. Bad input returns an error message, as on a real device."""
        raise NotImplementedError

    def run(self, script: str) -> str:
        """Run several lines and return a transcript with prompts."""
        out = []
        for line in script.strip().splitlines():
            prompt = self.prompt
            result = self.execute(line.strip())
            out.append(f"{prompt}{line.strip()}" + (f"\n{result}" if result else ""))
        return "\n".join(out)


def table(rows: list[tuple[Any, ...]], widths: tuple[int, ...]) -> str:
    """Left-aligned columns. The last one is not padded."""
    return "\n".join("".join(f"{cell!s:<{w}}" for cell, w in zip(row, widths, strict=True)).rstrip()
                     for row in rows)
