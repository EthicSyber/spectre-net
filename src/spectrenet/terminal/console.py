"""Sitting in front of a virtual machine: its text console, or a shell in it, from the computer that it runs on."""
from __future__ import annotations

from typing import TYPE_CHECKING, Any

from ..logins import Line

if TYPE_CHECKING:
    from ..vms import Machine


class Seat:
    """Works like a RemoteTerminal for whoever types, but needs no network. ``user`` skips the login."""

    how, error = "console", None

    def __init__(self, machine: "Machine", user: str = "") -> None:
        self.machine, self.user = machine, user
        self.closed = False
        self.terminal: Any = None
        self._said = ""
        self._begin()

    @property
    def computer(self) -> Any:
        return self.machine.computer

    def _wait(self) -> None:
        """A machine that is starting shows its login a little later."""
        m = self.machine
        if m.running and not m.installing and "console" not in m.extra:
            m.host.clock.run(60, until=lambda: not m.running or m.computer is not None and m.computer.powered)

    def _begin(self) -> None:
        self._wait()
        computer = self.computer
        if not computer or not computer.powered:
            self._said = self.machine.extra.get("console", "")
            return
        self.terminal = computer.terminal()
        if self.user:
            self.terminal.become(self.user)
            self.terminal._others.clear()  # nobody to go back to
        elif computer.logins.names:
            self._said = self.terminal.arrive(Line("con0", "local"), "", "console")
            if computer.os == "linux":
                self._said = f"Spectre Linux 1 {computer.hostname} ttyS0\n\n" + self._said

    @property
    def prompt(self) -> str:
        return self.terminal.prompt if self.terminal else ""

    @property
    def hidden(self) -> bool:
        return bool(self.terminal and self.terminal.hidden)

    def read(self) -> str:
        said, self._said = self._said, ""
        return said

    def execute(self, line: str) -> str:
        m = self.machine
        if not m.running or m.paused and self.terminal:
            self.closed = not m.running
            return ""
        if self.terminal is None or not self.computer or not self.computer.powered:
            self.terminal = None
            self._begin()
            return self.read()
        out = str(self.terminal.execute(line))
        if not m.running or not m.computer or not m.computer.switched_on:
            self.closed = not m.running or self.user != ""
        elif not m.computer.powered:  # it starts again
            self.terminal = None
            if self.user:
                self.closed = True
            else:
                self._begin()
                out = "\n".join(filter(None, (out, self.read())))
        elif self.terminal.closed:
            if self.user:
                self.closed = True
            else:
                self.terminal = None
                self._begin()
                out = "\n".join(filter(None, (out, self.read())))
        return out

    def run(self, script: str) -> str:
        """Run several lines and return a transcript with prompts."""
        out = []
        for line in script.strip().splitlines():
            prompt, typed = self.prompt, "" if self.hidden else line.strip()
            said = self.execute(line.strip())
            out.append(f"{prompt}{typed}" + (f"\n{said}" if said else ""))
        return "\n".join(out)

    def close(self) -> None:
        self.closed = True
        if self.terminal:
            self.terminal.close()


__all__ = ["Seat"]
