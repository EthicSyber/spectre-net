"""``python -m spectrenet``: open a lab and use its devices from one prompt."""
from __future__ import annotations

import argparse
import sys

from .appliances import Printer
from .errors import ConfigurationError, SpectreError
from .home import HomeRouter
from .labs import LABS
from .network import Network
from .phones import Phone
from .terminal import Terminal

HELP = """Lab commands:
  devices                 list the devices
  links                   list the cables and any faults
  use NAME                open a device's terminal ("exit" comes back here)
  look NAME               see a hub's lights, a printer's panel and so on
  call A B [SECONDS]      phone somebody by name or number, such as "call phone1 1002";
                          "dial A B" leaves the call open until "hangup A"
  forward ROUTER PORT NAME [PORT]
                          let the internet reach a PC behind a home router, such as
                          "forward home 8080 pc1 80"; "forward home 8080 off" stops it
  refill NAME             give a printer paper and toner
  unplug A B / plug A B   pull a cable out, or put it back
  connect A B             add a cable, such as "connect laptop sw1:g0/3"
  disconnect A B          take a cable away for good
  loss A B RATE           lose this share of frames, such as 0.2
  delay A B SECONDS       slow a cable down
  power NAME on|off       switch a device on or off
  fix                     undo every fault
  wait SECONDS            let simulated time pass
  capture FILE.pcap       record everything, or add a NAME for what one device
                          sees; "capture stop" writes the file for Wireshark
  save FILE.json          save the whole lab
  quit"""


class Shell:
    def __init__(self, net: Network) -> None:
        self.net = net
        self.terminals: dict[str, Terminal] = {}
        self.current: Terminal | None = None
        self.capture: tuple | None = None
        self.done = False

    @property
    def prompt(self) -> str:
        return self.current.prompt if self.current else "lab> "

    def execute(self, line: str) -> str:
        if self.current:
            out = self.current.execute(line)
            if self.current.closed:
                self.current.closed, self.current = False, None
            return out
        words = line.split()
        if not words:
            return ""
        try:
            return self._run(words[0].lower(), words[1:])
        except SpectreError as exc:
            return f"{exc.message}" + (f"\n{exc.hint}" if exc.hint else "")
        except (ValueError, IndexError, TypeError):
            return 'That needs different words. Type "help" to see how it is written.'
        except OSError as exc:
            return f"Could not write the file: {exc}"

    def _run(self, word: str, args: list[str]) -> str:
        net = self.net
        if word in ("quit", "exit"):
            self.done = True
            return ""
        if word == "devices":
            return "\n".join(f"{d.name:<10}{d.kind:<14}{'on' if d.powered else 'off':<5}"
                             + ", ".join(f"{i.short} {i.address}" for i in d.stack.interfaces)
                             for d in net.devices.values())
        if word == "links":
            return "\n".join(repr(c)[6:-1] + "".join(f" {k}={v:g}" for k, v in c.settings.items()
                                                      if v and k != "latency") for c in net.links)
        if word == "use":
            device = net[args[0]]
            self.current = self.terminals.setdefault(device.name, device.terminal())
            return ""
        if word == "look":
            return net[args[0]].status()
        if word == "refill":
            printer = net[args[0]]
            if not isinstance(printer, Printer):
                return f"{printer.name} is not a printer."
            printer.refill()
        elif word in ("call", "dial", "hangup"):
            return self._call(word, *args)
        elif word == "forward":
            self._forward(*args)
        elif word in ("unplug", "plug"):
            getattr(net.faults, word)(args[0], args[1])
        elif word == "connect":
            net.connect(args[0], args[1])
        elif word == "disconnect":
            net.disconnect(net.link(args[0], args[1]))
        elif word in ("loss", "delay"):
            getattr(net.faults, word)(args[0], args[1], float(args[2]))
        elif word == "power" and args[1] in ("on", "off"):
            getattr(net.faults, f"power_{args[1]}")(args[0])
            if args[1] == "on" and not net[args[0]].powered:
                net.run(1)
                if not net[args[0]].powered:
                    return f"{args[0]} gets its power from its network cable, and none is coming."
        elif word == "fix":
            net.faults.clear()
        elif word == "wait":
            net.run(float(args[0]))
            return f"It is now {net.now:.1f} seconds."
        elif word == "capture":
            if args[0] != "stop":
                self.capture = (net.capture(args[1] if len(args) > 1 else None), args[0])
                return 'Recording. Type "capture stop" to write the file.'
            if not self.capture:
                return "Nothing is being recorded."
            (capture, path), self.capture = self.capture, None
            capture.stop().save(path)
            return f"Wrote {len(capture)} frames to {path}"
        elif word == "save":
            return f"Saved to {net.save(args[0])}"
        else:
            return HELP
        return "Done."

    def _phone(self, name: str) -> Phone:
        phone = self.net[name]
        if not isinstance(phone, Phone):
            raise ConfigurationError(f"{name} is not a phone")
        return phone

    def _call(self, word: str, caller: str, number: str = "", seconds: str = "10") -> str:
        """Reports both ends, because a line can be clear one way and useless the other."""
        phone = self._phone(caller)
        if number in self.net:
            number = self._phone(number).number or number
        other = next((d for d in self.net.devices.values() if isinstance(d, Phone) and d.number == (
            phone.leg.theirs if word == "hangup" and phone.leg else number)), None)
        if word == "call":
            phone.call(number, float(seconds))
        elif word == "dial":
            phone.dial(number)
            self.net.run(5)
            return phone.status()
        elif not phone.leg:
            return f"{caller} is not in a call."
        else:
            phone.hang_up()
            self.net.run(0.5)
        call = phone.calls[-1]
        if not call.answered or other is None or not other.calls:
            return str(call)
        return (f"{call.seconds:.1f} s, {call.ended}.\n{caller} heard: {call.heard}\n"
                f"{other.name} heard: {other.calls[-1].heard}")

    def _forward(self, router: str, port: str, target: str, to_port: str | None = None) -> None:
        device, (number, _, protocol) = self.net[router], port.partition("/")
        if not isinstance(device, HomeRouter):
            raise ConfigurationError(f"{router} is not a home router")
        protocol = protocol or "tcp"
        if target == "off":
            device.remove_forward(int(number), protocol)
            return
        if target in self.net:
            ips = [i.ip for i in self.net[target].stack.interfaces]
            if not ips:
                raise ConfigurationError(f"{target} has no address yet")
            target = str(ips[0])
        device.forward(int(number), target, int(to_port or number), protocol)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="spectre-net", description="Open a simulated network and use its devices.")
    parser.add_argument("lab", nargs="?", default="office",
                        help=f"a sample lab ({', '.join(LABS)}) or a saved lab file; the default is office")
    args = parser.parse_args(argv)
    try:
        net = LABS[args.lab]() if args.lab in LABS else Network.load(args.lab)
        net.converge()
    except SpectreError as exc:
        print(exc.message, file=sys.stderr)
        return 1
    shell = Shell(net)
    print(f'{net!r}\nType "help" for the lab commands, or "use pc1" to sit down at a PC.')
    while not shell.done:
        try:
            line = input(shell.prompt)
        except (EOFError, KeyboardInterrupt):
            print()
            break
        out = shell.execute(line)
        if out:
            print(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
