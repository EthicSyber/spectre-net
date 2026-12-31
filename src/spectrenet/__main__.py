"""``python -m spectrenet``: open a lab and use its devices from one prompt."""
from __future__ import annotations

import argparse
import os
import re
import shlex
import sys
from getpass import getpass

from .appliances import Printer
from .errors import ConfigurationError, SpectreError
from .gadgets import Microwave
from .home import HomeRouter
from .internet import Internet
from .mobile import CellTower, MobileModem
from .devices import PC
from .labs import LABS
from .names import Names
from .network import Network
from .phones import Phone
from .storage import Storage
from .terminal import Terminal

HELP = """Lab commands:
  devices                 list the devices
  links                   list the cables and any faults
  use NAME                open a device's terminal ("exit" comes back here)
  look NAME               see a hub's lights, a printer's panel and so on
  call A B [SECONDS]      ring somebody by name or number, such as "call phone1 1002";
                          "dial A B" leaves the call open until "hangup A"
  forward ROUTER PORT NAME [PORT]
                          let the internet reach a PC behind a home router, such as
                          "forward home 8080 pc1 80"; "forward home 8080 off" stops it
  join NAME NETWORK [PASSWORD] [USER]
                          take a laptop or smartphone to a wireless network; put quotes
                          around names with spaces. "leave NAME" disconnects it
  walk NAME X Y           carry a device to another place (in metres) and wait until it is there;
                          "place NAME X Y" puts it there at once
  map                     where everything wireless is, and how well it hears its access point
  heat NAME [SECONDS]     start a microwave oven
  refill NAME             give a printer paper and toner
  fail NAME DRIVE         break a drive of a storage box, such as "fail nas 1";
                          "replace NAME DRIVE" puts in a new one
  unplug A B / plug A B   pull a cable out, or put it back
  connect A B             add a cable, such as "connect laptop sw1:g0/3"
  disconnect A B          take a cable away for good
  loss A B RATE           lose this share of frames, such as 0.2
  delay A B SECONDS       slow a cable down
  power NAME on|off       turn a device on or off
  cut CITY CITY           break a cable of the internet, such as "cut London Paris";
                          "mend CITY CITY" repairs it, and "congest CITY CITY 0.1" fills it up
                          so that a tenth of the packets is lost
  fix                     undo every fault
  wait SECONDS            let simulated time pass
  capture FILE.pcap       record everything, or add a NAME for what one device
                          sees, or "air" for the raw radio; "capture stop" writes
                          the file for Wireshark
  save FILE.json          save the whole lab
  quit"""


WINDOWS = os.name == "nt"


def split_words(line: str) -> list[str]:
    """Split at spaces, except in quotes. On Windows a backslash is part of a path, and elsewhere it is an escape."""
    words = shlex.shlex(line, posix=True)
    words.whitespace_split, words.commenters = True, ""
    if WINDOWS:
        words.escape = ""
    return list(words)


def help_text(names: Names) -> str:
    """The list of commands, with the names they have in this world."""
    if not names:
        return HELP
    commands, out = names.commands, []
    for row in HELP.splitlines():
        written = re.match(r"  (?=\S)(.+?)(?:\s{2,}|$)", row)
        if not written:
            out.append(row[:26] + names.text(row[26:]) if row.startswith("   ") else names.text(row))
            continue
        usage = " / ".join(" ".join([commands.get(word, word), *rest]) for word, *rest in
                           (part.split(" ") for part in written[1].split(" / ")))
        rest = names.text(row[written.end():])
        out.append(f"  {usage:<23} {rest}" if rest else f"  {usage}")
    return "\n".join(out)


class Shell:
    def __init__(self, net: Network) -> None:
        self.net = net
        self.terminals: dict[str, Terminal] = {}
        self.current: Terminal | None = None
        self.capture: tuple | None = None
        self.done = False
        self._ready = False  # whether the answer already has the names of this world

    @property
    def prompt(self) -> str:
        return self.current.prompt if self.current else "lab> "

    @property
    def hidden(self) -> bool:
        """Whether it waits for a password."""
        return bool(self.current and self.current.hidden)

    def execute(self, line: str) -> str:
        if self.current and self.current.outside and line.strip() in ("exit", "quit"):
            self.current = None  # get up from a console without signing in
            return ""
        if self.current:
            out = self.current.execute(line)
            if self.current.closed:
                self.current.closed, self.current = False, None
            return out
        names = self.net.names
        out = self._answer(names.typed(line))
        if not names or self._ready:
            return out
        if HELP in out:
            return help_text(names) + names.text(out.partition(HELP)[2])
        return names.text(out)

    def _answer(self, line: str) -> str:
        self._ready = False
        try:
            words = split_words(line)
        except ValueError:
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
            self._ready = True
            kinds = {d.name: net.names.of(d) for d in net.devices.values()}
            width = max([14, *(len(kind) + 2 for kind in kinds.values())])
            return "\n".join(f"{d.name:<10}{kinds[d.name]:<{width}}{'on' if d.powered else 'off':<5}"
                             + ", ".join(f"{i.short} {i.address}" for i in d.stack.interfaces)
                             for d in net.devices.values())
        if word == "links":
            return "\n".join(repr(c)[6:-1] + "".join(f" {k}={v:g}" for k, v in c.settings.items()
                                                      if v and k != "latency") for c in net.links)
        if word == "use":
            device = net[args[0]]
            self.current = self.terminals.setdefault(device.name, device.terminal())
            return self.current.greeting
        if word == "look":
            return net[args[0]].status()
        if word == "refill":
            printer = net[args[0]]
            if not isinstance(printer, Printer):
                return f"{printer.name} is not a printer."
            printer.refill()
        elif word in ("fail", "replace"):
            box = net[args[0]]
            if not isinstance(box, Storage):
                return f"{box.name} is not a storage box."
            getattr(box, word)(int(args[1]))
            return box.status().splitlines()[0]
        elif word in ("call", "dial", "hangup"):
            return self._call(word, *args)
        elif word in ("join", "leave"):
            return self._wifi(word, *args)
        elif word in ("walk", "place"):
            return self._move(word, args[0], float(args[1]), float(args[2]))
        elif word == "map":
            return self._map()
        elif word == "heat":
            oven = net[args[0]]
            if not isinstance(oven, Microwave):
                return f"{oven.name} is not a microwave oven."
            oven.start(float(args[1]) if len(args) > 1 else 120.0)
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
        elif word in ("cut", "mend", "congest"):
            return self._cables(word, *args)
        elif word == "fix":
            net.faults.clear()
        elif word == "wait":
            net.run(float(args[0]))
            return f"It is now {net.now:.1f} seconds."
        elif word == "capture":
            if args[0] != "stop":
                where = args[1] if len(args) > 1 else None
                recording = net.capture_air() if where == "air" and where not in net else net.capture(where)
                self.capture = (recording, args[0])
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

    def _cables(self, word: str, a: str, b: str, loss: str = "0.05") -> str:
        """Do something to a cable between two cities, and say which way traffic goes now."""
        cloud = next((d for d in self.net.devices.values() if isinstance(d, Internet)), None)
        if not cloud:
            raise ConfigurationError("There is no internet in this lab")
        if word == "congest":
            return f"{cloud.congest(a, b, float(loss))}: {float(loss):.0%} of the packets are lost."
        cable = getattr(cloud, word)(a, b)
        self.net.run(4)
        way = cloud.way(a, b)
        return f"{cable} is {'cut' if word == 'cut' else 'fine'}. Traffic now goes {' > '.join(way) or 'nowhere'}."

    def _wifi(self, word: str, name: str, *args: str) -> str:
        device = self.net[name]
        if not isinstance(device, PC) or not device.wifi:
            raise ConfigurationError(f"{name} has no wireless card")
        if word == "leave":
            device.leave()
            self.net.run(0.1)
            return "Done."
        ssid, password, user = [*args, "", ""][:3]
        old = next((p for p in device.wifi.profiles if p.ssid == ssid), None)
        if old and not password:
            password, user = old.password, old.user
        device.join(ssid, password, user=user)
        return self._hears(device)

    @staticmethod
    def _hears(device: PC) -> str:
        card = device.wifi
        if not card.network:
            return f"{device.name} is not connected."
        r = card.network.radio
        return (f"{device.name} is on {card.network.ssid.name}, through {r.device.name} at {r.band:g} GHz, "
                f"{card.signal:.0f} dBm, {card.speed / 1e6:.0f} Mbit/s, address {card.ip or 'none yet'}.")

    def _move(self, word: str, name: str, x: float, y: float) -> str:
        device = self.net[name]
        if word == "place":
            self.net.place(device, x, y)
            self.net.run(5)
        else:
            roams = device.wifi.roams if isinstance(device, PC) and device.wifi else 0
            self.net.run(self.net.walk(device, x, y) + 2)
            if isinstance(device, PC) and device.wifi and device.wifi.roams > roams:
                return self._hears(device) + f" It changed access point {device.wifi.roams - roams} time(s) on the way."
        if isinstance(device, MobileModem):
            return f"{device.name}: {self._mobile(device)}."
        return self._hears(device) if isinstance(device, PC) and device.wifi else "Done."

    @staticmethod
    def _mobile(modem: MobileModem) -> str:
        return modem.state + (f", {modem.signal:.0f} dBm" if modem.tower else "")

    def _map(self) -> str:
        """A line for everything with a radio, and everything that was given a place."""
        air, out = self.net.air, []
        radios = {r.device.name for r in air.radios}
        for d in self.net.devices.values():
            if d.name not in radios and d.name not in air.spots:
                continue
            x, y = air.where(d)
            line = f"{d.name:<12}{f'({x:.0f}, {y:.0f})':<13}"
            card = d.wifi if isinstance(d, PC) else None
            if card and card.network:
                r = card.network.radio
                line += f"{card.network.ssid.name} through {r.device.name}, {r.band:g} GHz, {card.signal:.0f} dBm"
            elif card:
                line += "not connected"
            elif isinstance(d, MobileModem):
                line += self._mobile(d)
            elif isinstance(d, CellTower):
                line += f"{d.type.upper()} tower, {len(d.members)} connected"
            else:
                line += ", ".join(f"channel {r.channel}" for r in air.radios if r.device is d and r.on)
            out.append(line.rstrip())
        out += [f"{w.material:<12}({w.x1:g}, {w.y1:g}) to ({w.x2:g}, {w.y2:g})" for w in air.walls]
        return "\n".join(out) or "Nothing here is wireless."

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
    print(f"{net!r}\n" + net.names.text('Type "help" for the lab commands, or "use pc1" to sit down at a PC.'))
    while not shell.done:
        try:
            line = getpass(shell.prompt) if shell.hidden else input(shell.prompt)
        except (EOFError, KeyboardInterrupt):
            print()
            break
        out = shell.execute(line)
        if out:
            print(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
