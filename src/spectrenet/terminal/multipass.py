"""multipass: small Linux machines with one command, on Linux, Windows and a Mac."""
from __future__ import annotations

import json
import posixpath
import re
from typing import TYPE_CHECKING, Any, Callable

from ..errors import SpectreError, TerminalError
from ..layout import MIRROR
from ..vms import MB, DiskImage, Machine, Nic, VirtualNetwork
from .console import Seat
from .virsh import rounded, size_of

if TYPE_CHECKING:
    from .host import HostTerminal

PLACES = {"linux": "/var/snap/multipass/common/data/multipassd/vault", "macos": "/private/var/root/Library/Application Support/multipassd/qemu/vault",
          "windows": "/C:/ProgramData/Multipass/data/vault"}
USER = "spectre"
FILE = "spectre-linux-1-cloudimg-amd64.img"
IMAGES = {"1": "Spectre Linux 1", "lts": "Spectre Linux 1", "release": "Spectre Linux 1", "default": "Spectre Linux 1", "spectre": "Spectre Linux 1"}
FIRST = ("agile", "bold", "brave", "calm", "clever", "curious", "dapper", "eager", "fluent", "gentle", "happy", "jolly", "keen", "lively", "merry", "nimble", "proud", "quick", "quiet",
         "swift", "tidy", "witty")
SECOND = ("badger", "beaver", "crane", "dolphin", "falcon", "finch", "gecko", "heron", "ibis", "jackal", "koala", "lemur", "marmot", "newt", "otter", "panda", "quail", "raven",
          "salmon", "tapir", "walrus", "yak")


class MultipassCommands:
    def __init__(self, terminal: "HostTerminal") -> None:
        self.t, self.d = terminal, terminal.device

    def commands(self) -> "dict[str, tuple[Callable[[list[str]], str], str]]":
        return {"multipass": (self.run, "small Linux machines (multipass launch --name web, list, shell web, exec web -- COMMAND, stop, delete --purge)")}

    def run(self, args: "list[str]") -> str:
        what, rest = (args or ["help"])[0], args[1:]
        known = {n[4:].replace("_", "-"): getattr(self, n) for n in dir(self) if n.startswith("_do_")}
        if what in ("help", "--help", "-h"):
            return ("Usage: multipass [options] <command>\nCreate, control and connect to Linux machines.\n\nAvailable commands:\n"
                    + "\n".join(f"  {n}" for n in sorted(known)))
        if what in ("version", "--version"):
            return "multipass   1.14.1\nmultipassd  1.14.1"
        if what not in known:
            raise self.t.plain(f"Error parsing the command line: unknown command '{what}'.\nUse \"multipass help\" to see the available commands.", 1)
        out: str = known[what](rest)
        return out

    def _fail(self, what: str, why: str, status: int = 2) -> TerminalError:
        return self.t.plain(f"{what} failed: {why}", status)

    def _options(self, what: str, args: "list[str]", values: str, flags: str = "") -> "tuple[dict[str, str], list[str]]":
        short = {"n": "name", "c": "cpus", "m": "memory", "d": "disk", "p": "purge"}
        given: "dict[str, str]" = {}
        names, queue = [], list(args)
        while queue:
            word = queue.pop(0)
            if word == "--":
                names += queue
                break
            found = re.fullmatch(r"--?([\w-]+)(?:=(.*))?", word)
            if not found or word == "-":
                names.append(word)
                continue
            name = short.get(found[1], "memory" if found[1] == "mem" else found[1])
            if name in values.split():
                if found[2] is None and not queue:
                    raise self.t.plain(f"Missing value after '{word}'.", 1)
                given[name] = found[2] if found[2] is not None else queue.pop(0)
            elif name in flags.split():
                given[name] = "yes"
            else:
                raise self.t.plain(f"Unknown option '{found[1]}'.", 1)
        return given, names

    # --- finding them -------------------------------------------------------------------------------------------------
    def _all(self) -> "list[Machine]":
        return sorted(self.d.vms.of("multipass"), key=lambda m: m.name)

    def _some(self, what: str, names: "list[str]", everything: bool = False, gone: bool = False) -> "list[Machine]":
        machines = {m.name: m for m in self._all()}
        if everything:
            return [m for m in machines.values() if not m.extra.get("deleted") or gone]
        if not names:
            raise self.t.plain(f"Name argument or --all is required\nNote: the command is: multipass {what} NAME", 1)
        out = []
        for name in names:
            if name not in machines:
                raise self._fail(what, f'instance "{name}" does not exist')
            if machines[name].extra.get("deleted") and not gone:
                raise self._fail(what, f'instance "{name}" is deleted')
            out.append(machines[name])
        return out

    @staticmethod
    def _state(m: Machine) -> str:
        if m.extra.get("deleted"):
            return "Deleted"
        return "Suspended" if m.saved else "Stopped" if not m.running else "Running" if m.computer and m.computer.powered else "Starting"

    def _network(self) -> str:
        """The network that its machines are on."""
        vms = self.d.vms
        if self.d.os == "windows":
            if vms.feature != "on":
                raise self._fail("launch", "The Hyper-V Windows feature must be enabled.\nEnable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V -All")
            return "Default Switch"
        if "multipass" not in vms.networks:
            mac = self.d.os == "macos"
            address = vms._free("192.168.{}.1/24" if mac else "10.{}.95.1/24", range(64, 74) if mac else range(81, 91))
            top = address.rpartition(".")[0]
            vms.add_network(VirtualNetwork("multipass", "nat", "bridge100" if mac else "mpqemubr0", address, f"{top}.2", f"{top}.254", "multipass", owner="multipass"))
        if not vms.networks["multipass"].active:
            vms.start_network("multipass")
        return "multipass"

    def _image(self) -> DiskImage:
        """The newest image, from the network the first time."""
        path = f"{PLACES[self.d.os]}/images/{FILE}"
        image = self.d.vms.image(path)
        if image is None:
            url = f"http://{MIRROR}/images/{FILE}"
            try:
                answer = self.d.http_request(url)
            except SpectreError as exc:
                raise self._fail("launch", f"failed to download from '{url}': {exc.message}") from None
            image = DiskImage.read(answer.body) if answer.status == 200 else None
            if not image:
                raise self._fail("launch", f"failed to download from '{url}': Error transferring {url} - server replied: Not Found")
            self.d.clock.run(image.length / 1.1e8)
            self.d.vms.write_image(path, image)
        return image

    def _wait(self, m: Machine, what: str) -> None:
        net = self.d.network
        net.run(300, until=lambda: not m.running or bool(m.computer and m.computer.powered and m.ip and not net.jobs))  # type: ignore[union-attr]
        if not m.running:
            raise self._fail(what, f"The following errors occurred:\n{m.name}: shutdown called while starting")

    # --- commands -------------------------------------------------------------------------------------------------------------
    def _do_launch(self, args: "list[str]") -> str:
        o, names = self._options("launch", args, "name cpus memory disk cloud-init network timeout mount", "bridged")
        image = (names or ["default"])[0].removeprefix("release:")
        if image not in IMAGES:
            raise self._fail("launch", f'Unable to find an image matching "{image}" in remote "release".')
        vms = self.d.vms
        memory, disk = size_of(o.get("memory", "1G")), size_of(o.get("disk", "5G"))
        cpus = o.get("cpus", "1")
        if memory is None or memory < 128 * MB:
            raise self._fail("launch", "Invalid memory size" if memory is None else "Invalid memory size: the minimum is 128M", 2)
        if disk is None or disk < 512 * MB:
            raise self._fail("launch", "Invalid disk size", 2)
        if not cpus.isdigit() or not int(cpus):
            raise self._fail("launch", "Invalid number of CPUs", 2)
        name = o.get("name") or self._name()
        if not re.fullmatch(r"[A-Za-z](?:[A-Za-z0-9-]*[A-Za-z0-9])?", name):
            raise self._fail("launch", f'Invalid instance name supplied: {name}', 2)
        if any(m.name == name for m in self._all()):
            raise self._fail("launch", f'instance "{name}" already exists')
        first: "dict[str, Any]" = {"hostname": name, "user": USER}
        if "cloud-init" in o:
            try:
                first["user_data"] = self.t.stdin or "" if o["cloud-init"] == "-" else self.t.disk.read(o["cloud-init"])
            except SpectreError as exc:
                raise self._fail("launch", f"Could not load cloud-init configuration: {exc.message}", 1) from None
        network, base = self._network(), self._image()
        m = Machine("multipass", name, vms, memory // MB, int(cpus), first=first, system="1", autostart=False)
        m.extra["size"] = disk
        path = f"{PLACES[self.d.os]}/instances/{name}/{FILE}"
        m.nics = [Nic(network, vms.new_mac(name))]
        if o.get("network") or "bridged" in o:
            card = self.d.engine_name(o.get("network") or next(i.name for i in self.d.interfaces.values() if i.physical))
            if card not in self.d.interfaces or not self.d.interfaces[card].physical:
                raise self._fail("launch", f'Invalid network "{card}": see "multipass networks"')
            m.nics.append(Nic(f"direct:{card}", vms.new_mac(name, 1)))
        m.disks = [path]
        try:
            vms.write_image(path, DiskImage("qcow2", disk, base.os, label=base.label, setup=True))
            vms.define(m)
            m.start()
        except SpectreError as exc:
            vms.forget(m)
            self.d.files.own.data.pop(self.d.files.real(path), None)
            raise self._fail("launch", exc.message) from None
        self._wait(m, "launch")
        return f"Launched: {name}"

    def _name(self) -> str:
        taken = {m.name for m in self._all()}
        while True:
            noise = self.d.vms._noise("name")
            name = f"{FIRST[noise[0] % len(FIRST)]}-{SECOND[noise[1] % len(SECOND)]}"
            if name not in taken:
                return name

    def _ips(self, m: Machine) -> "list[str]":
        return [ip.partition("/")[0] for _, ip in m.addresses] if m.running else []

    def _do_list(self, args: "list[str]") -> str:
        o, _ = self._options("list", args, "format", "snapshots")
        rows = self._all()
        if o.get("format") == "json":
            return json.dumps({"list": [{"ipv4": self._ips(m), "name": m.name, "release": "Spectre Linux 1", "state": self._state(m)} for m in rows]}, indent=4)
        if o.get("format") == "csv":
            return "\n".join(["Name,State,IPv4,IPv6,Release,AllIPv4", *(f'{m.name},{self._state(m)},{(self._ips(m) or [""])[0]},,Spectre Linux 1,"{",".join(self._ips(m))}"' for m in rows)])
        if "snapshots" in o:
            found = [(m.name, s.name, s.parent or "--", s.text or "--") for m in rows for s in m.snapshots]
            return self._columns(("Instance", "Snapshot", "Parent", "Comment"), found) if found else "No snapshots found."
        if not rows:
            return "No instances found."
        return self._columns(("Name", "State", "IPv4", "Image"), [row for m in rows for row in [
            (m.name, self._state(m), (self._ips(m) or ["--"])[0], "Spectre Linux 1"), *(("", "", ip, "") for ip in self._ips(m)[1:])]])

    _do_ls = _do_list

    @staticmethod
    def _columns(head: "tuple[str, ...]", rows: "list[tuple[str, ...]]") -> str:
        wide = [max(24 if n == 0 else 18 if n == 1 else 17, *(len(r[n]) + 2 for r in [head, *rows])) for n in range(len(head))]
        return "\n".join("".join(f"{c:<{w}}" for c, w in zip(row, wide)).rstrip() for row in [head, *rows])

    def _do_info(self, args: "list[str]") -> str:
        o, names = self._options("info", args, "format", "all snapshots")
        out, about = [], {}
        for m in self._some("info", names, not names or "all" in o, True):
            computer, up = m.computer, m.running and m.computer and m.computer.powered
            ips = self._ips(m)
            own = computer.files.own if up else None
            used = computer.system.memory_used(computer.system.processes()) if up else 0
            about[m.name] = {"state": self._state(m), "ipv4": ips, "release": "Spectre Linux 1", "cpu_count": str(m.cpus), "snapshot_count": str(len(m.snapshots))}
            rows = [("Name", m.name), ("State", self._state(m)), ("Snapshots", str(len(m.snapshots))), ("IPv4", ("\n" + " " * 16).join(ips) or "--"), ("Release", "Spectre Linux 1" if up else "--"),
                    ("Image hash", f"{'5' * 4}{m.uuid[:8]} (Spectre Linux 1)"), ("CPU(s)", str(m.cpus) if up else "--"),
                    ("Load", "0.00 0.01 0.00" if up else "--"), ("Disk usage", f"{rounded(own.used).replace(' ', '')} out of {rounded(own.size).replace(' ', '')}" if own else "--"),
                    ("Memory usage", f"{rounded(used * 1024).replace(' ', '')} out of {rounded(m.memory * MB).replace(' ', '')}" if up else "--"), ("Mounts", "--")]
            out.append("\n".join(f"{k + ':':<16}{v}" for k, v in rows))
        return json.dumps({"errors": [], "info": about}, indent=4) if o.get("format") == "json" else "\n\n".join(out)

    def _ready(self, what: str, name: str) -> Machine:
        m = self._some(what, [name])[0]
        if not m.running:
            self._start(m, what)
        return m

    def _start(self, m: Machine, what: str) -> None:
        try:
            m.start()
        except SpectreError as exc:
            raise self._fail(what, f"The following errors occurred:\n{m.name}: {exc.message}") from None
        self._wait(m, what)

    def _do_shell(self, args: "list[str]") -> str:
        _, names = self._options("shell", args, "timeout")
        name = (names or ["primary"])[0]
        if name == "primary" and not any(m.name == "primary" for m in self._all()):
            self._do_launch(["--name", "primary"])
        m = self._ready("shell", name)
        seat = Seat(m, USER)
        system = m.computer.system  # type: ignore[union-attr]
        hello = (f"Welcome to Spectre Linux 1 (GNU/Linux x86_64)\n\n  System load:  0.0               Processes: {len(system.processes()):>14}\n"
                 f"  Memory usage: {100 * system.memory_used(system.processes()) // max(1, m.memory * 1024)}%                IPv4 address for eth0: {(self._ips(m) or [''])[0]}\n")
        return "\n".join(filter(None, (hello, self.t._visit(seat, ""))))  # type: ignore[arg-type]

    _do_sh = _do_connect = _do_shell

    def _do_exec(self, args: "list[str]") -> str:
        words = [a for a in args]
        if "--" in words:
            at = words.index("--")
            head, command = words[:at], words[at + 1:]
        else:
            head, command = words[:1], words[1:]
        o, names = self._options("exec", head, "working-directory", "no-map-working-directory")
        if not names or not command:
            raise self.t.plain("Wrong number of arguments\nUse: multipass exec NAME -- COMMAND", 1)
        m = self._some("exec", names[:1])[0]
        if not m.running:
            raise self._fail("exec", f'instance "{m.name}" is not running')
        seat = Seat(m, USER)
        terminal = seat.terminal
        line = command[0] if len(command) == 1 else " ".join(w if re.fullmatch(r"[\w@%+=:,./-]+", w) else "'" + w.replace("'", "'\\''") + "'" for w in command)
        out = str(terminal.execute(line))
        self.t.status = terminal.status or terminal.shell.status
        seat.close()
        return out

    def _do_start(self, args: "list[str]") -> str:
        o, names = self._options("start", args, "timeout", "all")
        for m in self._some("start", names or ["primary"], "all" in o):
            if not m.running:
                self._start(m, "start")
        return ""

    def _do_stop(self, args: "list[str]") -> str:
        o, names = self._options("stop", args, "time", "all cancel force")
        for m in self._some("stop", names or ["primary"], "all" in o):
            if m.running:
                if "force" in o:
                    m.destroy()
                else:
                    m.shutdown()
                    self.d.clock.run(60, until=lambda m=m: not m.running)  # type: ignore[misc]
        return ""

    def _do_restart(self, args: "list[str]") -> str:
        o, names = self._options("restart", args, "timeout", "all")
        for m in self._some("restart", names or ["primary"], "all" in o):
            if not m.running:
                raise self._fail("restart", f'instance "{m.name}" is not running')
            m.reboot()
            self.d.clock.run(4)
            self._wait(m, "restart")
        return ""

    def _do_suspend(self, args: "list[str]") -> str:
        o, names = self._options("suspend", args, "", "all")
        for m in self._some("suspend", names or ["primary"], "all" in o):
            if m.running:
                m.save()
        return ""

    def _do_delete(self, args: "list[str]") -> str:
        o, names = self._options("delete", args, "", "all purge")
        found = []
        snapshots = [n for n in names if "." in n]
        for text in snapshots:
            name, _, snap = text.partition(".")
            m = self._some("delete", [name])[0]
            if snap not in [s.name for s in m.snapshots]:
                raise self._fail("delete", f'No such snapshot: {text}')
            m.drop_snapshot(snap)
        names = [n for n in names if "." not in n]
        if names or "all" in o or not snapshots:
            found = self._some("delete", names, "all" in o, "purge" in o)
        for m in found:
            if m.running:
                m.destroy()
            m.extra["deleted"] = True
            if "purge" in o:
                self._gone(m)
        return ""

    def _gone(self, m: Machine) -> None:
        for path in m.disks:
            self.d.files.own.data.pop(self.d.files.real(path), None)
        m.undefine(snapshots=True)

    def _do_purge(self, _: "list[str]") -> str:
        for m in self._all():
            if m.extra.get("deleted"):
                self._gone(m)
        return ""

    def _do_recover(self, args: "list[str]") -> str:
        o, names = self._options("recover", args, "", "all")
        for m in self._some("recover", names, "all" in o, True):
            m.extra.pop("deleted", None)
        return ""

    def _do_snapshot(self, args: "list[str]") -> str:
        o, names = self._options("snapshot", args, "name comment")
        m = self._some("snapshot", names[:1])[0]
        if m.running:
            raise self._fail("snapshot", "Multipass can only take snapshots of stopped instances.")
        name = o.get("name") or next(f"snapshot{n}" for n in range(1, 1000) if f"snapshot{n}" not in [s.name for s in m.snapshots])
        try:
            m.snapshot(name, o.get("comment", ""))
        except SpectreError:
            raise self._fail("snapshot", f"Snapshot already exists: {m.name}.{name}") from None
        return f"Snapshot taken: {m.name}.{name}"

    def _do_restore(self, args: "list[str]") -> str:
        _, names = self._options("restore", args, "", "destructive d")
        name, _, snap = (names or [""])[0].partition(".")
        m = self._some("restore", [name])[0]
        if m.running:
            raise self._fail("restore", "Multipass can only restore snapshots of stopped instances.")
        if snap not in [s.name for s in m.snapshots]:
            raise self._fail("restore", f"No such snapshot: {name}.{snap}")
        m.revert(snap, False)
        return f"Snapshot restored: {name}.{snap}"

    def _do_find(self, _: "list[str]") -> str:
        return ("Image                       Aliases           Version          Description\n"
                "1                           default,lts       20260101         Spectre Linux 1")

    def _do_networks(self, _: "list[str]") -> str:
        rows = [(self.d.shown_name(i.name) if self.d.os == "windows" else self.d.device_name(i.name), "wifi" if i.wireless else "ethernet", "Wi-Fi" if i.wireless else "Ethernet")
                for i in self.d.interfaces.values() if i.physical]
        return "\n".join(f"{a:<11}{b:<11}{c}" for a, b, c in [("Name", "Type", "Description"), *rows])

    def _do_transfer(self, args: "list[str]") -> str:
        o, names = self._options("transfer", args, "", "recursive r parents")
        if len(names) < 2:
            raise self.t.plain("Not enough arguments given\nUse: multipass transfer FILE NAME:PATH", 1)
        *sources, target = names

        def side(text: str) -> "tuple[Any, str]":
            name, mark, path = text.partition(":")
            if not mark or len(name) == 1 and self.t.windows:
                return self.t, text
            m = self._some("transfer", [name])[0]
            if not m.running:
                raise self._fail("transfer", f'instance "{m.name}" is not running', 1)
            return Seat(m, USER).terminal, path or "."
        far, place = side(target)
        for source in sources:
            near, path = side(source)
            if far is near:
                raise self.t.plain("One of the two sides must be a machine, and the other this computer", 1)
            try:
                data = near.disk.read_bytes(path)
                name = posixpath.basename(path.replace("\\", "/"))
                far.disk.write_bytes(f"{place.rstrip('/')}/{name}" if far.disk.is_folder(place) else place, data)
            except SpectreError as exc:
                raise self.t.plain(f"[sftp] {exc.message}", 1) from None
        return ""

    _do_copy_files = _do_transfer

    def _do_get(self, args: "list[str]") -> str:
        known = {"local.driver": "hyperv" if self.d.os == "windows" else "qemu", "client.primary-name": "primary"}
        if (args or [""])[0] in known:
            return known[args[0]]
        raise self.t.plain(f"Unrecognized settings key: '{(args or [''])[0]}'", 1)


__all__ = ["MultipassCommands"]
