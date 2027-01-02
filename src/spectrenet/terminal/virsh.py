"""libvirt on the command line: virsh, virt-install, virt-clone and qemu-img, on Linux."""
from __future__ import annotations

import json
import posixpath
import re
import shlex
import zlib
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Callable
from xml.etree import ElementTree

from ..addresses import Mac, to_host_interface
from ..errors import AddressError, SpectreError, TerminalError, VirtualizationError
from ..vms import GB, IMAGES, MB, DiskImage, Machine, Nic, Snapshot, VirtualNetwork, image_format
from .console import Seat

if TYPE_CHECKING:
    from .host import HostTerminal

SYSTEM = "qemu:///system"
SYSTEMS = re.compile(r"spectre1|generic|linux20\d\d|ubuntu\d\d\.\d\d|debian(1\d|testing)|fedora(\d\d|-\w+)|rhel\d.*|centos.*|almalinux\d+|rocky\d+|alpinelinux.*|"
                     r"archlinux|opensuse.*|sle\S+|freebsd[\d.]+|win(7|8|8\.1|10|11)|win2k\d+(r2)?|macosx[\d.]+")
LISTED = ("almalinux9", "alpinelinux3.19", "archlinux", "centos-stream9", "debian12", "fedora40", "generic", "linux2022", "linux2024", "rhel9.4", "rocky9",
          "spectre1", "ubuntu22.04", "ubuntu24.04", "win10", "win11", "win2k22", "win2k25")


def grid(head: "tuple[str, ...]", rows: "list[tuple[object, ...]]") -> str:
    """A table the way virsh draws it."""
    wide = [max(len(str(row[n])) for row in [head, *rows]) for n in range(len(head))]
    out = [(" " + "   ".join(f"{cell!s:<{w}}" for cell, w in zip(row, wide))).rstrip() for row in [head, *rows]]
    out.insert(1, "-" * sum(w + 3 for w in wide))
    return "\n".join(out) + "\n"


def pairs(*rows: "tuple[str, object]", width: int = 16) -> str:
    return "\n".join(f"{name + ':':<{width}}{value}" if value != "" else f"{name + ':':<{width}}".rstrip() for name, value in rows) + "\n"


def human(size: int) -> str:
    """As in "10.00 GiB"."""
    value, unit = float(size), "B"
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if value < 1024 or unit == "TiB":
            break
        value /= 1024
    return f"{value:.2f} {unit}"


def rounded(size: int) -> str:
    """As qemu-img writes it: "20 GiB", "1.5 GiB", "196 KiB"."""
    value, units = float(size), ["B", "KiB", "MiB", "GiB", "TiB", "PiB"]
    while value >= 1000 and len(units) > 1:
        value, units = value / 1024, units[1:]
    return f"{value:.3g} {units[0]}"


def size_of(text: str, unit: int = 1) -> "int | None":
    """10G, 512M or 1024, where a bare number counts ``unit`` bytes."""
    found = re.fullmatch(r"(\d+(?:\.\d+)?)\s*([bBkKmMgGtTpP]?)(i?[bB])?", text)
    if not found:
        return None
    return int(float(found[1]) * ({"k": 1024, "m": MB, "g": GB, "t": 1024 * GB, "p": 1024 ** 2 * GB, "b": 1}[found[2].lower()] if found[2] else unit))


def moment(when: float) -> str:
    return datetime.fromtimestamp(int(when), timezone.utc).strftime("%Y-%m-%d %H:%M:%S +0000")


class _Args:
    """The words after a virsh command: names in order, and --options."""

    def __init__(self, command: str, words: "list[str]", names: str, flags: str, values: str) -> None:
        self.command, order = command, names.split()
        self.given: "dict[str, str]" = {}
        queue, known = list(words), [n.rstrip("?") for n in order]
        rest = []
        while queue:
            word = queue.pop(0)
            if word.startswith("--") and len(word) > 2:
                name, mark, value = word[2:].partition("=")
                if name in flags.split():
                    self.given[name] = "yes"
                elif name in values.split() or name in known:
                    if not mark and not queue:
                        raise TerminalError(f"expected syntax: --{name} <{'number' if name in ('count', 'size') else 'string'}>")
                    self.given[name] = value if mark else queue.pop(0)
                else:
                    raise TerminalError(f"command '{command}' doesn't support option --{name}")
            else:
                rest.append(word)
        for name in known:
            if rest and name not in self.given:
                self.given[name] = rest.pop(0)
        if rest:
            raise TerminalError(f"unexpected data '{rest[0]}'")
        for name in order:
            if not name.endswith("?") and name not in self.given:
                raise TerminalError(f"command '{command}' requires {'--' + name if name in ('size', 'count') else f'<{name}>'} option")

    def __getitem__(self, name: str) -> str:
        return self.given.get(name, "")

    def __contains__(self, name: str) -> bool:
        return name in self.given


# name: (what has to be given, in order, with a ? for what may be left out; switches; other options with a value; what it does)
COMMANDS: "dict[str, tuple[str, str, str, str]]" = {
    "list": ("", "all inactive name uuid title state-running state-shutoff state-paused autostart no-autostart persistent", "", "list domains"),
    "start": ("domain", "console paused autodestroy force-boot", "", "start a (previously defined) inactive domain"),
    "shutdown": ("domain", "", "mode", "gracefully shutdown a domain"),
    "reboot": ("domain", "", "mode", "reboot a domain"),
    "reset": ("domain", "", "", "reset a domain"),
    "destroy": ("domain", "graceful", "", "destroy (stop) a domain"),
    "suspend": ("domain", "", "", "suspend a domain"),
    "resume": ("domain", "", "", "resume a domain"),
    "undefine": ("domain", "remove-all-storage managed-save snapshots-metadata nvram checkpoints-metadata", "storage", "undefine a domain"),
    "define": ("file", "validate", "", "define (but don't start) a domain from an XML file"),
    "create": ("file", "console paused", "", "create a domain from an XML file"),
    "console": ("domain", "force safe", "devname", "connect to the guest console"),
    "dominfo": ("domain", "", "", "domain information"),
    "domstate": ("domain", "reason", "", "domain state"),
    "domid": ("domain", "", "", "convert a domain name or UUID to domain id"),
    "domuuid": ("domain", "", "", "convert a domain name or id to domain UUID"),
    "domname": ("domain", "", "", "convert a domain id or UUID to domain name"),
    "domifaddr": ("domain interface?", "full", "source", "Get network interfaces' addresses for a running domain"),
    "domiflist": ("domain", "inactive", "", "list all domain virtual interfaces"),
    "domblklist": ("domain", "inactive details", "", "list all domain blocks"),
    "domblkinfo": ("domain device?", "human all", "", "domain block device size information"),
    "domhostname": ("domain", "", "source", "print the domain's hostname"),
    "domrename": ("domain new-name", "", "", "rename a domain"),
    "dumpxml": ("domain", "inactive security-info", "", "domain information in XML"),
    "edit": ("domain", "", "", "edit XML configuration for a domain"),
    "autostart": ("domain", "disable once", "", "autostart a domain"),
    "setmem": ("domain size", "config live current", "", "change memory allocation"),
    "setmaxmem": ("domain size", "config live current", "", "change maximum memory limit"),
    "setvcpus": ("domain count", "maximum config live current guest", "", "change number of virtual CPUs"),
    "vcpucount": ("domain", "", "", "domain vcpu counts"),
    "attach-disk": ("domain source target", "persistent config live current", "driver subdriver targetbus type mode", "attach disk device"),
    "detach-disk": ("domain target", "persistent config live current", "", "detach disk device"),
    "attach-interface": ("domain type source", "persistent config live current", "model mac target", "attach network interface"),
    "detach-interface": ("domain type", "persistent config live current", "mac", "detach network interface"),
    "change-media": ("domain path source?", "eject insert update config live current force", "", "Change media of CD or floppy drive"),
    "save": ("domain file", "bypass-cache running paused", "", "save a domain state to a file"),
    "restore": ("file", "bypass-cache running paused", "", "restore a domain from a saved state in a file"),
    "managedsave": ("domain", "bypass-cache running paused", "", "managed save of a domain state"),
    "snapshot-create": ("domain", "disk-only", "", "Create a snapshot from XML"),
    "snapshot-create-as": ("domain name? description?", "disk-only live halt", "", "Create a snapshot from a set of args"),
    "snapshot-list": ("domain", "tree name parent", "", "List snapshots for a domain"),
    "snapshot-info": ("domain snapshotname?", "current", "", "snapshot information"),
    "snapshot-current": ("domain", "name", "", "Get or set the current snapshot"),
    "snapshot-revert": ("domain snapshotname?", "current running paused force", "", "Revert a domain to a snapshot"),
    "snapshot-delete": ("domain snapshotname?", "current children metadata", "", "Delete a domain snapshot"),
    "net-list": ("", "all inactive persistent autostart name uuid", "", "list networks"),
    "net-info": ("network", "", "", "network information"),
    "net-start": ("network", "", "", "start a (previously defined) inactive network"),
    "net-destroy": ("network", "", "", "destroy (stop) a network"),
    "net-autostart": ("network", "disable", "", "autostart a network"),
    "net-define": ("file", "validate", "", "define an inactive persistent virtual network or modify an existing persistent one from an XML file"),
    "net-create": ("file", "validate", "", "create a network from an XML file"),
    "net-undefine": ("network", "", "", "undefine a persistent network"),
    "net-dumpxml": ("network", "inactive", "", "network information in XML"),
    "net-dhcp-leases": ("network mac?", "", "", "print lease info for a given network"),
    "net-update": ("network command section xml", "config live current", "parent-index", "update parts of an existing network's configuration"),
    "pool-list": ("", "all inactive details autostart name uuid", "type", "list pools"),
    "pool-info": ("pool", "bytes", "", "storage pool information"),
    "pool-start": ("pool", "build", "", "start a (previously defined) inactive pool"),
    "pool-destroy": ("pool", "", "", "destroy (stop) a pool"),
    "pool-autostart": ("pool", "disable", "", "autostart a pool"),
    "pool-define-as": ("name type", "print-xml", "target", "define a pool from a set of args"),
    "pool-build": ("pool", "overwrite no-overwrite", "", "build a pool"),
    "pool-undefine": ("pool", "", "", "undefine an inactive pool"),
    "pool-refresh": ("pool", "", "", "refresh a pool"),
    "vol-list": ("pool", "details", "", "list vols"),
    "vol-info": ("vol pool?", "bytes", "", "storage vol information"),
    "vol-path": ("vol", "", "pool", "returns the volume path for a given volume name or key"),
    "vol-create-as": ("pool name capacity", "prealloc-metadata", "format allocation backing-vol backing-vol-format", "create a volume from a set of args"),
    "vol-delete": ("vol pool?", "", "", "delete a vol"),
    "vol-resize": ("vol capacity", "shrink allocate delta", "pool", "resize a vol"),
    "vol-clone": ("vol newname", "", "pool", "clone a volume."),
    "nodeinfo": ("", "", "", "node information"),
    "uri": ("", "", "", "print the hypervisor canonical URI"),
    "hostname": ("", "", "", "print the hypervisor hostname"),
    "version": ("", "daemon", "", "show version"),
    "capabilities": ("", "", "", "capabilities"),
}
GROUPS = (("Domain Management", ("define", "undefine", "start", "shutdown", "reboot", "reset", "destroy", "suspend", "resume", "console", "edit", "dumpxml", "autostart",
                                 "setmem", "setmaxmem", "setvcpus", "vcpucount", "attach-disk", "detach-disk", "attach-interface", "detach-interface", "change-media",
                                 "save", "restore", "managedsave", "create", "domrename", "domid", "domname", "domuuid")),
          ("Domain Monitoring", ("list", "dominfo", "domstate", "domifaddr", "domiflist", "domblklist", "domblkinfo", "domhostname")),
          ("Snapshot", ("snapshot-create", "snapshot-create-as", "snapshot-list", "snapshot-info", "snapshot-current", "snapshot-revert", "snapshot-delete")),
          ("Networking", tuple(n for n in COMMANDS if n.startswith("net-"))), ("Storage Pool", tuple(n for n in COMMANDS if n.startswith("pool-"))),
          ("Storage Volume", tuple(n for n in COMMANDS if n.startswith("vol-"))), ("Host and Hypervisor", ("nodeinfo", "capabilities", "version", "uri", "hostname")))


class VirshCommands:
    def __init__(self, terminal: "HostTerminal") -> None:
        self.t, self.d = terminal, terminal.device

    def commands(self) -> "dict[str, tuple[Callable[[list[str]], str], str]]":
        return {
            "virsh": (self.virsh, "manage virtual machines (virsh list --all, start, console, snapshot-create-as, net-list)"),
            "virt-install": (self.virt_install, "make a virtual machine (--name web --memory 2048 --vcpus 2 --disk size=20 --cdrom FILE, or --import)"),
            "virt-clone": (self.virt_clone, "copy a virtual machine (virt-clone --original web --name web2 --auto-clone)"),
            "brctl": (self.brctl, "bridges, the older way (brctl show, addbr, addif)"),
            "kvm-ok": (lambda _: "INFO: /dev/kvm exists\nKVM acceleration can be used", "can this computer run virtual machines quickly?"),
            "qemu-img": (self.qemu_img, "make and change disk images (create -f qcow2 FILE 20G, info, resize, snapshot, convert)"),
        }

    @property
    def vms(self) -> Any:
        return self.d.vms

    def brctl(self, args: "list[str]") -> str:
        vms, (what, *rest) = self.vms, args or [""]
        if what == "show":
            out = ["bridge name\tbridge id\t\tSTP enabled\tinterfaces"]
            for s in vms.switches:
                if s.own and (not rest or s.own.name in rest):
                    ports = [p.name for p in ([s.uplink] if s.uplink else []) + s.taps]
                    first = f"{s.own.name}\t\t8000.{str(s.own.mac).replace(':', '')}\t{'no' if s.name in vms.bridges else 'yes'}\t\t"
                    out += [(first + (ports or [""])[0]).rstrip(), *(f"\t\t\t\t\t\t\t{p}" for p in ports[1:])]
            return "\n".join(out)
        lines = {"addbr": f"ip link add {' '.join(rest)} type bridge", "delbr": f"ip link del {' '.join(rest)}",
                 "addif": f"ip link set {' '.join(rest[1:])} master {(rest or [''])[0]}", "delif": f"ip link set {' '.join(rest[1:])} nomaster"}
        if what not in lines or len(rest) != (2 if what.endswith("if") else 1):
            raise TerminalError("use: brctl show | addbr BRIDGE | delbr BRIDGE | addif BRIDGE DEVICE | delif BRIDGE DEVICE")
        return self.t._ip(lines[what].split()[1:])

    # --- virsh itself -------------------------------------------------------------------------------------------------
    def _reaches(self, uri: str) -> str:
        """Which libvirt answers, or an error. Those who are not in the group "libvirt" have one of their own, with nothing in it."""
        who = self.t.account
        inside = who.almighty or "libvirt" in who.groups
        uri = uri or self.t.shell.environment().get("LIBVIRT_DEFAULT_URI", "") or (SYSTEM if inside else "qemu:///session")
        if uri == "qemu:///session" and not who.almighty:
            return uri
        if uri not in (SYSTEM, "qemu:///session"):
            raise self._failed(f"no connection driver available for {uri}", "failed to connect to the hypervisor")
        if not any(s.running for s in self.d.system.services.values() if s.name == "libvirtd"):
            raise self._failed("Failed to connect socket to '/var/run/libvirt/libvirt-sock': No such file or directory", "failed to connect to the hypervisor")
        if not inside:
            raise self._failed("authentication unavailable: no polkit agent available to authenticate action 'org.libvirt.unix.manage'",
                               "failed to connect to the hypervisor")
        return SYSTEM

    def _failed(self, *lines: str) -> TerminalError:
        """The last line is what was wanted, and the others say why not."""
        return self.t.plain("\n".join(f"error: {line}" for line in reversed(lines)))

    def virsh(self, args: "list[str]") -> str:
        args, uri, quiet = list(args), "", False
        while args and args[0].startswith("-"):
            flag = args.pop(0)
            if flag in ("-c", "--connect") and args:
                uri = args.pop(0)
            elif flag.startswith("--connect="):
                uri = flag.partition("=")[2]
            elif flag in ("-q", "--quiet"):
                quiet = True
            elif flag in ("-v", "--version"):
                return "10.0.0"
            elif flag in ("-h", "--help"):
                return self._help("")
            else:
                raise self.t.plain(f"error: unsupported option '{flag}'. See --help.")
        if args:
            return self._one(args, uri, quiet)
        text = self.t.stdin
        if text is not None:
            return "\n".join(filter(None, (self._safe(shlex.split(line), uri, quiet) for line in text.splitlines() if line.strip())))
        self._reaches(uri)
        prompt = "virsh # " if self.t.account.almighty or "libvirt" in self.t.account.groups else "virsh $ "

        def typed(line: str) -> str:
            try:
                words = shlex.split(line)
            except ValueError:
                words = line.split()
            if words[:1] in (["quit"], ["exit"]):
                return ""
            out = self._safe(words, uri, quiet) if words else ""
            if not self.t.away and not self.t._question:
                self.t._ask(prompt, typed)
            return out
        self.t._ask(prompt, typed)
        return "Welcome to virsh, the virtualization interactive terminal.\n\nType:  'help' for help with commands\n       'quit' to quit\n"

    def _safe(self, words: "list[str]", uri: str, quiet: bool) -> str:
        try:
            return self._one(words, uri, quiet)
        except SpectreError as exc:
            return exc.message

    def _help(self, about: str) -> str:
        if about in COMMANDS:
            names, flags, values, text = COMMANDS[about]
            words = " ".join(f"[{n[:-1]}]" if n.endswith("?") else f"<{n}>" for n in names.split())
            more = " ".join([f"[--{f}]" for f in flags.split()] + [f"[--{v} <string>]" for v in values.split()])
            return f"  NAME\n    {about} - {text}\n\n  SYNOPSIS\n    {' '.join(filter(None, (about, words, more)))}\n"
        if about:
            raise self._failed(f"command or command group '{about}' doesn't exist")
        return "Grouped commands:\n\n" + "\n".join(f" {group}:\n" + "".join(f"    {n:<30} {COMMANDS[n][3]}\n" for n in names) for group, names in GROUPS)

    def _one(self, words: "list[str]", uri: str, quiet: bool) -> str:
        name, *rest = words
        if name == "help":
            return self._help(rest[0] if rest else "")
        if name == "cd" or name == "pwd":
            return self.t.cwd if name == "pwd" else ""
        if name not in COMMANDS:
            raise self._failed(f"unknown command: '{name}'")
        names, flags, values, _ = COMMANDS[name]
        try:
            a = _Args(name, rest, names, flags, values)
        except TerminalError as exc:
            raise self._failed(exc.message) from None
        where = self._reaches(uri)
        if name == "uri":
            return where + "\n"
        if where == "qemu:///session":
            return self._nothing(name, a)
        out: str = getattr(self, "_" + name.replace("-", "_"))(a)
        if quiet:
            lines = out.rstrip("\n").splitlines()
            out = "\n".join(lines[2:] if len(lines) > 1 and re.fullmatch("-+", lines[1]) else [] if name not in QUERIES else lines)
        return out

    def _nothing(self, name: str, a: _Args) -> str:
        """The libvirt of somebody who may not use the one of the computer."""
        heads = {"list": ("Id", "Name", "State"), "net-list": ("Name", "State", "Autostart", "Persistent"), "pool-list": ("Name", "State", "Autostart")}
        if name in heads:
            return grid(heads[name], [])
        if "domain" in a:
            raise self._failed(f"failed to get domain '{a['domain']}'")
        raise self._failed("only the machines of the whole computer are simulated. Use sudo, or join the group libvirt: sudo usermod -aG libvirt $USER")

    # --- finding things -------------------------------------------------------------------------------------------------
    def _machine(self, text: str) -> Machine:
        for m in self.vms.of("libvirt"):
            if text in (m.name, m.uuid) or m.running and text == str(m.number):
                return m  # type: ignore[no-any-return]
        raise self._failed(f"failed to get domain '{text}'")

    def _do(self, what: str, action: "Callable[..., Any]", *args: Any, **options: Any) -> Any:
        try:
            return action(*args, **options)
        except SpectreError as exc:
            lines = exc.message.splitlines()
            raise self._failed(*reversed(lines), *([what] if what else [])) from None

    def _net(self, name: str) -> VirtualNetwork:
        found = next((n for n in self.vms.networks.values() if name in (n.name, n.uuid) and n.owner == "libvirt"), None)
        if not found:
            raise self._failed(f"Network not found: no network with matching name '{name}'", f"failed to get network '{name}'")
        return found  # type: ignore[no-any-return]

    # --- machines ----------------------------------------------------------------------------------------------------------
    def _list(self, a: _Args) -> str:
        found = [m for m in self.vms.of("libvirt") if "all" in a or "state-shutoff" in a and not m.running or "inactive" in a and not m.running
                 or not {"inactive", "state-shutoff"} & a.given.keys() and m.running]
        if "state-paused" in a:
            found = [m for m in found if m.paused]
        if "autostart" in a:
            found = [m for m in found if m.autostart]
        found.sort(key=lambda m: (not m.running, m.number, m.name))
        if "name" in a or "uuid" in a:
            return "".join(f"{m.name if 'name' in a else m.uuid}\n" for m in found) + "\n"
        return grid(("Id", "Name", "State"), [(m.number or "-", m.name, m.state) for m in found])

    def _start(self, a: _Args) -> str:
        m = self._machine(a["domain"])
        if m.running:
            raise self._failed("Domain is already active")
        self._do(f"Failed to start domain '{m.name}'", m.start)
        said = f"Domain '{m.name}' started\n"
        return said + self._seat(m) if "console" in a else said

    def _shutdown(self, a: _Args) -> str:
        m = self._machine(a["domain"])
        self._do(f"Failed to shutdown domain '{m.name}'", m.shutdown)
        return f"Domain '{m.name}' is being shutdown\n"

    def _reboot(self, a: _Args) -> str:
        m = self._machine(a["domain"])
        self._do(f"Failed to reboot domain '{m.name}'", m.reboot)
        return f"Domain '{m.name}' is being rebooted\n"

    def _reset(self, a: _Args) -> str:
        m = self._machine(a["domain"])
        self._do(f"Failed to reset domain '{m.name}'", m.reboot, True)
        return f"Domain '{m.name}' was reset\n"

    def _destroy(self, a: _Args) -> str:
        m = self._machine(a["domain"])
        self._do(f"Failed to destroy domain '{m.name}'", m.destroy)
        return f"Domain '{m.name}' destroyed\n"

    def _suspend(self, a: _Args) -> str:
        m = self._machine(a["domain"])
        self._do(f"Failed to suspend domain '{m.name}'", m.suspend)
        return f"Domain '{m.name}' suspended\n"

    def _resume(self, a: _Args) -> str:
        m = self._machine(a["domain"])
        self._do(f"Failed to resume domain '{m.name}'", m.resume)
        return f"Domain '{m.name}' resumed\n"

    def _undefine(self, a: _Args) -> str:
        m = self._machine(a["domain"])
        if m.running and "remove-all-storage" in a:
            raise self._failed("Storage volume deletion is supported only on stopped domains")
        disks = list(m.disks)
        self._do(f"Failed to undefine domain '{m.name}'", m.undefine, snapshots="snapshots-metadata" in a)
        out = [f"Domain '{m.name}' has been undefined"]
        for n, path in enumerate(disks if "remove-all-storage" in a else []):
            own = self.d.files.own
            own.data.pop(self.d.files.real(path), None)
            out.append(f"Volume '{_disk_name(n, m)}'({path}) removed.")
        return "\n".join(out) + "\n"

    def _seat(self, m: Machine) -> str:
        said = f"Connected to domain '{m.name}'\nEscape character is ^] (Ctrl + ])\n"
        return said + self.t._visit(Seat(m), "")  # type: ignore[arg-type]

    def _console(self, a: _Args) -> str:
        m = self._machine(a["domain"])
        if not m.running:
            raise self._failed("The domain is not running")
        if self.t.io and not self.t.io.screen:
            raise self._failed("Cannot run interactive console without a controlling TTY")
        return self._seat(m)

    def _dominfo(self, a: _Args) -> str:
        m = self._machine(a["domain"])
        kib = m.memory * 1024
        time = (self.d.clock.now - m.started) * 0.031 + 2.4 if m.running else 0.0
        return pairs(("Id", m.number or "-"), ("Name", m.name), ("UUID", m.uuid), ("OS Type", "hvm"), ("State", m.state), ("CPU(s)", m.cpus),
                     *([("CPU time", f"{time:.1f}s")] if m.running else []), ("Max memory", f"{int(m.extra.get('most', kib))} KiB"), ("Used memory", f"{kib} KiB"),
                     ("Persistent", "yes" if m.persistent else "no"), ("Autostart", "enable" if m.autostart else "disable"),
                     ("Managed save", "yes" if m.saved else "no"), ("Security model", "none"), ("Security DOI", 0))

    def _domstate(self, a: _Args) -> str:
        m = self._machine(a["domain"])
        return m.state + (f" ({m.why or 'unknown'})" if "reason" in a else "") + "\n"

    def _domid(self, a: _Args) -> str:
        return f"{self._machine(a['domain']).number or '-'}\n"

    def _domuuid(self, a: _Args) -> str:
        return self._machine(a["domain"]).uuid + "\n"

    def _domname(self, a: _Args) -> str:
        return self._machine(a["domain"]).name + "\n"

    def _active(self, a: _Args, what: str) -> Machine:
        m = self._machine(a["domain"])
        if not m.running:
            raise self._failed("Requested operation is not valid: domain is not running", what)
        return m

    def _domifaddr(self, a: _Args) -> str:
        m = self._active(a, "Failed to query for interfaces addresses")
        rows = [(n.tap.name if n.tap else "-", str(n.mac), ip) for n, ip in m.addresses if a["interface"] in ("", n.tap.name if n.tap else "-")]
        return "\n".join([" Name       MAC address          Protocol     Address", "-" * 79,
                          *(f" {name:<10} {mac:<20} {'ipv4':<12} {ip}" for name, mac, ip in rows)]) + "\n"

    def _domiflist(self, a: _Args) -> str:
        m = self._machine(a["domain"])
        rows = []
        for number, n in enumerate(m.nics):
            if m.running and not n.tap and f"tap{number}" not in m.extra:  # nothing runs in it, but the cable is there
                m.extra[f"tap{number}"] = m.vms.tap_name()
            kind, _, name = n.network.rpartition(":")
            rows.append((n.tap.name if n.tap else m.extra[f"tap{number}"] if m.running else "-", kind or "network", name, n.model, n.mac))
        return grid(("Interface", "Type", "Source", "Model", "MAC"), rows)

    def _drives(self, m: Machine) -> "list[tuple[str, str, str]]":
        return [(_disk_name(n, m), path, "disk") for n, path in enumerate(m.disks)] + [("sda", m.cdrom or "-", "cdrom")] * bool(m.cdrom or m.extra.get("drive"))

    def _domblklist(self, a: _Args) -> str:
        rows = self._drives(self._machine(a["domain"]))
        if "details" in a:
            return grid(("Type", "Device", "Target", "Source"), [("file", kind, name, path) for name, path, kind in rows])
        return grid(("Target", "Source"), [(name, path) for name, path, _ in rows])

    def _domblkinfo(self, a: _Args) -> str:
        m = self._machine(a["domain"])
        path = next((p for name, p, _ in self._drives(m) if a["device"] in (name, p)), "")
        image = self.vms.image(path) if path else None
        if not image:
            raise self._failed(f"invalid argument: invalid path {a['device']} not assigned to domain")
        show = human if "human" in a else str
        return pairs(("Capacity", show(image.size)), ("Allocation", show(image.used)), ("Physical", show(image.length)))

    def _domhostname(self, a: _Args) -> str:
        m = self._active(a, "failed to get hostname")
        if not m.computer or not m.addresses:
            raise self._failed(f"internal error: no hostname found for domain '{m.name}'", "failed to get hostname")
        return m.computer.hostname + "\n"

    def _domrename(self, a: _Args) -> str:
        m = self._machine(a["domain"])
        if m.running or m.saved:
            raise self._failed("Requested operation is not valid: " + ("cannot rename active domain" if m.running else "domain with a managed saved state can't be renamed"))
        self._do("", self.vms.rename, m, a["new-name"])
        return "Domain successfully renamed\n"

    def _autostart(self, a: _Args) -> str:
        m = self._machine(a["domain"])
        m.autostart = "disable" not in a
        return f"Domain '{m.name}' {'marked' if m.autostart else 'unmarked'} as autostarted\n"

    def _amount(self, text: str) -> int:
        """Memory in KiB, for virsh."""
        size = size_of(text, 1024)
        if size is None:
            raise self._failed(f"Scaled numeric value '{text}' for <--size> option is malformed or out of range")
        return size // 1024

    def _setmem(self, a: _Args) -> str:
        m, kib = self._machine(a["domain"]), self._amount(a["size"])
        if not m.running and "config" not in a:
            raise self._failed("Requested operation is not valid: domain is not running")
        if kib > m.extra.get("most", m.memory * 1024):
            raise self._failed("invalid argument: cannot set memory higher than max memory")
        m.extra.setdefault("most", m.memory * 1024)
        m.memory = max(1, kib // 1024)
        m.fit()
        return "\n"

    def _setmaxmem(self, a: _Args) -> str:
        m, kib = self._machine(a["domain"]), self._amount(a["size"])
        if m.running and "config" not in a:
            raise self._failed("Requested operation is not valid: cannot resize the maximum memory on an active domain", "Unable to change MaxMemorySize")
        m.extra["most"] = kib
        m.memory = min(m.memory, kib // 1024)
        return "\n"

    def _setvcpus(self, a: _Args) -> str:
        m = self._machine(a["domain"])
        if not a["count"].isdigit() or int(a["count"]) < 1:
            raise self._failed(f"Numeric value '{a['count']}' for <--count> option is malformed or out of range")
        count, most = int(a["count"]), m.extra.get("cpus", m.cpus)
        if "maximum" in a:
            if "config" not in a:
                raise self._failed("argument unsupported: maximum vcpu count on a live domain can't be modified")
            m.extra["cpus"] = count
            m.cpus = min(count, m.cpus)
            return "\n"
        if not m.running and "config" not in a:
            raise self._failed("Requested operation is not valid: domain is not running")
        if count > most:
            raise self._failed("invalid argument: requested vcpus is greater than max allowable vcpus for the "
                               f"{'live domain' if 'config' not in a else 'persistent domain'}: {count} > {most}")
        m.extra.setdefault("cpus", most)
        m.cpus = count
        m.fit()
        return "\n"

    def _vcpucount(self, a: _Args) -> str:
        m = self._machine(a["domain"])
        most = m.extra.get("cpus", m.cpus)
        rows = [("maximum", "config", most)] + [("maximum", "live", most)] * m.running + [("current", "config", m.cpus)] + [("current", "live", m.cpus)] * m.running
        return "\n".join(f"{x:<12} {y:<11}{n:>3}" for x, y, n in rows) + "\n"

    def _attach_disk(self, a: _Args) -> str:
        m, lasting = self._machine(a["domain"]), "config" in a or "persistent" in a
        if not m.running and not lasting:
            raise self._failed("Requested operation is not valid: domain is not running", "Failed to attach disk")
        path = self.t.disk.path(a["source"])
        if self.vms.image(path) is None:
            raise self._failed(f"Cannot access storage file '{path}': No such file or directory", "Failed to attach disk")
        if a["target"] != _disk_name(len(m.disks), m):
            raise self._failed(f"Requested operation is not valid: target {a['target']} already exists" if a["target"] in [n for n, *_ in self._drives(m)] else
                               f"the next free target is {_disk_name(len(m.disks), m)}", "Failed to attach disk")
        m.disks.append(path)
        return "Disk attached successfully\n"

    def _detach_disk(self, a: _Args) -> str:
        m = self._machine(a["domain"])
        found = next((n for n, (name, path, kind) in enumerate(self._drives(m)) if kind == "disk" and a["target"] in (name, path)), None)
        if found is None:
            raise self._failed(f"No disk found whose source path or target is {a['target']}")
        if found == 0 and m.running:
            raise self._failed("internal error: unable to execute QEMU command 'device_del': the system runs from this disk", "Failed to detach disk")
        del m.disks[found]
        return "Disk detached successfully\n"

    def _attach_interface(self, a: _Args) -> str:
        m, lasting = self._machine(a["domain"]), "config" in a or "persistent" in a
        if not m.running and not lasting:
            raise self._failed("Requested operation is not valid: domain is not running", "Failed to attach interface")
        if a["type"] not in ("network", "bridge", "direct"):
            raise self._failed(f"No support for {a['type']} in command 'attach-interface'")
        network = a["source"] if a["type"] == "network" else f"{a['type']}:{a['source']}"
        nic = Nic(network, Mac(a["mac"]) if "mac" in a else self.vms.new_mac(m.name), a["model"] or "virtio")
        if m.running:
            if not self.vms.switch_for(network):
                self._do("Failed to attach interface", m._no_network, nic)
            m.nics.append(nic)
            m._plug(len(m.nics) - 1, nic)
        else:
            m.nics.append(nic)
        return "Interface attached successfully\n"

    def _detach_interface(self, a: _Args) -> str:
        m = self._machine(a["domain"])
        found = [n for n in m.nics if "mac" not in a or str(n.mac) == a["mac"].lower()]
        if len(found) != 1:
            raise self._failed(f"Domain has {len(found)} interfaces. Please specify which one to detach using --mac" if found else "No interface found whose type is "
                               + a["type"])
        nic = found[0]
        if nic.tap:
            self.vms.switch_of(nic.tap).unplug(nic.tap)
        m.nics.remove(nic)
        return "Interface detached successfully\n"

    def _change_media(self, a: _Args) -> str:
        m = self._machine(a["domain"])
        if "eject" in a:
            m.cdrom, m.extra["drive"] = "", True
            return "Successfully ejected media.\n"
        path = self.t.disk.path(a["source"])
        if self.vms.image(path) is None:
            raise self._failed(f"Cannot access storage file '{path}': No such file or directory", "Failed to complete action update on media")
        m.cdrom = path
        return "Successfully updated media.\n"

    def _save(self, a: _Args) -> str:
        m, path = self._machine(a["domain"]), self.t.disk.path(a["file"])
        self._do(f"Failed to save domain '{m.name}' to {a['file']}", m.save)
        m.saved = False
        self.d.files.own.folders_to(posixpath.dirname(path))
        self.d.files.keep(path, f"LibvirtQemudSave\n{m.name}\n")
        return f"\nDomain '{m.name}' saved to {a['file']}\n"

    def _restore(self, a: _Args) -> str:
        what = f"Failed to restore domain from {a['file']}"
        try:
            mark, name, *_ = [*self.t.disk.read(a["file"]).splitlines(), "", ""]
        except SpectreError:
            raise self._failed(f"Failed to open file '{self.t.disk.path(a['file'])}': No such file or directory", what) from None
        if mark != "LibvirtQemudSave":
            raise self._failed("internal error: image magic is incorrect", what)
        self._do(what, self._machine(name).start, quick=True)
        return f"Domain restored from {a['file']}\n"

    def _managedsave(self, a: _Args) -> str:
        m = self._machine(a["domain"])
        self._do(f"Failed to save domain '{m.name}' state", m.save)
        return f"\nDomain '{m.name}' state saved by libvirt\n"

    # --- snapshots ---------------------------------------------------------------------------------------------------------------
    def _snapshot_create(self, a: _Args) -> str:
        return self._snapshot_create_as(a)

    def _snapshot_create_as(self, a: _Args) -> str:
        m, name = self._machine(a["domain"]), a["name"] or str(int(self.d.wall.time))
        self._do("", m.snapshot, name, a["description"])
        return f"Domain snapshot {name} created"

    def _snapshot_list(self, a: _Args) -> str:
        m = self._machine(a["domain"])
        if "name" in a:
            return "".join(f"{s.name}\n" for s in m.snapshots)
        if "tree" in a:
            out: "list[str]" = []

            def branch(parent: str, edge: str) -> None:
                mine = [s for s in m.snapshots if s.parent == parent]
                for n, s in enumerate(mine):
                    last = n == len(mine) - 1
                    if parent:
                        out.extend([f"{edge}  |", f"{edge}  +- {s.name}"])
                    else:
                        out.append(s.name)
                    branch(s.name, edge + ("   " if last else "  |") if parent else "")
                    if not parent:
                        out.append("")
            branch("", "")
            return "\n".join(out)
        rows = [(s.name, moment(s.made), "running" if s.running else "shutoff") for s in sorted(m.snapshots, key=lambda s: s.name)]
        if "parent" in a:
            return grid(("Name", "Creation Time", "State", "Parent"), [(*row, m.find_snapshot(row[0]).parent or "") for row in rows])
        return grid(("Name", "Creation Time", "State"), rows)

    def _snap(self, a: _Args) -> "tuple[Machine, Snapshot]":
        m = self._machine(a["domain"])
        name = m.current if "current" in a else a["snapshotname"]
        if not name:
            raise self._failed("--snapshotname or --current is required" if "current" not in a else "domain snapshot not found: the domain does not have a current snapshot")
        return m, self._do("", m.find_snapshot, name)

    def _snapshot_info(self, a: _Args) -> str:
        m, s = self._snap(a)

        def under(name: str) -> int:
            return sum(1 + under(c.name) for c in m.snapshots if c.parent == name)
        return pairs(("Name", s.name), ("Domain", m.name), ("Current", "yes" if m.current == s.name else "no"), ("State", "running" if s.running else "shutoff"),
                     ("Location", "internal"), ("Parent", s.parent or "-"), ("Children", sum(c.parent == s.name for c in m.snapshots)),
                     ("Descendants", under(s.name)), ("Metadata", "yes"))

    def _snapshot_current(self, a: _Args) -> str:
        m = self._machine(a["domain"])
        if not m.current:
            raise self._failed("domain snapshot not found: the domain does not have a current snapshot")
        return m.current + "\n"

    def _snapshot_revert(self, a: _Args) -> str:
        m, s = self._snap(a)
        self._do("", m.revert, s.name, True if "running" in a else None)
        return f"Domain snapshot {s.name} reverted\n"

    def _snapshot_delete(self, a: _Args) -> str:
        m, s = self._snap(a)
        m.drop_snapshot(s.name, "children" in a)
        return f"Domain snapshot {s.name} deleted\n"

    # --- XML ------------------------------------------------------------------------------------------------------------------------
    def _dumpxml(self, a: _Args) -> str:
        return domain_xml(self._machine(a["domain"])) + "\n"

    def _edit(self, a: _Args) -> str:
        m = self._machine(a["domain"])
        path = f"/tmp/virsh{zlib.crc32(m.name.encode()):06X}.xml"[:22]
        raise self._failed(f"no screen editor here. Use: virsh dumpxml {m.name} > {path}, change the file, and virsh define {path}")

    def _text(self, name: str) -> str:
        try:
            return self.t.disk.read(name)
        except SpectreError as exc:
            raise self._failed(f"Failed to open file '{name}': {exc.message.rpartition(': ')[2]}") from None

    def _define(self, a: _Args) -> str:
        text = self._text(a["file"])
        m = self._do(f"Failed to define domain from {a['file']}", self._from_xml, text)
        return f"Domain '{m.name}' defined from {a['file']}\n"

    def _create(self, a: _Args) -> str:
        text, what = self._text(a["file"]), f"Failed to create domain from {a['file']}"
        m = self._do(what, self._from_xml, text)
        m.persistent = False
        try:
            self._do(what, m.start)
        except SpectreError:
            self.vms.forget(m)
            raise
        return f"Domain '{m.name}' created from {a['file']}\n"

    def _from_xml(self, text: str) -> Machine:
        root = _parse(text, "domain")
        name = (root.findtext("name") or "").strip()
        if not name:
            raise VirtualizationError("XML error: missing domain name information" if root.find("name") is None else "An error occurred, but the cause is unknown")
        known = next((m for m in self.vms.of("libvirt") if m.name == name), None)
        ident = (root.findtext("uuid") or "").strip()
        if known and ident and ident != known.uuid:
            raise VirtualizationError(f"operation failed: domain '{name}' already exists with uuid {known.uuid}")
        units = {"": 1024, "b": 1, "k": 1024, "kib": 1024, "kb": 1000, "m": MB, "mib": MB, "mb": 10 ** 6, "g": GB, "gib": GB, "gb": 10 ** 9}

        def amount(tag: str) -> int:
            entry = root.find(tag)
            if entry is None or not (entry.text or "").strip().isdigit():
                return 0
            return int(entry.text) * units.get((entry.get("unit") or "").lower(), 1024) // MB  # type: ignore[arg-type]
        most = amount("memory")
        if not most:
            raise VirtualizationError("XML error: missing memory element" if root.find("memory") is None else "XML error: Memory size must be specified via <memory>")
        m = known or Machine("libvirt", name, self.vms, uuid=ident)
        m.memory = amount("currentMemory") or most
        m.extra["most"] = most * 1024
        m.cpus = int((root.findtext("vcpu") or "1").strip() or 1)
        m.extra.pop("cpus", None)
        disks, m.cdrom, nics = [], "", []
        for disk in root.iterfind("devices/disk"):
            source = disk.find("source")
            path = source.get("file", "") if source is not None else ""
            if disk.get("device") == "cdrom":
                m.cdrom, m.extra["drive"] = path, True
            elif path:
                disks.append(path)
                target = disk.find("target")
                m.extra["plain"] = target is not None and target.get("dev", "").startswith("hd")
        for n, entry in enumerate(root.iterfind("devices/interface")):
            source, mac, model = entry.find("source"), entry.find("mac"), entry.find("model")
            kind = entry.get("type", "network")
            where = (source.get("network") or source.get("bridge") or source.get("dev") or "") if source is not None else ""
            before = known.nics[n] if known and n < len(known.nics) else None
            nic = Nic(where if kind == "network" else f"{kind}:{where}", Mac(mac.get("address", "")) if mac is not None else before.mac if before else self.vms.new_mac(name),
                      model.get("type", "virtio") if model is not None else "virtio")
            if before and before.network == nic.network and before.mac == nic.mac:
                nic = before
            nics.append(nic)
        for old in m.nics:
            if old not in nics and old.tap:
                raise VirtualizationError("unsupported configuration: change the cards of a machine while it is switched off")
        m.disks, m.nics = disks, nics
        system = next((e.get("id", "") for e in root.iter() if e.tag.endswith("}os") and e.get("id")), "")
        m.system = system.rstrip("/").split("/")[-2] + system.rstrip("/").split("/")[-1] if system.count("/") > 3 else m.system
        if not known:
            self.vms.define(m)
        return m

    # --- networks ------------------------------------------------------------------------------------------------------------------------
    def _net_list(self, a: _Args) -> str:
        found = [n for n in self.vms.networks.values() if n.owner == "libvirt" and ("all" in a or n.active != ("inactive" in a))]
        if "name" in a:
            return "".join(f"{n.name}\n" for n in found) + "\n"
        return grid(("Name", "State", "Autostart", "Persistent"),
                    [(n.name, "active" if n.active else "inactive", "yes" if n.autostart else "no", "yes") for n in sorted(found, key=lambda n: n.name)])

    def _net_info(self, a: _Args) -> str:
        n = self._net(a["network"])
        return pairs(("Name", n.name), ("UUID", n.uuid), ("Active", "yes" if n.active else "no"), ("Persistent", "yes"), ("Autostart", "yes" if n.autostart else "no"),
                     *([("Bridge", n.bridge)] if n.bridge else []))

    def _net_start(self, a: _Args) -> str:
        n = self._net(a["network"])
        self._do(f"Failed to start network {n.name}", self.vms.start_network, n.name)
        return f"Network {n.name} started\n"

    def _net_destroy(self, a: _Args) -> str:
        n = self._net(a["network"])
        self._do(f"Failed to destroy network {n.name}", self.vms.stop_network, n.name)
        return f"Network {n.name} destroyed\n"

    def _net_autostart(self, a: _Args) -> str:
        n = self._net(a["network"])
        n.autostart = "disable" not in a
        return f"Network {n.name} {'marked' if n.autostart else 'unmarked'} as autostarted\n"

    def _net_undefine(self, a: _Args) -> str:
        n = self._net(a["network"])
        self.vms.remove_network(n.name)
        return f"Network {n.name} has been undefined\n"

    def _net_dumpxml(self, a: _Args) -> str:
        return network_xml(self._net(a["network"])) + "\n"

    def _net_define(self, a: _Args) -> str:
        text = self._text(a["file"])
        n = self._do(f"Failed to define network from {a['file']}", self._net_from_xml, text)
        return f"Network {n.name} defined from {a['file']}\n"

    def _net_create(self, a: _Args) -> str:
        text, what = self._text(a["file"]), f"Failed to create network from {a['file']}"
        n = self._do(what, self._net_from_xml, text)
        self._do(what, self.vms.start_network, n.name)
        return f"Network {n.name} created from {a['file']}\n"

    def _net_from_xml(self, text: str) -> VirtualNetwork:
        root = _parse(text, "network")
        name = (root.findtext("name") or "").strip()
        if not name:
            raise VirtualizationError("XML error: missing 'name' element")
        forward, bridge, ip, domain = root.find("forward"), root.find("bridge"), root.find("ip"), root.find("domain")
        mode = forward.get("mode", "nat") if forward is not None else "isolated"
        new = VirtualNetwork(name, autostart=False, uuid=(root.findtext("uuid") or "").strip(), domain=domain.get("name", "") if domain is not None else "")
        new.bridge = bridge.get("name", "") if bridge is not None else ""
        if mode in ("nat", "isolated", "route", "open"):
            new.kind = "nat" if mode == "nat" else "isolated"
            if ip is None:
                new.kind = "private" if mode == "isolated" else new.kind
            else:
                size = ip.get("prefix") or ip.get("netmask") or "24"
                try:
                    new.address = str(to_host_interface(f"{ip.get('address', '')}/{size}"))
                except AddressError as exc:
                    raise VirtualizationError(f"XML error: Invalid address '{ip.get('address', '')}' in <ip> definition of network '{name}'") from exc
                span = ip.find("dhcp/range")
                new.first, new.last = (span.get("start", ""), span.get("end", "")) if span is not None else ("", "")
                new.fixed = {h.get("mac", "").lower(): h.get("ip", "") for h in ip.iterfind("dhcp/host") if h.get("mac")}
            if mode == "nat" and not new.address:
                raise VirtualizationError(f"XML error: nat forwarding requested, but no IP address provided for network '{name}'")
            if mode in ("route", "open"):
                new.kind = "route"
        elif mode == "bridge":
            device = root.find("forward/interface")
            new.kind, new.card = ("external", device.get("dev", "")) if device is not None else ("bridge", "")
        else:
            raise VirtualizationError(f"XML error: unknown forwarding type '{mode}'")
        old = self.vms.networks.get(name)
        if old:
            new.uuid, new.autostart, new.mac = old.uuid, old.autostart, old.mac
            new.bridge, active = new.bridge or old.bridge, old.active
            self.vms.remove_network(name)
            self.vms.add_network(new)
            if active:
                self.vms.start_network(name)
            return new
        self.vms.add_network(new)
        return new

    def _net_dhcp_leases(self, a: _Args) -> str:
        n = self._net(a["network"])
        switch = n.switch
        rows = []
        if switch and switch.services:
            off = self.d.wall.time - self.d.clock.now
            for b in switch.services.dhcp.active():
                if a["mac"] in ("", str(b.mac)):
                    rows.append((moment(b.expires + off)[:19], b.mac, "ipv4", f"{b.ip}/{switch.own.address.network.prefixlen}", b.hostname or "-",  # type: ignore[union-attr]
                                 f"ff:{':'.join(str(b.mac).split(':')[2:])}:00:01:00:01"))
        return grid(("Expiry Time", "MAC address", "Protocol", "IP address", "Hostname", "Client ID or DUID"), rows)

    def _net_update(self, a: _Args) -> str:
        n, what = self._net(a["network"]), f"Failed to update network {a['network']}"
        if a["section"] not in ("ip-dhcp-host", "dhcp-host") or a["command"] not in ("add", "add-last", "add-first", "delete", "modify"):
            raise self._failed("this section cannot be changed here. Use: net-update NETWORK add ip-dhcp-host \"<host mac='...' ip='...'/>\"", what)
        entry = self._do(what, _parse, a["xml"], "host")
        mac, ip = entry.get("mac", "").lower(), entry.get("ip", "")
        if a["command"] == "delete":
            n.fixed.pop(mac, None)
            if n.switch and n.switch.services:
                n.switch.services.dhcp.fixed.pop(Mac(mac), None)
        else:
            if a["command"].startswith("add") and (mac in n.fixed or ip in n.fixed.values()):
                raise self._failed(f"Requested operation is not valid: there is an existing dhcp host entry in network '{n.name}' that matches "
                                   f"\"<host mac='{mac}' ip='{ip}'/>\"", what)
            n.fixed[mac] = ip
            if n.switch and n.switch.services:
                from ipaddress import IPv4Address
                self._do(what, n.switch.services.reserve, Mac(mac), IPv4Address(ip))
        both = {"live", "config"} <= a.given.keys()
        return f"Updated network {n.name} {'persistent config and live state' if both else 'persistent config' if 'config' in a else 'live state'}"

    # --- pools of images ----------------------------------------------------------------------------------------------------------------------
    @property
    def pools(self) -> "dict[str, dict[str, Any]]":
        found: "dict[str, dict[str, Any]]" = self.vms.pools
        if not found:
            found["default"] = {"path": IMAGES, "active": True, "autostart": True, "uuid": self.vms.new_uuid("pool")}
        return found

    def _pool(self, name: str) -> "dict[str, Any]":
        if name not in self.pools:
            raise self._failed(f"Storage pool not found: no storage pool with matching name '{name}'", f"failed to get pool '{name}'")
        return {"name": name, **self.pools[name]}

    def _space(self) -> "tuple[int, int]":
        own = self.d.files.own
        return own.size, own.used

    def _pool_list(self, a: _Args) -> str:
        found = [(n, p) for n, p in sorted(self.pools.items()) if "all" in a or p["active"] != ("inactive" in a)]
        if "details" in a:
            size, used = self._space()
            return grid(("Name", "State", "Autostart", "Persistent", "Capacity", "Allocation", "Available"),
                        [(n, "running" if p["active"] else "inactive", "yes" if p["autostart"] else "no", "yes", human(size), human(used), human(size - used)) for n, p in found])
        return grid(("Name", "State", "Autostart"), [(n, "active" if p["active"] else "inactive", "yes" if p["autostart"] else "no") for n, p in found])

    def _pool_info(self, a: _Args) -> str:
        p, (size, used) = self._pool(a["pool"]), self._space()
        show = str if "bytes" in a else human
        return pairs(("Name", p["name"]), ("UUID", p["uuid"]), ("State", "running" if p["active"] else "inactive"), ("Persistent", "yes"),
                     ("Autostart", "yes" if p["autostart"] else "no"),
                     *([("Capacity", show(size)), ("Allocation", show(used)), ("Available", show(size - used))] if p["active"] else []))

    def _pool_define_as(self, a: _Args) -> str:
        if a["type"] != "dir":
            raise self._failed(f"only pools of type dir are simulated, not {a['type']}", f"Failed to define pool {a['name']}")
        if a["name"] in self.pools:
            raise self._failed(f"operation failed: pool '{a['name']}' already exists with uuid {self.pools[a['name']]['uuid']}", f"Failed to define pool {a['name']}")
        if not a["target"]:
            raise self._failed("XML error: missing storage pool target path", f"Failed to define pool {a['name']}")
        self.pools[a["name"]] = {"path": a["target"].rstrip("/"), "active": False, "autostart": False, "uuid": self.vms.new_uuid("pool", a["name"])}
        return f"Pool {a['name']} defined\n"

    def _pool_build(self, a: _Args) -> str:
        self.d.files.own.folders_to(self._pool(a["pool"])["path"])
        return f"Pool {a['pool']} built\n"

    def _pool_start(self, a: _Args) -> str:
        p, what = self._pool(a["pool"]), f"Failed to start pool {a['pool']}"
        if p["active"]:
            raise self._failed(f"Requested operation is not valid: storage pool '{p['name']}' is already active", what)
        if "build" in a:
            self._pool_build(a)
        if not self.d.files.is_folder(p["path"]):
            raise self._failed(f"cannot open directory '{p['path']}': No such file or directory", what)
        self.pools[p["name"]]["active"] = True
        return f"Pool {p['name']} started\n"

    def _pool_destroy(self, a: _Args) -> str:
        p = self._pool(a["pool"])
        if not p["active"]:
            raise self._failed(f"Requested operation is not valid: storage pool '{p['name']}' is not active", f"Failed to destroy pool {p['name']}")
        self.pools[p["name"]]["active"] = False
        return f"Pool {p['name']} destroyed\n"

    def _pool_autostart(self, a: _Args) -> str:
        p, on = self._pool(a["pool"]), "disable" not in a
        self.pools[p["name"]]["autostart"] = on
        return f"Pool {p['name']} {'marked' if on else 'unmarked'} as autostarted\n"

    def _pool_undefine(self, a: _Args) -> str:
        p = self._pool(a["pool"])
        if p["active"]:
            raise self._failed(f"Requested operation is not valid: storage pool '{p['name']}' is still active", f"Failed to undefine pool {p['name']}")
        del self.pools[p["name"]]
        return f"Pool {p['name']} has been undefined\n"

    def _pool_refresh(self, a: _Args) -> str:
        self._pool(a["pool"])
        return f"Pool {a['pool']} refreshed\n"

    def _volumes(self, pool: "dict[str, Any]") -> "list[tuple[str, str]]":
        own, top = self.d.files.own, self.d.files.real(pool["path"])
        return sorted((posixpath.basename(p), f"{pool['path']}/{posixpath.basename(p)}") for p in own.data if posixpath.dirname(p) == top)

    def _volume(self, a: _Args) -> str:
        """The path of a volume, by its name and pool, or by the path itself."""
        name = a["vol"]
        if "pool" in a:
            found = next((path for n, path in self._volumes(self._pool(a["pool"])) if name in (n, path)), None)
        else:
            found = next((path for p in self.pools.values() for _, path in self._volumes(p) if path == name), None)
        if not found:
            raise self._failed(f"Storage volume not found: no storage vol with matching {'path' if '/' in name or 'pool' not in a else 'name'} '{name}'", f"failed to get vol '{name}'")
        return found

    def _vol_list(self, a: _Args) -> str:
        rows = self._volumes(self._pool(a["pool"]))
        if "details" in a:
            images = [(n, path, self.vms.image(path)) for n, path in rows]
            return grid(("Name", "Path", "Type", "Capacity", "Allocation"),
                        [(n, path, "file", human(i.size if i else self.d.files.own.size_of(self.d.files.real(path))), human(i.used if i else 0)) for n, path, i in images])
        return grid(("Name", "Path"), rows)  # type: ignore[arg-type]

    def _vol_info(self, a: _Args) -> str:
        path = self._volume(a)
        image = self.vms.image(path)
        size = self.d.files.own.size_of(self.d.files.real(path))
        show = str if "bytes" in a else human
        return pairs(("Name", posixpath.basename(path)), ("Type", "file"), ("Capacity", show(image.size if image else size)), ("Allocation", show(image.used if image else size)))

    def _vol_path(self, a: _Args) -> str:
        return self._volume(a) + "\n"

    def _vol_create_as(self, a: _Args) -> str:
        pool, what = self._pool(a["pool"]), f"Failed to create vol {a['name']}"
        size, path = size_of(a["capacity"]), f"{pool['path']}/{a['name']}"
        if size is None:
            raise self._failed(f"Malformed size {a['capacity']}")
        if self.d.files.kept(path) is not None:
            raise self._failed(f"storage volume '{a['name']}' exists already", what)
        kind = a["format"] or "raw"
        if kind not in ("raw", "qcow2"):
            raise self._failed(f"unknown volume format type {kind}", what)
        image = DiskImage(kind, size)
        if "backing-vol" in a:
            image.backing, image.backing_format = a["backing-vol"] if "/" in a["backing-vol"] else f"{pool['path']}/{a['backing-vol']}", a["backing-vol-format"] or "raw"
        self._do(what, self.vms.write_image, path, image)
        return f"Vol {a['name']} created\n"

    def _vol_delete(self, a: _Args) -> str:
        path = self._volume(a)
        self.d.files.own.data.pop(self.d.files.real(path), None)
        return f"Vol {a['vol']} deleted\n"

    def _vol_resize(self, a: _Args) -> str:
        path, size = self._volume(a), size_of(a["capacity"])
        image = self.vms.image(path)
        if size is None or not image:
            raise self._failed(f"Malformed size {a['capacity']}")
        size += image.size if "delta" in a else 0
        if size < image.size and "shrink" not in a:
            raise self._failed("invalid argument: Can't shrink capacity below current capacity unless shrink flag explicitly specified",
                               f"Failed to change size of volume '{a['vol']}' to {a['capacity']}")
        image.size = size
        self._write_same(path, image)
        return f"Size of volume '{a['vol']}' successfully changed {'by' if 'delta' in a else 'to'} {a['capacity']}\n"

    def _write_same(self, path: str, image: DiskImage) -> None:
        """Change an image without the machine taking it for somebody else's."""
        before = self.vms.stamp(path)
        self._do("", self.vms.write_image, path, image)
        for m in self.vms:
            if m.disks[:1] == [path] and m._stamp == before:
                m._stamp = self.vms.stamp(path)
                m.fit()

    def _vol_clone(self, a: _Args) -> str:
        path = self._volume(a)
        new = f"{posixpath.dirname(path)}/{a['newname']}"
        self.d.files.own.put(self.d.files.real(new), self.d.files.kept(path))
        return f"Vol {a['newname']} cloned from {posixpath.basename(path)}\n"

    # --- the host ----------------------------------------------------------------------------------------------------------------------------------
    def _nodeinfo(self, _: _Args) -> str:
        h = self.d.system.hardware
        return pairs(("CPU model", "x86_64"), ("CPU(s)", h.cores), ("CPU frequency", "3000 MHz"), ("CPU socket(s)", 1), ("Core(s) per socket", h.cores),
                     ("Thread(s) per core", 1), ("NUMA cell(s)", 1), ("Memory size", f"{int(h.memory * 1024 * 1024)} KiB"), width=21)

    def _hostname(self, _: _Args) -> str:
        return self.d.hostname + "\n"

    def _version(self, a: _Args) -> str:
        return ("Compiled against library: libvirt 10.0.0\nUsing library: libvirt 10.0.0\nUsing API: QEMU 10.0.0\nRunning hypervisor: QEMU 8.2.2\n"
                + "Running against daemon: 10.0.0\n" * ("daemon" in a))

    def _capabilities(self, _: _Args) -> str:
        h = self.d.system.hardware
        return (f"<capabilities>\n\n  <host>\n    <cpu>\n      <arch>x86_64</arch>\n      <topology sockets='1' dies='1' cores='{h.cores}' threads='1'/>\n    </cpu>\n"
                f"  </host>\n\n  <guest>\n    <os_type>hvm</os_type>\n    <arch name='x86_64'>\n      <wordsize>64</wordsize>\n"
                f"      <emulator>/usr/bin/qemu-system-x86_64</emulator>\n    </arch>\n  </guest>\n\n</capabilities>\n")

    # --- virt-install ---------------------------------------------------------------------------------------------------------------------------------
    def virt_install(self, args: "list[str]") -> str:
        given, flags = self._install_options(args)
        if "version" in flags:
            return "4.1.0"
        if given.get("osinfo") in (["list"], ["help"]):
            return "\n".join(LISTED)
        self._reaches((given.get("connect") or [""])[0])
        said: "list[str]" = []
        install = [n for n in ("cdrom", "location") if n in given]
        system = self._system(given, install)
        name = (given.get("name") or [""])[0]
        if not name:
            name = system if system != "generic" else "vm1"
            said.append(f"Using default --name {name}")
        if "import" not in flags and not install and "pxe" not in flags and "boot" not in given:
            raise self.t.plain("ERROR    \nAn install method must be specified\n(--location URL, --cdrom CD/ISO, --pxe, --import, --boot hd|cdrom|...)")
        text = (given.get("memory") or ["2048"])[0]
        memory = _fields(text, "memory").get("memory", "")
        if not memory.isdigit():
            raise self.t.plain(f"ERROR    Error: --memory {text}: Invalid value for 'memory': {memory}")
        cpus = _fields((given.get("vcpus") or ["2"])[0], "vcpus").get("vcpus", "2")
        m = Machine("libvirt", name, self.vms, int(memory), int(cpus) if cpus.isdigit() else 2, system=system, autostart="autostart" in flags)
        if system == "generic":
            m.extra["plain"] = True
            said.append("WARNING  Using --osinfo generic, VM performance may suffer. Specify an accurate OS for optimal results.")
        if "cdrom" in given:
            m.cdrom = self.t.disk.path(given["cdrom"][0])
            if self.vms.image(m.cdrom) is None:
                raise self.t.plain(f"ERROR    Validating install media '{given['cdrom'][0]}' failed: Must specify storage creation parameters for non-existent path "
                                   f"'{given['cdrom'][0]}'.")
        if "location" in given:
            m.extra["location"] = given["location"][0]
        new: "list[tuple[str, DiskImage]]" = []
        for text in given.get("disk") or [""]:
            self._disk(m, text, new, "location" in given or "cdrom" in given or "import" in flags)
        for text in given.get("network") or ["network=default"]:
            if text != "none":
                m.nics.append(self._nic(m, text))
        if "cloud-init" in given:
            m.first = self._cloud_init(given["cloud-init"][0], name, said)
        if "print-xml" in flags:
            m.uuid = self.vms.new_uuid(name)
            return domain_xml(m, install=True)
        said += ["", "Starting install..."]
        if name in [x.name for x in self.vms.of("libvirt")]:
            raise self._not_installed(said, f"Guest name '{name}' is already in use.", name)
        if m.nics and not self.vms.switch_for(m.nics[0].network):
            try:
                m._no_network(m.nics[0])
            except SpectreError as exc:
                raise self._not_installed(said, exc.message, name) from None
        if "location" in given:
            self._fetch_installer(m, given["location"][0], said)
        try:
            for path, image in new:
                self.vms.write_image(path, image)
                said.append(f"{'Allocating ' + repr(posixpath.basename(path)):<60}|    0 B  00:00 ... ")
            self.vms.define(m)
            m.start()
        except SpectreError as exc:
            self.vms.forget(m)
            for path, _ in new:
                self.d.files.own.data.pop(self.d.files.real(path), None)
            raise self._not_installed(said, exc.message, name) from None
        said.append(f"{'Creating domain...':<60}|    0 B  00:00     ")
        return self._installed(m, given, flags, said)

    def _installed(self, m: Machine, given: "dict[str, list[str]]", flags: "set[str]", said: "list[str]") -> str:
        """What virt-install does after the start: show the console, wait, or leave."""
        quiet = "noautoconsole" in flags or (given.get("autoconsole") or [""])[0] == "none"
        text = (given.get("graphics") or [""])[0].startswith("none") or "nographics" in flags or (given.get("autoconsole") or [""])[0] == "text"
        if m.installing:
            if quiet and "wait" not in given:
                return "\n".join([*said, "", "Domain is still running. Installation may be in progress.",
                                  "You can reconnect to the console to complete the installation process."])
            minutes = (given.get("wait") or ["-1"])[0]
            limit = float(minutes) * 60 if minutes.lstrip("-").isdigit() and int(minutes) >= 0 else None
            self.d.clock.run(limit if limit is not None else 7200, until=lambda: not m.installing)
            said += ["", "Domain installation still in progress. Waiting for installation to complete."]
            if m.installing:
                return "\n".join([*said, "Installation has exceeded specified time limit. Exiting application."])
            said += ["Domain has shutdown. Continuing.", "Domain creation completed.", "Restarting guest."]
        elif not quiet and text:
            said.append(f"Running text console command: virsh --connect {SYSTEM} console {m.name}")
            return "\n".join(said) + "\n" + self._seat(m)
        else:
            said.append("Domain creation completed.")
        return "\n".join(said)

    def _not_installed(self, said: "list[str]", why: str, name: str) -> TerminalError:
        return self.t.plain("\n".join([*said, f"ERROR    {why}", "Domain installation does not appear to have been successful.",
                                       "If it was, you can restart your domain by running:", f"  virsh --connect {SYSTEM} start {name}",
                                       "otherwise, please restart your installation."]))

    def _install_options(self, args: "list[str]") -> "tuple[dict[str, list[str]], set[str]]":
        same = {"n": "name", "r": "memory", "ram": "memory", "w": "network", "l": "location", "c": "cdrom", "os-variant": "osinfo", "q": "quiet", "nonetworks": "none"}
        switches = ("import", "pxe", "noautoconsole", "autostart", "print-xml", "dry-run", "noreboot", "version", "quiet", "debug", "nographics", "hvm", "transient", "force", "none",
                    "virt-type-none", "check-cpu", "prompt")
        known = ("name", "memory", "vcpus", "disk", "network", "location", "cdrom", "osinfo", "graphics", "wait", "cloud-init", "extra-args", "virt-type", "console", "boot", "connect",
                 "check", "cpu", "autoconsole", "description", "metadata", "video", "controller", "features", "install", "channel", "rng", "serial", "uuid", "mac", "initrd-inject",
                 "machine", "arch", "sound", "tpm", "watchdog", "clock", "events", "security", "input", "filesystem")
        given: "dict[str, list[str]]" = {}
        flags: "set[str]" = set()
        queue = list(args)
        while queue:
            word = queue.pop(0)
            found = re.fullmatch(r"--?([A-Za-z][\w-]*)(?:=(.*))?", word, re.S)
            name = same.get(found[1], found[1]) if found else ""
            if name in switches or name in ("cloud-init", "wait") and found and found[2] is None and (not queue or queue[0].startswith("--")):
                flags.add(name) if name in switches else given.setdefault(name, []).append("" if name == "cloud-init" else "-1")
            elif name in known:
                value = found[2] if found and found[2] is not None else queue.pop(0) if queue else None
                if value is None:
                    raise self.t.plain(f"usage: virt-install --name NAME --memory MB STORAGE INSTALL [options]\nvirt-install: error: argument {word}: expected one argument", 2)
                given.setdefault(name, []).append(value)
            else:
                raise self.t.plain(f"usage: virt-install --name NAME --memory MB STORAGE INSTALL [options]\nvirt-install: error: unrecognized arguments: {word}", 2)
        return given, flags

    def _system(self, given: "dict[str, list[str]]", install: "list[str]") -> str:
        text = (given.get("osinfo") or [""])[0]
        fields = _fields(text, "name")
        name = fields.get("name", "") or fields.get("short-id", "")
        if name:
            if not SYSTEMS.fullmatch(name):
                raise self.t.plain(f"ERROR    Unknown OS name '{name}'. See `--osinfo list` for valid values.")
            return name
        path = (given.get("cdrom") or given.get("location") or [""])[0]
        image = self.vms.image(self.t.disk.path(path)) if path and "://" not in path else None
        if image and image.os:  # the disc says what it is
            return {"linux": "spectre1", "windows": "win2k25", "macos": "generic"}[image.os]
        if "://" in path:
            return "spectre1"
        if fields.get("require") != "off":
            raise self.t.plain("ERROR    \n--os-variant/--osinfo OS name is required, but no value was\nset or detected.\n\nThis is now a fatal error. Specifying an OS name is required\n"
                               "for modern, performant, and secure virtual machine defaults.\n\nYou can see a full list of possible OS name values with:\n\n"
                               "   virt-install --osinfo list\n\nIf your Linux distro is not listed, try one of generic values\n"
                               "such as: linux2024, linux2022, linux2020, linux2018, linux2016\n\nIf you just need to get the old behavior back, you can use:\n\n"
                               "  --osinfo detect=on,require=off\n\nOr export VIRTINSTALL_OSINFO_DISABLE_REQUIRE=1\n")
        return "generic"

    def _disk(self, m: Machine, text: str, new: "list[tuple[str, DiskImage]]", _: bool) -> None:
        if text == "none":
            return
        f = _fields(text or "size=20", "path")
        kind, path = f.get("format", ""), f.get("path", "")
        if "vol" in f:
            pool, _, volume = f["vol"].partition("/")
            path = f"{self._pool(pool)['path']}/{volume}"
        if f.get("device") == "cdrom":
            m.cdrom = self.t.disk.path(path)
            return
        size = f.get("size", "")
        if size and not re.fullmatch(r"\d+(\.\d+)?", size):
            raise self.t.plain(f"ERROR    Error: --disk {text}: could not convert string to float: '{size}'")
        if not path:
            top = f"{self.pools[f['pool']]['path'] if f.get('pool') in self.pools else IMAGES}/{m.name}"
            ending = {"raw": ".img"}.get(kind, ".qcow2")
            path = next(p for p in (top + ending, *(f"{top}-{n}{ending}" for n in range(1, 100)))
                        if self.d.files.kept(p) is None and p not in [x for x, _ in new])
        else:
            path = self.t.disk.path(path)
        kept = self.d.files.kept(path)
        if kept is not None:
            if DiskImage.read(kept) is None:
                raise self.t.plain(f"ERROR    Error: --disk {text}: {path} is not a disk image")
        else:
            if not self.d.files.is_folder(posixpath.dirname(path)):
                raise self.t.plain(f"ERROR    Error: --disk {text}: Could not start storage pool: cannot open directory '{posixpath.dirname(path)}': No such file or directory")
            base = f.get("backing_store", "")
            under = self.vms.image(self.t.disk.path(base)) if base else None
            if base and not under:
                raise self.t.plain(f"ERROR    Error: --disk {text}: Cannot access backing store '{base}'")
            if not size and not under:
                raise self.t.plain(f"ERROR    Error: --disk {text}: Size must be specified for non existent volume '{posixpath.basename(path)}'")
            image = DiskImage(kind or ("raw" if path.endswith((".img", ".raw")) and "path" in f else "qcow2"), int(float(size) * GB) if size else under.size if under else 0)
            if under:
                image.backing, image.backing_format = self.t.disk.path(base), f.get("backing_format", under.format)
            new.append((path, image))
        for other in self.vms:
            if path in other.disks and kept is not None:
                raise self.t.plain(f"ERROR    Error: --disk {text}: Disk {path} is already in use by other guests ['{other.name}']. (Use --check path_in_use=off or --check all=off "
                                   "to override)")
        m.disks.append(path)

    def _nic(self, m: Machine, text: str) -> Nic:
        f = _fields(text, "network")
        mac = f.get("mac", "")
        try:
            address = Mac(mac) if mac and mac != "RANDOM" else self.vms.new_mac(m.name, len(m.nics))
        except AddressError:
            raise self.t.plain(f"ERROR    Error: --network {text}: {mac} is not a valid MAC address") from None
        network = f.get("network", "")
        if "bridge" in f or network.startswith("bridge:"):
            network = f"bridge:{f.get('bridge') or network[7:]}"
        elif f.get("type") == "direct" or network == "direct":
            network = f"direct:{f.get('source', 'eth0')}"
        return Nic(network or "default", address, f.get("model", "e1000" if m.extra.get("plain") else "virtio"))

    def _cloud_init(self, text: str, name: str, said: "list[str]") -> "dict[str, Any]":
        f = _fields(text, "")
        first: "dict[str, Any]" = {"hostname": name.replace("_", "-").replace(".", "-")}
        if "user-data" in f:
            try:
                first["user_data"] = self.t.disk.read(f["user-data"])
            except SpectreError as exc:
                raise self.t.plain(f"ERROR    Error: --cloud-init {text}: {exc.message}") from None
        rows = []
        for key, user in (("root-ssh-key", "root"), ("clouduser-ssh-key", "spectre")):
            if key in f:
                try:
                    rows.append((user, self.t.disk.read(f[key]).strip()))
                except SpectreError as exc:
                    raise self.t.plain(f"ERROR    Error: --cloud-init {text}: {exc.message}") from None
        if rows and "user_data" not in first:
            first["user_data"] = "#cloud-config\nusers:\n" + "".join(f"  - name: {user}\n    sudo: yes\n    ssh_authorized_keys:\n      - {key}\n" for user, key in rows)
        if "root-password-file" in f or f.get("root-password-generate") in ("on", "yes") or not (rows or "user-data" in f):
            word = f"{zlib.crc32(name.encode()):08x}{zlib.crc32(name[::-1].encode()):08x}"[:12] if "root-password-file" not in f else self.t.disk.read(f["root-password-file"]).strip()
            first["user_data"] = first.get("user_data", "#cloud-config\n") + f"chpasswd:\n  expire: {'False' if f.get('disable') == 'on' else 'True'}\n  list: |\n    root:{word}\n"
            if "root-password-file" not in f:
                said.append(f"Password for first root login is: {word}")
        if "meta-data" in f:
            try:
                found = re.search(r"^local-hostname:\s*(\S+)", self.t.disk.read(f["meta-data"]), re.M)
            except SpectreError as exc:
                raise self.t.plain(f"ERROR    Error: --cloud-init {text}: {exc.message}") from None
            first["hostname"] = found[1] if found else first["hostname"]
        return first

    def _fetch_installer(self, m: Machine, where: str, said: "list[str]") -> None:
        """An installer from a file or over the network."""
        if "://" not in where:
            m.cdrom = self.t.disk.path(where)
            if self.vms.image(m.cdrom) is None:
                raise self._not_installed(said, f"Error validating install location: cannot find '{where}'", m.name)
            return
        try:
            answer = self.d.http_request(where)
        except SpectreError as exc:
            raise self._not_installed(said, f"Error validating install location: {exc.message}", m.name) from None
        disc = DiskImage.read(answer.body)
        if answer.status != 200 or not disc or disc.format != "iso":
            raise self._not_installed(said, f"Error validating install location: Could not find an installable distribution at URL '{where}'", m.name)
        path = f"/var/lib/libvirt/boot/virtinst-{zlib.crc32(where.encode()):08x}.iso"
        self.vms.write_image(path, disc)
        said.append(f"{'Retrieving ' + repr(posixpath.basename(where)):<60}|  {disc.length // MB} MB  00:04     ")
        m.cdrom = path

    def virt_clone(self, args: "list[str]") -> str:
        given, flags = {}, set()
        queue = list(args)
        while queue:
            word = queue.pop(0)
            name, mark, value = word.lstrip("-").partition("=")
            name = {"o": "original", "n": "name", "f": "file", "m": "mac"}.get(name, name)
            if name in ("original", "name", "file", "mac", "connect"):
                given[name] = value if mark else queue.pop(0) if queue else ""
            elif name in ("auto-clone", "preserve-data", "print-xml", "quiet", "q", "reflink"):
                flags.add(name)
            else:
                raise self.t.plain(f"usage: virt-clone --original [NAME] ...\nvirt-clone: error: unrecognized arguments: {word}", 2)
        self._reaches(given.get("connect", ""))
        if not given.get("original"):
            raise self.t.plain("ERROR    An original machine name is required, use '--original src_vm' and try again")
        old = next((m for m in self.vms.of("libvirt") if m.name == given["original"]), None)
        if not old:
            raise self.t.plain(f"ERROR    Domain '{given['original']}' was not found.")
        if old.running:
            raise self.t.plain("ERROR    Domain to clone must be shutoff.")
        if not given.get("name") and "auto-clone" not in flags or not given.get("file") and "auto-clone" not in flags:
            raise self.t.plain("ERROR    Either --auto-clone or --file is required, use '--auto-clone' or '--file' and try again")
        name = given.get("name") or f"{old.name}-clone"
        if name in [m.name for m in self.vms.of("libvirt")]:
            raise self.t.plain(f"ERROR    Invalid name for new guest: Guest name '{name}' is already in use.")
        new = Machine("libvirt", name, self.vms, old.memory, old.cpus, system=old.system, extra={k: v for k, v in old.extra.items() if k != "console"})
        out = []
        for n, path in enumerate(old.disks):
            stem, ending = posixpath.splitext(path)
            base = posixpath.dirname(path) + "/" + (posixpath.basename(stem).replace(old.name, name) if old.name in posixpath.basename(stem) else f"{posixpath.basename(stem)}-clone") + ending
            target = self.t.disk.path(given["file"]) if given.get("file") and n == 0 else base
            image = self.vms.image(path)
            if image:
                self._do("", self.vms.write_image, target, image)
            out.append(f"{'Allocating ' + repr(posixpath.basename(target)):<60}|    0 B  00:00 ... ")
            new.disks.append(target)
        new.nics = [Nic(n.network, self.vms.new_mac(name, i), n.model) for i, n in enumerate(old.nics)]
        self.vms.define(new)
        return "\n".join([*out, "", f"Clone '{name}' created successfully."])

    # --- qemu-img -----------------------------------------------------------------------------------------------------------------------------------
    def qemu_img(self, args: "list[str]") -> str:
        more = "\nTry 'qemu-img --help' for more information"
        if not args:
            raise self._img("Not enough arguments" + more)
        what, *rest = args
        known = {"create": self._img_create, "info": self._img_info, "resize": self._img_resize, "snapshot": self._img_snapshot, "convert": self._img_convert,
                 "check": self._img_check, "rebase": self._img_rebase, "commit": self._img_commit}
        if what in ("--version", "-V"):
            return "qemu-img version 8.2.2 (Debian 1:8.2.2+ds-0ubuntu1)\nCopyright (c) 2003-2023 Fabrice Bellard and the QEMU Project developers"
        if what in ("--help", "-h"):
            return "usage: qemu-img [standard options] command [command options]\n\nCommand syntax:\n" + "\n".join(f"  {n}" for n in known)
        if what not in known:
            raise self._img(f"Command not found: {what}{more}")
        return known[what](rest)

    def _img(self, text: str, status: int = 1) -> TerminalError:
        first, *more = text.split("\n")
        return self.t.plain("\n".join([f"qemu-img: {first}", *(f"qemu-img: {line}" if line.startswith("warning") else line for line in more)]), status)

    def _img_options(self, rest: "list[str]", values: str, flags: str = "") -> "tuple[dict[str, str], list[str]]":
        given: "dict[str, str]" = {}
        names, queue = [], list(rest)
        while queue:
            word = queue.pop(0)
            if word.startswith("--"):
                name, mark, value = word[2:].partition("=")
                given[name] = value if mark else queue.pop(0) if name in ("output", "backing-chain")[:1] and queue else "yes"
            elif len(word) > 1 and word[0] == "-" and not re.match(r"-\d", word):
                if word[1] in values:
                    if not word[2:] and not queue:
                        raise self._img(f"option requires an argument -- '{word[1]}'\nTry 'qemu-img --help' for more information")
                    given[word[1]] = word[2:] or queue.pop(0)
                elif word[1] in flags:
                    given[word[1]] = "yes"
                else:
                    raise self._img(f"unrecognized option '{word}'\nTry 'qemu-img --help' for more information")
            else:
                names.append(word)
        return given, names

    def _open_image(self, name: str) -> "tuple[str, DiskImage]":
        try:
            data = self.t.disk.read_bytes(name)
        except SpectreError as exc:
            why = exc.message.rpartition(": ")[2]
            raise self._img(f"Could not open '{name}': Could not open '{name}': {why}") from None
        path = self.t.disk.path(name)
        return path, DiskImage.read(data) or DiskImage("raw", len(data))

    def _locked(self, path: str, name: str, shared: str = "") -> None:
        if any(m.running and path in m.disks for m in self.vms):
            raise self._img(f"Could not open '{name}': Failed to get {shared}\"write\" lock\nIs another process using the image [{name}]?")

    def _store(self, name: str, image: DiskImage) -> None:
        try:
            self.t.disk.write_bytes(name, image.pack())
        except SpectreError as exc:
            raise self._img(f"{name}: Could not create '{name}': {exc.message.rpartition(': ')[2]}") from None

    def _img_create(self, rest: "list[str]") -> str:
        given, names = self._img_options(rest, "fboFo", "qu")
        kind = given.get("f", "raw")
        if not names:
            raise self._img("Expecting image file name\nTry 'qemu-img --help' for more information")
        name = names[0]
        if kind not in ("raw", "qcow2", "vhdx"):
            raise self._img(f"{name}: Unknown file format '{kind}'")
        base = posixpath.join(posixpath.dirname(self.t.disk.path(name)), given["b"]) if "b" in given and not given["b"].startswith("~") else given.get("b", "")
        if base and not self.t.disk.exists(base):
            raise self._img(f"{name}: Could not open '{given['b'] if given['b'].startswith('/') or '/' not in name else base}': No such file or directory\n"
                            "Could not open backing image.")
        under = self._open_image(base)[1] if base else None
        if under and "F" not in given:
            raise self._img(f"{name}: Backing file specified without backing format\nDetected format of {under.format}.")
        if len(names) < 2 and not under:
            raise self._img(f"{name}: Image creation needs a size parameter")
        size = size_of(names[1]) if len(names) > 1 else under.size if under else 0
        if size is None:
            raise self._img("Invalid image size specified. You may use k, M, G, T, P or E suffixes for \nkilobytes, megabytes, gigabytes, terabytes, petabytes and exabytes.")
        image = DiskImage(kind, size)
        if under:
            image.backing, image.backing_format, image.called = self.t.disk.path(base), given["F"], given["b"]
        self._store(name, image)
        if "q" in given:
            return ""
        if kind == "raw":
            return f"Formatting '{name}', fmt=raw size={size}"
        if kind == "vhdx":
            return f"Formatting '{name}', fmt=vhdx size={size} log_size=1048576 block_size=0 subformat=dynamic"
        backing = f" backing_file={given['b']} backing_fmt={given['F']}" if under else ""
        return f"Formatting '{name}', fmt=qcow2 cluster_size=65536 extended_l2=off compression_type=zlib size={size}{backing} lazy_refcounts=off refcount_bits=16"

    def _img_info(self, rest: "list[str]") -> str:
        given, names = self._img_options(rest, "f", "U")
        if not names:
            raise self._img("Expecting one image file name\nTry 'qemu-img --help' for more information")
        out, name, backing = [], names[0], ""
        while name:
            path, image = self._open_image(name)
            if "U" not in given:
                self._locked(path, name, "shared ")
            backing = image.backing
            out.append(self._about(name, image, backing))
            name = backing if "backing-chain" in given else ""
        if given.get("output") == "json":
            path, image = self._open_image(names[0])
            return json.dumps({
                "children": [{"name": "file", "info": {"children": [], "virtual-size": image.length, "filename": names[0], "format": "file", "actual-size": image.used,
                                                       "format-specific": {"type": "file", "data": {}}, "dirty-flag": False}}],
                **({"backing-filename-format": image.backing_format} if image.backing else {}), "virtual-size": image.size, "filename": names[0],
                **({"cluster-size": 65536} if image.format == "qcow2" else {}), "format": image.format, "actual-size": image.used,
                **({"format-specific": {"type": "qcow2", "data": {"compat": "1.1", "compression-type": "zlib", "lazy-refcounts": False, "refcount-bits": 16, "corrupt": False,
                                                                  "extended-l2": False}}} if image.format == "qcow2" else {}),
                **({"full-backing-filename": image.backing, "backing-filename": image.called or image.backing} if image.backing else {}), "dirty-flag": False}, indent=4)
        return "\n\n".join(out)

    def _about(self, name: str, image: DiskImage, backing: str) -> str:
        used, long = rounded((image.used + 4095) // 4096 * 4096), (image.length + 511) // 512 * 512
        out = [f"image: {name}", f"file format: {image.format}", f"virtual size: {rounded(image.size)} ({image.size} bytes)", f"disk size: {used}"]
        if image.format == "qcow2":
            out.append("cluster_size: 65536")
        if backing:
            called = image.called or backing
            full = posixpath.join(posixpath.dirname(name), called)
            out += [f"backing file: {called}" + (f" (actual path: {full})" if full != called else ""), f"backing file format: {image.backing_format}"]
        if image.snapshots:
            out.append(self._snaps(image))
        if image.format == "qcow2":
            out += ["Format specific information:", "    compat: 1.1", "    compression type: zlib", "    lazy refcounts: false", "    refcount bits: 16", "    corrupt: false",
                    "    extended l2: false"]
        return "\n".join([*out, "Child node '/file':", f"    filename: {name}", "    protocol type: file", f"    file length: {rounded(long)} ({long} bytes)",
                          f"    disk size: {used}"])

    @staticmethod
    def _snaps(image: DiskImage) -> str:
        return "\n".join(["Snapshot list:", "ID        TAG               VM SIZE                DATE     VM CLOCK     ICOUNT",
                          *(f"{n:<9} {s.name:<16} {'0 B':>8} {datetime.fromtimestamp(int(s.made), timezone.utc):%Y-%m-%d %H:%M:%S} {'00:00:00.000':>12} {0:>10}"
                            for n, s in enumerate(image.snapshots, 1))])

    def _img_resize(self, rest: "list[str]") -> str:
        given, names = self._img_options(rest, "f", "q")
        if len(names) < 2:
            raise self._img("Expecting image file name and size\nTry 'qemu-img --help' for more information")
        name, text = names[0], names[1]
        path, image = self._open_image(name)
        self._locked(path, name)
        amount = size_of(text.lstrip("+-"))
        if amount is None:
            raise self._img(f"Invalid image size specified. You may use k, M, G, T, P or E suffixes for \nkilobytes, megabytes, gigabytes, terabytes, petabytes and exabytes.")
        size = image.size + amount if text[0] == "+" else image.size - amount if text[0] == "-" else amount
        if size < image.size and "shrink" not in given:
            raise self._img("Use the --shrink option to perform a shrink operation.\nwarning: Shrinking an image will delete all data beyond the shrunken image's end. "
                            "Before performing such an operation, make sure there is no important data there.")
        image.size = size
        if size < image.used and image.os:
            image.os, image.state = "", None  # the end of the file system is gone
        self._write_same(path, image)
        return "" if "q" in given else "Image resized."

    def _img_snapshot(self, rest: "list[str]") -> str:
        given, names = self._img_options(rest, "cad", "lqU")
        if not names:
            raise self._img("Expecting one image file name\nTry 'qemu-img --help' for more information")
        path, image = self._open_image(names[0])
        if "c" in given or "a" in given or "d" in given:
            self._locked(path, names[0])
            if image.format != "qcow2":
                raise self._img(f"Could not {'create' if 'c' in given else 'apply' if 'a' in given else 'delete'} snapshot '{given.get('c') or given.get('a') or given.get('d')}': "
                                "-95 (Operation not supported)")
            name = given.get("c") or given.get("a") or given.get("d") or ""
            snap = next((s for s in image.snapshots if s.name == name or s.name != name and str(image.snapshots.index(s) + 1) == name), None)
            if "c" in given:
                image.snapshots.append(Snapshot(name, self.d.wall.time, image.state, image.os))
            elif not snap:
                raise self._img(f"Could not apply snapshot '{name}': Failed to load snapshot: No such file or directory" if "a" in given else
                                f"Could not delete snapshot '{name}': snapshot not found")
            elif "a" in given:
                image.os, image.state = snap.os, snap.state
                self._do("", self.vms.write_image, path, image)
                return ""
            else:
                image.snapshots.remove(snap)
            self._write_same(path, image)
            return ""
        return self._snaps(image) if image.snapshots else ""

    def _img_convert(self, rest: "list[str]") -> str:
        given, names = self._img_options(rest, "fOoBSm", "pqcnU")
        if len(names) < 2:
            raise self._img("Must specify image file name" if not names else "Must specify output file name" + "\nTry 'qemu-img --help' for more information")
        _, image = self._open_image(names[0])
        source = image
        for _ in range(16):
            if source.os or not source.backing:
                break
            source = self.vms.image(source.backing) or DiskImage()
        kind = given.get("O", "raw")
        if kind not in ("raw", "qcow2", "vhdx"):
            raise self._img(f"Unknown file format '{kind}'")
        self._store(names[1], DiskImage(kind, image.size, source.os, source.state, label=source.label, setup=source.setup))
        self.d.clock.run(image.used / 1.5e9)
        return "    (0.00/100%)    (100.00/100%)" if "p" in given else ""

    def _img_check(self, rest: "list[str]") -> str:
        given, names = self._img_options(rest, "fr", "q")
        _, image = self._open_image((names or [""])[0])
        if image.format != "qcow2":
            raise self._img("This image format does not support checks", 63)
        return f"No errors were found on the image.\nImage end offset: {(image.length + 65535) // 65536 * 65536}"

    def _img_rebase(self, rest: "list[str]") -> str:
        given, names = self._img_options(rest, "fbF", "pqu")
        path, image = self._open_image((names or [""])[0])
        image.backing = self.t.disk.path(given["b"]) if given.get("b") else ""
        image.backing_format, image.called = (given.get("F", ""), given["b"]) if image.backing else ("", "")
        self._write_same(path, image)
        return ""

    def _img_commit(self, rest: "list[str]") -> str:
        _, names = self._img_options(rest, "fb", "pqd")
        _, image = self._open_image((names or [""])[0])
        if not image.backing:
            raise self._img("Image does not have a backing file")
        under = self.vms.image(image.backing)
        if under and image.os:
            under.os, under.state, under.setup = image.os, image.state, False
            self._do("", self.vms.write_image, image.backing, under)
        return "Image committed."


QUERIES = ("dominfo", "domstate", "domid", "domuuid", "domname", "dumpxml", "net-dumpxml", "net-info", "pool-info", "vol-info", "vol-path", "hostname", "nodeinfo", "version", "capabilities",
           "domhostname", "vcpucount", "snapshot-info", "snapshot-current", "domblkinfo", "list", "net-list", "console")


def _disk_name(number: int, machine: "Machine | None" = None) -> str:
    """Machines made for no system in particular have old-fashioned disks."""
    return f"{'hd' if machine and machine.extra.get('plain') else 'vd'}{chr(97 + number)}"


def _fields(text: str, first: str) -> "dict[str, str]":
    """path=/a,size=20 as a table. What has no name is ``first``."""
    out: "dict[str, str]" = {}
    for n, part in enumerate(p for p in text.split(",") if p):
        name, mark, value = part.partition("=")
        if mark:
            out[name] = value
        elif n == 0 and first:
            out[first] = part
        else:
            out[part] = "on"
    return out


def _parse(text: str, tag: str) -> "ElementTree.Element":
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        raise VirtualizationError("XML error: document types are not allowed")
    try:
        root = ElementTree.fromstring(text.strip())
    except ElementTree.ParseError as exc:
        line, column = exc.position
        raise VirtualizationError(f"(definition_of_{tag}):{line}: {str(exc).partition(':')[0]}\n{(text.strip().splitlines() or [''])[line - 1]}\n{'-' * column}^") from None
    if root.tag != tag:
        raise VirtualizationError(f"XML error: unexpected root element <{root.tag}>, expecting <{tag}>")
    return root


def _escaped(text: object) -> str:
    return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("'", "&apos;")


def domain_xml(m: Machine, install: bool = False) -> str:
    """One machine as libvirt describes it, with the parts that matter here."""
    most, kib = int(m.extra.get("most", m.memory * 1024)), m.memory * 1024
    out = [f"<domain type='kvm'{f' id={chr(39)}{m.number}{chr(39)}' if m.running else ''}>", f"  <name>{_escaped(m.name)}</name>", f"  <uuid>{m.uuid}</uuid>"]
    found = re.fullmatch(r"([a-z]+)([\d.]+)", m.system)
    if found and m.system != "generic":
        out += ["  <metadata>", '    <libosinfo:libosinfo xmlns:libosinfo="http://libosinfo.org/xmlns/libvirt/domain/1.0">',
                f'      <libosinfo:os id="http://{found[1]}.com/{found[1]}/{found[2]}"/>', "    </libosinfo:libosinfo>", "  </metadata>"]
    out += [f"  <memory unit='KiB'>{most}</memory>", f"  <currentMemory unit='KiB'>{kib}</currentMemory>", f"  <vcpu placement='static'>{m.cpus}</vcpu>",
            "  <os>", "    <type arch='x86_64' machine='pc-q35-noble'>hvm</type>", "    <boot dev='hd'/>", "  </os>", "  <features>", "    <acpi/>", "    <apic/>", "  </features>",
            "  <cpu mode='host-passthrough' check='none' migratable='on'/>", "  <clock offset='utc'>", "    <timer name='rtc' tickpolicy='catchup'/>",
            "    <timer name='pit' tickpolicy='delay'/>", "    <timer name='hpet' present='no'/>", "  </clock>", "  <on_poweroff>destroy</on_poweroff>",
            "  <on_reboot>restart</on_reboot>", "  <on_crash>destroy</on_crash>", "  <devices>", "    <emulator>/usr/bin/qemu-system-x86_64</emulator>"]
    for n, path in enumerate(m.disks):
        image = m.vms.image(path)
        out += ["    <disk type='file' device='disk'>", f"      <driver name='qemu' type='{image.format if image else image_format(path)}'/>", f"      <source file='{_escaped(path)}'/>",
                f"      <target dev='{_disk_name(n, m)}' bus='{'ide' if m.extra.get('plain') else 'virtio'}'/>", "    </disk>"]
    if m.cdrom or m.extra.get("drive"):
        out += ["    <disk type='file' device='cdrom'>", "      <driver name='qemu' type='raw'/>", *([f"      <source file='{_escaped(m.cdrom)}'/>"] if m.cdrom else []),
                "      <target dev='sda' bus='sata'/>", "      <readonly/>", "    </disk>"]
    for nic in m.nics:
        kind, _, name = nic.network.rpartition(":")
        kind = kind or "network"
        network = m.vms.networks.get(name)
        source = f"dev='{name}' mode='bridge'" if kind == "direct" else f"{kind}='{_escaped(name)}'" + (f" bridge='{network.bridge}'" if nic.tap and kind == "network" and network else "")
        out += [f"    <interface type='{kind}'>", f"      <mac address='{nic.mac}'/>", f"      <source {source}/>", *([f"      <target dev='{nic.tap.name}'/>"] if nic.tap else []),
                f"      <model type='{nic.model}'/>", "    </interface>"]
    out += ["    <serial type='pty'>", "      <target type='isa-serial' port='0'>", "        <model name='isa-serial'/>", "      </target>", "    </serial>", "    <console type='pty'>",
            "      <target type='serial' port='0'/>", "    </console>", "    <memballoon model='virtio'/>", "  </devices>", "</domain>"]
    return "\n".join(out) + "\n"


def network_xml(n: VirtualNetwork) -> str:
    out = ["<network>", f"  <name>{_escaped(n.name)}</name>", f"  <uuid>{n.uuid}</uuid>"]
    if n.kind == "nat":
        out += ["  <forward mode='nat'>", "    <nat>", "      <port start='1024' end='65535'/>", "    </nat>", "  </forward>"]
    elif n.kind == "route":
        out.append("  <forward mode='route'/>")
    elif n.kind == "bridge":
        out.append("  <forward mode='bridge'/>")
    elif n.kind == "external":
        out += [f"  <forward dev='{n.card}' mode='bridge'>", f"    <interface dev='{n.card}'/>", "  </forward>"]
    if n.bridge:
        out.append(f"  <bridge name='{n.bridge}'/>" if n.kind == "bridge" else f"  <bridge name='{n.bridge}' stp='on' delay='0'/>")
    if n.kind in ("nat", "isolated", "route"):
        out.append(f"  <mac address='{n.mac}'/>")
    if n.domain:
        out.append(f"  <domain name='{_escaped(n.domain)}'/>")
    if n.address:
        inner = to_host_interface(n.address)
        out.append(f"  <ip address='{inner.ip}' netmask='{inner.netmask}'>")
        if n.first:
            out += ["    <dhcp>", f"      <range start='{n.first}' end='{n.last}'/>", *(f"      <host mac='{mac}' ip='{ip}'/>" for mac, ip in n.fixed.items()), "    </dhcp>"]
        out.append("  </ip>")
    return "\n".join([*out, "</network>"]) + "\n"


__all__ = ["VirshCommands", "domain_xml", "network_xml"]
