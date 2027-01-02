"""Virtual machines: computers that run inside another computer.

Each one is an ordinary PC of the network, plugged into a switch that only exists inside its host. What is on its disk
is kept in an image file on the disk of the host, so that copying, shrinking or deleting that file does what it should.
``pc.vms`` looks after the machines of one computer. libvirt, Hyper-V and Multipass are different ways of talking to it.
"""
from __future__ import annotations

import json
import posixpath
import re
import uuid
import zlib
from dataclasses import dataclass, field
from hashlib import sha256
from ipaddress import IPv4Address
from typing import TYPE_CHECKING, Any, Iterator

from .addresses import Mac, to_host_interface
from .errors import ConfigurationError, SpectreError, VirtualizationError
from .files import claim, claimed
from .interfaces import Port
from .virtual import SwitchPort, Tap, VirtualSwitch, nat_switch

if TYPE_CHECKING:
    from .devices import PC

MB, GB = 1024 ** 2, 1024 ** 3
MARKS = {"qcow2": b"QFI\xfb\0\0\0\3", "raw": b"\0SPDISK\0", "vhdx": b"vhdxfile", "iso": b"\1CD001\1\0"}
EMPTY = {"qcow2": 196608, "raw": 0, "vhdx": 4 * MB, "iso": 0}  # bytes of an image with nothing in it
IMAGES = "/var/lib/libvirt/images"
INSTALL = {"linux": 300.0, "windows": 900.0, "macos": 1200.0}  # seconds from the first start to an installed system
FULL = {"linux": 2_300_000_000, "windows": 11_800_000_000, "macos": 15_000_000_000}  # bytes in a file with a new system
CLOUD = 611_000_000  # bytes of a cloud image that nobody used yet
ENDINGS = {".qcow2": "qcow2", ".img": "raw", ".raw": "raw", ".vhdx": "vhdx", ".iso": "iso"}


@dataclass
class Snapshot:
    """How a machine or a disk was at one moment."""

    name: str
    made: float  # seconds since 1970
    state: "dict[str, Any] | None" = None  # the computer, when there was a system on the disk
    os: str = ""
    running: bool = False
    text: str = ""
    parent: str = ""


@dataclass
class DiskImage:
    """What is in an image file. ``size`` is what the machine sees, and ``os`` is empty for a disk with nothing on it."""

    format: str = "qcow2"
    size: int = 20 * GB
    os: str = ""
    state: "dict[str, Any] | None" = None  # the computer as it was when it was last switched off
    snapshots: "list[Snapshot]" = field(default_factory=list)
    backing: str = ""  # the image that it only holds the changes to
    backing_format: str = ""
    called: str = ""  # the same image, in the words that were typed
    label: str = ""
    setup: bool = False  # a cloud image, which asks for its first settings when it starts
    fixed: bool = False  # all of its size is taken at once

    @property
    def length(self) -> int:
        """How long the file is."""
        if self.format == "raw" or self.fixed:
            return self.size
        return self.used if self.format != "qcow2" else self.used + 65536 * (1 + 2 * len(self.snapshots)) * bool(self.snapshots)

    @property
    def used(self) -> int:
        """Bytes that it really takes."""
        if self.fixed:
            return self.size
        full = FULL.get(self.os, 0) if not self.backing or self.format == "iso" else 0
        if self.setup and not self.state:
            full = CLOUD
        more = len(json.dumps(self.state)) * 40 if self.state else 0
        empty = EMPTY[self.format] + (-(-self.size // (512 * MB)) * 8 if self.format == "qcow2" else 0)
        return min(empty + full + more, max(self.size, empty) if self.format != "iso" else 1 << 50)

    def pack(self) -> bytes:
        about = {k: v for k, v in vars(self).items() if k not in ("format", "snapshots") and v not in ("", None, False)}
        if self.snapshots:
            about["snapshots"] = [vars(s) for s in self.snapshots]
        return claim(MARKS[self.format] + zlib.compress(json.dumps(about).encode(), 9), self.length, self.used)

    @classmethod
    def read(cls, data: bytes) -> "DiskImage | None":
        """Understand a file, or None when it is something else."""
        for name, mark in MARKS.items():
            if data.startswith(mark):
                try:
                    about = json.loads(zlib.decompressobj().decompress(data[len(mark):]))
                except (zlib.error, ValueError):
                    return None
                about["snapshots"] = [Snapshot(**s) for s in about.get("snapshots", [])]
                return cls(name, **about)
        return None


def image_format(path: str) -> str:
    return ENDINGS.get(posixpath.splitext(path)[1].lower(), "raw")


@dataclass
class Nic:
    """A network card of a machine. ``network`` is the name of a virtual network, or "bridge:br0" or "direct:eth0"."""

    network: str
    mac: Mac
    model: str = "virtio"
    tap: "Tap | None" = None


@dataclass
class VirtualNetwork:
    """One network for machines. ``kind`` is nat, isolated, bridge (an existing bridge), or external (the card itself)."""

    name: str
    kind: str = "nat"
    bridge: str = ""
    address: str = ""  # of the computer itself, with the size of the network
    first: str = ""
    last: str = ""
    domain: str = ""
    mac: str = ""
    fixed: "dict[str, str]" = field(default_factory=dict)  # card to address
    autostart: bool = True
    uuid: str = ""
    card: str = ""  # of an external one
    shared: bool = True  # the computer uses the card too
    title: str = ""  # how people see the computer's own port
    owner: str = "libvirt"
    switch: "VirtualSwitch | None" = None

    @property
    def active(self) -> bool:
        return self.switch is not None


@dataclass
class Machine:
    """One virtual machine. ``computer`` is the PC that it is, once there is a system on its disk."""

    owner: str  # "libvirt", "hyperv" or "multipass"
    name: str
    vms: "Hypervisor"
    memory: int = 2048  # MB
    cpus: int = 2
    disks: "list[str]" = field(default_factory=list)  # paths of image files; it starts from the first
    cdrom: str = ""
    nics: "list[Nic]" = field(default_factory=list)
    uuid: str = ""
    system: str = ""  # what somebody said runs on it ("ubuntu24.04")
    autostart: bool = False
    persistent: bool = True
    first: "dict[str, Any]" = field(default_factory=dict)  # settings for its first start, see first_start.py
    made: float = 0.0
    snapshots: "list[Snapshot]" = field(default_factory=list)
    current: str = ""  # the snapshot that it is based on
    extra: "dict[str, Any]" = field(default_factory=dict)  # what only one of the programs knows about
    number: int = 0  # while it runs
    paused: bool = False
    saved: bool = False  # switched off, but its memory is on the disk
    started: float = 0.0
    installing: bool = False
    why: str = ""  # how it got into its state
    computer: "PC | None" = None
    _stamp: str = ""  # the image as it was when the computer was last written to it or read from it
    _timers: "list[Any]" = field(default_factory=list)

    # --- what it is -------------------------------------------------------------------------------------
    @property
    def host(self) -> "PC":
        return self.vms.device

    @property
    def running(self) -> bool:
        return self.number > 0

    @property
    def state(self) -> str:
        return ("paused" if self.paused else "running") if self.running else "shut off"

    @property
    def addresses(self) -> "list[tuple[Nic, str]]":
        """The IPv4 address of each card, as the DHCP server of a virtual network knows it."""
        out = []
        for nic in self.nics:
            switch = self.vms.switch_for(nic.network)
            leases = switch.services.dhcp.active() if switch and switch.services else []
            out += [(nic, f"{b.ip}/{switch.own.address.network.prefixlen}") for b in leases if b.mac == nic.mac]  # type: ignore[union-attr]
        return out

    @property
    def ip(self) -> str:
        """Its first address, also where its network is somebody else's."""
        if not self.running or not self.computer or not self.computer.powered:
            return ""
        return next((str(i.ip) for i in self.computer.interfaces.values() if i.ip and i.lasting), "")

    def image(self, number: int = 0) -> "DiskImage | None":
        return self.vms.image(self.disks[number]) if len(self.disks) > number else None

    # --- on and off ----------------------------------------------------------------------------------------
    def start(self, *, quick: bool = False) -> None:
        """Switch it on. The system on its disk is up some seconds later. ``quick`` skips those."""
        vms, host = self.vms, self.host
        if self.running:
            raise VirtualizationError("Domain is already active")
        if not host.powered:
            raise VirtualizationError(f"{host.name} is switched off")
        for path in self.disks + [self.cdrom] * bool(self.cdrom):
            if vms.image(path) is None:
                raise VirtualizationError(f"Cannot access storage file '{path}': No such file or directory", path=path)
            for other in vms:
                if other is not self and other.running and path in other.disks:
                    raise VirtualizationError(f"internal error: process exited while connecting to monitor: Failed to get \"write\" lock\n"
                                              f"Is another process using the image [{path}]?", path=path)
        for nic in self.nics:
            if nic.network and not vms.switch_for(nic.network):
                self._no_network(nic)
        used = sum(m.memory for m in vms if m.running)
        if used + self.memory > host.system.hardware.memory * 1024:
            raise VirtualizationError("internal error: process exited while connecting to monitor: cannot set up guest memory 'pc.ram': "
                                      "Cannot allocate memory", memory=True)
        vms.starts += 1
        self.number, self.paused, self.started, self.why = vms.starts, False, host.clock.now, "booted"
        quick, self.saved = quick or self.saved, False
        image = self.image()
        host.emit("vm.started", machine=self.name)
        if image and self._system_of(image):
            self._boot(image, quick)
        elif self.cdrom and (disc := vms.image(self.cdrom)) and disc.os and image:
            self.installing, self.extra["console"] = True, f"Booting from DVD/CD...\nInstalling {disc.label or disc.os}"
            self._later(INSTALL[disc.os], self._installed, disc.os, disc.label)
        else:
            self.extra["console"] = "Booting from Hard Disk...\nBoot failed: not a bootable disk\n\nNo bootable device."

    def _no_network(self, nic: Nic) -> None:
        kind, _, name = nic.network.rpartition(":")
        if kind:
            raise VirtualizationError(f"Cannot get interface MTU on '{name}': No such device")
        if name in self.vms.networks:
            raise VirtualizationError(f"Requested operation is not valid: network '{name}' is not active")
        raise VirtualizationError(f"Network not found: no network with matching name '{name}'")

    def _later(self, seconds: float, action: Any, *args: Any) -> None:
        self._timers.append(self.host.clock.after(seconds, action, *args))

    def _stop_timers(self) -> None:
        for timer in self._timers:
            timer.cancel()
        self._timers.clear()

    def _system_of(self, image: DiskImage) -> "DiskImage | None":
        """The image that the system is in: this one, or one that it is based on."""
        for _ in range(16):
            if image.os:
                return image
            found = self.vms.image(image.backing) if image.backing else None
            if not found:
                return None
            image = found
        return None

    def _installed(self, os: str, label: str) -> None:
        """The installer is done, and starts the machine again."""
        image = self.image()
        if image:
            image.os, image.label, image.state = os, label, None
            self.vms.write_image(self.disks[0], image)
            self.installing, self.cdrom = False, ""
            self._boot(image, False)

    def _boot(self, image: DiskImage, quick: bool) -> None:
        source = self._system_of(image)
        net = self.host.network
        stamp = self.vms.stamp(self.disks[0])
        if self.computer is None or stamp != self._stamp or self.computer.name not in net:
            self._make_computer(source, source is not image or source.setup and not source.state)  # type: ignore[arg-type]
            self._stamp = stamp
        computer = self.computer
        self.fit()
        self.extra.pop("console", None)
        for number, nic in enumerate(self.nics):
            self._plug(number, nic)
        if quick:
            computer.power_on()
            self._first_start()
        else:
            from .computer import STARTUP
            computer.switched_on = True
            self._later(STARTUP[computer.os], self._up)

    def _up(self) -> None:
        if self.running and self.computer and self.computer.switched_on:
            self.computer.power_on()
            self._first_start()

    def _first_start(self) -> None:
        """What a cloud image does when nobody used it before."""
        if self.first and self.computer:
            from .first_start import first_start
            first, self.first = self.first, {}
            first_start(self.computer, first)

    def fit(self) -> None:
        """Give the computer the memory, the processors and the disk that the machine has."""
        computer, image = self.computer, self.image()
        if computer:
            hardware = computer.system.hardware
            hardware.memory = self.memory // 1024 if self.memory % 1024 == 0 else self.memory / 1024  # type: ignore[assignment]
            hardware.cores = self.cpus
            hardware.maker, hardware.model = {"libvirt": ("QEMU", "Standard PC (Q35 + ICH9, 2009)"), "multipass": ("QEMU", "Standard PC"),
                                              "hyperv": ("Microsoft Corporation", "Virtual Machine")}[self.owner]
            if image:
                hardware.disk = max(1, image.size // GB)
                computer.files.own.size = image.size
                if computer.os == "linux":
                    computer.files.own.system = 1_700_000_000  # without a desktop

    def _make_computer(self, source: DiskImage, fresh: bool) -> None:
        from .devices import PC
        from .lab import _device_from_dict
        net = self.host.network
        name = self.computer.name if self.computer else self.vms.free_name(self.name)
        if self.computer and self.computer.name in net:
            self.computer.guest = None
            net.remove(self.computer)
        ports = [f"eth{n}" for n in range(len(self.nics))]
        if source.state:
            state = {**source.state, "ports": ports}
            known = state["interfaces"]
            state["interfaces"] = {p: known.get(p) or {"address": "dhcp", "up": True} for p in ports}
            state["interfaces"] = {p: {k: v for k, v in s.items() if k not in ("mac", "login")} for p, s in state["interfaces"].items()}
            computer = _device_from_dict({**state, "name": name, "kind": "pc", "powered": False})
            if source.os == "linux" and fresh:
                computer.logins.key = None
        else:
            computer = PC(name, os=source.os, ports=len(ports))
            computer.hostname = self.host_name
            for port in ports:
                computer.set_ip(port, "dhcp")
        for port, nic in zip(computer.ports, self.nics):
            port.given_mac = nic.mac
        computer.switched_on = computer.powered = False
        computer.guest = self
        self.computer = net.add(computer)  # type: ignore[assignment]

    @property
    def host_name(self) -> str:
        return re.sub(r"[^A-Za-z0-9-]", "-", self.name).strip("-")[:63] or "localhost"

    def _plug(self, number: int, nic: Nic) -> None:
        if nic.tap or not self.computer:
            return
        ports = self.computer.ports
        if number >= len(ports):
            self.computer.add_port(f"eth{number}").given_mac = nic.mac
            self.computer.set_ip(f"eth{number}", "dhcp")
            ports = self.computer.ports
        switch = self.vms.switch_for(nic.network)
        if switch and ports[number].link is None:
            nic.tap = switch.plug(ports[number], self.vms.tap_name(), Mac(0xFE0000000000 | nic.mac.value & 0xFFFFFFFFFF))

    def _unplug(self) -> None:
        for nic in self.nics:
            if nic.tap:
                switch = self.vms.switch_of(nic.tap)
                if switch:
                    switch.unplug(nic.tap)
                nic.tap = None

    def detach(self) -> None:
        """The computer leaves the network, so the machine loses it. What was on its disk stays in the image."""
        self._stop_timers()
        self._unplug()
        if self.computer:
            self.computer.guest = None
        self.computer, self._stamp = None, ""
        self.number, self.paused = 0, False

    def went_off(self) -> None:
        """The system inside was shut down, or is starting again."""
        if self.running and self.computer and not self.computer.switched_on and self.host.network:
            self._later(0, self._check_off)

    def _check_off(self) -> None:
        if self.running and self.computer and not self.computer.switched_on:
            self._off("shutdown")

    def _off(self, why: str) -> None:
        self._stop_timers()
        self.number, self.paused, self.installing, self.why = 0, False, False, why
        self.extra.pop("console", None)
        if self.computer:
            if self.computer.powered:
                self.computer.power_off()
            self.computer.switched_on = False
            self.write()
        self._unplug()
        self.host.emit("vm.stopped", machine=self.name, reason=why)
        if not self.persistent:
            self.vms.forget(self)

    def write(self) -> None:
        """Put what is on the disk of the computer into the image file."""
        image = self.image()
        if image and self.computer:
            image.os, image.state, image.setup = self.computer.os, frozen(self.computer), False
            self.vms.write_image(self.disks[0], image)
            self._stamp = self.vms.stamp(self.disks[0])

    def shutdown(self) -> None:
        """Ask the system inside to shut down, which takes it a moment. Without a system nobody listens."""
        self._must_run()
        if self.computer and self.computer.powered and not self.paused:
            self._later(3.0, self._shut)

    def _shut(self) -> None:
        if self.running and self.computer:
            self._off("shutdown")

    def destroy(self) -> None:
        """Pull the plug."""
        self._must_run()
        self._off("destroyed")

    def reboot(self, hard: bool = False) -> None:
        self._must_run()
        if self.computer and self.computer.powered and not self.paused:
            self._later(0.0 if hard else 3.0, self._again)

    def _again(self) -> None:
        if self.running and self.computer and self.computer.powered:
            self.computer.restart()

    def suspend(self) -> None:
        if not self.running or self.paused:
            raise VirtualizationError(f"internal error: domain '{self.name}' not running" if not self.running else
                                      "Requested operation is not valid: domain is already paused")
        self.paused, self.why = True, "user"
        for nic in self.nics:
            if nic.tap:
                nic.tap.silent = True

    def resume(self) -> None:
        self._must_run()
        if not self.paused:
            raise VirtualizationError("Requested operation is not valid: domain is already running")
        self.paused, self.why = False, "unpaused"
        for nic in self.nics:
            if nic.tap:
                nic.tap.silent = False

    def save(self) -> None:
        """Write its memory to the disk and switch it off. The next start goes on from there."""
        self._must_run()
        self._off("saved")
        self.saved = True

    def _must_run(self) -> None:
        if not self.running:
            raise VirtualizationError("Requested operation is not valid: domain is not running")

    # --- snapshots ---------------------------------------------------------------------------------------------
    def snapshot(self, name: str, text: str = "") -> Snapshot:
        if any(s.name == name for s in self.snapshots):
            raise VirtualizationError(f"operation failed: domain snapshot '{name}' already exists")
        if not self.disks:
            raise VirtualizationError("unsupported configuration: nothing selected for snapshot")
        image = self.image()
        if self.owner == "libvirt" and image and image.format != "qcow2":
            raise VirtualizationError(f"unsupported configuration: internal snapshot for disk vda unsupported for storage type {image.format}")
        source = self._system_of(image) if image else None
        made = Snapshot(name, self.host.wall.time, frozen(self.computer) if self.computer else source.state if source else None,
                        self.computer.os if self.computer else source.os if source else "", self.running, text, self.current)
        self.snapshots.append(made)
        self.current = name
        return made

    def find_snapshot(self, name: str) -> Snapshot:
        found = next((s for s in self.snapshots if s.name == name), None)
        if not found:
            raise VirtualizationError(f"Domain snapshot not found: no domain snapshot with matching name '{name}'")
        return found

    def revert(self, name: str, running: "bool | None" = None) -> None:
        """Go back to a snapshot. What happened since then is gone."""
        snap = self.find_snapshot(name)
        if self.running:
            persistent, self.persistent = self.persistent, True
            self._off("from snapshot")
            self.persistent = persistent
        image = self.image()
        if image:
            image.os, image.state = snap.os, snap.state
            self.vms.write_image(self.disks[0], image)
            self._stamp = ""
        self.current = name
        if snap.running if running is None else running:
            self.start(quick=True)

    def drop_snapshot(self, name: str, children: bool = False) -> None:
        snap = self.find_snapshot(name)
        for s in [s for s in self.snapshots if s.parent == name]:
            if children:
                self.drop_snapshot(s.name, True)
            else:
                s.parent = snap.parent
        self.snapshots.remove(snap)
        if self.current == name:
            self.current = snap.parent

    def undefine(self, *, snapshots: bool = False) -> None:
        if self.snapshots and not snapshots and not self.running:
            raise VirtualizationError(f"Requested operation is not valid: cannot delete inactive domain with {len(self.snapshots)} snapshots")
        if self.running:
            self.persistent = False
        else:
            self.vms.forget(self)

    def to_dict(self) -> "dict[str, Any]":
        out = {k: v for k, v in vars(self).items() if not k.startswith("_") and k not in ("vms", "nics", "computer", "snapshots")}
        out["nics"] = [[n.network, str(n.mac), n.model] for n in self.nics]
        out["snapshots"] = [vars(s) for s in self.snapshots]
        out["computer"] = self.computer.name if self.computer else ""
        out["same"] = bool(self._stamp) and self._stamp == self.vms.stamp(self.disks[0]) if self.disks else False
        return out


def frozen(computer: "PC") -> "dict[str, Any]":
    """Everything about a computer that would be on its disk."""
    from .lab import _device_to_dict
    state = _device_to_dict(computer)
    for name in ("name", "mac", "powered"):
        state.pop(name, None)
    return json.loads(json.dumps(state))  # type: ignore[no-any-return]


class Hypervisor:
    """The virtual machines and the virtual networks of one computer."""

    def __init__(self, device: "PC") -> None:
        self.device = device
        self.machines: "dict[tuple[str, str], Machine]" = {}  # by the program that looks after them, and their name
        self.networks: "dict[str, VirtualNetwork]" = {}
        self.bridges: "dict[str, VirtualSwitch]" = {}  # with cards of the computer in them
        self.direct: "dict[str, VirtualSwitch]" = {}  # machines that share a card without a bridge
        self.pools: "dict[str, dict[str, Any]]" = {}
        self.counter = 0
        self.starts = 0  # of machines since the computer started, which gives each its number
        self._taps = -1
        self.feature = ""  # Hyper-V: "pending" until the next restart, and "on"
        self._waiting: "dict[str, Any] | None" = None

    def __iter__(self) -> "Iterator[Machine]":
        return iter(list(self.machines.values()))

    def __getitem__(self, name: str) -> Machine:
        found = next((m for m in self if m.name == name), None)
        if not found:
            raise VirtualizationError(f"{self.device.name} has no virtual machine {name!r}", name=name)
        return found

    def __contains__(self, name: str) -> bool:
        return any(m.name == name for m in self)

    def of(self, owner: str) -> "list[Machine]":
        return [m for m in self if m.owner == owner]

    @property
    def used(self) -> bool:
        """Whether there is anything to save."""
        return bool(self.machines or self.networks or self.bridges or self.pools or self.feature)

    # --- making them ---------------------------------------------------------------------------------------------
    def create(self, name: str, os: str = "linux", *, memory: int = 2048, cpus: int = 2, size: int = 20, network: str = "default",
               start: bool = True, owner: str = "libvirt", first: "dict[str, Any] | None" = None) -> Machine:
        """A new machine with a system on it already, as if somebody had installed it. ``memory`` is in MB, ``size`` in GB."""
        if os not in FULL:
            raise ConfigurationError(f"os must be 'linux', 'windows' or 'macos', not {os!r}")
        if network == "default" and "default" not in self.networks:
            self.default_network()
        machine = self.define(Machine(owner, name, self, memory, cpus, system=os, first=dict(first or {})))
        path = f"{IMAGES if self.device.os == 'linux' else '/Users/Shared/images' if self.device.os == 'macos' else '/C:/ProgramData/images'}/{name}.qcow2"
        self.write_image(path, DiskImage(size=size * GB, os=os))
        machine.disks = [path]
        machine.nics = [Nic(network, self.new_mac(name))]
        if start:
            machine.start(quick=True)
        return machine

    def define(self, machine: Machine) -> Machine:
        if (machine.owner, machine.name) in self.machines:
            raise VirtualizationError(f"operation failed: domain '{machine.name}' already exists with uuid {self.machines[machine.owner, machine.name].uuid}")
        machine.uuid = machine.uuid or self.new_uuid(machine.name)
        machine.made = self.device.wall.time if self.device.network else 0.0
        self.machines[machine.owner, machine.name] = machine
        return machine

    def forget(self, machine: Machine) -> None:
        self.machines.pop((machine.owner, machine.name), None)
        net = self.device.network
        if machine.computer and net and machine.computer.name in net:
            machine.computer.guest = None
            net.remove(machine.computer)
        machine.computer = None

    def rename(self, machine: Machine, name: str) -> None:
        if (machine.owner, name) in self.machines:
            raise VirtualizationError(f"operation failed: domain '{name}' already exists with uuid {self.machines[machine.owner, name].uuid}")
        self.machines = {(m.owner, name if m is machine else m.name): m for m in self.machines.values()}
        machine.name = name

    def _noise(self, *about: object) -> bytes:
        self.counter += 1
        net = self.device.network
        return sha256(repr((net.seed if net else 0, self.device.name, self.counter, *about)).encode()).digest()

    def new_uuid(self, *about: object) -> str:
        return str(uuid.UUID(bytes=self._noise("uuid", *about)[:16], version=4))

    def new_mac(self, *about: object, maker: int = 0x525400) -> Mac:
        return Mac(maker << 24 | int.from_bytes(self._noise("mac", *about)[:3], "big"))

    def free_name(self, wanted: str) -> str:
        """A name for the computer in the whole network. Two hosts may both have a machine called web."""
        net, name = self.device.network, re.sub(r"[^A-Za-z0-9_-]", "-", wanted)[:50]
        name = name if re.match("[A-Za-z]", name) else f"vm-{name}"
        for option in (name, f"{self.device.name}-{name}"[:60], *(f"{name}-{n}" for n in range(2, 1000))):
            if option not in net:
                return option
        raise ConfigurationError(f"There is no name left like {wanted}")

    def tap_name(self) -> str:
        taken = self.device.interfaces
        self._taps += 1
        word = "vmenet" if self.device.os == "macos" else "vnet"
        while f"{word}{self._taps}" in taken:
            self._taps += 1
        return f"{word}{self._taps}"

    # --- image files -----------------------------------------------------------------------------------------------
    def image(self, path: str) -> "DiskImage | None":
        files = self.device.files
        try:
            own, inside = files.find(path)
            return DiskImage.read(own.data[inside]) if own is files.own and inside in files.own.data else None
        except SpectreError:
            return None

    def stamp(self, path: str) -> str:
        files = self.device.files
        return sha256(files.own.data.get(files.real(path), b"")).hexdigest()

    def write_image(self, path: str, image: DiskImage) -> None:
        files = self.device.files
        real = files.real(path)
        files.own.folders_to(posixpath.dirname(real))
        raw = image.pack()
        before = claimed(files.own.data[real])[1] if real in files.own.data else 0
        if files.own.used - before + claimed(raw)[1] > files.own.size:
            raise VirtualizationError(f"cannot write '{path}': No space left on device")
        files.own.put(real, raw)

    # --- networks --------------------------------------------------------------------------------------------------------
    def default_network(self, name: str = "default") -> VirtualNetwork:
        """The network that every new libvirt has: NAT behind virbr0."""
        network = self.networks.get(name)
        if not network:
            network = VirtualNetwork(name, "nat", "virbr0", "192.168.122.1/24", "192.168.122.2", "192.168.122.254")
            if any(a.network.overlaps(to_host_interface(network.address).network) for i in self.device.interfaces.values() for a in i.addresses):
                network.address, network.first, network.last = "192.168.124.1/24", "192.168.124.2", "192.168.124.254"  # when it runs in a machine itself
            self.add_network(network)
        if not network.active and self.device.powered:
            self.start_network(name)
        return network

    def add_network(self, network: VirtualNetwork) -> VirtualNetwork:
        if network.name in self.networks:
            raise VirtualizationError(f"operation failed: network '{network.name}' already exists with uuid {self.networks[network.name].uuid}")
        if not network.bridge and network.kind in ("nat", "isolated"):
            taken = {n.bridge for n in self.networks.values()}
            network.bridge = next(f"virbr{n}" for n in range(1000) if f"virbr{n}" not in taken)
        network.uuid = network.uuid or self.new_uuid(network.name)
        network.mac = network.mac or str(self.new_mac(network.name, maker=0x00155D if network.owner == "hyperv" else 0x525400))
        self.networks[network.name] = network
        return network

    def network(self, name: str) -> VirtualNetwork:
        if name not in self.networks:
            raise VirtualizationError(f"Network not found: no network with matching name '{name}'")
        return self.networks[name]

    def start_network(self, name: str) -> None:
        network = self.network(name)
        if network.active:
            raise VirtualizationError("Requested operation is not valid: network is already active")
        if self.device.network is None:
            return  # the computer is not part of anything yet, and this is done once it is
        try:
            if network.kind in ("nat", "isolated"):
                switch = nat_switch(self.device, network.bridge, network.address or None, IPv4Address(network.first) if network.first else None,
                                    IPv4Address(network.last) if network.last else None, mac=Mac(network.mac),
                                    sharing=network.kind == "nat", domain=network.domain)
                for mac, ip in network.fixed.items():
                    switch.services.reserve(Mac(mac), IPv4Address(ip))  # type: ignore[union-attr]
            elif network.kind == "private":
                switch = VirtualSwitch(self.device, network.bridge)
            elif network.kind == "external":
                switch = self.direct_switch(network.card)
            else:
                switch = self.bridges[network.bridge]
        except ConfigurationError as exc:
            raise VirtualizationError(f"internal error: {exc.message}") from None
        except KeyError:
            raise VirtualizationError(f"Cannot get interface MTU on '{network.bridge}': No such device") from None
        network.switch = switch
        if switch.own and network.title:
            switch.own.title = network.title  # type: ignore[attr-defined]

    def let_out(self, network: VirtualNetwork) -> None:
        """The kind of a running network changed between nat and isolated."""
        from .wireguard import share, unshare
        if network.switch and network.switch.own:
            network.switch.own.sharing = network.kind == "nat"
            (share if network.kind == "nat" else unshare)(self.device)
            if network.kind == "nat":
                self.device.stack.forwarding = True

    def enable(self) -> None:
        """Hyper-V is there from now on, with the network that Windows makes for it."""
        self.feature = "on"
        self.device.system.people.groups.setdefault("Hyper-V Administrators", 578)
        if "Default Switch" not in self.networks:
            self.add_network(VirtualNetwork("Default Switch", "nat", "vEthernet (Default Switch)", self._free("172.{}.16.1/20", range(28, 32)), domain="mshome.net", owner="hyperv"))
            network = self.networks["Default Switch"]
            inner = to_host_interface(network.address).network
            network.first, network.last = str(inner[16]), str(inner[-16])
        if self.device.network and self.device.powered and not self.networks["Default Switch"].active:
            self.start_network("Default Switch")

    def _free(self, pattern: str, numbers: Any) -> str:
        """An address whose network is not in use on this computer."""
        taken = [a.network for i in self.device.interfaces.values() for a in i.addresses]
        return next((a for a in (pattern.format(n) for n in numbers) if not any(to_host_interface(a).network.overlaps(t) for t in taken)), pattern.format(numbers[0]))

    def stop_network(self, name: str) -> None:
        from .wireguard import unshare
        network = self.network(name)
        if not network.active:
            raise VirtualizationError(f"Requested operation is not valid: network '{name}' is not active")
        switch, network.switch = network.switch, None
        for machine in self:
            for nic in machine.nics:
                if nic.network == name and nic.tap:
                    switch.unplug(nic.tap)  # type: ignore[union-attr]
                    nic.tap = None
        if network.kind in ("nat", "isolated", "private"):
            switch.close()  # type: ignore[union-attr]
            unshare(self.device)
            if not any(getattr(i, "sharing", False) for i in self.device.interfaces.values()):
                self.device.stack.forwarding = self.device.forwarding

    def remove_network(self, name: str) -> None:
        if self.network(name).active:
            self.stop_network(name)
        del self.networks[name]

    def _card(self, name: str) -> Port:
        iface = self.device.interfaces.get(name)
        if not isinstance(iface, Port) or not iface.physical:
            raise VirtualizationError(f"Cannot get interface MTU on '{name}': No such device")
        return iface

    def direct_switch(self, card: str) -> VirtualSwitch:
        """Machines that use a card of the computer together with it."""
        if card not in self.direct:
            self.direct[card] = VirtualSwitch(self.device, f"macvtap-{card}", self._card(card))
        return self.direct[card]

    def add_bridge(self, name: str, card: str = "") -> VirtualSwitch:
        """A bridge, as "ip link add br0 type bridge" makes one. The card in it has no address of its own any more."""
        if name in self.device.interfaces:
            raise ConfigurationError("RTNETLINK answers: File exists")
        switch = VirtualSwitch(self.device, name, self._card(card) if card else None)
        switch.takes_all = True
        mac = switch.uplink.mac if switch.uplink else self.new_mac(name)
        switch.own = self.device.interfaces[name] = SwitchPort(switch, name, mac)
        self.bridges[name] = switch
        switch.own.refresh()
        return switch

    def enslave(self, name: str, card: str) -> None:
        """Put a card of the computer into a bridge. An empty name takes it out of the one that it is in."""
        port = self._card(card)
        for bridge in self.bridges.values():
            if bridge.uplink is port and bridge.name != name:
                bridge.uplink = None
        if name:
            bridge = self.bridges[name]
            if bridge.uplink not in (None, port):
                raise VirtualizationError(f"only one card of the computer can be in {name} here, and {bridge.uplink.name} is")  # type: ignore[union-attr]
            if port.wireless:
                raise VirtualizationError("Error: Device does not allow enslaving to a bridge.")
            bridge.uplink = port
            if bridge.own:
                bridge.own.refresh()

    def master_of(self, iface: Any) -> str:
        """The bridge that a card or a cable is in."""
        switch = next((s for s in self.switches if iface is s.uplink or iface in s.taps), None)
        return switch.own.name if switch and switch.own else ""

    def drop_bridge(self, name: str) -> None:
        switch = self.bridges.pop(name)
        if name in self.device.dhcp_clients:
            self.device.set_ip(name, None)
        switch.close()

    def switch_for(self, network: str) -> "VirtualSwitch | None":
        """The switch that a card of a machine goes into."""
        kind, _, name = network.partition(":")
        if kind == "bridge" and name:
            return self.bridges.get(name) or next((n.switch for n in self.networks.values() if n.bridge == name), None)
        if kind == "direct" and name:
            try:
                return self.direct_switch(name)
            except SpectreError:
                return None
        found = self.networks.get(network)
        return found.switch if found else None

    @property
    def switches(self) -> "list[VirtualSwitch]":
        return [*self.bridges.values(), *self.direct.values(), *(n.switch for n in self.networks.values() if n.switch and n.kind in ("nat", "isolated", "private"))]

    def switch_of(self, port: Port) -> "VirtualSwitch | None":
        return next((s for s in self.switches if port is s.uplink or port in s.taps), None)

    def take(self, port: Port, frame: Any) -> bool:
        """A frame came in on a card of the computer, or from a machine. True when the computer itself does not get it."""
        if isinstance(port, Tap):
            switch = self.switch_of(port)
            return switch.heard(port, frame) if switch else True
        done = False
        for switch in (*self.bridges.values(), *self.direct.values()):
            if switch.uplink is port:
                done = switch.heard(port, frame) or done
        return done

    # --- with the computer ------------------------------------------------------------------------------------------------------
    def host_off(self) -> None:
        for machine in self:
            if machine.running:
                machine._off("crashed")
        for network in self.networks.values():
            if network.active:
                self.stop_network(network.name)
        self.starts = 0

    def host_on(self) -> None:
        if self.feature == "pending":
            self.enable()
        elif self.feature == "leaving":
            self.feature = ""
        for network in self.networks.values():
            if network.autostart and not network.active and (network.owner != "hyperv" or self.feature):
                try:
                    self.start_network(network.name)
                except SpectreError as exc:
                    self.device.system.note("libvirtd", exc.message, 3)
        for machine in self:
            if machine.autostart and not machine.running:
                try:
                    machine.start()
                except SpectreError as exc:
                    self.device.system.note("libvirtd", f"Failed to autostart VM '{machine.name}': {exc.message}", 3)

    def attached(self) -> None:
        """The computer became part of a network, so the virtual ones can start."""
        if self._waiting is None:
            for network in self.networks.values():
                if network.autostart and not network.active and self.device.powered:
                    self.start_network(network.name)

    # --- in lab files --------------------------------------------------------------------------------------------------------------
    def to_dict(self) -> "dict[str, Any]":
        for network in self.networks.values():
            if network.owner == "hyperv" and network.switch and network.switch.own and not network.switch.services:  # people give it an address later
                network.address = str(network.switch.own.address or "")
        return {"counter": self.counter, "feature": self.feature, "starts": self.starts, "pools": self.pools,
                "bridges": {name: [s.uplink.name if s.uplink else "", "dhcp" if name in self.device.dhcp_clients else str(s.own.address) if s.own and s.own.address else None,
                                   s.own.admin_up if s.own else True] for name, s in self.bridges.items()},
                "networks": [{**{k: v for k, v in vars(n).items() if k != "switch"}, "active": n.active} for n in self.networks.values()],
                "machines": [m.to_dict() for m in self]}

    def load(self, data: "dict[str, Any]") -> None:
        """Keep the settings until every device of the lab is there."""
        self._waiting = data
        for name, (card, address, up) in data.get("bridges", {}).items():
            switch = self.add_bridge(name, card)
            if address:
                self.device.set_ip(name, address)
            switch.own.admin_up = up  # type: ignore[union-attr]

    def go_on(self) -> None:
        """Everything is there. Plug the machines in that were running."""
        data, self._waiting = self._waiting, None
        if not data:
            return
        self.pools, self.feature = data["pools"], data["feature"]
        for entry in data["networks"]:
            active = entry.pop("active")
            network = self.networks[entry["name"]] = VirtualNetwork(**entry)
            if active and self.device.powered:
                self.start_network(network.name)
        net = self.device.network
        for entry in data["machines"]:
            nics, snapshots, name, same = entry.pop("nics"), entry.pop("snapshots"), entry.pop("computer"), entry.pop("same")
            machine = Machine(vms=self, **entry)
            machine.nics = [Nic(network, Mac(mac), model) for network, mac, model in nics]
            machine.snapshots = [Snapshot(**s) for s in snapshots]
            self.machines[machine.owner, machine.name] = machine
            if name and name in net:
                machine.computer = net[name]  # type: ignore[assignment]
                machine.computer.guest = machine  # type: ignore[union-attr]
                machine.fit()
                machine._stamp = self.stamp(machine.disks[0]) if same and machine.disks else ""
                for port, nic in zip(machine.computer.ports, machine.nics):  # type: ignore[union-attr]
                    port.given_mac = nic.mac
                if machine.running:
                    for number, nic in enumerate(machine.nics):
                        machine._plug(number, nic)
                        if nic.tap:
                            nic.tap.silent = machine.paused
                    if not machine.computer.powered and machine.computer.switched_on:  # type: ignore[union-attr]
                        machine._later(5.0, machine._up)
            if machine.installing:
                disc = self.image(machine.cdrom)
                if disc:
                    machine._later(INSTALL[disc.os], machine._installed, disc.os, disc.label)
        self.counter, self.starts = data["counter"], data["starts"]


__all__ = ["DiskImage", "Hypervisor", "Machine", "Nic", "Snapshot", "VirtualNetwork"]
