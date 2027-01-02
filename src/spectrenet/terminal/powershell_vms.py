"""The cmdlets of PowerShell for Hyper-V: virtual machines, their disks, networks and checkpoints."""
from __future__ import annotations

import fnmatch
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

from ..errors import SpectreError
from ..vms import GB, MB, DiskImage, Machine, Nic, VirtualNetwork
from .console import Seat

if TYPE_CHECKING:
    from .powershell import Item

DISKS = "/C:/ProgramData/Microsoft/Windows/Virtual Hard Disks"
ALREADY = "WARNING: The virtual machine is already in the specified state.\n"
SWITCH_ON = "Microsoft-Hyper-V"


class VmCommands:
    """"Hyper-V", the module that comes with the feature."""

    d: Any
    t: Any
    disk: Any
    _raised: Any
    _io: Any

    # --- the feature itself ------------------------------------------------------------------------------------------
    def _do_Enable_WindowsOptionalFeature(self, o: Any, rest: Any, values: Any) -> Any:
        return self._optional("Enable-WindowsOptionalFeature", o, True)

    def _do_Disable_WindowsOptionalFeature(self, o: Any, rest: Any, values: Any) -> Any:
        return self._optional("Disable-WindowsOptionalFeature", o, False)

    def _optional(self, cmdlet: str, o: Any, on: bool) -> Any:
        from .powershell import Item, PsError, show
        if not self.t.account.almighty:
            raise PsError(f"{cmdlet} : The requested operation requires elevation.")
        if "online" not in o:
            raise PsError(f"{cmdlet} : Parameter set cannot be resolved using the specified named parameters.")
        name = show(o.get("featurename", ""))
        if name.lower() not in (SWITCH_ON.lower(), "microsoft-hyper-v-all"):
            raise PsError(f'{cmdlet} : Feature name {name} is unknown.')
        vms = self.d.vms
        needed = vms.feature != ("on" if on else "")
        if needed:
            vms.feature = "pending" if on else "leaving"
            if "norestart" not in o:
                self.t._ask("Do you want to restart the computer to complete this operation now?\n[Y] Yes  [N] No  [?] Help (default is \"Y\"): ",
                            lambda word: "" if word.strip().lower() in ("n", "no") else self.t.power(True))
                return None
        return Item("List", {"Path": "", "Online": True, "RestartNeeded": needed})

    def _do_Get_WindowsOptionalFeature(self, o: Any, rest: Any, values: Any) -> Any:
        from .powershell import Item
        return Item("List", {"FeatureName": SWITCH_ON, "DisplayName": "Hyper-V", "State": {"on": "Enabled", "pending": "EnablePending", "leaving": "DisablePending"}.get(
            self.d.vms.feature, "Disabled")})

    def _hyperv(self, name: str) -> Any:
        from .powershell import PsError
        if self.d.vms.feature not in ("on", "leaving"):
            raise PsError(f"{name} : The term '{name}' is not recognized as the name of a cmdlet, function, script file, or operable program. "
                          + ("Hyper-V is there after a restart." if self.d.vms.feature else "Hyper-V is not switched on here "
                             "(Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V -All)."))
        who = self.t.account
        if not who.almighty and "Hyper-V Administrators" not in who.groups:
            raise PsError(f"{name} : You do not have the required permission to complete this task. Contact the administrator of the authorization policy for the "
                          f"computer '{self.d.hostname.upper()}'.\n    + CategoryInfo          : PermissionDenied: (:) [{name}], VirtualizationException")
        if not self.d.system.service("vmms").running:
            raise PsError(f"{name} : Hyper-V encountered an error trying to access an object on computer '{self.d.hostname.upper()}' because the object was not found. "
                          "Is the service vmms running?")
        return self.d.vms

    def _machines(self, cmdlet: str, o: Any, rest: Any, values: Any, *keys: str) -> "list[Machine]":
        from .powershell import Item, PsError, flat, show
        vms = self._hyperv(cmdlet)
        given = next((o[k] for k in (*keys, "vmname", "name", "vm") if k in o and o[k] is not True), None)
        names = flat(given) if given is not None else flat(rest[:1]) or flat(values)
        out = []
        for name in names:
            text = show(name.find("VMName") if isinstance(name, Item) and "VMName" in name else name.find("Name") if isinstance(name, Item) else name)
            found = [m for m in vms.of("hyperv") if fnmatch.fnmatchcase(m.name.lower(), text.lower())]
            if not found and not set(text) & set("*?"):
                raise PsError(f"{cmdlet} : Hyper-V was unable to find a virtual machine with name \"{text}\".\n"
                              f"    + CategoryInfo          : InvalidArgument: ({text}:String) [{cmdlet}], VirtualizationException")
            out += found
        return out

    def _try(self, cmdlet: str, action: Any, *args: Any, **options: Any) -> Any:
        from .powershell import PsError
        try:
            return action(*args, **options)
        except SpectreError as exc:
            why = exc.message.removeprefix("internal error: ")
            if "memory" in exc.details:
                why = "Not enough memory in the system to start the virtual machine."
            elif "path" in exc.details:
                path = self.t.shown(exc.details["path"])
                why = (f"Attachment '{path}' not found. Error: 'The system cannot find the file specified.'" if "No such" in why else
                       f"Attachment '{path}' failed to open because of error: 'The process cannot access the file because it is being used by another process.'")
            raise PsError(f"{cmdlet} : {why}\n    + CategoryInfo          : NotSpecified: (:) [{cmdlet}], VirtualizationException") from None

    def _warn(self, text: str) -> None:
        self._io.out.append(text)

    # --- machines -------------------------------------------------------------------------------------------------------
    def _state(self, m: Machine) -> str:
        return "Paused" if m.paused else "Running" if m.running else "Saved" if m.saved else "Off"

    def _vm(self, m: Machine) -> "Item":
        from .powershell import Item
        up = self.d.clock.now - m.started if m.running else 0.0
        days, left = divmod(up, 86400)
        uptime = (f"{int(days)}." if days else "") + f"{int(left // 3600):02}:{int(left // 60 % 60):02}:{int(left % 60):02}" + (f".{int(left % 1 * 1e7):07}" if left % 1 else "")
        return Item("VM", {"Name": m.name, "State": self._state(m), "CPUUsage": 0, "MemoryAssigned": m.memory * MB if m.running else 0, "Uptime": uptime,
                           "Status": "Operating normally", "Version": "12.0", "VMName": m.name, "VMId": m.uuid, "Generation": int(m.extra.get("generation", 1)),
                           "ProcessorCount": m.cpus, "MemoryStartup": m.memory * MB, "Path": "C:\\ProgramData\\Microsoft\\Windows\\Hyper-V", "Notes": m.extra.get("notes", ""),
                           "AutomaticStartAction": "Start" if m.autostart else "StartIfRunning", "ParentSnapshotName": m.current or None,
                           "HardDrives": [self.t.shown(p) for p in m.disks], "NetworkAdapters": [n.network or "not connected" for n in m.nics],
                           "_Memory": m.memory if m.running else 0}, m.name)

    def _do_Get_VM(self, o: Any, rest: Any, values: Any) -> Any:
        if not rest and not {"name", "vmname"} & set(o) and not values:
            return [self._vm(m) for m in sorted(self._hyperv("Get-VM").of("hyperv"), key=lambda m: m.name.lower())]
        return [self._vm(m) for m in self._machines("Get-VM", o, rest, values)]

    def _image_path(self, name: Any, top: str = DISKS) -> str:
        from .powershell import show
        text = show(name)
        return str(self.disk.path(text)) if "\\" in text or "/" in text else f"{top}/{text}"

    def _do_New_VM(self, o: Any, rest: Any, values: Any) -> Any:
        from .powershell import PsError, show
        vms = self._hyperv("New-VM")
        name = show(o.get("name", rest[0] if rest else "")) or "New Virtual Machine"
        network = show(o.get("switchname", ""))
        if network and not self._find_switch(network):
            raise PsError(f"New-VM : Hyper-V was unable to find a virtual switch with name \"{network}\".")
        if any(m.name.lower() == name.lower() for m in vms.of("hyperv")):
            raise PsError(f"New-VM : there is a virtual machine \"{name}\" already. Two of the same name are not simulated.")
        m = Machine("hyperv", name, vms, int(o.get("memorystartupbytes", 512 * MB)) // MB, 1, extra={"generation": int(o.get("generation", 1))})
        if "vhdpath" in o:
            path = self._image_path(o["vhdpath"])
            if vms.image(path) is None:
                raise PsError(f"New-VM : Cannot add device 'Hard Disk'. The virtual hard disk '{self.t.shown(path)}' does not exist or is damaged.")
            m.disks = [path]
        elif "newvhdpath" in o:
            path = self._image_path(o["newvhdpath"])
            self._make_disk("New-VM", path, int(o.get("newvhdsizebytes", 127 * GB)))
            m.disks = [path]
        m.nics = [Nic(self._find_switch(network).name if network else "", vms.new_mac(name, maker=0x00155D))]
        self._try("New-VM", vms.define, m)
        return self._vm(m)

    def _make_disk(self, cmdlet: str, path: str, size: int, **more: Any) -> DiskImage:
        from .powershell import PsError
        if not path.lower().endswith((".vhdx", ".vhd")):
            raise PsError(f"{cmdlet} : The file '{self.t.shown(path)}' needs the ending .vhdx.")
        if self.d.files.kept(path) is not None:
            raise PsError(f"{cmdlet} : Failed to create the virtual hard disk.\nThe system failed to create '{self.t.shown(path)}': The file exists. (0x80070050).")
        image = DiskImage("vhdx", size, **more)
        self._try(cmdlet, self.d.vms.write_image, path, image)
        return image

    def _do_Start_VM(self, o: Any, rest: Any, values: Any) -> Any:
        for m in self._machines("Start-VM", o, rest, values):
            if m.paused:
                m.resume()
            elif m.running:
                self._warn(ALREADY)
            else:
                self._try("Start-VM", m.start)

    def _do_Stop_VM(self, o: Any, rest: Any, values: Any) -> Any:
        from .powershell import PsError
        for m in self._machines("Stop-VM", o, rest, values):
            if not m.running:
                self._warn(ALREADY)
            elif "save" in o:
                m.save()
            elif "turnoff" in o:
                m.destroy()
            elif not m.computer or not m.computer.powered:
                raise PsError(f"Stop-VM : Failed to shut down. '{m.name}' cannot be shut down because nothing inside it listens yet. Use -TurnOff.")
            else:
                m.shutdown()
                self.d.clock.run(60, until=lambda m=m: not m.running)

    def _do_Save_VM(self, o: Any, rest: Any, values: Any) -> Any:
        for m in self._machines("Save-VM", o, rest, values):
            self._try("Save-VM", m.save)

    def _do_Suspend_VM(self, o: Any, rest: Any, values: Any) -> Any:
        for m in self._machines("Suspend-VM", o, rest, values):
            self._try("Suspend-VM", m.suspend)

    def _do_Resume_VM(self, o: Any, rest: Any, values: Any) -> Any:
        for m in self._machines("Resume-VM", o, rest, values):
            self._try("Resume-VM", m.resume)

    def _do_Restart_VM(self, o: Any, rest: Any, values: Any) -> Any:
        for m in self._machines("Restart-VM", o, rest, values):
            self._try("Restart-VM", m.reboot, True)

    def _do_Remove_VM(self, o: Any, rest: Any, values: Any) -> Any:
        from .powershell import PsError
        for m in self._machines("Remove-VM", o, rest, values):
            if m.running:
                raise PsError(f"Remove-VM : The operation cannot be performed while the virtual machine is in its current state.\nThe name of the virtual machine is \"{m.name}\" "
                              f"and its ID is \"{m.uuid}\".")
            m.undefine(snapshots=True)

    def _do_Rename_VM(self, o: Any, rest: Any, values: Any) -> Any:
        from .powershell import show
        for m in self._machines("Rename-VM", o, rest, values):
            self._try("Rename-VM", self.d.vms.rename, m, show(o.get("newname", rest[-1] if rest else "")))

    def _off(self, cmdlet: str, m: Machine) -> None:
        from .powershell import PsError
        if m.running:
            raise PsError(f"{cmdlet} : The operation cannot be performed while the virtual machine is running.")

    def _do_Set_VM(self, o: Any, rest: Any, values: Any) -> Any:
        from .powershell import show
        for m in self._machines("Set-VM", o, rest, values):
            if {"processorcount", "memorystartupbytes"} & set(o):
                self._off("Set-VM", m)
            m.cpus = int(o.get("processorcount", m.cpus))
            m.memory = int(o.get("memorystartupbytes", m.memory * MB)) // MB
            if "automaticstartaction" in o:
                m.autostart = show(o["automaticstartaction"]).lower() == "start"
            if "notes" in o:
                m.extra["notes"] = show(o["notes"])
            if "newvmname" in o:
                self._try("Set-VM", self.d.vms.rename, m, show(o["newvmname"]))

    def _do_Set_VMProcessor(self, o: Any, rest: Any, values: Any) -> Any:
        for m in self._machines("Set-VMProcessor", o, rest, values):
            if "count" in o:
                self._off("Set-VMProcessor", m)
                m.cpus = int(o["count"])

    def _do_Set_VMMemory(self, o: Any, rest: Any, values: Any) -> Any:
        for m in self._machines("Set-VMMemory", o, rest, values):
            if "startupbytes" in o:
                self._off("Set-VMMemory", m)
                m.memory = int(o["startupbytes"]) // MB

    def _do_Get_VMProcessor(self, o: Any, rest: Any, values: Any) -> Any:
        from .powershell import Item
        return [Item("Custom", {"VMName": m.name, "Count": m.cpus, "CompatibilityForMigrationEnabled": False}) for m in self._machines("Get-VMProcessor", o, rest, values)]

    def _do_Get_VMMemory(self, o: Any, rest: Any, values: Any) -> Any:
        from .powershell import Item
        return [Item("Custom", {"VMName": m.name, "DynamicMemoryEnabled": False, "Startup(M)": m.memory}) for m in self._machines("Get-VMMemory", o, rest, values)]

    def _do_Set_VMFirmware(self, o: Any, rest: Any, values: Any) -> Any:
        """What it starts from is decided by what is in it."""
        from .powershell import PsError
        for m in self._machines("Set-VMFirmware", o, rest, values):
            if m.extra.get("generation") != 2:
                raise PsError("Set-VMFirmware : The specified virtual machine must be a generation 2 virtual machine.")

    # --- disks --------------------------------------------------------------------------------------------------------------
    def _do_New_VHD(self, o: Any, rest: Any, values: Any) -> Any:
        from .powershell import PsError
        vms = self._hyperv("New-VHD")
        path = self._image_path(o.get("path", rest[0] if rest else ""))
        if "parentpath" in o:
            parent = self._image_path(o["parentpath"])
            under = vms.image(parent)
            if not under:
                raise PsError(f"New-VHD : Failed to create the virtual hard disk.\nThe system cannot find the file '{self.t.shown(parent)}'.")
            self._make_disk("New-VHD", path, int(o.get("sizebytes", under.size)), backing=parent, backing_format="vhdx")
        else:
            size = int(o.get("sizebytes", rest[1] if len(rest) > 1 else 0))
            if not size:
                raise PsError("New-VHD : Cannot process command because of one or more missing mandatory parameters: SizeBytes.")
            self._make_disk("New-VHD", path, size, fixed="fixed" in o)
        return self._vhd(path)

    def _vhd(self, path: str) -> "Item":
        from .powershell import Item, PsError
        image = self.d.vms.image(path)
        if not image or image.format == "iso":
            raise PsError(f"Get-VHD : Getting the mounted storage instance for the path '{self.t.shown(path)}' failed.\nThe system cannot find the file specified.")
        return Item("List", {"ComputerName": self.d.hostname.upper(), "Path": self.t.shown(path), "VhdFormat": "VHDX" if image.format == "vhdx" else image.format.upper(),
                             "VhdType": "Differencing" if image.backing else "Fixed" if image.fixed else "Dynamic", "FileSize": image.length, "Size": image.size,
                             "MinimumSize": None, "LogicalSectorSize": 512, "PhysicalSectorSize": 4096, "BlockSize": 0 if image.fixed else 32 * MB,
                             "ParentPath": self.t.shown(image.backing) if image.backing else "", "Attached": any(m.running and path in m.disks for m in self.d.vms), "Number": None})

    def _do_Get_VHD(self, o: Any, rest: Any, values: Any) -> Any:
        from .powershell import flat
        self._hyperv("Get-VHD")
        return [self._vhd(self._image_path(p)) for p in flat(o.get("path")) or rest]

    def _do_Resize_VHD(self, o: Any, rest: Any, values: Any) -> Any:
        from .powershell import PsError
        vms = self._hyperv("Resize-VHD")
        path = self._image_path(o.get("path", rest[0] if rest else ""))
        image = vms.image(path)
        size = int(o.get("sizebytes", rest[1] if len(rest) > 1 else 0))
        if not image or not size:
            raise PsError(f"Resize-VHD : Failed to resize the virtual disk.\nThe system cannot find '{self.t.shown(path)}'.")
        if size < image.used:
            raise PsError("Resize-VHD : Failed to resize the virtual disk.\nThe requested size is smaller than what is in it.")
        image.size = size
        same = [m for m in vms if m.disks[:1] == [path] and m._stamp == vms.stamp(path)]
        vms.write_image(path, image)
        for m in same:
            m._stamp = vms.stamp(path)
            m.fit()

    def _do_Convert_VHD(self, o: Any, rest: Any, values: Any) -> Any:
        from .powershell import PsError
        vms = self._hyperv("Convert-VHD")
        source, target = self._image_path(o.get("path", (rest or [""])[0])), self._image_path(o.get("destinationpath", rest[1] if len(rest) > 1 else ""))
        image = vms.image(source)
        if not image:
            raise PsError(f"Convert-VHD : Failed to convert the virtual disk.\nThe system cannot find '{self.t.shown(source)}'.")
        kind = str(o.get("vhdtype", "")).lower()
        self._make_disk("Convert-VHD", target, image.size, os=image.os, state=image.state, setup=image.setup, label=image.label, fixed=kind == "fixed")

    def _do_Add_VMHardDiskDrive(self, o: Any, rest: Any, values: Any) -> Any:
        from .powershell import PsError
        for m in self._machines("Add-VMHardDiskDrive", o, rest, values):
            path = self._image_path(o.get("path", ""))
            if self.d.vms.image(path) is None:
                raise PsError(f"Add-VMHardDiskDrive : Failed to add device 'Virtual Hard Disk'. Attachment '{self.t.shown(path)}' not found.")
            m.disks.append(path)

    def _do_Remove_VMHardDiskDrive(self, o: Any, rest: Any, values: Any) -> Any:
        for m in self._machines("Remove-VMHardDiskDrive", o, rest, values):
            self._off("Remove-VMHardDiskDrive", m)
            number = int(o.get("controllerlocation", len(m.disks) - 1))
            del m.disks[number:number + 1]

    def _do_Get_VMHardDiskDrive(self, o: Any, rest: Any, values: Any) -> Any:
        from .powershell import Item
        return [Item("VMDisk", {"VMName": m.name, "ControllerType": "SCSI" if m.extra.get("generation") == 2 else "IDE", "ControllerNumber": 0, "ControllerLocation": n,
                                "DiskNumber": None, "Path": self.t.shown(p)}) for m in self._machines("Get-VMHardDiskDrive", o, rest, values) for n, p in enumerate(m.disks)]

    def _do_Add_VMDvdDrive(self, o: Any, rest: Any, values: Any) -> Any:
        self._disc("Add-VMDvdDrive", o, rest, values)

    def _do_Set_VMDvdDrive(self, o: Any, rest: Any, values: Any) -> Any:
        self._disc("Set-VMDvdDrive", o, rest, values)

    def _disc(self, cmdlet: str, o: Any, rest: Any, values: Any) -> None:
        from .powershell import PsError
        for m in self._machines(cmdlet, o, rest, values):
            path = self._image_path(o["path"]) if o.get("path") else ""
            if path and self.d.vms.image(path) is None:
                raise PsError(f"{cmdlet} : Failed to add device 'Virtual CD/DVD Disk'. Attachment '{self.t.shown(path)}' not found.")
            m.cdrom, m.extra["drive"] = path, True

    def _do_Get_VMDvdDrive(self, o: Any, rest: Any, values: Any) -> Any:
        from .powershell import Item
        return [Item("VMDisk", {"VMName": m.name, "ControllerType": "SCSI" if m.extra.get("generation") == 2 else "IDE", "ControllerNumber": 0, "ControllerLocation": len(m.disks),
                                "DvdMediaType": "ISO" if m.cdrom else "None", "Path": self.t.shown(m.cdrom) if m.cdrom else None})
                for m in self._machines("Get-VMDvdDrive", o, rest, values) if m.cdrom or m.extra.get("drive")]

    # --- networks ---------------------------------------------------------------------------------------------------------------
    def _switches(self) -> "list[VirtualNetwork]":
        return [n for n in self.d.vms.networks.values() if n.owner == "hyperv"]

    def _find_switch(self, name: str) -> Any:
        return next((n for n in self._switches() if n.name.lower() == name.lower()), None)

    def _switch_item(self, n: VirtualNetwork) -> "Item":
        from .powershell import Item
        return Item("VMSwitch", {"Name": n.name, "SwitchType": "External" if n.kind == "external" else "Private" if n.kind == "private" else "Internal",
                                 "NetAdapterInterfaceDescription": "spectre-net virtual Ethernet adapter" if n.kind == "external" else None, "Id": n.uuid, "AllowManagementOS": n.kind != "private"}, n.name)

    def _do_Get_VMSwitch(self, o: Any, rest: Any, values: Any) -> Any:
        from .powershell import PsError, show
        self._hyperv("Get-VMSwitch")
        name = show(o.get("name", rest[0] if rest else "*"))
        found = [n for n in self._switches() if fnmatch.fnmatchcase(n.name.lower(), name.lower())]
        if not found and "*" not in name:
            raise PsError(f"Get-VMSwitch : Hyper-V was unable to find a virtual switch with name \"{name}\".")
        return [self._switch_item(n) for n in found]

    def _do_New_VMSwitch(self, o: Any, rest: Any, values: Any) -> Any:
        from .powershell import PsError, show
        vms = self._hyperv("New-VMSwitch")
        name, kind = show(o.get("name", rest[0] if rest else "")), show(o.get("switchtype", "")).lower()
        if not name or "netadaptername" not in o and kind not in ("internal", "private"):
            raise PsError("New-VMSwitch : Give a name, and either -SwitchType Internal or Private, or -NetAdapterName \"Ethernet\".")
        if self._find_switch(name):
            raise PsError(f"New-VMSwitch : there is a virtual switch \"{name}\" already. Two of the same name are not simulated.")
        network = VirtualNetwork(name, "private" if kind == "private" else "isolated", f"vEthernet ({name})", owner="hyperv")
        if "netadaptername" in o:
            card = self.d.engine_name(show(o["netadaptername"]))
            if card not in self.d.interfaces or not self.d.interfaces[card].physical:
                raise PsError(f"New-VMSwitch : Failed while creating virtual Ethernet switch.\nNo network adapter was found with the name '{show(o['netadaptername'])}'.")
            if self.d.interfaces[card].wireless:
                raise PsError("New-VMSwitch : an access point only takes frames from the computer itself, so wireless cards cannot be shared here.")
            network.kind, network.card = "external", card
        self._try("New-VMSwitch", vms.add_network, network)
        self._try("New-VMSwitch", vms.start_network, name)
        return self._switch_item(network)

    def _do_Remove_VMSwitch(self, o: Any, rest: Any, values: Any) -> Any:
        from .powershell import Item, PsError, flat, show
        vms = self._hyperv("Remove-VMSwitch")
        for given in flat(o.get("name")) or rest or flat(values):
            name = show(given.find("Name") if isinstance(given, Item) else given)
            network = self._find_switch(name)
            if not network:
                raise PsError(f"Remove-VMSwitch : Hyper-V was unable to find a virtual switch with name \"{name}\".")
            if network.name == "Default Switch":
                raise PsError("Remove-VMSwitch : The Default Switch cannot be removed, because Windows makes it itself.")
            vms.remove_network(network.name)
            for m in vms.of("hyperv"):
                for nic in m.nics:
                    nic.network = "" if nic.network == network.name else nic.network

    def _do_Get_VMNetworkAdapter(self, o: Any, rest: Any, values: Any) -> Any:
        from .powershell import Item
        if "all" in o or "managementos" in o:
            o = {**o, "vmname": "*"}
        return [Item("VMNic", {"Name": "Network Adapter", "IsManagementOs": False, "VMName": m.name, "SwitchName": n.network, "MacAddress": str(n.mac).replace(":", "").upper(),
                               "Status": ["Ok"] if m.running else [], "IPAddresses": [ip.partition("/")[0] for nic, ip in m.addresses if nic is n] if m.running else []})
                for m in self._machines("Get-VMNetworkAdapter", o, rest, values) for n in m.nics]

    def _do_Connect_VMNetworkAdapter(self, o: Any, rest: Any, values: Any) -> Any:
        from .powershell import PsError, show
        name = show(o.get("switchname", ""))
        network = self._find_switch(name)
        for m in self._machines("Connect-VMNetworkAdapter", o, rest, values):
            if not network:
                raise PsError(f"Connect-VMNetworkAdapter : Hyper-V was unable to find a virtual switch with name \"{name}\".")
            for number, nic in enumerate(m.nics):
                self._pull(nic)
                nic.network = network.name
                if m.running:
                    m._plug(number, nic)

    def _pull(self, nic: Nic) -> None:
        if nic.tap:
            switch = self.d.vms.switch_of(nic.tap)
            if switch:
                switch.unplug(nic.tap)
            nic.tap = None

    def _do_Disconnect_VMNetworkAdapter(self, o: Any, rest: Any, values: Any) -> Any:
        for m in self._machines("Disconnect-VMNetworkAdapter", o, rest, values):
            for nic in m.nics:
                self._pull(nic)
                nic.network = ""

    def _do_Add_VMNetworkAdapter(self, o: Any, rest: Any, values: Any) -> Any:
        from .powershell import PsError, show
        for m in self._machines("Add-VMNetworkAdapter", o, rest, values):
            name = show(o.get("switchname", ""))
            network = self._find_switch(name) if name else None
            if name and not network:
                raise PsError(f"Add-VMNetworkAdapter : Hyper-V was unable to find a virtual switch with name \"{name}\".")
            nic = Nic(network.name if network else "", self.d.vms.new_mac(m.name, len(m.nics), maker=0x00155D))
            m.nics.append(nic)
            if m.running and network:
                m._plug(len(m.nics) - 1, nic)

    def _do_Remove_VMNetworkAdapter(self, o: Any, rest: Any, values: Any) -> Any:
        for m in self._machines("Remove-VMNetworkAdapter", o, rest, values):
            self._off("Remove-VMNetworkAdapter", m)
            m.nics.clear()

    def _do_New_NetNat(self, o: Any, rest: Any, values: Any) -> Any:
        """A switch that is only inside this computer gets a way out."""
        from ..addresses import to_network
        from .powershell import Item, PsError, show
        self._raised("New-NetNat")
        prefix, name = show(o.get("internalipinterfaceaddressprefix", "")), show(o.get("name", rest[0] if rest else ""))
        inner = self._try("New-NetNat", to_network, prefix)
        found = next((n for n in self._switches() if n.kind == "isolated" and n.switch and n.switch.own and n.switch.own.address and n.switch.own.address.network == inner), None)
        if not found:
            raise PsError(f"New-NetNat : no internal switch here has an address in {prefix}. First: New-NetIPAddress -InterfaceAlias \"vEthernet (NAME)\" -IPAddress ... -PrefixLength ...")
        found.title, found.kind = name, "nat"
        self.d.vms.let_out(found)
        return Item("List", {"Name": name, "ExternalIPInterfaceAddressPrefix": "", "InternalIPInterfaceAddressPrefix": prefix, "Active": True})

    def _do_Get_NetNat(self, o: Any, rest: Any, values: Any) -> Any:
        from .powershell import Item
        return [Item("List", {"Name": n.title, "ExternalIPInterfaceAddressPrefix": "", "InternalIPInterfaceAddressPrefix": str(n.switch.own.address.network), "Active": True})
                for n in self._switches() if n.kind == "nat" and n.title and n.switch and n.switch.own and n.switch.own.address]

    def _do_Remove_NetNat(self, o: Any, rest: Any, values: Any) -> Any:
        from .powershell import show
        self._raised("Remove-NetNat")
        name = show(o.get("name", rest[0] if rest else "*"))
        for n in self._switches():
            if n.kind == "nat" and n.title and fnmatch.fnmatchcase(n.title.lower(), name.lower()):
                n.kind, n.title = "isolated", ""
                self.d.vms.let_out(n)

    # --- checkpoints ----------------------------------------------------------------------------------------------------------------
    def _checkpoint(self, m: Machine, s: Any) -> "Item":
        from .powershell import Item
        return Item("VMSnapshot", {"VMName": m.name, "Name": s.name, "SnapshotType": "Standard", "CreationTime": datetime.fromtimestamp(int(s.made), timezone.utc).replace(tzinfo=None),
                                   "ParentSnapshotName": s.parent or None, "State": "Saved" if s.running else "Off"}, s.name)

    def _do_Checkpoint_VM(self, o: Any, rest: Any, values: Any) -> Any:
        from .powershell import show
        for m in self._machines("Checkpoint-VM", o, rest, values):
            now = self.d.wall.date()
            name = show(o.get("snapshotname", o.get("checkpointname", ""))) or f"{m.name} - ({now.month}/{now.day}/{now.year} - {now.hour % 12 or 12}:{now:%M:%S %p})"
            self._try("Checkpoint-VM", m.snapshot, name)

    def _checkpoints(self, cmdlet: str, o: Any, rest: Any, values: Any) -> "list[tuple[Machine, Any]]":
        from .powershell import Item, PsError, flat, show
        if values and "vmname" not in o and isinstance(values[0], Item) and values[0].kind == "VMSnapshot":
            return [(m, m.find_snapshot(v["Name"])) for v in values for m in self._machines(cmdlet, {"vmname": v["VMName"]}, [], None)]
        names = flat(o["name"]) if o.get("name") not in (None, True) else rest[-1:] if len(rest) > ("vmname" not in o) else []
        found = [(m, s) for m in self._machines(cmdlet, {k: v for k, v in o.items() if k != "name"}, rest, values) for s in m.snapshots
                 if not names or any(fnmatch.fnmatchcase(s.name.lower(), show(n).lower()) for n in names)]
        if names and not found:
            raise PsError(f"{cmdlet} : Hyper-V was unable to find a checkpoint with name \"{show(names[0])}\".")
        return found

    def _do_Get_VMSnapshot(self, o: Any, rest: Any, values: Any) -> Any:
        return [self._checkpoint(m, s) for m, s in self._checkpoints("Get-VMSnapshot", o, rest, values)]

    def _do_Restore_VMSnapshot(self, o: Any, rest: Any, values: Any) -> Any:
        for m, s in self._checkpoints("Restore-VMSnapshot", o, rest, values):
            self._try("Restore-VMSnapshot", m.revert, s.name)

    def _do_Remove_VMSnapshot(self, o: Any, rest: Any, values: Any) -> Any:
        for m, s in self._checkpoints("Remove-VMSnapshot", o, rest, values):
            m.drop_snapshot(s.name, "includeallchildsnapshots" in o)

    _do_Get_VMCheckpoint, _do_Restore_VMCheckpoint, _do_Remove_VMCheckpoint = _do_Get_VMSnapshot, _do_Restore_VMSnapshot, _do_Remove_VMSnapshot

    # --- inside --------------------------------------------------------------------------------------------------------------------------
    def _direct(self, cmdlet: str, o: Any) -> "tuple[Machine, str]":
        """PowerShell Direct, which needs no network, but Windows on the other side."""
        from .powershell import PsError, show
        if "vmname" not in o:
            raise PsError(f"{cmdlet} : only virtual machines on this computer can be reached this way (-VMName NAME). Use ssh for others.")
        m = self._machines(cmdlet, o, [], None)[0]
        if not m.running or not m.computer or not m.computer.powered:
            raise PsError(f"{cmdlet} : The virtual machine {m.name} is not in running state.")
        if m.computer.os != "windows":
            raise PsError(f"{cmdlet} : An error has occurred which Windows PowerShell cannot handle. A remote session might have ended. (PowerShell Direct needs Windows in the "
                          f"machine. Use vmconnect.exe localhost {m.name}, or ssh.)")
        name = show(o.get("credential", "")) if o.get("credential") is not True else ""
        return m, name.rpartition("\\")[2] or "user"

    def _do_Enter_PSSession(self, o: Any, rest: Any, values: Any) -> Any:
        m, user = self._direct("Enter-PSSession", o)
        seat = Seat(m, user)
        seat.execute("powershell")
        return self.t._visit(seat, "") or None

    def _do_Invoke_Command(self, o: Any, rest: Any, values: Any) -> Any:
        from .powershell import Block, PsError
        m, user = self._direct("Invoke-Command", o)
        block = o.get("scriptblock", rest[0] if rest else None)
        if not isinstance(block, Block):
            raise PsError("Invoke-Command : -ScriptBlock { ... } is missing.")
        seat = Seat(m, user)
        seat.execute("powershell")
        out = seat.execute(block.text.strip().replace("\n", "; "))
        seat.close()
        return out.splitlines()


__all__ = ["VmCommands"]
