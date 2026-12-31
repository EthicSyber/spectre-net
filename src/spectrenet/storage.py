"""A storage box: drives behind one address, that computers use as shared folders (NFS) and network disks (iSCSI)."""
from __future__ import annotations

from dataclasses import dataclass
from ipaddress import IPv4Network
from typing import Any, Callable, Iterable

from .addresses import to_network
from .appliances import Appliance
from .errors import ConfigurationError, SpectreError, StorageError
from .files import BLOCK, MemoryFiles, empty_table, tidy
from .services.iscsi import IscsiTarget, Volume
from .services.nfs import NfsServer, Share

GB = 10 ** 9
KINDS = {"hdd": (0.008, 180e6), "ssd": (0.0001, 500e6), "nvme": (0.00002, 3000e6)}  # seconds to find, bytes a second
# least drives, how many may fail, and how many drives one small write keeps busy
LEVELS = {0: (1, 0, 1), 1: (2, 1, 2), 5: (3, 1, 4), 6: (4, 2, 6), 10: (4, 1, 2)}


@dataclass
class Drive:
    state: str = "online"  # "failed", "spare", "rebuilding" or "new"
    done: float = 0.0  # how much of the rebuild is behind us


class Storage(Appliance):
    """``raid`` says how the drives share the work: 0 is fast and safe from nothing, 1 and 10 keep everything
    twice, 5 survives the loss of one drive and 6 of two. ``size`` is in gigabytes for each drive.
    """

    kind = "storage"
    platform = "SIM-STORAGE"

    def __init__(self, name: str, ip: str | None = "dhcp", gateway: str | None = None,
                 dns: "str | list[str] | None" = None, *, drives: int = 4, size: int = 1000, raid: int = 5,
                 spares: int = 0, media: str = "ssd") -> None:
        if raid not in LEVELS:
            raise ConfigurationError(f"RAID {raid} is not one of {', '.join(map(str, LEVELS))}")
        if drives < LEVELS[raid][0] or drives > 60 or raid == 10 and drives % 2 or not 0 <= spares <= 10:
            raise ConfigurationError(f"RAID {raid} needs at least {LEVELS[raid][0]} drives and at most 60"
                                     + ", and an even number" * (raid == 10))
        if media not in KINDS or not 1 <= size <= 100_000:
            raise ConfigurationError("Drives are 'hdd', 'ssd' or 'nvme', of 1 to 100000 gigabytes")
        self.raid, self.size, self.media, self.spares = raid, size, media, spares
        self.drives = [Drive() for _ in range(drives)] + [Drive("spare") for _ in range(spares)]
        self._order = list(range(drives))  # which drives hold the data now, place by place
        self.lost = False
        self._busy_until = 0.0
        self._timer: Any = None
        self.read_bytes_total = self.written_bytes_total = 0
        super().__init__(name, ip, gateway, dns)
        self.nfs = NfsServer(self, self._work)
        self.iscsi = IscsiTarget(self, self._work)

    @property
    def options(self) -> dict[str, Any]:
        return {"drives": len(self._order), "size": self.size, "raid": self.raid, "spares": self.spares,
                "media": self.media}

    # --- the drives ---------------------------------------------------------------------
    @property
    def capacity(self) -> int:
        """Bytes that fit, after what the RAID level takes."""
        n = len(self._order)
        share = {0: n, 1: 1, 5: n - 1, 6: n - 2, 10: n // 2}[self.raid]
        return share * self.size * GB

    @property
    def used(self) -> int:
        """What files hold, and what is set aside for network disks."""
        return sum(s.files.used for s in self.nfs.shares.values()) + sum(
            v.blocks * BLOCK for v in self.iscsi.volumes.values())

    @property
    def missing(self) -> list[int]:
        """Places in the array without a good drive."""
        return [place for place, n in enumerate(self._order) if self.drives[n].state != "online"]

    @property
    def state(self) -> str:
        if self.lost:
            return "failed"
        if not self.missing:
            return "optimal"
        return "rebuilding" if any(d.state == "rebuilding" for d in self.drives) else "degraded"

    def _survives(self) -> bool:
        gone = self.missing
        if self.raid == 1:
            return len(gone) < len(self._order)
        if self.raid == 10:  # drives work in pairs, and one of each pair is enough
            return not any(place ^ 1 in gone for place in gone)
        return len(gone) <= LEVELS[self.raid][1]

    def _drive(self, number: int) -> Drive:
        if not 0 <= number < len(self.drives):
            raise ConfigurationError(f"{self.name} has drives 0 to {len(self.drives) - 1}")
        return self.drives[number]

    def fail(self, number: int) -> None:
        """A drive breaks. A spare takes over by itself, if there is one."""
        drive = self._drive(number)
        if drive.state == "failed":
            raise ConfigurationError(f"Drive {number} of {self.name} has already failed")
        drive.state, drive.done = "failed", 0.0
        if number in self._order and not self._survives():
            self.lost = True
            self._stop()
        else:
            self._repair()
        self.emit("storage.failed", drive=number, state=self.state)

    def replace(self, number: int) -> None:
        """Put in a new drive. The box fills it from the others, which takes a while. If the array was lost it
        starts again empty, once every drive works.
        """
        drive = self._drive(number)
        if drive.state != "failed":
            raise ConfigurationError(f"Drive {number} of {self.name} has not failed")
        drive.state, drive.done = "new", 0.0
        if self.lost:
            if all(d.state != "failed" for d in self.drives):
                for d in self.drives:
                    d.state = "online"
                for n in set(range(len(self.drives))) - set(self._order):
                    self.drives[n].state = "spare"
                self.lost = False
                for share in self.nfs.shares.values():
                    share.files.data.clear()
                    share.files.folders = {"/"}
                for volume in self.iscsi.volumes.values():
                    volume.pieces.clear()
                self.emit("storage.rebuilt", state="empty")
        elif number not in self._order:
            drive.state = "spare"
        self._repair()

    def _stop(self) -> None:
        if self._timer:
            self._timer.cancel()
            self._timer = None

    def _repair(self) -> None:
        """Start filling a drive, if one is needed and there is one to fill."""
        rebuilding = any(d.state == "rebuilding" for d in self.drives)
        if self._timer and not rebuilding:
            self._stop()
        if self.lost or rebuilding and self._timer or not self.missing or self.network is None or not self.powered:
            return
        if self.raid == 0:
            return
        for place in self.missing:
            number = self._order[place]
            if self.drives[number].state == "failed":
                spare = next((n for n, d in enumerate(self.drives) if d.state == "spare"), None)
                if spare is None:
                    continue
                self._order[place] = number = spare
            self.drives[number].state = "rebuilding"
            self._timer = self.clock.after(self.rebuild_time / 100, self._fill, number, background=True)
            return

    @property
    def rebuild_time(self) -> float:
        """Seconds to fill one drive. Half of its speed is kept for the users."""
        return self.size * GB / (KINDS[self.media][1] / 2)

    def _fill(self, number: int) -> None:
        drive = self.drives[number]
        drive.done = round(drive.done + 0.01, 2)
        if drive.done < 1:
            self._timer = self.clock.after(self.rebuild_time / 100, self._fill, number, background=True)
            return
        drive.state, drive.done, self._timer = "online", 0.0, None
        self.emit("storage.rebuilt", state=self.state)
        self._repair()

    def _work(self, size: int, write: bool, done: "Callable[[SpectreError | None], None]") -> None:
        """One request to the drives. They do one after the other, so a busy box gets slow."""
        if self.lost:
            done(StorageError("Input/output error"))
            return
        find, speed = KINDS[self.media]
        good = max(1, len(self._order) - len(self.missing))
        if write:
            self.written_bytes_total += size
            cost = LEVELS[self.raid][2] / good
        else:
            self.read_bytes_total += size
            # what was on a missing drive has to be worked out from all the others
            cost = (1 + len(self.missing) * (len(self._order) - 1) / len(self._order) * (self.raid in (5, 6))) / good
        now = self.clock.now
        self._busy_until = max(now, self._busy_until) + (find + size / speed) * cost
        self.clock.after(self._busy_until - now + find * (1 - min(1, cost)), self._worked, done)

    def _worked(self, done: "Callable[[SpectreError | None], None]") -> None:
        if self.powered:
            done(StorageError("Input/output error") if self.lost else None)

    # --- what it offers ---------------------------------------------------------------------
    @staticmethod
    def _clients(clients: "str | Iterable[str]") -> "list[IPv4Network]":
        return [to_network(c if "/" in c else c + "/32") for c in ([clients] if isinstance(clients, str) else clients)]

    def share(self, name: str, clients: "str | Iterable[str]" = (), *, read_only: bool = False,
              files: "dict[str, str | bytes] | None" = None) -> Share:
        """Offer a shared folder, such as "web". ``clients`` are the addresses or networks that may use it."""
        path = tidy(name)
        if path == "/":
            raise ConfigurationError("A share needs a name")
        if path in self.nfs.shares:
            raise ConfigurationError(f"{self.name} already has a share {path}")
        share = self.nfs.shares[path] = Share(path, _Files(self), read_only, self._clients(clients))
        for file, data in (files or {}).items():
            file = tidy(file)
            share.files.folders_to(file.rpartition("/")[0] or "/")
            share.files.put(file, data.encode() if isinstance(data, str) else data)
        return share

    def disk(self, name: str, size: int = 10, clients: "str | Iterable[str]" = (), *,
             formatted: bool = False) -> str:
        """Set aside a network disk of ``size`` gigabytes. Returns the long name that computers log in to.
        ``formatted`` puts an empty file system on it, so that nobody has to run mkfs.
        """
        if not name.replace("-", "").isalnum() or name in self.iscsi.volumes:
            raise ConfigurationError(f"{name!r} is not a usable name, or already in use")
        if not 1 <= size <= 2000:
            raise ConfigurationError("A network disk has 1 to 2000 gigabytes")
        if size * GB > self.capacity - self.used:
            raise ConfigurationError(f"{self.name} has only {(self.capacity - self.used) // GB} GB left")
        volume = self.iscsi.volumes[name] = Volume(name, size * GB // BLOCK, self._clients(clients))
        if formatted:
            volume.write(0, empty_table())
        return self.iscsi.iqn(name)

    def remove(self, name: str) -> None:
        """Take a share or a network disk away, with everything on it."""
        if not self.nfs.shares.pop(tidy(name), None) and not self.iscsi.volumes.pop(name, None):
            raise ConfigurationError(f"{self.name} has neither a share nor a disk called {name!r}")

    def attached(self) -> None:
        super().attached()
        self.clock.after(0, self._repair, background=True)

    def power_off(self) -> None:
        self._stop()
        self._busy_until = 0.0
        for volume in self.iscsi.volumes.values():
            volume.users.clear()
        super().power_off()

    def power_on(self) -> None:
        super().power_on()
        self._timer = None
        for number, drive in enumerate(self.drives):
            if drive.state == "rebuilding" and self.network and self.powered:  # carry on where it stopped
                self._timer = self.clock.after(self.rebuild_time / 100, self._fill, number, background=True)
                return
        self._repair()

    def status(self) -> str:
        lights = {"online": "green", "failed": "red", "spare": "blue", "rebuilding": "blinking amber", "new": "amber"}
        out = [f"Array: RAID {self.raid}, {self.state}",
               f"Space: {self.used / GB:.1f} GB used of {self.capacity / GB:.0f} GB"]
        for n, d in enumerate(self.drives):
            out.append(f"Drive {n}: {self.size} GB {self.media}, {d.state}"
                       + f" {d.done:.0%}" * (d.state == "rebuilding") + f" ({lights[d.state]} light)")
        for s in self.nfs.shares.values():
            who = ", ".join(map(str, s.clients)) or "everyone"
            out.append(f"Share {s.name}: {len(s.files.data)} files, for {who}" + ", read-only" * s.read_only)
        for v in self.iscsi.volumes.values():
            users = ", ".join(sorted({str(ip) for ip, _ in v.users})) or "nobody"
            out.append(f"Disk {v.name}: {v.blocks * BLOCK / GB:.0f} GB, in use by {users}")
        return "\n".join(out)


class _Files(MemoryFiles):
    """A shared folder may grow until the box is full."""

    def __init__(self, box: Storage) -> None:
        super().__init__(0, "")
        self.box = box

    @property
    def size(self) -> int:
        return self.box.capacity - self.box.used + self.used

    @size.setter
    def size(self, value: int) -> None:
        pass
