"""The accounts on a computer: who there is, in which groups they are, and where their files live."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from .errors import ConfigurationError

if TYPE_CHECKING:
    from .computer import System

# name, number, group, home, shell of the accounts that come with a system, and what they are for
LINUX = (("root", 0, "root", "/root", "/bin/bash", "root"), ("daemon", 1, "daemon", "/usr/sbin", "/usr/sbin/nologin", "daemon"),
         ("www-data", 33, "www-data", "/var/www", "/usr/sbin/nologin", "www-data"),
         ("nobody", 65534, "nogroup", "/nonexistent", "/usr/sbin/nologin", "nobody"),
         ("systemd-network", 998, "systemd-network", "/", "/usr/sbin/nologin", "systemd Network Management"),
         ("systemd-resolve", 991, "systemd-resolve", "/", "/usr/sbin/nologin", "systemd Resolver"),
         ("messagebus", 101, "messagebus", "/nonexistent", "/usr/sbin/nologin", ""),
         ("syslog", 102, "syslog", "/nonexistent", "/usr/sbin/nologin", ""),
         ("sshd", 103, "nogroup", "/run/sshd", "/usr/sbin/nologin", ""),
         ("_chrony", 104, "_chrony", "/var/lib/chrony", "/usr/sbin/nologin", "Chrony daemon"))
MACOS = (("root", 0, "wheel", "/var/root", "/bin/sh", "System Administrator"),
         ("daemon", 1, "daemon", "/var/root", "/usr/bin/false", "System Services"),
         ("nobody", -2, "nobody", "/var/empty", "/usr/bin/false", "Unprivileged User"),
         ("_mdnsresponder", 65, "_mdnsresponder", "/var/empty", "/usr/bin/false", "mDNSResponder"))
WINDOWS = (("SYSTEM", 18, "SYSTEM", "/C:/Windows/System32/config/systemprofile", "", "Local System"),
           ("Administrator", 500, "None", "/C:/Users/Administrator", "", "Built-in account for administering the computer/domain"),
           ("DefaultAccount", 503, "None", "", "", "A user account managed by the system."),
           ("Guest", 501, "None", "", "", "Built-in account for guest access to the computer/domain"))
GROUPS = {
    "linux": {"root": 0, "daemon": 1, "adm": 4, "sudo": 27, "www-data": 33, "shadow": 42, "users": 100, "nogroup": 65534,
              "systemd-network": 998, "systemd-resolve": 991, "messagebus": 101, "syslog": 102, "_chrony": 104, "docker": 988, "kvm": 993},
    "macos": {"wheel": 0, "daemon": 1, "staff": 20, "admin": 80, "everyone": 12, "nobody": -2, "_mdnsresponder": 65},
    "windows": {"Administrators": 544, "Users": 545, "Guests": 546, "Remote Desktop Users": 555, "Backup Operators": 551,
                "SYSTEM": 18, "None": 513},
}
BOSSES = {"linux": "sudo", "macos": "admin", "windows": "Administrators"}


@dataclass
class Account:
    """One user of a computer. ``groups`` starts with the main one."""

    name: str
    number: int
    groups: "list[str]"
    home: str = ""
    shell: str = ""
    full: str = ""
    built_in: bool = False
    locked: bool = False
    windows: bool = False

    @property
    def group(self) -> str:
        return self.groups[0]

    @property
    def almighty(self) -> bool:
        """Whether nothing is forbidden to them."""
        return self.number == 18 or "Administrators" in self.groups if self.windows else self.number == 0


@dataclass
class People:
    """All accounts and groups of one computer. Passwords are with ``device.logins``, which also decides who gets in."""

    system: "System"
    all: "dict[str, Account]" = field(default_factory=dict)
    groups: "dict[str, int]" = field(default_factory=dict)
    _busy: bool = False

    def __post_init__(self) -> None:
        os = self.system.os
        self.groups = dict(GROUPS[os])
        for name, number, group, home, shell, full in {"linux": LINUX, "macos": MACOS, "windows": WINDOWS}[os]:
            groups = [group, *(["Administrators"] if name in ("Administrator", "SYSTEM") else [])]
            self.all[name] = Account(name, number, groups, home, shell, full, True, name in ("DefaultAccount", "Guest", "Administrator"),
                                     os == "windows")
        self._busy = True  # first the one in front of it, then those who may come in over the network
        self.make("user", boss=True)
        self._busy = False

    @property
    def boss_group(self) -> str:
        """Members of this group may do everything, if they say so."""
        return BOSSES[self.system.os]

    def make(self, name: str, *, boss: bool = False, home: str | None = None, shell: str | None = None, full: str = "",
             number: int | None = None) -> Account:
        """A new account for a person, without a password."""
        os = self.system.os
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_. -]{0,31}", name):
            raise ConfigurationError(f"{name!r} is not a usable name for an account")
        if self.find(name):
            raise ConfigurationError(f"There is an account {name!r} already")
        first = {"linux": 1000, "macos": 501, "windows": 1001}[os]
        taken = {a.number for a in self.all.values()}
        if number is None:
            number = next(n for n in range(first, 60000) if n not in taken)
        if os == "linux":
            self.groups.setdefault(name, number)
            groups = [name, *(["adm", "sudo"] if boss else []), "users"]
        elif os == "macos":
            groups = ["staff", "everyone", *(["admin"] if boss else [])]
        else:
            groups = ["None", *(["Administrators"] if boss else []), "Users"]
        top = {"linux": "/home", "macos": "/Users", "windows": "/C:/Users"}[os]
        account = self.all[name] = Account(
            name, number, groups, f"{top}/{name}" if home is None else home,
            {"linux": "/bin/bash", "macos": "/bin/zsh", "windows": ""}[os] if shell is None else shell, full,
            windows=os == "windows")
        return account

    def find(self, name: str) -> "Account | None":
        """An account by its name. On Windows, capitals do not matter."""
        self.sync()
        if name in self.all or self.system.os != "windows":
            return self.all.get(name)
        return next((a for n, a in self.all.items() if n.lower() == name.lower()), None)

    def sync(self) -> None:
        """Whoever may sign in over the network has an account too."""
        if self._busy:
            return
        self._busy, logins = True, self.system.device.logins
        for name in logins.names:
            if name not in self.all and not (self.system.os == "windows" and name.lower() in map(str.lower, self.all)):
                try:
                    account = self.make(name, boss=logins.level(name) >= 15)
                except ConfigurationError:
                    continue  # a name that only other machines can have
                self.system.make_home(account)
        self._busy = False

    def drop(self, name: str) -> None:
        self.all.pop(name, None)
        self.groups.pop(name, None) if self.system.os == "linux" and not any(
            name in a.groups for a in self.all.values()) else None
        self.system.device.logins.remove(name)

    def members(self, group: str) -> "list[str]":
        """Who is in a group, apart from those whose main group it is."""
        self.sync()
        return [a.name for a in self.all.values() if group in a.groups[1:]]

    def boss(self, account: Account) -> bool:
        return self.boss_group in account.groups

    def persons(self) -> "list[Account]":
        """Everybody who did not come with the system."""
        self.sync()
        return [a for a in self.all.values() if not a.built_in]

    def group_name(self, number: int) -> str:
        return next((n for n, g in self.groups.items() if g == number), str(number))


__all__ = ["Account", "People"]
