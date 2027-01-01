"""Who may use a device: passwords as devices keep them, accounts, and the lines people come in through."""
from __future__ import annotations

import hmac
from base64 import b64encode
from dataclasses import dataclass, field
from hashlib import md5, sha512
from typing import TYPE_CHECKING, Any

from .errors import ConfigurationError
from .keys import Ed25519, Rsa

if TYPE_CHECKING:
    from .devices import Device

_LETTERS = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
_FIXED = b"dsfd;kfoA,.iyewrkldJKDHSUBsgvca69834ncxv9873254k;fg87"  # the same on every device, so no secret at all
METHODS = ("group radius", "group tacacs+", "local", "local-case", "enable", "line", "none")
VTYS = 16


# --- scrambled passwords --------------------------------------------------------------
def _spell(data: bytes, order: "list[tuple[int, ...]]") -> str:
    out = ""
    for group in order:
        value = int.from_bytes(bytes(data[i] for i in group), "big")
        for _ in range(len(group) + 1):
            out, value = out + _LETTERS[value & 63], value >> 6
    return out


def _md5(password: bytes, salt: bytes) -> str:
    inner, start = md5(password + salt + password).digest(), password + b"$1$" + salt
    start += (inner * (len(password) // 16 + 1))[:len(password)]
    n = len(password)
    while n:
        start, n = start + (b"\0" if n & 1 else password[:1]), n >> 1
    out = md5(start).digest()
    for i in range(1000):
        out = md5((password if i & 1 else out) + (salt if i % 3 else b"") + (password if i % 7 else b"")
                  + (out if i & 1 else password)).digest()
    return _spell(out, [(0, 6, 12), (1, 7, 13), (2, 8, 14), (3, 9, 15), (4, 10, 5), (11,)])


def _sha512(password: bytes, salt: bytes) -> str:
    inner = sha512(password + salt + password).digest()
    start, n = password + salt + (inner * (len(password) // 64 + 1))[:len(password)], len(password)
    while n:
        start, n = start + (inner if n & 1 else password), n >> 1
    out = sha512(start).digest()
    p = (sha512(password * len(password)).digest() * (len(password) // 64 + 1))[:len(password)]
    s = sha512(salt * (16 + out[0])).digest()[:len(salt)]
    for i in range(5000):
        out = sha512((p if i & 1 else out) + (s if i % 3 else b"") + (p if i % 7 else b"")
                     + (out if i & 1 else p)).digest()
    order = [((i * 22) % 63, (i * 22 + 21) % 63, (i * 22 + 42) % 63) for i in range(21)]
    return _spell(out, [*order, (63,)])


def scramble(password: str, salt: str, how: str = "1") -> str:
    """$1$SALT$... or $6$SALT$..., as Unix and network devices keep passwords."""
    make = {"1": _md5, "6": _sha512}[how]
    return f"${how}${salt}${make(password.encode(), salt.encode())}"


def fits(password: str, kept: str) -> bool:
    """Whether a password is the one that was scrambled into ``kept``."""
    _, how, salt, rest = (kept.split("$", 3) + [""] * 4)[:4]
    if how not in ("1", "6") or not rest:
        return False
    return hmac.compare_digest(scramble(password, salt, how), kept)


def hide(password: str, start: int = 2) -> str:
    """What "service password-encryption" does. Anybody can undo it."""
    return f"{start:02d}" + "".join(f"{b ^ _FIXED[(start + i) % len(_FIXED)]:02X}"
                                    for i, b in enumerate(password.encode()))


def reveal(hidden: str) -> str:
    try:
        start, data = int(hidden[:2]), bytes.fromhex(hidden[2:])
        return bytes(b ^ _FIXED[(start + i) % len(_FIXED)] for i, b in enumerate(data)).decode()
    except ValueError:
        raise ConfigurationError("Invalid encrypted password") from None


# --- the ways in ---------------------------------------------------------------------------
@dataclass
class Line:
    """The console, or one of the lines for people who come over the network."""

    name: str  # "con0" or "vty3"
    login: str = ""  # "" for nobody is asked, "line" for one password, "local" for accounts
    password: str = ""
    method: str = "default"  # the list of "aaa authentication login" it uses
    rights: str = "default"  # the list that says what somebody may do
    transport: "frozenset[str]" = frozenset({"telnet", "ssh"})
    timeout: int = 600  # seconds without a word before it is closed. 0 is never
    privilege: int = 1
    access: str = ""  # the access list that says from where
    access6: str = ""  # and the one for IPv6
    synchronous: bool = False

    @property
    def remote(self) -> bool:
        return self.name.startswith("vty")

    @property
    def number(self) -> int:
        """Counted over all lines, the console first."""
        return int(self.name[3:]) + {"con": 0, "aux": 1, "vty": 2}[self.name[:3]]

    def same(self, other: "Line") -> bool:
        return {**vars(self), "name": ""} == {**vars(other), "name": ""}


@dataclass
class Answer:
    """What came of a name and a password. ``by`` is who decided."""

    ok: bool
    privilege: int = 1
    by: str = "local"


@dataclass
class Logins:
    """Everything about who may do what on one device."""

    device: "Device"
    secret: str = ""  # scrambled, of "enable secret"
    password: str = ""  # of "enable password"
    secrets: "dict[str, str]" = field(default_factory=dict)  # scrambled, by account
    privileges: "dict[str, int]" = field(default_factory=dict)
    hidden: bool = False  # "service password-encryption"
    banners: "dict[str, str]" = field(default_factory=dict)  # by motd, login and exec
    lists: "dict[str, list[str]]" = field(default_factory=dict)  # "login default": the methods, in order
    aaa: bool = False
    tacacs: "dict[str, Any]" = field(default_factory=dict)  # login servers, by name
    radius: "dict[str, Any]" = field(default_factory=dict)
    key: "Rsa | None" = None
    version: int = 0  # of SSH, if "ip ssh version" fixed it
    tries: int = 3
    patience: int = 120  # seconds an SSH visitor has to sign in
    logged: "set[str]" = field(default_factory=set)  # "success" and "failure": which logins go in the log
    scp: bool = False  # "ip scp server enable"
    keys: "dict[str, list[bytes]]" = field(default_factory=dict)  # public keys that may come in, by account

    def __post_init__(self) -> None:
        d = self.device
        system = getattr(d, "os", "") if d.command_line else ""
        ways = {"ios": {"telnet", "ssh"}, "eos": {"ssh"}, "routeros": {"telnet", "ssh"}}.get(system, set())
        if d.kind == "firewall":
            ways = set()
        accounts = system != "ios" or d.kind == "firewall"
        self.lines = {"con0": Line("con0", "local" if system in ("eos", "junos", "routeros") else ""), "aux0": Line("aux0")}
        self.lines.update({f"vty{n}": Line(f"vty{n}", "local" if accounts else "line", transport=frozenset(ways))
                           for n in range(5)})

    # --- accounts -----------------------------------------------------------
    @property
    def names(self) -> "list[str]":
        """Everybody with an account, in the order they were added."""
        return list(dict.fromkeys([*self.device.users, *self.secrets, *self.privileges]))

    def add(self, name: str, password: "str | None" = None, privilege: "int | None" = None,
            secret: "str | None" = None) -> None:
        """Make or change an account. ``secret`` is a password that is scrambled already."""
        if not name or any(c.isspace() for c in name):
            raise ConfigurationError("A login needs a name without spaces")
        if password is not None:
            self.secrets.pop(name, None)
            self.device.users[name] = password
        if secret is not None:
            self.device.users.pop(name, None)
            self.secrets[name] = secret
        if privilege is not None:
            self.privileges[name] = privilege
        elif password is None and secret is None:
            self.privileges.setdefault(name, 1)

    def remove(self, name: str) -> None:
        for table in (self.device.users, self.secrets, self.privileges, self.keys):
            table.pop(name, None)  # type: ignore[attr-defined]

    def salted(self, password: str, how: str = "") -> str:
        """Scramble a password. The salt follows from the device, so that a lab comes out the same each time."""
        how = how or ("6" if getattr(self.device, "os", "") in ("eos", "junos", "linux") else "1")
        seed = md5(f"{self.device.name}/{len(self.names)}/{password}".encode()).digest()
        return scramble(password, "".join(_LETTERS[b & 63] for b in seed[:4 if how == "1" else 8]), how)

    def has(self, name: str) -> bool:
        return name in self.names or self._first(name)

    def _first(self, name: str) -> bool:
        """MikroTik's come with an "admin" who has no password, until somebody makes one."""
        return name == "admin" and getattr(self.device, "os", "") == "routeros" and "admin" not in self.names

    def level(self, name: str) -> int:
        return 15 if self._first(name) else self.privileges.get(name, 1)

    def knows(self, name: str, password: str) -> bool:
        """Whether an account on this device itself has this password."""
        if self.device.kind_of_computer and self._locked(name):
            return False
        if self._first(name):
            return not password
        if getattr(self.device, "os", "") == "routeros" and name in self.privileges and name not in self.device.users \
                and name not in self.secrets:
            return not password  # they allow accounts without one
        if name in self.secrets:
            return fits(password, self.secrets[name])
        return hmac.compare_digest(self.device.users.get(name, "").encode(), password.encode()) and bool(password) \
            and name in self.device.users

    def _locked(self, name: str) -> bool:
        system = self.device._system  # type: ignore[attr-defined]
        found = system.people.find(name) if system else None
        return bool(found and found.locked)

    def allows(self, name: str, blob: bytes) -> bool:
        """Whether this public key may come in without a password."""
        if blob in self.keys.get(name, ()):
            return True
        files = self.device._files
        if not files or name not in self.names:
            return False
        home = self.device.system.account(name).home if self.device.kind_of_computer else "/home/user"
        rows = (files.kept(f"{home}/.ssh/authorized_keys") or b"").decode("utf-8", "replace").splitlines()
        return any(row.split()[1:2] == [b64encode(blob).decode()] for row in rows)

    # --- the password for "enable" -------------------------------------------
    @property
    def guarded(self) -> bool:
        return bool(self.secret or self.password)

    def opens(self, password: str) -> bool:
        return fits(password, self.secret) if self.secret else bool(self.password) and password == self.password

    # --- keys -----------------------------------------------------------------
    def host_key(self) -> "Rsa | Ed25519 | None":
        """What this device proves itself with. Cisco's need "crypto key generate rsa" first."""
        if self.key or getattr(self.device, "os", "") == "ios":
            return self.key if self.key and self.key.bits >= 768 else None
        return Ed25519(self.seed("host"))

    def make_key(self, bits: int = 1024) -> None:
        self.key = Rsa(bits, self.seed("rsa"))

    def seed(self, what: str) -> bytes:
        return sha512(f"{what}/{self.device.base_mac}/{self.device.name}".encode()).digest()[:32]
