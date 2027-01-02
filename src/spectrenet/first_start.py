"""What a cloud image does when it starts for the first time (cloud-init): accounts, keys, files, packages and commands.

The settings come from a "user data" text. It is either a script, which root runs, or "#cloud-config" with YAML.
"""
from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any

from .errors import ConfigurationError, SpectreError
from .net_settings import _Lines

if TYPE_CHECKING:
    from .devices import PC


class _Yaml(_Lines):
    """A little more of YAML than netplan needs: blocks of text, and lists of lists."""

    def __init__(self, text: str) -> None:
        kept: "list[str]" = []
        self.texts: "list[str]" = []
        lines, at = text.splitlines(), 0
        while at < len(lines):
            line = lines[at]
            at += 1
            found = re.match(r"^(\s*(?:- )?[\w.-]*:?\s*)([|>])([+-]?)\s*$", line)
            if not found or not found[1].strip():
                kept.append(line)
                continue
            deep = len(line) - len(line.lstrip())
            block: "list[str]" = []
            while at < len(lines) and (not lines[at].strip() or len(lines[at]) - len(lines[at].lstrip()) > deep):
                block.append(lines[at])
                at += 1
            edge = min((len(b) - len(b.lstrip()) for b in block if b.strip()), default=0)
            body = [b[edge:] for b in block]
            while body and not body[-1].strip():
                body.pop()
            said = "\n".join(body) if found[2] == "|" else " ".join(body)
            self.texts.append(said + "\n" * (found[3] != "-"))
            kept.append(f"{found[1]}\x01{len(self.texts) - 1}")
            kept += [""] * len(block)  # so that the numbers of the lines stay right
        super().__init__("\n".join(kept))

    @staticmethod
    def wrong(number: int, why: str) -> ConfigurationError:
        return ConfigurationError(f"Failed loading yaml blob. Invalid format at line {number}: {why}", line=number)

    def scalar(self, text: str) -> Any:
        if text.startswith("\x01"):
            return self.texts[int(text[1:])]
        return super().scalar(text)


def read_user_data(text: str) -> "dict[str, Any]":
    """The settings in a user data text. Raises ConfigurationError when it makes no sense."""
    if not text.strip():
        return {}
    if text.startswith("#!"):
        return {"script": text}
    if not text.startswith("#cloud-config"):
        raise ConfigurationError("Unhandled non-multipart (text/x-not-multipart) userdata")
    lines = _Yaml(text)
    found = lines.block(0) if lines.rows else {}
    if lines.at < len(lines.rows):
        raise lines.wrong(lines.rows[lines.at][0], "inconsistent indentation")
    if not isinstance(found, dict):
        raise lines.wrong(1, "the settings must be a map")
    return found


def _list(value: Any) -> "list[Any]":
    return value if isinstance(value, list) else [] if value is None else [value]


def _quote(words: "list[Any]") -> str:
    return " ".join("'" + str(w).replace("'", "'\\''") + "'" for w in words)


def first_start(computer: "PC", first: "dict[str, Any]") -> None:
    """``first`` has "user_data" (the text), and may have "hostname", "user" and "keys" from whoever made the machine."""
    log: "list[str]" = []
    system, files = computer.system, computer.files
    system.note("cloud-init", "Cloud-init v. 24.1 running 'init'")
    try:
        given = read_user_data(first.get("user_data", ""))
    except ConfigurationError as exc:
        system.note("cloud-init", exc.message, 4)
        log.append(f"cloud-init: {exc.message}")
        given = {}
    hostname = given.get("hostname") or first.get("hostname")
    if hostname:
        computer.hostname = str(hostname)
    usual = str(first.get("user") or "")
    keys = [*first.get("keys", []), *_list(given.get("ssh_authorized_keys"))]
    passwords: "dict[str, str]" = {}
    if given.get("password"):
        passwords[usual or "user"] = str(given["password"])
    chpasswd = given.get("chpasswd") or {}
    rows = chpasswd.get("users") or chpasswd.get("list") or [] if isinstance(chpasswd, dict) else []
    for row in rows.splitlines() if isinstance(rows, str) else rows:
        name, _, word = (row.get("name", ""), "", str(row.get("password", ""))) if isinstance(row, dict) else str(row).partition(":")
        if name:
            passwords[name] = word
    if usual:
        _account(computer, usual, keys=keys, boss=True, rule="ALL=(ALL) NOPASSWD:ALL")
    for user in _list(given.get("users")):
        if user == "default" or not isinstance(user, dict) or not user.get("name"):
            continue
        name = str(user["name"])
        groups = user.get("groups") or []
        groups = [g.strip() for g in groups.split(",")] if isinstance(groups, str) else list(groups)
        _account(computer, name, keys=_list(user.get("ssh_authorized_keys")), boss=bool(user.get("sudo")) or "sudo" in groups,
                 groups=groups, rule=str((_list(user.get("sudo")) or [""])[0]))
        if user.get("plain_text_passwd"):
            passwords[name] = str(user["plain_text_passwd"])
    for name, word in passwords.items():
        if system.people.find(name) or name == "root":
            computer.logins.add(name, secret=computer.logins.salted(word), privilege=15 if name == "root" or system.people.boss(
                system.account(name)) else 1)
    if keys or passwords or usual or given.get("users"):
        for line in computer.logins.lines.values():
            if line.remote:
                line.transport, line.login = frozenset({"ssh"}), "local"
        computer.doors.sync()
    wish = given.get("ssh_pwauth")
    if files.style == "linux" and (usual or wish is not None):  # cloud images only let keys in, unless somebody asks for more
        name = "50-cloud-init" if wish is not None else "60-cloudimg-settings"
        files.own.folders_to("/etc/ssh/sshd_config.d")
        files.keep(f"/etc/ssh/sshd_config.d/{name}.conf", f"PasswordAuthentication {'yes' if str(wish).lower() in ('true', 'yes', '1') else 'no'}\n")
    for entry in _list(given.get("write_files")):
        if isinstance(entry, dict) and entry.get("path"):
            path = str(entry["path"])
            files.own.folders_to(path.rpartition("/")[0] or "/")
            files.keep(path, str(entry.get("content") or ""))
            owner, _, group = str(entry.get("owner") or "root:root").partition(":")
            mode = str(entry.get("permissions") or "0644")
            files.own.own(files.real(path), owner, group or owner, int(mode, 8) if re.fullmatch("[0-7]{3,4}", mode) else 0o644)
    commands: "list[str]" = []
    if given.get("package_update") or given.get("packages"):
        commands.append("apt-get update")
    if given.get("packages"):
        commands.append("apt-get install -y " + " ".join(str(p) for p in _list(given["packages"])))
    for command in _list(given.get("runcmd")):
        commands.append(_quote(command) if isinstance(command, list) else str(command))
    if given.get("script"):
        files.own.folders_to("/var/lib/cloud/instance/scripts")
        files.keep("/var/lib/cloud/instance/scripts/part-001", given["script"])
        files.own.own("/var/lib/cloud/instance/scripts/part-001", "root", "root", 0o700)
        commands.append("/var/lib/cloud/instance/scripts/part-001")
    if computer.os == "linux" and computer.network:
        computer.network.jobs.append(Setup(computer, commands, log, str(given.get("final_message") or ""), str(first.get("source") or "DataSourceNoCloud")))


def _account(computer: "PC", name: str, *, keys: "list[Any]", boss: bool, groups: "list[str]" = [], rule: str = "") -> None:
    system = computer.system
    if "NOPASSWD" in rule:
        own, path = computer.files.own, "/etc/sudoers.d/90-cloud-init-users"
        own.folders_to("/etc/sudoers.d")
        before = own.data[path].decode() if path in own.data else "# Created by cloud-init\n"
        computer.files.keep(path, f"{before}\n# User rules for {name}\n{name} {rule}\n")
        own.own(path, "root", "root", 0o440)
    if not system.people.find(name):
        try:
            system.people.make(name, boss=boss)
        except ConfigurationError as exc:
            system.note("cloud-init", exc.message, 4)
            return
    account = system.account(name)
    for group in groups:
        system.people.groups.setdefault(group, 1000 + len(system.people.groups))
        if group not in account.groups:
            account.groups.append(group)
    system.make_home(account)
    if name not in computer.logins.names:
        computer.logins.add(name, privilege=15 if boss else 1)
    if keys:
        path = f"{account.home}/.ssh/authorized_keys"
        own = computer.files.own
        own.folders_to(f"{account.home}/.ssh")
        own.own(f"{account.home}/.ssh", name, account.group, 0o700)
        computer.files.keep(path, "".join(f"{str(k).strip()}\n" for k in keys))
        own.own(path, name, account.group, 0o600)


class Setup:
    """Packages and commands take time, so they wait until the clock stands still, as the jobs of cron do."""

    def __init__(self, computer: "PC", commands: "list[str]", log: "list[str]", final: str, source: str) -> None:
        self.computer, self.commands, self.log, self.final, self.source, self.tries = computer, commands, log, final, source, 0

    def work(self) -> None:
        d = self.computer
        if not d.powered or not d.network:
            return
        waiting = self.commands and any(name not in d.interfaces or not d[name].address for name in list(d.dhcp_clients)[:1])
        if waiting and self.tries < 30:  # the network comes up first
            self.tries += 1
            d.clock.after(1.0, d.network.jobs.append, self)
            return
        out = list(self.log)
        if self.commands:
            terminal = d.terminal()
            terminal.become("root")  # type: ignore[attr-defined]
            for command in self.commands:
                try:
                    said = terminal.execute(command)
                except SpectreError as exc:
                    said = exc.message
                out += [said] if said else []
            terminal.close()
        up = d.clock.now - d.system.booted
        out.append(self.final.rstrip("\n") or f"Cloud-init v. 24.1 finished at {d.wall.date():%a, %d %b %Y %H:%M:%S +0000}. Datasource {self.source}.  Up {up:.2f} seconds")
        d.files.own.folders_to("/var/log")
        d.files.keep("/var/log/cloud-init-output.log", "\n".join(out) + "\n")
        d.system.note("cloud-init", f"Cloud-init finished. Up {up:.2f} seconds")


__all__ = ["Setup", "first_start", "read_user_data"]
