"""The Windows command prompt: cmd.exe with its own rules for lines, files, services and accounts.

The words in its answers were written from what is known about Windows, and not compared with the real one.
"""
from __future__ import annotations

import fnmatch
import posixpath
import re
import zlib
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

from .. import layout
from ..addresses import is_any, to_any, to_any_network
from ..computer import Process, terminal_name
from ..errors import DeniedError, FileError, NoFileError, RouteError, ServiceError, SpectreError, TerminalError
from .disk import reason
from .editor import edit
from .powershell import PowerShell
from .shell import Exact, Io

if TYPE_CHECKING:
    from ..people import Account
    from .host import HostTerminal
    from .unix_files import Table

BAD = "The syntax of the command is incorrect."
DENIED, MISSING, NO_PATH = "Access is denied.", "The system cannot find the file specified.", "The system cannot find the path specified."
DONE = "The command completed successfully."


class Trouble(TerminalError):
    """What Windows says when something did not work, without the name of the command."""
    code = "terminal.windows"


def words(line: str) -> "list[str]":
    """Only double quotes keep words together."""
    return [w.replace('"', "") for w in re.findall(r'(?:"[^"]*"?|[^\s"])+', line)]


def said(error: SpectreError) -> str:
    """The same trouble in the words of Windows."""
    if isinstance(error, Trouble):
        return error.message
    why = reason(error)
    return {"Permission denied": DENIED, "Operation not permitted": DENIED, "No such file or directory": MISSING, "Is a directory": DENIED,
            "File exists": "Cannot create a file when that file already exists.", "Directory not empty": "The directory is not empty.",
            "No space left on device": "There is not enough space on the disk."}.get(why, error.message)


class Cmd:
    """One window. ``shell`` is "cmd" or "ps" (PowerShell)."""

    SHARED = ("ping", "tracert", "pathping", "ipconfig", "arp", "netstat", "nslookup", "getmac", "lpr", "curl", "certutil", "nmap", "iperf3",
              "ffplay", "dig", "wg", "wg-quick", "ssh", "telnet", "ssh-keygen", "scp", "sftp", "w32tm", "wget", "showmount", "snmpwalk", "snmpget",
              "snmpset", "multipass", "aws", "Test-NetConnection", "test-netconnection", "tnc", "grep")
    INSIDE = ("dir", "cd", "chdir", "type", "copy", "move", "ren", "rename", "del", "erase", "md", "mkdir", "rd", "rmdir", "set", "echo", "ver",
              "date", "time", "vol", "pushd", "popd", "title", "rem", "start", "cls", "exit", "call", "path", "pause", "assoc", "color", "verify", "help")

    def __init__(self, terminal: "HostTerminal") -> None:
        self.t, self.d, self.disk = terminal, terminal.device, terminal.disk
        self.shell, self.level = "cmd", 0  # %ERRORLEVEL%
        self.variables: "dict[str, str]" = {}
        self.stack: "list[str]" = []
        self.deep: "list[str]" = []  # shells inside shells
        self.quiet = True
        self.arguments: "list[str]" = []
        self._turns = 0
        self.ps = PowerShell(self)

    @property
    def s(self) -> Any:
        return self.d.system

    @property
    def prompt(self) -> str:
        where = self.t.shown(self.t.cwd)
        return f"PS {where}> " if self.shell == "ps" else f"{where}>"

    def commands(self) -> "Table":
        return {
            "dir": (self.dir, "list files (/b names only, /a hidden ones too, /s with folders inside, /o:s by size)"),
            "cd": (self.cd, "go to another folder, or show which one this is (/d with the drive)"), "chdir": (self.cd, "the same"),
            "type": (self.type, "show a file"), "more": (self.more, "the same, or what comes through a pipe"),
            "copy": (self.copy, "copy files"), "xcopy": (self.xcopy, "copy files and folders (/s /e)"),
            "robocopy": (self.robocopy, "copy a whole folder (robocopy FROM TO /e)"),
            "move": (self.move, "move files"), "ren": (self.ren, "rename files"), "rename": (self.ren, "the same"),
            "del": (self.delete, "delete files (/s in folders inside, /q without asking)"), "erase": (self.delete, "the same"),
            "md": (self.md, "make a folder, with those above it"), "mkdir": (self.md, "the same"),
            "rd": (self.rd, "delete a folder (/s /q with all that is in it)"), "rmdir": (self.rd, "the same"),
            "tree": (self.tree, "draw a folder (/f with files)"), "attrib": (self.attrib, "read-only and hidden files (attrib +r FILE)"),
            "icacls": (self.icacls, "who may use a file (icacls FILE /grant ann:R)"), "takeown": (self.takeown, "make a file yours (/f FILE)"),
            "fc": (self.fc, "what is different between two files"), "mklink": (self.mklink, "another name for a file (mklink NAME FILE, /d folder)"),
            "echo": (self.echo, "repeat some text (echo TEXT > FILE)"), "set": (self.set, "show or set variables (set NAME=VALUE)"),
            "setx": (self.setx, "set a variable for good"), "path": (lambda _: "PATH=" + self.get("PATH"), "where programs are looked for"),
            "find": (self.find, 'lines with a text (find "TEXT" FILE, /i /v /c /n)'),
            "findstr": (self.findstr, "the same with patterns (/i /v /n /c:\"TWO WORDS\" /r /s)"),
            "sort": (self.sort, "put lines in order (/r backwards)"), "clip": (lambda _: self.t.take_input() and "", "copy text, here to nowhere"),
            "where": (self.where, "where a program is"), "ver": (lambda _: f"\nMicrosoft Windows [Version {layout.KERNEL['windows']}.1]", "the version of Windows"),
            "vol": (self.vol, "the name of a disk"), "date": (self.date, "the date (/t)"), "time": (self.time, "the time (/t)"),
            "hostname": (self.hostname, "the name of this computer"), "whoami": (self.whoami, "show who you are (/groups, /all)"),
            "systeminfo": (self.systeminfo, "about this computer"), "tasklist": (self.tasklist, "what runs now (/svc, /v, /fi \"IMAGENAME eq X\")"),
            "taskkill": (self.taskkill, "end a program (taskkill /pid 1234 /f, /im notepad.exe)"),
            "sc": (self.sc, "services (sc query, sc stop NAME, sc start NAME, sc config NAME start= disabled, sc qc NAME)"),
            "net": (self.net, "net user, net localgroup, net start, net stop, net accounts"),
            "netsh": (self.netsh, "network settings (netsh interface ip show config, netsh wlan, netsh winhttp)"),
            "route": (self.route, "the routing table (route print, add, delete, -p for good)"),
            "reg": (self.reg, "look into the registry, where the network settings are (reg query KEY /s)"),
            "shutdown": (self.shutdown, "switch it off, or start it again (/s /r /t 0, /a stops that)"),
            "runas": (self.runas, "do something as somebody else (runas /user:ann cmd)"),
            "query": (lambda args: self.quser(args[1:]) if args[:1] == ["user"] else self._use("query user"), "who is signed in (query user)"),
            "quser": (self.quser, "the same"), "logoff": (lambda _: self.t._exit([]), "leave"),
            "mount": (self.mount, "use a shared folder (mount \\\\HOST\\SHARE Z:)"), "umount": (self.umount, "stop using it (umount Z:)"),
            "winget": (self.winget, "programs: winget search, install, list, uninstall"),
            "powershell": (lambda args: self._other("ps", args), "go on in PowerShell (powershell -Command \"...\")"),
            "pwsh": (lambda args: self._other("ps", args), "the same"), "cmd": (lambda args: self._other("cmd", args), "go on in the command prompt (cmd /c COMMAND)"),
            "notepad": (lambda args: edit(self.t, "notepad", args), "change a file, line by line (see docs/systems.md)"),
            "timeout": (self.timeout, "wait so many seconds (timeout /t 5)"), "pushd": (self.pushd, "go to a folder, and remember this one"),
            "popd": (self.popd, "go back to it"), "start": (self.start_, "run a program (/b in the background)"),
            "title": (lambda _: "", "the name of the window"), "vmconnect": (self.vmconnect, "the screen of a virtual machine (vmconnect localhost NAME)"), "color": (lambda _: "", "its colours"), "rem": (lambda _: "", "a note"),
            "pause": (lambda _: "Press any key to continue . . .", "wait for a key"), "chcp": (lambda _: "Active code page: 437", "the code page"),
            "driverquery": (lambda _: "\nModule Name  Display Name           Driver Type\n============ ====================== =============\n"
                                      "e1i68x64     Spectre Network Card   Kernel", "the drivers"),
        }

    @staticmethod
    def _use(text: str) -> str:
        raise Trouble(f"use: {text}")

    # --- a line ------------------------------------------------------------------------------------
    def start(self, line: str) -> str:
        """Somebody typed this."""
        screen: "list[str]" = []
        io = Io(None, screen, screen)
        if self.shell == "ps":
            self.ps.run(line, io)
        else:
            self._turns = 0
            self._line(line, io)
        return "".join(screen)

    def inner(self, args: "list[str]") -> str:
        out: "list[str]" = []
        io = Io(self.t.stdin, out, out)
        self._run(" ".join(f'"{a}"' if " " in a else a for a in args), io)
        return "".join(out)

    def back(self) -> bool:
        """"exit" in a shell that was opened from another one."""
        if not self.deep:
            return False
        self.shell = self.deep.pop()
        return True

    def vmconnect(self, args: "list[str]") -> str:
        """The window of Hyper-V, as text."""
        from .console import Seat
        if self.d.vms.feature not in ("on", "leaving"):
            raise Trouble("'vmconnect' is not recognized as an internal or external command,\noperable program or batch file.")
        machine = next((m for m in self.d.vms.of("hyperv") if args[1:] and m.name.lower() == args[1].lower()), None)
        if not machine:
            raise Trouble("use: vmconnect localhost NAME" if len(args) < 2 else f"The virtual machine '{args[1]}' was not found on this computer.")
        if not machine.running:
            raise Trouble(f"The virtual machine '{machine.name}' is turned off. To start it: Start-VM {machine.name}")
        said = f"Connected to {machine.name}. ^] closes the window.\n"
        return said + self.t._visit(Seat(machine), "")  # type: ignore[arg-type]

    def _other(self, shell: str, args: "list[str]") -> str:
        flag = next((n for n, a in enumerate(args) if a.lower() in ("/c", "/k", "-c", "-command", "-file", "-f")), None)
        if flag is not None or shell == "ps" and args and not args[0].startswith("-"):
            text = " ".join(args[0 if flag is None else flag + 1:])
            io = Io(self.t.stdin, [], [])
            io.err = io.out
            if shell == "ps":
                if flag is not None and args[flag].lower() in ("-file", "-f"):
                    bypass = any(a.lower() in ("bypass", "unrestricted", "remotesigned") for a in args)
                    self.ps.file(args[flag + 1], args[flag + 2:], io, bypass)
                else:
                    self.ps.run(text, io)
            else:
                self._line(text, io)
            return Exact("".join(io.out))
        self.deep.append(self.shell)
        self.shell = shell
        return "Windows PowerShell\nSimulated by spectre-net. \"exit\" goes back." if shell == "ps" else \
            f"Microsoft Windows [Version {layout.KERNEL['windows']}.1]\nSimulated by spectre-net."

    def get(self, name: str) -> str:
        """%NAME%. Empty when there is none."""
        who, up, now = self.t.account, name.upper(), self.d.wall.date()
        home = self.t.shown(who.home) if who.home else "C:\\Windows\\System32"
        for known in (self.variables, self.s.variables):
            found = next((v for k, v in known.items() if k.upper() == up), None)
            if found is not None:
                return found
        proxy = self.t.proxy_text()
        return {"USERNAME": who.name, "USERPROFILE": home, "HOMEDRIVE": "C:", "HOMEPATH": home[2:], "COMPUTERNAME": self.d.hostname.upper()[:15],
                "USERDOMAIN": self.d.hostname.upper()[:15], "SYSTEMROOT": "C:\\WINDOWS", "WINDIR": "C:\\WINDOWS", "SYSTEMDRIVE": "C:", "OS": "Windows_NT",
                "PATH": "C:\\WINDOWS\\system32;C:\\WINDOWS;C:\\WINDOWS\\System32\\OpenSSH\\", "TEMP": home + "\\AppData\\Local\\Temp",
                "TMP": home + "\\AppData\\Local\\Temp", "APPDATA": home + "\\AppData\\Roaming", "LOCALAPPDATA": home + "\\AppData\\Local",
                "PROGRAMFILES": "C:\\Program Files", "PROGRAMDATA": "C:\\ProgramData", "PUBLIC": "C:\\Users\\Public", "COMSPEC": "C:\\WINDOWS\\system32\\cmd.exe",
                "PATHEXT": ".COM;.EXE;.BAT;.CMD;.PS1", "NUMBER_OF_PROCESSORS": str(self.s.hardware.cores), "PROCESSOR_ARCHITECTURE": "AMD64",
                "CD": self.t.shown(self.t.cwd), "ERRORLEVEL": str(self.level), "DATE": f"{now:%a %m/%d/%Y}", "TIME": f"{now.hour:>2}:{now:%M:%S}.00",
                "RANDOM": str(self.d.clock.random.randrange(32768)) if up == "RANDOM" else "", "HTTP_PROXY": proxy or "", "HTTPS_PROXY": proxy or ""}.get(up, "")

    def names(self) -> "list[str]":
        return sorted({"APPDATA", "COMPUTERNAME", "COMSPEC", "HOMEDRIVE", "HOMEPATH", "LOCALAPPDATA", "NUMBER_OF_PROCESSORS", "OS", "PATH", "PATHEXT",
                       "PROCESSOR_ARCHITECTURE", "PROGRAMDATA", "PROGRAMFILES", "PUBLIC", "SYSTEMDRIVE", "SYSTEMROOT", "TEMP", "TMP", "USERDOMAIN", "USERNAME",
                       "USERPROFILE", "WINDIR", *self.variables, *self.s.variables}, key=str.lower)

    def _filled(self, line: str) -> str:
        """Put in %NAME%, %NAME:old=new%, %NAME:~0,3% and %1."""
        def one(m: "re.Match[str]") -> str:
            if not self.arguments and not m[3]:
                return m[0]
            if m[1] is not None:
                n = int(m[1])
                return self.arguments[n] if n < len(self.arguments) else ""
            if m[2] is not None:
                return " ".join(self.arguments[1:])
            value = self.get(m[3])
            if not value:
                return m[0] if not self.arguments else ""
            if m[4]:
                cut = re.fullmatch(r":~(-?\d+)(?:,(-?\d+))?", m[4])
                if cut:
                    value = value[int(cut[1]):]
                    return value[:int(cut[2])] if cut[2] else value
                old, _, new = m[4][1:].partition("=")
                return re.sub(re.escape(old), lambda _: new, value, flags=re.I)
            return value
        if self.arguments:
            line = line.replace("%%", "\x02")
        return re.sub(r"%(?:(\d)|(\*)|([A-Za-z_(][^%:=\s]*)(:[^%]+)?%)", one, line).replace("\x02", "%")

    def _line(self, line: str, io: Io) -> None:
        self._turns += 1
        if self._turns > 1000:
            raise Trouble("^C")
        self._steps(self._filled(line.strip().lstrip("@")), io)

    def _steps(self, line: str, io: Io) -> None:
        line = line.strip().lstrip("@")
        if re.match(r"(if|for)\b", line, re.I):
            getattr(self, "_" + line.split()[0].lower().partition("(")[0])(line, io)
            return
        good = True
        for link, part in _cut(line, ("&&", "||", "&")):
            if link == "&&" and not good or link == "||" and good:
                continue
            part = part.strip().lstrip("@")
            if not part or self._goal:
                continue
            if re.match(r"(if|for)\b", part, re.I):
                self._steps(part, io)
            else:
                self._pipe(part, io)
            good = not self.level
            if self.t.asking or self.t.away or self.t.closed or self.t.front is not self:
                return

    def _pipe(self, line: str, io: Io) -> None:
        parts = [p for _, p in _cut(line, ("|",))]
        if any(not p.strip() for p in parts):
            io.err.append(BAD + "\n")
            self.level = 255
            return
        said_ = io.stdin
        for n, part in enumerate(parts):
            out = io.out if n == len(parts) - 1 else []
            self._one(part, Io(said_, out, io.err))
            said_ = "".join(out)

    def _one(self, line: str, io: Io) -> None:
        """One command with its > and <."""
        line, files, io = line.strip(), [], Io(io.stdin, io.out, io.err)
        pattern = re.compile(r'("[^"]*"|\^.)|([12]?)(>>|>|<)\s*(&[12]|"[^"]*"|[^\s<>"]+)')
        bare, at, group = "", 0, ""
        if line.startswith("("):  # ( several commands ) > FILE
            deep = quoted = 0
            for n, c in enumerate(line):
                quoted ^= c == '"'
                deep += 0 if quoted else (c == "(") - (c == ")")
                if not deep:
                    group, line = line[1:n], line[n + 1:]
                    break
        for found in pattern.finditer(line):
            bare, at = bare + line[at:found.start()], found.end()
            if found[1]:
                bare += found[1]
                continue
            which, how, target = found[2], found[3], found[4].strip('"')
            if target.startswith("&"):
                if which == "2":
                    io.err = io.out
                else:
                    io.out = io.err
                continue
            try:
                if how == "<":
                    io.stdin = self.disk.read(target)
                    continue
                sink: "list[str]" = []
                if target.lower() != "nul":
                    self.disk.write(target, "", more=how == ">>", create=True)
                    files.append((target, sink))
            except SpectreError as exc:
                io.err.append(said(exc) + "\n")
                self.level = 1
                return
            if which == "2":
                io.err = sink
            else:
                io.out = sink
        bare += line[at:]
        if re.search(r'(?<!\^)[<>]', re.sub(r'"[^"]*"', "", bare)):
            io.err.append(BAD + "\n")
            self.level = 255
            return
        if group:
            self._steps(group, io)
        else:
            self._run(re.sub(r"\^(.)", r"\1", bare).rstrip(" ") if not re.match(r"echo", bare, re.I) else re.sub(r"\^(.)", r"\1", bare), io)
        for target, sink in files:
            if sink:
                self.disk.write(target, "".join(sink).replace("\n", "\r\n"), more=True)

    def _run(self, line: str, io: Io) -> None:
        found = re.match(r'"([^"]+)"|([^\s"/=,;]+|[^\s"]+)', line)
        if not found:
            return
        name, rest = found[1] or found[2], line[found.end():]
        low = name.lower()
        inside = re.match(r"(cd|chdir|md|rd|dir|type|echo|del|copy|set)([.\\/:(].*)", low)  # cd.. and echo.
        if inside and low not in self.t.commands and not self.disk.exists(name):
            low, rest = inside[1], name[len(inside[1]):] + rest
        low = low.removesuffix(".exe").removesuffix(".msc")
        t = self.t
        kept = t.io, t.running, t.to_screen, t.status
        t.io, t.status, t.running, t.to_screen = io, 0, low, io.screen
        try:
            if low == "goto":
                self._goal = rest.strip().lstrip(":").split()[0].lower() if rest.strip() else ""
            elif low == "call":
                self._run(rest.strip(), io)
                t.status = self.level
            elif low == "exit" and self.arguments:
                number = re.search(r"\d+", rest)
                self._goal, t.status = "eof", int(number[0]) if number else kept[3]
            elif re.fullmatch(r"[a-z]:", low):
                self._drive(low[0].upper())
            elif low in t.commands and not self.d.system.packages.missing(low) and (self.shell == "cmd" or low not in self.INSIDE):
                self.raw = rest
                out = t.commands[low][0](words(rest))
                if out:
                    io.out.append(out if isinstance(out, Exact) else out.rstrip("\n") + "\n")
                from .host import FAILED
                if not t.status and FAILED.search(out):
                    t.status = 1
            elif not self._file(name, words(rest), io):
                io.err.append(f"'{name}' is not recognized as an internal or external command,\noperable program or batch file.\n")
                t.status = 9009
        except (DeniedError, FileError, NoFileError) as exc:
            io.err.append(said(exc) + "\n")
            t.status = 1
        except SpectreError as exc:
            io.err.append((said(exc) if isinstance(exc, Trouble) or exc.code == "terminal.plain" or low not in self.SHARED else f"{low}: {exc.message}") + "\n")
            t.status = t.status or 1
        finally:
            self.level = t.status
            t.io, t.running, t.to_screen, t.status = kept

    def _drive(self, letter: str) -> None:
        if not self.d.files.is_folder(f"/{letter}:"):
            raise Trouble("The system cannot find the drive specified.")
        self.t.cwd = f"/{letter}:"

    # --- batch files ------------------------------------------------------------------------------------
    def _file(self, name: str, args: "list[str]", io: Io) -> bool:
        """Run a program or a batch file by its name. Without an ending, those of %PATHEXT% are tried."""
        for ending in ("", ".bat", ".cmd", ".ps1" if self.shell == "ps" else ".bat"):
            try:
                entry = self.disk.entry(name + ending)
            except SpectreError:
                continue
            if entry.folder:
                continue
            path = self.disk.path(name + ending).lower()
            if path.endswith(".ps1"):
                if self.shell == "ps":
                    self.ps.file(name + ending, args, io)
                else:
                    edit(self.t, "notepad", [name + ending])
                return True
            if not path.endswith((".bat", ".cmd")):
                return False
            self.batch(self.disk.read(name + ending), [name, *args], io)
            return True
        return False

    def batch(self, text: str, arguments: "list[str]", io: Io) -> None:
        kept, self.arguments, echo = self.arguments, arguments, True
        rows, at = _joined(text), 0
        spots = {row.strip()[1:].split()[0].lower(): n for n, row in enumerate(rows) if re.match(r"\s*:\w", row)}
        self.level = 0
        try:
            while at < len(rows):
                row = rows[at].strip()
                at += 1
                low = row.lstrip("@").strip().lower()
                if not low or low.startswith((":", "rem ")) or low == "rem":
                    continue
                if low == "echo off" or low == "echo on":
                    echo = low == "echo on"
                    continue
                if echo and not row.startswith("@"):
                    io.out.append(f"\n{self.prompt}{self._filled(row)}\n")
                if low.startswith(("setlocal", "endlocal")):
                    continue
                self._goal = ""
                self._line(row, io)
                if re.match(r"exit\b", low) or self._goal == "eof":
                    break
                if self._goal:
                    if self._goal not in spots:
                        io.err.append(f"The system cannot find the batch label specified - {self._goal}\n")
                        break
                    at = spots[self._goal]
                if self.t.asking or self.t.away:
                    break
        except Trouble as exc:
            io.err.append(exc.message + "\n")
        finally:
            self.arguments = kept

    _goal = ""

    def _if(self, line: str, io: Io) -> None:
        found = re.match(r'if\s+(/i\s+)?(not\s+)?(?:(exist)\s+("[^"]*"|\S+)|(errorlevel)\s+(\d+)|(defined)\s+(\S+)|'
                         r'("[^"]*"|[^\s=]+)\s*(==|\s(?:equ|neq|lss|leq|gtr|geq)\s)\s*("[^"]*"|\S+))\s*(.*)', line, re.I | re.S)
        if not found:
            raise Trouble(BAD)
        if found[3]:
            true = bool(self._match(found[4].strip('"'))) if re.search("[*?]", found[4]) else self.disk.exists(found[4].strip('"'))
        elif found[5]:
            true = self.level >= int(found[6])
        elif found[7]:
            true = bool(self.get(found[8]))
        else:
            a, b, how = found[9], found[11], found[10].strip().lower()
            if found[1]:
                a, b = a.lower(), b.lower()
            x, y = (int(a), int(b)) if re.fullmatch(r"-?\d+", a) and re.fullmatch(r"-?\d+", b) and how != "==" else (a, b)  # type: ignore[assignment]
            true = {"==": x == y, "equ": x == y, "neq": x != y, "lss": x < y, "leq": x <= y, "gtr": x > y, "geq": x >= y}[how]  # type: ignore[operator]
        yes, no = _else(found[12])
        chosen = yes if true != bool(found[2]) else no
        if chosen:
            self._steps(_open(chosen), io)

    def _for(self, line: str, io: Io) -> None:
        found = re.match(r'for\s+(?:/([lfdr])\s+)?("[^"]*"\s+)?%(\w)\s+in\s*\((.*?)\)\s*do\s+(.*)', line, re.I | re.S)
        if not found:
            raise Trouble(BAD)
        kind, opts, name, inside, body = (found[1] or "").lower(), found[2] or "", found[3], found[4].strip(), _open(found[5])
        rows: "list[dict[str, str]]" = []
        if kind == "l":
            numbers = [int(n) for n in re.findall(r"-?\d+", inside)]
            if len(numbers) != 3 or not numbers[1]:
                raise Trouble(BAD)
            rows = [{name: str(n)} for n in range(numbers[0], numbers[2] + (1 if numbers[1] > 0 else -1), numbers[1])][:1000]
        elif kind == "f":
            known = dict(re.findall(r"(\w+)=(\S*?)(?=\s+\w+=|\"|$)", opts))
            if inside.startswith("'"):
                sink = Io(None, [], [])
                self._steps(inside.strip("'"), sink)
                text = "".join(sink.out)
            else:
                text = inside.strip('"') if inside.startswith('"') else self.disk.read(inside)
            for row in text.splitlines()[int(known.get("skip", 0)):]:
                cells = re.split(f"[{re.escape(known['delims'])}]+", row) if known.get("delims") else row.split()
                if not row.strip():
                    continue
                wanted = known.get("tokens", "1")
                out = {}
                for n, token in enumerate(wanted.split(",")):
                    value = row if token == "*" else cells[int(token) - 1] if token.isdigit() and len(cells) >= int(token) else ""
                    out[chr(ord(name) + n)] = value
                rows.append(out)
        else:
            for word in words(inside.replace(",", " ")):
                rows += [{name: m} for m in (self._match(word) or []) if kind != "d" or self.disk.is_folder(m)] if re.search("[*?]", word) else [{name: word}]
        for values in rows:
            self._turns += 1
            self._steps(re.sub(r"%(~[a-z]*)?([A-Za-z])(?![\w%]*%)", lambda m: (self._part(values[m[2]], m[1]) if m[2] in values else m[0]), body), io)

    def _part(self, value: str, how: "str | None") -> str:
        """%~nI and the others: parts of a name."""
        if not how:
            return value
        path = self.t.shown(self.disk.path(value))
        folder, _, name = path.rpartition("\\")
        base, dot, end = name.rpartition(".")
        known = {"f": path, "d": path[:2], "p": folder[2:] + "\\", "n": base if dot else name, "x": dot + end if dot else ""}
        return "".join(known.get(c, "") for c in how[1:]) or value.strip('"')

    # --- files --------------------------------------------------------------------------------------------------
    def _flags(self, args: "list[str]") -> "tuple[list[str], list[str]]":
        """/a /b and the names. A name can start with / only when it is a path."""
        flags = [a.lower()[1:] for a in args if a.startswith("/")]
        flags = [f for some in flags for f in (some.split("/"))]
        return flags, [a for a in args if not a.startswith("/")]

    def _match(self, name: str) -> "list[str]":
        """The files that a name with * or ? stands for, or the name itself."""
        folder, _, pattern = name.replace("/", "\\").rpartition("\\")
        if not re.search("[*?]", pattern):
            return [name] if self.disk.exists(name) else []
        pattern = "*" if pattern == "*.*" else pattern
        before = folder + "\\" if "\\" in name.replace("/", "\\") else ""
        return [before + e.name for e in self.disk.list(before or ".") if fnmatch.fnmatchcase(e.name.lower(), pattern.lower())]

    def _volume(self, path: str = "/C:") -> str:
        number = zlib.crc32(self.d.name.encode() + path[1:2].encode())
        return f" Volume in drive {path[1]} has no label.\n Volume Serial Number is {number >> 16:04X}-{number & 0xffff:04X}"

    def vol(self, _: "list[str]") -> str:
        return self._volume(self.t.cwd)

    def _hidden(self, path: str) -> bool:
        return self.d.files.real(path) in self.marks("h")

    def marks(self, letter: str) -> "set[str]":
        """Files with the hidden or read-only mark. They are kept in the group bits that Windows itself does not use here."""
        bit = {"h": 0o2000, "r": 0o4000}[letter]
        return {p for p, f in self.d.files.own.facts.items() if f.mode & bit}

    def dir(self, args: "list[str]") -> str:
        flags, names = self._flags(args)
        out: "list[str]" = []
        order = next((f.partition("o")[2].strip(":") for f in flags if f.startswith("o")), "n")
        everything = any(f.startswith("a") for f in flags)
        kinds = next((f[1:].strip(":") for f in flags if f.startswith("a")), "")

        def show(name: str) -> "tuple[int, int]":
            pattern, place = "", name
            if re.search("[*?]", name) or not self.disk.is_folder(name):
                if not re.search("[*?]", name) and not self.disk.exists(name):
                    raise Trouble((self._volume(self.disk.path(name)) + "\n\n Directory of " + self.t.shown(posixpath.dirname(self.disk.path(name)))
                                   + "\n\nFile Not Found") if self.disk.is_folder(self.t.shown(posixpath.dirname(self.disk.path(name)))) else NO_PATH)
                place, _, pattern = name.replace("/", "\\").rpartition("\\")
                place = place + "\\" if "\\" in name.replace("/", "\\") else "."
            path = self.disk.path(place)
            everyone = self.disk.list(place)
            found = [e for e in everyone if (not pattern or fnmatch.fnmatchcase(e.name.lower(), ("*" if pattern == "*.*" else pattern).lower()))
                     and (everything or not self._hidden(posixpath.join(path, e.name)) and e.name != "AppData" and e.name != "ProgramData")
                     and ("d" not in kinds.replace("-d", "") or e.folder) and ("-d" not in kinds or not e.folder)]
            keys = {"n": lambda e: e.name.lower(), "s": lambda e: e.size, "d": lambda e: e.changed, "e": lambda e: e.name.rpartition(".")[2].lower(),
                    "g": lambda e: (not e.folder, e.name.lower())}
            found.sort(key=keys.get(order.strip("-")[:1], keys["n"]), reverse=order.startswith("-"))  # type: ignore[arg-type]
            files, size = [e for e in found if not e.folder], sum(e.size for e in found if not e.folder)
            if "b" in flags:
                out.extend((self.t.shown(posixpath.join(path, e.name)) if "s" in flags else e.name) for e in found)
            elif found or not pattern:
                if not out or "s" not in flags:
                    out.append(self._volume(path) + "\n")
                out.append(f" Directory of {self.t.shown(path)}\n")
                dots = [(n, self.disk.entry(place).changed) for n in (".", "..") if not pattern and path.count("/") > 1]
                out.extend(f"{self._stamp(when)}    <DIR>          {n}" for n, when in dots)
                out.extend(f"{self._stamp(e.changed)}    " + (f"<{'SYMLINK' if e.link else 'DIR'}>".ljust(15) if e.folder or e.link else f"{e.size:>14,} ") + e.name
                           + f" [{e.link}]" * bool(e.link) for e in found)
                out.append(f"{len(files):>16} File(s) {size:>14,} bytes")
                if "s" in flags:
                    out.append("")
                else:
                    total, used = self.d.files.own.size, self.d.files.own.used
                    out.append(f"{len(found) - len(files) + len(dots):>16} Dir(s)  {total - used:,} bytes free")
            count = [len(files), size]
            if "s" in flags:
                for e in everyone:
                    if e.folder and (everything or e.name != "AppData"):
                        inside = show(self.t.shown(posixpath.join(path, e.name)) + ("\\" + pattern if pattern else ""))
                        count = [count[0] + inside[0], count[1] + inside[1]]
            if pattern and not found and "s" not in flags:
                raise Trouble("File Not Found" if "b" in flags else self._volume(path) + f"\n\n Directory of {self.t.shown(path)}\n\nFile Not Found")
            return count[0], count[1]
        for name in names or ["."]:
            files, size = show(name)
            if "s" in flags and "b" not in flags:
                out.append(f"     Total Files Listed:\n{files:>16} File(s) {size:>14,} bytes")
        return "\n".join(out)

    @staticmethod
    def _stamp(when: float) -> str:
        return f"{datetime.fromtimestamp(max(when, 0), timezone.utc):%m/%d/%Y  %I:%M %p}"

    def cd(self, args: "list[str]") -> str:
        names = [a for a in args if a.lower() != "/d"]
        if not names:
            return self.t.shown(self.t.cwd)
        target = " ".join(names)
        path = self.disk.path(target)
        if re.fullmatch("[A-Za-z]:", target):
            return self.t.shown(self.t.cwd) if path[:3] == self.t.cwd[:3] else target
        if path == "/":
            path = self.t.cwd[:3]
        if not self.disk.is_folder(target) and path != self.t.cwd[:3]:
            raise Trouble("The directory name is invalid." if self.disk.exists(target) else NO_PATH)
        if not self.disk.files.may(path, "x"):
            raise Trouble(DENIED)
        if path[:3] != self.t.cwd[:3] and len(names) == len(args):
            return ""  # without /d, the other drive only remembers it
        self.t.cwd = self.d.files.real(path)
        return ""

    def pushd(self, args: "list[str]") -> str:
        before = self.t.cwd
        self.cd(["/d", *args])
        self.stack.append(before)
        return ""

    def popd(self, _: "list[str]") -> str:
        if self.stack:
            self.t.cwd = self.stack.pop()
        return ""

    def type(self, args: "list[str]") -> str:
        out = []
        for name in args or [self._use("type FILE")]:
            found = self._match(name)
            if not found:
                raise Trouble(MISSING)
            for one in found:
                out.append((f"\n{one}\n\n\n" if len(args) > 1 or len(found) > 1 else "") + self.disk.read(one))
        return Exact("".join(t if t.endswith("\n") or not t else t + "\n" for t in out))

    def more(self, args: "list[str]") -> str:
        names = self._flags(args)[1]
        return self.type(names) if names else Exact(self.t.take_input())

    def _target(self, source: str, target: str) -> str:
        if self.disk.is_folder(target):
            return target.rstrip("\\/") + "\\" + posixpath.basename(self.disk.path(source))
        if "*" in target:
            base = posixpath.basename(self.disk.path(source))
            stem, dot, end = base.rpartition(".")
            folder, _, name = target.replace("/", "\\").rpartition("\\")
            left, _, right = name.partition(".")
            new = left.replace("*", stem if dot else base) + ("." + right.replace("*", end) if right else "")
            return (folder + "\\" if folder else "") + new
        return target

    def copy(self, args: "list[str]") -> str:
        _, names = self._flags(args)
        if not names:
            raise Trouble(BAD)
        if "+" in " ".join(names):
            *sources, target = re.split(r"\s*\+\s*|\s+", " ".join(names))
            self.disk.write(target, "".join(self.disk.read(s) for s in sources).replace("\n", "\r\n"))
            return "\n".join([*sources, "        1 file(s) copied."])
        sources, target = self._match(names[0]), names[1] if names[1:] else "."
        if not sources:
            raise Trouble(MISSING)
        if self.disk.is_folder(names[0]):
            names[0] += "\\*"
            sources = self._match(names[0])
        sources = [s for s in sources if not self.disk.is_folder(s)]
        if len(sources) > 1 and not self.disk.is_folder(target) and "*" not in target:
            raise Trouble(NO_PATH)
        for source in sources:
            new = self._target(source, target)
            if self.disk.path(new).lower() == self.disk.path(source).lower():
                raise Trouble("The file cannot be copied onto itself.\n        0 file(s) copied.")
            self._path_there(new)
            self.disk.copy(source, new)
        return "\n".join([*(sources if "*" in names[0] or "?" in names[0] else []), f"{len(sources):>9} file(s) copied."])

    def _path_there(self, name: str) -> None:
        if not self.d.files.is_folder(posixpath.dirname(self.disk.path(name))):
            raise Trouble(NO_PATH)

    def _deep_copy(self, source: str, target: str, empty: bool = True) -> "list[str]":
        out = []
        if not self.disk.is_folder(target):
            self.md([target])
        for e in self.disk.list(source):
            a, b = source.rstrip("\\") + "\\" + e.name, target.rstrip("\\") + "\\" + e.name
            if e.folder:
                if empty or self.disk.list(a):
                    out += self._deep_copy(a, b, empty)
            else:
                self.disk.copy(a, b)
                out.append(a)
        return out

    def xcopy(self, args: "list[str]") -> str:
        flags, names = self._flags(args)
        if len(names) < 1:
            raise Trouble("Invalid number of parameters\n0 File(s) copied")
        source, target = names[0], names[1] if names[1:] else "."
        if not self._match(source):
            raise Trouble(f"File not found - {source}\n0 File(s) copied")
        if self.disk.is_folder(source) and {"s", "e"} & set(flags):
            done = self._deep_copy(source, target, "e" in flags)
        else:
            done = [s for s in self._match(source + "\\*" if self.disk.is_folder(source) else source) if not self.disk.is_folder(s)]
            for one in done:
                self.disk.copy(one, self._target(one, target))
        return "\n".join([*done, f"{len(done)} File(s) copied"])

    def robocopy(self, args: "list[str]") -> str:
        flags, names = self._flags(args)
        if len(names) < 2:
            self._use("robocopy FROM TO [/e]")
        if not self.disk.is_folder(names[0]):
            self.t.status = 16
            return f"ERROR 2 (0x00000002) Accessing Source Directory {self.t.shown(self.disk.path(names[0]))}\\\n{MISSING}"
        done = self._deep_copy(names[0], names[1]) if {"e", "s", "mir"} & set(flags) else self.copy([names[0] + "\\*", names[1]]).splitlines()[:-1]
        self.t.status = int(bool(done))
        line = "-" * 79
        return f"{line}\n   ROBOCOPY     ::     Robust File Copy for Windows\n{line}\n\n   Source : {self.t.shown(self.disk.path(names[0]))}\\\n" \
               f"     Dest : {self.t.shown(self.disk.path(names[1]))}\\\n\n" + "\n".join(f"\t    New File  \t\t{d}" for d in done) + f"\n\n   Files : {len(done)} copied\n{line}"

    def move(self, args: "list[str]") -> str:
        _, names = self._flags(args)
        if not names:
            raise Trouble(BAD)
        sources, target = self._match(names[0]), names[1] if names[1:] else "."
        if not sources:
            raise Trouble(MISSING)
        folders = 0
        for source in sources:
            folders += self.disk.is_folder(source)
            self._path_there(target)
            try:
                self.t._files.move(source, self._target(source, target))
            except TerminalError as exc:
                raise Trouble(DENIED if "directory" in exc.message else exc.message) from None
        return f"{len(sources):>9} {'dir' if folders else 'file'}(s) moved."

    def ren(self, args: "list[str]") -> str:
        if len(args) != 2 or "\\" in args[1] or "/" in args[1]:
            raise Trouble(BAD)
        sources = self._match(args[0])
        if not sources:
            raise Trouble(MISSING)
        for source in sources:
            folder = posixpath.dirname(self.disk.path(source))
            new = self.t.shown(posixpath.join(folder, self._target(source, args[1]).rpartition("\\")[2] if "*" in args[1] else args[1]))
            if self.disk.exists(new) and self.disk.path(new).lower() != self.disk.path(source).lower():
                raise Trouble("A duplicate file name exists, or the file\ncannot be found.")
            self.t._files.move(source, new)
        return ""

    def delete(self, args: "list[str]") -> str:
        flags, names = self._flags(args)
        if not names:
            raise Trouble(BAD)
        for name in names:
            if self.disk.is_folder(name):
                name += "\\*"
            found = [n for n in self._match(name) if not self.disk.is_folder(n)]
            if "s" in flags:
                top, _, pattern = name.replace("/", "\\").rpartition("\\")
                found = [n for n, e in self.disk.walk(top or ".") if not e.folder and fnmatch.fnmatchcase(posixpath.basename(n).lower(), pattern.lower())]
            if not found and not re.search("[*?]", name):
                raise Trouble(f"Could Not Find {self.t.shown(self.disk.path(name))}")
            for one in found:
                if self.d.files.real(self.disk.path(one)) in self.marks("r") and "f" not in flags:
                    raise Trouble(f"{self.t.shown(self.disk.path(one))}\n{DENIED}")
                self.disk.remove(one)
        return ""

    def md(self, args: "list[str]") -> str:
        for name in self._flags(args)[1] or [self._use("md FOLDER")]:
            path = self.disk.path(name)
            if self.disk.exists(name):
                raise Trouble(f"A subdirectory or file {name} already exists.")
            todo = [path]
            while not self.d.files.is_folder(posixpath.dirname(todo[0])) and todo[0].count("/") > 1:
                todo.insert(0, posixpath.dirname(todo[0]))
            for step in todo:
                self.disk.make_folder(step)
        return ""

    def rd(self, args: "list[str]") -> str:
        flags, names = self._flags(args)
        for name in names or [self._use("rd [/s /q] FOLDER")]:
            if not self.disk.is_folder(name):
                raise Trouble("The directory name is invalid." if self.disk.exists(name) else MISSING)
            if (self.t.cwd + "/").lower().startswith(self.d.files.real(self.disk.path(name)).lower() + "/"):
                raise Trouble("The process cannot access the file because it is being used by another process.")
            if "s" not in flags:
                if self.disk.list(name):
                    raise Trouble("The directory is not empty.")
                self.disk.remove(name)
            elif "q" in flags:
                self.t._files._remove(name)
            else:
                self.t._ask(f"{name}, Are you sure (Y/N)? ", lambda word, name=name: self.t._files._remove(name) if word.strip().lower()[:1] == "y" else "")
        return ""

    def tree(self, args: "list[str]") -> str:
        flags, names = self._flags(args)
        out: "list[str]" = []
        line = {"down": "|", "last": "\\---", "more": "+---"} if "a" in flags else {"down": "│", "last": "└───", "more": "├───"}

        def visit(place: str, before: str) -> None:
            inside = [e for e in self.disk.list(place) if e.name != "AppData"]
            folders = sorted((e for e in inside if e.folder), key=lambda e: e.name.lower())
            if "f" in flags:
                files = [e for e in inside if not e.folder]
                out.extend(f"{before}{line['down'] if folders else ' '}   {e.name}" for e in files)
                out.extend([f"{before}{line['down'] if folders else ' '}   ".rstrip()] * bool(files))
            for n, e in enumerate(folders):
                last = n == len(folders) - 1
                out.append(f"{before}{line['last' if last else 'more']}{e.name}")
                try:
                    visit(place.rstrip("\\") + "\\" + e.name, before + (" " if last else line["down"]) + "   ")
                except SpectreError:
                    pass
        place = names[0] if names else "."
        if not self.disk.is_folder(place):
            raise Trouble(f"Invalid path - {self.t.shown(self.disk.path(place))[2:].upper()}")
        visit(place, "")
        number = self._volume(self.disk.path(place)).rpartition(" ")[2]
        return "\n".join(["Folder PATH listing", f"Volume serial number is {number}", self.t.shown(self.disk.path(place)).upper() if names else "C:.",
                          *(out or ["No subfolders exist", ""])])

    def attrib(self, args: "list[str]") -> str:
        changes, names = [a.lower() for a in args if a[:1] in "+-"], [a for a in args if a[:1] not in "+-/"]
        own, out = self.d.files.own, []
        for name in names or ["*.*"]:
            for one in self._match(name):
                path = self.d.files.real(self.disk.path(one))
                facts = own.facts_of(path)
                mode = facts.mode
                for change in changes:
                    bit = {"h": 0o2000, "r": 0o4000}.get(change[1:2], 0)
                    mode = mode | bit if change[0] == "+" else mode & ~bit
                if changes:
                    self.disk.files.check(path, "w")
                    own.own(path, mode=mode)
                elif not self.disk.is_folder(one):
                    out.append(f"A  {' H' if mode & 0o2000 else '  '}{'R' if mode & 0o4000 else ' '}            {self.t.shown(path)}")
            if not self._match(name) and names:
                raise Trouble(f"File not found - {name}")
        return "\n".join(out)

    # Owners and everybody else are kept as on Linux. SYSTEM and the administrators may always do everything
    def _rules(self, path: str) -> "list[tuple[str, str]]":
        facts, inside = self.d.files.own.facts_of(path), path != "/C:"
        letters = {0: "", 1: "(X)", 4: "(R)", 5: "(RX)", 6: "(R,W)", 7: "(F)", 2: "(W)", 3: "(W,X)"}
        folder = "(OI)(CI)" if path in self.d.files.own.folders else ""
        owner = facts.owner if facts.owner != "root" else "TrustedInstaller"
        rows = [("NT AUTHORITY\\SYSTEM", f"{folder}(F)"), ("BUILTIN\\Administrators", f"{folder}(F)")]
        who = self.s.people.all.get(facts.owner)
        if who and not who.built_in:
            rows.append((f"{self.d.hostname.upper()}\\{owner}", folder + (letters[facts.mode >> 6 & 7] if facts.mode >> 6 & 7 != 6 else "(F)")))
        rows += [("BUILTIN\\Users" if inside else "Everyone", folder + letters[facts.mode & 7])] if facts.mode & 7 else []
        if facts.group not in ("None", "root", "Administrators") and facts.mode >> 3 & 7:
            rows.append((facts.group, folder + letters[facts.mode >> 3 & 7]))
        return rows

    def icacls(self, args: "list[str]") -> str:
        if not args:
            self._use("icacls FILE [/grant USERS:R] [/deny USERS:F] [/inheritance:r]")
        name = args[0]
        found = self._match(name)
        if not found:
            raise Trouble(f"{name}: {MISSING}\nSuccessfully processed 0 files; Failed processing 1 files")
        out, own = [], self.d.files.own
        flags = [a.lower() for a in args]
        for one in found:
            path = self.d.files.real(self.disk.path(one))
            for word, give in (("/grant", True), ("/deny", False), ("/remove", False), ("/grant:r", True)):
                if word not in flags:
                    continue
                if not self.t.account.almighty and own.facts_of(path).owner != self.t.account.name:
                    raise Trouble(f"{one}: {DENIED}\nSuccessfully processed 0 files; Failed processing 1 files")
                who, _, right = args[flags.index(word) + 1].rpartition(":") if ":" in args[flags.index(word) + 1] else (args[flags.index(word) + 1], "", "F")
                who = who.rpartition("\\")[2]
                bits = 7 if "F" in right.upper() or "M" in right.upper() else 6 if "W" in right.upper() else 5 if "X" in right.upper() else 4
                facts = own.facts_of(path)
                shift = 6 if who.lower() == facts.owner.lower() else 0
                if who not in ("Users", "Everyone") and not shift:
                    if who not in self.s.people.groups and not self.s.people.find(who):
                        raise Trouble(f"{who}: No mapping between account names and security IDs was done.\nSuccessfully processed 0 files; Failed processing 1 files")
                    own.own(path, group=who)
                    shift = 3
                mode = facts.mode & ~(7 << shift)
                own.own(path, mode=mode | bits << shift if give else mode)
            if "/inheritance:r" in flags:
                own.own(path, mode=own.facts_of(path).mode & ~0o077)
            if len(args) == 1:
                rows, pad = self._rules(path), " " * (len(one) + 1)
                out.append("\n".join(f"{one + ' ' if not n else pad}{who}:{right}" for n, (who, right) in enumerate(rows)) + "\n")
            else:
                out.append(f"processed file: {one}")
        return "\n".join([*out, f"Successfully processed {len(found)} files; Failed processing 0 files"])

    def takeown(self, args: "list[str]") -> str:
        flags = [a.lower() for a in args]
        name = args[flags.index("/f") + 1] if "/f" in flags[:-1] else self._use("takeown /f FILE")
        path = self.d.files.real(self.disk.path(name))
        if not self.disk.exists(name):
            raise Trouble(f"ERROR: {MISSING}")
        self._boss("ERROR: " + DENIED)
        self.d.files.own.own(path, self.t.account.name)
        return f'\nSUCCESS: The file (or folder): "{self.t.shown(path)}" now owned by user "{self.d.hostname.upper()}\\{self.t.account.name}".'

    def mklink(self, args: "list[str]") -> str:
        names = [a for a in args if not a.startswith("/")]
        if len(names) != 2:
            self._use("mklink [/d] NAME FILE")
        self._boss("You do not have sufficient privilege to perform this operation.")
        path = self.d.files.real(self.disk.path(names[0]), False)
        target = self.disk.path(names[1]) if ":" in names[1] else names[1].replace("\\", "/")
        self.d.files.own.link(path, target)
        return f"symbolic link created for {names[0]} <<===>> {names[1]}"

    def fc(self, args: "list[str]") -> str:
        _, names = self._flags(args)
        if len(names) != 2:
            raise Trouble("FC: Insufficient number of file specifications")
        a, b = (self.disk.read(n).splitlines() for n in names)
        head = f"Comparing files {names[0]} and {names[1].upper()}"
        if a == b:
            return head + "\nFC: no differences encountered"
        self.t.status = 1
        from difflib import SequenceMatcher
        out = [head]
        for what, a1, a2, b1, b2 in SequenceMatcher(None, a, b, False).get_opcodes():
            if what != "equal":
                out += [f"***** {names[0]}", *a[max(0, a1 - 1):a2 + 1], f"***** {names[1].upper()}", *b[max(0, b1 - 1):b2 + 1], "*****", ""]
        return "\n".join(out)

    # --- text -----------------------------------------------------------------------------------------------------
    raw = ""  # what stood behind the command, with its quotes and spaces

    def echo(self, args: "list[str]") -> str:
        text = self.raw
        if not text.strip():
            return "ECHO is on."
        if text.strip().lower() in ("on", "off"):
            return ""
        return Exact((text[1:] if text[0] in " .:,;(=/\\" else text) + "\n")

    def _lines(self, names: "list[str]") -> "list[tuple[str, list[str]]]":
        if not names:
            return [("", self.t.take_input().splitlines())]
        out = []
        for name in names:
            found = self._match(name)
            if not found:
                raise Trouble(f"File not found - {name.upper()}" if self.t.running == "find" else f"FINDSTR: Cannot open {name}")
            out += [(n, self.disk.read(n).splitlines()) for n in found if not self.disk.is_folder(n)]
        return out

    def find(self, args: "list[str]") -> str:
        quoted = re.search(r'"([^"]*)"', self.raw)
        if not quoted:
            raise Trouble("FIND: Parameter format not correct")
        rest = self.raw[:quoted.start()] + self.raw[quoted.end():]
        flags, names = self._flags(words(rest))
        text, out, hits = quoted[1], [], 0
        for name, lines in self._lines(names):
            found = [(n, x) for n, x in enumerate(lines, 1) if ((text.lower() in x.lower()) if "i" in flags else text in x) != ("v" in flags)]
            hits += len(found)
            if "c" in flags:
                out.append(f"\n---------- {name.upper()}: {len(found)}" if name else str(len(found)))
            else:
                out += [f"\n---------- {name.upper()}"] * bool(name) + [f"[{n}]{x}" if "n" in flags else x for n, x in found]
        self.t.status = int(not hits)
        return "\n".join(out)

    def findstr(self, args: "list[str]") -> str:
        flags, names, texts = "", [], []
        for arg in args:
            if re.match(r"[/-]c:", arg, re.I):
                texts.append(arg[3:])
            elif re.fullmatch(r"[/-][a-zA-Z]+", arg):
                flags += arg[1:].lower()
            else:
                names.append(arg)
        deep = "s" in flags
        if not texts:
            if not names:
                raise Trouble("FINDSTR: Bad command line")
            texts = names.pop(0).split()
        tests = []
        for text in texts:
            try:
                tests.append(re.compile(re.escape(text) if "l" in flags else text.replace(r"\<", r"\b").replace(r"\>", r"\b"), re.I if "i" in flags else 0))
            except re.error:
                tests.append(re.compile(re.escape(text), re.I if "i" in flags else 0))
        if deep:
            top = [(n.rpartition("\\")[0] or ".", n.rpartition("\\")[2]) for n in names]
            names = [n.replace("/", "\\").removeprefix(".\\") for folder, pattern in top for n, e in self.disk.walk(folder)
                     if not e.folder and fnmatch.fnmatchcase(e.name.lower(), pattern.lower())]
        out, hits = [], 0
        found = self._lines(names)
        for name, lines in found:
            for n, line in enumerate(lines, 1):
                if any(t.search(line) for t in tests) == ("v" in flags):
                    continue
                hits += 1
                if "m" in flags:
                    out.append(name)
                    break
                out.append((f"{name}:" if len(found) > 1 or deep else "") + (f"{n}:" if "n" in flags else "") + line)
        self.t.status = int(not hits)
        return "\n".join(out)

    def sort(self, args: "list[str]") -> str:
        flags, names = self._flags(args)
        rows = [x for _, lines in self._lines(names) for x in lines]
        return "\n".join(sorted(rows, key=str.lower, reverse="r" in flags))

    # --- variables --------------------------------------------------------------------------------------------------------
    def set(self, args: "list[str]") -> str:
        text = self.raw.strip()
        flag = re.match(r"/([ap])\s+", text, re.I)
        if flag:
            text = text[flag.end():].strip().strip('"')
            name, given, value = text.partition("=")
            if flag[1].lower() == "a":
                name, value = (name, value) if given else ("", text)
                number = re.sub(r"[A-Za-z_]\w*", lambda m: str(int(self.get(m[0]) or 0) if re.fullmatch(r"-?\d*", self.get(m[0])) else 0), value)
                if not re.fullmatch(r"[\d\s+*/%()-]+", number):
                    raise Trouble("Missing operand.")
                from .shell import Shell, _sum
                result = _sum(number, self.t.shell if isinstance(self.t.shell, Shell) else None)  # type: ignore[arg-type]
                if name:
                    self.variables[name.strip()] = str(result)
                return Exact(str(result)) if not self.arguments else ""
            self.t._ask(value, lambda word: self.variables.update({name.strip(): word}) or "")  # type: ignore[func-returns-value]
            return ""
        text = text.strip('"') if text.startswith('"') else text
        name, given, value = text.partition("=")
        if given:
            if name.lower() in ("http_proxy", "https_proxy"):
                self.t.set_proxy(name.lower(), value)
                return ""
            for known in [k for k in self.variables if k.lower() == name.lower()]:
                del self.variables[known]
            if value:
                self.variables[name] = value
            return ""
        rows = [f"{self._spelled(n)}={self.get(n)}" for n in self.names() if n.lower().startswith(name.lower())]
        if not rows:
            raise Trouble(f"Environment variable {name} not defined")
        return "\n".join(rows)

    def _spelled(self, name: str) -> str:
        return {"APPDATA": "APPDATA", "COMPUTERNAME": "COMPUTERNAME", "COMSPEC": "ComSpec", "PATH": "Path", "PROGRAMDATA": "ProgramData",
                "PROGRAMFILES": "ProgramFiles", "SYSTEMDRIVE": "SystemDrive", "SYSTEMROOT": "SystemRoot", "WINDIR": "windir"}.get(name, name)

    def setx(self, args: "list[str]") -> str:
        names = [a for a in args if a.lower() != "/m"]
        if len(names) != 2:
            raise Trouble('ERROR: Invalid syntax.\nType "SETX /?" for usage.')
        self.s.variables[names[0]] = names[1]
        return "\nSUCCESS: Specified value was saved."

    # --- about the computer ----------------------------------------------------------------------------------------------------
    def date(self, args: "list[str]") -> str:
        now = self.d.wall.date()
        if [a.lower() for a in args] == ["/t"]:
            return f"{now:%a %m/%d/%Y}"
        if args:
            return self._clock(" ".join(args), ("%m-%d-%Y", "%m/%d/%Y", "%m-%d-%y"), "date")
        self.t._ask("Enter the new date: (mm-dd-yy) ", lambda word: self._clock(word, ("%m-%d-%Y", "%m/%d/%Y", "%m-%d-%y"), "date") if word.strip() else "")
        return f"The current date is: {now:%a %m/%d/%Y}"

    def time(self, args: "list[str]") -> str:
        now = self.d.wall.date()
        if [a.lower() for a in args] == ["/t"]:
            return f"{now:%I:%M %p}"
        if args:
            return self._clock(" ".join(args), ("%H:%M:%S", "%H:%M"), "time")
        self.t._ask("Enter the new time: ", lambda word: self._clock(word, ("%H:%M:%S", "%H:%M"), "time") if word.strip() else "")
        return f"The current time is: {now.hour:>2}:{now:%M:%S}.{now.microsecond // 10000:02d}"

    def _clock(self, text: str, forms: "tuple[str, ...]", what: str) -> str:
        self._boss("A required privilege is not held by the client.")
        now = self.d.wall.date()
        for form in forms:
            try:
                when = datetime.strptime(text.strip(), form)
            except ValueError:
                continue
            when = when.replace(hour=now.hour, minute=now.minute, second=now.second) if what == "date" else when.replace(now.year, now.month, now.day)
            if 1993 <= when.year <= 2035:
                self.d.wall.set(when.replace(tzinfo=timezone.utc).timestamp())
                return ""
        raise Trouble(f"The system cannot accept the {what} entered.")

    def hostname(self, args: "list[str]") -> str:
        if args:
            raise Trouble("sethostname: Use the Network Control Panel Applet to set hostname.\nhostname -s is not supported.")
        return self.d.hostname

    def whoami(self, args: "list[str]") -> str:
        who, flags = self.t.account, [a.lower() for a in args]
        name = f"{self.d.hostname.lower()}\\{who.name.lower()}" if who.number != 18 else "nt authority\\system"
        if "/groups" in flags or "/all" in flags:
            rows = [(f"{'BUILTIN' if g != 'None' else self.d.hostname.upper()}\\{g}", self.s.people.groups.get(g, 0)) for g in who.groups]
            wide = max(20, *(len(r[0]) for r in rows))
            groups = ["GROUP INFORMATION", "-----------------", "", f"{'Group Name':<{wide}} Type             SID", f"{'=' * wide} ================ ============",
                      *(f"{g:<{wide}} Alias            S-1-5-32-{n}" for g, n in [("Everyone", 0), *rows])]
            return "\n".join(["", *(["USER INFORMATION", "----------------", "", f"{'User Name':<{max(9, len(name))}} SID", f"{'=' * max(9, len(name))} ============",
                                     f"{name:<9} {self._sid(who)}", ""] if "/all" in flags else []), *groups])
        if "/user" in flags:
            return f"\nUSER INFORMATION\n----------------\n\nUser Name{' ' * max(0, len(name) - 9)} SID\n{'=' * max(9, len(name))} ============\n{name:<9} {self._sid(who)}"
        return name

    def _sid(self, who: "Account") -> str:
        mark = zlib.crc32(self.d.name.encode())
        return f"S-1-5-21-{mark}-{mark * 7 % 2 ** 32}-{mark * 13 % 2 ** 32}-{who.number}"

    def systeminfo(self, _: "list[str]") -> str:
        h, d = self.s.hardware, self.d
        total, used, _cached = layout.memory(self.s)
        booted = d.wall.date(self.s.booted)
        cards = [i for i in d.interfaces.values() if not i.point_to_point]
        rows = [("Host Name", d.hostname.upper()), ("OS Name", "Microsoft Windows 11 Pro"), ("OS Version", f"{layout.KERNEL['windows']} N/A Build 26200"),
                ("OS Manufacturer", "simulated by spectre-net"), ("OS Configuration", "Standalone Workstation"), ("Registered Owner", "user"),
                ("Original Install Date", f"{datetime.fromtimestamp(layout.INSTALLED, timezone.utc):%m/%d/%Y, %I:%M:%S %p}"),
                ("System Boot Time", f"{booted:%m/%d/%Y, %I:%M:%S %p}"), ("System Manufacturer", h.maker), ("System Model", h.model), ("System Type", "x64-based PC"),
                ("Processor(s)", f"1 Processor(s) Installed.\n{'':27}[01]: {h.processor}"), ("Windows Directory", "C:\\WINDOWS"),
                ("System Directory", "C:\\WINDOWS\\system32"), ("Time Zone", "(UTC) Coordinated Universal Time"),
                ("Total Physical Memory", f"{total // 1024:,} MB"), ("Available Physical Memory", f"{(total - used) // 1024:,} MB"), ("Domain", d.resolver.domain or "WORKGROUP"),
                ("Logon Server", f"\\\\{d.hostname.upper()}"),
                ("Network Card(s)", f"{len(cards)} NIC(s) Installed." + "".join(
                    f"\n{'':27}[{n:02d}]: spectre-net virtual Ethernet adapter\n{'':33}Connection Name: {d.shown_name(i.name)}"
                    + (f"\n{'':33}IP address(es)\n{'':33}[01]: {i.ip}" if i.ip else f"\n{'':33}Status:          Media disconnected" if not i.is_up else "")
                    for n, i in enumerate(cards, 1)))]
        return "\n" + "\n".join(f"{name + ':':<27}{value}" for name, value in rows)

    def where(self, args: "list[str]") -> str:
        out = []
        for name in args or [self._use("where PROGRAM")]:
            base = name.lower().removesuffix(".exe")
            if base in self.t.commands and base not in self.INSIDE and not self.d.system.packages.missing(base):
                folder = "C:\\Windows\\System32\\OpenSSH" if base in ("ssh", "scp", "sftp", "ssh-keygen") else "C:\\Windows\\System32\\WindowsPowerShell\\v1.0" \
                    if base == "powershell" else "C:\\Windows\\System32"
                out.append(f"{folder}\\{base}.exe")
            elif self._match(name):
                out += [self.t.shown(self.disk.path(n)) for n in self._match(name)]
            else:
                raise Trouble("INFO: Could not find files for the given pattern(s).")
        return "\n".join(out)

    def _boss(self, text: str) -> None:
        if not self.t.account.almighty:
            raise Trouble(text)

    # --- programs and services ----------------------------------------------------------------------------------------------------
    def pool(self) -> "list[Process]":
        return self.s.processes(self.t)

    def tasklist(self, args: "list[str]") -> str:
        flags = [a.lower() for a in args]
        pool = self.pool()
        for n, flag in enumerate(flags):
            if flag == "/fi" and n + 1 < len(args):
                found = re.fullmatch(r"(\w+)\s+(eq|ne|gt|lt)\s+(.+)", args[n + 1], re.I)
                if not found:
                    raise Trouble("ERROR: The search filter cannot be recognized.")
                key, how, value = found[1].upper(), found[2].lower(), found[3]

                def fits(p: Process) -> bool:
                    mine = {"IMAGENAME": p.name, "PID": str(p.pid), "USERNAME": p.user, "MEMUSAGE": str(p.memory), "SERVICES": p.service}.get(key, "")
                    if how in ("gt", "lt"):
                        return (int(mine or 0) > int(value)) == (how == "gt")
                    return fnmatch.fnmatchcase(mine.lower(), value.lower()) == (how == "eq")
                pool = [p for p in pool if fits(p)]
        if not pool:
            return "INFO: No tasks are running which match the specified criteria."
        if "/fo" in flags and flags[flags.index("/fo") + 1:][:1] == ["csv"]:
            return "\n".join(['"Image Name","PID","Session Name","Session#","Mem Usage"', *(
                f'"{p.name}","{p.pid}","{self._session(p)}","{int(self._session(p) != "Services")}","{p.memory:,} K"' for p in pool)])
        if "/svc" in flags:
            return "\n".join(["", f"{'Image Name':<25} {'PID':>8} {'Services':<44}", f"{'=' * 25} {'=' * 8} {'=' * 44}",
                              *(f"{p.name[:25]:<25} {p.pid:>8} {p.service or 'N/A'}" for p in pool)])
        return "\n".join(["", f"{'Image Name':<25} {'PID':>8} {'Session Name':<16} {'Session#':>11} {'Mem Usage':>12}", f"{'=' * 25} {'=' * 8} {'=' * 16} {'=' * 11} {'=' * 12}",
                          *(f"{p.name[:25]:<25} {p.pid:>8} {self._session(p):<16} {int(self._session(p) != 'Services'):>11} {p.memory:>10,} K" for p in pool)])

    def _session(self, p: Process) -> str:
        return "Services" if p.user in ("SYSTEM", "NETWORK SERVICE", "LOCAL SERVICE") and p.name not in ("winlogon.exe", "dwm.exe", "csrss.exe") else \
            p.terminal if p.terminal.startswith("RDP") else "Console"

    def taskkill(self, args: "list[str]") -> str:
        flags, chosen, pool, out = [a.lower() for a in args], [], self.pool(), []
        for n, flag in enumerate(flags[:-1]):
            value = args[n + 1]
            if flag == "/pid":
                found = [p for p in pool if str(p.pid) == value]
            elif flag == "/im":
                found = [p for p in pool if fnmatch.fnmatchcase(p.name.lower(), value.lower())]
            else:
                continue
            if not found:
                self.t.status = 128
                out.append(f'ERROR: The process "{value}" not found.')
            chosen += [(p, flag) for p in found]
        if not chosen and not out:
            raise Trouble("ERROR: Invalid syntax. Neither /FI nor /PID nor /IM were specified.\nType \"TASKKILL /?\" for usage.")
        force = "/f" in flags
        for p, flag in chosen:
            label = f"The process with PID {p.pid}" if flag == "/pid" else f'The process "{p.name}" with PID {p.pid}'
            mine = self.t.account.almighty or p.user == self.t.account.name
            if not mine or not p.service and not p.stop:
                out.append(f"ERROR: {label} could not be terminated.\nReason: {DENIED if not mine or force else 'This is critical system process. Taskkill cannot end this process.'}")
                self.t.status = 1
            elif p.service and not force:
                out.append(f"ERROR: {label} could not be terminated.\nReason: This process can only be terminated forcefully (with /F option).")
                self.t.status = 1
            else:
                self.s.end(p, force)
                out.append(f"SUCCESS: {label} has been terminated.")
        return "\n".join(out)

    def _service(self, name: str) -> Any:
        try:
            return self.s.service(name)
        except ServiceError:
            return None

    def sc(self, args: "list[str]") -> str:
        words_ = [a for a in args if not a.startswith("\\\\")]
        what, name = (words_ or [""])[0].lower(), (words_[1:] or [""])[0]
        code = {"query": "EnumQueryServicesStatus:OpenService", "start": "StartService: OpenService", "stop": "ControlService: OpenService"}.get(what, "OpenService")
        running = "SERVICE_NAME: {0}\n{1}        TYPE               : 20  WIN32_SHARE_PROCESS\n        STATE              : {2}\n" \
                  "        WIN32_EXIT_CODE    : 0  (0x0)\n        SERVICE_EXIT_CODE  : 0  (0x0)\n        CHECKPOINT         : 0x0\n        WAIT_HINT          : 0x0"

        def show(s: Any, full: bool = False, state: str = "") -> str:
            return "\n" + running.format(s.name, f"DISPLAY_NAME: {s.title}\n" if full else "", state or (
                "4  RUNNING\n                                (STOPPABLE, NOT_PAUSABLE, ACCEPTS_SHUTDOWN)" if s.running else "1  STOPPED"))
        if what in ("query", "queryex") and (not name or "=" in name):
            every = any(a.lower() in ("all", "state=all") for a in words_[1:])
            return "\n".join(show(s, True) for s in self.s.services.values() if s.running or every)
        if what not in ("query", "queryex", "start", "stop", "config", "qc", "qdescription") or not name:
            self._use("sc query|start|stop|qc NAME, sc config NAME start= auto|demand|disabled")
        s = self._service(name)
        if not s:
            self.t.status = 1060
            return f"[SC] {code} FAILED 1060:\n\nThe specified service does not exist as an installed service."
        if what in ("query", "queryex"):
            return show(s)
        if what == "qc":
            start = "2   AUTO_START" if self.s.is_enabled(s.name) else "4   DISABLED" if self.s.marks.enabled.get(s.name) is False else "3   DEMAND_START"
            return f"[SC] QueryServiceConfig SUCCESS\n\nSERVICE_NAME: {s.name}\n        TYPE               : 20  WIN32_SHARE_PROCESS\n        START_TYPE         : {start}\n" \
                   f"        ERROR_CONTROL      : 1   NORMAL\n        BINARY_PATH_NAME   : {s.command}\n        DISPLAY_NAME       : {s.title}\n" \
                   f"        SERVICE_START_NAME : {s.user if s.user == 'SYSTEM' else 'NT AUTHORITY' + chr(92) + s.user}"
        if what == "qdescription":
            return f"[SC] QueryServiceConfig2 SUCCESS\n\nSERVICE_NAME: {s.name}\nDESCRIPTION:  {s.title}"
        if not self.t.account.almighty:
            self.t.status = 5
            return f"[SC] {code} FAILED 5:\n\n{DENIED}"
        if what == "config":
            value = " ".join(words_[2:]).lower().replace(" ", "")
            found = re.search(r"start=(auto|demand|disabled|delayed-auto)", value)
            if not found:
                raise Trouble("use: sc config NAME start= auto|demand|disabled")
            self.s.enable(s.name, found[1].endswith("auto"))
            return "[SC] ChangeServiceConfig SUCCESS"
        if (what == "start") == s.running:
            self.t.status = 1056 if s.running else 1062
            return f"[SC] {'StartService' if s.running else 'ControlService'} FAILED {self.t.status}:\n\n" + (
                "An instance of the service is already running." if s.running else "The service has not been started.")
        if what == "stop" and s.essential:
            self.t.status = 1052
            return "[SC] ControlService FAILED 1052:\n\nThe requested control is not valid for this service."
        (self.s.start if what == "start" else self.s.stop)(s.name)
        return show(s, state="2  START_PENDING\n                                (NOT_STOPPABLE, NOT_PAUSABLE, IGNORES_SHUTDOWN)" if what == "start" else
                    "3  STOP_PENDING\n                                (STOPPABLE, NOT_PAUSABLE, ACCEPTS_SHUTDOWN)")

    def net(self, args: "list[str]") -> str:
        what, rest = (args or [""])[0].lower(), args[1:]
        if what in ("start", "stop"):
            return self._net_service(what, " ".join(rest))
        if what in ("user", "users"):
            return self._net_user(rest)
        if what in ("localgroup", "localgroups"):
            return self._net_group(rest)
        if what == "accounts":
            return "Force user logoff how long after time expires?:       Never\nMinimum password age (days):                          0\n" \
                   "Maximum password age (days):                          42\nMinimum password length:                              0\n" \
                   f"Lockout threshold:                                    10\nComputer role:                                        WORKSTATION\n{DONE}\n"
        if what in ("use", "view", "share"):
            if what != "view" and not rest:
                return "New connections will be remembered.\n\nThere are no entries in the list.\n"
            raise Trouble("System error 53 has occurred.\n\nThe network path was not found.\n(Windows file sharing is not simulated. NFS is: mount \\\\HOST\\SHARE Z:)")
        raise Trouble("The syntax of this command is:\n\nNET\n    [ ACCOUNTS | LOCALGROUP | START | STOP | USE | USER | VIEW ]")

    def _net_service(self, what: str, name: str) -> str:
        if not name:
            return "These Windows services are started:\n\n" + "\n".join(f"   {s.title}" for s in sorted(self.s.services.values(), key=lambda s: s.title) if s.running) + f"\n\n{DONE}"
        s = self._service(name)
        if not s:
            raise Trouble("The service name is invalid.\n\nMore help is available by typing NET HELPMSG 2185.")
        self._boss(f"System error 5 has occurred.\n\n{DENIED}")
        if (what == "start") == s.running:
            raise Trouble("The requested service has already been started.\n\nMore help is available by typing NET HELPMSG 2182." if s.running else
                          f"The {s.title} service is not started.\n\nMore help is available by typing NET HELPMSG 3521.")
        if what == "stop" and s.essential:
            raise Trouble("The requested pause, continue, or stop is not valid for this service.\n\nMore help is available by typing NET HELPMSG 2191.")
        (self.s.start if what == "start" else self.s.stop)(s.name)
        return f"The {s.title} service is {'starting' if what == 'start' else 'stopping'}.\nThe {s.title} service was {'started' if what == 'start' else 'stopped'} successfully.\n"

    def _net_user(self, rest: "list[str]") -> str:
        people, names, flags = self.s.people, [a for a in rest if not a.startswith("/")], [a.lower() for a in rest if a.startswith("/")]
        people.sync()
        if not rest:
            return self._listed(f"User accounts for \\\\{self.d.hostname.upper()}", [n for n, a in people.all.items() if a.number != 18])
        who = people.find(names[0]) if names else None
        if "/add" in flags:
            self._boss(f"System error 5 has occurred.\n\n{DENIED}")
            if who:
                raise Trouble("The account already exists.\n\nMore help is available by typing NET HELPMSG 2224.")
            people.make(names[0])
            if names[1:]:
                return self._ask_word(names[0], names[1])
            return DONE + "\n"
        if not who:
            raise Trouble("The user name could not be found.\n\nMore help is available by typing NET HELPMSG 2221.")
        if len(rest) == 1:
            groups = [g for g in who.groups if g != "None"]
            on = "No" if who.locked else "Yes"
            return "\n".join(f"{k:<29}{v}" for k, v in (("User name", who.name), ("Full Name", who.full), ("Account active", on), ("Account expires", "Never"), ("", ""),
                                                       ("Password required", "Yes"), ("User may change password", "Yes"), ("", ""),
                                                       ("Local Group Memberships", " ".join("*" + g for g in groups)), ("Global Group memberships", "*None"))) + f"\n{DONE}\n"
        self._boss(f"System error 5 has occurred.\n\n{DENIED}")
        if "/delete" in flags or "/del" in flags:
            if who.built_in or who.name == self.t.account.name:
                raise Trouble("System error 1371 has occurred.\n\nCannot perform this operation on built-in accounts.")
            people.drop(who.name)
        elif "/active:no" in flags or "/active:yes" in flags:
            who.locked = "/active:no" in flags
        elif names[1:]:
            return self._ask_word(who.name, names[1])
        return DONE + "\n"

    def set_password(self, name: str, word: str) -> None:
        who = self.s.people.find(name)
        self.d.add_user(who.name, word, 15 if self.s.people.boss(who) else 1)

    def _ask_word(self, name: str, word: str) -> str:
        if word != "*":
            self.set_password(name, word)
            return DONE + "\n"

        def again(first: str, second: str) -> str:
            if first != second:
                return "The passwords do not match.\n"
            self.set_password(name, first)
            return DONE + "\n"
        self.t._ask("Type a password for the user: ", lambda first: self.t._ask("Retype the password to confirm: ", lambda second: again(first, second), True), True)
        return ""

    def _listed(self, title: str, names: "list[str]") -> str:
        line = "-" * 79
        rows = ["".join(f"{n:<25}" for n in names[k:k + 3]).rstrip() for k in range(0, len(names), 3)]
        return "\n".join(["", title, "", line, *rows, DONE, ""])

    def _net_group(self, rest: "list[str]") -> str:
        people, names, flags = self.s.people, [a for a in rest if not a.startswith("/")], [a.lower() for a in rest if a.startswith("/")]
        if not names:
            return "\n".join(["", f"Aliases for \\\\{self.d.hostname.upper()}", "", "-" * 79, *(f"*{g}" for g in people.groups if g not in ("SYSTEM", "None")), DONE, ""])
        group = next((g for g in people.groups if g.lower() == names[0].lower()), None)
        if len(names) == 1 and "/add" in flags:
            self._boss(f"System error 5 has occurred.\n\n{DENIED}")
            people.groups[names[0]] = max(1100, *people.groups.values()) + 1
            return DONE + "\n"
        if not group:
            raise Trouble("System error 1376 has occurred.\n\nThe specified local group does not exist.")
        if len(names) == 1 and not flags:
            return "\n".join([f"Alias name     {group}", "Comment", "", "Members", "", "-" * 79, *(n for n in people.members(group) if n != "SYSTEM"), DONE, ""])
        self._boss(f"System error 5 has occurred.\n\n{DENIED}")
        for name in names[1:]:
            who = people.find(name)
            if not who:
                raise Trouble("There is no such global user or group: " + name + ".\n\nMore help is available by typing NET HELPMSG 3783.")
            if "/add" in flags:
                if group in who.groups:
                    raise Trouble("System error 1378 has occurred.\n\nThe specified account name is already a member of the group.")
                who.groups.append(group)
            elif group in who.groups:
                who.groups.remove(group)
            else:
                raise Trouble("System error 1377 has occurred.\n\nThe specified account name is not a member of the group.")
            if who.name in self.d.logins.names:
                self.d.logins.privileges[who.name] = 15 if people.boss(who) else 1
        return DONE + "\n"

    def runas(self, args: "list[str]") -> str:
        name = next((a.partition(":")[2] for a in args if a.lower().startswith("/user:")), "").rpartition("\\")[2]
        rest = [a for a in args if not a.startswith("/")]
        who = self.s.people.find(name) if name else None
        if not name or not rest:
            self._use("runas /user:NAME COMMAND")

        def check(word: str) -> str:
            line = " ".join(rest)
            if not who or not self.d.logins.knows(who.name, word):
                return f"RUNAS ERROR: Unable to run - {line}\n1326: The user name or password is incorrect."
            head = f"Attempting to start {line} as user \"{self.d.hostname.upper()}\\{who.name}\" ..."
            if rest[0].lower().removesuffix(".exe") in ("cmd", "powershell") and not rest[1:]:
                self.t.become(who.name)
                return head
            return head + "\n" + self.t.inner(words(line), who)
        self.t._ask(f"Enter the password for {name}: ", check, True)
        return ""

    def quser(self, _: "list[str]") -> str:
        rows = [f" {'USERNAME':<22}{'SESSIONNAME':<19}{'ID':<4}{'STATE':<8}{'IDLE TIME':<11}LOGON TIME"]
        desks = [(self.t.account.name, "console", 1, self.t.began)] if not self.t.line.remote else []
        desks += [(k.terminal.user, terminal_name("windows", k.line.name).lower(), n, k.since) for n, k in enumerate(self.d.doors.desks, 2) if k.terminal]
        return "\n".join(rows + [f"{'>' if n == 0 else ' '}{name:<22}{tty:<19}{number:<4}{'Active':<8}{'none':<11}{self.d.wall.date(since):%m/%d/%Y %I:%M %p}"
                                 for n, (name, tty, number, since) in enumerate(desks)])

    def shutdown(self, args: "list[str]") -> str:
        flags = [a.lower().replace("-", "/", 1) for a in args]
        if "/a" in flags:
            if not self.t.planned:
                raise Trouble("Unable to abort the system shutdown because no shutdown was in progress.(1116)")
            self.t.planned.cancel()
            self.t.planned = None
            return ""
        if not {"/s", "/r", "/l", "/p"} & set(flags):
            self._use("shutdown /s or /r [/t SECONDS], /l to sign out, /a to stop it")
        if "/l" in flags:
            return self.t._exit([])
        self._boss("Access is denied.(5)")
        after = flags[flags.index("/t") + 1] if "/t" in flags[:-1] else "0" if "/p" in flags else "30"
        again = "/r" in flags
        if not after.isdigit():
            self._use("shutdown /r /t SECONDS")
        if int(after):
            d = self.d
            self.t.planned = d.clock.after(int(after), lambda: d.restart() if again else d.power_off())
            return f"You're about to be signed out: Windows will {'restart' if again else 'shut down'} in {max(1, round(int(after) / 60))} minute(s). \"shutdown /a\" stops that."
        return self.t.power(again)

    # --- other disks -----------------------------------------------------------------------------------------------------------------
    def mount(self, args: "list[str]") -> str:
        names = [a for a in args if not a.startswith(("-", "/"))]
        mounts = {spot: f for spot, f in self.d.files.mounts.items() if spot != "/"}
        if not names:
            return "\n".join(["", f"{'Local':<9}{'Remote':<39}Properties", "-" * 79, *(
                f"{spot[1:]:<9}{self._share(f.source):<39}UID=0, GID=0" for spot, f in mounts.items())])
        found = re.fullmatch(r"\\\\([^\\]+)\\(.+)", names[0]) or re.fullmatch(r"([^:\\]+):/(.+)", names[0])
        spot = names[1] if names[1:] else "*"
        if not found:
            self._use("mount \\\\HOST\\SHARE Z:")
        if spot == "*":
            spot = next(f"{c}:" for c in "ZYXWVUTSRQPONMLKJIHGFED" if f"/{c}:" not in mounts)
        if not re.fullmatch("[D-Zd-z]:", spot):
            raise Trouble("Network Error - 1200\nThe specified device name is invalid.")
        try:
            self.d.mount(f"{found[1]}:/{found[2]}".replace("\\", "/"), f"/{spot.upper()}", keep=True)  # type: ignore[index]
        except SpectreError:
            raise Trouble("Network Error - 53\n\nType 'NET HELPMSG 53' for more information.") from None
        return f"{spot.upper()} is now successfully connected to {names[0]}\n\n{DONE}"

    @staticmethod
    def _share(source: str) -> str:
        host, _, share = source.partition(":/")
        return f"\\\\{host}\\{share}" if share else source

    def umount(self, args: "list[str]") -> str:
        names = [a for a in args if not a.startswith("-")]
        spot = f"/{names[0].upper()}" if names else self._use("umount Z:")
        if spot not in self.d.files.mounts:
            raise Trouble(f"{names[0]} is not mounted.")
        if self.t.cwd.startswith(spot):
            self.t.cwd = "/C:"
        self.d.umount(spot)
        return f"\nDisconnecting            {names[0].upper()}\n{DONE}"

    # --- programs to install -------------------------------------------------------------------------------------------------------------
    def winget(self, args: "list[str]") -> str:
        installed, what, names = self.s.packages, (args or [""])[0].lower(), [a for a in args[1:] if not a.startswith("-")]

        def table_(rows: "list[tuple[str, ...]]") -> str:
            wide = [max(len(r[n]) for r in rows) + 1 for n in range(len(rows[0]))]
            text = ["".join(f"{c:<{w}}" for c, w in zip(r, wide)).rstrip() for r in rows]
            return "\n".join([text[0], "-" * (sum(wide) - 1), *text[1:]])
        if what in ("list", "search"):
            pool = [p for p in installed.catalogue.values() if (what == "search" or p.name in installed.names)
                    and (not names or names[0].lower() in (p.name + p.text).lower())]
            if not pool:
                raise Trouble("No package found matching input criteria." if what == "search" else "No installed package found matching input criteria.")
            return table_([("Name", "Id", "Version", "Source"), *((p.text, p.name, p.version, "winget") for p in pool)])
        if what not in ("install", "add", "uninstall", "remove", "upgrade", "update", "show") or not names and what not in ("upgrade", "update"):
            raise Trouble("use: winget search NAME, winget install NAME, winget list, winget uninstall NAME")
        if not names:
            return "No installed package found matching input criteria."
        p = installed.find(names[0])
        if not p:
            raise Trouble("No package found matching input criteria.")
        if what == "show":
            return f"Found {p.text} [{p.name}]\nVersion: {p.version}"
        if what in ("uninstall", "remove"):
            if p.name not in installed.names:
                raise Trouble("No installed package found matching input criteria.")
            installed.drop(p.name)
            return f"Found {p.text} [{p.name}]\nStarting package uninstall...\nSuccessfully uninstalled"
        if p.name in installed.names:
            return "Found an existing package already installed. Trying to upgrade the installed package...\nNo available upgrade found."
        url = f"http://{layout.MIRROR}/windows/{p.name}"
        try:
            status, _ = self.d.http_get(url)
            if status != 200:
                raise TerminalError(str(status))
        except SpectreError:
            raise Trouble("Failed when searching source: winget\nAn unexpected error occurred while executing the command:\n"
                          "InternetOpenUrl() failed.\n0x80072ee7 : unknown error\n\nFailed in attempting to update the source: winget") from None
        self.d.clock.run(2.0)
        installed.add(p.name)
        return (f"Found {p.text} [{p.name}] Version {p.version}\nThis application is licensed to you by its owner.\nDownloading {url}\n"
                f"  ██████████████████████████████  {p.size / 1000:.2f} MB / {p.size / 1000:.2f} MB\nSuccessfully verified installer hash\n"
                "Starting package install...\nSuccessfully installed")

    def timeout(self, args: "list[str]") -> str:
        number = next((a for a in args if a.isdigit()), None)
        if number is None:
            raise Trouble("ERROR: Invalid syntax. Timeout value is expected.")
        self.t.wait(min(int(number), 99999))
        return "" if any(a.lower() == "/nobreak" for a in args) else f"\nWaiting for {number} seconds, press a key to continue ..."

    def start_(self, args: "list[str]") -> str:
        rest = [a for a in args if a.lower() not in ("/b", "/min", "/max", "/wait")]
        if not rest:
            return ""
        with self.t.behind(" ".join(rest)):
            return self.t.inner(rest)

    # --- the network settings ----------------------------------------------------------------------------------------------------------------
    def _card(self, name: str) -> Any:
        found = next((i for i in self.d.interfaces.values() if name.lower() in (self.d.shown_name(i.name).lower(), i.name)), None)
        if name.isdigit() and not found:
            found = next((i for n, i in enumerate(self.d.interfaces.values(), 2) if n == int(name)), None)
        if not found:
            raise Trouble("The filename, directory name, or volume label syntax is incorrect.")
        return found

    def netsh(self, args: "list[str]") -> str:
        low = [a.lower() for a in args]
        if low[:1] in (["wlan"], ["winhttp"]) or low[1:3] == ["ipv6", "show"] and low[3:4] and "neighbors".startswith(low[3]):
            return self.t._netsh(args)
        if low[:2] == ["advfirewall", "firewall"] or low[:1] == ["advfirewall"]:
            raise Trouble("The Windows firewall is not simulated. It lets everything through here.")
        if not low or not "interface".startswith(low[0]) or low[0] in ("i", "in"):
            raise Trouble("use: netsh interface ip show config, netsh interface ip set address \"Ethernet\" static 10.0.0.5 255.255.255.0 10.0.0.1,\n"
                          "netsh interface ip set address \"Ethernet\" dhcp, netsh interface ip set dns \"Ethernet\" static 10.0.0.1,\n"
                          "netsh interface show interface, netsh interface set interface \"Ethernet\" disable, netsh wlan, netsh winhttp")
        rest, low = args[1:], low[1:]
        if low[:2] == ["show", "interface"]:
            return "\n".join(["", "Admin State    State          Type             Interface Name", "-" * 73, *(
                f"{'Enabled' if i.admin_up else 'Disabled':<15}{'Connected' if i.is_up else 'Disconnected':<15}{'Dedicated':<17}{self.d.shown_name(i.name)}"
                for i in self.d.interfaces.values())])
        if low[:2] == ["set", "interface"]:
            self._raised()
            name = next((a.partition("=")[2] if "=" in a else a for a in rest[2:]), "")
            card = self._card(name)
            card.set_admin(not any("disable" in a for a in low[2:]))
            self.d._lasting()
            return ""
        if low[:1] not in (["ip"], ["ipv4"], ["ipv6"]) or len(low) < 3:
            return self.netsh([])
        six = low[0] == "ipv6"
        what, thing = low[1], low[2]
        plain = [a for a in rest[3:] if "=" not in a]
        named = {k.lower(): v for k, _, v in (a.partition("=") for a in rest[3:] if "=" in a)}
        if what in ("show", "dump"):
            return self._show_ip(thing, plain[0] if plain else named.get("name", ""), six)
        self._raised()
        card = self._card(named.get("name") or named.get("interface") or (plain.pop(0) if plain else ""))
        words_ = [p.lower() for p in plain]
        dhcp = "dhcp" in words_ or named.get("source") == "dhcp"
        static = [p for p in plain if p.lower() not in ("static", "dhcp", "none", "primary", "validate")]
        d = self.d
        if thing.startswith(("addr", "dns")) and what in ("set", "add", "delete"):
            if thing.startswith("dns"):
                new = named.get("address") or named.get("addr") or (static[0] if static else "")
                servers = [str(s) for s in d.resolver.servers] if what != "set" and not d.resolver.from_dhcp else []
                if what == "delete":
                    servers = [s for s in servers if s != new] if new and new.lower() != "all" else []
                elif new:
                    if not is_any(new):
                        raise Trouble(f"{new} is not a valid address.")
                    servers.append(new)
                d.set_dns(*servers)
                if dhcp:
                    client = d.dhcp_clients.get(card.name)
                    if client and client.lease and client.lease.dns:
                        d.set_dns(*map(str, client.lease.dns))
                    d.resolver.from_dhcp = True
                return ""
            if dhcp:
                if card.name in d.dhcp_clients:
                    return "DHCP is already enabled on this interface."
                d.set_ip(card.name, "dhcp")
                d.clock.run(15, until=lambda: card.address is not None)
                return ""
            address = named.get("address") or named.get("addr") or (static[0] if static else "")
            mask = named.get("mask") or (static[1] if static[1:] else "255.255.255.0")
            gateway = named.get("gateway") or (static[2] if static[2:] else "")
            try:
                whole = address if "/" in address else f"{address}/{mask}" if not six else f"{address}/64"
                if what == "delete":
                    (d.remove_ip6 if six else d.remove_ip)(card.name, str(next(a for a in card.addresses if str(a.ip) == address.partition("/")[0])) if not six else address)
                elif six:
                    d.add_ip6(card.name, whole)
                elif what == "add":
                    d.add_ip(card.name, whole)
                else:
                    d.set_ip(card.name, whole)
                if gateway and gateway.lower() != "none":
                    d.set_gateway(gateway)
            except StopIteration:
                raise Trouble("Element not found.") from None
            except SpectreError as exc:
                raise Trouble(f"{address} is not a valid address." if exc.code.startswith("address") else exc.message) from None
            return ""
        raise Trouble("The following command was not found: interface " + " ".join(rest) + ".")

    def _raised(self) -> None:
        self._boss("The requested operation requires elevation (Run as administrator).")

    def _show_ip(self, thing: str, name: str, six: bool) -> str:
        d, out = self.d, []
        cards = [self._card(name)] if name else [i for i in d.interfaces.values() if not i.point_to_point]
        if thing.startswith("rou"):
            out = ["", "Publish  Type      Met  Prefix                    Idx  Gateway/Interface Name", "-------  --------  ---  ------------------------  ---  ------------------------"]
            numbers = {i: n for n, i in enumerate(d.interfaces.values(), 2)}
            for r in (d.stack.v6 if six else d.stack).routes():
                found = (d.stack.v6 if six else d.stack)._resolve(r)
                if found:
                    out.append(f"{'No':<9}{'Manual' if r.source != 'C' else 'System':<10}{r.distance:<5}{r.network!s:<26}{numbers.get(found[0], 0):>3}  {r.next_hop or d.shown_name(found[0].name)}")
            return "\n".join(out)
        for i in cards:
            leased = i.name in d.dhcp_clients
            out += ["", f"Configuration for interface \"{d.shown_name(i.name)}\""]
            if not thing.startswith("dns"):
                out.append(f"    DHCP enabled:                         {'Yes' if leased else 'No'}")
                for a in i.addresses:
                    out += [f"    IP Address:                           {a.ip}", f"    Subnet Prefix:                        {a.network} (mask {a.netmask})"]
                gate = self.t._gateway_for(i)
                if gate:
                    out += [f"    Default Gateway:                      {gate}", "    Gateway Metric:                       1"]
                out.append("    InterfaceMetric:                      25")
            servers = [str(s) for s in d.resolver.servers] or ["None"]
            label = "DNS servers configured through DHCP: " if d.resolver.from_dhcp else "Statically Configured DNS Servers:   "
            if i is cards[0] or not name:
                out += [f"    {label} {servers[0]}", *(f"{'':42}{s}" for s in servers[1:])]
            out.append("    Register with which suffix:           Primary only")
        return "\n".join(out)

    def route(self, args: "list[str]") -> str:
        keep, rest = any(a.lower() == "-p" for a in args), [a for a in args if a.lower() not in ("-p", "-4")]
        what = (rest or [""])[0].lower()
        if what in ("", "print"):
            return self.t._route(args)
        if what not in ("add", "delete", "change"):
            raise Trouble("use: route print, route [-p] add 10.1.0.0 mask 255.255.0.0 10.0.0.1, route delete 10.1.0.0")
        self._raised()
        low = [a.lower() for a in rest]
        mask = rest[low.index("mask") + 1] if "mask" in low[:-1] else ""
        plain = [a for n, a in enumerate(rest[1:], 1) if low[n] != "mask" and low[n - 1] != "mask" and low[n] not in ("metric", "if") and low[n - 1] not in ("metric", "if")]
        if not plain or what != "delete" and len(plain) < 2:
            raise Trouble("The route addition failed: The parameter is incorrect.")
        try:
            network = str(to_any_network(plain[0] if "/" in plain[0] else f"{plain[0]}/{mask or ('0.0.0.0' if plain[0] == '0.0.0.0' else '255.255.255.255' if what != 'delete' else '')}".rstrip("/")))
        except SpectreError:
            raise Trouble("The route addition failed: The specified mask parameter is invalid. (Destination & Mask) != Destination.") from None
        d = self.d

        def drop() -> None:
            wanted = [r for r in d.stack.static_routes if r.network == to_any_network(network) or not mask and str(r.network.network_address) == plain[0]]
            if not wanted:
                raise Trouble("The route deletion failed: Element not found.")
            for r in wanted:
                d.remove_route(str(r.network), str(r.next_hop) if r.next_hop else None)
        try:
            if what in ("delete", "change"):
                drop()  # -p or not, it is gone for good
            if what != "delete":
                if not any(to_any(plain[1]) in r.network for r in d.stack.connected()) and to_any(plain[1]).version == 4:
                    raise Trouble("The route addition failed: Either the interface index is wrong or the gateway does not lie on the same network as the interface.\n"
                                  "Check the IP Address Table for the machine.")
                if any(r.network == to_any_network(network) for r in d.stack.static_routes):
                    raise Trouble("The route addition failed: The object already exists.")
                if keep:
                    d.add_route(network, plain[1])
                else:
                    with self.s.passing():
                        d.add_route(network, plain[1])
        except RouteError as exc:
            raise Trouble(f"The route {what} failed: {exc.message}") from None
        return " OK!"

    KEY = "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters"

    def reg(self, args: "list[str]") -> str:
        """Only the part where the network settings are kept."""
        if [a.lower() for a in args[:1]] != ["query"] or len(args) < 2:
            self._use("reg query HKLM\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters /s")
        wanted = args[1].upper().replace("HKLM", "HKEY_LOCAL_MACHINE", 1).rstrip("\\")
        s, d = self.s.network_settings(), self.d
        one = args[[a.lower() for a in args].index("/v") + 1] if "/v" in [a.lower() for a in args[:-1]] else ""
        keys: "dict[str, list[tuple[str, str, str]]]" = {self.KEY: [("DataBasePath", "REG_EXPAND_SZ", "%SystemRoot%\\System32\\drivers\\etc"), ("Domain", "REG_SZ", s.domain),
                                                                   ("Hostname", "REG_SZ", d.hostname), ("NameServer", "REG_SZ", "")], f"{self.KEY}\\Interfaces": []}
        gate = next((via for net, via, _ in s.routes if net == "0.0.0.0/0"), "")
        for n, (name, card) in enumerate(s.cards.items()):
            number = zlib.crc32(f"{d.name}{name}".encode())
            four = [a for a in card.addresses if ":" not in a]
            rows = [("EnableDHCP", "REG_DWORD", hex(int(card.dhcp)))]
            if four:
                from ipaddress import ip_interface
                rows += [("IPAddress", "REG_MULTI_SZ", "\\0".join(a.partition("/")[0] for a in four)),
                         ("SubnetMask", "REG_MULTI_SZ", "\\0".join(str(ip_interface(a).netmask) for a in four)), ("DefaultGateway", "REG_MULTI_SZ", gate if not n else "")]
            lease = d.dhcp_clients.get(name)
            if lease and lease.lease:
                rows += [("DhcpIPAddress", "REG_SZ", str(lease.lease.your_ip)), ("DhcpServer", "REG_SZ", str(lease.server))]
            rows.append(("NameServer", "REG_SZ", ",".join(s.dns) if not n else ""))
            keys[f"{self.KEY}\\Interfaces\\{{{number:08x}-5350-4e45-8000-{zlib.crc32(name.encode()):012x}}}"] = rows
        keys[f"{self.KEY}\\PersistentRoutes"] = [(f"{net.replace('/', ',')},{via},1", "REG_SZ", "") for net, via, _ in s.routes if net != "0.0.0.0/0" and ":" not in net]
        deep = "/s" in [a.lower() for a in args]
        chosen = [k for k in keys if k.upper() == wanted or deep and k.upper().startswith(wanted + "\\")]
        if not chosen:
            raise Trouble("ERROR: The system was unable to find the specified registry key or value.\n(Only HKLM\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters is simulated.)")
        out = []
        for key in chosen:
            rows = [r for r in keys[key] if not one or r[0].lower() == one.lower()]
            if rows or not one:
                out += ["", key, *(f"    {name}    {kind}    {value}".rstrip() for name, kind, value in rows)]
            if not deep:
                out += [k for k in keys if k.rpartition("\\")[0] == key]
        return "\n".join(out)


# --- cutting lines up --------------------------------------------------------------------------------
def _cut(line: str, marks: "tuple[str, ...]") -> "list[tuple[str, str]]":
    """Split outside quotes and brackets. Gives each part with the mark before it."""
    out, now, link, quoted, deep, at = [], "", "", False, 0, 0
    while at < len(line):
        c = line[at]
        if c == "^" and at + 1 < len(line):
            now, at = now + line[at:at + 2], at + 2
            continue
        if c == '"':
            quoted = not quoted
        elif not quoted:
            deep += (c == "(") - (c == ")")
            mark = next((m for m in marks if line.startswith(m, at)), "")
            if mark == "|" and line.startswith("||", at):
                mark = "||" if "||" in marks else ""
            if mark == "&" and line[at - 1:at] == ">":
                mark = ""
            if mark and deep <= 0:
                out.append((link, now))
                now, link, at = "", mark, at + len(mark)
                continue
        now, at = now + c, at + 1
    return [*out, (link, now)]


def _open(text: str) -> str:
    text = text.strip()
    return text[1:-1].strip().strip("\n").replace("\n", " & ") if text.startswith("(") and text.endswith(")") else text


def _else(text: str) -> "tuple[str, str]":
    """The two halves of "(yes) else (no)"."""
    deep, quoted = 0, False
    for at, c in enumerate(text):
        quoted ^= c == '"'
        deep += (c == "(") - (c == ")") if not quoted else 0
        if not deep and not quoted and re.match(r"(?<!\w)else\b", text[at:], re.I) and text[:at].strip():
            return text[:at], text[at + 4:]
    return text, ""


def _joined(text: str) -> "list[str]":
    """The lines of a batch file, with those inside ( ) put together."""
    out, now = [], ""
    for row in text.splitlines():
        now = now + " & " + row.strip() if now and not now.rstrip().endswith("(") else now + row
        bare = re.sub(r'"[^"]*"|\^.', "", now)
        if bare.count("(") > bare.count(")") and not bare.strip().lower().lstrip("@").startswith(("echo", "rem", ":")):
            continue
        out.append(re.sub(r"\(\s*&\s*", "(", re.sub(r"&\s*\)", ")", now)))
        now = ""
    return out + [now] * bool(now)


__all__ = ["Cmd"]
