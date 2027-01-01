"""The operating systems of computers: files, programs, accounts, services, and what a restart leaves."""
import json

import pytest

from spectrenet import PC, Network, Switch


def office() -> "tuple[Network, PC, PC, PC, PC]":
    net = Network(seed=1)
    srv, lin = net.add(PC("srv", "10.0.0.9/24")), net.add(PC("lin", "10.0.0.1/24", dns="10.0.0.9"))
    win, mac = net.add(PC("win", "10.0.0.2/24", dns="10.0.0.9", os="windows")), net.add(PC("mac", "10.0.0.3/24", dns="10.0.0.9", os="macos"))
    sw = net.add(Switch("sw", 8))
    for d in (srv, lin, win, mac):
        net.connect(d, sw)
    sw.configure("interface range g0/1 - 8\n spanning-tree portfast")
    srv.serve_packages()
    srv.serve_dns({"packages.spectre.test": "10.0.0.9"})
    net.run(2)
    return net, srv, lin, win, mac


def one(os: str = "linux") -> PC:
    net = Network(seed=1)
    a, b = net.add(PC("desk", "10.0.0.1/24", os=os)), net.add(PC("other", "10.0.0.2/24"))
    net.connect(a, b)
    return a


def says(t, line: str, *wanted: str, never: str = "\0") -> str:  # type: ignore[no-untyped-def]
    out = t.execute(line)
    for text in wanted:
        assert text in out, f"{line}: {out}"
    assert never not in out, f"{line}: {out}"
    return out


# --- Linux ---------------------------------------------------------------------------------------------------
def test_linux_keeps_files_with_owners_and_permissions() -> None:
    t = one().terminal()
    t.execute("mkdir -p work/notes && echo hello > work/notes/a.txt")
    says(t, "cat work/notes/a.txt", "hello")
    says(t, "ls -l work/notes", "-rw-rw-r-- 1 user user 6", "a.txt")
    says(t, "touch /etc/mine", "Permission denied")
    says(t, "echo x > /etc/mine", "Permission denied")
    says(t, "echo '10.9.9.9 box' | sudo tee -a /etc/hosts", "10.9.9.9 box")
    says(t, "getent hosts box", "10.9.9.9")
    says(t, "cat /etc/shadow", "Permission denied")
    t.execute("chmod 000 work/notes/a.txt")
    says(t, "cat work/notes/a.txt", "Permission denied")
    says(t, "rm -r work && ls work", "No such file or directory")


def test_linux_runs_scripts() -> None:
    t = one().terminal()
    t.execute("printf '#!/bin/bash\\nfor i in $(seq $1); do echo \"$i of $#\"; done\\n' > s.sh")
    says(t, "./s.sh 2", "Permission denied")
    t.execute("chmod +x s.sh")
    assert t.execute("./s.sh 2") == "1 of 1\n2 of 1"
    assert t.execute("x=5; (( x *= 2 )); echo $x; false; echo $?") == "10\n1"
    assert t.execute("awk -F: '$3 == 0 { print $1 }' /etc/passwd") == "root"
    says(t, "while true; do :; done", "^C")  # stops by itself
    assert "command not found" in t.execute("nosuchthing")


def test_linux_accounts_and_sudo() -> None:
    pc = one()
    t = pc.terminal()
    says(t, "useradd ann", "Permission denied")
    t.execute("sudo useradd -m -s /bin/bash ann")
    t.execute("echo ann:secret | sudo chpasswd")
    says(t, "id ann", "(ann)")
    says(t, "ls -ld /home/ann", "ann ann")
    t.execute("sudo -i")
    says(t, "whoami", "root")
    t.execute("exit")
    says(t, "whoami", "user")
    far = pc.network["other"].terminal()
    says(far, "ssh ann@10.0.0.1", "Connection refused")
    pc.serve_ssh()
    far.execute("ssh ann@10.0.0.1")
    if "password" not in far.prompt:
        far.execute("yes")
    far.execute("secret")
    says(far, "pwd", "/home/ann")
    far.execute("sudo ls /root")
    assert far.prompt == "[sudo] password for ann: " and far.hidden
    says(far, "secret", "ann is not in the sudoers file")


def test_linux_services_and_packages_come_over_the_network() -> None:
    net, srv, lin, _, _ = office()
    t = lin.terminal()
    says(t, "nginx -v", "not found")
    says(t, "sudo apt update", "packages.spectre.test")
    says(t, "sudo apt install -y nginx", "Setting up nginx")
    says(t, "systemctl is-active nginx", "active")
    t.execute("echo '<h1>mine</h1>' | sudo tee /var/www/html/index.html")
    says(srv.terminal(), "curl http://10.0.0.1/", "<h1>mine</h1>")
    t.execute("sudo systemctl disable --now nginx")
    says(srv.terminal(), "curl http://10.0.0.1/", "Failed to connect")
    srv.power_off()
    says(t, "sudo apt update", "Could not connect", "Some index files failed to download")


def test_linux_restart_forgets_what_was_not_written_down() -> None:
    pc = one()
    t = pc.terminal()
    t.execute("echo keep > kept; echo gone > /tmp/gone; sudo ip addr add 10.0.0.77/24 dev eth0")
    says(t, "ip addr show dev eth0", "10.0.0.77")
    t.execute("sudo reboot")
    pc.network.run(60)
    t = pc.terminal()
    says(t, "cat kept", "keep")
    says(t, "ls /tmp", never="gone")
    says(t, "ip addr show dev eth0", "10.0.0.1/24", never="10.0.0.77")


def test_linux_netplan() -> None:
    pc = one()
    t = pc.terminal()
    t.execute("sudo sed -i 's/10.0.0.1/10.0.0.50/' /etc/netplan/50-cloud-init.yaml")
    says(t, "ip -br addr", "10.0.0.1/24")
    t.execute("sudo netplan apply")
    says(t, "ip -br addr", "10.0.0.50/24")


def test_linux_cron() -> None:
    pc = one()
    t = pc.terminal()
    t.execute("echo '*/5 * * * * date >> /home/user/log.txt' | crontab -")
    says(t, "crontab -l", "*/5")
    pc.network.run(1000)
    assert 3 <= int(t.execute("wc -l < log.txt")) <= 4


def test_linux_disks_fill_up() -> None:
    t = one().terminal()
    says(t, "df -h /", "/dev/")
    says(t, "lsblk", "disk")
    says(t, "fallocate -l 900G big", "No space left on device")
    says(t, "dd if=/dev/zero of=ten bs=1M count=10", "10+0 records in", "10485760 bytes (10 MB, 10 MiB) copied")
    says(t, "du -h ten", "10M")


# --- Windows -----------------------------------------------------------------------------------------------
def test_command_prompt_files_and_batch() -> None:
    t = one("windows").terminal()
    t.execute("echo hello world > f.txt")
    says(t, "type f.txt", "hello world")
    t.execute("md a\\b")
    says(t, "copy f.txt a\\b\\g.txt", "1 file(s) copied.")
    says(t, "dir a\\b", "g.txt", "1 File(s)")
    says(t, "type F.TXT | find \"hello\"", "hello")  # names are the same in capitals
    t.execute("echo @echo off> u.bat")
    t.execute("echo if \"%1\"==\"x\" (echo yes) else (echo no %1)>> u.bat")
    assert t.execute("u x").strip() == "yes"
    says(t, "ls", "is not recognized as an internal or external command")
    assert t.execute("set /a 3*4+1") == "13"


def test_windows_accounts_and_who_may_do_what() -> None:
    pc = one("windows")
    t = pc.terminal()
    says(t, "net user ann Secret1 /add", "completed successfully")  # "user" is an administrator
    pc.serve_ssh()
    far = pc.network["other"].terminal()
    far.execute("ssh ann@10.0.0.1")
    if "password" not in far.prompt:
        far.execute("yes")
    far.execute("Secret1")
    says(far, "whoami", "desk\\ann")
    says(far, "net user bob Secret1 /add", "Access is denied")
    says(far, "echo x> C:\\Windows\\x.txt", "Access is denied.")
    says(far, "dir C:\\Users\\user", "Access is denied.", never="Directory of")


def test_windows_settings() -> None:
    t = one("windows").terminal()
    says(t, "tasklist", "explorer.exe")
    says(t, "sc query Dhcp", "RUNNING")
    says(t, "systeminfo", "Windows")
    says(t, "ipconfig", "10.0.0.1")
    t.execute('netsh interface ip set address "Ethernet" static 10.0.0.9 255.255.255.0 10.0.0.2')
    says(t, "ipconfig", "10.0.0.9", "Default Gateway . . . . . . . . . : 10.0.0.2")
    says(t, "reg query HKLM\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters /v HostName", "REG_SZ", "desk")


def test_powershell_hands_on_objects() -> None:
    t = one("windows").terminal()
    t.execute("powershell")
    assert t.prompt.startswith("PS C:\\Users\\user>")
    assert t.execute("1..3 | ForEach-Object { $_ * 2 }") == "2\n4\n6"
    assert t.execute("$x = 5; if ($x -gt 3) { 'big' } else { 'small' }") == "big"
    t.execute("'one','two' | Set-Content l.txt")
    assert t.execute("(Get-Content l.txt).Count") == "2"
    assert t.execute("Get-Content l.txt | Where-Object { $_ -like 't*' }") == "two"
    says(t, "Get-NetIPAddress -AddressFamily IPv4 | Select-Object -ExpandProperty IPAddress", "10.0.0.1")
    says(t, "Get-Service | Where-Object Status -eq 'Running' | Select-Object -First 1", "Running")
    t.execute("exit")
    says(t, "powershell -Command \"(Get-Date).Year\"", "1993" if "1993" in t.execute("date /t") else "20")


def test_winget_and_brew() -> None:
    _, _, _, win, mac = office()
    says(win.terminal(), "winget install JernejSimoncic.Wget", "Successfully installed")
    says(win.terminal(), "winget list", "Wget")
    says(mac.terminal(), "brew install htop", "htop")
    says(mac.terminal(), "brew list", "htop")


# --- Mac -----------------------------------------------------------------------------------------------------
def test_mac_has_its_own_places_and_commands() -> None:
    t = one("macos").terminal()
    says(t, "pwd", "/Users/user")
    says(t, "sw_vers", "macOS", "ProductVersion")
    says(t, "ls /", "Applications", "Library", "Users")
    says(t, "networksetup -getinfo Ethernet", "10.0.0.1")
    says(t, "systemctl", "command not found")
    says(t, "ip a", "command not found")
    t.execute("echo hi > a.txt")
    says(t, "stat -f %z a.txt", "3")
    says(t, "echo x > /System/x", "zsh: ")
    says(t, "launchctl list", "PID")


# --- all of them -----------------------------------------------------------------------------------------------
@pytest.mark.parametrize("os", ["linux", "windows", "macos"])
def test_files_survive_in_a_lab_file(os: str, tmp_path) -> None:  # type: ignore[no-untyped-def]
    pc = one(os)
    t = pc.terminal()
    t.execute("echo kept > note.txt")
    net = pc.network
    net.save(tmp_path / "a.json")
    again = Network.load(tmp_path / "a.json")
    says(again["desk"].terminal(), "type note.txt" if os == "windows" else "cat note.txt", "kept")
    again.save(tmp_path / "b.json")
    assert (tmp_path / "a.json").read_text() == (tmp_path / "b.json").read_text()


def test_lab_files_from_before_there_were_systems(tmp_path) -> None:  # type: ignore[no-untyped-def]
    net = one().network
    net.save(tmp_path / "a.json")
    data = json.loads((tmp_path / "a.json").read_text())
    for device in data["devices"]:
        device.pop("system", None)
    (tmp_path / "a.json").write_text(json.dumps(data))
    says(Network.load(tmp_path / "a.json")["desk"].terminal(), "ls /", "etc")


def test_mac_asks_for_the_time() -> None:
    pc = one("macos")
    other, t = pc.network["other"], pc.terminal()
    says(t, "sntp 10.0.0.2", "Exchange failed")
    other.serve_time(1)
    other.wall.shift(30.0)
    assert abs(float(t.execute("sntp 10.0.0.2").split()[0]) - (other.wall.time - pc.wall.time)) < 0.01
    t.execute("sudo systemsetup -setnetworktimeserver 10.0.0.2")
    pc.network.run(60)
    assert abs(float(t.execute("sntp 10.0.0.2").split()[0])) < 0.01


def test_powershell_tables_and_json() -> None:
    t = one("windows").terminal()
    t.execute("powershell")
    t.execute("'part,pieces','bolt,120','washer,400','nut,95' | Set-Content parts.csv")
    assert t.execute("Import-Csv parts.csv | Sort-Object { [int]$_.pieces } -Descending | Select-Object -ExpandProperty part") == "washer\nbolt\nnut"
    t.execute("Import-Csv parts.csv | Where-Object { [int]$_.pieces -lt 100 } | Export-Csv few.csv -NoTypeInformation")
    assert t.execute("Get-Content few.csv") == '"part","pieces"\n"nut","95"'
    assert t.execute("""'{"a":[1,2]}' | ConvertFrom-Json | ConvertTo-Json -Compress""") == '{"a":[1,2]}'


def test_the_workshop() -> None:
    from spectrenet.labs import systems
    net = systems()
    net.converge()
    t = net["linux"].terminal()
    says(t, "./backup.sh", "kept parts")
    says(t, "curl http://intranet.workshop.lab/", "Failed to connect")
    for line in ("ssh ada@server.workshop.lab", "yes", "workshop", "sudo systemctl enable --now nginx", "workshop", "sudo reboot"):
        t.execute(line)
    net.run(90)
    says(net["mac"].terminal(), "curl http://intranet.workshop.lab/", "Workshop intranet")
    r1 = net["r1"]
    r1.configure("hostname oops")
    r1.reload()
    net.run(60)
    assert r1.hostname == "r1" and r1.archive.names == ["flash:r1-backup-1"]
