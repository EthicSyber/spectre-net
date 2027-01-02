# Linux, Windows and Mac

Every computer in a network runs a simulated operating system: Linux, Windows or macOS. It has a disk with the usual folders, accounts,
permissions, programs, services and a log. Files stay where you put them, and a restart forgets what was never written down.

```python
from spectrenet import Network, PC

net = Network(seed=1)
ada = net.add(PC("ada", "10.0.0.1/24"))                     # Linux
grace = net.add(PC("grace", "10.0.0.2/24", os="windows"))
steve = net.add(PC("steve", "10.0.0.3/24", os="macos"))
net.connect(ada, grace)
ada.write_file("/home/user/notes.txt", "remember the milk\n")
print(ada.terminal().execute("ls -l notes.txt"))
print(grace.terminal().execute("systeminfo"))
```

Each speaks its own language only. `ls` is not a command on Windows, and `ip a` is none on a Mac. Linux also takes the Windows names of
a few commands, such as `dir` and `tracert`.

## Try it

`spectre-net systems` opens a workshop with one computer of each kind, two Linux servers and a router. Somebody left its web page switched off:

```text
lab> use linux
user@linux:~$ curl http://intranet.workshop.lab/
curl: (7) Failed to connect to intranet.workshop.lab port 80
user@linux:~$ ssh ada@server.workshop.lab
ada@server.workshop.lab's password: workshop
ada@server:~$ systemctl status nginx
     Active: inactive (dead)
ada@server:~$ sudo systemctl enable --now nginx
```

`start` is enough for today. `enable` is what makes it come back after `sudo reboot`.

## What each one knows

| | Linux (Ubuntu style) | Windows | Mac |
|---|---|---|---|
| Command line | bash, with scripts | command prompt with batch files, and PowerShell | zsh, with scripts |
| Your files | `/home/user` | `C:\Users\user` | `/Users/user` |
| Look and change | `ls -l`, `cat`, `cp`, `nano` | `dir`, `type`, `copy`, `notepad` | as on Linux |
| Who may do what | `chmod`, `chown`, `sudo` | `icacls`, administrators | as on Linux |
| Accounts | `sudo adduser ann` | `net user ann secret /add` | `sudo sysadminctl -addUser ann` |
| Services | `systemctl`, `journalctl` | `sc`, `net start`, `Get-Service` | `launchctl`, `log show` |
| What runs | `ps aux`, `top`, `kill` | `tasklist`, `taskkill` | as on Linux |
| Programs | `sudo apt install nginx` | `winget install Insecure.Nmap` | `brew install htop` |
| Network settings | `/etc/netplan`, `netplan apply` | `netsh`, `Set-DnsClientServerAddress` | `networksetup` |
| Names of its own | `/etc/hosts` | `C:\Windows\System32\drivers\etc\hosts` | `/etc/hosts` |
| Logs | `/var/log/syslog` | `Get-EventLog System` | `/var/log/system.log` |
| DNS server | `bind9`, `/etc/bind`, `rndc`. [DNS and its logs](dns.md) | `Install-WindowsFeature DNS` | `brew install bind` |
| At set times | `crontab -e` | | `crontab -e` |
| Disks | `df -h`, `lsblk` | `vol`, `Get-Volume` | `diskutil list` |

`help` lists everything, and the [command list](https://ethicsyber.github.io/spectre-net/commands.html) has it on one page.

## Scripts

The shell has variables, arrays, loops, functions, pipes and redirection, and `sed` and `awk` are complete enough for real scripts:

```text
user@linux:~$ awk -F, 'NR>1 {s+=$3} END {print s}' parts.csv
627
user@linux:~$ for f in *.csv; do echo "$f has $(wc -l < "$f") lines"; done
parts.csv has 5 lines
user@linux:~$ (crontab -l 2>/dev/null; echo '*/5 * * * * ./backup.sh') | crontab -
```

In the command prompt, `.bat` files know `%1`, `if`, `for`, `goto` and `call`. PowerShell passes on objects instead of text:

```text
PS C:\Users\user> Import-Csv parts.csv | Sort-Object { [int]$_.pieces } -Descending | Select-Object -First 2
```

## Change a file

`nano`, `vi`, `visudo` and `crontab -e` on Linux and Mac, and `notepad` on Windows, open a file line by line, because a screen that you
can walk around in does not fit everywhere the terminal runs:

```text
user@linux:~$ nano notes.txt
[ New file: notes.txt ]
```

What you type is added at the end. `.3 TEXT` replaces line 3, `.i3 TEXT` puts one before it, `.d3` deletes it and `.p` shows the file. `^O`
saves, `^X` saves and leaves (type the two characters, or press Ctrl), and `.q` leaves without saving. In `vi`, `:a TEXT`
adds a line, `:3 TEXT` replaces line 3, and `:3d`, `:%s/old/new/g`, `:w`, `:wq` and `:q!` are as you know them.

## What a restart leaves

`sudo reboot`, `shutdown /r` or `pc.restart()` takes the computer through its start. Files, accounts, programs and enabled services stay. An
address set with `ip addr add` is gone, `/tmp` is empty, and a service that was only started is off. Settings belong into their file:

```text
user@linux:~$ sudo nano /etc/netplan/50-cloud-init.yaml
user@linux:~$ sudo netplan apply
```

`net.save("lab.json")` keeps every disk as well.

## Programs over the network

`apt`, `brew` and `winget` fetch from a computer in your network, which has to be there, be reachable and have a name:

```python
from spectrenet import Network, PC

net = Network(seed=1)
server = net.add(PC("server", "10.0.0.9/24"))
ada = net.add(PC("ada", "10.0.0.1/24", dns="10.0.0.9"))
net.connect(server, ada)
server.serve_packages()
server.serve_dns({"packages.spectre.test": "10.0.0.9"})
print(ada.terminal().execute("sudo apt update && sudo apt install -y nginx"))
```

Until then every computer has the usual network programs. `nginx`, `apache2`, `htop`, `tree` and `cowsay` have to be installed.

## Good to know

* `user` is the account you start with. It is an administrator and needs no password for `sudo`. Accounts you add have a password.
* Files and folders belong to somebody. Changing `/etc/hosts` needs `sudo`, as in `echo "10.0.0.9 box" | sudo tee -a /etc/hosts`.
* Somebody who signs in over SSH lands in a home folder of their own, `/home/ann`.
* A loop ends after 1000 rounds or a simulated hour, with `^C`, so that a mistake does not hang the program around it.
* The list of what is left out is in [the README](../README.md#what-is-not-modelled).
