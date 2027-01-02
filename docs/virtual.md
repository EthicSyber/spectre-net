# Virtual machines

A computer can have computers inside, and you set them up from its command line: `virsh` and `virt-install` on Linux, Hyper-V in PowerShell on
Windows, and `multipass` on all three systems. A virtual machine is a whole computer of its own, with a disk, accounts, programs and a network card.

`spectre-net virtual` opens three computers that are ready for it, and one machine that will not start:

```text
lab> use tower
user@tower:~$ virsh list --all
 Id   Name   State
-----------------------
 -    wiki   shut off
user@tower:~$ virsh start wiki
error: Failed to start domain 'wiki'
error: Requested operation is not valid: network 'default' is not active
```

Why is the network not active, and what does the wiki say once it runs?

## Linux: libvirt

```bash
sudo apt install libvirt-daemon-system virtinst        # not needed in the lab
cd /var/lib/libvirt/images
sudo qemu-img create -f qcow2 -b spectre-linux-1-cloudimg-amd64.img -F qcow2 web.qcow2 10G
virt-install --name web --memory 2048 --vcpus 2 --disk path=/var/lib/libvirt/images/web.qcow2 \
  --import --osinfo spectre1 --network network=default --cloud-init user-data=$HOME/user-data --noautoconsole
virsh domifaddr web                                    # its address, after half a minute
ssh ada@192.168.122.2
```

`web.qcow2` only keeps what differs from the cloud image under it. `user-data` is a cloud-init file: it says which accounts, packages and commands the
machine gets on its first start, and the machine's own `/var/log/cloud-init-output.log` says how that went.

| To | Type |
|---|---|
| install from a disc | `virt-install … --disk size=20 --cdrom spectre-linux-1-live-server-amd64.iso` (from `http://packages.spectre.test/images/`) |
| sit in front of it | `virsh console web`, and `^]` to leave |
| switch it off | `virsh shutdown web`, or `virsh destroy web`, which pulls the plug |
| keep a way back | `virsh snapshot-create-as web before`, later `virsh snapshot-revert web before` |
| copy it | `virt-clone --original web --auto-clone` |
| see or change everything | `virsh dumpxml web`, `virsh edit web` |
| see what is inside an image | `qemu-img info web.qcow2` |
| remove it with its disk | `virsh undefine web --remove-all-storage` |

Machines on the network `default` reach the world through their host, and the world does not reach them. Give a machine an address of the real network with
a bridge: put `br0` with `interfaces: [eth0]` under `bridges:` in `/etc/netplan/`, `sudo netplan apply`, and use `--network bridge=br0`.

## Windows: Hyper-V

```powershell
Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V -All        # restarts, not needed in the lab
New-VHD -Path C:\web.vhdx -ParentPath C:\images\spectre-linux-1.vhdx -Differencing
New-VM -Name web -MemoryStartupBytes 2GB -Generation 2 -VHDPath C:\web.vhdx -SwitchName "Default Switch"
Start-VM web
Get-VMNetworkAdapter -VMName web
vmconnect localhost web
```

`Checkpoint-VM`, `Restore-VMSnapshot`, `Set-VMProcessor`, `Set-VMMemory`, `Stop-VM` and `Remove-VM` do what they say. Make networks with
`New-VMSwitch -SwitchType Internal` and `New-NetNat`, or hang machines on the real one with `New-VMSwitch -NetAdapterName Ethernet`.

## Mac, and everywhere: multipass

```bash
multipass launch --name box --cpus 2 --memory 2G
multipass shell box
multipass exec box -- ip a
multipass transfer notes.txt box:
multipass list
multipass delete --purge box
```

Install it with `brew install multipass`, `sudo snap install multipass` or `winget install Canonical.Multipass`.

## From Python

```python
from spectrenet import HomeRouter, Network, PC

net = Network(seed=1)
home, host = net.add(HomeRouter("home")), net.add(PC("host", "dhcp"))
net.connect(host, home)
net.run(20)

web = host.vms.create("web", "linux", memory=1024)       # installed and started
net.run(30)
print(web.state, web.ip)
print(host.ping(web.ip))
print(web.computer.terminal().execute("hostname"))       # an ordinary PC, also as net["web"]
web.snapshot("before")
web.shutdown()
```

The [events](https://ethicsyber.github.io/spectre-net/events.html) `vm.started` and `vm.stopped` tell a program what happens. Machines, their disks and
snapshots are kept by `net.save`.

`virsh`, `virt-install` and `qemu-img` are compared with the real ones, command by command. Hyper-V and multipass follow their manuals. What is left out
stands in the README under "What is not modelled".
