# Save a configuration

What you type on a router or switch changes its **running** configuration, which is in memory. The **startup** configuration is what it
reads when it starts. If you do not copy one to the other, a restart takes your changes away.

```text
lab> use r1
r1>enable
r1#configure terminal
r1(config)#hostname gateway
gateway(config)#end
gateway#reload
System configuration has been modified. Save? [yes/no]: no
...
r1>
```

## Where each vendor keeps it

| | Running | Saved | Save it with | Look at the files |
|---|---|---|---|---|
| Cisco style | `system:running-config` | `nvram:startup-config` | `write memory`, or `copy running-config startup-config` | `dir nvram:`, `dir flash:`, `show file systems` |
| Arista | in memory | `flash:startup-config`, which is `/mnt/flash/startup-config` | `write`, or `copy running-config startup-config` | `dir flash:` |
| Cisco-style firewall | in memory | a hidden part of the flash, shown by `show startup-config` | `write memory` | `dir disk0:` |
| Juniper | `/config/juniper.conf.gz` | the same file: `commit` is the save | `commit` | `file list /config` |
| MikroTik | a database, not a file | the same: every command counts at once | nothing to do | `/file print` |

`show startup-config`, `show running-config` and `show archive config differences` tell you whether you forgot something. Switches keep their
VLANs in `flash:vlan.dat` too. To make a Cisco-style device new, use `write erase` and `reload`.

From Python it is `device.save_configuration()`, `device.startup_config` and `device.reload()`.

## Keep older ones

**Cisco style.** An archive keeps a numbered copy at every save, every few minutes, or when you say so:

```text
r1(config)#archive
r1(config-archive)#path flash:r1-backup
r1(config-archive)#write-memory
r1(config-archive)#time-period 1440
r1(config-archive)#end
r1#archive config
r1#show archive
r1#configure replace flash:r1-backup-1
```

`path tftp://10.0.0.5/r1` keeps them on a server instead. `configure replace` turns the running configuration into the file, and takes away what is
not in it. `copy flash:r1-backup-1 running-config` only adds. `configure replace` works on Arista as well.

**Juniper** keeps every commit by itself:

```text
ada@edge> show system commit
ada@edge> show system rollback compare 1 0
ada@edge> configure
[edit]
ada@edge# rollback 1
load complete
[edit]
ada@edge# commit
```

`request system configuration rescue save` marks a good one, and `rollback rescue` brings it back. `save FILE` and `load override FILE`,
`load merge terminal` and `load set terminal` work with files and with text you paste. End pasted text with `^D`.

**MikroTik** writes text with `/export file=office` and reads it with `/import office.rsc`. `/system backup save name=office` and
`/system backup load name=office` put the whole device back. `/system reset-configuration` starts from nothing, and keeps a backup first.

## Somewhere else

A copy on the same device does not help when the device breaks. `copy running-config tftp:` and `copy running-config scp:` ask where to put it, and
[Copy files](signing-in.md#copy-files) has the other ways.
