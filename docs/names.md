# Your own names

In a made-up world, a switch may not be called a switch. Give things the names of your world, and everything goes on working
as before. Rename as much or as little as you like: what you leave out keeps its usual name.

```python
from spectrenet import Names, Network

net = Network(names=Names(
    devices={"switch": "coral", "pc": "shell"},
    commands={"ping": "sing", "show mac address-table": "show dwellers", "use": "dive"},
    words={"packet": "bubble"},
))
net.create("coral", "atoll", 8)                 # the same as net.add(Switch("atoll", 8))
net.create("shell", "nemo", "10.0.0.1/24")
net.create("shell", "dory", "10.0.0.2/24", os="windows")
net.connect("nemo", "atoll")
net.connect("dory", "atoll")
net.converge()
print(net["nemo"].terminal().execute("sing 10.0.0.2"))
```

The names in this example are only an example. Any text of one line will do, also with spaces in it.

## The three lists

| List | What it renames | Where it shows |
|---|---|---|
| `devices` | kinds of device | the list and the messages at `lab>`, `net.create`, and `net.names.text` |
| `commands` | what is typed | every prompt: `lab>`, switches, routers, firewalls and PCs, with `?`, `help` and error messages |
| `words` | any other word that is shown | everything above, and what device terminals print |

* **Devices.** Each kind is renamed on its own, so a new name for `switch` leaves `layer3switch` alone. "Switches" and "a
  switch" follow by themselves. An unusual plural goes in `words`, such as `{"switches": "coral"}`.
* **Commands.** The first words of a command can have another name, and whatever follows stays the same: `sing -c 2 10.0.0.2`.
  The usual command works too, so nothing a player knows stops working. If a new name is also a usual command, the new
  meaning wins.
* **Words.** Device terminals print what the real equipment would, so a new name for `switch` does not touch them. Put a word
  in `words` to change it there too. This only changes the screen. To let players type it, rename the command as well.

Device names such as `sw1`, host names, addresses and prompts are yours already, and are never translated.

## What your code sees

Code does not have to know about any of this. `device.kind` is still `"switch"`, events and error codes keep their names, and
`device.configure(...)`, configurations and recordings are in the usual words. To show something from Python to a player:

```python
from spectrenet import SpectreError

print(net.names.of(net["atoll"]))               # coral
print(net.names.kind("coral"))                  # switch
try:
    net["marlin"]
except SpectreError as error:
    print(net.names.text(error.message))        # also for hints and device.status()
```

## Change them later

```python
net.names.rename(devices={"router": "current"}, commands={"traceroute": "drift"})
net.names.rename(words={"packet": None})        # back to the usual word
```

Two things cannot share a name, and a refused change leaves everything as it was. `net.save` keeps the names with the
network, and versions of spectre-net from before this feature open such a file with the usual names.

[`examples/made_up_world.py`](https://github.com/EthicSyber/spectre-net/blob/main/examples/made_up_world.py) is a whole small world to start from.

## Device types of your own

Renaming is enough for a switch that only has another name. When a device should also do something new, make a class of your
own from one that spectre-net has. `net.save` keeps it, with the attributes you list in `saved_fields`:

```python
from spectrenet import PC


class Drone(PC):
    saved_fields = ("battery_left",)

    def __init__(self, name, *args, **options):
        super().__init__(name, *args, **options)
        self.battery_left = 100


world = Network()
world.add(Drone("scout", "10.0.0.1/24")).battery_left = 40
world.save("world.json")
print(Network.load("world.json")["scout"].battery_left)     # 40, and it is a Drone again
```

* The class must have been defined, or its file imported, before you load.
* It has to accept the same arguments as the class it is made from.
* What you list in `saved_fields` must be text, numbers, lists or dictionaries.
