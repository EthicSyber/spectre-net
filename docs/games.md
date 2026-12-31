# In a game

spectre-net has no graphics and never prints. It tells you what happens, and your game decides what that looks like. The
map in the [lab terminal](https://ethicsyber.github.io/spectre-net/play.html) works exactly this way.

Three small games are built this way, and you can [play them in your browser](https://ethicsyber.github.io/spectre-net/arcade.html):

* [The night shift](https://ethicsyber.github.io/spectre-net/shift.html), against the clock: guard two buildings against the
  [red ghosts](security.md).
* [Cold wire](https://ethicsyber.github.io/spectre-net/coldwire.html), a detective story: find the one thing that is broken in a
  hotel's network. The clues are what real commands print.
* [Storm season](https://ethicsyber.github.io/spectre-net/stormy.html), about building: lay cables between villages, and let
  spanning tree find another way when lightning cuts one.

Each has two halves, which are a good place to start your own. In the night shift they are:

* [`site/play/shift.py`](https://github.com/EthicSyber/spectre-net/blob/main/site/play/shift.py) holds the buildings. It types a
  ward into a switch, lets a colleague open a page or a ghost attack, and reports what the network made of it, together with
  the frames to draw.
* [`site/play/shift.js`](https://github.com/EthicSyber/spectre-net/blob/main/site/play/shift.js) is the game: the clock, the
  player, the score and the drawing. It never decides whether an attack works.

The others are [`coldwire.py`](https://github.com/EthicSyber/spectre-net/blob/main/site/play/coldwire.py) with [`coldwire.js`](https://github.com/EthicSyber/spectre-net/blob/main/site/play/coldwire.js),
and [`stormy.py`](https://github.com/EthicSyber/spectre-net/blob/main/site/play/stormy.py) with [`stormy.js`](https://github.com/EthicSyber/spectre-net/blob/main/site/play/stormy.js).

## Keep time together

Simulated time stands still until you run it. In a game loop, let as much of it pass as you want each frame to show:

```python
from spectrenet import Network, PC, Switch

net = Network(seed=7)
sw = net.add(Switch("sw1"))
sw.configure("interface range g0/1 - 8\n spanning-tree portfast")
for n in (1, 2, 3):
    net.connect(net.add(PC(f"pc{n}", f"10.0.0.{n}/24")), sw)


def update(seconds):
    """Called once per drawn frame."""
    net.run(seconds)
```

A frame crosses a cable in about a tenth of a millisecond, far too fast to see. Collect the events and play them back
slower, or give the cables more delay with `net.connect("a", "b", latency=0.5)`.

`net["pc1"].ping(...)` runs the clock itself until the ping is over, which is handy in a script and wrong in a game loop.
Start one without waiting like this:

```python
def finished(result, error):
    print("finished:", error or result)


net["pc1"].start_ping("10.0.0.2", finished, count=3)
for _ in range(300):
    update(1 / 60)
```

`start_traceroute` and `start_http_get` work the same way. All three are also right inside an event handler, where the clock
is already running. `error` is None unless something went wrong, such as a name that nobody knows.

## Draw what moves

```python
from spectrenet.capture import describe

def spark(event):
    port = net[event.device].interface(event.interface)
    if port.link:
        kind, text = describe(event.raw)
        print(f"{event.time:.6f}  {event.device} to {port.link.other(port).device.name}  {kind}  {text}")

stop = net.on("frame.sent", spark)
net["pc1"].ping("10.0.0.3", count=1)
stop()
```

`net.on` takes one name, a family such as `"wifi.*"`, or `"*"`. It returns a function that ends the subscription. All of
them are listed under [Events](https://ethicsyber.github.io/spectre-net/events.html).

## Give the player something to do

Every device with a command line has one you can put behind a text box:

```python
terminal = net["pc2"].terminal()
print(terminal.prompt)
print(terminal.execute("ping -c 1 10.0.0.1"))
```

And everything that can go wrong is a method on `net.faults`:

```python
net.faults.unplug("pc1", "sw1")
net.faults.loss("pc2", "sw1", 0.3)
print(net["pc2"].ping("10.0.0.1", count=2, timeout=1))
net.faults.clear()
```

## Save the game

```python
net.save("savegame.json")
net = Network.load("savegame.json")
```

A save keeps the devices, cables and their settings. What a device has learnt since it was switched on, such as its ARP
table, is learnt again after loading. Classes of your own are kept too, see
[device types of your own](names.md#device-types-of-your-own).

## Same story every time

Two networks built the same way from the same `seed` behave the same, down to which packets a bad cable loses. So a puzzle
that works for you works for every player.
