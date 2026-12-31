"""The same network, in a world where everything has another name. Run: python examples/made_up_world.py

It ends by saving the world to reef.json. "spectre-net reef.json" opens it at the lab> prompt.
"""
from spectrenet import Names, Network, SpectreError
from spectrenet.__main__ import Shell

# Pick any names you like, and only for the things you want to rename.
reef = Names(
    devices={"switch": "coral", "pc": "shell", "router": "current"},
    commands={"ping": "sing", "show mac address-table": "show dwellers", "use": "dive"},
    words={"packet": "bubble"},
)
net = Network(seed=1, names=reef)
net.create("coral", "atoll", 8)
net.create("shell", "nemo", "10.0.0.1/24")
net.create("shell", "dory", "10.0.0.2/24")
net.connect("nemo", "atoll")
net.connect("dory", "atoll")
net.converge()

world = Shell(net)
for line in ("devices", "refill atoll", "dive nemo", "sing -c 2 10.0.0.2", "exit",
             "dive atoll", "enable", "show dwellers", "exit"):
    print(f"{world.prompt}{line}\n{world.execute(line)}")

# Your own code still sees the usual words, whatever the players call things.
print("kind:", net["atoll"].kind, "| called:", net.names.of(net["atoll"]))
try:
    net.create("starfish", "patrick")
except SpectreError as error:
    print(error.code, "|", net.names.text(error.message))
print("saved to", net.save("reef.json"))
