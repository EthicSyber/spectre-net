"""Build a small network, watch it work, then break it. Run: python examples/break_things.py"""
from spectrenet import PC, Network, Router, Switch

net = Network()
pc1 = net.add(PC("pc1", ip="10.0.1.10/24", gateway="10.0.1.1", dns="10.0.2.10"))
web = net.add(PC("web", ip="10.0.2.10/24", gateway="10.0.2.1"))
sw1 = net.add(Switch("sw1"))
r1 = net.add(Router("r1", {"g0/0": "10.0.1.1/24", "g0/1": "10.0.2.1/24"}))
net.connect(pc1, sw1)
net.connect(sw1, r1["g0/0"])
net.connect(r1["g0/1"], web)

web.serve_dns({"www.lab": "10.0.2.10"})
web.serve_http({"/": "hello from the simulation"})
net.converge()  # spanning tree needs 30 simulated seconds, as on a real switch

print(pc1.http_get("http://www.lab/"))
print("path:", pc1.traceroute("www.lab"), "| reverse:", pc1.reverse("10.0.2.10"))

print("\nWhat a ping looks like on pc1's cable:")
with net.capture(pc1, only="ARP,ICMP") as cap:
    pc1.ping("www.lab", count=2)
print(cap)

net.on("packet.dropped", lambda e: print(f"  {e.device} dropped a packet: {e.reason}"))
print("\nUnplugging the web server:")
net.faults.unplug("r1", "web")
print(pc1.ping("10.0.2.10", count=2))
net.faults.clear()

print("\nThe switch and the PC speak different languages:")
print(sw1.terminal().run("enable\nshow mac address-table"))
print(pc1.terminal().run("arp -a\nip route"))
