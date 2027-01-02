"""Wireshark reads what the sample labs put on their cables, and must find nothing wrong with it."""
import subprocess

import pytest

from spectrenet.labs import LABS

THINGS_TO_DO = {
    "office": [("pc1", "ping -c 2 pc3"), ("pc1", "traceroute www.office.lab"), ("pc1", "curl http://www.office.lab/")],
    "campus": [("pc1", "ping pc2")],
    "shop": [("till1", "lpr -S printer Receipt 42"), ("pc2", "ffplay -t 1 rtsp://camera.shop.lab/live")],
    "internet": [("pc1", "curl http://www.shop.example/"), ("pc1", "traceroute www.example.net")],
    "branches": [("pc2", "ping -6 server.example.com"), ("pc1", "curl http://news.example.net/")],
    "wireless": [("laptop", "ping -c 3 server")],
    "datacentre": [("pc1", "curl http://shop.lab/"), ("web1", "ls /var/www"),
                   ("mon", "snmpwalk -v2c -c public 10.0.10.1")],
    "systems": [("linux", "sudo apt update"), ("linux", "sudo apt install -y cowsay"), ("windows", "winget install JernejSimoncic.Wget")],
    "virtual": [("tower", "virsh net-start default"), ("tower", "virsh start wiki"), ("tower", "sleep 30"), ("tower", "curl http://192.168.122.2/"),
                ("mac", "multipass launch --name box"), ("mac", "multipass exec box -- ping -c1 192.168.1.10")],
    "cloud": [("laptop", "aws ec2 describe-instances"), ("laptop", "aws s3 ls s3://shop-backups"),
              ("laptop", "ssh -i shop.pem -o StrictHostKeyChecking=no spectre@shop.lab.test ping -c1 198.51.100.53")],
    "world": [("pc2", "ping files.corp.lab"), ("anna", "curl http://files.corp.lab/")],
}
CHECKS = [f"-o{kind}.check_checksum:TRUE" for kind in ("ip", "tcp", "udp")]
WRONG = ("_ws.malformed || ip.checksum.status == 0 || tcp.checksum.status == 0 || udp.checksum.status == 0 || "
         "_ws.expert.severity >= 0x800000")


@pytest.mark.needs("tshark")
@pytest.mark.parametrize("name", LABS)
def test_wireshark_understands_every_frame(name, tmp_path):
    net = LABS[name]()
    capture = net.capture()
    net.converge()
    for device, command in THINGS_TO_DO.get(name, []):
        net[device].terminal().execute(command)
    if name == "phones":
        net["phone1"].call("1002", seconds=2)
    file = tmp_path / f"{name}.pcap"
    capture.save(str(file))
    assert len(capture) > 50

    def tshark(*options):
        return subprocess.run(["tshark", "-r", str(file), *CHECKS, *options], capture_output=True, text=True,
                              check=True).stdout
    assert tshark("-Y", WRONG) == ""
    assert "ip" in tshark("-T", "fields", "-e", "frame.protocols", "-c", "2000")
