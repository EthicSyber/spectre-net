"""The command line of the cloud next to the real ``aws``, and its signatures, its tables and its query language.

No real cloud is asked. The real command line talks to moto, a free stand-in for one, and ours to a simulated cloud.
"""
import io
import json
import os
import random
import re
import shutil
import socket
import subprocess
import sys
import time
from argparse import Namespace

import pytest

from spectrenet import PC, Cloud, Network, Router
from spectrenet.cloud_accounts import sign, signed_link
from spectrenet.terminal.aws_output import show
from spectrenet.terminal.query import Query

COMMANDS = r"""
aws ec2 create-subnet 2>&1 | grep error:
aws ec2 create-vpc --cidr-block 2>&1 | grep error:
VPC=$(aws ec2 create-vpc --cidr-block 10.0.0.0/16 --tag-specifications 'ResourceType=vpc,Tags=[{Key=Name,Value=shop},{Key=a b,Value=c d}]' --query Vpc.VpcId --output text); echo ${VPC%-*}
aws ec2 describe-vpcs --vpc-ids $VPC --query 'Vpcs[0].[CidrBlock,State,InstanceTenancy,IsDefault,Tags]'
aws ec2 describe-vpcs --filters Name=cidr,Values=10.0.0.0/16 --query 'Vpcs[].CidrBlock' --output table
aws ec2 describe-vpcs --filters Name=tag:Name,Values=sh*,x --query 'length(Vpcs)'
aws ec2 describe-vpc-attribute --vpc-id $VPC --attribute enableDnsSupport --query EnableDnsSupport
NET=$(aws ec2 create-subnet --vpc-id $VPC --cidr-block 10.0.1.0/24 --availability-zone us-east-1a --query Subnet.SubnetId --output text); echo ${NET%-*}
aws ec2 describe-subnets --subnet-ids $NET --query 'Subnets[0].{a:AvailableIpAddressCount,z:AvailabilityZone,c:CidrBlock,m:MapPublicIpOnLaunch}' --output table
aws ec2 create-subnet --vpc-id $VPC --cidr-block 10.0.1.0/24
aws ec2 create-subnet --vpc-id $VPC --cidr-block 10.9.1.0/24
aws ec2 modify-subnet-attribute --subnet-id $NET --map-public-ip-on-launch; echo $?
aws ec2 describe-subnets --subnet-ids $NET --query 'Subnets[0].MapPublicIpOnLaunch'
IGW=$(aws ec2 create-internet-gateway --query InternetGateway.InternetGatewayId --output text); aws ec2 attach-internet-gateway --internet-gateway-id $IGW --vpc-id $VPC; echo $? ${IGW%-*}
TAB=$(aws ec2 create-route-table --vpc-id $VPC --query RouteTable.RouteTableId --output text); aws ec2 create-route --route-table-id $TAB --destination-cidr-block 0.0.0.0/0 --gateway-id $IGW
aws ec2 describe-route-tables --route-table-ids $TAB --query 'RouteTables[0].Routes[].[DestinationCidrBlock,State,Origin]' --output text
SG=$(aws ec2 create-security-group --group-name web --description "web servers" --vpc-id $VPC --query GroupId --output text); echo ${SG%-*}
aws ec2 authorize-security-group-ingress --group-id $SG --protocol tcp --port 80-81 --cidr 0.0.0.0/0 --query 'SecurityGroupRules[0].[IsEgress,IpProtocol,FromPort,ToPort,CidrIpv4]'
aws ec2 describe-security-groups --group-ids $SG --query 'SecurityGroups[0].IpPermissions[].[IpProtocol,FromPort,ToPort,IpRanges[0].CidrIp]' --output text
aws ec2 authorize-security-group-ingress --group-id $SG --protocol tcp --port 80-81 --cidr 0.0.0.0/0 2>&1 | grep -o '([A-Za-z.]*)'
aws ec2 describe-vpcs --vpc-ids vpc-0123456789abcdef0 2>&1 | grep -o '([A-Za-z.]*) when calling the DescribeVpcs operation'
aws ec2 describe-instances --instance-ids i-0123456789abcdef0
aws ec2 describe-instances --query 'Reservations[]'
aws ec2 describe-vpcs --filters Name=cidr,cidr=5 2>&1 | tail -1
aws ec2 describe-vpcs --query 'Vpcs[' 2>&1 | tail -2
aws s3 mb s3://rc-bucket
echo hello > h.txt; mkdir -p d/sub; echo a > d/a.txt; echo b > d/sub/b.html; sleep 2
aws s3 cp h.txt s3://rc-bucket | tr '\r' '\n' | tail -1
aws s3 ls s3://rc-bucket | cut -c20-
aws s3 cp d s3://rc-bucket/d --recursive --quiet; aws s3 ls s3://rc-bucket | cut -c20-
aws s3 ls s3://rc-bucket --recursive --summarize --human-readable | cut -c20-
aws s3 sync d s3://rc-bucket/d; echo more >> d/a.txt; rm d/sub/b.html
aws s3 sync d s3://rc-bucket/d --delete --dryrun | sort
aws s3 cp s3://rc-bucket/h.txt got.txt --quiet; cat got.txt
aws s3 cp s3://rc-bucket/h.txt -
aws s3 cp s3://rc-bucket/none.txt x
aws s3 cp h.txt s3://rc-nobody/x --no-progress
aws s3 cp none s3://rc-bucket/
aws s3 mv s3://rc-bucket/h.txt s3://rc-bucket/i/index.html | tr '\r' '\n' | tail -1
aws s3 rm s3://rc-bucket/i/index.html
aws s3api head-object --bucket rc-bucket --key d/a.txt --query '[ContentLength,ETag,ContentType]'
aws s3api list-objects-v2 --bucket rc-bucket --prefix d/ --query 'Contents[].[Key,Size]' --output text
aws s3api get-bucket-policy --bucket rc-bucket 2>&1 | grep -o '([A-Za-z]*)'
aws s3 rb s3://rc-bucket
aws s3 cp a b
aws s3 rb s3://rc-bucket --force | sort
aws s3 ls s3://rc-bucket
aws iam create-user --user-name eve --query 'User.[UserName,Path]'
aws iam create-user --user-name eve 2>&1 | grep -o '([A-Za-z]*)'
aws iam get-user --user-name bob
aws iam create-group --group-name staff --query Group.GroupName; aws iam add-user-to-group --group-name staff --user-name eve; aws iam list-groups-for-user --user-name eve --query 'Groups[].GroupName'
aws iam put-user-policy --user-name eve --policy-name look --policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"ec2:Describe*","Resource":"*"}]}'; aws iam list-user-policies --user-name eve
aws iam get-user-policy --user-name eve --policy-name look --query PolicyDocument
aws iam delete-user --user-name eve 2>&1 | grep -o '([A-Za-z]*)'
aws configure get region; aws configure set region eu-west-1 --profile far; aws configure get region --profile far; cat ~/.aws/config
aws --profile nope s3 ls
"""


def tidy(text):
    text = text.replace("argument --cidr-block: expected 1 argument", "argument --cidr-block: expected one argument")
    return re.sub(r"(vpc|subnet|igw|rtb|sg|i)-(?!0123456789)[0-9a-f]{8,17}\b", r"\1-ID", text).strip()


@pytest.fixture(scope="module")
def aws():
    """The folder with the real command line, when it and moto are there."""
    place = os.environ.get("REALCHECK_AWS") or os.path.dirname(shutil.which("aws") or "")
    if not place or not os.path.exists(f"{place}/moto_server"):
        pytest.skip("awscli and moto are not installed (pip install awscli 'moto[server]')")
    return place


def test_commands(aws, tmp_path):
    with socket.socket() as free:
        free.bind(("127.0.0.1", 0))
        port = free.getsockname()[1]
    server = subprocess.Popen([f"{aws}/moto_server", "-p", str(port)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(150):
            try:
                socket.create_connection(("127.0.0.1", port), 1).close()
                break
            except OSError:
                time.sleep(0.2)
        (tmp_path / ".aws").mkdir()
        (tmp_path / ".aws/config").write_text("[default]\nregion = us-east-1\n")
        env = {"PATH": f"{aws}:/usr/bin:/bin", "HOME": str(tmp_path), "AWS_ACCESS_KEY_ID": "AKIAIOSFODNN7EXAMPLE", "AWS_SECRET_ACCESS_KEY": "secret", "LC_ALL": "C.UTF-8",
               "AWS_ENDPOINT_URL": f"http://127.0.0.1:{port}", "NO_PROXY": "127.0.0.1"}
        lines = COMMANDS.strip().splitlines()
        script = "".join(f"{{ {line}\n}} 2>&1\necho; echo \"[$?] =====\"\n" for line in lines)
        real = subprocess.run(["bash", "-c", script], cwd=tmp_path, env=env, capture_output=True, text=True, timeout=600).stdout.split(" =====\n")
    finally:
        server.terminate()
        server.wait(20)
    net = Network()
    net.add(Router("isp", {"g0/0": "203.0.113.1/24", "g0/1": "198.51.100.1/24"}))
    pc, cloud = net.add(PC("pc", "203.0.113.10/24", "203.0.113.1", "198.51.100.10")), net.add(Cloud("cloud", "198.51.100.10/24", "198.51.100.1"))
    net.connect(pc, "isp:g0/0")
    net.connect(cloud, "isp:g0/1")
    net.run(5)
    pc.system.packages.add("awscli")
    terminal = pc.terminal()
    terminal.execute("mkdir .aws; printf '[default]\\nregion = us-east-1\\n' > .aws/config")
    terminal.execute(f"export AWS_ACCESS_KEY_ID={cloud.access_key} AWS_SECRET_ACCESS_KEY={cloud.secret_key}")
    wrong = []
    for line, text in zip(lines, real):
        ours = tidy(terminal.execute(line))
        text = tidy(text.rpartition("[")[0])
        if ours != text:
            wrong.append(f"$ {line}\n--- real\n{text}\n--- ours\n{ours}")
    assert not wrong, "\n\n".join(wrong)


# --- the same answers, shown -------------------------------------------------------------------------------------------
KEYS = ["VpcId", "Tags", "Name", "State", "Code", "CidrBlock", "Key", "Value", "Zz", "A"]
QUERIES = ["Tags[].Name", "Tags[*].Name", "Tags[0]", "Tags[-1].Key", "*.Name", "Tags[].[Name,Key]", "Tags[?Name=='a'].Key", "Tags[?Name!=`null`]|[0]", "length(@)", "keys(@)",
           "{a:Name,b:Tags[].Key}", "Tags[].Tags[].Name", "Tags[:2]", "State.Code", "State||Code", "State&&Code", "!State", "[State,Code]", "Tags[?contains(['a','b'],Name)]",
           "not_null(State,Code)", "type(@)", "Tags[].{n:Name,t:Tags[?Key==`a`]|[0].Value}", "[Tags[].Name,Zz][]", "Tags[?Name=='a'||Key].Key", "(Tags[].Name)[0]",
           "to_string(Code)", '"VpcId"', "Tags[].*", "Tags[::-1].Name", "Tags[*].[Name][]"]


def things(seed, count):
    dice = random.Random(seed)

    def plain():
        return dice.choice([True, False, None, 1, 80, "", "a", "vpc-0123456789abcdef0", "Hello world", "x" * dice.randint(1, 40), "2026-01-01T00:00:00+00:00"])

    def thing(deep):
        return {k: plain() if dice.random() < .6 or deep > 2 else several(deep + 1) if dice.random() < .6 else thing(deep + 1)
                for k in dice.sample(KEYS, dice.randint(0 if deep else 1, 5))}

    def several(deep):
        many = range(dice.randint(0, 3))
        return [thing(deep + 1) for _ in many] if dice.random() < .6 else [plain() for _ in many]
    return [thing(0) for _ in range(count)]


def test_tables():
    formatter = pytest.importorskip("awscli.formatter")
    wrong = []
    for value in things(1, 1000):
        table = formatter.TableFormatter(Namespace(color="off", query=None))
        table.table._terminal_width = 80
        out = io.StringIO()
        table._format_response("DescribeX", value, out)
        if show(value, "table", "DescribeX").rstrip("\n") != out.getvalue().rstrip("\n"):
            wrong.append(json.dumps(value))
    assert not wrong, "\n".join(wrong[:5])


def test_queries():
    jmespath = pytest.importorskip("jmespath")
    wrong = [(q, value) for value in things(2, 600) for q in QUERIES if Query(q).find(value) != jmespath.search(q, value)]
    assert not wrong, wrong[:3]


def test_signatures(monkeypatch):
    """What proves who sends a request is the same, byte for byte."""
    auth = pytest.importorskip("botocore.auth")
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials
    when = 1767225600.0
    if hasattr(auth, "get_current_datetime"):
        import datetime
        monkeypatch.setattr(auth, "get_current_datetime", lambda remove_tzinfo=True: datetime.datetime(2026, 1, 1))
    else:
        pytest.skip("this botocore reads the clock in another way")
    keys = Credentials("AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
    request = AWSRequest("POST", "https://ec2.us-east-1.cloud.spectre.test/", data=b"{}", headers={"X-Amz-Target": "ec2.DescribeVpcs", "Content-Type": "application/json",
                                                                                                      "X-Amz-Content-Sha256": "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"})
    auth.SigV4Auth(keys, "ec2", "us-east-1").add_auth(request)
    ours = sign("POST", "ec2.us-east-1.cloud.spectre.test", "/", b"{}", keys.access_key, keys.secret_key, "us-east-1", "ec2", when,
                {"X-Amz-Target": "ec2.DescribeVpcs", "Content-Type": "application/json"})
    assert ours["Authorization"] == request.headers["Authorization"]
    request = AWSRequest("GET", "https://b.s3.us-east-1.cloud.spectre.test/a%20b.txt")
    auth.S3SigV4QueryAuth(keys, "s3", "us-east-1", 60).add_auth(request)
    assert signed_link("b.s3.us-east-1.cloud.spectre.test", "/a%20b.txt", keys.access_key, keys.secret_key, "us-east-1", when, 60) == request.url


if sys.platform == "win32":
    pytestmark = pytest.mark.skip(reason="needs Linux")
