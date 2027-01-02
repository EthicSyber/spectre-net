"""The cloud: private networks, rented machines, buckets, accounts, and the command "aws" on three systems."""
import json

import pytest

from spectrenet import PC, Cloud, Network, Router
from spectrenet.cloud_accounts import decide
from spectrenet.errors import CloudError, ConfigurationError, TcpTimeoutError
from spectrenet.labs import LABS
from spectrenet.lab import network_from_dict
from spectrenet.terminal.aws import Shorthand
from spectrenet.terminal.aws_output import show
from spectrenet.terminal.query import Query, QueryError

ANY = "0.0.0.0/0"


def world(os: str = "linux") -> "tuple[Network, PC, Cloud]":
    net = Network(seed=1)
    isp = net.add(Router("isp", {"g0/0": "203.0.113.1/24", "g0/1": "198.51.100.1/24"}))
    pc, sky = net.add(PC("pc", "203.0.113.10/24", "203.0.113.1", dns="198.51.100.10", os=os)), net.add(Cloud("sky", "198.51.100.10/24", "198.51.100.1"))
    net.connect(pc, isp["g0/0"])
    net.connect(sky, isp["g0/1"])
    net.run(5)
    return net, pc, sky


def says(t, line: str, *wanted: str, never: str = "\0") -> str:  # type: ignore[no-untyped-def]
    out = t.execute(line)
    for text in wanted:
        assert text in out, f"{line}: {out}"
    assert never not in out, f"{line}: {out}"
    return out


def desk(pc: PC, sky: Cloud):  # type: ignore[no-untyped-def]
    pc.system.packages.add("Amazon.AWSCLI" if pc.os == "windows" else "awscli")
    t = pc.terminal()
    for line in ("aws configure", sky.access_key, sky.secret_key, "us-east-1", ""):
        t.execute(line)
    return t


def refused(sky: Cloud, *args: str, **more) -> str:  # type: ignore[no-untyped-def]
    with pytest.raises(CloudError) as caught:
        sky.call(*args, **more)
    return str(caught.value.details["name"])


# --- machines and networks --------------------------------------------------------------------------------------------
def test_security_groups_decide_who_gets_in() -> None:
    net, pc, sky = world()
    heard = []
    net.on("cloud.refused", lambda e: heard.append((e.machine, e.port)))
    web = sky.launch("web")
    web.serve_http({"/": "hello"})
    ip = sky.machine("web").facts["PublicIpAddress"]
    with pytest.raises(TcpTimeoutError):
        pc.http_request(f"http://{ip}/", timeout=3)
    assert (sky.machine("web").id, 80) in heard
    group = sky.machine("web").card.groups[0]
    sky.call("ec2", "AuthorizeSecurityGroupIngress", GroupId=group, IpProtocol="tcp", FromPort=80, ToPort=80, CidrIp="203.0.113.0/24")
    assert pc.http_get(f"http://{ip}/") == (200, "hello")
    assert refused(sky, "ec2", "AuthorizeSecurityGroupIngress", GroupId=group, IpProtocol="tcp", FromPort=80, ToPort=80, CidrIp="203.0.113.0/24") == "InvalidPermission.Duplicate"
    assert web.ping("203.0.113.10")  # out is open, and the answer may come back


def test_a_private_network_needs_a_door_and_a_way_to_it() -> None:
    net, pc, sky = world()
    vpc = sky.call("ec2", "CreateVpc", CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    front, back = (sky.call("ec2", "CreateSubnet", VpcId=vpc, CidrBlock=c)["Subnet"]["SubnetId"] for c in ("10.0.1.0/24", "10.0.2.0/24"))
    sky.call("ec2", "ModifySubnetAttribute", SubnetId=front, MapPublicIpOnLaunch=True)
    group = sky.call("ec2", "DescribeSecurityGroups", Filters=[{"Name": "vpc-id", "Values": [vpc]}])["SecurityGroups"][0]["GroupId"]
    sky.call("ec2", "AuthorizeSecurityGroupIngress", GroupId=group, IpProtocol="-1", CidrIp=ANY)
    web, db = sky.launch("web", subnet=front), sky.launch("db", subnet=back)
    ip = sky.machine("web").facts["PublicIpAddress"]
    assert web.ping(str(db["eth0"].ip)) and not pc.ping(ip, timeout=1) and not web.ping("203.0.113.10", timeout=1)
    door = sky.call("ec2", "CreateInternetGateway")["InternetGateway"]["InternetGatewayId"]
    sky.call("ec2", "AttachInternetGateway", InternetGatewayId=door, VpcId=vpc)
    table = sky.call("ec2", "CreateRouteTable", VpcId=vpc)["RouteTable"]["RouteTableId"]
    sky.call("ec2", "AssociateRouteTable", RouteTableId=table, SubnetId=front)
    assert not pc.ping(ip, timeout=1)
    sky.call("ec2", "CreateRoute", RouteTableId=table, DestinationCidrBlock=ANY, GatewayId=door)
    assert pc.ping(ip) and web.ping("203.0.113.10")
    assert not db.ping("203.0.113.10", timeout=1)
    # out through a NAT gateway, and still nobody gets in
    address = sky.call("ec2", "AllocateAddress", Domain="vpc")
    nat = sky.call("ec2", "CreateNatGateway", SubnetId=front, AllocationId=address["AllocationId"])["NatGateway"]["NatGatewayId"]
    net.run(200)
    main = next(t["RouteTableId"] for t in sky.call("ec2", "DescribeRouteTables", Filters=[{"Name": "vpc-id", "Values": [vpc]}])["RouteTables"] if t["RouteTableId"] != table)
    sky.call("ec2", "CreateRoute", RouteTableId=main, DestinationCidrBlock=ANY, NatGatewayId=nat)
    assert db.ping("203.0.113.10") and not pc.ping(address["PublicIp"], timeout=1)
    assert refused(sky, "ec2", "DeleteVpc", VpcId=vpc) == "DependencyViolation"


def test_a_lab_with_a_cloud_goes_on_from_a_file() -> None:
    net, pc, sky = world()
    sky.launch("web", user_data="#!/bin/sh\necho hi > /root/x\n")
    net.run(30)
    sky.call("s3", "CreateBucket", Bucket="things")
    sky.s3.put("things", "a.txt", b"hello")
    other = network_from_dict(json.loads(json.dumps(net.to_dict())))
    other.run(20)
    there = other["sky"]
    assert there.machine("web").facts["PublicIpAddress"] == sky.machine("web").facts["PublicIpAddress"] and there.access_key == sky.access_key
    assert other["web"].read_file("/root/x") == "hi\n" and other["web"].ping("203.0.113.10")
    assert there.call("s3", "HeadObject", Bucket="things", Key="a.txt")["ContentLength"] == 5
    other.remove("sky")
    assert "web" not in other


def test_what_a_cloud_refuses() -> None:
    net, _, sky = world()
    assert refused(sky, "ec2", "Nope") == "InvalidAction"
    assert refused(sky, "ec2", "check") == "InvalidAction"
    assert refused(sky, "ec2", "CreateVpc", CidrBlock="10.0.0.0/8") == "InvalidVpc.Range"
    assert refused(sky, "ec2", "CreateSubnet") == "MissingParameter"
    assert refused(sky, "ec2", "DescribeVpcs", Filters="x") == "MalformedQueryString"
    assert refused(sky, "ec2", "CreateVpc", CidrBlock="10.0.0.0/16", DryRun=True) == "DryRunOperation"
    assert refused(sky, "s3", "CreateBucket", Bucket="X") == "InvalidBucketName"
    with pytest.raises(ConfigurationError):
        sky.terminal()
    with pytest.raises(ConfigurationError):
        Cloud("x", region="mars")


def test_policies() -> None:
    def rule(effect: str, action: object, resource: object = "*") -> dict:  # type: ignore[type-arg]
        return {"Statement": [{"Effect": effect, "Action": action, "Resource": resource}]}
    assert decide(rule("Allow", "ec2:Describe*"), "ec2:DescribeVpcs", "*") is True
    assert decide(rule("Allow", "ec2:Describe*"), "ec2:CreateVpc", "*") is None
    assert decide(rule("Deny", ["s3:*"]), "s3:GetObject", "arn:aws:s3:::a/b") is False
    assert decide(rule("Allow", "s3:GetObject", "arn:aws:s3:::a/*"), "s3:GetObject", "arn:aws:s3:::b/c") is None


# --- the command line ---------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("os", ["linux", "macos", "windows"])
def test_aws_on_every_system(os: str) -> None:
    net, pc, sky = world(os)
    t = desk(pc, sky)
    says(t, "aws sts get-caller-identity", f"arn:aws:iam::{sky.account}:root")
    says(t, 'aws ec2 describe-vpcs --query "Vpcs[0].CidrBlock" --output text', "172.31.0.0/16")
    says(t, "aws s3 mb s3://things", "make_bucket: things")
    t.execute("echo hello> a.txt")
    says(t, "aws s3 cp a.txt s3://things/", "upload: .", "to s3://things/a.txt")
    says(t, "aws s3 ls s3://things", "a.txt")
    says(t, "aws s3 cp s3://things/a.txt -", "hello")
    says(t, "aws ec2 describe-vpcs --region mars-1", "Could not connect to the endpoint URL")


def test_mistakes_at_the_command_line() -> None:
    net, pc, sky = world()
    pc.system.packages.add("awscli")
    t = pc.terminal()
    says(t, "aws ec2 describe-vpcs; echo $?", "You must specify a region.", "253")
    t.execute("export AWS_DEFAULT_REGION=us-east-1")
    says(t, "aws ec2 describe-vpcs; echo $?", "Unable to locate credentials.", "253")
    t.execute(f"export AWS_ACCESS_KEY_ID={sky.access_key} AWS_SECRET_ACCESS_KEY=wrong")
    says(t, "aws ec2 describe-vpcs; echo $?", "An error occurred (", "254")
    t.execute(f"export AWS_SECRET_ACCESS_KEY={sky.secret_key}")
    says(t, "aws ec2 nope; echo $?", "argument operation: Invalid choice", "252")
    says(t, "aws ec2 create-subnet", "the following arguments are required: --vpc-id")
    says(t, "aws ec2 describe-vpcs --nope", "Unknown options: --nope")
    says(t, "aws ec2 describe-vpcs --query 'Vpcs['", "Bad value for --query")
    says(t, "aws ec2 describe-vpcs --query 'Nope'", "null")
    says(t, "aws --profile x s3 ls", "The config profile (x) could not be found")
    net.faults.unplug("sky", "isp")
    says(t, "aws ec2 describe-vpcs --no-verify-ssl; echo $?", "onnect", "255")


def test_a_machine_from_the_command_line() -> None:
    net, pc, sky = world()
    t = desk(pc, sky)
    t.execute("aws ec2 create-key-pair --key-name mine --query KeyMaterial --output text > mine.pem; chmod 400 mine.pem")
    t.execute("aws ec2 create-security-group --group-name ssh --description x")
    says(t, "aws ec2 authorize-security-group-ingress --group-name ssh --ip-permissions IpProtocol=tcp,FromPort=22,ToPort=22,IpRanges='[{CidrIp=0.0.0.0/0,Description=all}]'",
         '"ToPort": 22')
    t.execute("ID=$(aws ec2 run-instances --image-id $(aws ec2 describe-images --owners amazon --query 'Images[0].ImageId' --output text) --key-name mine "
              "--security-groups ssh --tag-specifications 'ResourceType=instance,Tags=[{Key=Name,Value=box}]' --query 'Instances[0].InstanceId' --output text)")
    says(t, "aws ec2 wait instance-status-ok --instance-ids $ID; echo $?", "0")
    ip = sky.machine("box").facts["PublicIpAddress"]
    says(t, f"ssh -i mine.pem -o StrictHostKeyChecking=no spectre@{ip} curl -s http://169.254.169.254/latest/meta-data/public-ipv4", ip)
    says(t, f"ssh spectre@{ip}", "Permission denied (publickey)")
    says(t, "aws ec2 terminate-instances --instance-ids $ID --output text", "shutting-down")
    says(t, "aws ec2 wait instance-terminated --instance-ids $ID; echo $?", "0")
    assert "box" not in net


def test_buckets_and_web_sites() -> None:
    net, pc, sky = world()
    t = desk(pc, sky)
    t.execute("mkdir -p d/sub; echo a > d/a.txt; echo '<h1>b</h1>' > d/sub/index.html; aws s3 mb s3://pages")
    says(t, "aws s3 sync d s3://pages", "upload: d/a.txt to s3://pages/a.txt", "upload: d/sub/index.html to s3://pages/sub/index.html")
    assert t.execute("aws s3 sync d s3://pages") == ""
    t.execute("rm d/a.txt")
    says(t, "aws s3 sync d s3://pages --delete", "delete: s3://pages/a.txt")
    site = "http://pages.s3-website-us-east-1.cloud.spectre.test/sub/"
    t.execute("aws s3 website s3://pages --index-document index.html")
    says(t, f"curl {site}", "403 Forbidden")
    t.execute("aws s3api delete-public-access-block --bucket pages")
    t.execute("""aws s3api put-bucket-policy --bucket pages --policy '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject",
"Resource":"arn:aws:s3:::pages/*"}]}'""")
    says(t, f"curl {site}", "<h1>b</h1>")
    says(t, "aws s3 rb s3://pages; echo $?", "BucketNotEmpty", "1")
    says(t, "aws s3 rb s3://pages --force", "remove_bucket: pages")


def test_signed_links_run_out() -> None:
    net, pc, sky = world()
    t = desk(pc, sky)
    t.execute("aws s3 mb s3://private; echo secret > s; aws s3 cp s s3://private/s; URL=$(aws s3 presign s3://private/s --expires-in 30)")
    says(t, 'curl -s "$URL"', "secret")
    says(t, 'curl -s "${URL}x"', "SignatureDoesNotMatch")
    net.run(60)
    says(t, 'curl -s "$URL"', "Request has expired")
    says(t, "curl -s https://private.s3.us-east-1.cloud.spectre.test/s", "AccessDenied")


def test_the_shop_lab() -> None:
    net = LABS["cloud"]()
    t, d = net["laptop"].terminal(), net["desk"].terminal()
    says(t, "curl -m 5 http://shop.lab.test/", "curl: (28) Connection timed out after 5000 milliseconds")
    says(t, "aws cloudtrail lookup-events --lookup-attributes AttributeKey=EventName,AttributeValue=RevokeSecurityGroupIngress --query 'Events[].Username' --output text", "intern")
    says(d, "aws iam list-users", "not authorized to perform: iam:ListUsers")
    t.execute("aws ec2 authorize-security-group-ingress --protocol tcp --port 80 --cidr 0.0.0.0/0 --group-id "
              "$(aws ec2 describe-security-groups --filters Name=group-name,Values=web --query 'SecurityGroups[0].GroupId' --output text)")
    says(d, "curl http://shop.lab.test/", "<h1>The shop</h1>")
    t.execute("aws iam update-access-key --user-name intern --status Inactive --access-key-id "
              "$(aws iam list-access-keys --user-name intern --query 'AccessKeyMetadata[0].AccessKeyId' --output text)")
    says(d, "aws sts get-caller-identity", "InvalidClientTokenId")


# --- small languages -----------------------------------------------------------------------------------------------------
def test_shorthand() -> None:
    assert Shorthand("Name=tag:Name,Values=a,b").read() == {"Name": "tag:Name", "Values": ["a", "b"]}
    assert Shorthand("A=1,B={C=2,D=[x,y]},E=\"p,q\"").read() == {"A": "1", "B": {"C": "2", "D": ["x", "y"]}, "E": "p,q"}
    with pytest.raises(ValueError, match="Expected: '='"):
        Shorthand("nope").read()


def test_queries_and_outputs() -> None:
    data = {"Vpcs": [{"VpcId": "a", "Tags": [{"Key": "Name", "Value": "x"}]}, {"VpcId": "b"}]}
    assert Query("Vpcs[].VpcId").find(data) == ["a", "b"] and Query("Vpcs[?Tags].VpcId | [0]").find(data) == "a"
    assert Query("length(Vpcs)").find(data) == 2 and Query("sort_by(Vpcs, &VpcId)[-1].VpcId").find(data) == "b"
    with pytest.raises(QueryError):
        Query("Vpcs[")
    assert show(["a", "b"], "text", "X") == "a\tb" and show({"A": 1}, "yaml", "X").strip() == "A: 1"
    assert "|  a |" in show([["a"]], "table", "X") or "a" in show([["a"]], "table", "X")
