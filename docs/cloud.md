# A cloud

A cloud is somebody else's computers, rented by the minute over the network. Here it is one device, `Cloud`, and you talk to it with the command `aws` from any
computer that can reach it. It is made up, like everything else here: nothing leaves your computer, and nothing costs money.

`spectre-net cloud` opens a small shop that rents its computers. Since this morning nobody can open its page:

```text
lab> use laptop
user@laptop:~$ curl -m 5 http://shop.lab.test/
curl: (28) Connection timed out after 5000 milliseconds
user@laptop:~$ aws ec2 describe-instances --query 'Reservations[].Instances[].{Name:Tags[0].Value,State:State.Name,Public:PublicIpAddress}' --output table
----------------------------------------
|           DescribeInstances          |
+-------+------------------+-----------+
| Name  |     Public       |   State   |
+-------+------------------+-----------+
|  web  |  198.51.100.130  |  running  |
|  stock|  None            |  running  |
+-------+------------------+-----------+
```

The machine runs. So what stands between you and it, and who put it there?

```bash
aws ec2 describe-security-groups --filters Name=group-name,Values=web     # who may reach the shop
aws cloudtrail lookup-events --max-items 5 --query 'Events[].[EventTime,Username,EventName]' --output text
ssh -i shop.pem spectre@shop.lab.test                                # look from the inside
```

## Your keys

```text
user@laptop:~$ aws configure
AWS Access Key ID [None]: AKIA…
AWS Secret Access Key [None]: …
Default region name [None]: us-east-1
Default output format [None]:
```

The keys end up in `~/.aws/credentials`. In Python they are `cloud.access_key` and `cloud.secret_key`. `aws sts get-caller-identity` says who you are. In a
new lab, install the command with `sudo apt install awscli`, `brew install awscli` or `winget install Amazon.AWSCLI`. Every request is signed with your key and
goes over HTTPS through the simulated network, so it fails when a cable, the DNS or the clock is wrong.

## Rent a machine

There is a network to start with, so this is enough:

```bash
aws ec2 create-key-pair --key-name mine --query KeyMaterial --output text > mine.pem
chmod 400 mine.pem
aws ec2 create-security-group --group-name ssh --description "ssh from anywhere"
aws ec2 authorize-security-group-ingress --group-name ssh --protocol tcp --port 22 --cidr 0.0.0.0/0
AMI=$(aws ec2 describe-images --owners amazon --query 'Images[0].ImageId' --output text)
ID=$(aws ec2 run-instances --image-id $AMI --instance-type t3.micro --key-name mine --security-groups ssh \
     --query 'Instances[0].InstanceId' --output text)
aws ec2 wait instance-running --instance-ids $ID
aws ec2 describe-instances --instance-ids $ID --query 'Reservations[0].Instances[0].PublicIpAddress' --output text
ssh -i mine.pem spectre@198.51.100.129
aws ec2 terminate-instances --instance-ids $ID
```

`--user-data file://start.sh` runs a script on the first start, and `aws ec2 get-console-output` shows how that went. In the machine,
`curl http://169.254.169.254/latest/meta-data/` says what the cloud knows about it.

## Build a network

| Step | Command |
|---|---|
| a private network | `aws ec2 create-vpc --cidr-block 10.0.0.0/16` |
| a part of it | `aws ec2 create-subnet --vpc-id … --cidr-block 10.0.1.0/24` |
| a door to the internet | `aws ec2 create-internet-gateway`, then `attach-internet-gateway` |
| the way to that door | `aws ec2 create-route-table`, `create-route --destination-cidr-block 0.0.0.0/0 --gateway-id igw-…`, `associate-route-table` |
| a public address for every machine | `aws ec2 modify-subnet-attribute --subnet-id … --map-public-ip-on-launch` |
| out, but not in | `aws ec2 allocate-address`, `create-nat-gateway`, and a route with `--nat-gateway-id` |

A machine answers from outside when four things are right: a public address, a route to the internet gateway, a security group that lets you in, and a program
that listens. Every forgotten step fails the way it does in a real cloud, which is mostly silence.

## Files in buckets

```bash
aws s3 mb s3://my-pages
aws s3 cp index.html s3://my-pages/
aws s3 sync photos s3://my-pages/photos --delete
aws s3 ls s3://my-pages --recursive --human-readable --summarize
aws s3 presign s3://my-pages/index.html --expires-in 600            # a link for somebody without keys
```

To make it a web site, open it to everybody and say which page comes first. Its address is then
`http://my-pages.s3-website-us-east-1.cloud.spectre.test/`:

```bash
aws s3 website s3://my-pages --index-document index.html
aws s3api delete-public-access-block --bucket my-pages
aws s3api put-bucket-policy --bucket my-pages --policy '{"Version": "2012-10-17", "Statement":
  [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::my-pages/*"}]}'
```

## Who may do what

```bash
aws iam create-user --user-name ann
aws iam create-access-key --user-name ann
aws iam attach-user-policy --user-name ann --policy-arn arn:aws:iam::aws:policy/ReadOnlyAccess
aws configure --profile ann
aws ec2 describe-vpcs --profile ann
aws ec2 create-vpc --cidr-block 10.5.0.0/16 --profile ann              # UnauthorizedOperation
```

Write policies of your own with `put-user-policy`. `aws cloudtrail lookup-events` keeps who asked for what, from which address, and whether they were
allowed to.

## From Python

```python
from spectrenet import Cloud, Network, PC, Router

net = Network(seed=1)
isp = net.add(Router("isp", {"g0/0": "203.0.113.1/24", "g0/1": "198.51.100.1/24"}))
me = net.add(PC("me", "203.0.113.10/24", "203.0.113.1", dns="198.51.100.10"))
cloud = net.add(Cloud("cloud", "198.51.100.10/24", "198.51.100.1"))
net.connect(me, isp["g0/0"])
net.connect(cloud, isp["g0/1"])

group = cloud.call("ec2", "DescribeSecurityGroups")["SecurityGroups"][0]["GroupId"]
cloud.call("ec2", "AuthorizeSecurityGroupIngress", GroupId=group, IpProtocol="tcp", FromPort=80, ToPort=80, CidrIp="0.0.0.0/0")
web = cloud.launch("web")                                    # an ordinary PC
web.serve_http({"/": "hello from the cloud"})
address = cloud.machine("web").facts["PublicIpAddress"]
print(me.http_get(f"http://{address}/"))
```

`cloud.call(service, action, …)` takes the same parameters as the real interface and raises `CloudError` when the cloud says no. Public addresses come from the
upper half of the cloud's own network, or from `public="…"`. In a lab with a DNS server of its own, let that one forward to the cloud
(`serve_dns({…}, forwarder="198.51.100.10")`), because the cloud answers for the names in `cloud.spectre.test`.

The [events](https://ethicsyber.github.io/spectre-net/events.html) `cloud.machine`, `cloud.asked` and `cloud.refused` tell a program what happens.

The commands, the signatures, the tables and the query language are compared with the real `aws`. What the cloud itself answers follows its public manual, and no real
cloud was asked. What is left out stands in the README under "What is not modelled".
