"""aws: the command line of the cloud, on Linux, Windows and a Mac.

It reads its keys from ``~/.aws`` or from variables, signs what it asks for, and sends it over the simulated network to the
cloud that the name of the service leads to. So it fails the way the real one does when the network, the names or the keys
are wrong.
"""
from __future__ import annotations

import json
import posixpath
import re
from base64 import b64decode, b64encode
from typing import TYPE_CHECKING, Any, Callable, Iterator
from urllib.parse import quote

from ..cloud import DOMAIN
from ..cloud_accounts import sign, signed_link
from ..cloud_storage import file_type
from ..errors import (CertificateError, CloudError, DnsError, NetworkError, ProxyError, SpectreError, TcpTimeoutError, TerminalError, TlsError,
                      TransportError)
from ..files import claimed
from ..packets.http import HttpMessage, split_url
from .aws_output import FORMATS, show
from .query import Query, QueryError

if TYPE_CHECKING:
    from .host import HostTerminal

VERSION = "2.22.0"
# What every command takes. "!" has to be there, "*" is a list, "#" a number, "?" is on or off, "{" has parts, and "@" is a file's worth of bytes.
TAGS, FILTERS = "tag-specifications{*", "filters{*"
EC2 = {
    "allocate-address": f"domain {TAGS}", "associate-address": "allocation-id instance-id public-ip allow-reassociation?",
    "associate-route-table": "route-table-id! subnet-id", "attach-internet-gateway": "internet-gateway-id! vpc-id!",
    "authorize-security-group-egress": "group-id! ip-permissions{* protocol port cidr source-group",
    "authorize-security-group-ingress": "group-id group-name ip-permissions{* protocol port cidr source-group", "create-default-vpc": "",
    "create-image": f"instance-id! name! description no-reboot? {TAGS}", "create-internet-gateway": TAGS, "create-key-pair": f"key-name! key-type key-format {TAGS}",
    "create-nat-gateway": f"subnet-id! allocation-id connectivity-type {TAGS}",
    "create-route": "route-table-id! destination-cidr-block gateway-id nat-gateway-id", "create-route-table": f"vpc-id! {TAGS}",
    "create-security-group": f"description! group-name! vpc-id {TAGS}", "create-subnet": f"vpc-id! cidr-block availability-zone {TAGS}",
    "create-tags": "resources!* tags!{*", "create-vpc": f"cidr-block instance-tenancy {TAGS}", "delete-internet-gateway": "internet-gateway-id!",
    "delete-key-pair": "key-name key-pair-id", "delete-nat-gateway": "nat-gateway-id!", "delete-route": "route-table-id! destination-cidr-block",
    "delete-route-table": "route-table-id!", "delete-security-group": "group-id group-name", "delete-subnet": "subnet-id!", "delete-tags": "resources!* tags{*",
    "delete-vpc": "vpc-id!", "deregister-image": "image-id!", "describe-addresses": f"allocation-ids* public-ips* {FILTERS}",
    "describe-availability-zones": FILTERS, "describe-images": f"image-ids* owners* {FILTERS}", "describe-instance-status": f"instance-ids* include-all-instances? {FILTERS}",
    "describe-instance-types": f"instance-types* {FILTERS}", "describe-instances": f"instance-ids* {FILTERS}", "describe-internet-gateways": f"internet-gateway-ids* {FILTERS}",
    "describe-key-pairs": f"key-names* key-pair-ids* {FILTERS}", "describe-nat-gateways": f"nat-gateway-ids* filter{{* {FILTERS}", "describe-regions": FILTERS,
    "describe-route-tables": f"route-table-ids* {FILTERS}", "describe-security-groups": f"group-ids* group-names* {FILTERS}", "describe-subnets": f"subnet-ids* {FILTERS}",
    "describe-tags": FILTERS, "describe-volumes": f"volume-ids* {FILTERS}", "describe-vpc-attribute": "attribute! vpc-id!", "describe-vpcs": f"vpc-ids* {FILTERS}",
    "detach-internet-gateway": "internet-gateway-id! vpc-id!", "disassociate-address": "association-id public-ip", "disassociate-route-table": "association-id!",
    "get-console-output": "instance-id! latest?", "import-key-pair": f"key-name! public-key-material!@ {TAGS}",
    "modify-instance-attribute": "instance-id! groups* instance-type~ source-dest-check? disable-api-termination? instance-initiated-shutdown-behavior",
    "modify-subnet-attribute": "subnet-id! map-public-ip-on-launch?", "modify-vpc-attribute": "vpc-id! enable-dns-hostnames~ enable-dns-support~",
    "reboot-instances": "instance-ids!*", "release-address": "allocation-id public-ip", "replace-route": "route-table-id! destination-cidr-block gateway-id nat-gateway-id",
    "replace-route-table-association": "association-id! route-table-id!", "revoke-security-group-egress": "group-id! ip-permissions{* protocol port cidr source-group",
    "revoke-security-group-ingress": "group-id group-name ip-permissions{* protocol port cidr source-group",
    "run-instances": "image-id count instance-type key-name security-group-ids* security-groups* subnet-id user-data@ associate-public-ip-address? private-ip-address "
                     f"block-device-mappings{{* network-interfaces{{* placement{{ metadata-options{{ instance-initiated-shutdown-behavior {TAGS}",
    "start-instances": "instance-ids!*", "stop-instances": "instance-ids!* force? hibernate?", "terminate-instances": "instance-ids!*",
}
IAM = {
    **{f"{verb}-{who}-policy": f"{who}-name! policy-arn!" for who in ("user", "group") for verb in ("attach", "detach")},
    **{f"put-{who}-policy": f"{who}-name! policy-name! policy-document!" for who in ("user", "group")},
    **{f"{verb}-{who}-policy": f"{who}-name! policy-name!" for who in ("user", "group") for verb in ("get", "delete")},
    **{f"list-{who}-policies": f"{who}-name!" for who in ("user", "group")}, **{f"list-attached-{who}-policies": f"{who}-name!" for who in ("user", "group")},
    "add-user-to-group": "group-name! user-name!", "remove-user-from-group": "group-name! user-name!", "create-access-key": "user-name", "create-group": "group-name!",
    "create-policy": "policy-name! policy-document! description", "create-user": "user-name! tags{*", "delete-access-key": "user-name access-key-id!",
    "delete-group": "group-name!", "delete-policy": "policy-arn!", "delete-user": "user-name!", "get-group": "group-name!", "get-policy": "policy-arn!",
    "get-policy-version": "policy-arn! version-id!", "get-user": "user-name", "list-access-keys": "user-name", "list-groups": "", "list-groups-for-user": "user-name!",
    "list-policies": "scope only-attached?", "list-users": "", "update-access-key": "user-name access-key-id! status!",
}
S3API = {
    "copy-object": "bucket! copy-source! key!", "create-bucket": "bucket! create-bucket-configuration{ acl", "delete-bucket": "bucket!", "delete-bucket-policy": "bucket!",
    "delete-bucket-tagging": "bucket!", "delete-bucket-website": "bucket!", "delete-object": "bucket! key!", "delete-public-access-block": "bucket!",
    "get-bucket-location": "bucket!", "get-bucket-policy": "bucket!", "get-bucket-tagging": "bucket!", "get-bucket-website": "bucket!", "get-object": "bucket! key! outfile!.",
    "get-public-access-block": "bucket!", "head-bucket": "bucket!", "head-object": "bucket! key!", "list-buckets": "",
    "list-objects-v2": "bucket! delimiter max-keys# prefix continuation-token", "put-bucket-policy": "bucket! policy!", "put-bucket-tagging": "bucket! tagging!{",
    "put-bucket-website": "bucket! website-configuration!{", "put-object": "bucket! key! body@ content-type metadata{",
    "put-public-access-block": "bucket! public-access-block-configuration!{",
}
SERVICES: "dict[str, dict[str, str]]" = {
    "cloudtrail": {"lookup-events": "lookup-attributes{* max-results#"}, "ec2": EC2, "iam": IAM, "s3api": S3API, "sts": {"get-caller-identity": ""}}
S3 = {"ls": "list buckets, or what is in one", "website": "make a bucket a web site", "cp": "copy files", "mv": "move files", "rm": "delete files",
      "sync": "copy what is new or has changed", "mb": "make a bucket", "rb": "remove a bucket", "presign": "an address that works for anybody, for a while"}
GLOBAL = {"--region", "--profile", "--output", "--query", "--endpoint-url", "--color", "--cli-read-timeout", "--cli-connect-timeout", "--ca-bundle",
          "--cli-binary-format", "--max-items", "--page-size", "--starting-token"}
SWITCHES = {"--no-cli-pager", "--no-paginate", "--debug", "--no-verify-ssl", "--no-sign-request", "--no-cli-auto-prompt", "--dry-run", "--no-dry-run"}
LISTS = {"Values", "Groups", "Tags", "TagSet", "UserIdGroupPairs", "IpRanges", "Ipv6Ranges", "PrefixListIds"}
WAITS: "dict[str, dict[str, tuple[str, str, str, tuple[str, ...], int]]]" = {  # the call, what to look at, what it must be, what it must never be, and the pause
    "ec2": {
        "image-available": ("describe-images", "Images[].State", "available", ("failed",), 15),
        "instance-exists": ("describe-instances", "length(Reservations[]) > `0`", "True", (), 5),
        "instance-running": ("describe-instances", "Reservations[].Instances[].State.Name", "running", ("shutting-down", "terminated", "stopping"), 15),
        "instance-status-ok": ("describe-instance-status", "InstanceStatuses[].InstanceStatus.Status", "ok", (), 15),
        "instance-stopped": ("describe-instances", "Reservations[].Instances[].State.Name", "stopped", ("pending", "terminated"), 15),
        "instance-terminated": ("describe-instances", "Reservations[].Instances[].State.Name", "terminated", ("pending", "stopping"), 15),
        "nat-gateway-available": ("describe-nat-gateways", "NatGateways[].State", "available", ("failed", "deleting", "deleted"), 15),
        "nat-gateway-deleted": ("describe-nat-gateways", "NatGateways[].State", "deleted", (), 15),
        "subnet-available": ("describe-subnets", "Subnets[].State", "available", (), 15),
        "system-status-ok": ("describe-instance-status", "InstanceStatuses[].SystemStatus.Status", "ok", (), 15),
        "vpc-available": ("describe-vpcs", "Vpcs[].State", "available", (), 15)},
    "iam": {"user-exists": ("get-user", "User.UserName != `null`", "True", (), 1)},
    "s3api": {"bucket-exists": ("head-bucket", "BucketRegion != `null`", "True", (), 5), "object-exists": ("head-object", "ETag != `null`", "True", (), 5)},
}
ABSENT = ("InvalidInstanceID.NotFound", "NoSuchEntity", "404", "NatGatewayNotFound")
USAGE = """
usage: aws [options] <command> <subcommand> [<subcommand> ...] [parameters]
To see help text, you can run:

  aws help
  aws <command> help
  aws <command> <subcommand> help
"""


def camel(name: str) -> str:
    return "".join(w[:1].upper() + w[1:] for w in name.split("-"))


class Shorthand:
    """Key=Value,Other=[a,b],More={Key=Value}, which saves writing JSON."""

    def __init__(self, text: str) -> None:
        self.text, self.at = text, 0

    def read(self) -> "dict[str, Any]":
        out = self._pairs("")
        if self.at < len(self.text):
            self._wrong("end of text")
        return out

    def _wrong(self, wanted: str) -> None:
        got = f"'{self.text[self.at]}'" if self.at < len(self.text) else "'EOF'"
        raise ValueError(f"Expected: '{wanted}', received: {got} for input:\n{self.text}\n{' ' * self.at}^")

    def _pairs(self, end: str) -> "dict[str, Any]":
        out: "dict[str, Any]" = {}
        while self.at < len(self.text) and self.text[self.at] != end:
            found = re.compile(r"\s*([\w.:/@#-]+)\s*").match(self.text, self.at)
            if not found:
                self._wrong("=")
            assert found
            self.at = found.end()
            if self.text[self.at:self.at + 1] != "=":
                self._wrong("=")
            self.at += 1
            value: Any = self._value(end)
            while self.text[self.at:self.at + 1] == "," and not re.match(r",\s*[\w.:/@#-]+\s*=", self.text[self.at:]):  # a=1,2,3
                self.at += 1
                more = self._value(end)
                value = [*value, more] if isinstance(value, list) else [value, more]
            out[found[1]] = [value] if found[1] in LISTS and not isinstance(value, list) else value
            if self.text[self.at:self.at + 1] == ",":
                self.at += 1
            elif self.text[self.at:self.at + 1] not in ("", end):
                self._wrong(",")
        return out

    def _value(self, end: str) -> Any:
        rest = self.text[self.at:]
        if rest[:1] == "[":
            self.at += 1
            out = []
            while self.text[self.at:self.at + 1] not in ("]", ""):
                out.append(self._value("]"))
                if self.text[self.at:self.at + 1] == ",":
                    self.at += 1
            if self.text[self.at:self.at + 1] != "]":
                self._wrong("]")
            self.at += 1
            return out
        if rest[:1] == "{":
            self.at += 1
            inside = self._pairs("}")
            if self.text[self.at:self.at + 1] != "}":
                self._wrong("}")
            self.at += 1
            return inside
        found = re.match(r"\"((?:[^\"\\]|\\.)*)\"|'((?:[^'\\]|\\.)*)'", rest) or re.match(
            r"()()(?:\\.|[^,\\" + re.escape({"]": "]", "}": "}"}.get(end, "")) + r"])*", rest)
        assert found
        self.at += found.end()
        text = found[1] or found[2] or ("" if rest[:1] in "\"'" and rest else found[0])
        return re.sub(r"\\(.)", r"\1", text).strip()


class AwsCommands:
    def __init__(self, terminal: "HostTerminal") -> None:
        self.t, self.d = terminal, terminal.device
        self.options: "dict[str, str]" = {}
        self.switches: "set[str]" = set()

    def commands(self) -> "dict[str, tuple[Callable[[list[str]], str], str]]":
        return {"aws": (self.run, 'the cloud (aws configure, then aws ec2 describe-instances, aws s3 ls, aws iam list-users ... "aws help" has the list)')}

    # --- the words that were typed ------------------------------------------------------------------------------------
    def run(self, args: "list[str]") -> str:
        self.options, self.switches, rest, queue = {}, set(), [], list(args)
        while queue:
            word = queue.pop(0)
            name, sign, value = word.partition("=")
            if name in GLOBAL:
                if not sign and (not queue or queue[0].startswith("--")):
                    raise self._usage(f"argument {name}: expected one argument")
                self.options[name[2:]] = value if sign else queue.pop(0)
            elif word in SWITCHES:
                self.switches.add(word)
            elif word == "--version":
                return f"aws-cli/{VERSION} Python/3.12.6 {'Darwin/24' if self.d.os == 'macos' else 'Windows/11' if self.d.os == 'windows' else 'Linux/6.8'} exe/x86_64"
            else:
                rest.append(word)
        if self.options.get("output", "json") not in FORMATS:
            raise self._choices("argument --output", FORMATS)
        if "query" in self.options:
            try:
                Query(self.options["query"])
            except QueryError as exc:
                text = self.options["query"]
                raise self._fail(f"\nBad value for --query {text}: {exc}\n\"{text}\"\n" + " " * (exc.at + 1) + "^", 252) from None
        if not rest:
            raise self._usage("the following arguments are required: command")
        what, more = rest[0], rest[1:]
        if what == "help":
            return self._help()
        if what == "configure":
            return self._configure(more)
        if what == "s3":
            return Copies(self).run(more)
        if what not in SERVICES:
            raise self._choices("argument command", [*sorted([*SERVICES, "configure", "s3"])])
        if not more:
            raise self._usage("the following arguments are required: operation")
        if more[0] == "help":
            return f"The commands of aws {what}:\n" + "\n".join(f"  {n}" for n in sorted([*SERVICES[what], *(["wait"] if what in WAITS else [])]))
        if more[0] == "wait" and what in WAITS:
            return self._wait(what, more[1:])
        if more[0] not in SERVICES[what]:
            raise self._choices("argument operation", sorted(SERVICES[what]))
        if "help" in more[1:]:
            return f"aws {what} {more[0]}\n" + "\n".join(f"  {'' if s.endswith('.') else '--'}{re.sub('[^a-z0-9-]', '', s)}" + "   (needed)" * ("!" in s)
                                                         for s in SERVICES[what][more[0]].split())
        out = self._do(what, more[0], self._parameters(what, more[0], more[1:]))
        return self._shown(out, camel(more[0]))

    def _fail(self, text: str, status: int) -> TerminalError:
        return self.t.plain(text, status)

    def _usage(self, text: str) -> TerminalError:
        return self._fail(f"{USAGE}\naws: error: {text}\n", 252)

    def _choices(self, what: str, names: Any) -> TerminalError:
        names = list(names)
        rows = [" | ".join(f"{n:<40}" for n in names[i:i + 2]) for i in range(0, len(names), 2)]
        return self._usage(f"{what}: Invalid choice, valid choices are:\n\n" + "\n".join(rows))

    def _help(self) -> str:
        return ("aws talks to a cloud. Give it your keys with \"aws configure\" first.\n\nusage: aws [options] <command> <subcommand> [parameters]\n\nCommands:\n"
                "  configure   your keys, and which region and output you want\n  cloudtrail  who asked for what\n  ec2         machines, networks and firewalls\n"
                "  iam         people, groups, keys and policies\n  s3          copy files to and from buckets\n  s3api       buckets and their settings\n"
                "  sts         who you are\n\nOptions: --region, --profile, --output (json, text, table, yaml), --query (pick parts of the answer), --endpoint-url, --no-verify-ssl\n"
                "\"aws <command> help\" lists the commands of a service, and \"aws <command> <subcommand> help\" what one takes.")

    def _parameters(self, service: str, action: str, args: "list[str]") -> "dict[str, Any]":
        """Read the options of one command into what the cloud wants to hear."""
        known: "dict[str, str]" = {}
        loose: "list[str]" = []
        for spec in SERVICES[service][action].split():
            name = re.sub("[^a-z0-9-]", "", spec)
            known[name] = spec[len(name):]
            if spec.endswith("."):
                loose.append(name)
        given: "dict[str, Any]" = {}
        unknown, queue = [], list(args)
        while queue:
            word = queue.pop(0)
            name, sign, value = word[2:].partition("=") if word.startswith("--") else ("", "", "")
            no = name.startswith("no-") and name not in known and "?" in known.get(name[3:], "")
            if no or name in known and "?" in known[name]:
                given[name[3:] if no else name] = not no
                continue
            if name not in known or name in loose:
                if not word.startswith("--") and loose:
                    given[loose.pop(0)] = word
                else:
                    unknown.append(word)
                continue
            kind, words = known[name], [value] if sign else []
            while not sign and queue and not queue[0].startswith("--") and (not words or "*" in kind) or not words and not sign and queue and re.fullmatch(r"-\d+", queue[0]):
                words.append(queue.pop(0))
            if not words and "~" not in kind:
                raise self._usage(f"argument --{name}: expected {'at least one argument' if '*' in kind else 'one argument'}")
            given[name] = self._read(name, kind, words)
        missing = [n if "." in k else f"--{n}" for n, k in known.items() if "!" in k and n not in given]
        if missing:
            raise self._usage(f"the following arguments are required: {', '.join(missing)}")
        if unknown:
            raise self._fail(f"{USAGE}\nUnknown options: {', '.join(unknown)}\n", 252)
        return self._translate(service, action, given)

    def _read(self, name: str, kind: str, words: "list[str]") -> Any:
        words = [self._from_file(name, w, "@" in kind) if "@" not in kind or w.startswith(("file://", "fileb://")) else w for w in words]
        if "@" in kind:
            return words[0]
        if "~" in kind:  # a value that may also be written as a structure
            text = words[0] if words else "true"
            value = text.partition("=")[2] if text.startswith("Value=") else self._json(name, text).get("Value") if text.startswith("{") else text
            return value if name == "instance-type" else str(value).lower() == "true"
        if "{" in kind:
            if words[0].lstrip().startswith(("{", "[")):
                value = self._json(name, " ".join(words))
                return value if "*" not in kind or isinstance(value, list) else [value]
            out = []
            for word in words:
                try:
                    out.append(Shorthand(word).read())
                except ValueError as exc:
                    raise self._fail(f"\nError parsing parameter '--{name}': {exc}", 252) from None
            if name in ("filters", "filter"):
                for n, one in enumerate(out):
                    for key in one:
                        if key not in ("Name", "Values"):
                            raise self._fail(f'\nParameter validation failed:\nUnknown parameter in Filters[{n}]: "{key}", must be one of: Name, Values', 252)
            if name not in ("tag-specifications", "tags", "filters", "filter", "tagging"):
                out = [_typed(o) for o in out]
            return out if "*" in kind else out[0]
        if "#" in kind:
            if not re.fullmatch(r"-?\d+", words[0]):
                raise self._usage(f"argument --{name}: invalid literal for int() with base 10: '{words[0]}'")
            return int(words[0])
        if "*" in kind:
            if len(words) == 1 and words[0].startswith("["):
                return self._json(name, words[0])
            return words
        return words[0]

    def _json(self, name: str, text: str) -> Any:
        try:
            return json.loads(text)
        except ValueError as exc:
            raise self._fail(f"\nError parsing parameter '--{name}': Invalid JSON: {exc}\nJSON received: {text}", 252) from None

    def _from_file(self, name: str, word: str, raw: bool = False) -> Any:
        if not word.startswith(("file://", "fileb://")):
            return word
        path = word.partition("://")[2]
        try:
            return self.t.disk.read_bytes(path) if word.startswith("fileb") or raw else self.t.disk.read(path)
        except SpectreError:
            raise self._fail(f"\nError parsing parameter '--{name}': Unable to load paramfile {word}: [Errno 2] No such file or directory: '{path}'", 252) from None

    def _translate(self, service: str, action: str, given: "dict[str, Any]") -> "dict[str, Any]":
        """The short forms of the command line, and the names that the cloud uses."""
        out: "dict[str, Any]" = {}
        for name, value in given.items():
            if name == "count":
                found = re.fullmatch(r"(\d+)(?::(\d+))?", value)
                if not found:
                    raise self._usage("argument --count: count parameter should be of the form min[:max]")
                out["MinCount"], out["MaxCount"] = int(found[1]), int(found[2] or found[1])
            elif name == "user-data" or name == "public-key-material":
                raw = value if isinstance(value, bytes) else value.encode()
                if name == "public-key-material" and isinstance(value, str) and not value.startswith("ssh-"):
                    out[camel(name)] = value  # somebody did it already
                else:
                    out[camel(name)] = b64encode(raw).decode()
            elif name == "protocol":
                out["IpProtocol"] = "-1" if value == "all" else value
            elif name == "port":
                low, _, high = (value, "", value) if re.fullmatch(r"-?\d+", value) else value.partition("-")
                if not re.fullmatch(r"-?\d+", low) or not re.fullmatch(r"-?\d+", high):
                    raise self._fail(f"\nParameter validation failed:\nInvalid type for parameter IpPermissions[0].FromPort, value: {value}, type: <class 'str'>, valid types: <class 'int'>", 252)
                out["FromPort"], out["ToPort"] = int(low), int(high)
            elif name == "cidr":
                out["CidrIp"] = value
            elif name == "source-group":
                out["SourceGroupId" if value.startswith("sg-") else "SourceGroupName"] = value
            else:
                out[camel(name)] = value
        if service == "ec2" and "--dry-run" in self.switches:
            out["DryRun"] = True
        return out

    # --- asking ------------------------------------------------------------------------------------------------------------
    def _variable(self, name: str) -> str:
        """A variable of the shell, whichever that is."""
        if self.d.os == "windows":
            return self.t.front.get(name) if self.t.front else ""
        return str(self.t.shell.environment().get(name) or "")

    def _file(self, name: str) -> str:
        return self._variable("AWS_CONFIG_FILE" if name == "config" else "AWS_SHARED_CREDENTIALS_FILE") or f"{self.t.account.home}/.aws/{name}"

    def _sections(self, name: str) -> "dict[str, dict[str, str]]":
        """What is in ~/.aws/config or ~/.aws/credentials."""
        try:
            text = self.t.disk.read(self._file(name))
        except SpectreError:
            return {}
        out: "dict[str, dict[str, str]]" = {}
        here: "dict[str, str]" = {}
        for line in text.splitlines():
            line = line.strip()
            if line.startswith("[") and line.endswith("]"):
                here = out.setdefault(line[1:-1].strip().removeprefix("profile ").strip().strip("\"'"), {})
            elif "=" in line and not line.startswith(("#", ";")):
                key, _, value = line.partition("=")
                here[key.strip()] = value.strip()
        return out

    @property
    def profile(self) -> str:
        return self.options.get("profile") or self._variable("AWS_PROFILE") or self._variable("AWS_DEFAULT_PROFILE")

    def _settings(self) -> "dict[str, tuple[str, str, str]]":
        """Every setting with where it comes from, as "aws configure list" shows it."""
        name = self.profile or "default"
        config, keys = self._sections("config"), self._sections("credentials")
        if self.profile and name not in config and name not in keys and name != "default":
            raise self._fail(f"\nThe config profile ({name}) could not be found", 255)
        out = {}
        for what, option, names in (("access_key", "", ("AWS_ACCESS_KEY_ID",)), ("secret_key", "", ("AWS_SECRET_ACCESS_KEY",)),
                                    ("region", "region", ("AWS_REGION", "AWS_DEFAULT_REGION")), ("output", "output", ("AWS_DEFAULT_OUTPUT",)),
                                    ("endpoint_url", "endpoint-url", ("AWS_ENDPOINT_URL",))):
            field = {"access_key": "aws_access_key_id", "secret_key": "aws_secret_access_key"}.get(what, what)
            by_name = next((v for n in names if (v := self._variable(n))), "")
            if option and self.options.get(option):
                out[what] = self.options[option], "manual", f"--{option}"
            elif by_name and not (self.options.get("profile") and not option):
                out[what] = by_name, "env", str(list(names)) if len(names) > 1 else ""
            elif not option and keys.get(name, {}).get(field):
                out[what] = keys[name][field], "shared-credentials-file", ""
            elif config.get(name, {}).get(field):
                out[what] = config[name][field], "config-file", "~/.aws/config"
        return out

    def _place(self, service: str, bucket: str = "") -> "tuple[str, str]":
        """Where to send requests for a service, and the region."""
        settings = self._settings()
        region = settings.get("region", ("",))[0]
        if not region and service == "s3":
            region = "us-east-1"
        if not region and service != "iam":
            raise self._fail('\nYou must specify a region. You can also configure your region by running "aws configure".', 253)
        known = settings.get("endpoint_url", ("",))[0].rstrip("/")
        if known:
            return known, region or "us-east-1"
        host = f"{service}.{DOMAIN}" if service == "iam" else f"{bucket + '.' if bucket else ''}{service}.{region}.{DOMAIN}"
        return f"https://{host}", region or "us-east-1"

    def _keys(self) -> "tuple[str, str]":
        settings = self._settings()
        if "access_key" not in settings or "secret_key" not in settings:
            raise self._fail('\nUnable to locate credentials. You can configure credentials by running "aws configure".', 253)
        return settings["access_key"][0], settings["secret_key"][0]

    def send(self, method: str, service: str, target: str, body: bytes = b"", headers: "dict[str, str] | None" = None, bucket: str = "") -> HttpMessage:
        """One signed request. ``target`` begins with a slash."""
        known = bool(self._settings().get("endpoint_url"))
        place, region = self._place(service, "" if known else bucket)
        target = f"/{bucket}{target}" if known and bucket else target
        parts = split_url(place + "/", secure=True)
        if not parts:
            raise self._fail(f"\nInvalid endpoint: {place}", 255)
        host = place.partition("://")[2]
        more = headers or {}
        if "--no-sign-request" not in self.switches:
            key, secret = self._keys()
            more = sign(method, host, target, body, key, secret, region, service, self.d.wall.time, headers)
        url = place + target
        try:
            answer = self.d.http_request(url, method, body, headers=more, verify="--no-verify-ssl" not in self.switches)
        except (CertificateError, TlsError) as exc:
            raise self._fail(f"\nSSL validation failed for {url} {exc.message}", 254) from None
        except DnsError:
            raise Unreachable(f'Could not connect to the endpoint URL: "{url}"', status=255) from None
        except TcpTimeoutError:
            raise Unreachable(f'Connect timeout on endpoint URL: "{url}"', status=255) from None
        except (TransportError, NetworkError, ProxyError):
            raise Unreachable(f'Could not connect to the endpoint URL: "{url}"', status=255) from None
        more_bytes = sum(claimed(data)[0] - len(data) for data in (body, answer.body))
        if more_bytes:  # a big file that is mostly air takes its time too
            self.d.clock.run(more_bytes / 1.1e8)
        return answer

    def ask(self, service: str, action: str, parameters: "dict[str, Any]") -> "dict[str, Any]":
        """One call. Raises CloudError when the cloud says no."""
        where = "s3" if service == "s3api" else service
        answer = self.send("POST", where, "/", json.dumps(parameters).encode(),
                           {"Content-Type": "application/x-amz-json-1.1", "X-Amz-Target": f"{where}.{action}"})
        try:
            said = json.loads(answer.body)
        except ValueError:
            raise self._fail(f"\nUnable to parse response, invalid JSON received from {self._place(where)[0]}", 255) from None
        if answer.status >= 400 and "Error" in said:
            raise CloudError(said["Error"]["Message"], name=said["Error"]["Code"])
        return said  # type: ignore[no-any-return]

    @staticmethod
    def sorry(exc: CloudError, action: str) -> str:
        return f"An error occurred ({exc.details['name']}) when calling the {action} operation: {exc.message}"

    def _do(self, service: str, name: str, p: "dict[str, Any]") -> "dict[str, Any]":
        action = camel(name)
        try:
            if name == "put-object":
                body = p.get("Body", b"")
                body = self._body(body) if isinstance(body, str) else body
                meta = {f"x-amz-meta-{k}": str(v) for k, v in p.get("Metadata", {}).items()}
                answer = self.object("PUT", p["Bucket"], p["Key"], body, {"Content-Type": p.get("ContentType") or "binary/octet-stream", **meta})
                return {"ETag": answer.get("ETag"), "ChecksumCRC32": answer.get("x-amz-checksum-crc32"), "ChecksumType": "FULL_OBJECT", "ServerSideEncryption": "AES256"}
            if name == "get-object":
                answer = self.object("GET", p["Bucket"], p["Key"])
                self.t.disk.write_bytes(p["Outfile"], answer.body)
                import calendar
                import time
                when = time.gmtime(calendar.timegm(time.strptime(answer.get("Last-Modified"), "%a, %d %b %Y %H:%M:%S GMT")))
                return {"AcceptRanges": "bytes", "LastModified": time.strftime("%Y-%m-%dT%H:%M:%S+00:00", when), "ContentLength": claimed(answer.body)[0],
                        "ETag": answer.get("ETag"), "ChecksumCRC32": answer.get("x-amz-checksum-crc32"), "ChecksumType": "FULL_OBJECT",
                        "ContentType": answer.get("Content-Type"), "ServerSideEncryption": "AES256",
                        "Metadata": {k[11:]: v for k, v in answer.headers if k.startswith("x-amz-meta-")}}
            out = self.ask(service, action, p)
        except CloudError as exc:
            raise self._fail("\n" + self.sorry(exc, action), 254) from None
        except Unreachable as exc:
            raise self._fail("\n" + exc.message, 255) from None
        if action == "GetConsoleOutput" and "Output" in out:
            out["Output"] = b64decode(out["Output"]).decode("utf-8", "replace")
        most = self.options.get("max-items")
        if most and most.isdigit():
            rows = next((k for k, v in out.items() if isinstance(v, list)), "")
            if rows and len(out[rows]) > int(most):
                out[rows] = out[rows][:int(most)]
                out["NextToken"] = b64encode(json.dumps({"NextToken": None, "boto_truncate_amount": int(most)}).encode()).decode()
        return out

    def _body(self, name: str) -> bytes:
        try:
            return self.t.disk.read_bytes(name)
        except SpectreError:
            raise self._fail("\nError parsing parameter '--body': Blob values must be a path to a file.", 252) from None

    def object(self, method: str, bucket: str, key: str, body: bytes = b"", headers: "dict[str, str] | None" = None) -> HttpMessage:
        """One file of a bucket, as a web page."""
        answer = self.send(method, "s3", "/" + quote(key, safe="/~-._"), body, headers, bucket)
        if answer.status >= 400:
            text = answer.body.decode("utf-8", "replace")
            code, why = re.search("<Code>(.*?)</Code>", text), re.search("<Message>(.*?)</Message>", text, re.S)
            import html
            raise CloudError(html.unescape(why[1]) if why else answer.start.partition(" ")[2], name=code[1] if code else str(answer.status))
        return answer

    def _shown(self, out: "dict[str, Any]", action: str) -> str:
        data: Any = out
        how = self.options.get("output") or self._settings().get("output", ("json",))[0]
        if how not in FORMATS:
            raise self._fail(f"\nUnknown output type: {how}", 255)
        if "query" in self.options:
            try:
                data = Query(self.options["query"]).find(out)
            except (TypeError, ValueError, AttributeError, KeyError) as exc:
                raise self._fail(f"\nIn function of --query, invalid type for value: {exc}", 255) from None
        elif not out:
            return ""
        return show(data, how, action)

    def _wait(self, service: str, args: "list[str]") -> str:
        if not args:
            raise self._fail(f"\nusage: aws [options] {service} wait <subcommand> [parameters]\naws: error: too few arguments", 252)
        if args[0] not in WAITS[service]:
            raise self._choices("argument subcommand", sorted(WAITS[service]))
        name, query, wanted, never, pause = WAITS[service][args[0]]
        p, word = self._parameters(service, name, args[1:]), camel(args[0])
        for _ in range(40):
            try:
                found = Query(query).find(self.ask(service, camel(name), p))
                found = [str(f) for f in (found if isinstance(found, list) else [found])]
                if found and all(f == wanted for f in found):
                    return ""
                if any(f in never for f in found):
                    raise self._fail(f'\nWaiter {word} failed: Waiter encountered a terminal failure state: For expression "{query}" we matched expected path: '
                                     f'"{next(f for f in found if f in never)}" at least once', 255)
            except CloudError as exc:
                if exc.details["name"] not in ABSENT:
                    raise self._fail(f"\nWaiter {word} failed: {self.sorry(exc, camel(name))}", 255) from None
            except Unreachable as exc:
                raise self._fail("\n" + exc.message, 255) from None
            self.d.clock.run(pause)
        raise self._fail(f"\nWaiter {word} failed: Max attempts exceeded", 255)

    # --- aws configure ----------------------------------------------------------------------------------------------------------
    def _configure(self, args: "list[str]") -> str:
        if not args:
            return self._questions()
        what, rest = args[0], args[1:]
        if what == "list":
            found = self._settings()
            rows = [f"{'Name':>10} {'Value':>24} {'Type':>16}    Location", f"{'----':>10} {'-----':>24} {'----':>16}    --------"]
            name = (self.profile, "manual", "--profile") if self.options.get("profile") else (self.profile, "env", "['AWS_PROFILE', 'AWS_DEFAULT_PROFILE']") \
                if self.profile else None
            for field in ("profile", "access_key", "secret_key", "region"):
                value, kind, where = (name if field == "profile" else found.get(field)) or ("<not set>", "None", "None")
                if field.endswith("_key") and kind != "None":
                    value = "*" * 16 + value[-4:]
                rows.append(f"{field:>10} {value:>24} {kind:>16}    {where}")
            return "\n".join(rows)
        if what == "list-profiles":
            return "\n".join(dict.fromkeys([*self._sections("credentials"), *self._sections("config")]))
        if what == "get" and len(rest) == 1:
            name = self.profile or "default"
            value = self._sections("credentials").get(name, {}).get(rest[0]) or self._sections("config").get(name, {}).get(rest[0])
            if not value:
                raise self._fail("", 1)
            return value
        if what == "set" and len(rest) == 2:
            self._keep({rest[0]: rest[1]})
            return ""
        if what in ("get", "set"):
            raise self._usage(f"the following arguments are required: {'varname' if not rest else 'value'}")
        raise self._choices("argument subcommand", ("list", "get", "set", "list-profiles"))

    def _keep(self, values: "dict[str, str]") -> None:
        """Change settings, and leave everything else in the files as it is."""
        name = self.options.get("profile") or self._variable("AWS_PROFILE") or "default"
        for file in ("credentials", "config"):
            mine = {k: v for k, v in values.items() if (k in ("aws_access_key_id", "aws_secret_access_key", "aws_session_token")) == (file == "credentials")}
            if not mine:
                continue
            path, head = self._file(file), f"[{name}]" if file == "credentials" or name == "default" else f"[profile {name}]"
            try:
                lines = self.t.disk.read(path).splitlines()
            except SpectreError:
                lines = []
                folder = posixpath.dirname(path)
                if not self.t.disk.exists(folder):
                    self.t.disk.make_folder(folder)
            if head not in lines:
                lines.append(head)
            start = lines.index(head) + 1
            end = next((n for n in range(start, len(lines)) if lines[n].startswith("[")), len(lines))
            for key, value in mine.items():
                at = next((n for n in range(start, end) if lines[n].partition("=")[0].strip() == key), None)
                if at is None:
                    lines.insert(end, f"{key} = {value}")
                    end += 1
                else:
                    lines[at] = f"{key} = {value}"
            self.t.disk.write(path, "\n".join(lines) + "\n", create=True)
            if not self.t.windows:
                self.t.disk.own(path, mode=0o600)

    def _questions(self) -> str:
        name = self.profile or "default"
        keys, config = self._sections("credentials").get(name, {}), self._sections("config").get(name, {})
        rows = [("aws_access_key_id", "AWS Access Key ID", "*" * 16 + keys["aws_access_key_id"][-4:] if keys.get("aws_access_key_id") else "None"),
                ("aws_secret_access_key", "AWS Secret Access Key", "*" * 16 + keys["aws_secret_access_key"][-4:] if keys.get("aws_secret_access_key") else "None"),
                ("region", "Default region name", config.get("region", "None")), ("output", "Default output format", config.get("output", "None"))]
        values: "dict[str, str]" = {}
        profile = dict(self.options)

        def ask(number: int) -> str:
            if number == len(rows):
                self.options = profile
                self._keep(values)
                return ""
            field, title, now = rows[number]

            def answered(text: str) -> str:
                if text.strip():
                    values[field] = text.strip()
                return ask(number + 1)
            self.t._ask(f"{title} [{now}]: ", answered)
            return ""
        return ask(0)


class Unreachable(TerminalError):
    """The cloud did not answer."""
    code = "terminal.unreachable"


def _typed(value: Any) -> Any:
    """Shorthand only knows text, but some things are numbers, or are on or off."""
    if isinstance(value, dict):
        return {k: v if k in ("Description", "Key", "Value", "Name") and not (k == "Value" and v in ("true", "false")) else _typed(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_typed(v) for v in value]
    return {"true": True, "false": False}.get(str(value).lower(), int(value) if re.fullmatch(r"-?\d{1,9}", value) else value)


class Copies:
    """aws s3: copying, listing and removing files."""

    FLAGS = {"recursive", "dryrun", "quiet", "no-progress", "delete", "force", "human-readable", "summarize", "only-show-errors", "size-only", "exact-timestamps",
             "no-guess-mime-type", "follow-symlinks", "no-follow-symlinks"}
    VALUES = {"exclude", "include", "acl", "content-type", "storage-class", "expires-in", "cache-control", "metadata", "index-document", "error-document", "page-size", "sse"}

    def __init__(self, aws: AwsCommands) -> None:
        self.aws, self.t = aws, aws.t
        self.flags: "set[str]" = set()
        self.values: "dict[str, str]" = {}
        self.rules: "list[tuple[bool, str]]" = []  # --exclude and --include, in their order
        self.out: "list[str]" = []
        self.failed = 0

    def run(self, args: "list[str]") -> str:
        if not args:
            raise self.aws._fail("\nusage: aws [options] s3 <subcommand> [parameters]\naws: error: too few arguments", 252)
        what, queue, names = args[0], list(args[1:]), []
        if what == "help":
            return "The commands of aws s3:\n" + "\n".join(f"  {n:<9}{text}" for n, text in S3.items())
        if what not in S3:
            raise self.aws._choices("argument subcommand", S3)
        while queue:
            word = queue.pop(0)
            name, sign, value = word[2:].partition("=") if word.startswith("--") else ("", "", "")
            if name in self.FLAGS:
                self.flags.add(name)
            elif name in self.VALUES:
                if not sign and not queue:
                    raise self.aws._usage(f"argument --{name}: expected one argument")
                value = value if sign else queue.pop(0)
                if name in ("exclude", "include"):
                    self.rules.append((name == "include", value))
                self.values[name] = value
            elif word.startswith("--"):
                raise self.aws._fail(f"{USAGE}\nUnknown options: {word}\n", 252)
            else:
                names.append(word)
        need = {"ls": 0, "cp": 2, "mv": 2, "sync": 2}.get(what, 1)
        if len(names) < need:
            raise self.aws._usage(f"the following arguments are required: {'path' if what in ('mb', 'rb', 'presign') else 'paths'}")
        if len(names) > max(need, 1):
            raise self.aws._fail(f"{USAGE}\nUnknown options: {','.join(names[max(need, 1):])}\n", 252)
        try:
            return str(getattr(self, f"_{what}")(*names))
        except CloudError as exc:
            raise self.aws._fail(f"\n{self.aws.sorry(exc, exc.details.get('action', 'ListObjectsV2'))}", 254) from None
        except Unreachable as exc:
            raise self.aws._fail(f"\n{exc.message}", 255) from None

    def _call(self, action: str, **p: Any) -> "dict[str, Any]":
        try:
            return self.aws.ask("s3", action, p)
        except CloudError as exc:
            exc.details["action"] = action
            raise

    @staticmethod
    def _split(uri: str) -> "tuple[str, str]":
        bucket, _, key = uri.removeprefix("s3://").partition("/")
        return bucket, key

    def _bucket(self, uri: str) -> str:
        if not uri.startswith("s3://") or uri == "s3://":
            raise self.aws._fail("\n<S3Uri>\nError: Invalid argument type", 252)
        return self._split(uri)[0]

    def _rows(self, bucket: str, prefix: str, delimiter: str = "") -> "Iterator[dict[str, Any]]":
        token = ""
        while True:
            found = self._call("ListObjectsV2", Bucket=bucket, Prefix=prefix, Delimiter=delimiter, **({"ContinuationToken": token} if token else {}))
            yield found
            token = found.get("NextContinuationToken", "")
            if not token:
                return

    # --- buckets -----------------------------------------------------------------------------------------------------------
    def _mb(self, uri: str) -> str:
        return self._about(uri, "make_bucket", "CreateBucket")

    def _about(self, uri: str, word: str, action: str) -> str:
        bucket = self._bucket(uri)
        try:
            region = self.aws._place("s3")[1]
            self._call(action, Bucket=bucket, **({"CreateBucketConfiguration": {"LocationConstraint": region}} if action == "CreateBucket" and region != "us-east-1" else {}))
        except (CloudError, Unreachable) as exc:
            why = self.aws.sorry(exc, action) if isinstance(exc, CloudError) else exc.message
            raise self.aws._fail(f"{word} failed: s3://{bucket} {why}", 1) from None
        return f"{word}: {bucket}"

    def _rb(self, uri: str) -> str:
        bucket = self._bucket(uri)
        if "force" in self.flags:
            try:
                self.flags.add("recursive")
                self._rm(f"s3://{bucket}")
            except (CloudError, TerminalError) as exc:
                why = self.aws.sorry(exc, "ListObjectsV2") if isinstance(exc, CloudError) else exc.message
                raise self.aws._fail(f"fatal error: {why}\n\nremove_bucket failed: Unable to delete all objects in the bucket, bucket will not be deleted.", 255) from None
        return "\n".join([*self.out, self._about(uri, "remove_bucket", "DeleteBucket")])

    def _website(self, uri: str) -> str:
        if "index-document" not in self.values:
            self._call("DeleteBucketWebsite", Bucket=self._split(uri)[0])
            return ""
        self._call("PutBucketWebsite", Bucket=self._split(uri)[0], WebsiteConfiguration={
            "IndexDocument": {"Suffix": self.values["index-document"]}, **({"ErrorDocument": {"Key": self.values["error-document"]}} if "error-document" in self.values else {})})
        return ""

    def _presign(self, uri: str) -> str:
        bucket, key = self._split(uri)
        place, region = self.aws._place("s3", bucket)
        if self.aws._settings().get("endpoint_url"):
            key = f"{bucket}/{key}"
        access, secret = self.aws._keys()
        return signed_link(place.partition("://")[2], "/" + quote(key, safe="/~-._"), access, secret, region, self.aws.d.wall.time,
                           int(self.values.get("expires-in", "3600"))).replace("https://", place.partition("://")[0] + "://", 1)

    def _ls(self, uri: str = "") -> str:
        bucket, prefix = self._split(uri)
        if not bucket:
            return "\n".join(f"{_when(b['CreationDate'])} {b['Name']}" for b in self._call("ListBuckets")["Buckets"])
        folders, rows, count, total = [], [], 0, 0
        for page in self._rows(bucket, prefix, "" if "recursive" in self.flags else "/"):
            folders += [" " * 27 + "PRE " + (p["Prefix"].rstrip("/").rpartition("/")[2] + "/") for p in page.get("CommonPrefixes", ())]
            for o in page.get("Contents", ()):
                size = _human(o["Size"]) if "human-readable" in self.flags else str(o["Size"])
                count, total = count + 1, total + o["Size"]
                rows.append(f"{_when(o['LastModified'])} {size:>10} {o['Key'] if 'recursive' in self.flags else o['Key'].rpartition('/')[2]}")
        if not count and not folders and prefix:
            raise self.aws._fail("", 1)
        if "summarize" in self.flags:
            rows += ["", f"Total Objects: {count}", f"   Total Size: {_human(total) if 'human-readable' in self.flags else total}"]
        return "\n".join(folders + rows)

    # --- files ----------------------------------------------------------------------------------------------------------------------
    def _wanted(self, name: str) -> bool:
        """--exclude and --include: the last one that fits counts."""
        import fnmatch
        good = True
        for include, pattern in self.rules:
            if fnmatch.fnmatchcase(name, pattern):
                good = include
        return good

    def _shown(self, path: str) -> str:
        """A file as it is named from here."""
        here = self.t.disk.path(".")
        name = posixpath.relpath(path, here)
        name = name if "/" in name else f"./{name}"
        return name.replace("/", "\\") if self.t.windows else name

    def _local(self, name: str, many: bool) -> "list[tuple[str, str]]":
        """Files on the computer: the path, and the name from the folder that was asked for."""
        disk = self.t.disk
        if not disk.exists(name):
            raise self.aws._fail(f"\nThe user-provided path {name} does not exist.", 255)
        top = disk.path(name)
        if not many:
            return [(top, posixpath.basename(top))]
        return sorted((path, path[len(top):].lstrip("/")) for path, entry in disk.walk(top) if not entry.folder)

    def _remote(self, bucket: str, prefix: str) -> "list[tuple[str, str, dict[str, Any]]]":
        prefix += "/" * (bool(prefix) and not prefix.endswith("/"))
        return [(o["Key"], o["Key"][len(prefix):], o) for page in self._rows(bucket, prefix) for o in page.get("Contents", ()) if not o["Key"].endswith("/")]

    def _say(self, word: str, source: str, target: str = "") -> None:
        if not self.flags & {"quiet", "only-show-errors"}:
            self.out.append("(dryrun) " * ("dryrun" in self.flags) + f"{word}: {source}" + (f" to {target}" if target else ""))

    def _bad(self, word: str, source: str, target: str, why: str) -> None:
        self.failed += 1
        if "quiet" not in self.flags:
            self.out.append(f"{word} failed: {source}" + (f" to {target}" if target else "") + f" {why}")

    def _end(self) -> str:
        text = "\n".join(self.out)
        if self.failed:
            raise self.aws._fail(text, 1)
        return text

    def _cp(self, source: str, target: str, word: str = "cp") -> str:
        far, there = source.startswith("s3://"), target.startswith("s3://")
        if not far and not there:
            raise self.aws._fail(f"\nusage: aws s3 {word} <LocalPath> <S3Uri> or <S3Uri> <LocalPath> or <S3Uri> <S3Uri>\nError: Invalid argument type", 252)
        many = "recursive" in self.flags
        bucket, key = self._split(target)
        try:
            if not far:
                if source == "-":
                    self._put((self.t.stdin or "").encode(), "-", bucket, key, False)
                    return self._end()
                if not many and self.t.disk.exists(source) and self.t.disk.is_folder(source):
                    self._bad("upload", self._shown(self.t.disk.path(source)).removeprefix("./") + "/", f"s3://{bucket}/{key}",
                              "Parameter validation failed:\nInvalid length for parameter Key, value: 0, valid min length: 1")
                    return self._end()
                for path, name in self._local(source, many):
                    if self._wanted(name):
                        whole = (key + "/" * (bool(key) and not key.endswith("/")) if many else key if key and not key.endswith("/") else key) + (name if many or not key or key.endswith("/") else "")
                        self._put(path, self._shown(path), bucket, whole, word == "mv")
                return self._end()
            from_bucket, from_key = self._split(source)
            rows = self._remote(from_bucket, from_key) if many else [(from_key, posixpath.basename(from_key), self._head(from_bucket, from_key))]
            for one, name, about in rows:
                if not self._wanted(name):
                    continue
                if there:
                    whole = (key + "/" * (bool(key) and not key.endswith("/")) + name) if many or not key or key.endswith("/") else key
                    self._across(from_bucket, one, bucket, whole, word)
                elif target == "-":
                    return self.aws.object("GET", from_bucket, one).body.decode("utf-8", "replace").rstrip("\n")
                else:
                    folder = many or target.endswith("/") or self.t.disk.exists(target) and self.t.disk.is_folder(target)
                    self._get(from_bucket, one, posixpath.join(self.t.disk.path(target), name) if folder else self.t.disk.path(target), word == "mv")
        except CloudError as exc:
            raise self.aws._fail(f"fatal error: {self.aws.sorry(exc, exc.details.get('action', 'ListObjectsV2'))}", 1) from None
        except Unreachable as exc:
            raise self.aws._fail(f"fatal error: {exc.message}", 1) from None
        return self._end()

    def _mv(self, source: str, target: str) -> str:
        return self._cp(source, target, "mv")

    def _head(self, bucket: str, key: str) -> "dict[str, Any]":
        try:
            return self._call("HeadObject", Bucket=bucket, Key=key)
        except CloudError as exc:
            if exc.details["name"] == "404":
                raise CloudError(f'Key "{key}" does not exist', name="404", action="HeadObject") from None
            raise

    def _put(self, path: "str | bytes", shown: str, bucket: str, key: str, move: bool) -> None:
        word, target = "move" if move else "upload", f"s3://{bucket}/{key}"
        if "dryrun" in self.flags:
            self._say(word, shown, target)
            return
        if "acl" in self.values and self.values["acl"] not in ("private", "bucket-owner-full-control"):
            self._bad(word, shown, target, "An error occurred (AccessControlListNotSupported) when calling the PutObject operation: The bucket does not allow ACLs")
            return
        try:
            data = path if isinstance(path, bytes) else self.t.disk.read_bytes(path)
            kind = self.values.get("content-type") or file_type(shown)
            self.aws.object("PUT", bucket, key, data, {"Content-Type": kind})
        except CloudError as exc:
            self._bad(word, shown, target, self.aws.sorry(exc, "PutObject"))
            return
        except Unreachable as exc:
            self._bad(word, shown, target, exc.message)
            return
        except SpectreError as exc:
            self._bad(word, shown, target, exc.message)
            return
        if move and isinstance(path, str):
            self.t.disk.remove(path)
        self._say(word, shown, target)

    def _get(self, bucket: str, key: str, path: str, move: bool) -> None:
        word, source, shown = "move" if move else "download", f"s3://{bucket}/{key}", self._shown(path)
        if "dryrun" in self.flags:
            self._say(word, source, shown)
            return
        try:
            data = self.aws.object("GET", bucket, key).body
            self._folders(posixpath.dirname(path))
            self.t.disk.write_bytes(path, data)
            if move:
                self._call("DeleteObject", Bucket=bucket, Key=key)
        except CloudError as exc:
            self._bad(word, source, shown, self.aws.sorry(exc, "GetObject"))
            return
        except SpectreError as exc:
            self._bad(word, source, shown, exc.message)
            return
        self._say(word, source, shown)

    def _folders(self, path: str) -> None:
        if path and not self.t.disk.exists(path):
            self._folders(posixpath.dirname(path))
            self.t.disk.make_folder(path)

    def _across(self, bucket: str, key: str, to: str, target: str, word: str) -> None:
        name, source, shown = "move" if word == "mv" else "copy", f"s3://{bucket}/{key}", f"s3://{to}/{target}"
        if "dryrun" not in self.flags:
            try:
                self._call("CopyObject", Bucket=to, Key=target, CopySource=quote(f"{bucket}/{key}"))
                if word == "mv":
                    self._call("DeleteObject", Bucket=bucket, Key=key)
            except CloudError as exc:
                self._bad(name, source, shown, self.aws.sorry(exc, "CopyObject"))
                return
        self._say(name, source, shown)

    def _rm(self, uri: str) -> str:
        self._bucket(uri)
        bucket, key = self._split(uri)
        keys = [k for k, name, _ in self._remote(bucket, key) if self._wanted(name)] if "recursive" in self.flags else [key]
        for one in keys:
            if "dryrun" not in self.flags:
                try:
                    self._call("DeleteObject", Bucket=bucket, Key=one)
                except CloudError as exc:
                    self._bad("delete", f"s3://{bucket}/{one}", "", self.aws.sorry(exc, "DeleteObject"))
                    continue
            self._say("delete", f"s3://{bucket}/{one}")
        return self._end()

    def _sync(self, source: str, target: str) -> str:
        import calendar
        import time
        far, there = source.startswith("s3://"), target.startswith("s3://")
        if not far and not there:
            raise self.aws._fail("\nusage: aws s3 sync <LocalPath> <S3Uri> or <S3Uri> <LocalPath> or <S3Uri> <S3Uri>\nError: Invalid argument type", 252)

        def look(place: str, remote: bool) -> "dict[str, tuple[str, int, float]]":
            if remote:
                return {name: (key, o["Size"], calendar.timegm(time.strptime(o["LastModified"][:19], "%Y-%m-%dT%H:%M:%S"))) for key, name, o in self._remote(*self._split(place))}
            if not self.t.disk.exists(place):
                return {}
            return {name: (path, (e := self.t.disk.entry(path)).size, e.changed) for path, name in self._local(place, True)}
        if not far and not self.t.disk.exists(source):
            raise self.aws._fail(f"\nThe user-provided path {source} does not exist.", 255)
        old, new = look(target, there), look(source, far)
        bucket, top = self._split(target) if there else ("", "")
        top += "/" * (bool(top) and not top.endswith("/"))
        for name, (path, size, changed) in sorted(new.items()):
            same = name in old and old[name][1] == size and ("size-only" in self.flags or (int(changed) <= old[name][2] if not far or there else int(changed) == int(old[name][2]) or old[name][2] >= changed))
            if same or not self._wanted(name):
                continue
            if far and there:
                self._across(self._split(source)[0], path, bucket, top + name, "cp")
            elif there:
                self._put(path, self._shown(path), bucket, top + name, False)
            else:
                self._get(self._split(source)[0], path, posixpath.join(self.t.disk.path(target), name), False)
        for name, (path, _, _) in sorted(old.items()) if "delete" in self.flags else []:
            if name not in new and self._wanted(name):
                if "dryrun" not in self.flags:
                    if there:
                        self._call("DeleteObject", Bucket=bucket, Key=path)
                    else:
                        self.t.disk.remove(path)
                self._say("delete", f"s3://{bucket}/{path}" if there else self._shown(path))
        return self._end()


def _when(stamp: str) -> str:
    return stamp[:10] + " " + stamp[11:19]


def _human(size: float) -> str:
    if size == 1:
        return "1 Byte"
    if size < 1024:
        return f"{int(size)} Bytes"
    for unit in ("KiB", "MiB", "GiB", "TiB"):
        size /= 1024
        if round(size) < 1024 or unit == "TiB":
            return f"{size:.1f} {unit}"
    raise AssertionError


__all__ = ["AwsCommands"]
