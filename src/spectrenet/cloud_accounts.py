"""Who may do what in a cloud: accounts, keys and policies, and the signature under every request.

Requests are signed as real clouds want it (AWS Signature Version 4), so the secret key never crosses the network.
"""
from __future__ import annotations

import hmac
import json
import re
import time
from fnmatch import fnmatchcase
from hashlib import sha256
from typing import TYPE_CHECKING, Any
from urllib.parse import quote, unquote

from .errors import CloudError
from .packets.http import HttpMessage

if TYPE_CHECKING:
    from .cloud import Cloud

METHOD = "AWS4-HMAC-SHA256"
LATE = 900.0  # seconds that the clock of a client may be wrong


def _rule(actions: Any) -> "dict[str, Any]":
    return {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": actions, "Resource": "*"}]}


MANAGED: "dict[str, dict[str, Any]]" = {  # the policies that come with the cloud
    "AdministratorAccess": _rule("*"),
    "PowerUserAccess": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "NotAction": ["iam:*"], "Resource": "*"}]},
    "ReadOnlyAccess": _rule(["ec2:Describe*", "ec2:Get*", "s3:Get*", "s3:List*", "iam:Get*", "iam:List*", "cloudtrail:LookupEvents"]),
    "IAMFullAccess": _rule("iam:*"),
    "IAMReadOnlyAccess": _rule(["iam:Get*", "iam:List*"]),
    "AmazonEC2FullAccess": _rule("ec2:*"),
    "AmazonEC2ReadOnlyAccess": _rule(["ec2:Describe*", "ec2:Get*"]),
    "AmazonVPCFullAccess": _rule(["ec2:*Vpc*", "ec2:*Subnet*", "ec2:*Route*", "ec2:*InternetGateway*", "ec2:*NatGateway*", "ec2:*SecurityGroup*",
                                  "ec2:*Address*", "ec2:CreateTags", "ec2:DescribeAvailabilityZones"]),
    "AmazonS3FullAccess": _rule("s3:*"),
    "AmazonS3ReadOnlyAccess": _rule(["s3:Get*", "s3:List*"]),
}


# --- signatures -------------------------------------------------------------------------------------------------
def _stamp(when: float) -> str:
    return time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(when))


def _signature(secret: str, scope: str, text: str) -> str:
    key = ("AWS4" + secret).encode()
    for part in scope.split("/"):
        key = hmac.new(key, part.encode(), sha256).digest()
    return hmac.new(key, text.encode(), sha256).hexdigest()


def _canonical(method: str, target: str, headers: "dict[str, str]", names: "list[str]", body: str) -> str:
    path, _, query = target.partition("?")
    pairs = sorted(tuple(p.partition("=")[::2]) for p in query.split("&") if p and not p.startswith("X-Amz-Signature="))
    return "\n".join([method, path or "/", "&".join(f"{k}={v}" for k, v in pairs), *(f"{n}:{headers[n].strip()}" for n in names), "",
                      ";".join(names), body])


def _said(when: str, scope: str, canonical: str) -> str:
    return "\n".join([METHOD, when, scope, sha256(canonical.encode()).hexdigest()])


def sign(method: str, host: str, target: str, body: bytes, key: str, secret: str, region: str, service: str, when: float,
         more: "dict[str, str] | None" = None) -> "dict[str, str]":
    """The headers that prove who sends a request."""
    stamp, digest = _stamp(when), sha256(body).hexdigest()
    headers = {**(more or {}), "X-Amz-Date": stamp, "X-Amz-Content-Sha256": digest}
    lowered = {"host": host, **{k.lower(): v for k, v in headers.items()}}
    names, scope = sorted(lowered), f"{stamp[:8]}/{region}/{service}/aws4_request"
    good = _signature(secret, scope, _said(stamp, scope, _canonical(method, target, lowered, names, digest)))
    headers["Authorization"] = f"{METHOD} Credential={key}/{scope}, SignedHeaders={';'.join(names)}, Signature={good}"
    return headers


def signed_link(host: str, path: str, key: str, secret: str, region: str, when: float, seconds: int) -> str:
    """An address that works for anybody, for a while."""
    stamp = _stamp(when)
    scope = f"{stamp[:8]}/{region}/s3/aws4_request"
    query = (f"X-Amz-Algorithm={METHOD}&X-Amz-Credential={quote(f'{key}/{scope}', safe='')}&X-Amz-Date={stamp}"
             f"&X-Amz-Expires={seconds}&X-Amz-SignedHeaders=host")
    good = _signature(secret, scope, _said(stamp, scope, _canonical("GET", f"{path}?{query}", {"host": host}, ["host"], "UNSIGNED-PAYLOAD")))
    return f"https://{host}{path}?{query}&X-Amz-Signature={good}"


# --- policies -------------------------------------------------------------------------------------------------------
def _many(value: Any) -> "list[Any]":
    return value if isinstance(value, list) else [] if value is None else [value]


def _fits(patterns: Any, value: str, fold: bool = False) -> bool:
    def plain(text: str) -> str:
        return (text.lower() if fold else text).replace("[", "[[]")
    return any(fnmatchcase(value.lower() if fold else value, plain(str(p))) for p in _many(patterns))


def decide(policy: "dict[str, Any]", action: str, resource: str, who: str = "") -> "bool | None":
    """What a policy says: True allows it, False forbids it, and None says nothing. ``who`` is for policies of a bucket."""
    found: "bool | None" = None
    for rule in _many(policy.get("Statement")):
        if "Principal" in rule:
            named = rule["Principal"]
            named = named.get("AWS") if isinstance(named, dict) else named
            if not any(p in ("*", who) or who and who.split(":")[4] in (p, p.split(":")[4] if p.endswith(":root") else "") for p in _many(named)):
                continue
        if "NotAction" in rule:
            if _fits(rule["NotAction"], action, True):
                continue
        elif not _fits(rule.get("Action"), action, True):
            continue
        if "Resource" in rule and not _fits(rule["Resource"], resource):
            continue
        if rule.get("Effect") == "Deny":
            return False
        found = True
    return found


def read_policy(text: Any, resource: bool = False) -> "dict[str, Any]":
    """Check a policy before anybody keeps it."""
    try:
        policy = json.loads(text) if isinstance(text, str) else text
    except ValueError:
        policy = None
    if resource and not isinstance(policy, dict):
        raise CloudError("Policies must be valid JSON and the first byte must be '{'", name="MalformedPolicy")
    wrong = "MalformedPolicy" if resource else "MalformedPolicyDocument"
    if not isinstance(policy, dict):
        raise CloudError("Syntax errors in policy.", name=wrong)
    rules = _many(policy.get("Statement"))
    if not rules:
        raise CloudError("Missing required field Statement" if resource else "Syntax errors in policy.", name=wrong)
    for rule in rules:
        if not isinstance(rule, dict) or rule.get("Effect") not in ("Allow", "Deny"):
            raise CloudError("Missing required field Effect" if resource else "Syntax errors in policy.", name=wrong)
        if "Action" not in rule and "NotAction" not in rule:
            raise CloudError("Missing required field Action" if resource else "Policy statement must contain actions.", name=wrong)
        if "Resource" not in rule and "NotResource" not in rule:
            raise CloudError("Missing required field Resource" if resource else "Policy statement must contain resources.", name=wrong)
        if resource and "Principal" not in rule:
            raise CloudError("Missing required field Principal", name=wrong)
        if not resource and "Principal" in rule:
            raise CloudError("Policy document should not specify a principal.", name=wrong)
        for action in [*_many(rule.get("Action")), *_many(rule.get("NotAction"))]:
            if action != "*" and not re.fullmatch(r"[\w-]+:[\w*?]+", str(action)):
                raise CloudError("Policy has invalid action" if resource else
                                 "Actions/Conditions must be prefaced by a vendor, e.g., iam, sdb, ec2, etc.", name=wrong)
    return policy


class Accounts:
    """IAM and STS: the calls that are about people. ``store`` is the cloud's own, so everything is saved with it."""

    def __init__(self, cloud: "Cloud") -> None:
        self.cloud = cloud

    @property
    def users(self) -> "dict[str, dict[str, Any]]":
        return self.cloud.store["users"]

    @property
    def groups(self) -> "dict[str, dict[str, Any]]":
        return self.cloud.store["people"]

    def arn(self, rest: str) -> str:
        return f"arn:aws:iam::{self.cloud.account}:{rest}"

    # --- who asks ------------------------------------------------------------------------------------------------
    def secret_of(self, key: str) -> "tuple[str, str] | None":
        """The user ("" for the owner of the cloud) and the secret of a key."""
        if key == self.cloud.access_key:
            return "", self.cloud.secret_key
        for name, user in self.users.items():
            for known in user["_keys"]:
                if known["AccessKeyId"] == key and known["Status"] == "Active":
                    return name, known["SecretAccessKey"]
        return None

    def caller(self, message: HttpMessage, service: str, plain: "bytes") -> str:
        """Check the signature of a request. Returns the user."""
        host, target = message.get("Host"), message.target
        found = re.fullmatch(METHOD + r" Credential=([^/,]+)/([^,]+), ?SignedHeaders=([^,]+), ?Signature=(\w+)", message.get("Authorization"))
        link = dict(p.partition("=")[::2] for p in target.partition("?")[2].split("&")) if "X-Amz-Signature=" in target else {}
        if link:
            key, _, scope = unquote(link.get("X-Amz-Credential", "")).partition("/")
            names, given, stamp, digest = ["host"], link["X-Amz-Signature"], link.get("X-Amz-Date", ""), "UNSIGNED-PAYLOAD"
        elif found:
            key, scope, names, given = found[1], found[2], found[3].split(";"), found[4]
            stamp, digest = message.get("X-Amz-Date"), sha256(plain).hexdigest()
        else:
            raise CloudError("Request is missing Authentication Token", name="MissingAuthenticationToken", status=403)
        known = self.secret_of(key)
        if not known:
            raise CloudError(*{"ec2": ("AWS was not able to validate the provided access credentials",),
                               "s3": ("The AWS Access Key Id you provided does not exist in our records.",)}.get(
                service, ("The security token included in the request is invalid.",)),
                name={"ec2": "AuthFailure", "s3": "InvalidAccessKeyId"}.get(service, "InvalidClientTokenId"), status=403)
        headers = {n: host if n == "host" else message.get(n) for n in names}
        right = _signature(known[1], scope, _said(stamp, scope, _canonical(message.method, target, headers, names, digest)))
        if not hmac.compare_digest(right, given):
            if service == "ec2":
                raise CloudError("AWS was not able to validate the provided access credentials", name="AuthFailure", status=401)
            raise CloudError("The request signature we calculated does not match the signature you provided. Check your "
                             + ("key and signing method." if service == "s3" else
                                "AWS Secret Access Key and signing method. Consult the service documentation for details."),
                             name="SignatureDoesNotMatch", status=403)
        import calendar
        try:
            sent = calendar.timegm(time.strptime(stamp, "%Y%m%dT%H%M%SZ"))
        except ValueError:
            sent = 0
        here = self.cloud.wall.time
        if link and here > sent + int(link.get("X-Amz-Expires") or 0):
            raise CloudError("Request has expired", name="AccessDenied", status=403)
        if not link and abs(here - sent) > LATE:
            raise CloudError("Request has expired." if service == "ec2" else
                             "The difference between the request time and the current time is too large." if service == "s3" else
                             f"Signature {'expired' if sent < here else 'not yet current'}: {stamp} is {'now earlier' if sent < here else 'still later'} "
                             f"than {_stamp(here - LATE if sent < here else here + LATE)} ({_stamp(here)} {'-' if sent < here else '+'} 15 min.)",
                             name={"ec2": "RequestExpired", "s3": "RequestTimeTooSkewed"}.get(service, "SignatureDoesNotMatch"), status=403)
        return known[0]

    def policies_of(self, user: str) -> "list[dict[str, Any]]":
        about = self.users[user]
        out = []
        for holder in (about, *(g for g in self.groups.values() if user in g["_users"])):
            out += list(holder["_policies"].values()) + [self._document(arn) for arn in holder["_attached"]]
        return out

    def check(self, user: str, action: str, resources: "list[str]") -> None:
        """Raise an error unless the user may do this."""
        if not user:
            return  # the owner may do everything
        policies = self.policies_of(user)
        for resource in resources:
            said = [decide(p, action, resource) for p in policies]
            if True in said and False not in said:
                continue
            why = f"with an explicit deny in an identity-based policy" if False in said else \
                f"because no identity-based policy allows the {action} action"
            text = f"User: {self.users[user]['Arn']} is not authorized to perform: {action}" + (
                f" on resource: {resource}" if resource != "*" or not action.startswith(("ec2", "s3")) else "") + f" {why}"
            if action.startswith("ec2:"):
                raise CloudError(f"You are not authorized to perform this operation. {text}", name="UnauthorizedOperation", status=403)
            raise CloudError(text, name="AccessDenied", status=403)

    # --- finding them ---------------------------------------------------------------------------------------------------
    def _user(self, name: str) -> "dict[str, Any]":
        if name not in self.users:
            raise CloudError(f"The user with name {name} cannot be found.", name="NoSuchEntity")
        return self.users[name]

    def _group(self, name: str) -> "dict[str, Any]":
        if name not in self.groups:
            raise CloudError(f"The group with name {name} cannot be found.", name="NoSuchEntity")
        return self.groups[name]

    def _policy(self, arn: str) -> "dict[str, Any]":
        own = self.cloud.store["policies"].get(arn)
        if own:
            return own
        name = arn.rpartition("/")[2]
        if arn == f"arn:aws:iam::aws:policy/{name}" and name in MANAGED:
            return {"PolicyName": name, "PolicyId": "ANPA" + self.cloud.letters("policy", name, 17, fixed=True), "Arn": arn, "Path": "/",
                    "DefaultVersionId": "v1", "AttachmentCount": self._attached(arn), "PermissionsBoundaryUsageCount": 0, "IsAttachable": True,
                    "CreateDate": "2015-02-06T18:40:08+00:00", "UpdateDate": "2015-02-06T18:40:08+00:00", "_document": MANAGED[name]}
        raise CloudError(f"Policy {arn} does not exist or is not attachable.", name="NoSuchEntity")

    def _document(self, arn: str) -> "dict[str, Any]":
        return self._policy(arn)["_document"]  # type: ignore[no-any-return]

    def _attached(self, arn: str) -> int:
        return sum(arn in h["_attached"] for h in (*self.users.values(), *self.groups.values()))

    def _named(self, name: str, what: str, known: "dict[str, Any]") -> None:
        if not re.fullmatch(r"[\w+=,.@-]{1,64}", name):
            raise CloudError(f"The specified value for {what.lower()}Name is invalid. It must contain only alphanumeric characters and/or the "
                             "following: +=,.@_-", name="ValidationError")
        if name in known:
            raise CloudError(f"{what} with name {name} already exists.", name="EntityAlreadyExists")

    # --- the calls ---------------------------------------------------------------------------------------------------------
    def GetCallerIdentity(self, p: "dict[str, Any]", user: str) -> "dict[str, Any]":
        about = self.users.get(user)
        return {"UserId": about["UserId"] if about else self.cloud.account, "Account": self.cloud.account,
                "Arn": about["Arn"] if about else self.arn("root")}

    def CreateUser(self, p: "dict[str, Any]", user: str) -> "dict[str, Any]":
        name = p["UserName"]
        self._named(name, "User", self.users)
        made = self.users[name] = {"Path": "/", "UserName": name, "UserId": "AIDA" + self.cloud.letters("user", name, 17),
                                   "Arn": self.arn(f"user/{name}"), "CreateDate": self.cloud.stamp(),
                                   **({"Tags": p["Tags"]} if p.get("Tags") else {}), "_keys": [], "_policies": {}, "_attached": []}
        return {"User": made}

    def GetUser(self, p: "dict[str, Any]", user: str) -> "dict[str, Any]":
        name = p.get("UserName") or user
        if not name:
            return {"User": {"UserId": self.cloud.account, "Arn": self.arn("root"), "CreateDate": "2026-01-01T00:00:00+00:00"}}
        return {"User": self._user(name)}

    def ListUsers(self, p: "dict[str, Any]", user: str) -> "dict[str, Any]":
        return {"Users": [{k: v for k, v in self.users[n].items() if k != "Tags"} for n in sorted(self.users)]}

    def DeleteUser(self, p: "dict[str, Any]", user: str) -> None:
        about = self._user(p["UserName"])
        for what, there in (("delete access keys", about["_keys"]), ("detach all policies", about["_attached"]), ("delete policies", about["_policies"]),
                            ("remove users from group", [g for g in self.groups.values() if p["UserName"] in g["_users"]])):
            if there:
                raise CloudError(f"Cannot delete entity, must {what} first.", name="DeleteConflict")
        del self.users[p["UserName"]]

    def CreateAccessKey(self, p: "dict[str, Any]", user: str) -> "dict[str, Any]":
        name = p.get("UserName") or user
        about = self._user(name)
        if len(about["_keys"]) >= 2:
            raise CloudError("Cannot exceed quota for AccessKeysPerUser: 2", name="LimitExceeded")
        number = len(about["_keys"]) + int(self.cloud.wall.time)
        made = {"UserName": name, "AccessKeyId": "AKIA" + self.cloud.letters("key", name, 16), "Status": "Active",
                "SecretAccessKey": self.cloud.secret("secret", name, number), "CreateDate": self.cloud.stamp()}
        about["_keys"].append(made)
        return {"AccessKey": made}

    def ListAccessKeys(self, p: "dict[str, Any]", user: str) -> "dict[str, Any]":
        name = p.get("UserName") or user
        rows = self._user(name)["_keys"] if name else [{"AccessKeyId": self.cloud.access_key, "Status": "Active", "CreateDate": "2026-01-01T00:00:00+00:00"}]
        return {"AccessKeyMetadata": [{k: v for k, v in row.items() if k != "SecretAccessKey"} for row in rows]}

    def _key(self, p: "dict[str, Any]", user: str) -> "tuple[dict[str, Any], dict[str, Any]]":
        about = self._user(p.get("UserName") or user)
        found = next((k for k in about["_keys"] if k["AccessKeyId"] == p["AccessKeyId"]), None)
        if not found:
            raise CloudError(f"The Access Key with id {p['AccessKeyId']} cannot be found.", name="NoSuchEntity")
        return about, found

    def UpdateAccessKey(self, p: "dict[str, Any]", user: str) -> None:
        self._key(p, user)[1]["Status"] = p["Status"]

    def DeleteAccessKey(self, p: "dict[str, Any]", user: str) -> None:
        about, key = self._key(p, user)
        about["_keys"].remove(key)

    def CreateGroup(self, p: "dict[str, Any]", user: str) -> "dict[str, Any]":
        name = p["GroupName"]
        self._named(name, "Group", self.groups)
        made = self.groups[name] = {"Path": "/", "GroupName": name, "GroupId": "AGPA" + self.cloud.letters("group", name, 17),
                                    "Arn": self.arn(f"group/{name}"), "CreateDate": self.cloud.stamp(), "_users": [], "_policies": {}, "_attached": []}
        return {"Group": made}

    def GetGroup(self, p: "dict[str, Any]", user: str) -> "dict[str, Any]":
        about = self._group(p["GroupName"])
        return {"Users": [self.users[u] for u in about["_users"]], "Group": about}

    def ListGroups(self, p: "dict[str, Any]", user: str) -> "dict[str, Any]":
        return {"Groups": [self.groups[n] for n in sorted(self.groups)]}

    def ListGroupsForUser(self, p: "dict[str, Any]", user: str) -> "dict[str, Any]":
        self._user(p["UserName"])
        return {"Groups": [g for g in self.groups.values() if p["UserName"] in g["_users"]]}

    def DeleteGroup(self, p: "dict[str, Any]", user: str) -> None:
        about = self._group(p["GroupName"])
        if about["_users"] or about["_attached"] or about["_policies"]:
            raise CloudError("Cannot delete entity, must " + ("remove users from group" if about["_users"] else "detach all policies"
                             if about["_attached"] else "delete policies") + " first.", name="DeleteConflict")
        del self.groups[p["GroupName"]]

    def AddUserToGroup(self, p: "dict[str, Any]", user: str) -> None:
        group = self._group(p["GroupName"])
        self._user(p["UserName"])
        if p["UserName"] not in group["_users"]:
            group["_users"].append(p["UserName"])

    def RemoveUserFromGroup(self, p: "dict[str, Any]", user: str) -> None:
        group = self._group(p["GroupName"])
        if p["UserName"] not in group["_users"]:
            raise CloudError(f"User {p['UserName']} is not in group {p['GroupName']}.", name="NoSuchEntity")
        group["_users"].remove(p["UserName"])

    def CreatePolicy(self, p: "dict[str, Any]", user: str) -> "dict[str, Any]":
        name = p["PolicyName"]
        document = read_policy(p["PolicyDocument"])
        arn = self.arn(f"policy/{name}")
        if arn in self.cloud.store["policies"]:
            raise CloudError(f"A policy called {name} already exists. Duplicate names are not allowed.", name="EntityAlreadyExists")
        now = self.cloud.stamp()
        made = self.cloud.store["policies"][arn] = {
            "PolicyName": name, "PolicyId": "ANPA" + self.cloud.letters("policy", name, 17), "Arn": arn, "Path": "/", "DefaultVersionId": "v1",
            "AttachmentCount": 0, "PermissionsBoundaryUsageCount": 0, "IsAttachable": True, "CreateDate": now, "UpdateDate": now, "_document": document}
        return {"Policy": made}

    def GetPolicy(self, p: "dict[str, Any]", user: str) -> "dict[str, Any]":
        return {"Policy": self._policy(p["PolicyArn"])}

    def GetPolicyVersion(self, p: "dict[str, Any]", user: str) -> "dict[str, Any]":
        about = self._policy(p["PolicyArn"])
        if p["VersionId"] != "v1":
            raise CloudError(f"Policy {p['PolicyArn']} version {p['VersionId']} does not exist or is not attachable.", name="NoSuchEntity")
        return {"PolicyVersion": {"Document": about["_document"], "VersionId": "v1", "IsDefaultVersion": True, "CreateDate": about["CreateDate"]}}

    def ListPolicies(self, p: "dict[str, Any]", user: str) -> "dict[str, Any]":
        rows = [] if p.get("Scope") == "AWS" else list(self.cloud.store["policies"].values())
        if p.get("Scope") != "Local":
            rows += [self._policy(f"arn:aws:iam::aws:policy/{name}") for name in MANAGED]
        for row in rows:
            row["AttachmentCount"] = self._attached(row["Arn"])
        return {"Policies": [r for r in rows if r["AttachmentCount"] or not p.get("OnlyAttached")]}

    def DeletePolicy(self, p: "dict[str, Any]", user: str) -> None:
        self._policy(p["PolicyArn"])
        if self._attached(p["PolicyArn"]):
            raise CloudError("Cannot delete a policy attached to entities.", name="DeleteConflict")
        if p["PolicyArn"] not in self.cloud.store["policies"]:
            raise CloudError("Cannot delete a policy that belongs to the cloud itself.", name="AccessDenied")
        del self.cloud.store["policies"][p["PolicyArn"]]

    def _holder(self, p: "dict[str, Any]", user: str = "") -> "tuple[str, str, dict[str, Any]]":
        if "GroupName" in p:
            return "group", p["GroupName"], self._group(p["GroupName"])
        return "user", p["UserName"], self._user(p["UserName"])

    def _attach(self, p: "dict[str, Any]", user: str) -> None:
        about = self._holder(p)[2]
        self._policy(p["PolicyArn"])
        if p["PolicyArn"] not in about["_attached"]:
            about["_attached"].append(p["PolicyArn"])

    def _detach(self, p: "dict[str, Any]", user: str) -> None:
        about = self._holder(p)[2]
        if p["PolicyArn"] not in about["_attached"]:
            raise CloudError(f"Policy {p['PolicyArn']} was not found.", name="NoSuchEntity")
        about["_attached"].remove(p["PolicyArn"])

    def _list_attached(self, p: "dict[str, Any]", user: str) -> "dict[str, Any]":
        return {"AttachedPolicies": [{"PolicyName": a.rpartition("/")[2], "PolicyArn": a} for a in self._holder(p)[2]["_attached"]]}

    def _put(self, p: "dict[str, Any]", user: str) -> None:
        self._holder(p)[2]["_policies"][p["PolicyName"]] = read_policy(p["PolicyDocument"])

    def _get(self, p: "dict[str, Any]", user: str) -> "dict[str, Any]":
        kind, name, about = self._holder(p)
        if p["PolicyName"] not in about["_policies"]:
            raise CloudError(f"The {kind} policy with name {p['PolicyName']} cannot be found.", name="NoSuchEntity")
        return {f"{kind.title()}Name": name, "PolicyName": p["PolicyName"], "PolicyDocument": about["_policies"][p["PolicyName"]]}

    def _drop(self, p: "dict[str, Any]", user: str) -> None:
        self._get(p, user)
        del self._holder(p)[2]["_policies"][p["PolicyName"]]

    def _list(self, p: "dict[str, Any]", user: str) -> "dict[str, Any]":
        return {"PolicyNames": sorted(self._holder(p)[2]["_policies"])}

    AttachUserPolicy = AttachGroupPolicy = _attach
    DetachUserPolicy = DetachGroupPolicy = _detach
    ListAttachedUserPolicies = ListAttachedGroupPolicies = _list_attached
    PutUserPolicy = PutGroupPolicy = _put
    GetUserPolicy = GetGroupPolicy = _get
    DeleteUserPolicy = DeleteGroupPolicy = _drop
    ListUserPolicies = ListGroupPolicies = _list


__all__ = ["Accounts", "MANAGED", "decide", "read_policy", "sign", "signed_link"]
