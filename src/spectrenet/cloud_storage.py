"""Storage of a cloud: buckets with files in them, which are also places on the web."""
from __future__ import annotations

import html
import json
import mimetypes
import re
import time
from hashlib import md5
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qsl, quote, unquote

from .cloud_accounts import decide, read_policy
from .errors import CloudError
from .files import claimed
from .packets.http import HttpMessage, response

if TYPE_CHECKING:
    from .cloud import Cloud

BLOCKS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
NEEDS = {  # the permission for a call, where it has another name
    "ListBuckets": "ListAllMyBuckets", "ListObjectsV2": "ListBucket", "HeadBucket": "ListBucket", "HeadObject": "GetObject", "CopyObject": "PutObject",
    "GetPublicAccessBlock": "GetBucketPublicAccessBlock", "PutPublicAccessBlock": "PutBucketPublicAccessBlock",
    "DeletePublicAccessBlock": "PutBucketPublicAccessBlock", "DeleteBucketWebsite": "DeleteBucketWebsite",
}
ON_OBJECTS = ("GetObject", "PutObject", "DeleteObject")


def file_type(name: str) -> str:
    """The type that a file gets from the end of its name."""
    known = {".md": "text/markdown", ".yaml": "application/yaml", ".yml": "application/yaml", ".js": "text/javascript"}
    end = "." + name.rpartition(".")[2].lower() if "." in name else ""
    return known.get(end) or mimetypes.types_map.get(end, "binary/octet-stream")


def web_date(stamp: str) -> str:
    """"2026-01-01T00:00:00+00:00" as the web writes it."""
    return time.strftime("%a, %d %b %Y %H:%M:%S GMT", time.strptime(stamp[:19], "%Y-%m-%dT%H:%M:%S"))


class Buckets:
    """The calls of S3. Like those of ``Machines``, they get the parameters and the user."""

    def __init__(self, cloud: "Cloud") -> None:
        self.cloud = cloud

    @property
    def all(self) -> "dict[str, dict[str, Any]]":
        return self.cloud.store["buckets"]

    def find(self, name: str) -> "dict[str, Any]":
        if name not in self.all:
            raise CloudError("The specified bucket does not exist", name="NoSuchBucket", status=404, bucket=name)
        return self.all[name]

    def check(self, user: "str | None", action: str, p: "dict[str, Any]") -> None:
        """Whether somebody may do this. ``user`` is None for the rest of the world."""
        permission = NEEDS.get(action, action)
        bucket = p.get("Bucket", "")
        resource = "*" if not bucket else f"arn:aws:s3:::{bucket}" + f"/{p.get('Key', '')}" * (permission in ON_OBJECTS)
        known = self.all.get(bucket)
        accounts = self.cloud.accounts
        who = "" if user is None else accounts.users[user]["Arn"] if user else accounts.arn("root")
        said = decide(known["_policy"], f"s3:{permission}", resource, who) if known and known["_policy"] else None
        if user is None:
            if known is None:
                self.find(bucket)
            if said and not (known and known["_block"] and known["_block"]["RestrictPublicBuckets"]):  # type: ignore[index]
                return
            raise CloudError("Access Denied", name="AccessDenied", status=403)
        if said is False and user:
            raise CloudError(f"User: {who} is not authorized to perform: s3:{permission} on resource: \"{resource}\" with an explicit deny in a "
                             "resource-based policy", name="AccessDenied", status=403)
        if user and not said:
            accounts.check(user, f"s3:{permission}", [resource])

    # --- buckets ----------------------------------------------------------------------------------------------------
    def ListBuckets(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        return {"Buckets": [{"Name": n, "CreationDate": self.all[n]["CreationDate"]} for n in sorted(self.all)],
                "Owner": {"DisplayName": self.cloud.name, "ID": self.cloud.noise("owner", fixed=True).hex()}, "Prefix": None}

    def CreateBucket(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        name = p["Bucket"]
        where = (p.get("CreateBucketConfiguration") or {}).get("LocationConstraint")
        if where and where != self.cloud.region or where == "us-east-1":
            raise CloudError("The specified location-constraint is not valid", name="InvalidLocationConstraint")
        if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", name) or ".." in name or re.fullmatch(r"\d+\.\d+\.\d+\.\d+", name):
            raise CloudError("The specified bucket is not valid.", name="InvalidBucketName")
        if name not in self.all:
            self.all[name] = {"Name": name, "CreationDate": self.cloud.stamp(), "_objects": {}, "_policy": None, "_website": None, "_tags": None,
                              "_block": {b: True for b in BLOCKS}}
        elif self.cloud.region != "us-east-1":
            raise CloudError("Your previous request to create the named bucket succeeded and you already own it.", name="BucketAlreadyOwnedByYou", status=409)
        return {"Location": f"/{name}"}

    def HeadBucket(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        if p["Bucket"] not in self.all:
            raise CloudError("Not Found", name="404", status=404)
        return {"BucketArn": f"arn:aws:s3:::{p['Bucket']}", "BucketRegion": self.cloud.region, "AccessPointAlias": False}

    def DeleteBucket(self, p: "dict[str, Any]", user: str = "") -> None:
        if self.find(p["Bucket"])["_objects"]:
            raise CloudError("The bucket you tried to delete is not empty", name="BucketNotEmpty", status=409)
        del self.all[p["Bucket"]]

    def GetBucketLocation(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        self.find(p["Bucket"])
        return {"LocationConstraint": None if self.cloud.region == "us-east-1" else self.cloud.region}

    def _kept(self, p: "dict[str, Any]", field: str, text: str, code: str) -> Any:
        value = self.find(p["Bucket"])[field]
        if not value:
            raise CloudError(text, name=code, status=404)
        return value

    def GetBucketPolicy(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        return {"Policy": json.dumps(self._kept(p, "_policy", "The bucket policy does not exist", "NoSuchBucketPolicy"), separators=(",", ":"))}

    def PutBucketPolicy(self, p: "dict[str, Any]", user: str = "") -> None:
        bucket, policy = self.find(p["Bucket"]), read_policy(p["Policy"], True)
        rules = policy["Statement"] if isinstance(policy["Statement"], list) else [policy["Statement"]]
        for rule in rules:
            where = rule["Resource"] if isinstance(rule["Resource"], list) else [rule["Resource"]]
            if any(not re.fullmatch(rf"arn:aws:s3:::{re.escape(p['Bucket'])}(/.*)?", str(r)) for r in where):
                raise CloudError("Policy has invalid resource", name="MalformedPolicy")
        public = any(r["Effect"] == "Allow" and r["Principal"] in ("*", {"AWS": "*"}) for r in rules)
        if public and bucket["_block"] and bucket["_block"]["BlockPublicPolicy"]:
            accounts = self.cloud.accounts
            who = accounts.users[user]["Arn"] if user else accounts.arn("root")
            raise CloudError(f"User: {who} is not authorized to perform: s3:PutBucketPolicy on resource: \"arn:aws:s3:::{p['Bucket']}\" because public policies "
                             "are prevented by the BlockPublicPolicy setting in S3 Block Public Access.", name="AccessDenied", status=403)
        bucket["_policy"] = policy

    def DeleteBucketPolicy(self, p: "dict[str, Any]", user: str = "") -> None:
        self.find(p["Bucket"])["_policy"] = None

    def GetPublicAccessBlock(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        return {"PublicAccessBlockConfiguration": self._kept(p, "_block", "The public access block configuration was not found",
                                                             "NoSuchPublicAccessBlockConfiguration")}

    def PutPublicAccessBlock(self, p: "dict[str, Any]", user: str = "") -> None:
        given = p["PublicAccessBlockConfiguration"]
        self.find(p["Bucket"])["_block"] = {b: str(given.get(b, False)).lower() == "true" for b in BLOCKS}

    def DeletePublicAccessBlock(self, p: "dict[str, Any]", user: str = "") -> None:
        self.find(p["Bucket"])["_block"] = None

    def GetBucketWebsite(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        return self._kept(p, "_website", "The specified bucket does not have a website configuration", "NoSuchWebsiteConfiguration")  # type: ignore[no-any-return]

    def PutBucketWebsite(self, p: "dict[str, Any]", user: str = "") -> None:
        given = p["WebsiteConfiguration"]
        if not isinstance(given.get("IndexDocument"), dict) or not given["IndexDocument"].get("Suffix"):
            raise CloudError("A value for IndexDocument Suffix must be provided if RedirectAllRequestsTo is empty", name="InvalidArgument")
        self.find(p["Bucket"])["_website"] = {k: given[k] for k in ("IndexDocument", "ErrorDocument") if given.get(k)}

    def DeleteBucketWebsite(self, p: "dict[str, Any]", user: str = "") -> None:
        self.find(p["Bucket"])["_website"] = None

    def GetBucketTagging(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        return {"TagSet": self._kept(p, "_tags", "The TagSet does not exist", "NoSuchTagSet")}

    def PutBucketTagging(self, p: "dict[str, Any]", user: str = "") -> None:
        self.find(p["Bucket"])["_tags"] = [{"Key": str(t["Key"]), "Value": str(t.get("Value", ""))} for t in p["Tagging"]["TagSet"]]

    def DeleteBucketTagging(self, p: "dict[str, Any]", user: str = "") -> None:
        self.find(p["Bucket"])["_tags"] = None

    # --- what is in them -------------------------------------------------------------------------------------------------
    def ListObjectsV2(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        bucket, prefix, cut = self.find(p["Bucket"]), p.get("Prefix") or "", p.get("Delimiter") or ""
        most = int(p.get("MaxKeys") or 1000)
        rows, folders, after = [], [], unquote(p.get("ContinuationToken") or "")
        more = False
        for key in sorted(bucket["_objects"], key=lambda k: k.encode()):
            if not key.startswith(prefix) or after and key <= after:
                continue
            at = key.find(cut, len(prefix)) if cut else -1
            folder = key[:at + len(cut)] if at >= 0 else ""
            if folder and folder in folders:
                continue
            if len(rows) + len(folders) >= most:
                more = True
                break
            if folder:
                folders.append(folder)
            else:
                rows.append({k: v for k, v in bucket["_objects"][key].items() if not k.startswith("_")})
        last = rows[-1]["Key"] if rows else ""
        return {"IsTruncated": more, **({"Contents": rows} if rows else {}), "Name": p["Bucket"], "Prefix": prefix, **({"Delimiter": cut} if cut else {}), "MaxKeys": most,
                **({"CommonPrefixes": [{"Prefix": f} for f in folders]} if folders else {}), "KeyCount": len(rows) + len(folders),
                **({"NextContinuationToken": quote(last, safe="")} if more else {})}

    def object(self, name: str, key: str, *, head: bool = False) -> "dict[str, Any]":
        bucket = self.all.get(name) if head else self.find(name)
        if not bucket or key not in bucket["_objects"]:
            raise CloudError("Not Found" if head else "The specified key does not exist.", name="404" if head else "NoSuchKey", status=404, key=key)
        return bucket["_objects"][key]  # type: ignore[no-any-return]

    def put(self, name: str, key: str, data: bytes, kind: str = "", meta: "dict[str, str] | None" = None) -> "dict[str, Any]":
        bucket, tag = self.find(name), f'"{md5(data).hexdigest()}"'
        if not key or len(key.encode()) > 1024:
            raise CloudError("Your key is too long", name="KeyTooLongError")
        bucket["_objects"][key] = {"Key": key, "LastModified": self.cloud.stamp(), "ETag": tag, "ChecksumAlgorithm": ["CRC32"], "ChecksumType": "FULL_OBJECT",
                                   "Size": claimed(data)[0], "StorageClass": "STANDARD", "_data": data, "_type": kind or "binary/octet-stream", "_meta": meta or {}}
        return {"ETag": tag, **self.checksum(data), "ChecksumType": "FULL_OBJECT"}

    @staticmethod
    def checksum(data: bytes) -> "dict[str, str]":
        import zlib
        from base64 import b64encode
        return {"ChecksumCRC32": b64encode(zlib.crc32(data).to_bytes(4, "big")).decode()}

    def HeadObject(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        o = self.object(p["Bucket"], p["Key"], head=True)
        return {"AcceptRanges": "bytes", "LastModified": o["LastModified"], "ContentLength": o["Size"], "ETag": o["ETag"], "ContentType": o["_type"],
                "ServerSideEncryption": "AES256", "Metadata": o["_meta"]}

    def DeleteObject(self, p: "dict[str, Any]", user: str = "") -> None:
        self.find(p["Bucket"])["_objects"].pop(p["Key"], None)

    def CopyObject(self, p: "dict[str, Any]", user: str = "") -> "dict[str, Any]":
        name, _, key = unquote(p["CopySource"]).lstrip("/").partition("/")
        self.check(user, "GetObject", {"Bucket": name, "Key": key})
        old = self.object(name, key)
        made = self.put(p["Bucket"], p["Key"], old["_data"], old["_type"], dict(old["_meta"]))
        return {"ServerSideEncryption": "AES256", "CopyObjectResult": {"ETag": made["ETag"], "LastModified": self.cloud.stamp()}}

    # --- on the web ---------------------------------------------------------------------------------------------------------
    def answer(self, message: HttpMessage, bucket: str, path: str) -> HttpMessage:
        """A file, or the list of a bucket as XML."""
        key, query = unquote(path.lstrip("/")), dict(parse_qsl(message.target.partition("?")[2]))
        read = message.method in ("GET", "HEAD")
        action = {"PUT": "PutObject", "DELETE": "DeleteObject"}.get(message.method, "HeadObject" if message.method == "HEAD" else "GetObject")
        if not key:
            action = "ListObjectsV2"
        try:
            if message.method not in ("GET", "HEAD", "PUT", "DELETE") or not key and not read:
                raise CloudError("The specified method is not allowed against this resource.", name="MethodNotAllowed", status=405)
            signed = message.get("Authorization") or "X-Amz-Signature" in query
            user = self.cloud.accounts.caller(message, "s3", message.body) if signed else None
            self.find(bucket)
            self.check(user, action, {"Bucket": bucket, "Key": key})
            if action == "PutObject":
                meta = {k[11:]: v for k, v in message.headers if k.lower().startswith("x-amz-meta-")}
                made = self.put(bucket, key, message.body, message.get("Content-Type"), meta)
                return response(200, "", {"Server": "AmazonS3", "ETag": made["ETag"], "x-amz-checksum-crc32": made["ChecksumCRC32"]})
            if action == "DeleteObject":
                self.DeleteObject({"Bucket": bucket, "Key": key})
                return response(204, "", {"Server": "AmazonS3"})
            if not key:
                found = self.ListObjectsV2({"Bucket": bucket, "Prefix": query.get("prefix"), "Delimiter": query.get("delimiter"), "MaxKeys": query.get("max-keys"),
                                            "ContinuationToken": query.get("continuation-token")})
                return response(200, _xml("ListBucketResult", found), {"Server": "AmazonS3", "Content-Type": "application/xml"})
            return self._send(self.object(bucket, key))
        except CloudError as exc:
            about = {"Code": exc.details["name"], "Message": exc.message, **{w.title() + "Name" * (w == "bucket"): exc.details[w] for w in ("key", "bucket") if w in exc.details},
                     "RequestId": self.cloud.letters("request", "", 16)}
            return response(exc.details.get("status", 400), _xml("Error", about), {"Server": "AmazonS3", "Content-Type": "application/xml"})

    def _send(self, o: "dict[str, Any]", status: int = 200) -> HttpMessage:
        return response(status, o["_data"], {"Server": "AmazonS3", "Last-Modified": web_date(o["LastModified"]), "ETag": o["ETag"], "Accept-Ranges": "bytes",
                                             "x-amz-server-side-encryption": "AES256", "Content-Type": o["_type"],
                                             "x-amz-checksum-crc32": self.checksum(o["_data"])["ChecksumCRC32"],
                                             **{f"x-amz-meta-{k}": v for k, v in o["_meta"].items()}})

    def website(self, bucket: str, path: str) -> HttpMessage:
        """A bucket as a web site, with an index page in every folder."""
        known, site = self.all.get(bucket), None
        try:
            site = (known or self.find(bucket))["_website"]
            if not site:
                raise CloudError("The specified bucket does not have a website configuration", name="NoSuchWebsiteConfiguration", status=404)
            key = unquote(path.lstrip("/"))
            key += site["IndexDocument"]["Suffix"] * (not key or key.endswith("/"))
            self.check(None, "GetObject", {"Bucket": bucket, "Key": key})
            if key not in known["_objects"] and f"{key}/{site['IndexDocument']['Suffix']}" in known["_objects"]:  # type: ignore[index]
                return response(302, "", {"Location": f"/{key}/", "Server": "AmazonS3"})
            return self._send(self.object(bucket, key))
        except CloudError as exc:
            status, error = exc.details.get("status", 404), ((site or {}).get("ErrorDocument") or {}).get("Key")
            if error and known and error in known["_objects"]:
                try:
                    self.check(None, "GetObject", {"Bucket": bucket, "Key": error})
                    return self._send(known["_objects"][error], status)
                except CloudError:
                    pass
            title = f"{status} {'Forbidden' if status == 403 else 'Not Found'}"
            page = (f"<html>\n<head><title>{title}</title></head>\n<body>\n<h1>{title}</h1>\n<ul>\n<li>Code: {exc.details['name']}</li>\n"
                    f"<li>Message: {html.escape(exc.message)}</li>\n</ul>\n<hr/>\n</body>\n</html>\n")
            return response(status, page, {"Server": "AmazonS3", "Content-Type": "text/html; charset=utf-8"})


def _xml(name: str, value: Any, top: bool = True) -> str:
    """An answer as XML. Lists repeat their element."""
    if isinstance(value, list):
        return "".join(_xml(name, v, False) for v in value)
    head = '<?xml version="1.0" encoding="UTF-8"?>\n' if top else ""
    space = ' xmlns="http://s3.amazonaws.com/doc/2006-03-01/"' if top and name != "Error" else ""
    if isinstance(value, dict):
        inside = "".join(_xml(k, v, False) for k, v in value.items())
    else:
        inside = html.escape("" if value is None else str(value).lower() if isinstance(value, bool) else str(value), quote=True)
    return f"{head}<{name}{space}>{inside}</{name}>"


__all__ = ["Buckets", "file_type"]
