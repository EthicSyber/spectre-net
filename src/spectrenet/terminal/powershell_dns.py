"""The cmdlets of PowerShell for a DNS server: zones, records, forwarders, the cache and dns.log."""
from __future__ import annotations

from typing import TYPE_CHECKING, Any

from ..errors import SpectreError
from ..services.zones import Soa, Zone, clean, reverse_zone

if TYPE_CHECKING:
    from ..services.dns import DnsServer

NUMBERS = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28, "SRV": 33, "CAA": 257}


def _time(seconds: int) -> str:
    days, rest = divmod(int(seconds), 86400)
    return (f"{days}." if days else "") + f"{rest // 3600:02}:{rest // 60 % 60:02}:{rest % 60:02}"


class DnsCommands:
    """"DnsServer", the module that comes with the role."""

    d: Any
    t: Any
    _raised: Any

    def _dns(self, name: str) -> "DnsServer":
        from .powershell import PsError
        if not self.d.dns_server:
            raise PsError(f"{name} : The term '{name}' is not recognized as the name of a cmdlet, function, script file, or operable program. "
                          "The role DNS Server is not installed here (Install-WindowsFeature DNS -IncludeManagementTools).")
        self._raised(name)
        if not self.d.dns_server.running:
            raise PsError(f"{name} : Failed to get information from server {self.d.hostname.upper()}. Is the service DNS running?")
        server: "DnsServer" = self.d.dns_server
        return server

    def _zone(self, cmdlet: str, o: Any, rest: Any, key: str = "zonename") -> Zone:
        from .powershell import PsError, show
        name = show(o.get(key, o.get("zonename", o.get("name", rest[0] if rest else ""))))
        zone = self._dns(cmdlet).zones.get(clean(name))
        if not zone or zone.kind == "hint":
            raise PsError(f"{cmdlet} : The zone {name} was not found on server {self.d.hostname.upper()}.")
        return zone

    def _feature(self, name: str, o: Any, rest: Any, install: bool) -> Any:
        from .powershell import Item, PsError, show
        self._raised(name)
        wanted = show(o.get("name", rest[0] if rest else ""))
        if wanted.lower() == "hyper-v":
            vms = self.d.vms
            needed = vms.feature != ("on" if install else "")
            if needed:
                vms.feature = "pending" if install else "leaving"
                if "restart" in o:
                    return self.t.power(True) or None
            return Item("Table4", {"Success": True, "Restart Needed": "Yes" if needed else "No", "Exit Code": "SuccessRestartRequired" if needed else "NoChangeNeeded",
                                   "Feature Result": ["Hyper-V"] if needed else []})
        if wanted.lower() != "dns":
            raise PsError(f"{name} : ArgumentNotValid: The role, role service, or feature name is not valid: '{wanted}'. Only DNS and Hyper-V can be installed here.")
        there = self.d.dns_server is not None
        if install and not there:
            self.d.system.names.install()
        elif not install and there:
            self.d.system.names.uninstall()
        return Item("Table4", {"Success": True, "Restart Needed": "No", "Exit Code": "Success" if install != there else "NoChangeNeeded",
                               "Feature Result": ["DNS Server"] if install != there else []})

    def _do_Install_WindowsFeature(self, o: Any, rest: Any, values: Any) -> Any:
        return self._feature("Install-WindowsFeature", o, rest, True)

    def _do_Uninstall_WindowsFeature(self, o: Any, rest: Any, values: Any) -> Any:
        return self._feature("Uninstall-WindowsFeature", o, rest, False)

    def _do_Get_WindowsFeature(self, o: Any, rest: Any, values: Any) -> Any:
        from .powershell import Item
        on = self.d.dns_server is not None
        more = self.d.vms.feature
        return [Item("Custom", {"Display Name": f"[{'X' if on else ' '}] DNS Server", "Name": "DNS", "Install State": "Installed" if on else "Available"}),
                Item("Custom", {"Display Name": f"[{'X' if more == 'on' else ' '}] Hyper-V", "Name": "Hyper-V",
                                "Install State": "Installed" if more == "on" else "InstallPending" if more == "pending" else "Available"})]

    # --- zones --------------------------------------------------------------------------------------------------------------
    def _described(self, zone: Zone) -> Any:
        from .powershell import Item
        return Item("DnsZone", {"ZoneName": zone.name or ".", "ZoneType": zone.kind.capitalize() + ("er" if zone.kind == "forward" else ""),
                                "IsAutoCreated": bool(zone.automatic), "IsDsIntegrated": False, "IsReverseLookupZone": zone.name.endswith(".arpa"), "IsSigned": False,
                                "ZoneFile": self.d.system.names.file_of(zone).rsplit("/", 1)[-1], "MasterServers": list(zone.primaries or zone.forwarders)}, zone.name)

    def _do_Get_DnsServerZone(self, o: Any, rest: Any, values: Any) -> Any:
        server = self._dns("Get-DnsServerZone")
        if "name" in o or rest:
            return self._described(self._zone("Get-DnsServerZone", o, rest))
        return [self._described(z) for z in sorted([*server.zones.values(), *server.ahead.values()], key=lambda z: z.name) if z.kind != "hint"]

    def _new_zone(self, cmdlet: str, o: Any, rest: Any, kind: str) -> None:
        from .powershell import PsError, flat, show
        server = self._dns(cmdlet)
        name = reverse_zone(show(o["networkid"])) if "networkid" in o else clean(show(o.get("name", rest[0] if rest else "")))
        if not name:
            raise PsError(f"{cmdlet} : Cannot process command because of one or more missing mandatory parameters: Name.")
        if name in server.zones or name in server.ahead:
            raise PsError(f"{cmdlet} : Failed to create zone {name} on server {self.d.hostname.upper()}. The zone already exists.")
        file, others = show(o.get("zonefile", "")) or f"{name}.dns", [show(ip) for ip in flat(o.get("masterservers"))]
        if kind == "primary":
            zone = Zone(name, file=file)
            zone.records = self._first(name)
            server.put_zone(zone)
        elif not others:
            raise PsError(f"{cmdlet} : Cannot process command because of one or more missing mandatory parameters: MasterServers.")
        elif kind == "secondary":
            server.put_zone(Zone(name, "secondary", primaries=others, file=file))
        else:
            server.put_zone(Zone(name, "forward", forwarders=others))

    def _first(self, name: str) -> "list[Any]":
        from ..packets.dns import DnsRecord
        here = self.d.hostname.lower() + (f".{self.d.resolver.domain}" if self.d.resolver.domain else "")
        return [DnsRecord(name, "SOA", Soa(here, "hostmaster" + here[len(self.d.hostname):], 1, 900, 600, 86400, 3600).value, 3600), DnsRecord(name, "NS", here, 3600)]

    def _do_Add_DnsServerPrimaryZone(self, o: Any, rest: Any, values: Any) -> Any:
        self._new_zone("Add-DnsServerPrimaryZone", o, rest, "primary")

    def _do_Add_DnsServerSecondaryZone(self, o: Any, rest: Any, values: Any) -> Any:
        self._new_zone("Add-DnsServerSecondaryZone", o, rest, "secondary")

    def _do_Add_DnsServerConditionalForwarderZone(self, o: Any, rest: Any, values: Any) -> Any:
        self._new_zone("Add-DnsServerConditionalForwarderZone", o, rest, "forward")

    def _do_Remove_DnsServerZone(self, o: Any, rest: Any, values: Any) -> Any:
        from .powershell import PsError, show
        server, name = self._dns("Remove-DnsServerZone"), clean(show(o.get("name", rest[0] if rest else "")))
        if name not in server.ahead and (name not in server.zones or not name):
            raise PsError(f"Remove-DnsServerZone : The zone {name} was not found on server {self.d.hostname.upper()}.")
        server.remove_zone(name)

    def _do_Set_DnsServerPrimaryZone(self, o: Any, rest: Any, values: Any) -> Any:
        from .powershell import flat, show
        zone = self._zone("Set-DnsServerPrimaryZone", o, rest)
        if "securesecondaries" in o:
            how = show(o["securesecondaries"]).lower()
            zone.allow_transfer = ("none",) if how == "notransfer" else ("any",) if how == "transferanyserver" else tuple(
                [show(ip) for ip in flat(o.get("secondaryservers"))] or [r.value for r in zone.at(zone.name, "NS")])
        if "notifyservers" in o:
            zone.also_notify = [show(ip) for ip in flat(o["notifyservers"])]

    def _do_Start_DnsServerZoneTransfer(self, o: Any, rest: Any, values: Any) -> Any:
        from .powershell import PsError
        zone = self._zone("Start-DnsServerZoneTransfer", o, rest)
        copy = self.d.dns_server.copies.get(zone.name)
        if not copy:
            raise PsError(f"Start-DnsServerZoneTransfer : Zone {zone.name} is not a secondary zone.")
        copy.look(force="fulltransfer" in o)

    # --- records ------------------------------------------------------------------------------------------------------------
    def _put(self, cmdlet: str, o: Any, kind: str) -> Any:
        from .powershell import PsError, flat, show
        zone = self._zone(cmdlet, {"zonename": o.get("zonename", "")}, [])
        if zone.kind != "primary":
            raise PsError(f"{cmdlet} : Zone {zone.name} is a copy. Change it on its primary server.")
        keys = {"A": "ipv4address", "AAAA": "ipv6address", "CNAME": "hostnamealias", "PTR": "ptrdomainname", "MX": "mailexchange", "TXT": "descriptivetext",
                "NS": "nameserver", "SRV": "domainname"}
        name, given = show(o.get("name", "@" if kind == "MX" else "")), flat(o.get(keys[kind]))
        name = "@" if name == "." else name
        if not name or not given:
            raise PsError(f"{cmdlet} : Cannot process command because of one or more missing mandatory parameters: {keys[kind] if name else 'Name'}.")
        ttl = self._span(o["timetolive"]) if "timetolive" in o else 3600
        made = []
        for value in map(show, given):
            if kind in ("CNAME", "PTR", "NS", "MX", "SRV"):
                value = zone.whole(value) + "." if "." not in value else clean(value) + "."
            if kind == "MX":
                value = f"{show(o.get('preference', 10))} {value}"
            elif kind == "SRV":
                value = f"{show(o.get('priority', 0))} {show(o.get('weight', 0))} {show(o.get('port', 0))} {value}"
            try:
                made.append(zone.add(name, value, kind, ttl))
            except SpectreError as exc:
                raise PsError(f"{cmdlet} : Failed to create resource record {name} in zone {zone.name} on server {self.d.hostname.upper()}. {exc.message}") from None
            if "createptr" in o and kind in ("A", "AAAA"):
                self.d.dns_server.add_reverse(zone.whole(name), value, ttl)
        return [self._shown(zone, r) for r in made] if "passthru" in o else None

    @staticmethod
    def _span(value: Any) -> int:
        """01:00:00, or 1.00:00:00 with days."""
        from .powershell import PsError, show
        days, _, rest = show(value).rpartition(".")
        try:
            hours, minutes, seconds = map(int, rest.split(":"))
            return int(days or 0) * 86400 + hours * 3600 + minutes * 60 + seconds
        except ValueError:
            raise PsError(f"Cannot convert '{show(value)}' to a time. Write it as hours:minutes:seconds.") from None

    def _do_Add_DnsServerResourceRecordA(self, o: Any, rest: Any, values: Any) -> Any:
        return self._put("Add-DnsServerResourceRecordA", o, "A")

    def _do_Add_DnsServerResourceRecordAAAA(self, o: Any, rest: Any, values: Any) -> Any:
        return self._put("Add-DnsServerResourceRecordAAAA", o, "AAAA")

    def _do_Add_DnsServerResourceRecordCName(self, o: Any, rest: Any, values: Any) -> Any:
        return self._put("Add-DnsServerResourceRecordCName", o, "CNAME")

    def _do_Add_DnsServerResourceRecordMX(self, o: Any, rest: Any, values: Any) -> Any:
        return self._put("Add-DnsServerResourceRecordMX", o, "MX")

    def _do_Add_DnsServerResourceRecordPtr(self, o: Any, rest: Any, values: Any) -> Any:
        return self._put("Add-DnsServerResourceRecordPtr", o, "PTR")

    def _do_Add_DnsServerResourceRecord(self, o: Any, rest: Any, values: Any) -> Any:
        from .powershell import PsError
        kind = next((k for k in ("A", "AAAA", "CNAME", "PTR", "MX", "TXT", "NS", "SRV") if k.lower() in o), "")
        if not kind:
            raise PsError("Add-DnsServerResourceRecord : Say what kind of record it is: -A, -AAAA, -CName, -Ptr, -MX, -Txt, -NS or -Srv.")
        return self._put("Add-DnsServerResourceRecord", o, kind)

    def _shown(self, zone: Zone, r: Any) -> Any:
        from .powershell import Item
        short = "@" if r.name == zone.name else r.name[:-len(zone.name) - 1] if zone.name else r.name
        data = r.text
        if r.type == "SOA":
            soa = Soa.read(r.value)
            data = f"[{soa.serial}][{soa.primary}.][{soa.mail}.]"
        elif r.type in ("MX", "SRV"):
            *numbers, name = data.split()
            data = "".join(f"[{n}]" for n in numbers) + f"[{name}]"
        return Item("DnsRecord", {"HostName": short, "RecordType": r.type, "Type": NUMBERS.get(r.type, 0), "Timestamp": 0, "TimeToLive": _time(r.ttl),
                                  "RecordData": data, "_value": r.value}, short)

    def _records(self, cmdlet: str, o: Any, rest: Any) -> "tuple[Zone, list[Any]]":
        from .powershell import show
        zone = self._zone(cmdlet, {"zonename": o.get("zonename", rest[0] if rest else "")}, [])
        name, kind = show(o.get("name", "")), show(o.get("rrtype", "")).upper()
        whole = zone.whole(name) if name else ""
        return zone, [r for r in zone.records if (not whole or r.name == whole) and (not kind or r.type == kind)]

    def _do_Get_DnsServerResourceRecord(self, o: Any, rest: Any, values: Any) -> Any:
        from .powershell import PsError, show
        zone, records = self._records("Get-DnsServerResourceRecord", o, rest)
        if "name" in o and not records:
            raise PsError(f"Get-DnsServerResourceRecord : Failed to get {show(o['name'])} record in {zone.name} zone on {self.d.hostname.upper()} server.")
        return [self._shown(zone, r) for r in records]

    def _do_Remove_DnsServerResourceRecord(self, o: Any, rest: Any, values: Any) -> Any:
        from .powershell import Item, PsError, flat, show
        zone, records = self._records("Remove-DnsServerResourceRecord", o, rest)
        chosen = [v for v in flat(values) if isinstance(v, Item) and v.kind == "DnsRecord"]
        if chosen:
            keys = {(zone.whole(v["HostName"]), v["RecordType"], v["_value"]) for v in chosen}
            records = [r for r in zone.records if (r.name, r.type, r.value) in keys]
        elif "name" not in o:
            raise PsError("Remove-DnsServerResourceRecord : Cannot process command because of one or more missing mandatory parameters: Name.")
        wanted = {clean(show(v)) for v in flat(o.get("recorddata"))}
        records = [r for r in records if r.type != "SOA" and (not wanted or r.value in wanted)]
        if not records:
            raise PsError(f"Remove-DnsServerResourceRecord : Failed to get {show(o.get('name', ''))} record in {zone.name} zone on {self.d.hostname.upper()} server.")
        if zone.kind != "primary":
            raise PsError(f"Remove-DnsServerResourceRecord : Zone {zone.name} is a copy. Change it on its primary server.")
        for r in records:
            zone.remove(r.name + ".", r.type, r.value)

    # --- everything else ----------------------------------------------------------------------------------------------------
    def _do_Get_DnsServerForwarder(self, o: Any, rest: Any, values: Any) -> Any:
        from .powershell import Item
        server = self._dns("Get-DnsServerForwarder")
        return Item("List", {"UseRootHint": not server.forward_only, "Timeout(s)": 3, "EnableReordering": True, "IPAddress": [str(ip) for ip in server.forwarders],
                             "ReorderedIPAddress": [str(ip) for ip in server.forwarders]})

    def _forward(self, cmdlet: str, o: Any, rest: Any, how: str) -> None:
        from ..addresses import to_any
        from .powershell import PsError, flat, show
        server = self._dns(cmdlet)
        try:
            given = [to_any(show(ip)) for ip in flat(o.get("ipaddress", rest[0] if rest else None))]
        except SpectreError as exc:
            raise PsError(f"{cmdlet} : {exc.message}") from None
        if how == "remove":
            server.forwarders = [ip for ip in server.forwarders if ip not in given]
        elif given or "ipaddress" in o:
            server.forwarders = given if how == "set" else list(dict.fromkeys([*server.forwarders, *given]))
        if "useroothint" in o:
            server.forward_only = not (rest[0] if o["useroothint"] is True and rest and isinstance(rest[0], bool) else o["useroothint"])

    def _do_Set_DnsServerForwarder(self, o: Any, rest: Any, values: Any) -> Any:
        self._forward("Set-DnsServerForwarder", o, rest, "set")

    def _do_Add_DnsServerForwarder(self, o: Any, rest: Any, values: Any) -> Any:
        self._forward("Add-DnsServerForwarder", o, rest, "add")

    def _do_Remove_DnsServerForwarder(self, o: Any, rest: Any, values: Any) -> Any:
        self._forward("Remove-DnsServerForwarder", o, rest, "remove")

    def _do_Get_DnsServerRootHint(self, o: Any, rest: Any, values: Any) -> Any:
        from .powershell import Item
        zone = self._dns("Get-DnsServerRootHint").zones.get("")
        return [Item("Custom", {"NameServer": r.value + ".", "IPAddress": [a.value for a in zone.at(r.value, "A") + zone.at(r.value, "AAAA")]})
                for r in zone.at("", "NS")] if zone else []

    def _do_Add_DnsServerRootHint(self, o: Any, rest: Any, values: Any) -> Any:
        self._hints("Add-DnsServerRootHint", o, True)

    def _do_Remove_DnsServerRootHint(self, o: Any, rest: Any, values: Any) -> Any:
        self._hints("Remove-DnsServerRootHint", o, False)

    def _hints(self, cmdlet: str, o: Any, add: bool) -> None:
        from .powershell import PsError, flat, show
        server, name, places = self._dns(cmdlet), clean(show(o.get("nameserver", ""))), flat(o.get("ipaddress"))
        if not name or add and not places:
            raise PsError(f"{cmdlet} : Cannot process command because of one or more missing mandatory parameters: NameServer IPAddress.")
        zone = server.zones.get("")
        kept = {r.value: zone.at(r.value, "A")[0].value for r in zone.at("", "NS") if zone.at(r.value, "A")} if zone and zone.kind == "hint" else {}
        kept.pop(name, None)
        if add:
            kept[name] = show(places[0])
        if kept:
            server.use_roots(kept)
        else:
            server.drop_zone("")
        server.recursor.flush()

    def _do_Show_DnsServerCache(self, o: Any, rest: Any, values: Any) -> Any:
        from .powershell import Item
        engine = self._dns("Show-DnsServerCache").recursor
        return [Item("DnsRecord", {"HostName": r.name or "@", "RecordType": r.type, "Type": NUMBERS.get(r.type, 0), "Timestamp": 0,
                                   "TimeToLive": _time(known.until - engine.now), "RecordData": r.text}, r.name)
                for known in engine.cache.values() if known.until > engine.now for r in known.records]

    def _do_Get_DnsServerCache(self, o: Any, rest: Any, values: Any) -> Any:
        from .powershell import Item
        server = self._dns("Get-DnsServerCache")
        return Item("List", {"MaxTTL": _time(server.most_ttl), "MaxNegativeTTL": _time(server.most_no), "EnablePollutionProtection": True, "LockingPercent": 100})

    def _do_Clear_DnsServerCache(self, o: Any, rest: Any, values: Any) -> Any:
        self._dns("Clear-DnsServerCache").recursor.flush()

    def _do_Get_DnsServerDiagnostics(self, o: Any, rest: Any, values: Any) -> Any:
        from .powershell import Item
        self._dns("Get-DnsServerDiagnostics")
        names = self.d.system.names
        return Item("List", {**dict.fromkeys(("Answers", "EnableLoggingToFile", "Queries", "QuestionTransactions", "ReceivePackets", "SendPackets", "TcpPackets", "UdpPackets"),
                                             names.logging), "LogFilePath": self.t.shown(names.log_path), "MaxMBFileSize": 5000000})

    def _do_Set_DnsServerDiagnostics(self, o: Any, rest: Any, values: Any) -> Any:
        from .powershell import show, true
        self._dns("Set-DnsServerDiagnostics")
        names = self.d.system.names
        if "logfilepath" in o:
            names.log_path = self.d.files.place("/" + show(o.pop("logfilepath")).replace("\\", "/").lstrip("/"))
        said = {k: rest[0] if v is True and rest else v for k, v in o.items()}
        main = [v for k, v in said.items() if k in ("all", "enableloggingtofile")]
        if main:
            names.logging = all(map(true, main))
        elif said:
            names.logging = any(map(true, said.values()))


__all__ = ["DnsCommands"]
