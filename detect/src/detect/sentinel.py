# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""Microsoft Sentinel as a source of assets, components and observed exposure (`sentinel`, v0.30.0,
LLD vulnerability-detection §3.11).

For a client with no vulnerability scanner whose Sentinel workspace is operated: what the workspace
already holds is read with fixed KQL queries through the Log Analytics query API
(`POST <api>/v1/workspaces/<id>/query`, scope `<api>/.default`), read only:

  Heartbeat                 the machines of the Azure Monitor agent: name, OS, private addresses,
                            Azure resource id
  DeviceInfo, DeviceNetworkInfo
                            the devices of Defender for Endpoint, when the Defender XDR connector
                            streams them (`defender_tables`): name, OS, addresses, device group
  ConfigurationData         the software inventory of Change Tracking and Inventory (`software`):
                            Windows applications with their publisher (matched through the tenant's
                            applications table, as SentinelOne's), Linux packages with the
                            distribution of the machine (matched against the advisories)
  CommonSecurityLog, AZFWNatRule
                            firewall logs (`exposure`): a private address receiving connections
                            from public addresses on a port, allowed, is reached from the internet;
                            the proof (connections, distinct sources, first and last) goes with it
  Update                    the missing updates of the former Update Management (`updates`), a count
                            per machine

And, when `resource_graph` is set, the Azure Resource Graph (`POST <management>/providers/
Microsoft.ResourceGraph/resources`, scope `<management>/.default`, role Reader): the tags of the
virtual machines and Arc machines (`azure:<key>:<value>`, the owner from `owner_tag`) and the missing
patches of Azure Update Manager.

A table the workspace does not have is noted and left out: the other queries still run. A Sentinel
observation carries no finding (no CVE is read: the vulnerabilities of Defender are the `defender`
connector's) and is not a scan of the machine. A query whose result the API cut (500 000 rows or
64 MB) is an error: the software inventory can be split with `partitions`.

The client sends queries only (and the request of its token): no other method, no other path.
"""

from __future__ import annotations

import ipaddress
import json
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import httpx

from ngvm import tls
from ngvm.io import Detection, now
from ngvm.models import AssetObservation

from .azure import APP_KEYS, GUID, EntraApp, Tokens, retry_after
from .collect import MAX_COMPONENTS, component
from .wazuh import platform

SOURCE = "sentinel"
API = "https://api.loganalytics.io"
MANAGEMENT = "https://management.azure.com"
GRAPH_VERSION = "2022-10-01"
HOSTNAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,62}$")
FQDN = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9][A-Za-z0-9-]{0,62}\.)+[A-Za-z][A-Za-z0-9-]{0,62}$")
EXPOSURE_TABLES = ("CommonSecurityLog", "AZFWNatRule")
DEB = {"ubuntu", "debian"}
RETRIES = 3
NOT_PUBLIC = '"100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "0.0.0.0/8", "224.0.0.0/3"'


class SentinelError(RuntimeError):
    pass


class TableMissing(SentinelError):
    """The workspace has no such table (or column): the query is left out."""


@dataclass
class SentinelConfig:
    """Settings of a `sentinel` connector (collector.yaml) or of `detect sentinel fetch`."""

    app: EntraApp
    workspace_id: str
    days: int = 7
    inventory_days: int = 2
    assets: bool = True
    defender_tables: bool = True
    software: bool = True
    partitions: int = 1
    exposure: list[str] = field(default_factory=lambda: list(EXPOSURE_TABLES))
    exposure_queries: list[dict[str, str]] = field(default_factory=list)
    min_connections: int = 3
    max_exposed: int = 2000
    updates: bool = True
    resource_graph: bool = False
    subscriptions: list[str] = field(default_factory=list)
    owner_tag: str = ""
    api_url: str = API
    management_url: str = MANAGEMENT
    ca_file: str | None = None
    timeout_seconds: float = 300.0

    @classmethod
    def from_dict(cls, data: dict[str, Any], where: str = "sentinel") -> SentinelConfig:
        own = set(cls.__dataclass_fields__) - {"app"}
        unknown = set(data) - own - APP_KEYS - {"name", "type"}
        if unknown:
            raise ValueError(f"{where}: unknown keys {sorted(unknown)}")
        app = EntraApp.from_dict(data, where)
        if not GUID.match(str(data.get("workspace_id") or "")):
            raise ValueError(f"{where}: `workspace_id` is the id of the Log Analytics workspace, a GUID")
        ints = {}
        for key, low, high, default in (
            ("days", 1, 90, 7), ("inventory_days", 1, 30, 2), ("partitions", 1, 64, 1),
            ("min_connections", 1, 1_000_000, 3), ("max_exposed", 1, 100_000, 2000),
        ):  # fmt: skip
            try:
                value = int(data.get(key, default))
            except (TypeError, ValueError) as exc:
                raise ValueError(f"{where}: `{key}` is a number") from exc
            if not low <= value <= high:
                raise ValueError(f"{where}: `{key}` from {low} to {high}")
            ints[key] = value
        exposure = list(data.get("exposure", EXPOSURE_TABLES) or [])
        bad = [t for t in exposure if t not in EXPOSURE_TABLES]
        if bad:
            raise ValueError(f"{where}: `exposure` lists tables among {', '.join(EXPOSURE_TABLES)}, not {bad[0]!r}")
        queries = []
        for i, q in enumerate(data.get("exposure_queries") or []):
            if not isinstance(q, dict) or not q.get("name") or not q.get("query"):
                raise ValueError(f"{where}: exposure_queries[{i}] needs a `name` and a `query`")
            queries.append({"name": str(q["name"]), "query": str(q["query"])})
        subs = [str(s) for s in data.get("subscriptions") or []]
        if any(not GUID.match(s) for s in subs):
            raise ValueError(f"{where}: `subscriptions` lists subscription ids (GUIDs)")
        urls = {}
        for key, default in (("api_url", API), ("management_url", MANAGEMENT)):
            value = str(data.get(key) or default).rstrip("/")
            if not value.startswith("https://"):
                raise ValueError(f"{where}: `{key}` must be an https URL")
            urls[key] = value
        return cls(
            app=app,
            workspace_id=str(data["workspace_id"]),
            assets=bool(data.get("assets", True)),
            defender_tables=bool(data.get("defender_tables", True)),
            software=bool(data.get("software", True)),
            exposure=exposure,
            exposure_queries=queries,
            updates=bool(data.get("updates", True)),
            resource_graph=bool(data.get("resource_graph", False)),
            subscriptions=subs,
            owner_tag=str(data.get("owner_tag") or ""),
            ca_file=data.get("ca_file"),
            timeout_seconds=float(data.get("timeout_seconds", 300)),
            **ints,
            **urls,
        )


class SentinelClient:
    """Queries of the Log Analytics workspace (and of the Resource Graph), read only."""

    def __init__(
        self,
        cfg: SentinelConfig,
        transport: httpx.BaseTransport | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ):
        self.cfg = cfg
        self.http = httpx.Client(timeout=cfg.timeout_seconds, verify=tls.verify(cfg.ca_file), transport=transport)
        self.tokens = Tokens(cfg.app, self.http)
        self._sleep = sleep

    def close(self) -> None:
        self.http.close()

    def _post(self, url: str, scope: str, body: dict[str, Any], what: str) -> dict[str, Any]:
        for attempt in range(RETRIES + 1):
            headers = {"Authorization": f"Bearer {self.tokens.token(scope)}", "Accept": "application/json"}
            try:
                r = self.http.post(url, json=body, headers=headers)
            except httpx.HTTPError as exc:
                raise SentinelError(f"{what} not reached: {exc}") from exc
            if r.status_code in (429, 503) and attempt < RETRIES:
                self._sleep(retry_after(r, attempt))
                continue
            if r.status_code == 401 and attempt == 0:  # a token revoked before its expiry
                self.tokens.forget(scope)
                continue
            break
        if r.status_code == 403:
            raise SentinelError(
                f"{what} refused the application ({r.status_code}): it needs the role "
                + ("Reader on the subscriptions" if scope.startswith(self.cfg.management_url) else
                   "Log Analytics Reader (or Microsoft Sentinel Reader) on the workspace")
            )  # fmt: skip
        if r.status_code == 404:
            raise SentinelError(f"{what}: not found (404): the workspace id, or the tenant of its delegation")
        if r.status_code == 400 and "Failed to resolve" in r.text:
            raise TableMissing(_message(r))
        if r.status_code >= 400:
            raise SentinelError(f"{what} answered {r.status_code}: {_message(r)}")
        try:
            return r.json()
        except ValueError as exc:
            raise SentinelError(f"{what} answered something else than JSON") from exc

    def query(self, kql: str) -> list[dict[str, Any]]:
        """The rows of a KQL query on the workspace, as dicts."""
        url = f"{self.cfg.api_url}/v1/workspaces/{self.cfg.workspace_id}/query"
        data = self._post(url, f"{self.cfg.api_url}/.default", {"query": kql}, "Log Analytics")
        error = data.get("error")
        if isinstance(error, dict) and error:  # a partial result: never taken for the whole
            raise SentinelError(
                f"Log Analytics cut the result ({error.get('code') or 'PartialError'}): the query exceeds the "
                "limits of the API (500 000 rows, 64 MB); for the software inventory, raise `partitions`"
            )
        tables = data.get("tables") or []
        if not tables:
            return []
        columns = [c.get("name") for c in tables[0].get("columns") or []]
        return [dict(zip(columns, row, strict=False)) for row in tables[0].get("rows") or []]

    def resources(self, kql: str) -> list[dict[str, Any]]:
        """The rows of an Azure Resource Graph query, every page."""
        url = f"{self.cfg.management_url}/providers/Microsoft.ResourceGraph/resources?api-version={GRAPH_VERSION}"
        body: dict[str, Any] = {"query": kql, "options": {"$top": 1000, "resultFormat": "objectArray"}}
        if self.cfg.subscriptions:
            body["subscriptions"] = list(self.cfg.subscriptions)
        out: list[dict[str, Any]] = []
        while True:
            data = self._post(url, f"{self.cfg.management_url}/.default", body, "Azure Resource Graph")
            out += [r for r in data.get("data") or [] if isinstance(r, dict)]
            skip = data.get("$skipToken")
            if not skip:
                return out
            body = {**body, "options": {**body["options"], "$skipToken": skip}}


def _message(r: httpx.Response) -> str:
    """The innermost message of an error of the API, cut short."""
    try:
        error = r.json().get("error") or {}
    except (ValueError, AttributeError):
        return r.text[:200]
    text = str(error.get("message") or "")
    inner = error.get("innererror") or {}
    while isinstance(inner, dict) and inner:
        text = str(inner.get("message") or text)
        inner = inner.get("innererror") or {}
    return text[:300] or str(error.get("code") or "no detail")


# -- the queries ----------------------------------------------------------------------------------
def q_heartbeat(days: int) -> str:
    return (
        f"Heartbeat | where TimeGenerated > ago({days}d) | summarize arg_max(TimeGenerated, *) by Computer"
        " | project Computer, TimeGenerated, OSType, OSName, OSMajorVersion, OSMinorVersion, ComputerIP,"
        ' ComputerPrivateIPs = column_ifexists("ComputerPrivateIPs", dynamic(null)), ResourceId, Category'
    )


def q_device_info(days: int) -> str:
    return (
        f"DeviceInfo | where TimeGenerated > ago({days}d)"
        " | summarize arg_max(TimeGenerated, DeviceName, OSPlatform, OSVersion, MachineGroup, OnboardingStatus)"
        " by DeviceId"
    )


def q_device_network(days: int) -> str:
    return (
        f"DeviceNetworkInfo | where TimeGenerated > ago({days}d) | mv-expand Ip = IPAddresses"
        " | extend Address = tostring(Ip.IPAddress) | where isnotempty(Address)"
        " | summarize Ips = make_set(Address, 32) by DeviceId"
    )


def q_software(days: int, partitions: int, part: int) -> str:
    split = f" | where hash(Computer, {partitions}) == {part}" if partitions > 1 else ""
    return (
        f'ConfigurationData | where TimeGenerated > ago({days}d) | where ConfigDataType == "Software"{split}'
        " | summarize arg_max(TimeGenerated, CurrentVersion, Publisher, SoftwareType) by Computer, SoftwareName"
        " | project Computer, SoftwareName, CurrentVersion, Publisher, SoftwareType"
    )


def _inbound(days: int, minimum: int, top: int, table: str, src: str, target: str, port: str, proto: str,
             allowed: str) -> str:  # fmt: skip
    return (
        f"{table} | where TimeGenerated > ago({days}d)"
        f" | extend Source = tostring({src}), Target = tostring({target}), Port = toint({port}),"
        f" Protocol = tolower(tostring({proto}))"
        " | where isnotempty(Source) and isnotempty(Target) and Port > 0"
        " | where ipv4_is_private(Target) and not(ipv4_is_private(Source))"
        f" and not(ipv4_is_in_any_range(Source, dynamic([{NOT_PUBLIC}]))){allowed}"
        " | summarize Connections = count(), Sources = dcount(Source), First = min(TimeGenerated),"
        " Last = max(TimeGenerated) by Target, Port, Protocol"
        f" | where Connections >= {minimum} | top {top} by Connections"
    )


def q_exposure(table: str, days: int, minimum: int, top: int) -> str:
    if table == "CommonSecurityLog":  # the address behind the firewall's translation when it gives one
        return _inbound(
            days, minimum, top, table, "SourceIP",
            'iff(isnotempty(column_ifexists("DestinationTranslatedAddress", "")), DestinationTranslatedAddress,'
            " DestinationIP)",
            'iff(toint(column_ifexists("DestinationTranslatedPort", 0)) > 0, toint(DestinationTranslatedPort),'
            " DestinationPort)",
            "Protocol",
            ' and not(DeviceAction has_any ("deny", "drop", "block", "reject", "reset"))',
        )  # fmt: skip
    return _inbound(days, minimum, top, table, "SourceIp", "TranslatedIp", "TranslatedPort", "Protocol", "")


def q_updates(days: int) -> str:
    return (
        f'Update | where TimeGenerated > ago({days}d) | where UpdateState =~ "Needed" and Optional == false'
        " | summarize arg_max(TimeGenerated, Classification, MSRCSeverity, KBID) by Computer, UpdateID"
        ' | summarize Missing = count(), Security = countif(Classification has_any ("Security", "Critical")),'
        ' Critical = countif(MSRCSeverity =~ "Critical"), Kbs = make_set(KBID, 10) by Computer'
    )


RG_MACHINES = (
    'Resources | where type in~ ("microsoft.compute/virtualmachines", "microsoft.hybridcompute/machines")'
    " | project id = tolower(id), name = tolower(name), tags,"
    " computer = tolower(tostring(coalesce(properties.osProfile.computerName, properties.dnsFqdn, name)))"
)
RG_PATCHES = (
    'patchassessmentresources | where type endswith "/softwarepatches"'
    ' | extend vm = tolower(tostring(split(id, "/patchassessmentresults/")[0])), p = properties'
    ' | summarize Missing = count(), Security = countif(tostring(p.classifications) has_any ("Security", "Critical")),'
    ' Critical = countif(tostring(p.msrcSeverity) =~ "Critical"), Kbs = make_set(tostring(p.kbId), 10) by vm'
)


# -- the rows as observations ----------------------------------------------------------------------
def _addresses(*values: Any) -> list[str]:
    """The private, usable addresses among values (a list, a JSON list, a string)."""
    out: set[str] = set()
    for value in values:
        if isinstance(value, str) and value.startswith("["):
            try:
                value = json.loads(value)
            except ValueError:
                value = []
        for v in value if isinstance(value, list) else [value]:
            try:
                a = ipaddress.ip_address(str(v or "").strip())
            except ValueError:
                continue
            if a.is_private and not (a.is_loopback or a.is_unspecified or a.is_link_local):
                out.add(str(a))
    return sorted(out)


def identifiers(name: str, ips: list[str]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    lowered = name.strip().lower()
    if FQDN.match(lowered):
        out["fqdn"], out["hostname"] = lowered, lowered.split(".")[0]
    elif HOSTNAME.match(lowered):
        out["hostname"] = lowered
    if ips:
        out["ips"] = ips
    return out


def distro(os_name: str, major: Any, minor: Any) -> str:
    plat = platform(os_name)
    major, minor = str(major or "").strip(), str(minor or "").strip()
    if not plat or not major.isdigit():
        return ""
    return f"{plat}-{major}.{minor}" if minor.isdigit() else f"{plat}-{major}"


def software_component(row: dict[str, Any], os_type: str, dist: str) -> dict[str, str] | None:
    name, version = str(row.get("SoftwareName") or "").strip(), str(row.get("CurrentVersion") or "").strip()
    kind = str(row.get("SoftwareType") or "").strip().lower()
    if not name or not version or kind == "update":  # a KB is not a product
        return None
    publisher = str(row.get("Publisher") or "").strip()
    if os_type == "linux" and dist:
        return component(name, version, "", "deb" if dist.split("-")[0] in DEB else "rpm", "", dist, SOURCE)
    return component(name, version, "", "win" if os_type == "windows" else "application", "", "", SOURCE, publisher)


def _service(row: dict[str, Any], table: str) -> tuple[str, dict[str, str]] | None:
    try:
        port, target = int(row.get("Port") or 0), str(ipaddress.ip_address(str(row.get("Target") or "")))
    except ValueError:
        return None
    proto = str(row.get("Protocol") or "").lower()
    if not 0 < port < 65536:
        return None
    proto = proto if proto in ("tcp", "udp") else "tcp"
    first, last = str(row.get("First") or "")[:10], str(row.get("Last") or "")[:10]
    evidence = (
        f"{int(row.get('Connections') or 0)} connections from {int(row.get('Sources') or 0)} internet addresses"
        f"{f', {first} to {last}' if first else ''} ({table})"
    )
    return target, {"port": f"{port}/{proto}", "view": "network", "from_zone": "internet", "evidence": evidence}


def _updates_note(row: dict[str, Any]) -> str:
    kbs = [str(k) for k in row.get("Kbs") or [] if k] if isinstance(row.get("Kbs"), list) else []
    counts = [int(row.get(k) or 0) for k in ("Missing", "Security", "Critical")]
    note = f"{counts[0]} (security {counts[1]}, critical {counts[2]})"
    return note + (": " + ", ".join(kbs[:10]) if kbs else "")


@dataclass
class _Machine:
    ref: str
    name: str
    seen: str
    os: str = ""
    os_type: str = ""
    distro: str = ""
    ips: list[str] = field(default_factory=list)
    resource: str = ""
    tags: list[str] = field(default_factory=list)
    attributes: dict[str, str] = field(default_factory=dict)
    components: dict[tuple[str, str, str], dict[str, str]] = field(default_factory=dict)
    services: dict[str, dict[str, str]] = field(default_factory=dict)

    def observation(self) -> AssetObservation:
        ids = identifiers(self.name, sorted(set(self.ips)))
        if self.tags:
            ids["tags"] = sorted(set(self.tags))
        if self.resource:
            ids["azure"] = self.resource
        return AssetObservation(
            ref=self.ref,
            kind="host",
            source=SOURCE,
            observed_at=self.seen,
            name=ids.get("hostname") or self.name,
            description="",
            identifiers=ids,
            attributes=dict(self.attributes),
            os=self.os or None,
            components=[self.components[k] for k in sorted(self.components)][:MAX_COMPONENTS],
            services=[self.services[k] for k in sorted(self.services)] or None,
        )


def _seen(value: Any, default: str) -> str:
    text = str(value or "")
    return text.replace("Z", "+00:00") if text else default


class _Reader:
    """One reading of the workspace: the machines by reference, what was read, what was left out."""

    def __init__(self, cfg: SentinelConfig, client: SentinelClient, observed_at: str, log: Callable[[str], None]):
        self.cfg, self.client, self.observed_at, self.log = cfg, client, observed_at, log
        self.machines: dict[str, _Machine] = {}
        self.skipped: dict[str, int] = {}
        self.read: list[str] = []

    def skip(self, why: str) -> None:
        self.skipped[why] = self.skipped.get(why, 0) + 1

    def run(self, table: str, kql: str) -> list[dict[str, Any]]:
        try:
            rows = self.client.query(kql)
        except TableMissing:
            self.skipped[f"table {table} absent"] = 1
            self.log(f"sentinel: no table {table} in the workspace, left out")
            return []
        self.read.append(f"{table} {len(rows)}")
        return rows

    def by_name(self, name: str) -> _Machine | None:
        key = name.strip().lower()
        return self.machines.get(f"computer:{key}") or next(
            (m for m in self.machines.values() if m.name.split(".")[0] == key.split(".")[0]), None
        )

    def heartbeat(self) -> None:
        for r in self.run("Heartbeat", q_heartbeat(self.cfg.days)):
            name = str(r.get("Computer") or "").strip().lower()
            if not name:
                self.skip("machine without a name")
                continue
            os_type = str(r.get("OSType") or "").strip().lower()
            os_name = str(r.get("OSName") or "").strip()
            major, minor = r.get("OSMajorVersion"), r.get("OSMinorVersion")
            version = ".".join(str(v) for v in (major, minor) if v not in (None, ""))
            self.machines[f"computer:{name}"] = _Machine(
                ref=f"computer:{name}",
                name=name,
                seen=_seen(r.get("TimeGenerated"), self.observed_at),
                os=" ".join(x for x in (os_name or os_type.capitalize(), version) if x),
                os_type=os_type,
                distro=distro(os_name, major, minor),
                ips=_addresses(r.get("ComputerPrivateIPs"), r.get("ComputerIP")),
                resource=str(r.get("ResourceId") or "").lower(),
            )

    def devices(self) -> None:
        rows = self.run("DeviceNetworkInfo", q_device_network(self.cfg.days))
        networks = {str(r.get("DeviceId")): r.get("Ips") for r in rows}
        for r in self.run("DeviceInfo", q_device_info(self.cfg.days)):
            did, name = str(r.get("DeviceId") or ""), str(r.get("DeviceName") or "").strip().lower()
            if not did or not name or str(r.get("OnboardingStatus") or "Onboarded") != "Onboarded":
                continue
            plat = str(r.get("OSPlatform") or "")
            m = self.machines.setdefault(
                f"device:{did}",
                _Machine(f"device:{did}", name, _seen(r.get("TimeGenerated"), self.observed_at),
                         " ".join(x for x in (plat, str(r.get("OSVersion") or "")) if x), plat.lower()),
            )  # fmt: skip
            m.ips = sorted(set(m.ips) | set(_addresses(networks.get(did))))
            if r.get("MachineGroup"):
                m.tags.append(f"defender:group:{r['MachineGroup']}")

    def software(self) -> None:
        for part in range(self.cfg.partitions):
            for r in self.run("ConfigurationData", q_software(self.cfg.inventory_days, self.cfg.partitions, part)):
                m = self.by_name(str(r.get("Computer") or ""))
                if m is None:
                    self.skip("software of an unknown machine")
                    continue
                c = software_component(r, m.os_type, m.distro)
                if c is not None:
                    m.components[(c["name"], c["version"], c.get("vendor", ""))] = c

    def updates(self) -> None:
        for r in self.run("Update", q_updates(self.cfg.days)):
            m = self.by_name(str(r.get("Computer") or ""))
            if m is not None:
                m.attributes["missing_updates"] = _updates_note(r)

    def exposure(self) -> None:
        cfg = self.cfg
        by_ip = {ip: m for m in self.machines.values() for ip in m.ips}
        queries = [(t, q_exposure(t, cfg.days, cfg.min_connections, cfg.max_exposed)) for t in cfg.exposure]
        queries += [(q["name"], q["query"].replace("{days}", str(cfg.days))) for q in cfg.exposure_queries]
        for table, kql in queries:
            for r in self.run(table, kql):
                found = _service(r, table)
                if found is None:
                    continue
                ip, svc = found
                m = by_ip.get(ip)
                if m is None:  # an address the firewall sends internet traffic to, known to no table
                    m = self.machines.setdefault(f"ip:{ip}", _Machine(f"ip:{ip}", ip, self.observed_at, ips=[ip]))
                    by_ip[ip] = m
                m.services.setdefault(svc["port"], svc)


def fetch(
    cfg: SentinelConfig,
    tenant: str,
    client: SentinelClient | None = None,
    log: Callable[[str], None] = print,
) -> Detection:
    """The machines of the workspace with their software and the ports the internet reaches, as one
    detection of source `sentinel` (no finding)."""
    own = client is None
    client = client or SentinelClient(cfg)
    reader = _Reader(cfg, client, now(), log)
    try:
        if cfg.assets:
            reader.heartbeat()
        if cfg.defender_tables:
            reader.devices()
        if cfg.software:
            reader.software()
        if cfg.updates:
            reader.updates()
        if cfg.resource_graph:
            _resource_graph(cfg, client, reader.machines, reader.read, log)
        reader.exposure()
    finally:
        if own:
            client.close()
    observations = [m.observation() for m in sorted(reader.machines.values(), key=lambda m: m.ref)]
    exposed = sum(1 for o in observations if o.services)
    log(f"sentinel: {len(observations)} machines, software on {sum(1 for o in observations if o.components)}, "
        f"{exposed} reached from the internet ({'; '.join(reader.read) or 'nothing read'})")  # fmt: skip
    return Detection(tenant, SOURCE, observations, [], skipped=reader.skipped)


def _resource_graph(
    cfg: SentinelConfig, client: SentinelClient, machines: dict[str, _Machine], read: list[str], log: Callable
) -> None:
    """The Azure tags of the machines (by resource id, else by name) and their missing patches."""
    by_resource = {m.resource: m for m in machines.values() if m.resource}
    rows = client.resources(RG_MACHINES)
    read.append(f"Resource Graph machines {len(rows)}")
    for r in rows:
        m = by_resource.get(str(r.get("id") or "")) or next(
            (x for x in machines.values() if x.name.split(".")[0] == str(r.get("computer") or "").split(".")[0]), None
        )
        tags = r.get("tags") if isinstance(r.get("tags"), dict) else {}
        if m is None or not tags:
            continue
        m.tags += [f"azure:{k}:{v}" for k, v in sorted(tags.items()) if k and v not in (None, "")]
        owner = next((str(v) for k, v in tags.items() if cfg.owner_tag and k.lower() == cfg.owner_tag.lower()), "")
        if owner:
            m.attributes["owner"] = owner
        if not m.resource:
            m.resource = str(r.get("id") or "")
            by_resource[m.resource] = m
    try:
        patches = client.resources(RG_PATCHES)
    except SentinelError as exc:  # no Update Manager on these subscriptions
        log(f"sentinel: patches of Azure Update Manager not read: {exc}")
        return
    read.append(f"Update Manager {len(patches)}")
    for r in patches:
        m = by_resource.get(str(r.get("vm") or ""))
        if m is not None:
            m.attributes["missing_updates"] = _updates_note(r)


def tables(cfg: SentinelConfig, client: SentinelClient | None = None, days: int = 7) -> list[dict[str, Any]]:
    """The tables of the workspace that received data in the last days, with their volume (the
    `Usage` table): the first step with a new workspace, to see what the connector can read."""
    own = client is None
    client = client or SentinelClient(cfg)
    try:
        return client.query(
            f"Usage | where TimeGenerated > ago({days}d) | where IsBillable in (true, false)"
            " | summarize MB = round(sum(Quantity), 1), Last = max(TimeGenerated) by DataType | order by DataType asc"
        )
    finally:
        if own:
            client.close()


USED = {
    "Heartbeat": "machines (assets)",
    "DeviceInfo": "Defender devices (assets)",
    "DeviceNetworkInfo": "Defender devices' addresses",
    "ConfigurationData": "software inventory (components)",
    "CommonSecurityLog": "firewall logs (exposure)",
    "AZFWNatRule": "Azure Firewall DNAT (exposure)",
    "Update": "missing updates (former Update Management)",
    "DeviceTvmSoftwareVulnerabilities": "not readable here: the defender connector reads the vulnerabilities",
}
