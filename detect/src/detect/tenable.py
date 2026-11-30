# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""Tenable as a scanner (`tenable`, v0.31.0, LLD vulnerability-detection §3.13).

Two APIs, one source:

  api: vm   Tenable Vulnerability Management (cloud.tenable.com): the export APIs, documented and
            stable. POST /assets/export and /vulns/export start an export; GET …/status says which
            chunks are ready; GET …/chunks/<n> reads one. The assets with their names, addresses,
            tags, ACR and AES; the vulnerabilities open or reopened, with their plugin (CVEs, CVSS,
            VPR and its drivers, exploit flags), the version found and the fixed version.
  api: one  Tenable One (Exposure Management): the unified inventory export, which also carries the
            findings of the third-party sources Tenable One ingests (CrowdStrike…).
            POST /api/v1/t1/inventory/export/{assets|findings}, GET …/{id}/status,
            GET …/{id}/download/{chunk}. Tenable calls these endpoints beta: the property names are
            read from the settings (`one_fields`, defaults below), and `detect tenable properties`
            lists those of the tenant (GET /api/v1/t1/inventory/{assets|findings}/properties).

Each asset is one host observation, a scan (Tenable assessed it). Its tags become
`tenable:<category>:<value>` for the profile's `tag:` rules; its ACR goes to the attribute `acr`
with its origin — set by the client (a fact) or calculated by Tenable (an assumption, marked) — and
the profile's `acr:` thresholds turn it into the mission prevalence (pillar 3). AES and VPR are
shown, never decisive. What Tenable knows of an exploit raises the Exploitation only: exploited by
malware → active, an exploit framework or a high or functional exploit code maturity → verified, an
exploit available or a proof of concept → public (pillar 4 of the triage).

The client starts exports (the only POSTs, to those paths) and reads them; it changes nothing in
Tenable. The keys (access key, secret key) are read from files of the collector.
"""

from __future__ import annotations

import gzip
import ipaddress
import json
import re
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx

from ngvm import tls
from ngvm.io import Detection, now
from ngvm.models import AssetObservation, Finding, FindingObservation, Match

SOURCE = "tenable"
URL = "https://cloud.tenable.com"
CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")
HOSTNAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,62}$")
FQDN = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9][A-Za-z0-9-]{0,62}\.)+[A-Za-z][A-Za-z0-9-]{0,62}$")
SEVERITIES = ("low", "medium", "high", "critical")
EXPORT_PATHS = ("/assets/export", "/vulns/export", "/api/v1/t1/inventory/export/assets",
                "/api/v1/t1/inventory/export/findings")  # fmt: skip
RETRIES = 4
# The plugin's output: "Installed version : 115.0", "Remote package installed : openssl-1.0.2k-19.el7"
INSTALLED = re.compile(r"(?:(?:Installed|Current|Remote) version|Remote package installed)\s*:\s*(\S+)", re.I)
FIXED = re.compile(r"(?:Fixed version|Should be)\s*:\s*(\S+)", re.I)
# Tenable One: the property names NGVM reads, by default (to check with `detect tenable properties`).
ONE_FIELDS = {
    "asset_id": "asset_id",
    "asset_name": "asset_name",
    "fqdns": "fqdns",
    "ips": "ipv4_addresses",
    "os": "operating_systems",
    "tags": "tags",
    "acr": "acr",
    "acr_calculated": "acr_calculated",
    "aes": "aes",
    "sources": "sources",
    "last_seen": "last_observed_at",
    "finding_asset": "asset_id",
    "cves": "cves",
    "severity": "severity",
    "state": "state",
    "product": "product",
    "vpr": "vpr_score",
    "exploit_maturity": "exploit_maturity",
    "malware": "exploited_by_malware",
    "finding_source": "source",
    "finding_seen": "last_observed_at",
}


class TenableError(RuntimeError):
    pass


@dataclass
class TenableConfig:
    """Settings of a `tenable` connector (collector.yaml) or of `detect tenable fetch`."""

    access_key_file: str
    secret_key_file: str
    url: str = URL
    api: str = "vm"
    severities: list[str] = field(default_factory=lambda: list(SEVERITIES))
    since_days: int = 0  # 0: every open vulnerability; else those seen in these days
    include_accepted: bool = False
    one_fields: dict[str, str] = field(default_factory=lambda: dict(ONE_FIELDS))
    poll_seconds: float = 10.0
    max_wait_seconds: float = 3600.0
    ca_file: str | None = None
    timeout_seconds: float = 300.0

    @classmethod
    def from_dict(cls, data: dict[str, Any], where: str = "tenable") -> TenableConfig:
        unknown = set(data) - set(cls.__dataclass_fields__) - {"name", "type"}
        if unknown:
            raise ValueError(f"{where}: unknown keys {sorted(unknown)}")
        for key in ("access_key_file", "secret_key_file"):
            if not data.get(key):
                raise ValueError(f"{where}: `{key}` is required (a file of the collector)")
        url = str(data.get("url") or URL).rstrip("/")
        if not url.startswith("https://"):
            raise ValueError(f"{where}: `url` must be an https URL (e.g. {URL})")
        api = str(data.get("api") or "vm")
        if api not in ("vm", "one"):
            raise ValueError(f"{where}: `api` is vm (Vulnerability Management) or one (Tenable One)")
        severities = [str(s).lower() for s in data.get("severities") or SEVERITIES]
        if not severities or any(s not in SEVERITIES for s in severities):
            raise ValueError(f"{where}: `severities` among {', '.join(SEVERITIES)} (info is never read)")
        fields = dict(ONE_FIELDS)
        extra = data.get("one_fields") or {}
        if set(extra) - set(ONE_FIELDS):
            raise ValueError(f"{where}: `one_fields` keys among {', '.join(sorted(ONE_FIELDS))}")
        fields.update({str(k): str(v) for k, v in extra.items()})
        return cls(
            access_key_file=str(data["access_key_file"]),
            secret_key_file=str(data["secret_key_file"]),
            url=url,
            api=api,
            severities=severities,
            since_days=int(data.get("since_days", 0)),
            include_accepted=bool(data.get("include_accepted", False)),
            one_fields=fields,
            poll_seconds=float(data.get("poll_seconds", 10)),
            max_wait_seconds=float(data.get("max_wait_seconds", 3600)),
            ca_file=data.get("ca_file"),
            timeout_seconds=float(data.get("timeout_seconds", 300)),
        )

    def keys(self) -> str:
        values = []
        for path in (self.access_key_file, self.secret_key_file):
            try:
                value = Path(path).read_text(encoding="utf-8").strip()
            except OSError as exc:
                raise TenableError(f"key file {path}: {exc}") from exc
            if not value:
                raise TenableError(f"key file {path} is empty")
            values.append(value)
        return f"accessKey={values[0]};secretKey={values[1]};"


class TenableClient:
    """HTTP client of Tenable: GETs, and the POSTs that start an export, nothing else."""

    def __init__(
        self,
        cfg: TenableConfig,
        transport: httpx.BaseTransport | None = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.cfg = cfg
        self.http = httpx.Client(timeout=cfg.timeout_seconds, verify=tls.verify(cfg.ca_file), transport=transport)
        self._sleep, self._clock = sleep, clock
        self._keys = cfg.keys()

    def close(self) -> None:
        self.http.close()

    def request(self, method: str, path: str, body: dict[str, Any] | None = None, params: dict | None = None) -> Any:
        if method == "POST" and path not in EXPORT_PATHS:
            raise TenableError(f"refused: POST {path}, NGVM only starts exports in Tenable")
        if method not in ("GET", "POST"):
            raise TenableError(f"refused: {method} {path}, Tenable is read only")
        headers = {"X-ApiKeys": self._keys, "Accept": "application/json",
                   "User-Agent": "Integration/1.0 (NGVM; ngvm; Build/1)"}  # fmt: skip
        for attempt in range(RETRIES + 1):
            try:
                r = self.http.request(method, self.cfg.url + path, json=body, params=params, headers=headers)
            except httpx.HTTPError as exc:
                raise TenableError(f"Tenable not reached: {exc}") from exc
            if r.status_code in (429, 503) and attempt < RETRIES:
                wait = r.headers.get("Retry-After", "")
                self._sleep(min(float(wait), 60.0) if wait.isdigit() else 5.0 * (attempt + 1))
                continue
            break
        if r.status_code in (401, 403):
            raise TenableError(
                f"Tenable refused the keys ({r.status_code}): an API key of a user with the role "
                "Basic or more, its access to the assets (access groups / permissions), and the licence of the API"
            )
        if r.status_code >= 400:
            raise TenableError(f"Tenable answered {r.status_code} to {method} {urlsplit(path).path}")
        if r.headers.get("Content-Encoding") != "gzip" and r.content[:2] == b"\x1f\x8b":
            content = gzip.decompress(r.content)
        else:
            content = r.content
        try:
            return json.loads(content or b"null")
        except ValueError as exc:
            raise TenableError(f"Tenable answered something else than JSON to {path}") from exc

    def _wait(self, status_path: str) -> list[Any]:
        """Wait for an export; its chunks."""
        started = self._clock()
        while True:
            data = self.request("GET", status_path) or {}
            status = str(data.get("status") or "").upper()
            if status == "FINISHED":
                return list(data.get("chunks_available") or [])
            if status in ("ERROR", "CANCELLED", "CANCELED"):
                raise TenableError(f"Tenable: the export ended {status} ({status_path})")
            if self._clock() - started > self.cfg.max_wait_seconds:
                raise TenableError(f"Tenable: the export is not ready after {self.cfg.max_wait_seconds:.0f} s")
            self._sleep(self.cfg.poll_seconds)

    def vm_export(self, kind: str, body: dict[str, Any]) -> Iterator[dict[str, Any]]:
        """Every item of a Vulnerability Management export (kind: assets or vulns)."""
        uuid = str((self.request("POST", f"/{kind}/export", body) or {}).get("export_uuid") or "")
        if not uuid:
            raise TenableError(f"Tenable: no export_uuid for the {kind} export")
        for chunk in self._wait(f"/{kind}/export/{uuid}/status"):
            yield from (
                x for x in self.request("GET", f"/{kind}/export/{uuid}/chunks/{chunk}") or [] if isinstance(x, dict)
            )

    def one_export(self, kind: str, properties: list[str]) -> Iterator[dict[str, Any]]:
        """Every row of a Tenable One inventory export (kind: assets or findings)."""
        body = {"properties": properties, "use_readable_name": False, "file_format": "JSON"}
        data = self.request("POST", f"/api/v1/t1/inventory/export/{kind}", body) or {}
        export_id = str(data.get("export_id") or "")
        if not export_id:
            raise TenableError(f"Tenable One: no export_id for the {kind} export")
        base = f"/api/v1/t1/inventory/export/{export_id}"
        for chunk in self._wait(f"{base}/status"):
            rows = self.request("GET", f"{base}/download/{chunk}")
            rows = rows.get("data") or rows.get("items") or [] if isinstance(rows, dict) else rows or []
            yield from (x for x in rows if isinstance(x, dict))

    def one_properties(self, kind: str) -> list[dict[str, Any]]:
        data = self.request("GET", f"/api/v1/t1/inventory/{kind}/properties") or {}
        rows = data.get("data") or data.get("properties") or [] if isinstance(data, dict) else data
        return [r if isinstance(r, dict) else {"key": str(r)} for r in rows or []]


# -- assets ----------------------------------------------------------------------------------------
def _first(values: Any) -> str:
    if isinstance(values, list):
        return str(values[0]) if values else ""
    return str(values or "")


def _addresses(*values: Any) -> list[str]:
    out: set[str] = set()
    for value in values:
        for v in value if isinstance(value, list) else [value]:
            try:
                a = ipaddress.ip_address(str(v or "").strip())
            except ValueError:
                continue
            if not (a.is_loopback or a.is_unspecified or a.is_link_local):
                out.add(str(a))
    return sorted(out)


def _identifiers(names: list[str], ips: list[str], macs: list[str] | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for name in names:
        lowered = str(name or "").strip().lower()
        if "fqdn" not in out and FQDN.match(lowered):
            out["fqdn"] = lowered
            out.setdefault("hostname", lowered.split(".")[0])
        elif "hostname" not in out and HOSTNAME.match(lowered):
            out["hostname"] = lowered
    if ips:
        out["ips"] = ips
    if macs:
        out["macs"] = sorted({m.lower() for m in macs if m})
    return out


def _tags(tags: Any) -> list[str]:
    out = []
    for t in tags or []:
        if isinstance(t, dict):
            key, value = t.get("key") or t.get("category") or "", t.get("value") or ""
            if key and value:
                out.append(f"tenable:{key}:{value}")
        elif t:
            out.append(f"tenable:{t}")
    return sorted(set(out))


def acr_attribute(score: Any, calculated: Any = None) -> str:
    """The ACR as NGVM keeps it: `<n> (set by the client)`, `<n> (calculated by Tenable)`, or ""."""
    try:
        value = float(score)
    except (TypeError, ValueError):
        return ""
    if not 1 <= value <= 10:
        return ""
    n = f"{value:g}"
    try:
        set_by_client = calculated is not None and float(calculated) != value
    except (TypeError, ValueError):
        set_by_client = False
    return f"{n} (set by the client)" if set_by_client else f"{n} (calculated by Tenable)"


def vm_asset(a: dict[str, Any], observed_at: str) -> AssetObservation | None:
    ips = _addresses(a.get("ipv4s"), a.get("ipv6s"))
    ids = _identifiers([*(a.get("fqdns") or []), *(a.get("hostnames") or []), *(a.get("netbios_names") or [])],
                       ips, a.get("mac_addresses"))  # fmt: skip
    if not ids.get("hostname") and not ips:
        return None
    tags = _tags(a.get("tags"))
    if tags:
        ids["tags"] = tags
    attributes = {}
    acr = acr_attribute(a.get("acr_score"))
    if acr:
        attributes["acr"] = acr
    if a.get("exposure_score") not in (None, ""):
        attributes["aes"] = str(a["exposure_score"])
    sources = sorted({str(s.get("name")) for s in a.get("sources") or [] if isinstance(s, dict) and s.get("name")})
    if sources:
        attributes["tenable_sources"] = ", ".join(sources)
    return AssetObservation(
        ref=f"asset:{a.get('id')}",
        kind="host",
        source=SOURCE,
        observed_at=str(a.get("last_seen") or observed_at),
        name=ids.get("hostname") or ips[0],
        description="",
        identifiers=ids,
        attributes=attributes,
        os=_first(a.get("operating_systems")) or None,
    )


# -- vulnerabilities -----------------------------------------------------------------------------------
def exploit_of(plugin: dict[str, Any]) -> str:
    """What Tenable knows of an exploit of the plugin's CVEs, the strongest."""
    drivers = (plugin.get("vpr") or {}).get("drivers") or {}
    maturity = str(drivers.get("exploit_code_maturity") or "").upper()
    if plugin.get("exploited_by_malware"):
        return "malware"
    if any(plugin.get(k) for k in ("exploit_framework_metasploit", "exploit_framework_canvas",
                                   "exploit_framework_core", "exploit_framework_d2_elliot",
                                   "exploit_framework_exploithub")) or maturity in ("HIGH", "FUNCTIONAL"):  # fmt: skip
        return "verified"
    if plugin.get("exploit_available") or maturity == "POC":
        return "public"
    return ""


def vm_findings(tenant: str, rows: list[dict[str, Any]], refs: dict[str, str]) -> tuple[list[Finding], dict[str, int]]:
    """The vulnerabilities as findings, one per asset x CVE, an observation per plugin."""
    out: dict[tuple[str, str], Finding] = {}
    skipped: dict[str, int] = {}
    for v in rows:
        plugin, asset = v.get("plugin") or {}, v.get("asset") or {}
        ref = refs.get(str(asset.get("uuid") or ""))
        if ref is None:
            skipped["vulnerability of an unknown asset"] = skipped.get("vulnerability of an unknown asset", 0) + 1
            continue
        cves = sorted({str(c).upper() for c in plugin.get("cve") or [] if CVE.match(str(c).upper())})
        if not cves:
            skipped["plugin without a CVE"] = skipped.get("plugin without a CVE", 0) + 1
            continue
        output = str(v.get("output") or "")
        found, fixed = INSTALLED.search(output), FIXED.search(output)
        vpr = (plugin.get("vpr") or {}).get("score")
        vector = plugin.get("cvss3_vector") or {}
        vector = vector.get("raw") if isinstance(vector, dict) else str(vector or "")
        for code in cves:
            fo = FindingObservation(
                source=SOURCE,
                observed_at=str(v.get("last_found") or now()),
                match=Match("scanner", "", str(plugin.get("name") or ""), 1.0, f"tenable: plugin {plugin.get('id')}"),
                package=str(plugin.get("name") or "")[:120],
                installed_version=found.group(1) if found else "",
                fixed_version=fixed.group(1) if fixed else "",
                source_status="fixed" if plugin.get("has_patch") or fixed else "affected",
                source_severity=str(v.get("severity") or "").lower(),
                cvss_vector=str(vector or ""),
                cvss_source="tenable" if vector else "",
                exploit=exploit_of(plugin),
                source_score=f"VPR {float(vpr):g}" if isinstance(vpr, int | float) else "",
            )
            f = out.get((ref, code))
            if f is None:
                f = out[(ref, code)] = Finding(
                    id=Finding.make_id(tenant, ref, code), client_id=tenant, asset_ref=ref, cve_id=code,
                    status="affected", affected_versions=[], observations=[],
                )  # fmt: skip
            f.observations.append(fo)
            if fo.installed_version and fo.installed_version not in f.affected_versions:
                f.affected_versions.append(fo.installed_version)
    return [out[k] for k in sorted(out)], skipped


# -- Tenable One ---------------------------------------------------------------------------------------
def _get(row: dict[str, Any], key: str) -> Any:
    value: Any = row
    for part in key.split("."):
        value = value.get(part) if isinstance(value, dict) else None
    return value


def one_asset(row: dict[str, Any], fields: dict[str, str], observed_at: str) -> AssetObservation | None:
    g = lambda k: _get(row, fields[k])  # noqa: E731
    ips = _addresses(g("ips"))
    names = [str(n) for n in [*(g("fqdns") or []), g("asset_name")] if n]
    ids = _identifiers(names, ips)
    if not ids.get("hostname") and not ips:
        return None
    tags = _tags(g("tags"))
    if tags:
        ids["tags"] = tags
    attributes = {}
    acr = acr_attribute(g("acr"), g("acr_calculated"))
    if acr:
        attributes["acr"] = acr
    if g("aes") not in (None, ""):
        attributes["aes"] = str(g("aes"))
    sources = g("sources")
    if sources:
        attributes["tenable_sources"] = (
            ", ".join(sorted(str(s) for s in sources)) if isinstance(sources, list) else str(sources)
        )
    return AssetObservation(
        ref=f"asset:{g('asset_id')}",
        kind="host",
        source=SOURCE,
        observed_at=str(g("last_seen") or observed_at),
        name=ids.get("hostname") or ips[0],
        description="",
        identifiers=ids,
        attributes=attributes,
        os=_first(g("os")) or None,
    )


ONE_EXPLOITS = {"HIGH": "verified", "FUNCTIONAL": "verified", "POC": "public"}


def one_findings(tenant: str, rows: list[dict[str, Any]], refs: dict[str, str], fields: dict[str, str],
                 severities: list[str]) -> tuple[list[Finding], dict[str, int]]:  # fmt: skip
    out: dict[tuple[str, str], Finding] = {}
    skipped: dict[str, int] = {}
    for row in rows:
        g = lambda k, r=row: _get(r, fields[k])  # noqa: E731
        ref = refs.get(str(g("finding_asset") or ""))
        state = str(g("state") or "open").lower()
        severity = str(g("severity") or "").lower()
        if ref is None or state in ("fixed", "closed", "resolved") or (severity and severity not in severities):
            skipped["finding left out (asset, state, severity)"] = (
                skipped.get("finding left out (asset, state, severity)", 0) + 1
            )
            continue
        cves = g("cves") or []
        cves = sorted(
            {str(c).upper() for c in (cves if isinstance(cves, list) else [cves]) if CVE.match(str(c).upper())}
        )
        exploit = "malware" if g("malware") else ONE_EXPLOITS.get(str(g("exploit_maturity") or "").upper(), "")
        vpr = g("vpr")
        for code in cves:
            fo = FindingObservation(
                source=SOURCE,
                observed_at=str(g("finding_seen") or now()),
                match=Match(
                    "scanner", "", str(g("product") or ""), 1.0, f"tenable one: {g('finding_source') or 'finding'}"
                ),  # fmt: skip
                package=str(g("product") or "")[:120],
                source_status="affected",
                source_severity=severity,
                exploit=exploit,
                source_score=f"VPR {float(vpr):g}" if isinstance(vpr, int | float) else "",
            )
            f = out.setdefault((ref, code), Finding(
                id=Finding.make_id(tenant, ref, code), client_id=tenant, asset_ref=ref, cve_id=code,
                status="affected", affected_versions=[], observations=[]))  # fmt: skip
            f.observations.append(fo)
    return [out[k] for k in sorted(out)], skipped


def fetch(
    cfg: TenableConfig, tenant: str, client: TenableClient | None = None, log: Callable[[str], None] = print
) -> Detection:
    """Every asset Tenable knows with its open vulnerabilities, as one detection of source tenable."""
    own = client is None
    client = client or TenableClient(cfg)
    observed_at = now()
    skipped: dict[str, int] = {}
    try:
        if cfg.api == "vm":
            filters: dict[str, Any] = {"has_plugin_results": True}
            assets = [
                o
                for o in (
                    vm_asset(a, observed_at)
                    for a in client.vm_export("assets", {"chunk_size": 1000, "filters": filters})
                )
                if o
            ]
            vfilters: dict[str, Any] = {"state": ["OPEN", "REOPENED"], "severity": list(cfg.severities)}
            if cfg.since_days:
                vfilters["since"] = int(time.time()) - cfg.since_days * 86400
            rows = []
            for v in client.vm_export("vulns", {"num_assets": 500, "filters": vfilters}):
                if not cfg.include_accepted and str(v.get("severity_modification_type") or "").upper() == "ACCEPTED":
                    skipped["risk accepted in Tenable"] = skipped.get("risk accepted in Tenable", 0) + 1
                    continue
                rows.append(v)
            refs = {o.ref.split(":", 1)[1]: o.ref for o in assets}
            findings, more = vm_findings(tenant, rows, refs)
        else:
            f = cfg.one_fields
            akeys = sorted({f[k] for k in ("asset_id", "asset_name", "fqdns", "ips", "os", "tags", "acr",
                                            "acr_calculated", "aes", "sources", "last_seen")})  # fmt: skip
            names = ("finding_asset", "cves", "severity", "state", "product", "vpr", "exploit_maturity", "malware",
                     "finding_source", "finding_seen")  # fmt: skip
            fkeys = sorted({f[k] for k in names})
            assets = [o for o in (one_asset(r, f, observed_at) for r in client.one_export("assets", akeys)) if o]
            refs = {o.ref.split(":", 1)[1]: o.ref for o in assets}
            findings, more = one_findings(tenant, list(client.one_export("findings", fkeys)), refs, f, cfg.severities)
        skipped.update(more)
    finally:
        if own:
            client.close()
    exploits = sum(1 for x in findings if any(o.exploit for o in x.observations))
    log(f"tenable ({cfg.api}): {len(assets)} assets, {len(findings)} open CVEs ({exploits} with a known exploit)")
    return Detection(tenant, SOURCE, sorted(assets, key=lambda o: o.ref), findings, skipped=skipped)
