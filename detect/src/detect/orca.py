# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""Orca Security as a scanner of cloud machines (`orca`, v0.38.1).

Orca scans the cloud workloads without an agent and lists the CVEs of each. NGVM reads, with a token
of a read-only role (Viewer), the Serving Layer of Orca's API:

  POST <url>/api/serving-layer/query   {"query": {"type": "object_set", "models": [...]}, "start_at_index",
                                        "limit", "get_results_and_count"}

- the machines: the models of `models` (by default the virtual machines of the clouds:
  AzureComputeVm, AwsEc2Instance, GcpVmInstance, OciComputeVmInstance), with their name, addresses,
  OS and tags; `hosts` keeps only those whose name matches (`*` and `?` as wildcards);
- their vulnerabilities: the model `VulnerabilityV2`, one record per machine x CVE, with its CVSS
  severity, whether a patch exists and whether an exploit is known (which can only raise the
  Exploitation of the CVE to `poc`).

Each machine is one host observation, a scan: it counts as scanned by `orca`, and a CVE it no longer
lists is gone. The token goes in the header `Authorization: Token <token>`, to the API only. The
Serving Layer answers one request per second per user: the client waits between pages.

The documentation of Orca's API is behind its sign-in; the names of the fields here come from the
public pages of integrators. The probe (`detect probe orca`) reports which fields a real instance
answers, without any value, and `query_file` takes a query of Orca's Discovery (its JSON, paging
added by NGVM) when the default one does not fit.
"""

from __future__ import annotations

import ipaddress
import json
import re
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx

from ngvm import tls
from ngvm.io import Detection, now
from ngvm.models import AssetObservation, Finding, FindingObservation, Match

from . import hostfilter

SOURCE = "orca"
URL = "https://api.orcasecurity.io"
QUERY = "/api/serving-layer/query"
MODELS = ["AzureComputeVm", "AwsEc2Instance", "GcpVmInstance", "OciComputeVmInstance"]
VULNERABILITIES = "VulnerabilityV2"
CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")
HOSTNAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,62}$")
FQDN = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9][A-Za-z0-9-]{0,62}\.)+[A-Za-z][A-Za-z0-9-]{0,62}$")
RETRIES = 4
# Where a vulnerability names its machine, tried in order (the Serving Layer links objects by
# asset_unique_id; the field that holds it depends on the model).
ASSET_LINKS = ("asset_unique_id", "data.Asset", "data.VulnerableAsset", "data.AffectedAsset", "data.Resource",
               "data.VulnerableResource", "data.Machine", "data.Vm")  # fmt: skip


class OrcaError(RuntimeError):
    pass


@dataclass
class OrcaConfig:
    """Settings of an `orca` connector (collector.yaml) or of `detect orca fetch`."""

    token_file: str
    url: str = URL
    models: list[str] = field(default_factory=lambda: list(MODELS))
    hosts: list[str] = field(default_factory=list)
    query_file: str | None = None  # a query of Orca's Discovery for the vulnerabilities (JSON)
    page_size: int = 1000
    pause_seconds: float = 1.0  # one request per second per user
    ca_file: str | None = None
    timeout_seconds: float = 120.0

    @classmethod
    def from_dict(cls, data: dict[str, Any], where: str = "orca") -> OrcaConfig:
        unknown = set(data) - set(cls.__dataclass_fields__) - {"name", "type"}
        if unknown:
            raise ValueError(f"{where}: unknown keys {sorted(unknown)}")
        if not data.get("token_file"):
            raise ValueError(f"{where}: `token_file` is required")
        url = str(data.get("url") or URL).rstrip("/").removesuffix("/api")
        if not url.startswith("https://"):
            raise ValueError(
                f"{where}: `url` is the https URL of Orca's API (e.g. {URL}, https://app.eu.orcasecurity.io)"
            )
        models = data.get("models") or list(MODELS)
        if not isinstance(models, list) or not all(
            isinstance(m, str) and re.match(r"^[A-Za-z0-9]+$", m) for m in models
        ):
            raise ValueError(f"{where}: `models` is a list of model names of Orca (e.g. AzureComputeVm)")
        size = int(data.get("page_size", 1000))
        if not 1 <= size <= 10000:
            raise ValueError(f"{where}: `page_size` from 1 to 10000")
        return cls(
            token_file=str(data["token_file"]),
            url=url,
            models=[str(m) for m in models],
            hosts=hostfilter.parse(data, where),
            query_file=data.get("query_file"),
            page_size=size,
            pause_seconds=float(data.get("pause_seconds", 1.0)),
            ca_file=data.get("ca_file"),
            timeout_seconds=float(data.get("timeout_seconds", 120)),
        )

    def token(self) -> str:
        try:
            value = Path(self.token_file).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise OrcaError(f"token_file {self.token_file}: {exc}") from exc
        if not value:
            raise OrcaError(f"token_file {self.token_file} is empty")
        return value

    def vulnerability_query(self) -> dict[str, Any]:
        """The query of the vulnerabilities: Discovery's when given (its paging replaced), else the model."""
        if not self.query_file:
            return {"type": "object_set", "models": [VULNERABILITIES]}
        try:
            body = json.loads(Path(self.query_file).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise OrcaError(f"query_file {self.query_file}: {exc}") from exc
        query = body.get("query") if isinstance(body, dict) else None
        if not isinstance(query, dict):
            raise OrcaError(f"query_file {self.query_file}: a JSON body with a `query` object (Discovery's)")
        return query


class OrcaClient:
    """HTTP client of the Serving Layer, read only: queries, nothing else."""

    def __init__(
        self,
        cfg: OrcaConfig,
        transport: httpx.BaseTransport | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ):
        self.cfg = cfg
        self.http = httpx.Client(timeout=cfg.timeout_seconds, verify=tls.verify(cfg.ca_file), transport=transport)
        self._sleep = sleep
        self._token = ""
        self._last = 0.0

    def close(self) -> None:
        self.http.close()

    def query(self, query: dict[str, Any], start: int, limit: int) -> dict[str, Any]:
        """One page of a query. The only request the client sends: a query reads, it changes nothing."""
        if not self._token:
            self._token = self.cfg.token()
        body = {"query": query, "start_at_index": start, "limit": limit, "get_results_and_count": True}
        headers = {"Authorization": f"Token {self._token}", "Content-Type": "application/json"}
        for attempt in range(RETRIES + 1):
            wait = self.cfg.pause_seconds - (time.monotonic() - self._last)
            if wait > 0 and self._last:
                self._sleep(wait)
            self._last = time.monotonic()
            try:
                r = self.http.post(self.cfg.url + QUERY, json=body, headers=headers)
            except httpx.HTTPError as exc:
                raise OrcaError(f"Orca's API not reached: {exc}") from exc
            if r.status_code in (429, 502, 503) and attempt < RETRIES:
                self._sleep(min(2.0**attempt * max(self.cfg.pause_seconds, 1.0), 30.0))
                continue
            break
        if r.status_code in (401, 403):
            raise OrcaError(
                f"Orca refused the token ({r.status_code}): a token of a Viewer role, over the scope of the machines "
                "(Settings > Users & Permissions > API), and the API URL of its region"
            )
        if r.status_code >= 400:
            said = _said(r)
            raise OrcaError(f"Orca answered {r.status_code} to the query{': ' + said if said else ''}")
        try:
            data = r.json()
        except ValueError as exc:
            raise OrcaError("Orca answered something else than JSON (URL of the API, with its region?)") from exc
        if not isinstance(data, dict) or data.get("status") not in (None, "success"):
            raise OrcaError(f"Orca's query failed: {str(data.get('error') or data.get('status'))[:300]}")
        return data

    def records(self, query: dict[str, Any]) -> Iterator[dict[str, Any]]:
        """Every record of a query, page after page (start_at_index, limit), until total_items."""
        start = 0
        while True:
            data = self.query(query, start, self.cfg.page_size)
            page = [d for d in data.get("data") or [] if isinstance(d, dict)]
            yield from page
            start += len(page)
            total = data.get("total_items")
            if not page or len(page) < self.cfg.page_size or (isinstance(total, int) and start >= total):
                return


def _said(r: httpx.Response) -> str:
    try:
        data = r.json()
    except ValueError:
        return ""
    if isinstance(data, dict):
        return str(data.get("error") or data.get("message") or data.get("detail") or "")[:300]
    return ""


# -- the records of the Serving Layer ------------------------------------------------------------------
def value(record: dict[str, Any], *paths: str) -> Any:
    """The first value found at one of the dotted paths, unwrapped from the Serving Layer's {"value": ...}."""
    for path in paths:
        node: Any = record
        for part in path.split("."):
            if isinstance(node, dict) and "value" in node and part not in node and len(node) <= 2:
                node = node["value"]
            node = node.get(part) if isinstance(node, dict) else None
            if node is None:
                break
        if isinstance(node, dict) and "value" in node:
            node = node["value"]
        if node not in (None, "", []):
            return node
    return None


def _names(record: dict[str, Any]) -> list[str]:
    out = []
    for v in (value(record, "data.Hostname"), value(record, "data.PrivateDnsName"), value(record, "data.Name"),
              record.get("name")):  # fmt: skip
        name = str(v or "").strip().lower()
        if name and name not in out:
            out.append(name)
    return out


def _ips(record: dict[str, Any], key: str) -> list[str]:
    raw = value(record, f"data.{key}") or []
    raw = raw if isinstance(raw, list) else [raw]
    out = set()
    for v in raw:
        v = v.get("value") if isinstance(v, dict) else v
        try:
            out.add(str(ipaddress.ip_address(str(v or "").strip())))
        except ValueError:
            continue
    return sorted(out)


def observation(record: dict[str, Any], observed_at: str) -> AssetObservation | None:
    """A machine of Orca as a host observation."""
    names = _names(record)
    if not names:
        return None
    ids: dict[str, Any] = {}
    full = next((n for n in names if FQDN.match(n)), "")
    short = next((n for n in names if HOSTNAME.match(n)), "") or (full.split(".")[0] if full else "")
    if full:
        ids["fqdn"] = full
    if short:
        ids["hostname"] = short
    private = [ip for ip in _ips(record, "PrivateIps") if ipaddress.ip_address(ip).is_private]
    if private:
        ids["ips"] = private
    tags = value(record, "data.Tags")
    if isinstance(tags, dict):
        ids["tags"] = sorted(f"orca:tag:{k}={v}" for k, v in tags.items() if k)[:50]
    attributes: dict[str, Any] = {}
    public = _ips(record, "PublicIps")
    if public:  # a public address is a fact, not a proof of exposure: the exposure sources decide (§5)
        attributes["public_ips"] = public
    os_name = " ".join(
        str(x) for x in (value(record, "data.DistributionName"), value(record, "data.DistributionVersion")) if x
    )
    return AssetObservation(
        ref=f"orca:{record.get('asset_unique_id') or record.get('id')}",
        kind="host",
        source=SOURCE,
        observed_at=str(record.get("last_seen") or observed_at),
        name=short or names[0],
        description=str(record.get("type") or ""),
        identifiers=ids,
        attributes=attributes,
        os=os_name or None,
        components=[],
    )


def asset_of(record: dict[str, Any]) -> str:
    """The asset_unique_id of the machine a vulnerability is on, '' when the record does not say it."""
    for path in ASSET_LINKS:
        node = value(record, path) if "." in path else record.get(path)
        if isinstance(node, dict):
            node = node.get("asset_unique_id") or node.get("id")
        if isinstance(node, list) and node:
            node = node[0].get("asset_unique_id") if isinstance(node[0], dict) else node[0]
        if node:
            return str(node)
    return ""


def cve_of(record: dict[str, Any]) -> str:
    for v in (value(record, "data.CVE.data.Id"), value(record, "data.CveId"), value(record, "data.Cve"),
              value(record, "data.Name"), record.get("name")):  # fmt: skip
        code = str(v or "").strip().upper()
        if CVE.match(code):
            return code
    return ""


def finding(tenant: str, ref: str, code: str, rows: list[dict[str, Any]], seen: str) -> Finding:
    observations = []
    for r in rows:
        package = str(value(r, "data.PackageName", "data.Package", "data.Component") or "")
        observations.append(
            FindingObservation(
                source=SOURCE,
                observed_at=str(value(r, "data.LastSeen") or r.get("last_seen") or seen),
                match=Match("scanner", "", package, 1.0, "orca: CVE open on the machine"),
                package=package,
                installed_version=str(value(r, "data.PackageVersion", "data.InstalledVersion") or ""),
                fixed_version=str(value(r, "data.FixedVersion", "data.FixAvailable") or ""),
                source_status="fixed" if value(r, "data.PatchAvailable") is True else "affected",
                source_severity=str(value(r, "data.CvssSeverity", "data.Severity") or "").lower(),
                exploit="public" if value(r, "data.CVE.data.HasExploit", "data.HasExploit") is True else "",
            )
        )
    versions = sorted({o.installed_version for o in observations if o.installed_version})
    return Finding(
        id=Finding.make_id(tenant, ref, code), client_id=tenant, asset_ref=ref, cve_id=code,
        status="affected", affected_versions=versions, observations=observations,
    )  # fmt: skip


def fetch(cfg: OrcaConfig, tenant: str, client: OrcaClient | None = None,
          log: Callable[[str], None] = print) -> Detection:  # fmt: skip
    """The machines of `models` (and of `hosts`) with their open CVEs, as one detection of source orca."""
    own = client is None
    client = client or OrcaClient(cfg)
    observed_at = now()
    skipped: dict[str, int] = {}
    try:
        machines: dict[str, dict[str, Any]] = {}
        seen: list[str] = []
        for m in client.records({"type": "object_set", "models": cfg.models}):
            uid = str(m.get("asset_unique_id") or m.get("id") or "")
            if not uid:
                skipped["machine without an id"] = skipped.get("machine without an id", 0) + 1
                continue
            names = _names(m)
            seen += names[:1]
            if not hostfilter.matches([*names, *(n.split(".")[0] for n in names)], cfg.hosts):
                skipped["machine outside `hosts`"] = skipped.get("machine outside `hosts`", 0) + 1
                continue
            machines[uid] = m
        if cfg.hosts and seen and not machines:
            raise OrcaError(hostfilter.nothing_matched(cfg.hosts, seen))
        vulns: dict[tuple[str, str], list[dict[str, Any]]] = {}
        if machines:
            for r in client.records(cfg.vulnerability_query()):
                code, uid = cve_of(r), asset_of(r)
                if not code:
                    skipped["vulnerability without a CVE"] = skipped.get("vulnerability without a CVE", 0) + 1
                elif not uid:
                    skipped["vulnerability without its machine"] = (
                        skipped.get("vulnerability without its machine", 0) + 1
                    )
                elif uid in machines:
                    vulns.setdefault((uid, code), []).append(r)
    finally:
        if own:
            client.close()
    observations: dict[str, AssetObservation] = {}
    for uid, m in machines.items():
        obs = observation(m, observed_at)
        if obs is None:
            skipped["machine without a name"] = skipped.get("machine without a name", 0) + 1
            continue
        observations[uid] = obs
    findings = [
        finding(tenant, observations[uid].ref, code, rows, observations[uid].observed_at)
        for (uid, code), rows in sorted(vulns.items())
        if uid in observations
    ]
    if observations and not findings and skipped.get("vulnerability without its machine"):
        raise OrcaError(  # the link field unknown: an empty scan would close every CVE of these machines
            f"{skipped['vulnerability without its machine']} vulnerabilities name no machine NGVM knows how to read: "
            "run `detect probe orca` and send its report, or give `query_file`"
        )
    exploits = sum(1 for f in findings if any(o.exploit for o in f.observations))
    outside = (
        f", {skipped['machine outside `hosts`']} outside `hosts`" if skipped.get("machine outside `hosts`") else ""
    )
    log(f"orca: {len(observations)} machines, {len(findings)} open CVEs ({exploits} with a known exploit){outside}")
    return Detection(tenant, SOURCE, sorted(observations.values(), key=lambda o: o.ref), findings, skipped=skipped)
