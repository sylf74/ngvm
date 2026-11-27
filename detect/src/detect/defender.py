# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""Microsoft Defender Vulnerability Management as a scanner (`defender`, v0.30.0, LLD
vulnerability-detection §3.12).

Defender for Endpoint assesses the software of every onboarded device and lists the CVEs open on
each. NGVM reads, with the API of Defender (`<url>/api/…`, scope
`https://api.securitycenter.microsoft.com/.default`), read only:

  GET /api/machines                                 the devices: name, OS, addresses, last seen,
                                                    device value, tags, device group
  GET /api/machines/SoftwareVulnerabilitiesByMachine
                                                    one row per device x software x CVE: the
                                                    findings, with the version found, the security
                                                    update that fixes it, and the exploitability
  GET /api/machines/SoftwareInventoryByMachine      the software of each device (`inventory`): its
                                                    components, so that the watch sees them too

Each device is one host observation, a scan: the device counts as scanned by `defender`, and a CVE
it no longer lists is gone. What Defender knows of the exploit (`exploitabilityLevel`: public,
verified, in a kit) goes with the finding and can only raise the Exploitation of the CVE (`poc`);
the device value (Low, Normal, High), its tags and its group become tags (`defender:value:High`,
`defender:tag:<tag>`, `defender:group:<group>`) for the profile's `tag:` rules: the client's
settings stay in its profile. `exposureLevel` is Defender's risk of the device, not its exposure to
the internet: it is not read as such.

The application (Entra, `Machine.Read.All`, `Vulnerability.Read.All`, and `Software.Read.All` for
the inventory) is consented in the client's tenant: the API takes no Lighthouse delegation.
The client sends GET requests only (and the request of its token).
"""

from __future__ import annotations

import ipaddress
import re
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import httpx

from ngvm import tls
from ngvm.io import Detection, now
from ngvm.models import AssetObservation, Finding, FindingObservation, Match

from .azure import APP_KEYS, EntraApp, Tokens, retry_after
from .collect import MAX_COMPONENTS, component

SOURCE = "defender"
URL = "https://api.securitycenter.microsoft.com"
SCOPE = "https://api.securitycenter.microsoft.com/.default"
CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")
HOSTNAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,62}$")
FQDN = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9][A-Za-z0-9-]{0,62}\.)+[A-Za-z][A-Za-z0-9-]{0,62}$")
RETRIES = 4
# exploitabilityLevel of Defender -> what NGVM keeps (the Exploitation it may raise to is poc).
EXPLOITS = {"ExploitIsPublic": "public", "ExploitIsVerified": "verified", "ExploitIsInKit": "kit"}
TYPES = {"windows": "win", "macos": "pkg"}


class DefenderError(RuntimeError):
    pass


@dataclass
class DefenderConfig:
    """Settings of a `defender` connector (collector.yaml) or of `detect defender fetch`."""

    app: EntraApp
    url: str = URL
    inventory: bool = True
    include_inactive: bool = False
    page_size: int = 50000
    ca_file: str | None = None
    timeout_seconds: float = 300.0

    @classmethod
    def from_dict(cls, data: dict[str, Any], where: str = "defender") -> DefenderConfig:
        own = set(cls.__dataclass_fields__) - {"app"}
        unknown = set(data) - own - APP_KEYS - {"name", "type"}
        if unknown:
            raise ValueError(f"{where}: unknown keys {sorted(unknown)}")
        app = EntraApp.from_dict(data, where)
        url = str(data.get("url") or URL).rstrip("/")
        if not url.startswith("https://"):
            raise ValueError(f"{where}: `url` must be the https URL of the API (e.g. {URL})")
        size = int(data.get("page_size", 50000))
        if not 1 <= size <= 200000:
            raise ValueError(f"{where}: `page_size` from 1 to 200000")
        return cls(
            app=app,
            url=url,
            inventory=bool(data.get("inventory", True)),
            include_inactive=bool(data.get("include_inactive", False)),
            page_size=size,
            ca_file=data.get("ca_file"),
            timeout_seconds=float(data.get("timeout_seconds", 300)),
        )


class DefenderClient:
    """HTTP client of the Defender API, read only."""

    def __init__(
        self,
        cfg: DefenderConfig,
        transport: httpx.BaseTransport | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ):
        self.cfg = cfg
        self.http = httpx.Client(timeout=cfg.timeout_seconds, verify=tls.verify(cfg.ca_file), transport=transport)
        self.tokens = Tokens(cfg.app, self.http)
        self._sleep = sleep
        self._host = urlsplit(cfg.url).netloc

    def close(self) -> None:
        self.http.close()

    def get(self, url: str, params: dict[str, Any] | None = None, method: str = "GET") -> dict[str, Any]:
        if method != "GET":  # NGVM never changes anything in Defender
            raise DefenderError(f"refused: {method} {url}, Defender is read only")
        if urlsplit(url).netloc != self._host:  # a next link elsewhere would carry the token there
            raise DefenderError(f"refused: a link out of the API ({urlsplit(url).netloc})")
        for attempt in range(RETRIES + 1):
            headers = {"Authorization": f"Bearer {self.tokens.token(SCOPE)}", "Accept": "application/json"}
            try:
                r = self.http.get(url, params=params, headers=headers)
            except httpx.HTTPError as exc:
                raise DefenderError(f"Defender API not reached: {exc}") from exc
            if r.status_code in (429, 503) and attempt < RETRIES:
                self._sleep(retry_after(r, attempt))
                continue
            if r.status_code == 401 and attempt == 0:
                self.tokens.forget(SCOPE)
                continue
            break
        if r.status_code == 403:
            raise DefenderError(
                "Defender refused the application (403): it needs Machine.Read.All, Vulnerability.Read.All "
                "(and Software.Read.All for the inventory), consented in the client's tenant"
            )
        if r.status_code >= 400:
            raise DefenderError(f"Defender answered {r.status_code} to GET {urlsplit(url).path}")
        try:
            return r.json()
        except ValueError as exc:
            raise DefenderError("Defender answered something else than JSON (URL of the API?)") from exc

    def pages(self, path: str, params: dict[str, Any] | None = None) -> Iterator[dict[str, Any]]:
        """Every item of a list, following `@odata.nextLink`."""
        url, query = self.cfg.url + path, params
        while url:
            data = self.get(url, query)
            yield from (v for v in data.get("value") or [] if isinstance(v, dict))
            url, query = str(data.get("@odata.nextLink") or ""), None


# -- the devices and their CVEs as observations and findings ---------------------------------------------
def _identifiers(machine: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    name = str(machine.get("computerDnsName") or "").strip().lower()
    if FQDN.match(name):
        out["fqdn"], out["hostname"] = name, name.split(".")[0]
    elif HOSTNAME.match(name):
        out["hostname"] = name
    ips: set[str] = set()
    values = [a.get("ipAddress") for a in machine.get("ipAddresses") or [] if isinstance(a, dict)]
    for value in [machine.get("lastIpAddress"), *values]:
        try:
            address = ipaddress.ip_address(str(value or "").strip())
        except ValueError:
            continue
        if address.is_private and not (address.is_loopback or address.is_unspecified or address.is_link_local):
            ips.add(str(address))
    if ips:
        out["ips"] = sorted(ips)
    tags = [f"defender:value:{machine['deviceValue']}"] if machine.get("deviceValue") else []
    tags += [f"defender:tag:{t}" for t in machine.get("machineTags") or [] if t]
    if machine.get("rbacGroupName"):
        tags.append(f"defender:group:{machine['rbacGroupName']}")
    if tags:  # for the profile's tag: rules (mission prevalence from the device value, owner, zone)
        out["tags"] = sorted(set(tags))
    return out


def observation(machine: dict[str, Any], software: list[dict[str, Any]], observed_at: str) -> AssetObservation | None:
    ids = _identifiers(machine)
    name = ids.get("hostname") or str(machine.get("computerDnsName") or "").strip().lower()
    if not name:
        return None
    plat = str(machine.get("osPlatform") or "")
    kind = "win" if plat.lower().startswith("windows") else TYPES.get(plat.lower(), "application")
    comps: dict[tuple[str, str, str], dict[str, str]] = {}
    for s in software:
        n, v = str(s.get("softwareName") or "").strip(), str(s.get("softwareVersion") or "").strip()
        if n and v:
            c = component(n, v, "", kind, "", "", SOURCE, str(s.get("softwareVendor") or "").strip())
            comps[(c["name"], c["version"], c.get("vendor", ""))] = c
    os_name = " ".join(x for x in (plat, str(machine.get("osVersion") or ""), str(machine.get("osBuild") or "")) if x)
    return AssetObservation(
        ref=f"machine:{machine.get('id')}",
        kind="host",
        source=SOURCE,
        observed_at=str(machine.get("lastSeen") or observed_at),
        name=name,
        description="",
        identifiers=ids,
        attributes={},
        os=os_name or None,
        components=[comps[k] for k in sorted(comps)][:MAX_COMPONENTS],
    )


def finding(tenant: str, ref: str, rows: list[dict[str, Any]], seen: str) -> Finding:
    """The rows of one device x CVE (one per vulnerable software) as one finding."""
    observations = []
    for r in rows:
        fix = str(r.get("recommendedSecurityUpdateId") or "").strip()
        if not fix and len(str(r.get("recommendedSecurityUpdate") or "")) <= 60:
            fix = str(r.get("recommendedSecurityUpdate") or "").strip()
        exploit = EXPLOITS.get(str(r.get("exploitabilityLevel") or ""), "")
        package = " ".join(x for x in (str(r.get("softwareVendor") or ""), str(r.get("softwareName") or "")) if x)
        observations.append(
            FindingObservation(
                source=SOURCE,
                observed_at=str(r.get("lastSeenTimestamp") or seen),
                match=Match("scanner", str(r.get("softwareVendor") or ""), str(r.get("softwareName") or ""), 1.0,
                            "defender: CVE open on the device"),
                package=package,
                installed_version=str(r.get("softwareVersion") or ""),
                fixed_version=fix,
                source_status="fixed" if fix or r.get("securityUpdateAvailable") else "affected",
                source_severity=str(r.get("vulnerabilitySeverityLevel") or "").lower(),
                exploit=exploit,
            )
        )  # fmt: skip
    code = str(rows[0]["cveId"]).upper()
    versions = sorted({o.installed_version for o in observations if o.installed_version})
    return Finding(
        id=Finding.make_id(tenant, ref, code), client_id=tenant, asset_ref=ref, cve_id=code,
        status="affected", affected_versions=versions, observations=observations,
    )  # fmt: skip


def fetch(
    cfg: DefenderConfig,
    tenant: str,
    client: DefenderClient | None = None,
    log: Callable[[str], None] = print,
) -> Detection:
    """Every onboarded device with its software and open CVEs, as one detection of source defender."""
    own = client is None
    client = client or DefenderClient(cfg)
    observed_at = now()
    skipped: dict[str, int] = {}
    try:
        machines = {}
        for m in client.pages("/api/machines"):
            if not m.get("id") or str(m.get("onboardingStatus") or "Onboarded") != "Onboarded":
                skipped["device not onboarded"] = skipped.get("device not onboarded", 0) + 1
                continue
            if not cfg.include_inactive and str(m.get("healthStatus") or "") == "Inactive":
                skipped["device inactive"] = skipped.get("device inactive", 0) + 1
                continue
            machines[str(m["id"])] = m
        vulns: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for r in client.pages("/api/machines/SoftwareVulnerabilitiesByMachine", {"pageSize": cfg.page_size}):
            code, did = str(r.get("cveId") or "").upper(), str(r.get("deviceId") or "")
            if not CVE.match(code):  # a weakness without a CVE (a configuration, an end of support)
                skipped["row without a CVE"] = skipped.get("row without a CVE", 0) + 1
                continue
            if did in machines:
                vulns.setdefault((did, code), []).append(r)
        software: dict[str, list[dict[str, Any]]] = {}
        if cfg.inventory:
            for s in client.pages("/api/machines/SoftwareInventoryByMachine", {"pageSize": cfg.page_size}):
                software.setdefault(str(s.get("deviceId") or ""), []).append(s)
    finally:
        if own:
            client.close()
    observations: dict[str, AssetObservation] = {}
    for did, m in machines.items():
        obs = observation(m, software.get(did, []), observed_at)
        if obs is None:
            skipped["device without a name"] = skipped.get("device without a name", 0) + 1
            continue
        observations[did] = obs
    findings = [
        finding(tenant, observations[did].ref, rows, observations[did].observed_at)
        for (did, _code), rows in sorted(vulns.items())
        if did in observations
    ]
    exploits = sum(1 for f in findings if any(o.exploit for o in f.observations))
    log(f"defender: {len(observations)} devices, {len(findings)} open CVEs ({exploits} with a known exploit), "
        f"software on {sum(1 for o in observations.values() if o.components)}")  # fmt: skip
    return Detection(tenant, SOURCE, sorted(observations.values(), key=lambda o: o.ref), findings, skipped=skipped)
