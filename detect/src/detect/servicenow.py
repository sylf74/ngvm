# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""ServiceNow's CMDB as a detection source (`cmdb`, v0.31.0, LLD vulnerability-detection §3.5).

Beside iTop (`detect.cmdb`): the configuration items of the classes the tenant names are read over
the Table API (`GET /api/now/table/<class>`, `sysparm_limit` pages), read only, and each one with a
network identity becomes an asset observation of source `cmdb`: its name or FQDN, its addresses
(`ip_address`, and the IP addresses of its network adapters when `adapters` is set), its MAC
address and serial number, and in `identifiers.cmdb` its class, sys_id, status, business
criticality, company and model. The business criticality gives the mission prevalence, the owner
the assignment group (else `managed_by`, else `assigned_to`): as iTop's, they rank after a
declaration of the profile and before its rules.

Account: a user with the role `cmdb_read` (or ITIL's), basic authentication with its password in a
file; or OAuth 2.0 client credentials (an application registry of ServiceNow, `client_id` in the
settings, its secret in the file). The CA of an instance on the premises in `ca_file`, never the TLS
verification off.
"""

from __future__ import annotations

import ipaddress
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx

from ngvm import tls
from ngvm.io import Detection, now
from ngvm.models import AssetObservation

SOURCE = "cmdb"
DEFAULT_CLASSES = ("cmdb_ci_server", "cmdb_ci_computer", "cmdb_ci_netgear", "cmdb_ci_vm_instance")
FIELDS = (
    "sys_id,name,fqdn,dns_domain,ip_address,mac_address,serial_number,sys_class_name,install_status,"
    "operational_status,busines_criticality,assignment_group,support_group,managed_by,assigned_to,company,"
    "model_id,os,os_version,short_description,environment,used_for"
)
# busines_criticality (sic, ServiceNow's name) -> SSVC Mission Prevalence, overridable (`criticality`).
CRITICALITY = {
    "1 - most critical": "essential",
    "2 - somewhat critical": "essential",
    "3 - less critical": "support",
    "4 - not critical": "minimal",
}
RETIRED = {"7", "8", "100", "Retired", "Stolen", "Absent"}  # install_status left out by default
HOSTNAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,62}$")
FQDN = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9][A-Za-z0-9-]{0,62}\.)+[A-Za-z][A-Za-z0-9-]{0,62}$")
CLASS = re.compile(r"^[a-z][a-z0-9_]{2,79}$")
PAGE = 1000
RETRIES = 3


class ServiceNowError(RuntimeError):
    pass


@dataclass
class ServiceNowConfig:
    """Settings of a `servicenow` connector (collector.yaml) or of `detect servicenow fetch`."""

    url: str
    secret_file: str
    user: str = ""
    client_id: str = ""
    classes: list[str] = field(default_factory=lambda: list(DEFAULT_CLASSES))
    query: str = ""  # an encoded query added to every class's, e.g. company.name=ACME
    adapters: bool = False
    include_retired: bool = False
    criticality: dict[str, str] = field(default_factory=lambda: dict(CRITICALITY))
    ca_file: str | None = None
    timeout_seconds: float = 60.0

    @classmethod
    def from_dict(cls, data: dict[str, Any], where: str = "servicenow") -> ServiceNowConfig:
        unknown = set(data) - set(cls.__dataclass_fields__) - {"name", "type"}
        if unknown:
            raise ValueError(f"{where}: unknown keys {sorted(unknown)}")
        url = str(data.get("url") or "").rstrip("/")
        if not url.startswith("https://"):
            raise ValueError(f"{where}: `url` is the https URL of the instance (https://<instance>.service-now.com)")
        if not data.get("secret_file"):
            raise ValueError(f"{where}: `secret_file` is required (the password, or the OAuth client's secret)")
        if bool(data.get("user")) == bool(data.get("client_id")):
            raise ValueError(f"{where}: `user` (basic authentication) or `client_id` (OAuth client credentials), one")
        classes = [str(c) for c in data.get("classes") or DEFAULT_CLASSES]
        bad = [c for c in classes if not CLASS.match(c)]
        if bad:
            raise ValueError(f"{where}: `classes` are table names (cmdb_ci_server…), not {bad[0]!r}")
        values = {"essential", "support", "minimal"}
        crit = {**CRITICALITY, **{str(k): str(v) for k, v in (data.get("criticality") or {}).items()}}
        if set(crit.values()) - values:
            raise ValueError(f"{where}: `criticality` maps to essential, support or minimal")
        return cls(
            url=url,
            secret_file=str(data["secret_file"]),
            user=str(data.get("user") or ""),
            client_id=str(data.get("client_id") or ""),
            classes=classes,
            query=str(data.get("query") or ""),
            adapters=bool(data.get("adapters", False)),
            include_retired=bool(data.get("include_retired", False)),
            criticality=crit,
            ca_file=data.get("ca_file"),
            timeout_seconds=float(data.get("timeout_seconds", 60)),
        )

    def secret(self) -> str:
        try:
            value = Path(self.secret_file).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise ServiceNowError(f"secret_file {self.secret_file}: {exc}") from exc
        if not value:
            raise ServiceNowError(f"secret_file {self.secret_file} is empty")
        return value


class ServiceNowClient:
    """GET on the Table API (and the token's request for OAuth), nothing else."""

    def __init__(self, cfg: ServiceNowConfig, transport: httpx.BaseTransport | None = None,
                 sleep: Callable[[float], None] = time.sleep):  # fmt: skip
        self.cfg = cfg
        self.http = httpx.Client(timeout=cfg.timeout_seconds, verify=tls.verify(cfg.ca_file), transport=transport)
        self._sleep = sleep
        self._token = ""

    def close(self) -> None:
        self.http.close()

    def _auth(self) -> dict[str, Any]:
        if self.cfg.user:
            return {"auth": (self.cfg.user, self.cfg.secret())}
        if not self._token:
            try:
                r = self.http.post(f"{self.cfg.url}/oauth_token.do", data={
                    "grant_type": "client_credentials", "client_id": self.cfg.client_id,
                    "client_secret": self.cfg.secret()})  # fmt: skip
            except httpx.HTTPError as exc:
                raise ServiceNowError(f"ServiceNow not reached: {exc}") from exc
            if r.status_code >= 400:
                raise ServiceNowError(f"ServiceNow refused the OAuth client {self.cfg.client_id} ({r.status_code})")
            self._token = str((r.json() or {}).get("access_token") or "")
            if not self._token:
                raise ServiceNowError("ServiceNow: no access_token in the answer")
        return {"headers": {"Authorization": f"Bearer {self._token}"}}

    def get(self, table: str, params: dict[str, Any]) -> list[dict[str, Any]]:
        url = f"{self.cfg.url}/api/now/table/{table}"
        for attempt in range(RETRIES + 1):
            auth = self._auth()
            headers = {"Accept": "application/json", **auth.pop("headers", {})}
            try:
                r = self.http.get(url, params=params, headers=headers, **auth)
            except httpx.HTTPError as exc:
                raise ServiceNowError(f"ServiceNow not reached: {exc}") from exc
            if r.status_code == 429 and attempt < RETRIES:
                wait = r.headers.get("Retry-After", "")
                self._sleep(min(float(wait), 60.0) if wait.isdigit() else 5.0 * (attempt + 1))
                continue
            if r.status_code == 401 and self._token and attempt == 0:
                self._token = ""
                continue
            break
        if r.status_code in (401, 403):
            raise ServiceNowError(
                f"ServiceNow refused the account ({r.status_code}): it needs read on {table} (cmdb_read)"
            )
        if r.status_code == 400 and "Invalid table" in r.text:
            raise ServiceNowError(f"ServiceNow: no table {table} on this instance (classes)")
        if r.status_code >= 400:
            raise ServiceNowError(f"ServiceNow answered {r.status_code} to GET {table}")
        try:
            result = r.json().get("result")
        except (ValueError, AttributeError) as exc:
            raise ServiceNowError("ServiceNow answered something else than JSON (URL, sign-in page)") from exc
        return [x for x in result or [] if isinstance(x, dict)]

    def table(self, table: str, query: str, fields: str) -> list[dict[str, Any]]:
        """Every record of a table, `sysparm_limit` pages, the display values (names, labels)."""
        out: list[dict[str, Any]] = []
        offset = 0
        while True:
            rows = self.get(table, {
                "sysparm_query": query, "sysparm_fields": fields, "sysparm_limit": PAGE, "sysparm_offset": offset,
                "sysparm_display_value": "all", "sysparm_exclude_reference_link": "true"})  # fmt: skip
            out += rows
            if len(rows) < PAGE:
                return out
            offset += PAGE


def _value(row: dict[str, Any], key: str, display: bool = True) -> str:
    """A field of a record read with sysparm_display_value=all: {value, display_value}, or a string."""
    v = row.get(key)
    if isinstance(v, dict):
        return str(v.get("display_value" if display else "value") or v.get("value") or "").strip()
    return str(v or "").strip()


def _ips(*values: str) -> list[str]:
    out = []
    for value in values:
        for part in re.split(r"[,\s]+", value or ""):
            try:
                ip = ipaddress.ip_address(part)
            except ValueError:
                continue
            if not (ip.is_loopback or ip.is_link_local or ip.is_unspecified):
                out.append(str(ip))
    return list(dict.fromkeys(out))


def observation(row: dict[str, Any], cfg: ServiceNowConfig, adapters: dict[str, list[str]], observed_at: str
                ) -> AssetObservation | None:  # fmt: skip
    name, fqdn = _value(row, "name"), _value(row, "fqdn").lower()
    if not name and not fqdn:
        return None
    ids: dict[str, Any] = {}
    domain = _value(row, "dns_domain").lower()
    candidates = [fqdn, name.lower(), f"{name.lower()}.{domain}" if domain and "." not in name else ""]
    for c in candidates:
        if c and "fqdn" not in ids and FQDN.match(c):
            ids["fqdn"] = c
            ids.setdefault("hostname", c.split(".")[0])
        elif c and "hostname" not in ids and HOSTNAME.match(c):
            ids["hostname"] = c
    sys_id = _value(row, "sys_id", display=False)
    ips = _ips(_value(row, "ip_address"), *adapters.get(sys_id, []))
    if ips:
        ids["ips"] = ips
    if _value(row, "mac_address"):
        ids["macs"] = [_value(row, "mac_address").lower()]
    if _value(row, "serial_number"):
        ids["serial"] = _value(row, "serial_number")
    cls = _value(row, "sys_class_name", display=False) or "cmdb_ci"
    criticality = _value(row, "busines_criticality")
    ids["cmdb"] = {
        "class": cls, "key": sys_id, "status": _value(row, "install_status"), "criticality": criticality,
        "organization": _value(row, "company"), "type": _value(row, "model_id"),
    }  # fmt: skip
    attributes = {}
    prevalence = cfg.criticality.get(criticality) or cfg.criticality.get(criticality.lower())
    if prevalence:
        attributes["mission_prevalence"] = prevalence
    owner = next((_value(row, k) for k in ("assignment_group", "support_group", "managed_by", "assigned_to")
                  if _value(row, k)), "")  # fmt: skip
    if owner:
        attributes["owner"] = owner
    os_name = " ".join(x for x in (_value(row, "os"), _value(row, "os_version")) if x)
    label = ids.get("hostname") or name
    return AssetObservation(
        ref=f"{cls}::{sys_id}",
        kind="host",
        source=SOURCE,
        observed_at=observed_at,
        name=label,
        description=(_value(row, "short_description") or f"{cls} {name} (CMDB)").splitlines()[0][:300],
        identifiers=ids,
        attributes=attributes,
        os=os_name or None,
    )


def fetch(cfg: ServiceNowConfig, tenant: str, client: ServiceNowClient | None = None, log=print) -> Detection:
    """Every CI of the configured classes, as one detection of source `cmdb` (no finding)."""
    own = client is None
    client = client or ServiceNowClient(cfg)
    observed_at = now()
    seen: dict[str, AssetObservation] = {}
    skipped: dict[str, int] = {}
    try:
        adapters: dict[str, list[str]] = {}
        if cfg.adapters:
            for r in client.table("cmdb_ci_ip_address", "nic.cmdb_ciISNOTEMPTY", "ip_address,nic.cmdb_ci"):
                ci = _value(r, "nic.cmdb_ci", display=False)
                if ci:
                    adapters.setdefault(ci, []).append(_value(r, "ip_address"))
        for cls in cfg.classes:
            query = "^".join(q for q in (cfg.query, "" if cfg.include_retired else "install_status!=7") if q)
            rows = client.table(cls, query, FIELDS)
            log(f"servicenow: {cls}: {len(rows)} items")
            for row in rows:
                if not cfg.include_retired and _value(row, "install_status", display=False) in RETIRED:
                    skipped["retired item"] = skipped.get("retired item", 0) + 1
                    continue
                obs = observation(row, cfg, adapters, observed_at)
                if obs is None:
                    skipped["item without a name"] = skipped.get("item without a name", 0) + 1
                    continue
                seen.setdefault(obs.ref, obs)
    finally:
        if own:
            client.close()
    return Detection(tenant, SOURCE, sorted(seen.values(), key=lambda o: o.ref), [], skipped=skipped)
