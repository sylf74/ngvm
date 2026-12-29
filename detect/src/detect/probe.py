# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""The probe of a connector (v0.33.0): a first reading of a real instance, to qualify the connector.

`detect probe <kind> <config.yaml>` runs the connector's own reading (the same requests as `fetch`),
stopped after `max_requests` answers unless `--full`, and reports what the instance answered:

- each request: method, host and path (the names of the query parameters, never their values),
  status, duration, size, and the shape of the JSON answer — the names of its fields, never a value
  (for Log Analytics and the like, the names of the columns);
- the fields the connector reads that no answer carried (a renamed field, a missing permission);
- when the reading went to its end, what it made of it (observations, findings, skipped).

Nothing of the client's data is kept: no value, no name of a host, no address. The report can be
sent as it is to whoever qualifies the connector. Errors keep the instance's own message (the
`error`, `message`, `detail` fields, 300 characters), which says what refused.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

import httpx
import yaml

KINDS = ("sentinel", "defender", "orca", "tenable", "servicenow", "easm", "paths")
MAX_FIELDS = 400  # field names kept per answer
DEPTH = 4

# What each connector reads: fields of the answers, columns of the queries (by name).
EXPECTED: dict[str, tuple[str, ...]] = {
    "sentinel": ("Computer", "DeviceName", "OSPlatform", "SoftwareName", "CurrentVersion", "TimeGenerated"),
    "defender": ("id", "computerDnsName", "osPlatform", "lastIpAddress", "lastSeen", "cveId", "softwareName",
                 "softwareVersion", "softwareVendor", "exploitabilityLevel", "vulnerabilitySeverityLevel"),
    "orca": ("asset_unique_id", "data", "total_items", "Hostname", "PrivateIps", "DistributionName", "CVE",
             "CvssSeverity", "PatchAvailable"),
    "tenable": ("id", "fqdns", "hostnames", "ipv4s", "last_seen", "operating_systems", "plugin", "cve", "output",
                "severity", "uuid"),
    "servicenow": ("sys_id", "name", "ip_address", "sys_class_name", "install_status"),
    "easm": ("assets", "total", "id"),
    "paths": (),
}  # fmt: skip


class ProbeStop(Exception):  # noqa: N818 - not an error: the probe has read enough
    pass


def _shape(data: Any, prefix: str = "", out: set[str] | None = None, depth: int = 0) -> set[str]:
    """The names of the fields of a JSON value, dotted, `[]` for a list; never a value."""
    out = set() if out is None else out
    if depth > DEPTH or len(out) >= MAX_FIELDS:
        return out
    if isinstance(data, dict):
        for k, v in data.items():
            name = f"{prefix}.{k}" if prefix else str(k)
            out.add(name)
            _shape(v, name, out, depth + 1)
    elif isinstance(data, list):
        for v in data[:5]:
            _shape(v, f"{prefix}[]", out, depth + 1)
    return out


def _columns(data: Any) -> list[str]:
    """The column names of a tabular answer (Log Analytics: tables[].columns[].name)."""
    found: list[str] = []
    if isinstance(data, dict):
        for t in data.get("tables") or []:
            if isinstance(t, dict):
                found += [str(c.get("name")) for c in t.get("columns") or [] if isinstance(c, dict) and c.get("name")]
    return found


def _error(data: Any) -> str:
    if not isinstance(data, dict):
        return ""
    for key in ("error_description", "error", "message", "detail", "errorMessage"):
        v = data.get(key)
        if isinstance(v, dict):
            v = v.get("message") or v.get("code") or ""
        if v:
            return str(v)[:300]
    return ""


@dataclass
class Recorder:
    max_requests: int | None = 30
    clock: Callable[[], float] = time.monotonic
    requests: list[dict[str, Any]] = field(default_factory=list)
    _started: dict[int, float] = field(default_factory=dict)

    def on_request(self, request: httpx.Request) -> None:
        self._started[id(request)] = self.clock()

    def on_response(self, response: httpx.Response) -> None:
        response.read()
        url = urlsplit(str(response.request.url))
        entry: dict[str, Any] = {
            "method": response.request.method,
            "host": url.hostname or "",
            "path": url.path,
            "query": sorted({k for k, _ in parse_qsl(url.query, keep_blank_values=True)}),
            "status": response.status_code,
            "ms": round((self.clock() - self._started.pop(id(response.request), self.clock())) * 1000),
            "bytes": len(response.content),
            "content_type": response.headers.get("content-type", "").split(";")[0],
        }
        try:
            data = response.json()
        except ValueError:
            data = None
        if data is not None:
            entry["fields"] = sorted(_shape(data))
            if isinstance(data, list):
                entry["items"] = len(data)
            columns = _columns(data)
            if columns:
                entry["columns"] = columns
            if response.status_code >= 400:
                entry["error"] = _error(data)
        self.requests.append(entry)
        if self.max_requests is not None and len(self.requests) >= self.max_requests:
            raise ProbeStop(f"stopped after {len(self.requests)} answers")

    @property
    def hooks(self) -> dict[str, list[Callable]]:
        return {"request": [self.on_request], "response": [self.on_response]}


def _names(requests: list[dict[str, Any]]) -> set[str]:
    names: set[str] = set()
    for r in requests:
        for f in r.get("fields") or []:
            names.add(f.replace("[]", "").split(".")[-1])
        names.update(r.get("columns") or [])
    return names


def _run(kind: str, data: dict[str, Any], where: str, tenant: str, rec: Recorder,
         transport: httpx.BaseTransport | None = None) -> Any:  # fmt: skip
    """The connector's reading with the recorder on its HTTP client."""
    quiet = lambda _m: None  # noqa: E731
    if kind == "sentinel":
        from .sentinel import SentinelClient, SentinelConfig, fetch

        cfg = SentinelConfig.from_dict(data, where)
        client = SentinelClient(cfg, transport)
        client.http.event_hooks = rec.hooks
        return fetch(cfg, tenant, client, log=quiet)
    if kind == "defender":
        from .defender import DefenderClient, DefenderConfig, fetch

        cfg = DefenderConfig.from_dict(data, where)
        client = DefenderClient(cfg, transport)
        client.http.event_hooks = rec.hooks
        return fetch(cfg, tenant, client, log=quiet)
    if kind == "orca":
        from .orca import OrcaClient, OrcaConfig, fetch

        cfg = OrcaConfig.from_dict(data, where)
        client = OrcaClient(cfg, transport)
        client.http.event_hooks = rec.hooks
        return fetch(cfg, tenant, client, log=quiet)
    if kind == "tenable":
        from .tenable import TenableClient, TenableConfig, fetch

        cfg = TenableConfig.from_dict(data, where)
        client = TenableClient(cfg, transport)
        client.http.event_hooks = rec.hooks
        return fetch(cfg, tenant, client, log=quiet)
    if kind == "servicenow":
        from .servicenow import ServiceNowClient, ServiceNowConfig, fetch

        cfg = ServiceNowConfig.from_dict(data, where)
        client = ServiceNowClient(cfg, transport)
        client.http.event_hooks = rec.hooks
        return fetch(cfg, tenant, client, log=quiet)
    if kind == "easm":
        from .easm import AsmClient, EasmConfig, fetch

        cfg = EasmConfig.from_dict(data, where)
        if cfg.input != "tenable-asm":
            raise ValueError("easm: the probe reads Tenable ASM (input: tenable-asm); an export is read by fetch")
        client = AsmClient(cfg, transport)
        client.http.event_hooks = rec.hooks
        return fetch(cfg, tenant, client, log=quiet)
    if kind == "paths":
        from .paths import PathsConfig, fetch

        cfg = PathsConfig.from_dict(data, where)
        if cfg.input == "files":
            raise ValueError("paths: the probe reads Tenable One APA or BloodHound; a file is read by fetch")
        return fetch(cfg, tenant, transport, log=quiet, hooks=rec.hooks)
    raise ValueError(f"unknown kind {kind!r}: one of {', '.join(KINDS)}")


def probe(kind: str, config: str | Path, tenant: str = "probe", max_requests: int | None = 30,
          recorder: Recorder | None = None,
          transport: httpx.BaseTransport | None = None) -> dict[str, Any]:  # fmt: skip
    """The report of a first reading of the instance (see the module's docstring)."""
    data = yaml.safe_load(Path(config).read_text(encoding="utf-8")) or {}
    rec = recorder or Recorder(max_requests=max_requests)
    report: dict[str, Any] = {"kind": kind, "ngvm_probe": 1, "max_requests": max_requests}
    try:
        d = _run(kind, data, str(config), tenant, rec, transport)
        report["outcome"] = "complete"
        report["read"] = {
            "observations": len(d.observations),
            "findings": len(d.findings),
            "skipped": dict(d.skipped or {}),
        }
    except ProbeStop as exc:
        report["outcome"] = "stopped"
        report["detail"] = str(exc)
    except Exception as exc:  # noqa: BLE001 - the probe reports what failed, whatever it is
        report["outcome"] = "failed"
        report["detail"] = f"{type(exc).__name__}: {str(exc)[:300]}"
    report["requests"] = rec.requests
    report["statuses"] = {str(s): sum(1 for r in rec.requests if r["status"] == s)
                          for s in sorted({r["status"] for r in rec.requests})}  # fmt: skip
    seen = _names(rec.requests)
    expected = EXPECTED.get(kind, ())
    report["expected_fields"] = {"seen": sorted(f for f in expected if f in seen),
                                 "not_seen": sorted(f for f in expected if f not in seen)}  # fmt: skip
    return report


def summary(report: dict[str, Any]) -> list[str]:
    """The report in a few lines, for the terminal."""
    detail = f" ({report['detail']})" if report.get("detail") else ""
    lines = [f"probe {report['kind']}: {report['outcome']}{detail}"]
    for r in report["requests"]:
        extra = f"  {r['error']}" if r.get("error") else ""
        count = f", {r['items']} items" if "items" in r else ""
        where = f"{r['method']} {r['host']}{r['path']}"
        lines.append(f"  {r['status']} {where}  {r['ms']} ms, {r['bytes']} B{count}{extra}")
    if report.get("read"):
        lines.append(f"  read: {report['read']}")
    missing = report["expected_fields"]["not_seen"]
    if missing:
        note = " (not reached?)" if report["outcome"] != "complete" else ""
        lines.append(f"  fields the connector reads, in no answer{note}: {', '.join(missing)}")
    return lines
