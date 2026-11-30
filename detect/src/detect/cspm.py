# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""An exposure asserted by a configuration (`cspm`, v0.32.0, LLD vulnerability-detection §3.15).

A cloud security posture tool (Tenable Cloud Security, Wiz, Prisma Cloud, Defender for Cloud…)
reads the configuration of the client's clouds and says which resources it opens to the internet:
a public address on a machine, a security group open to 0.0.0.0/0 on a port, a public load
balancer, a public bucket. That is not an observation — nobody connected — but a deduction with a
proof: the rule that opens it. The assets stage takes it above the profile's rules, raise only: the
asset is `open`, source `configuration`, the proof in its provenance and its exposure path
(`sg-0a1b… allows 0.0.0.0/0 on 443/tcp`). A declaration it contradicts is a gap.

Input: the newest export of a folder (CSV, JSON, JSON lines), one row per finding of public
exposure; the columns found by their usual names, or named in `columns`:

  resource   the resource's name (a machine, a load balancer, a bucket)
  ip         its addresses, public or private (they join it to the assets the scanners know)
  cloud_id   its cloud identifier (ARN, Azure resource id, GCP self link)
  ports      the ports opened ("443", "22/tcp"; a range is kept as its first port, with the range
             in the proof; none named: port 0, the resource is open whatever the port)
  evidence   the rule, security group or policy that opens it
  account    the account, subscription or project

Only the rows of a public exposure are kept (`match`: a word their title or type holds, by default
"public", "internet", "0.0.0.0/0", "exposed"). A file import changes nothing anywhere.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ngvm.io import Detection, now
from ngvm.models import AssetObservation

from .tabular import Columns, TabularError, latest, read_rows, split

SOURCE = "cspm"
HOSTNAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,62}$")
FQDN = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9][A-Za-z0-9-]{0,62}\.)+[A-Za-z][A-Za-z0-9-]{0,62}$")
CANDIDATES = {
    "resource": ("resource", "resource name", "resourcename", "asset", "asset name", "name", "entity", "entity name",
                 "hostname", "instance name"),
    "ip": ("ip", "ips", "public ip", "publicip", "public ips", "ip address", "addresses", "private ip"),
    "cloud_id": ("cloud id", "resource id", "resourceid", "arn", "id", "entity id", "provider id", "self link"),
    "ports": ("ports", "port", "port range", "exposed ports", "open ports", "destination port"),
    "evidence": ("evidence", "rule", "security group", "policy", "reason", "description", "details", "path"),
    "title": ("title", "finding", "finding title", "type", "issue", "category", "control", "name of the finding"),
    "account": ("account", "account id", "subscription", "subscription id", "project", "tenant"),
}  # fmt: skip
MATCH = ("public", "internet", "0.0.0.0/0", "::/0", "exposed", "exposure")


class CspmError(RuntimeError):
    pass


@dataclass
class CspmConfig:
    folder: str
    observer: str = "CSPM"
    columns: dict[str, str] = field(default_factory=dict)
    match: list[str] = field(default_factory=lambda: list(MATCH))

    @classmethod
    def from_dict(cls, data: dict[str, Any], where: str = "cspm") -> CspmConfig:
        unknown = set(data) - set(cls.__dataclass_fields__) - {"name", "type"}
        if unknown:
            raise ValueError(f"{where}: unknown keys {sorted(unknown)}")
        if not data.get("folder"):
            raise ValueError(f"{where}: `folder` is required (where the exports are dropped)")
        columns = {str(k): str(v) for k, v in (data.get("columns") or {}).items()}
        if set(columns) - set(CANDIDATES):
            raise ValueError(f"{where}: `columns` keys among {', '.join(CANDIDATES)}")
        return cls(folder=str(data["folder"]), observer=str(data.get("observer") or "CSPM"), columns=columns,
                   match=[str(m).lower() for m in data.get("match") or MATCH])  # fmt: skip


def _ports(values: list[str]) -> list[str]:
    out: list[str] = []
    for v in values:
        m = re.match(r"^(\d{1,5})(?:\s*-\s*(\d{1,5}))?(?:/(tcp|udp))?$", v.strip().lower())
        if not m:
            continue
        low, high, proto = int(m.group(1)), int(m.group(2) or m.group(1)), m.group(3) or "tcp"
        if not 0 <= low <= high < 65536:
            continue
        if high - low > 16:  # a range: kept as its first port, the proof says the range
            out.append(f"{max(low, 1)}/{proto}")
        else:
            out += [f"{p}/{proto}" for p in range(max(low, 1), high + 1)]
    return sorted(set(out), key=lambda p: (int(p.split("/")[0]), p))


def observations(rows: list[dict[str, Any]], cfg: CspmConfig, observed_at: str) -> tuple[list[AssetObservation], dict]:
    cols = Columns(CANDIDATES, cfg.columns)
    by_ref: dict[str, AssetObservation] = {}
    skipped: dict[str, int] = {}

    def skip(why: str) -> None:
        skipped[why] = skipped.get(why, 0) + 1

    for row in rows:
        cols.locate(row)
        title = " ".join(cols.text(row, f) for f in ("title", "evidence")).lower()
        if cfg.match and not any(m in title for m in cfg.match):
            skip("not a public exposure")
            continue
        name = cols.text(row, "resource").lower()
        cloud_id = cols.text(row, "cloud_id")
        ips = sorted({str(ipaddress.ip_address(v)) for v in split(cols.get(row, "ip")) if _is_ip(v)})
        if not name and not ips and not cloud_id:
            skip("row without a resource")
            continue
        ids: dict[str, Any] = {}
        if FQDN.match(name):
            ids["fqdn"], ids["hostname"] = name, name.split(".")[0]
        elif HOSTNAME.match(name):
            ids["hostname"] = name
        if ips:
            ids["ips"] = ips
        if cloud_id:
            ids["cloud"] = cloud_id
        ref = f"cspm:{cloud_id or name or ips[0]}"
        evidence = cols.text(row, "evidence") or cols.text(row, "title") or "open to the internet"
        account = cols.text(row, "account")
        raw = cols.text(row, "ports")
        where = f", ports {raw}" if "-" in raw else ""
        proof = f"{evidence}{where} ({cfg.observer}{', ' + account if account else ''})"
        obs = by_ref.get(ref)
        if obs is None:
            obs = by_ref[ref] = AssetObservation(
                ref=ref, kind="host", source=SOURCE, observed_at=observed_at,
                name=ids.get("hostname") or name or (ips[0] if ips else cloud_id),
                description=f"open to the internet by configuration ({cfg.observer})", identifiers=ids,
                attributes={"observer": cfg.observer}, os=None, services=[],
            )  # fmt: skip
        # No port named (a public address, a public bucket): port 0, "every port" in the proof.
        ports = _ports(split(cols.get(row, "ports"))) or ["0/tcp"]
        known = {s["port"] for s in obs.services or []}
        for port in ports:
            if port not in known:
                obs.services.append({"port": port, "view": "config", "from_zone": "internet", "evidence": proof})
                known.add(port)
    for o in by_ref.values():
        o.services = o.services or None
    return [by_ref[k] for k in sorted(by_ref)], skipped


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip())
    except ValueError:
        return False
    return True


def fetch(cfg: CspmConfig, tenant: str, log=print) -> Detection:
    observed_at = now()
    path = latest(Path(cfg.folder))
    if path is None:
        log(f"cspm: no export in {cfg.folder} (CSV, JSON): nothing read")
        return Detection(tenant, SOURCE, [], [], skipped={"no export": 1})
    try:
        rows = read_rows(path)
    except (OSError, TabularError) as exc:
        raise CspmError(str(exc)) from exc
    obs, skipped = observations(rows, cfg, observed_at)
    log(f"cspm ({cfg.observer}, {path.name}): {len(obs)} resources open to the internet by configuration")
    return Detection(tenant, SOURCE, obs, [], skipped=skipped)
