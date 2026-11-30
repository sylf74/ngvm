# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""External observers: what an attack surface management tool sees of the client from the internet
(`easm`, v0.32.0, LLD vulnerability-detection §3.14).

NGVM's own external scan (`external-scan`) was the only observation of an exposure from the outside.
An EASM (Tenable ASM, ShadowMap, any other) sees more of it: the names and addresses of the client
on the internet and the ports that answer there. Its observations rank as the external scan's: an
asset it reaches is `open` (raise only, the observer and the day in the provenance), and a host it
sees that matches no known asset is an exposure gap (`unlisted`): something on the internet that
nobody listed.

Two inputs, one source `easm`:

  input: files        the newest export of a folder (CSV, JSON, JSON lines): Tenable ASM's or
                      ShadowMap's inventory export, any EASM's; the columns found by their usual
                      names, or named in `columns`
  input: tenable-asm  Tenable Attack Surface Management's API: POST <url>/inventory (columns,
                      limit, after: pages of assets), the API key in a file (`Authorization`)

Each row is a host: its public name (`fqdn`, `hostname`), its addresses, the ports seen open, as
services `{port, view: network, from_zone: internet, evidence}`. Nothing is sent to the EASM but the
inventory's search; a file import changes nothing anywhere.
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

from .tabular import Columns, TabularError, latest, read_rows, split

SOURCE = "easm"
ASM_URL = "https://asm.cloud.tenable.com/api/1.0"
FQDN = re.compile(r"^(?=.{1,253}$)(\*\.)?([A-Za-z0-9_][A-Za-z0-9_-]{0,62}\.)+[A-Za-z][A-Za-z0-9-]{0,62}$")
CANDIDATES = {
    "host": ("fqdn", "hostname", "host", "domain", "subdomain", "asset", "name", "bd.original_hostname",
             "bd.hostname", "dns name", "url"),
    "ip": ("ip", "ip address", "ip_address", "ipv4", "address", "addresses", "bd.ip_address", "ips", "resolved ip"),
    "ports": ("ports", "open ports", "port", "ports.ports", "services"),
    "seen": ("last seen", "last_seen", "lastseen", "last observed", "updated", "bd.last_metadata_change", "date"),
    "type": ("type", "record type", "bd.record_type", "asset type"),
}  # fmt: skip
ASM_COLUMNS = ["id", "bd.original_hostname", "bd.hostname", "bd.ip_address", "bd.record_type", "ports.ports",
               "bd.last_metadata_change"]  # fmt: skip


class EasmError(RuntimeError):
    pass


@dataclass
class EasmConfig:
    input: str = "files"
    folder: str = ""
    observer: str = ""
    columns: dict[str, str] = field(default_factory=dict)
    url: str = ASM_URL
    api_key_file: str = ""
    asm_columns: list[str] = field(default_factory=lambda: list(ASM_COLUMNS))
    page_size: int = 1000
    ca_file: str | None = None
    timeout_seconds: float = 120.0

    @classmethod
    def from_dict(cls, data: dict[str, Any], where: str = "easm") -> EasmConfig:
        unknown = set(data) - set(cls.__dataclass_fields__) - {"name", "type"}
        if unknown:
            raise ValueError(f"{where}: unknown keys {sorted(unknown)}")
        kind = str(data.get("input") or "files")
        if kind not in ("files", "tenable-asm"):
            raise ValueError(f"{where}: `input` is files or tenable-asm")
        if kind == "files" and not data.get("folder"):
            raise ValueError(f"{where}: `folder` is required (where the exports are dropped)")
        if kind == "tenable-asm" and not data.get("api_key_file"):
            raise ValueError(f"{where}: `api_key_file` is required for tenable-asm")
        url = str(data.get("url") or ASM_URL).rstrip("/")
        if not url.startswith("https://"):
            raise ValueError(f"{where}: `url` must be an https URL")
        columns = {str(k): str(v) for k, v in (data.get("columns") or {}).items()}
        if set(columns) - set(CANDIDATES):
            raise ValueError(f"{where}: `columns` keys among {', '.join(CANDIDATES)}")
        return cls(
            input=kind,
            folder=str(data.get("folder") or ""),
            observer=str(data.get("observer") or ("Tenable ASM" if kind == "tenable-asm" else "EASM")),
            columns=columns,
            url=url,
            api_key_file=str(data.get("api_key_file") or ""),
            asm_columns=[str(c) for c in data.get("asm_columns") or ASM_COLUMNS],
            page_size=int(data.get("page_size", 1000)),
            ca_file=data.get("ca_file"),
            timeout_seconds=float(data.get("timeout_seconds", 120)),
        )


def _ports(values: list[str]) -> list[str]:
    out = []
    for v in values:
        m = re.match(r"^(\d{1,5})(?:/(tcp|udp))?$", v.strip().lower())
        if m and 0 < int(m.group(1)) < 65536:
            out.append(f"{int(m.group(1))}/{m.group(2) or 'tcp'}")
    return sorted(set(out), key=lambda p: (int(p.split("/")[0]), p))


def _addresses(values: list[str]) -> list[str]:
    out = set()
    for v in values:
        try:
            out.add(str(ipaddress.ip_address(v.strip())))
        except ValueError:
            continue
    return sorted(out)


def observations(rows: list[dict[str, Any]], cfg: EasmConfig, observed_at: str) -> tuple[list[AssetObservation], dict]:
    cols = Columns(CANDIDATES, cfg.columns)
    by_ref: dict[str, AssetObservation] = {}
    skipped: dict[str, int] = {}
    for row in rows:
        cols.locate(row)
        host = cols.text(row, "host").lower()
        host = re.sub(r"^[a-z]+://", "", host).split("/")[0].split(":")[0]
        ips = _addresses(split(cols.get(row, "ip")))
        if not FQDN.match(host or "-"):
            if not ips and host:
                ips = _addresses([host])
            host = ""
        if not host and not ips:
            skipped["row without a name or an address"] = skipped.get("row without a name or an address", 0) + 1
            continue
        seen = cols.text(row, "seen")[:10] or observed_at[:10]
        ids: dict[str, Any] = {}
        if host:  # a public name: never its first label, which would join an internal host of that name
            ids["fqdn"] = host.removeprefix("*.")
        if ips:
            ids["ips"] = ips
        ref = f"easm:{host or ips[0]}"
        obs = by_ref.get(ref)
        if obs is None:
            obs = by_ref[ref] = AssetObservation(
                ref=ref, kind="host", source=SOURCE, observed_at=observed_at, name=host or ips[0],
                description=f"seen from the internet by {cfg.observer}", identifiers=ids,
                attributes={"observer": cfg.observer}, os=None, services=[],
            )  # fmt: skip
        else:
            obs.identifiers["ips"] = sorted(set(obs.identifiers.get("ips", [])) | set(ips))
        known = {s["port"] for s in obs.services or []}
        for port in _ports(split(cols.get(row, "ports"))):
            if port not in known:
                obs.services.append({"port": port, "view": "network", "from_zone": "internet",
                                     "evidence": f"seen open by {cfg.observer} on {seen}"})  # fmt: skip
                known.add(port)
    for o in by_ref.values():
        o.services = o.services or None
    return [by_ref[k] for k in sorted(by_ref)], skipped


class AsmClient:
    """Tenable ASM's inventory search: POST <url>/inventory, nothing else."""

    def __init__(self, cfg: EasmConfig, transport: httpx.BaseTransport | None = None,
                 sleep: Callable[[float], None] = time.sleep):  # fmt: skip
        self.cfg = cfg
        try:
            self._key = Path(cfg.api_key_file).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise EasmError(f"api_key_file {cfg.api_key_file}: {exc}") from exc
        if not self._key:
            raise EasmError(f"api_key_file {cfg.api_key_file} is empty")
        self.http = httpx.Client(timeout=cfg.timeout_seconds, verify=tls.verify(cfg.ca_file), transport=transport)
        self._sleep = sleep

    def close(self) -> None:
        self.http.close()

    def inventory(self) -> list[dict[str, Any]]:
        size = self.cfg.page_size
        out: list[dict[str, Any]] = []
        after = "0000000000"
        while True:
            params = {"columns": ",".join(self.cfg.asm_columns), "limit": size, "after": after, "inventory": "false"}
            for attempt in range(4):
                try:
                    r = self.http.post(f"{self.cfg.url}/inventory", params=params, json=[],
                                       headers={"Authorization": self._key, "Accept": "application/json"})  # fmt: skip
                except httpx.HTTPError as exc:
                    raise EasmError(f"Tenable ASM not reached: {exc}") from exc
                if r.status_code == 429 and attempt < 3:
                    self._sleep(5.0 * (attempt + 1))
                    continue
                break
            if r.status_code in (401, 403):
                raise EasmError(f"Tenable ASM refused the API key ({r.status_code})")
            if r.status_code >= 400:
                raise EasmError(f"Tenable ASM answered {r.status_code} to POST /inventory")
            try:
                page = [a for a in (r.json() or {}).get("assets") or [] if isinstance(a, dict)]
            except (ValueError, AttributeError) as exc:
                raise EasmError("Tenable ASM answered something else than JSON") from exc
            out += page
            if len(page) < size:
                return out
            after = str(page[-1].get("id") or "")
            if not after:
                return out


def fetch(cfg: EasmConfig, tenant: str, client: AsmClient | None = None, log=print) -> Detection:
    """What the observer sees of the client from the internet, as one detection of source easm."""
    observed_at = now()
    if cfg.input == "files":
        path = latest(Path(cfg.folder))
        if path is None:
            log(f"easm: no export in {cfg.folder} (CSV, JSON): nothing read")
            return Detection(tenant, SOURCE, [], [], skipped={"no export": 1})
        try:
            rows = read_rows(path)
        except (OSError, TabularError) as exc:
            raise EasmError(str(exc)) from exc
        where = path.name
    else:
        own = client is None
        client = client or AsmClient(cfg)
        try:
            rows = client.inventory()
        finally:
            if own:
                client.close()
        where = cfg.url
    obs, skipped = observations(rows, cfg, observed_at)
    ports = sum(len(o.services or []) for o in obs)
    log(f"easm ({cfg.observer}, {where}): {len(obs)} hosts seen from the internet, {ports} open ports")
    return Detection(tenant, SOURCE, obs, [], skipped=skipped)
