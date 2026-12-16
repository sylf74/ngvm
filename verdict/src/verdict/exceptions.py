# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""Accepted risks (v0.33.0, LLD triage §5.7): `exceptions.yaml` of the tenant project.

    schema_version: 1
    exceptions:
      - id: RA-2026-001
        cves: [CVE-2026-1234]
        assets: [web01, "srv-legacy-*"]       # a name, an id or a pattern; ["*"]: every asset
        justification: WAF rule 9001 blocks the vulnerable path until the migration in Q1
        approver: CISO ACME
        approved: 2026-11-30
        expires: 2027-02-28                   # at most 365 days after approved
        reference: CHG0012345

An accepted finding keeps its decision (ACT stays ACT: the risk is known, not reduced) and carries
`risk_accepted`; it leaves the lists to handle (the tickets, the deadlines) until the expiry, the
day after which it comes back by itself. An exception not yet approved, or expired, accepts nothing.
A file that does not read accepts nothing either: the findings stay where they are (fail safe).
"""

from __future__ import annotations

import datetime as dt
import fnmatch
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import jsonschema
import yaml

from ngvm.io import load_schema
from ngvm.models import TriageRow, TriageRun

SCHEMA = "exceptions"
MAX_DAYS = 365
EXPIRING_DAYS = 14  # an active exception that ends within this many days is said "expiring"


class ExceptionsError(ValueError):
    pass


@dataclass
class Acceptance:
    id: str
    cves: tuple[str, ...]
    assets: tuple[str, ...]
    justification: str
    approver: str
    approved: str
    expires: str
    reference: str = ""
    matched: list[str] = field(default_factory=list)  # finding ids accepted in this run

    def state(self, today: str) -> str:
        """future, active, expiring or expired, on that day."""
        if today < self.approved:
            return "future"
        if today > self.expires:
            return "expired"
        end = dt.date.fromisoformat(self.expires) - dt.timedelta(days=EXPIRING_DAYS)
        return "expiring" if today >= end.isoformat() else "active"

    def covers(self, row: TriageRow) -> bool:
        if row.cve_id.upper() not in self.cves:
            return False
        names = {n.lower() for n in (row.asset_id, row.asset_id_full) if n}
        names |= {n.split(":", 1)[-1] for n in names}  # host:web01.corp -> web01.corp
        names |= {n.split(".")[0] for n in names}  # web01.corp -> web01
        return any(fnmatch.fnmatchcase(n, p.lower()) for p in self.assets for n in names)


def parse(data: dict[str, Any], where: str = "exceptions.yaml") -> list[Acceptance]:
    errors = sorted(
        jsonschema.Draft202012Validator(load_schema(SCHEMA)).iter_errors(data), key=lambda e: list(e.absolute_path)
    )
    if errors:
        path = "/".join(str(p) for p in errors[0].absolute_path) or "<root>"
        raise ExceptionsError(f"{where}: {path}: {errors[0].message}")
    out: list[Acceptance] = []
    seen: set[str] = set()
    for i, e in enumerate(data.get("exceptions") or []):
        at = f"{where}: exceptions/{i} ({e['id']})"
        if e["id"] in seen:
            raise ExceptionsError(f"{at}: the id is used twice")
        seen.add(e["id"])
        try:
            approved, expires = dt.date.fromisoformat(e["approved"]), dt.date.fromisoformat(e["expires"])
        except ValueError as exc:
            raise ExceptionsError(f"{at}: {exc}") from exc
        if expires < approved:
            raise ExceptionsError(f"{at}: expires before it is approved")
        if (expires - approved).days > MAX_DAYS:
            raise ExceptionsError(f"{at}: more than {MAX_DAYS} days between approved and expires")
        out.append(
            Acceptance(
                id=e["id"],
                cves=tuple(c.upper() for c in e["cves"]),
                assets=tuple(e["assets"]),
                justification=e["justification"].strip(),
                approver=e["approver"].strip(),
                approved=approved.isoformat(),
                expires=expires.isoformat(),
                reference=e.get("reference", ""),
            )
        )
    return out


def load(path: str | Path | None) -> list[Acceptance]:
    """The tenant's accepted risks; none without the file."""
    if not path or not Path(path).exists():
        return []
    try:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        raise ExceptionsError(f"{path}: not YAML: {exc}") from exc
    if not isinstance(data, dict):
        raise ExceptionsError(f"{path}: a mapping is expected")
    # YAML reads `approved: 2026-11-30` as a date, as the guide writes it; the schema wants its text (v0.35.0:
    # until then such a file was refused whole, and no risk accepted)
    listed = data.get("exceptions")
    for e in listed if isinstance(listed, list) else []:
        for k in ("approved", "expires") if isinstance(e, dict) else ():
            if type(e.get(k)) is dt.date:
                e[k] = e[k].isoformat()
    return parse(data, str(path))


def apply(run: TriageRun, accepted: list[Acceptance], today: str | None = None) -> None:
    """Mark the findings the active exceptions cover (`risk_accepted`) and list every exception with
    its state and the findings it accepts in this run (`run.exceptions`)."""
    today = today or run.generated_at[:10]
    live = [a for a in accepted if a.state(today) in ("active", "expiring")]
    for r in run.rows:
        a = next((a for a in live if a.covers(r)), None)
        if a is None:
            continue
        r.risk_accepted = {"id": a.id, "approver": a.approver, "expires": a.expires,
                           **({"reference": a.reference} if a.reference else {})}  # fmt: skip
        a.matched.append(r.finding_id or f"{r.cve_id}@{r.asset_id_full or r.asset_id}")
    run.exceptions = [
        {
            "id": a.id,
            "cves": list(a.cves),
            "assets": list(a.assets),
            "justification": a.justification,
            "approver": a.approver,
            "approved": a.approved,
            "expires": a.expires,
            **({"reference": a.reference} if a.reference else {}),
            "state": a.state(today),  # future, active, expiring, expired; `findings` 0: it matched nothing
            "findings": len(a.matched),
        }
        for a in accepted
    ]


def counts(run: TriageRun) -> dict[str, int]:
    by: dict[str, int] = {}
    for e in run.exceptions:
        by[e["state"]] = by.get(e["state"], 0) + 1
    return by
