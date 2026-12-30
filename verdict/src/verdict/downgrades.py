# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""Downgrades (v0.33.0, LLD triage §5.8): what went down since the previous run without a fix.

Two kinds, each a security event to look at, never a correction:

- `decision`: a finding ACT in the previous run, still detected, no longer ACT — with the facts that
  moved (KEV, EPSS, exposure, exploitation, SSVC, the CVE record), "policy or rule changed" without;
- `exposure`, `mission`: an asset whose exposure (open > controlled > small) or mission prevalence
  (essential > support > minimal) went down while it carries an exploited vulnerability (in KEV, or
  exploitation active) — with where the new value comes from.

A fix is not a downgrade: a finding no longer detected is gone, not lower. An accepted risk is not
either: its decision stays (`risk_accepted`). The previous run is the newest triage.json before
this one (`verdict run --previous`); without it, nothing is compared.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

from ngvm.io import dump_json
from ngvm.models import TriageRun

from .service.index import _reasons, row_id

MAX = 500
EXPOSURE_RANK = {"open": 3, "controlled": 2, "small": 1}
MISSION_RANK = {"essential": 3, "support": 2, "minimal": 1}
KINDS = (("exposure", "exposure", EXPOSURE_RANK), ("mission", "mission_prevalence", MISSION_RANK))


DIGEST = "previous.json"  # beside triage.json (v0.39.1): what the next run reads of this one


def _kept(row: dict[str, Any]) -> bool:
    """The rows of a run the next one compares with: only an ACT, or a raise of EPSS, can go down."""
    return row.get("delivery_decision") == "ACT" or epss_raised(row)


def _row_hook(obj: dict[str, Any]) -> dict[str, Any] | None:
    return None if "delivery_decision" in obj and "cve_id" in obj and not _kept(obj) else obj


def read_previous(path: str | Path | None, tenant: str) -> dict[str, Any] | None:
    """What this run needs of the previous one, or None (absent, unreadable, another tenant): its digest,
    else its triage.json, whose rows of no use are dropped as they are read (v0.39.1: kept whole, those of a
    tenant of 184,000 findings took more than a gigabyte until the end of the step)."""
    if not path or not Path(path).is_file():
        return None
    digest = Path(path).with_name(DIGEST)
    try:
        doc = json.loads((digest if digest.is_file() else Path(path)).read_text("utf-8"), object_hook=_row_hook)
    except (OSError, ValueError):
        return None
    if not isinstance(doc, dict) or (doc.get("client") or {}).get("id") != tenant:
        return None
    doc["rows"] = [r for r in doc.get("rows") or [] if r is not None]
    return doc


def write_digest(run: TriageRun, target: Path, write_run: Callable[[], None]) -> None:
    """Write the run with `write_run`, then its digest. In that order, and the former digest removed first: a
    step killed in between leaves a run without a digest, never one with another run's."""
    (target / DIGEST).unlink(missing_ok=True)
    write_run()
    dump_json(
        target / DIGEST,
        {
            "client": {"id": run.client.id},
            "generated_at": run.generated_at,
            "epss_raised": run.epss_raised,
            "assets": run.assets,
            "rows": (d for d in (r.to_dict() for r in run.rows) if _kept(d)),
        },
        indent=1,
    )


def _exploited(row: dict[str, Any]) -> bool:
    return bool(row.get("in_kev")) or (row.get("exploitation") or {}).get("value") == "active"


def compare(previous: dict[str, Any], run: TriageRun) -> list[dict[str, Any]]:
    """The downgrades of `run` against the previous document (see the module's docstring)."""
    before = {row_id(r): r for r in previous.get("rows") or []}
    out: list[dict[str, Any]] = []
    fell: list[dict[str, Any]] = []  # v0.34.1: an ATTEND that EPSS had raised, back to TRACK
    exploited: dict[str, list[str]] = {}
    for r in (row.to_dict() for row in run.rows):  # one at a time (v0.39.1)
        if _exploited(r):
            exploited.setdefault(r.get("asset_id_full") or r["asset_id"], []).append(r["cve_id"])
        old = before.get(row_id(r))
        if old is None:
            continue
        if old.get("delivery_decision") == "ATTEND" and r["delivery_decision"] == "TRACK" and epss_raised(old):
            fell.append(_epss_fell(old, r))
        if old.get("delivery_decision") != "ACT" or r["delivery_decision"] == "ACT":
            continue
        out.append(
            {
                "kind": "decision",
                "finding": row_id(r),
                "cve": r["cve_id"],
                "asset": r.get("asset_id_full") or r["asset_id"],
                "name": r["asset_id"],
                "from": "ACT",
                "to": r["delivery_decision"],
                "why": _reasons(old, r) or ["policy or rule changed"],
            }
        )
    out += fell
    old_assets = {a["id"]: a for a in previous.get("assets") or [] if isinstance(a, dict) and a.get("id")}
    for a in run.assets:
        old, cves = old_assets.get(a["id"]), exploited.get(a["id"])
        if old is None or not cves:
            continue
        for kind, key, rank in KINDS:
            was, now = old.get(key) or "", a.get(key) or ""
            if rank.get(was, 0) > rank.get(now, 0) > 0:
                out.append(
                    {
                        "kind": kind,
                        "asset": a["id"],
                        "name": a.get("name") or a["id"],
                        "from": was,
                        "to": now,
                        "why": [f"{key} {was} -> {now}, source {(a.get('origins') or {}).get(key) or 'unknown'}"],
                        "exploited": sorted(set(cves))[:10],
                    }
                )
    return out[:MAX]


def _epss_fell(old: dict[str, Any], r: dict[str, Any]) -> dict[str, Any]:
    """The raise of EPSS withdrawn because the score fell below the range."""
    rng = run_range(r) or run_range(old)
    span = f" below the range {rng[0]}-{rng[1]}" if rng else ""
    value = r.get("epss")
    return {
        "kind": "epss",
        "finding": row_id(r),
        "cve": r["cve_id"],
        "asset": r.get("asset_id_full") or r["asset_id"],
        "name": r["asset_id"],
        "from": "ATTEND",
        "to": "TRACK",
        "why": [f"EPSS fell to {value:.3f}{span}: raise withdrawn" if value is not None
                else "EPSS no longer known: raise withdrawn"],
    }  # fmt: skip


def epss_raised(row: dict[str, Any]) -> bool:
    """Whether EPSS had raised this row: its escalations (v0.34.1), else its reasons (before)."""
    if any(e.get("rule") == "epss" for e in row.get("escalations") or []):
        return True
    return any(str(x).startswith("raised to ATTEND: EPSS") for x in row.get("reasons") or [])


def run_range(row: dict[str, Any]) -> list[float] | None:
    for e in row.get("escalations") or []:
        if e.get("rule") == "epss" and e.get("range"):
            return e["range"]
    return None


def epss_held(previous: dict[str, Any] | None) -> set[str]:
    """The CVEs EPSS raised in the previous run: inside the range they keep the raise. Since v0.39.0 the
    run lists them (`epss_raised`); an older run says it on its findings, one raised is enough."""
    if previous and isinstance(previous.get("epss_raised"), list):
        return {str(c) for c in previous["epss_raised"]}
    return {r["cve_id"] for r in (previous or {}).get("rows") or [] if epss_raised(r)}


def acts(previous: dict[str, Any] | None) -> set[str]:
    """The findings ACT in the previous run (v0.40.0)."""
    rows = (previous or {}).get("rows") or []
    return {row_id(r) for r in rows if r.get("delivery_decision") == "ACT"}


def apply(run: TriageRun, previous: dict[str, Any] | None) -> None:
    run.downgrades = compare(previous, run) if previous else []
