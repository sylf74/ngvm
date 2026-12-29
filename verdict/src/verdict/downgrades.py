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
from pathlib import Path
from typing import Any

from ngvm.models import TriageRun

from .service.index import _reasons, row_id

MAX = 500
EXPOSURE_RANK = {"open": 3, "controlled": 2, "small": 1}
MISSION_RANK = {"essential": 3, "support": 2, "minimal": 1}
KINDS = (("exposure", "exposure", EXPOSURE_RANK), ("mission", "mission_prevalence", MISSION_RANK))


def read_previous(path: str | Path | None, tenant: str) -> dict[str, Any] | None:
    """The previous triage document of the tenant, or None (absent, unreadable, another tenant)."""
    if not path or not Path(path).is_file():
        return None
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(doc, dict) or (doc.get("client") or {}).get("id") != tenant:
        return None
    return doc


def _exploited(row: dict[str, Any]) -> bool:
    return bool(row.get("in_kev")) or (row.get("exploitation") or {}).get("value") == "active"


def compare(previous: dict[str, Any], run: TriageRun) -> list[dict[str, Any]]:
    """The downgrades of `run` against the previous document (see the module's docstring)."""
    before = {row_id(r): r for r in previous.get("rows") or []}
    rows = [r.to_dict() for r in run.rows]
    out: list[dict[str, Any]] = []
    for r in rows:
        old = before.get(row_id(r))
        if old is None or old.get("delivery_decision") != "ACT" or r["delivery_decision"] == "ACT":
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
    # v0.34.1: an ATTEND that EPSS had raised, back to TRACK because EPSS fell below the range
    for r in rows:
        old = before.get(row_id(r))
        if old is None or old.get("delivery_decision") != "ATTEND" or r["delivery_decision"] != "TRACK":
            continue
        if not epss_raised(old):
            continue
        rng = run_range(r) or run_range(old)
        span = f" below the range {rng[0]}-{rng[1]}" if rng else ""
        value = r.get("epss")
        out.append(
            {
                "kind": "epss",
                "finding": row_id(r),
                "cve": r["cve_id"],
                "asset": r.get("asset_id_full") or r["asset_id"],
                "name": r["asset_id"],
                "from": "ATTEND",
                "to": "TRACK",
                "why": [f"EPSS fell to {value:.3f}{span}: raise withdrawn" if value is not None
                        else "EPSS no longer known: raise withdrawn"],
            }
        )  # fmt: skip
    exploited: dict[str, list[str]] = {}
    for r in rows:
        if _exploited(r):
            exploited.setdefault(r.get("asset_id_full") or r["asset_id"], []).append(r["cve_id"])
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


def apply(run: TriageRun, previous: dict[str, Any] | None) -> None:
    run.downgrades = compare(previous, run) if previous else []
