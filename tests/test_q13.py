# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""Q13 (DAT gap analysis, §3.3/PF-04/PF-05): the DAT leaves open what to do with the findings of a
decommissioned asset, and with vulnerabilities that have no CVE id. The PO's decision, aligned with
Q12:

- a vulnerability without a CVE id (OSV's own GHSA-/PYSEC-/MAL- ids) gets the same conservative
  treatment as Q12: no special-casing in the decision path excludes it, so the day it reaches
  `verdict.triage` as a finding with that id as `cve_id`, it is decided (and, lacking a record,
  conservatively) exactly like a CVE. That part of the OSV ingestion itself (whether to keep a
  record with no CVE alias, and the matching schema change to every exchange contract that
  validates `cve_id` against `^CVE-\\d{4}-\\d{4,}$`) is a separate, cross-pillar decision left open
  here — see the handoff note in CHANGELOG.md.
- a decommissioned asset (its CMDB item `obsolete` or `stock`, the same signal
  `verdict.assets.coverage` already reads) has its findings closed automatically instead of staying
  open forever (it is never rescanned) or being dropped (kept, not deleted, for the audit trail).
"""

from __future__ import annotations

from ngvm.models import Asset, Attribute, Finding, FindingObservation, Match, VulnRecord
from verdict.triage import CLOSED_ASSET_REASON, Triage, asset_decommissioned

SEEN = "2026-11-19T07:00:00Z"


def _asset(asset_id: str, cmdb_status: str | None = None) -> Asset:
    attrs = {
        "exposure": Attribute("open", "declared"),
        "mission_prevalence": Attribute("essential", "declared"),
        "public_wellbeing_impact": Attribute("minimal", "default", "worst case"),
        "owner": Attribute("ops-team", "declared"),
    }
    identifiers = {"cmdb": [{"status": cmdb_status}]} if cmdb_status else {}
    return Asset(
        id=f"host:{asset_id}",
        client_id="acme",
        kind="host",
        name=asset_id,
        description="",
        identifiers=identifiers,
        attributes=attrs,
        sources=["ssh"],
        first_seen=SEEN,
        last_seen=SEEN,
    )


def _finding(asset_id: str, cve: str) -> Finding:
    fo = FindingObservation("ssh", SEEN, Match("exact", "acme", "pkg", 1.0))
    return Finding(f"acme:{asset_id}:{cve}", "acme", f"host:{asset_id}", cve, "affected", [], [fo])


def _record(cve: str) -> VulnRecord:
    return VulnRecord(
        cve_id=cve, state="PUBLISHED", published=SEEN, description="", cwes=[], cvss=[],
        affected=[], adp_ssvc=None, adp_kev=None, references=[],
    )  # fmt: skip


def test_asset_decommissioned_reads_the_same_cmdb_status_as_coverage() -> None:
    assert asset_decommissioned(_asset("db01", "obsolete")) is True
    assert asset_decommissioned(_asset("db01", "stock")) is True
    assert asset_decommissioned(_asset("db01", "production")) is False
    assert asset_decommissioned(_asset("db01")) is False  # no CMDB item: never decommissioned here


def test_a_finding_of_a_decommissioned_asset_closes_automatically_not_dropped(settings, profile):
    """(a) the finding is still a real, tracked `TriageRow` — never deleted, for the audit trail
    (the hash-chained journal, Q16). (b) it is identifiable as closed, not an ordinary decision:
    `closed_reason`, TRACK, no review asked. (c) the run is not blocked: a healthy finding on a
    production asset, in the same run, is decided as usual."""
    healthy = _finding("web01", "CVE-2026-00001")
    retired = _finding("db01", "CVE-2026-00002")  # its asset is decommissioned
    records = {"CVE-2026-00001": _record("CVE-2026-00001"), "CVE-2026-00002": _record("CVE-2026-00002")}
    assets = {"host:web01": _asset("web01", "production"), "host:db01": _asset("db01", "obsolete")}

    run = Triage(settings).run(profile, records, assets, [healthy, retired])

    by_cve = {r.cve_id: r for r in run.rows}
    assert set(by_cve) == {"CVE-2026-00001", "CVE-2026-00002"}  # (c) both decided, run not blocked
    assert by_cve["CVE-2026-00001"].closed_reason == ""  # the healthy row is an ordinary decision

    closed = by_cve["CVE-2026-00002"]
    assert closed.finding_id == retired.id  # (a) kept, not deleted
    assert closed.closed_reason == "asset_decommissioned"  # (b) identifiable as closed
    assert closed.delivery_decision == "TRACK"
    assert closed.needs_review is False
    assert CLOSED_ASSET_REASON in closed.reasons
    assert run.timing["closed_assets"] == 1


def test_a_decommissioned_asset_takes_priority_over_a_missing_record(settings, profile):
    """A retired asset's finding closes even when its CVE also has no intelligence record this
    run: nothing is owed to a CVE on a machine that no longer exists, so it is not additionally
    counted as a Q12 missing-record case."""
    finding = _finding("db01", "CVE-2026-99999")  # no record collected, and its asset is retired
    assets = {"host:db01": _asset("db01", "obsolete")}

    run = Triage(settings).run(profile, {}, assets, [finding])

    assert len(run.rows) == 1 and run.rows[0].closed_reason == "asset_decommissioned"
    assert run.rows[0].missing_record is False
    assert run.timing["closed_assets"] == 1 and run.timing["without_record"] == 0
    assert finding.id not in run.undecided  # a decision, not an unresolved count
