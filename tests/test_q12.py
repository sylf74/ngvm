# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""Q12 (DAT gap analysis, §5.3/§12.6): a CVE detected by a scanner but without an intelligence
record (CVE/EPSS/KEV not collected this run: an external base not yet refreshed, a source
unreachable, or the CVE too recent) used to be silently dropped — added to `run.errors`/
`run.undecided`, no `TriageRow`, invisible in every decision, dashboard, triage page and alert.

The PO's decision: publish the finding with a conservative default (ATTEND) and an explicit
reason, without blocking the run. This module shows the fix end to end:
- a missing-record CVE now gets a tracked, conservative decision instead of being ignored;
- the run still completes normally, alongside other findings that do have a record;
- that decision is identifiable as conservative (`missing_record`, delivery ATTEND, an explicit
  `review_reasons` entry), for dashboards, reports and the analysts' chat alike.
"""

from __future__ import annotations

from ngvm.models import Asset, Attribute, Finding, FindingObservation, Match, VulnRecord
from verdict.triage import MISSING_RECORD_REASON, Triage

SEEN = "2026-11-19T07:00:00Z"


def _asset(asset_id: str) -> Asset:
    attrs = {
        "exposure": Attribute("open", "declared"),
        "mission_prevalence": Attribute("essential", "declared"),
        "public_wellbeing_impact": Attribute("minimal", "default", "worst case"),
        "owner": Attribute("ops-team", "declared"),
    }
    return Asset(
        id=f"host:{asset_id}",
        client_id="acme",
        kind="host",
        name=asset_id,
        description="",
        identifiers={},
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


def test_a_cve_without_a_record_is_a_conservative_decision_not_a_silence(settings, profile):
    """(a) a CVE a scanner found, with no intelligence record this run, is no longer just
    `undecided`/an error count: it gets a real, tracked TriageRow. (b) the run still completes
    normally alongside a healthy finding that does have a record. (c) the row is identifiable as
    conservative: `missing_record`, `delivery_decision == "ATTEND"`, an explicit review reason."""
    healthy = _finding("web01", "CVE-2026-00001")
    unknown = _finding("db01", "CVE-2026-99999")  # no record collected this run
    records = {"CVE-2026-00001": _record("CVE-2026-00001")}
    assets = {"host:web01": _asset("web01"), "host:db01": _asset("db01")}

    run = Triage(settings).run(profile, records, assets, [healthy, unknown])

    by_cve = {r.cve_id: r for r in run.rows}
    # (b) the run is not blocked: both findings got a row, the healthy one decided as usual.
    assert set(by_cve) == {"CVE-2026-00001", "CVE-2026-99999"}
    assert by_cve["CVE-2026-00001"].missing_record is False

    conservative = by_cve["CVE-2026-99999"]
    # (a) no longer silently ignored: a real row, not just a count.
    assert conservative.finding_id == unknown.id
    # (c) identifiable as conservative, with an explicit, traceable reason.
    assert conservative.missing_record is True
    assert conservative.delivery_decision == "ATTEND"
    assert conservative.needs_review is True
    assert MISSING_RECORD_REASON in conservative.review_reasons
    assert MISSING_RECORD_REASON in conservative.reasons
    assert conservative.cvss is None and conservative.epss is None and conservative.in_kev is False

    # still counted, for audit/traceability (not simply "undecided" without a decision).
    assert unknown.id in run.undecided
    assert run.timing["without_record"] == 1
    assert {e["cve"]: e["error"] for e in run.errors} == {"CVE-2026-99999": "no vulnerability record for 1 finding(s)"}


def test_the_conservative_row_reaches_the_alert_mechanism_like_any_decision(settings, profile):
    """ "+ alerte" (PO decision): no change needed in `via/alert/kinds.py` or `inventory.py` — a
    conservative row is an ordinary row with `delivery_decision == "ATTEND"`, `asset_id_full` and
    `cve_id` set, so `inventory.for_watch()` already folds it into `decisions` exactly like any other
    decided row, and `kinds.classify()` already treats it exactly like a non-KEV, low-EPSS ATTEND
    decision (the same `information` kind a healthy ATTEND row with no KEV/high EPSS would get):
    drafted, and mailed by default (`alerts.mail_kinds` unset mails every kind)."""
    from via.alert import inventory, kinds

    finding = _finding("db01", "CVE-2026-99999")
    assets = {"host:db01": _asset("db01")}
    run = Triage(settings).run(profile, {}, assets, [finding])
    triage_doc = {"rows": [r.to_dict() for r in run.rows]}

    _, compact = inventory.for_watch({}, {}, triage_doc)
    assert compact["decisions"] == {"host:db01": {"CVE-2026-99999": "ATTEND"}}

    decisions = {("host:db01", "CVE-2026-99999"): "ATTEND"}
    facts = {"decision": decisions[("host:db01", "CVE-2026-99999")], "kev": False, "epss": None, "cvss": None}
    kind = kinds.classify(facts)
    assert kind.kind == "information" and kind.triaged is True  # same as any non-KEV, low-EPSS ATTEND
    mailed, why = kinds.mail_decision(type("A", (), {"kind": kind, "product_matches": []})(), profile)
    assert mailed and why == "kind information"  # alerts.mail_kinds unset: every kind is mailed


def test_the_relaunch_is_automatic_at_the_next_run_with_no_extra_state(settings, profile):
    """A record arriving before the next run (shared service refreshed, source reachable again)
    is retried normally: no extra persistence is needed for Q12, the existing per-run collection
    is enough — the finding is re-triaged like any other as soon as `records` carries its CVE."""
    finding = _finding("db01", "CVE-2026-99999")
    assets = {"host:db01": _asset("db01")}

    first = Triage(settings).run(profile, {}, assets, [finding])
    assert first.rows[0].missing_record is True and first.rows[0].delivery_decision == "ATTEND"

    second = Triage(settings).run(profile, {"CVE-2026-99999": _record("CVE-2026-99999")}, assets, [finding])
    assert second.rows[0].missing_record is False
    assert second.undecided == [] and second.timing["without_record"] == 0
