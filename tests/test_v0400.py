# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""v0.40.0: the limits of the two rules of tests/test_q12.py and tests/test_q13.py: neither may hide a real risk."""

from __future__ import annotations

import datetime as dt

import pytest

from ngvm.models import REJECTED
from verdict import downgrades
from verdict.engine.run import facts
from verdict.triage import KEPT_ACT_REASON, Triage

from .test_q12 import _finding, _record
from .test_q13 import _asset
from .test_restitution import ADMIN, needs_db, reporting_db  # noqa: F401 - fixture

CVE = "CVE-2026-00001"


def _kev():
    record = _record(CVE)
    record.kev = {"dateAdded": "2026-12-01"}
    record.adp_ssvc = {"exploitation": "active", "automatable": "yes", "technical_impact": "total"}
    return {CVE: record}


def test_a_record_not_read_does_not_lower_an_act(settings, profile):
    """Its record missing for a day, a KEV went from ACT to ATTEND, its ticket and its delay with it."""
    finding, assets = _finding("db01", CVE), {"host:db01": _asset("db01")}
    first = Triage(settings).run(profile, _kev(), assets, [finding])
    assert first.rows[0].delivery_decision == "ACT"
    triage = Triage(settings)
    triage.previous_act = downgrades.acts({"rows": [r.to_dict() for r in first.rows]})
    again = triage.run(profile, {}, assets, [finding])
    row = again.rows[0]
    assert row.delivery_decision == "ACT" and row.missing_record and row.needs_review
    assert row.review_reasons == [KEPT_ACT_REASON]
    assert downgrades.acts(None) == set()


def test_a_cve_withdrawn_by_the_cve_program_gets_no_decision(settings, profile):
    errors = [{"cve": CVE, "error": REJECTED}]
    run = Triage(settings).run(profile, {}, {"host:db01": _asset("db01")}, [_finding("db01", CVE)], errors=errors)
    assert run.rows == [] and run.ignored == errors


@pytest.mark.parametrize(("days", "level"), [(0, "ACT"), (400, "TRACK")], ids=["still-seen", "gone"])
def test_a_retired_machine_a_scan_still_sees_is_decided(settings, profile, days, level):
    """The coverage calls it `retired-but-alive`: a server forgotten in production is no reason for silence."""
    asset = _asset("db01", "obsolete")
    asset.scans = {"openvas": (dt.datetime.now(dt.UTC) - dt.timedelta(days=days)).isoformat()}
    run = Triage(settings).run(profile, _kev(), {asset.id: asset}, [_finding("db01", CVE)])
    assert run.rows[0].delivery_decision == level
    assert run.rows[0].closed_reason == ("" if level == "ACT" else "asset_decommissioned")


def test_the_two_engines_do_not_differ_on_a_retired_machine(settings, profile):
    asset, finding, triage = _asset("db01", "obsolete"), _finding("db01", CVE), Triage(settings)
    run = triage.run(profile, _kev(), {asset.id: asset}, [finding])
    _, _, rows = facts(triage, run, _kev(), {asset.id: asset}, [finding])
    assert rows[0].level is None  # not a decision of the table: not compared


@needs_db
def test_the_reporting_schema_is_created_by_several_at_once(reporting_db) -> None:  # noqa: F811
    """Two `init` at the same moment (a deployment and a run): one waits for the other, none fails."""
    from concurrent.futures import ThreadPoolExecutor

    import psycopg

    from verdict.restitution import db

    with psycopg.connect(ADMIN) as conn:
        conn.execute("DROP SCHEMA IF EXISTS ngvm CASCADE")
    with ThreadPoolExecutor(6) as pool:
        said = list(pool.map(lambda _: db.init(ADMIN, reporting_db["writer"]), range(6)))
    assert len(set(said)) == 1
