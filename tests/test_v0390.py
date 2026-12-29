# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""v0.39.0: the database engine beside the file engine, compared with it (docs/lld/scale.md, step 1), and
the state of the EPSS range on the CVE."""

from __future__ import annotations

import json
import re
from itertools import product
from pathlib import Path

import pytest

from ngvm import ssvc
from ngvm.config import Settings
from ngvm.models import (
    Assessed,
    Asset,
    Attribute,
    ClientProfile,
    CvssMetric,
    Finding,
    FindingObservation,
    Match,
    VulnRecord,
)
from verdict.engine import codes
from verdict.engine import run as engine
from verdict.policy import LEVELS, Policy
from verdict.triage import CveInputs, Triage

ROOT = Path(__file__).resolve().parents[1]
DAY = "2026-12-29T00:00:00+00:00"


def _triage(policy: dict | None = None) -> Triage:
    settings = Settings()
    settings.policy = policy or {}
    return Triage(settings)


def _record(cve: str, v: codes.Vec | None = None, epss: float | None = None) -> VulnRecord:
    v = v or codes.Vec(0, 0, 0, 0, 0, 0)
    return VulnRecord(
        cve, "PUBLISHED", DAY, "invented", [], [], [], None, None, [],
        kev={"dateAdded": "2026-12-01"} if v.kev else None,
        gti={"exploitation_state": "reported"} if v.unsure & 4 else None,
        epss=epss if epss is not None else (0.5 if v.epss else 0.01),
    )  # fmt: skip


def _inputs(record: VulnRecord, v: codes.Vec) -> CveInputs:
    how = "cvss-heuristic" if v.unsure & 1 else "cisa-adp"
    found = ("default" if v.exploitation == 0 else "references") if v.unsure & 2 else "cisa-adp"
    return CveInputs(
        record,
        Assessed(codes.EXPLOITATION[v.exploitation], found),
        Assessed(codes.AUTOMATABLE[v.automatable], how),
        Assessed(codes.IMPACT[v.impact], how),
        ["uncertain"] if v.unsure else [],
    )


def _asset(name: str, c: codes.Ctx) -> Asset:
    attributes = {
        "exposure": Attribute(codes.EXPOSURE[c.exposure], "default" if c.assumed & 1 else "declared"),
        "mission_prevalence": Attribute(
            ("minimal", "support", "essential")[c.mwi], "default" if c.assumed & 2 else "declared"
        ),
        "public_wellbeing_impact": Attribute("minimal", "declared"),
        "owner": Attribute("it-ops", "declared"),
    }
    return Asset(name, "big", "host", name, "invented", {}, attributes, ["tool"], DAY, DAY)


def _finding(asset: str, cve: str, score: str = "", reasons: list[str] | None = None) -> Finding:
    seen = FindingObservation(
        "tool", DAY, Match("exact", "vendor", "product", 1.0), "package", "1.0", "1.1", source_score=score
    )
    return Finding(f"big:{asset}:{cve}", "big", asset, cve, "affected", ["< 1.1"], [seen], reasons or [])


VECS = [
    v
    for v in (codes.Vec(*x) for x in product(range(3), (0, 1), (0, 1), (0, 1), (0, 1), range(8)))
    if not (v.exploitation == 2 and v.unsure & 2) and not (v.kev and v.exploitation < 2)
]
CTXS = [codes.Ctx(*x) for x in product(range(3), range(3), range(4))]


def _world(triage: Triage, vecs=VECS, ctxs=CTXS):  # noqa: ANN001, ANN202
    """Every combination of a CVE's inputs and of an asset's context, some findings with a doubt of their own."""
    records, assets, findings = {}, {}, []
    for v in vecs:
        cve = f"CVE-2099-{codes.vec(v):05d}"
        records[cve] = _record(cve, v)
        triage._inputs[cve] = _inputs(records[cve], v)
    for c in ctxs:
        assets[f"host{codes.ctx(c):02d}"] = _asset(f"host{codes.ctx(c):02d}", c)
    for n, (cve, asset) in enumerate((c, a) for c in records for a in assets):
        score = "VPR 9.4" if n % 7 == 0 else ""
        findings.append(_finding(asset, cve, score, ["version not confirmed"] if n % 11 == 0 else None))
    return records, assets, findings


def _run(triage, records, assets, findings):  # noqa: ANN001, ANN202
    return triage.run(ClientProfile("big", "Big", "2026-12-29", []), records, assets, findings)


@pytest.fixture
def db(tenant_db):
    from ngvm.db import Database
    from verdict.service.pgstore import MIGRATIONS

    base = Database(tenant_db, "verdict", MIGRATIONS)
    base.init()
    yield base
    base.close()


def _same(report: dict) -> bool:
    return not any(report["differences"][k] for k in ("missing", "level", "review", "bod"))


# -- the table -------------------------------------------------------------------------------------
def test_the_table_has_every_combination_once() -> None:
    rows = codes.table()
    assert len(rows) == len({r[:2] for r in rows}) == codes.VECS * codes.CTXS == 13824


def test_only_one_combination_of_inputs_is_track_whatever_the_context() -> None:
    """docs/lld/scale.md §3: the bound per CVE is not the base of the design."""
    sure = {v: b for v, b in codes.bounds(codes.table()).items() if v < 48}
    assert [v for v, b in sure.items() if b == (0, 0)] == [codes.vec(codes.Vec(0, 0, 0, 0, 0, 0))]


# -- the engine against the file engine ------------------------------------------------------------
@pytest.mark.parametrize(
    "policy",
    [
        None,
        {"review": "all"},
        {"escalations": {"bod_3_days_to_act": False, "epss_attend_range": None}},
        {"decision_mapping": {"track": "ATTEND"}},
    ],
)
def test_the_database_decides_every_combination_as_the_triage(db, policy) -> None:
    triage = _triage(policy)
    records, assets, findings = _world(triage)
    run = _run(triage, records, assets, findings)
    report = engine.decide(db, triage, run, records, assets, findings, workers=3, size=500)
    assert report["decided"] == len(findings) == len(VECS) * len(CTXS)
    assert _same(report), report["differences"]["examples"][:3]
    assert report["state"] == "done" and report["batches"] > 5 and report["opened"] == len(findings)


def test_a_difference_is_seen_and_named(db) -> None:
    """The comparison is not the engine agreeing with itself: a decision changed on one side shows."""
    triage = _triage()
    records, assets, findings = _world(triage, VECS[:3], CTXS[:3])
    run = _run(triage, records, assets, findings)
    row = run.rows[0]
    row.delivery_decision = "TRACK" if row.delivery_decision != "TRACK" else "ACT"
    run.rows[1].needs_review = not run.rows[1].needs_review
    run.rows[2].bod_timeline = "3 days" if run.rows[2].bod_timeline != "3 days" else "60 days"
    d = engine.decide(db, triage, run, records, assets, findings)["differences"]
    assert (d["missing"], d["level"], d["review"], d["bod"]) == (0, 1, 1, 1) and len(d["examples"]) == 3
    assert any(e["cve"] == row.cve_id and e["asset"] == row.asset_id_full for e in d["examples"])
    text = "\n".join(engine.lines({**_report(), "differences": d}))
    assert "WARN database engine: differs" in text and row.cve_id in text


def _report() -> dict:
    none = {"missing": 0, "level": 0, "review": 0, "bod": 0, "examples": []}
    return {"decided": 1, "decide_seconds": 0.1, "batches": 1, "batches_failed": 0, "seconds": 0.2, "opened": 1,
            "changed": 0, "absent": 0, "differences": none}  # fmt: skip


def test_the_tables_just_filled_have_statistics(db) -> None:
    """Without them the first run of a large tenant joined row by row: 224 s for 184,000 findings, not 1."""
    triage = _triage()
    records, assets, findings = _world(triage)
    engine.decide(db, triage, _run(triage, records, assets, findings), records, assets, findings)
    with db.tx("big") as conn:
        for table in ("decision_rule", "cve_input", "asset_context"):
            seen = conn.execute(
                "SELECT reltuples::int FROM pg_class WHERE oid = %s::regclass", (f"verdict.{table}",)
            ).fetchone()[0]
            assert seen == conn.execute(f"SELECT count(*) FROM verdict.{table}").fetchone()[0] > 0, table


# -- from one run to the next ----------------------------------------------------------------------
def test_only_what_changed_is_written(db) -> None:
    calm, hot = codes.Vec(0, 0, 0, 0, 0, 0), codes.Vec(2, 1, 1, 1, 0, 0)
    ctxs = [codes.Ctx(0, 1, 0), codes.Ctx(1, 0, 0)]

    def day(vec: codes.Vec, gone: tuple[str, str] | None = None) -> dict:
        triage = _triage()
        records, assets, findings = _world(triage, [calm, codes.Vec(1, 0, 1, 0, 0, 0)], ctxs)
        first = "CVE-2099-00000"
        records[first] = _record(first, vec)
        triage._inputs[first] = _inputs(records[first], vec)
        findings = [f for f in findings if (f.asset_ref, f.cve_id) != gone]
        return engine.decide(db, triage, _run(triage, records, assets, findings), records, assets, findings)

    one, two = day(calm), day(calm)
    assert (one["opened"], one["changed"]) == (4, 0) and (two["opened"], two["changed"], two["absent"]) == (0, 0, 0)
    three = day(hot, gone=("host03", "CVE-2099-00007"))  # the CVE is exploited, in the KEV; a finding is gone
    assert (three["opened"], three["changed"], three["absent"]) == (0, 2, 1) and _same(three)
    four = day(hot)  # it is back: the same finding, not a new one
    assert (four["opened"], four["changed"], four["absent"]) == (0, 1, 0) and _same(four)
    with db.tx("big") as conn:
        events = conn.execute("SELECT run, level_from, level_to FROM verdict.finding_event").fetchall()
        assert events == [(three["run"], 0, 2)] * 2
        assert conn.execute("SELECT count(*) FROM verdict.finding_state").fetchone()[0] == 4
        reports = conn.execute("SELECT state, report->>'changed' FROM verdict.engine_run ORDER BY id").fetchall()
    assert reports == [("done", "0"), ("done", "0"), ("done", "2"), ("done", "1")]


def test_a_finding_without_a_record_keeps_its_state(db) -> None:
    triage = _triage()
    records, assets, findings = _world(triage, VECS[:2], CTXS[:2])
    engine.decide(db, triage, _run(triage, records, assets, findings), records, assets, findings)
    lost = findings[0].cve_id
    del records[lost]
    report = engine.decide(db, triage, _run(triage, records, assets, findings), records, assets, findings)
    assert (report["undecided"], report["absent"], report["changed"]) == (2, 0, 0) and _same(report)


def test_a_failed_batch_is_tried_again_then_leaves_the_run_partial(db, monkeypatch) -> None:
    triage = _triage()
    records, assets, findings = _world(triage, VECS[:4], CTXS[:4])
    engine.decide(db, triage, _run(triage, records, assets, findings), records, assets, findings)
    fewer = findings[1:]
    broken = engine.DECIDE + ", (SELECT 1 / (%(b)s - 1))"
    monkeypatch.setattr(engine, "DECIDE", broken)
    report = engine.decide(db, triage, _run(triage, records, assets, fewer), records, assets, fewer, size=4)
    assert report["state"] == "partial" and report["batches_failed"] == 1 and report["absent"] == 0
    with db.tx("big") as conn:
        tries = conn.execute("SELECT state, tries FROM verdict.batch WHERE run = %s AND id = 1", (report["run"],))
        assert tries.fetchone() == ("failed", engine.TRIES)
        assert _stages(conn) == 0


def _stages(conn) -> int:  # noqa: ANN001
    return conn.execute(
        "SELECT count(*) FROM pg_class WHERE starts_with(relname, 'stage_') AND relkind = 'r'"
    ).fetchone()[0]


def test_two_runs_at_once_and_what_a_killed_run_left(db) -> None:
    triage = _triage()
    records, assets, findings = _world(triage, VECS[:2], CTXS[:2])
    run = _run(triage, records, assets, findings)
    with db.lock("verdict.engine:big") as mine, pytest.raises(engine.EngineError, match="another run"):
        assert mine
        engine.decide(db, triage, run, records, assets, findings)
    with db.tx("big") as conn:  # as a pod killed in the middle leaves it
        conn.execute(f"CREATE UNLOGGED TABLE verdict.{engine._stage_prefix('big')}999 (x int)")
        conn.execute(
            "INSERT INTO verdict.engine_run (tenant, generated_at, started_at, state) "
            "VALUES ('big', now(), now(), 'running')"
        )
    assert _same(engine.decide(db, triage, run, records, assets, findings))
    with db.tx("big") as conn:
        assert _stages(conn) == 0
        assert [r[0] for r in conn.execute("SELECT state FROM verdict.engine_run ORDER BY id")] == ["failed", "done"]


def test_a_tenant_sees_only_its_findings(db) -> None:
    triage = _triage()
    records, assets, findings = _world(triage, VECS[:2], CTXS[:2])
    engine.decide(db, triage, _run(triage, records, assets, findings), records, assets, findings)
    db.check_isolation()
    from verdict.engine.schema import TABLES

    for table in TABLES:
        with db.tx("other") as conn:
            assert conn.execute(f"SELECT count(*) FROM verdict.{table}").fetchone()[0] == 0, table


def test_the_most_exposed_assets_come_first() -> None:
    ctxs = {n: codes.ctx(c) for n, c in {
        "a-low": codes.Ctx(1, 0, 0), "b-high": codes.Ctx(1, 2, 0), "c-open": codes.Ctx(0, 0, 0)}.items()}  # fmt: skip
    rows = [engine.Row(a, f"c{i}") for a in ctxs for i in range(10)]
    assert engine.batches(rows, ctxs, 10) == {"c-open": 0, "b-high": 1, "a-low": 2}
    assert set(engine.batches(rows, ctxs, 100).values()) == {0}


# -- the EPSS range, on the CVE --------------------------------------------------------------------
def test_two_machines_alike_get_the_same_decision_inside_the_epss_range() -> None:
    """Monday 0.25 on host A; Wednesday 0.15, host B found: both ATTEND (A alone before v0.39.0)."""
    cve, ctx = "CVE-2099-00001", codes.Ctx(1, 1, 0)

    def day(epss: float, hosts: str, held: set[str]):  # noqa: ANN202
        triage = _triage()
        triage.epss_held = held
        record = _record(cve, epss=epss)
        triage._inputs[cve] = _inputs(record, codes.Vec(0, 0, 0, 0, 0, 0))
        return _run(triage, {cve: record}, {h: _asset(h, ctx) for h in hosts}, [_finding(h, cve) for h in hosts])

    monday = day(0.25, "A", set())
    assert monday.epss_raised == [cve] and [r.delivery_decision for r in monday.rows] == ["ATTEND"]
    wednesday = day(0.15, "AB", set(monday.epss_raised))
    assert [r.delivery_decision for r in wednesday.rows] == ["ATTEND", "ATTEND"] and wednesday.epss_raised == [cve]
    friday = day(0.09, "AB", set(wednesday.epss_raised))
    assert {r.delivery_decision for r in friday.rows} == {"TRACK"} and friday.epss_raised == []
    assert {r.delivery_decision for r in day(0.15, "AB", set()).rows} == {"TRACK"}  # never raised before


def test_the_next_run_reads_the_state_of_the_range(tmp_path) -> None:
    from verdict.downgrades import epss_held, read_previous
    from verdict.report import write_json

    triage = _triage()
    record = _record("CVE-2099-00001", epss=0.25)
    # ATTEND by its delay already: EPSS raises nothing on this finding, the CVE is above the range all the same
    triage._inputs[record.cve_id] = _inputs(record, codes.Vec(0, 0, 1, 0, 0, 0))
    run = _run(triage, {record.cve_id: record}, {"A": _asset("A", codes.Ctx(0, 1, 0))}, [_finding("A", record.cve_id)])
    assert not run.rows[0].escalations or run.rows[0].escalations[0]["rule"] != "epss"
    write_json(run, tmp_path / "triage.json")
    assert epss_held(read_previous(tmp_path / "triage.json", "big")) == {record.cve_id}
    assert epss_held({"epss_raised": [], "rows": [{"cve_id": "x", "escalations": [{"rule": "epss"}]}]}) == set()


# -- the command -----------------------------------------------------------------------------------
def test_the_command_compares_and_never_fails_on_it(tenant_db, tmp_path, monkeypatch) -> None:
    from verdict.cli import _database_engine

    triage = _triage()
    records, assets, findings = _world(triage, VECS[:5], CTXS[:5])
    run = _run(triage, records, assets, findings)
    said = "\n".join(_database_engine(triage, run, records, assets, findings, tmp_path))
    assert said.startswith("WARN database engine: no database") and not list(tmp_path.iterdir())
    monkeypatch.setenv("NGVM_DB_DSN", tenant_db)
    said = "\n".join(_database_engine(triage, run, records, assets, findings, tmp_path))
    assert "same decisions as the file engine" in said and "WARN" not in said
    assert json.loads((tmp_path / "engine.json").read_text())["schema"] == "ngvm.engine/1"
    monkeypatch.setenv("NGVM_DB_DSN", "host=127.0.0.1 port=1 dbname=x user=x password=not-a-real-password")
    said = "\n".join(_database_engine(triage, run, records, assets, findings, tmp_path))
    assert said.startswith("WARN database engine:") and "not compared" in said and "not-a-real" not in said


def test_an_unknown_engine_is_refused(monkeypatch, capsys) -> None:
    from verdict.cli import main

    monkeypatch.setenv("NGVM_ENGINE", "database")
    assert main(["run", "client.yaml"]) == 2
    assert "NGVM_ENGINE=database: one of files, both" in capsys.readouterr().err


def test_the_vector_of_a_scanner_s_exploit_is_the_triage_s(db) -> None:
    """The engine reads the inputs after a scanner's exploit has raised the exploitation (v0.31.0)."""
    triage = _triage()
    record = _record("CVE-2099-00001")
    record.cvss = [CvssMetric("3.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "CRITICAL", "cna")]
    finding = _finding("A", record.cve_id)
    finding.observations[0].exploit, finding.observations[0].source = "malware", "tenable"
    assets = {"A": _asset("A", codes.Ctx(1, 2, 2))}
    run = _run(triage, {record.cve_id: record}, assets, [finding])
    assert run.rows[0].exploitation.value == "active" and run.rows[0].delivery_decision == "ACT"
    assert _same(engine.decide(db, triage, run, {record.cve_id: record}, assets, [finding]))


# -- deployment ------------------------------------------------------------------------------------
def test_only_the_triage_reaches_the_database_and_only_with_the_engine() -> None:
    daily = (ROOT / "deploy/charts/ngvm-tenant/templates/cronjob-daily.yaml").read_text()
    guard = 'if and (eq .name "triage") (eq $root.Values.verdict.engine "both")'
    assert daily.count(guard) == 2 and daily.count("ngvm-tenant.dbEnv") == daily.count("ngvm-tenant.dbMounts") == 1
    helpers = (ROOT / "deploy/charts/ngvm-tenant/templates/_helpers.tpl").read_text()
    assert "verdict.engine both needs database.enabled" in helpers
    pipeline = (ROOT / "templates/client-pipeline.yml").read_text()
    assert "NGVM_ENGINE=both needs the tenant's database" in pipeline and "--set verdict.engine=both" in pipeline
    import yaml

    values = yaml.safe_load((ROOT / "deploy/charts/ngvm-tenant/values.yaml").read_text())
    assert values["verdict"]["engine"] == "files"


def test_the_ranks_written_in_the_database_do_not_move() -> None:
    """`level`, `bod`, `vec` and `ctx` are stored as numbers: an order changed would change their meaning."""
    assert LEVELS == ("TRACK", "ATTEND", "ACT")
    assert ssvc.BOD_TIMELINES[0] == "fix on system upgrade" and ssvc.BOD_TIMELINES[3] == "3 days"
    assert codes.vec(codes.Vec(2, 1, 1, 1, 1, 7)) == 383 and codes.ctx(codes.Ctx(2, 2, 3)) == 35
    assert codes.vec(codes.Vec(1, 0, 1, 0, 0, 0)) == 7 and codes.ctx(codes.Ctx(1, 1, 0)) == 4
    assert Policy().epss_attend_range == (0.10, 0.20)


def test_release_recorded() -> None:
    assert "## v0.39.0 — " in (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    hld = (ROOT / "docs" / "hld" / "00-product-strategy.md").read_text(encoding="utf-8")
    assert re.search(r"^\| v0\.39\.0( \(current\))? \|", hld, re.M)
