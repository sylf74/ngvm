# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""A run decided by the database (docs/lld/scale.md §7), then compared with the file engine's decisions.

The inputs are those of the run just made: the CVEs' SSVC inputs, the assets' contexts, the findings read.
The decisions are not: they come from the table of `codes`, joined in SQL, batch by batch. Each finding is
loaded with what the file engine decided, only to be compared at the end; no decision is taken from it.

Batches hold whole assets, the open and most critical first; each is one transaction, and what has not
changed is not written. A finding no longer read is marked absent at the end of the run, once every batch
is in. Closing it as fixed stays the decision service's (`verdict.findings`) in this version."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any

from ngvm import ssvc
from ngvm.db import Database, DatabaseError
from ngvm.gti import gti_unconfirmed
from ngvm.models import Asset, Finding, TriageRun, VulnRecord, exposure_value

from ..explain import policy_snapshot
from ..policy import LEVELS, epss_raises
from ..triage import CveInputs, Triage, attack_path_reason, scanner_disagreement, scanner_exploits
from . import codes

BATCH = 50_000
WORKERS = 2
TRIES = 3
RUNS_KEPT = 30  # reports and batches; the findings and their events outlive them
EXAMPLES = 20
ESTIMATED = ("cvss-heuristic", "llm", "default")
# `finding_state.doubt`: a review the table cannot know of, since it comes from the finding itself
DOUBT, SCORE_AGAINST_TRACK = 1, 2


class EngineError(Exception):
    """The run cannot be decided by the database engine."""


@dataclass
class Row:
    """A finding as it is staged; `level`, `review` and `bod` are the file engine's, to compare."""

    asset: str
    cve: str
    doubt: int = 0
    level: int | None = None  # None: read, not decided (no record of the CVE)
    review: bool = False
    bod: int = 0


# -- what the run gives ---------------------------------------------------------------------------
def vec_of(inputs: CveInputs, raised: bool) -> int:
    record = inputs.record
    unsure = 1 if {inputs.automatable.source, inputs.technical_impact.source} & set(ESTIMATED) else 0
    unsure |= 2 if inputs.exploitation.source in ("default", "references") else 0
    unsure |= 4 if gti_unconfirmed(record.gti) else 0
    return codes.vec(
        codes.Vec(
            codes.EXPLOITATION.index(inputs.exploitation.value),
            codes.AUTOMATABLE.index(inputs.automatable.value),
            codes.IMPACT.index(inputs.technical_impact.value),
            int(record.in_kev),
            int(raised),
            unsure,
        )
    )


def ctx_of(asset: Asset) -> int:
    exposure, mission = asset.attr("exposure"), asset.attr("mission_prevalence")
    wellbeing = asset.attr("public_wellbeing_impact")
    assumed = (1 if exposure.assumed else 0) | (2 if mission.assumed or wellbeing.assumed else 0)
    mwi = ssvc.mission_wellbeing(mission.value, wellbeing.value)
    return codes.ctx(codes.Ctx(codes.EXPOSURE.index(exposure_value(exposure.value)), codes.MWI.index(mwi), assumed))


def facts(
    triage: Triage, run: TriageRun, records: dict[str, VulnRecord], assets: dict[str, Asset], findings: list[Finding]
) -> tuple[dict[str, int | None], dict[str, int], list[Row]]:
    """(vec per CVE, ctx per asset, the findings) of the run."""
    exploits = scanner_exploits(findings)
    inputs: dict[str, CveInputs] = {}
    vecs: dict[str, int | None] = {}
    decided = {r.finding_id: r for r in run.rows}
    everything = triage.policy.review == "all"
    rows = []
    for f in findings:
        if f.cve_id not in vecs:
            record = records.get(f.cve_id)
            if record is None:
                vecs[f.cve_id] = None
            else:  # read from the triage's memory: nothing is assessed nor asked to the LLM again
                inputs[f.cve_id] = triage.with_exploit(triage.cve_inputs(record), exploits.get(f.cve_id))
                raised = epss_raises(record.epss, triage.policy, f.cve_id in triage.epss_held)
                vecs[f.cve_id] = vec_of(inputs[f.cve_id], raised)
        row = decided.get(f.id)
        # Q12 (DAT gap analysis): a finding without a record this run now has a row too (a
        # conservative ATTEND, `verdict.triage._missing_record_row`), but no CveInputs were computed
        # for it (no record to read them from): read, not decided, same as before Q12 for this engine.
        # Nor is the finding of a decommissioned asset: closed by the CMDB, not by the table of decisions.
        if row is None or f.cve_id not in inputs or row.closed_reason:
            rows.append(Row(f.asset_ref, f.cve_id))
            continue
        asset, got = assets[f.asset_ref], inputs[f.cve_id]
        doubt = DOUBT if f.review_reasons or attack_path_reason(asset, got.exploitation.value) else 0
        if everything and (got.review_reasons or any(asset.attr(a).assumed for a in ASKED)):
            doubt |= DOUBT
        doubt |= SCORE_AGAINST_TRACK if scanner_disagreement(f, "TRACK") else 0
        rows.append(
            Row(f.asset_ref, f.cve_id, doubt, LEVELS.index(row.delivery_decision), row.needs_review,
                ssvc.BOD_TIMELINES.index(row.bod_timeline))
        )  # fmt: skip
    return vecs, {a.id: ctx_of(a) for a in assets.values()}, rows


ASKED = ("exposure", "mission_prevalence", "public_wellbeing_impact", "owner")


def batches(rows: list[Row], ctxs: dict[str, int], size: int) -> dict[str, int]:
    """asset -> its batch: whole assets, about `size` findings, the open then the most critical first."""
    counts = Counter(r.asset for r in rows)
    out, batch, held = {}, 0, 0
    for asset in sorted(counts, key=lambda a: (ctxs[a] % 3 != 0, -(ctxs[a] // 3 % 3), a)):
        if held and held + counts[asset] > size:
            batch, held = batch + 1, 0
        out[asset] = batch
        held += counts[asset]
    return out


# -- the database ---------------------------------------------------------------------------------
DECIDE = """
WITH now AS (
    SELECT s.asset, s.cve, s.doubt, c.vec, a.ctx, r.level,
        (r.review OR s.doubt & 1 > 0 OR (s.doubt & 2 > 0 AND r.level = 0)) AS review
    FROM verdict.{stage} s
    JOIN verdict.asset_context a ON a.tenant = %(t)s AND a.id = s.asset
    JOIN verdict.cve_input c ON c.tenant = %(t)s AND c.id = s.cve
    JOIN verdict.decision_rule r ON r.tenant = %(t)s AND r.policy = %(p)s AND r.vec = c.vec AND r.ctx = a.ctx
    WHERE s.batch = %(b)s AND s.level IS NOT NULL),
diff AS MATERIALIZED (
    SELECT n.*, f.level AS was, f.asset IS NULL AS is_new
    FROM now n LEFT JOIN verdict.finding_state f ON f.tenant = %(t)s AND f.asset = n.asset AND f.cve = n.cve
    WHERE f.asset IS NULL OR f.absent_run IS NOT NULL
       OR (f.policy, f.vec, f.ctx, f.level, f.doubt, f.review)
          IS DISTINCT FROM (%(p)s, n.vec, n.ctx, n.level, n.doubt, n.review)),
opened AS (
    INSERT INTO verdict.finding_state (tenant, asset, cve, policy, opened_run, vec, ctx, level, doubt, review)
    SELECT %(t)s, asset, cve, %(p)s, %(r)s, vec, ctx, level, doubt, review FROM diff WHERE is_new
    ORDER BY asset, cve RETURNING 1),
changed AS (
    UPDATE verdict.finding_state f SET policy = %(p)s, absent_run = NULL, vec = d.vec, ctx = d.ctx,
        level = d.level, doubt = d.doubt, review = d.review
    FROM diff d WHERE NOT d.is_new AND f.tenant = %(t)s AND f.asset = d.asset AND f.cve = d.cve RETURNING 1),
moved AS (
    INSERT INTO verdict.finding_event (tenant, run, asset, cve, level_from, level_to)
    SELECT %(t)s, %(r)s, asset, cve, was, level FROM diff WHERE NOT is_new AND was <> level RETURNING 1)
SELECT (SELECT count(*) FROM opened), (SELECT count(*) FROM changed), (SELECT count(*) FROM moved)
"""


def _policy(conn: Any, tenant: str, triage: Triage) -> int:
    """The id of the policy's table, written the first time this policy (or this code's rules) is met."""
    rows = codes.table(triage.policy)
    snapshot = policy_snapshot(triage.policy)
    digest = hashlib.sha256(json.dumps([snapshot, rows], sort_keys=True).encode()).hexdigest()
    found = conn.execute(
        "SELECT id FROM verdict.engine_policy WHERE tenant = %s AND digest = %s", (tenant, digest)
    ).fetchone()
    if found:
        return found[0]
    pid = conn.execute(
        "INSERT INTO verdict.engine_policy (tenant, digest, snapshot) VALUES (%s, %s, %s) RETURNING id",
        (tenant, digest, json.dumps(snapshot)),
    ).fetchone()[0]
    with conn.cursor() as cur:
        cur.executemany(
            "INSERT INTO verdict.decision_rule (tenant, policy, vec, ctx, level, review, bod) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s)",
            [(tenant, pid, v, c, lv, rv, ssvc.BOD_TIMELINES.index(bod)) for v, c, lv, rv, bod in rows],
        )
    return pid


def _keys(conn: Any, tenant: str, table: str, name: str, code: str, values: dict[str, int | None]) -> dict[str, int]:
    """name -> integer key in `table`, new names added, codes brought up to date. A CVE without a record
    this time keeps the code it had."""
    names, coded = list(values), list(values.values())
    given = "unnest(%s::text[], %s::smallint[]) AS n(name, code)"
    conn.execute(
        f"INSERT INTO verdict.{table} (tenant, {name}, {code}) SELECT %s, n.name, n.code FROM {given} "  # noqa: S608  # nosec B608
        f"WHERE NOT EXISTS (SELECT 1 FROM verdict.{table} x WHERE x.tenant = %s AND x.{name} = n.name)",
        (tenant, names, coded, tenant),
    )
    conn.execute(
        f"UPDATE verdict.{table} x SET {code} = n.code FROM {given} WHERE x.tenant = %s AND x.{name} = n.name "  # noqa: S608  # nosec B608
        f"AND n.code IS NOT NULL AND x.{code} IS DISTINCT FROM n.code",
        (names, coded, tenant),
    )
    rows = conn.execute(
        f"SELECT x.{name}, x.id FROM verdict.{table} x WHERE x.tenant = %s AND x.{name} = ANY(%s)",  # noqa: S608  # nosec B608
        (tenant, names),
    )
    return dict(rows.fetchall())


def _stage_prefix(tenant: str) -> str:
    return f"stage_{hashlib.sha256(tenant.encode()).hexdigest()[:10]}_"


def _drop_stages(conn: Any, tenant: str) -> None:
    """The stage tables of this tenant's runs that were killed. Called under the tenant's lock."""
    left = conn.execute(
        "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
        "WHERE n.nspname = 'verdict' AND c.relkind = 'r' AND starts_with(c.relname, %s)",
        (_stage_prefix(tenant),),
    ).fetchall()
    for (name,) in left:
        conn.execute(f"DROP TABLE verdict.{name}")


def _load(conn: Any, stage: str, rows: list[Row], asset: dict[str, int], cve: dict[str, int], plan: dict[str, int]):
    # COPY FROM is refused on a table under row-level security: a table of one tenant and one run, without
    # a column `tenant`, owned by the application's role and dropped at the end
    conn.execute(
        f"CREATE UNLOGGED TABLE verdict.{stage} (batch integer NOT NULL, asset integer NOT NULL, "
        "cve integer NOT NULL, doubt smallint NOT NULL, level smallint, review boolean NOT NULL, bod smallint NOT NULL)"
    )
    with conn.cursor() as cur, cur.copy(f"COPY verdict.{stage} FROM STDIN") as out:
        for r in rows:
            out.write_row((plan[r.asset], asset[r.asset], cve[r.cve], r.doubt, r.level, r.review, r.bod))
    conn.execute(f"CREATE UNIQUE INDEX ON verdict.{stage} (batch, asset, cve)")
    conn.execute(f"CREATE INDEX ON verdict.{stage} (asset, cve)")
    conn.execute(f"ANALYZE verdict.{stage}")


def _work(db: Database, tenant: str, run: int, policy: int, stage: str, stop: threading.Event) -> None:
    """Take batches until none is ready. A batch that fails is tried again, three times at most."""
    import psycopg

    sql = DECIDE.format(stage=stage)
    while not stop.is_set():
        batch = None
        try:
            with db.tx(tenant) as conn:
                row = conn.execute(
                    "SELECT id FROM verdict.batch WHERE tenant = %s AND run = %s AND state = 'ready' "
                    "ORDER BY id LIMIT 1 FOR UPDATE SKIP LOCKED",
                    (tenant, run),
                ).fetchone()
                if row is None:
                    return
                batch = row[0]
                given = {"t": tenant, "r": run, "p": policy, "b": batch}
                opened, changed = conn.execute(sql, given).fetchone()[:2]
                conn.execute(
                    "UPDATE verdict.batch SET state = 'decided', opened = %s, changed = %s, "
                    "done_at = clock_timestamp() WHERE tenant = %s AND run = %s AND id = %s",
                    (opened, changed, tenant, run, batch),
                )
        except (psycopg.Error, DatabaseError):
            if batch is None:
                stop.set()
                raise
            with db.tx(tenant) as conn:
                conn.execute(
                    "UPDATE verdict.batch SET tries = tries + 1, "
                    "state = CASE WHEN tries + 1 >= %s THEN 'failed' ELSE state END "
                    "WHERE tenant = %s AND run = %s AND id = %s AND state = 'ready'",
                    (TRIES, tenant, run, batch),
                )


def _compare(conn: Any, tenant: str, stage: str, policy: int) -> dict[str, Any]:
    """The decisions written against the file engine's: what differs, and the first examples."""
    source = (
        f"FROM verdict.{stage} s LEFT JOIN verdict.finding_state f ON f.tenant = %(t)s AND f.asset = s.asset "  # noqa: S608  # nosec B608
        "AND f.cve = s.cve AND f.absent_run IS NULL LEFT JOIN verdict.decision_rule r ON r.tenant = %(t)s "
        "AND r.policy = %(p)s AND r.vec = f.vec AND r.ctx = f.ctx "
    )
    what = {"t": tenant, "p": policy}
    missing, level, review, bod = conn.execute(
        "SELECT count(*) FILTER (WHERE f.asset IS NULL), count(*) FILTER (WHERE f.level <> s.level), "
        "count(*) FILTER (WHERE f.review <> s.review), count(*) FILTER (WHERE r.bod <> s.bod) "
        f"{source} WHERE s.level IS NOT NULL",
        what,
    ).fetchone()
    examples = conn.execute(
        "SELECT c.cve, a.asset, s.level, f.level, s.review, f.review, s.bod, r.bod, f.vec, f.ctx "
        f"{source} JOIN verdict.cve_input c ON c.tenant = %(t)s AND c.id = s.cve "
        "JOIN verdict.asset_context a ON a.tenant = %(t)s AND a.id = s.asset WHERE s.level IS NOT NULL "
        "AND (f.asset IS NULL OR f.level <> s.level OR f.review <> s.review OR r.bod <> s.bod) "
        f"ORDER BY s.level DESC, c.cve, a.asset LIMIT {EXAMPLES}",
        what,
    ).fetchall()

    def said(level: int | None, review: bool | None, bod: int | None) -> dict[str, Any] | None:
        if level is None:
            return None
        return {"level": LEVELS[level], "review": review, "bod": ssvc.BOD_TIMELINES[bod]}

    return {
        "missing": missing, "level": level, "review": review, "bod": bod,
        "examples": [
            {"cve": c, "asset": a, "files": said(l1, r1, b1), "database": said(l2, r2, b2), "vec": v, "ctx": x}
            for c, a, l1, l2, r1, r2, b1, b2, v, x in examples
        ],
    }  # fmt: skip


def decide(
    db: Database,
    triage: Triage,
    run: TriageRun,
    records: dict[str, VulnRecord],
    assets: dict[str, Asset],
    findings: list[Finding],
    workers: int = WORKERS,
    size: int = BATCH,
) -> dict[str, Any]:
    """Decide the run in the database and compare; the report, also kept in `verdict.engine_run`."""
    tenant, clock = run.client.id, time.monotonic()
    vecs, ctxs, rows = facts(triage, run, records, assets, findings)
    with db.lock(f"verdict.engine:{tenant}") as mine:
        if not mine:
            raise EngineError("another run of this tenant is being decided by the database engine")
        with db.tx(tenant) as conn:
            _drop_stages(conn, tenant)
            conn.execute("UPDATE verdict.engine_run SET state = 'failed' WHERE tenant = %s AND state = 'running'",
                         (tenant,))  # fmt: skip
            rid = conn.execute(
                "INSERT INTO verdict.engine_run (tenant, generated_at, started_at, state) "
                "VALUES (%s, %s, %s, 'running') RETURNING id",
                (tenant, run.generated_at, dt.datetime.now(dt.UTC)),
            ).fetchone()[0]
        stage = f"{_stage_prefix(tenant)}{rid}"
        try:
            report = _decide(db, tenant, rid, stage, triage, vecs, ctxs, rows, workers, size)
        except BaseException:
            with db.tx(tenant) as conn:
                conn.execute(
                    "UPDATE verdict.engine_run SET state = 'failed' WHERE tenant = %s AND id = %s", (tenant, rid)
                )
                _drop_stages(conn, tenant)
            raise
        report["seconds"] = round(time.monotonic() - clock, 1)
        with db.tx(tenant) as conn:
            _drop_stages(conn, tenant)
            conn.execute(
                "UPDATE verdict.engine_run SET state = %s, ended_at = %s, report = %s WHERE tenant = %s AND id = %s",
                (report["state"], dt.datetime.now(dt.UTC), json.dumps(report), tenant, rid),
            )
            conn.execute(
                "DELETE FROM verdict.batch WHERE tenant = %s AND run <= %s - %s", (tenant, rid, RUNS_KEPT)
            )  # fmt: skip
            conn.execute(
                "DELETE FROM verdict.engine_run WHERE tenant = %s AND id <= %s - %s", (tenant, rid, RUNS_KEPT)
            )  # fmt: skip
    return report


def _decide(
    db: Database, tenant: str, rid: int, stage: str, triage: Triage, vecs: dict[str, int | None],
    ctxs: dict[str, int], rows: list[Row], workers: int, size: int,
) -> dict[str, Any]:  # fmt: skip
    plan = batches(rows, ctxs, size)
    with db.tx(tenant) as conn:
        policy = _policy(conn, tenant, triage)
        cve = _keys(conn, tenant, "cve_input", "cve", "vec", vecs)
        asset = _keys(conn, tenant, "asset_context", "asset", "ctx", ctxs)
        # Without statistics PostgreSQL takes tables just filled for empty ones and joins them row by row: the
        # first run of 184,000 findings took 224 s. A sample, a few milliseconds.
        for table in ("decision_rule", "cve_input", "asset_context", "finding_state"):
            conn.execute(f"ANALYZE verdict.{table}")
        _load(conn, stage, rows, asset, cve, plan)
        count = Counter(plan[r.asset] for r in rows)
        with conn.cursor() as cur:
            cur.executemany(
                "INSERT INTO verdict.batch (tenant, run, id, findings) VALUES (%s, %s, %s, %s)",
                [(tenant, rid, b, n) for b, n in sorted(count.items())],
            )
    start, stop = time.monotonic(), threading.Event()
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        for future in [pool.submit(_work, db, tenant, rid, policy, stage, stop) for _ in range(max(1, workers))]:
            future.result()
    seconds = time.monotonic() - start
    with db.tx(tenant) as conn:
        done, failed, opened, changed = conn.execute(
            "SELECT count(*) FILTER (WHERE state = 'decided'), count(*) FILTER (WHERE state <> 'decided'), "
            "coalesce(sum(opened), 0), coalesce(sum(changed), 0) FROM verdict.batch WHERE tenant = %s AND run = %s",
            (tenant, rid),
        ).fetchone()
        absent = 0
        if not failed:  # a run short of a batch says nothing of what is absent
            absent = conn.execute(
                "UPDATE verdict.finding_state f SET absent_run = %s WHERE f.tenant = %s AND f.absent_run IS NULL "  # noqa: S608  # nosec B608
                f"AND NOT EXISTS (SELECT 1 FROM verdict.{stage} s WHERE s.asset = f.asset AND s.cve = f.cve)",
                (rid, tenant),
            ).rowcount
        differences = _compare(conn, tenant, stage, policy)
    decided = sum(r.level is not None for r in rows)
    return {
        "schema": "ngvm.engine/1",
        "run": rid,
        "state": "partial" if failed else "done",
        "findings": len(rows),
        "decided": decided,
        "undecided": len(rows) - decided,
        "batches": done,
        "batches_failed": failed,
        "opened": int(opened),
        "changed": int(changed),
        "absent": absent,
        "decide_seconds": round(seconds, 2),
        "differences": differences,
    }


def lines(report: dict[str, Any]) -> list[str]:
    """The report in the run's log; the WARN lines are kept with the step (v0.34.1)."""
    d = report["differences"]
    out = [
        f"  database engine: {report['decided']} findings decided in {report['decide_seconds']} s "
        f"({report['batches']} batches, {report['seconds']} s in all), {report['opened']} opened, "
        f"{report['changed']} changed, {report['absent']} absent"
    ]
    if report["batches_failed"]:
        out.append(f"WARN database engine: {report['batches_failed']} batches failed, nothing marked absent")
    if not any(d[k] for k in ("missing", "level", "review", "bod")):
        out.append("  database engine: same decisions as the file engine")
        return out
    out.append(
        f"WARN database engine: differs from the file engine on {d['level']} levels, {d['review']} reviews, "
        f"{d['bod']} BOD delays, {d['missing']} findings missing (the file engine's decisions are the run's)"
    )
    for e in d["examples"][:5]:
        out.append(f"  {e['cve']} {e['asset']}: files {e['files']}, database {e['database']}")
    return out
