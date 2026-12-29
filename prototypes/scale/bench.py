# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""Prototype of docs/lld/scale.md: a run of N findings decided by batches inside PostgreSQL.

    NGVM_SCALE_DSN="host=... dbname=... user=... password=..." python bench.py all --findings 50000000

`user` is neither superuser nor BYPASSRLS: every table with a tenant is under row-level security, as in
the product. The database is dropped and made again. The data is invented; only the mix of the CVEs'
SSVC inputs is real (`vectors.json`, counted by `vectors.py` on CISA's public Vulnrichment)."""

from __future__ import annotations

import argparse
import contextlib
import json
import multiprocessing as mp
import os
import random
import resource
import signal
import time
from pathlib import Path

import psycopg

from ngvm.db import rls
from verdict.engine import codes

HERE = Path(__file__).parent
TENANT = "big"
BATCH = 50_000
CVES = 60_000
PER_ASSET = 460
# Invented mix of what a large company runs, by vendor of Vulnrichment
MIX = {"microsoft": 0.45, "linux": 0.20, "other": 0.20, "redhat": 0.05, "oracle": 0.05, "google": 0.05}
RESULTS: dict[str, object] = {}

# One batch: its assets, what was collected on them, their context finding by finding, the decision from
# the table, compared with what the database holds; only the differences are written.
DECIDE = """
WITH a AS (SELECT id, ctx, open_paths FROM scale.asset WHERE tenant = %(t)s AND batch = %(b)s),
seen AS MATERIALIZED (
    SELECT s.asset, s.cve, bit_or(s.source)::smallint AS sources
    FROM a JOIN scale.{stage} s ON s.asset = a.id GROUP BY 1, 2),
covered AS (  -- every path from the internet has a control that covers this CVE
    SELECT p.asset, k.cve FROM a JOIN scale.path p ON p.tenant = %(t)s AND p.asset = a.id
    JOIN scale.control_cve k ON k.tenant = %(t)s AND k.control = p.control
    GROUP BY p.asset, k.cve, a.open_paths HAVING count(*) = a.open_paths),
now AS (
    SELECT s.asset, s.cve, s.sources, c.vec, d.ctx, d.level, d.review
    FROM seen s JOIN a ON a.id = s.asset
    JOIN scale.cve c ON c.tenant = %(t)s AND c.id = s.cve
    LEFT JOIN covered v ON v.asset = s.asset AND v.cve = s.cve
    JOIN scale.decision d ON d.vec = c.vec
        AND d.ctx = a.ctx + (CASE WHEN a.ctx %% 3 = 0 AND v.cve IS NOT NULL THEN 1 ELSE 0 END)),
old AS MATERIALIZED (
    SELECT f.asset, f.cve, f.vec, f.ctx, f.level, f.sources, f.closed_run
    FROM a JOIN scale.finding f ON f.tenant = %(t)s AND f.asset = a.id),
diff AS MATERIALIZED (
    SELECT n.*, o.asset IS NULL AS is_new, o.level AS was, o.closed_run
    FROM now n LEFT JOIN old o ON o.asset = n.asset AND o.cve = n.cve
    WHERE o.asset IS NULL OR o.closed_run IS NOT NULL
       OR (o.vec, o.ctx, o.level, o.sources) IS DISTINCT FROM (n.vec, n.ctx, n.level, n.sources)),
ins AS (
    INSERT INTO scale.finding (tenant, asset, cve, opened_run, vec, ctx, level, sources, review)
    SELECT %(t)s, asset, cve, %(r)s, vec, ctx, level, sources, review FROM diff WHERE is_new
    ORDER BY asset, cve RETURNING 1),
upd AS (
    UPDATE scale.finding f SET vec = d.vec, ctx = d.ctx, level = d.level, sources = d.sources,
        review = d.review, closed_run = NULL
    FROM diff d WHERE NOT d.is_new AND f.tenant = %(t)s AND f.asset = d.asset AND f.cve = d.cve RETURNING 1),
ev AS (
    INSERT INTO scale.event SELECT %(t)s, %(r)s, asset, cve, was, level FROM diff
    WHERE NOT is_new AND (was <> level OR closed_run IS NOT NULL) RETURNING 1),
ob AS (  -- a new ACT leaves at once for dispatch, in the same transaction
    INSERT INTO scale.outbox (tenant, run, asset, cve) SELECT %(t)s, %(r)s, asset, cve FROM diff
    WHERE level = 2 AND (is_new OR was < 2 OR closed_run IS NOT NULL) RETURNING 1),
absent AS (  -- noted here, closed only at the end of the run
    INSERT INTO scale.gone SELECT %(t)s, %(r)s, o.asset, o.cve FROM old o
    LEFT JOIN seen s ON s.asset = o.asset AND s.cve = o.cve
    WHERE s.asset IS NULL AND o.closed_run IS NULL RETURNING 1),
tally AS (
    UPDATE scale.asset x SET act = n.act, attend = n.attend, track = n.track FROM (
        SELECT asset, count(*) FILTER (WHERE level = 2) act, count(*) FILTER (WHERE level = 1) attend,
            count(*) FILTER (WHERE level = 0) track FROM now GROUP BY asset) n
    WHERE x.tenant = %(t)s AND x.id = n.asset AND (x.act, x.attend, x.track) <> (n.act, n.attend, n.track)
    RETURNING 1)
SELECT (SELECT count(*) FROM now), (SELECT count(*) FROM ins), (SELECT count(*) FROM upd),
    (SELECT count(*) FROM absent), (SELECT count(*) FROM ob), (SELECT count(*) FROM ev), (SELECT count(*) FROM tally)
"""


def connect(autocommit: bool = True):
    conn = psycopg.connect(os.environ["NGVM_SCALE_DSN"], autocommit=autocommit)
    conn.execute("SELECT set_config('ngvm.tenant', %s, false)", (TENANT,))
    return conn


@contextlib.contextmanager
def timed(name: str):
    start = time.perf_counter()
    yield
    RESULTS[name] = round(time.perf_counter() - start, 2)
    print(f"{name}: {RESULTS[name]} s", flush=True)


def note(name: str, value: object) -> None:
    RESULTS[name] = value
    print(f"{name}: {value}", flush=True)


def prepare(findings: int) -> None:
    rnd = random.Random(39)
    assets = findings // (PER_ASSET - 22)
    by_vendor: dict[str, list] = {}
    for vendor, e, a, t, kev, n in json.loads((HERE / "vectors.json").read_text())["counts"]:
        by_vendor.setdefault(vendor, []).append(((e, a, t, kev), n))
    with connect() as conn:
        conn.execute((HERE / "schema.sql").read_text())
        for t in ("cve", "asset", "path", "control_cve", "finding", "event", "gone", "outbox", "batch"):
            conn.execute(rls(f"scale.{t}"))
        with conn.cursor() as cur:
            cur.executemany("INSERT INTO scale.decision VALUES (%s, %s, %s, %s, %s)", codes.table())
            vendors = rnd.choices(list(MIX), weights=list(MIX.values()), k=CVES)
            rows = []
            for i, vendor in enumerate(vendors, 1):
                values, weights = zip(*by_vendor[vendor], strict=True)
                e, a, t, kev = rnd.choices(values, weights=weights)[0]
                unsure = (rnd.random() < 0.10) | (2 if e == 0 and rnd.random() < 0.10 else 0)
                v = codes.Vec(e, a, t, kev, int(rnd.random() < 0.05), unsure)
                rows.append((TENANT, i, f"CVE-2099-{i:06d}", codes.vec(v)))
            cur.executemany("INSERT INTO scale.cve VALUES (%s, %s, %s, %s)", rows)
            assets_rows, paths = [], []
            for i in range(1, assets + 1):
                exposure = rnd.choices((0, 1, 2), weights=(5, 90, 5))[0]
                mwi = rnd.choices((0, 1, 2), weights=(30, 60, 10))[0]
                opened = rnd.choice((1, 1, 2)) if exposure == 0 else 0
                for p in range(opened):
                    paths.append((TENANT, i, p, rnd.randint(1, 20) if rnd.random() < 0.6 else None))
                assets_rows.append((TENANT, i, f"host{i:06d}", codes.ctx(codes.Ctx(exposure, mwi, 0)), opened))
            cur.executemany("INSERT INTO scale.asset (tenant, id, name, ctx, open_paths) VALUES (%s,%s,%s,%s,%s)",
                            assets_rows)  # fmt: skip
            cur.executemany("INSERT INTO scale.path VALUES (%s, %s, %s, %s)", paths)
            cover = [(TENANT, c, v) for c in range(1, 21) for v in rnd.sample(range(1, CVES + 1), CVES // 5)]
            cur.executemany("INSERT INTO scale.control_cve VALUES (%s, %s, %s)", cover)
        conn.execute("SELECT setseed(0.39)")
        # a few CVEs on nearly every machine, a long tail; 10 % of the findings seen by two tools
        conn.execute(
            f"CREATE UNLOGGED TABLE scale.raw AS SELECT asset, cve, source FROM ("
            f"SELECT g AS asset, 1 + floor({CVES} * power(random(), 2))::int AS cve, 1::smallint AS source "
            f"FROM (SELECT g, greatest(5, ({PER_ASSET} * exp(0.6 * random_normal() - 0.18))::int) n "
            f"FROM generate_series(1, {assets}) g) x, LATERAL generate_series(1, n)) y"
        )
        conn.execute("INSERT INTO scale.raw SELECT asset, cve, 2 FROM scale.raw WHERE random() < 0.10")
        conn.execute("VACUUM ANALYZE")
        note("assets", assets)
        note("collected rows, day 1", conn.execute("SELECT count(*) FROM scale.raw").fetchone()[0])


def load(source: str, stage: str) -> None:
    """The collected rows as files: out of the measure; then their load by COPY, and the stage's index."""
    path = Path(os.environ.get("NGVM_SCALE_TMP", "/tmp")) / f"{stage}.copy"
    with connect() as conn:
        with path.open("wb") as f, conn.cursor().copy(f"COPY scale.{source} TO STDOUT (FORMAT binary)") as c:
            for data in c:
                f.write(data)
        conn.execute(f"DROP TABLE scale.{source}")
        # COPY FROM is refused on a table under row-level security: a stage of one tenant, one run
        conn.execute(f"CREATE UNLOGGED TABLE scale.{stage} (asset int NOT NULL, cve int NOT NULL, source smallint)")
        copy = f"COPY scale.{stage} FROM STDIN (FORMAT binary)"
        with timed(f"load {stage}: COPY"), path.open("rb") as f, conn.cursor().copy(copy) as c:
            while data := f.read(1 << 20):
                c.write(data)
        path.unlink()
        with timed(f"load {stage}: index and statistics"):
            conn.execute(f"CREATE INDEX ON scale.{stage} (asset) INCLUDE (cve, source)")
            conn.execute(f"VACUUM ANALYZE scale.{stage}")


def plan(run: int, stage: str) -> None:
    """Batches of about 50,000 findings: whole assets, the most exposed and critical first."""
    with connect() as conn, timed(f"run {run}: batches planned"):
        conn.execute(
            f"WITH n AS (SELECT asset, count(*) n FROM scale.{stage} GROUP BY 1), "
            "o AS (SELECT a.id, sum(n.n) OVER (ORDER BY a.ctx %% 3 <> 0, -(a.ctx / 3 %% 3), a.id) AS upto "
            "FROM scale.asset a JOIN n ON n.asset = a.id) "
            "UPDATE scale.asset a SET batch = floor(o.upto / %s)::int FROM o WHERE a.id = o.id",
            (BATCH,),
        )
        conn.execute(
            "INSERT INTO scale.batch (tenant, run, id, urgency) SELECT DISTINCT tenant, %s::int, batch, batch "
            "FROM scale.asset WHERE batch IS NOT NULL", (run,)
        )  # fmt: skip
    with connect() as conn:
        conn.execute("VACUUM ANALYZE scale.asset")


def worker(run: int, stage: str, limit: int | None = None) -> None:
    sql = DECIDE.format(stage=stage)
    done = 0
    with connect(autocommit=False) as conn:
        conn.commit()
        conn.execute("SET enable_seqscan = off")  # a batch reads a thousandth of the tables
        conn.commit()
        while limit is None or done < limit:
            row = conn.execute(
                "SELECT id FROM scale.batch WHERE tenant = %s AND run = %s AND state = 'ready' "
                "ORDER BY urgency LIMIT 1 FOR UPDATE SKIP LOCKED", (TENANT, run)
            ).fetchone()  # fmt: skip
            if row is None:
                break
            start = conn.execute("SELECT clock_timestamp()").fetchone()[0]
            got = conn.execute(sql, {"t": TENANT, "r": run, "b": row[0]}).fetchone()
            conn.execute(
                "UPDATE scale.batch SET state = 'decided', read = %s, opened = %s, changed = %s, gone = %s, "
                "act = %s, started_at = %s, done_at = clock_timestamp() WHERE tenant = %s AND run = %s AND id = %s",
                (*got[:5], start, TENANT, run, row[0]),
            )
            conn.commit()
            done += 1
    if limit is None:
        print(f"  worker: {done} batches, {resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024} MB", flush=True)


def close(run: int) -> None:
    """End of the run, every batch in: what is absent everywhere is closed."""
    with connect() as conn, timed(f"run {run}: closing"):
        left = conn.execute("SELECT count(*) FROM scale.batch WHERE run = %s AND state = 'ready'", (run,)).fetchone()[0]
        assert not left, f"{left} batches left: nothing is closed"
        n = conn.execute(
            "UPDATE scale.finding f SET closed_run = %s FROM scale.gone g WHERE g.run = %s AND f.tenant = g.tenant "
            "AND f.asset = g.asset AND f.cve = g.cve AND f.closed_run IS NULL", (run, run)
        ).rowcount  # fmt: skip
    note(f"run {run}: closed", n)


def run(number: int, stage: str, workers: int, crash: bool = False) -> None:
    plan(number, stage)
    with connect() as conn:
        lsn = conn.execute("SELECT pg_current_wal_lsn()").fetchone()[0]
    with timed(f"run {number}: decided, {workers} workers"):
        ps = [mp.Process(target=worker, args=(number, stage)) for _ in range(workers)]
        for p in ps:
            p.start()
        if crash:  # one worker killed in the middle of a batch, another takes its place
            time.sleep(10)
            os.kill(ps[0].pid, signal.SIGKILL)
            ps.append(mp.Process(target=worker, args=(number, stage)))
            ps[-1].start()
        for p in ps:
            p.join()
    close(number)
    with connect() as conn:
        s = conn.execute(
            "SELECT count(*), sum(read), sum(opened), sum(changed), sum(gone), sum(act), "
            "round(avg(extract(epoch FROM done_at - started_at)), 2)::float, "
            "round(max(extract(epoch FROM done_at - started_at)), 2)::float, "
            "round(extract(epoch FROM min(done_at) - min(started_at)), 2)::float FROM scale.batch WHERE run = %s",
            (number,),
        ).fetchone()
        keys = (
            "batches",
            "read",
            "opened",
            "changed",
            "gone",
            "new_act",
            "batch_avg_s",
            "batch_max_s",
            "first_batch_s",
        )
        note(
            f"run {number}: counts",
            dict(zip(keys, map(lambda x: x if isinstance(x, float) else int(x), s), strict=True)),
        )
        note(f"run {number}: findings per second", int(s[1] / RESULTS[f"run {number}: decided, {workers} workers"]))
        curve = conn.execute(
            "SELECT extract(epoch FROM done_at - min(done_at) OVER ())::float / nullif(extract(epoch FROM "
            "max(done_at) OVER () - min(done_at) OVER ()), 0)::float, sum(act) OVER (ORDER BY done_at)::float "
            "/ nullif(sum(act) OVER (), 0)::float FROM scale.batch WHERE run = %s ORDER BY done_at", (number,)
        ).fetchall()  # fmt: skip
        note(f"run {number}: share of the new ACT out after 10/25/50 % of the time",
             [round(max((a for t, a in curve if (t or 0) <= x), default=0), 3) for x in (0.1, 0.25, 0.5)])  # fmt: skip
        wal = conn.execute("SELECT pg_wal_lsn_diff(pg_current_wal_lsn(), %s)::bigint", (lsn,)).fetchone()[0]
        note(f"run {number}: WAL GB", round(wal / 1e9, 2))


def check(stage: str, number: int) -> None:
    """The whole recomputed in one independent query, compared with what the batches wrote."""
    with connect() as conn, timed(f"run {number}: check of the whole"):
        bad = conn.execute(
            f"WITH s AS (SELECT asset, cve, bit_or(source)::smallint src FROM scale.{stage} GROUP BY 1, 2), "
            "f AS (SELECT * FROM scale.finding WHERE closed_run IS NULL) "
            "SELECT count(*) FILTER (WHERE f.asset IS NULL), count(*) FILTER (WHERE s.asset IS NULL), "
            "count(*) FILTER (WHERE f.vec <> c.vec OR f.sources <> s.src OR f.level <> d.level OR (f.ctx <> a.ctx AND "
            "NOT (f.ctx = a.ctx + 1 AND a.ctx % 3 = 0 AND NOT EXISTS (SELECT 1 FROM scale.path p WHERE p.asset = a.id "
            "AND NOT EXISTS (SELECT 1 FROM scale.control_cve k WHERE k.control = p.control AND k.cve = f.cve))))) "
            "FROM s FULL JOIN f ON f.asset = s.asset AND f.cve = s.cve LEFT JOIN scale.cve c ON c.id = s.cve "
            "LEFT JOIN scale.asset a ON a.id = s.asset LEFT JOIN scale.decision d ON d.vec = f.vec AND d.ctx = f.ctx"
        ).fetchone()
    note(f"run {number}: missing, too many, wrong", list(bad))
    assert not any(bad)


def next_day() -> None:
    """1 % of the findings gone, 1 % new, 300 CVEs and 1 % of the assets changed."""
    with connect() as conn:
        assets = conn.execute("SELECT max(id) FROM scale.asset").fetchone()[0]
        conn.execute("SELECT setseed(0.4)")
        conn.execute("CREATE UNLOGGED TABLE scale.raw2 AS SELECT * FROM scale.stage1 WHERE random() >= 0.01")
        conn.execute(
            f"INSERT INTO scale.raw2 SELECT 1 + floor(random() * {assets})::int, "
            f"1 + floor({CVES} * power(random(), 2))::int, 1 "
            "FROM generate_series(1, (SELECT count(*) / 100 FROM scale.raw2))"
        )
        conn.execute("DROP TABLE scale.stage1")
        # none -> poc on 300 CVEs taken anywhere in the popularity; support -> essential on 1 % of the assets
        conn.execute(
            "UPDATE scale.cve SET vec = vec + 1 WHERE id IN (SELECT id FROM scale.cve WHERE vec % 3 = 0 "
            "ORDER BY random() LIMIT 300)"
        )
        conn.execute("UPDATE scale.asset SET ctx = ctx + 3 WHERE ctx / 3 % 3 < 2 AND random() < 0.01")


def reads() -> None:
    queries = {
        "levels, whole tenant (counters of the assets)": "SELECT sum(act), sum(attend), sum(track) FROM scale.asset",
        "levels, whole tenant (counted)": "SELECT level, count(*) FROM scale.finding "
        "WHERE closed_run IS NULL GROUP BY 1",
        "ACT by CVE, the 50 on most assets": "SELECT f.cve, count(*) FROM scale.finding f WHERE level = 2 "
        "AND closed_run IS NULL GROUP BY 1 ORDER BY 2 DESC LIMIT 50",
        "one asset, its findings": "SELECT f.*, c.name FROM scale.finding f JOIN scale.cve c ON c.id = f.cve "
        "WHERE f.asset = 777 ORDER BY f.level DESC LIMIT 100",
        "one CVE on most assets, first 100": "SELECT a.name, f.level FROM scale.finding f JOIN scale.asset a "
        "ON a.id = f.asset WHERE f.cve = 1 ORDER BY f.level DESC LIMIT 100",
        "one decision and what explains it": "SELECT f.*, d.bod FROM scale.finding f JOIN scale.decision d "
        "USING (vec, ctx) WHERE f.asset = 777 LIMIT 1",
    }
    out = {}
    with connect() as conn:
        conn.execute("VACUUM ANALYZE scale.finding")
        for name, q in queries.items():
            times = []
            for _ in range(5):
                start = time.perf_counter()
                conn.execute(q).fetchall()
                times.append((time.perf_counter() - start) * 1000)
            out[name] = round(sorted(times)[2], 1)
        note("reads, median ms", out)
        note("sizes", {
            t: conn.execute("SELECT pg_size_pretty(pg_table_size(%s)) || ' + ' || pg_size_pretty(pg_indexes_size(%s))",
                            (f"scale.{t}", f"scale.{t}")).fetchone()[0] for t in ("finding", "stage2", "event", "asset")
        })  # fmt: skip


def kev_of_the_day() -> None:
    """Between two runs a CVE enters the KEV: its findings decided again at once, no collection."""
    with connect(autocommit=False) as conn:
        cve = conn.execute(
            "SELECT id FROM scale.cve WHERE vec / 12 % 2 = 0 AND vec % 3 = 1 ORDER BY id LIMIT 1"
        ).fetchone()[0]
        with timed("a CVE enters the KEV: its findings decided again"):
            conn.execute("UPDATE scale.cve SET vec = vec - vec %% 3 + 2 + 12 WHERE id = %s", (cve,))
            n = conn.execute(
                "WITH was AS (SELECT asset, level FROM scale.finding WHERE cve = %(c)s AND closed_run IS NULL), "
                "u AS (UPDATE scale.finding f SET vec = c.vec, level = d.level, review = d.review FROM scale.cve c, "
                "scale.decision d WHERE f.cve = %(c)s AND c.id = f.cve AND d.vec = c.vec AND d.ctx = f.ctx "
                "AND f.closed_run IS NULL RETURNING f.asset, f.level) "
                "INSERT INTO scale.event SELECT %(t)s, 2, u.asset, %(c)s, was.level, u.level "
                "FROM u JOIN was USING (asset)",
                {"c": cve, "t": TENANT},
            ).rowcount
            conn.commit()
        note("findings of that CVE", n)


def layers() -> None:
    """How many findings each layer settles, and what unknown contexts cost."""
    rows = codes.table()
    level = {(v, c): lv for v, c, lv, _, _ in rows}
    bound = codes.bounds(rows)
    with connect() as conn:
        q = "SELECT vec, ctx, count(*) FROM scale.finding WHERE closed_run IS NULL GROUP BY 1, 2"
        got = conn.execute(q).fetchall()
    total = sum(n for *_, n in got)

    def share(pick) -> float:
        return round(sum(n for v, c, n in got if pick(v, c)) / total, 4)

    note("settled by the CVE alone", share(lambda v, c: bound[v][0] == bound[v][1]))
    note("settled by the CVE, TRACK whatever the context", share(lambda v, c: bound[v] == (0, 0)))
    # asset known (exposure, mission): only an open asset still depends on the finding (paths, virtual patches)
    note("settled by the CVE and the asset", share(lambda v, c: c % 3 != 0 or level[v, c] == level[v, c + 1]))
    for name, f in {
        "contexts known": lambda c: c,
        "nothing known: worst case (open, high)": lambda c: codes.ctx(codes.Ctx(0, 2, 3)),
        "exposure known, mission unknown": lambda c: codes.ctx(codes.Ctx(c % 3, 2, 2)),
    }.items():
        counts = [0, 0, 0]
        for v, c, n in got:
            counts[level[v, f(c)]] += n
        note(f"levels, {name}", {"ACT": counts[2], "ATTEND": counts[1], "TRACK": counts[0]})


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("what", choices=("all", "layers"))
    ap.add_argument("--findings", type=int, default=1_000_000)
    ap.add_argument("--workers", type=int, default=2)
    ap.add_argument("--out", default="results.json")
    args = ap.parse_args()
    if args.what == "layers":
        return layers()
    prepare(args.findings)
    load("raw", "stage1")
    run(1, "stage1", args.workers)
    check("stage1", 1)
    next_day()
    load("raw2", "stage2")
    run(2, "stage2", args.workers, crash=True)
    check("stage2", 2)
    layers()
    reads()
    kev_of_the_day()
    Path(args.out).write_text(json.dumps(RESULTS, indent=1) + "\n")


if __name__ == "__main__":
    main()
