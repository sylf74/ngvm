# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""The table of `verdict.engine.codes` against the product: every combination a record and an asset can really have
goes through `Triage.run`, and its level, its BOD delay and its request for a review are compared. Also the
rate of `Triage.run` on this machine, the base of comparison of `bench.py`."""

from __future__ import annotations

import sys
import time
from itertools import product

from ngvm.config import Settings
from ngvm.models import (
    Assessed,
    Asset,
    Attribute,
    ClientProfile,
    Finding,
    FindingObservation,
    Match,
    VulnRecord,
)
from verdict.engine import codes
from verdict.policy import LEVELS
from verdict.triage import CveInputs, Triage

DAY = "2026-12-29T00:00:00+00:00"


def record(name: str, v: codes.Vec) -> tuple[VulnRecord, CveInputs]:
    kev = {"dateAdded": "2026-12-01"} if v.kev else None
    gti = {"exploitation_state": "reported"} if v.unsure & 4 else None
    r = VulnRecord(name, "PUBLISHED", DAY, "invented", [], [], [], None, None, [], kev=kev, gti=gti,
                   epss=0.5 if v.epss else 0.01)  # fmt: skip
    how = "cvss-heuristic" if v.unsure & 1 else "cisa-adp"
    found = ("default" if v.exploitation == 0 else "references") if v.unsure & 2 else "cisa-adp"
    return r, CveInputs(
        r,
        Assessed(codes.EXPLOITATION[v.exploitation], found),
        Assessed(codes.AUTOMATABLE[v.automatable], how),
        Assessed(codes.IMPACT[v.impact], how),
        ["uncertain"] if v.unsure else [],
    )


def asset(name: str, c: codes.Ctx) -> Asset:
    exposure = Attribute(codes.EXPOSURE[c.exposure], "default" if c.assumed & 1 else "declared")
    mission = Attribute(("minimal", "support", "essential")[c.mwi], "default" if c.assumed & 2 else "declared")
    attributes = {
        "exposure": exposure,
        "mission_prevalence": mission,
        "public_wellbeing_impact": Attribute("minimal", "declared"),
        "owner": Attribute("it-ops", "declared"),
    }
    return Asset(name, "big", "host", name, "invented", {}, attributes, ["tool"], DAY, DAY)


def main() -> int:
    settings = Settings()
    settings.policy = {}
    triage = Triage(settings)
    vecs = [codes.Vec(*x) for x in product(range(3), (0, 1), (0, 1), (0, 1), (0, 1), range(8))]
    vecs = [v for v in vecs if not (v.exploitation == 2 and v.unsure & 2) and not (v.kev and v.exploitation < 2)]
    ctxs = [codes.Ctx(*x) for x in product(range(3), range(3), range(4))]
    records, assets, findings = {}, {}, []
    for v in vecs:
        name = f"CVE-2099-{codes.vec(v):05d}"
        records[name], triage._inputs[name] = record(name, v)
    for c in ctxs:
        assets[f"host{codes.ctx(c):02d}"] = asset(f"host{codes.ctx(c):02d}", c)
    for cve in records:
        for a in assets:
            seen = FindingObservation("tool", DAY, Match("exact", "vendor", "product", 1.0), "package", "1.0", "1.1")
            findings.append(Finding(f"big:{a}:{cve}", "big", a, cve, "affected", ["< 1.1"], [seen]))
    want = {(v, c): (level, review, bod) for v, c, level, review, bod in codes.table()}
    start = time.perf_counter()
    run = triage.run(ClientProfile("big", "Big", "2026-12-29", []), records, assets, findings)
    rate = len(run.rows) / (time.perf_counter() - start)
    bad = 0
    for r in run.rows:
        expected = want[(int(r.cve_id[-5:]), int(r.asset_id[-2:]))]
        if (LEVELS.index(r.delivery_decision), r.needs_review, r.bod_timeline) != expected:
            bad += 1
            if bad < 6:
                print("differs", r.cve_id, r.asset_id, r.delivery_decision, r.needs_review, r.bod_timeline, expected)
    print(f"{len(run.rows)} combinations through Triage.run, {bad} different; {rate:,.0f} findings/s in one process")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
