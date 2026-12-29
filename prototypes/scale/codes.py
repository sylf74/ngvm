# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""The decision as a table (prototype of docs/lld/scale.md §5): every combination of a CVE's inputs
(`vec`) and of a finding's context (`ctx`), decided once by the product's own SSVC tables and policy."""

from __future__ import annotations

from itertools import product
from typing import NamedTuple

from ngvm import ssvc
from verdict.policy import LEVELS, Policy, escalate

EXPLOITATION = ("none", "poc", "active")
AUTOMATABLE = ("no", "yes")
IMPACT = ("partial", "total")
EXPOSURE = ("open", "controlled", "small")
MWI = ("low", "medium", "high")
# What is uncertain. CVE: 1 automatable/impact estimated, 2 exploitation without assessment, 4 GTI
# reported or suspected. Context: 1 exposure assumed, 2 mission or well-being assumed.
VECS = 3 * 2 * 2 * 2 * 2 * 8
CTXS = 3 * 3 * 4


class Vec(NamedTuple):
    exploitation: int
    automatable: int
    impact: int
    kev: int
    epss: int  # EPSS raises a TRACK (the hysteresis is the CVE's)
    unsure: int


class Ctx(NamedTuple):
    exposure: int
    mwi: int
    assumed: int


def vec(v: Vec) -> int:
    return v.exploitation + 3 * (v.automatable + 2 * (v.impact + 2 * (v.kev + 2 * (v.epss + 2 * v.unsure))))


def ctx(c: Ctx) -> int:
    return c.exposure + 3 * (c.mwi + 3 * c.assumed)


def table(policy: Policy | None = None) -> list[tuple[int, int, int, bool, str]]:
    """(vec, ctx, level 0-2, asks a review, BOD delay) for every combination."""
    policy = policy or Policy()
    rng = policy.epss_attend_range

    def level(e: int, a: int, t: int, m: int, kev: int, is_open: bool, epss: int) -> int:
        value = rng[1] if (epss and rng) else 0.0
        out = ssvc.coordinator_decision(EXPLOITATION[e], AUTOMATABLE[a], IMPACT[t], MWI[m])
        bod = ssvc.bod_timeline(bool(kev), is_open, AUTOMATABLE[a], IMPACT[t])
        return LEVELS.index(escalate(out, bod, value, policy)[0])

    known = {k: level(*k) for k in product(range(3), (0, 1), (0, 1), range(3), (0, 1), (False, True), (0, 1))}
    rows = []
    for v in (Vec(*x) for x in product(range(3), (0, 1), (0, 1), (0, 1), (0, 1), range(8))):
        for c in (Ctx(*x) for x in product(range(3), range(3), range(4))):
            is_open = c.exposure == 0
            decided = known[(v.exploitation, v.automatable, v.impact, c.mwi, v.kev, is_open, v.epss)]
            # `Triage._decisive`: every value an uncertain input could take
            es = {v.exploitation} | ({0, 1} if v.unsure & 2 else set()) | ({2} if v.unsure & 4 else set())
            autos = (0, 1) if v.unsure & 1 else (v.automatable,)
            impacts = (0, 1) if v.unsure & 1 else (v.impact,)
            mwis = range(3) if c.assumed & 2 else (c.mwi,)
            opens = (False, True) if c.assumed & 1 else (is_open,)
            seen = {known[(e, a, t, m, v.kev, o, v.epss)] for e, a, t, m, o in product(es, autos, impacts, mwis, opens)}
            review = (v.unsure > 0 or c.assumed > 0) and len(seen) > 1
            bod = ssvc.bod_timeline(bool(v.kev), is_open, AUTOMATABLE[v.automatable], IMPACT[v.impact])
            rows.append((vec(v), ctx(c), decided, review, bod))
    return rows


def bounds(rows: list[tuple[int, int, int, bool, str]]) -> dict[int, tuple[int, int]]:
    """vec -> (lowest, highest level any context can give it)."""
    out: dict[int, tuple[int, int]] = {}
    for v, _, level, _, _ in rows:
        low, high = out.get(v, (2, 0))
        out[v] = (min(low, level), max(high, level))
    return out
