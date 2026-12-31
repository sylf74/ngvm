# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""What the sources say of a CVE and of its remedy, kept once per CVE beside the decisions (v0.41.0).

The analyst read a decision, then looked for the vulnerability and its fix elsewhere. The CVE record holds
them more often than not (`solutions`, `workarounds`, the vendor's advisory, the fixed versions), and KEV a
description in plain words and the action asked. Nothing here is written by NGVM nor by the LLM.
"""

from __future__ import annotations

import re
from typing import Any

from ngvm.models import VulnRecord

LINKED = {"vendor-advisory": "vendor advisory", "patch": "patch", "mitigation": "mitigation"}  # best first
COMMIT = re.compile(r"[0-9a-f]{12,40}")


def fixed_in(record: VulnRecord, limit: int = 6) -> list[str]:
    """`<product> before <version>`: the end of each affected range; a commit is no version to install."""
    out: list[str] = []
    for e in record.affected:
        for v in e.versions:
            end = str(v.get("lessThan") or "")
            if v.get("status", "affected") != "affected" or end in ("", "*") or COMMIT.fullmatch(end):
                continue
            said = f"{e.product or e.vendor or 'the product'}: {end}"
            if said not in out:
                out.append(said)
    return out[:limit]


def links(record: VulnRecord, limit: int = 4) -> list[dict[str, str]]:
    found: dict[str, tuple[int, str]] = {}
    order = list(LINKED)
    for r in record.references:
        url = str(r.get("url") or "")
        tags = [t for t in order if t in (r.get("tags") or [])]
        if tags and url.startswith("https://") and url not in found:
            found[url] = (order.index(tags[0]), LINKED[tags[0]])
    ranked = sorted(found.items(), key=lambda x: x[1][0])  # stable: the record's order kept
    return [{"kind": kind, "url": url} for url, (_, kind) in ranked[:limit]]


def remedy(record: VulnRecord) -> dict[str, Any]:
    kev = record.kev or {}
    out = {
        "name": str(kev.get("vulnerabilityName") or "")[:200],
        "summary": str(kev.get("shortDescription") or "")[:1200],
        "action": str(kev.get("requiredAction") or "")[:800],
        "solution": record.solution,
        "workaround": record.workaround,
        "fixed_in": fixed_in(record),
        "links": links(record),
    }
    return {k: v for k, v in out.items() if v}


def gather(rows: list[Any], records: dict[str, VulnRecord]) -> dict[str, dict[str, Any]]:
    """The remedies of the CVEs to act on (ACT, ATTEND) of a run; TRACK ones ask for nothing now, and
    they are most of a large run."""
    wanted = {r.cve_id for r in rows if r.delivery_decision in ("ACT", "ATTEND")}
    return {c: found for c in sorted(wanted) if c in records and (found := remedy(records[c]))}
