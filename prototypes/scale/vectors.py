# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""Counts the SSVC inputs of every CVE of CISA's Vulnrichment, read by the product's own code.

    git clone --depth 1 https://github.com/cisagov/vulnrichment.git
    git clone --depth 1 https://github.com/cisagov/kev-data.git
    python vectors.py vulnrichment kev-data > vectors.json

EPSS is not in it: the bounds below are a little optimistic."""

from __future__ import annotations

import csv
import json
import sys
from collections import Counter
from pathlib import Path

from ngvm.config import Settings
from verdict.engine import codes
from verdict.triage import Triage
from via.intel.record import parse_record

VENDORS = {"microsoft": "microsoft", "red hat": "redhat", "oracle": "oracle", "google": "google"}


def vendor_of(name: str) -> str:
    name = name.lower()
    if name == "linux":
        return "linux"
    return next((short for word, short in VENDORS.items() if word in name), "other")


def main() -> None:
    records, kev_data = Path(sys.argv[1]), Path(sys.argv[2])
    with (kev_data / "known_exploited_vulnerabilities.csv").open(encoding="utf-8-sig") as f:
        kev = {row["cveID"] for row in csv.DictReader(f)}
    settings = Settings()
    settings.policy = {}
    counts: Counter = Counter()
    for path in records.glob("2*/*/CVE-*.json"):
        r = parse_record(json.loads(path.read_text(encoding="utf-8")))
        if r.cve_id in kev and not r.kev:
            r.kev = {"dateAdded": ""}
        i = Triage(settings).cve_inputs(r)
        counts[(
            vendor_of((r.affected[0].vendor if r.affected else "") or ""),
            codes.EXPLOITATION.index(i.exploitation.value),
            codes.AUTOMATABLE.index(i.automatable.value),
            codes.IMPACT.index(i.technical_impact.value),
            int(r.in_kev),
        )] += 1  # fmt: skip
    bound = codes.bounds(codes.table())
    for vendor in ("", *sorted({k[0] for k in counts})):
        mine = {k: n for k, n in counts.items() if vendor in ("", k[0])}
        track = sum(n for (_, e, a, t, k), n in mine.items() if bound[codes.vec(codes.Vec(e, a, t, k, 0, 0))] == (0, 0))
        print(f"{vendor or 'all'}: {sum(mine.values())} CVEs, {track / sum(mine.values()):.1%} TRACK whatever the "
              "context", file=sys.stderr)  # fmt: skip
    rows = ",\n  ".join(json.dumps([*k, n]) for k, n in sorted(counts.items()))
    print('{"source": "CISA Vulnrichment (github.com/cisagov/vulnrichment), CC0, without EPSS",\n'
          ' "columns": ["vendor", "exploitation", "automatable", "impact", "kev", "cves"],\n'
          f' "counts": [\n  {rows}\n]}}')  # fmt: skip


if __name__ == "__main__":
    main()
