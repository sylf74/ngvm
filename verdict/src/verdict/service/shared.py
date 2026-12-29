# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""A triage document read with its repeated values shared (v0.38.6).

The rows of a run repeat what belongs to their CVE on every asset it touches: the description, the
CVSS, the assessed inputs, the rationale. Read as such, a run of 180,000 decisions took about 1.3 GB
of memory in the decision service, and its push about 1.8 GB at the peak; read here, each distinct
string, each distinct flat object (only plain values: `{"value": "poc", "source": "references"}`)
and each distinct list of a row's heavy fields is held once and referred to from every row that has
it: about 600 MB for the same run, the document unchanged.

The objects are shared, so they are read, never changed in place: the service builds its own
dictionaries for what it adds (an explanation, a card), and the tests check that a shared object
stays the same after a page is drawn.
"""

from __future__ import annotations

import json
from typing import Any

# The fields of a row whose lists repeat from one asset to another of the same CVE.
SHARED_LISTS = (
    "affected_versions", "cwes", "reasons", "review_reasons", "fixes", "assumptions", "escalations",
)  # fmt: skip
SCALARS = (str, int, float, bool, type(None))


def loads_shared(data: bytes | str) -> dict[str, Any]:
    """The JSON document, its equal strings, flat objects and row lists held once."""
    strings: dict[str, str] = {}
    flats: dict[tuple, dict[str, Any]] = {}

    def hook(obj: dict[str, Any]) -> dict[str, Any]:
        key = []
        flat = True
        for k, v in obj.items():
            if isinstance(v, str):
                v = obj[k] = strings.setdefault(v, v)
            if flat and isinstance(v, SCALARS):
                key.append((k, v.__class__, v))
            else:
                flat = False
        return flats.setdefault(tuple(key), obj) if flat else obj

    document = json.loads(data, object_hook=hook)
    rows = document.get("rows") if isinstance(document, dict) else None
    if isinstance(rows, list):
        lists: dict[tuple, list[Any]] = {}
        for row in rows:
            if not isinstance(row, dict):
                continue
            for field in SHARED_LISTS:
                value = row.get(field)
                if isinstance(value, list) and value:
                    row[field] = lists.setdefault((field, json.dumps(value, sort_keys=True)), value)
    return document


def compact(data: bytes) -> bytes:
    """A JSON document without its indentation (v0.38.6): `triage.json` is written indented for
    the people who open it, about a fifth larger than needed on the wire."""
    return json.dumps(json.loads(data), ensure_ascii=False, separators=(",", ":")).encode()
