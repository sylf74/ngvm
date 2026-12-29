# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""v0.38.6: a run of a large tenant reaches the decision service (ghc-tdp: 184,000 findings, refused
as larger than 400 MB, while the step said done)."""

from __future__ import annotations

import contextlib
import copy
import gzip
import json
import re
from pathlib import Path

import httpx

from verdict.service.shared import compact, loads_shared

from .test_verdict_service import PUBLISH, READ, _service, triage  # noqa: F401 - the fixture

ROOT = Path(__file__).resolve().parents[1]


def _spread(path: Path, assets: int) -> dict:
    """The run of the example client with each decision repeated on `assets` hosts, as a large tenant
    has it: the same CVE, its description and inputs, on many machines."""
    doc = json.loads(path.read_text())
    rows = []
    for row in doc["rows"]:
        for a in range(assets):
            r = copy.deepcopy(row)
            r["asset_id"], r["asset_id_full"] = f"host{a:03d}", f"host:host{a:03d}.example.org"
            r["finding_id"] = f"{row['cve_id']}@host{a:03d}"
            rows.append(r)
    doc["rows"] = rows
    return doc


def test_repeated_values_are_held_once_and_the_document_is_the_same(triage) -> None:  # noqa: F811
    _, path = triage
    doc = _spread(path, 30)
    data = json.dumps(doc).encode()
    shared = loads_shared(data)
    assert shared == json.loads(data)
    a, b = shared["rows"][0], shared["rows"][1]
    assert a["cve_id"] == b["cve_id"] and a["asset_id"] != b["asset_id"]
    assert a["description"] is b["description"]
    flat = [
        k
        for k, v in a.items()
        if isinstance(v, dict) and v and all(not isinstance(x, (dict, list)) for x in v.values())
    ]
    assert flat and all(a[k] is b[k] for k in flat if a[k] == b[k])  # e.g. exploitation, automatable
    lists = [k for k in ("reasons", "affected_versions", "cwes") if a.get(k)]
    assert all(a[k] is b[k] for k in lists if a[k] == b[k])
    assert loads_shared(b'{"a": {"x": 1}, "b": {"x": true}}') == {"a": {"x": 1}, "b": {"x": True}}  # 1 is not True


def test_the_pages_leave_the_shared_values_as_they_were(triage, tmp_path) -> None:  # noqa: F811
    run, path = triage
    tenant = run.client.id
    doc = _spread(path, 20)
    service = _service(tmp_path, tenant)
    receipt = service.push(tenant, PUBLISH, "k-large", gzip.compress(json.dumps(doc).encode()), True)
    assert receipt["rows"] == len(doc["rows"])
    page = service.read(tenant, READ, "decisions", {"limit": "50"})
    for item in page["items"][:10]:
        service.read(tenant, READ, f"decisions/{item['id']}", {})
    for name in ("summary", "assets", "review-queue", "triage-graph", "exposure-graph"):
        with contextlib.suppress(Exception):  # a read this run has nothing for: not what is tested
            service.read(tenant, READ, name, {})
    held = next(iter(service._indexes.values())).document
    assert json.loads(json.dumps(held))["rows"] == doc["rows"]  # nothing written into a shared value


def test_a_large_triage_is_sent_without_its_indentation(triage, monkeypatch) -> None:  # noqa: F811
    from verdict.service import client

    _, path = triage
    sent = {}

    def answer(request: httpx.Request) -> httpx.Response:
        sent["body"] = gzip.decompress(request.content)
        sent["key"] = request.headers["Idempotency-Key"]
        return httpx.Response(202, json={"id": "x", "rows": 1, "generated_at": "", "counts": {}})

    monkeypatch.setattr(client, "COMPACT_ABOVE", 0)
    client.push("http://verdict.example.org", "t", PUBLISH, path, transport=httpx.MockTransport(answer))
    written = path.read_bytes()
    assert b"\n  " in written and b"\n  " not in sent["body"] and len(sent["body"]) < len(written)
    assert json.loads(sent["body"]) == json.loads(written)
    import hashlib

    assert sent["key"] == hashlib.sha256(written).hexdigest()  # a retry of the same file is still known
    assert compact(b'{"a": [1, 2]}') == b'{"a":[1,2]}'


def test_a_refused_push_fails_the_step_and_the_limit_is_set_by_a_variable() -> None:
    daily = (ROOT / "deploy/charts/ngvm-tenant/templates/cronjob-daily.yaml").read_text()
    publish = daily.split('define "ngvm-tenant.step.publish"')[1].split("{{- end -}}")[0]
    assert "VREFUSED=1" in publish and 'if [ "$VREFUSED" -eq 1 ]; then exit 1; fi' in publish
    assert "ERROR the decision service refused the run" in publish
    assert 'nothing to publish"; exit "$VREFUSED"' in publish  # without a reporting database too
    pipeline = (ROOT / "templates/client-pipeline.yml").read_text()
    assert "--set verdict.maxMb=$NGVM_VERDICT_MAX_MB" in pipeline and "NGVM_VERDICT_MAX_MB: a number of MB" in pipeline
    import yaml

    values = yaml.safe_load((ROOT / "deploy/charts/ngvm-tenant/values.yaml").read_text())
    assert values["verdict"]["maxMb"] == 1024


def test_release_recorded() -> None:
    assert "## v0.38.6 — " in (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    hld = (ROOT / "docs" / "hld" / "00-product-strategy.md").read_text(encoding="utf-8")
    assert re.search(r"^\| v0\.38\.6( \(current\))? \|", hld, re.M)


def test_the_daily_deadline_is_a_variable() -> None:
    pipeline = (ROOT / "templates/client-pipeline.yml").read_text()
    assert '--set daily.activeDeadlineSeconds="${NGVM_K8S_DEADLINE:-21600}"' in pipeline
    check = pipeline.index("NGVM_K8S_DEADLINE: a number of seconds")
    assert check < pipeline.index("--set daily.activeDeadlineSeconds=")  # checked before helm, in every case
    assert "#         ref: v0.37.1" not in pipeline
