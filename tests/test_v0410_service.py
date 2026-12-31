# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""v0.41.0: a run read piece by piece by the decision service, one deployment of a client at a time, and
"The run" that says why its figures are missing."""

from __future__ import annotations

import gzip
import hashlib
import json
from pathlib import Path

import pytest
import yaml

from ngvm.service import Problem
from verdict.service import shared, supervision
from verdict.service.shared import BadGzip, TooLarge, read_shared

from .test_verdict_service import PUBLISH, _push, _service, triage  # noqa: F401 - the fixture

ROOT = Path(__file__).resolve().parents[1]
DOC = {
    "schema": "x",
    "n": 1234567,
    "f": -12.5e3,
    "floats": [0.5, 1e-7, 12, -3.25e10, 0],
    "none": None,
    "empty": [],
    "nested": {"a": [1, {"b": 'é → \\ " \n 😀'}], "c": {}},
    "rows": [{"id": i, "reasons": ["same", "é"], "text": "é😀" * 9, "x": {"v": i % 2}} for i in range(40)],
    "last": 42,
}


@pytest.mark.parametrize("chunk", [1, 2, 3, 7, 64, 1 << 20])
@pytest.mark.parametrize("indent", [None, 2])
def test_the_document_is_the_same_wherever_it_is_cut(monkeypatch, chunk, indent) -> None:
    monkeypatch.setattr(shared, "CHUNK", chunk)
    monkeypatch.setattr(shared._Text.more, "__defaults__", (chunk,))
    for ascii_only in (True, False):
        data = json.dumps(DOC, indent=indent, ensure_ascii=ascii_only).encode()
        for body, gz in ((data, False), (gzip.compress(data), True)):
            document, sha, size = read_shared(body, gz)
            assert document == DOC and list(document) == list(DOC)
            assert (sha, size) == (hashlib.sha256(data).hexdigest(), len(data))


def test_rows_read_one_by_one_share_their_values_and_their_field_names() -> None:
    a, b = shared.loads_shared(json.dumps(DOC).encode())["rows"][:2]
    assert a["reasons"] is b["reasons"] and a["text"] is b["text"]
    assert all(x is y for x, y in zip(a, b, strict=True))  # the names too: 186,000 copies took 500 MB


@pytest.mark.parametrize(
    "bad",
    [b"", b"[]", b"{", b'{"a"', b'{"a" 1}', b'{"a": 1', b'{"a": 1,}', b'{"a": [1,]}', b'{"a": [1 2]}', b'{"a": 1} x',
     b'{"a": 1 "b": 2}', b'{"a": "x', b'{,"a": 1}', b'{1: 2}', b'{"a": "\xff"}'],
)  # fmt: skip
def test_what_is_not_json_is_refused(bad) -> None:
    with pytest.raises(ValueError):
        read_shared(bad)
    with pytest.raises(ValueError):
        read_shared(gzip.compress(bad), True)


def test_a_cut_or_a_double_gzip_and_a_document_too_large_are_refused() -> None:
    data = json.dumps(DOC).encode()
    gz = gzip.compress(data)
    for body in (gz[:-9], gz[:40], gz + gz, gz + b"x", b"not gzip"):
        with pytest.raises(BadGzip):
            read_shared(body, True)
    assert read_shared(gz, True, len(data))[2] == len(data)
    with pytest.raises(TooLarge):
        read_shared(gz, True, len(data) - 1)
    with pytest.raises(TooLarge):  # a small body that would become very large stops at the limit
        read_shared(gzip.compress(b'{"a": "' + b"x" * 50_000_000 + b'"}'), True, 1_000_000)


def test_the_service_answers_each_refusal_with_its_own_code(triage, tmp_path) -> None:  # noqa: F811
    run, path = triage
    service = _service(tmp_path, run.client.id)
    data = path.read_bytes()

    def refused(body: bytes, gz: bool) -> int:
        with pytest.raises(Problem) as e:
            service.push(run.client.id, PUBLISH, "k", body, gz)
        return int(e.value.status)

    assert refused(gzip.compress(data)[:-9], True) == 400
    assert refused(b"{", False) == 400
    assert refused(b'{"schema": "other"}', False) == 422
    service.max_bytes = 100
    assert refused(gzip.compress(data), True) == 413
    service.max_bytes = 1 << 30
    service.push(run.client.id, PUBLISH, "k", data, False)  # not compressed: the same run, the same SHA-256
    assert service.store.latest(run.client.id).digest == hashlib.sha256(data).hexdigest()
    assert service.index().document == json.loads(data)


def test_the_latest_run_is_read_ahead_of_the_first_page(triage, tmp_path) -> None:  # noqa: F811
    run, path = triage
    service = _service(tmp_path, run.client.id)
    service.warm()  # no run yet: nothing to do, no error
    assert service._indexes == {}
    receipt = _push(service, path)
    service.warm()
    assert list(service._indexes) == [receipt["id"]]


def test_a_block_without_figures_says_why() -> None:
    slow = "the decision service did not answer within 8 s"
    assert slow in supervision._triage({"findings": {}, "state": slow})
    assert "nothing to show" not in supervision._triage({"findings": {}, "state": slow})
    assert slow in supervision._detection({"figures_state": slow})
    none_yet = supervision._triage({"findings": {}, "state": supervision.NO_RUN})
    assert "no run published yet" in none_yet and "missing" not in none_yet
    assert "missing" not in supervision._triage({"findings": {"ACT": 1}, "state": ""})


def test_published_cves_are_counted_apart_from_updated_ones() -> None:
    text = supervision._watch({"new_cves_24h": 190, "changed_cves_24h": 3100})
    assert "CVEs published in 24 h" in text and "published or updated in 24 h" in text
    assert "190" in text and "3100" in text and "New CVEs" not in text


def test_one_deployment_of_a_client_at_a_time() -> None:
    class Loader(yaml.SafeLoader):
        pass

    Loader.add_multi_constructor("!", lambda loader, tag, node: None)
    jobs = yaml.load((ROOT / "templates/client-pipeline.yml").read_text(), Loader)  # noqa: S506 - a SafeLoader
    assert jobs["deploy-k8s"]["resource_group"] == "deploy"
