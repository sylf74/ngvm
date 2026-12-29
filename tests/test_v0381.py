# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""v0.38.1: only some hosts of a source (SentinelOne, Orca), and the Orca Security connector."""

from __future__ import annotations

import json
import re
from pathlib import Path

import httpx
import pytest

ROOT = Path(__file__).resolve().parents[1]


# -- the host filter ---------------------------------------------------------------------------------------
def test_hosts_with_wildcards() -> None:
    from detect import hostfilter

    pats = hostfilter.parse({"hosts": ["slvcfngvm0*", "SLAZ?GVM01"]}, "x")
    assert pats == ["slvcfngvm0*", "slaz?gvm01"]
    assert hostfilter.matches(["slvcfngvm03.vcf.example.org", "slvcfngvm03"], pats)
    assert hostfilter.matches(["slazngvm01"], pats)
    assert not hostfilter.matches(["slvcfweb01"], pats)
    assert hostfilter.matches(["anything"], [])
    for bad in ("slv cf", 3, ["a b"]):
        with pytest.raises(ValueError, match="hosts"):
            hostfilter.parse({"hosts": bad if isinstance(bad, list) else [bad]}, "x")


# -- SentinelOne: groups and hosts ------------------------------------------------------------------------
def _s1(tmp_path, **more):
    from detect.sentinelone import SentinelOneClient, SentinelOneConfig

    token = tmp_path / "s1"
    token.write_text("t")
    cfg = SentinelOneConfig.from_dict({"url": "https://s1.example.org", "token_file": str(token), **more})
    asked: list[httpx.Request] = []

    def answer(request: httpx.Request) -> httpx.Response:
        asked.append(request)
        if request.url.path.endswith("/agents"):
            names = ["slvcfngvm01.example.org", "slvcfngvm02", "slvcfweb01", "laptop-42"]
            data = [{"id": str(i + 1), "computerName": n, "osName": "Linux"} for i, n in enumerate(names)]
            return httpx.Response(200, json={"data": data, "pagination": {"nextCursor": None}})
        return httpx.Response(200, json={"data": [{"name": "openssl", "version": "3.0.7"}]})

    return cfg, SentinelOneClient(cfg, httpx.MockTransport(answer), sleep=lambda _s: None), asked


def test_sentinelone_keeps_the_hosts_and_reads_only_their_applications(tmp_path) -> None:
    from detect.sentinelone import fetch

    cfg, client, asked = _s1(tmp_path, hosts=["slvcfngvm0*"], group_ids=["111"])
    logs: list[str] = []
    found = fetch(cfg, "lab", client, log=logs.append)
    assert sorted(o.name for o in found.observations) == ["slvcfngvm01", "slvcfngvm02"]
    assert found.skipped["agent outside `hosts`"] == 2
    assert "groupIds=111" in str(asked[0].url)
    assert sum(1 for r in asked if r.url.path.endswith("/applications")) == 2  # not for the 2 left out
    assert "2 outside `hosts`" in logs[-1]


def test_sentinelone_hosts_matching_nothing_fail(tmp_path) -> None:
    from detect.sentinelone import SentinelOneError, fetch

    cfg, client, _ = _s1(tmp_path, hosts=["nothere*"])
    with pytest.raises(SentinelOneError, match=r"matched none of the 4 agents seen \(laptop-42, "):
        fetch(cfg, "lab", client, log=lambda _m: None)
    with pytest.raises(ValueError, match="numeric ids"):
        _s1(tmp_path, group_ids=["abc"])


# -- Orca ----------------------------------------------------------------------------------------------------
def _v(x):
    return {"value": x}


MACHINES = [
    {"id": "1", "asset_unique_id": "AzureComputeVm_a", "type": "AzureComputeVm", "name": "slazngvm01",
     "last_seen": "2026-12-29T06:00:00Z",
     "data": {"Hostname": _v("slazngvm01"), "PrivateIps": _v(["10.20.0.4"]), "PublicIps": _v(["198.51.100.7"]),
              "DistributionName": _v("Rocky Linux"), "DistributionVersion": _v("9.5"), "Tags": _v({"env": "lab"})}},
    {"id": "2", "asset_unique_id": "AzureComputeVm_b", "type": "AzureComputeVm", "name": "slazngvm02",
     "data": {"Hostname": _v("slazngvm02"), "PrivateIps": _v(["10.20.0.5"])}},
    {"id": "3", "asset_unique_id": "AzureComputeVm_c", "type": "AzureComputeVm", "name": "prod-db-01",
     "data": {"Hostname": _v("prod-db-01")}},
]  # fmt: skip
VULNS = [
    {"id": "v1", "asset_unique_id": "AzureComputeVm_a", "data": {
        "CVE": {"data": {"Id": _v("CVE-2026-1111"), "HasExploit": _v(True)}}, "CvssSeverity": _v("High"),
        "PatchAvailable": _v(True), "PackageName": _v("openssl"), "PackageVersion": _v("3.0.7")}},
    {"id": "v2", "asset_unique_id": "AzureComputeVm_b", "data": {"CVE": {"data": {"Id": _v("CVE-2026-2222")}}}},
    {"id": "v3", "asset_unique_id": "AzureComputeVm_c", "data": {"CVE": {"data": {"Id": _v("CVE-2026-3333")}}}},
    {"id": "v4", "asset_unique_id": "AzureComputeVm_a", "data": {"Name": _v("misconfiguration")}},
]  # fmt: skip


def _orca(tmp_path, records=None, **more):
    from detect.orca import OrcaClient, OrcaConfig

    token = tmp_path / "orca"
    token.write_text("secret-token")
    cfg = OrcaConfig.from_dict({"url": "https://app.eu.orcasecurity.io/api", "token_file": str(token),
                                "page_size": 2, **more})  # fmt: skip
    asked: list[dict] = []
    vulns = records if records is not None else VULNS

    def answer(request: httpx.Request) -> httpx.Response:
        assert request.method == "POST" and request.url.path == "/api/serving-layer/query"
        assert request.headers["Authorization"] == "Token secret-token"
        body = json.loads(request.content)
        asked.append(body)
        rows = vulns if body["query"]["models"] == ["VulnerabilityV2"] else MACHINES
        start, limit = body["start_at_index"], body["limit"]
        return httpx.Response(200, json={"status": "success", "data": rows[start : start + limit],
                                         "total_items": len(rows)})  # fmt: skip

    slept: list[float] = []
    return cfg, OrcaClient(cfg, httpx.MockTransport(answer), sleep=slept.append), asked, slept


def test_orca_reads_the_machines_and_their_cves_page_by_page(tmp_path) -> None:
    from detect.orca import fetch

    cfg, client, asked, slept = _orca(tmp_path, hosts=["slaz*"])
    assert cfg.url == "https://app.eu.orcasecurity.io"
    logs: list[str] = []
    found = fetch(cfg, "lab", client, log=logs.append)
    assert [o.name for o in found.observations] == ["slazngvm01", "slazngvm02"]
    first = found.observations[0]
    assert first.identifiers["ips"] == ["10.20.0.4"] and first.attributes["public_ips"] == ["198.51.100.7"]
    assert first.os == "Rocky Linux 9.5" and first.identifiers["tags"] == ["orca:tag:env=lab"]
    assert sorted(f.cve_id for f in found.findings) == ["CVE-2026-1111", "CVE-2026-2222"]  # not prod-db-01's
    f = next(f for f in found.findings if f.cve_id == "CVE-2026-1111")
    o = f.observations[0]
    assert (o.package, o.installed_version, o.source_status, o.source_severity, o.exploit) == (
        "openssl",
        "3.0.7",
        "fixed",
        "high",
        "public",
    )
    assert found.skipped == {"machine outside `hosts`": 1, "vulnerability without a CVE": 1}
    assert [b["start_at_index"] for b in asked] == [0, 2, 0, 2]  # two pages of each, limit 2
    assert len(slept) == 3  # one request per second
    assert "1 with a known exploit" in logs[-1] and "1 outside `hosts`" in logs[-1]


def test_orca_hosts_matching_nothing_and_unlinked_vulnerabilities_fail(tmp_path) -> None:
    from detect.orca import OrcaError, fetch

    cfg, client, _, _ = _orca(tmp_path, hosts=["nothere*"])
    with pytest.raises(OrcaError, match="matched none of the 3 machines seen"):
        fetch(cfg, "lab", client, log=lambda _m: None)
    unlinked = [{"id": "x", "data": {"CVE": {"data": {"Id": _v("CVE-2026-1111")}}}}]
    cfg, client, _, _ = _orca(tmp_path, records=unlinked)
    with pytest.raises(OrcaError, match="detect probe orca"):
        fetch(cfg, "lab", client, log=lambda _m: None)


def test_orca_settings_and_errors(tmp_path) -> None:
    from detect.orca import OrcaClient, OrcaConfig, OrcaError

    with pytest.raises(ValueError, match="token_file"):
        OrcaConfig.from_dict({})
    with pytest.raises(ValueError, match="https URL"):
        OrcaConfig.from_dict({"token_file": "/t", "url": "http://api.orcasecurity.io"})
    query = tmp_path / "q.json"
    query.write_text(json.dumps({"query": {"type": "object_set", "models": ["VulnerabilityV2"], "with": {}}}))
    cfg = OrcaConfig.from_dict({"token_file": "/t", "query_file": str(query)})
    assert cfg.vulnerability_query()["with"] == {}
    token = tmp_path / "t"
    token.write_text("x")
    cfg = OrcaConfig.from_dict({"token_file": str(token)})
    refused = OrcaClient(cfg, httpx.MockTransport(lambda r: httpx.Response(403, json={"error": "no"})))
    with pytest.raises(OrcaError, match="Viewer role"):
        refused.query({"type": "object_set", "models": ["AzureComputeVm"]}, 0, 1)


def test_orca_in_the_agent_the_probe_the_cli_and_the_bootstrap(tmp_path) -> None:
    import yaml

    from detect.agent import load_config
    from detect.probe import KINDS
    from ngvm.tenant import CONNECTORS

    conf = tmp_path / "collector.yaml"
    conf.write_text(yaml.safe_dump({"tenant": "lab", "collector": "lab-cloud", "service": "https://intake.example.org",
                                    "token_file": "/t", "connectors": [{"name": "lab-orca", "type": "orca",
                                    "token_file": "/o", "hosts": ["slaz*"]}]}))  # fmt: skip
    agent = load_config(conf)
    assert type(agent.connectors[0]).__name__ == "OrcaConnector"
    assert "orca" in KINDS and CONNECTORS["orca"]["secrets"] == {"token_file": "orca-token"}
    assert "def cmd_orca" in (ROOT / "detect/src/detect/cli.py").read_text()


def test_release_recorded() -> None:
    assert "## v0.38.1 — " in (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    hld = (ROOT / "docs" / "hld" / "00-product-strategy.md").read_text(encoding="utf-8")
    assert re.search(r"^\| v0\.38\.1( \(current\))? \|", hld, re.M)
    assert (ROOT / "docs/orca.md").exists()
