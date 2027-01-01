# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""v0.41.1: the software installed beside the distribution's packages has its whole history of CVEs."""

from __future__ import annotations

import json
import types
from http import HTTPStatus

import httpx
import pytest
import yaml

from detect.cli import main as detect_main
from ngvm import products
from ngvm.config import SourceSettings
from ngvm.io import Detection, read_detection, write_detection, write_records
from ngvm.models import AssetObservation, CoveragePolicy, VulnRecord
from ngvm.profile import load_profile
from verdict.assets.build import build_inventory
from verdict.assets.coverage import build_coverage
from verdict.service import guided
from via.intel import sources as sources_mod
from via.intel.collect import product_cve_ids, product_cves
from via.intel.record import parse_record
from via.intel.service import IntelService
from via.intel.sources import SourceError, Sources

DAY = "2099-01-01T05:00:00Z"
OLD, PAST, RUNNER, VAGUE = "CVE-2098-0001", "CVE-2097-0001", "CVE-2098-0002", "CVE-2098-0003"


def _raw(cve: str, versions: list[dict], product: str = "GitLab") -> dict:
    affected = [{"vendor": "GitLab", "product": product, "versions": versions, "defaultStatus": "unaffected"}]
    return {"cveMetadata": {"cveId": cve, "state": "PUBLISHED"}, "containers": {"cna": {"affected": affected}}}


def _range(start: str, end: str) -> dict:
    return {"version": start, "lessThan": end, "status": "affected", "versionType": "semver"}


RAW = {
    OLD: _raw(OLD, [_range("7.0", "18.11.13"), _range("19.0", "19.0.10"), _range("19.4", "19.4.3")]),
    PAST: _raw(PAST, [_range("7.0", "17.1")]),
    RUNNER: _raw(RUNNER, [_range("0", "99.0")], "GitLab Runner"),
    VAGUE: _raw(VAGUE, [{"version": "see the advisory", "status": "affected"}]),
}
RAW[VAGUE]["containers"]["cna"]["affected"][0]["defaultStatus"] = "unknown"


def _records() -> list[VulnRecord]:
    return [parse_record(r) for r in RAW.values()]


def _host(version: str, name: str = "gitlab-ce", source: str = "trivy") -> Detection:
    parts = [{"type": "deb", "name": name, "version": version}, {"type": "deb", "name": "bash", "version": "5.2"}]
    seen = AssetObservation("forge.example.org", "host", source, DAY, "forge", identifiers={"hostname": "forge"},
                            components=parts)  # fmt: skip
    return Detection("acme", source, [seen], [])


def _profile(tmp_path, **more):
    path = tmp_path / "client.yaml"
    path.write_text(yaml.safe_dump({
        "schema_version": 2, "client": {"id": "acme", "name": "Acme", "updated": "2099-01-01"}, "assets": [], **more,
    }))  # fmt: skip
    return path


@pytest.mark.parametrize(
    ("name", "version", "known"),
    [
        ("gitlab-ce", "19.4.1-ce.0", "19.4.1"), ("gitlab-ce", "19.4.1-ce.0.el9", "19.4.1"),
        ("docker-ce", "5:29.1.0-1~ubuntu.24.04", "29.1.0"), ("docker-ce", "3:29.1.0-1.el9", "29.1.0"),
        ("bash", "5.2", None), ("nginx", "1.28.0", None), ("gitlab-ce", "", None),
    ],
)  # fmt: skip
def test_a_package_gives_its_product(name: str, version: str, known: str | None) -> None:
    found = products.of_package(name, version)
    assert (found[1] if found else None) == known


def test_the_flaw_is_on_the_host_until_the_update() -> None:
    d, notes = products.scan("acme", [_host("19.4.1-ce.0")], _records())
    assert [(f.cve_id, f.asset_ref, f.observations[0].fixed_version) for f in d.findings] == [
        (OLD, "forge.example.org", "19.4.3")
    ]
    assert notes == ["products: forge: GitLab 19.4.1: 1 CVEs"]
    d, _ = products.scan("acme", [_host("19.4.3-ce.0")], _records())
    assert d.findings == [] and [o.ref for o in d.observations] == ["forge.example.org"]  # seen again: it closes


def test_a_history_not_read_closes_nothing() -> None:
    d, notes = products.scan("acme", [_host("19.4.1-ce.0")], [], {"GitLab"})
    assert d.observations == [] and d.findings == [] and notes[0].startswith("WARN products: forge: GitLab")


def test_it_is_not_a_scan_of_the_machine(tmp_path) -> None:
    inventory = _host("19.4.1-ce.0", source="wazuh")
    d, _ = products.scan("acme", [inventory], _records())
    inv = build_inventory(load_profile(_profile(tmp_path)), [inventory, d])
    assert [a.name for a in inv.assets] == ["forge"] and [f.cve_id for f in inv.findings] == [OLD]
    assert "products" in inv.assets[0].scans  # it closes its own findings
    assert build_coverage("acme", inv.assets, CoveragePolicy())["assets"][0]["state"] == "never-scanned"


def test_what_is_watched(tmp_path) -> None:
    declared = {"id": "box", "description": "x", "vendor": "Example", "product": "Box", "versions": ["3.1"],
                "exposure": "small", "mission_prevalence": "support",
                "public_wellbeing_impact": "minimal", "owner": "it"}  # fmt: skip
    profile = load_profile(
        _profile(tmp_path, assets=[declared, {**declared, "id": "bare", "product": "Bare", "versions": []}])
    )
    found = products.watched(profile, [_host("19.4.1-ce.0"), _host("19.3.0-ce.0", source="wazuh")])
    assert [(a.product, a.versions) for a in found] == [("Box", ["3.1"]), ("GitLab", ["19.3.0", "19.4.1"])]


class Web:
    """The NVD and the CVE records, over HTTP."""

    def __init__(self) -> None:
        self.down = False
        self.asked: list[dict] = []
        self.total = len(RAW)

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.url.host == "services.nvd.nist.gov":
            self.asked.append(dict(request.url.params))
            if self.down:
                return httpx.Response(503)
            items = [{"cve": {"id": c, "published": f"{c[4:8]}-01-01", "vulnStatus": "Analyzed"}} for c in RAW]
            items.append({"cve": {"id": "CVE-2098-0009", "vulnStatus": "Rejected"}})
            return httpx.Response(200, json={"totalResults": self.total, "vulnerabilities": items})
        cve = request.url.path.rsplit("/", 1)[-1].removesuffix(".json")
        return httpx.Response(200, json=RAW[cve]) if cve in RAW else httpx.Response(404)


@pytest.fixture
def web(monkeypatch) -> Web:
    monkeypatch.setattr(sources_mod, "NVD_PAUSE", 0.0)
    monkeypatch.setattr(sources_mod, "RETRY_WAITS", ())
    return Web()


def _sources(web: Web, tmp_path, **more) -> Sources:
    return Sources(SourceSettings(cache_dir=str(tmp_path / "cache"), **more), transport=httpx.MockTransport(web))


def test_the_past_is_read_and_only_what_touches_the_version_kept(web, tmp_path) -> None:
    gitlab = products.GITLAB.at(["19.4.1"])
    ids, notes = product_cves(_sources(web, tmp_path), gitlab)
    assert ids == [OLD] and notes == ["products: GitLab 19.4.1: 1 CVEs, of 4 read, 1 without a usable version"]
    assert [("virtualMatchString" in a, "keywordSearch" in a) for a in web.asked] == [(True, False), (False, True)]
    product_cves(_sources(web, tmp_path), gitlab)
    assert len(web.asked) == 2  # kept


def test_the_newest_are_read_when_there_are_too_many(web, tmp_path) -> None:
    web.total = 9000
    _, note = _sources(web, tmp_path).product_cves("GitLab")
    assert [a["startIndex"] for a in web.asked] == ["0", "5000", "7000"] and note.startswith("5000 older")


def test_the_nvd_down(web, tmp_path) -> None:
    web.down = True
    gitlab = products.GITLAB.at(["19.4.1"])
    ids, notes, errors = product_cve_ids(_sources(web, tmp_path), [gitlab])
    assert ids == [] and notes[0].startswith("WARN products: the past CVEs of GitLab not read")
    assert products.unread(errors) == {"GitLab"}
    web.down = False
    assert product_cve_ids(_sources(web, tmp_path), [gitlab])[0] == [OLD]
    web.down = True  # its last answer serves, and says so
    ids, notes, errors = product_cve_ids(_sources(web, tmp_path, nvd_cache_hours=0), [gitlab])
    assert ids == [OLD] and not errors and "last answer" in notes[-1]


def test_a_record_not_read_is_not_a_cve_fixed(web, tmp_path, monkeypatch) -> None:
    source = _sources(web, tmp_path)

    def lost(cve: str) -> dict:
        raise SourceError("lost")

    monkeypatch.setattr(source, "cve_record", lost)
    with pytest.raises(SourceError, match="4 of its 4 CVE records not read"):
        product_cves(source, products.GITLAB.at(["19.4.1"]))


def test_the_shared_service_answers_for_a_product(web, tmp_path) -> None:
    import threading

    service = IntelService.__new__(IntelService)
    service.products_lock = threading.Lock()
    service._require = lambda token, role: None
    service._sources = lambda: _sources(web, tmp_path)
    assert service.products("t", {"vendor": "GitLab", "product": "GitLab", "versions": ["19.4.1"]})["cves"] == [OLD]
    for wrong in ({"product": "GitLab"}, {"versions": ["1"]}, {"product": "GitLab", "versions": "19"}):
        with pytest.raises(Exception) as refused:
            service.products("t", wrong)
        assert refused.value.status == HTTPStatus.BAD_REQUEST


def test_the_step_detect_writes_it(tmp_path) -> None:
    out = tmp_path / "detect"
    write_detection(out / "acme" / "trivy.json", _host("19.4.1-ce.0"))
    records = write_records(tmp_path / "records.json", _records(), list(RAW), [])
    args = ["inventory", str(_profile(tmp_path)), "--records", str(records), "--out", str(out), "--no-llm"]
    assert detect_main(args) == 0
    assert [f.cve_id for f in read_detection(out / "acme" / "products.json").findings] == [OLD]


def _published(tmp_path, **more):
    entry = {"endpoint": "forge.example.org:443", "asset": "proxy01", "behind": ["forge"], **more}
    return load_profile(
        _profile(tmp_path, published=[entry], rules=[{"hostname": "proxy01", "set": {"exposure": "open"}}])
    )


def _way(tmp_path, **more):
    seen = [AssetObservation(f"{n}.example.org", "host", "trivy", DAY, n, identifiers={"hostname": n})
            for n in ("proxy01", "forge")]  # fmt: skip
    outside = AssetObservation("198.51.100.7", "host", "external-scan", DAY, "forge.example.org",
                               identifiers={"fqdn": "forge.example.org"})  # fmt: skip
    found = [Detection("acme", "trivy", seen, []), Detection("acme", "external-scan", [outside], [])]
    inv = build_inventory(_published(tmp_path, **more), found)
    return {a.name: a for a in inv.assets}


def test_a_client_certificate_stands_on_the_way(tmp_path) -> None:
    forge = _way(tmp_path)["forge"]
    assert forge.attributes["exposure"].value == "open"
    assets = _way(tmp_path, guard="client-certificate")
    forge, exposure = assets["forge"], assets["forge"].attributes["exposure"]
    assert assets["proxy01"].attributes["exposure"].value == "open"
    assert (exposure.value, exposure.source) == ("controlled", "published") and "client certificate" in exposure.note
    assert [(s["label"], s.get("via", "")) for s in forge.exposure_path] == [
        ("internet", ""), ("forge.example.org:443", "publishes"), ("proxy01", "publishes"),
        ("forge", "client-certificate"),
    ]  # fmt: skip
    reach = {"path": forge.exposure_path, "asset": forge.id}
    assert "<small>certificat client</small>" in guided._reach(reach, "fr", "fr")


def test_the_page_names_what_nobody_scans() -> None:
    from verdict.service.index import RunIndex

    idx = types.SimpleNamespace(
        coverage_doc={"assets": [
            {"asset": "a", "name": "mail", "state": "never-scanned"},
            {"asset": "b", "name": "proxy", "state": "covered"},
            {"asset": "c", "name": "printer", "state": "never-scanned"},
            {"asset": "d", "name": "tv", "state": "stale"},
        ]},
        inventory={k: {"exposure": e, "origins": {"exposure": o}} for k, e, o in (
            ("a", "open", "rule"), ("b", "open", "rule"), ("c", "open", "default"), ("d", "controlled", "rule"))},
    )  # fmt: skip
    assert RunIndex._open_unscanned(idx) == ["mail"]
    assert "mail est ouverte sur Internet" in guided.word("fr", "unseen_one", names="mail")
    assert json.dumps(guided.WORDS["en"]["need_none_seen"])
