# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""v0.41.1: an alert says what it is about when its source gives the CVE's id alone."""

from __future__ import annotations

from ngvm.models import AffectedEntry, VulnRecord
from via.alert import fiche
from via.intel.record import parse_record
from via.service import review

CVE = "CVE-2099-0001"


def _record(**more) -> VulnRecord:
    base = {"affected": [], "description": "", **more}
    return VulnRecord(CVE, "PUBLISHED", None, base["description"], [], base["affected"], [], None, None, [],
                      title=more.get("title", ""))  # fmt: skip


def test_the_title_of_the_record_is_kept() -> None:
    raw = {"cveMetadata": {"cveId": CVE}, "containers": {"cna": {"title": " Example  flaw \n in Gate "}}}
    assert parse_record(raw).title == "Example flaw in Gate"
    assert parse_record({"cveMetadata": {"cveId": CVE}, "containers": {"cna": {}}}).title == ""


def test_an_id_alone_gets_the_words_of_the_record() -> None:
    assert fiche.told(CVE, [_record(title="Gate through 3.5 bypass")]) == f"{CVE} Gate through 3.5 bypass"
    assert fiche.told(CVE, [_record(title=f"{CVE}: Gate bypass.")]) == f"{CVE} Gate bypass"
    assert fiche.told(CVE, [_record(description="A flaw in Gate. More text.")]) == f"{CVE} A flaw in Gate"
    assert fiche.told(CVE, [_record()]) == CVE and fiche.told(CVE, []) == CVE
    assert len(fiche.told(CVE, [_record(title="word " * 90)])) < 170
    said = f"{CVE} Gate elevation of privilege"
    assert fiche.told(said, [_record(title="Other")]) == said


def test_commits_are_not_versions() -> None:
    versions = [
        {"version": "a" * 40, "lessThan": "b" * 40, "status": "affected", "versionType": "git"},
        {"version": "7.2", "status": "affected"},
    ]
    entry = AffectedEntry("Linux", "Linux", versions, "unaffected", [], "cna")
    assert fiche._versions(entry) == "7.2"


def test_the_list_names_the_products_and_their_versions() -> None:
    a = {"products": [{"name": "Gate <b>", "versions": "0 to 3.5"}, {"name": "B", "versions": ""}, {"name": "C"}]}
    cell = review._products(a)
    assert "Gate &lt;b&gt;" in cell and "0 to 3.5" in cell and "+1" in cell
    assert review._products({}) == ""


def test_a_product_named_like_its_vendor_is_put_in_front() -> None:
    linux = [{"vendor": "Linux", "name": "Linux", "versions": "7.2"}]
    assert fiche.named(CVE, linux) == f"Linux 7.2 — {CVE}"
    assert fiche.named("io_uring: fix accounting", linux) == "Linux 7.2 — io_uring: fix accounting"
    assert fiche.named("A flaw in the Linux kernel", linux) == "A flaw in the Linux kernel"
    gate = [{"vendor": "Example", "name": "Example Gate", "versions": ""}]
    assert fiche.named("Gate bypass", gate) == "Gate bypass"
