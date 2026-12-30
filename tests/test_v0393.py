# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""v0.39.3: an alert names the vendor, the product and the versions, whatever its source put in its title."""

import datetime as dt
from types import SimpleNamespace

import pytest

from ngvm.models import AffectedEntry, VulnRecord
from via.alert import teams
from via.alert.fiche import affected_products, named
from via.alert.watch import Alert, Item

NOW = dt.datetime(2026, 12, 30, 7, 1, tzinfo=dt.UTC)
CVE = "CVE-2026-0001"


def _entry(vendor="Example Networks", product="RT-100", versions=(("1.0", ""),), source="cna"):
    rows = [{"version": v, "status": "affected", **({"lessThan": end} if end else {})} for v, end in versions]
    return AffectedEntry(vendor, product, rows, "unaffected", [], source)


def _alert(*entries, title=CVE, systems=None):
    record = VulnRecord(CVE, "PUBLISHED", None, "", [], [], list(entries), None, None, [])
    pub = SimpleNamespace(systems=systems) if systems is not None else None
    return Alert("a", "via", "urgent", Item("k", "gti", title, [CVE], "", publication=pub), [record], [], [], {})


def test_a_title_made_of_the_cve_alone():
    alert = _alert(_entry(versions=(("1.0", ""), ("1.2", "1.4"))))
    products = affected_products(alert)
    assert products == [
        {"vendor": "Example Networks", "name": "Example Networks RT-100", "versions": "1.0, 1.2 to 1.4 (excluded)"}
    ]
    assert named(CVE, products) == f"Example Networks RT-100 1.0, 1.2 to 1.4 (excluded) — {CVE}"


@pytest.mark.parametrize(
    "title", ["Command injection in the RT-100 router", "Multiple vulnerabilities in example networks products"]
)
def test_a_title_that_says_it_is_left_alone(title):
    assert named(title, affected_products(_alert(_entry()))) == title


def test_several_products_and_long_versions():
    many = _entry(versions=tuple((f"{i}.{i}.{i}-build{i}", "") for i in range(1, 8)))
    products = affected_products(_alert(many, _entry(product="RT-200"), _entry(product="RT-100", source="adp")))
    assert [p["name"] for p in products] == ["Example Networks RT-100", "Example Networks RT-200"]
    title = named(CVE, products)
    assert " … (+1) — " in title and len(title) < 130


def test_what_the_record_does_not_name():
    assert affected_products(_alert(_entry("n/a", "n/a"))) == [] and named(CVE, []) == CVE
    assert affected_products(_alert(_entry("Unknown", "Some Plugin")))[0]["name"] == "Some Plugin"
    assert affected_products(_alert(_entry("Acme", "Acme Server")))[0]["name"] == "Acme Server"
    # an empty vendor never counts as named in the title
    assert named("Zero-day exploited", affected_products(_alert(_entry("", "RT-100")))).startswith("RT-100 1.0 — ")


def test_the_systems_of_a_publication_take_their_versions_from_the_record():
    systems = [{"vendor": "Example Networks", "product": "RT-100", "description": "RT-100, all revisions"}]
    products = affected_products(_alert(_entry(), systems=systems))
    assert products == [{"vendor": "Example Networks", "name": "Example Networks RT-100", "versions": "1.0"}]


def _facts(**alert):
    card = teams.card(SimpleNamespace(id="via"), {"title": CVE, **alert}, 1, 1, "", NOW)
    return {f["title"]: f["value"] for f in card["attachments"][0]["content"]["body"][2]["facts"]}


def test_the_card():
    rows = [{"name": "Example Networks RT-100", "versions": "1.0"}, {"name": "Example Networks RT-200", "versions": ""}]
    assert _facts(products=rows)["Product"] == (
        "Example Networks RT-100: 1.0 · Example Networks RT-200: versions not published"
    )
    assert _facts(products=rows * 3)["Product"].endswith("+2 more")
    assert _facts(products=[])["Product"] == "not named by the CVE record"
    assert "Product" not in _facts()  # an alert drafted before
