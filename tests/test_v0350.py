# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""v0.35.0: the guided interface — "Today" and the guided review —, the look every page shares, and the
name "Vulnerability intelligence" a reader sees in place of the watch and the radar."""

from __future__ import annotations

import datetime as dt
import re
import string
import threading

import httpx
import pytest
import yaml

from ngvm import theme
from verdict.exceptions import load
from verdict.service import guided, pages, splash
from verdict.service.index import QueryError, RunIndex
from verdict.service.tools import PAGE_PATHS, serve

from .conftest import ROOT
from .guided_demo import DAY, EPSS_UP, Demo, document, row, tools

WHO = "ada.lovelace@example.org"
CHART = ROOT / "deploy/charts/ngvm-tenant/templates"


def _index(rows) -> RunIndex:
    return RunIndex({"id": "r1", "generated_at": "2026-12-16T07:15:00+00:00"}, {**document(), "rows": rows})


# -- the decisions that call for a hand ------------------------------------------------------------------
def test_the_queue_is_one_entry_per_cve_the_soonest_due_first() -> None:
    q = Demo().index.review_queue({})
    assert [g["cve"] for g in q["items"]] == ["CVE-2026-0004", "CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"]
    proxy = q["items"][1]
    assert (proxy["assets"], proxy["level"], proxy["kev"], proxy["exposure"], proxy["mission"]) == (
        2, "ACT", True, "open", "high")  # fmt: skip
    assert proxy["due"] == (DAY + dt.timedelta(days=2)).isoformat()
    assert all("gw-03" not in f for f in proxy["finding_ids"])  # ATTEND there: not what has to be done first
    assert q["counts"]["cves"] == {"ACT": 5, "ATTEND": 11, "TRACK": 240}
    assert q["counts"]["findings"] == {"ACT": 7, "ATTEND": 12, "TRACK": 240}
    assert q["counts"]["risk_accepted"] == 1 and q["raised"] == {"epss": 1}  # CVE-2026-0005 is left out, and said
    assert q["best_move"]["name"] == "gw-01" and q["best_move"]["paths"] == 7


def test_the_queue_is_paged_and_refuses_what_it_does_not_know() -> None:
    idx = Demo().index
    first = idx.review_queue({"limit": "3"})
    assert first["next_offset"] == 3 and first["total"] == 4
    assert idx.review_queue({"level": "track", "limit": "1"})["total"] == 240
    with pytest.raises(QueryError):
        idx.review_queue({"level": "URGENT"})


def test_one_cve_told_with_each_asset_the_most_pressing_first() -> None:
    told = Demo().index.review_item("cve-2026-0001")
    assert [(a["name"], a["level"]) for a in told["touched"]] == [
        ("gw-01", "ACT"),
        ("gw-02", "ACT"),
        ("gw-03", "ATTEND"),
    ]
    assert told["assets"] == 2 and told["touched_total"] == 3 and told["decision"]["asset_id"] == "gw-01"
    assert Demo().index.review_item("CVE-1999-0001") is None


def test_a_run_without_a_path_names_no_move() -> None:
    idx = _index([row("CVE-2026-0001", "gw-01", "ACT", ("", ""))])
    idx.inventory = {}
    assert idx.review_queue({})["best_move"] is None


# -- Today -------------------------------------------------------------------------------------------------
def test_today_says_how_many_decisions_wait() -> None:
    page = tools(Demo()).home_page(WHO)
    assert "Three decisions need you today." in page and "One more to act on already has its ticket." in page
    assert "<script" not in page and page.count("<article class='item'>") == 3
    assert "12 new CVEs" in page and "3 fresh · 1 late (trivy, 30 h)" in page
    assert "3 to decide" in page and "11 to attend · 240 tracked" in page
    assert "8 tickets open" in page and "2 due today" in page
    assert "Start with gw-01" in page and "1 by EPSS" in page and "+3 since" in page
    assert "Dispatch, partial:" in page and "2 tickets wait for the ITSM" in page
    assert "href='/review?cve=CVE-2026-0001'" in page


def test_today_in_french_for_a_french_client_or_on_demand() -> None:
    french = tools(Demo("fr")).home_page(WHO)
    assert '<html lang="fr">' in french and "Trois décisions vous attendent" in french
    assert "Veille et intelligence des vulnérabilités" in french and "lang=" not in _links(french, "/review")
    asked = tools(Demo()).home_page(WHO, {"lang": "fr"})
    assert "Trois décisions" in asked and "lang=fr" in _links(asked, "/review")  # kept from page to page
    assert "Three decisions" in tools(Demo()).home_page(WHO, {"lang": "<xx>"})


def _links(page: str, path: str) -> str:
    return " ".join(re.findall(rf"href='({path}[^']*)'", page.split("</header>", 1)[1]))


def test_the_two_catalogues_have_the_same_words_and_the_same_blanks() -> None:
    def blanks(text: str) -> set[str]:
        return {f for _, f, _, _ in string.Formatter().parse(text) if f}

    en, fr = guided.WORDS["en"], guided.WORDS["fr"]
    assert en.keys() == fr.keys()
    assert all(blanks(en[k]) == blanks(fr[k]) for k in en)


def test_nothing_waits_once_every_decision_has_its_ticket() -> None:
    demo = Demo()
    demo.tickets[0]["finding_ids"] = list(demo.index.by_id)
    page = tools(demo).home_page(WHO)
    assert "Nothing waits for your decision." in page and "Start the guided review" not in page
    assert "4 more to act on already have their ticket." in page
    assert "the review is empty" in tools(demo).review_page(WHO)


def test_a_finding_without_its_ticket_keeps_the_cve_in_the_list() -> None:
    demo = Demo()
    demo.tickets[0]["finding_ids"] = [i for i in demo.index.by_id if "0001" in i and "gw-01" in i]
    assert "CVE-2026-0001" in _links(tools(demo).home_page(WHO), "/review")
    page = tools(demo).review_page(WHO, {"cve": "CVE-2026-0001", "step": "4"})
    assert "1 of 2 findings already have a ticket." in page and "R-000042" in page and "Create the ticket" in page


@pytest.mark.parametrize("down", ["via", "detect", "dispatch", "intel", "verdict"])
def test_a_service_down_is_said_and_the_page_stands(down) -> None:
    t = tools(Demo(down=(down,)))
    page = t.home_page(WHO)
    assert "How the run went" in page or down == "verdict"
    if down == "verdict":
        assert "The decisions cannot be read right now." in page and "Nothing waits" not in page
        assert "cannot be reached" in t.review_page(WHO)
    if down == "intel":
        assert "New CVEs: unknown" in page
    if down == "dispatch":
        assert "the dispatch service cannot be reached" in page


def test_a_run_stopped_says_whose_decisions_are_shown() -> None:
    page = tools(Demo(failed="triage")).home_page(WHO)
    assert "The run stopped at “triage”" in page and "Triage, stopped:" in page
    assert "ERROR the cache &lt;is&gt; full" in page


def test_a_tenant_without_tickets_nor_alerts() -> None:
    t = tools(Demo(), dispatch_url="", via_url="", remediation_url="", review_url="", links=[])
    page = t.home_page(WHO)
    assert "No ticket tool" in page and "Four decisions need you today." in page
    assert "No ticket tool is connected" in t.review_page(WHO, {"cve": "CVE-2026-0001", "step": "4"})


# -- the guided review ---------------------------------------------------------------------------------------
def test_the_review_walks_the_four_steps_then_the_next_decision() -> None:
    t = tools(Demo())
    first = t.review_page(WHO)
    assert "Decision 1 of 3" in first and "What happened" in first and "step=2" in _links(first, "/review")
    assert "reachable from the Internet" in t.review_page(WHO, {"cve": "CVE-2026-0001", "step": "2"})
    last = t.review_page(WHO, {"cve": "CVE-2026-0001", "step": "4"})
    assert "Install reverse-proxy 1.27.4 on gw-01, gw-02." in last
    assert "https://dispatch.example.org/remediate?cve=CVE-2026-0001&amp;level=ACT" in last
    assert "Next decision" in last and "href='/review?cve=CVE-2026-0002'" in last
    end = t.review_page(WHO, {"cve": "CVE-2026-0003", "step": "4"})
    assert "Finish: back to Today" in end and "Next decision" not in end


def test_why_says_what_the_policy_did() -> None:
    t = tools(Demo())
    raised = t.review_page(WHO, {"cve": "CVE-2026-0002", "step": "3"})
    assert "The policy raised it:" in raised and "EPSS 0.310" in raised and "the tree alone said attend" in raised
    kept = t.review_page(WHO, {"cve": "CVE-2026-0001", "step": "3"})
    assert "The policy changed nothing:" in kept and "CISA KEV" in kept and "(estimated)" in kept


def test_no_fix_is_made_up() -> None:
    page = tools(Demo()).review_page(WHO, {"cve": "CVE-2026-0002", "step": "4"})
    assert "No fix is reported by your scanners" in page and "Install " not in page


def test_a_cve_outside_the_list_is_still_told_and_an_unknown_one_said() -> None:
    t = tools(Demo())
    page = t.review_page(WHO, {"cve": "CVE-2026-1001", "step": "9"})
    assert "Outside today&#x27;s list" in page and "What happened" in page
    assert "no decision on &lt;B&gt;" in t.review_page(WHO, {"cve": "<b>"})


def test_the_entry_to_accept_a_risk_reads_as_one(tmp_path) -> None:
    item = Demo().index.review_item("CVE-2026-0001")
    entry = guided.acceptance(item, DAY.isoformat(), "fr")
    path = tmp_path / "exceptions.yaml"
    path.write_text("schema_version: 1\nexceptions:\n" + entry, encoding="utf-8")
    accepted = load(path)
    assert list(accepted[0].cves) == ["CVE-2026-0001"]
    assert set(accepted[0].assets) == {"gw-01", "gw-02"}


def test_the_example_of_the_guide_to_accept_a_risk_is_read(tmp_path) -> None:
    guide = (ROOT / "docs/accepted-risks.md").read_text(encoding="utf-8")
    path = tmp_path / "exceptions.yaml"
    path.write_text(re.search(r"```yaml\n(.*?)```", guide, re.S).group(1), encoding="utf-8")
    assert load(path)[0].id == "RA-2026-001"


def test_what_a_source_wrote_never_becomes_a_page() -> None:
    demo = Demo()
    bad = "<script>alert(1)</script>'\""
    demo.index = _index([
        row("CVE-2026-0001", "gw-01", "ACT", (bad, bad), text=bad, fixes=[bad], raised=[EPSS_UP], cwes=[bad],
            owner=bad, zone=bad, asset_description=bad)
    ])  # fmt: skip
    demo.tickets = [{"key": bad, "due": bad, "finding_ids": list(demo.index.by_id),
                     "external": {"ref": bad, "url": "javascript:alert(1)"}}]  # fmt: skip
    t = tools(demo)
    for page in (t.home_page(bad), *(t.review_page(bad, {"cve": "CVE-2026-0001", "step": s}) for s in "1234")):
        assert "<script" not in page and "javascript:" not in page


def test_words_for_the_days_left_and_the_subject() -> None:
    def left(n: int, lang: str = "en") -> str:
        return guided.due_text((DAY + dt.timedelta(days=n)).isoformat(), DAY.isoformat(), lang)

    assert [left(n) for n in (-2, 0, 1, 4)] == ["2 d overdue", "today", "tomorrow", "in 4 days"]
    assert left(-1, "fr") == "1 j de retard" and guided.due_text(None, DAY.isoformat(), "en") == "no date"
    say = guided.subject
    assert say({"vendor": "linux", "product": "linux_kernel"}) == "Linux kernel"
    assert say({"vendor": "acme", "product": "mailer"}) == "Acme mailer"
    assert say({"fixes": ["bpftool 7.5.0-1.el10", "kernel 6.12.0-1.el10"]}) == "Linux kernel"
    assert say({"fixes": ["perf 6.12.0-1.el10"]}) == "Linux kernel" and say({"fixes": ["perfkit 1-1"]}) == "Perfkit"
    assert say({"fixes": ["openssl 3.0.2-1"]}) == "Openssl" and say({"cve": "CVE-2026-1"}) == "CVE-2026-1"


# -- the look, the server, the chart ---------------------------------------------------------------------------
def test_every_page_has_the_same_bar() -> None:
    t = tools(Demo())
    shown = {"Today": t.home_page(WHO), "Decisions": t.decision_page(WHO), "Exposure": t.exposure_page(WHO),
             "The run": t.page(WHO)}  # fmt: skip
    for name, page in shown.items():
        assert page.count("<header class='bar'>") == 1 and f"aria-current=page>{name}</a>" in page
        for url in ("/home", "/run", "https://alerts.example.org/alerts", "/reports"):
            assert f"href='{url}'" in page
        assert ">AL</span>" in page and "<script" not in page
    assert theme.initials("") == "" and theme.initials("ada@example.org") == "A"


def test_the_pages_and_the_typefaces_are_served() -> None:
    assert {"/review", "/review/"} <= PAGE_PATHS and "font-src 'self'" in pages.CSP and "script" not in pages.CSP
    httpd = serve(tools(Demo()), "127.0.0.1", 0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        with httpx.Client(base_url=f"http://127.0.0.1:{httpd.server_address[1]}") as c:
            font = c.get("/fonts/inter.woff2")
            assert font.content[:4] == b"wOF2" and font.headers["content-type"] == "font/woff2"
            assert c.get("/fonts/../tools.py").status_code != 200 and c.get("/fonts/x.woff2").status_code != 200
            page = c.get("/review", params={"cve": "CVE-2026-0001"}, headers={"X-Forwarded-Email": WHO})
            assert page.status_code == 200 and "Reverse proxy" in page.text
            assert "Three decisions" in c.get("/home/", headers={"Cookie": splash.SET_COOKIE.split(";")[0]}).text
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_the_chart_routes_the_new_pages() -> None:
    review = (CHART / "review.yaml").read_text()
    assert '-tools:8080/review" $name' in review and '-tools:8080/fonts/" $name' in review
    chat = (CHART / "chat.yaml").read_text()
    assert "--remediation-url=" in chat and "and .Values.dispatch.page.enabled .Values.dispatch.page.host" in chat
    assert "- --pages " in (CHART / "watch.yaml").read_text()
    project = (ROOT / "verdict/pyproject.toml").read_text()
    assert '"verdict.service" = ["fonts/*"]' in project
    fonts = ROOT / "verdict/src/verdict/service/fonts"
    assert all("SIL Open Font License" in f.read_text() for f in fonts.glob("LICENSE-*.txt"))


def test_the_contracts_and_the_documents() -> None:
    spec = yaml.safe_load((ROOT / "ngvm/src/ngvm/schemas/openapi/verdict.v1.yaml").read_text())
    assert {"/v1/tenants/{tenant}/review-queue", "/v1/tenants/{tenant}/review-queue/{cve}"} <= set(spec["paths"])
    group = set(spec["components"]["schemas"]["ReviewGroup"]["properties"])
    assert set(Demo().index.review_queue({})["items"][0]) == group
    assert "finding_ids" in (ROOT / "ngvm/src/ngvm/schemas/openapi/dispatch.v1.yaml").read_text()
    assert "/review" in (ROOT / "docs/guided-interface.md").read_text()


def test_release_recorded() -> None:
    assert "## v0.35.0 — " in (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    hld = (ROOT / "docs" / "hld" / "00-product-strategy.md").read_text(encoding="utf-8")
    assert re.search(r"^\| v0\.35\.0( \(current\))? \|", hld, re.M)
    chart = (ROOT / "deploy/charts/ngvm-tenant/Chart.yaml").read_text()
    assert re.search(r"^version: 0\.(3[5-9]|[4-9]\d)\.\d+$", chart, re.M)
