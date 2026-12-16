# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""v0.29.3: the corrections and improvements of v0.29.

- The radar's GTI calls are counted over the day in the watch's state: the watch job's cache does not
  outlive a passage, so the daily cap capped nothing.
- An alert names the CVEs that touch the assets: a CERT-FR advisory on Synology also listed an NGINX
  CVE detected on a host; the sheet said Synology.
"""

from __future__ import annotations

import datetime as dt
import json
from types import SimpleNamespace

from via.alert.feeds import Source
from via.alert.watch import State, gti_passage
from via.intel.sources import DailyBudget

NOW = dt.datetime(2026, 11, 25, 8, 20, tzinfo=dt.UTC)


def _now() -> dt.datetime:
    return NOW


def test_the_day_s_gti_count_survives_the_passage_s_cache(tmp_path) -> None:
    state_path = tmp_path / "state.json"
    radar = Source("gti-radar", "GTI", "research", "gti", every_hours=12, pages=3)
    for passage, calls in ((1, 2), (2, 3)):
        cache = tmp_path / f"cache-{passage}"  # a new emptyDir at every passage
        budget = DailyBudget(cache / "gti-budget.state", 4, now=_now)
        state = State.load(state_path)
        budget.seed(state.gti)
        made = 0
        for _ in range(calls):
            made += budget.take()
        sources = SimpleNamespace(
            settings=SimpleNamespace(gti_enabled=True), gti_budget=budget, gti_calls=made, gti_over_budget=calls - made
        )
        state.marks["gti-radar:at"] = NOW.isoformat(timespec="seconds")
        line = gti_passage(sources, state, [radar], NOW)
        state.save()
    assert state.gti["calls"] == 4 and state.gti["daily"] == 4  # 2 + 3 asked, capped at 4
    assert "2 calls this passage, 4 today of 4, 1 not made" in line
    assert "gti-radar next at 2026-11-25 20:20 UTC (pages: 3)" in line
    saved = json.loads(state_path.read_text())
    assert saved["gti"]["calls"] == 4


def test_a_count_of_another_day_is_not_seeded(tmp_path) -> None:
    budget = DailyBudget(tmp_path / "gti-budget.state", 20, now=_now)
    budget.seed({"day": "2026-11-24", "calls": 19})
    assert budget.used()["calls"] == 0
    budget.seed({"day": "2026-11-25", "calls": 7})
    budget.seed({"day": "2026-11-25", "calls": 3})  # never lowered
    assert budget.used()["calls"] == 7


def test_the_status_and_the_run_page_show_the_day_s_calls() -> None:
    from verdict.service.supervision import _gti_row
    from via.service import server

    today = dt.datetime.now(dt.UTC).date().isoformat()
    got = server._gti_today({"day": today, "calls": 20, "daily": 20, "last_passage_calls": 3})
    assert got["calls_today"] == 20 and got["daily_cap"] == 20
    assert server._gti_today({"day": "2000-01-01", "calls": 9, "daily": 20})["calls_today"] == 0
    label, value = _gti_row(got)
    assert label == "GTI calls today" and "20 / 20" in str(value)
    assert _gti_row({}) is None


# -- 2. the CVEs on the assets --------------------------------------------------------------------------
SYNO, NGINX = "CVE-2026-120382", "CVE-2026-123007"


def _record(cve: str, vendor: str, product: str, score: float, kev: bool = False):
    from ngvm.models import AffectedEntry, CvssMetric, VulnRecord

    return VulnRecord(
        cve, "PUBLISHED", "2026-11-18", f"{product} flaw", ["CWE-787"],
        [CvssMetric("3.1", f"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:{'H' if score > 9 else 'N'}", score, "HIGH",
                    "cna")],
        [AffectedEntry(vendor, product, [{"version": "0", "lessThan": "9", "status": "affected"}], "unaffected", [],
                       "cna")],
        None, None, [], kev={"dateAdded": "2026-11-20"} if kev else None, epss=0.4 if kev else 0.01,
    )  # fmt: skip


def _setup(monkeypatch, settings, profile):
    from ngvm.models import Asset, Attribute, Finding, FindingObservation, Match
    from via.alert import watch
    from via.alert.certfr import Publication
    from via.alert.inventory import Inventory
    from via.intel.collect import Collection

    records = [_record(SYNO, "Synology", "DiskStation Manager", 9.8, kev=True), _record(NGINX, "F5", "NGINX", 7.5)]
    monkeypatch.setattr(watch, "collect", lambda s, ids, packages=False: Collection(ids, records))
    seen = "2026-11-24T05:00:00+00:00"
    host = Asset(
        "host:web01", profile.id, "host", "web01", "web01", {"hostname": "web01"},
        {"exposure": Attribute("controlled", "rule"), "zone": Attribute("lan", "rule"),
         "owner": Attribute("web-team", "declared")},
        ["cyberwatch"], seen, seen,
    )  # fmt: skip
    obs = FindingObservation("cyberwatch", seen, Match("scanner", "", "nginx", 1.0), "nginx", "1.24.0", "1.26.3")
    finding = Finding(Finding.make_id(profile.id, host.id, NGINX), profile.id, host.id, NGINX, "affected", [], [obs])
    inv = Inventory(profile.id, {host.id: host}, {NGINX: [finding]}, seen)
    pub = Publication(ref="CERTFR-2026-AVI-1607", kind="avis", title="Multiples vulnérabilités dans les produits "
                      "Synology", link="https://cert.ssi.gouv.fr/avis/CERTFR-2026-AVI-1607/",
                      published="2026-11-23T10:00:00+00:00", cves=[SYNO, NGINX], source="CERT-FR")  # fmt: skip
    item = watch.Item("certfr:CERTFR-2026-AVI-1607", "certfr", pub.title, [SYNO, NGINX], pub.published,
                      publication=pub, source="CERT-FR")  # fmt: skip
    scanner = SimpleNamespace(scan=lambda profile, recs: None)
    profile.alerts["level"] = "all"
    return watch, item, inv, scanner


def test_an_advisory_on_several_products_says_which_cve_touches_the_assets(monkeypatch, settings, profile) -> None:
    from via.alert import kinds, mailhtml
    from via.alert.fiche import build

    watch, item, inv, scanner = _setup(monkeypatch, settings, profile)
    state = State(alerted={NGINX: "2026-11-20"}, alerted_about={NGINX: "Multiple vulnerabilities in F5 NGINX"})
    state.alerted[NGINX] = "2026-11-05"
    # v0.34.1: an alerted CVE comes again only on a material change; here, an asset not named before
    state.alerted_facts[NGINX] = {"assets": ["an-asset-of-before"], "fixes": [], "kev": False}
    [alert] = watch.relevant([item], profile, None, settings, scanner, state, [], inv)
    assert alert.on_assets == [NGINX] and alert.marked
    assert "kev" not in alert.reasons  # the KEV CVE is Synology's, on none of the assets
    assert [r.cve_id for r in alert.focus()] == [NGINX]
    assert kinds.facts_of(alert, None)["kev"] is False
    assert state.alerted.get(SYNO) is None  # not taken as alerted: a later alert about it is not held back
    sheet = build(alert, settings)
    md = sheet.markdown()
    assert "NGINX, through CERT-FR's publication “Multiples vulnérabilités dans les produits Synology”" in sheet.title
    nginx_line = md.index(f"- {NGINX}")
    assert nginx_line < md.index(f"- {SYNO}")  # the CVE on the assets first
    assert "· on your assets" in md and "· on none of your assets" in md
    assert f"Of this publication, {NGINX} (NGINX) touches your assets; {SYNO} touches none of them." in md
    assert f"{NGINX} was already alerted on 2026-11-05 (Multiple vulnerabilities in F5 NGINX)." in md
    fr = build(alert, settings, lang="fr")
    assert (
        "via la publication CERT-FR" in fr.title and "a déjà fait l'objet d'une alerte le 05/11/2026" in fr.markdown()
    )
    page = mailhtml.render(md, {"kind": {"kind": "information"}, "title": sheet.title})
    assert "color:#c3cfdb" in page  # the CVE on none of the assets, greyed


def test_no_new_alert_when_what_touches_the_assets_was_alerted(monkeypatch, settings, profile) -> None:
    import datetime as dt

    watch, item, inv, scanner = _setup(monkeypatch, settings, profile)
    state = State(alerted={NGINX: (dt.date.today() - dt.timedelta(days=5)).isoformat()})
    assert watch.relevant([item], profile, None, settings, scanner, state, [], inv) == []


def test_an_item_without_a_mix_is_unchanged(monkeypatch, settings, profile) -> None:
    from via.alert.fiche import build

    watch, item, inv, scanner = _setup(monkeypatch, settings, profile)
    item.cves.remove(SYNO)
    [alert] = watch.relevant([item], profile, None, settings, scanner, State(), [], inv)
    assert not alert.marked and alert.focus() == alert.records
    assert "on your assets" not in build(alert, settings).markdown()


# -- 3. who wrote the prose: the analysts only --------------------------------------------------------
def test_the_prose_origin_is_never_in_the_bulletin(monkeypatch, settings, profile) -> None:
    from via.alert import mailhtml, word
    from via.alert.fiche import build
    from via.service.review import written_by

    watch, item, inv, scanner = _setup(monkeypatch, settings, profile)
    [alert] = watch.relevant([item], profile, None, settings, scanner, State(), [], inv)
    origin = "llm (secret-model-x)"
    for lang in ("en", "fr"):
        sheet = build(alert, settings, None, lang, {"title": "NGINX flaw", "impact": "Denial of service."})
        sheet.prose_source = origin
        entry = {"id": alert.id, "title": sheet.title, "prose": origin, "kind": {"kind": "information"}}
        md = sheet.markdown()
        sent = [md, mailhtml.render(md, entry, lang), mailhtml.subject(md, entry, lang, sheet.title),
                json.dumps(word.context(sheet, today="2026-11-25", lang=lang), ensure_ascii=False)]  # fmt: skip
        for text in sent:
            assert "secret-model-x" not in text and "llm (" not in text.lower()
    assert written_by(origin) == "the LLM (secret-model-x)"
    assert written_by("template (LLM error: timeout)") == "the template (LLM error: timeout)"


def test_get_alert_says_who_wrote_the_draft(tmp_path) -> None:
    from via.service import server

    alert = {"id": "acme-x", "prose": "template (no LLM)", "status": "pending", "run": "20261125T0800"}
    store = SimpleNamespace(
        alert=lambda tenant, aid: alert, reference=lambda tenant, a: "# x", detail=lambda tenant, a: dict(a)
    )
    service = SimpleNamespace(store=store, _check=lambda *a: None)
    got = server.WatchService.get_alert(service, "acme", "t", "acme-x")
    assert got["written_by"] == "template (no LLM)" and "never in the bulletin" in got["written_by_note"]


# -- 4. the Teams card ---------------------------------------------------------------------------------
def test_the_teams_card_says_the_kind_by_its_colour_not_in_the_title() -> None:
    from via.alert import teams

    profile = SimpleNamespace(id="via")
    alert = {
        "id": "via-radar-x", "level": "info", "title": "[ALERT] CVE-2021-3156", "cves": ["CVE-2021-3156"],
        "kind": {"kind": "information"}, "published": "2026-11-24 09:12 (08:12 UTC)", "timezone": "Europe/Paris",
        "events": [
            {"when": "2021-01-26", "text": "Published by **MITRE**", "title": "CVE-2021-3156",
             "url": "https://www.cve.org/CVERecord?id=CVE-2021-3156"},
            {"when": "2022-04-06", "text": "Added to CISA KEV", "title": "KEV catalog",
             "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"},
            {"when": "", "text": "GTI: first exploitation", "title": "", "url": ""},
            {"when": "2026-11-24", "text": "Radar", "title": "", "url": ""},
            {"when": "2026-11-25", "text": "fifth", "title": "", "url": ""},
        ],
    }  # fmt: skip
    content = teams.card(profile, alert, 1, 3, "https://radar.example/alerts/x", NOW)["attachments"][0]["content"]
    head, title, factset = content["body"][:3]
    assert head["color"] == "Accent" and head["text"].startswith(  # v0.35.0: named for the reader
        "INFORMATION — Vulnerability intelligence, alert 1/3"
    )
    assert title["text"] == "CVE-2021-3156"  # no [ALERT] prefix
    facts = {f["title"]: f["value"] for f in factset["facts"]}
    assert facts["Kind"] == "Information" and facts["Level"] == "INFO"
    assert facts["Published"] == "2026-11-24 09:12 (08:12 UTC)"
    text = json.dumps(content, ensure_ascii=False)
    assert "[CVE-2021-3156](https://www.cve.org/CVERecord?id=CVE-2021-3156)" in text
    assert "Published by MITRE" in text and "fifth" not in text  # four sources at most
    assert content["body"][-1]["text"] == "Posted 2026-11-25 09:20 (08:20 UTC)"
    for kind, colour in (("alerte", "Attention"), ("hot_topic", "Warning")):
        got = teams.card(profile, {**alert, "kind": {"kind": kind}}, 1, 1, "", NOW)["attachments"][0]["content"]
        assert got["body"][0]["color"] == colour
    old = teams.card(profile, {"level": "urgent", "title": "x"}, 1, 1, "", NOW)["attachments"][0]["content"]
    assert old["body"][0]["color"] == "Attention" and old["body"][-1]["text"] == "Posted 2026-11-25 08:20 UTC"


# -- 5. the times of the four pillars --------------------------------------------------------------------
def test_each_pillar_says_when_its_figures_were_taken() -> None:
    from verdict.service import supervision
    from verdict.service.tools import _step_times

    steps = [
        {"step": "collect", "state": "done", "started_at": "2026-11-25T05:00:00", "ended_at": "2026-11-25T05:04:00"},
        {"step": "triage", "state": "done", "started_at": "2026-11-25T05:10:00", "ended_at": "2026-11-25T05:31:00"},
        {"step": "dispatch", "state": "running", "started_at": "2026-11-25T05:40:00"},
    ]
    assert _step_times(steps, ("triage",))["ended_at"] == "2026-11-25T05:31:00"
    assert _step_times(steps, ("dispatch",)) == {"started_at": "2026-11-25T05:40:00", "ended_at": "",
                                                 "state": "running"}  # fmt: skip
    assert _step_times(steps, ("publish",)) == {}
    pillars = {
        "watch": {"new_cves_24h": 120, "new_cves_since": "2026-11-24T08:20:00+00:00",
                  "last_passage": "2026-11-25T08:10:00+00:00"},
        "detection": {"assets": 40, "late_or_refused": [{"collector": "lab-lan", "source": "trivy", "age_hours": 75}],
                      "as_of": {"run_started_at": "2026-11-25T05:00:00", "oldest_push": "2026-11-22T05:00:00",
                                "newest_push": "2026-11-25T06:00:00", "pushed_after_run": 1}},
        "triage": {"findings": {"ACT": 3}, "as_of": {"step": _step_times(steps, ("triage",))}},
        "dispatch": {"tickets": 4, "as_of": {"run": "20261125T050000000000Z-abc",
                                             "step": _step_times(steps, ("dispatch",))}},
    }  # fmt: skip
    page = supervision.page({"tenant": "lab", "run": {}, "pillars": pillars, "agents": {}})
    assert "new CVEs since 2026-11-24 08:20 (24 h before this page) · last passage 2026-11-25 08:10" in page
    assert "figures of the run of 2026-11-25 05:00" in page
    assert "collectors pushed from 2026-11-22 05:00 to 2026-11-25 06:00" in page
    assert "1 push(es) after the run start: in the next run" in page
    assert "lab-lan/trivy: last push 3 d ago" in page
    assert "triage: ended 2026-11-25 05:31" in page
    assert "dispatch: running since 2026-11-25 05:40 of the run <code>20261125T050000000000Z-abc</code>" in page


# -- 6. the sources' tags and the profile's tag: rules ---------------------------------------------------
def test_a_tag_rule_sets_the_attributes_of_the_assets_a_source_tags(profile) -> None:
    from detect import cyberwatch, sentinelone, wazuh
    from ngvm.models import AssetObservation, AttributeRule
    from verdict.assets.build import _attributes, _merge_identifiers, _rule_matches

    obs, _ = cyberwatch.observation(
        {"id": 7, "hostname": "web01", "groups": [{"name": "Exposés Internet"}, {"name": "Prod"}]},
        {}, profile.id, "2026-11-25T05:00:00+00:00", False,
    )  # fmt: skip
    assert obs.identifiers["tags"] == ["cyberwatch:Exposés Internet", "cyberwatch:Prod"]
    edr = sentinelone.observation({"id": 1, "computerName": "pc01", "siteName": "Paris", "groupName": "Laptops"},
                                  [], "2026-11-25")  # fmt: skip
    assert edr.identifiers["tags"] == ["sentinelone:site:Paris", "sentinelone:group:Laptops"]
    agent = wazuh.observation({"id": "001", "name": "srv01", "group": ["default", "dmz"]}, [], "2026-11-25")
    assert agent.identifiers["tags"] == ["wazuh:default", "wazuh:dmz"]

    other = AssetObservation("web01", "host", "trivy", "2026-11-25", "web01", identifiers={"hostname": "web01"})
    ids = _merge_identifiers([obs, other])
    assert ids["tags"] == ["cyberwatch:Exposés Internet", "cyberwatch:Prod"]
    exposed = AttributeRule({"exposure": "open", "zone": "dmz"}, tag="cyberwatch:exposés internet")
    anything = AttributeRule({"exposure": "controlled", "owner": "it"}, hostname="*", description="every host")
    assert _rule_matches(exposed, ids) and not _rule_matches(exposed, {"hostnames": ["web01"]})
    profile.rules = [exposed, anything]  # the tag rule first: the first match wins per attribute
    attrs = _attributes(profile, [obs, other], ids, "host")
    assert (attrs["exposure"].value, attrs["exposure"].source, attrs["exposure"].note) == (
        "open", "rule", "tag cyberwatch:exposés internet"
    )  # fmt: skip
    assert attrs["owner"].note == "every host" and attrs["zone"].value == "dmz"


def test_the_profile_schema_takes_a_tag_rule() -> None:
    import jsonschema

    from .conftest import ROOT

    schema = json.loads((ROOT / "ngvm/src/ngvm/schemas/client_profile.schema.json").read_text())
    rules = {**schema["properties"]["rules"], "$defs": schema["$defs"]}
    jsonschema.validate([{"tag": "cyberwatch:Exposés Internet", "set": {"exposure": "open"}}], rules)


# -- 7. /decision: where each attribute of the asset came from ---------------------------------------------
def test_the_decision_page_says_where_each_attribute_came_from() -> None:
    from verdict.service.index import attributes_of, provenance
    from verdict.service.triagepages import _asset_attributes

    assert provenance("rule (every host)") == ("rule", "profile rule: every host")
    assert provenance("cmdb (CI-42)") == ("cmdb", "CMDB: CI-42")
    assert provenance("default (client default)")[0] == "client default"
    assert provenance("default (worst case)") == ("worst case", "worst case: nothing says it")
    assert provenance("host (poc-llm01, cmdb)") == ("host", "inherited from its host: poc-llm01, cmdb")
    assert provenance("external-scan (www.example.org:443)")[1] == "external scan"
    assert provenance("cyberwatch")[1] == "source cyberwatch"
    asset = {
        "exposure": "open", "zone": "dmz", "owner": "web-team", "mission_prevalence": "support",
        "public_wellbeing_impact": "minimal",
        "origins": {"exposure": "rule (tag cyberwatch:exposés internet)",
                    "zone": "rule (tag cyberwatch:exposés internet)",
                    "owner": "cmdb (CI-42)", "mission_prevalence": "default (client default)",
                    "public_wellbeing_impact": "default (worst case)"},
    }  # fmt: skip
    rows = attributes_of(asset)
    assert [r["name"] for r in rows] == ["exposure", "zone", "owner", "mission_prevalence", "public_wellbeing_impact"]
    html = _asset_attributes({"asset_attributes": rows, "mission_wellbeing": {"value": "low", "source": "asset"}})
    assert "profile rule: tag cyberwatch:exposés internet" in html and "CMDB: CI-42" in html
    assert "Mission &amp; well-being low = mission prevalence support × public well-being impact minimal" in html
    assert "worst case: nothing says it" in html
    assert _asset_attributes({}) == ""


# -- 8. a cap of mails per passage ------------------------------------------------------------------------
def test_beyond_the_cap_the_alerts_go_in_one_digest() -> None:
    from via.alert import kinds, mailhtml, teams

    def entry(n: int, kind: str) -> dict:
        return {"id": f"a{n}", "title": f"[X] Alert {n}", "cves": [f"CVE-2026-{n:05}"], "kind": {"kind": kind}}

    index = [entry(i, "information") for i in range(30)] + [entry(90, "alerte"), entry(91, "hot_topic")]
    profile = SimpleNamespace(id="lab", name="Lab", alerts={"max_mails_per_passage": 5})
    digest, why = kinds.split_for_mail(index, profile)
    assert "a90" not in digest and "a91" not in digest  # the Alerte alone; the Hot Topic before the information
    assert len(digest) == 32 - 5 and digest[0] == "a3" and "max_mails_per_passage (5)" in why
    assert kinds.split_for_mail(index, SimpleNamespace(alerts={"max_mails_per_passage": 0}))[0] == []
    assert kinds.split_for_mail(index[:20], SimpleNamespace(alerts={}))[0] == []  # 20 by default
    assert kinds.split_for_mail(index[:21], SimpleNamespace(alerts={}))[0] == []  # a digest of one: no digest
    assert len(kinds.split_for_mail(index[:22], SimpleNamespace(alerts={}))[0]) == 2
    mailed = {f"a{i}" for i in range(28)}
    assert kinds.split_for_mail(index, profile, mailed)[0] == []  # what is left fits
    gathered = [a for a in index if a["id"] in digest]
    page, text = mailhtml.digest(gathered, {"a3": "https://review.example/alerts/a3"}, "Lab", why)
    assert 'href="https://review.example/alerts/a3"' in page and "Alert 3" in text and "[X]" not in text
    card = teams.digest_card(profile, gathered, "https://review.example", why, NOW)
    content = json.dumps(card, ensure_ascii=False)
    assert "27 alerts to validate, in one digest" in content and "(+12)" in content


# -- 9. the last passage on the review page, and a watch that skips when the relay is down -----------------
def test_the_review_page_says_the_last_passage() -> None:
    from via.service.review import Review

    def banner(state) -> str:
        review = SimpleNamespace(tenant="lab", store=SimpleNamespace(state=lambda t: json.dumps(state).encode()
                                                                     if state else None))  # fmt: skip
        return Review.banner(review, NOW)

    done = {"last": {"at": "2026-11-25T08:10:00+00:00", "outcome": "done", "items": 41, "alerts": 0}}
    assert "2026-11-25 08:10 UTC — 41 new item(s) read, 0 alert(s) drafted." in banner(done)
    assert 'class="banner "' in banner(done)
    skipped = {"last": {"at": "2026-11-25T07:50:00+00:00", "outcome": "skipped", "why": "relay r:443 unreachable"}}
    assert "skipped — relay r:443 unreachable" in banner(skipped) and "banner warn" in banner(skipped)
    old = {"saved_at": "2026-11-20T08:00:00+00:00"}
    assert "No passage for 120 h" in banner(old)
    assert "has not run yet" in banner(None)


def test_the_watch_skips_its_passage_when_the_relay_is_down(tmp_path, monkeypatch, capsys) -> None:
    import socket

    from via.alert import cli, watch

    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))
    port = closed.getsockname()[1]
    closed.close()  # nothing listens on this port
    settings = SimpleNamespace(sources=SimpleNamespace(relay_url=f"https://127.0.0.1:{port}"))
    assert "unreachable" in watch.relay_down(settings, timeout=1)
    assert watch.relay_down(SimpleNamespace(sources=SimpleNamespace(relay_url=""))) == ""
    listening = socket.socket()
    listening.bind(("127.0.0.1", 0))
    listening.listen(1)
    up = SimpleNamespace(sources=SimpleNamespace(relay_url=f"https://127.0.0.1:{listening.getsockname()[1]}"))
    assert watch.relay_down(up, timeout=1) == ""
    listening.close()

    from .conftest import ROOT

    monkeypatch.setattr(cli, "relay_down", lambda settings: "relay relay.example:443 unreachable (timeout)")
    state = tmp_path / "state.json"
    state.write_text(json.dumps({"kev": [], "certfr": [], "failures": {"cert-fr": 1}}))
    code = cli.main(["watch", str(ROOT / "examples" / "example-client" / "client.yaml"), "--state", str(state),
                     "--out", str(tmp_path / "alerts"), "--no-llm"])  # fmt: skip
    assert code == 0
    saved = json.loads(state.read_text())
    assert saved["last"]["outcome"] == "skipped" and saved["failures"] == {"cert-fr": 1}  # not counted
    assert json.loads((tmp_path / "alerts" / "index.json").read_text()) == []
    assert "passage skipped" in capsys.readouterr().out
