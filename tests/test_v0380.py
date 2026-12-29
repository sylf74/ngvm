# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""v0.38.0: explain the decision. Each rule of the policy with its state and what it read, the run's
policy kept with the run, the single changes that would move a decision, on the pages and in the API."""

from __future__ import annotations

import itertools
import json
import re
from pathlib import Path

import pytest

from ngvm import ssvc
from verdict.explain import (
    changes,
    decide,
    explain,
    final,
    policy_of,
    policy_snapshot,
    run_policy,
    say_change,
    say_rule,
)
from verdict.policy import Policy, escalate

ROOT = Path(__file__).resolve().parents[1]

POLICIES = [
    Policy(),
    Policy(bod_3_days_to_act=False),
    Policy(bod_14_days_min_attend=False),
    Policy(epss_attend_range=None),
    Policy(epss_attend_range=(0.3, 0.3)),
    Policy(decision_mapping={"act": "ACT", "attend": "ATTEND", "track*": "ATTEND", "track": "ATTEND"}),
]


@pytest.mark.parametrize("policy", POLICIES)
def test_the_rules_give_the_decision_escalate_gives(policy) -> None:
    for outcome, bod, epss, held in itertools.product(
        ssvc.DECISIONS, ssvc.BOD_TIMELINES, (None, 0.0, 0.05, 0.15, 0.25, 0.9), (False, True)
    ):
        decision, _, escalations = escalate(outcome, bod, epss, policy, held)
        rules = run_policy(outcome, bod, epss, policy, held)
        assert final(rules) == decision, (outcome, bod, epss, held)
        raised = [(r["rule"], r["from"], r["to"]) for r in rules if r["state"] == "raised"]
        assert raised == [(e["rule"], e["from"], e["to"]) for e in escalations]
        assert [r["rule"] for r in rules] == ["mapping", "bod-3d", "bod-14d", "epss"]


def test_each_state_is_said() -> None:
    p = Policy()
    rules = {r["rule"]: r for r in run_policy("track", "3 days", 0.5, p, False)}
    assert rules["mapping"]["state"] == "applied"
    assert rules["bod-3d"]["state"] == "raised" and say_rule(rules["bod-3d"]) == (
        "the BOD 26-04 delay is “3 days”: TRACK → ACT"
    )
    assert rules["bod-14d"]["state"] == "not-met" and "not 14 days" in say_rule(rules["bod-14d"])
    assert rules["epss"]["state"] == "nothing-to-raise" and "already ACT" in say_rule(rules["epss"])
    off = {r["rule"]: r for r in run_policy("track", "3 days", None, Policy(bod_3_days_to_act=False), False)}
    assert off["bod-3d"]["state"] == "off" and say_rule(off["bod-3d"]) == "off in this tenant's policy"
    assert say_rule(off["epss"]) == "no EPSS score for this CVE"
    inside = {r["rule"]: r for r in run_policy("track", "60 days", 0.15, p, False)}
    assert "not raised at the previous run" in say_rule(inside["epss"])
    kept = {r["rule"]: r for r in run_policy("track", "60 days", 0.15, p, True)}
    assert kept["epss"]["state"] == "raised" and "kept" in say_rule(kept["epss"])
    assert "délai BOD 26-04 est « 3 jours »" in say_rule(rules["bod-3d"], "fr")


def _inputs(**more):
    base = dict(exploitation="poc", automatable="yes", technical_impact="total", mission_wellbeing="medium",
                in_kev=False, exposure="open", epss=0.12)  # fmt: skip
    return {**base, **more}


def test_what_would_change_it() -> None:
    p = Policy()
    assert decide(_inputs(), p) == ("track*", "3 days", "ACT")
    found = {(c["input"], c["to"]): c for c in changes(_inputs(), p)}
    down = found[("exposure", "controlled")]
    assert down["decision"] == "ATTEND" and down["way"] == "down" and down["nature"] == "asset"
    assert down["bod"] == "60 days"
    for c in found.values():  # each change, applied alone, gives the decision it says
        assert decide({**_inputs(), c["input"]: _back(c)}, p)[2] == c["decision"]
    quiet = changes(_inputs(exploitation="active", mission_wellbeing="high"), p)
    assert all(c["way"] == "down" for c in quiet)


def _back(c):
    if c["input"] == "in_kev":
        return c["to"] == "yes"
    if c["input"] == "epss":
        low, high = Policy().epss_attend_range
        return high if c["to"].startswith(">=") else low - 0.001
    return c["to"]


def test_a_track_raised_by_epss_would_drop_below_the_range() -> None:
    p = Policy()
    inputs = _inputs(exploitation="none", automatable="no", technical_impact="partial", mission_wellbeing="low",
                     exposure="controlled", epss=0.5)  # fmt: skip
    assert decide(inputs, p)[2] == "ATTEND"
    epss = [c for c in changes(inputs, p) if c["input"] == "epss"]
    assert epss == [dict(epss[0], to="< 0.1", decision="TRACK", way="down", nature="cve")]
    assert say_change(epss[0]) == "EPSS < 0.1 → TRACK"


def test_the_run_keeps_its_policy_and_the_explanation_uses_it() -> None:
    strict = Policy(bod_14_days_min_attend=False, epss_attend_range=(0.3, 0.4))
    snap = policy_snapshot(strict)
    json.dumps(snap)
    assert policy_of({"policy": snap}) == (strict, True)
    assert policy_of({}) == (Policy(), False)
    schema = json.loads((ROOT / "ngvm/src/ngvm/schemas/triage.schema.json").read_text())
    assert "policy" in schema["properties"]
    report = (ROOT / "verdict/src/verdict/report.py").read_text()
    assert 'data["policy"] = run.policy' in report
    triage = (ROOT / "verdict/src/verdict/triage.py").read_text()
    assert "policy=policy_snapshot(self.policy)" in triage


def _row(**more):
    row = {
        "cve_id": "CVE-2026-0002", "asset_id": "vpn-01", "asset_id_full": "host:vpn-01.example.org",
        "exploitation": {"value": "poc", "source": "references"}, "automatable": {"value": "yes", "source": "cisa-adp"},
        "technical_impact": {"value": "total", "source": "cvss-heuristic"},
        "mission_wellbeing": {"value": "medium", "source": "asset-profile"},
        "in_kev": False, "epss": 0.12, "exposure": "open", "exposure_source": "external-scan",
        "ssvc_decision": "track*", "bod_timeline": "3 days", "delivery_decision": "ACT",
        "escalations": [{"rule": "bod-3d", "from": "ATTEND", "to": "ACT", "bod": "3 days"}],
    }  # fmt: skip
    return {**row, **more}


def test_a_row_explained() -> None:
    x = explain(_row(), Policy(), True)
    assert x["tree"]["outcome"] == "track*" and x["bod"]["timeline"] == "3 days"
    assert [i["point"] for i in x["bod"]["inputs"]] == ["in_kev", "exposure", "automatable", "technical_impact"]
    assert [i["estimated"] for i in x["tree"]["inputs"]] == [True, False, True, False]
    assert [r["state"] for r in x["rules"]] == ["applied", "raised", "not-met", "nothing-to-raise"]
    assert "differs" not in x and x["changes"]
    other = explain(_row(), Policy(bod_3_days_to_act=False), False)
    assert other["differs"] == "ATTEND" and other["policy_known"] is False
    old = explain(_row(exploitation={"value": "unknown"}), Policy(), True)
    assert old["changes"] == []  # a value outside the tables: nothing computed, nothing invented


def test_the_decision_page_explains_and_the_guided_review_too() -> None:
    from verdict.service.guided import _rules
    from verdict.service.triagepages import decision_page

    row = _row(reasons=[], review_reasons=[], publicly_exposed=True,
               reach={"path": [{"label": "internet"}, {"label": "vpn-01", "via": "https on 443"}]})  # fmt: skip
    row["explained"] = explain(row, Policy(), True)
    page = decision_page({"tenant": "demo", "decision": row, "graph": {}})
    for said in ("Why this decision, step by step", "The policy of the tenant", "nothing to raise",
                 "How the asset is reached", "internet → vpn-01", "What would change it",
                 "open → <b>controlled</b>"):  # fmt: skip
        assert said in page, said
    fr = _rules(row["explained"], "fr")
    assert "La politique, règle par règle" in fr and "Ce qui la ferait changer" in fr
    assert "↓ Exposition controlled → ATTEND" in fr


def test_the_api_and_the_chat_say_it() -> None:
    contract = (ROOT / "ngvm/src/ngvm/schemas/openapi/verdict.v1.yaml").read_text()
    assert "        explained:" in contract and "nothing-to-raise" in contract
    tools = (ROOT / "verdict/src/verdict/service/tools.py").read_text()
    assert "`explained` (v0.38.0)" in tools


def test_release_recorded() -> None:
    assert "## v0.38.0 — " in (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    hld = (ROOT / "docs" / "hld" / "00-product-strategy.md").read_text(encoding="utf-8")
    assert re.search(r"^\| v0\.38\.0( \(current\))? \|", hld, re.M)
    chart = (ROOT / "deploy/charts/ngvm-tenant/Chart.yaml").read_text()
    assert re.search(r"^version: 0\.(3[8-9]\.\d+|[4-9]\d\.\d+)$", chart, re.M)
