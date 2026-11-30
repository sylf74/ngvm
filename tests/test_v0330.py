# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""v0.33.0: accepted risks, downgrades, the probe of a connector."""

from __future__ import annotations

import copy
import datetime as dt
import json

import httpx
import pytest
import yaml

from detect.probe import probe, summary
from verdict import downgrades, exceptions
from verdict.cli import main as verdict_main
from verdict.report import write_all
from verdict.reporting import build as build_reporting

from .test_pipeline import _run
from .test_v0200 import dec, dispatcher
from .test_v0310 import CIS


def _accept(run, cve="CVE-2024-3400", assets=("*",), approved=-10, expires=60, **extra):
    day = dt.date.fromisoformat(run.generated_at[:10])
    return {
        "id": extra.pop("id", "RA-2026-001"),
        "cves": [cve],
        "assets": list(assets),
        "justification": "the WAF blocks the vulnerable path until the upgrade",
        "approver": "CISO ACME",
        "approved": (day + dt.timedelta(days=approved)).isoformat(),
        "expires": (day + dt.timedelta(days=expires)).isoformat(),
        **extra,
    }


# -- the file ---------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "change, message",
    [
        ({"expires": "2027-12-31", "approved": "2026-11-30"}, "more than 365 days"),
        ({"expires": "2026-11-01", "approved": "2026-11-30"}, "expires before"),
        ({"cves": ["log4shell"]}, "cves"),
        ({"assets": []}, "assets"),
        ({"justification": "ok"}, "justification"),
    ],
)
def test_an_acceptance_is_checked(change, message) -> None:
    base = {"id": "RA-1", "cves": ["CVE-2026-1234"], "assets": ["web01"], "justification": "a WAF rule blocks it",
            "approver": "CISO", "approved": "2026-11-30", "expires": "2027-01-31"}  # fmt: skip
    with pytest.raises(exceptions.ExceptionsError, match=message):
        exceptions.parse({"schema_version": 1, "exceptions": [{**base, **change}]})
    with pytest.raises(exceptions.ExceptionsError, match="twice"):
        exceptions.parse({"schema_version": 1, "exceptions": [base, base]})
    assert exceptions.load(None) == []


def test_the_command_says_each_acceptance_and_its_state(tmp_path, capsys) -> None:
    data = {"schema_version": 1, "exceptions": [
        {"id": "RA-1", "cves": ["CVE-2026-1234"], "assets": ["web*"], "justification": "a WAF rule blocks it",
         "approver": "CISO", "approved": "2026-11-01", "expires": "2026-12-05"}]}  # fmt: skip
    (tmp_path / "exceptions.yaml").write_text(yaml.safe_dump(data))
    assert verdict_main(["exceptions", str(tmp_path / "exceptions.yaml"), "--today", "2026-11-30"]) == 0
    out = capsys.readouterr().out
    assert "RA-1: expiring, until 2026-12-05" in out and "1 accepted risk(s), valid" in out
    (tmp_path / "bad.yaml").write_text("schema_version: 1\nexceptions: [{id: x}]\n")
    assert verdict_main(["exceptions", str(tmp_path / "bad.yaml")]) == 2


# -- the run ---------------------------------------------------------------------------------------
def test_an_accepted_finding_keeps_its_decision_and_leaves_the_lists(settings, sources, profile, tmp_path) -> None:
    run = _run(settings, sources, profile)
    pan = next(r for r in run.rows if r.cve_id == "CVE-2024-3400")
    assert pan.delivery_decision == "ACT"
    accepted = exceptions.parse({"schema_version": 1, "exceptions": [
        _accept(run, reference="CHG0012345"),
        _accept(run, cve="CVE-2099-10002", id="RA-OLD", approved=-100, expires=-1),
        _accept(run, cve="CVE-2099-10001", assets=("no-such-host",), id="RA-NONE"),
    ]})  # fmt: skip
    exceptions.apply(run, accepted)
    assert pan.delivery_decision == "ACT" and pan.risk_accepted["id"] == "RA-2026-001"
    assert pan.risk_accepted["reference"] == "CHG0012345"
    states = {e["id"]: (e["state"], e["findings"]) for e in run.exceptions}
    assert states["RA-2026-001"][0] == "active" and states["RA-2026-001"][1] >= 1
    assert states["RA-OLD"] == ("expired", 0) and states["RA-NONE"] == ("active", 0)
    assert not any(r.risk_accepted for r in run.rows if r.cve_id != "CVE-2024-3400")

    target = write_all(run, tmp_path)
    doc = json.loads((target / "triage.json").read_text())
    assert [e["id"] for e in doc["exceptions"]] == ["RA-2026-001", "RA-OLD", "RA-NONE"]
    report = (target / "report.md").read_text()
    act = report.split("## ACT")[1].split("## ATTEND")[0]
    assert "CVE-2024-3400" not in act and "accepted risks: " in report and "| RA-2026-001 |" in report
    data = build_reporting(run)
    d = next(x for x in data["decisions"] if x["cve"] == "CVE-2024-3400")
    assert d["risk_accepted"] == "RA-2026-001" and d["risk_expires"]
    assert data["totals"]["risk_accepted"] >= 1 and data["totals"]["downgrades"] == 0


def test_an_acceptance_matches_the_asset_by_name_or_pattern(settings, sources, profile) -> None:
    run = _run(settings, sources, profile)
    pan = next(r for r in run.rows if r.cve_id == "CVE-2024-3400")
    short = pan.asset_id.split(".")[0]
    for pattern, hit in ((short.upper(), True), (short[:2] + "*", True), ("zz*", False)):
        r = copy.deepcopy(run)
        exceptions.apply(r, exceptions.parse({"schema_version": 1, "exceptions": [_accept(r, assets=(pattern,))]}))
        assert bool(next(x for x in r.rows if x.cve_id == "CVE-2024-3400").risk_accepted) is hit, pattern
    later = copy.deepcopy(run)
    exceptions.apply(later, exceptions.parse({"schema_version": 1, "exceptions": [_accept(later, approved=3)]}))
    assert later.exceptions[0]["state"] == "future" and not any(x.risk_accepted for x in later.rows)


def test_an_accepted_decision_leaves_no_ticket(tmp_path) -> None:
    a = "host:web01.dmz"
    accepted = {**dec(2, a, "ACT", ["nginx 1.27.3"]), "risk_accepted": "RA-1"}
    d, tool = dispatcher(tmp_path, [dec(1, a, "ACT", ["openssl 3.0.15"]), accepted])
    d.process_run()
    assert [k for k, _, _ in tool.created] == [f"{a} / openssl 3.0.15"]


# -- downgrades ------------------------------------------------------------------------------------
def test_an_act_gone_down_without_a_fix_and_an_exploited_asset_less_exposed(settings, sources, profile, tmp_path):
    run = _run(settings, sources, profile)
    write_all(run, tmp_path / "before")
    previous = json.loads(next((tmp_path / "before").glob("*/*/triage.json")).read_text())
    assert downgrades.compare(previous, run) == []
    attend = next(r for r in run.rows if r.delivery_decision == "ATTEND")
    pan = next(r for r in run.rows if r.cve_id == "CVE-2024-3400")
    for row in previous["rows"]:
        if row["cve_id"] == attend.cve_id and row["asset_id"] == attend.asset_id:
            row["delivery_decision"], row["epss"] = "ACT", 0.97
    asset = next(a for a in previous["assets"] if a["id"] == (pan.asset_id_full or pan.asset_id))
    current = next(a for a in run.assets if a["id"] == asset["id"])
    asset["exposure"], current["exposure"] = "open", "controlled"
    downgrades.apply(run, previous)
    kinds = {d["kind"]: d for d in run.downgrades}
    assert kinds["decision"]["cve"] == attend.cve_id and kinds["decision"]["to"] == "ATTEND"
    assert any(w.startswith("EPSS 0.97 ->") for w in kinds["decision"]["why"])
    assert kinds["exposure"]["from"] == "open" and "CVE-2024-3400" in kinds["exposure"]["exploited"]
    target = write_all(run, tmp_path / "after")
    assert "## Downgrades" in (target / "report.md").read_text()
    assert json.loads((target / "triage.json").read_text())["downgrades"]
    assert downgrades.read_previous(tmp_path / "none.json", profile.id) is None
    other = tmp_path / "other.json"
    other.write_text(json.dumps({**previous, "client": {"id": "someone-else"}}))
    assert downgrades.read_previous(other, profile.id) is None


# -- the probe -------------------------------------------------------------------------------------
def test_the_probe_reports_field_names_never_values(tmp_path) -> None:
    def sn(request):
        table = request.url.path.rsplit("/", 1)[1]
        return httpx.Response(200, json={"result": CIS[table]})

    (tmp_path / "pw").write_text("pw")
    (tmp_path / "sn.yaml").write_text(yaml.safe_dump({"url": "https://acme.service-now.com", "user": "ngvm-cmdb",
                                                      "secret_file": str(tmp_path / "pw"),
                                                      "classes": ["cmdb_ci_server", "cmdb_ci_computer"]}))  # fmt: skip
    report = probe("servicenow", tmp_path / "sn.yaml", transport=httpx.MockTransport(sn))
    assert report["outcome"] == "complete" and report["read"]["observations"] == 1
    text = json.dumps(report)
    assert "srv01" not in text and "10.0.5.5" not in text and "Billing" not in text
    first = report["requests"][0]
    assert first["path"].endswith("/cmdb_ci_server") and "sysparm_query" in first["query"]
    assert "result[].name.display_value" in first["fields"]
    assert report["expected_fields"]["not_seen"] == []
    assert summary(report)[0] == "probe servicenow: complete"


def test_the_probe_stops_early_and_keeps_the_instance_s_refusal(tmp_path) -> None:
    def refused(request):
        return httpx.Response(403, json={"error": {"message": "User Not Authorized", "detail": "ACL"}})

    (tmp_path / "pw").write_text("pw")
    (tmp_path / "sn.yaml").write_text(yaml.safe_dump({"url": "https://acme.service-now.com", "user": "u",
                                                      "secret_file": str(tmp_path / "pw")}))  # fmt: skip
    report = probe("servicenow", tmp_path / "sn.yaml", transport=httpx.MockTransport(refused))
    assert report["outcome"] == "failed" and report["requests"][0]["error"] == "User Not Authorized"
    assert report["statuses"] == {"403": 1}

    def many(request):
        return httpx.Response(200, json={"result": [{"sys_id": {"value": "x"}}] * 3})

    stopped = probe("servicenow", tmp_path / "sn.yaml", max_requests=2, transport=httpx.MockTransport(many))
    assert stopped["outcome"] in ("stopped", "complete") and len(stopped["requests"]) <= 2
    (tmp_path / "e.yaml").write_text(yaml.safe_dump({"folder": str(tmp_path)}))
    files = probe("easm", tmp_path / "e.yaml")
    assert files["outcome"] == "failed" and "tenable-asm" in files["detail"]
