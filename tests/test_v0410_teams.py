# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""v0.41.0: the Teams card says how bad an alert is and whether it is new; the radar's level follows."""

import datetime as dt
import json
from types import SimpleNamespace

import pytest

from ngvm.models import VulnRecord
from via.alert import news, radar, teams
from via.alert.kinds import explain
from via.alert.watch import Item
from via.intel.gti import parse_gti

NOW = dt.datetime(2026, 12, 31, 7, 0, tzinfo=dt.UTC)
CVE = "CVE-2099-0001"


def _ts(day: str) -> int:
    return int(dt.datetime.fromisoformat(day + "T12:00:00+00:00").timestamp())


def _gti(first="2024-05-30", tags=("was_zero_day", "observed_in_the_wild")):
    return parse_gti({"data": {"id": f"vulnerability--{CVE.lower()}", "attributes": {
        "name": CVE, "exploitation_state": "Confirmed", "exploit_availability": "Privately Held",
        "risk_rating": "MEDIUM", "priority": "P1", "tags": list(tags),
        "exploitation": {"first_exploitation": _ts(first)},
        "version_history": [{"date": _ts("2026-11-16"), "version_notes": ["cpes: Updated"]},
                            {"date": _ts("2026-12-30"), "version_notes": ["sources: Multiple sources added"]}],
    }}})  # fmt: skip


def _record(published="2024-06-10", kev="2024-08-07", gti=None):
    return VulnRecord(CVE, "PUBLISHED", published, "A flaw.", [], [], [], None, None, [],
                      kev={"dateAdded": kev} if kev else None, gti=gti)  # fmt: skip


def _event(record, state=None, source="Google Threat Intelligence"):
    item = Item(f"gti:{CVE}", "gti-radar", CVE, [CVE], "2026-12-31", source=source)
    return radar.assess([item], {CVE: record}, state if state is not None else {}, radar.RadarConfig(), NOW)


def _card(record, why="new"):
    [(event, _)] = _event(record)
    alert = SimpleNamespace(records=[record], update=[], radar={"why": why})
    entry = {
        "id": "a", "title": CVE, "level": event["alerted"], "cves": [CVE], "published": "2026-12-31 07:00 UTC",
        "reasons": ["in the CISA KEV catalogue"], "kind": {"kind": "alerte", "rule": {"when": {"kev": True}}},
        "radar": {"score": event["score"]}, "news": news.news(alert, NOW),
        "exploitation": news.exploitation([record]),
    }  # fmt: skip
    return entry, teams.card(SimpleNamespace(id="via"), entry, 1, 1, "", NOW)["attachments"][0]["content"]


def _tags(content):
    return [(c["items"][0]["text"], c["style"]) for c in content["body"][0]["columns"]]


def _facts(content):
    return {f["title"]: f["value"] for b in content["body"] if b["type"] == "FactSet" for f in b["facts"]}


def test_the_view_of_gti():
    view = _gti()
    assert view["zero_day"] and view["in_the_wild"] and view["priority"] == "P1"
    assert view["last_change"] == {"on": "2026-12-30", "what": "sources: Multiple sources added"}
    bare = parse_gti({"attributes": {"tags_details": [{"value": "was_zero_day"}], "version_history": [{"date": "x"}]}})
    assert bare["zero_day"] and not bare["in_the_wild"] and bare["last_change"] == {}


def test_an_old_exploited_zero_day_revised_by_its_source():
    entry, content = _card(_record(gti=_gti()))
    assert entry["level"] == "info"
    assert _tags(content) == [("UPDATED", "warning"), ("ZERO-DAY", "attention"), ("EXPLOITED", "attention")]
    facts = _facts(content)
    assert facts["Exploitation"] == (
        "exploited in the wild, as a zero-day, since 2024-05-30 · in CISA KEV since 2024-08-07"
    )
    assert facts["GTI"].startswith("risk medium · priority P1 · exploit privately held · last change 2026-12-30")
    assert facts["What is new"].startswith("nothing on the exploitation")
    assert facts["CVE published"] == "2024-06-10" and facts["Source dated"] == "2026-12-31 07:00 UTC"
    assert "none of the urgent reasons" not in facts["Why"] and "KEV" in facts["Why"]


@pytest.mark.parametrize(
    ("record", "state"),
    [
        (_record("2026-12-29", None, _gti("2026-12-29")), "new"),
        (_record("2026-12-29", "2026-12-30"), "new"),
        (_record("2024-06-10", "2026-12-30"), "updated"),  # an old CVE entering KEV: an update, and urgent
    ],
)
def test_an_exploitation_that_is_news_is_urgent(record, state):
    entry, content = _card(record)
    assert entry["level"] == "urgent" and _tags(content)[0][0] == state.upper()
    if state == "updated":
        assert _facts(content)["What is new"] == f"{CVE} entered KEV on 2026-12-30"


def test_a_second_source_makes_an_old_cve_news_again():
    record, state = _record(gti=_gti()), {}
    assert _event(record, state)[0][0]["alerted"] == "info"
    [(event, why)] = _event(record, state, "A research blog")
    assert (event["alerted"], why) == ("urgent", "raised")


def test_what_is_not_exploited_and_the_reason_said():
    record = _record("2026-12-30", None)
    known = news.exploitation([record])
    assert not known["exploited"] and not known["zero_day"] and news.exploitation([]) == {}
    entry = {"level": "info", "reasons": [], "news": {"state": "new"}, "exploitation": known}
    assert "none of the urgent reasons" in explain(entry)
    content = teams.card(SimpleNamespace(id="via"), entry, 1, 1, "", NOW)["attachments"][0]["content"]
    assert _tags(content) == [("NEW", "good")] and _facts(content)["Exploitation"] == "none confirmed"


def test_the_client_s_card_has_the_tags_without_the_licensed_ratings():
    entry, _ = _card(_record(gti=_gti()))
    content = teams.client_card(SimpleNamespace(id="via"), entry, NOW)["attachments"][0]["content"]
    assert _tags(content)[0] == ("UPDATED", "warning") and content["body"][1]["text"].startswith("ALERT — ")
    assert not {"GTI", "Level", "Tenant", "Magnitude"} & set(_facts(content))
    assert "Multiple sources" not in json.dumps(content)


def test_an_alert_drafted_before_has_no_tag():
    content = teams.card(SimpleNamespace(id="via"), {"title": CVE, "level": "info"}, 1, 1, "", NOW)
    assert content["attachments"][0]["content"]["body"][0]["type"] == "TextBlock"


def test_the_view_of_the_search_serves_when_no_cve_is_looked_up(monkeypatch):
    """NGVM_GTI_SCOPE=radar: the record comes without GTI, the search had everything."""
    from via.intel import collect

    found = SimpleNamespace(records=[_record("2026-12-29", None)], notes=[])
    monkeypatch.setattr(collect, "collect", lambda *a, **k: found)
    item = Item(f"gti:{CVE}", "gti-radar", CVE, [CVE], "2026-12-31", source="GTI", facts={"view": _gti("2026-12-29")})
    profile = SimpleNamespace(id="via", alerts={"mode": "radar"})
    [alert] = radar.alerts([item], profile, None, SimpleNamespace(radar={}), NOW)
    assert alert.level == "urgent" and "gti_active" in alert.reasons
    known = news.exploitation(alert.records)
    assert known["zero_day"] and known["exploited"] and known["gti"]["priority"] == "P1"
