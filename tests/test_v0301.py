# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""v0.30.1: the alerts a tenant's profile sends to the client without an analyst, in its windows."""

from __future__ import annotations

import argparse
import datetime as dt
import json
from types import SimpleNamespace

import pytest

from via.alert import autosend, teams
from via.alert.autosend import AutoSend, AutoSendError, Window, chosen

from .conftest import ROOT
from .test_v0291 import _watch

PARIS = "Europe/Paris"
KEV = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
DAYS = autosend.DAYS


def _profile(auto, timezone=PARIS):
    return SimpleNamespace(alerts={"auto_send": auto}, sla=SimpleNamespace(timezone=timezone))


def _at(text: str) -> dt.datetime:  # a local time in Paris, as an instant
    from zoneinfo import ZoneInfo

    return dt.datetime.fromisoformat(text).replace(tzinfo=ZoneInfo(PARIS)).astimezone(dt.UTC)


OUT_OF_HOURS = {"kinds": ["alerte", "hot_topic"],
                "windows": [{"days": "mon-fri", "from": "18:30", "to": "08:00"}, {"days": "sat-sun"}]}  # fmt: skip


@pytest.mark.parametrize(
    "local, open_",
    [
        ("2026-11-23T07:59", True),  # Monday before 08:00
        ("2026-11-23T08:00", False),
        ("2026-11-23T12:00", False),
        ("2026-11-23T18:30", True),
        ("2026-11-27T23:45", True),  # Friday night
        ("2026-11-28T12:00", True),  # Saturday
        ("2026-11-29T23:59", True),  # Sunday
    ],
)
def test_the_windows_are_times_of_day_on_the_days_they_name(local, open_) -> None:
    auto = autosend.settings(_profile(OUT_OF_HOURS))
    assert auto.timezone == PARIS  # the client's, from sla.timezone
    assert (auto.window(_at(local)) is not None) is open_


def test_a_window_in_the_day_and_a_list_of_days() -> None:
    w = Window(autosend._days("mon,wed-thu"), dt.time(9, 0), dt.time(12, 0))
    assert w.days == {0, 2, 3} and w.text() == "mon,wed,thu 09:00-12:00"
    assert w.holds(dt.datetime(2026, 11, 25, 10, 0)) and not w.holds(dt.datetime(2026, 11, 24, 10, 0))
    assert Window(autosend._days("sat-mon")).days == {5, 6, 0}


@pytest.mark.parametrize(
    "auto, message",
    [
        ({"kinds": ["urgent"], "windows": [{}]}, "kinds"),
        ({"kinds": ["alerte"], "windows": []}, "at least one window"),
        ({"kinds": ["alerte"], "windows": [{"days": "weekdays"}]}, "windows\\[0\\]: days"),
        ({"kinds": ["alerte"], "windows": [{"from": "8:00"}]}, "HH:MM"),
    ],
)
def test_wrong_settings_say_what_is_wrong(auto, message) -> None:
    with pytest.raises(AutoSendError, match=message):
        autosend.settings(_profile(auto))


def test_nothing_without_the_section_and_the_profile_schema_takes_it() -> None:
    from ngvm.profile import validate_profile_data

    assert autosend.settings(SimpleNamespace(alerts={})) is None
    base = {"schema_version": 2, "client": {"id": "x", "name": "X", "updated": "2026-11-27"}}
    assert validate_profile_data({**base, "alerts": {"auto_send": {**OUT_OF_HOURS, "max_per_passage": 3}}}) == []
    bad = {"kinds": ["alerte"], "windows": [{"days": "mon-fri", "from": "18h30"}]}
    assert validate_profile_data({**base, "alerts": {"auto_send": bad}}) != []


def test_the_kinds_the_radar_the_earlier_passages_and_the_cap() -> None:
    auto = AutoSend(["alerte", "hot_topic"], [Window(set(range(7)))], max_per_passage=2)
    index = [{"id": "a1", "kind": {"kind": "alerte"}}, {"id": "a2", "kind": {"kind": "information"}},
             {"id": "a3", "kind": {"kind": "hot_topic"}, "radar": {"id": "e"}},
             {"id": "a4", "kind": {"kind": "hot_topic"}}, {"id": "a5", "kind": {"kind": "alerte"}},
             {"id": "a6", "kind": {"kind": "alerte"}}]  # fmt: skip
    todo, left = chosen(index, auto, already={"a4"})
    assert [a["id"] for a in todo] == ["a1", "a5"] and [aid for aid, _ in left] == ["a6"]
    assert "max_per_passage" in left[0][1]


# -- a passage ------------------------------------------------------------------------------------------
def _today_is_not(open_today: bool) -> str:
    today = dt.datetime.now(dt.UTC).astimezone(autosend.ZoneInfo(PARIS)).weekday()
    days = [DAYS[d] for d in range(7) if (d == today) is open_today]
    return ",".join(days)


def _mails(tmp_path):
    return {p.name: p.read_text(encoding="utf-8") for p in (tmp_path / "alerts" / "outbox").glob("*.eml")}


def test_in_a_window_the_alert_goes_to_the_client_and_the_analysts_get_a_copy(tmp_path) -> None:
    auto = {"kinds": ["alerte"], "windows": [{"days": _today_is_not(True)}], "timezone": PARIS}
    index, log = _watch(tmp_path, {"level": "all", "recipients": ["soc@client.example"], "auto_send": auto})
    pan = index["example-client-CERTFR-2024-ALE-006"]
    assert pan["auto_sent"].endswith("to soc@client.example") and "window " in pan["auto_sent"]
    assert f"auto-send: {pan['id']}: " in log
    others = [a for a in index.values() if a["id"] != pan["id"]]
    assert others and not any(a.get("auto_sent") for a in others)  # information: waits for an analyst
    mails = list(_mails(tmp_path).values())
    client = [m for m in mails if "To: soc@client.example" in m]
    assert len(client) == 1 and "Sent automatically" not in client[0] and "Draft written" not in client[0]
    copy = [m for m in mails if "analyst@example.org" in m and pan["id"] in m]
    assert copy and "[Sent automatically][example-client]" in copy[0] and "Nothing to validate" in copy[0]
    journal = [json.loads(line) for line in (tmp_path / "alerts-log.jsonl").read_text().splitlines()]
    sent = [e for e in journal if e["event"] == "sent"]
    assert len(sent) == 1 and sent[0]["by"].startswith("automatic sending (") and sent[0]["language"] == "en"


def test_out_of_its_windows_everything_waits_for_an_analyst(tmp_path) -> None:
    auto = {"kinds": ["alerte", "hot_topic", "information"], "windows": [{"days": _today_is_not(False)}]}
    index, log = _watch(tmp_path, {"level": "all", "recipients": ["soc@client.example"], "auto_send": auto})
    assert not any(a.get("auto_sent") for a in index.values()) and "auto-send: outside its windows" in log
    assert not [m for m in _mails(tmp_path).values() if "To: soc@client.example" in m]
    assert all("[To validate]" in m for m in _mails(tmp_path).values())


def test_send_alerts_does_not_send_again_what_went_by_itself(tmp_path, capsys) -> None:
    from via.alert.cli import cmd_send

    auto = {"kinds": ["alerte"], "windows": [{"days": _today_is_not(True)}]}
    index, _ = _watch(tmp_path, {"level": "all", "recipients": ["soc@client.example"], "auto_send": auto})
    before = len(_mails(tmp_path))
    args = argparse.Namespace(profile=str(tmp_path / "client.yaml"), contacts=None, alerts=str(tmp_path / "alerts"),
                              only=None, edits=None, journal=None)  # fmt: skip
    assert cmd_send(args) == 0
    assert "already sent automatically" in capsys.readouterr().out
    sent_now = [m for m in list(_mails(tmp_path).values()) if "To: soc@client.example" in m]
    assert len(_mails(tmp_path)) - before == len(index) - 1 and len(sent_now) == len(index)


def test_another_language_without_a_translation_gets_the_reference(tmp_path) -> None:
    from ngvm.profile import load_profile
    from via.alert.cli import _send_auto
    from via.alert.contacts import Contact

    index, _ = _watch(tmp_path, {"level": "all"})
    pan = index["example-client-CERTFR-2024-ALE-006"]
    profile = load_profile(tmp_path / "client.yaml")
    events = []
    settings = SimpleNamespace(llm=SimpleNamespace(enabled=False))
    contacts = [Contact("rssi@client.example", language="fr"), Contact("cert@client.example")]
    auto = AutoSend(["alerte"], [Window(set(range(7)))], timezone=PARIS)
    ok, said = _send_auto(pan, tmp_path / "alerts", profile, settings, contacts, auto, auto.windows[0], events.append,
                          str(tmp_path / "client.yaml"), [])  # fmt: skip
    assert ok and "rssi@client.example" in said and "cert@client.example" in said
    assert {e["language"] for e in events} == {"en"} and len(events) == 2  # the fr contact: the English reference


def test_the_client_s_card_says_nothing_of_the_tenant_nor_of_the_review(monkeypatch) -> None:
    profile = SimpleNamespace(id="acme", sla=SimpleNamespace(timezone=PARIS))
    alert = {"id": "a1", "title": "[ALERTE] PAN-OS", "level": "urgent", "kind": {"kind": "alerte"},
             "cves": ["CVE-2024-3400"], "client_name": "ACME", "published": "2026-11-27 07:00",
             "events": [{"when": "2026-11-27", "text": "CISA KEV", "title": "KEV", "url": KEV}]}  # fmt: skip
    content = teams.client_card(profile, alert)["attachments"][0]["content"]
    titles = [f["title"] for f in content["body"][2]["facts"]]
    assert (
        content["body"][0]["text"] == "ALERT — Vulnerability intelligence"
        and "Tenant" not in titles
        and "Level" not in titles
    )
    assert "For" in titles and "actions" not in content and "validate" not in json.dumps(content)
    monkeypatch.delenv("NGVM_TEAMS_CLIENT_WEBHOOK", raising=False)
    monkeypatch.delenv("NGVM_TEAMS_CLIENT_WEBHOOK_FILE", raising=False)
    assert teams.notify_client(profile, alert) == ""  # no webhook: nothing posted
    analysts = teams.card(profile, alert, 1, 2, "https://alerts.example.org/a1", status="sent automatically")
    assert "alert 1/2 sent automatically" in json.dumps(analysts)


def test_the_chart_and_the_pipeline_carry_the_client_s_webhook() -> None:
    helpers = (ROOT / "deploy/charts/ngvm-tenant/templates/_helpers.tpl").read_text(encoding="utf-8")
    assert "NGVM_TEAMS_CLIENT_WEBHOOK_FILE" in helpers and "/secrets/teams-client-webhook" in helpers
    pipeline = (ROOT / "templates/client-pipeline.yml").read_text(encoding="utf-8")
    assert 'put teams-client-webhook "${NGVM_TEAMS_CLIENT_WEBHOOK:-}"' in pipeline
    assert "auto_send" in (ROOT / "docs/alerts.md").read_text(encoding="utf-8")
