# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""v0.29.2: GTI for the radar only, twice a day.

- `NGVM_GTI_SCOPE=radar`: the shared service asks GTI nothing about CVEs nor technologies; only the
  radar's search is made.
- The source `gti-radar` is read every 12 hours (`every_hours`), on the last 24 hours at least, up to
  three pages of 40 (`pages`), one call each.
"""

from __future__ import annotations

import datetime as dt
import re
from types import SimpleNamespace

import httpx
import pytest

from via.alert import watch
from via.alert.feeds import Source, load_catalogue
from via.alert.watch import State, _read_gti
from via.intel.sources import Sources

from .conftest import ROOT

NOW = dt.datetime(2026, 11, 23, 8, 0, tzinfo=dt.UTC)


def _views(n: int, start: int = 0) -> list[dict]:
    return [{"id": f"vulnerability--{i}", "cve": f"CVE-2099-{i:05}", "title": f"V{i}", "url": "https://example.org",
             "exploitation_state": "confirmed"} for i in range(start, start + n)]  # fmt: skip


def test_the_radar_s_search_runs_twice_a_day(monkeypatch) -> None:
    asked = []
    monkeypatch.setattr(watch, "discovered", lambda sources, query, pages=1: asked.append((query, pages)) or _views(3))
    sources = SimpleNamespace(settings=SimpleNamespace(gti_enabled=True))
    src = Source("gti-radar", "GTI", "research", "gti", every_hours=12, pages=3)
    state = State()
    assert _read_gti(sources, src, state, NOW) == [] and asked == []  # the first passage marks only
    assert _read_gti(sources, src, state, NOW + dt.timedelta(hours=1)) == [] and asked == []  # not due
    got = _read_gti(sources, src, state, NOW + dt.timedelta(hours=12))
    assert len(got) == 3 and len(asked) == 1
    query, pages = asked[0]
    assert pages == 3 and query.endswith("last_modification_date:2026-11-22+")  # 24 hours at least
    assert _read_gti(sources, src, state, NOW + dt.timedelta(hours=13)) == [] and len(asked) == 1
    assert _read_gti(sources, src, state, NOW + dt.timedelta(hours=24)) == []  # due, nothing new
    assert len(asked) == 2
    every = Source("gti-radar", "GTI", "research", "gti")  # every passage, as before
    state = State()
    _read_gti(sources, every, state, NOW)
    _read_gti(sources, every, state, NOW + dt.timedelta(minutes=10))
    assert asked[-1][0].endswith("last_modification_date:2026-11-23+")


def test_what_is_beyond_the_cap_comes_with_the_next_search(monkeypatch) -> None:
    monkeypatch.setattr(watch, "discovered", lambda sources, query, pages=1: _views(55))
    sources = SimpleNamespace(settings=SimpleNamespace(gti_enabled=True))
    src = Source("gti-radar", "GTI", "research", "gti", every_hours=12, pages=3)
    state = State(marks={"gti-radar": "2026-11-22"})
    first = _read_gti(sources, src, state, NOW)
    second = _read_gti(sources, src, state, NOW + dt.timedelta(hours=12))
    assert len(first) == 40 and len(second) == 15
    assert not {i.key for i in first} & {i.key for i in second}


def test_the_search_follows_the_cursor_one_call_a_page(settings, monkeypatch) -> None:
    monkeypatch.setenv("GTI_API_KEY", "k")
    settings.sources.gti_daily_calls = 10
    calls = []

    def handler(request):
        cursor = request.url.params.get("cursor", "")
        calls.append(cursor)
        nxt = {"": "c2", "c2": "c3", "c3": "c4"}[cursor]
        return httpx.Response(200, json={"data": [{"id": f"x{cursor}"}], "meta": {"cursor": nxt}})

    sources = Sources(settings.sources, transport=httpx.MockTransport(handler))
    found = sources.gti_search("collection_type:vulnerability", pages=3)
    assert calls == ["", "c2", "c3"] and len(found) == 3 and sources.gti_calls == 3
    assert sources.gti_budget.used()["calls"] == 3
    sources.gti_search("collection_type:vulnerability", pages=3)  # cached: no call
    assert len(calls) == 3


def test_the_radar_scope_asks_gti_nothing_else(monkeypatch, tmp_path, sources) -> None:
    from ngvm.config import describe_gti, gti_lookups, load_settings
    from via.intel import collect as collect_mod

    from .test_v0220 import _service

    monkeypatch.setenv("NGVM_GTI_ENABLED", "true")
    monkeypatch.setenv("NGVM_GTI_SCOPE", "radar")
    loaded = load_settings()
    assert loaded.sources.gti_scope == "radar" and not gti_lookups(loaded.sources)
    assert "for the radar's search only" in describe_gti(loaded)

    asked = []
    monkeypatch.setattr(collect_mod, "enrich", lambda srcs, records: asked.append(len(records)) or [])
    sources.settings.gti_enabled, sources.settings.gti_scope = True, "radar"
    collect_mod.collect_direct(sources, ["CVE-2099-10001"])
    assert asked == []  # no lookup of the CVE
    sources.settings.gti_scope = "all"
    collect_mod.collect_direct(sources, ["CVE-2099-10001"])
    assert asked == [1]

    service = _service(tmp_path, gti=True)
    service.settings.sources.gti_scope = "radar"
    assert service.search_technologies() == [
        "GTI: for the radar only (NGVM_GTI_SCOPE=radar), no search on the technologies"
    ]
    monkeypatch.setenv("NGVM_GTI_SCOPE", "cve")
    with pytest.raises(ValueError, match="all or radar"):
        load_settings()


def test_the_catalogue_reads_gti_twice_a_day() -> None:
    radar = {s.id: s for s in load_catalogue(ROOT / "config/watch-sources.yaml")}["gti-radar"]
    assert (radar.every_hours, radar.pages) == (12, 3)
    pipeline = (ROOT / "templates/client-pipeline.yml").read_text(encoding="utf-8")
    assert "NGVM_GTI_SCOPE" in pipeline
    assert "NGVM_GTI_SCOPE" in (ROOT / "docs/radar.md").read_text(encoding="utf-8")


def test_release_recorded() -> None:
    assert "## v0.29.2 — " in (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    chart = (ROOT / "deploy/charts/ngvm-tenant/Chart.yaml").read_text()
    assert re.search(r"^version: 0\.(29\.([2-9]|\d\d+)|[3-9]\d\.\d+)$", chart, re.M)
