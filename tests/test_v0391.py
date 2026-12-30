"""v0.39.1: the run page says when the next daily run starts."""

import pytest

from verdict.service import supervision


@pytest.mark.parametrize(
    ("at", "said"),
    [
        ("2026-12-31T08:15+01:00", "next daily run 2026-12-31 07:15 (08:15 for the tenant)"),
        ("2026-12-31T00:30+01:00", "next daily run 2026-12-30 23:30 (00:30 for the tenant)"),
        ("2026-12-31T08:15+00:00", "next daily run 2026-12-31 08:15"),
    ],
)
def test_the_next_daily_run_is_in_the_header(at: str, said: str) -> None:
    html = supervision.page({"tenant": "acme", "agents": {"next_daily_run": at}})
    assert f"{said} · times in UTC" in html
    assert html.lower().count("next daily run") == 1


@pytest.mark.parametrize("at", ["", None, "unknown"])
def test_without_a_schedule_nothing_is_said(at: str | None) -> None:
    assert "next daily run" not in supervision.page({"tenant": "acme", "agents": {"next_daily_run": at}}).lower()
