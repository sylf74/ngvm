# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""What is known of the exploitation of an alert's CVEs, and whether the alert is new or an update (v0.41.0).

A source touching the sheet of a vulnerability of 2024 (references added, a score) reached the analysts like
a vulnerability of the day, with a level nothing on the card explained: CVE-2024-36971, exploited as a
zero-day and in KEV, read "INFO, none of the urgent reasons (KEV...)". The card now says both apart: how bad it
is (exploited, zero-day, since when) and what is new.
"""

from __future__ import annotations

import datetime as dt
from typing import Any

from ngvm.gti import ssvc_exploitation

FRESH_DAYS = 30  # a CVE, its entry in KEV or its first exploitation younger than this is news


def _day(value: Any) -> str:
    """The day of an ISO date or date-time, "" when it is none."""
    text = str(value or "")[:10]
    try:
        return dt.date.fromisoformat(text).isoformat()
    except ValueError:
        return ""


def _kev_day(record: Any) -> str:
    return _day((record.kev or {}).get("dateAdded") or (record.adp_kev or {}).get("dateAdded"))


def _exploited(record: Any) -> bool:
    return record.in_kev or ssvc_exploitation(record.gti)[0] == "active" or bool((record.gti or {}).get("in_the_wild"))


def exploitation(records: list[Any]) -> dict[str, Any]:
    """Exploited or not, as a zero-day or not, the first day known, the day of KEV and GTI's ratings; {}
    without a record. The ratings are those of the worst CVE: the first exploited one, else the first."""
    if not records:
        return {}
    hit = [r for r in records if _exploited(r)]
    gti = next((r.gti for r in [*hit, *records] if r.gti), None) or {}
    days = [d for r in hit for d in (_day((r.gti or {}).get("first_exploitation")), _kev_day(r)) if d]
    return {
        "exploited": bool(hit),
        "zero_day": any((r.gti or {}).get("zero_day") for r in records),
        "since": min(days, default=""),
        "kev": min((d for r in records if (d := _kev_day(r))), default=""),
        "gti": {
            k: str(gti.get(v) or "")
            for k, v in (("risk", "risk_rating"), ("priority", "priority"), ("exploit", "exploit_availability"))
        },
        "gti_change": dict(gti.get("last_change") or {}),
    }


def fresh(records: list[Any], now: dt.datetime | None = None) -> tuple[bool, list[str]]:
    """Whether a CVE was published lately, and what is new on the exploitation of the others."""
    limit = ((now or dt.datetime.now(dt.UTC)).date() - dt.timedelta(days=FRESH_DAYS)).isoformat()
    # A record without a date says nothing of its age: new, rather than wrongly old.
    young = any(not _day(r.published) or _day(r.published) >= limit for r in records)
    what = []
    for r in records:
        if (day := _kev_day(r)) >= limit:
            what.append(f"{r.cve_id} entered KEV on {day}")
        if (day := _day((r.gti or {}).get("first_exploitation"))) >= limit:
            what.append(f"{r.cve_id} first exploited on {day}")
    return young, what


def routine(records: list[Any], now: dt.datetime | None = None) -> bool:
    """Every CVE is old, and nothing new is known of its exploitation: a revision of its sheet."""
    young, what = fresh(records, now)
    return bool(records) and not young and not what


RADAR_WHY = {"raised": "the event moved up a level", "cve": "the event has its first CVE id"}


def news(alert: Any, now: dt.datetime | None = None) -> dict[str, Any]:
    """{"state": "new" | "updated", "published": day of the oldest CVE, "changed": [...]}."""
    records = list(alert.records)
    young, what = fresh(records, now)
    changed = list(alert.update) or [RADAR_WHY[w] for w in [alert.radar.get("why", "")] if w in RADAR_WHY]
    if not alert.update:
        changed += what
    updated = bool(alert.update) or alert.radar.get("why") in RADAR_WHY or (bool(records) and not young)
    return {
        "state": "updated" if updated else "new",
        "published": min((d for r in records if (d := _day(r.published))), default=""),
        "changed": changed if updated else [],
    }
