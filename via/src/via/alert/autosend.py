# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""Alerts sent to the client without an analyst, in the windows the profile sets (v0.30.1, LLD
vulnerability-intelligence §3.14).

By default nothing reaches a client before an analyst validates it. `alerts.auto_send` lets the
watch send the alerts of some kinds by itself, at some hours only (nights, weekends):

  alerts:
    auto_send:
      kinds: [alerte, hot_topic]
      windows:
        - {days: mon-fri, from: "18:30", to: "08:00"}
        - {days: sat-sun}
      timezone: Europe/Paris          # default: sla.timezone, else UTC
      languages: translated           # or reference: English to every contact
      max_per_passage: 5              # beyond, the others wait for an analyst
      teams: true                     # also the client's Teams channel, when its webhook is set

A window is a time of day on the days it names: `from: "18:30", to: "08:00"` on mon-fri is
Monday to Friday from 18:30 to midnight and from midnight to 08:00 (a `from` after its `to` goes
over midnight); without `from` and `to`, the whole day. The facts of the sheet are the code's, its
prose the LLM's behind its guard (or the source's when the guard refuses it); a contact of another
language gets the LLM's translation, unchecked, or the English reference when it is refused. The
bulletin never says how it was written nor that nobody validated it: the analysts get a copy that
says it, the journal records it (`sent`, by `automatic sending`), the review page shows it.
"""

from __future__ import annotations

import datetime as dt
import re
from dataclasses import dataclass, field
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
HHMM = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")
BY = "automatic sending"
KINDS = ("alerte", "hot_topic", "information")


class AutoSendError(ValueError):
    pass


def _days(text: str) -> set[int]:
    out: set[int] = set()
    for part in str(text).lower().replace(" ", "").split(","):
        if "-" in part:
            a, b = part.split("-", 1)
            if a not in DAYS or b not in DAYS:
                raise AutoSendError(f"days {text!r}: mon, tue, wed, thu, fri, sat, sun, a range or a list")
            i, j = DAYS.index(a), DAYS.index(b)
            out |= set(range(i, j + 1)) if i <= j else set(range(i, 7)) | set(range(0, j + 1))
        elif part in DAYS:
            out.add(DAYS.index(part))
        else:
            raise AutoSendError(f"days {text!r}: mon, tue, wed, thu, fri, sat, sun, a range or a list")
    return out


def _time(value: Any, what: str) -> dt.time | None:
    if value in (None, ""):
        return None
    if not HHMM.match(str(value)):
        raise AutoSendError(f'{what} {value!r}: HH:MM, e.g. "18:30" (quoted in YAML)')
    h, m = str(value).split(":")
    return dt.time(int(h), int(m))


@dataclass
class Window:
    days: set[int]
    start: dt.time | None = None
    end: dt.time | None = None

    def holds(self, local: dt.datetime) -> bool:
        if local.weekday() not in self.days:
            return False
        if self.start is None and self.end is None:
            return True
        t = local.time()
        start, end = self.start or dt.time(0, 0), self.end or dt.time(23, 59, 59, 999999)
        return start <= t < end if start <= end else (t >= start or t < end)

    def text(self) -> str:
        names = ",".join(DAYS[d] for d in sorted(self.days))
        if self.start is None and self.end is None:
            return f"{names} all day"
        return f"{names} {self.start or '00:00'}-{self.end or '24:00'}".replace(":00:00", ":00")


@dataclass
class AutoSend:
    kinds: list[str]
    windows: list[Window]
    timezone: str = "UTC"
    languages: str = "translated"
    max_per_passage: int = 5
    teams: bool = True
    notes: list[str] = field(default_factory=list)

    def zone(self) -> dt.tzinfo:
        try:
            return ZoneInfo(self.timezone)
        except (ZoneInfoNotFoundError, ValueError):
            return dt.UTC

    def window(self, now: dt.datetime | None = None) -> Window | None:
        """The window open now, or None."""
        local = (now or dt.datetime.now(dt.UTC)).astimezone(self.zone())
        return next((w for w in self.windows if w.holds(local)), None)


def settings(profile: Any) -> AutoSend | None:
    """The profile's `alerts.auto_send`, or None (nothing sent without an analyst). The radar never
    sends by itself: its events go to the tenants once a person validated them."""
    data = (getattr(profile, "alerts", None) or {}).get("auto_send")
    if not data:
        return None
    kinds = [str(k) for k in data.get("kinds") or []]
    if not kinds or any(k not in KINDS for k in kinds):
        raise AutoSendError(f"alerts.auto_send.kinds: some of {', '.join(KINDS)}")
    windows = []
    for i, w in enumerate(data.get("windows") or []):
        try:
            days = _days(w.get("days", "mon-sun"))
            windows.append(Window(days, _time(w.get("from"), "from"), _time(w.get("to"), "to")))
        except AutoSendError as exc:
            raise AutoSendError(f"alerts.auto_send.windows[{i}]: {exc}") from exc
    if not windows:
        raise AutoSendError("alerts.auto_send.windows: at least one window")
    zone = str(data.get("timezone") or getattr(getattr(profile, "sla", None), "timezone", "") or "UTC")
    return AutoSend(
        kinds=kinds,
        windows=windows,
        timezone=zone,
        languages=str(data.get("languages") or "translated"),
        max_per_passage=int(data.get("max_per_passage", 5)),
        teams=bool(data.get("teams", True)),
    )


def kind_of(entry: dict[str, Any]) -> str:
    kind = entry.get("kind")
    return str(kind.get("kind") if isinstance(kind, dict) else kind or "information")


def chosen(index: list[dict[str, Any]], auto: AutoSend, already: set[str]) -> tuple[list[dict], list[tuple[str, str]]]:
    """The alerts of this passage to send by themselves (kinds of `auto`, not already handled by an
    earlier passage, not the radar's), at most `max_per_passage`; and those left to an analyst, why."""
    out, left = [], []
    for a in index:
        if a.get("radar") or a["id"] in already or kind_of(a) not in auto.kinds:
            continue
        if len(out) >= auto.max_per_passage:
            why = f"more than {auto.max_per_passage} in this passage (alerts.auto_send.max_per_passage)"
            left.append((a["id"], why))
            continue
        out.append(a)
    return out, left
