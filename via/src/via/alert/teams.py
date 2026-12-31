# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""The analysts' Teams channel (v0.22.0): each alert to validate is also posted to a Teams webhook.

The webhook's address is a secret (it carries its signature): the file named by
NGVM_TEAMS_WEBHOOK_FILE (Kubernetes: a key of the tenant's secret), or the masked CI/CD variable
NGVM_TEAMS_WEBHOOK (GitLab). Without either, nothing is posted. The message is an Adaptive Card,
which both the Workflows of Teams ("When a Teams webhook request is received") and the older
incoming webhooks accept: the kind (Alert, Hot Topic, Information) as a fact and as the colour of the
header, the title without the kind's prefix, the watch level, the CVE ids, the tenant, when the source
was published, the first sources with their links, when the card was posted (v0.29.3), and a button
to the review page (or the pipeline). It carries no sheet: the analysts read and validate on the page.
"""

from __future__ import annotations

import datetime as dt
import re
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import httpx

from ngvm.config import env
from ngvm.theme import INTELLIGENCE

from .kinds import explain

TIMEOUT = 20.0


class TeamsError(RuntimeError):
    pass


def webhook(name: str = "TEAMS_WEBHOOK") -> str:
    """The analysts' webhook, or the client's (`TEAMS_CLIENT_WEBHOOK`, v0.30.1: the alerts sent by
    themselves, `alerts.auto_send`)."""
    path = env(f"{name}_FILE")
    if path and Path(path).exists():  # Kubernetes: an optional key of the tenant's secret
        try:
            return Path(path).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise TeamsError(f"Teams webhook: {exc}") from exc
    return env(name).strip()


# v0.29.3: the kind of the mail as the header's colour. Adaptive Cards take named colours only; Teams'
# theme sets the shade (light or dark).
KIND_COLOURS = {"alerte": "Attention", "hot_topic": "Warning", "information": "Accent"}
KIND_NAMES = {"alerte": "Alert", "hot_topic": "Hot Topic", "information": "Information"}
MAX_SOURCES = 4
MAX_PRODUCTS = 4
SERVICE = INTELLIGENCE["en"]  # v0.35.0: the name a reader sees; `watch` and `radar` stay the technical ones
PREFIX = re.compile(r"^\[[^\]]{1,40}\]\s*")


def _kind(alert: dict[str, Any]) -> str:
    kind = (alert.get("kind") or {}).get("kind") if isinstance(alert.get("kind"), dict) else ""
    if kind in KIND_COLOURS:
        return kind
    return "alerte" if str(alert.get("level", "")).lower() == "urgent" else "information"


def posted(timezone: str, now: dt.datetime | None = None) -> str:
    """ "2026-11-25 08:20 (07:20 UTC)": when the card is posted, in the client's time zone."""
    now = now or dt.datetime.now(dt.UTC)
    try:
        local = now.astimezone(ZoneInfo(timezone or "UTC"))
    except (ZoneInfoNotFoundError, ValueError):
        local = now.astimezone(dt.UTC)
    shown = local.strftime("%Y-%m-%d %H:%M")
    return f"{shown} ({now.astimezone(dt.UTC).strftime('%H:%M')} UTC)" if local.utcoffset() else f"{shown} UTC"


def _md(text: str) -> str:
    """Text for a TextBlock: no Markdown emphasis from the sheet, no brackets that would open a link."""
    return text.replace("**", "").replace("[", "(").replace("]", ")")


NEWS = {"new": ("NEW", "good"), "updated": ("UPDATED", "warning")}


def _badges(alert: dict[str, Any]) -> dict[str, Any] | None:
    """v0.41.0: the first line of the card, in coloured blocks: NEW (green) or UPDATED (amber), then what is
    known of the exploitation, in red: ZERO-DAY, EXPLOITED. None for an alert drafted before."""
    known = alert.get("exploitation") or {}
    tags = [NEWS[state]] if (state := (alert.get("news") or {}).get("state")) in NEWS else []
    tags += [("ZERO-DAY", "attention")] if known.get("zero_day") else []
    tags += [("EXPLOITED", "attention")] if known.get("exploited") else []
    if not tags:
        return None
    columns = [
        {"type": "Column", "width": "auto", "style": style,
         "items": [{"type": "TextBlock", "text": text, "weight": "Bolder", "size": "Medium"}]}
        for text, style in tags
    ]  # fmt: skip
    return {"type": "ColumnSet", "columns": columns}


def _exploitation_facts(alert: dict[str, Any]) -> list[dict[str, str]]:
    """The exploitation in words, GTI's own ratings beside it (analysts only: a licensed source)."""
    known = alert.get("exploitation") or {}
    if not known:
        return []
    if known.get("exploited"):
        said = "exploited in the wild" + (", as a zero-day" if known.get("zero_day") else "")
        said += f", since {known['since']}" if known.get("since") else ""
        said += f" · in CISA KEV since {known['kev']}" if known.get("kev") else ""
    else:
        said = "none confirmed" + (", tagged zero-day" if known.get("zero_day") else "")
    facts = [{"title": "Exploitation", "value": said}]
    gti = known.get("gti") or {}
    names = (("risk", "risk"), ("priority", "priority"), ("exploit", "exploit"))
    rated = [f"{name} {gti[key]}" for key, name in names if gti.get(key)]
    change = known.get("gti_change") or {}
    if change.get("what"):
        rated.append(f"last change {change.get('on', '')}: {_md(change['what'])}")
    if rated:
        facts.append({"title": "GTI", "value": " · ".join(rated)})
    return facts


def card(
    profile: Any,
    alert: dict[str, Any],
    number: int,
    total: int,
    link: str,
    now: dt.datetime | None = None,
    status: str = "to validate",
) -> dict[str, Any]:
    kind = _kind(alert)
    level = str(alert.get("level", "")).upper()
    facts = [
        {"title": "Kind", "value": KIND_NAMES[kind]},
        {"title": "Level", "value": level or "-"},
        {"title": "Why", "value": explain(alert)},  # v0.37.2: the level's reasons and the kind's rule
        {"title": "Tenant", "value": profile.id},
    ]
    news = alert.get("news") or {}
    if news.get("state") == "updated":
        what = "; ".join(news.get("changed") or []) or "nothing on the exploitation: a source revised its sheet"
        facts.insert(0, {"title": "What is new", "value": what[:400]})
    facts[0:0] = _exploitation_facts(alert)
    if "products" in alert:  # v0.39.3; absent from an alert drafted before
        shown = alert["products"][:MAX_PRODUCTS]
        lines = [f"{p['name']}: {p['versions'] or 'versions not published'}" for p in shown]
        more = len(alert["products"]) - len(shown)
        lines += [f"+{more} more"] if more else []
        facts.insert(0, {"title": "Product", "value": " · ".join(lines) or "not named by the CVE record"})
    if alert.get("cves"):
        facts.append({"title": "CVE", "value": ", ".join(alert["cves"][:8])})
    if alert.get("published"):
        # v0.41.0: the day of the CVE apart from the source's: a CVE of 2024 read "Published" today
        if news.get("published"):
            facts.append({"title": "CVE published", "value": news["published"]})
        facts.append({"title": "Source dated" if news else "Published", "value": str(alert["published"])})
    radar = alert.get("radar") or {}
    if radar:
        facts.append({"title": "Magnitude", "value": str(radar.get("score", ""))})
    title = PREFIX.sub("", str(alert.get("title", "")))  # the kind is the header and a fact, not the title
    body: list[dict[str, Any]] = [
        {"type": "TextBlock", "text": f"{KIND_NAMES[kind].upper()} — {SERVICE}, alert {number}/{total} {status}",
         "weight": "Bolder", "color": KIND_COLOURS[kind], "size": "Medium"},
        {"type": "TextBlock", "text": _md(title[:300]), "wrap": True, "size": "Medium", "weight": "Bolder"},
        {"type": "FactSet", "facts": facts},
    ]  # fmt: skip
    events = [e for e in alert.get("events") or [] if e.get("text")][:MAX_SOURCES]
    if events:
        lines = []
        for e in events:
            line = f"- {_md(e.get('when') or 'undated')} — {_md(e['text'])}"
            if e.get("url", "").startswith(("https://", "http://")):
                line += f" — [{_md(e.get('title') or 'link')}]({e['url']})"
            lines.append(line)
        body += [
            {"type": "TextBlock", "text": "Sources", "weight": "Bolder", "spacing": "Medium"},
            {"type": "TextBlock", "text": "\n".join(lines), "wrap": True},
        ]
    zone = alert.get("timezone") or getattr(getattr(profile, "sla", None), "timezone", "") or "UTC"
    body.append(
        {"type": "TextBlock", "text": f"Posted {posted(zone, now)}", "isSubtle": True, "size": "Small",
         "spacing": "Medium"}
    )  # fmt: skip
    badges = _badges(alert)
    if badges:
        body.insert(0, badges)
    content: dict[str, Any] = {
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "type": "AdaptiveCard",
        "version": "1.4",
        "body": body,
    }
    if link:
        content["actions"] = [{"type": "Action.OpenUrl", "title": "Open the alert", "url": link}]
    return {
        "type": "message",
        "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive", "content": content}],
    }


def client_card(profile: Any, alert: dict[str, Any], now: dt.datetime | None = None) -> dict[str, Any]:
    """v0.30.1: the card of an alert sent to the client's channel by itself: what the analysts' says
    of the alert, without the tenant, the watch level, the review button nor how it was written."""
    payload = card(profile, alert, 1, 1, "", now)
    content = payload["attachments"][0]["content"]
    blocks = [b for b in content["body"] if b["type"] != "ColumnSet"]  # after the badges (v0.41.0)
    head, facts_block = blocks[0], blocks[2]
    head["text"] = f"{KIND_NAMES[_kind(alert)].upper()} — {SERVICE}"
    left_out = ("Level", "Tenant", "Magnitude", "GTI")
    facts_block["facts"] = [f for f in facts_block["facts"] if f["title"] not in left_out]
    if alert.get("client_name"):
        facts_block["facts"].insert(1, {"title": "For", "value": str(alert["client_name"])})
    return payload


def notify_client(profile: Any, alert: dict[str, Any], transport: httpx.BaseTransport | None = None) -> str:
    """Post an alert sent by itself to the client's channel; "" when no client webhook is set."""
    return _post(client_card(profile, alert), transport, webhook("TEAMS_CLIENT_WEBHOOK"))


def _post(payload: dict[str, Any], transport: httpx.BaseTransport | None = None, url: str | None = None) -> str:
    url = webhook() if url is None else url
    if not url:
        return ""
    if not url.startswith("https://"):
        raise TeamsError("Teams webhook: an https:// address expected")
    try:
        with httpx.Client(timeout=TIMEOUT, transport=transport) as c:
            r = c.post(url, json=payload)
    except httpx.HTTPError as exc:
        raise TeamsError(f"Teams webhook unreachable ({type(exc).__name__})") from None  # never its address
    if r.status_code >= 300:
        raise TeamsError(f"Teams webhook answered {r.status_code}")
    return f"posted to Teams ({r.status_code})"


def digest_card(profile: Any, entries: list[dict[str, Any]], link: str, why: str,
                now: dt.datetime | None = None) -> dict[str, Any]:  # fmt: skip
    """v0.29.3: one card for the alerts of a passage beyond its cap."""
    lines = []
    for a in entries[:15]:
        kind = _kind(a)
        tag = NEWS.get((a.get("news") or {}).get("state", ""), ("", ""))[0]
        mark = f"**{tag}** · " if tag else ""
        lines.append(
            f"- {mark}**{KIND_NAMES[kind]}** {_md(PREFIX.sub('', str(a.get('title', a.get('id', '')))))[:160]}"
        )
    if len(entries) > 15:
        lines.append(f"- … (+{len(entries) - 15})")
    zone = next((a.get("timezone") for a in entries if a.get("timezone")), "UTC")
    body = [
        {"type": "TextBlock", "text": f"{SERVICE} — {len(entries)} alerts to validate, in one digest",
         "weight": "Bolder", "size": "Medium"},
        {"type": "TextBlock", "text": _md(why), "wrap": True, "isSubtle": True},
        {"type": "FactSet", "facts": [{"title": "Tenant", "value": profile.id}]},
        {"type": "TextBlock", "text": "\n".join(lines), "wrap": True},
        {"type": "TextBlock", "text": f"Posted {posted(zone, now)}", "isSubtle": True, "size": "Small"},
    ]  # fmt: skip
    content: dict[str, Any] = {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                               "type": "AdaptiveCard", "version": "1.4", "body": body}  # fmt: skip
    if link:
        content["actions"] = [{"type": "Action.OpenUrl", "title": "Open the alerts", "url": link}]
    attachment = {"contentType": "application/vnd.microsoft.card.adaptive", "content": content}
    return {"type": "message", "attachments": [attachment]}


def notify_digest(
    profile: Any, entries: list[dict[str, Any]], link: str, why: str, transport: httpx.BaseTransport | None = None
) -> str:
    """Post the digest card; "" when no webhook is set. Raises TeamsError."""
    return _post(digest_card(profile, entries, link, why), transport)


def notify(
    profile: Any,
    alert: dict[str, Any],
    number: int,
    total: int,
    link: str,
    transport: httpx.BaseTransport | None = None,
    status: str = "to validate",
) -> str:
    """Post one alert; "" when no webhook is set. Raises TeamsError."""
    return _post(card(profile, alert, number, total, link, status=status), transport)
