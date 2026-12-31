# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""The radar of the watch team (HLD D17, v0.22.0): the major vulnerabilities, whoever they concern.

A tenant whose profile says `alerts.mode: radar` (the watch team's own, `via`) does not match the
news against assets: it gathers the publications of every source into events and alerts the team
on the events whose magnitude passes a threshold, zero-days before their CVE included.

- An event gathers the items that share a CVE, or, without one, whose titles share most of their
  words, or that name the same product while the event has no CVE yet; within `window_hours`. An
  item that lists more than `bulk_cves` CVEs (a monthly vendor bulletin) never joins nor gathers
  others by a shared CVE (v0.22.2): its CVEs are many distinct flaws, not one news.
- Its magnitude is deterministic (D11): the best of its sources, each weighing its own weight (an
  institutional alert, KEV, exploitation confirmed by GTI: 3; any other source: 1; a CVSS of 9 or
  more: +1) plus the markers found in its own texts, English or French (exploited in the wild 3,
  also when KEV or GTI says so; zero-day 2; unauthenticated 1; remote code execution 1; proof of
  concept 1), then 2 per other independent source (6 at most). The markers of one source are not
  added to the weight of another (v0.22.2): a bulletin that gathers many flaws does not add up the
  markers of each.
- An event is alerted when its score reaches `info` (4) or `urgent` (7), again when it moves up a
  level, and once more when it gets its first CVE ids.

A validated radar alert is published to the shared intelligence service, whose feed the tenants'
watches read: each matches it with its own assets, the radar never knows who has what.

With the tenant's LLM (v0.22.2), two proposals, never facts (D11): the product a publication names
when it has no structured systems and no CVE record, and the open event a new one may be the same
news as (two languages, a zero-day before its CVE). They are kept on the event with the model and
shown on the sheet for the team to judge; the grouping, the magnitude and the thresholds stay the
rules above, and the radar works the same without an LLM.
"""

from __future__ import annotations

import datetime as dt
import re
from dataclasses import dataclass
from typing import Any

from ngvm.gti import ssvc_exploitation
from ngvm.models import ClientProfile, VulnRecord

from .certfr import Publication
from .news import routine

MARKERS = {  # English and French (CERT-FR)
    "in_the_wild": (re.compile(
        r"in the wild|actively exploited|exploited in attacks|under active exploitation|exploitation "
        r"(?:is )?(?:confirmed|observed|ongoing)|activement exploitée|exploitée? dans (?:la nature|le cadre)"
        r"|exploitation active|cas d'exploitation", re.I), 3),
    "zero_day": (re.compile(r"zero[- ]day|\b0[- ]?day\b|jour z[ée]ro", re.I), 2),
    "unauthenticated": (re.compile(
        r"pre[- ]?auth|unauthenticated|without authentication|no authentication|sans authentification"
        r"|non authentifié", re.I), 1),
    "rce": (re.compile(r"remote code execution|\bRCE\b|arbitrary code execution|exécution de code"
                       r"(?: arbitraire)? à distance", re.I), 1),
    "poc": (re.compile(r"proof[- ]of[- ]concept|\bPoC\b|exploit (?:code )?(?:is )?(?:now )?(?:publicly )?"
                       r"(?:released|available|published)|preuve de concept", re.I), 1),
}  # fmt: skip
STOP = frozenset(
    re.findall(
        r"\w+",
        "about after against allows also and are being both but can cause could critical cve days each fixed "
        "fixes flaw flaws for from has have high how important impact into issue issues its latest list low "
        "medium more multiple new not now patch patched patches products release released releases remote "
        "security several some than that the their them these this those through under update updates using "
        "version versions via vulnerabilities vulnerability vulnerable warns what when which while with "
        "without ",
    )
)
LEVELS = ("", "info", "urgent")


@dataclass
class RadarConfig:
    info: int = 4
    urgent: int = 7
    window_hours: int = 72
    keep_days: int = 14
    bulk_cves: int = 10
    llm_calls: int = 12  # proposals asked to the LLM per passage, at most (v0.22.2)

    @classmethod
    def of(cls, profile: ClientProfile) -> RadarConfig:
        raw = profile.alerts.get("radar") or {}
        return cls(**{k: int(v) for k, v in raw.items() if k in cls.__dataclass_fields__})


def is_radar(profile: ClientProfile) -> bool:
    return profile.alerts.get("mode") == "radar"


def markers(texts: list[str]) -> list[str]:
    return [name for name, (pattern, _) in MARKERS.items() if any(pattern.search(t) for t in texts)]


def words(text: str) -> list[str]:
    found = re.findall(r"[a-z0-9][a-z0-9._+-]{3,}", text.lower())
    return sorted({w.strip("._-") for w in found if w not in STOP and not re.fullmatch(r"cve-\d{4}-\d+|\d+", w)})


def _similar(a: list[str], b: list[str]) -> bool:
    """Two titles on the same news: at least two words in common, and most of the shorter title."""
    sa, sb = set(a), set(b)
    common = sa & sb
    return len(common) >= 2 and len(common) / min(len(sa), len(sb)) >= 0.6


def products(item: Any, records: list[VulnRecord]) -> list[dict[str, str]]:
    pub = item.publication
    if pub and pub.systems:
        out = [{"vendor": s.get("vendor", ""), "product": s.get("product", "")} for s in pub.systems]
    else:
        out = [{"vendor": e.vendor, "product": e.product} for r in records for e in r.affected[:3]]
    seen, unique = set(), []
    for p in out:
        key = (p["vendor"].lower(), p["product"].lower())
        if p["product"] and key not in seen and p["product"].lower() not in ("n/a", "*", "-"):
            seen.add(key)
            unique.append(p)
    return unique[:10]


def weight(item: Any, records: list[VulnRecord]) -> tuple[int, list[str]]:
    """The weight of one item and its signals: an institutional alert, KEV or exploitation confirmed by
    GTI weigh 3, any other source 1; a CVSS of 9 or more adds 1."""
    signals = []
    if item.origin == "kev" or any(r.in_kev for r in records):
        signals.append("kev")
    if any(ssvc_exploitation(r.gti)[0] == "active" for r in records) or (item.facts or {}).get(
        "exploitation_state"
    ) in ("confirmed", "wide"):
        signals.append("gti_active")
    if item.urgent_source and item.origin != "kev":
        signals.append("urgent_source")
    base = 3 if signals else 1
    if any((r.best_cvss() and (r.best_cvss().score or 0) >= 9.0) for r in records):
        signals.append("critical")
        base += 1
    return base, signals


def _texts(item: Any, records: list[VulnRecord]) -> list[str]:
    pub = item.publication
    texts = [item.title]
    if pub:
        texts += [pub.title, pub.summary or ""]
    texts += [r.description or "" for r in records[:3]]
    return [t for t in texts if t]


def _source_score(source: dict[str, Any], event: dict[str, Any]) -> int:
    """One source's own weight and markers; a source kept before v0.22.2 has no markers of its own and
    takes the event's."""
    marks = source.get("markers", event["markers"])
    return source["base"] + sum(MARKERS[m][1] for m in marks if m in MARKERS)


def _score(event: dict[str, Any]) -> int:
    best = max((_source_score(s, event) for s in event["sources"]), default=0)
    others = len({s["source"] for s in event["sources"]}) - 1
    return best + min(2 * max(others, 0), 6)


def _level(score: int, cfg: RadarConfig) -> str:
    return "urgent" if score >= cfg.urgent else "info" if score >= cfg.info else ""


def _find(
    events: dict[str, dict], cves: list[str], wds: list[str], prods: list[dict], since: str, bulk: bool = False
) -> dict | None:
    recent = [e for e in events.values() if e["last"] >= since]
    for e in recent:
        if not bulk and not e.get("bulk") and set(cves) & set(e["cves"]):
            return e
    for e in recent:
        if wds and _similar(wds, e["words"]):
            return e
    if not cves or bulk:
        return None
    # A CVE published for an event without one yet: the same product, named by the event's sources or
    # found among the words of their titles.
    keys = {(p["vendor"].lower(), p["product"].lower()) for p in prods}
    named = [set(words(f"{p['vendor']} {p['product']}")) for p in prods]
    for e in recent:
        if e["cves"]:
            continue
        if keys & {(p["vendor"].lower(), p["product"].lower()) for p in e["products"]}:
            return e
        if any(len(n) >= 2 and n <= set(e["words"]) for n in named):
            return e
    return None


def _revision(event: dict[str, Any], records: dict[str, VulnRecord], now: dt.datetime) -> bool:
    """One source alone revised its sheet of CVEs all known for long, nothing new on their exploitation
    (v0.41.0). Two sources, or an institutional alert (CERT-FR), are news whatever the age of the CVE."""
    if len({s["source"] for s in event["sources"]}) > 1 or any(
        "urgent_source" in s["signals"] for s in event["sources"]
    ):
        return False
    recs = [records[c] for c in event["cves"] if c in records]
    return len(recs) == len(event["cves"]) and routine(recs, now)


def _exploited_now(event: dict[str, Any], records: dict[str, VulnRecord], now: dt.datetime) -> bool:
    """Exploitation confirmed (KEV, GTI) on a CVE published lately, or itself confirmed lately (v0.41.0)."""
    hit = [r for c in event["cves"] if (r := records.get(c)) and (r.in_kev or ssvc_exploitation(r.gti)[0] == "active")]
    return any(not routine([r], now) for r in hit)


def assess(
    items: list[Any],
    records: dict[str, VulnRecord],
    radar_state: dict[str, Any],
    cfg: RadarConfig,
    now: dt.datetime | None = None,
) -> list[tuple[dict[str, Any], str]]:
    """Fold the new items into the events of `radar_state` (changed in place); the events to alert,
    with why: `new`, `raised` (a higher level), `cve` (its first CVE ids after an alert without)."""
    now = now or dt.datetime.now(dt.UTC)
    at = now.isoformat(timespec="seconds")
    events: dict[str, dict] = radar_state.setdefault("events", {})
    since = (now - dt.timedelta(hours=cfg.window_hours)).isoformat(timespec="seconds")
    touched: list[str] = []
    for it in items:
        recs = [records[c] for c in it.cves if c in records]
        prods = products(it, recs)
        wds = words(it.title if it.origin not in ("cve", "kev") else "")
        bulk = len(it.cves) > cfg.bulk_cves
        event = _find(events, list(it.cves), wds, prods, since, bulk)
        if event is None:
            radar_state["seq"] = int(radar_state.get("seq", 0)) + 1
            eid = f"R{now:%Y%m%d}-{radar_state['seq']:04d}"
            event = events[eid] = {"id": eid, "first": at, "last": at, "title": "", "cves": [], "words": wds,
                                   "products": [], "sources": [], "markers": [], "score": 0, "alerted": "",
                                   "alerted_cves": [], "alerts": 0, "bulk": bulk}  # fmt: skip
        base, signals = weight(it, recs)
        found = set(markers(_texts(it, recs)))
        if {"kev", "gti_active"} & set(signals):  # KEV or GTI: exploitation known, whatever the texts say
            found.add("in_the_wild")
        # v0.41.0: GTI tags it, where its title is the CVE's id alone: an exploited zero-day stayed "info"
        if (it.facts or {}).get("zero_day") or any((r.gti or {}).get("zero_day") for r in recs):
            found.add("zero_day")
        pub = it.publication
        event["sources"].append({
            "source": it.source or it.origin, "category": it.category, "title": it.title[:300],
            "link": (pub.link if pub else "") or "", "at": at, "base": base, "signals": signals,
            "summary": ((pub.summary if pub else "") or "")[:1500], "markers": sorted(found),
        })  # fmt: skip
        event["sources"] = event["sources"][-30:]
        event["cves"] = sorted(set(event["cves"]) | set(it.cves))
        event["markers"] = sorted(set(event["markers"]) | found)
        known = {(p["vendor"].lower(), p["product"].lower()) for p in event["products"]}
        event["products"] += [p for p in prods if (p["vendor"].lower(), p["product"].lower()) not in known]
        event["products"] = event["products"][:10]
        if not event["words"]:
            event["words"] = wds
        best = max(event["sources"], key=lambda s: (s["base"], s["category"] == "institutional"))
        event["title"] = best["title"]
        event["last"] = at
        event["score"] = _score(event)
        if event["id"] not in touched:
            touched.append(event["id"])
    out = []
    for eid in touched:
        e = events[eid]
        level = _level(e["score"], cfg)
        if level == "urgent" and _revision(e, records, now):
            level = "info"  # v0.41.0: the sheet of an old CVE revised by one source is no urgent news
        elif level == "info" and _exploited_now(e, records, now):
            level = "urgent"  # v0.41.0: KEV or GTI alone gave 6 of the 7 asked
        if LEVELS.index(level) > LEVELS.index(e["alerted"]):
            out.append((e, "new" if not e["alerted"] else "raised"))
            e["alerted"], e["alerted_cves"] = level, list(e["cves"])
        elif e["alerted"] and e["cves"] and not e["alerted_cves"]:
            out.append((e, "cve"))
            e["alerted_cves"] = list(e["cves"])
        else:
            continue
        e["alerts"] += 1
    cutoff = (now - dt.timedelta(days=cfg.keep_days)).isoformat(timespec="seconds")
    for eid in [k for k, v in events.items() if v["last"] < cutoff]:
        del events[eid]
    return out


# -- proposals of the LLM (v0.22.2, D11) ------------------------------------------------------------
PRODUCT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["vendor", "product"],
    "properties": {"vendor": {"type": "string", "maxLength": 80}, "product": {"type": "string", "maxLength": 120}},
}
SAME_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["event", "justification"],
    "properties": {"event": {"type": "string", "maxLength": 40}, "justification": {"type": "string", "maxLength": 300}},
}


def _system(task: str) -> str:
    from ngvm.llm import UNTRUSTED

    return f"{task}\n{UNTRUSTED}\nAnswer in English."


def _text(source: dict[str, Any]) -> str:
    return f"<untrusted>\ntitle: {source['title'][:300]}\nsummary: {source.get('summary', '')[:1200]}\n</untrusted>"


def propose(events: list[dict[str, Any]], radar_state: dict[str, Any], llm: Any, cfg: RadarConfig, since: str) -> int:
    """Ask the LLM for the product of the events that name none, and whether a new event is the same
    news as an open one; kept in `proposals` of the event, with the model. Returns the calls made."""
    from ngvm.llm import LlmError

    calls = 0
    model = getattr(llm, "model", "")
    for e in events:
        if calls >= cfg.llm_calls:
            break
        props = e.setdefault("proposals", {})
        best = max(e["sources"], key=lambda s: (s["base"], s["category"] == "institutional"))
        if not e["products"] and "product" not in props:
            calls += 1
            try:
                got = llm.structured(
                    _system(
                        "Name the software or hardware product the security publication below is about: its vendor "
                        "and its product name, as the vendor writes them. Empty strings when it names none."
                    ),
                    _text(best),
                    "radar_product",
                    PRODUCT_SCHEMA,
                )
            except LlmError:
                continue
            if got["product"].strip():
                props["product"] = {"vendor": got["vendor"].strip(), "product": got["product"].strip(), "model": model}
        if "same_as" in props or e.get("alerts") or calls >= cfg.llm_calls:
            continue
        candidates = [
            o for o in radar_state.get("events", {}).values()
            if o["id"] != e["id"] and o["last"] >= since and not (set(o["cves"]) & set(e["cves"]))
        ]  # fmt: skip
        mine = set(e["words"]) | {w for p in e["products"] for w in words(f"{p['vendor']} {p['product']}")}
        candidates.sort(key=lambda o: -len(mine & set(o["words"])))
        candidates = [o for o in candidates[:5] if mine & set(o["words"])]
        if not candidates:
            continue
        calls += 1
        listing = "\n".join(f"{o['id']}: {o['title'][:200]}" for o in candidates)
        try:
            got = llm.structured(
                _system(
                    "Say whether the new security publication is about the same vulnerability as one of the open "
                    "events listed (titles may be in English or French; a zero-day may have no CVE yet). Give "
                    "that event's id, or an empty string when none is clearly the same."
                ),
                f"New publication:\n{_text(best)}\nOpen events:\n<untrusted>\n{listing}\n</untrusted>",
                "radar_same_event",
                SAME_SCHEMA,
            )
        except LlmError:
            continue
        if got["event"] in {o["id"] for o in candidates}:
            props["same_as"] = {"event": got["event"], "why": got["justification"].strip(), "model": model}
    return calls


def item_of(event: dict[str, Any]) -> Any:
    """The item the sheet of an event is written from: its strongest source, the others as links."""
    from .watch import Item

    best = max(event["sources"], key=lambda s: (s["base"], s["category"] == "institutional"))
    others = [s for s in event["sources"] if s is not best and s["link"]]
    seen, links = {best["link"]}, []
    for s in others:
        if s["link"] not in seen:
            seen.add(s["link"])
            links.append({"title": f"{s['source']}: {s['title']}", "url": s["link"]})
    pub = Publication(
        ref=event["id"], kind="radar", title=event["title"], link=best["link"], published=event["first"],
        cves=list(event["cves"]),
        systems=[{"vendor": p["vendor"], "product": p["product"],
                  "description": f"{p['vendor']} {p['product']}".strip()} for p in event["products"]],
        summary=best["summary"] or next((s["summary"] for s in event["sources"] if s["summary"]), ""),
        vendor_advisories=links[:10], source=best["source"],
    )  # fmt: skip
    return Item(f"RADAR:{event['id']}", "radar", event["title"], list(event["cves"]), event["first"],
                publication=pub, source=best["source"], category=best["category"])  # fmt: skip


def payload(event: dict[str, Any], level: str) -> dict[str, Any]:
    """What the shared service publishes to the tenants' watches once the alert is validated."""
    item = item_of(event)
    pub = item.publication
    links = ([{"title": pub.source, "url": pub.link}] if pub.link else []) + list(pub.vendor_advisories)
    return {
        "id": event["id"],
        "level": level,
        "title": event["title"],
        "summary": pub.summary,
        "cves": list(event["cves"]),
        "products": list(event["products"]),
        "terms": list(event["markers"]),
        "links": links[:12],
        "score": event["score"],
    }


def summary(radar_state: dict[str, Any], cfg: RadarConfig, top: int = 3) -> str:
    """One log line: the events followed, the best scores against the thresholds."""
    events = sorted(radar_state.get("events", {}).values(), key=lambda e: -int(e["score"]))
    best = ", ".join(f"{e['score']} {e['title'][:60]!r}" for e in events[:top]) or "none"
    return (f"radar: {len(events)} events in {cfg.keep_days} days, alert at {cfg.info} (urgent {cfg.urgent}); "
            f"best: {best}")  # fmt: skip


def alerts(
    items: list[Any],
    profile: ClientProfile,
    sources: Any,
    state: Any,
    now: dt.datetime | None = None,
    llm: Any = None,
) -> list:
    """The radar's alerts of this passage (`via watch` for a profile in radar mode)."""
    from via.intel.collect import collect

    from .watch import Alert

    wanted = sorted({c for it in items for c in it.cves})
    records: dict[str, VulnRecord] = {}
    if wanted:
        collection = collect(sources, wanted)
        records = {r.cve_id: r for r in collection.records}
        for note in collection.notes:
            print(note)
    for it in items:  # v0.41.0: with NGVM_GTI_SCOPE=radar no CVE is looked up: the search's own view serves
        for c in it.cves:
            if c in records and not records[c].gti and it.facts.get("view"):
                records[c].gti = dict(it.facts["view"])
    cfg = RadarConfig.of(profile)
    found = assess(items, records, state.radar, cfg, now)
    if llm is not None:  # proposals on the events about to be alerted (v0.22.2)
        at = now or dt.datetime.now(dt.UTC)
        since = (at - dt.timedelta(hours=cfg.window_hours)).isoformat(timespec="seconds")
        calls = propose([e for e, _ in found], state.radar, llm, cfg, since)
        if calls:
            print(f"radar: {calls} proposals asked to the LLM")
    print(summary(state.radar, cfg))
    out = []
    for event, why in found:
        suffix = f"-{event['alerts']}" if event["alerts"] > 1 else ""
        reasons = sorted({s for src in event["sources"] for s in src["signals"] if s in ("kev", "gti_active")})
        out.append(
            Alert(
                id=f"{profile.id}-RADAR-{event['id']}{suffix}",
                client_id=profile.id,
                level=event["alerted"],
                item=item_of(event),
                records=[records[c] for c in event["cves"] if c in records],
                findings=[],
                product_matches=[],
                assets={},
                reasons=reasons,
                radar={
                    **{k: event[k] for k in ("id", "score", "markers", "cves", "products")},
                    "proposals": dict(event.get("proposals") or {}),
                    "why": why,
                    "sources": [
                        {"source": s["source"], "title": s["title"], "link": s["link"]} for s in event["sources"]
                    ],
                },
            )  # fmt: skip
        )
    return out


def publish(entry: dict[str, Any], transport: Any = None) -> str:
    """Publish the event of a validated radar alert to the shared intelligence service (NGVM_INTEL_URL,
    the radar token in the file NGVM_INTEL_RADAR_TOKEN_FILE); a log line, "" for another alert."""
    from ngvm.config import env
    from via.intel.remote import IntelClient, IntelError, token_from

    event = entry.get("radar")
    if not event:
        return ""
    url = env("INTEL_URL")
    if not url:
        return f"radar: {event['id']} not published (no shared service: NGVM_INTEL_URL)"
    try:
        client = IntelClient(url, token_from(env("INTEL_RADAR_TOKEN_FILE")), transport)
        try:
            published = client.publish(event)
        finally:
            client.close()
    except IntelError as exc:
        return f"radar: {event['id']} NOT published: {exc}"
    return f"radar: {published} published to the tenants' watches"
