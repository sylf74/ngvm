# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""Watch mode: what is new since the last check, and which of it concerns this client.

New items come from the sources of the catalogue (config/watch-sources.yaml), read every few
minutes and labelled institutional, vendor or research:

  certfr    CERT-FR alerts and advisories (RSS, then the JSON view of each publication)
  kev       CISA KEV: vulnerabilities newly known to be exploited
  cvelist   new CVE records (cvelistV5); "cna" entries name the vendors whose records are labelled
            with the vendor (Dell, Lenovo, Supermicro... publish their CVEs as CNAs, without a feed)
  rss       any RSS / Atom / RDF feed (CISA, CERT-EU, Microsoft, Fortinet, Palo Alto, HPE...)
  csaf      CSAF providers (Cisco, Siemens...): structured advisories with products and fixes
  intel     the feed of the shared intelligence service (D17, v0.22.0): the radar's validated events,
            and GTI's vulnerabilities on the technologies watched
  gti       a GTI search (licensed, optional): for the radar, the vulnerabilities exploited, tagged
            zero-day or rated critical, whoever they concern (v0.22.0)

An item concerns the client when one of its CVEs matches a declared asset (same matching as the
detection stage), or when a product it names matches a declared asset or the client's watchlist.
Since v0.23.0 (D20) it also concerns the client when the packages listed on its hosts by the last
daily run hold an affected version (the package advisories of the distributions, `ngvm.packages`):
the alert names those hosts within minutes, with no scan. Each asset named carries a level of proof:

  confirmed  a scan or an authenticated check of the last daily run sees the flaw
  exposed    the inventory holds an affected version (packages listed, with their date), or a
             version declared in the profile is in the affected range
  embedded   the firmware of an appliance or a network device (SNMP, CMDB, v0.23.6) is in the
             affected range of the record or of the vendor's CSAF advisory
  possible   the product is there, its version against the record unknown: a package named like the
             product on a distribution the advisories do not cover yet, a declared asset without a
             version, a product named by the publication, a distribution still investigating

The level is evidence for the analyst; it changes no decision (D4).

The state file remembers what was already seen; the first run of each source only records its
current state. A CVE already alerted in the last 14 days is not alerted again from another source,
except when it becomes known as exploited (KEV).
"""

from __future__ import annotations

import dataclasses
import datetime as dt
import json
import re
import socket
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from ngvm import applications
from ngvm.config import Settings
from ngvm.declared import DeclaredMatcher
from ngvm.gti import ssvc_exploitation
from ngvm.matching import norm
from ngvm.models import AffectedEntry, Asset, ClientProfile, DeclaredAsset, Finding, VulnRecord, exposure_value
from ngvm.packages import INVESTIGATING, Exposure, covered, exposures, present
from via.intel.collect import collect
from via.intel.gti import RADAR_FILTER, discovered
from via.intel.remote import IntelClient, IntelError
from via.intel.sources import SourceError, Sources

from .certfr import Publication, parse_feed, parse_publication
from .feeds import MAX_NEW_PER_RUN, Source, parse_generic_feed, read_csaf
from .inventory import Inventory

STATE_VERSION = 2
SEEN_KEEP = 3000  # ids remembered per source
REALERT_DAYS = 14
ALERTED_KEEP_DAYS = 400  # v0.34.1: a CVE alerted is remembered this long (was 60 days)


@dataclass
class State:
    kev: set[str] = field(default_factory=set)
    certfr: set[str] = field(default_factory=set)
    delta_since: str = ""
    path: Path | None = None
    new: bool = False  # no previous state at all: this run only records the baseline
    seen: dict[str, list[str]] = field(default_factory=dict)  # rss sources: ids already seen
    marks: dict[str, str] = field(default_factory=dict)  # csaf sources: newest timestamp seen
    alerted: dict[str, str] = field(default_factory=dict)  # CVE -> date of the last alert
    failures: dict[str, int] = field(default_factory=dict)  # source -> consecutive failed runs
    radar: dict[str, Any] = field(default_factory=dict)  # the radar's events (v0.22.0, alert.radar)
    gti: dict[str, Any] = field(default_factory=dict)  # v0.29.3: the GTI calls of the day, across passages
    alerted_about: dict[str, str] = field(default_factory=dict)  # v0.29.3: CVE -> title of its last alert
    # v0.34.1: CVE -> what its last alert said: assets touched, fixes known, KEV. A CVE alerted once
    # comes back only on a material change, as an update; the 14 days no longer free it by themselves.
    alerted_facts: dict[str, dict[str, Any]] = field(default_factory=dict)
    last: dict[str, Any] = field(default_factory=dict)  # v0.29.3: the last passage: at, outcome, items, alerts

    @classmethod
    def load(cls, path: str | Path) -> State:
        path = Path(path)
        if not path.exists():
            return cls(path=path, new=True)
        data = json.loads(path.read_text(encoding="utf-8"))
        return cls(
            set(data.get("kev", [])),
            set(data.get("certfr", [])),
            data.get("delta_since", ""),
            path,
            seen=data.get("seen", {}),
            marks=data.get("marks", {}),
            alerted=data.get("alerted", {}),
            failures=data.get("failures", {}),
            radar=data.get("radar", {}),
            gti=data.get("gti", {}),
            alerted_about=data.get("alerted_about", {}),
            alerted_facts=data.get("alerted_facts", {}),
            last=data.get("last", {}),
        )

    def save(self) -> None:
        assert self.path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        cutoff = (dt.date.today() - dt.timedelta(days=ALERTED_KEEP_DAYS)).isoformat()
        data = {
            "version": STATE_VERSION,
            "kev": sorted(self.kev),
            "certfr": sorted(self.certfr),
            "delta_since": self.delta_since,
            "seen": {k: v[-SEEN_KEEP:] for k, v in self.seen.items()},
            "marks": self.marks,
            "alerted": {c: d for c, d in self.alerted.items() if d >= cutoff},
            "alerted_about": {c: v for c, v in self.alerted_about.items() if self.alerted.get(c, "") >= cutoff},
            "alerted_facts": {c: v for c, v in self.alerted_facts.items() if self.alerted.get(c, "") >= cutoff},
            "failures": self.failures,
            "radar": self.radar,
            "gti": self.gti,
            "last": self.last,
            "saved_at": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),  # v0.23.4: get_watch_status
        }
        self.path.write_text(json.dumps(data, indent=1), encoding="utf-8")

    def count_failures(self, errors: list[str], threshold: int) -> tuple[list[str], list[str]]:
        """Split this run's source errors into (errors, warnings): a source is in error only after
        `threshold` failed runs in a row; one success resets its count. A feed down for a few
        minutes, common on vendor sites, then never turns the job orange."""
        counts: dict[str, int] = {}
        for e in errors:
            name = e.split(": ", 1)[0]
            counts[name] = self.failures.get(name, 0) + 1
        self.failures = counts  # sources without an error this run are reset
        hard, soft = [], []
        for e in errors:
            n = counts[e.split(": ", 1)[0]]
            if n >= threshold:
                hard.append(f"{e} ({n} runs in a row)")
            else:
                soft.append(f"{e} (failure {n}/{threshold}, error from {threshold} in a row)")
        return hard, soft

    def recently_alerted(self, cve: str, today: dt.date | None = None) -> bool:
        when = self.alerted.get(cve)
        today = today or dt.date.today()
        return bool(when) and (today - dt.date.fromisoformat(when)).days < REALERT_DAYS


@dataclass
class Item:
    """One new piece of news: a CERT-FR publication, a KEV addition or a critical new CVE."""

    key: str  # CERTFR-2026-ALE-012 | KEV:CVE-... | CVE:CVE-... | <source id>:<ref>
    origin: str  # certfr-alerte | certfr-avis | kev | cve | <source id>
    title: str
    cves: list[str]
    published: str
    publication: Publication | None = None
    kev: dict[str, Any] | None = None
    source: str = ""  # source name, e.g. "CERT-FR — alerts"
    category: str = "institutional"  # institutional | vendor | research | radar
    urgent_source: bool = False  # every publication of the source is urgent
    facts: dict[str, Any] = field(default_factory=dict)  # gti: the licensed source's facts (never its prose)


@dataclass
class Alert:
    """An item that concerns a client, with what is needed to write the fiche."""

    id: str
    client_id: str
    level: str  # urgent | info
    item: Item
    records: list[VulnRecord]
    findings: list[Finding]  # declared assets matched through the CVE records
    product_matches: list[str]  # assets or watchlist entries matched by product name
    assets: dict[str, DeclaredAsset]
    reasons: list[str] = field(default_factory=list)  # codes, worded by i18n.reason
    detected: list[tuple[Asset, Finding]] = field(default_factory=list)  # from the last daily inventory
    inventory_as_of: str = ""
    radar: dict[str, Any] = field(default_factory=dict)  # the radar's event (v0.22.0), empty otherwise
    # D20 (v0.23.0): hosts whose listed packages hold an affected version (level exposed), and hosts
    # carrying a package named like the product, its version unknown against the record (possible).
    exposed: list[tuple[Asset, Exposure]] = field(default_factory=list)
    possible: list[tuple[Asset, str]] = field(default_factory=list)
    kind: Any = None  # v0.29.0: kinds.Kind, the kind of the mail (Alerte, Hot Topic, Information)
    # v0.29.0, set with the kind: the client's name, time zone and SLA (ngvm.sla.SlaPolicy or None),
    # for the times of the sources and the source of the recommended delay.
    client_name: str = ""
    timezone: str = "UTC"
    sla: Any = None
    # v0.29.3: the CVEs of the item that touch the client's assets (scan, inventory, packages, declared
    # product), and those already alerted ({cve: {"on": date, "title": ...}}).
    on_assets: list[str] = field(default_factory=list)
    already: dict[str, dict[str, str]] = field(default_factory=dict)
    # v0.34.1: an alert on CVEs alerted before, sent because something material changed for the
    # client: the changes, worded (a new CVE, a new asset, a new fix, KEV). Empty for a new alert.
    update: list[str] = field(default_factory=list)

    @property
    def marked(self) -> bool:
        """Some CVEs of the item touch the assets and others none (an advisory on several products):
        the sheet says which, and its title, kind and why follow the CVEs on the assets."""
        ids = {r.cve_id for r in self.records}
        return bool(self.on_assets) and bool(ids - set(self.on_assets))

    def focus(self) -> list[VulnRecord]:
        """The records the alert is about: those on the assets when the item mixes, else all."""
        if not self.marked:
            return self.records
        return [r for r in self.records if r.cve_id in self.on_assets] or self.records


# Levels of proof of an asset named by an alert (D20), strongest first.
CONFIRMED, EXPOSED, EMBEDDED, POSSIBLE = "confirmed", "exposed", "embedded", "possible"


# -- discovery --------------------------------------------------------------------------------
def default_catalogue() -> list[Source]:
    """CERT-FR, KEV and cvelistV5 only: what the watch mode reads without a catalogue file."""
    return [
        Source("certfr-alerte", "CERT-FR — alerts", "institutional", "certfr", feed="alerte", urgent=True),
        Source("certfr-avis", "CERT-FR — advisories", "institutional", "certfr", feed="avis"),
        Source("cisa-kev", "CISA — KEV", "institutional", "kev", urgent=True),
        Source("cvelist", "CVE (cvelistV5)", "institutional", "cvelist"),
    ]


def discover(
    sources: Sources, state: State, now: dt.datetime | None = None, catalogue: list[Source] | None = None
) -> tuple[list[Item], list[str]]:
    """New items since the state, and the errors met (a failing source does not stop the others)."""
    now = now or dt.datetime.now(dt.UTC)
    catalogue = [s for s in (catalogue or default_catalogue()) if s.enabled]
    items: list[Item] = []
    errors: list[str] = []

    for src in [s for s in catalogue if s.kind == "certfr"]:
        try:
            feed = parse_feed(sources.certfr_feed(src.feed), src.feed)
        except (SourceError, ValueError) as exc:  # ValueError: XML parse errors
            errors.append(f"{src.name}: {exc}")
            continue
        for fi in feed:
            if fi.ref in state.certfr:
                continue
            state.certfr.add(fi.ref)
            if state.new:
                continue
            try:
                data = sources.certfr_item(fi.link)
            except SourceError as exc:
                errors.append(f"{fi.ref}: {exc}")
                data = None
            pub = parse_publication(fi, data)
            items.append(
                Item(pub.ref, f"certfr-{src.feed}", pub.title, pub.cves, pub.published, publication=pub,
                     source=src.name, category=src.category, urgent_source=src.urgent)
            )  # fmt: skip

    for src in [s for s in catalogue if s.kind in ("rss", "csaf")]:
        baseline = state.new or src.id not in (state.seen if src.kind == "rss" else state.marks)
        try:
            if src.kind == "rss":
                pubs = parse_generic_feed(sources.fetch_text(src.url), src)
                known = set(state.seen.get(src.id, []))
                fresh = [p for p in pubs if p.ref not in known]
                state.seen[src.id] = state.seen.get(src.id, []) + [p.ref for p in fresh]
                fresh = [] if baseline else fresh[:MAX_NEW_PER_RUN]
            else:
                fresh, newest = read_csaf(sources, src, "" if baseline else state.marks.get(src.id, ""))
                state.marks[src.id] = newest
        except (SourceError, ValueError, KeyError, TypeError) as exc:
            errors.append(f"{src.name}: {exc}")
            continue
        for pub in fresh:
            items.append(
                Item(f"{src.id}:{pub.ref}", src.id, pub.title, pub.cves, pub.published, publication=pub,
                     source=src.name, category=src.category, urgent_source=src.urgent)
            )  # fmt: skip

    for src in [s for s in catalogue if s.kind in ("intel", "gti")]:
        try:
            fresh = _read_intel(sources, src, state) if src.kind == "intel" else _read_gti(sources, src, state, now)
        except (SourceError, IntelError, KeyError, TypeError, ValueError) as exc:
            errors.append(f"{src.name}: {exc}")
            continue
        items += fresh

    kev_src = next((s for s in catalogue if s.kind == "kev"), None)
    if kev_src:
        try:
            kev = sources.kev()
            # a publication of this run already covers the CVE: it will say it is exploited
            in_items = {c for it in items for c in it.cves}
            for cve, entry in kev.items():
                if cve in state.kev:
                    continue
                state.kev.add(cve)
                if not state.new and cve not in in_items:
                    title = entry.get("vulnerabilityName") or f"{cve} added to the KEV catalog"
                    items.append(
                        Item(f"KEV:{cve}", "kev", title, [cve], entry.get("dateAdded", ""), kev=entry,
                             source=kev_src.name, category=kev_src.category, urgent_source=True)
                    )  # fmt: skip
        except SourceError as exc:
            errors.append(f"{kev_src.name}: {exc}")

    cve_src = next((s for s in catalogue if s.kind == "cvelist"), None)
    if cve_src:
        since = dt.datetime.fromisoformat(state.delta_since) if state.delta_since else now - dt.timedelta(hours=1)
        if not state.new:
            try:
                covered = {c for it in items for c in it.cves}
                for cve in sources.new_cve_ids(since, include_updated=False, max_age_hours=0.1):
                    if cve not in covered:
                        items.append(Item(f"CVE:{cve}", "cve", cve, [cve], "", source=cve_src.name))
            except SourceError as exc:
                errors.append(f"{cve_src.name}: {exc}")
        state.delta_since = now.isoformat()
    return items, errors


def _read_intel(sources: Sources, src: Source, state: State) -> list[Item]:
    """The feed of the shared intelligence service since the last mark; nothing without one configured,
    said in the passage's log (v0.28.2: the feed was skipped silently, and a tenant without the
    variable looked like a tenant with nothing in the feed)."""
    client = IntelClient.from_settings(sources.settings)
    if client is None:
        print(f"{src.name}: no shared service (NGVM_INTEL_URL not set): its feed is not read", flush=True)
        return []
    try:
        mark = state.marks.get(src.id)
        data = client.feed(mark or "")
    finally:
        client.close()
    state.marks[src.id] = data.get("next") or mark or ""
    if state.new or mark is None:
        return []  # baseline: what the feed held before this tenant read it is not news
    out = []
    for it in data.get("items") or []:
        links = [link for link in it.get("links") or [] if link.get("url")]
        pub = Publication(
            ref=it["id"], kind=it.get("kind", "radar"), title=it.get("title", ""),
            link=links[0]["url"] if links else "", published=it.get("at", ""), cves=list(it.get("cves") or []),
            systems=[{"vendor": p.get("vendor", ""), "product": p.get("product", ""),
                      "description": f"{p.get('vendor', '')} {p.get('product', '')}".strip()}
                     for p in it.get("products") or []],
            summary=it.get("summary", ""), vendor_advisories=links[1:], source=src.name,
        )  # fmt: skip
        out.append(
            Item(f"{src.id}:{it['id']}", src.id, pub.title, pub.cves, pub.published, publication=pub,
                 source=src.name, category="radar" if it.get("kind") == "radar" else "research",
                 urgent_source=it.get("kind") == "radar" and it.get("level") == "urgent",
                 facts=dict(it.get("facts") or {}))
        )  # fmt: skip
    return out


def _read_gti(sources: Sources, src: Source, state: State, now: dt.datetime) -> list[Item]:
    """A GTI search (the radar's, by default): the vulnerabilities changed since the last mark, each
    one once per exploitation state. Nothing when GTI is not enabled. v0.29.2: `every_hours` spaces
    the searches (the last one's moment kept in the state) and widens the window to as many hours,
    24 at least; `pages` pages of 40."""
    if not sources.settings.gti_enabled:
        return []
    mark = state.marks.get(src.id)
    at_key = f"{src.id}:at"
    if src.every_hours and mark is not None and not state.new:
        last = state.marks.get(at_key)
        try:
            due = last is None or now - dt.datetime.fromisoformat(last) >= dt.timedelta(hours=src.every_hours)
        except ValueError:
            due = True
        if not due:
            return []
    state.marks[src.id] = now.date().isoformat()
    state.marks[at_key] = now.isoformat(timespec="seconds")
    if state.new or mark is None:
        return []
    since = mark
    if src.every_hours:
        window = (now - dt.timedelta(hours=max(24.0, src.every_hours))).date().isoformat()
        since = min(mark, window)
    query = f"{src.query or RADAR_FILTER} AND last_modification_date:{since}+"
    seen = set(state.seen.get(src.id, []))
    out = []
    for view in discovered(sources, query, pages=max(1, src.pages)):
        key = f"{view['id']}:{view.get('exploitation_state', '')}"
        if key in seen:
            continue
        if len(out) >= MAX_NEW_PER_RUN:  # v0.29.2: the rest is not marked seen: the next search gives it
            break
        seen.add(key)
        state.seen[src.id] = state.seen.get(src.id, []) + [key]
        cves = [view["cve"]] if view.get("cve") else []
        pub = Publication(ref=view["id"], kind="gti", title=view["title"], link=view["url"],
                          published=view.get("last_modification_date", ""), cves=cves, source=src.name)  # fmt: skip
        facts = {k: view.get(k) for k in ("exploitation_state", "exploit_availability", "risk_rating", "zero_day")}
        facts["view"] = {k: v for k, v in view.items() if k != "executive_summary"}  # v0.41.0: never its prose
        out.append(
            Item(f"{src.id}:{view['id']}", src.id, view["title"], cves, pub.published, publication=pub,
                 source=src.name, category=src.category, facts=facts)
        )  # fmt: skip
    return out


def relay_down(settings: Any, timeout: float = 5.0) -> str:
    """v0.29.3: why the relay of the sources cannot be reached ("" when it can, or when there is none).
    A TCP connection only: any answer of the relay, even an error, means it is up. With the relay off
    (the work's relay VM stops at night) every source failed, the job failed and the failures counted
    towards the sources' errors; the passage is now skipped, said once, and the job succeeds."""
    url = getattr(getattr(settings, "sources", settings), "relay_url", "") or ""
    if not url:
        return ""
    parts = urlsplit(url)
    host, port = parts.hostname or "", parts.port or (443 if parts.scheme == "https" else 80)
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return ""
    except OSError as exc:
        return f"relay {host}:{port} unreachable ({type(exc).__name__}: {exc.strerror or exc})"


def gti_passage(sources: Sources, state: State, catalogue: list[Source] | None, now: dt.datetime | None = None) -> str:
    """v0.29.3: the GTI calls of this passage and of the day, kept in the state (the watch's cache does
    not outlive the passage), and when each GTI search is due next. Empty when GTI is not enabled."""
    if not sources.settings.gti_enabled:
        return ""
    now = now or dt.datetime.now(dt.UTC)
    used = sources.gti_budget.used()
    state.gti = {
        "day": used["day"],
        "calls": int(used.get("calls") or 0),
        "daily": int(used.get("daily") or 0),
        "last_passage_calls": sources.gti_calls,
        "over_budget": sources.gti_over_budget,
        "at": now.isoformat(timespec="seconds"),
    }
    cap = f" of {state.gti['daily']}" if state.gti["daily"] > 0 else " (no daily cap)"
    line = f"GTI: {sources.gti_calls} calls this passage, {state.gti['calls']} today{cap}"
    if sources.gti_over_budget:
        line += f", {sources.gti_over_budget} not made (daily budget spent, NGVM_GTI_DAILY_CALLS)"
    for src in [s for s in (catalogue or []) if s.kind == "gti" and s.enabled]:
        last = state.marks.get(f"{src.id}:at")
        if not src.every_hours or not last:
            continue
        try:
            nxt = dt.datetime.fromisoformat(last) + dt.timedelta(hours=src.every_hours)
        except ValueError:
            continue
        state.gti.setdefault("next", {})[src.id] = nxt.isoformat(timespec="minutes")
        line += f"; {src.id} next at {nxt.strftime('%Y-%m-%d %H:%M')} UTC (pages: {max(1, src.pages)})"
    return line


# -- relevance ----------------------------------------------------------------------------------
def _specific(name: str, vendor: str = "") -> bool:
    """Names precise enough to look for in free text: several words, or one long word ('core' is not)."""
    name = name.strip()
    return len(name.split()) >= 2 or len(name) >= 5 or (len(name) >= 4 and name.lower() == vendor.lower())


def _phrases(asset: DeclaredAsset) -> set[str]:
    out = {f"{asset.vendor} {asset.product}".strip()}
    out |= {p for p in [asset.product, *asset.product_aliases] if _specific(p, asset.vendor)}
    return {p.lower() for p in out if p}


def _found(phrase: str, texts: list[str]) -> bool:
    pattern = re.compile(r"(?<![\w-])" + re.escape(phrase) + r"(?![\w-])")
    return any(pattern.search(t) for t in texts)


def item_texts(item: Item, records: list[VulnRecord]) -> list[str]:
    """Where to look for product names: affected systems and title of a publication (and its summary
    when it lists no systems), else the vendor / product of the CVE records."""
    pub = item.publication
    texts = []
    if pub:
        texts += [f"{s['vendor']} {s['product']} {s['description']}".lower() for s in pub.systems]
        texts.append(pub.title.lower())
        if not pub.systems and pub.summary:
            texts.append(pub.summary.lower())
    texts += [f"{e.vendor} {e.product}".lower() for r in records for e in r.affected]
    return texts


def product_matches(texts: list[str], profile: ClientProfile) -> list[str]:
    """Assets and watchlist entries named in `texts`."""
    if not texts:
        return []
    out = [a.id for a in profile.assets if any(_found(p, texts) for p in _phrases(a))]
    for entry in profile.alerts.get("watchlist", []):
        product = entry.split(" ", 1)[-1]
        phrases = {entry.lower()} | ({product.lower()} if _specific(product) else set())
        if any(_found(p, texts) for p in phrases):
            out.append(f"watchlist: {entry}")
    return out


def cna_label(records: list[VulnRecord], catalogue: list[Source]) -> str:
    """Name of the catalogue's CNA entry whose vendors appear in the records, if any."""
    vendors = {e.vendor.lower() for r in records for e in r.affected}
    for src in catalogue:
        if src.kind == "cna" and src.enabled and vendors & {v.lower() for v in src.vendors}:
            return src.name
    return ""


def exposure(profile: ClientProfile, asset: DeclaredAsset | None) -> str:
    """Declared exposure, else the client's default, else the worst case (as the assets stage does)."""
    return exposure_value((asset and asset.exposure) or profile.defaults.get("exposure") or "open")


def _critical(record: VulnRecord) -> bool:
    metric = record.best_cvss()
    exploited = (record.adp_ssvc or {}).get("exploitation") in {"poc", "active"}
    exploited = exploited or ssvc_exploitation(record.gti)[0] in {"poc", "active"}
    return record.in_kev or exploited or bool(metric and metric.score and metric.score >= 9.0)


def _open(asset: Asset) -> bool:
    return exposure_value(asset.attributes["exposure"].value) == "open"


def inventory_matches(
    records: list[VulnRecord],
    inventory: Inventory,
    confirmed: set[tuple[str, str]],
    table: dict[str, applications.Row] | None = None,
    touched: set[str] | None = None,
) -> tuple[list[tuple[Asset, Exposure]], list[tuple[Asset, str]]]:
    """The hosts of the inventory exposed by their listed packages (D20), and those where the product
    is possibly there; an asset already confirmed by a scan for the CVE is left to that proof. The
    applications of an EDR (v0.23.3) are matched through the tenant's applications table, the firmware
    of a device (v0.23.6) by its CPE."""
    exposed: list[tuple[Asset, Exposure]] = []
    possible: list[tuple[Asset, str]] = []
    for record in records:
        before = (len(exposed), len(possible))
        products = sorted({e.product for e in record.affected if e.product and e.product.lower() != "n/a"})
        for asset in sorted(inventory.assets.values(), key=lambda a: a.id):
            if not asset.components or (asset.id, record.cve_id) in confirmed:
                continue
            if table:
                app_hits = applications.matches(record, asset.components, table)
            else:
                app_hits = applications.firmware_matches(record, asset.components)
            sure_apps = [h.exposure for h in app_hits if h.proof in (EXPOSED, EMBEDDED)]
            if sure_apps:
                exposed += [(asset, h) for h in sure_apps]
                continue
            if app_hits:
                named = {f"{h.exposure.component} {h.exposure.version} ({h.reason})" for h in app_hits}
                possible.append((asset, ", ".join(sorted(named))))
                continue
            hits = exposures(record.cve_id, asset.components, record.packages, asset.os)
            sure = [h for h in hits if h.state != INVESTIGATING]
            if sure:
                exposed += [(asset, h) for h in sure]
                continue
            if hits:  # the distribution has not decided yet
                possible.append((asset, ", ".join(sorted({f"{h.component} {h.version}" for h in hits}))))
                continue
            if covered(asset.components, record.packages, asset.os):
                continue  # the distribution says which versions are affected: none of these
            named = sorted({f"{c['name']} {c['version']}" for p in products for c in present(p, asset.components)})
            if named:
                possible.append((asset, ", ".join(named)))
        if touched is not None and (len(exposed), len(possible)) != before:
            touched.add(record.cve_id)
    return exposed, possible


def with_vendor_status(record: VulnRecord, item: Item) -> VulnRecord:
    """The record with the product status of the vendor's CSAF advisory that brings it (v0.23.6): the
    affected versions of an appliance, often before the CVE record says them. The record is a copy: the
    one the intelligence keeps is unchanged."""
    pub = item.publication
    blocks = pub.affected.get(record.cve_id) if pub is not None else None
    if not blocks:
        return record
    entries = [AffectedEntry(**b) for b in blocks]
    named = {(norm(e.vendor), norm(e.product)) for e in entries}
    # The advisory is the vendor's statement for its products: it replaces the record's CNA blocks
    # for the same products (often still without versions), the ADP blocks stay.
    kept = [e for e in record.affected if e.source != "cna" or (norm(e.vendor), norm(e.product)) not in named]
    return dataclasses.replace(record, affected=[*entries, *kept])


def relevant(
    items: list[Item],
    profile: ClientProfile,
    sources: Sources,
    settings: Settings,
    scanner: DeclaredMatcher,
    state: State | None = None,
    catalogue: list[Source] | None = None,
    inventory: Inventory | None = None,
) -> list[Alert]:
    wanted = sorted({c for it in items for c in it.cves})
    records: dict[str, VulnRecord] = {}
    listed = inventory is not None and any(a.components for a in inventory.assets.values())
    if wanted:
        collection = collect(sources, wanted, packages=listed)
        records = {r.cve_id: r for r in collection.records}
        for note in collection.notes:
            print(note)
    assets = {a.id: a for a in profile.assets}
    level_wanted = profile.alerts.get("level", "urgent")
    alerts = []
    facts: dict[str, dict[str, Any]] = {}
    for it in items:
        recs = [with_vendor_status(records[c], it) for c in it.cves if c in records]
        # v0.34.1: a CVE alerted before is not dropped here: what changed is known once its assets are
        detection = scanner.scan(profile, recs) if recs else None
        findings = list(detection.findings) if detection else []
        by_name = product_matches(item_texts(it, recs), profile)
        detected = []
        if inventory is not None:
            for cve in it.cves:
                for f in inventory.findings_by_cve.get(cve, []):
                    asset = inventory.assets.get(f.asset_ref)
                    if asset is not None:
                        detected.append((asset, f))
        exposed_by_packages: list[tuple[Asset, Exposure]] = []
        possible: list[tuple[Asset, str]] = []
        touched = {f.cve_id for f in findings} | {f.cve_id for _, f in detected}
        if listed:
            confirmed = {(a.id, f.cve_id) for a, f in detected}
            exposed_by_packages, possible = inventory_matches(
                recs, inventory, confirmed, inventory.applications, touched
            )
        if not findings and not by_name and not detected and not exposed_by_packages and not possible:
            continue
        for r in recs:  # a declared asset named by the record's own products
            named = product_matches([f"{e.vendor} {e.product}".lower() for e in r.affected], profile)
            if any(not m.startswith("watchlist:") for m in named):
                touched.add(r.cve_id)
        on_assets = [c for c in it.cves if c in touched]
        asset_ids = sorted(
            {f.asset_ref for f in findings}
            | {a.id for a, _ in detected}
            | {a.id for a, _ in exposed_by_packages}
            | {a.id for a, _ in possible}
            | {m for m in by_name if not m.startswith("watchlist:")}
        )
        fixes = sorted(set(it.publication.fixes if it.publication else []))
        update: list[str] = []
        known = [c for c in (on_assets or it.cves) if state and c in state.alerted]
        if state and it.origin != "kev" and known:
            # v0.34.1: CVEs alerted before come back only on a material change for the client
            update = changes(state, on_assets or it.cves, asset_ids, fixes, {r.cve_id for r in recs if r.in_kev})
            if not update:
                continue  # nothing new for the client: a revision, another source, the same facts
        already = {
            c: {"on": state.alerted[c], "title": state.alerted_about.get(c, "")}
            for c in on_assets
            if state and c in state.alerted
        }
        if it.origin == "cve":
            label = cna_label(recs, catalogue or [])
            if label:
                it.source, it.category = label, "vendor"
        # v0.29.3: when the item mixes CVEs on the assets and CVEs on none, its reasons are those of the
        # former (an advisory on several products is not urgent for the client by a CVE it does not run).
        mixed = bool(on_assets) and any(r.cve_id not in on_assets for r in recs)
        rel = [r for r in recs if r.cve_id in on_assets] if mixed else recs
        reasons = []
        if it.origin == "kev" or any(r.in_kev for r in rel):
            reasons.append("kev")
        elif any(ssvc_exploitation(r.gti)[0] == "active" for r in rel):  # often before KEV
            reasons.append("gti_active")
        if it.urgent_source and it.origin != "kev":
            reasons.append(f"source:{it.source}")
        if any((r.adp_ssvc or {}).get("exploitation") in {"poc", "active"} for r in rel):
            reasons.append("cisa_poc")
        exposed = [f.asset_ref for f in findings if exposure(profile, assets.get(f.asset_ref)) == "open"]
        exposed += [a.id for a, _ in detected if "exposure" in a.attributes and _open(a)]
        exposed += [a.id for a, _ in exposed_by_packages if "exposure" in a.attributes and _open(a)]
        if exposed and any(_critical(r) for r in rel):
            reasons.append("exposed_critical")
        level = "urgent" if reasons else "info"
        if update and not any(x.startswith("KEV") for x in update):
            level = "info"  # v0.34.1: an update is not a new urgent alert, unless it enters KEV
        if level == "info" and level_wanted != "all" and not update:
            continue
        alerts.append(
            Alert(
                id=f"{profile.id}-{re.sub(r'[^A-Za-z0-9._-]+', '-', it.key)[:120]}",
                client_id=profile.id,
                level=level,
                item=it,
                records=recs,
                findings=findings,
                product_matches=by_name,
                assets=assets,
                reasons=reasons,
                detected=detected,
                inventory_as_of=inventory.as_of if inventory else "",
                exposed=exposed_by_packages,
                possible=possible,
                on_assets=on_assets,
                already=already,
                update=update,
            )
        )
        facts[alerts[-1].id] = {"assets": asset_ids, "fixes": fixes, "kev": sorted(r.cve_id for r in recs if r.in_kev)}
    alerts = gather_bursts(alerts, profile.id)
    if state:
        today = dt.date.today().isoformat()
        for a in alerts:
            # v0.29.3: an advisory's CVEs that touch no asset are not taken as alerted: a later alert
            # that concerns them is not held back.
            f = facts.get(a.id) or {}
            for c in a.on_assets if a.marked else a.item.cves:
                state.alerted[c] = today
                state.alerted_about[c] = a.item.title[:200]
                before = state.alerted_facts.get(c) or {}
                state.alerted_facts[c] = {
                    "assets": sorted(set(before.get("assets") or []) | set(f.get("assets") or [])),
                    "fixes": sorted(set(before.get("fixes") or []) | set(f.get("fixes") or [])),
                    "kev": bool(before.get("kev")) or c in (f.get("kev") or []),
                }
    return alerts


def changes(state: State, cves: list[str], assets: list[str], fixes: list[str], kev: set[str]) -> list[str]:
    """What is new for the client against the last alerts of these CVEs (v0.34.1): a CVE never
    alerted, an asset not named before, a fix not known before, a CVE entering KEV. [] = nothing."""
    out: list[str] = []
    new_cves = [c for c in cves if c not in state.alerted]
    if new_cves:
        out.append("new CVE: " + ", ".join(new_cves[:6]))
    before = [state.alerted_facts.get(c) for c in cves if c in state.alerted]
    if any(b is None for b in before):  # alerted before v0.34.1: no facts kept, only a new CVE counts
        return out
    seen_assets = {a for b in before for a in b.get("assets") or []}
    seen_fixes = {f for b in before for f in b.get("fixes") or []}
    new_assets = [a for a in assets if a not in seen_assets]
    if new_assets:
        out.append("new asset: " + ", ".join(new_assets[:6]))
    new_fixes = [f for f in fixes if f not in seen_fixes]
    if new_fixes:
        out.append("new fix: " + "; ".join(new_fixes[:3]))
    entered = sorted(c for c in kev if c in state.alerted and not (state.alerted_facts.get(c) or {}).get("kev"))
    if entered:
        out.append("KEV: " + ", ".join(entered[:6]) + " now known exploited")
    return out


BURST_MIN = 5  # v0.28.2: weak alerts on one product and the same assets, gathered from this many


def _weak(a: Alert) -> bool:
    """An information alert whose assets are only possibly concerned: no scan, no listed version and
    no declared version says the product is affected."""
    return a.level == "info" and not a.findings and not a.detected and not a.exposed and not a.radar


def _main_product(a: Alert) -> str:
    named = [f"{e.vendor} {e.product}".strip() for r in a.records for e in r.affected if e.product]
    return max(set(named), key=named.count) if named else (a.product_matches[0] if a.product_matches else "")


def gather_bursts(alerts: list[Alert], client_id: str) -> list[Alert]:
    """One alert for a burst of weak alerts on the same product and the same assets (v0.28.2).

    The CNA of the Linux kernel publishes its CVEs by the dozen: on 2026-11-19 each one named a host
    whose packages are named like the product (`linux-*`), its version not comparable to the record
    (possible), and the analysts received 150 mails in three hours. Such alerts are now one, with every
    CVE and the reason; an alert with a stronger proof, or urgent, stays alone."""
    groups: dict[tuple[str, tuple[str, ...]], list[Alert]] = {}
    for a in alerts:
        if _weak(a):
            assets = tuple(sorted({asset.id for asset, _ in a.possible} | set(a.product_matches)))
            groups.setdefault((_main_product(a).lower(), assets), []).append(a)
    gathered = {id(a) for g in groups.values() if len(g) >= BURST_MIN for a in g}
    if not gathered:
        return alerts
    out = [a for a in alerts if id(a) not in gathered]
    for (_, _), group in groups.items():
        if len(group) < BURST_MIN:
            continue
        first = group[0]
        product = _main_product(first) or first.item.title
        cves = sorted({c for a in group for c in a.item.cves})
        records = {r.cve_id: r for a in group for r in a.records}
        possible: dict[str, tuple[Asset, str]] = {}
        for a in group:
            for asset, detail in a.possible:
                possible.setdefault(asset.id, (asset, detail))
        slug = re.sub(r"[^A-Za-z0-9._-]+", "-", product.lower()).strip("-")[:60] or "product"
        item = dataclasses.replace(
            first.item,
            key=f"burst:{slug}:{cves[0]}",
            title=f"{len(cves)} CVEs about {product}",
            cves=cves,
            published=max(a.item.published or "" for a in group),
            publication=None,
        )
        out.append(
            dataclasses.replace(
                first,
                id=f"{client_id}-burst-{slug}-{cves[0]}"[:160],
                item=item,
                records=[records[c] for c in cves if c in records],
                product_matches=sorted({m for a in group for m in a.product_matches}),
                reasons=[f"burst:{len(cves)}"],
                possible=list(possible.values()),
                on_assets=sorted({c for a in group for c in a.on_assets}),
                already={c: v for a in group for c, v in a.already.items()},
            )
        )
    return out
