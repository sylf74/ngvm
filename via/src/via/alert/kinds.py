# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""The kind of an alert mail (v0.29.0): Alerte, Hot Topic or Information.

The kind is what the client sees first: the colour of the tag and the subject. It follows rules of
the profile (`alerts.kinds`), the first that matches wins, in one of two lists: `triaged` when the
last daily run decided a CVE of the alert on an asset of the tenant (its decision: ACT, ATTEND,
TRACK), `untriaged` when it has not yet (a CVE newer than the run). No rule matched: Information.
The `level` of the watch (urgent, info) stays what decides whether an alert is drafted at all.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

KINDS = ("alerte", "hot_topic", "information")  # strongest first
DECISIONS = ("ACT", "ATTEND", "TRACK")  # strongest first

DEFAULT_RULES: dict[str, list[dict[str, Any]]] = {
    "triaged": [
        {"kind": "alerte", "when": {"decision": "ACT"}},
        {"kind": "hot_topic", "when": {"decision": "ATTEND", "kev": True}},
        {"kind": "hot_topic", "when": {"decision": "ATTEND", "epss_min": 0.10}},
    ],
    "untriaged": [
        {"kind": "alerte", "when": {"kev": True}},
        {"kind": "hot_topic", "when": {"kev": False, "epss_min": 0.80}},
    ],
}


@dataclass(frozen=True)
class Kind:
    kind: str  # alerte | hot_topic | information
    triaged: bool
    decision: str  # the strongest decision of the run on the alert's assets, "" when not triaged
    rule: dict[str, Any]  # the rule that matched, {} for information

    def to_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "triaged": self.triaged, "decision": self.decision, "rule": dict(self.rule)}


def rules(alerts_section: dict[str, Any] | None) -> dict[str, list[dict[str, Any]]]:
    """The rules of the profile, each list defaulting to DEFAULT_RULES."""
    given = (alerts_section or {}).get("kinds") or {}
    return {name: list(given.get(name, DEFAULT_RULES[name])) for name in ("triaged", "untriaged")}


def _matches(when: dict[str, Any], facts: dict[str, Any]) -> bool:
    for key, want in when.items():
        if key == "decision":
            wanted = [want] if isinstance(want, str) else list(want)
            if facts.get("decision") not in wanted:
                return False
        elif key == "kev":
            if bool(facts.get("kev")) != bool(want):
                return False
        elif key in ("epss_min", "cvss_min"):
            value = facts.get(key[:-4])
            if value is None or value < float(want):
                return False
        else:
            return False
    return True


def classify(facts: dict[str, Any], section: dict[str, Any] | None = None) -> Kind:
    """The kind for `facts`: decision (ACT, ATTEND, TRACK or "" when not triaged), kev, epss, cvss."""
    triaged = bool(facts.get("decision"))
    for rule in rules(section)["triaged" if triaged else "untriaged"]:
        if rule.get("kind") in KINDS and _matches(rule.get("when") or {}, facts):
            return Kind(rule["kind"], triaged, facts.get("decision") or "", dict(rule))
    return Kind("information", triaged, facts.get("decision") or "", {})


def strongest_decision(levels: list[str]) -> str:
    known = [d for d in levels if d in DECISIONS]
    return min(known, key=DECISIONS.index) if known else ""


def facts_of(alert: Any, decisions: dict[tuple[str, str], str] | None) -> dict[str, Any]:
    """What a rule tests on an alert: the strongest decision of the last run on the pairs (asset, CVE)
    the alert names, KEV, and the highest EPSS and CVSS of its records."""
    pairs = {(a.id, f.cve_id) for a, f in getattr(alert, "detected", [])}
    pairs |= {(a.id, c) for a, _ in getattr(alert, "exposed", []) for c in alert.item.cves}
    pairs |= {(f.asset_ref, f.cve_id) for f in getattr(alert, "findings", [])}
    decided = [decisions[p] for p in pairs if p in (decisions or {})]
    focus = getattr(alert, "focus", None)
    recs = focus() if callable(focus) else alert.records  # v0.29.3: the CVEs on the assets, when it mixes
    scores = [m.score for r in recs if (m := r.best_cvss()) is not None and m.score is not None]
    return {
        "decision": strongest_decision(decided),
        "kev": alert.item.origin == "kev" or any(r.in_kev for r in recs),
        "epss": max((r.epss for r in recs if r.epss is not None), default=None),
        "cvss": max(scores, default=None),
    }


def apply(alerts: list[Any], profile: Any, decisions: dict[tuple[str, str], str] | None) -> None:
    """Set the kind of every alert, and what the sheet needs of the profile to write it."""
    sla = getattr(profile, "sla", None)
    timezone = sla.timezone if sla is not None else ("Europe/Paris" if profile.language == "fr" else "UTC")
    for a in alerts:
        a.kind = classify(facts_of(a, decisions), profile.alerts)
        a.client_name, a.timezone, a.sla = profile.name or profile.id, timezone, sla


def mail_decision(alert: Any, profile: Any) -> tuple[bool, str]:
    """Whether the analysts are mailed about this alert (v0.29.1), and why: `alerts.mail_kinds` lists
    the kinds mailed (every kind without it); an Information outside it is mailed still when
    `alerts.information_mail` holds for it: a product of the watchlist (`watchlist: true`) or a
    product of its list (`products`, named by the publication, the records or the matches). An alert
    not mailed is drafted all the same: on the review page, in the chat (`list_alerts`), in the journal."""
    from .watch import _found, item_texts

    section = profile.alerts or {}
    kind = alert.kind.kind if alert.kind is not None else "information"
    wanted = section.get("mail_kinds")
    if wanted is None or kind in wanted:
        return True, f"kind {kind}"
    info = section.get("information_mail") or {}
    if kind == "information" and info:
        if info.get("watchlist") and any(m.startswith("watchlist: ") for m in alert.product_matches):
            hit = next(m for m in alert.product_matches if m.startswith("watchlist: "))
            return True, f"information on the {hit}"
        texts = item_texts(alert.item, alert.records)
        texts += [f"{e.vendor} {e.product}" for r in alert.records for e in r.affected]
        for product in info.get("products") or []:
            if _found(str(product).lower(), texts):
                return True, f"information on {product}"
    return False, f"kind {kind} not in alerts.mail_kinds"


DEFAULT_MAX_MAILS = 20  # v0.29.3: mails to the analysts per passage, beyond which one digest


def split_for_mail(index: list[dict[str, Any]], profile: Any, mailed: set[str] | None = None) -> tuple[list[str], str]:
    """v0.29.3: the alerts of a passage that go to the analysts in one digest rather than one mail
    each, and why. `alerts.max_mails_per_passage` (20 by default, 0: no cap) bounds the mails of a
    passage: an Alerte always goes alone; the Hot Topic, then the Information alerts, go alone while
    the cap allows, the rest in one digest. A safety net for the bursts `gather_bursts` does not
    recognise (several products, assets that differ)."""
    section = getattr(profile, "alerts", None) or {}
    try:
        cap = int(section.get("max_mails_per_passage", DEFAULT_MAX_MAILS))
    except (TypeError, ValueError):
        cap = DEFAULT_MAX_MAILS
    mailed = mailed or set()
    todo = [a for a in index if a["id"] not in mailed and a.get("mail") is not False]
    if cap <= 0 or len(todo) <= cap:
        return [], ""

    def kind(a: dict[str, Any]) -> str:
        k = a.get("kind") or {}
        return str(k.get("kind") if isinstance(k, dict) else k or "information")

    alone = sum(1 for a in todo if kind(a) == "alerte")
    room = max(0, cap - alone)
    rest = [a for a in todo if kind(a) != "alerte"]
    rest.sort(key=lambda a: 0 if kind(a) == "hot_topic" else 1)  # stable: the passage's order kept
    digest = [a["id"] for a in rest[room:]]
    if len(digest) == 1:  # a digest of one is a mail like the others
        return [], ""
    return digest, f"{len(todo)} alerts to mail, more than alerts.max_mails_per_passage ({cap})"


def explain(entry: dict[str, Any]) -> str:
    """Why this level and why this kind, in a line for the analysts (v0.37.2). An alert at level urgent
    mailed as an Information puzzled its readers: the level comes from the watch's reasons (KEV, an
    urgent source...), the kind from the rules alerts.kinds and the decision of the run."""
    reasons = [str(r) for r in entry.get("reasons") or []]
    level = str(entry.get("level", ""))
    if level == "urgent":
        said = f"level urgent: {'; '.join(reasons)}" if reasons else "level urgent"
    elif reasons:  # v0.41.0: said "none of the urgent reasons" of a CVE in KEV
        if (entry.get("news") or {}).get("state") == "updated":
            how = "an update on a CVE known before, nothing new on its exploitation"
        else:
            score = (entry.get("radar") or {}).get("score")
            how = (
                f"magnitude {score}, under the urgent threshold" if score is not None else "not urgent for this client"
            )
        said = f"level {level or 'info'} ({how}), though: {'; '.join(reasons)}"
    else:
        none = "none of the urgent reasons (KEV, active exploitation, urgent source, PoC, open asset)"
        said = f"level {level or 'info'}: {none}"
    k = entry.get("kind") or {}
    name = {"alerte": "Alerte", "hot_topic": "Hot Topic", "information": "Information"}.get(k.get("kind", ""), "")
    if not name:
        return said
    if k.get("rule"):
        when = ", ".join(f"{a}={b}" for a, b in (k["rule"].get("when") or {}).items()) or "always"
        how = f"rule {when}" + (f", decision of the run {k['decision']}" if k.get("decision") else "")
    elif k.get("triaged") is False:
        how = "no decision of the run on the client's assets, and no rule of alerts.kinds matched"
    else:
        how = f"no rule of alerts.kinds matched (decision of the run {k.get('decision') or 'none'})"
    return f"{said} · kind {name}: {how}"
