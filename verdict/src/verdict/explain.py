# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""Why a finding has its decision, step by step, and what would change it (v0.38.0).

The decision of a finding is the CISA Coordinator tree (four inputs) through the tenant's policy: the
decision mapping, then the rules that may raise it, BOD 26-04 (a delay that rests on four inputs of its
own: KEV, exposure, automatable, technical impact) and EPSS. Before v0.38.0 the pages said which rules
had raised a decision and nothing of the others: the policy read as a black box. Here each rule says
whether it raised the decision, was not met (and why), had nothing left to raise, or is off in the
tenant's policy, with the inputs it read and where each comes from.

`changes` answers "what would make it move": every single change of one input that gives another
decision, recomputed with the same tables and the same policy. An input of the CVE (exploitation, KEV,
EPSS) changes with the world; an input of the asset (exposure, mission) with what is known or done about
it, a filtering device on the way in making an exposure `controlled`, for instance.

Pure functions on a row as the run document has it (dicts), so that the decision service explains a
run of any version: a run without its policy (before v0.38.0) is explained with the default policy, and
says so.
"""

from __future__ import annotations

from dataclasses import asdict
from typing import Any

from ngvm import ssvc

from .policy import DEFAULT_MAPPING, LEVELS, Policy, epss_raises

ESTIMATED = ("cvss-heuristic", "llm", "default", "references", "assumed")
POINTS = ("exploitation", "automatable", "technical_impact", "mission_wellbeing")
VALUES = {
    "exploitation": ("none", "poc", "active"),
    "automatable": ("no", "yes"),
    "technical_impact": ("partial", "total"),
    "mission_wellbeing": ("low", "medium", "high"),
}
# What an input is about: the CVE (it changes with the world), the asset (with what is known or done
# about it), or an assessment (an estimate that an analyst may correct).
NATURE = {
    "exploitation": "cve",
    "in_kev": "cve",
    "epss": "cve",
    "exposure": "asset",
    "mission_wellbeing": "asset",
    "automatable": "assessment",
    "technical_impact": "assessment",
}


def policy_snapshot(policy: Policy) -> dict[str, Any]:
    """The policy a run applied, kept in the run document (`policy`), so that its decisions can be
    explained later with the rules of that day."""
    d = asdict(policy)
    d["epss_attend_range"] = list(policy.epss_attend_range) if policy.epss_attend_range else None
    return d


def policy_of(document: dict[str, Any] | None) -> tuple[Policy, bool]:
    """(the run's policy, whether the run said it): the default policy for a run before v0.38.0."""
    snap = (document or {}).get("policy")
    if not isinstance(snap, dict):
        return Policy(), False
    rng = snap.get("epss_attend_range")
    try:
        return (
            Policy(
                decision_mapping={**DEFAULT_MAPPING, **(snap.get("decision_mapping") or {})},
                bod_3_days_to_act=bool(snap.get("bod_3_days_to_act", True)),
                bod_14_days_min_attend=bool(snap.get("bod_14_days_min_attend", True)),
                epss_attend_range=(float(rng[0]), float(rng[1])) if rng else None,
                unknown_inputs=str(snap.get("unknown_inputs", "conservative")),
                fuzzy_match_without_llm=str(snap.get("fuzzy_match_without_llm", "review")),
                review=str(snap.get("review", "decisive")),
            ),
            True,
        )
    except (TypeError, ValueError, IndexError):
        return Policy(), False


def _value(a: Any) -> str:
    return str(a.get("value") if isinstance(a, dict) else a or "")


def _input(point: str, a: Any) -> dict[str, Any]:
    a = a if isinstance(a, dict) else {"value": a}
    source = str(a.get("source") or "")
    return {"point": point, "value": _value(a), "source": source, "note": str(a.get("note") or ""),
            "estimated": source in ESTIMATED}  # fmt: skip


def _held(row: dict[str, Any]) -> bool:
    """Whether the previous run had raised this finding by EPSS: what its own escalation says."""
    return any(e.get("rule") == "epss" and e.get("held") for e in row.get("escalations") or [])


def run_policy(ssvc_outcome: str, bod: str, epss: float | None, policy: Policy, held: bool) -> list[dict[str, Any]]:
    """The policy's rules in their order, each with its state and what it read:

    - `mapping`: the SSVC outcome as a delivery decision (`applied`, or `raised` when the tenant's
      mapping is stricter than CISA's);
    - `bod-3d`, `bod-14d`, `epss`: `raised`; `not-met` (the condition is false); `nothing-to-raise` (met,
      but the decision was already as high); `off` (disabled in the tenant's policy).
    """
    rules: list[dict[str, Any]] = []
    cisa = DEFAULT_MAPPING.get(ssvc_outcome, policy.decision_mapping.get(ssvc_outcome, "TRACK"))
    decision = policy.decision_mapping.get(ssvc_outcome, cisa)
    rules.append({"rule": "mapping", "state": "raised" if decision != cisa else "applied", "from": cisa,
                  "to": decision, "ssvc": ssvc_outcome})  # fmt: skip

    def step(rule: str, enabled: bool, met: bool, target: str, **said: Any) -> None:
        nonlocal decision
        if not enabled:
            rules.append({"rule": rule, "state": "off", **said})
        elif not met:
            rules.append({"rule": rule, "state": "not-met", **said})
        elif LEVELS.index(decision) >= LEVELS.index(target):
            rules.append({"rule": rule, "state": "nothing-to-raise", "at": decision, **said})
        else:
            rules.append({"rule": rule, "state": "raised", "from": decision, "to": target, **said})
            decision = target

    step("bod-3d", policy.bod_3_days_to_act, bod.startswith("3 days"), "ACT", bod=bod)
    step("bod-14d", policy.bod_14_days_min_attend, bod == "14 days", "ATTEND", bod=bod)
    rng = policy.epss_attend_range
    epss_said: dict[str, Any] = {"value": epss, "range": list(rng) if rng else None, "held": held}
    if rng is not None and decision != "TRACK":
        rules.append({"rule": "epss", "state": "nothing-to-raise", "at": decision, **epss_said})
    else:
        step("epss", rng is not None, epss_raises(epss, policy, held), "ATTEND", **epss_said)
    return rules


def final(rules: list[dict[str, Any]]) -> str:
    decision = "TRACK"
    for r in rules:
        if r["state"] in ("raised", "applied"):
            decision = r["to"]
    return decision


def decide(inputs: dict[str, Any], policy: Policy, held: bool = False) -> tuple[str, str, str]:
    """(SSVC outcome, BOD delay, delivery decision) of a set of inputs: exploitation, automatable,
    technical_impact, mission_wellbeing, in_kev, exposure, epss."""
    outcome = ssvc.coordinator_decision(
        inputs["exploitation"], inputs["automatable"], inputs["technical_impact"], inputs["mission_wellbeing"]
    )
    bod = ssvc.bod_timeline(bool(inputs["in_kev"]), inputs["exposure"] == "open", inputs["automatable"],
                            inputs["technical_impact"])  # fmt: skip
    return outcome, bod, final(run_policy(outcome, bod, inputs.get("epss"), policy, held))


def changes(inputs: dict[str, Any], policy: Policy, held: bool = False) -> list[dict[str, Any]]:
    """Every change of one input that gives another delivery decision, highest decision first."""
    _, _, now = decide(inputs, policy, held)
    out: list[dict[str, Any]] = []

    def try_(point: str, value: Any, shown: str) -> None:
        if value == inputs.get(point):
            return
        outcome, bod, decision = decide({**inputs, point: value}, policy, held)
        if decision != now:
            out.append({"input": point, "from": inputs.get(point), "to": shown, "decision": decision,
                        "ssvc": outcome, "bod": bod, "nature": NATURE[point],
                        "way": "up" if LEVELS.index(decision) > LEVELS.index(now) else "down"})  # fmt: skip

    for point, values in VALUES.items():
        for v in values:
            try_(point, v, v)
    exposure = inputs.get("exposure")
    try_("exposure", "controlled" if exposure == "open" else "open", "controlled" if exposure == "open" else "open")
    try_("in_kev", not inputs.get("in_kev"), "yes" if not inputs.get("in_kev") else "no")
    rng = policy.epss_attend_range
    if rng is not None:
        low, high = rng
        epss = inputs.get("epss")
        if epss is None or epss < high:
            try_("epss", high, f">= {high}")
        if epss is not None and epss >= low:
            try_("epss", max(low - 0.001, 0.0), f"< {low}")
    out.sort(key=lambda c: (-LEVELS.index(c["decision"]), ["asset", "cve", "assessment"].index(c["nature"])))
    return out


def explain(row: dict[str, Any], policy: Policy, policy_known: bool = True) -> dict[str, Any]:
    """The decision of a row, step by step: the tree and its inputs, the BOD delay and its inputs, each
    rule of the policy with its state, the decision, and the single changes that would move it."""
    tree = [_input(p, row.get(p)) for p in POINTS]
    exposure = str(row.get("exposure") or ("open" if row.get("publicly_exposed") else ""))
    kev = bool(row.get("in_kev"))
    epss = row.get("epss") if isinstance(row.get("epss"), int | float) else None
    held = _held(row)
    outcome = str(row.get("ssvc_decision") or "")
    bod = str(row.get("bod_timeline") or "")
    bod_inputs = [
        {"point": "in_kev", "value": "yes" if kev else "no",
         "source": "CISA KEV" if kev else "", "note": str(row.get("kev_date_added") or ""), "estimated": False},
        {"point": "exposure", "value": exposure, "source": str(row.get("exposure_source") or ""),
         "note": "open = publicly exposed" if exposure == "open" else "",
         "estimated": row.get("exposure_source") == "assumed"},
        tree[1],
        tree[2],
    ]  # fmt: skip
    rules = run_policy(outcome, bod, epss, policy, held) if outcome in DEFAULT_MAPPING else []
    out: dict[str, Any] = {
        "tree": {"outcome": outcome, "inputs": tree},
        "bod": {"timeline": bod, "inputs": bod_inputs},
        "rules": rules,
        "decision": str(row.get("delivery_decision") or ""),
        "policy_known": policy_known,
        "epss": {"value": epss, "date": str(row.get("epss_date") or ""), "percentile": row.get("epss_percentile")},
        "changes": [],
    }
    values = {p: _value(row.get(p)) for p in POINTS}
    if all(values[p] in VALUES[p] for p in POINTS) and outcome in DEFAULT_MAPPING:
        inputs = {**values, "in_kev": kev, "exposure": exposure, "epss": epss}
        try:
            out["changes"] = changes(inputs, policy, held)
        except KeyError:  # a value outside the tables (a run of an older version): no changes said
            out["changes"] = []
    if rules and final(rules) != out["decision"]:
        out["differs"] = final(rules)  # the policy of the page is not the run's: said, never hidden
    return out


# -- in words, English and French ---------------------------------------------------------------------
WORDS = {
    "en": {
        "point.exploitation": "Exploitation", "point.automatable": "Automatable",
        "point.technical_impact": "Technical impact", "point.mission_wellbeing": "Mission & well-being",
        "point.in_kev": "In CISA KEV", "point.exposure": "Exposure", "point.epss": "EPSS",
        "rule.mapping": "Decision mapping", "rule.bod-3d": "BOD 26-04, 3 days → ACT",
        "rule.bod-14d": "BOD 26-04, 14 days → at least ATTEND", "rule.epss": "EPSS → ATTEND",
        "state.raised": "raised", "state.applied": "applied", "state.not-met": "not met",
        "state.nothing-to-raise": "nothing to raise", "state.off": "off",
        "mapping.applied": "outcome {ssvc} → {to}, as CISA",
        "mapping.raised": "outcome {ssvc} → {to}: the tenant's mapping is stricter than CISA's ({from_})",
        "bod.raised": "the BOD 26-04 delay is “{bod}”: {from_} → {to}",
        "bod.not-met.3": "the BOD 26-04 delay is “{bod}”, not 3 days",
        "bod.not-met.14": "the BOD 26-04 delay is “{bod}”, not 14 days",
        "bod.nothing": "the delay is “{bod}”, but the decision is already {at}",
        "rule.off": "off in this tenant's policy",
        "epss.raised": "EPSS {value} ≥ {high}: {from_} → {to}",
        "epss.held": "EPSS {value} inside {low}–{high}, raised at the previous run and kept: {from_} → {to}",
        "epss.none": "no EPSS score for this CVE",
        "epss.below": "EPSS {value} below {high}",
        "epss.inside": "EPSS {value} inside {low}–{high}, not raised at the previous run: not raised",
        "epss.nothing": "only raises a TRACK; the decision is already {at}",
        "change": "{input} {to} → {decision}",
        "nature.cve": "the CVE", "nature.asset": "the asset", "nature.assessment": "an estimate",
        "no_policy": "This run is older than v0.38.0: its policy is not known, the default policy explains it.",
        "differs": "With the policy shown, the decision would be {other}: the run applied another policy.",
    },
    "fr": {
        "point.exploitation": "Exploitation", "point.automatable": "Automatisable",
        "point.technical_impact": "Impact technique", "point.mission_wellbeing": "Mission et bien-être",
        "point.in_kev": "Dans le KEV de la CISA", "point.exposure": "Exposition", "point.epss": "EPSS",
        "rule.mapping": "Correspondance des décisions", "rule.bod-3d": "BOD 26-04, 3 jours → ACT",
        "rule.bod-14d": "BOD 26-04, 14 jours → au moins ATTEND", "rule.epss": "EPSS → ATTEND",
        "state.raised": "a relevé", "state.applied": "appliquée", "state.not-met": "non remplie",
        "state.nothing-to-raise": "rien à relever", "state.off": "désactivée",
        "mapping.applied": "résultat {ssvc} → {to}, comme la CISA",
        "mapping.raised": "résultat {ssvc} → {to} : la correspondance du client est plus stricte que "
                          "celle de la CISA ({from_})",
        "bod.raised": "le délai BOD 26-04 est « {bod} » : {from_} → {to}",
        "bod.not-met.3": "le délai BOD 26-04 est « {bod} », pas 3 jours",
        "bod.not-met.14": "le délai BOD 26-04 est « {bod} », pas 14 jours",
        "bod.nothing": "le délai est « {bod} », mais la décision est déjà {at}",
        "rule.off": "désactivée dans la politique de ce client",
        "epss.raised": "EPSS {value} ≥ {high} : {from_} → {to}",
        "epss.held": "EPSS {value} dans {low}–{high}, relevé au run précédent et maintenu : {from_} → {to}",
        "epss.none": "pas de score EPSS pour cette CVE",
        "epss.below": "EPSS {value} sous {high}",
        "epss.inside": "EPSS {value} dans {low}–{high}, pas relevé au run précédent : pas relevé",
        "epss.nothing": "ne relève qu'un TRACK ; la décision est déjà {at}",
        "change": "{input} {to} → {decision}",
        "nature.cve": "la CVE", "nature.asset": "l'actif", "nature.assessment": "une estimation",
        "no_policy": "Ce run est antérieur à la v0.38.0 : sa politique n'est pas connue, la politique par défaut "
                     "l'explique.",
        "differs": "Avec la politique montrée, la décision serait {other} : le run a appliqué une autre politique.",
    },
}  # fmt: skip


def word(lang: str, key: str, **kw: Any) -> str:
    table = WORDS.get(lang) or WORDS["en"]
    return (table.get(key) or WORDS["en"].get(key) or key).format(**kw)


def _n(value: Any) -> str:
    return f"{value:.3f}" if isinstance(value, int | float) else "?"


def _bod(code: Any, lang: str) -> str:
    return ssvc.BOD_FR.get(str(code), str(code)) if lang == "fr" else str(code)


def say_rule(r: dict[str, Any], lang: str = "en") -> str:
    """One rule's state in a sentence."""
    state, rule = r["state"], r["rule"]
    r = {**r, "bod": _bod(r.get("bod"), lang)}
    if state == "off":
        return word(lang, "rule.off")
    if rule == "mapping":
        return word(lang, f"mapping.{state}", ssvc=r.get("ssvc"), to=r.get("to"), from_=r.get("from"))
    if rule in ("bod-3d", "bod-14d"):
        if state == "raised":
            return word(lang, "bod.raised", bod=r.get("bod"), from_=r.get("from"), to=r.get("to"))
        if state == "nothing-to-raise":
            return word(lang, "bod.nothing", bod=r.get("bod"), at=r.get("at"))
        return word(lang, "bod.not-met.3" if rule == "bod-3d" else "bod.not-met.14", bod=r.get("bod"))
    low, high = (r.get("range") or [0, 0])[:2]
    value = r.get("value")
    if state == "raised":
        key = "epss.held" if r.get("held") and isinstance(value, int | float) and value < high else "epss.raised"
        return word(lang, key, value=_n(value), low=low, high=high, from_=r.get("from"), to=r.get("to"))
    if state == "nothing-to-raise":
        return word(lang, "epss.nothing", at=r.get("at"))
    if value is None:
        return word(lang, "epss.none")
    if value >= low:
        return word(lang, "epss.inside", value=_n(value), low=low, high=high)
    return word(lang, "epss.below", value=_n(value), high=high)


def say_change(c: dict[str, Any], lang: str = "en") -> str:
    return word(lang, "change", input=word(lang, f"point.{c['input']}"), to=c["to"], decision=c["decision"])
