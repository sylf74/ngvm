# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""Turn SSVC outcomes into the delivery decision used in client reports (ACT / ATTEND / TRACK).

Everything here is configurable in settings.yaml (`policy` section); each escalation that fires
is recorded in the row's `reasons` (in French, as they end up in client reports) so a decision
can always be explained.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

LEVELS = ("TRACK", "ATTEND", "ACT")

DEFAULT_MAPPING = {"act": "ACT", "attend": "ATTEND", "track*": "ATTEND", "track": "TRACK"}


@dataclass
class Policy:
    decision_mapping: dict[str, str] = field(default_factory=lambda: dict(DEFAULT_MAPPING))
    bod_3_days_to_act: bool = True
    bod_14_days_min_attend: bool = True
    # v0.34.1: EPSS raises a TRACK to ATTEND with a hysteresis: at or above the top of the range it
    # is raised; inside the range it keeps the previous run's state (raised or not); below the bottom
    # the raise is withdrawn. None: EPSS never changes a decision. One number = a range of width 0.
    epss_attend_range: tuple[float, float] | None = (0.10, 0.20)
    unknown_inputs: str = "conservative"  # conservative | optimistic
    fuzzy_match_without_llm: str = "review"  # review | drop
    # Which rows ask an analyst for a review (v0.23.7): `decisive`, only those whose uncertain inputs
    # (an estimated SSVC input, an assumed exposure or mission) could change the decision; `all`,
    # every row with an uncertain input (before v0.23.7). The reasons stay in the row either way.
    review: str = "decisive"

    @classmethod
    def from_dict(cls, data: dict | None) -> Policy:
        data = data or {}
        esc = data.get("escalations", {}) or {}
        p = cls(
            decision_mapping={**DEFAULT_MAPPING, **(data.get("decision_mapping") or {})},
            bod_3_days_to_act=esc.get("bod_3_days_to_act", True),
            bod_14_days_min_attend=esc.get("bod_14_days_min_attend", True),
            epss_attend_range=_epss_range(esc),
            unknown_inputs=data.get("unknown_inputs", "conservative"),
            fuzzy_match_without_llm=data.get("fuzzy_match_without_llm", "review"),
            review=data.get("review", "decisive"),
        )
        for k, v in p.decision_mapping.items():
            if v not in LEVELS:
                raise ValueError(f"policy.decision_mapping[{k!r}] must be one of {LEVELS}, got {v!r}")
            # v0.34.1: the policy only raises. A mapping below CISA's would lower every decision of
            # that outcome without a word: refused; a stricter one (track -> ATTEND) is allowed.
            if k in DEFAULT_MAPPING and LEVELS.index(v) < LEVELS.index(DEFAULT_MAPPING[k]):
                raise ValueError(
                    f"policy.decision_mapping[{k!r}] = {v} would lower the SSVC outcome below "
                    f"{DEFAULT_MAPPING[k]}: the policy may only raise a decision (an accepted risk is "
                    "the way to set a finding aside)"
                )
        if p.unknown_inputs not in {"conservative", "optimistic"}:
            raise ValueError("policy.unknown_inputs must be 'conservative' or 'optimistic'")
        if p.review not in {"decisive", "all"}:
            raise ValueError("policy.review must be 'decisive' or 'all'")
        if p.fuzzy_match_without_llm not in {"review", "drop"}:
            raise ValueError("policy.fuzzy_match_without_llm must be 'review' or 'drop'")
        return p


def _raise(current: str, target: str) -> str:
    return target if LEVELS.index(target) > LEVELS.index(current) else current


def _epss_range(esc: dict) -> tuple[float, float] | None:
    """`escalations.epss_attend_range` ([low, high], one number, or null); before v0.34.1
    `epss_attend_threshold` (one number), still read when the range is not set."""
    raw = esc["epss_attend_range"] if "epss_attend_range" in esc else esc.get("epss_attend_threshold", (0.10, 0.20))
    if raw is None:
        return None
    try:
        low, high = (float(raw), float(raw)) if isinstance(raw, int | float) else (float(raw[0]), float(raw[1]))
    except (TypeError, ValueError, IndexError) as exc:
        raise ValueError("policy.escalations.epss_attend_range: [low, high], one number, or null") from exc
    if not 0 <= low <= high <= 1:
        raise ValueError("policy.escalations.epss_attend_range: 0 <= low <= high <= 1")
    return low, high


def epss_raises(epss: float | None, policy: Policy, held: bool) -> bool:
    """Whether EPSS raises a TRACK to ATTEND (v0.34.1): at or above the top of the range; inside
    the range only when the previous run had raised it (`held`); never below the bottom."""
    rng = policy.epss_attend_range
    if rng is None or epss is None:
        return False
    low, high = rng
    return epss >= high or (held and epss >= low)


def escalate(
    ssvc: str, bod: str, epss: float | None, policy: Policy, held: bool = False
) -> tuple[str, list[str], list[dict[str, Any]]]:
    """(decision, reasons, escalations): the SSVC outcome through the policy. Each rule that raised
    the level is an escalation {rule, from, to, ...} (v0.34.1): `mapping` (a mapping stricter than
    CISA's), `bod-3d`, `bod-14d`, `epss` (value, range, held). Nothing lowers a level."""
    base = DEFAULT_MAPPING.get(ssvc, policy.decision_mapping[ssvc])
    decision = policy.decision_mapping[ssvc]
    reasons = [f"SSVC CISA Coordinator: {ssvc} -> {decision}"]
    escalations: list[dict[str, Any]] = []
    if decision != base:
        escalations.append({"rule": "mapping", "from": base, "to": decision})

    if policy.bod_3_days_to_act and bod.startswith("3 days") and decision != "ACT":
        escalations.append({"rule": "bod-3d", "from": decision, "to": "ACT", "bod": bod})
        decision = "ACT"
        reasons.append(f"raised to ACT: BOD 26-04 delay \u201c{bod}\u201d")
    if policy.bod_14_days_min_attend and bod == "14 days" and decision == "TRACK":
        escalations.append({"rule": "bod-14d", "from": "TRACK", "to": "ATTEND", "bod": bod})
        decision = "ATTEND"
        reasons.append("raised to ATTEND: BOD 26-04 delay \u201c14 days\u201d")
    if decision == "TRACK" and epss_raises(epss, policy, held):
        low, high = policy.epss_attend_range or (0.0, 0.0)
        span = f"{high}" if low == high else f"{low}-{high}"
        escalations.append(
            {"rule": "epss", "from": "TRACK", "to": "ATTEND", "value": epss, "range": [low, high],
             "held": bool(epss is not None and epss < high)}
        )  # fmt: skip
        decision = _raise(decision, "ATTEND")
        why = f">= {high}" if epss is not None and epss >= high else f"in the range {span}, raised before"
        reasons.append(f"raised to ATTEND: EPSS {epss:.3f} {why}")
    if LEVELS.index(decision) < LEVELS.index(base):  # never reached: the guard of the rules above
        raise AssertionError(f"policy lowered {ssvc} below {base}")
    return decision, reasons, escalations


def delivery_decision(
    ssvc: str, bod: str, epss: float | None, policy: Policy, held: bool = False
) -> tuple[str, list[str]]:
    decision, reasons, _ = escalate(ssvc, bod, epss, policy, held)
    return decision, reasons


SHORT = {"mapping": "↑ mapping", "bod-3d": "↑ BOD 3 d", "bod-14d": "↑ BOD 14 d", "epss": "↑ EPSS"}


def describe_escalation(e: dict[str, Any]) -> str:
    """One escalation in words (v0.34.1), for the decision page, the reports and the chat."""
    arrow = f"{e.get('from')} → {e.get('to')}"
    rule = e.get("rule")
    if rule == "epss":
        low, high = (e.get("range") or [None, None])[:2]
        value = e.get("value")
        shown = f"{value:.3f}" if isinstance(value, int | float) else "?"
        span = f"{high}" if low == high else f"{low}–{high}"
        if e.get("held"):
            return f"raised {arrow}: EPSS {shown}, inside the range {span}, kept from the previous run"
        return f"raised {arrow}: EPSS {shown} ≥ {high} (range set to {span})"
    if rule in ("bod-3d", "bod-14d"):
        return f"raised {arrow}: BOD 26-04 delay “{e.get('bod')}”"
    if rule == "mapping":
        return f"raised {arrow}: the policy's decision mapping is stricter than CISA's"
    return f"raised {arrow}: {rule}"


def escalated_by(escalations: list[dict[str, Any]] | None) -> str:
    """The rules that raised a decision, comma-separated (reporting column), "" when none."""
    return ",".join(str(e.get("rule")) for e in escalations or [])
