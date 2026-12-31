# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""Triage: findings + vulnerability records + consolidated assets -> one decision per finding.

verdict collects nothing itself: records come from the intel stage, assets and findings from the
assets stage. Decision inputs and their precedence:

  Exploitation       KEV -> CISA ADP (Vulnrichment) -> exploit reference tag -> "none" (review)
  Automatable        CISA ADP -> CVSS heuristic (CVE record, else scanner) -> LLM -> policy default (review)
  Technical Impact   CISA ADP -> CVSS heuristic (CVE record, else scanner) -> LLM -> policy default (review)
  Mission/Well-being asset attributes (declared, rule, source, or the client's default assumption)
  Publicly exposed   asset attribute exposure == open (SSVC System Exposure; the former "internet"
                     is read as open)

An attribute that comes from a default assumption is named in the row and flags it for review.

The SSVC tables and the policy make the decision; the LLM never does.

Review (v0.23.7, policy `review: decisive`): a row asks an analyst only when its uncertain inputs
could change its decision. The decision is computed again with every value such an input could
take (an estimated automatable or technical impact, an exploitation without assessment, an assumed
exposure, mission or well-being); when all give the same decision, the reasons stay in the row as
notes and the row does not ask for a review. A doubt on the finding itself (version not confirmed,
a product matched by name) always asks.
"""

from __future__ import annotations

import re
import time
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from typing import Any

from ngvm import ssvc
from ngvm.config import Settings
from ngvm.gti import RANK, gti_unconfirmed, ssvc_exploitation
from ngvm.io import now
from ngvm.llm import LlmClient, LlmError
from ngvm.models import (
    REJECTED,
    Assessed,
    Asset,
    Attribute,
    ClientProfile,
    CvssMetric,
    Finding,
    NotAffected,
    TriageRow,
    TriageRun,
    VulnRecord,
    attribute_origin,
    exposure_source,
    exposure_value,
)

from .assets.coverage import RETIRED, last_scan
from .explain import policy_snapshot
from .llm_tasks import assess_ssvc_inputs
from .policy import Policy, delivery_decision, epss_raises, escalate
from .rationale import llm_rationale, template_rationale
from .remedies import gather


def scanner_metrics(findings: list[Finding]) -> dict[str, CvssMetric]:
    """CVE -> CVSS vector reported by a scanner, for CVE records that carry none (no NVD here).

    A v3 or v4 vector is preferred to a v2 one (old CVEs often have only v2)."""
    out: dict[str, CvssMetric] = {}
    for finding in findings:
        for obs in finding.observations:
            vector = obs.cvss_vector
            if vector.startswith("CVSS:"):
                version = vector.split("/", 1)[0].split(":", 1)[1]
            elif vector.startswith("AV:") and "/Au:" in vector:
                version = "2.0"
            else:
                continue
            current = out.get(finding.cve_id)
            if current is None or (current.version == "2.0" and version != "2.0"):
                out[finding.cve_id] = CvssMetric(version, vector, None, None, obs.cvss_source)
    return out


# Q12 (DAT gap analysis): why a conservative ATTEND row replaces silence when the CVE has no record.
MISSING_RECORD_REASON = (
    "no vulnerability intelligence record for this CVE this run (CVE/EPSS/KEV not collected): "
    "conservative ATTEND, retried automatically on the next run"
)

KEPT_ACT_REASON = (
    "no vulnerability intelligence record for this CVE this run (CVE/EPSS/KEV not collected): "
    "the ACT of the previous run is kept, retried automatically on the next run"
)

# Q13 (DAT gap analysis, §3.3/PF-04/PF-05): why a retired asset's findings close automatically. Its
# asset is never scanned again, so the decision service's ordinary "closed once rescanned" rule
# (`verdict.service.pgstore`) would never fire and the finding would stay open forever; closing it
# here, instead, keeps the run truthful without waiting on a scan that will not happen.
CLOSED_ASSET_REASON = (
    "asset decommissioned in the CMDB (status obsolete or in stock): finding closed automatically, "
    "kept in the audit trail, not deleted"
)


def asset_decommissioned(asset: Asset, alive_since: datetime | None = None) -> bool:
    """Q13: the asset's CMDB item (the same one `verdict.assets.coverage` reads) says it is obsolete
    or in stock. The first item decides, as coverage already does; without a CMDB item an asset is
    never decommissioned here (coverage judges it `production` by default)."""
    items = asset.identifiers.get("cmdb") or []
    status = (items[0].get("status") or "") if items else ""
    if status not in RETIRED:
        return False
    # The CMDB says it is gone and a scan has just seen it: `retired-but-alive` for the coverage. The machine
    # answers, so its findings are decided like any other's.
    last = last_scan(asset)
    return alive_since is None or last is None or last < alive_since


EXPLOIT_RANK = {"": 0, "public": 1, "verified": 2, "kit": 3, "malware": 4}
WEAK_EXPLOITATION = (
    "no CISA assessment of the exploitation",
    "exploitation inferred from a reference tagged \u201cexploit\u201d",
)
EXPLOIT_EN = {
    "public": "public exploit",
    "verified": "exploit verified",
    "kit": "exploit in an exploit kit",
    "malware": "exploited by malware",
}


def scanner_exploits(findings: list[Finding]) -> dict[str, tuple[str, str]]:
    """CVE -> (what a scanner knows of its exploit, the scanner), the strongest (v0.30.0: Defender's
    exploitabilityLevel). Shared by the assets of the client: an exploit is a fact of the CVE."""
    out: dict[str, tuple[str, str]] = {}
    for finding in findings:
        for obs in finding.observations:
            value = getattr(obs, "exploit", "") or ""
            if EXPLOIT_RANK.get(value, 0) > EXPLOIT_RANK[out.get(finding.cve_id, ("", ""))[0]]:
                out[finding.cve_id] = (value, obs.source)
    return out


SCORE = re.compile(r"^(VPR)\s+(\d+(?:\.\d+)?)$")


def attack_path_reason(asset: Asset, exploitation: str) -> str:
    """v0.32.0: a reason to review when the asset is the entry or a pivot of an attack path and the
    CVE has an exploit (poc or active); "" otherwise. Never the Exposure decision point."""
    if exploitation not in ("poc", "active"):
        return ""
    on = [p for p in asset.attack_paths if p.get("role") in ("entry", "pivot")]
    if not on:
        return ""
    p = on[0]
    more = f" (and {len(on) - 1} other paths)" if len(on) > 1 else ""
    target = p.get("target") or ""
    to = f" to {target}" if target and target not in p["name"] else ""
    source = p.get("source") or "ngvm"
    choke = asset.chokepoint
    cut = f", chokepoint of {choke['paths']} paths" if choke and choke.get("paths", 0) > 1 else ""
    if choke and choke.get("must_pass"):
        cut += f", on every path to {', '.join(choke['must_pass'][:3])}"
    if cut:
        more = ""  # the chokepoint says how many
    return f"{p['role']} of the attack path {p['name']}{to} ({source}), exploit {exploitation}{more}{cut}: to check"


def scanner_disagreement(finding: Finding, delivery: str) -> str:
    """v0.31.0: a reason to review when a scanner rates the vulnerability critical (Tenable's VPR of 9
    or more) and NGVM's decision is TRACK; "" otherwise. Shown, never decisive."""
    best = None
    for obs in finding.observations:
        m = SCORE.match(getattr(obs, "source_score", "") or "")
        if m and (best is None or float(m.group(2)) > best[1]):
            best = (obs.source, float(m.group(2)))
    if best and best[1] >= 9 and delivery == "TRACK":
        return f"{best[0]}: VPR {best[1]:g}, but the decision is TRACK: to check"
    return ""


@dataclass
class CveInputs:
    record: VulnRecord
    exploitation: Assessed
    automatable: Assessed
    technical_impact: Assessed
    review_reasons: list[str] = field(default_factory=list)


def run_asset(asset: Asset) -> dict[str, Any]:
    """An asset as the triage document lists it (v0.18.1): with or without a finding."""
    zone = asset.attributes.get("zone")
    exposure = asset.attr("exposure")
    return {
        "id": asset.id,
        "name": asset.name,
        "kind": asset.kind,
        "description": asset.description,
        "owner": asset.attr("owner").value,
        "exposure": exposure_value(exposure.value),
        "exposure_source": exposure_source(exposure),
        "zone": zone.value if zone else "",
        # v0.29.3: the two ingredients of Mission & well-being, shown with their origin on /decision
        "mission_prevalence": asset.attr("mission_prevalence").value,
        "public_wellbeing_impact": asset.attr("public_wellbeing_impact").value,
        # Where each attribute comes from (v0.23.13): cmdb (CI), rule, host (inherited), default
        "origins": {
            name: attribute_origin(a)
            for name in ("owner", "exposure", "mission_prevalence", "public_wellbeing_impact", "zone")
            if (a := asset.attributes.get(name)) is not None
        },
        **({"runs_on": asset.identifiers["runs_on"]} if asset.identifiers.get("runs_on") else {}),
        "os": asset.os,
        "ips": list(asset.identifiers.get("ips") or []),
        "cmdb": [dict(item) for item in asset.identifiers.get("cmdb") or []],
        "scans": dict(sorted((asset.scans or {s: asset.last_seen for s in asset.sources}).items())),
        "last_seen": asset.last_seen,
        **(
            {"components": list(asset.components), "components_seen": asset.components_seen} if asset.components else {}
        ),
        # v0.24.0: the services seen on it (at most 50: the triage is pushed whole) and the path its
        # exposure rests on, from the asset graph
        **({"services": list(asset.services[:50])} if asset.services else {}),
        **({"exposure_path": list(asset.exposure_path)} if asset.exposure_path else {}),
        **({"attack_paths": list(asset.attack_paths[:10])} if asset.attack_paths else {}),
        **({"chokepoint": dict(asset.chokepoint)} if asset.chokepoint else {}),
    }


def mission_origin(mission: Attribute, wellbeing: Attribute) -> tuple[str, str]:
    """(source, note) of Mission & well-being (v0.34.1): `asset-profile` when both are declared,
    `assumed` when either is a default (worst case or the client's default assumption), else where
    they come from (`rule`, `cmdb`, a source; two joined by `+` when they differ). The note gives
    each value with its origin; before v0.34.1 everything not declared read `asset-inventory`."""
    pair = f"{mission.value}/{wellbeing.value}"
    if mission.source == wellbeing.source == "declared":
        return "asset-profile", pair
    if mission.assumed or wellbeing.assumed:
        source = "assumed"
    elif mission.source == wellbeing.source:
        source = mission.source
    else:
        source = f"{mission.source}+{wellbeing.source}"
    return source, f"{pair}: mission {attribute_origin(mission)}, well-being {attribute_origin(wellbeing)}"


class Triage:
    def __init__(self, settings: Settings, llm: LlmClient | None = None):
        self.settings = settings
        self.policy = Policy.from_dict(settings.policy)
        self.llm = llm if (llm and settings.llm.enabled) else None
        self.llm_calls = 0
        self.llm_errors_in_row = 0
        self.llm_timeouts = 0  # questions not answered in time in this run (v0.28.0)
        self.llm_stopped: str | None = None  # why the LLM is no longer used in this run
        # v0.34.1: inside its range EPSS keeps the raise of the previous run (hysteresis). v0.39.0: the
        # state is the CVE's, no longer each finding's: two machines alike get the same decision. The CVE
        # ids raised at the previous run, set by `verdict run` from the previous triage.json.
        self.epss_held: set[str] = set()
        self.previous_act: set[str] = set()  # the findings ACT in the previous run (v0.40.0), set by `verdict run`
        self._inputs: dict[str, CveInputs] = {}
        self._decisions: dict[tuple, str] = {}
        self._raised: dict[tuple, CveInputs] = {}

    # -- per-CVE inputs (shared by all clients) ---------------------------------------------
    def cve_inputs(self, record: VulnRecord, scanner_cvss: CvssMetric | None = None) -> CveInputs:
        if record.cve_id not in self._inputs:
            self._inputs[record.cve_id] = self._assess(record, scanner_cvss)
        return self._inputs[record.cve_id]

    def _assess(self, record: VulnRecord, scanner_cvss: CvssMetric | None = None) -> CveInputs:
        review: list[str] = []
        adp = record.adp_ssvc or {}

        # Every source that has an opinion; the highest value wins (a source never lowers another),
        # ties go to the first listed: KEV, GTI, CISA ADP, exploit-tagged references.
        gti_value, gti_note = ssvc_exploitation(record.gti)
        candidates: list[Assessed] = []
        if record.in_kev:
            candidates.append(Assessed("active", "kev"))
        if gti_value:
            candidates.append(Assessed(gti_value, "gti", gti_note))
        if "exploitation" in adp:
            candidates.append(Assessed(adp["exploitation"], "cisa-adp", adp.get("timestamp", "")))
        if any("exploit" in (t or "").lower() for r in record.references for t in r.get("tags", []) or []):
            candidates.append(Assessed("poc", "references"))
        if candidates:
            exploitation = max(candidates, key=lambda c: RANK[c.value])  # max() keeps the first of equals
            if exploitation.source == "references":
                review.append("exploitation inferred from a reference tagged \u201cexploit\u201d")
        else:
            exploitation = Assessed("none", "default")
            review.append("no CISA assessment of the exploitation")
        if gti_unconfirmed(record.gti) and exploitation.value != "active":
            review.append(f"exploitation reported or suspected by GTI, not confirmed ({gti_note})")

        automatable = technical_impact = None
        if "automatable" in adp and "technical_impact" in adp:
            automatable = Assessed(adp["automatable"], "cisa-adp", adp.get("timestamp", ""))
            technical_impact = Assessed(adp["technical_impact"], "cisa-adp", adp.get("timestamp", ""))
        else:
            metric = record.best_cvss() or scanner_cvss
            if metric:
                a, t = ssvc.cvss_heuristic(metric)
                note = f"CVSS {metric.version} {metric.vector}"
                if metric is scanner_cvss:
                    note += f" ({metric.source})"
                automatable = Assessed(a, "cvss-heuristic", note)
                technical_impact = Assessed(t, "cvss-heuristic", note)
                review.append("automatable / technical impact derived from the CVSS vector")
            elif self.settings.llm.ssvc_inputs and record.description and self._llm_ready():
                try:
                    self.llm_calls += 1
                    out = assess_ssvc_inputs(self.llm, record)
                    self._llm_ok()
                    automatable = Assessed(out["automatable"], "llm", out["justification"])
                    technical_impact = Assessed(out["technical_impact"], "llm", out["justification"])
                    review.append("automatable / technical impact estimated by the LLM")
                except LlmError as exc:
                    self._llm_failed(exc)
                    review.append(f"LLM unavailable for the SSVC assessment: {exc}")
            if automatable is None:
                worst = self.policy.unknown_inputs == "conservative"
                automatable = Assessed("yes" if worst else "no", "default")
                technical_impact = Assessed("total" if worst else "partial", "default")
                review.append(f"automatisable / impact technique inconnus (politique {self.policy.unknown_inputs})")

        return CveInputs(record, exploitation, automatable, technical_impact, review)

    def with_exploit(self, inputs: CveInputs, exploit: tuple[str, str] | None) -> CveInputs:
        """The inputs with the Exploitation a scanner's exploit raises (v0.30.0): a public, verified or
        kit exploit is a proof of concept (`poc`); it never lowers, and active stays the KEV's, GTI's or
        CISA's. An exploit kit, short of active, is a reason to review. v0.31.0: exploited by malware
        (Tenable) is exploitation in the wild, `active`."""
        if not exploit or not exploit[0]:
            return inputs
        value, source = exploit
        key = (inputs.record.cve_id, value, source, inputs.exploitation.value, inputs.exploitation.source)
        if key in self._raised:
            return self._raised[key]
        out = inputs
        note = f"{source}: {EXPLOIT_EN.get(value, value)}"
        if value == "malware":  # v0.31.0: exploited by malware is exploitation in the wild
            if RANK[inputs.exploitation.value] < RANK["active"]:
                reasons = [r for r in inputs.review_reasons if r not in WEAK_EXPLOITATION]
                out = replace(inputs, exploitation=Assessed("active", source, note), review_reasons=reasons)
            self._raised[key] = out
            return out
        if RANK[inputs.exploitation.value] < RANK["poc"] or inputs.exploitation.source == "references":
            reasons = [r for r in inputs.review_reasons if r not in WEAK_EXPLOITATION]
            out = replace(inputs, exploitation=Assessed("poc", source, note), review_reasons=reasons)
        if value == "kit" and out.exploitation.value != "active":
            kit = f"{source}: the exploit is in an exploit kit, exploitation in the wild likely: to check"
            out = replace(out, review_reasons=[*out.review_reasons, kit])
        self._raised[key] = out
        return out

    # -- run --------------------------------------------------------------------------------
    def run(
        self,
        profile: ClientProfile,
        records: dict[str, VulnRecord],
        assets: dict[str, Asset],
        findings: list[Finding],
        not_affected: list[NotAffected] | None = None,
        cve_count: int | None = None,
        errors: list[dict[str, str]] | None = None,
    ) -> TriageRun:
        self.llm_calls, self.llm_errors_in_row, self.llm_stopped = 0, 0, None  # budget per client run
        self.llm_timeouts = 0
        started, clock = now(), time.monotonic()
        before = self.llm.usage_summary() if self.llm else None
        run = TriageRun(
            client=profile,
            generated_at=now(),
            cve_count=len(records) if cve_count is None else cve_count,
            not_affected=list(not_affected or []),
            errors=list(errors or []),
            llm_model=self.llm.model if self.llm else None,
            policy=policy_snapshot(self.policy),  # v0.38.0: to explain its decisions later
        )
        scanner_cvss = scanner_metrics(findings)
        exploits = scanner_exploits(findings)  # v0.30.0: per client, never in the shared inputs
        missing: dict[str, int] = {}
        closed_assets = 0
        rejected = {e.get("cve") for e in errors or [] if e.get("error") == REJECTED}
        alive_since = datetime.now(UTC) - timedelta(days=profile.coverage.stale_days)
        # v0.28.0: what each finding cost. `inputs_ms` the CVE's SSVC inputs, paid by the first
        # finding of the CVE (the others find them computed; an LLM estimate is in it); `decide_ms`
        # the decision on this asset; `llm_ms` and `llm` below, the rationale.
        phase = time.perf_counter()
        for finding in findings:
            record = records.get(finding.cve_id)
            asset = assets.get(finding.asset_ref)
            if asset is None:
                raise ValueError(f"finding {finding.id} refers to an unknown asset {finding.asset_ref!r}")
            if asset_decommissioned(asset, alive_since):
                # Q13 (DAT gap analysis, §3.3/PF-04/PF-05): the asset is decommissioned, so its
                # finding closes automatically instead of staying open forever (it is never rescanned)
                # or being silently dropped. The row is kept (`closed_reason`), not deleted: the audit
                # trail (hash-chained journal, Q16) still has it. Takes priority over Q12's
                # missing-record case: nothing is owed to a CVE on a machine that no longer exists.
                closed_assets += 1
                t0 = time.perf_counter()
                row = self._closed_asset_row(profile, asset, finding)
                row.timing = {"inputs_ms": 0.0, "decide_ms": _ms(time.perf_counter() - t0), "llm_ms": 0.0}
                row.timing["llm"] = "off" if not self.llm else "not asked"
                run.rows.append(row)
                continue
            if record is None:
                # Q12 (DAT gap analysis): a CVE without an intelligence record is not ignored in
                # silence (the former behaviour could hide a real risk). It gets a conservative
                # ATTEND row instead, flagged for review, so it stays visible in every decision list,
                # dashboard and alert; the run is not blocked. `undecided` is kept for traceability
                # (the pgstore safety net that never closes a finding it names) and the next run
                # retries the record normally, no extra state needed.
                missing[finding.cve_id] = missing.get(finding.cve_id, 0) + 1
                run.undecided.append(finding.id)  # v0.28.2: still detected, not to be closed
                if finding.cve_id in rejected:
                    continue  # withdrawn by the CVE program, not a record we failed to read: `run.ignored`
                t0 = time.perf_counter()
                row = self._missing_record_row(profile, asset, finding)
                row.timing = {"inputs_ms": 0.0, "decide_ms": _ms(time.perf_counter() - t0), "llm_ms": 0.0}
                row.timing["llm"] = "off" if not self.llm else "not asked"
                run.rows.append(row)
                continue
            t0 = time.perf_counter()
            inputs = self.cve_inputs(record, scanner_cvss.get(finding.cve_id))
            inputs = self.with_exploit(inputs, exploits.get(finding.cve_id))
            t1 = time.perf_counter()
            row = self._row(profile, inputs, asset, finding)
            row.timing = {"inputs_ms": _ms(t1 - t0), "decide_ms": _ms(time.perf_counter() - t1), "llm_ms": 0.0}
            row.timing["llm"] = "off" if not self.llm else "not asked"
            run.rows.append(row)
        decide_seconds = time.perf_counter() - phase
        run.ignored = [e for e in run.errors if e.get("error") == REJECTED]
        run.errors = [e for e in run.errors if e.get("error") != REJECTED]
        known = {e["cve"] for e in run.errors} | {e["cve"] for e in run.ignored}
        for cve, n in sorted(missing.items()):
            if cve not in known:
                run.errors.append({"cve": cve, "error": f"no vulnerability record for {n} finding(s)"})

        # v0.39.0: the CVEs EPSS raises, kept for the next run; one without a record this time stays as it was
        run.epss_raised = sorted(
            {c for c, r in records.items() if epss_raises(r.epss, self.policy, c in self.epss_held)}
            | (self.epss_held & missing.keys())
        )
        run.assets = [run_asset(a) for a in sorted(assets.values(), key=lambda a: a.id)]
        run.remedies = gather(run.rows, records)  # v0.41.0
        phase = time.perf_counter()
        self._llm_rationales(run.rows)
        rationale_seconds = time.perf_counter() - phase
        order = {"ACT": 0, "ATTEND": 1, "TRACK": 2}
        run.rows.sort(key=lambda r: (order[r.delivery_decision], -(r.epss or 0), r.cve_id, r.asset_id))
        if self.llm and before is not None:
            after = self.llm.usage_summary()
            run.llm_usage = {
                k: (round(after[k] - before[k], 1) if k.endswith("seconds") else after[k] - before[k])
                for k in ("questions", "from_cache", "prompt_tokens", "completion_tokens", "seconds")
                + ("failed", "timeouts", "failed_seconds")
            }
            run.llm_usage.update({k: after[k] for k in ("thinking", "family", "reasoning")})
            if self.llm_stopped:
                run.llm_usage["stopped"] = self.llm_stopped
        run.timing = {
            "started_at": started,
            "ended_at": now(),
            "seconds": round(time.monotonic() - clock, 1),
            "findings": len(findings),
            "decided": len(run.rows),
            "without_record": sum(missing.values()),
            "closed_assets": closed_assets,  # Q13: findings closed because their asset is decommissioned
            "not_affected": len(run.not_affected),
            # v0.28.0: where the time went, and the findings that cost most
            "phases": {"decisions": round(decide_seconds, 1), "rationales": round(rationale_seconds, 1)},
            "llm_timeouts": self.llm_timeouts,
            "slowest": slowest(run.rows),
        }
        return run

    def _row(self, profile: ClientProfile, inputs: CveInputs, asset: Asset, finding: Finding) -> TriageRow:
        record = inputs.record
        exposure = asset.attr("exposure")
        mission = asset.attr("mission_prevalence")
        wellbeing = asset.attr("public_wellbeing_impact")
        owner = asset.attr("owner")
        mwi = ssvc.mission_wellbeing(mission.value, wellbeing.value)
        exposure_ssvc = exposure_value(exposure.value)
        exposed = exposure_ssvc == "open"
        zone = asset.attributes.get("zone")
        decision = ssvc.coordinator_decision(
            inputs.exploitation.value, inputs.automatable.value, inputs.technical_impact.value, mwi
        )
        bod = ssvc.bod_timeline(record.in_kev, exposed, inputs.automatable.value, inputs.technical_impact.value)
        held = record.cve_id in self.epss_held
        delivery, reasons, escalations = escalate(decision, bod, record.epss, self.policy, held)
        origin = {"worst case": "worst case", "client default": "client's default assumption"}
        assumptions = [
            f"{label}: {attr.value} ({origin.get(attr.note, attr.note)})"
            for label, attr in (
                ("assumed exposure", exposure),
                ("assumed mission criticality", mission),
                ("assumed well-being impact", wellbeing),
                ("assumed owner", owner),
            )
            if attr.assumed
        ]
        review = list(inputs.review_reasons) + list(finding.review_reasons) + assumptions[:3]
        if finding.review_reasons or self.policy.review == "all":
            asks = bool(review)
        else:
            asks = bool(review) and self._decisive(inputs, record, exposure, mission, wellbeing, mwi, exposed)
        disagree = scanner_disagreement(finding, delivery)
        if disagree:  # v0.31.0: a scanner's own score far above NGVM's decision is always reviewed
            review.append(disagree)
            asks = True
        on_path = attack_path_reason(asset, inputs.exploitation.value)
        if on_path:  # v0.32.0: an exploitable finding on the way to a critical asset is always reviewed
            review.append(on_path)
            asks = True
        mission_source, mission_note = mission_origin(mission, wellbeing)
        row = TriageRow(
            client_id=profile.id,
            cve_id=record.cve_id,
            asset_id=asset.name,
            asset_description=asset.description,
            owner=owner.value,
            match=finding.match,
            version_status="affected" if finding.status == "affected" else "unknown",
            affected_versions=finding.affected_versions,
            exploitation=inputs.exploitation,
            automatable=inputs.automatable,
            technical_impact=inputs.technical_impact,
            mission_wellbeing=Assessed(mwi, mission_source, mission_note),
            publicly_exposed=exposed,
            in_kev=record.in_kev,
            epss=record.epss,
            epss_percentile=record.epss_percentile,
            cvss=record.best_cvss(),
            cwes=record.cwes,
            ssvc_decision=decision,
            bod_timeline=bod,
            delivery_decision=delivery,
            reasons=reasons,
            escalations=escalations,
            needs_review=asks,
            review_reasons=review,
            description=record.description,
            finding_id=finding.id,
            finding_source=", ".join(finding.sources),
            asset_id_full=asset.id,
            assumptions=assumptions,
            exposure=exposure_ssvc,
            exposure_source=exposure_source(exposure),
            zone=zone.value if zone else "",
            fixes=sorted({f"{o.package} {o.fixed_version}" for o in finding.observations if o.fixed_version}),
            first_seen=min((o.observed_at for o in finding.observations), default=""),
            seen_by=_seen_by(finding),
            product_type=product_type(record, finding.match.vendor, finding.match.product, asset),
            fix_available=fix_available(record, finding),
            cve_published=record.published or "",
            cve_updated=record.updated or "",
            kev_date_added=str((record.kev or record.adp_kev or {}).get("dateAdded") or ""),
            kev_due_date=str((record.kev or {}).get("dueDate") or ""),
            epss_date=record.epss_date or "",
        )
        row.rationale = template_rationale(row)
        return row

    def _missing_record_row(self, profile: ClientProfile, asset: Asset, finding: Finding) -> TriageRow:
        """Q12 (DAT gap analysis, §5.3/§12.6): the row of a finding whose CVE has no intelligence
        record this run (the shared service has nothing yet, or a source was unreachable). The
        worst-case SSVC inputs (no known exploitation, automatable, total impact) and the asset's own
        attributes give a decision that is then forced to ATTEND regardless of what they compute: the
        PO's conservative-by-default choice, so the finding is never silently dropped from every
        decision list, dashboard and alert. `missing_record` marks the row so it stays distinguishable
        from an ordinary decision; the next run with a record replaces it, nothing more to keep."""
        exposure = asset.attr("exposure")
        mission = asset.attr("mission_prevalence")
        wellbeing = asset.attr("public_wellbeing_impact")
        owner = asset.attr("owner")
        mwi = ssvc.mission_wellbeing(mission.value, wellbeing.value)
        exposure_ssvc = exposure_value(exposure.value)
        exposed = exposure_ssvc == "open"
        zone = asset.attributes.get("zone")
        exploitation = Assessed("none", "default")
        automatable = Assessed("yes", "default")
        technical_impact = Assessed("total", "default")
        ssvc_decision = ssvc.coordinator_decision(exploitation.value, automatable.value, technical_impact.value, mwi)
        bod = ssvc.bod_timeline(False, exposed, automatable.value, technical_impact.value)
        origin = {"worst case": "worst case", "client default": "client's default assumption"}
        assumptions = [
            f"{label}: {attr.value} ({origin.get(attr.note, attr.note)})"
            for label, attr in (
                ("assumed exposure", exposure),
                ("assumed mission criticality", mission),
                ("assumed well-being impact", wellbeing),
                ("assumed owner", owner),
            )
            if attr.assumed
        ]
        mission_source, mission_note = mission_origin(mission, wellbeing)
        row = TriageRow(
            client_id=profile.id,
            cve_id=finding.cve_id,
            asset_id=asset.name,
            asset_description=asset.description,
            owner=owner.value,
            match=finding.match,
            version_status="affected" if finding.status == "affected" else "unknown",
            affected_versions=finding.affected_versions,
            exploitation=exploitation,
            automatable=automatable,
            technical_impact=technical_impact,
            mission_wellbeing=Assessed(mwi, mission_source, mission_note),
            publicly_exposed=exposed,
            in_kev=False,
            epss=None,
            epss_percentile=None,
            cvss=None,
            cwes=[],
            ssvc_decision=ssvc_decision,
            bod_timeline=bod,
            delivery_decision="ATTEND",  # Q12, PO decision: conservative default, never dropped
            reasons=[MISSING_RECORD_REASON],
            needs_review=True,
            review_reasons=[MISSING_RECORD_REASON],
            description="",
            finding_id=finding.id,
            finding_source=", ".join(finding.sources),
            asset_id_full=asset.id,
            assumptions=assumptions,
            exposure=exposure_ssvc,
            exposure_source=exposure_source(exposure),
            zone=zone.value if zone else "",
            fixes=sorted({f"{o.package} {o.fixed_version}" for o in finding.observations if o.fixed_version}),
            first_seen=min((o.observed_at for o in finding.observations), default=""),
            seen_by=_seen_by(finding),
            product_type="",
            fix_available=any(o.fixed_version for o in finding.observations),
            missing_record=True,
        )
        if finding.id in self.previous_act:
            # A record we could not read lowers nothing: an ACT of the previous run (a KEV, say) stays one.
            row.delivery_decision = "ACT"
            row.reasons = row.review_reasons = [KEPT_ACT_REASON]
        row.rationale = template_rationale(row)
        return row

    def _closed_asset_row(self, profile: ClientProfile, asset: Asset, finding: Finding) -> TriageRow:
        """Q13 (DAT gap analysis, §3.3/PF-04/PF-05): the row of a finding whose asset is decommissioned
        (its CMDB item is obsolete or in stock, `asset_decommissioned()`). TRACK, the lowest priority:
        there is nothing to act on, the machine is gone. `closed_reason` marks it closed instead of an
        ordinary decision, and the row is kept, never deleted, so the finding stays in the audit trail
        (the hash-chained journal, Q16) even though it is no longer open."""
        mission = asset.attr("mission_prevalence")
        wellbeing = asset.attr("public_wellbeing_impact")
        owner = asset.attr("owner")
        mwi = ssvc.mission_wellbeing(mission.value, wellbeing.value)
        zone = asset.attributes.get("zone")
        exploitation = Assessed("none", "default")
        automatable = Assessed("no", "default")
        technical_impact = Assessed("partial", "default")
        ssvc_decision = ssvc.coordinator_decision(exploitation.value, automatable.value, technical_impact.value, mwi)
        bod = ssvc.bod_timeline(False, False, automatable.value, technical_impact.value)
        mission_source, mission_note = mission_origin(mission, wellbeing)
        row = TriageRow(
            client_id=profile.id,
            cve_id=finding.cve_id,
            asset_id=asset.name,
            asset_description=asset.description,
            owner=owner.value,
            match=finding.match,
            version_status="affected" if finding.status == "affected" else "unknown",
            affected_versions=finding.affected_versions,
            exploitation=exploitation,
            automatable=automatable,
            technical_impact=technical_impact,
            mission_wellbeing=Assessed(mwi, mission_source, mission_note),
            publicly_exposed=False,
            in_kev=False,
            epss=None,
            epss_percentile=None,
            cvss=None,
            cwes=[],
            ssvc_decision=ssvc_decision,
            bod_timeline=bod,
            delivery_decision="TRACK",  # Q13: nothing to act on, the asset is gone
            reasons=[CLOSED_ASSET_REASON],
            needs_review=False,
            review_reasons=[],
            description="",
            finding_id=finding.id,
            finding_source=", ".join(finding.sources),
            asset_id_full=asset.id,
            exposure="",
            exposure_source="",
            zone=zone.value if zone else "",
            fixes=sorted({f"{o.package} {o.fixed_version}" for o in finding.observations if o.fixed_version}),
            first_seen=min((o.observed_at for o in finding.observations), default=""),
            seen_by=_seen_by(finding),
            product_type="",
            fix_available=any(o.fixed_version for o in finding.observations),
            closed_reason="asset_decommissioned",
        )
        row.rationale = template_rationale(row)
        return row

    def _delivery(self, exploitation: str, automatable: str, impact: str, mwi: str, kev: bool, exposed: bool,
                  epss: float | None, held: bool) -> str:  # fmt: skip
        key = (exploitation, automatable, impact, mwi, kev, exposed, epss, held)
        if key not in self._decisions:
            decision = ssvc.coordinator_decision(exploitation, automatable, impact, mwi)
            bod = ssvc.bod_timeline(kev, exposed, automatable, impact)
            self._decisions[key] = delivery_decision(decision, bod, epss, self.policy, held)[0]
        return self._decisions[key]

    def _decisive(self, inputs: CveInputs, record: VulnRecord, exposure, mission, wellbeing, mwi: str,
                  exposed: bool) -> bool:  # fmt: skip
        """True when a value the uncertain inputs could take gives another delivery decision."""
        estimated = ("cvss-heuristic", "llm", "default")
        exploitation = {inputs.exploitation.value}
        if inputs.exploitation.source in ("default", "references"):
            exploitation |= {"none", "poc"}
        if gti_unconfirmed(record.gti):
            exploitation.add("active")
        automatable = {"yes", "no"} if inputs.automatable.source in estimated else {inputs.automatable.value}
        impact = (
            {"partial", "total"} if inputs.technical_impact.source in estimated else {inputs.technical_impact.value}
        )
        exposures = {True, False} if exposure.assumed else {exposed}
        mwis = {"low", "medium", "high"} if (mission.assumed or wellbeing.assumed) else {mwi}
        held = record.cve_id in self.epss_held
        seen = {
            self._delivery(e, a, t, m, record.in_kev, x, record.epss, held)
            for e in exploitation for a in automatable for t in impact for m in mwis for x in exposures
        }  # fmt: skip
        return len(seen) > 1

    # -- LLM rationales: one per CVE and decision, most urgent first, in parallel -------------
    def _llm_rationales(self, rows: list[TriageRow]) -> None:
        if not (self.llm and self.settings.llm.rationale):
            return
        groups: dict[tuple[str, str], list[TriageRow]] = {}
        for r in rows:
            if r.delivery_decision in self.settings.llm.rationale_for:
                groups.setdefault((r.cve_id, r.delivery_decision), []).append(r)
        order = {"ACT": 0, "ATTEND": 1, "TRACK": 2}

        def urgency(item: tuple[tuple[str, str], list[TriageRow]]) -> tuple:
            (cve, decision), rs = item
            return (order[decision], not any(r.publicly_exposed for r in rs), not rs[0].in_kev, -(rs[0].epss or 0), cve)

        pending = sorted(groups.items(), key=urgency)
        width = max(1, self.settings.llm.parallel)
        # v0.28.0: a window rather than batches. A batch waited for its slowest question (a timeout,
        # three minutes) before the next one started; now a free place is given to the next group
        # at once, and each group's own time is kept on its findings.
        running: dict[Future, tuple[tuple[str, str], list[TriageRow]]] = {}
        with ThreadPoolExecutor(max_workers=width) as pool:
            while pending or running:
                while pending and len(running) < width and self._llm_ready():
                    self.llm_calls += 1
                    item = pending.pop(0)
                    running[pool.submit(self._timed_rationale, item)] = item
                if not running:
                    break
                done, _ = wait(running, return_when=FIRST_COMPLETED)
                for future in done:
                    _key, rs = running.pop(future)
                    text, source, seconds, cached = future.result()
                    if source.startswith("template (LLM error"):
                        self._llm_failed(source)
                    else:
                        self._llm_ok()
                    outcome = _outcome(source, cached)
                    for r in rs:
                        r.timing["llm_ms"] = _ms(seconds)
                        r.timing["llm"] = outcome
                        if source.startswith("llm"):
                            r.rationale = text
                            r.rationale_source = source + (f", {len(rs)} assets" if len(rs) > 1 else "")
                        else:
                            r.rationale_source = source
        for _key, rs in pending:  # left over: budget reached or LLM down
            for r in rs:
                r.rationale_source = f"template ({self.llm_stopped})"
                r.timing["llm"] = "budget" if "budget" in (self.llm_stopped or "") else "stopped"

    def _timed_rationale(self, item: tuple[tuple[str, str], list[TriageRow]]) -> tuple[str, str, float, bool]:
        started = time.perf_counter()
        text, source = self._group_rationale(item)
        cached = bool(self.llm) and getattr(self.llm, "last_from_cache", lambda: False)()
        return text, source, time.perf_counter() - started, cached

    def _group_rationale(self, item: tuple[tuple[str, str], list[TriageRow]]) -> tuple[str, str]:
        _key, rs = item
        lead = sorted(rs, key=lambda r: (not r.publicly_exposed, r.asset_id))[0]
        return llm_rationale(self.llm, lead, [r.asset_description for r in rs])

    # -- LLM budget and circuit breaker ------------------------------------------------------
    def _llm_ready(self) -> bool:
        if not self.llm or self.llm_stopped:
            return False
        if self.llm_calls >= self.settings.llm.max_calls:
            self.llm_stopped = f"LLM budget of {self.settings.llm.max_calls} calls reached"
            return False
        return True

    def _llm_ok(self) -> None:
        self.llm_errors_in_row = 0

    def _llm_failed(self, exc: object) -> None:
        self.llm_errors_in_row += 1
        if "timed out" in str(exc):
            self.llm_timeouts += 1
            if self.llm_timeouts >= self.settings.llm.max_timeouts and not self.llm_stopped:
                self.llm_stopped = f"LLM left aside after {self.llm_timeouts} questions not answered in time"
        if self.llm_errors_in_row >= self.settings.llm.max_consecutive_errors and not self.llm_stopped:
            self.llm_stopped = f"LLM down after {self.llm_errors_in_row} errors: {exc}"


def _ms(seconds: float) -> float:
    return round(seconds * 1000, 1)


def _outcome(source: str, cached: bool) -> str:
    """What the rationale of a finding cost (v0.28.0): cache, llm, timeout, rejected, error."""
    if source.startswith("llm"):
        return "cache" if cached else "llm"
    if "timed out" in source:
        return "timeout"
    if "rejected" in source:
        return "rejected"
    return "error"


def slowest(rows: list[TriageRow], count: int = 10) -> list[dict[str, Any]]:
    """The findings that cost most (v0.28.0), all their times added."""

    def total(r: TriageRow) -> float:
        return sum(v for k, v in r.timing.items() if k.endswith("_ms"))

    top = sorted(rows, key=total, reverse=True)[:count]
    return [{"cve": r.cve_id, "asset": r.asset_id, "ms": round(total(r), 1), **r.timing} for r in top]


CPE_PARTS = {"a": "application", "o": "os", "h": "hardware"}


def _norm(text: str) -> str:
    return "".join(ch for ch in (text or "").lower() if ch.isalnum())


def product_type(record: VulnRecord, vendor: str, product: str, asset: Asset) -> str:
    """Kind of the vulnerable product, from the CPE part of the record's entries for that product
    (all entries when none names it); else `os` for the asset's own OS or a product named "… OS",
    `application` for a container image; "" when nothing tells."""
    want = _norm(product)
    entries = [e for e in record.affected if want and _norm(e.product) == want] or record.affected
    parts = [c.split(":")[2] for e in entries for c in e.cpes if c.startswith("cpe:2.3:") and c.count(":") >= 4]
    if parts:
        part = max(sorted(set(parts)), key=parts.count)
        if part in CPE_PARTS:
            return CPE_PARTS[part]
    if want and asset.os and want in _norm(asset.os):
        return "os"
    if "os" in re.split(r"[^a-z0-9]+", (product or "").lower()):  # PAN-OS, SecureGate OS
        return "os"
    if asset.kind == "image":
        return "application"
    return ""


def fix_available(record: VulnRecord, finding: Finding) -> bool:
    """A fix is known: a fixed version reported by a scanner, a fixed version in the CVE record
    (an affected range closed by `lessThan`), or a reference tagged as a patch."""
    if any(o.fixed_version for o in finding.observations):
        return True
    for e in record.affected:
        for v in e.versions:
            if v.get("status", "affected") == "affected" and v.get("lessThan") not in (None, "", "*"):
                return True
    return any("patch" in (r.get("tags") or []) for r in record.references)


def _seen_by(finding) -> dict[str, str]:
    """Latest observation of the finding per source."""
    out: dict[str, str] = {}
    for o in finding.observations:
        if o.observed_at > out.get(o.source, ""):
            out[o.source] = o.observed_at
    return dict(sorted(out.items()))
