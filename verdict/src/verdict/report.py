# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""Write a triage run as JSON (full detail), CSV (one row per CVE x asset) and Markdown, with the labels
of the client's language (`client.language`, v0.17.3)."""

from __future__ import annotations

import csv
import shutil
from collections import Counter
from dataclasses import asdict
from pathlib import Path

from ngvm import __version__
from ngvm.io import TRIAGE, dump_json, write_reporting
from ngvm.models import TriageRow, TriageRun
from ngvm.ssvc import BOD_EN

from . import downgrades, reporting
from .dashboard import render_dashboard
from .i18n import has, lang_of, t
from .policy import SHORT
from .priority import counts

CSV_FIELDS = [
    "decision",
    "cve",
    "asset",
    "owner",
    "exposed",
    "exposure",
    "exposure_source",
    "zone",
    "kev",
    "epss",
    "cvss",
    "ssvc",
    "bod_timeline",
    "exploitation",
    "version_status",
    "affected_versions",
    "needs_review",
    "rationale",
    "priority",  # v0.21.0: the client's SLA (empty without one)
    "sla_due",
    "bod_due",
    "inputs_ms",  # v0.28.0: what the finding cost (TriageRow.timing)
    "decide_ms",
    "llm_ms",
    "llm",
]


def _exposure_cell(r: TriageRow, lang: str = "en") -> str:
    """e.g. "open (internet), assumed"; the zone, when set, in front."""
    if not r.exposure:
        return t(lang, "yes") if r.publicly_exposed else ""
    exp = t(lang, f"exp.{r.exposure}") if _has(f"exp.{r.exposure}") else r.exposure
    src = t(lang, f"exps.{r.exposure_source}") if _has(f"exps.{r.exposure_source}") else r.exposure_source
    text = f"{exp}, {src}"
    return f"{r.zone} · {text}" if r.zone else text


def _has(key: str) -> bool:
    return has(key)


def _md_escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def write_json(run: TriageRun, path: Path) -> None:
    data = {
        "schema": TRIAGE,
        "client": {
            "id": run.client.id,
            "name": run.client.name,
            "profile_updated": run.client.updated,
            "language": lang_of(getattr(run.client, "language", "en")),
        },
        "generated_at": run.generated_at,
        "cve_count": run.cve_count,
        "llm_model": run.llm_model,
        "ngvm_version": __version__,  # the version that made the run (v0.23.9)
        **({"llm_usage": run.llm_usage} if run.llm_usage else {}),
        **({"timing": run.timing} if run.timing else {}),
        "rows": (r.to_dict() for r in run.rows),  # one at a time (v0.39.1)
        "not_affected": [asdict(n) for n in run.not_affected],
        "errors": run.errors,
        "ignored": run.ignored,
        "exposure_gaps": run.exposure_gaps,
        "assets": run.assets,
        "network": run.network,
        "coverage": run.coverage,
    }
    if run.sla:
        data["sla"] = run.sla
    if run.undecided:
        data["undecided"] = sorted(run.undecided)
    if run.exceptions:
        data["exceptions"] = run.exceptions  # v0.33.0
    if run.downgrades:
        data["downgrades"] = run.downgrades
    data["epss_raised"] = run.epss_raised  # v0.39.0: the state of the EPSS range, read by the next run
    if run.remedies:
        data["remedies"] = run.remedies
    if run.policy:
        data["policy"] = run.policy  # v0.38.0: the rules the decisions went through
    dump_json(path, data, indent=2)


def write_csv(run: TriageRun, path: Path) -> None:
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=CSV_FIELDS, delimiter=";")
        w.writeheader()
        for r in run.rows:
            w.writerow(
                {
                    "decision": r.delivery_decision,
                    "cve": r.cve_id,
                    "asset": r.asset_id,
                    "owner": r.owner,
                    "exposed": "yes" if r.publicly_exposed else "no",
                    "exposure": r.exposure,
                    "exposure_source": r.exposure_source,
                    "zone": r.zone,
                    "kev": "yes" if r.in_kev else "no",
                    "epss": "" if r.epss is None else f"{r.epss:.3f}",
                    "cvss": "" if not r.cvss else r.cvss.score,
                    "ssvc": r.ssvc_decision,
                    "bod_timeline": r.bod_timeline,
                    "exploitation": r.exploitation.value,
                    "version_status": r.version_status,
                    "affected_versions": ",".join(r.affected_versions),
                    "needs_review": "yes" if r.needs_review else "no",
                    "rationale": r.rationale,
                    "priority": (r.sla or {}).get("priority", ""),
                    "sla_due": (r.sla or {}).get("due", "") if (r.sla or {}).get("priority") else "",
                    "bod_due": reporting.due_date(r) or "",
                    **{k: r.timing.get(k, "") for k in ("inputs_ms", "decide_ms", "llm_ms", "llm")},
                }
            )


ATTEND_TABLE_LIMIT = 200  # CVEs listed in the ATTEND table; the rest is in triage.csv
LIST_LIMIT = 50
ATTEND_DETAIL_LIMIT = 30  # below this many CVEs, ATTEND rationales are in the report too


def _by_cve(rows: list[TriageRow]) -> list[tuple[str, list[TriageRow]]]:
    """Rows grouped by CVE, in the order of their first row (the run is already sorted by urgency)."""
    groups: dict[str, list[TriageRow]] = {}
    for r in rows:
        groups.setdefault(r.cve_id, []).append(r)
    return list(groups.items())


def _assets_cell(rows: list[TriageRow], lang: str = "en", limit: int = 6) -> str:
    internet = t(lang, "internet")
    names = sorted({r.asset_id + (f" ({internet})" if r.publicly_exposed else "") for r in rows})
    more = f" +{len(names) - limit}" if len(names) > limit else ""
    return _md_escape(", ".join(names[:limit]) + more)


def bod_label(lang: str, code: str, short: bool = False) -> str:
    """The BOD 26-04 delay in `lang`; the code itself when unknown."""
    if short and _has(f"bod.short.{code}"):
        return t(lang, f"bod.short.{code}")
    return t(lang, f"bod.{code}") if _has(f"bod.{code}") else code


def _raised_cell(rs: list[TriageRow]) -> str:
    """v0.34.1: the rules that raised these decisions (` ↑ EPSS`), "" when none."""
    rules = sorted({e.get("rule") for r in rs for e in r.escalations if e.get("rule")})
    return (" " + " ".join(SHORT.get(k, k) for k in rules)) if rules else ""


def _worst_bod(rows: list[TriageRow], lang: str = "en") -> str:
    rank = list(BOD_EN)
    return bod_label(lang, max((r.bod_timeline for r in rows), key=rank.index))


def _exploitation_cell(r: TriageRow, lang: str = "en") -> str:
    return t(lang, f"expl.{r.exploitation.value}") + (" (KEV)" if r.in_kev else "")


def _priority_cell(rows: list[TriageRow], lang: str = "en") -> str:
    """The most urgent priority of a CVE's findings and their earliest SLA due date; — without."""
    ranked = [r.sla for r in rows if (r.sla or {}).get("priority")]
    if not ranked:
        return "—"
    top = min(ranked, key=lambda s: (s.get("rank", 0), s["due"]))
    due = min(s["due"] for s in ranked)
    return t(lang, "report.priority.cell", priority=top["priority"], due=due)


def _sla_section(run: TriageRun, lang: str = "en") -> list[str]:
    """Open decisions per priority of the client's SLA, the overdue and those due within 7 days."""
    s = run.sla
    if s.get("calendar") == "business" and s.get("holidays"):
        calendar = t(lang, "report.sla.holidays", codes=", ".join(s["holidays"]))
    else:
        calendar = t(lang, f"report.sla.{s.get('calendar', 'calendar')}")
    lines = ["## " + t(lang, "report.sla"), "", t(lang, "report.sla.text", calendar=calendar,
             tz=s.get("timezone", "UTC"), today=s.get("today", "")), ""]  # fmt: skip
    by = counts(run.rows, s["today"])
    days: dict[str, list[int]] = {}
    for rule in s.get("rules") or []:
        days.setdefault(rule["priority"], [])
        if rule["days"] not in days[rule["priority"]]:
            days[rule["priority"]].append(rule["days"])
    if by:
        lines += [t(lang, "report.sla.head"), "|---|---|---|---|---|"]
        for p, c in by.items():
            delay = " / ".join(t(lang, "report.sla.days", n=n) for n in days.get(p, []))
            lines.append(f"| {_md_escape(p)} | {delay} | {c['open']} | {c['overdue']} | {c['due_soon']} |")
    else:
        lines.append(t(lang, "report.sla.none"))
    lines.append("")
    unclassified = sum(1 for r in run.rows if not (r.sla or {}).get("priority"))
    if unclassified:
        lines += [t(lang, "report.sla.unclassified", n=unclassified), ""]
    if not s.get("history"):
        lines += [t(lang, "report.sla.no_history"), ""]
    return lines


def _details(groups: list[tuple[str, list[TriageRow]]], lang: str = "en") -> list[str]:
    """One section per CVE: the rationale of its most exposed asset, the assets, what to review."""
    lines: list[str] = []
    for cve, rs in groups:
        lead = sorted(rs, key=lambda r: (not r.publicly_exposed, r.asset_id))[0]
        title = f"{cve} — {lead.asset_id}" if len(rs) == 1 else f"{cve} — {t(lang, 'detail.assets_n', n=len(rs))}"
        lines += [f"### {title}", "", lead.rationale, ""]
        if len(rs) > 1:
            lines += [t(lang, "detail.assets", names=", ".join(sorted(r.asset_description for r in rs))), ""]
        reasons = sorted({reason for r in rs for reason in r.review_reasons})
        if reasons:
            lines += [t(lang, "detail.review", reasons="; ".join(reasons)), ""]
    return lines


def render_markdown(run: TriageRun, language: str | None = None) -> str:
    """The daily report; labels in `language`, else the client's (rationales stay in English)."""
    lang = lang_of(language or getattr(run.client, "language", "en"))
    decisions = ("ACT", "ATTEND", "TRACK")
    # v0.33.0: an accepted risk leaves the lists to handle; it is counted apart
    rows_by = {d: [r for r in run.rows if r.delivery_decision == d and not r.risk_accepted] for d in decisions}
    cves_by = {d: _by_cve(rows_by[d]) for d in decisions}
    accepted = sum(1 for r in run.rows if r.risk_accepted)
    review = [r for r in run.rows if r.needs_review]

    def count(d: str) -> str:
        text = t(lang, "report.count", level=d, cves=len(cves_by[d]), findings=len(rows_by[d]))
        if d == "TRACK":
            return text
        level, rest = text.split(" (", 1)
        return f"**{level}** ({rest}"

    lines = [
        "# " + t(lang, "report.title", client=run.client.name),
        "",
        t(lang, "report.generated", at=run.generated_at, cves=run.cve_count, updated=run.client.updated)
        + (t(lang, "report.by_llm", model=run.llm_model) if run.llm_model else ""),
        "",
        " · ".join(count(d) for d in decisions)
        + f" · {t(lang, 'report.review', n=len(review))} · {t(lang, 'report.not_affected', n=len(run.not_affected))}"
        + (f" · {t(lang, 'report.accepted', n=accepted)}" if accepted else ""),
        "",
        t(lang, "report.finding"),
        "",
    ]
    sla = bool(run.sla)
    if sla:
        lines += _sla_section(run, lang)
    if run.exposure_gaps:
        lines += [
            "## " + t(lang, "report.gaps"),
            "",
            t(lang, "report.gaps.text"),
            "",
            t(lang, "report.gaps.head"),
            "|---|---|---|",
        ]
        for g in run.exposure_gaps:
            kind = t(lang, f"gap.{g['kind']}") if _has(f"gap.{g['kind']}") else g["kind"]
            lines.append(f"| {_md_escape(g['name'])} | {kind} | {_md_escape(g.get('detail', ''))} |")
        lines.append("")

    if run.downgrades:  # v0.33.0
        lines += ["## " + t(lang, "report.downgrades"), "", t(lang, "report.downgrades.text"), "",
                  t(lang, "report.downgrades.head"), "|---|---|---|---|"]  # fmt: skip
        for d in run.downgrades[:LIST_LIMIT]:
            cves = d.get("cve") or ", ".join(d.get("exploited") or [])
            lines.append(f"| {_md_escape(d['name'])} | {cves} | {d['kind']}: {d['from']} -> {d['to']} "
                         f"| {_md_escape('; '.join(d['why']))} |")  # fmt: skip
        if len(run.downgrades) > LIST_LIMIT:
            lines.append(t(lang, "report.more_json", n=len(run.downgrades) - LIST_LIMIT))
        lines.append("")

    # Per asset: where the work is.
    assets: dict[str, dict[str, object]] = {}
    for r in run.rows:
        a = assets.setdefault(r.asset_id, {"desc": r.asset_description, "exposure": _exposure_cell(r, lang)})
        a[r.delivery_decision] = int(a.get(r.delivery_decision, 0)) + 1
    if assets:
        lines += ["## " + t(lang, "report.by_asset"), "", t(lang, "report.by_asset.head"), "|---|---|---|---|---|"]
        for _name, a in sorted(assets.items(), key=lambda kv: tuple(-int(kv[1].get(d, 0)) for d in decisions)):
            lines.append(
                f"| {_md_escape(str(a['desc']))} | {a['exposure']} | "
                + " | ".join(str(a.get(d, 0)) for d in decisions)
                + " |"
            )
        lines.append("")

    # v0.34.1: how many decisions a rule of the policy raised, and which
    raised = Counter(e.get("rule") for r in run.rows for e in r.escalations)
    if raised:
        by_rule = ", ".join(f"{SHORT.get(k, k)}: {n}" for k, n in sorted(raised.items(), key=lambda kv: -kv[1]))
        n_rows = sum(1 for r in run.rows if r.escalations)
        lines += [t(lang, "report.raised", n=n_rows, rules=by_rule), ""]

    # ACT: every CVE, with its rationale.
    lines += ["## " + t(lang, "report.act"), ""]
    if not cves_by["ACT"]:
        lines += [t(lang, "report.none"), ""]
    else:
        head = "report.act.head.sla" if sla else "report.act.head"
        lines += [t(lang, head), "|---|---|---|---|---|" + ("---|" if sla else "")]
        for cve, rs in cves_by["ACT"]:
            epss = "—" if rs[0].epss is None else f"{rs[0].epss:.3f}"
            lines.append(
                f"| {cve} | {_assets_cell(rs, lang)} | {_exploitation_cell(rs[0], lang)} | {epss} "
                f"| {_worst_bod(rs, lang)}{_raised_cell(rs)} |" + (f" {_priority_cell(rs, lang)} |" if sla else "")
            )
        lines.append("")
        lines += _details(cves_by["ACT"], lang)

    # ATTEND: one line per CVE, most urgent first.
    lines += ["## " + t(lang, "report.attend"), ""]
    if not cves_by["ATTEND"]:
        lines += [t(lang, "report.none"), ""]
    else:
        shown = cves_by["ATTEND"][:ATTEND_TABLE_LIMIT]
        head = "report.attend.head.sla" if sla else "report.attend.head"
        lines += [t(lang, head), "|---|---|---|---|---|---|" + ("---|" if sla else "")]
        for cve, rs in shown:
            epss = "—" if rs[0].epss is None else f"{rs[0].epss:.3f}"
            fix = t(lang, "yes") if any(r.fixes for r in rs) else t(lang, "no")
            lines.append(
                f"| {cve} | {_assets_cell(rs, lang)} | {_exploitation_cell(rs[0], lang)} | {epss} "
                f"| {_worst_bod(rs, lang)}{_raised_cell(rs)} | {fix} |"
                + (f" {_priority_cell(rs, lang)} |" if sla else "")
            )
        lines.append("")
        rest = len(cves_by["ATTEND"]) - len(shown)
        if rest > 0:
            lines += [t(lang, "report.more_attend", n=rest), ""]
        if len(cves_by["ATTEND"]) <= ATTEND_DETAIL_LIMIT:
            lines += _details(cves_by["ATTEND"], lang)

    if run.exceptions:  # v0.33.0
        lines += ["## " + t(lang, "report.exceptions"), "", t(lang, "report.exceptions.text"), "",
                  t(lang, "report.exceptions.head"), "|---|---|---|---|---|---|---|"]  # fmt: skip
        for e in run.exceptions:
            lines.append(
                f"| {_md_escape(e['id'])} | {', '.join(e['cves'])} | {_md_escape(', '.join(e['assets']))} "
                f"| {_md_escape(e['approver'])} | {e['expires']} | {t(lang, 'exc.' + e['state'])} | {e['findings']} |"
            )
        lines.append("")

    lines += [
        "## " + t(lang, "report.track"),
        "",
        t(lang, "report.track.text", cves=len(cves_by["TRACK"]), findings=len(rows_by["TRACK"])),
        "",
    ]
    if run.not_affected:
        lines += ["## " + t(lang, "report.not_affected.title"), ""]
        lines += [
            f"- {n.cve_id} — {n.asset_id} ({', '.join(n.deployed_versions)})" for n in run.not_affected[:LIST_LIMIT]
        ]
        if len(run.not_affected) > LIST_LIMIT:
            lines.append(t(lang, "report.more_json", n=len(run.not_affected) - LIST_LIMIT))
        lines.append("")
    if run.ignored:
        ids = ", ".join(e["cve"] for e in run.ignored[:LIST_LIMIT])
        more = t(lang, "report.more_ignored", n=len(run.ignored) - LIST_LIMIT) if len(run.ignored) > LIST_LIMIT else ""
        lines += ["## " + t(lang, "report.ignored"), "", t(lang, "report.ignored.text", ids=ids, more=more), ""]
    if run.errors:
        lines += ["## " + t(lang, "report.errors"), ""]
        lines += [f"- {e['cve']}: {e['error']}" for e in run.errors[:LIST_LIMIT]]
        if len(run.errors) > LIST_LIMIT:
            lines.append(t(lang, "report.more_json", n=len(run.errors) - LIST_LIMIT))
        lines.append("")
    lines += ["---", t(lang, "report.method")]
    return "\n".join(lines) + "\n"


def write_all(run: TriageRun, out_dir: Path, policy: dict | None = None) -> Path:
    stamp = run.generated_at[:10]
    target = out_dir / run.client.id / stamp
    target.mkdir(parents=True, exist_ok=True)
    write_reporting(target / "reporting.json", reporting.build(run, policy))
    shutil.copyfile(target / "reporting.json", out_dir / run.client.id / "reporting.json")  # the portal's path
    downgrades.write_digest(run, target, lambda: write_json(run, target / "triage.json"))
    write_csv(run, target / "triage.csv")
    (target / "report.md").write_text(render_markdown(run), encoding="utf-8")
    (target / "dashboard.html").write_text(render_dashboard(run), encoding="utf-8")
    return target
