# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
# ruff: noqa: E501 - the words and the drawings read better on one line
"""The Reports page (`/reports`, v0.39.1): how the tenant's findings move, whether the delays hold, what is
scanned, what gets fixed. The figures of this tenant only, from its own services, drawn here. To go further, two
dashboards, each with its own sign-in: METRICS, optional, and the portal's Grafana, which shows every tenant its
readers may see; `reports` of the client's profile turns each on or off.

Drawings without a script, like every page: a point says its figure on hover (`<title>`), and each drawing has
its table under it."""

from __future__ import annotations

import datetime as dt
from math import ceil, floor, log10
from typing import Any
from urllib.parse import quote, urlencode

from .guided import GO, LEVELS, STYLE, clock, esc, history, long_day, number, shell, short_day, word

COLOURS = {"ACT": "#CF022B", "ATTEND": "#EF7D00", "TRACK": "#6B4A8C"}  # one per level, on white
LATE, SOON, LATER = "#CF022B", "#EF7D00", "#B7A6C9"  # a delay's state, always with its word beside it
DARK = (LATE, COLOURS["TRACK"], "#55307A", "#6F6779")  # white ink on these
DASHBOARD = "ngvm-decisions"  # the portal's overview (deploy/charts/ngvm-portal/dashboards)
STATES = (("covered", "#55307A"), ("partial", "#B7A6C9"), ("stale", "#EF7D00"), ("never-scanned", "#CF022B"),
          ("not-scannable", "#6F6779"))  # fmt: skip

WORDS = {
    "en": {
        "title": "Reports", "lead": "How the findings move, whether the delays hold, what is scanned, what gets fixed.",
        "grafana": "Open in Grafana", "metrics": "Open in METRICS", "off": "Not enabled for this client",
        "trend": "Run after run", "trend_note": "Findings: one CVE on one asset. The last "
        "run of each day; each level has its own scale, which "
        "may not start at zero.", "one_run": "One run so far: the line starts with the next.",
        "since": "{d} since {day}", "stable": "stable since {day}", "point": "{day}: {n}", "day": "Day",
        "table": "The figures", "delays": "Delays", "delays_sla": "Open findings, by priority of the client's SLA.",
        "delays_bod": "Open findings with a delay of BOD 26-04 (no SLA of the client is set).",
        "bod": "BOD 26-04", "late": "Overdue", "soon": "Due within 7 days", "later": "Later",
        "no_delay": "No open finding has a due date.", "total": "Total", "priority": "Priority",
        "coverage": "What is scanned", "coverage_note": "Assets expected in a scan, by what the scans of the last {n} days "
        "saw of them.", "no_coverage": "No CMDB says what should be scanned: the share cannot be known.",
        "share": "{n} % covered", "covered": "Covered", "partial": "In part", "stale": "Scan too old",
        "never-scanned": "Never scanned", "not-scannable": "Not scannable", "state": "State", "assets": "Assets",
        "fixed": "Fixed", "fixed_note": "Findings gone since {day}, their asset scanned again.", "level": "Level",
        "fixed_none": "Nothing closed since {day}.", "no_history": "The findings closed are known with the tenant's "
        "database (NGVM_DATABASE).", "tickets": "{n} tickets open, {late} overdue", "no_tickets": "No ticket tool is set.",
        "unknown": "Not known right now: {why}", "n": "Findings",
    },
    "fr": {
        "title": "Rapports", "lead": "Comment évoluent les constats, si les délais sont tenus, ce qui est scanné, ce qui "
        "est corrigé.", "grafana": "Ouvrir dans Grafana", "metrics": "Ouvrir dans METRICS",
        "off": "Non activé pour ce client", "trend": "Run après run", "trend_note": "Constats : une CVE sur "
        "un actif. Le dernier run de chaque jour ; chaque niveau a sa propre échelle, "
        "qui ne part pas toujours de zéro.",
        "one_run": "Un seul run pour l'instant : la courbe commence au prochain.",
        "since": "{d} depuis le {day}", "stable": "stable depuis le {day}", "point": "{day} : {n}", "day": "Jour",
        "table": "Les chiffres", "delays": "Délais", "delays_sla": "Constats ouverts, par priorité du SLA du client.",
        "delays_bod": "Constats ouverts ayant un délai BOD 26-04 (aucun SLA client n'est défini).",
        "bod": "BOD 26-04", "late": "En retard", "soon": "Sous 7 jours", "later": "Plus tard",
        "no_delay": "Aucun constat ouvert n'a d'échéance.", "total": "Total", "priority": "Priorité",
        "coverage": "Ce qui est scanné", "coverage_note": "Actifs attendus dans un scan, selon ce que les scans des {n} "
        "derniers jours en ont vu.", "no_coverage": "Aucune CMDB ne dit ce qui doit être scanné : la part est inconnue.",
        "share": "{n} % couverts", "covered": "Couverts", "partial": "En partie", "stale": "Scan trop ancien",
        "never-scanned": "Jamais scannés", "not-scannable": "Non scannables", "state": "État", "assets": "Actifs",
        "fixed": "Corrigé", "fixed_note": "Constats disparus depuis le {day}, leur actif rescanné.", "level": "Niveau",
        "fixed_none": "Rien de clos depuis le {day}.", "no_history": "Les constats clos sont connus avec la base du "
        "tenant (NGVM_DATABASE).", "tickets": "{n} tickets ouverts, {late} en retard",
        "no_tickets": "Aucun outil de tickets n'est défini.", "unknown": "Inconnu pour l'instant : {why}",
        "n": "Constats",
    },
}  # fmt: skip

MORE = """
.hero>.go-to{flex:0 1 auto;display:flex;flex-wrap:wrap;gap:12px}
.btn.off{background:#ECE8F0;color:#6F6779;border-color:#D8D0E0;cursor:not-allowed}
.three{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:20px;margin-top:18px}
.rep{background:#fff;border-radius:18px;padding:22px 24px;box-shadow:0 6px 18px rgba(42,18,64,.06);min-width:0}
.rep .k{display:flex;align-items:center;gap:8px;font-size:13px;font-weight:700;letter-spacing:1px;color:var(--soft)}
.key{flex:none;width:10px;height:10px;border-radius:3px;display:inline-block}
.rep .v{font:700 36px var(--head);color:var(--night);margin-top:4px}.rep .c{font-size:13px;color:var(--faint)}
.rep.flat{background:none;box-shadow:none;padding:0}
.rep h2{font-size:20px}.rep>p{font-size:14px;color:var(--soft);line-height:1.5;margin-top:6px}
.plot{display:block;width:100%;height:auto;margin-top:12px;font:11px Inter,system-ui,sans-serif}.plot text{fill:#5C5566}
.plot .hit{fill:transparent}.plot g:hover .dot-h{opacity:1}.plot .dot-h{opacity:0}
.bars{display:grid;gap:14px;margin-top:16px}.bars .n{font-size:14px;font-weight:600;color:var(--night);display:flex;justify-content:space-between;gap:12px}
.seg{display:flex;gap:2px;height:28px;margin-top:6px}.seg i{display:flex;align-items:center;min-width:3px;border-radius:4px;font:600 12px Inter,system-ui,sans-serif;overflow:visible;white-space:nowrap}
.seg i span{padding-left:8px}
.legend{display:flex;flex-wrap:wrap;gap:6px 18px;margin-top:14px;font-size:13px;color:var(--soft)}.legend span{display:inline-flex;align-items:center;gap:7px}
.rep details{margin-top:14px;font-size:13px}.rep summary{cursor:pointer;color:var(--plum);font-weight:600;text-decoration:underline}
.rep table{border-collapse:collapse;margin-top:10px;font-variant-numeric:tabular-nums}.rep td,.rep th{padding:4px 18px 4px 0;text-align:right;font-weight:400}
.rep th{color:var(--faint)}.rep td:first-child,.rep th:first-child{text-align:left}
"""  # noqa: E501


def say(lang: str, key: str, **kw: Any) -> str:
    return WORDS[lang][key].format(**kw)


def grafana(url: str, tenant: str) -> str:
    """The portal's overview, on this tenant."""
    return f"{url.rstrip('/')}/d/{quote(DASHBOARD)}?{urlencode({'var-tenant': tenant})}" if url else ""


def table(lang: str, head: list[str], rows: list[list[str]]) -> str:
    cells = "".join(f"<tr>{''.join(f'<td>{esc(c)}</td>' for c in row)}</tr>" for row in rows)
    return (f"<details><summary>{esc(say(lang, 'table'))}</summary><table><tr>"
            f"{''.join(f'<th>{esc(h)}</th>' for h in head)}</tr>{cells}</table></details>")  # fmt: skip


def scale(low: int, high: int) -> tuple[int, int, int]:
    """(bottom, top, step) of clean ticks that hold `low` and `high`: from 0, unless the values are far from it
    and close to each other, where a line from 0 would be flat."""
    if low > 0 and high - low < high * 0.25:
        span = max(high - low, 1)
    else:
        low, span = 0, max(high, 1)
    raw = span / 3
    size = 10 ** floor(log10(raw)) if raw >= 1 else 1
    step = max(1, int(next(m * size for m in (1, 2, 5, 10) if m * size >= raw)))
    bottom, top = floor(low / step) * step, ceil(high / step) * step
    return bottom, max(top, bottom + step), step


def compact(lang: str, n: int, most: int) -> str:
    if most < 10_000:
        return number(lang, n)
    value = f"{n / 1000:g}"
    return f"{value.replace('.', ',') if lang == 'fr' else value} k"


def line(points: list[tuple[str, int]], colour: str, lang: str, label: str) -> str:
    """The findings of one level over the days: x is the date, not the rank, so that a day without a run shows."""
    width, height, left, right, up, down = 360, 150, 44, 12, 10, 24
    days = [dt.date.fromisoformat(d) for d, _ in points]
    span = max((days[-1] - days[0]).days, 1)
    bottom, top, step = scale(min(v for _, v in points), max(v for _, v in points))
    x = [left + (width - left - right) * (d - days[0]).days / span for d in days]
    y = [up + (height - up - down) * (1 - (v - bottom) / (top - bottom)) for _, v in points]
    out = ""
    for tick in range(bottom, top + 1, step):
        at = up + (height - up - down) * (1 - (tick - bottom) / (top - bottom))
        out += (f"<line x1='{left}' x2='{width - right}' y1='{at:.1f}' y2='{at:.1f}' stroke='#E9E0F0'/>"
                f"<text x='{left - 8}' y='{at + 4:.1f}' text-anchor='end'>{esc(compact(lang, tick, top))}</text>")  # fmt: skip
    first, last = (esc(short_day(points[i][0], lang)) for i in (0, -1))
    out += f"<text x='{left}' y='{height - 6}'>{first}</text>"
    out += f"<text x='{width - right}' y='{height - 6}' text-anchor='end'>{last}</text>"
    path = " ".join(f"{a:.1f},{b:.1f}" for a, b in zip(x, y, strict=True))
    out += (f"<polyline points='{path}' fill='none' stroke='{colour}' stroke-width='2' stroke-linejoin='round' "
            f"stroke-linecap='round'/><circle cx='{x[-1]:.1f}' cy='{y[-1]:.1f}' r='4' fill='{colour}' stroke='#fff' "
            "stroke-width='2'/>")  # fmt: skip
    for i, (day, value) in enumerate(points):
        begin = left if i == 0 else (x[i - 1] + x[i]) / 2
        end = width - right if i == len(points) - 1 else (x[i] + x[i + 1]) / 2
        said = say(lang, "point", day=short_day(day, lang), n=number(lang, value))
        out += (f"<g><title>{esc(said)}</title><rect class='hit' x='{begin:.1f}' y='{up}' width='{end - begin:.1f}' "
                f"height='{height - up - down}'/><circle class='dot-h' cx='{x[i]:.1f}' cy='{y[i]:.1f}' r='5' "
                f"fill='{colour}' stroke='#fff' stroke-width='2'/></g>")  # fmt: skip
    return f"<svg class='plot' viewBox='0 0 {width} {height}' role='img' aria-label='{esc(label)}'>{out}</svg>"


def _trend(d: dict[str, Any]) -> str:
    lang, past = d["lang"], history(d["runs"], d["tz"])
    if not past:
        return ""
    cards = ""
    for level in LEVELS:
        points = [(day, int(c.get(level, 0))) for day, c in past]
        now, first = points[-1][1], points[0]
        if len(points) == 1:
            caption, drawn = say(lang, "one_run"), ""
        else:
            delta, day = now - first[1], short_day(first[0], lang)
            sign = f"{'+' if delta > 0 else '−'}{number(lang, abs(delta))}"
            caption = say(lang, "since", d=sign, day=day) if delta else say(lang, "stable", day=day)
            drawn = line(points, COLOURS[level], lang, f"{level}: {number(lang, first[1])} → {number(lang, now)}")
        cards += (
            f"<div class='rep'><div class='k'><i class='key' style='background:{COLOURS[level]}'></i>{level}</div>"
            f"<div class='v'>{esc(number(lang, now))}</div><div class='c'>{esc(caption)}</div>{drawn}</div>"
        )
    rows = [[short_day(day, lang), *(number(lang, int(c.get(lv, 0))) for lv in LEVELS)] for day, c in reversed(past)]
    figures = f"<div class='rep flat'>{table(lang, [say(lang, 'day'), *LEVELS], rows)}</div>"
    return (f"<section><div class='row'><h2>{esc(say(lang, 'trend'))}</h2><span>{esc(say(lang, 'trend_note'))}</span></div>"
            f"<div class='three'>{cards}</div>{figures if len(past) > 1 else ''}</section>")  # fmt: skip


def segments(parts: list[tuple[str, int, str]], lang: str) -> str:
    """One whole cut in blocks; a block too narrow for its figure leaves it to the table."""
    total = sum(n for _, n, _ in parts) or 1
    out = ""
    for name, n, colour in parts:
        if not n:
            continue
        ink = "#fff" if colour in DARK else "#2A1240"
        text = number(lang, n)
        shown = f"<span>{esc(text)}</span>" if n / total * 380 > 16 + 8 * len(text) else ""
        out += (f"<i style='flex:{n} 1 0;background:{colour};color:{ink}' title='{esc(name)}: {esc(text)} "
                f"({n / total * 100:.0f} %)'>{shown}</i>")  # fmt: skip
    label = ", ".join(f"{name}: {number(lang, n)}" for name, n, _ in parts)
    return f"<div class='seg' role='img' aria-label='{esc(label)}'>{out}</div>"


def legend(parts: list[tuple[str, str]]) -> str:
    return "<div class='legend'>" + "".join(
        f"<span><i class='key' style='background:{colour}'></i>{esc(name)}</span>" for name, colour in parts
    ) + "</div>"  # fmt: skip


def _card(title: str, note: str, body: str) -> str:
    return f"<div class='rep'><h2>{esc(title)}</h2><p>{esc(note)}</p>{body}</div>"


def _delays(d: dict[str, Any]) -> str:
    lang, title = d["lang"], say(d["lang"], "delays")
    if d["problem"]:
        return _card(title, say(lang, "unknown", why=d["problem"]), "")
    sla = d["summary"].get("sla")
    if sla:
        by = {p: (c["overdue"], c["due_soon"], c["open"] - c["overdue"] - c["due_soon"])
              for p, c in sla["by_priority"].items()}  # fmt: skip
    else:
        by = {say(lang, "bod"): d["bod"]} if sum(d["bod"]) else {}
    if not by:
        return _card(title, say(lang, "no_delay"), "")
    names = [say(lang, k) for k in ("late", "soon", "later")]
    bars = "".join(
        f"<div><div class='n'><span>{esc(p)}</span><span>{esc(number(lang, sum(c)))}</span></div>"
        f"{segments(list(zip(names, c, (LATE, SOON, LATER), strict=True)), lang)}</div>"
        for p, c in by.items()
    )
    rows = [[p, *(number(lang, n) for n in c), number(lang, sum(c))] for p, c in by.items()]
    head = [say(lang, "priority"), *names, say(lang, "total")]
    return _card(title, say(lang, "delays_sla" if sla else "delays_bod"), f"<div class='bars'>{bars}</div>"
                 f"{legend(list(zip(names, (LATE, SOON, LATER), strict=True)))}{table(lang, head, rows)}")  # fmt: skip


def _coverage(d: dict[str, Any]) -> str:
    lang, title, c = d["lang"], say(d["lang"], "coverage"), d["summary"].get("coverage") or {}
    if d["problem"]:
        return _card(title, say(lang, "unknown", why=d["problem"]), "")
    counts, share = c.get("counts") or {}, c.get("covered_share")
    if share is None or not c.get("cmdb"):
        return _card(title, say(lang, "no_coverage"), "")
    parts = [(say(lang, state), int(counts.get(state, 0)), colour) for state, colour in STATES]
    rows = [[name, number(lang, n)] for name, n, _ in parts]
    return _card(title, say(lang, "coverage_note", n=c.get("stale_days", 7)), (
        f"<div class='v'>{esc(say(lang, 'share', n=f'{share * 100:.0f}'))}</div>{segments(parts, lang)}"
        f"{legend([(name, colour) for name, n, colour in parts if n])}"
        f"{table(lang, [say(lang, 'state'), say(lang, 'assets')], rows)}"))  # fmt: skip


def _fixed(d: dict[str, Any]) -> str:
    lang, title, closed = d["lang"], say(d["lang"], "fixed"), d["closed"]
    if closed is None:
        body, note = "", say(lang, "no_history")
    elif closed.get("state"):
        body, note = "", say(lang, "unknown", why=closed["state"])
    else:
        day, total = short_day(closed["since"], lang), int(closed.get("total") or 0)
        note = say(lang, "fixed_note" if total else "fixed_none", day=day)
        by = (closed.get("counts") or {}).get("by_level") or {}
        parts = [(level, int(by.get(level, 0)), COLOURS[level]) for level in LEVELS]
        rows = [[level, number(lang, n)] for level, n, _ in parts]
        body = f"<div class='v'>{esc(number(lang, total))}</div>"
        if sum(n for _, n, _ in parts):
            body += (f"{segments(parts, lang)}{legend([(level, colour) for level, _, colour in parts])}"
                     f"{table(lang, [say(lang, 'level'), say(lang, 'n')], rows)}")  # fmt: skip
    tickets = d["tickets"]
    if tickets is None:
        told = say(lang, "no_tickets")
    elif tickets.get("state"):
        told = say(lang, "unknown", why=tickets["state"])
    else:
        items, today = tickets.get("items") or [], d["day"].isoformat()
        late = sum(1 for t in items if str(t.get("due") or "9999")[:10] < today)
        told = say(lang, "tickets", n=number(lang, int(tickets.get("total") or len(items))), late=number(lang, late))
    return _card(title, note, f"{body}<p class='said'>{esc(told)}</p>")


def _dashboards(d: dict[str, Any]) -> str:
    """The two dashboards to go further with, always at the same place: the way in, or greyed when the client's
    profile leaves it off (`reports`) or its address is not known."""
    lang, out = d["lang"], ""
    for key, url in (("metrics", d["metrics"]), ("grafana", d["grafana"])):
        name = esc(say(lang, key))
        if url:
            out += f"<a class='btn line' rel=noopener href='{esc(url)}'>{name} {GO}</a>"
        else:
            out += f"<span class='btn off' aria-disabled=true title='{esc(say(lang, 'off'))}'>{name}</span>"
    return f"<div class='go-to'>{out}</div>"


def page(d: dict[str, Any]) -> str:
    lang = d["lang"]
    made = clock((d["summary"].get("run") or {}).get("generated_at"), d["tz"], d["day"], lang)
    eyebrow = f"{long_day(d['day'], lang)} · {word(lang, 'run_of', when=made) if made else word(lang, 'no_run')}"
    more = _dashboards(d)
    body = (
        f"<section class='hero'><div><p class='eyebrow'>{esc(eyebrow)}</p><h1>{esc(say(lang, 'title'))}</h1>"
        f"<p class='lead'>{esc(say(lang, 'lead'))}</p></div>{more}</section>{_trend(d)}"
        f"<section class='three' style='margin-top:0;align-items:start'>{_delays(d)}{_coverage(d)}{_fixed(d)}</section>"
    )
    return shell(f"NGVM — {d['tenant']}", "", body, esc(word(lang, "footer", tz=d["timezone"])), frame=d["frame"],
                 style=STYLE + MORE)  # fmt: skip
