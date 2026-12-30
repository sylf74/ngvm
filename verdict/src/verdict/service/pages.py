# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""What the analysts' pages of the tool server are made of (v0.26.3): one look, one shell, no script.

Since v0.35.0 the colours, the typefaces and the bar at the top are those of `ngvm.theme`, shared with
the pages of the watch and dispatch services.

The run page (`supervision.py`, v0.26.2) and the exposure page (`exposure.py`, v0.26.3) are served by
`verdict tools` behind the review page's oauth2-proxy. They are built here so that an analyst moving
from one to the other finds the same page: the same header, the same cards, the same way of writing a
duration, a size or a moment.

Style and text only: no script, no image, no font from outside (the CSP below says so), so nothing a
vendor's advisory or a client's asset name can carry will run in an analyst's browser. Everything a
page prints goes through `esc`, except what this module built itself (`Safe`).
"""

from __future__ import annotations

import html
from typing import Any

from ngvm.theme import BAR, FONTS, Frame, bar, local

CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; img-src 'self'; "
    "font-src 'self'; form-action 'self'"
)
STYLE = """
.sub{background:#fff;border-bottom:1px solid var(--lilac)}
.sub>div{max-width:1360px;margin:0 auto;padding:14px 40px;display:flex;flex-wrap:wrap;gap:4px 24px;justify-content:space-between;align-items:baseline}
.sub b{font:700 18px var(--head);color:var(--night)}.sub span{font-size:13px;color:var(--faint)}
main{max-width:1360px;margin:0 auto;padding:16px 40px 48px}
h2{margin:28px 0 10px;font:700 20px var(--head);color:var(--night)}h3{color:var(--night)}
.chain{display:flex;flex-wrap:wrap;gap:8px;align-items:stretch}
.step{background:#fff;border:1px solid #E4DCEB;border-top:3px solid #9aa5b1;padding:8px 12px;min-width:150px;flex:1}
.step.watch{border-top-color:#3D1F5C}.step.detection{border-top-color:#8a5a0b}
.step.triage{border-top-color:#1d5b2c}.step.dispatch{border-top-color:#5b1d4a}
.step b{display:block;font-size:14px}
.step .num{font-size:13px;color:#555}
.badge{display:inline-block;padding:1px 8px;border-radius:10px;font-size:12px;background:#E4DCEB;margin:3px 0}
.done{background:#e2f5e6;color:#1d5b2c}.reused{background:#eef1f5;color:#3b4654}
.go{display:inline-block;padding:7px 14px;border-radius:8px;border:1px solid var(--mauve);background:#fff;font-weight:600;text-decoration:none}
.running{background:#E9E0F0;color:#3D1F5C}
.partial{background:#fdf3d7;color:#7a5600}.failed{background:#fde2e1;color:#8a1c14}.waiting{color:#666}
.cards{display:flex;flex-wrap:wrap;gap:12px}
.card{background:#fff;border:1px solid #E4DCEB;padding:12px 16px;flex:1 1 260px}
.card h3{margin:0 0 2px;font-size:15px}
.card p.note{margin:0 0 8px}
table.kpi{border-collapse:collapse;width:100%}
.kpi td{border-bottom:1px solid #F1EAF6;padding:3px 0;font-size:14px;vertical-align:top}
.kpi td.v{text-align:right;font-variant-numeric:tabular-nums;font-weight:600;padding-left:8px;overflow-wrap:anywhere}
table.list{border-collapse:collapse;width:100%;background:#fff}
.list th,.list td{border-bottom:1px solid #E4DCEB;padding:6px 8px;text-align:left;font-size:13px}
.list th{background:#F1EAF6}
.note{color:#555;font-size:13px}.warn{color:#8a1c14}
ol.steps{padding-left:22px}ol.steps>li{margin:0 0 14px}ol.steps table.list{margin-top:6px}
code{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12px;background:#F1EAF6;padding:1px 4px}
footer{color:#555;font-size:13px;margin-top:28px;border-top:1px solid #E4DCEB;padding-top:10px}
@media(max-width:700px){main,.sub>div{padding-left:16px;padding-right:16px}}
.path{display:flex;flex-wrap:wrap;align-items:stretch;gap:0}
.hop{background:#fff;border:1px solid #E4DCEB;border-left:3px solid #9aa5b1;padding:8px 12px;min-width:150px}
.hop.internet{border-left-color:#8a1c14}.hop.zone{border-left-color:#8a5a0b}
.hop.service{border-left-color:#3D1F5C}.hop.host{border-left-color:#1d5b2c}
.hop.image{border-left-color:#1d5b2c}.hop.endpoint{border-left-color:#5b1d4a}
.hop b{display:block;font-size:14px;word-break:break-all}
.hop .num{font-size:12px;color:#555}
.link{align-self:center;padding:0 6px;color:#555;font-size:13px;text-align:center;min-width:64px}
.link b{display:block;font-size:12px;color:#1a1a1a;font-weight:600}
.drawing{background:#fff;border:1px solid #E4DCEB;padding:8px 12px;overflow-x:auto}
svg.graph{display:block;min-width:940px}
svg.graph a:hover rect{stroke-width:2}
.open{background:#fde2e1;color:#8a1c14}.controlled{background:#fdf3d7;color:#7a5600}
.small{background:#e2f5e6;color:#1d5b2c}.assumed{background:#E4DCEB;color:#444}
form.card input,form.card select,form.card button{font:inherit;font-size:14px;padding:7px 10px;border:1px solid var(--mauve);border-radius:8px;background:#fff}
form.card label{display:inline-block;margin:4px 10px 4px 0;font-size:14px}
form.card button{background:var(--red);border-color:var(--red);color:#fff;font-weight:700;cursor:pointer}
.step,.card,.drawing{border-radius:12px}
"""  # noqa: E501


class Safe(str):
    """A piece of HTML this module or a page built itself: `esc` leaves it as it is."""


def esc(value: Any) -> str:
    return value if isinstance(value, Safe) else html.escape("" if value is None else str(value))


def warn(value: Any) -> Safe:
    return Safe(f"<span class='warn'>{html.escape(str(value))}</span>")


def badge(text: str, kind: str = "") -> Safe:
    return Safe(f"<span class='badge {html.escape(kind)}'>{html.escape(text)}</span>")


def span(seconds: Any) -> str:
    """A duration in words: 48 s, 3 min 20 s, 1 h 04."""
    try:
        total = int(float(seconds))
    except (TypeError, ValueError):
        return ""
    if total < 60:
        return f"{total} s"
    if total < 3600:
        return f"{total // 60} min {total % 60:02d} s"
    return f"{total // 3600} h {(total % 3600) // 60:02d}"


def size(nbytes: Any) -> str:
    try:
        value = float(nbytes)
    except (TypeError, ValueError):
        return ""
    for unit in ("B", "kB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return ""


def moment(value: Any) -> str:
    """A moment as a page shows it, in the tenant's time zone (v0.39.1): 2026-11-15 06:12 (the header
    says the zone)."""
    return esc(local(value)) or "—"


def day(value: Any) -> str:
    """The day of a moment: 2026-11-15."""
    return esc(value)[:10] or "—"


def kpi(rows: list[tuple[str, Any] | None]) -> str:
    """The numbers of one card; a row with nothing to say (None, empty) is left out."""
    cells = "".join(
        f"<tr><td>{esc(row[0])}</td><td class='v'>{esc(row[1])}</td></tr>"
        for row in rows
        if row and row[1] not in (None, "", [], {})
    )
    return f"<table class='kpi'>{cells}</table>" if cells else "<p class='note'>nothing to show yet</p>"


def card(title: str, note: str, body: str, grow: str = "") -> str:
    style = f" style='flex:{grow}'" if grow else ""
    return (
        f"<div class='card'{style}><h3>{esc(title)}</h3>{f'<p class=note>{esc(note)}</p>' if note else ''}{body}</div>"
    )


def shell(
    title: str, head: str, body: str, footer: str = "", refresh: int = 0, frame: Frame | None = None, style: str = STYLE
) -> str:
    """The page itself: one document, its style inside; only the typefaces are fetched, from this host.
    `head` is the line under the bar: what the page shows and when it was taken."""
    frame = frame or Frame()
    return (
        f'<!doctype html><html lang="{esc(frame.lang)}"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"{f'<meta http-equiv=refresh content={refresh}>' if refresh else ''}"
        f"<title>{esc(title)}</title><style>{FONTS}{BAR}{style}</style></head><body>"
        f"{bar(frame)}{f'<div class=sub><div>{head}</div></div>' if head else ''}<main>{body}"
        f"{f'<footer>{footer}</footer>' if footer else ''}"
        "</main></body></html>"
    )


def message(title: str, head: str, text: str, frame: Frame | None = None) -> str:
    """A page that says why there is nothing to show: a service out of reach, an asset unknown."""
    return shell(title, head, f"<p class='note'>{esc(text)}</p>", frame=frame)


def failure(detail: str, passing: bool, frame: Frame | None = None) -> str:
    """The page of an error nobody foresaw (v0.39.1): `passing`, it comes back by itself; else where to look."""
    text = f"{detail[:1].upper()}{detail[1:]}."
    text += " This page asks again by itself." if passing else " The reason is in the log of the service `tools`."
    return shell("NGVM", "<b>NGVM</b>", f"<p class='note'>{esc(text)}</p>", refresh=5 if passing else 0, frame=frame)
