# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""The look the pages of NGVM share (v0.35.0): the colours, the two typefaces and the bar at the top.

The analysts' pages come from three services (the tool server, the watch service, the dispatch
service), each in its own pod; an analyst goes from one to the other without seeing it. Colours and
bar are here so that none of them drifts. Style and text only: no script, nothing fetched from outside.
The typefaces are files the tool server gives at `/fonts/…`, on the host the pages are on; where they
are not served, the browser's own typeface takes their place.
"""

from __future__ import annotations

import html
from dataclasses import dataclass, field

# Red and orange for what calls for a hand, purples for the rest.
RED, RED_DARK, ORANGE, ORANGE_DARK = "#CF022B", "#A3001F", "#EF7D00", "#8F4700"
NIGHT, PLUM, GRAPE, MAUVE, LILAC, MIST = "#2A1240", "#3D1F5C", "#55307A", "#6B4A8C", "#E9E0F0", "#F6F3F8"

INTELLIGENCE = {"en": "Vulnerability intelligence", "fr": "Veille et intelligence des vulnérabilités"}

FONTS = """
@font-face{font-family:'Space Grotesk';src:url(/fonts/space-grotesk.woff2) format('woff2');font-weight:300 700;font-display:swap}
@font-face{font-family:Inter;src:url(/fonts/inter.woff2) format('woff2');font-weight:100 900;font-display:swap}
"""  # noqa: E501
BAR = """
:root{--red:#CF022B;--red-dark:#A3001F;--orange:#EF7D00;--orange-dark:#8F4700;--night:#2A1240;--plum:#3D1F5C;
--grape:#55307A;--mauve:#6B4A8C;--lilac:#E9E0F0;--mist:#F6F3F8;--ink:#1A1D1D;--soft:#4A4552;--faint:#5C5566;
--head:'Space Grotesk',Inter,system-ui,sans-serif;--fire:linear-gradient(120deg,#CF022B 40%,#EF7D00 135%)}
*{box-sizing:border-box}
body{margin:0;background:var(--mist);color:var(--ink);font-family:Inter,system-ui,-apple-system,Segoe UI,Arial,sans-serif}
a{color:var(--plum)}a:hover{color:var(--red)}
:focus-visible{outline:3px solid var(--orange);outline-offset:2px}
.bar{background:var(--night);color:#fff}
.bar::before{content:'';display:block;height:4px;background:linear-gradient(90deg,var(--red),var(--orange))}
.bar .in{max-width:1360px;margin:0 auto;padding:12px 40px;display:flex;flex-wrap:wrap;align-items:center;gap:10px 24px}
.bar .brand{display:flex;align-items:center;gap:10px;color:#fff;text-decoration:none;font:700 22px var(--head);letter-spacing:.5px}
.bar nav{display:flex;flex-wrap:wrap;gap:4px;flex:1 1 400px}
.bar nav a{color:#D9CCE6;text-decoration:none;padding:9px 14px;border-radius:999px;font-size:14px}
.bar nav a:hover{color:#fff;background:rgba(255,255,255,.08)}
.bar nav a.on{color:#fff;background:rgba(255,255,255,.14);font-weight:600}
.bar .who{display:flex;align-items:center;gap:12px;font-size:13px;color:#D9CCE6}
.bar .who a{color:#D9CCE6}.bar .who b{color:#fff}
.bar .me{width:36px;height:36px;border-radius:50%;background:var(--orange);color:var(--night);font-weight:700;display:inline-flex;align-items:center;justify-content:center}
@media(max-width:700px){.bar .in{padding:12px 16px}}
"""  # noqa: E501
LOGO = (
    "<svg width='30' height='30' viewBox='0 0 30 30' aria-hidden='true'><polyline points='4,22 13,8 17,15 21,9 26,22' "
    "fill='none' stroke='#EF7D00' stroke-width='3' stroke-linecap='round' stroke-linejoin='round'/>"
    "<circle cx='21' cy='9' r='2.6' fill='#CF022B'/></svg>"
)
NAV = {
    "en": {"today": "Today", "decisions": "Decisions", "exposure": "Exposure", "paths": "Paths", "run": "The run",
           "reports": "Reports", "chat": "Chat", "applications": "Applications", "actions": "Actions"},
    "fr": {"today": "Aujourd'hui", "decisions": "Décisions", "exposure": "Exposition", "paths": "Chemins",
           "run": "Le run", "reports": "Rapports", "chat": "Chat", "applications": "Applications",
           "actions": "Actions"},
}  # fmt: skip


def initials(user: str) -> str:
    """Two letters for the person signed in: `ada.lovelace@example.org` → AL; "" for nobody."""
    words = [w for w in user.split("@")[0].replace(".", " ").replace("_", " ").replace("-", " ").split() if w]
    return "".join(w[0] for w in (words[:1] + words[-1:] if len(words) > 1 else words[:1])).upper()


@dataclass
class Frame:
    """What the bar of a page says: where the analyst is, where to go, whose tenant, who reads."""

    tenant: str = ""
    current: str = ""  # a key of NAV, or `intelligence`
    user: str = ""
    lang: str = "en"
    pages: bool = True  # the tool server's pages answer on this host
    intelligence_url: str = ""  # the review page of the alerts, "" when the tenant has none
    reports_url: str = ""
    chat_url: str = ""
    switch: list[tuple[str, str]] = field(default_factory=list)  # (language, address) of the same page
    extra: list[tuple[str, str]] = field(default_factory=list)  # (key of NAV, address)

    def links(self) -> list[tuple[str, str, str]]:
        names = NAV.get(self.lang, NAV["en"])
        lang = f"?lang={self.lang}" if self.switch and self.lang != "en" else ""
        out = []
        if self.pages:
            out += [("today", names["today"], "/home" + lang), ("decisions", names["decisions"], "/decision"),
                    ("exposure", names["exposure"], "/exposure"), ("paths", names["paths"], "/paths" + lang),
                    ("run", names["run"], "/run")]  # fmt: skip
        if self.intelligence_url:
            out.append(("intelligence", INTELLIGENCE.get(self.lang, INTELLIGENCE["en"]), self.intelligence_url))
        out += [(key, names.get(key, key), url) for key, url in self.extra]
        out += [(k, names[k], u) for k, u in (("reports", self.reports_url), ("chat", self.chat_url)) if u]
        return out


def bar(frame: Frame) -> str:
    e = html.escape
    links = "".join(
        f"<a href='{e(url)}'{' class=on aria-current=page' if key == frame.current else ''}"
        f"{' rel=noopener' if url.startswith('https://') else ''}>{e(label)}</a>"
        for key, label, url in frame.links()
    )
    switch = " · ".join(
        f"<b>{e(code.upper())}</b>"
        if code == frame.lang
        else f"<a href='{e(url)}' hreflang='{e(code)}'>{e(code.upper())}</a>"
        for code, url in frame.switch
    )
    me = initials(frame.user)
    who = (
        (f"<span>Tenant <b>{e(frame.tenant)}</b></span>" if frame.tenant else "")
        + (f"<span>{switch}</span>" if switch else "")
        + (f"<span class='me' title='{e(frame.user)}'>{e(me)}</span>" if me else "")
    )
    home = "/home" if frame.pages else "/"
    return (
        f"<header class='bar'><div class='in'><a class='brand' href='{home}'>{LOGO}NGVM</a>"
        f"<nav aria-label='Main'>{links}</nav><div class='who'>{who}</div></div></header>"
    )
