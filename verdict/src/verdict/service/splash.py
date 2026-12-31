# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""The first page of a visit (v0.41.0): NGVM's logo drawn for a second, then "Today".

Shown once per browser session, when the visit starts on Today; an address of another page (the link
of a mail, a bookmark) opens that page at once. Style only, as every page: no script. The page asks for
Today after a second, and the browser keeps the logo on the screen while Today is being gathered.
"""

from __future__ import annotations

from urllib.parse import urlencode

from ngvm.theme import FONTS

from .pages import esc

COOKIE = "__Host-ngvm_visit"  # no lifetime: gone with the browser's session; it holds nothing
SET_COOKIE = f"{COOKIE}=1; Path=/; Secure; HttpOnly; SameSite=Lax"
SECONDS = 1

STYLE = """
html,body{height:100%;margin:0}
body{display:flex;align-items:center;justify-content:center;background:radial-gradient(circle at 50% 42%,#55307A 0%,#3D1F5C 42%,#2A1240 100%) no-repeat}
main{display:flex;flex-direction:column;align-items:center;gap:6px;text-decoration:none}
svg{display:block;width:min(46vw,260px);height:auto;overflow:visible}
b{font:700 clamp(34px,7vw,56px) 'Space Grotesk',Inter,system-ui,sans-serif;letter-spacing:2px;color:#fff;animation:in .4s ease-out both}
polyline{fill:none;stroke-width:3;stroke-linecap:round;stroke-linejoin:round}
.under{stroke:#fff}
.over{stroke:#EF7D00;stroke-dasharray:1 2;stroke-dashoffset:1.01;animation:draw .65s .1s cubic-bezier(.45,.05,.35,1) forwards}
circle{fill:#CF022B;transform-box:fill-box;transform-origin:center;transform:scale(0);animation:dot .22s .72s cubic-bezier(.3,1.6,.6,1) forwards}
@keyframes draw{to{stroke-dashoffset:0}}
@keyframes dot{to{transform:scale(1)}}
@keyframes in{from{opacity:0}}
@media(prefers-reduced-motion:reduce){b,.over,circle{animation:none}.over{stroke-dashoffset:0}circle{transform:none}}
"""  # noqa: E501


def seen(cookies: str) -> bool:
    """Whether this browser session has already opened a page."""
    return any(c.strip().split("=", 1)[0] == COOKIE for c in cookies.split(";"))


def page(query: dict[str, str]) -> str:
    """The logo, then Today with what the address asked (its language)."""
    today = "/home" + (f"?{urlencode(query)}" if query else "")
    line = "points='4,22 13,8 17,15 21,9 26,22' pathLength='1'"
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f'<meta http-equiv="refresh" content="{SECONDS};url={esc(today)}">'
        f"<title>NGVM</title><style>{FONTS}{STYLE}</style></head><body><main>"
        f"<svg viewBox='2 5 26 20' aria-hidden='true'><polyline class='under' {line}/><polyline class='over' {line}/>"
        "<circle cx='21' cy='9' r='2.6'/></svg><b>NGVM</b></main></body></html>"
    )
