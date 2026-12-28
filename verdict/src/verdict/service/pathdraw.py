# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""Paths drawn (v0.37.0): an exposure path, an attack path, and the map of a client's paths, as SVG.

Written here, on the server, as text: no script, no image, nothing fetched — the pages keep their
Content-Security-Policy as it is, and the same SVG is the file an analyst downloads for a report. Two
shapes:

- `chain`: one path, left to right, a box per step and an arrow per crossing (what was crossed above
  the arrow, who saw it and when below); long paths go on to a second row.
- `layered`: several paths at once (those to one target, a client's map): the way in on the left, the
  targets on the right, a node per column by its distance from the way in, the order inside a column
  chosen so that the links cross as little as they can (barycentres, a few sweeps).

A step that holds a decision carries its CVE in a pill under its box, red for ACT, orange for ATTEND; a
chokepoint is ringed in orange and says how many paths it cuts. Colours are attributes, not a
stylesheet: a file opened on its own looks the same as in the page.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable
from dataclasses import dataclass

from ngvm.theme import MAUVE, MIST, NIGHT, ORANGE, ORANGE_DARK, PLUM, RED, RED_DARK

from .pages import esc

FONT = "Inter, system-ui, -apple-system, Segoe UI, Arial, sans-serif"
INK, SOFT, FAINT, LINE = "#1A1D1D", "#4A4552", "#6E6678", "#A89DB5"
BOX_W, BOX_H = 188, 60
GAP_X, GAP_Y = 112, 50  # between boxes of a chain (the arrow's room), between rows of a layered drawing
PILL_H = 22
PER_ROW = 5
PER_COLUMN = 10
TOP = 30  # room above a box for a chokepoint's word
# fill, stroke, small word above the title — by kind of step
STYLE: dict[str, tuple[str, str]] = {
    "internet": ("#FCE4E8", RED_DARK),
    "zone": ("#F1EAF7", MAUVE),
    "service": ("#EEF0FA", "#3F3D8F"),
    "endpoint": ("#EEF0FA", "#3F3D8F"),
    "declared": ("#EEF0FA", "#3F3D8F"),
    "process": ("#EEF0FA", "#3F3D8F"),
    "component": ("#EEF0FA", "#3F3D8F"),
    "host": ("#FFFFFF", PLUM),
    "image": ("#FFFFFF", PLUM),
    "asset": ("#FFFFFF", PLUM),
    "unseen": (MIST, LINE),
    "target": ("#FFF4E5", ORANGE_DARK),
}
PILL = {"ACT": (RED, "#FFFFFF"), "ATTEND": (ORANGE, NIGHT)}


@dataclass
class Step:
    """A box: what it is (`kind`), its title, a word above it, a line under it; optionally the CVE that
    speaks for it, a chokepoint's word, a link, and whether it is the one the page is about."""

    id: str
    title: str
    kind: str = "asset"
    eyebrow: str = ""
    line: str = ""
    level: str = ""  # ACT | ATTEND: the pill under the box
    pill: str = ""  # its text, e.g. "ACT · CVE-2026-0001"
    cut: str = ""  # a chokepoint: the word above the box
    href: str = ""
    here: bool = False
    tip: str = ""  # the tooltip: everything known, in full


@dataclass
class Link:
    source: str
    target: str
    above: str = ""  # what was crossed
    below: str = ""  # who saw it, when
    weight: float = 1.0
    tip: str = ""


@dataclass
class Drawing:
    svg: str
    width: int
    height: int
    steps: int = 0
    hidden: int = 0  # steps left out (a column too full)
    title: str = ""


def _short(text: str, keep: int) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= keep else text[: keep - 1] + "…"


def _uid(seed: str) -> str:
    return "p" + hashlib.sha1(seed.encode(), usedforsecurity=False).hexdigest()[:8]


def _box(s: Step, x: float, y: float) -> str:
    fill, stroke = STYLE.get(s.kind, STYLE["asset"])
    dash = " stroke-dasharray='5 4'" if s.kind == "unseen" else ""
    width = 3 if s.here else 1.5
    parts = [f"<title>{esc(s.tip or s.title)}</title>"]
    if s.cut:
        parts.append(
            f"<rect x='{x - 6:.0f}' y='{y - 6:.0f}' width='{BOX_W + 12}' height='{BOX_H + 12}' rx='16' fill='none' "
            f"stroke='{ORANGE}' stroke-width='2.5' stroke-dasharray='7 5'/>"
            f"<text x='{x:.0f}' y='{y - 12:.0f}' font-size='12' font-weight='700' fill='{ORANGE_DARK}'>"
            f"✂ {esc(_short(s.cut, 30))}</text>"
        )
    parts.append(
        f"<rect x='{x:.0f}' y='{y:.0f}' width='{BOX_W}' height='{BOX_H}' rx='12' fill='{fill}' stroke='{stroke}' "
        f"stroke-width='{width}'{dash}/>"
    )
    if s.here:
        parts.append(f"<rect x='{x:.0f}' y='{y:.0f}' width='6' height='{BOX_H}' rx='3' fill='{RED}'/>")
    top = y + (19 if s.eyebrow else 26)
    if s.eyebrow:
        parts.append(
            f"<text x='{x + 14:.0f}' y='{top:.0f}' font-size='10.5' font-weight='700' letter-spacing='.6' "
            f"fill='{stroke}'>{esc(_short(s.eyebrow.upper(), 26))}</text>"
        )
        top += 17
    style = " font-style='italic'" if s.kind == "unseen" else ""
    parts.append(
        f"<text x='{x + 14:.0f}' y='{top:.0f}' font-size='14' font-weight='700' fill='{INK}'{style}>"
        f"{esc(_short(s.title, 22))}</text>"
    )
    if s.line:
        parts.append(
            f"<text x='{x + 14:.0f}' y='{top + 16:.0f}' font-size='11.5' fill='{SOFT}'>{esc(_short(s.line, 28))}</text>"
        )
    if s.level in PILL and s.pill:
        back, ink = PILL[s.level]
        w = min(BOX_W, 18 + 7.2 * len(s.pill))
        parts.append(
            f"<rect x='{x:.0f}' y='{y + BOX_H + 6:.0f}' width='{w:.0f}' height='{PILL_H}' rx='11' fill='{back}'/>"
            f"<text x='{x + 10:.0f}' y='{y + BOX_H + 21:.0f}' font-size='12' font-weight='700' fill='{ink}'>"
            f"{esc(_short(s.pill, 26))}</text>"
        )
    group = f"<g>{''.join(parts)}</g>"
    if s.href and not s.here:
        group = f"<a href='{esc(s.href)}'>{group}</a>"
    return group


def _frame(uid: str, width: int, height: int, title: str, body: str) -> str:
    marker = (
        f"<defs><marker id='{uid}a' viewBox='0 0 10 10' refX='9' refY='5' markerUnits='userSpaceOnUse' "
        "markerWidth='11' markerHeight='11' "
        f"orient='auto-start-reverse'><path d='M0,0 L10,5 L0,10 z' fill='{LINE}'/></marker></defs>"
    )
    return (
        f"<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 {width} {height}' width='{width}' height='{height}' "
        f"style='max-width:100%;height:auto' role='img' aria-label='{esc(title)}' font-family='{FONT}'>"
        f"<title>{esc(title)}</title>{marker}{body}</svg>"
    )


def _lines(text: str, room: int) -> list[str]:
    """A label in at most two lines of `room` characters, cut at a space when it can."""
    text = " ".join(str(text).split())
    if len(text) <= room:
        return [text] if text else []
    cut = text.rfind(" ", 0, room + 1)
    cut = cut if cut > room // 3 else room
    return [text[:cut].strip(), _short(text[cut:].strip(), room)]


def _label(x1: float, x2: float, y: float, above: str, below: str) -> str:
    mid, room = (x1 + x2) / 2, max(8, int((x2 - x1) / 6.2))
    out = ""
    for i, line in enumerate(reversed(_lines(above, room))):
        out += (
            f"<text x='{mid:.0f}' y='{y - 8 - 13 * i:.0f}' font-size='11' font-weight='600' fill='{PLUM}' "
            f"text-anchor='middle'>{esc(line)}</text>"
        )
    for i, line in enumerate(_lines(below, room)):
        out += (
            f"<text x='{mid:.0f}' y='{y + 16 + 12 * i:.0f}' font-size='10.5' fill='{FAINT}' text-anchor='middle'>"
            f"{esc(line)}</text>"
        )
    return out


def chain(steps: list[Step], links: list[Link], title: str, per_row: int = PER_ROW) -> Drawing:
    """One path, left to right; `links[i]` leads from `steps[i]` to `steps[i + 1]`. After `per_row` boxes
    the path goes on to the next row, the arrow bending down from the end of a row to the start of the
    next."""
    if not steps:
        return Drawing("", 0, 0)
    uid = _uid(title + "".join(s.id for s in steps))
    pill = any(s.level in PILL and s.pill for s in steps)
    row_h = TOP + BOX_H + (PILL_H + 10 if pill else 0) + GAP_Y
    cols = min(per_row, len(steps))
    width = cols * BOX_W + (cols - 1) * GAP_X + 16
    rows = (len(steps) + per_row - 1) // per_row
    height = rows * row_h - GAP_Y + 16
    at = []
    for i in range(len(steps)):
        r, c = divmod(i, per_row)
        at.append((8 + c * (BOX_W + GAP_X), 8 + TOP + r * row_h))
    body = []
    for i, link in enumerate(links[: len(steps) - 1]):
        (x1, y1), (x2, y2) = at[i], at[i + 1]
        tip = f"<title>{esc(link.tip or ' · '.join(x for x in (link.above, link.below) if x))}</title>"
        if y1 == y2:
            ya = y1 + BOX_H / 2
            body.append(
                f"<g>{tip}<line x1='{x1 + BOX_W:.0f}' y1='{ya:.0f}' x2='{x2 - 4:.0f}' y2='{ya:.0f}' stroke='{LINE}' "
                f"stroke-width='2' marker-end='url(#{uid}a)'/>{_label(x1 + BOX_W, x2, ya, link.above, link.below)}</g>"
            )
        else:  # down to the next row: from the bottom of this box to the top of the first of the next
            down = y1 + BOX_H + (PILL_H + 12 if pill else 8)
            turn = y2 - TOP + 4
            sx, ex = x1 + BOX_W / 2, x2 + BOX_W / 2
            body.append(
                f"<g>{tip}<path d='M{sx:.0f},{down:.0f} V{turn:.0f} H{ex:.0f} V{y2 - 4:.0f}' fill='none' "
                f"stroke='{LINE}' stroke-width='2' marker-end='url(#{uid}a)'/>"
                + _label(min(sx, ex), max(sx, ex), turn - 2, link.above, link.below)
                + "</g>"
            )
    body += [_box(s, x, y) for s, (x, y) in zip(steps, at, strict=False)]
    return Drawing(_frame(uid, width, height, title, "".join(body)), width, height, len(steps), title=title)


def _layers(ids: list[str], edges: list[tuple[str, str]]) -> dict[str, int]:
    """Each node's column: its longest distance from a node nothing leads to. A cycle is cut first, at the
    link that closes it (a depth-first walk in the order given), so the rest still reads left to right."""
    after: dict[str, list[str]] = {i: [] for i in ids}
    for a, b in edges:
        if a in after and b in after and a != b and b not in after[a]:
            after[a].append(b)
    state: dict[str, int] = {}  # 1: on the walk, 2: done
    order: list[str] = []
    for root in ids:
        if root in state:
            continue
        stack = [(root, iter(list(after[root])))]
        state[root] = 1
        while stack:
            node, rest = stack[-1]
            nxt = next(rest, None)
            if nxt is None:
                state[node] = 2
                order.append(node)
                stack.pop()
            elif state.get(nxt) == 1:  # back to a node on the walk: the link that closes a cycle
                after[node].remove(nxt)
                stack[-1] = (node, iter([n for n in after[node] if state.get(n) is None]))
            elif nxt not in state:
                state[nxt] = 1
                stack.append((nxt, iter(list(after[nxt]))))
    layer = dict.fromkeys(ids, 0)
    for node in reversed(order):  # a topological order once the cycles are cut
        for nxt in after[node]:
            layer[nxt] = max(layer[nxt], layer[node] + 1)
    return layer


def _order(columns: list[list[str]], edges: list[tuple[str, str]], sweeps: int = 4) -> list[list[str]]:
    """The order inside each column that makes the links cross least: each node at the mean place of
    its neighbours in the column before (then after), a few times."""
    into: dict[str, list[str]] = {}
    out_of: dict[str, list[str]] = {}
    for a, b in edges:
        into.setdefault(b, []).append(a)
        out_of.setdefault(a, []).append(b)

    def place(col: list[str], other: list[str], links: dict[str, list[str]]) -> list[str]:
        where = {n: i for i, n in enumerate(other)}

        def key(n: str) -> tuple[float, int]:
            near = [where[m] for m in links.get(n, []) if m in where]
            return (sum(near) / len(near) if near else col.index(n), col.index(n))

        return sorted(col, key=key)

    for sweep in range(sweeps):
        if sweep % 2 == 0:
            for i in range(1, len(columns)):
                columns[i] = place(columns[i], columns[i - 1], into)
        else:
            for i in range(len(columns) - 2, -1, -1):
                columns[i] = place(columns[i], columns[i + 1], out_of)
    return columns


def layered(steps: Iterable[Step], links: Iterable[Link], title: str, per_column: int = PER_COLUMN) -> Drawing:
    """Several paths: a column per distance from the way in, links drawn as curves as thick as their
    weight. A column holds `per_column` boxes; the others are counted under it."""
    nodes = {s.id: s for s in steps}
    links = [link for link in links if link.source in nodes and link.target in nodes and link.source != link.target]
    if not nodes:
        return Drawing("", 0, 0)
    ids = list(nodes)
    layer = _layers(ids, [(link.source, link.target) for link in links])
    # a link over several columns goes through a waypoint in each column it crosses: the ordering keeps
    # it clear of the boxes, as for any other link
    route: dict[int, list[str]] = {}
    pairs: list[tuple[str, str]] = []
    for n, link in enumerate(links):
        a, b = layer[link.source], layer[link.target]
        way = [link.source] + [f"~{n}:{c}" for c in range(a + 1, b)] + [link.target] if b > a else []
        for c, w in zip(range(a + 1, b), way[1:-1], strict=False):
            layer[w] = c
        route[n] = way
        pairs += list(zip(way, way[1:], strict=False))
    columns: list[list[str]] = [[] for _ in range(max(layer.values()) + 1)]
    for i in layer:
        columns[layer[i]].append(i)
    columns = _order(columns, pairs)
    hidden = sum(max(0, len([i for i in c if i in nodes]) - per_column) for c in columns)
    kept: list[list[str]] = []
    for c in columns:
        real = [i for i in c if i in nodes][:per_column]
        kept.append([i for i in c if i not in nodes or i in real])
    columns = kept
    pill = any(nodes[i].level in PILL and nodes[i].pill for c in columns for i in c if i in nodes)
    row_h = TOP + BOX_H + (PILL_H + 8 if pill else 0) + 22
    lane = 26  # a waypoint takes less room than a box

    def tall(col: list[str]) -> float:
        return sum(row_h if i in nodes else lane for i in col)

    tallest = max(tall(c) for c in columns)
    height = int(tallest) + 16 + (18 if hidden else 0)
    width = len(columns) * BOX_W + (len(columns) - 1) * (GAP_X + 30) + 16
    at: dict[str, tuple[float, float]] = {}
    for ci, col in enumerate(columns):
        y = 8 + TOP + (tallest - tall(col)) / 2
        for node in col:
            if node in nodes:
                at[node] = (8 + ci * (BOX_W + GAP_X + 30), y)
                y += row_h
            else:  # the waypoint's middle, as the middle of a box would be
                at[node] = (8 + ci * (BOX_W + GAP_X + 30), y + lane / 2 - BOX_H / 2 - TOP / 2)
                y += lane
    uid = _uid(title + "".join(ids))
    heaviest = max((link.weight for link in links), default=1) or 1
    body = []
    for n, link in enumerate(links):
        way = route.get(n) or []
        if len(way) < 2 or any(w not in at for w in way):
            continue  # a link back (a cycle), or to a box left out: the columns read left to right
        thick = 1.5 + 3.5 * (link.weight / heaviest)
        tip = esc(link.tip or " · ".join(x for x in (link.above, link.below) if x) or f"{link.source} → {link.target}")
        d, (x0, y0) = "", at[way[0]]
        px, py = x0 + BOX_W, y0 + BOX_H / 2
        d = f"M{px:.0f},{py:.0f}"
        for w in way[1:]:
            x, y = at[w]
            ey = y + BOX_H / 2
            last = w == way[-1]
            ex = x - 4 if last else x
            bend = (ex - px) / 2
            d += f" C{px + bend:.0f},{py:.0f} {ex - bend:.0f},{ey:.0f} {ex:.0f},{ey:.0f}"
            if not last:  # straight through the column
                d += f" H{x + BOX_W:.0f}"
            px, py = x + BOX_W, ey
        body.append(
            f"<path d='{d}' fill='none' stroke='{LINE}' stroke-width='{thick:.1f}' stroke-opacity='.8' "
            f"marker-end='url(#{uid}a)'><title>{tip}</title></path>"
        )
    at = {k: v for k, v in at.items() if k in nodes}
    body += [_box(nodes[n], x, y) for n, (x, y) in at.items()]
    if hidden:
        body.append(
            f"<text x='8' y='{height - 8}' font-size='12' fill='{FAINT}'>+{hidden} not drawn (columns full)</text>"
        )
    return Drawing(_frame(uid, width, height, title, "".join(body)), width, height, len(at), hidden, title)


def standalone(drawing: Drawing) -> bytes:
    """The drawing as a file of its own: a white page under it, the same colours."""
    head = f"<title>{esc(drawing.title)}</title>"
    svg = drawing.svg.replace(
        head,
        head + "<rect width='100%' height='100%' fill='#FFFFFF'/>",
        1,
    )
    return ("<?xml version='1.0' encoding='UTF-8'?>\n" + svg + "\n").encode("utf-8")


__all__ = ["Drawing", "Link", "Step", "chain", "layered", "standalone"]
