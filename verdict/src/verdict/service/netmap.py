# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""From the internet, zone by zone (v0.39.1): how far the flows of a client lead, and what is at the end.

The run keeps the passages between its zones (`network.json` of the assets stage): declared in the profile
or seen by a scan. `build` follows them from the internet, the fewest hops first, and counts the findings of
each zone; `svg` draws the result as a Sankey: a column per hop, a band as thick as the findings of the zone
it enters and of those behind it. One way per zone is kept, the shortest: where every segment talks to every
other one, the whole would not be readable. The bands count vulnerabilities, never traffic."""

from __future__ import annotations

from typing import Any
from urllib.parse import quote

from .pages import esc

INTERNET = "internet"
BAR, COLUMN, SLOT, LEFT, TOP, TALL = 14, 320, 58, 8, 26, 300
PER_ZONE = 8  # zones drawn behind one; the others are counted
INK, FADED = "#1a1a1a", "#555555"
SEEN, SAID, ENTRY, ZONE = "#7a4fa3", "#7a4fa3", "#8a1c14", "#5b1d4a"


def build(network: list[dict[str, Any]], cards: list[tuple[str, int]], level: str) -> dict[str, Any]:
    """The zones reached from the internet as a tree. `network`: the passages {from, to, ports, seen};
    `cards`: for each asset, its zone ("" when not known) and its findings at `level`."""
    assets: dict[str, int] = {}
    findings: dict[str, int] = {}
    for zone, count in cards:
        assets[zone] = assets.get(zone, 0) + 1
        findings[zone] = findings.get(zone, 0) + count
    ways: dict[str, list[dict[str, Any]]] = {}
    for edge in sorted(network, key=lambda e: (not e.get("seen"), str(e.get("to")))):
        ways.setdefault(str(edge.get("from")), []).append(edge)
    parent: dict[str, dict[str, Any]] = {}
    order = [INTERNET]
    for zone in order:  # breadth first: the fewest hops, a passage seen before one only declared
        for edge in ways.get(zone, []):
            target = str(edge.get("to"))
            if target != INTERNET and target not in parent:
                parent[target] = edge
                order.append(target)
    behind = {z: findings.get(z, 0) for z in order}
    for zone in reversed(order[1:]):
        behind[str(parent[zone]["from"])] += behind[zone]
    zones = [
        {
            "zone": z,
            "from": str(parent[z]["from"]) if z in parent else "",
            "ports": list(parent[z].get("ports") or []) if z in parent else [],
            "seen": bool(parent[z].get("seen")) if z in parent else True,
            "assets": assets.get(z, 0),
            "findings": findings.get(z, 0),
            "behind": behind[z],
        }
        for z in order
    ]
    apart = [{"zone": z, "assets": assets[z], "findings": findings[z]} for z in sorted(assets) if z and z not in behind]
    return {
        "level": level,
        "zones": zones,
        "not_reached": sorted(apart, key=lambda a: (-a["findings"], a["zone"])),
        "no_zone": {"assets": assets.get("", 0), "findings": findings.get("", 0)},
    }


def _column(depth: int) -> str:
    if depth < 2:
        return ("The way in", "Reached directly")[depth]
    return "After 1 pivot" if depth == 2 else f"After {depth - 1} pivots"


def _ports(node: dict[str, Any]) -> str:
    ports = node.get("ports") or []
    if not ports:
        return ""  # a zone declared open, a published address
    return ", ".join(p.removesuffix("/tcp") for p in ports[:3]) + (f" +{len(ports) - 3}" if len(ports) > 3 else "")


def _band(x1: float, y1: float, x2: float, y2: float, thick: float, node: dict[str, Any], told: str) -> str:
    middle = (x1 + x2) / 2
    shape = (
        f"M{x1:.1f},{y1:.1f} C{middle:.1f},{y1:.1f} {middle:.1f},{y2:.1f} {x2:.1f},{y2:.1f} "
        f"L{x2:.1f},{y2 + thick:.1f} C{middle:.1f},{y2 + thick:.1f} {middle:.1f},{y1 + thick:.1f} "
        f"{x1:.1f},{y1 + thick:.1f} Z"
    )
    look = (
        f"fill='{SEEN}' fill-opacity='0.38'"
        if node["seen"]
        else f"fill='{SAID}' fill-opacity='0.13' stroke='{SAID}' stroke-opacity='0.7' stroke-dasharray='5 4'"
    )
    return f"<path d='{shape}' {look}><title>{esc(told)}</title></path>"


def svg(data: dict[str, Any]) -> str:
    """The Sankey, written here: no script, no image; a zone leads to the list of its assets."""
    zones = {z["zone"]: z for z in data.get("zones") or []}
    if len(zones) < 2:
        return ""
    level = str(data.get("level", "ACT"))
    children: dict[str, list[str]] = {}
    for z in zones.values():
        if z["zone"] != INTERNET:
            children.setdefault(z["from"], []).append(z["zone"])
    left_out: dict[str, int] = {}
    for zone, found in children.items():
        found.sort(key=lambda c: (-zones[c]["behind"], -zones[c]["assets"], c))
        left_out[zone] = max(0, len(found) - PER_ZONE)
        del found[PER_ZONE:]
    scale = TALL / max(zones[INTERNET]["behind"], 1)
    tall: dict[str, float] = {}
    room: dict[str, float] = {}

    def measure(zone: str) -> None:
        for c in children.get(zone, []):
            measure(c)
        below = children.get(zone, [])
        tall[zone] = max(6.0, scale * zones[zone]["findings"] + sum(tall[c] for c in below))
        room[zone] = max(tall[zone] + 14, SLOT, sum(room[c] for c in below))

    measure(INTERNET)
    bands, bars, labels = [], [], []
    depth_max = 0

    def place(zone: str, depth: int, top: float) -> float:
        nonlocal depth_max
        depth_max = max(depth_max, depth)
        node = zones[zone]
        x, y = LEFT + depth * COLUMN, top + (room[zone] - tall[zone]) / 2
        first = zone == INTERNET
        own = f"{node['findings']} {level} · {node['assets']} asset{'' if node['assets'] == 1 else 's'}"
        said = "seen" if node["seen"] else "declared"
        lines = (
            [f"{node['behind']} {level} on this map"]
            if first
            else [own, f"via {_ports(node)} · {said}" if node["ports"] else said]
        )
        hidden = left_out.get(zone, 0)
        if hidden:
            lines.append(f"+{hidden} zones not drawn")
        bar = (
            f"<rect x='{x}' y='{y:.1f}' width='{BAR}' height='{tall[zone]:.1f}' rx='2' "
            f"fill='{ENTRY if first else ZONE}'/>"
        )
        # beside the part of the bar no band leaves from, when there is room for the text
        own_part = tall[zone] - sum(tall[c] for c in children.get(zone, []))
        centre = y + tall[zone] - own_part / 2 if own_part >= SLOT and not first else y + tall[zone] / 2
        middle = centre - 7 * len(lines) + 5
        halo = "paint-order='stroke' stroke='#ffffff' stroke-width='4' stroke-linejoin='round'"
        text = (
            f"<text x='{x + BAR + 8}' y='{middle:.1f}' font-size='14' font-weight='700' fill='{INK}' {halo}>"
            f"{'Internet' if first else esc(zone)}</text>"
        ) + "".join(
            f"<text x='{x + BAR + 8}' y='{middle + 15 * (i + 1):.1f}' font-size='11' fill='{FADED}' {halo}>"
            f"{esc(line)}</text>"
            for i, line in enumerate(lines)
        )
        bars.append(bar)
        labels.append(text if first else f"<a href='/exposure?zone={quote(zone, safe='')}#assets'>{text}</a>")
        below = children.get(zone, [])
        at = top + (room[zone] - sum(room[c] for c in below)) / 2
        out = y
        for c in below:
            entry = place(c, depth + 1, at)
            how = "seen by a scan" if zones[c]["seen"] else "declared by the client"
            parts = [f"{zone} → {c}", _ports(zones[c]), how, f"{zones[c]['behind']} {level} in it and behind it"]
            told = " · ".join(p for p in parts if p)
            bands.append(_band(x + BAR, out, x + COLUMN, entry, tall[c], zones[c], told))
            out += tall[c]
            at += room[c]
        return y

    place(INTERNET, 0, TOP)
    width, height = LEFT + depth_max * COLUMN + 210, TOP + room[INTERNET] + 8
    heads = "".join(
        f"<text x='{LEFT + d * COLUMN}' y='14' font-size='11' fill='{FADED}'>{_column(d)}</text>"
        for d in range(depth_max + 1)
    )
    return (
        f"<svg viewBox='0 0 {width} {height:.0f}' width='{width}' height='{height:.0f}' role='img' "
        f"aria-label='From the internet, zone by zone' xmlns='http://www.w3.org/2000/svg' style='max-width:none'>"
        f"{heads}{''.join(bands)}{''.join(bars)}{''.join(labels)}</svg>"
    )


def _aside(apart: list[dict[str, Any]], level: str) -> str:
    """v0.41.1: the zones no way from the internet leads to, as boxes under the map: a line of text said
    it, and a zone that had just been declared was thought missing."""
    if not apart:
        return ""
    look = (
        "display:inline-block;margin:0 10px 10px 0;padding:10px 16px;border:1px dashed #6B4A8C;border-radius:8px;"
        "background:#fff;color:#1A1D1D;text-decoration:none"
    )
    boxes = "".join(
        f"<a style='{look}' href='/exposure?zone={quote(a['zone'], safe='')}#assets'><b>{esc(a['zone'])}</b><br>"
        f"<span class='note'>{esc(a['findings'])} {level} · {esc(a['assets'])} asset{'' if a['assets'] == 1 else 's'}"
        "</span></a>"
        for a in apart[:12]
    )
    more = f"<p class='note'>and {len(apart) - 12} others</p>" if len(apart) > 12 else ""
    return (
        "<h3>Not reached from the internet</h3><p class='note'>No flow seen or declared leads to these zones, even "
        f"through another one. A way in that nobody declared, a VPN for instance, would not show.</p>{boxes}{more}"
    )


def block(data: dict[str, Any]) -> str:
    """The map with what it says and what it does not."""
    if not data:
        return ""
    level = esc(data.get("level", "ACT"))
    drawn = svg(data)
    notes = []
    aside = _aside([a for a in data.get("not_reached") or [] if a["assets"]], level)
    lost = data.get("no_zone") or {}
    if lost.get("assets"):
        notes.append(
            f"{esc(lost['assets'])} asset(s) with {esc(lost.get('findings', 0))} {level} "
            "are in no known zone, so not on this map."
        )
    told = aside + (f"<p class='note'>{' '.join(notes)}</p>" if notes else "")
    title = "<h2>From the internet, zone by zone</h2>"
    if not drawn:
        return (
            f"{title}<p class='note'>Nothing to draw: no flow from the internet was seen or declared "
            f"(<code>zones</code> and <code>flows</code> of <code>client.yaml</code>).</p>{told}"
        )
    return (
        f"{title}<p class='note'>The thickness counts the {level} findings of a zone and of those behind it, "
        "<b>not the traffic</b>. Full: a passage a scan saw. Dashed: one the client declared. A column is not a "
        "router: the zones may all hang on the same firewall. After a pivot: a machine of the zone before must be "
        "taken first. The shortest way to each zone; click a zone for its assets.</p>"
        f"<div class='drawing'>{drawn}</div>{told}"
    )
