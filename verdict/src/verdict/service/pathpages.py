# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
# ruff: noqa: E501 - two catalogues of words and a stylesheet
"""The paths page (v0.37.0): how an asset is reached, where an attacker goes from it, drawn.

Served by `verdict tools` on `/paths`, in the look of the guided interface and behind the same sign-in:

  /paths               the map: every attack path of the run, from the way in to the assets that matter,
                       the chokepoints ringed, and the list of them — where acting first cuts the most;
  /paths?asset=<id>    one asset: its exposure path (how it is reached, step by step, each crossing with
                       who saw it and when), the chains from the internet to what matters through it, and
                       each attack path it is on;
  /paths?target=<name> the paths to one target.

Each drawing can be downloaded as an SVG file (`&download=<key>`), for a report or a deck. Nothing is
computed here: the paths come from the decision service (`attack-paths`, `assets/<id>/exposure`), which
holds the run; `pathdraw.py` draws them.
"""

from __future__ import annotations

from typing import Any

from ..assets.graph import said_by
from . import pathdraw
from .guided import STYLE, href
from .pages import Safe, esc, shell
from .pathdraw import Drawing, Link, Step

MAP_PATHS = 40  # paths on the map; the others are listed
CHAINS = 10  # attack paths drawn one by one on an asset's page

WORDS: dict[str, dict[str, str]] = {
    "en": {
        "title": "Paths",
        "map": "Where the paths meet",
        "back": "Today",
        "map_lead": "Every attack path of the run, from the way in to the assets that matter. Ringed in orange: where one fix cuts several paths.",
        "kpi_paths": "attack paths",
        "kpi_targets": "targets",
        "kpi_cuts": "chokepoints",
        "kpi_act": "steps with an ACT decision",
        "cuts": "Where to cut first",
        "cuts_lead": "The assets most paths go through: fixing one closes all of them.",
        "cut_word": "cuts {n} paths",
        "cut_one": "cuts 1 path",
        "must": "the only way to {targets}",
        "targets": "The targets",
        "to": "Paths to {target}",
        "to_lead": "Every path the run knows to {target}, drawn together.",
        "asset_title": "The paths of {name}",
        "reach": "How it is reached",
        "reach_lead": "The crossing says what was crossed, and whether a source saw it (which, when) or the client declared it.",
        "said": "No path: the client said this exposure, and nothing seen or declared shows the way to the asset. A flow declared to its zone, or a scan of it, would show it.",
        "said_no_zone": "No path: the client said this exposure, and the zone of the asset is not known: no source gave an address of it. A rule that sets its zone, or a scan that gives its address, places it on the network.",
        "assumed": "No path: this exposure is assumed, not proved. The run takes the worst case when nothing it collected reaches the asset — a scan of it, a flow the client declared, or a sighting off the premises would settle it.",
        "kill": "From the internet to what matters",
        "kill_lead": "How this asset is reached, then where an attacker goes from it.",
        "on_paths": "The attack paths it is on",
        "on_paths_none": "No attack path of the run goes through this asset.",
        "none": "No attack path in this run.",
        "none_lead": "NGVM computes the network paths itself when the profile has zones, flows and essential assets (docs/attack-paths.md); the paths a tool found (Tenable One, BloodHound) come through the connector `paths`.",
        "unseen": "unseen step",
        "unseen_line": "an identity, a right, or a host the run does not know",
        "incomplete": "Some steps are not hosts the run knows: drawn dashed.",
        "download": "Download (SVG)",
        "score": "score {s}",
        "source": "found by {s}",
        "computed": "computed by NGVM",
        "more_paths": "{n} more paths, not drawn: {names}",
        "zone_of": "zone {z}",
        "k.internet": "internet",
        "k.zone": "zone",
        "k.service": "service",
        "k.endpoint": "endpoint",
        "k.declared": "declared",
        "k.process": "process",
        "k.component": "component",
        "k.host": "asset",
        "k.image": "image",
        "k.asset": "asset",
        "r.entry": "entry",
        "r.pivot": "pivot",
        "r.target": "target",
        "r.chokepoint": "chokepoint",
        "e.open": "open",
        "e.controlled": "controlled",
        "e.small": "small",
        "seen_by": "seen by {s}",
        "said_by": "declared: {s}",
        "by_address": "by its address",
        "crossing": "into {z}",
        "footer": "Times in {tz}.",
        "not_found": "No asset {asset} in this run.",
    },
    "fr": {
        "title": "Chemins",
        "map": "Où les chemins se croisent",
        "back": "Aujourd'hui",
        "map_lead": "Tous les chemins d'attaque du run, de l'entrée jusqu'aux actifs qui comptent. Entourés d'orange : là où une correction coupe plusieurs chemins.",
        "kpi_paths": "chemins d'attaque",
        "kpi_targets": "cibles",
        "kpi_cuts": "points d'étranglement",
        "kpi_act": "étapes avec une décision ACT",
        "cuts": "Où couper d'abord",
        "cuts_lead": "Les actifs par où passent le plus de chemins : en corriger un les ferme tous.",
        "cut_word": "coupe {n} chemins",
        "cut_one": "coupe 1 chemin",
        "must": "seul passage vers {targets}",
        "targets": "Les cibles",
        "to": "Les chemins vers {target}",
        "to_lead": "Tous les chemins que le run connaît vers {target}, dessinés ensemble.",
        "asset_title": "Les chemins de {name}",
        "reach": "Comment on l'atteint",
        "reach_lead": "Le passage dit ce qui est traversé, et si une source l'a vu (laquelle, quand) ou si le client l'a déclaré.",
        "said": "Aucun chemin : le client a fixé cette exposition, et rien de vu ni de déclaré ne montre comment on arrive à l'actif. Un flux déclaré vers sa zone, ou un scan, le montrerait.",
        "said_no_zone": "Aucun chemin : le client a fixé cette exposition, et la zone de l'actif est inconnue : aucune source n'a donné son adresse. Une règle qui fixe sa zone, ou un scan qui donne son adresse, le place sur le réseau.",
        "assumed": "Aucun chemin : cette exposition est supposée, pas prouvée. Le run retient le pire cas quand rien de ce qu'il a collecté n'atteint l'actif — un scan, un flux déclaré par le client ou une observation hors du site trancherait.",
        "kill": "D'internet jusqu'à ce qui compte",
        "kill_lead": "Comment on atteint cet actif, puis où un attaquant va depuis lui.",
        "on_paths": "Les chemins d'attaque où il se trouve",
        "on_paths_none": "Aucun chemin d'attaque du run ne passe par cet actif.",
        "none": "Aucun chemin d'attaque dans ce run.",
        "none_lead": "NGVM calcule lui-même les chemins réseau quand le profil a des zones, des flux et des actifs essentiels (docs/attack-paths.md) ; ceux qu'un outil a trouvés (Tenable One, BloodHound) arrivent par le connecteur `paths`.",
        "unseen": "étape non vue",
        "unseen_line": "une identité, un droit, ou une machine que le run ne connaît pas",
        "incomplete": "Certaines étapes ne sont pas des machines connues du run : en pointillés.",
        "download": "Télécharger (SVG)",
        "score": "score {s}",
        "source": "trouvé par {s}",
        "computed": "calculé par NGVM",
        "more_paths": "{n} autres chemins, non dessinés : {names}",
        "zone_of": "zone {z}",
        "k.internet": "internet",
        "k.zone": "zone",
        "k.service": "service",
        "k.endpoint": "point publié",
        "k.declared": "déclaré",
        "k.process": "processus",
        "k.component": "composant",
        "k.host": "actif",
        "k.image": "image",
        "k.asset": "actif",
        "r.entry": "entrée",
        "r.pivot": "rebond",
        "r.target": "cible",
        "r.chokepoint": "point d'étranglement",
        "e.open": "ouvert",
        "e.controlled": "contrôlé",
        "e.small": "restreint",
        "seen_by": "vu par {s}",
        "said_by": "déclaré : {s}",
        "by_address": "d'après son adresse",
        "crossing": "vers {z}",
        "footer": "Heures en {tz}.",
        "not_found": "Aucun actif {asset} dans ce run.",
    },
}
EXTRA = """
.paths h2{font:700 24px var(--head);margin:0}.paths .lead{margin:6px 0 18px;color:var(--soft);font-size:15px;line-height:1.5}
.draw svg{display:block;height:auto;margin:0}.draw{overflow-x:auto;background:#fff;border:1px solid var(--lilac);border-radius:14px;padding:14px}
.draw+.dl{display:inline-block;margin-top:8px;font-size:13px;font-weight:600}
.kpis{display:flex;flex-wrap:wrap;gap:12px;margin:18px 0}.kpis div{background:#fff;border-radius:14px;padding:14px 18px;min-width:150px;box-shadow:0 1px 2px rgba(42,18,64,.06)}
.kpis b{display:block;font:700 28px var(--head);color:var(--night)}.kpis span{font-size:13px;color:var(--faint)}
.chainhead{display:flex;flex-wrap:wrap;gap:6px 14px;align-items:baseline;margin:22px 0 8px}.chainhead b{font-size:16px}.chainhead span{font-size:13px;color:var(--faint)}
.cuts{display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:14px;margin-top:14px}
.cut{border:2px dashed var(--orange);border-radius:14px;padding:14px 16px;background:#fff;font-size:13px;color:var(--soft);line-height:1.5}
.cut .n{font:700 17px var(--head);color:var(--night)}.cut b{color:var(--orange-dark)}
.chips{display:flex;flex-wrap:wrap;gap:8px;margin-top:12px}.chips a{font-size:13px;font-weight:600;padding:6px 12px;border-radius:999px;background:var(--lilac);color:var(--plum);text-decoration:none}
.note{font-size:14px;color:var(--soft);line-height:1.5;background:var(--mist);border-radius:10px;padding:12px 14px;margin-top:10px}
"""


def word(lang: str, key: str, **values: Any) -> str:
    return WORDS[lang].get(key, WORDS["en"].get(key, key)).format(**values)


def _seen(step: dict[str, Any], lang: str) -> str:
    source = str(step.get("source") or "")
    key = "by_address" if source == "networks" else "said_by" if said_by(source) else "seen_by"
    parts = [word(lang, key, s=source)] if source else []
    if step.get("seen"):
        parts.append(str(step["seen"])[:10])
    return " · ".join(parts)


def _asset_step(node: dict[str, Any], lang: str, client: str, focus: str = "") -> Step:
    """An asset of the run as a box: its role, its zone and exposure, the CVE that speaks for it."""
    if node.get("kind") == "zone":
        return Step(id=node["id"], title=node.get("label", ""), kind="zone", eyebrow=word(lang, "k.zone"))
    if node.get("kind") == "unseen":
        role = word(lang, f"r.{node.get('role', '')}") if node.get("role") else ""
        return Step(id=node["id"], title=node.get("label") or word(lang, "unseen"), kind="unseen",
                    eyebrow=" · ".join(x for x in (role, word(lang, "unseen")) if x),
                    line=word(lang, "unseen_line"), tip=word(lang, "unseen_line"))  # fmt: skip
    top = node.get("top") or {}
    line = " · ".join(
        x for x in (word(lang, f"e.{node['exposure']}") if node.get("exposure") else "",
                    word(lang, "zone_of", z=node["zone"]) if node.get("zone") else "") if x
    )  # fmt: skip
    counts = node.get("counts") or {}
    cut = ""
    c = node.get("chokepoint") or {}
    if c.get("paths"):
        cut = word(lang, "cut_one") if c["paths"] == 1 else word(lang, "cut_word", n=c["paths"])
    tip = f"{node.get('label', '')} — ACT {counts.get('ACT', 0)} · ATTEND {counts.get('ATTEND', 0)} · TRACK {counts.get('TRACK', 0)}"
    return Step(
        id=node["id"], title=node.get("label", ""), kind="target" if node.get("role") == "target" else "asset",
        eyebrow=word(lang, f"r.{node['role']}") if node.get("role") in ("entry", "pivot", "target") else word(lang, "k.asset"),
        line=line, level=top.get("level", ""), pill=f"{top.get('level', '')} · {top.get('cve', '')}" if top else "",
        cut=cut, href=href("/paths", lang, client, asset=node["asset"]) if node.get("asset") else "",
        here=bool(focus) and node.get("asset") == focus, tip=tip,
    )  # fmt: skip


def reach_drawing(exposure: dict[str, Any], top: dict[str, Any], lang: str, title: str) -> Drawing:
    """An asset's exposure path as a chain: the internet or a zone, what was crossed, the asset."""
    path = exposure.get("path") or []
    steps, links = [], []
    for i, s in enumerate(path):
        kind = str(s.get("kind", ""))
        last = i == len(path) - 1
        steps.append(Step(
            id=str(s.get("node") or i), title=str(s.get("label") or s.get("node") or ""), kind=kind,
            eyebrow=word(lang, f"k.{kind}") if f"k.{kind}" in WORDS[lang] else kind,
            line=word(lang, f"e.{exposure['exposure']}") if last and exposure.get("exposure") else "",
            here=last, level=top.get("level", "") if last else "",
            pill=f"{top.get('level', '')} · {top.get('cve', '')}" if last and top else "",
            tip=" · ".join(x for x in (str(s.get("label") or ""), _seen(s, lang)) if x),
        ))  # fmt: skip
        if i:
            links.append(Link(steps[-2].id, steps[-1].id, above=str(s.get("via") or ""), below=_seen(s, lang)))
    return pathdraw.chain(steps, links, title)


def _path_links(path: dict[str, Any], steps: list[Step], lang: str) -> list[Link]:
    crossings = path.get("crossings") or []
    out = []
    for i in range(1, len(steps)):
        above = ""
        if path.get("source") == "ngvm" and i - 1 < len(crossings):
            above = crossings[i - 1]
        out.append(Link(steps[i - 1].id, steps[i].id, above=above))
    return out


def attack_drawing(path: dict[str, Any], lang: str, client: str, focus: str, title: str) -> Drawing:
    steps = [_asset_step(n, lang, client, focus) for n in path.get("nodes") or []]
    return pathdraw.chain(steps, _path_links(path, steps, lang), title)


def kill_drawing(path: dict[str, Any], exposure_top: dict[str, Any], lang: str, client: str, focus: str,
                 title: str) -> Drawing:  # fmt: skip
    """The way in to the entry (its exposure path), then the attack path from it: one chain."""
    way_in = path.get("way_in") or []
    nodes = path.get("nodes") or []
    steps, links = [], []
    for i, s in enumerate(way_in[:-1]):  # the last step of the way in is the entry itself
        kind = str(s.get("kind", ""))
        steps.append(Step(id=f"in:{s.get('node') or i}", title=str(s.get("label") or s.get("node") or ""), kind=kind,
                          eyebrow=word(lang, f"k.{kind}") if f"k.{kind}" in WORDS[lang] else kind))  # fmt: skip
        if i:
            links.append(Link(steps[-2].id, steps[-1].id, above=str(s.get("via") or ""), below=_seen(s, lang)))
    rest = [_asset_step(n, lang, client, focus) for n in nodes]
    if steps and rest:
        last = way_in[-1]
        links.append(Link(steps[-1].id, rest[0].id, above=str(last.get("via") or ""), below=_seen(last, lang)))
    links += _path_links(path, rest, lang)
    return pathdraw.chain(steps + rest, links, title)


def graph_drawing(paths: list[dict[str, Any]], lang: str, client: str, title: str, focus: str = "") -> Drawing:
    """Several paths in one drawing: the internet before the entries reached from it, then each path's steps."""
    steps: dict[str, Step] = {}
    weight: dict[tuple[str, str], float] = {}
    for p in paths:
        nodes = p.get("nodes") or []
        chain = [_asset_step(n, lang, client, focus) for n in nodes]
        way_in = p.get("way_in") or []
        if way_in and str(way_in[0].get("kind")) == "internet" and chain:
            steps.setdefault(
                "internet", Step(id="internet", title="Internet", kind="internet", eyebrow=word(lang, "k.internet"))
            )
            weight[("internet", chain[0].id)] = weight.get(("internet", chain[0].id), 0) + 1
        for s in chain:
            steps.setdefault(s.id, s)
        for a, b in zip(chain, chain[1:], strict=False):
            weight[(a.id, b.id)] = weight.get((a.id, b.id), 0) + 1
    links = [
        Link(a, b, weight=w, tip=f"{steps[a].title} → {steps[b].title} · {int(w)}") for (a, b), w in weight.items()
    ]
    return pathdraw.layered(steps.values(), links, title)


def _drawn(key: str, drawing: Drawing, d: dict[str, Any]) -> str:
    if not drawing.svg:
        return ""
    query = {k: v for k, v in (("asset", d.get("asset", "")), ("target", d.get("target", ""))) if v}
    link = href("/paths", d["lang"], d["client_lang"], **query, download=key)
    return f"<div class='draw'>{drawing.svg}</div><a class='dl' href='{esc(link)}'>{esc(word(d['lang'], 'download'))} ↓</a>"


def _path_head(p: dict[str, Any], lang: str) -> str:
    facts = [word(lang, "computed") if p.get("source") == "ngvm" else word(lang, "source", s=p.get("source", ""))]
    if p.get("score") not in ("", None):
        facts.append(word(lang, "score", s=p["score"]))
    if not p.get("complete", True):
        facts.append(word(lang, "incomplete"))
    return f"<div class='chainhead'><b>{esc(p.get('name', ''))}</b><span>{esc(' · '.join(facts))}</span></div>"


def drawings(d: dict[str, Any]) -> tuple[str, str, dict[str, tuple[str, Drawing]]]:
    """(title, body, the drawings by key) of the page `d` asks for."""
    lang, client = d["lang"], d["client_lang"]
    attack = d.get("attack") or {}
    paths = attack.get("items") or []
    out: dict[str, tuple[str, Drawing]] = {}
    if d.get("asset"):
        exposure = d.get("exposure") or {}
        name = exposure.get("name") or d["asset"]
        title = word(lang, "asset_title", name=name)
        top = d.get("asset_top") or {}
        reach = reach_drawing(exposure, top, lang, f"{word(lang, 'reach')} — {name}")
        out["reach"] = (f"{name}-reach", reach)
        body = [
            f"<section class='panel paths'><h2>{esc(word(lang, 'reach'))}</h2><p class='lead'>{esc(word(lang, 'reach_lead'))}</p>"
        ]
        none = "assumed" if exposure.get("assumed", True) else "said" if exposure.get("zone") else "said_no_zone"
        body.append(
            _drawn("reach", reach, d) if exposure.get("path") else f"<p class='note'>{esc(word(lang, none))}</p>"
        )
        body.append("</section>")
        focus = exposure.get("asset") or d["asset"]
        entries = [p for p in paths if (p.get("nodes") or [{}])[0].get("asset") == focus and p.get("way_in")]
        if entries:
            body.append(
                f"<section class='panel paths'><h2>{esc(word(lang, 'kill'))}</h2><p class='lead'>{esc(word(lang, 'kill_lead'))}</p>"
            )
            for i, p in enumerate(entries[:CHAINS]):
                drawing = kill_drawing(p, top, lang, client, focus, f"{word(lang, 'kill')} — {p.get('name', '')}")
                out[f"kill-{i}"] = (f"{name}-kill-{i + 1}", drawing)
                body.append(_path_head(p, lang) + _drawn(f"kill-{i}", drawing, d))
            body.append("</section>")
        body.append(f"<section class='panel paths'><h2>{esc(word(lang, 'on_paths'))}</h2>")
        if not paths:
            body.append(f"<p class='note'>{esc(word(lang, 'on_paths_none'))}</p>")
        for i, p in enumerate(paths[:CHAINS]):
            drawing = attack_drawing(p, lang, client, focus, p.get("name", ""))
            out[f"path-{i}"] = (f"{name}-path-{i + 1}", drawing)
            body.append(_path_head(p, lang) + _drawn(f"path-{i}", drawing, d))
        if len(paths) > CHAINS:
            rest = ", ".join(p.get("name", "") for p in paths[CHAINS : CHAINS + 5])
            body.append(f"<p class='note'>{esc(word(lang, 'more_paths', n=len(paths) - CHAINS, names=rest))}</p>")
        body.append("</section>")
        return title, "".join(body), out
    if d.get("target"):
        target = d["target"]
        title = word(lang, "to", target=target)
        drawing = graph_drawing(paths[:MAP_PATHS], lang, client, title)
        out["target"] = (f"paths-to-{target}", drawing)
        body = [
            f"<section class='panel paths'><h2>{esc(title)}</h2><p class='lead'>{esc(word(lang, 'to_lead', target=target))}</p>"
        ]
        body.append(_drawn("target", drawing, d) if paths else f"<p class='note'>{esc(word(lang, 'none'))}</p>")
        for i, p in enumerate(paths[:CHAINS]):
            chain = attack_drawing(p, lang, client, "", p.get("name", ""))
            out[f"path-{i}"] = (f"paths-to-{target}-{i + 1}", chain)
            body.append(_path_head(p, lang) + _drawn(f"path-{i}", chain, d))
        body.append("</section>")
        return title, "".join(body), out
    title = word(lang, "map")
    cuts = attack.get("chokepoints") or []
    acts = len({n["id"] for p in paths for n in p.get("nodes") or [] if (n.get("top") or {}).get("level") == "ACT"})
    kpis = (
        f"<div class='kpis'><div><b>{attack.get('total', len(paths))}</b><span>{esc(word(lang, 'kpi_paths'))}</span></div>"
        f"<div><b>{len(attack.get('targets') or [])}</b><span>{esc(word(lang, 'kpi_targets'))}</span></div>"
        f"<div><b>{len(cuts)}</b><span>{esc(word(lang, 'kpi_cuts'))}</span></div>"
        f"<div><b>{acts}</b><span>{esc(word(lang, 'kpi_act'))}</span></div></div>"
    )
    body = [
        f"<section class='panel paths'><h2>{esc(title)}</h2><p class='lead'>{esc(word(lang, 'map_lead'))}</p>{kpis}"
    ]
    if not paths:
        body.append(f"<p class='note'>{esc(word(lang, 'none'))} {esc(word(lang, 'none_lead'))}</p></section>")
        return title, "".join(body), out
    drawing = graph_drawing(paths[:MAP_PATHS], lang, client, title)
    out["map"] = ("attack-paths-map", drawing)
    body.append(_drawn("map", drawing, d))
    if len(paths) > MAP_PATHS:
        rest = ", ".join(p.get("name", "") for p in paths[MAP_PATHS : MAP_PATHS + 5])
        body.append(f"<p class='note'>{esc(word(lang, 'more_paths', n=len(paths) - MAP_PATHS, names=rest))}</p>")
    body.append("</section>")
    if cuts:
        cards = ""
        for c in cuts[:12]:
            ch = c.get("chokepoint") or {}
            top = c.get("top") or {}
            lines = [word(lang, "cut_one") if ch.get("paths") == 1 else word(lang, "cut_word", n=ch.get("paths", 0))]
            if ch.get("must_pass"):
                lines.append(word(lang, "must", targets=", ".join(ch["must_pass"][:3])))
            pill = (
                f"<span class='pill {esc(top['level'])}' style='min-width:0;padding:3px 9px;font-size:11px;float:right'>{esc(top['level'])} · {esc(top.get('cve', ''))}</span>"
                if top
                else ""
            )
            cards += (
                f"<a class='cut' href='{esc(href('/paths', lang, client, asset=c['asset']))}' style='text-decoration:none'>{pill}"
                f"<div class='n'>{esc(c.get('label', ''))}</div><div><b>✂ {esc(lines[0])}</b></div>"
                f"<div>{esc(' · '.join(lines[1:]))}</div></a>"
            )
        body.append(
            f"<section class='panel paths'><h2>{esc(word(lang, 'cuts'))}</h2><p class='lead'>{esc(word(lang, 'cuts_lead'))}</p><div class='cuts'>{cards}</div></section>"
        )
    targets = attack.get("targets") or []
    if targets:
        chips = "".join(f"<a href='{esc(href('/paths', lang, client, target=t))}'>{esc(t)}</a>" for t in targets[:40])
        body.append(
            f"<section class='panel paths'><h2>{esc(word(lang, 'targets'))}</h2><div class='chips'>{chips}</div></section>"
        )
    return title, "".join(body), out


def page(d: dict[str, Any]) -> str:
    lang, client = d["lang"], d["client_lang"]
    back = f"<a href='{esc(href('/home', lang, client))}'>← {esc(word(lang, 'back'))}</a>"
    foot = esc(word(lang, "footer", tz=d.get("timezone", "UTC")))
    if d.get("problem"):
        body = f"<div class='crumb'>{back}<b>{esc(word(lang, 'title'))}</b></div><div class='panel'>{esc(d['problem'])}</div>"
        return shell(f"NGVM — {word(lang, 'title')}", "", Safe(body), foot, frame=d["frame"], style=STYLE + EXTRA)
    title, inner, _ = drawings(d)
    crumbs = [
        back,
        f"<a href='{esc(href('/paths', lang, client))}'>{esc(word(lang, 'title'))}</a>"
        if d.get("asset") or d.get("target")
        else f"<b>{esc(word(lang, 'title'))}</b>",
    ]
    if d.get("asset") or d.get("target"):
        crumbs.append(f"<b>{esc(title)}</b>")
    body = f"<div class='crumb'>{''.join(crumbs)}</div>{inner}"
    return shell(f"NGVM — {title}", "", Safe(body), foot, frame=d["frame"], style=STYLE + EXTRA)
