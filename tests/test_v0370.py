# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""v0.37.0: the paths, drawn.

- `GET /v1/tenants/<t>/attack-paths`: the attack paths of the run rebuilt step by step (computed ones
  with their zones, a tool's with its unseen steps), the entry's exposure path, the chokepoints.
- `/paths` (the map), `/paths?asset=` (how it is reached, from the internet to what matters, the paths
  it is on), `/paths?target=`: SVG written by the server, no script, EN/FR, each drawing downloadable.
- The guided review draws how each asset is reached and links its paths.
"""

from __future__ import annotations

import re
import xml.dom.minidom

import pytest
import yaml

from verdict.service import pathdraw
from verdict.service.index import QueryError
from verdict.service.pathdraw import Link, Step

from .conftest import ROOT
from .guided_demo import Demo, tools

WHO = "ada.lovelace@example.org"


def _svgs(html: str) -> list[str]:
    return re.findall(r"<div class='draw'>(<svg.*?</svg>)</div>", html, re.S)


def test_attack_paths_rebuilt():
    idx = Demo().index
    out = idx.attack_paths({"limit": "200"})
    assert out["total"] == 4 and set(out["targets"]) == {"db-01", "db-02"}
    by = {p["name"]: p for p in out["items"]}
    computed = by["gw-01 → db-01"]
    assert [n["kind"] for n in computed["nodes"]] == ["asset", "zone", "asset"]
    assert computed["nodes"][1]["label"] == "app" and computed["crossings"] == ["dmz → app", "app → data"]
    assert computed["nodes"][0]["role"] == "entry" and computed["nodes"][-1]["role"] == "target"
    assert computed["nodes"][0]["top"]["level"] == "ACT" and computed["complete"]
    assert [s["kind"] for s in computed["way_in"]] == ["internet", "service", "host"]
    tool = by["APA-0017"]
    assert [n["kind"] for n in tool["nodes"]] == ["asset", "unseen", "asset", "asset"]
    assert not tool["complete"] and tool["source"] == "tenable-apa" and tool["score"] == 8.7
    assert tool["nodes"][1]["id"].startswith("unseen:tenable-apa:APA-0017:")
    assert out["chokepoints"][0]["label"] == "gw-01"  # the most paths first


def test_attack_paths_filters():
    idx = Demo().index
    assert {p["name"] for p in idx.attack_paths({"asset": "vpn-01"})["items"]} == {"vpn-01 → db-02"}
    assert {p["name"] for p in idx.attack_paths({"target": "DB-02"})["items"]} == {"vpn-01 → db-02", "APA-0017"}
    with pytest.raises(QueryError):
        idx.attack_paths({"asset": "nowhere"})
    assert idx.exposure_path("gw-01")["top"]["cve"] == "CVE-2026-0001"


def test_review_item_carries_reach():
    touched = {a["name"]: a for a in Demo().index.review_item("CVE-2026-0001")["touched"]}
    assert [s["label"] for s in touched["gw-01"]["path"]] == ["Internet", "https on 443", "gw-01"]
    assert touched["gw-01"]["attack_paths"] == 2 and touched["gw-01"]["chokepoint"]["paths"] == 7
    assert "path" not in touched["gw-03"]  # assumed: nothing proves it


def test_chain_and_layered_are_clean_svg():
    steps = [Step(id=f"s{i}", title=f"<step {i}>", kind="asset") for i in range(7)]
    steps[2].level, steps[2].pill, steps[3].cut = "ACT", "ACT · CVE-2026-0001", "cuts 3 paths"
    links = [Link(f"s{i}", f"s{i + 1}", above="tcp/443 & more", below="seen by x") for i in range(6)]
    drawing = pathdraw.chain(steps, links, "A <title>")
    doc = xml.dom.minidom.parseString(drawing.svg)
    assert doc.documentElement.tagName == "svg" and "<script" not in drawing.svg and "<step" not in drawing.svg
    assert drawing.height > 200  # seven steps: a second row
    layered = pathdraw.layered(steps, links + [Link("s0", "s6")], "map")
    xml.dom.minidom.parseString(layered.svg)
    assert len(re.findall(r"<path d='M[^']* C", layered.svg)) == 7  # the long link goes through waypoints, as one path
    alone = pathdraw.standalone(drawing)
    assert alone.startswith(b"<?xml") and b"fill='#FFFFFF'" in alone
    xml.dom.minidom.parseString(alone)
    assert pathdraw.chain([], [], "none").svg == ""


def test_layered_keeps_a_cycle_and_counts_what_it_leaves_out():
    steps = [Step(id="a", title="a"), Step(id="b", title="b")] + [Step(id=f"t{i}", title="t") for i in range(12)]
    links = [Link("a", "b"), Link("b", "a")] + [Link("b", f"t{i}") for i in range(12)]
    drawing = pathdraw.layered(steps, links, "cycle", per_column=10)
    xml.dom.minidom.parseString(drawing.svg)
    assert drawing.hidden == 2 and "+2 not drawn" in drawing.svg


@pytest.mark.parametrize("lang", ["en", "fr"])
def test_paths_pages(lang):
    t = tools(Demo(lang))
    ctype, body, name = t.paths_page(WHO, {})
    html = body.decode()
    assert ctype.startswith("text/html") and not name and "<script" not in html
    assert ("Where the paths meet" if lang == "en" else "Où les chemins se croisent") in html
    assert len(_svgs(html)) == 1 and "cuts 7 paths" in html or "coupe 7 chemins" in html
    for svg in _svgs(html):
        xml.dom.minidom.parseString(svg)
    html = t.paths_page(WHO, {"asset": "gw-01"})[1].decode()
    svgs = _svgs(html)
    assert len(svgs) == 5  # how it is reached, two from the internet, two attack paths
    assert "https on 443" in svgs[0] and "censys" in svgs[0]
    assert "download=kill-0" in html and "class=on aria-current=page" in html
    html = t.paths_page(WHO, {"asset": "gw-03"})[1].decode()
    assert ("assumed, not proved" if lang == "en" else "supposée, pas prouvée") in html and not _svgs(html)
    html = t.paths_page(WHO, {"target": "db-02"})[1].decode()
    assert len(_svgs(html)) == 3
    html = t.paths_page(WHO, {"asset": "nowhere"})[1].decode()
    assert "nowhere" in html and not _svgs(html)


def test_paths_download_and_journal():
    t = tools(Demo())
    written = []
    t.audit.write = lambda *args, **kw: written.append(args)
    ctype, body, name = t.paths_page(WHO, {"asset": "gw-01", "download": "kill-0"})
    assert ctype == "image/svg+xml" and name == "gw-01-kill-1.svg" and body.startswith(b"<?xml")
    xml.dom.minidom.parseString(body)
    ctype, _, name = t.paths_page(WHO, {"download": "map"})
    assert ctype == "image/svg+xml" and name == "attack-paths-map.svg"
    ctype, _, name = t.paths_page(WHO, {"download": "../etc"})  # not a drawing: the page
    assert ctype.startswith("text/html") and not name
    assert [(w[1], w[3], w[4]) for w in written] == [(WHO, "page:paths", "/paths")] * 3
    assert written[0][5] == {"asset": "gw-01", "download": "kill-0"}


def test_guided_review_draws_reach():
    t = tools(Demo("fr"))
    html = t.review_page(WHO, {"cve": "CVE-2026-0001", "step": "2"})
    assert "class='chain'" in html and "accès supposé, non vu" in html
    assert "/paths?asset=host%3Agw-01.example.org" in html and "coupe 7 chemins" in html
    today = t.home_page(WHO)
    assert "/paths?asset=host%3Agw-01.example.org" in today and "/exposure?asset=" not in today


def test_paths_routed_and_documented():
    chart = (ROOT / "deploy/charts/ngvm-tenant/templates/review.yaml").read_text()
    assert '-tools:8080/paths" $name' in chart
    spec = yaml.safe_load((ROOT / "ngvm/src/ngvm/schemas/openapi/verdict.v1.yaml").read_text())
    assert "/v1/tenants/{tenant}/attack-paths" in spec["paths"]
    assert "/paths" in (ROOT / "docs" / "guided-interface.md").read_text()


def test_release_recorded() -> None:
    assert "## v0.37.0 — " in (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    hld = (ROOT / "docs" / "hld" / "00-product-strategy.md").read_text(encoding="utf-8")
    assert re.search(r"^\| v0\.37\.0( \(current\))? \|", hld, re.M)
    chart = (ROOT / "deploy/charts/ngvm-tenant/Chart.yaml").read_text()
    assert re.search(r"^version: 0\.(3[7-9]\.\d+|[4-9]\d\.\d+)$", chart, re.M)
