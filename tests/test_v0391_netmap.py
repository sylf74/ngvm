# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""v0.39.1: from the internet, zone by zone: the passages the run keeps, the tree built from them, its drawing."""

import re
import xml.dom.minidom

import pytest

from verdict.assets.gaps import read_network, write_network
from verdict.service import netmap

from .guided_demo import Demo, tools
from .test_v0391_exposure import HELD, OPEN, _build


def _ways(inventory):
    return {(p["from"], p["to"]): (p["ports"], p["seen"]) for p in inventory.graph.network}


def test_the_passages_of_a_profile(tmp_path):
    inventory = _build(
        tmp_path,
        [("proxy01", "192.0.2.4"), ("mail", "192.0.2.140"), ("router01", "198.51.100.1")],
        [("proxy01", OPEN), ("mail", OPEN), ("router01", HELD)],
        published=[{"endpoint": "mail.example.org:443", "asset": "proxy01", "behind": ["mail"]}],
    )
    assert _ways(inventory) == {
        ("internet", "lan"): (["443/tcp"], False), ("internet", "wan"): ([], False),
        ("lan", "dc"): (["any port"], False), ("dc", "lan"): (["any port"], False)}  # fmt: skip


def test_a_front_no_source_saw_does_not_open_the_zone_behind_it(tmp_path):
    """v0.39.3: the mail server behind a proxy that is not in the inventory was drawn one hop from the internet."""
    behind = [{"endpoint": "mail.example.org:443", "asset": "proxy01", "behind": ["mail"]}]
    inventory = _build(tmp_path, [("mail", "192.0.2.140")], [("mail", OPEN)], published=behind)
    ways = _ways(inventory)
    assert ("internet", "dc") not in ways and ("internet", "lan") in ways and ("lan", "dc") in ways


def test_the_file_goes_back_and_forth(tmp_path):
    ways = [{"from": "internet", "to": "dmz", "ports": ["443"], "seen": True}]
    path = write_network(tmp_path / "network.json", "acme", ways)
    assert read_network(path, "acme") == ways and read_network(tmp_path / "none.json", "acme") == []
    with pytest.raises(ValueError):
        read_network(path, "other")


WAYS = [
    {"from": "internet", "to": "dmz", "ports": ["443/tcp"], "seen": True},
    {"from": "dmz", "to": "lan", "ports": [], "seen": False},
    {"from": "lan", "to": "dmz", "ports": [], "seen": False},  # a loop
    {"from": "lan", "to": "core", "ports": [], "seen": False},
    {"from": "dmz", "to": "core", "ports": ["22"], "seen": False},
    {"from": "ot", "to": "core", "ports": [], "seen": False},
]


def test_the_shortest_way_and_the_counts():
    got = netmap.build(WAYS, [("dmz", 2), ("lan", 3), ("lan", 0), ("core", 5), ("ot", 1), ("", 4)], "ACT")
    zones = {z["zone"]: z for z in got["zones"]}
    assert {z: v["from"] for z, v in zones.items()} == {"internet": "", "dmz": "internet", "lan": "dmz", "core": "dmz"}
    assert zones["internet"]["behind"] == zones["dmz"]["behind"] == 10 and zones["lan"]["assets"] == 2
    assert got["not_reached"] == [{"zone": "ot", "assets": 1, "findings": 1}]
    assert got["no_zone"] == {"assets": 1, "findings": 4}


def test_the_drawing():
    names = {"dmz": 2, "lan": 3, "core": 5}
    data = netmap.build(WAYS, list(names.items()), "ACT")
    drawn = netmap.svg(data)
    xml.dom.minidom.parseString(drawn)
    assert "<script" not in drawn and drawn.count("stroke-dasharray") == 2  # dmz was seen, the others declared
    bars = [float(h) for h in re.findall(r"<rect [^>]*height='([\d.]+)'", drawn)]
    assert bars[0] == bars[1] == 300.0 and sorted(bars[2:]) == [90.0, 150.0]
    many = netmap.build([{"from": "internet", "to": f"z{i:02}", "ports": []} for i in range(12)], [], "ACT")
    assert "+4 zones not drawn" in netmap.svg(many)
    hostile = netmap.svg(netmap.build([{"from": "internet", "to": "<b>&'", "ports": []}], [], "ACT"))
    xml.dom.minidom.parseString(hostile)


def test_nothing_from_the_internet_is_said():
    assert "no flow from the internet" in netmap.block(netmap.build([], [("lan", 3)], "ACT"))
    assert "<b>lan</b><br><span class='note'>3 ACT · 1 asset</span>" in netmap.block(
        netmap.build([], [("lan", 3)], "ACT")
    )
    assert netmap.block({}) == ""  # a run made before v0.39.1


def test_the_exposure_page_and_a_zone():
    t = tools(Demo())
    html = t.exposure_page("ada.lovelace@example.org", {})
    assert "From the internet, zone by zone" in html and "/exposure?zone=dmz#assets" in html
    html = t.exposure_page("ada.lovelace@example.org", {"zone": "data"})
    table = html.split("id='assets'")[1]
    assert "The assets of the zone data" in table and "db-01" in table and "gw-01" not in table
