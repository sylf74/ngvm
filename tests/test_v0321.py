# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""v0.32.1: the chokepoints of the attack paths, and the tickets grouped by chokepoint."""

from __future__ import annotations

import copy
import json

from detect.paths import PathsConfig
from detect.paths import fetch as fetch_paths
from dispatch import tickets as tk
from dispatch.rules import Rules
from ngvm.io import write_detection
from tests.test_v0200 import RULES, dec, dispatcher
from tests.test_v0320 import ZONES, _host, _internal, _profile
from verdict.assets.build import build_inventory
from verdict.triage import attack_path_reason

CHOKE = {"paths": 3, "targets": ["db01", "dc01"], "must_pass": ["db01"], "sources": ["ngvm"]}


def _two_entries(tmp_path, **extra):
    zones = copy.deepcopy(ZONES)
    profile = _profile(tmp_path, **zones, **extra)
    hosts = [_host("web01", "10.0.1.10"), _host("web02", "10.0.1.11"), _host("db01", "10.0.2.20")]
    return build_inventory(profile, [_internal(*hosts)])


def test_a_flow_every_path_takes_is_a_chokepoint(tmp_path) -> None:
    inv = _two_entries(tmp_path)
    assert len(inv.graph.attack_paths) == 2
    flows = [c for c in inv.graph.chokepoints if c["kind"] == "flow"]
    assert {c["flow"] for c in flows} == {"dmz -> app (8080/tcp)", "app -> lan (5432/tcp)"}
    assert all(c["paths"] == 2 and c["must_pass"] == ["db01"] for c in flows)
    # each entry is on one path only, and neither is on every path: not a chokepoint
    assert not any(c["kind"] == "asset" for c in inv.graph.chokepoints)
    web = next(a for a in inv.assets if a.name == "web01")
    assert web.chokepoint == {}
    assert inv.graph.from_dict(inv.graph.to_dict()).chokepoints == inv.graph.chokepoints


def test_a_pivot_of_every_imported_path_is_a_chokepoint(tmp_path) -> None:
    folder = tmp_path / "paths"
    folder.mkdir()
    nodes = [["pc01", "app01", "dc01"], ["pc02", "app01", "dc01"]]
    (folder / "p.json").write_text(json.dumps({"paths": [{"name": f"p{i}", "nodes": n} for i, n in enumerate(nodes)]}))
    d = fetch_paths(PathsConfig.from_dict({"folder": str(folder)}), "acme", log=print)
    write_detection(tmp_path / "paths.json", d)
    hosts = [_host("pc01", "10.0.9.1"), _host("pc02", "10.0.9.2"), _host("app01", "10.0.3.30")]
    inv = build_inventory(_profile(tmp_path), [_internal(*hosts), d])
    app = next(a for a in inv.assets if a.name == "app01")
    assert app.chokepoint == {"paths": 2, "targets": ["dc01"], "must_pass": ["dc01"], "sources": ["file"]}
    pc = next(a for a in inv.assets if a.name == "pc01")
    assert pc.chokepoint == {}
    assert attack_path_reason(app, "active").endswith(
        "exploit active, chokepoint of 2 paths, on every path to dc01: to check"
    )
    high = _profile(tmp_path, attack_paths={"chokepoint_min_paths": 3})
    assert build_inventory(high, [_internal(*hosts), d]).graph.chokepoints  # must-pass still counts


def _rules(**chokepoints):
    data = copy.deepcopy(RULES)
    data["tickets"]["chokepoints"] = chokepoints
    return Rules.from_dict(data)


def test_a_chokepoint_s_decisions_go_to_one_ticket_with_its_fixes(tmp_path) -> None:
    a, b = "host:web01.dmz", "host:db01.lan"
    items = [
        dec(1, a, "ACT", ["openssl 3.0.15"]),
        dec(2, a, "ATTEND", ["nginx 1.27.3"]),
        dec(3, a, "TRACK", ["curl 8.11"]),
        dec(4, b, "ACT", ["postgresql 16.6"]),
        dec(5, b, "ATTEND", ["postgresql 16.6"]),
    ]
    cards = {a: {"chokepoint": CHOKE}}
    d, tool = dispatcher(tmp_path, items, rules=_rules(group=True), cards=cards)
    d.process_run()
    assert {k for k, _, _ in tool.created} == {f"{a} / attack paths", f"{b} / postgresql 16.6"}
    t = d.store.get(f"{a} / attack paths")
    assert sorted(t.findings) == ["f1", "f2"] and t.chokepoint == CHOKE  # TRACK stays out
    assert tk.title(t) == "[NGVM ACT] web01: cut 3 attack paths, apply 2 fixes (2 CVEs)"
    text = tk.description(t)
    assert "on 3 attack paths to db01, dc01; on every path to db01" in text and "nginx 1.27.3" in text
    assert "<th>Fix</th>" in text
    assert sorted(d.store.get(f"{b} / postgresql 16.6").findings) == ["f4"]  # ATTEND not automatic


def test_without_grouping_a_chokepoint_s_ticket_says_so_and_open_tickets_keep_theirs(tmp_path) -> None:
    a = "host:web01.dmz"
    cards = {a: {"chokepoint": CHOKE}}
    d, tool = dispatcher(tmp_path, [dec(1, a, "ACT", ["openssl 3.0.15"])], cards=cards)
    d.process_run()
    t = d.store.get(f"{a} / openssl 3.0.15")
    assert t.chokepoint == CHOKE and "Chokepoint" in tk.description(t)
    # grouping switched on afterwards: f1 stays in its open ticket, the new one goes to the group
    items = [dec(1, a, "ACT", ["openssl 3.0.15"]), dec(2, a, "ATTEND", ["nginx 1.27.3"])]
    d2, tool2 = dispatcher(tmp_path, items, rules=_rules(group=True, levels=["ACT", "ATTEND"]), cards=cards)
    d2.process_run()
    assert sorted(d2.store.get(f"{a} / attack paths").findings) == ["f2"]
    assert sorted(d2.store.get(f"{a} / openssl 3.0.15").findings) == ["f1"]


def test_tickets_written_before_load_without_the_new_fields() -> None:
    t = tk.Ticket("k", "a", "a", "fix", "itsm")
    data = t.to_dict()
    data.pop("chokepoint")
    assert tk.Ticket.from_dict(data).chokepoint == {}
    assert Rules.from_dict(RULES).chokepoint_group is False
