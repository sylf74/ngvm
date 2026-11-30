# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""v0.32.0: external observers (EASM), exposure asserted by a configuration (CSPM), attack paths."""

from __future__ import annotations

import json

import httpx
import pytest
import yaml

from detect.cspm import CspmConfig
from detect.cspm import fetch as fetch_cspm
from detect.easm import AsmClient, EasmConfig
from detect.easm import fetch as fetch_easm
from detect.paths import PathsConfig, paths_of_graph
from detect.paths import fetch as fetch_paths
from detect.tabular import Columns, read_rows
from ngvm.io import Detection, write_detection
from ngvm.models import AssetObservation
from ngvm.profile import load_profile
from verdict.assets.build import NOT_SCANS, build_inventory
from verdict.triage import attack_path_reason

SEEN = "2026-11-29T08:00:00Z"


def _profile(tmp_path, **extra):
    data = {
        "schema_version": 2,
        "client": {"id": "acme", "name": "ACME", "updated": "2026-11-30"},
        "defaults": {"exposure": "controlled"},
        "assets": [],
        "rules": [],
        **extra,
    }
    (tmp_path / "client.yaml").write_text(yaml.safe_dump(data))
    return load_profile(tmp_path / "client.yaml")


def _host(name, ip, source="trivy", **attrs):
    ids = {"hostname": name, "fqdn": f"{name}.corp.example.org", "ips": [ip]}
    return AssetObservation(f"{source}:{name}", "host", source, SEEN, name, "", ids, dict(attrs), None)


def _internal(*hosts):
    return Detection("acme", "trivy", list(hosts), [])


# -- the exports ----------------------------------------------------------------------------------------
def test_exports_in_csv_with_semicolons_and_in_nested_json(tmp_path) -> None:
    (tmp_path / "a.csv").write_text("Host Name;IP Address;Open Ports\nwww.acme.example;203.0.113.10;443,80\n")
    (tmp_path / "b.json").write_text(
        json.dumps({"data": [{"bd": {"original_hostname": "x"}, "ports": [{"port": 22}]}]})
    )
    rows = read_rows(tmp_path / "a.csv")
    cols = Columns({"host": ("hostname", "host"), "ports": ("open ports",)})
    assert cols.text(rows[0], "host") == "www.acme.example" and cols.text(rows[0], "ports") == "443,80"
    assert read_rows(tmp_path / "b.json")[0]["ports"] == [{"port": 22}]
    with pytest.raises(ValueError, match="unknown fields"):
        Columns({"host": ("h",)}, {"nope": "x"})


# -- EASM ------------------------------------------------------------------------------------------
def _easm_export(tmp_path, rows):
    folder = tmp_path / "easm"
    folder.mkdir(exist_ok=True)
    (folder / "export.json").write_text(json.dumps(rows))
    return EasmConfig.from_dict({"folder": str(folder), "observer": "ShadowMap"})


ROWS = [
    {"hostname": "portal.acme.example", "ip": "203.0.113.10", "ports": [443, "8443/tcp"], "last seen": "2026-11-28"},
    {"hostname": "forgotten.acme.example", "ip": "203.0.113.99", "ports": "22"},
    {"hostname": "not a host!", "ip": ""},
]


def test_what_an_easm_sees_from_the_internet(tmp_path) -> None:
    d = fetch_easm(_easm_export(tmp_path, ROWS), "acme", log=print)
    forgotten, portal = d.observations
    assert portal.source == "easm" and portal.identifiers == {"fqdn": "portal.acme.example", "ips": ["203.0.113.10"]}
    assert [s["port"] for s in portal.services] == ["443/tcp", "8443/tcp"]
    assert portal.services[0]["evidence"] == "seen open by ShadowMap on 2026-11-28"
    assert portal.services[0]["from_zone"] == "internet" and portal.attributes["observer"] == "ShadowMap"
    assert forgotten.services[0]["port"] == "22/tcp" and d.skipped == {"row without a name or an address": 1}
    write_detection(tmp_path / "easm.json", d)  # schema-checked
    assert {"easm", "cspm", "paths"} <= NOT_SCANS


def test_an_easm_host_is_the_published_asset_or_an_unlisted_gap(tmp_path) -> None:
    profile = _profile(tmp_path, published=[{"endpoint": "portal.acme.example", "asset": "web01"}])
    easm = fetch_easm(_easm_export(tmp_path, ROWS), "acme", log=print)
    inv = build_inventory(profile, [_internal(_host("web01", "10.0.1.10")), easm])
    web = next(a for a in inv.assets if a.name == "web01")
    exposure = web.attributes["exposure"]
    assert (exposure.value, exposure.source) == ("open", "external-scan")
    assert exposure.note == "seen from the internet by ShadowMap at portal.acme.example"
    gap = next(g for g in inv.exposure_gaps if g["kind"] == "unlisted")
    assert "203.0.113.99" in gap["detail"]
    assert web.scans == {"trivy": SEEN}


def test_tenable_asm_s_inventory_by_pages(tmp_path) -> None:
    (tmp_path / "key").write_text("k")
    pages = [
        [
            {
                "id": f"a{i}",
                "bd.original_hostname": f"h{i}.acme.example",
                "bd.ip_address": f"203.0.113.{i}",
                "ports.ports": [443],
            }
            for i in range(1, 3)
        ],
        [],
    ]
    calls = []

    def asm(request):
        calls.append(request)
        assert request.method == "POST" and request.url.path == "/api/1.0/inventory"
        assert request.headers["Authorization"] == "k"
        return httpx.Response(200, json={"assets": pages[len(calls) - 1], "total": 2})

    cfg = EasmConfig.from_dict({"input": "tenable-asm", "api_key_file": str(tmp_path / "key"), "page_size": 2})
    d = fetch_easm(cfg, "acme", AsmClient(cfg, transport=httpx.MockTransport(asm)), log=print)
    assert [o.identifiers["fqdn"] for o in d.observations] == ["h1.acme.example", "h2.acme.example"]
    assert calls[1].url.params["after"] == "a2" and d.observations[0].attributes["observer"] == "Tenable ASM"


def test_easm_without_export_reads_nothing(tmp_path) -> None:
    (tmp_path / "empty").mkdir()
    d = fetch_easm(EasmConfig.from_dict({"folder": str(tmp_path / "empty")}), "acme", log=print)
    assert d.observations == [] and d.skipped == {"no export": 1}


# -- CSPM ------------------------------------------------------------------------------------------------
def _cspm(tmp_path, rows):
    folder = tmp_path / "cspm"
    folder.mkdir(exist_ok=True)
    lines = ["Resource Name,Public IP,Port,Rule,Finding,Account"] + [",".join(r) for r in rows]
    (folder / "findings.csv").write_text("\n".join(lines) + "\n")
    return CspmConfig.from_dict({"folder": str(folder), "observer": "Tenable Cloud Security"})


def test_a_configuration_opens_the_asset_with_its_proof(tmp_path) -> None:
    rows = [
        ("db01", "10.0.2.20", "5432", "sg-0a1b allows 0.0.0.0/0", "Publicly accessible database", "prod-123"),
        ("bucket-logs", "", "", "bucket policy Principal *", "Public bucket", "prod-123"),
        ("app02", "10.0.3.30", "443", "nsg-app", "Encryption at rest disabled", "prod-123"),
    ]
    d = fetch_cspm(_cspm(tmp_path, rows), "acme", log=print)
    assert [o.name for o in d.observations] == ["bucket-logs", "db01"] and d.skipped == {"not a public exposure": 1}
    db = next(o for o in d.observations if o.name == "db01")
    assert db.services == [
        {
            "port": "5432/tcp",
            "view": "config",
            "from_zone": "internet",
            "evidence": "sg-0a1b allows 0.0.0.0/0 (Tenable Cloud Security, prod-123)",
        }
    ]
    write_detection(tmp_path / "cspm.json", d)
    rule = {"description": "databases", "hostname": "db*", "set": {"exposure": "controlled"}}
    inv = build_inventory(_profile(tmp_path, rules=[rule]), [_internal(_host("db01", "10.0.2.20")), d])
    asset = next(a for a in inv.assets if a.name == "db01")
    e = asset.attributes["exposure"]
    assert (e.value, e.source) == ("open", "configuration") and e.note.startswith("5432/tcp open to the internet by")
    assert [s["node"] for s in asset.exposure_path] == ["internet", f"service:{asset.id}:5432/tcp", asset.id]
    assert any(g["kind"] == "declared-not-open" and g["asset"] == asset.id for g in inv.exposure_gaps)
    bucket = next(a for a in inv.assets if a.name == "bucket-logs")
    assert bucket.attributes["exposure"].note.startswith("every port open to the internet by configuration")


# -- attack paths ----------------------------------------------------------------------------------------
ZONES = {
    "zones": [
        {"id": "dmz", "networks": ["10.0.1.0/24"]},
        {"id": "app", "networks": ["10.0.3.0/24"]},
        {"id": "lan", "networks": ["10.0.2.0/24"]},
    ],
    "flows": [{"from": "dmz", "to": "app", "ports": ["8080/tcp"]}, {"from": "app", "to": "lan", "ports": ["5432/tcp"]}],
    "rules": [
        {"description": "dmz", "ip": "10.0.1.0/24", "set": {"exposure": "open"}},
        {"description": "db", "hostname": "db*", "set": {"mission_prevalence": "essential"}},
    ],
}


def test_ngvm_computes_the_network_pivots_to_the_critical_assets(tmp_path) -> None:
    profile = _profile(tmp_path, **ZONES, attack_paths={"raise_mission": True})
    hosts = [_host("web01", "10.0.1.10"), _host("app01", "10.0.3.30"), _host("db01", "10.0.2.20")]
    inv = build_inventory(profile, [_internal(*hosts)])
    web, db = (next(a for a in inv.assets if a.name == n) for n in ("web01", "db01"))
    (path,) = inv.graph.attack_paths
    assert path["name"] == "web01 to db01" and path["zones"] == ["dmz", "app", "lan"]
    assert path["via"] == ["dmz -> app (8080/tcp)", "app -> lan (5432/tcp)"] and path["source"] == "ngvm"
    assert web.attack_paths[0]["role"] == "entry" and db.attack_paths[0]["role"] == "target"
    m = web.attributes["mission_prevalence"]
    assert (m.value, m.source) == ("essential", "attack-path") and "entry of the attack path web01 to db01" in m.note
    assert attack_path_reason(web, "active").startswith("entry of the attack path web01 to db01 (ngvm), exploit active")
    assert attack_path_reason(web, "none") == "" and attack_path_reason(db, "poc") == ""


def test_without_raise_mission_the_entry_keeps_its_mission_and_no_flow_no_path(tmp_path) -> None:
    profile = _profile(tmp_path, **ZONES)
    inv = build_inventory(profile, [_internal(_host("web01", "10.0.1.10"), _host("db01", "10.0.2.20"))])
    web = next(a for a in inv.assets if a.name == "web01")
    assert web.attributes["mission_prevalence"].source != "attack-path" and inv.graph.attack_paths
    zones = {**ZONES, "flows": []}
    inv = build_inventory(
        _profile(tmp_path, **zones), [_internal(_host("web01", "10.0.1.10"), _host("db01", "10.0.2.20"))]
    )
    assert inv.graph.attack_paths == []
    off = _profile(tmp_path, **ZONES, attack_paths={"computed": False})
    assert (
        build_inventory(off, [_internal(_host("web01", "10.0.1.10"), _host("db01", "10.0.2.20"))]).graph.attack_paths
        == []
    )


def test_paths_read_from_a_file_land_on_the_assets(tmp_path) -> None:
    folder = tmp_path / "paths"
    folder.mkdir()
    (folder / "paths.json").write_text(
        json.dumps(
            {
                "paths": [
                    {"name": "Kerberoast to DA", "score": 9.1, "nodes": ["pc01.corp.example.org", "10.0.3.30", "dc01"]}
                ]
            }
        )
    )
    cfg = PathsConfig.from_dict({"folder": str(folder)})
    d = fetch_paths(cfg, "acme", log=print)
    assert {o.name for o in d.observations} == {"pc01", "10.0.3.30", "dc01"}
    write_detection(tmp_path / "paths.json", d)
    inv = build_inventory(_profile(tmp_path), [_internal(_host("pc01", "10.0.9.9"), _host("app01", "10.0.3.30")), d])
    pc = next(a for a in inv.assets if a.name == "pc01")
    app = next(a for a in inv.assets if a.name == "app01")
    assert (pc.attack_paths[0]["role"], pc.attack_paths[0]["score"], pc.attack_paths[0]["target"]) == (
        "entry",
        "9.1",
        "dc01",
    )
    assert app.attack_paths[0]["role"] == "pivot" and app.attack_paths[0]["position"] == 2
    assert "paths" not in pc.scans


def test_bloodhound_s_graph_as_paths_and_its_query_only_reads(tmp_path) -> None:
    graph = {
        "nodes": {
            "1": {"kind": "Computer", "properties": {"name": "PC01.CORP.EXAMPLE.ORG"}},
            "2": {"kind": "User", "properties": {"name": "ALICE@CORP.EXAMPLE.ORG"}},
            "3": {"kind": "Computer", "properties": {"name": "SRV02.CORP.EXAMPLE.ORG"}},
            "4": {
                "kind": "Group",
                "properties": {"name": "DOMAIN ADMINS@CORP.EXAMPLE.ORG", "system_tags": "admin_tier_0"},
            },
        },
        "edges": [
            {"source": "1", "target": "2", "kind": "HasSession"},
            {"source": "2", "target": "3", "kind": "AdminTo"},
            {"source": "3", "target": "4", "kind": "HasSession"},
        ],
    }
    paths = paths_of_graph(graph)
    assert [p.nodes for p in paths][0] == [
        "PC01.CORP.EXAMPLE.ORG",
        "SRV02.CORP.EXAMPLE.ORG",
        "DOMAIN ADMINS@CORP.EXAMPLE.ORG",
    ]
    with pytest.raises(ValueError, match="only read"):
        PathsConfig.from_dict(
            {
                "input": "bloodhound",
                "url": "https://bh.example.org",
                "user": "u",
                "secret_file": "s",
                "query": "MATCH (n) DETACH DELETE n",
            }
        )

    (tmp_path / "s").write_text("pw")
    calls = []

    def bh(request):
        calls.append(request)
        if request.url.path == "/api/v2/login":
            assert json.loads(request.content)["login_method"] == "secret"
            return httpx.Response(200, json={"data": {"session_token": "jwt"}})
        assert (
            request.headers["Authorization"] == "Bearer jwt" and "shortestPath" in json.loads(request.content)["query"]
        )
        return httpx.Response(200, json={"data": graph})

    cfg = PathsConfig.from_dict(
        {"input": "bloodhound", "url": "https://bh.example.org", "user": "ngvm", "secret_file": str(tmp_path / "s")}
    )
    d = fetch_paths(cfg, "acme", transport=httpx.MockTransport(bh), log=print)
    assert {o.name for o in d.observations} == {"pc01", "srv02"} and d.skipped == {"node not a host": 2}


def test_tenable_one_apa_paths(tmp_path) -> None:
    (tmp_path / "ak").write_text("A")
    (tmp_path / "sk").write_text("S")

    def apa(request):
        assert request.url.path == "/api/v1/t1/apa/top-attack-paths/search"
        return httpx.Response(
            200,
            json={
                "data": [
                    {
                        "name": "Path 1",
                        "path_priority": 8.7,
                        "nodes": [{"name": "web01"}, {"fqdn": "db01.corp.example.org"}],
                    }
                ]
            },
        )

    cfg = PathsConfig.from_dict(
        {"input": "tenable-apa", "access_key_file": str(tmp_path / "ak"), "secret_key_file": str(tmp_path / "sk")}
    )
    d = fetch_paths(cfg, "acme", transport=httpx.MockTransport(apa), log=print)
    roles = {o.name: json.loads(o.attributes["attack_paths"])[0]["role"] for o in d.observations}
    assert roles == {"web01": "entry", "db01": "target"}


# -- the collector and the profile --------------------------------------------------------------------
def test_the_collector_reads_the_three_and_the_profile_takes_attack_paths(tmp_path) -> None:
    from detect.agent import ExportConnector, load_config

    (tmp_path / "token").write_text("t")
    (tmp_path / "collector.yaml").write_text(
        "collector: cloud\ntenant: acme\nservice: https://detect.example.org\n"
        f"token_file: {tmp_path / 'token'}\nconnectors:\n"
        "  - {name: surface, type: easm, folder: /var/lib/ngvm/import/easm}\n"
        "  - {name: posture, type: cspm, folder: /var/lib/ngvm/import/cspm}\n"
        "  - {name: ad, type: paths, input: files, folder: /var/lib/ngvm/import/paths}\n"
    )
    kinds = [c.kind for c in load_config(tmp_path / "collector.yaml").connectors]
    assert kinds == ["easm", "cspm", "paths"] and all(
        isinstance(c, ExportConnector) for c in load_config(tmp_path / "collector.yaml").connectors
    )
    assert (
        _profile(tmp_path, attack_paths={"raise_mission": True, "max_per_target": 2}).attack_paths["max_per_target"]
        == 2
    )
