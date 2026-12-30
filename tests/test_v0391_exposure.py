# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""v0.39.1: an exposure the client said (a rule) keeps its value and gets the path that agrees with it."""

import yaml

from ngvm.io import Detection
from ngvm.models import AssetObservation
from ngvm.profile import load_profile
from verdict.assets.build import build_inventory
from verdict.service import exposure, pathpages

DAY = "2026-12-29T22:00:00+00:00"
OPEN, HELD = {"exposure": "open"}, {"exposure": "controlled"}


def _build(tmp_path, hosts, rules, **profile):
    path = tmp_path / "client.yaml"
    path.write_text(yaml.safe_dump({
        "schema_version": 2, "client": {"id": "acme", "name": "Acme", "updated": "2026-12-29"},
        "defaults": {"exposure": "controlled"}, "assets": [],
        "zones": [{"id": "wan", "networks": ["198.51.100.0/24"], "open": True},
                  {"id": "lan", "networks": ["192.0.2.0/25"]}, {"id": "dc", "networks": ["192.0.2.128/25"]}],
        "flows": [{"from": "internet", "to": "lan", "ports": [443]}, {"from": "lan", "to": "dc"},
                  {"from": "dc", "to": "lan"}],
        "rules": [{"hostname": h, "set": s} for h, s in rules], **profile,
    }))  # fmt: skip
    seen = []
    for n, ip in hosts:
        ids = {"hostname": n, **({"ips": [ip]} if ip else {})}
        seen.append(AssetObservation(f"{n}.example.org", "host", "trivy", DAY, n, identifiers=ids))
    return build_inventory(load_profile(path), [Detection("acme", "trivy", seen, [])])


def _inventory(tmp_path, hosts, rules, **profile):
    inventory = _build(tmp_path, hosts, rules, **profile)
    return {a.name.split(".")[0]: a for a in inventory.assets}


def _way(asset):
    return [s["label"].split(".")[0] if s["kind"] == "host" else s["label"] for s in asset.exposure_path]


def test_a_rule_keeps_its_value_and_gets_the_way(tmp_path):
    got = _inventory(
        tmp_path,
        [("router01", "198.51.100.1"), ("web01", "192.0.2.4"), ("pc01", "192.0.2.9"), ("hyp01", "192.0.2.130")],
        [("router01", OPEN), ("web01", OPEN), ("pc01", HELD), ("hyp01", HELD)],
    )
    assert {n: a.attributes["exposure"].value for n, a in got.items()} == {
        "router01": "open", "web01": "open", "pc01": "controlled", "hyp01": "controlled"}  # fmt: skip
    assert {a.attributes["exposure"].source for a in got.values()} == {"rule"}
    assert _way(got["router01"]) == ["internet", "wan", "router01"]
    assert _way(got["web01"]) == ["internet", "lan", "web01"]
    assert _way(got["pc01"]) == ["dc", "lan", "pc01"]  # controlled: never drawn from the internet
    assert _way(got["hyp01"]) == ["lan", "dc", "hyp01"]
    assert got["hyp01"].exposure_path[1]["source"] == "flows/1"


def test_published_and_what_is_behind(tmp_path):
    got = _inventory(
        tmp_path,
        [("proxy01", "192.0.2.4"), ("mail", "192.0.2.140"), ("git", "192.0.2.141")],
        [("proxy01", OPEN), ("mail", OPEN), ("git", HELD)],
        published=[{"endpoint": "mail.example.org:443", "asset": "proxy01", "behind": ["mail"]}],
    )
    assert _way(got["proxy01"]) == ["internet", "mail.example.org:443", "proxy01"]
    assert _way(got["mail"]) == ["internet", "mail.example.org:443", "proxy01", "mail"]
    assert got["mail"].exposure_path[2]["node"] == got["proxy01"].id
    assert _way(got["git"]) == ["lan", "dc", "git"]


def test_nothing_known_is_said_not_called_an_assumption(tmp_path):
    rules = [("hyp01", HELD), ("srv01", {"exposure": "open"}), ("pc01", {"exposure": "small"})]
    got = _inventory(tmp_path, [("hyp01", ""), ("srv01", "192.0.2.150"), ("pc01", "192.0.2.9")], rules)
    assert [got[n].exposure_path for n in ("hyp01", "srv01", "pc01")] == [[], [], []]
    detail = {
        "asset": "host:hyp01",
        "name": "hyp01",
        "exposure": "controlled",
        "assumed": False,
        "zone": "",
        "path": [],
    }
    assert "Its zone is not known" in exposure._path(detail) and "assumption" not in exposure._path(detail)
    assert "A flow declared" in exposure._path({**detail, "zone": "dc"})
    assert "an assumption, not a proof" in exposure._path({**detail, "assumed": True})


def test_the_zone_of_a_rule_places_a_host_without_address(tmp_path):
    got = _inventory(tmp_path, [("hyp01", "")], [("hyp01", {"zone": "dc"}), ("hyp01", HELD)])
    assert _way(got["hyp01"]) == ["lan", "dc", "hyp01"]


def test_a_step_says_seen_or_declared():
    said = {s: pathpages._seen({"source": s}, "en") for s in ("flows/2", "published", "networks", "openvas")}
    assert said == {"flows/2": "declared: flows/2", "published": "declared: published",
                    "networks": "by its address", "openvas": "seen by openvas"}  # fmt: skip
