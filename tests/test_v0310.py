# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""v0.31.0: the Tenable connector, ServiceNow as a CMDB source and as a target of dispatch."""

from __future__ import annotations

import json
from types import SimpleNamespace

import httpx
import pytest
import yaml

from detect.servicenow import ServiceNowClient, ServiceNowConfig
from detect.servicenow import fetch as fetch_servicenow
from detect.tenable import TenableClient, TenableConfig, TenableError, acr_attribute, exploit_of
from detect.tenable import fetch as fetch_tenable
from ngvm.config import Settings
from ngvm.io import read_detection, write_detection
from ngvm.models import Assessed, Finding, FindingObservation, Match, VulnRecord
from ngvm.profile import load_profile
from verdict.assets.build import NOT_SCANS, build_inventory
from verdict.triage import CveInputs, Triage, scanner_disagreement, scanner_exploits

SEEN = "2026-11-29T08:00:00Z"


def _keys(tmp_path):
    (tmp_path / "ak").write_text("AK\n")
    (tmp_path / "sk").write_text("SK\n")
    return {"access_key_file": str(tmp_path / "ak"), "secret_key_file": str(tmp_path / "sk")}


# -- Tenable ---------------------------------------------------------------------------------------------
ASSETS = [
    {
        "id": "a-1",
        "fqdns": ["web01.corp.example.org"],
        "hostnames": ["WEB01"],
        "ipv4s": ["10.0.1.10"],
        "mac_addresses": ["00:50:56:AA:BB:CC"],
        "operating_systems": ["Microsoft Windows Server 2022"],
        "tags": [{"key": "Zone", "value": "DMZ"}, {"key": "Owner", "value": "web-team"}],
        "acr_score": 9,
        "exposure_score": 812,
        "sources": [{"name": "NESSUS_SCAN"}, {"name": "CROWDSTRIKE"}],
        "last_seen": SEEN,
    },
    {"id": "a-2", "hostnames": [], "ipv4s": ["10.0.2.20"], "acr_score": 3, "last_seen": SEEN},
    {"id": "a-3", "hostnames": [], "ipv4s": []},
]
VULNS = [
    {
        "asset": {"uuid": "a-1"},
        "severity": "critical",
        "state": "OPEN",
        "last_found": SEEN,
        "output": "Path              : C:\\Firefox\nInstalled version : 115.0\nFixed version     : 128.0",
        "plugin": {
            "id": 1001,
            "name": "Mozilla Firefox < 128.0",
            "cve": ["CVE-2024-1111", "CVE-2024-2222"],
            "has_patch": True,
            "exploited_by_malware": True,
            "vpr": {"score": 9.4, "drivers": {"exploit_code_maturity": "HIGH"}},
            "cvss3_vector": {"raw": "AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"},
        },
    },
    {
        "asset": {"uuid": "a-1"},
        "severity": "high",
        "state": "REOPENED",
        "output": "",
        "plugin": {
            "id": 1002,
            "name": "OpenSSL",
            "cve": ["CVE-2024-2222"],
            "exploit_available": True,
            "vpr": {"score": 6.7, "drivers": {"exploit_code_maturity": "POC"}},
        },
    },
    {
        "asset": {"uuid": "a-2"},
        "severity": "medium",
        "state": "OPEN",
        "plugin": {"id": 1003, "name": "SSL cert", "cve": []},
    },
    {
        "asset": {"uuid": "a-2"},
        "severity": "high",
        "state": "OPEN",
        "severity_modification_type": "ACCEPTED",
        "plugin": {"id": 1004, "name": "Accepted", "cve": ["CVE-2024-3333"]},
    },
    {"asset": {"uuid": "zz"}, "severity": "high", "state": "OPEN", "plugin": {"id": 1005, "cve": ["CVE-2024-4444"]}},
]


class FakeTenable:
    def __init__(self, ready_after=1):
        self.calls: list[httpx.Request] = []
        self.ready_after, self.polls = ready_after, 0

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        assert request.headers["X-ApiKeys"] == "accessKey=AK;secretKey=SK;"
        path = request.url.path
        if request.method == "POST":
            body = json.loads(request.content)
            if path == "/vulns/export":
                assert body["filters"]["state"] == ["OPEN", "REOPENED"] and "info" not in body["filters"]["severity"]
            return httpx.Response(200, json={"export_uuid": path.split("/")[1] + "-uuid"})
        if path.endswith("/status"):
            self.polls += 1
            done = self.polls > self.ready_after
            return httpx.Response(200, json={"status": "FINISHED" if done else "PROCESSING", "chunks_available": [1]})
        if path == "/assets/export/assets-uuid/chunks/1":
            return httpx.Response(200, json=ASSETS)
        if path == "/vulns/export/vulns-uuid/chunks/1":
            return httpx.Response(200, json=VULNS)
        raise AssertionError(path)


def _tenable(tmp_path, fake=None, **extra):
    cfg = TenableConfig.from_dict({**_keys(tmp_path), **extra})
    fake = fake or FakeTenable()
    return cfg, TenableClient(cfg, transport=httpx.MockTransport(fake), sleep=lambda s: None)


def test_the_assets_and_their_open_cves(tmp_path) -> None:
    api = FakeTenable()
    cfg, client = _tenable(tmp_path, api)
    d = fetch_tenable(cfg, "acme", client, log=print)
    web, db = d.observations
    assert web.ref == "asset:a-1" and web.identifiers["fqdn"] == "web01.corp.example.org" and web.name == "web01"
    assert web.identifiers["tags"] == ["tenable:Owner:web-team", "tenable:Zone:DMZ"]
    assert web.attributes == {
        "acr": "9 (calculated by Tenable)",
        "aes": "812",
        "tenable_sources": "CROWDSTRIKE, NESSUS_SCAN",
    }
    assert db.name == "10.0.2.20" and db.identifiers["ips"] == ["10.0.2.20"]
    by = {(f.asset_ref, f.cve_id): f for f in d.findings}
    assert set(by) == {("asset:a-1", "CVE-2024-1111"), ("asset:a-1", "CVE-2024-2222")}
    ff = by[("asset:a-1", "CVE-2024-1111")].observations[0]
    assert (ff.installed_version, ff.fixed_version, ff.exploit, ff.source_score) == (
        "115.0",
        "128.0",
        "malware",
        "VPR 9.4",
    )
    assert ff.cvss_vector.startswith("AV:N") and ff.source_status == "fixed"
    two = by[("asset:a-1", "CVE-2024-2222")]
    assert [o.exploit for o in two.observations] == ["malware", "public"]
    assert d.skipped == {
        "plugin without a CVE": 1,
        "risk accepted in Tenable": 1,
        "vulnerability of an unknown asset": 1,
    }
    assert {(r.method, r.url.path) for r in api.calls if r.method == "POST"} == {
        ("POST", "/assets/export"),
        ("POST", "/vulns/export"),
    }
    assert (
        read_detection(write_detection(tmp_path / "t.json", d))
        .findings[0]
        .observations[0]
        .source_score.startswith("VPR")
    )


def test_only_the_exports_are_posted_and_a_failed_export_stops(tmp_path) -> None:
    cfg, client = _tenable(tmp_path)
    with pytest.raises(TenableError, match="only starts exports"):
        client.request("POST", "/scans/1/launch")
    with pytest.raises(TenableError, match="read only"):
        client.request("DELETE", "/assets/a-1")

    def failed(request):
        if request.method == "POST":
            return httpx.Response(200, json={"export_uuid": "u"})
        return httpx.Response(200, json={"status": "ERROR"})

    cfg, client = _tenable(tmp_path, failed)
    with pytest.raises(TenableError, match="ended ERROR"):
        fetch_tenable(cfg, "acme", client, log=print)


def test_the_acr_says_who_set_it_and_the_exploit_flags_rank() -> None:
    assert acr_attribute(8, 6) == "8 (set by the client)" and acr_attribute(7, 7) == "7 (calculated by Tenable)"
    assert acr_attribute(None) == "" and acr_attribute(0) == ""
    assert exploit_of({"exploit_framework_metasploit": True}) == "verified"
    assert exploit_of({"vpr": {"drivers": {"exploit_code_maturity": "FUNCTIONAL"}}}) == "verified"
    assert exploit_of({"exploit_available": True}) == "public" and exploit_of({}) == ""


def test_tenable_one_reads_its_inventory_export(tmp_path) -> None:
    def one(request):
        path = request.url.path
        if request.method == "POST":
            body = json.loads(request.content)
            assert body["use_readable_name"] is False and body["file_format"] == "JSON"
            return httpx.Response(200, json={"export_id": "e-" + path.rsplit("/", 1)[1]})
        if path.endswith("/status"):
            return httpx.Response(200, json={"status": "FINISHED", "chunks_available": ["0"]})
        if path == "/api/v1/t1/inventory/export/e-assets/download/0":
            return httpx.Response(
                200,
                json=[
                    {
                        "asset_id": "x1",
                        "asset_name": "pc01.corp.example.org",
                        "ipv4_addresses": ["10.0.3.30"],
                        "acr": 8,
                        "acr_calculated": 5,
                        "sources": ["CrowdStrike"],
                        "tags": [{"category": "Site", "value": "Lyon"}],
                    }
                ],
            )
        if path == "/api/v1/t1/inventory/export/e-findings/download/0":
            return httpx.Response(
                200,
                json=[
                    {
                        "asset_id": "x1",
                        "cves": ["CVE-2024-5555"],
                        "severity": "High",
                        "state": "Active",
                        "product": "chrome",
                        "vpr_score": 8.1,
                        "exploit_maturity": "POC",
                        "source": "CrowdStrike",
                    },
                    {"asset_id": "x1", "cves": ["CVE-2024-6666"], "severity": "Low", "state": "Fixed"},
                ],
            )
        raise AssertionError(path)

    cfg, client = _tenable(tmp_path, one, api="one")
    d = fetch_tenable(cfg, "acme", client, log=print)
    (pc,) = d.observations
    assert pc.attributes["acr"] == "8 (set by the client)" and pc.identifiers["tags"] == ["tenable:Site:Lyon"]
    (f,) = d.findings
    assert f.cve_id == "CVE-2024-5555"
    assert f.observations[0].exploit == "public"
    assert "CrowdStrike" in f.observations[0].match.note


@pytest.mark.parametrize(
    "bad, message",
    [
        ({"api": "sc"}, "api"),
        ({"severities": ["info"]}, "severities"),
        ({"url": "http://t"}, "https"),
        ({"one_fields": {"nope": "x"}}, "one_fields"),
        ({"key": "x"}, "unknown keys"),
    ],
)
def test_tenable_settings_are_checked(tmp_path, bad, message) -> None:
    with pytest.raises(ValueError, match=message):
        TenableConfig.from_dict({**_keys(tmp_path), **bad})


# -- what the stages do with Tenable -------------------------------------------------------------------
def _profile(tmp_path, **extra):
    data = {
        "schema_version": 2,
        "client": {"id": "acme", "name": "ACME", "updated": "2026-11-29"},
        "defaults": {"exposure": "controlled"},
        "assets": [],
        "rules": [],
        **extra,
    }
    (tmp_path / "client.yaml").write_text(yaml.safe_dump(data))
    return load_profile(tmp_path / "client.yaml")


def test_the_acr_through_the_profile_s_thresholds_and_tenable_is_a_scan(tmp_path) -> None:
    profile = _profile(
        tmp_path,
        acr={"essential": 8, "support": 5},
        rules=[{"description": "dmz", "tag": "tenable:Zone:DMZ", "set": {"exposure": "open"}}],
    )
    cfg, client = _tenable(tmp_path, FakeTenable())
    inv = build_inventory(profile, [fetch_tenable(cfg, "acme", client, log=print)])
    web = next(a for a in inv.assets if a.name == "web01")
    db = next(a for a in inv.assets if a.name == "10.0.2.20")
    m = web.attributes["mission_prevalence"]
    assert (m.value, m.source, m.note) == ("essential", "tenable", "ACR 9 (calculated by Tenable) >= 8")
    assert db.attributes["mission_prevalence"].value == "minimal" and web.attributes["exposure"].value == "open"
    assert "tenable" not in NOT_SCANS and set(web.scans) == {"tenable"}
    assert _profile(tmp_path).acr == {}


def _record(cve):
    return VulnRecord(
        cve_id=cve,
        state="PUBLISHED",
        published=None,
        description="",
        cwes=[],
        cvss=[],
        affected=[],
        adp_ssvc=None,
        adp_kev=None,
        references=[],
    )


def _finding(cve, exploit="", score=""):
    fo = FindingObservation("tenable", SEEN, Match("scanner", "", "x", 1.0, ""), exploit=exploit, source_score=score)
    return Finding(f"acme:a:{cve}", "acme", "a", cve, "affected", [], [fo])


def test_malware_is_active_and_a_high_vpr_against_track_is_reviewed() -> None:
    triage = Triage(Settings())
    exploits = scanner_exploits([_finding("CVE-2099-0001", "public"), _finding("CVE-2099-0001", "malware")])
    assert exploits == {"CVE-2099-0001": ("malware", "tenable")}
    none = CveInputs(
        _record("CVE-2099-0001"),
        Assessed("none", "default"),
        Assessed("no", "default"),
        Assessed("partial", "default"),
        ["no CISA assessment of the exploitation"],
    )
    raised = triage.with_exploit(none, exploits["CVE-2099-0001"])
    assert (raised.exploitation.value, raised.exploitation.source) == ("active", "tenable")
    assert raised.review_reasons == [] and none.exploitation.value == "none"
    assert scanner_disagreement(_finding("CVE-2099-0002", score="VPR 9.4"), "TRACK").startswith("tenable: VPR 9.4")
    assert scanner_disagreement(_finding("CVE-2099-0002", score="VPR 9.4"), "ATTEND") == ""
    assert scanner_disagreement(_finding("CVE-2099-0002", score="VPR 6.1"), "TRACK") == ""


# -- ServiceNow, the CMDB --------------------------------------------------------------------------------
def _dv(value, display=None):
    return {"value": value, "display_value": display if display is not None else value}


CIS = {
    "cmdb_ci_server": [
        {
            "sys_id": _dv("s1"),
            "name": _dv("srv01"),
            "fqdn": _dv(""),
            "dns_domain": _dv("corp.example.org"),
            "ip_address": _dv("10.0.5.5"),
            "mac_address": _dv("00:50:56:11:22:33"),
            "serial_number": _dv("VMW-123"),
            "sys_class_name": _dv("cmdb_ci_linux_server", "Linux Server"),
            "install_status": _dv("1", "Installed"),
            "busines_criticality": _dv("1 - most critical"),
            "assignment_group": _dv("g1", "Linux Ops"),
            "company": _dv("c1", "ACME"),
            "os": _dv("Linux Red Hat"),
            "os_version": _dv("9.4"),
            "short_description": _dv("Billing database"),
        },
        {
            "sys_id": _dv("s2"),
            "name": _dv("old01"),
            "install_status": _dv("7", "Retired"),
            "sys_class_name": _dv("cmdb_ci_server"),
        },
        {"sys_id": _dv("s3"), "name": _dv(""), "install_status": _dv("1")},
    ],
    "cmdb_ci_computer": [],
}


def test_the_cis_of_servicenow_as_cmdb_observations(tmp_path) -> None:
    calls = []

    def sn(request):
        calls.append(request)
        assert request.method == "GET" and request.headers["Authorization"].startswith("Basic ")
        table = request.url.path.rsplit("/", 1)[1]
        assert request.url.params["sysparm_display_value"] == "all"
        assert "install_status!=7" in request.url.params["sysparm_query"]
        return httpx.Response(200, json={"result": CIS[table]})

    (tmp_path / "pw").write_text("pw")
    cfg = ServiceNowConfig.from_dict(
        {
            "url": "https://acme.service-now.com",
            "user": "ngvm-cmdb",
            "secret_file": str(tmp_path / "pw"),
            "classes": ["cmdb_ci_server", "cmdb_ci_computer"],
        }
    )
    d = fetch_servicenow(cfg, "acme", ServiceNowClient(cfg, transport=httpx.MockTransport(sn)), log=print)
    (srv,) = d.observations
    assert srv.source == "cmdb" and srv.ref == "cmdb_ci_linux_server::s1"
    assert srv.identifiers["fqdn"] == "srv01.corp.example.org" and srv.identifiers["ips"] == ["10.0.5.5"]
    assert srv.identifiers["cmdb"]["class"] == "cmdb_ci_linux_server" and srv.identifiers["cmdb"]["key"] == "s1"
    assert srv.attributes == {"mission_prevalence": "essential", "owner": "Linux Ops"} and srv.os == "Linux Red Hat 9.4"
    assert d.skipped == {"retired item": 1, "item without a name": 1}


@pytest.mark.parametrize(
    "bad, message",
    [
        ({"user": "u", "client_id": "c"}, "one"),
        ({}, "one"),
        ({"user": "u", "classes": ["Server"]}, "classes"),
        ({"user": "u", "url": "http://x"}, "https"),
        ({"user": "u", "criticality": {"1 - most critical": "high"}}, "criticality"),
    ],
)
def test_servicenow_settings_are_checked(tmp_path, bad, message) -> None:
    with pytest.raises(ValueError, match=message):
        ServiceNowConfig.from_dict({"url": "https://acme.service-now.com", "secret_file": "pw", **bad})


# -- ServiceNow, the tickets -------------------------------------------------------------------------------
class FakeIncidents:
    def __init__(self):
        self.calls: list[httpx.Request] = []
        self.records: dict[str, dict] = {}

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        path = request.url.path.removeprefix("/api/now/table/")
        if request.method == "GET" and path == "incident":
            q = request.url.params["sysparm_query"]
            found = [r for r in self.records.values() if f"correlation_id={r['correlation_id']}" == q]
            return httpx.Response(200, json={"result": found[:1]})
        if request.method == "GET" and path in ("sys_user", "sys_user_group"):
            q = request.url.params["sysparm_query"]
            n = 1 if "ngvm" in q or "Linux Ops" in q else 0
            return httpx.Response(200, json={"result": [{"sys_id": "x"}] * n})
        if request.method == "POST":
            body = json.loads(request.content)
            sid = f"inc{len(self.records) + 1}"
            self.records[sid] = {**body, "sys_id": sid, "number": f"INC00{len(self.records) + 1}", "state": "1"}
            return httpx.Response(201, json={"result": self.records[sid]})
        table, sid = path.split("/")
        if sid not in self.records:
            return httpx.Response(404, json={"error": {"message": "No Record found"}})
        if request.method == "PATCH":
            self.records[sid].update(json.loads(request.content))
            return httpx.Response(200, json={"result": {"sys_id": sid}})
        return httpx.Response(200, json={"result": self.records[sid]})


def _connector(fake, **settings):
    from dispatch.connectors.servicenow import ServiceNowConnector
    from dispatch.rules import Target

    s = {
        "url": "https://acme.service-now.com",
        "user": "ngvm-itsm",
        "caller": "ngvm-itsm",
        "assignment_group": "Linux Ops",
        "due_field": "due_date",
        **settings,
    }
    return ServiceNowConnector(Target("itsm", "servicenow", s), "pw", transport=httpx.MockTransport(fake))


def _ticket(**extra):
    return SimpleNamespace(
        key="acme:srv01:openssl",
        priority="",
        level="ACT",
        due="2026-12-02T00:00:00Z",
        cmdb={"class": "cmdb_ci_linux_server", "key": "s1"},
        **extra,
    )


def test_a_ticket_in_servicenow_from_create_to_resolve(tmp_path) -> None:
    from dispatch.connectors import CLOSED, GONE, WORKING, External

    fake = FakeIncidents()
    c = _connector(fake)
    text = (
        "<p>Fix <b>openssl</b> on srv01</p><table><tr><th>CVE</th><th>Level</th></tr>"
        "<tr><td>CVE-2024-2222</td><td>ACT</td></tr></table>"
    )
    ext = c.create(_ticket(), text, "[NGVM] srv01: openssl")
    record = fake.records["inc1"]
    assert ext.ref == "incident::inc1" and "sys_id%3Dinc1" in ext.url and ext.status == "1 INC001"
    assert record["cmdb_ci"] == "s1"
    assert record["assignment_group"] == "Linux Ops"
    assert record["caller_id"] == "ngvm-itsm"
    assert (record["impact"], record["urgency"]) == ("1", "1") and record["due_date"] == "2026-12-02 00:00:00"
    assert record["correlation_id"] == "ngvm:acme:srv01:openssl" and "CVE | Level" in record["description"]
    assert "<" not in record["description"]
    assert c.create(_ticket(), text, "again").ref == ext.ref and len(fake.records) == 1  # found by correlation_id
    assert c.check() == ""
    assert c.status(ext) == ("1", WORKING)
    c.comment(ext, "<p>still seen</p>")
    assert fake.records["inc1"]["work_notes"] == "still seen"
    c.resolve(ext, "<p>fixed, verified by a scan</p>")
    assert fake.records["inc1"]["state"] == "6" and fake.records["inc1"]["close_code"] == "Solution provided"
    assert c.status(ext) == ("6", CLOSED)
    c.reopen(ext, "<p>seen again</p>")
    assert fake.records["inc1"]["state"] == "2"
    assert c.status(External("incident::gone")) == ("", GONE)
    assert all(r.method in ("GET", "POST", "PATCH") for r in fake.calls)


def test_a_wrong_caller_or_group_is_said_before_any_ticket() -> None:
    assert "no user 'nobody'" in _connector(FakeIncidents(), caller="nobody").check()
    assert "no group 'Nope'" in _connector(FakeIncidents(), assignment_group="Nope").check()


def test_dispatch_yaml_takes_a_servicenow_target_and_makes_its_connector(tmp_path) -> None:
    from dispatch.connectors import make
    from dispatch.connectors.servicenow import ServiceNowConnector
    from dispatch.rules import load_rules

    (tmp_path / "dispatch.yaml").write_text(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "mode": "dry-run",
                "targets": {
                    "itsm": {
                        "type": "servicenow",
                        "url": "https://acme.service-now.com",
                        "user": "ngvm-itsm",
                        "assignment_group": "Linux Ops",
                        "resolve": {"state": 6, "close_code": "Resolved by change"},
                    }
                },
                "tickets": {"target": "itsm", "automatic": "none"},
            }
        )
    )
    rules = load_rules(tmp_path / "dispatch.yaml")
    (tmp_path / "dispatch-itsm").write_text("pw")
    connector = make(rules.targets["itsm"], tmp_path)
    assert isinstance(connector, ServiceNowConnector) and connector.close_code == "Resolved by change"
    bad = {"schema_version": 1, "targets": {"itsm": {"type": "servicenow", "url": "https://x.service-now.com"}}}
    (tmp_path / "bad.yaml").write_text(yaml.safe_dump(bad))
    with pytest.raises(Exception):  # noqa: B017 - neither user nor client_id
        load_rules(tmp_path / "bad.yaml")


# -- the collector and the questionnaire --------------------------------------------------------------
def test_the_collector_reads_tenable_and_servicenow(tmp_path) -> None:
    from detect.agent import ServiceNowCmdbConnector, TenableConnector, load_config

    (tmp_path / "token").write_text("t")
    (tmp_path / "collector.yaml").write_text(
        "collector: cloud\ntenant: acme\nservice: https://detect.example.org\n"
        f"token_file: {tmp_path / 'token'}\nconnectors:\n"
        "  - {name: sn, type: servicenow, url: 'https://acme.service-now.com', user: ngvm-cmdb, secret_file: /x}\n"
        "  - {name: tvm, type: tenable, access_key_file: /a, secret_key_file: /b, api: one}\n"
    )
    sn, tvm = load_config(tmp_path / "collector.yaml").connectors
    assert isinstance(sn, ServiceNowCmdbConnector) and isinstance(tvm, TenableConnector) and tvm.config.api == "one"


def test_the_questionnaire_writes_both_connectors_and_a_servicenow_target() -> None:
    from ngvm.tenant import CONNECTORS, collector_files_commands, connectors_yaml, dispatch_yaml

    a = {"tenant": {"id": "acme"}}
    c = {
        "name": "cloud",
        "vm": "collector04.example.org",
        "instance": False,
        "connectors": ["servicenow", "tenable"],
        "servicenow": {"url": "https://acme.service-now.com", "user": "ngvm-cmdb", "query": "company.name=ACME"},
        "tenable": {"url": "https://cloud.tenable.com", "api": "vm"},
    }
    sn, tvm = [json.loads(line[4:]) for line in connectors_yaml(a, c).splitlines()[1:]]
    assert sn["type"] == "servicenow"
    assert sn["query"] == "company.name=ACME"
    assert sn["secret_file"].endswith("servicenow-password")
    assert tvm["access_key_file"].endswith("tenable-access-key")
    assert tvm["secret_key_file"].endswith("tenable-secret-key")
    assert len([x for x in collector_files_commands(a, c) if "read -rs" in x]) == 3
    assert CONNECTORS["tenable"]["sources"] == ["tenable"] and CONNECTORS["servicenow"]["sources"] == ["cmdb"]
    d = {
        "dispatch": {
            "tool": "servicenow",
            "url": "https://acme.service-now.com",
            "user": "ngvm-itsm",
            "caller": "ngvm-itsm",
            "assignment_group": "Linux Ops",
            "automatic": "none",
        }
    }
    doc = yaml.safe_load(dispatch_yaml(d))
    assert doc["targets"]["itsm"]["type"] == "servicenow" and doc["targets"]["itsm"]["assignment_group"] == "Linux Ops"
