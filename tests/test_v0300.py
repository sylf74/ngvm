# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""v0.30.0: the Microsoft Sentinel and Defender Vulnerability Management connectors."""

from __future__ import annotations

import json
from urllib.parse import parse_qs

import httpx
import pytest
import yaml

from detect.azure import AzureError, EntraApp, Tokens
from detect.defender import DefenderClient, DefenderConfig, DefenderError
from detect.defender import fetch as fetch_defender
from detect.sentinel import SentinelClient, SentinelConfig, SentinelError, q_exposure, q_software
from detect.sentinel import fetch as fetch_sentinel
from ngvm.config import Settings
from ngvm.io import Detection, read_detection, write_detection
from ngvm.models import Assessed, AssetObservation, Finding, FindingObservation, Match, VulnRecord
from ngvm.profile import load_profile
from verdict.assets.build import NOT_SCANS, build_inventory
from verdict.triage import CveInputs, Triage, scanner_exploits

TENANT = "11111111-2222-3333-4444-555555555555"
CLIENT = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
WORKSPACE = "99999999-8888-7777-6666-555555555555"
SEEN = "2026-11-26T08:00:00Z"
VM = "/subscriptions/x/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/web01"


def _app(tmp_path, **extra):
    (tmp_path / "secret").write_text("s3cr3t-value\n")
    return {"tenant_id": TENANT, "client_id": CLIENT, "client_secret_file": str(tmp_path / "secret"), **extra}


def _table(columns, rows):
    return {"tables": [{"name": "PrimaryResult", "columns": [{"name": c} for c in columns], "rows": rows}]}


class FakeAzure:
    """login.microsoftonline.com, the Log Analytics query API and the Resource Graph."""

    def __init__(self, missing=("AZFWNatRule",), partial=False):
        self.calls: list[httpx.Request] = []
        self.missing, self.partial = set(missing), partial

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        if request.url.host == "login.microsoftonline.com":
            form = parse_qs(request.content.decode())
            assert form["grant_type"] == ["client_credentials"] and form["client_secret"] == ["s3cr3t-value"]
            return httpx.Response(200, json={"access_token": f"tok-{form['scope'][0]}", "expires_in": 3600})
        assert request.method == "POST" and request.headers["Authorization"].startswith("Bearer tok-")
        if request.url.host == "management.azure.com":
            q = json.loads(request.content)["query"]
            if q.startswith("Resources"):
                tags = {"owner": "team-web", "env": "prod"}
                rows = [{"id": VM.lower(), "name": "web01", "computer": "web01", "tags": tags}]
                return httpx.Response(200, json={"data": rows})
            return httpx.Response(200, json={"data": []})
        assert request.url.path == f"/v1/workspaces/{WORKSPACE}/query"
        q = json.loads(request.content)["query"]
        table = q.split(" ", 1)[0]
        if table in self.missing:
            text = f"'where' operator: Failed to resolve table or column expression named '{table}'"
            inner = {"code": "SemanticError", "message": text}
            error = {
                "code": "BadArgumentError",
                "message": "The request had some invalid properties",
                "innererror": inner,
            }
            return httpx.Response(400, json={"error": error})
        body = self.rows(table)
        if self.partial and table == "ConfigurationData":
            body["error"] = {"code": "PartialError", "message": "query result exceeded limits"}
        return httpx.Response(200, json=body)

    def rows(self, table):
        if table == "Heartbeat":
            cols = ["Computer", "TimeGenerated", "OSType", "OSName", "OSMajorVersion", "OSMinorVersion",
                    "ComputerIP", "ComputerPrivateIPs", "ResourceId", "Category"]  # fmt: skip
            return _table(cols, [
                ["WEB01.corp.example.org", SEEN, "Windows", "Windows Server 2022 Datacenter", 10, 0, "52.174.10.9",
                 '["10.0.1.10"]', VM, "Azure Monitor Agent"],
                ["db01", SEEN, "Linux", "Ubuntu", 22, 4, "10.0.2.20", None, "", "Direct Agent"],
            ])  # fmt: skip
        if table == "DeviceNetworkInfo":
            return _table(["DeviceId", "Ips"], [["d-1", ["10.0.3.30", "fe80::1"]]])
        if table == "DeviceInfo":
            cols = ["DeviceId", "TimeGenerated", "DeviceName", "OSPlatform", "OSVersion", "MachineGroup",
                    "OnboardingStatus"]  # fmt: skip
            return _table(cols, [["d-1", SEEN, "pc01.corp.example.org", "Windows11", "10.0", "Finance", "Onboarded"],
                                 ["d-2", SEEN, "pc02", "Windows11", "10.0", "", "Can be onboarded"]])  # fmt: skip
        if table == "ConfigurationData":
            cols = ["Computer", "SoftwareName", "CurrentVersion", "Publisher", "SoftwareType"]
            return _table(cols, [
                ["WEB01.corp.example.org", "Mozilla Firefox (x64 fr)", "128.0", "Mozilla", "Application"],
                ["WEB01.corp.example.org", "KB5048667", "1", "Microsoft", "Update"],
                ["db01", "openssl", "3.0.2-0ubuntu1.10", "", "Package"],
                ["ghost", "nginx", "1.24", "", "Package"],
            ])  # fmt: skip
        if table == "Update":
            cols = ["Computer", "Missing", "Security", "Critical", "Kbs"]
            return _table(cols, [["WEB01.corp.example.org", 5, 3, 1, ["KB5048667", "KB5046617"]]])
        if table == "CommonSecurityLog":
            cols = ["Target", "Port", "Protocol", "Connections", "Sources", "First", "Last"]
            return _table(cols, [["10.0.1.10", 443, "TCP", 1284, 412, "2026-11-20T00:01:00Z", SEEN],
                                 ["10.0.9.99", 3389, "tcp", 57, 33, "2026-11-25T10:00:00Z", SEEN]])  # fmt: skip
        raise AssertionError(table)


def _sentinel(tmp_path, transport, **extra):
    cfg = SentinelConfig.from_dict({**_app(tmp_path), "workspace_id": WORKSPACE, **extra})
    return cfg, SentinelClient(cfg, transport=httpx.MockTransport(transport), sleep=lambda s: None)


# -- Entra ----------------------------------------------------------------------------------------------
def test_an_application_needs_guids_and_its_secret_file(tmp_path) -> None:
    with pytest.raises(ValueError, match="client_id"):
        EntraApp.from_dict({"tenant_id": TENANT, "client_id": "web", "client_secret_file": "s"}, "x")
    with pytest.raises(ValueError, match="tenant_id"):
        EntraApp.from_dict({"tenant_id": "not a tenant", "client_id": CLIENT, "client_secret_file": "s"}, "x")
    assert EntraApp.from_dict({**_app(tmp_path), "tenant_id": "contoso.onmicrosoft.com"}, "x").tenant_id


def test_a_token_is_kept_and_a_refusal_says_why_without_the_secret(tmp_path) -> None:
    asked = []

    def login(request):
        asked.append(request)
        if len(asked) > 1:
            text = "AADSTS7000222: The provided client secret keys are expired. s3cr3t"
            return httpx.Response(401, json={"error": "invalid_client", "error_description": text})
        return httpx.Response(200, json={"access_token": "t1", "expires_in": 3600})

    app = EntraApp.from_dict(_app(tmp_path), "x")
    now = [1000.0]
    tokens = Tokens(app, httpx.Client(transport=httpx.MockTransport(login)), clock=lambda: now[0])
    assert tokens.token("a/.default") == tokens.token("a/.default") == "t1" and len(asked) == 1
    now[0] += 3600
    with pytest.raises(AzureError) as err:
        tokens.token("a/.default")
    assert "secret expired" in str(err.value) and "s3cr3t" not in str(err.value)


# -- Sentinel -------------------------------------------------------------------------------------------
def test_the_workspace_as_machines_software_and_traffic(tmp_path) -> None:
    api = FakeAzure()
    cfg, client = _sentinel(tmp_path, api)
    d = fetch_sentinel(cfg, "acme", client, log=print)
    by_ref = {o.ref: o for o in d.observations}
    web = by_ref["computer:web01.corp.example.org"]
    assert web.identifiers["fqdn"] == "web01.corp.example.org" and web.identifiers["ips"] == ["10.0.1.10"]
    assert web.os == "Windows Server 2022 Datacenter 10.0" and web.attributes["missing_updates"].startswith(
        "5 (security 3"
    )
    assert [(c["name"], c["type"], c["vendor"]) for c in web.components] == [
        ("Mozilla Firefox (x64 fr)", "win", "Mozilla")
    ]
    (svc,) = web.services
    assert svc["port"] == "443/tcp" and svc["from_zone"] == "internet" and svc["view"] == "network"
    assert (
        svc["evidence"] == "1284 connections from 412 internet addresses, 2026-11-20 to 2026-11-26 (CommonSecurityLog)"
    )
    db = by_ref["computer:db01"]
    (ssl,) = db.components
    assert (ssl["type"], ssl["distro"], ssl["purl"]) == (
        "deb",
        "ubuntu-22.4",
        "pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1.10?distro=ubuntu-22.4",
    )
    assert db.identifiers["ips"] == ["10.0.2.20"] and db.services is None
    pc = by_ref["device:d-1"]
    assert pc.identifiers["ips"] == ["10.0.3.30"] and pc.identifiers["tags"] == ["defender:group:Finance"]
    assert "device:d-2" not in by_ref  # not onboarded
    unknown = by_ref["ip:10.0.9.99"]  # internet traffic to an address no table knows
    assert unknown.name == "10.0.9.99" and unknown.services[0]["port"] == "3389/tcp"
    assert d.findings == [] and d.skipped["table AZFWNatRule absent"] == 1
    assert d.skipped["software of an unknown machine"] == 1
    assert {r.method for r in api.calls} == {"POST"}  # the token, then queries only
    path = write_detection(tmp_path / "sentinel.json", d)  # schema-checked
    assert read_detection(path).observations[0].source == "sentinel"


def test_a_cut_result_is_an_error_not_the_whole(tmp_path) -> None:
    cfg, client = _sentinel(tmp_path, FakeAzure(partial=True))
    with pytest.raises(SentinelError, match="partitions"):
        fetch_sentinel(cfg, "acme", client, log=print)


def test_the_resource_graph_gives_tags_and_the_owner(tmp_path) -> None:
    cfg, client = _sentinel(tmp_path, FakeAzure(), resource_graph=True, owner_tag="Owner")
    d = fetch_sentinel(cfg, "acme", client, log=print)
    web = next(o for o in d.observations if o.ref == "computer:web01.corp.example.org")
    assert (
        web.identifiers["tags"] == ["azure:env:prod", "azure:owner:team-web"] and web.attributes["owner"] == "team-web"
    )


def test_the_queries_split_the_inventory_and_keep_denied_traffic_out() -> None:
    assert "hash(Computer, 4) == 3" in q_software(2, 4, 3) and "hash(" not in q_software(2, 1, 0)
    csl = q_exposure("CommonSecurityLog", 7, 3, 2000)
    assert "DestinationTranslatedAddress" in csl and '"deny"' in csl and "ipv4_is_private(Target)" in csl
    assert "TranslatedIp" in q_exposure("AZFWNatRule", 7, 3, 2000)


@pytest.mark.parametrize(
    "bad, message",
    [
        ({"workspace_id": "ws"}, "workspace_id"),
        ({"exposure": ["NSGFlows"]}, "exposure"),
        ({"partitions": 0}, "partitions"),
        ({"subscriptions": ["prod"]}, "subscriptions"),
        ({"api_url": "http://api.loganalytics.io"}, "api_url"),
        ({"workspace": WORKSPACE}, "unknown keys"),
    ],
)
def test_sentinel_settings_are_checked(tmp_path, bad, message) -> None:
    with pytest.raises(ValueError, match=message):
        SentinelConfig.from_dict({**_app(tmp_path), "workspace_id": WORKSPACE, **bad})


def test_a_refused_workspace_names_the_role(tmp_path) -> None:
    def api(request):
        if request.url.host == "login.microsoftonline.com":
            return httpx.Response(200, json={"access_token": "t", "expires_in": 3600})
        return httpx.Response(403, json={"error": {"code": "InsufficientAccessError"}})

    cfg, client = _sentinel(tmp_path, api)
    with pytest.raises(SentinelError, match="Log Analytics Reader"):
        fetch_sentinel(cfg, "acme", client, log=print)


# -- Defender -------------------------------------------------------------------------------------------
class FakeDefender:
    def __init__(self, next_host="api.securitycenter.microsoft.com"):
        self.calls: list[httpx.Request] = []
        self.next_host = next_host

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        if request.url.host == "login.microsoftonline.com":
            return httpx.Response(200, json={"access_token": "tok", "expires_in": 3600})
        assert request.method == "GET" and request.headers["Authorization"] == "Bearer tok"
        path = request.url.path
        if path == "/api/machines" and "skip" not in str(request.url):
            return httpx.Response(200, json={
                "value": [{"id": "m1", "computerDnsName": "pc01.corp.example.org", "osPlatform": "Windows11",
                           "osVersion": "10.0", "osBuild": 22631, "lastIpAddress": "10.0.3.30",
                           "ipAddresses": [{"ipAddress": "10.0.3.31"}, {"ipAddress": "fe80::2"}],
                           "lastSeen": SEEN, "healthStatus": "Active", "onboardingStatus": "Onboarded",
                           "deviceValue": "High", "machineTags": ["owner:finance"], "rbacGroupName": "Finance",
                           "exposureLevel": "High"}],
                "@odata.nextLink": f"https://{self.next_host}/api/machines?$skip=1"})  # fmt: skip
        if path == "/api/machines":
            return httpx.Response(200, json={"value": [
                {"id": "m2", "computerDnsName": "old01", "healthStatus": "Inactive", "onboardingStatus": "Onboarded"},
                {"id": "m3", "computerDnsName": "new01", "onboardingStatus": "CanBeOnboarded"}]})  # fmt: skip
        if path == "/api/machines/SoftwareVulnerabilitiesByMachine":
            assert request.url.params["pageSize"] == "50000"
            return httpx.Response(200, json={"value": [
                {"cveId": "CVE-2024-38063", "deviceId": "m1", "softwareVendor": "microsoft",
                 "softwareName": "windows_11",
                 "softwareVersion": "10.0.22631.3880", "recommendedSecurityUpdateId": "KB5041585",
                 "recommendedSecurityUpdate": "August 2024 Security Updates", "vulnerabilitySeverityLevel": "Critical",
                 "exploitabilityLevel": "NoExploit", "lastSeenTimestamp": SEEN},
                {"cveId": "CVE-2023-4863", "deviceId": "m1", "softwareVendor": "google", "softwareName": "chrome",
                 "softwareVersion": "116.0.5845.141", "vulnerabilitySeverityLevel": "High",
                 "exploitabilityLevel": "ExploitIsInKit", "lastSeenTimestamp": SEEN},
                {"cveId": "CVE-2023-4863", "deviceId": "m1", "softwareVendor": "mozilla", "softwareName": "firefox",
                 "softwareVersion": "116.0", "exploitabilityLevel": "ExploitIsVerified", "lastSeenTimestamp": SEEN},
                {"cveId": "TVM-2020-0002", "deviceId": "m1", "softwareName": "windows_11"},
                {"cveId": "CVE-2023-4863", "deviceId": "m2", "softwareName": "chrome"},
            ]})  # fmt: skip
        if path == "/api/machines/SoftwareInventoryByMachine":
            chrome = {"deviceId": "m1", "softwareVendor": "google", "softwareName": "chrome",
                      "softwareVersion": "116.0.5845.141"}  # fmt: skip
            return httpx.Response(200, json={"value": [chrome]})
        raise AssertionError(path)


def _defender(tmp_path, api, **extra):
    cfg = DefenderConfig.from_dict({**_app(tmp_path), **extra})
    return cfg, DefenderClient(cfg, transport=httpx.MockTransport(api), sleep=lambda s: None)


def test_the_devices_and_their_open_cves(tmp_path) -> None:
    api = FakeDefender()
    cfg, client = _defender(tmp_path, api)
    d = fetch_defender(cfg, "acme", client, log=print)
    (pc,) = d.observations
    assert pc.ref == "machine:m1" and pc.name == "pc01" and pc.identifiers["ips"] == ["10.0.3.30", "10.0.3.31"]
    assert pc.identifiers["tags"] == ["defender:group:Finance", "defender:tag:owner:finance", "defender:value:High"]
    assert pc.attributes == {} and pc.components[0]["vendor"] == "google"
    by_cve = {f.cve_id: f for f in d.findings}
    assert set(by_cve) == {"CVE-2024-38063", "CVE-2023-4863"}
    win = by_cve["CVE-2024-38063"].observations[0]
    assert (win.fixed_version, win.source_status, win.source_severity, win.exploit) == (
        "KB5041585",
        "fixed",
        "critical",
        "",
    )
    webp = by_cve["CVE-2023-4863"]
    assert [o.exploit for o in webp.observations] == ["kit", "verified"] and webp.affected_versions == [
        "116.0",
        "116.0.5845.141",
    ]
    assert d.skipped == {"device inactive": 1, "device not onboarded": 1, "row without a CVE": 1}
    assert {r.method for r in api.calls if r.url.host != "login.microsoftonline.com"} == {"GET"}
    write_detection(tmp_path / "defender.json", d)  # schema-checked, exploit included


def test_a_next_link_out_of_the_api_is_refused(tmp_path) -> None:
    cfg, client = _defender(tmp_path, FakeDefender(next_host="evil.example.org"))
    with pytest.raises(DefenderError, match="out of the API"):
        fetch_defender(cfg, "acme", client, log=print)
    with pytest.raises(DefenderError, match="read only"):
        client.get(cfg.url + "/api/machines", method="POST")


# -- what the stages do with them -------------------------------------------------------------------
def _profile(tmp_path, rules=()):
    data = {
        "schema_version": 2,
        "client": {"id": "acme", "name": "ACME", "updated": "2026-11-27"},
        "defaults": {"exposure": "controlled"},
        "assets": [],
        "rules": list(rules),
    }
    (tmp_path / "client.yaml").write_text(yaml.safe_dump(data))
    return load_profile(tmp_path / "client.yaml")


def test_traffic_from_the_internet_opens_the_asset_with_its_proof(tmp_path) -> None:
    rule = {"description": "web servers", "hostname": "web*", "set": {"exposure": "controlled"}}
    profile = _profile(tmp_path, [rule])
    cfg, client = _sentinel(tmp_path, FakeAzure())
    sentinel = fetch_sentinel(cfg, "acme", client, log=print)
    inv = build_inventory(profile, [sentinel])
    web = next(a for a in inv.assets if a.name == "web01")
    exposure = web.attributes["exposure"]
    assert (exposure.value, exposure.source) == ("open", "traffic") and "1284 connections" in exposure.note
    assert [s["node"] for s in web.exposure_path] == ["internet", f"service:{web.id}:443/tcp", web.id]
    assert any(g["kind"] == "declared-not-open" and g["asset"] == web.id for g in inv.exposure_gaps)
    db = next(a for a in inv.assets if a.name == "db01")
    assert db.attributes["exposure"].value == "controlled"  # nothing seen: the default stands
    assert "sentinel" in NOT_SCANS and web.scans == {}


def test_defender_scans_and_joins_the_sentinel_device(tmp_path) -> None:
    profile = _profile(tmp_path, [{"description": "high value", "tag": "defender:value:High",
                                   "set": {"mission_prevalence": "essential"}}])  # fmt: skip
    cfg, client = _sentinel(tmp_path, FakeAzure())
    sentinel = fetch_sentinel(cfg, "acme", client, log=print)
    dcfg, dclient = _defender(tmp_path, FakeDefender())
    defender = fetch_defender(dcfg, "acme", dclient, log=print)
    inv = build_inventory(profile, [sentinel, defender])
    pc = next(a for a in inv.assets if a.name == "pc01")
    assert pc.sources == ["defender", "sentinel"] and set(pc.scans) == {"defender"}
    assert pc.attributes["mission_prevalence"].value == "essential"
    assert {f.cve_id for f in inv.findings if f.asset_ref == pc.id} == {"CVE-2024-38063", "CVE-2023-4863"}


def _record(cve, **extra):
    base = dict(cve_id=cve, state="PUBLISHED", published=None, description="", cwes=[], cvss=[], affected=[],
                adp_ssvc=None, adp_kev=None, references=[])  # fmt: skip
    return VulnRecord(**{**base, **extra})


def _finding(cve, exploit, source="defender"):
    fo = FindingObservation(source, SEEN, Match("scanner", "", "chrome", 1.0, ""), exploit=exploit)
    return Finding(f"acme:m:{cve}", "acme", "m", cve, "affected", [], [fo])


def test_a_scanner_exploit_raises_the_exploitation_never_lowers_it() -> None:
    triage = Triage(Settings())
    exploits = scanner_exploits([_finding("CVE-2099-1", "public"), _finding("CVE-2099-1", "kit"),
                                 _finding("CVE-2099-2", "")])  # fmt: skip
    assert exploits == {"CVE-2099-1": ("kit", "defender")}
    none = CveInputs(_record("CVE-2099-1"), Assessed("none", "default"), Assessed("no", "default"),
                     Assessed("partial", "default"), ["no CISA assessment of the exploitation"])  # fmt: skip
    raised = triage.with_exploit(none, exploits["CVE-2099-1"])
    assert (raised.exploitation.value, raised.exploitation.source) == ("poc", "defender")
    assert "no CISA assessment of the exploitation" not in raised.review_reasons
    assert any("exploit kit" in r for r in raised.review_reasons)
    active = CveInputs(_record("CVE-2099-1"), Assessed("active", "kev"), none.automatable, none.technical_impact, [])
    kept = triage.with_exploit(active, ("verified", "defender"))
    assert (kept.exploitation.value, kept.exploitation.source) == ("active", "kev") and kept.review_reasons == []
    assert triage.with_exploit(none, None) is none
    assert none.exploitation.value == "none"  # the shared inputs are not changed


# -- the collector and the questionnaire ------------------------------------------------------------
def test_the_collector_reads_both_connectors(tmp_path) -> None:
    from detect.agent import DefenderConnector, SentinelConnector, load_config

    (tmp_path / "token").write_text("t")
    app = f"tenant_id: {TENANT}, client_id: {CLIENT}, client_secret_file: /etc/ngvm/collector/azure-client-secret"
    (tmp_path / "collector.yaml").write_text(
        "collector: cloud\ntenant: acme\nservice: https://detect.example.org\n"
        f"token_file: {tmp_path / 'token'}\nconnectors:\n"
        f"  - {{name: siem, type: sentinel, {app}, workspace_id: {WORKSPACE}}}\n"
        f"  - {{name: mdvm, type: defender, {app}}}\n"
    )
    siem, mdvm = load_config(tmp_path / "collector.yaml").connectors
    assert isinstance(siem, SentinelConnector) and siem.config.exposure == ["CommonSecurityLog", "AZFWNatRule"]
    assert isinstance(mdvm, DefenderConnector) and mdvm.config.url == "https://api.securitycenter.microsoft.com"


def test_a_failing_connector_is_an_error_of_the_run(tmp_path) -> None:
    from detect.agent import SentinelConnector

    app = {**_app(tmp_path), "client_secret_file": str(tmp_path / "missing")}  # fails before any request
    cfg = SentinelConfig.from_dict({**app, "workspace_id": WORKSPACE})
    detections, errors = SentinelConnector("siem", cfg).run("acme", tmp_path, log=lambda m: None)
    assert detections == [] and errors[0].startswith("siem: client_secret_file")


def test_the_questionnaire_writes_the_connectors_and_asks_the_secret_once() -> None:
    from ngvm.tenant import CONNECTORS, collector_files_commands, connectors_yaml

    a = {"tenant": {"id": "acme"}}
    c = {"name": "cloud", "vm": "collector04.example.org", "instance": False, "connectors": ["sentinel", "defender"],
         "azure": {"client_id": CLIENT},
         "sentinel": {"tenant_id": TENANT, "workspace_id": WORKSPACE, "exposure": ["CommonSecurityLog"]},
         "defender": {"tenant_id": TENANT, "url": "https://api.securitycenter.microsoft.com"}}  # fmt: skip
    lines = [json.loads(line[4:]) for line in connectors_yaml(a, c).splitlines()[1:]]
    siem, mdvm = lines
    assert siem["type"] == "sentinel" and "url" not in siem and siem["workspace_id"] == WORKSPACE
    assert siem["client_id"] == mdvm["client_id"] == CLIENT and siem["exposure"] == ["CommonSecurityLog"]
    assert siem["client_secret_file"].endswith("/azure-client-secret") and mdvm["url"].startswith("https://api.")
    secrets = [x for x in collector_files_commands(a, c) if "read -rs" in x]
    assert len(secrets) == 1 and "azure-client-secret" in secrets[0]
    assert CONNECTORS["sentinel"]["sources"] == ["sentinel"] and CONNECTORS["defender"]["sources"] == ["defender"]


def test_an_old_detection_without_exploit_still_reads(tmp_path) -> None:
    obs = AssetObservation("h", "host", "trivy", SEEN, "h")
    fo = FindingObservation("trivy", SEEN, Match("scanner", "", "p", 1.0, ""))
    d = Detection(
        "acme", "trivy", [obs], [Finding("acme:h:CVE-2099-0003", "acme", "h", "CVE-2099-0003", "affected", [], [fo])]
    )
    path = write_detection(tmp_path / "trivy.json", d)
    data = json.loads(path.read_text())
    del data["findings"][0]["observations"][0]["exploit"]
    path.write_text(json.dumps(data))
    assert read_detection(path).findings[0].observations[0].exploit == ""
