# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""v0.35.1: corrections after the deployment of v0.35.0.

- A source asked again after a passing failure; EPSS down no longer stops the run.
- The accounts of the development Keycloak kept by a Job of the chart, `deploy-k8s` not waiting on it.
- The sign-in to the portal's Grafana: a private CA, a client in the development Keycloak.
"""

from __future__ import annotations

import importlib.util
import json
import re
import subprocess

import httpx
import pytest

from ngvm.config import SourceSettings
from via.intel import sources as src
from via.intel.collect import collect_direct
from via.intel.sources import SourceError, Sources

from .conftest import ROOT

RECORD = {
    "dataType": "CVE_RECORD",
    "cveMetadata": {"cveId": "CVE-2024-0001", "state": "PUBLISHED", "datePublished": "2024-01-01T00:00:00Z"},
    "containers": {"cna": {"descriptions": [{"lang": "en", "value": "x"}], "affected": [], "references": []}},
}


@pytest.fixture
def waits(monkeypatch) -> list[float]:
    out: list[float] = []
    monkeypatch.setattr(src.time, "sleep", out.append)
    return out


def _sources(tmp_path, handler, **kw) -> Sources:
    settings = SourceSettings(cache_dir=str(tmp_path / "cache"), **kw)
    return Sources(settings, transport=httpx.MockTransport(handler))


def _epss(request: httpx.Request, day: str | None = None) -> httpx.Response:
    day = day or src.dt.datetime.now(src.dt.UTC).date().isoformat()
    rows = [{"cve": c, "epss": "0.42", "percentile": "0.9", "date": day} for c in request.url.params["cve"].split(",")]
    return httpx.Response(200, json={"data": rows})


# -- 1. the sources ----------------------------------------------------------------------------------------
@pytest.mark.parametrize("failure", [502, 503, 504, 500, "connect"])
def test_a_passing_failure_is_asked_again(tmp_path, waits, failure) -> None:
    calls = []

    def handler(request):
        calls.append(1)
        if len(calls) < 3:
            if failure == "connect":
                raise httpx.ConnectTimeout("", request=request)
            return httpx.Response(failure)
        return _epss(request)

    sources = _sources(tmp_path, handler)
    assert sources.epss(["CVE-2024-0001"]) == {"CVE-2024-0001": (0.42, 0.9)}
    assert len(calls) == 3 and waits == [2.0, 8.0] and not sources.epss_note


def test_what_is_not_passing_is_not_asked_again(tmp_path, waits) -> None:
    calls = []

    def handler(request):
        calls.append(request.url.path)
        return httpx.Response(404 if "cves" in request.url.path else 403)

    sources = _sources(tmp_path, handler)
    assert sources.cve_record("CVE-2024-0001") is None
    with pytest.raises(SourceError, match="HTTP 403"):
        sources.kev()
    assert len(calls) == 2 and not waits


def test_a_request_with_a_key_is_sent_once(tmp_path, waits) -> None:
    calls = []
    sources = _sources(tmp_path, lambda r: calls.append(1) or httpx.Response(503))
    with pytest.raises(SourceError, match="HTTP 503"):
        sources._get_json("https://www.virustotal.com/api/v3/x", 1, headers={"x-apikey": "k"})
    assert len(calls) == 1 and not waits


def test_a_host_that_is_down_costs_the_waits_once(tmp_path, waits) -> None:
    up = []

    def handler(request):
        return httpx.Response(200, json=RECORD) if up else httpx.Response(502)

    sources = _sources(tmp_path, handler)
    for n in range(1, 40):
        with pytest.raises(SourceError):
            sources.cve_record(f"CVE-2024-{n:04}")
    assert waits == [2.0, 8.0]
    up.append(1)
    assert sources.cve_record("CVE-2024-0001")
    up.clear()
    with pytest.raises(SourceError):  # it had answered: the next failure is a passing one again
        sources.cve_record("CVE-2024-0050")
    assert waits == [2.0, 8.0] * 2


def test_epss_down_keeps_the_last_known_scores_and_the_run(tmp_path, waits) -> None:
    down = []

    def handler(request):
        if "epss" in request.url.path:
            return httpx.Response(502) if down else _epss(request)
        if "known_exploited" in request.url.path or "kev" in str(request.url).lower():
            return httpx.Response(200, json={"vulnerabilities": []})
        return httpx.Response(200, json=RECORD)

    assert not collect_direct(_sources(tmp_path, handler), ["CVE-2024-0001"]).notes
    down.append(1)
    out = collect_direct(_sources(tmp_path, handler), ["CVE-2024-0001", "CVE-2024-0002"])
    record = out.records[0]
    assert record.epss == 0.42 and record.epss_date  # the day of the score goes with it
    note = out.notes[-1]
    assert note.startswith("WARN EPSS not read for 2 CVEs (GET https://api.first.org/data/v1/epss: HTTP 502)")
    assert "1 keep their last known score" in note and "1 have none in this run" in note


def test_epss_down_is_not_asked_130_times(tmp_path, waits) -> None:
    calls = []
    sources = _sources(tmp_path, lambda r: calls.append(1) or httpx.Response(502))
    assert sources.epss([f"CVE-2024-{n:04}" for n in range(1, 6483)]) == {}
    assert len(calls) == 3 + 2 and "6482 CVEs" in sources.epss_note  # three tries, then one, then one


def test_a_score_too_old_is_not_used(tmp_path, waits) -> None:
    down = []
    sources = _sources(tmp_path, lambda r: httpx.Response(502) if down else _epss(r, "2020-01-01"), feed_cache_hours=0)
    assert sources.epss(["CVE-2024-0001"])
    down.append(1)
    assert sources.epss(["CVE-2024-0001"]) == {} and "1 have none" in sources.epss_note


def test_the_kev_not_read_still_stops_the_run(tmp_path, waits) -> None:
    with pytest.raises(SourceError):
        collect_direct(_sources(tmp_path, lambda r: httpx.Response(502)), ["CVE-2024-0001"])


# -- 2. the development Keycloak ---------------------------------------------------------------------------
ENV = {
    "NGVM_DEV_IDP_HOST": "idp.lab.example",
    "NGVM_ALERTS_HOST": "alerts.lab.example",
    "NGVM_DEV_IDP_USERS": "ana@example.org:admins,o%neil@example.org:readers",
}


def _dev_idp():
    spec = importlib.util.spec_from_file_location("dev_idp_values_0351", ROOT / "deploy/chat/dev_idp_values.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _run(script: str, tmp_path, answers: str = "") -> tuple[subprocess.CompletedProcess, str]:
    calls = tmp_path / "calls.log"
    fake = tmp_path / "kcadm.sh"
    fake.write_text(f'#!/bin/sh\necho "$*" >> {calls}\ncase "$*" in\n{answers}\nesac\n')
    fake.chmod(0o755)
    script = script.replace("KC=/opt/keycloak/bin/kcadm.sh", f"KC={fake}").replace("CFG=/tmp/", f"CFG={tmp_path}/")
    env = {"KC_BOOTSTRAP_ADMIN_PASSWORD": "a", "NGVM_DEV_IDP_PW_0": "p0", "NGVM_DEV_IDP_PW_1": "p1"}
    env |= {"NGVM_DEV_IDP_PORTAL_SECRET": "ps", "KC_SERVER": "http://idp:8080", "PATH": "/usr/bin:/bin"}
    return subprocess.run(["sh", "-s"], input=script, capture_output=True, text=True, env=env), calls.read_text()


def test_the_names_are_ones_keycloak_accepts() -> None:
    m = _dev_idp()
    out, _ = m.values("lab", ENV)
    users = out["devIdp"]["realm"]["users"]
    assert [(u["firstName"], u["lastName"]) for u in users] == [("ana", "dev"), ("oneil", "dev")]
    assert "lastName=dev" in out["devIdp"]["accounts"] and "(dev)" not in out["devIdp"]["accounts"]


def test_an_account_refused_is_said_and_fails_the_job(tmp_path) -> None:
    m = _dev_idp()
    done, _ = _run(m.sync_script(m.users_of("ana@example.org:admins")), tmp_path, '"create users"*) exit 1 ;;')
    assert done.returncode == 1 and "account ana@example.org not created" in done.stdout
    assert "0 account(s) created" in done.stdout


def test_the_script_needs_the_shell_only() -> None:
    script = _dev_idp().values(
        "lab", ENV | {"NGVM_DEV_IDP_PORTAL": "true", "NGVM_GRAFANA_URL": "https://p.example.org"}
    )[0]
    assert not re.search(r"\b(grep|awk|sed|curl|python3?|jq)\b", script["devIdp"]["accounts"])  # a minimal image


def test_the_portal_s_client(tmp_path) -> None:
    m = _dev_idp()
    env = ENV | {"NGVM_DEV_IDP_PORTAL": "true", "NGVM_GRAFANA_URL": "https://Portal.example.org/"}
    out = m.values("lab", env)[0]["devIdp"]
    assert out["portal"] is True and out["realm"]["clients"][0]["clientId"] == "ngvm-lab"
    groups = '"get groups"*) printf "g1,ngvm-readers\\ng2,ngvm-validators\\ng3,ngvm-admins\\n" ;;\n'
    (tmp_path / "a").mkdir()
    done, calls = _run(out["accounts"], tmp_path / "a", groups)
    assert done.returncode == 0 and "client ngvm-portal created for https://portal.example.org" in done.stdout
    assert "create clients -r ngvm-dev -f - -s secret=ps" in calls and "--server http://idp:8080" in calls
    (tmp_path / "b").mkdir()
    done, calls = _run(out["accounts"], tmp_path / "b", groups + '"get clients"*) echo cid-1 ;;')
    assert "up to date" in done.stdout and "update clients/cid-1 -r ngvm-dev" in calls and "create clients" not in calls
    body = json.loads(out["accounts"].split("<<'JSON' || exit 1\n")[1].split("\nJSON\n")[0])
    assert body["redirectUris"] == ["https://portal.example.org/login/generic_oauth"] and "secret" not in body
    assert body["attributes"]["pkce.code.challenge.method"] == "S256" and body["protocolMappers"][0]["name"] == "groups"


def test_the_portal_s_client_is_asked_for() -> None:
    m = _dev_idp()
    out = m.values("lab", ENV | {"NGVM_GRAFANA_URL": "https://portal.example.org"})[0]["devIdp"]
    assert out["portal"] is False and "ngvm-portal" not in out["accounts"]
    for bad in ({"NGVM_GRAFANA_URL": ""}, {"NGVM_GRAFANA_URL": "http://portal.example.org"}):
        with pytest.raises(ValueError, match="NGVM_GRAFANA_URL"):
            m.values("lab", ENV | {"NGVM_DEV_IDP_PORTAL": "true"} | bad)
    with pytest.raises(ValueError, match="true or false"):
        m.values("lab", ENV | {"NGVM_DEV_IDP_PORTAL": "yes"})


def test_deploy_k8s_does_not_wait_and_the_chart_does() -> None:
    pipeline = (ROOT / "templates/client-pipeline.yml").read_text()
    assert "rollout status" not in pipeline and "exec -i" not in pipeline and "dev-idp-portal-secret" in pipeline
    chart = (ROOT / "deploy/charts/ngvm-tenant/templates/dev-idp.yaml").read_text()
    assert "kind: Job" in chart and '"%s-accounts-%d" $name (int .Release.Revision)' in chart
    assert "key: dev-idp-portal-secret" in chart and "ttlSecondsAfterFinished" in chart


# -- 3. the portal -----------------------------------------------------------------------------------------
def test_grafana_trusts_the_provider_s_private_ca() -> None:
    chart = (ROOT / "deploy/charts/ngvm-portal/templates/grafana.yaml").read_text()
    assert "GF_AUTH_GENERIC_OAUTH_TLS_CLIENT_CA, value: /etc/ngvm-oidc-ca/ca.crt" in chart
    assert chart.count("if and $o.enabled $o.caSecret") == 2
    assert "caSecret" in (ROOT / "deploy/charts/ngvm-portal/values.yaml").read_text()
    assert "NGVM_DEV_IDP_PORTAL" in (ROOT / "docs/dev-idp.md").read_text()


def test_a_big_count_stays_in_its_tile() -> None:
    page = (ROOT / "verdict/src/verdict/service/guided.py").read_text()
    assert ".tile{container-type:inline-size;" in page and "25cqw" in page  # the figure follows the tile


def test_release_recorded() -> None:
    assert "## v0.35.1 — " in (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    hld = (ROOT / "docs" / "hld" / "00-product-strategy.md").read_text(encoding="utf-8")
    assert re.search(r"^\| v0\.35\.1( \(current\))? \|", hld, re.M)
    chart = (ROOT / "deploy/charts/ngvm-tenant/Chart.yaml").read_text()
    assert re.search(r"^version: 0\.(35\.[1-9]|3[6-9]\.\d+|[4-9]\d\.\d+)$", chart, re.M)
