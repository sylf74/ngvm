# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""v0.39.1: `published` by port; a database away for a moment said in words; where a tenant's project goes."""

import threading
import time
from http import HTTPStatus
from http.server import ThreadingHTTPServer

import httpx
import pytest
import yaml

from ngvm.cli import main as ngvm_main
from ngvm.db import Database, DatabaseError
from ngvm.io import Detection
from ngvm.models import AssetObservation, Finding, FindingObservation, Match
from ngvm.profile import ProfileError, load_profile
from ngvm.service import DATABASE_AWAY, Problem, TokenSet, unexpected
from ngvm.theme import Frame
from verdict.assets.build import build_inventory
from verdict.assets.published import port_of
from verdict.service import pages, reportpages
from verdict.service.tools import Tools, make_handler

from .conftest import FIXTURES, TEST_DSN
from .guided_demo import Demo
from .guided_demo import tools as guided_tools

DAY, ADDRESS = "2026-12-29T22:00:00+00:00", "203.0.113.10"


def _profile(tmp_path, published):
    path = tmp_path / "client.yaml"
    path.write_text(yaml.safe_dump({
        "schema_version": 2, "client": {"id": "acme", "name": "Acme", "updated": "2026-12-29"},
        "defaults": {"exposure": "controlled"}, "assets": [], "published": published,
    }))  # fmt: skip
    return load_profile(path)


def _finding(cve: str, *labels: str) -> Finding:
    seen = [FindingObservation("external-scan", DAY, Match("scanner", "", x, 1.0), x, "1.0") for x in labels]
    return Finding(Finding.make_id("acme", ADDRESS, cve), "acme", ADDRESS, cve, "affected", ["1.0"], seen)


def _seen(services=("443/tcp", "1972/tcp"), findings=()):
    inside = [
        AssetObservation(f"{n}.example.org", "host", "trivy", DAY, n, identifiers={"hostname": n, "ips": [ip]})
        for n, ip in (("proxy01", "192.0.2.4"), ("router01", "192.0.2.1"))
    ]
    services = None if services is None else [{"port": p, "view": "network", "from_zone": "internet"} for p in services]
    outside = AssetObservation(ADDRESS, "host", "external-scan", DAY, ADDRESS, identifiers={"ips": [ADDRESS]},
                               services=services)  # fmt: skip
    return [Detection("acme", "trivy", inside, []), Detection("acme", "external-scan", [outside], list(findings))]


WEB, SSH, OS = _finding("CVE-2026-0443", "443/tcp · TLS"), _finding("CVE-2026-0022", "1972/tcp · SSH"), _finding(
    "CVE-2026-0001", "general/tcp · OS")  # fmt: skip


def _found(inv) -> dict[str, list[str]]:
    names = {a.id: a.name for a in inv.assets}
    out: dict[str, list[str]] = {}
    for f in inv.findings:
        out.setdefault(names[f.asset_ref], []).append(f.cve_id[-4:])
    return {k: sorted(v) for k, v in out.items()}


def _gaps(inv) -> list[tuple[str, str]]:
    return [(g["kind"], g["name"]) for g in inv.exposure_gaps if g["kind"] != "no-external-scan"]


def _exposure(inv) -> dict[str, str]:
    return {a.name: a.attributes["exposure"].value for a in inv.assets}


PROXY = {"endpoint": f"{ADDRESS}:443", "asset": "proxy01"}


def test_each_port_goes_to_its_machine(tmp_path) -> None:
    router = {"endpoint": f"{ADDRESS}:1972", "asset": "router01"}
    inv = build_inventory(_profile(tmp_path, [PROXY, router]), _seen(findings=[WEB, SSH, OS]))
    assert _found(inv) == {"proxy01": ["0001", "0443"], "router01": ["0022"]}  # no port: the first entry seen
    assert _exposure(inv) == {"proxy01": "open", "router01": "open"} and not _gaps(inv)
    services = {a.name: [s["port"] for s in a.services if s["view"] == "network"] for a in inv.assets}
    assert services == {"proxy01": ["443/tcp"], "router01": ["1972/tcp"]}


def test_the_entry_without_a_port_takes_the_rest(tmp_path) -> None:
    inv = build_inventory(_profile(tmp_path, [PROXY, {"endpoint": ADDRESS, "asset": "router01"}]),
                          _seen(("443/tcp", "1972/tcp", "8443/tcp"), [WEB, SSH, OS]))  # fmt: skip
    assert _found(inv) == {"proxy01": ["0443"], "router01": ["0001", "0022"]} and not _gaps(inv)


def test_a_port_nobody_published_is_a_gap_not_the_proxy_s(tmp_path) -> None:
    """Before: the flaw of the router's SSH was the reverse proxy's, for want of looking at the port."""
    inv = build_inventory(_profile(tmp_path, [PROXY]), _seen(findings=[WEB, SSH]))
    assert _found(inv) == {"proxy01": ["0443"], ADDRESS: ["0022"]}
    assert _gaps(inv) == [("unlisted", ADDRESS)]
    assert _exposure(inv) == {"proxy01": "open", "router01": "controlled", ADDRESS: "open"}


def test_one_flaw_on_two_ports_is_two_machines_(tmp_path) -> None:
    both = _finding("CVE-2026-0443", "443/tcp · TLS", "1972/tcp · TLS")
    router = {"endpoint": f"{ADDRESS}:1972", "asset": "router01"}
    inv = build_inventory(_profile(tmp_path, [PROXY, router]), _seen(findings=[both]))
    assert _found(inv) == {"proxy01": ["0443"], "router01": ["0443"]}
    assert all(len(f.observations) == 1 for f in inv.findings)


@pytest.mark.parametrize("entry", [{"endpoint": ADDRESS, "asset": "proxy01"}, PROXY])
def test_as_before_without_a_port_in_the_entry_or_in_what_is_seen(tmp_path, entry) -> None:
    services, findings = (("443/tcp", "1972/tcp"), [WEB, SSH]) if entry is not PROXY else (None, [OS])
    inv = build_inventory(_profile(tmp_path, [entry]), _seen(services, findings))
    assert set(_found(inv)) == {"proxy01"} and not _gaps(inv)


def test_an_entry_whose_port_is_closed_opens_nothing(tmp_path) -> None:
    inv = build_inventory(_profile(tmp_path, [PROXY]), _seen(("1972/tcp",), [SSH]))
    assert _exposure(inv)["proxy01"] == "controlled" and _found(inv) == {ADDRESS: ["0022"]}


def test_the_port_of_a_label() -> None:
    assert port_of("443/tcp · x") == port_of("443/TCP") == 443
    assert port_of("general/tcp · x") is port_of("openssl") is port_of("") is port_of("443 things") is None


# -- a database away for a moment -------------------------------------------------------------------
@pytest.fixture
def database():
    if not TEST_DSN:
        pytest.skip("NGVM_TEST_DSN is not set")
    db = Database(TEST_DSN, "verdict", [], ca="")
    yield db
    db.close()


def test_a_connection_cut_while_idle_is_replaced(database) -> None:
    """A change of primary cuts every connection of the pool: the next request does not see it."""
    import psycopg

    with database.tx("acme") as conn:
        cut = conn.info.backend_pid
    with psycopg.connect(TEST_DSN, autocommit=True) as admin:
        admin.execute("SELECT pg_terminate_backend(%s)", (cut,))
    time.sleep(0.2)
    with database.tx("acme") as conn:
        assert conn.info.backend_pid != cut
        assert conn.execute("SELECT current_setting('ngvm.tenant')").fetchone() == ("acme",)
    assert database._open == 1


def test_a_transaction_still_commits_or_rolls_back(database) -> None:
    import psycopg

    with database.tx("acme") as conn:
        conn.execute("CREATE TEMP TABLE kept (n integer)")
        conn.execute("INSERT INTO kept VALUES (1)")
    with pytest.raises(ZeroDivisionError), database.tx("acme") as conn:
        conn.execute("INSERT INTO kept VALUES (2)")
        raise ZeroDivisionError
    with database.tx("acme") as conn:  # the same connection, for the temporary table
        conn.execute("INSERT INTO kept VALUES (3)")
        raise psycopg.Rollback
    with database.tx("acme") as conn:
        assert conn.execute("SELECT array_agg(n) FROM kept").fetchone() == ([1],)
    with pytest.raises(DatabaseError), database.tx("acme") as conn:  # lost in the middle: never asked again
        conn.execute("SELECT pg_terminate_backend(pg_backend_pid())")
    assert database._open == 0


def test_a_database_away_is_waited_for_then_said(monkeypatch) -> None:
    db = Database("host=127.0.0.1 port=1 dbname=x user=x", "verdict", [], ca="")
    clock = time.monotonic()
    assert db.ready() is False and time.monotonic() - clock < 0.5  # a probe does not wait
    with pytest.raises(DatabaseError), db.tx("acme", patience=0.5):
        pass
    assert time.monotonic() - clock >= 0.5 and db._open == 0
    away = unexpected(DatabaseError("host secret-name"))
    assert int(away.status) == 503 and "try again" in away.detail and "secret" not in away.detail
    assert int(unexpected(KeyError("x")).status) == 500


def test_the_page_says_it_in_words_and_asks_again(monkeypatch) -> None:
    waiting = pages.failure(unexpected(DatabaseError("x")).detail, True)
    assert "The tenant&#x27;s database does not answer" in waiting and "http-equiv=refresh content=5" in waiting
    broken = pages.failure("internal error", False)
    assert "Internal error. The reason is in the log" in broken and "refresh" not in broken


@pytest.mark.parametrize(("error", "status", "said"), [
    (DatabaseError("x"), 503, "does not answer"),
    (Problem(HTTPStatus.BAD_GATEWAY, DATABASE_AWAY), 503, "asks again by itself"),
    (Problem(HTTPStatus.BAD_GATEWAY, "the decision service cannot be reached"), 200, "cannot be reached"),
    (KeyError("x"), 500, "Internal error"),
])  # fmt: skip
def test_a_browser_never_gets_json(monkeypatch, error, status, said) -> None:
    def fails(*_: object) -> str:
        raise error

    tools = Tools("acme", TokenSet({}), "http://verdict.example", "r")
    monkeypatch.setattr(tools, "page", fails)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(tools))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        r = httpx.get(f"http://127.0.0.1:{httpd.server_port}/run")
    finally:
        httpd.shutdown()
        httpd.server_close()
    assert r.status_code == status and said in r.text and r.headers["Content-Type"].startswith("text/html")
    assert "Content-Security-Policy" in r.headers


# -- where a new tenant's project goes ----------------------------------------------------------------
def _new(tmp_path, *more: str) -> int:
    return ngvm_main(["tenant", "new", "--answers", str(FIXTURES / "tenant-answers.yaml"), "--out", str(tmp_path / "t"),
                      "--no-input", *more])  # fmt: skip


def test_the_project_goes_beside_the_other_clones(tmp_path, capsys) -> None:
    clones, link = tmp_path / "clients", tmp_path / "t/srv-fleet/project"
    assert _new(tmp_path) == 0  # as before, and it says how to do better
    assert not link.is_symlink() and "--clients" in capsys.readouterr().out
    (link / "logo.png").write_bytes(b"\x89PNG")
    assert _new(tmp_path, "--clients", str(clones)) == 0  # moved, with what was in it
    assert link.is_symlink() and link.resolve() == clones / "srv-fleet"
    assert (clones / "srv-fleet/client.yaml").is_file() and (clones / "srv-fleet/logo.png").read_bytes() == b"\x89PNG"
    assert f"The project to push is {clones / 'srv-fleet'}" in capsys.readouterr().out
    assert _new(tmp_path, "--clients", str(clones)) == 0  # again: the same place
    assert (tmp_path / "t/srv-fleet/SETUP.md").is_file() and not (clones / "srv-fleet/SETUP.md").exists()


def test_a_folder_that_is_not_this_tenant_s_is_not_touched(tmp_path, capsys, monkeypatch) -> None:
    other = tmp_path / "clients/srv-fleet"
    other.mkdir(parents=True)
    (other / "client.yaml").write_text("someone else's")
    monkeypatch.setenv("NGVM_CLIENTS_DIR", str(tmp_path / "clients"))
    assert _new(tmp_path) == 2 and "exists already" in capsys.readouterr().out
    assert (other / "client.yaml").read_text() == "someone else's"


# -- the Reports page -----------------------------------------------------------------------------------
def test_the_reports_page_draws_this_tenant_s_figures() -> None:
    asked: list[str] = []

    class Closed(Demo):
        def _verdict(self, rest, query):
            asked.append(f"{rest}?{'&'.join(sorted(query))}")
            if rest == "findings/closed":
                return httpx.Response(200, json={"since": query["since"], "total": 12, "items": [], "counts": {
                    "by_level": {"ACT": 2, "TRACK": 10}}})  # fmt: skip
            return super()._verdict(rest, query)

    page = guided_tools(Closed()).reports_page("ada@example.org")
    assert page.count("<polyline") == 1 + 3  # the logo and one line per level
    assert "https://grafana.example.org/d/ngvm-decisions?var-tenant=lab" in page and "Open in Grafana" in page
    assert "Fixed" in page and "8 tickets open" in page and "<script" not in page
    assert "class=on aria-current=page>Reports" in page
    assert any(a.startswith("findings/closed") for a in asked)
    french = guided_tools(Demo("fr")).reports_page("")
    assert "Rapports" in french and "NGVM_DATABASE" in french  # no history without the database


def test_the_reports_page_without_services_says_so() -> None:
    page = guided_tools(Demo(down=("verdict", "dispatch")), links=[]).reports_page("")
    assert (
        "cannot be reached" in page
        and "client'>Open in Grafana</span>" in page
        and "<polyline" not in page.split("<main")[1]
    )


def _reports(tmp_path, text: str):
    path = tmp_path / "client.yaml"
    path.write_text(
        "schema_version: 2\nclient: {id: acme, name: Acme, updated: 2026-12-30}\n"
        "defaults: {exposure: controlled}\n" + text
    )
    return load_profile(path).reports


@pytest.mark.parametrize(("text", "grafana", "metrics"), [
    ("", True, ""),  # Grafana by default, METRICS not
    ("reports: {grafana: off}", False, ""),
    ("reports: {grafana: on, metrics: off}", True, ""),
    ("reports: {metrics: {enabled: on, url: 'https://metrics.example.org/{tenant}/x'}}", True,
     "https://metrics.example.org/acme/x"),
    ("reports: {metrics: {url: 'https://metrics.example.org'}}", True, "https://metrics.example.org"),
    ("reports: {metrics: {enabled: off, url: 'https://metrics.example.org'}}", True, ""),
    ("reports: {metrics: {enabled: false}}", True, ""),
])  # fmt: skip
def test_the_profile_turns_each_dashboard_on_or_off(tmp_path, text, grafana, metrics) -> None:
    reports = _reports(tmp_path, text)
    assert reports == {"grafana": grafana, "metrics": metrics}
    page = guided_tools(Demo(), reports=reports).reports_page("")
    for name, on in (("Open in Grafana", grafana), ("Open in METRICS", bool(metrics))):
        assert (f"title='Not enabled for this client'>{name}</span>" in page) is not on
        assert (f"'>{name} <svg" in page) is on
    assert not metrics or f"href='{metrics}'" in page


@pytest.mark.parametrize("text", [
    "reports: {metrics: {enabled: on}}", "reports: {metrics: on}", "reports: {metrics: {url: 'http://m.example.org'}}",
    "reports: {metrics: {url: 'javascript:alert(1)'}}", "reports: {metrics: {}}", "reports: {power: on}",
])  # fmt: skip
def test_a_dashboard_without_a_sound_address_is_refused(tmp_path, text) -> None:
    with pytest.raises(ProfileError):
        _reports(tmp_path, text)


def test_the_delays_follow_the_sla_or_bod() -> None:
    base = {"lang": "en", "problem": "", "bod": (3, 4, 5)}
    bod = reportpages._delays({**base, "summary": {}})
    assert "BOD 26-04" in bod and "Overdue: 3, Due within 7 days: 4, Later: 5" in bod
    sla = {"by_priority": {"P<0>": {"overdue": 1, "due_soon": 2, "open": 10}}}
    ours = reportpages._delays({**base, "summary": {"sla": sla}})
    assert "P&lt;0&gt;" in ours and "Overdue: 1, Due within 7 days: 2, Later: 7" in ours
    assert "No open finding has a due date" in reportpages._delays({**base, "bod": (0, 0, 0), "summary": {}})


@pytest.mark.parametrize(("low", "high"), [(0, 0), (0, 1), (5, 5), (3, 7), (1200, 1450), (8730, 10070), (1, 90000),
                                           (172500, 174800)])  # fmt: skip
def test_the_ticks_hold_the_values_and_stay_few(low, high) -> None:
    bottom, top, step = reportpages.scale(low, high)
    assert 0 <= bottom <= low and high <= top and bottom < top and 1 <= (top - bottom) // step <= 6
    assert (top - bottom) % step == 0


def test_a_day_without_a_run_leaves_its_room() -> None:
    drawn = reportpages.line([("2026-12-01", 1), ("2026-12-02", 2), ("2026-12-11", 3)], "#000", "en", "x")
    x = [float(p.split(",")[0]) for p in drawn.split("points='")[1].split("'")[0].split()]
    assert (x[2] - x[1]) == pytest.approx(9 * (x[1] - x[0]), rel=0.01) and "<title>1 Dec: 1</title>" in drawn


def test_the_bar_leads_to_the_page_or_to_the_dashboards() -> None:
    there = {k: u for k, _, u in Frame(reports_url="https://g.example.org").links()}
    assert there["reports"] == "/reports"
    alone = {k: u for k, _, u in Frame(reports_url="https://g.example.org", pages=False).links()}
    assert alone["reports"] == "https://g.example.org"
