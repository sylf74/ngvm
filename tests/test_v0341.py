# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""v0.34.1: corrections — the security review of 08/12, the EPSS range and the visible escalations,
the validation notes of 04–11/12."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from detect.collect import load_targets, ssh_command
from detect.hostcheck import TargetError, check_scan_host, check_ssh_options
from detect.openvas import OpenvasConfig

from .test_restitution import ADMIN, needs_db, reporting_db  # noqa: F401 - fixture

ROOT = Path(__file__).resolve().parents[1]


# --- 1. SSH option injection from a targets file ---------------------------------------------------


def _targets(tmp_path, body: str) -> Path:
    p = tmp_path / "targets.yaml"
    p.write_text(body, encoding="utf-8")
    return p


@pytest.mark.parametrize(
    "line",
    [
        "{host: '-oProxyCommand=touch /tmp/pwned', method: trivy}",
        "{host: 'web01.example.org', user: '-oProxyCommand=id', method: trivy}",
        "{host: 'web01.example.org; id', method: trivy}",
        "{host: 'web01.example.org', ip: 'not-an-ip', method: trivy}",
    ],
)
def test_a_host_or_a_user_that_would_be_an_ssh_option_is_refused(tmp_path, line) -> None:
    p = _targets(tmp_path, f"client: lab\nssh: {{user: scan}}\ntargets:\n  - {line}\n")
    with pytest.raises(TargetError):
        load_targets(p)


def test_the_ssh_command_ends_the_options_before_the_destination(tmp_path) -> None:
    p = _targets(tmp_path, "client: lab\nssh: {user: scan}\ntargets:\n  - {host: 192.0.2.10, method: trivy}\n")
    tf = load_targets(p)
    cmd = ssh_command(tf, tf.targets[0], "true")
    assert cmd[-3:] == ["--", "scan@192.0.2.10", "true"]


@pytest.mark.parametrize(
    "options",
    [
        ["-o", "ProxyCommand=nc %h %p"],
        ["-oLocalCommand=id"],
        ["-o", "PermitLocalCommand=yes"],
        ["-o", "Include=/tmp/x"],
        ["-F", "/tmp/config"],
        ["-L", "8080:localhost:80"],
        ["-o", "ProxyJump=-oProxyCommand=id"],
    ],
)
def test_ssh_options_outside_the_allowlist_are_refused(options) -> None:
    with pytest.raises(TargetError):
        check_ssh_options(options, "ssh.options")


def test_allowed_ssh_options_pass_unchanged() -> None:
    opts = ["-o", "BatchMode=yes", "-oConnectTimeout=15", "-p", "2222", "-o", "ProxyJump=ops@bastion.example.org"]
    assert check_ssh_options(opts, "ssh.options") == [
        "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-p", "2222", "-o", "ProxyJump=ops@bastion.example.org",
    ]  # fmt: skip


def test_openvas_hosts_are_addresses_networks_ranges_or_names() -> None:
    for ok in ("192.0.2.0/24", "192.0.2.1-20", "2001:db8::/64", "scan-me.example.org", "198.51.100.7"):
        assert check_scan_host(ok, "hosts") == ok
    with pytest.raises(TargetError):
        OpenvasConfig.from_dict({"gmp": "tls://scanner.example.org:9390", "hosts": ["--oops"]})
    with pytest.raises(TargetError):
        OpenvasConfig.from_dict(
            {"gmp": "tls://scanner.example.org:9390", "hosts": ["192.0.2.0/24"], "exclude": ["a b"]}
        )


def test_the_example_targets_files_still_load() -> None:
    for p in sorted(ROOT.glob("examples/*/targets.yaml")):
        assert load_targets(p).targets or load_targets(p).openvas


# --- 2. Grafana: every variable of a query escaped, a statement timeout on the reading roles ------


def _queries(obj, out):
    if isinstance(obj, dict):
        if isinstance(obj.get("rawSql"), str):
            out.append(obj["rawSql"])
        if obj.get("type") == "query" and isinstance(obj.get("query"), str):
            out.append(obj["query"])
        for v in obj.values():
            _queries(v, out)
    elif isinstance(obj, list):
        for v in obj:
            _queries(v, out)
    return out


def test_no_dashboard_query_interpolates_a_variable_raw() -> None:
    import json

    files = sorted(ROOT.glob("deploy/charts/ngvm-portal/dashboards/*.json"))
    files += sorted(ROOT.glob("verdict/src/verdict/restitution/grafana/*.json"))
    assert files
    for f in files:
        for q in _queries(json.loads(f.read_text(encoding="utf-8")), []):
            raw = [
                m.group(0) for m in re.finditer(r"\$\{(\w+)(?::(\w+))?\}|\$(?!__)(\w+)", q) if m.group(2) != "sqlstring"
            ]
            assert not raw, f"{f.name}: {raw}"


@needs_db
def test_a_reading_role_has_a_statement_timeout(reporting_db) -> None:  # noqa: F811
    import psycopg

    from verdict.restitution import db

    admin = ADMIN
    role = reporting_db["reader"]
    db.init(admin, reporting_db["writer"])
    db.grant(admin, role, ["*"], password="not-a-real-password")
    with psycopg.connect(admin) as conn:
        cfg = conn.execute("SELECT rolconfig FROM pg_roles WHERE rolname = %s", (role,)).fetchone()[0]
    assert "statement_timeout=30s" in cfg
    db.grant(admin, role, ["*"], password="not-a-real-password", statement_timeout=0)
    with psycopg.connect(admin) as conn:
        cfg = conn.execute("SELECT rolconfig FROM pg_roles WHERE rolname = %s", (role,)).fetchone()[0]
    assert not cfg or not any(c.startswith("statement_timeout") for c in cfg)
    with pytest.raises(db.DatabaseError):
        db.grant(admin, role, ["*"], statement_timeout=-1)


# --- 3. The Word sheet's name read back from the watch's index ---------------------------------------


def test_a_file_name_of_the_index_is_a_plain_name() -> None:
    from via.alert import word

    assert word.checked_name("2026-12-07-acme-CVE-2026-0001.docx", ".docx").endswith(".docx")
    for bad in ("../../etc/x.docx", "-x.docx", "a/b.docx", "x.ctx.en.json", "", None, "..docx"):
        with pytest.raises(ValueError):
            word.checked_name(bad, ".docx")


def test_the_pdf_conversion_takes_only_a_word_file_of_the_job(tmp_path) -> None:
    from via.alert import word

    odd = tmp_path / "-oops.docx"
    odd.write_bytes(b"x")
    for path in (odd, tmp_path / "missing.docx", tmp_path / "x.txt"):
        with pytest.raises(word.ConversionError):
            word.to_pdf(path, tmp_path / "pdf")


def test_the_sender_refuses_an_index_entry_that_names_a_path(tmp_path) -> None:
    from via.service.sender import _word

    a = {"docx": "../../outside.docx", "ctx": {"en": "x.ctx.en.json"}}
    with pytest.raises(ValueError):
        _word(a, tmp_path, "en", "", None, "", ["docx"], None, lambda: "2026-12-14")
    a = {"docx": "ok.docx", "ctx": {"en": "../x.ctx.en.json"}}
    with pytest.raises(ValueError):
        _word(a, tmp_path, "en", "", None, "", ["docx"], None, lambda: "2026-12-14")
    assert not (tmp_path.parent / "outside.docx").exists()


# --- 4. HSTS on the pages a browser opens ----------------------------------------------------------


def test_every_page_ingress_gets_hsts_with_traefik() -> None:
    import yaml

    t = ROOT / "deploy/charts/ngvm-tenant/templates"
    values = yaml.safe_load((ROOT / "deploy/charts/ngvm-tenant/values.yaml").read_text(encoding="utf-8"))
    assert values["hsts"] == {"enabled": True, "maxAgeSeconds": 31536000, "includeSubDomains": False}
    helpers = (t / "_helpers.tpl").read_text(encoding="utf-8")
    assert "stsSeconds:" in helpers and '"%s-%s-%s-hsts@kubernetescrd"' in helpers
    for page, component in (("review", "review"), ("chat", "chat"), ("dispatch", "dispatch"), ("dev-idp", "idp-dev")):
        text = (t / f"{page}.yaml").read_text(encoding="utf-8")
        assert '"ngvm-tenant.hstsMiddleware" (dict "root" .' in text and f'"component" "{component}"' in text
        assert '"ngvm-tenant.traefikMiddlewares" (dict "root" .' in text


# --- 5. Settings: declared fields only, values checked at start ------------------------------------


def _load(tmp_path, monkeypatch, text: str = "", **env):
    from ngvm.config import load_settings

    for k in list(__import__("os").environ):
        if k.startswith(("NGVM_", "A2VM_", "VERDICT_")):
            monkeypatch.delenv(k, raising=False)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    p = tmp_path / "settings.yaml"
    p.write_text(text, encoding="utf-8")
    return load_settings(p)


@pytest.mark.parametrize("key", ["__class__", "__init__", "base_urls", "tls"])
def test_a_settings_file_sets_declared_fields_only(tmp_path, monkeypatch, key) -> None:
    with pytest.raises(ValueError, match="unknown key"):
        _load(tmp_path, monkeypatch, f"llm:\n  {key}: x\n")


@pytest.mark.parametrize(
    ("env", "needle"),
    [
        ({"NGVM_LLM_BASE_URL": "http://llm.example.org/v1"}, "llm.base_url (NGVM_LLM_BASE_URL) must use https"),
        ({"NGVM_LLM_BASE_URL": "https://user:pw@llm.example.org/v1"}, "must not carry credentials"),
        ({"NGVM_LLM_BASE_URL": "ftp://llm.example.org"}, "must be an https URL"),
        ({"NGVM_LLM_FAMILY": "gpt-5"}, "llm.family (NGVM_LLM_FAMILY): one of"),
        ({"NGVM_LLM_REASONING": "max"}, "llm.reasoning"),
        ({"NGVM_LLM_MAX_CALLS": "-1"}, "llm.max_calls (NGVM_LLM_MAX_CALLS) must be 0 or more"),
        ({"NGVM_LLM_MAX_CALLS": "abc"}, "NGVM_LLM_MAX_CALLS is not a valid max_calls value"),
        ({"NGVM_GTI_DAILY_CALLS": "lots"}, "NGVM_GTI_DAILY_CALLS is not a valid"),
        ({"NGVM_RELAY_HOSTS": "www.cisa.gov,-oops"}, "relay_hosts"),
        ({"NGVM_INTEL_URL": "http://intel.example.org"}, "sources.intel_url (NGVM_INTEL_URL) must use https"),
    ],
)
def test_a_value_a_service_cannot_use_safely_stops_it_with_the_variable_named(tmp_path, monkeypatch, env, needle):
    with pytest.raises(ValueError) as exc:
        _load(tmp_path, monkeypatch, **env)
    assert needle in str(exc.value)
    for value in env.values():
        if "pw@" in value:
            assert value not in str(exc.value)  # a value is never repeated


def test_http_is_accepted_to_internal_hosts(tmp_path, monkeypatch) -> None:
    for url in (
        "http://10.0.10.103:8000/v1",
        "http://vllm:8000/v1",
        "http://vllm.llm.svc.cluster.local:8000/v1",
        "http://ngvm-via-intel.ngvm-via:8080",
        "http://localhost:8000/v1",
    ):
        assert _load(tmp_path, monkeypatch, NGVM_LLM_BASE_URL=url).llm.base_urls == [url]
    s = _load(
        tmp_path, monkeypatch, NGVM_LLM_BASE_URL="http://llm.corp.example/v1", NGVM_HTTP_ALLOWED_HOSTS="corp.example"
    )
    assert s.llm.base_urls == ["http://llm.corp.example/v1"]
    with pytest.raises(ValueError, match="gti_url"):
        _load(tmp_path, monkeypatch, "sources:\n  gti_url: http://10.0.0.1/api\n")


def test_the_shipped_settings_pass_the_checks(tmp_path, monkeypatch) -> None:
    from ngvm.config import load_settings

    for k in list(__import__("os").environ):
        if k.startswith(("NGVM_", "A2VM_", "VERDICT_")):
            monkeypatch.delenv(k, raising=False)
    load_settings(ROOT / "config/settings.yaml")


# --- 6. Fake secrets in the tests read as such -----------------------------------------------------


def test_the_tests_use_passwords_that_read_as_fake() -> None:
    pattern = re.compile(r"s3cret-pw|S3cret-pw|pw-0123456789")
    hits = [p.name for p in sorted((ROOT / "tests").glob("test_*.py")) if pattern.search(p.read_text(encoding="utf-8"))]
    assert hits == [] or hits == ["test_v0341.py"]


# --- 18. EPSS: a range, the previous run's state inside it -----------------------------------------


def _policy(**esc):
    from verdict.policy import Policy

    return Policy.from_dict({"escalations": esc} if esc else {})


def test_epss_raises_above_the_range_keeps_inside_and_withdraws_below() -> None:
    from verdict.policy import escalate

    p = _policy()  # default [0.10, 0.20]
    assert p.epss_attend_range == (0.10, 0.20)
    assert escalate("track", "60 days", 0.25, p)[0] == "ATTEND"
    assert escalate("track", "60 days", 0.15, p)[0] == "TRACK"  # a new finding inside the range
    decision, reasons, esc = escalate("track", "60 days", 0.15, p, held=True)
    assert decision == "ATTEND" and esc[-1]["rule"] == "epss" and esc[-1]["held"] is True
    assert esc[-1]["range"] == [0.10, 0.20] and "raised before" in reasons[-1]
    assert escalate("track", "60 days", 0.07, p, held=True)[0] == "TRACK"
    assert escalate("track", "60 days", None, p, held=True)[0] == "TRACK"


def test_one_number_is_a_threshold_null_disables_and_the_old_key_is_read() -> None:
    from verdict.policy import escalate

    assert _policy(epss_attend_range=0.3).epss_attend_range == (0.3, 0.3)
    assert escalate("track", "60 days", 0.9, _policy(epss_attend_range=None))[0] == "TRACK"
    assert _policy(epss_attend_threshold=0.1).epss_attend_range == (0.1, 0.1)
    for bad in ([0.3, 0.1], [0.1, 1.5], "x", [0.1]):
        with pytest.raises(ValueError, match="epss_attend_range"):
            _policy(epss_attend_range=bad)


def test_the_shipped_settings_use_the_range() -> None:
    import yaml

    from verdict.policy import Policy

    data = yaml.safe_load((ROOT / "config/settings.yaml").read_text(encoding="utf-8"))
    assert Policy.from_dict(data["policy"]).epss_attend_range == (0.10, 0.20)


# --- 19. Escalations visible, and the policy never lowers -----------------------------------------


def test_a_mapping_below_cisa_s_is_refused_a_stricter_one_is_an_escalation() -> None:
    from verdict.policy import Policy, escalate

    for low in ({"act": "ATTEND"}, {"attend": "TRACK"}, {"track*": "TRACK"}):
        with pytest.raises(ValueError, match="only raise"):
            Policy.from_dict({"decision_mapping": low})
    p = Policy.from_dict({"decision_mapping": {"track": "ATTEND"}})
    assert escalate("track", "60 days", None, p)[2] == [{"rule": "mapping", "from": "TRACK", "to": "ATTEND"}]


def test_no_combination_ever_ends_below_the_ssvc_outcome() -> None:
    from ngvm.ssvc import BOD_TIMELINES
    from verdict.policy import DEFAULT_MAPPING, LEVELS, Policy, escalate

    policies = [
        Policy.from_dict({}),
        Policy.from_dict({"escalations": {"epss_attend_range": None}}),
        Policy.from_dict({"escalations": {"epss_attend_range": 0.5, "bod_3_days_to_act": False}}),
        Policy.from_dict({"escalations": {"bod_14_days_min_attend": False}, "decision_mapping": {"track": "ATTEND"}}),
    ]
    for p in policies:
        for outcome in DEFAULT_MAPPING:
            for bod in BOD_TIMELINES:
                for epss in (None, 0.0, 0.05, 0.1, 0.15, 0.2, 0.5, 1.0):
                    for held in (False, True):
                        decision, _, escalations = escalate(outcome, bod, epss, p, held)
                        assert LEVELS.index(decision) >= LEVELS.index(DEFAULT_MAPPING[outcome])
                        for e in escalations:
                            assert LEVELS.index(e["to"]) > LEVELS.index(e["from"])


def test_a_bod_raise_is_recorded_and_described() -> None:
    from verdict.policy import describe_escalation, escalate, escalated_by

    decision, _, esc = escalate("attend", "3 days", 0.01, _policy())
    assert decision == "ACT" and esc == [{"rule": "bod-3d", "from": "ATTEND", "to": "ACT", "bod": "3 days"}]
    assert describe_escalation(esc[0]) == "raised ATTEND → ACT: BOD 26-04 delay “3 days”"
    assert escalated_by(esc) == "bod-3d" and escalated_by([]) == ""
    e = escalate("track", "60 days", 0.15, _policy(), held=True)[2][0]
    assert (
        describe_escalation(e)
        == "raised TRACK → ATTEND: EPSS 0.150, inside the range 0.1–0.2, kept from the previous run"
    )


def test_the_previous_run_s_raises_are_read_from_its_escalations_or_its_reasons() -> None:
    from verdict.downgrades import epss_held

    doc = {
        "rows": [
            {"cve_id": "CVE-2026-0001", "asset_id": "a", "finding_id": "f1", "escalations": [{"rule": "epss"}]},
            {"cve_id": "CVE-2026-0002", "asset_id": "a", "finding_id": "f2",
             "reasons": ["SSVC CISA Coordinator: track -> TRACK", "raised to ATTEND: EPSS 0.130 >= 0.1"]},
            {"cve_id": "CVE-2026-0003", "asset_id": "a", "finding_id": "f3", "reasons": ["raised to ACT: BOD"]},
        ]
    }  # fmt: skip
    assert epss_held(doc) == {"CVE-2026-0001", "CVE-2026-0002"}  # v0.39.0: the state is the CVE's
    assert epss_held(None) == set()


def test_the_graph_has_a_policy_point_between_the_outcome_and_the_decision() -> None:
    from verdict.service import ssvcgraph

    rows = [
        {"ssvc_decision": "attend", "delivery_decision": "ACT", "escalations": [{"rule": "bod-3d"}]},
        {"ssvc_decision": "track", "delivery_decision": "ATTEND", "escalations": [{"rule": "epss"}]},
        {"ssvc_decision": "track", "delivery_decision": "TRACK", "escalations": []},
        {"ssvc_decision": "track", "delivery_decision": "ATTEND", "reasons": ["raised to ATTEND: BOD 26-04 delay"]},
    ]
    g = ssvcgraph.graph(rows)
    names = [c["point"] for c in g["columns"]]
    assert names[-3:] == ["ssvc_decision", "policy", "delivery_decision"]
    policy = {v["value"]: v["count"] for v in g["columns"][-2]["values"]}
    assert policy == {"unchanged": 1, "bod-14d": 1, "epss": 1, "bod-3d": 1}
    assert {"from": ["policy", "epss"], "to": ["delivery_decision", "ATTEND"], "count": 1} in g["links"]


# --- 20.1 Mission & well-being: its true origin ----------------------------------------------------


def test_mission_and_well_being_say_where_they_come_from() -> None:
    from ngvm.models import Attribute
    from verdict.triage import mission_origin

    declared = Attribute("essential", "declared"), Attribute("minimal", "declared")
    assert mission_origin(*declared) == ("asset-profile", "essential/minimal")
    worst = Attribute("essential", "default", "worst case"), Attribute("minimal", "default", "worst case")
    source, note = mission_origin(*worst)
    assert source == "assumed" and "mission default (worst case)" in note
    rule = Attribute("support", "rule", "lab servers"), Attribute("minimal", "rule", "lab servers")
    assert mission_origin(*rule)[0] == "rule"
    mixed = Attribute("support", "cmdb", "CI-42"), Attribute("minimal", "rule", "lab servers")
    assert mission_origin(*mixed)[0] == "cmdb+rule"


def test_a_real_run_records_escalations_and_publishes_them(settings, sources, profile, tmp_path) -> None:
    from verdict.reporting import build

    from .test_restitution import _run

    run = _run(settings, sources, profile, tmp=tmp_path)
    raised = [r for r in run.rows if r.escalations]
    for r in run.rows:
        assert r.mission_wellbeing.source != "asset-inventory"
        if r.delivery_decision != {"act": "ACT", "attend": "ATTEND", "track*": "ATTEND"}.get(r.ssvc_decision, "TRACK"):
            assert r.escalations, (r.cve_id, r.ssvc_decision, r.delivery_decision)
    data = build(run, settings.policy)
    by_id = {d["finding_id"]: d for d in data["decisions"]}
    for r in raised:
        assert by_id[r.finding_id]["escalated_by"] == ",".join(e["rule"] for e in r.escalations)


# --- 7. A CVE alerted before comes back only on a material change, as an update -------------------


def _state(**facts):
    from via.alert.watch import State

    st = State()
    st.alerted = {"CVE-2026-111497": "2026-11-01"}
    st.alerted_facts = {"CVE-2026-111497": {"assets": ["web01"], "fixes": ["KB-1"], "kev": False, **facts}}
    return st


def test_a_revision_without_anything_new_is_not_alerted_again() -> None:
    from via.alert.watch import changes

    # 30 days later: the 14 days no longer free the CVE by themselves
    assert changes(_state(), ["CVE-2026-111497"], ["web01"], ["KB-1"], set()) == []


def test_what_is_new_makes_an_update() -> None:
    from via.alert.watch import changes

    st = _state()
    assert changes(st, ["CVE-2026-111497"], ["web01", "web02"], ["KB-1"], set()) == ["new asset: web02"]
    assert changes(st, ["CVE-2026-111497"], ["web01"], ["KB-1", "KB-2"], set()) == ["new fix: KB-2"]
    assert changes(st, ["CVE-2026-111497"], ["web01"], ["KB-1"], {"CVE-2026-111497"}) == [
        "KEV: CVE-2026-111497 now known exploited"
    ]
    assert changes(st, ["CVE-2026-111497", "CVE-2026-2"], ["web01"], ["KB-1"], set()) == ["new CVE: CVE-2026-2"]


def test_a_cve_alerted_before_v0341_comes_back_only_with_a_new_cve() -> None:
    from via.alert.watch import State, changes

    st = State()
    st.alerted = {"CVE-2026-111497": "2026-10-01"}
    assert changes(st, ["CVE-2026-111497"], ["web01"], ["KB-9"], set()) == []
    assert changes(st, ["CVE-2026-111497", "CVE-2026-3"], ["web01"], [], set()) == ["new CVE: CVE-2026-3"]


def test_an_update_says_so_in_its_subject() -> None:
    from via.alert.mailhtml import subject

    text = "# [Update] [Information] Microsoft Windows: new asset\n"
    out = subject(text, {"level": "info", "update": ["new asset: web02"]}, "en")
    assert out == "[Update] [Information] Microsoft Windows: new asset"
    assert subject("# [Information] X\n", {"level": "info"}, "fr") == "[Information] X"


def test_the_state_keeps_what_was_alerted(tmp_path) -> None:
    from via.alert.watch import State

    st = _state()
    st.alerted["CVE-2026-111497"] = __import__("datetime").date.today().isoformat()
    st.path = tmp_path / "state.json"
    st.save()
    again = State.load(st.path)
    assert again.alerted_facts["CVE-2026-111497"]["assets"] == ["web01"]


# --- 8–10. The run page: a source never received, why a step failed, whose figures -------------------


def test_a_source_that_never_pushed_reads_never_received() -> None:
    from verdict.service.supervision import _detection

    page = _detection({"late_or_refused": [
        {"collector": "lab-lan", "source": "dnf-updateinfo", "age_hours": None, "stale": True},
        {"collector": "lab-lan", "source": "trivy", "age_hours": 72.0, "stale": True},
    ]})  # fmt: skip
    assert "lab-lan/dnf-updateinfo: never received" in page and "? ago" not in page
    assert "lab-lan/trivy: last push 3 d ago" in page


def test_a_failed_step_keeps_why_from_its_log(tmp_path) -> None:
    from ngvm.progress import main, summary
    from verdict.service.supervision import _step_card

    log = tmp_path / "step.log"
    log.write_text(
        "NGVM 0.34.1, tenant lab, step collect\n"
        "  WARN  cyberwatch from lab-lan: latest from 2026-11-30 (174.92 h old), left out\n"
        "  WARN  dnf-updateinfo: nothing received yet\n"
        "lab: no detection received from the collectors\n",
        encoding="utf-8",
    )
    said = summary(log)
    assert said[0].startswith("WARN  cyberwatch") and said[-1] == "lab: no detection received from the collectors"
    run_file = tmp_path / "started"
    run_file.write_text("20261207T083217")
    assert main(["start", "--step", "collect", "--dir", str(tmp_path / "p"), "--run-file", str(run_file)]) == 0
    args = ["end", "--step", "collect", "--code", "1", "--dir", str(tmp_path / "p"), "--run-file", str(run_file)]
    assert main([*args, "--log", str(log)]) == 0
    record = __import__("json").loads((tmp_path / "p" / "01-collect.json").read_text())
    assert record["state"] == "failed" and record["summary"] == said
    card = _step_card(record)
    assert "no detection received" in card and "nothing received yet" in card
    assert "no detection" not in _step_card({**record, "state": "done"})
    assert summary(tmp_path / "missing.log") == [] and summary(None) == []


def test_the_service_keeps_a_short_summary_only() -> None:
    import inspect

    from verdict.service import server

    src = inspect.getsource(server.Service)
    assert 'said = data.get("summary")' in src and "[:6]" in src and "x[:200]" in src


def test_a_run_that_stopped_says_whose_figures_the_page_shows() -> None:
    from verdict.service.supervision import _detection, _triage, run_moment

    assert run_moment("20261204T083351071202Z-9ef759c02313") == "2026-12-04T08:33:51+00:00"
    as_of = {"run_started_at": "2026-12-07T08:32:16+00:00", "stopped_at": "collect",
             "figures_run": "20261204T083351071202Z-9ef759c02313"}  # fmt: skip
    page = _detection({"assets": 3, "as_of": as_of})
    assert "this run stopped at collect: figures of the last run published" in page
    assert "figures of the run of" not in page
    assert "this run stopped at collect" in _triage({"findings": {}, "as_of": as_of})
    assert "figures of the run of" in _detection({"as_of": {"run_started_at": "2026-12-07T08:32:16+00:00"}})


# --- 11. --version on every command line ------------------------------------------------------------


def test_every_command_line_says_its_version(capsys) -> None:
    from detect.cli import main as detect_main
    from dispatch.cli import main as dispatch_main
    from ngvm import __version__
    from ngvm.cli import main as ngvm_main
    from verdict.cli import main as verdict_main
    from via.cli import main as via_main

    for name, main in (("ngvm", ngvm_main), ("detect", detect_main), ("dispatch", dispatch_main)):
        with pytest.raises(SystemExit) as exc:
            main(["--version"])
        assert exc.value.code == 0 and capsys.readouterr().out.strip() == f"{name} {__version__}"
    for name, main in (("via", via_main), ("verdict", verdict_main)):
        assert main(["--version"]) == 0 and capsys.readouterr().out.strip() == f"{name} {__version__}"


# --- 13. `ngvm tenant new`: progress, saved answers, hints, proposals, copy ---------------------------


class _Done:
    def __init__(self, code=0, out="", err=""):
        self.returncode, self.stdout, self.stderr = code, out, err


def test_the_answers_are_saved_as_they_come_and_taken_up_again(tmp_path) -> None:
    from ngvm import tenant

    said: list[str] = []
    feed = iter(["acme-lab", "", "", ""])

    def read(prompt: str) -> str:
        try:
            return next(feed)
        except StopIteration:
            raise EOFError from None

    code = tenant.cmd_new(None, str(tmp_path), False, read=read, write=said.append, discover=False)
    assert code == 130 and any("Stopped. The answers so far" in x for x in said)
    assert any("block 2/9, 4 answered so far" in x for x in said)
    partial = __import__("yaml").safe_load((tmp_path / tenant.PARTIAL).read_text())
    assert partial["tenant"]["id"] == "acme-lab"
    prompts: list[str] = []
    feed2 = iter(["y", ""])

    def read2(prompt: str) -> str:
        prompts.append(prompt)
        try:
            return next(feed2)
        except StopIteration:
            raise EOFError from None

    tenant.cmd_new(None, str(tmp_path), False, read=read2, write=lambda _: None, discover=False)
    assert "Tenant id (= GitLab project name) (acme-lab): " in prompts


def test_a_shared_service_makes_the_relay_questions_moot() -> None:
    from ngvm import tenant

    given = __import__("yaml").safe_load((ROOT / "tests/fixtures/tenant-answers.yaml").read_text())
    p = tenant.Prompter(given=given, interactive=False)
    a = tenant.questionnaire(p)
    assert a["intel"]["url"] and a["cluster"]["relay"] is False


def test_the_cluster_proposes_its_default_ingress_class_and_says_when_cert_manager_is_absent(monkeypatch) -> None:
    import json
    import shutil

    from ngvm import tenant

    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/kubectl")
    classes = {"items": [
        {"metadata": {"name": "traefik", "annotations": {"ingressclass.kubernetes.io/is-default-class": "true"}},
         "spec": {"controller": "traefik.io/ingress-controller"}},
        {"metadata": {"name": "nginx"}, "spec": {"controller": "k8s.io/ingress-nginx"}},
    ]}  # fmt: skip

    def run(cmd, **_):
        if cmd[2] == "ingressclass":
            return _Done(0, json.dumps(classes))
        return _Done(1, "", "error: the server doesn't have a resource type clusterissuers")

    proposals, facts = tenant.discover_cluster(run)
    assert proposals == {"cluster": {"ingress_class": "traefik", "ingress_controller": "traefik"}}
    assert facts["cert_manager"] is False and facts["ingress_classes"][0] == "traefik (traefik, default)"
    asked: list[str] = []

    def read(q: str) -> str:
        asked.append(q)
        if len(asked) > 25:  # far enough: past the cluster's questions
            raise EOFError
        return ""

    given = {"tenant": {"id": "acme"}, "gitlab": {"agent": "acme/k8s:ngvm"}, **proposals}
    p = tenant.Prompter(given=given, interactive=True, read=read, write=lambda _: None, facts=facts)
    with pytest.raises(EOFError):
        tenant.questionnaire(p)
    assert any(q.startswith("Ingress class") and "(traefik)" in q for q in asked)
    assert not any("ClusterIssuer" in q for q in asked) and p.out["cluster"]["cluster_issuer"] == ""


def test_copying_a_tenant_reads_its_visible_variables_legacy_names_included() -> None:
    from ngvm import tenant

    values = {
        ("A2VM_K8S_CONTEXT", "acme/ngvm/clients"): "acme/ngvm/k8s:ngvm",
        ("A2VM_INTAKE_HOST", "acme/ngvm/clients/lab"): "detect-lab.ngvm.example",
        ("A2VM_INTAKE_INGRESS_CONTROLLER", "acme/ngvm/clients/lab"): "traefik",
        ("NGVM_INTEL_URL", "acme/ngvm/clients"): "http://ngvm-via-intel.ngvm-via:8080",
        ("NGVM_HTTPS_PROXY", "acme/ngvm"): "http://proxy.example.org:8080",
    }
    seen: list[list[str]] = []

    def run(cmd, **_):
        seen.append(cmd)
        value = values.get((cmd[3], cmd[5]))
        return _Done(0, value + "\n") if value else _Done(1, "", "404")

    proposals, notes = tenant.like_defaults("acme/ngvm/clients/lab", run=run)
    assert proposals["gitlab"]["agent"] == "acme/ngvm/k8s:ngvm"
    assert proposals["cluster"]["domain"] == "ngvm.example"
    assert proposals["cluster"]["ingress_controller"] == "traefik"
    assert proposals["cluster"]["proxy"] is True and proposals["intel"]["url"].startswith("http://ngvm-via-intel")
    assert all(c[:3] == ["glab", "variable", "get"] for c in seen)
    assert not any("TOKEN" in c[3] or "PASSWORD" in c[3] or "SECRET" in c[3] for c in seen)


def test_a_copied_value_is_not_asked_again_but_the_tenant_s_own_are() -> None:
    from ngvm import tenant

    asked: list[str] = []
    given = {"gitlab": {"agent": "acme/ngvm/k8s:ngvm"}, "tenant": {"id": "lab"}}
    p = tenant.Prompter(given=given, interactive=True, read=lambda q: asked.append(q) or "", write=lambda _: None,
                        accept_known=True, always_ask=tenant.ALWAYS_ASK, origin="acme/ngvm/clients/lab")  # fmt: skip
    p.ask("gitlab.agent", "Kubernetes agent", None)
    p.ask("tenant.id", "Tenant id", None)
    assert asked == ["Tenant id (lab): "]
    assert p.out == {"gitlab": {"agent": "acme/ngvm/k8s:ngvm"}, "tenant": {"id": "lab"}}


# --- 14. `ngvm tenant rename-variables` ----------------------------------------------------------------


def test_legacy_variables_are_copied_with_their_flags_and_never_printed() -> None:
    import json

    from ngvm import tenant

    listing = [
        {"key": "A2VM_INTAKE_HOST", "value": "detect-lab.example.org", "variable_type": "env_var",
         "protected": False, "masked": False, "raw": True, "environment_scope": "*"},
        {"key": "A2VM_LLM_API_KEY", "value": "not-a-real-password-0123", "variable_type": "env_var",
         "protected": True, "masked": True, "raw": False, "environment_scope": "*"},
        {"key": "A2VM_PROXY_CA", "value": "-----BEGIN CERTIFICATE-----", "variable_type": "file",
         "protected": True, "masked": False, "raw": False, "environment_scope": "*"},
        {"key": "NGVM_PROXY_CA", "value": "-----BEGIN CERTIFICATE-----", "variable_type": "file",
         "protected": True, "masked": False, "raw": False, "environment_scope": "*"},
    ]  # fmt: skip
    calls: list[tuple[list[str], str | None]] = []

    def run(cmd, input=None, **_):  # noqa: A002
        calls.append((cmd, input))
        if "--paginate" in cmd:
            return _Done(0, json.dumps(listing))
        return _Done(0, json.dumps(json.loads(input)) if input else "{}")

    out: list[str] = []
    assert tenant.rename_variables("acme/ngvm/clients/lab", run=run, write=out.append) == 0
    assert any(x.startswith("PLAN  acme/ngvm/clients/lab: A2VM_INTAKE_HOST -> NGVM_INTAKE_HOST") for x in out)
    assert any("A2VM_PROXY_CA -> NGVM_PROXY_CA: exists already" in x for x in out)
    assert len(calls) == 1  # the plan only
    out.clear()
    calls.clear()
    assert tenant.rename_variables("acme/ngvm/clients/lab", apply=True, delete=True, run=run, write=out.append) == 0
    posts = [json.loads(i) for c, i in calls if "POST" in c]
    assert {p["key"] for p in posts} == {"NGVM_INTAKE_HOST", "NGVM_LLM_API_KEY"}
    key = next(p for p in posts if p["key"] == "NGVM_LLM_API_KEY")
    assert key["masked"] is True and key["protected"] is True and key["raw"] is False
    deleted = [c for c, _ in calls if "DELETE" in c]
    assert len(deleted) == 3
    for cmd, _ in calls:
        assert not any("not-a-real-password" in part for part in cmd)  # values only on stdin
    assert not any("not-a-real-password" in x or "detect-lab.example.org" in x for x in out)


# -- 15. the push through Azure Blob --------------------------------------------------------------------
BLOB = ROOT / "deploy" / "collector" / "blob"


def test_the_blob_kit_is_complete_and_parses() -> None:
    import os
    import subprocess

    names = {"ngvm-trivy-push", "ngvm-trivy-push.service", "ngvm-trivy-push.timer", "ngvm-fetch-trivy-blob"}
    names.add("blob.conf")
    assert names <= {p.name for p in BLOB.iterdir()}
    for script in ("ngvm-trivy-push", "ngvm-fetch-trivy-blob"):
        path = BLOB / script
        assert os.access(path, os.X_OK)
        assert subprocess.run(["bash", "-n", str(path)], capture_output=True).returncode == 0
        assert "set -euo pipefail" in path.read_text()
    timer = (BLOB / "ngvm-trivy-push.timer").read_text()
    assert "Persistent=true" in timer
    assert "ExecStartPre=/usr/local/bin/ngvm-fetch-trivy-blob" in (BLOB / "blob.conf").read_text()
    doc = (ROOT / "docs" / "collectors.md").read_text()
    assert "## 7. Hosts the collector cannot reach: push through Azure Blob (v0.34.1)" in doc
    assert "--permissions cw" in doc and "--permissions rld" in doc


def test_the_push_scans_as_the_collector_does() -> None:
    from detect.collect import SKIP_DIRS

    text = (BLOB / "ngvm-trivy-push").read_text()
    for d in SKIP_DIRS:
        assert f"--skip-dirs '{d}'" in text
    assert "--pkg-types os" in text and '"$NGVM_BLOB_URL/$NAME.json?$SAS"' in text


def test_the_fetch_takes_only_plain_host_files(tmp_path) -> None:
    import subprocess

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log = tmp_path / "curl.log"
    listing = "".join(f"<Name>{n}</Name>" for n in ("web-01.json", "../etc.json", "-o.json", "notes.txt", "db_02.json"))
    curl = bin_dir / "curl"
    curl.write_text(
        "#!/bin/bash\n"
        f'echo "$*" >> {log}\n'
        'out=""; prev=""\n'
        'for a in "$@"; do [ "$prev" = "-o" ] && out="$a"; prev="$a"; done\n'
        'case "$*" in\n'
        f'  *comp=list*) echo "<EnumerationResults>{listing}</EnumerationResults>" ;;\n'
        "  *DELETE*) : ;;\n"
        '  *) echo "{}" > "$out" ;;\n'
        "esac\n"
    )
    chown = bin_dir / "chown"
    chown.write_text("#!/bin/sh\nexit 0\n")
    curl.chmod(0o755)
    chown.chmod(0o755)
    sas = tmp_path / "sas"
    sas.write_text("?sv=2024&sig=not-a-real-signature\r\n")
    folder = tmp_path / "import"
    env = {"PATH": f"{bin_dir}:/usr/bin:/bin"}
    url = "https://account.blob.core.windows.example/ngvm-trivy"
    command = ["bash", str(BLOB / "ngvm-fetch-trivy-blob"), url, str(sas), str(folder)]
    run = subprocess.run(command, capture_output=True, text=True, env=env)
    assert run.returncode == 0, run.stderr
    assert sorted(p.name for p in folder.iterdir()) == ["db_02.json", "web-01.json"]
    assert "2 file(s) fetched" in run.stdout
    assert "not-a-real-signature" not in run.stdout + run.stderr
    calls = log.read_text()
    assert calls.count("DELETE") == 2 and "?sv=2024&sig=" in calls and "??" not in calls


# -- 16. the relay out of its hours ---------------------------------------------------------------------
def _intel_behind_relay(tmp_path, up: bool):
    import httpx

    from ngvm.config import load_settings
    from ngvm.service import TokenSet
    from via.intel.service import IntelService, IntelStore

    digests = tmp_path / "digests"
    digests.write_text("")
    settings = load_settings(ROOT / "config" / "settings.yaml")
    settings.sources.cache_dir = str(tmp_path / "cache")
    settings.sources.relay_url = "https://relay.example.org"
    settings.sources.relay_hosts = ["osv-vulnerabilities.storage.googleapis.com", "raw.githubusercontent.com"]
    service = IntelService(TokenSet.load(digests, {"read", "radar"}), IntelStore(tmp_path / "store"), settings)
    calls = []

    def answer(request):
        calls.append(str(request.url))
        if not up:
            raise httpx.ConnectTimeout("timed out", request=request)
        return httpx.Response(404)

    service.transport = httpx.MockTransport(answer)
    return service, calls


def test_the_osv_refresh_is_skipped_in_one_line_when_the_relay_is_off(tmp_path) -> None:
    from via.intel.cli import _relay_skipped

    service, calls = _intel_behind_relay(tmp_path, up=False)
    lines = service.sync_osv(["PyPI", "npm"])
    assert len(lines) == 1 and _relay_skipped(lines)
    assert lines[0].startswith("relay https://relay.example.org unreachable (ConnectTimeout")
    assert "tried again in 30 minutes" in lines[0] and "Relay hours" in lines[0]
    assert calls == ["https://relay.example.org/"]  # the relay only: no source tried


def test_the_osv_refresh_goes_on_when_the_relay_answers(tmp_path) -> None:
    from via.intel.cli import _relay_skipped

    service, calls = _intel_behind_relay(tmp_path, up=True)
    lines = service.sync_osv(["PyPI"])
    assert not _relay_skipped(lines) and calls[0] == "https://relay.example.org/" and len(calls) > 1


def test_the_new_cves_answer_503_with_the_relay_off(tmp_path) -> None:
    from via.intel.service import Problem

    service, _ = _intel_behind_relay(tmp_path, up=False)
    with pytest.raises(Problem) as err:
        service._new_records("", "", "", {}, None, 20, 0)
    assert err.value.status == 503 and "relay https://relay.example.org unreachable" in err.value.detail


def test_the_relay_hours_are_documented() -> None:
    readme = (ROOT / "deploy" / "relay" / "README.md").read_text()
    assert "out of the relay's hours (v0.34.1)" in readme and "OSV refresh skipped" in readme
    assert "**Relay hours (v0.34.1).**" in (ROOT / "docs" / "operations.md").read_text()


def test_release_recorded() -> None:
    assert "## v0.34.1 — " in (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    hld = (ROOT / "docs" / "hld" / "00-product-strategy.md").read_text(encoding="utf-8")
    assert "| v0.34.1 (current) |" in hld or "| v0.34.1 |" in hld  # the next release takes "(current)"
    chart = (ROOT / "deploy/charts/ngvm-tenant/Chart.yaml").read_text()
    assert re.search(r"^version: 0\.(34\.([1-9]|\d\d+)|(3[5-9]|[4-9]\d)\.\d+)$", chart, re.M)
