# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""v0.37.1: corrections of the bootstrap of a tenant (v0.36.0) found on a tenant made by hand.

- a tenant whose CI/CD variables still carry the former A2VM_ names is exported under the NGVM_ names the
  pipeline reads them as: the secrets file, the hidden values found again, the variables inherited;
- a collector's token never goes to the variables a new tenant replays;
- `--from` for a new tenant asks its own answers even when they have a default; a collector on a VM of the
  exported tenant gets its own instance by default;
- the tenant's own delays (SLA) and what its rules set besides the exposure are kept;
- a rule matching every host is written last, and `ngvm validate` warns of a rule another before it hides.
"""

from __future__ import annotations

import base64
import json
import re
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import unquote

import yaml

from ngvm import tenant
from ngvm import tenant_export as tx
from ngvm.profile import load_profile, shadowed_rules

from .conftest import ROOT

PROJECT = "acme/ngvm/clients/fleet"
PEM = "-----BEGIN CERTIFICATE-----\nMIIBexample\n-----END CERTIFICATE-----\n"

CLIENT = """schema_version: 2
client: {id: fleet, name: Fleet, updated: 2026-11-10}
sla:
  calendar: business
  holidays: FR
  timezone: Europe/Paris
  rules:
    - {priority: P0, days: 2, calendar: calendar, when: {kev: true}}
    - {priority: P1, days: 5, when: {level: ACT, exposure: open}}
    - {priority: P2, days: 10, when: {level: ACT, exposure: controlled}}
    - {priority: P3, days: 15, when: {level: ACT}}
    - {priority: P4, days: 30, when: {level: ATTEND, exposure: open}}
    - {priority: P5, days: 90, when: {level: ATTEND}}
alerts: {level: all, mail_kinds: [alerte, hot_topic]}
rules:
  - description: every host
    hostname: "*"
    set: {exposure: controlled, mission_prevalence: support, owner: fleet-admin}
  - description: cloud machines
    hostname: "cloud*"
    set: {exposure: open, mission_prevalence: support, owner: fleet-admin}
assets: []
"""
COLLECTORS = """collectors:
  - id: fleet-lan
    description: LAN collector (scan01.example.org)
    sources: [trivy, cyberwatch]
    max_age_hours: 30
"""
CI = """include:
  - project: acme/ngvm/ngvm
    ref: v0.37.0
    file: templates/client-pipeline.yml
variables:
  NGVM_REF: v0.37.0
  NGVM_RUN_MODE: kubernetes
"""


def _v(key: str, value: str | None, **kw) -> dict:
    item = {"key": key, "value": value, "variable_type": "env_var", "masked": False, "hidden": False,
            "protected": False, "raw": False, "environment_scope": "*"}  # fmt: skip
    item.update(kw)
    return item


class LegacyTenant:
    """glab, kubectl and helm as a tenant made by hand before v0.25.0 answers them (A2VM_ names)."""

    def __init__(self) -> None:
        self.files = {".gitlab-ci.yml": CI, "client.yaml": CLIENT, "collectors.yaml": COLLECTORS}
        self.project = [
            _v("A2VM_K8S_CONTEXT", "acme/ngvm/k8s:ngvm"),
            _v("A2VM_K8S_SCHEDULE", "15 8 * * 1-5"),
            _v("A2VM_ALERTS_HOST", "alerts.ngvm.example.org"),
            _v("A2VM_INTAKE_HOST", "intake.ngvm.example.org"),
            _v("A2VM_INTAKE_INGRESS_CONTROLLER", "traefik"),
            _v("A2VM_INTAKE_ALLOW", "192.0.2.10/32"),
            _v("A2VM_COLLECTOR_TOKEN_FLEET_LAN", "value-of-the-token", masked=True, protected=True),
            _v("A2VM_DEV_IDP_HOST", "idp.ngvm.example.org"),
            _v("A2VM_DEV_IDP_USERS", "ana@example.org:validators"),
            _v("A2VM_OIDC_CA", PEM, variable_type="file", protected=True),
            _v("A2VM_ANALYST_TO", "soc@example.org"),
            _v("A2VM_REPORTING_DSN", None, masked=True, hidden=True, protected=True),
            _v("A2VM_REPORTING_CA", PEM, variable_type="file", protected=True),
            _v("A2VM_TEAMS_WEBHOOK", "value-of-the-webhook", masked=True, protected=True),
            _v("A2VM_GRAFANA_URL", "https://portal.ngvm.example.org"),
            _v("NGVM_GRAFANA_URL", "https://grafana.ngvm.example.org"),  # renamed: A2VM_GRAFANA_URL left out
            _v("NGVM_HTTP_ALLOWED_HOSTS", ".example.org"),
        ]
        self.groups = {
            "acme/ngvm/clients": [_v("NGVM_INTEL_URL", "http://ngvm-via-intel.ngvm-via:8080"),
                                  _v("NGVM_INTEL_TOKEN", "value-of-intel", masked=True)],
            "acme/ngvm": [_v("NGVM_PROJECT", "acme/ngvm/ngvm"), _v("A2VM_PROJECT", "acme/a2vm/a2vm"),
                          _v("A2VM_IMAGE_REGISTRY", "harbor.example.org/ngvm"),
                          _v("A2VM_REGISTRY_USER", "robot$ngvm+pull", raw=True)],
        }  # fmt: skip
        self.secret = {"reporting-dsn": "value-of-the-dsn"}

    def __call__(self, args, **kw):
        ok = lambda out: SimpleNamespace(returncode=0, stdout=out, stderr="")  # noqa: E731
        ko = SimpleNamespace(returncode=1, stdout="", stderr="404 Not Found")
        if args[:2] == ["glab", "api"]:
            m = re.match(r"^(projects|groups)/([^/?]+)/variables", args[2])
            if m:
                items = self.project if m.group(1) == "projects" else self.groups.get(unquote(m.group(2)), [])
                return ok(json.dumps(items if "page=1&" in args[2] or args[2].endswith("page=1") else []))
            return ko
        if args[0] == "kubectl" and "ngvm-tenant" in args:
            return ok(json.dumps({"data": {k: base64.b64encode(v.encode()).decode() for k, v in self.secret.items()}}))
        return ko


def _export(tmp_path: Path) -> tuple[Path, list[str]]:
    src = tmp_path / "fleet"
    src.mkdir()
    for name, text in LegacyTenant().files.items():
        (src / name).write_text(text)
    said: list[str] = []
    assert tx.cmd_export(PROJECT, str(tmp_path / "out"), "gitlab.example.org", True, local_dir=str(src),
                         run=LegacyTenant(), write=said.append) == 0  # fmt: skip
    return tmp_path / "out" / "fleet-export", said


# -- 1. the former names ----------------------------------------------------------------------------------
def test_the_former_names_are_read_as_the_pipeline_reads_them() -> None:
    assert tx.canonical("A2VM_ALERTS_HOST") == "NGVM_ALERTS_HOST"
    assert tx.canonical("A2VM_PROJECT") == "A2VM_PROJECT"  # defined by the template: never copied
    assert tx.canonical("LLM_API_KEY") == "LLM_API_KEY"
    assert tx.is_secret("A2VM_REPORTING_DSN") and tx.secret_key_of(tx.canonical("A2VM_REPORTING_DSN"))
    assert "kubectl" in tx.help_for("A2VM_REPORTING_DSN")


def test_the_secrets_file_carries_the_names_a_new_tenant_sets(tmp_path) -> None:
    out, said = _export(tmp_path)
    keys = [x.split("=", 1)[0] for x in (out / "tenant-secrets.env").read_text().splitlines() if "=" in x]
    assert not [k for k in keys if k.startswith("A2VM_")], keys
    assert {"NGVM_OIDC_CA", "NGVM_REPORTING_CA", "NGVM_TEAMS_WEBHOOK", "NGVM_REPORTING_DSN"} <= set(keys)
    secrets = tx.read_env(out / "tenant-secrets.env")
    assert secrets["NGVM_REPORTING_DSN"] == "value-of-the-dsn"  # hidden in GitLab, found in ngvm-tenant
    assert any("read as NGVM_*" in s and "A2VM_ALERTS_HOST" in s for s in said)
    assert any("A2VM_GRAFANA_URL" in s and "left out" in s for s in said)
    md = (out / "SECRETS.md").read_text()
    assert "`NGVM_REPORTING_DSN` (set as `A2VM_REPORTING_DSN`)" in md and "yes (Secret ngvm-tenant" in md


def test_the_answers_come_from_the_former_names(tmp_path) -> None:
    out, _said = _export(tmp_path)
    a = yaml.safe_load((out / "tenant-answers.yaml").read_text())
    assert a["gitlab"]["agent"] == "acme/ngvm/k8s:ngvm"
    assert a["hosts"]["alerts"] == "alerts.ngvm.example.org"
    assert a["reporting"]["grafana_url"] == "https://grafana.ngvm.example.org"  # the NGVM_ name wins
    assert a["cluster"]["image_registry"] == "harbor.example.org/ngvm"
    assert a["cluster"]["registry_user"] == "robot$ngvm+pull"
    assert a["inherited"]["NGVM_IMAGE_REGISTRY"] == "acme/ngvm"
    assert "A2VM_IMAGE_REGISTRY" not in a["inherited"]
    assert not [k for k in a.get("extra_variables") or {} if k.startswith("A2VM_")]
    text = (out / "tenant-answers.yaml").read_text()
    assert "NGVM_ALERTS_HOST (project, set as A2VM_ALERTS_HOST)" in text
    # groups.sh rebuilds the groups as they are, their former names included
    assert "put acme/ngvm A2VM_IMAGE_REGISTRY" in (out / "groups.sh").read_text()


# -- 2. a collector's token -------------------------------------------------------------------------------
def test_a_collector_token_is_never_replayed_by_a_new_tenant(tmp_path) -> None:
    out, _said = _export(tmp_path)
    a = yaml.safe_load((out / "tenant-answers.yaml").read_text())
    assert not [k for k in a.get("extra_variables") or {} if "COLLECTOR_TOKEN" in k]
    given = _own_answers(a)
    target = tmp_path / "new"
    assert tenant.cmd_from(_write(tmp_path, a), str(target), read=_answering(given), write=lambda s: None,
                           discover=False) == 0  # fmt: skip
    script = (target / "dock" / "variables.sh").read_text()
    assert "FLEET_LAN" not in script and "A2VM_" not in script
    assert "collector_token NGVM_COLLECTOR_TOKEN_DOCK_CBW scan01.example.org /etc/ngvm/collector-dock" in script
    assert "# NGVM_IMAGE_REGISTRY: inherited from the group acme/ngvm" in script


# -- 3. --from: a new tenant's own answers ------------------------------------------------------------------
def _write(tmp_path: Path, answers: dict) -> str:
    path = tmp_path / "answers.yaml"
    path.write_text(yaml.safe_dump(answers, allow_unicode=True))
    return str(path)


def _own_answers(_a: dict) -> dict[str, str]:
    return {
        "Tenant id": "dock", "Name shown": "Dock", "Path of this tenant": "acme/ngvm/clients/dock",
        "Host of the analysts' pages": "alerts-dock.ngvm.example.org",
        "Host of the dev Keycloak": "idp-dock.ngvm.example.org",
        "Accounts, e-mail": "ana@example.org:validators", "How many collectors": "1",
        "Host of the push endpoint": "intake-dock.ngvm.example.org", "Addresses of the collectors": "192.0.2.10/32",
        "short name": "cbw", "its VM": "scan01.example.org", "): connectors": "cyberwatch",
        "Cyberwatch: URL": "https://cyberwatch.example.org",
    }  # fmt: skip


def _answering(given: dict[str, str], asked: list[str] | None = None):
    def read(prompt: str) -> str:
        if asked is not None:
            asked.append(prompt)
        return next((v for k, v in given.items() if k in prompt), "")

    return read


def test_a_new_tenant_is_asked_its_own_answers_even_with_a_default(tmp_path) -> None:
    out, _said = _export(tmp_path)
    a = yaml.safe_load((out / "tenant-answers.yaml").read_text())
    asked: list[str] = []
    said: list[str] = []
    assert tenant.cmd_from(_write(tmp_path, a), str(tmp_path / "new"), read=_answering(_own_answers(a), asked),
                           write=said.append, discover=False) == 0  # fmt: skip
    questions = "\n".join(asked)
    for q in ("Name shown", "Host of the analysts' pages", "Host of the push endpoint", "Collector 1: short name",
              "several tenants on this VM", "Collector 1: daily time", "): connectors"):  # fmt: skip
        assert q in questions, q
    # the instance is proposed, with why: the VM serves the tenant exported
    assert re.search(r"several tenants on this VM.*\(y\)", questions)
    assert any("scan01.example.org already serves fleet" in s for s in said)
    # the answers that are not the new tenant's are taken without a question
    assert "Kubernetes agent" not in questions and "SMTP" not in questions
    install = (tmp_path / "new" / "dock" / "collectors" / "cbw" / "install.txt").read_text()
    assert "--instance dock" in install


def test_a_rebuild_asks_nothing_it_was_given(tmp_path) -> None:
    out, _said = _export(tmp_path)
    a = yaml.safe_load((out / "tenant-answers.yaml").read_text())
    asked: list[str] = []
    assert tenant.cmd_from(_write(tmp_path, a), str(tmp_path / "again"), rebuild=True,
                           read=_answering({"Cyberwatch: URL": "https://cyberwatch.example.org"}, asked),
                           write=lambda s: None, discover=False) == 0  # fmt: skip
    assert [q for q in asked if "Blocks to change" not in q] == ["Cyberwatch: URL of the master: "]
    script = (tmp_path / "again" / "fleet" / "variables.sh").read_text()
    assert "collector_token NGVM_COLLECTOR_TOKEN_FLEET_LAN scan01.example.org /etc/ngvm/collector\n" in script


# -- 4. the tenant's own delays and rules -----------------------------------------------------------------
def test_the_delays_and_what_the_rules_set_are_kept(tmp_path) -> None:
    out, _said = _export(tmp_path)
    a = yaml.safe_load((out / "tenant-answers.yaml").read_text())
    assert len(a["priority"]["sla_policy"]["rules"]) == 6 and "timezone" not in a["priority"]["sla_policy"]
    assert a["priority"]["rules"][0]["also"] == {"mission_prevalence": "support", "owner": "fleet-admin"}
    said: list[str] = []
    assert tenant.cmd_from(_write(tmp_path, a), str(tmp_path / "new"), read=_answering(_own_answers(a)),
                           write=said.append, discover=False) == 0  # fmt: skip
    assert any("The tenant's own delays: 6 rules" in s for s in said)
    assert any("sets as well: mission_prevalence: support, owner: fleet-admin" in s for s in said)
    path = tmp_path / "new" / "dock" / "project" / "client.yaml"
    doc = yaml.safe_load(path.read_text())
    assert [r["priority"] for r in doc["sla"]["rules"]] == ["P0", "P1", "P2", "P3", "P4", "P5"]
    assert doc["sla"]["timezone"] == "Europe/Paris"
    # the rule matching every host goes last: the cloud machines keep their open exposure
    assert [r["hostname"] for r in doc["rules"]] == ["cloud*", "*"]
    assert doc["rules"][0]["set"] == {"exposure": "open", "mission_prevalence": "support", "owner": "fleet-admin"}
    assert load_profile(path).warnings == []


def test_without_its_own_delays_the_questionnaire_writes_its_four() -> None:
    a = yaml.safe_load((ROOT / "tests" / "fixtures" / "tenant-answers.yaml").read_text())
    a["priority"]["sla"] = "client"
    p = tenant.Prompter(given=a, interactive=False)
    doc = yaml.safe_load(tenant.client_yaml(tenant.questionnaire(p)))
    assert [r["priority"] for r in doc["sla"]["rules"]] == ["P0", "P1", "P2", "P3"]


# -- 5. the order of the rules ------------------------------------------------------------------------------
def test_the_rules_are_written_tag_first_and_catch_all_last() -> None:
    rules = [{"hostname": "*"}, {"hostname": "web*"}, {"tag": "cyberwatch:dmz"}, {"fqdn": "**"}, {"image": "app/*"}]
    assert [tenant.rule_rank(r) for r in rules] == [2, 1, 0, 2, 1]


def test_validate_warns_of_a_rule_a_catch_all_before_it_hides() -> None:
    every = {"description": "every host", "hostname": "*", "set": {"exposure": "controlled", "owner": "a"}}
    cloud = {"description": "cloud", "hostname": "cloud*", "set": {"exposure": "open"}}
    tagged = {"tag": "cyberwatch:dmz", "set": {"exposure": "open"}}
    other = {"hostname": "db*", "set": {"zone": "data"}}
    [warning] = shadowed_rules([every, cloud])
    assert warning.startswith("rules/1 (cloud) is never used for exposure: rules/0 (every host) before it")
    assert "put the catch-all rule last" in warning
    [partial] = shadowed_rules([every, tagged])
    assert "only on assets without a hostname" in partial
    assert shadowed_rules([cloud, tagged, every]) == []
    assert shadowed_rules([every, other]) == []  # no attribute in common


def test_validate_prints_the_warning(tmp_path, capsys) -> None:
    from ngvm.cli import main as ngvm_main

    (tmp_path / "client.yaml").write_text(CLIENT)
    assert ngvm_main(["validate", str(tmp_path / "client.yaml")]) == 0
    assert "WARN" in capsys.readouterr().out


def test_release_recorded() -> None:
    assert "## v0.37.1 — " in (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    hld = (ROOT / "docs" / "hld" / "00-product-strategy.md").read_text(encoding="utf-8")
    assert re.search(r"^\| v0\.37\.1( \(current\))? \|", hld, re.M)
    chart = (ROOT / "deploy/charts/ngvm-tenant/Chart.yaml").read_text()
    assert re.search(r"^version: 0\.(3[7-9]\.\d+|[4-9]\d\.\d+)$", chart, re.M)
