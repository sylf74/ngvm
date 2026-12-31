# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""v0.36.0: the bootstrap of a tenant.

- `ngvm tenant export <project>`: the answers of `ngvm tenant new` from the tenant's files and its
  variables (project and parent groups), the project's files as they are, the environment, and with
  `--with-secrets` the secrets in files of mode 0600 (hidden ones from the Kubernetes Secret).
- `ngvm tenant new --from`: only what is missing is asked, then a summary by block; `--rebuild`.
- `variables.sh <secrets file>`: the secrets set without asking.
"""

from __future__ import annotations

import base64
import json
import os
import re
import stat
import subprocess
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import quote, unquote

import pytest
import yaml

from ngvm import tenant
from ngvm import tenant_export as tx
from ngvm.cli import main as ngvm_main

from .conftest import FIXTURES, ROOT

PROJECT = "acme/ngvm/clients/srv-fleet"
PEM = "-----BEGIN CERTIFICATE-----\nMIIBexample\n-----END CERTIFICATE-----\n"
# the questionnaire's paths an export cannot tell: the connectors' settings live on the collector's VM
NOT_EXPORTED = ("collectors",)


def _source(tmp_path: Path) -> tuple[dict, Path]:
    """The tenant of the fixture, written by `ngvm tenant new`: its final answers and its folder."""
    assert ngvm_main(["tenant", "new", "--answers", str(FIXTURES / "tenant-answers.yaml"), "--out",
                      str(tmp_path / "src"), "--no-input"]) == 0  # fmt: skip
    folder = tmp_path / "src" / "srv-fleet"
    answers = yaml.safe_load((folder / "tenant-answers.yaml").read_text())
    return answers, folder


class FakeGitLab:
    """glab api, kubectl and helm as a tenant's GitLab and cluster answer them."""

    def __init__(self, answers: dict, folder: Path) -> None:
        self.files = {p.name: p.read_text() for p in (folder / "project").iterdir() if p.is_file()}
        self.project: list[dict] = []
        self.groups: dict[str, list[dict]] = {"acme/ngvm": [], "acme/ngvm/clients": [], "acme": []}
        for v in tenant.variables(answers):
            item = {"key": v.key, "value": v.value, "variable_type": "env_var", "masked": False, "hidden": False,
                    "protected": False, "raw": False, "environment_scope": "*"}  # fmt: skip
            if v.kind != "visible":
                item.update(value=f"value-of-{v.key}", masked=v.kind != "file", protected=True)
            if v.kind == "file":
                item.update(variable_type="file", value=PEM)
            if v.key.startswith("NGVM_LLM_"):  # the LLM is set once for every tenant, on a group
                self.groups["acme/ngvm"].append(item)
            else:
                self.project.append(item)
        for item in self.project:
            if item["key"] == "NGVM_INTEL_TOKEN":  # hidden: GitLab never gives it back
                item.update(value=None, hidden=True)
        self.project += [
            {"key": "NGVM_LLM_REASONING", "value": "low", "variable_type": "env_var"},
            {"key": "NGVM_EXTRA_SECRET", "value": "value-of-NGVM_EXTRA_SECRET", "masked": True},
        ]
        self.groups["acme/ngvm"].append({"key": "LLM_API_KEY", "value": None, "hidden": True, "masked": True})
        self.secret = {"intel-token": "value-of-NGVM_INTEL_TOKEN", "llm-api-key": "value-of-LLM_API_KEY"}
        self.calls: list[list[str]] = []

    def __call__(self, args, **kw):
        self.calls.append(list(args))
        ok = lambda out: SimpleNamespace(returncode=0, stdout=out, stderr="")  # noqa: E731
        ko = SimpleNamespace(returncode=1, stdout="", stderr="404 Not Found")
        if args[:2] == ["glab", "api"]:
            path = args[2]
            m = re.match(r"^projects/([^/]+)/repository/files/([^/]+)/raw", path)
            if m:
                name = unquote(m.group(2))
                return ok(self.files[name]) if name in self.files else ko
            m = re.match(r"^(projects|groups)/([^/?]+)/variables", path)
            if m:
                key = unquote(m.group(2))
                items = self.project if m.group(1) == "projects" else self.groups.get(key, [])
                page = int(re.search(r"[?&]page=(\d+)", path).group(1))
                return ok(json.dumps(items if page == 1 else []))
            if path == f"projects/{quote(PROJECT, safe='')}":
                return ok(json.dumps({"default_branch": "main", "path_with_namespace": PROJECT}))
            return ko
        if args[0] == "kubectl" and "secret" in args and "ngvm-tenant" in args:
            data = {k: base64.b64encode(v.encode()).decode() for k, v in self.secret.items()}
            return ok(json.dumps({"data": data}))
        if args[0] == "kubectl":
            return ko
        if args[0] == "helm" and "list" in args:
            if "-A" in args:
                return ok(json.dumps([{"name": "portal", "namespace": "ngvm-portal", "chart": "ngvm-portal-0.36.0"}]))
            return ok(json.dumps([{"name": "ngvm", "chart": "ngvm-tenant-0.36.0", "status": "deployed"}]))
        if args[0] == "helm" and "values" in args:
            return ok(json.dumps({"image": {"tag": "v0.36.0"}, "grafana": {"adminPassword": "s3cret"}}))
        return ko


def _export(tmp_path: Path, with_secrets: bool = True) -> tuple[dict, Path, FakeGitLab, list[str]]:
    answers, folder = _source(tmp_path)
    fake = FakeGitLab(answers, folder)
    said: list[str] = []
    code = tx.cmd_export(PROJECT, str(tmp_path / "out"), "gitlab.example.org", with_secrets, run=fake,
                         write=said.append)  # fmt: skip
    assert code == 0, said
    return answers, tmp_path / "out" / "srv-fleet-export", fake, said


def _paths(data, prefix=""):
    if isinstance(data, dict):
        for k, v in data.items():
            yield from _paths(v, f"{prefix}{k}.")
    else:
        yield prefix[:-1], data


# -- 1. the export ----------------------------------------------------------------------------------------
def test_the_export_answers_every_question_the_tenant_was_made_with(tmp_path) -> None:
    original, out, _fake, said = _export(tmp_path)
    exported = yaml.safe_load((out / "tenant-answers.yaml").read_text())
    for path, value in _paths(original):
        if path.startswith(NOT_EXPORTED) or path in ("cluster.relay_url", "cluster.relay_hosts"):
            continue
        if path == "cluster.relay":  # the shared service: the questionnaire had set it to False
            assert tenant._get(exported, path) is False
            continue
        if path == "llm.api_key":  # the group of the fake sets LLM_API_KEY: the tenant has a key
            assert tenant._get(exported, path) is True
            continue
        assert tenant._get(exported, path) == value, path
    assert exported["collectors"] == [{"name": "cbw", "connectors": ["cyberwatch", "sentinelone"],
                                       "vm": "collector04.example.org"}]  # fmt: skip
    assert exported["inherited"]["NGVM_LLM_BASE_URL"] == "acme/ngvm"
    assert exported["extra_variables"] == {
        "NGVM_LLM_REASONING": {"value": "low"}, "NGVM_EXTRA_SECRET": {"secret": True, "masked": True},
    }  # fmt: skip
    text = (out / "tenant-answers.yaml").read_text()
    assert (
        "#   gitlab.agent: NGVM_K8S_CONTEXT (project)" in text
        and "#   llm.model: NGVM_LLM_MODEL (group acme/ngvm)" in text
    )
    assert "its connectors' settings are on collector04.example.org" in text
    assert sorted(p.name for p in (out / "project").iterdir()) == [".gitlab-ci.yml", "client.yaml", "collectors.yaml",
                                                                    "contacts.yaml"]  # fmt: skip
    assert any("secrets exported (mode 0600)" in s for s in said)


def test_no_secret_value_is_printed_nor_in_the_readable_files(tmp_path) -> None:
    _original, out, _fake, said = _export(tmp_path)
    readable = "\n".join(said) + "".join(
        (out / name).read_text() for name in ("tenant-answers.yaml", "SECRETS.md", "environment.yaml", "groups.sh")
    )
    assert "value-of-" not in readable and "MIIBexample" not in readable and "s3cret" not in readable
    for name in ("tenant-secrets.env", "group-secrets.env"):
        assert stat.S_IMODE((out / name).stat().st_mode) == 0o600
    secrets = tx.read_env(out / "tenant-secrets.env")
    assert secrets["NGVM_REGISTRY_PASSWORD"] == "value-of-NGVM_REGISTRY_PASSWORD"
    assert secrets["NGVM_INTEL_TOKEN"] == "value-of-NGVM_INTEL_TOKEN"  # hidden: from the Secret ngvm-tenant
    assert secrets["NGVM_PROXY_CA"] == PEM and secrets["NGVM_EXTRA_SECRET"] == "value-of-NGVM_EXTRA_SECRET"
    assert tx.read_env(out / "group-secrets.env") == {"acme/ngvm/LLM_API_KEY": "value-of-LLM_API_KEY"}
    md = (out / "SECRETS.md").read_text()
    assert (
        "| `NGVM_INTEL_TOKEN` (masked, hidden, protected) | the project | yes (Secret ngvm-tenant of ngvm-srv-fleet) |"
        in md
    )
    assert (out / ".gitignore").read_text() == "tenant-secrets.env\ngroup-secrets.env\n"
    env = yaml.safe_load((out / "environment.yaml").read_text())
    assert env["releases"][0]["values"]["grafana"]["adminPassword"] == "<not exported>"
    assert {r["namespace"] for r in env["releases"]} == {"ngvm-srv-fleet", "ngvm-portal"}


def test_without_the_switch_the_secrets_are_listed_with_where_to_find_them(tmp_path) -> None:
    _original, out, fake, said = _export(tmp_path, with_secrets=False)
    assert not (out / "tenant-secrets.env").exists() and not (out / "group-secrets.env").exists()
    md = (out / "SECRETS.md").read_text()
    assert "`NGVM_REGISTRY_PASSWORD` (masked, protected) | the project | no (without --with-secrets) | the secret" in md
    assert "Harbor > project > Robot Accounts" in md and "sudo cat /etc/ngvm/collector[-<tenant>]/token" in md
    assert not any("secret" in c and "ngvm-tenant" in c for c in fake.calls)  # the cluster's Secret not read
    assert any("not exported (--with-secrets)" in s for s in said)


def test_groups_sh_rebuilds_the_groups_variables(tmp_path) -> None:
    _original, out, _fake, _said = _export(tmp_path)
    script = (out / "groups.sh").read_text()
    assert subprocess.run(["bash", "-n", str(out / "groups.sh")], check=False).returncode == 0
    assert "put acme/ngvm NGVM_LLM_MODEL gpt-oss-120b" in script
    assert "secret acme/ngvm LLM_API_KEY --masked" in script


def test_every_secret_maps_to_the_key_the_pipeline_copies_it_into() -> None:
    pipeline = (ROOT / "templates/client-pipeline.yml").read_text()
    pairs = dict((v, k) for k, v in re.findall(r'put ([a-z-]+) "\$\{([A-Z0-9_]+):-\}"', pipeline))
    pairs.pop("CI_SERVER_TLS_CA_FILE")  # GitLab's own, not a variable of the tenant
    assert pairs == {k: v for k, v in tx.SECRET_KEYS.items()}
    assert tx.secret_key_of("NGVM_DISPATCH_ITSM_PASSWORD") == "dispatch-itsm"
    assert tx.secret_key_of("NGVM_DISPATCH_ITSM_CA") == "dispatch-itsm-ca"
    assert tx.secret_key_of("NGVM_REPORTING_DSN_K8S") == "reporting-dsn-k8s"


def test_a_value_with_new_lines_goes_and_comes_back(tmp_path) -> None:
    lines = [tx.env_line("A", PEM), tx.env_line("B", "plain"), tx.env_line("C", "it's"), tx.env_line("D", " x ")]
    assert lines[1] == "B=plain" and all(
        x.split("=", 1)[1].startswith("base64:") for x in (lines[0], lines[2], lines[3])
    )
    (tmp_path / "s.env").write_text("# head\n" + "\n".join(lines) + "\n")
    assert tx.read_env(tmp_path / "s.env") == {"A": PEM, "B": "plain", "C": "it's", "D": " x "}


def test_an_export_without_glab_says_so(tmp_path) -> None:
    said: list[str] = []
    run = lambda *a, **k: SimpleNamespace(returncode=1, stdout="", stderr="401 Unauthorized")  # noqa: E731
    assert tx.cmd_export(PROJECT, str(tmp_path), run=run, write=said.append) == 2
    assert "not read with glab" in said[0]


# -- 2. --from --------------------------------------------------------------------------------------------
# the connectors' settings are on the collector's VM, not in an export: asked
URLS = {"Cyberwatch: URL of the master": ["https://cyberwatch.example.org"],
        "SentinelOne: console URL": ["https://s1.example.org"]}  # fmt: skip


class Reader:
    """Answers the prompts by their text; Enter for the rest. Records what was asked."""

    def __init__(self, answers: dict[str, list[str]]) -> None:
        self.answers = {k: list(v) for k, v in {**URLS, **answers}.items()}
        self.asked: list[str] = []

    def __call__(self, prompt: str) -> str:
        self.asked.append(prompt)
        if len(self.asked) > 40:
            raise AssertionError(f"asked again and again: {self.asked[-3:]}")
        for key, values in self.answers.items():
            if key in prompt and values:
                return values.pop(0)
        return ""


def test_rebuild_writes_the_tenant_back_without_a_question(tmp_path) -> None:
    _original, out, _fake, _said = _export(tmp_path)
    read = Reader({})
    said: list[str] = []
    code = tenant.cmd_new(None, str(tmp_path / "again"), False, read=read, write=said.append, discover=False,
                          from_file=str(out / "tenant-answers.yaml"), rebuild=True)  # fmt: skip
    assert code == 0, said
    asked = [q.split(":")[0].split(" (")[0].strip() for q in read.asked]
    assert asked == ["Cyberwatch", "SentinelOne", "Blocks to change"], (
        asked
    )  # what an export cannot tell, then the summary
    again = tmp_path / "again" / "srv-fleet"
    for name in (".gitlab-ci.yml", "client.yaml", "contacts.yaml", "collectors.yaml"):
        assert (again / "project" / name).read_text() == (out / "project" / name).read_text(), name
    script = (again / "variables.sh").read_text()
    assert "# NGVM_LLM_BASE_URL: inherited from the group acme/ngvm" in script
    assert "put NGVM_LLM_REASONING low" in script and "secret NGVM_EXTRA_SECRET" in script
    assert 'OWN=""' in script
    summary = "\n".join(said)
    assert "== 1. Identity" in summary and "Tenant id (= GitLab project name): srv-fleet" in summary
    assert "NGVM_EXTRA_SECRET: (secret)" in summary and "bash" in said[-3] + said[-2]


def test_a_new_tenant_like_the_exported_one_asks_only_its_own(tmp_path) -> None:
    _original, out, _fake, _said = _export(tmp_path)
    read = Reader({"Tenant id": ["dmz"], "How many collectors": ["0"], "Accounts, e-mail": ["ana@example.org:admins"]})
    said: list[str] = []
    code = tenant.cmd_new(None, str(tmp_path / "new"), False, read=read, write=said.append, discover=False,
                          from_file=str(out / "tenant-answers.yaml"))  # fmt: skip
    assert code == 0, said
    asked = [q.split(" (")[0].split(" [")[0].strip().rstrip(":") for q in read.asked]
    # v0.37.1: the new tenant's own answers are asked even where they have a default (Enter keeps it)
    assert asked == ["Tenant id", "Name shown", "Path of this tenant's project", "Host of the analysts' pages",
                     "Host of the dev Keycloak", "Accounts, e-mail:readers|validators|admins", "Host of the chat",
                     "Client recipients", "How many collectors?", "Blocks to change"], asked  # fmt: skip
    a = yaml.safe_load((tmp_path / "new" / "dmz" / "tenant-answers.yaml").read_text())
    assert a["hosts"]["alerts"] == "ngvm-dmz.ngvm.lan" and a["gitlab"]["project"] == "acme/ngvm/clients/dmz"
    assert a["llm"]["model"] == "gpt-oss-120b" and a["cluster"]["image_registry"] == "harbor.example.org/ngvm"
    assert "source_files" not in a and a.get("collectors") is None
    client = (tmp_path / "new" / "dmz" / "project" / "client.yaml").read_text()
    assert "id: dmz" in client  # written from the answers, not copied
    script = (tmp_path / "new" / "dmz" / "variables.sh").read_text()
    assert 'OWN="NGVM_OIDC_CLIENT_SECRET NGVM_TEAMS_CLIENT_WEBHOOK"' in script


def test_the_blocks_named_are_asked_again(tmp_path) -> None:
    _original, out, _fake, _said = _export(tmp_path)
    read = Reader({"Blocks to change": ["5", ""], "Mails per passage": ["7"]})
    said: list[str] = []
    code = tenant.cmd_new(None, str(tmp_path / "again"), False, read=read, write=said.append, discover=False,
                          from_file=str(out / "tenant-answers.yaml"), rebuild=True)  # fmt: skip
    assert code == 0, said
    assert any(q.startswith("Alerts drafted") for q in read.asked)
    assert not any(q.startswith("Tenant id") for q in read.asked)  # block 1 not asked
    a = yaml.safe_load((tmp_path / "again" / "srv-fleet" / "tenant-answers.yaml").read_text())
    assert a["watch"]["max_mails"] == 7 and "Mails per passage at most (0: no cap): 7  (asked)" in "\n".join(said)


def test_the_answers_edited_in_the_editor(tmp_path, monkeypatch) -> None:
    _original, out, _fake, _said = _export(tmp_path)
    editor = tmp_path / "editor.sh"
    editor.write_text("#!/bin/sh\nsed -i.bak 's/^  name: Server fleet$/  name: Server fleet bis/' \"$1\"\n")
    editor.chmod(0o755)
    monkeypatch.setenv("EDITOR", str(editor))
    monkeypatch.delenv("VISUAL", raising=False)
    read = Reader({"Blocks to change": ["e", ""]})
    said: list[str] = []
    code = tenant.cmd_new(None, str(tmp_path / "again"), False, read=read, write=said.append, discover=False,
                          from_file=str(out / "tenant-answers.yaml"), rebuild=True)  # fmt: skip
    assert code == 0, said
    a = yaml.safe_load((tmp_path / "again" / "srv-fleet" / "tenant-answers.yaml").read_text())
    assert a["tenant"]["name"] == "Server fleet bis"


def test_a_refused_answer_is_asked(tmp_path) -> None:
    _original, out, _fake, _said = _export(tmp_path)
    data = yaml.safe_load((out / "tenant-answers.yaml").read_text())
    data["watch"]["analysts"] = ["not-an-address"]
    (out / "broken.yaml").write_text(yaml.safe_dump(data))
    read = Reader({"Analysts who validate": ["soc@example.org"]})
    code = tenant.cmd_new(None, str(tmp_path / "again"), False, read=read, write=lambda s: None, discover=False,
                          from_file=str(out / "broken.yaml"), rebuild=True)  # fmt: skip
    assert code == 0 and any(q.startswith("Analysts who validate") for q in read.asked)


def test_rebuild_needs_from(capsys) -> None:
    assert ngvm_main(["tenant", "new", "--rebuild"]) == 2
    assert "--rebuild needs --from" in capsys.readouterr().err


# -- 3. variables.sh with the secrets file ----------------------------------------------------------------
def _run_script(script: Path, secrets: Path, tmp_path: Path) -> tuple[str, str]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    log = tmp_path / "glab.log"
    (bin_dir / "glab").write_text(f'#!/bin/sh\nprintf "%s=" "$3" >> {log}\ncat >> {log}\necho >> {log}\n')
    (bin_dir / "ssh").write_text("#!/bin/sh\nexit 1\n")
    for f in bin_dir.iterdir():
        f.chmod(0o755)
    done = subprocess.run(["bash", str(script), str(secrets)], capture_output=True, text=True, stdin=subprocess.DEVNULL,
                          env={**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}"}, timeout=60)  # fmt: skip
    return done.stdout + done.stderr, log.read_text() if log.exists() else ""


def test_variables_sh_takes_the_secrets_of_the_file(tmp_path) -> None:
    _original, out, _fake, _said = _export(tmp_path)
    assert tenant.cmd_new(None, str(tmp_path / "again"), False, read=Reader({}), write=lambda s: None, discover=False,
                          from_file=str(out / "tenant-answers.yaml"), rebuild=True) == 0  # fmt: skip
    printed, log = _run_script(tmp_path / "again/srv-fleet/variables.sh", out / "tenant-secrets.env", tmp_path)
    assert "NGVM_REGISTRY_PASSWORD=value-of-NGVM_REGISTRY_PASSWORD" in log
    assert "NGVM_INTEL_TOKEN=value-of-NGVM_INTEL_TOKEN" in log and "NGVM_EXTRA_SECRET=value-of-" in log
    assert f"NGVM_PROXY_CA={PEM.rstrip()}" in log  # a File variable, its new lines kept
    assert "value-of-" not in printed and "MIIB" not in printed  # set, never shown
    assert "set     NGVM_REGISTRY_PASSWORD" in printed and "WAIT    NGVM_COLLECTOR_TOKEN_SRV_FLEET_CBW" in printed
    assert "NGVM_LLM_BASE_URL=" not in log  # inherited: not set on the project


def test_a_tenant_s_own_secret_is_not_taken_for_another(tmp_path) -> None:
    answers, _folder = _source(tmp_path)
    a = {**answers, "signin": {"mode": "oidc", "issuer": "https://auth.example.org/realms/x", "client_id": "ngvm-x",
                               "readers": ["r"], "validators": ["v"], "admins": []}}  # fmt: skip
    script = tmp_path / "variables.sh"
    script.write_text(tenant.variables_sh(a))
    secrets = tmp_path / "s.env"
    secrets.write_text("NGVM_OIDC_CLIENT_SECRET=of-another-tenant\nNGVM_REGISTRY_PASSWORD=shared\n")
    printed, log = _run_script(script, secrets, tmp_path)
    assert "NGVM_REGISTRY_PASSWORD=shared" in log and "of-another-tenant" not in log
    assert "skipped NGVM_OIDC_CLIENT_SECRET" in printed


def test_release_recorded() -> None:
    assert "## v0.36.0 — " in (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    hld = (ROOT / "docs" / "hld" / "00-product-strategy.md").read_text(encoding="utf-8")
    assert re.search(r"^\| v0\.36\.0( \(current\))? \|", hld, re.M)
    chart = (ROOT / "deploy/charts/ngvm-tenant/Chart.yaml").read_text()
    assert re.search(r"^version: 0\.(3[6-9]\.\d+|[4-9]\d\.\d+)$", chart, re.M)


@pytest.fixture(autouse=True)
def _no_partial(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
