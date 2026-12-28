# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""v0.29.4: create a tenant with a questionnaire, check one, several tenants on one collector VM.

- `ngvm tenant new` asks block by block and writes the tenant project, the variables script, the
  agent's line, the collectors' files and SETUP.md; never a secret's value.
- `ngvm tenant check` audits a project's files and its variables (names only).
- `install-collector.sh --instance` and `--connectors`.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from ngvm import tenant
from ngvm.cli import main as ngvm_main
from ngvm.profile import load_profile

from .conftest import FIXTURES, ROOT

ANSWERS = FIXTURES / "tenant-answers.yaml"
SCRIPT = ROOT / "deploy" / "collector" / "install-collector.sh"


def _generate(tmp_path: Path) -> Path:
    assert ngvm_main(["tenant", "new", "--answers", str(ANSWERS), "--out", str(tmp_path), "--no-input"]) == 0
    return tmp_path / "srv-fleet"


# -- 1. the files written ---------------------------------------------------------------------------------
def test_the_questionnaire_writes_a_tenant_project_ready_to_push(tmp_path) -> None:
    out = _generate(tmp_path)
    project = out / "project"
    profile = load_profile(project / "client.yaml")
    assert profile.id == "srv-fleet" and profile.alerts["max_mails_per_passage"] == 20
    assert profile.rules[0].tag == "cyberwatch:Exposés Internet"  # a tag rule before hostname: "*"
    assert profile.rules[1].hostname == "*"
    ci = (project / ".gitlab-ci.yml").read_text()
    assert (
        "project: acme/ngvm/ngvm" in ci and "NGVM_PROJECT: acme/ngvm/ngvm" in ci and "NGVM_RUN_MODE: kubernetes" in ci
    )
    collectors = yaml.safe_load((project / "collectors.yaml").read_text())["collectors"]
    assert collectors == [{"id": "srv-fleet-cbw", "description": "cbw collector (collector04.example.org)",
                           "sources": ["cyberwatch", "sentinelone"], "max_age_hours": 30}]  # fmt: skip
    connectors = (out / "collectors/cbw/connectors.yaml").read_text()
    assert "/etc/ngvm/collector-srv-fleet/cyberwatch-access-key" in connectors
    command = (out / "collectors/cbw/install.txt").read_text()
    assert "--instance srv-fleet --connectors connectors.yaml" in command
    assert "--image harbor.example.org/ngvm/detect:v0.29.4" in command
    agent = yaml.safe_load((out / "agent-ci-access.yaml").read_text())
    assert agent == {"ci_access": {"projects": [{"id": "acme/ngvm/clients/srv-fleet"}]}}
    setup = (out / "SETUP.md").read_text()
    assert "namespaces/acme%2Fngvm%2Fclients" in setup and "bash variables.sh" in setup  # v0.37.2: the API
    assert "ngvm tenant check project --project acme/ngvm/clients/srv-fleet" in setup
    assert [p.level for p in tenant.check_files(project, "srv-fleet")].count("ERROR") == 0


def test_no_secret_is_asked_nor_written(tmp_path) -> None:
    out = _generate(tmp_path)
    script = (out / "variables.sh").read_text()
    assert subprocess.run(["bash", "-n", str(out / "variables.sh")], check=False).returncode == 0
    assert "IFS= read -rs v" in script and "unset v" in script
    lines = {
        line.split()[1]: line
        for line in script.splitlines()
        if re.match(r"^(put|secret|file_var|collector_token) ", line)
    }
    # v0.34.1: the answers name a shared intelligence service: the relay is not the tenant's
    assert "NGVM_RELAY_TOKEN" not in lines
    assert lines["NGVM_INTEL_TOKEN"].startswith("secret ") and lines["NGVM_INTEL_TOKEN"].endswith(
        "--masked --protected"
    )
    assert lines["NGVM_TEAMS_WEBHOOK"].endswith("--protected") and "--masked" not in lines["NGVM_TEAMS_WEBHOOK"]
    assert lines["NGVM_PROXY_CA"].startswith("file_var ")
    assert lines["NGVM_REGISTRY_USER"] == "put NGVM_REGISTRY_USER 'robot$ngvm-pull' --raw"
    assert lines["NGVM_COLLECTOR_TOKEN_SRV_FLEET_CBW"].startswith("collector_token ")
    assert 'ssh "$vm" "sudo cat $dir/token" | {' in script  # piped from the VM, never shown
    answers = (out / tenant.ANSWERS).read_text()
    body = answers.split("\n", 1)[1].lower()
    assert not any(word in body for word in ("password", "secret", "token:", "api_key: '"))
    for cmd in tenant.collector_files_commands(yaml.safe_load(answers), yaml.safe_load(answers)["collectors"][0]):
        assert "read -rs" in cmd or "openssl rand -hex 32 | sudo tee" in cmd


def test_the_answers_clone_a_tenant(tmp_path) -> None:
    first = _generate(tmp_path / "a")
    again = tmp_path / "b"
    answers = first / tenant.ANSWERS
    assert ngvm_main(["tenant", "new", "--answers", str(answers), "--out", str(again), "--no-input"]) == 0
    for name in ("project/client.yaml", "project/collectors.yaml", "variables.sh", "SETUP.md"):
        assert (first / name).read_text() == (again / "srv-fleet" / name).read_text(), name
    assert ngvm_main(["tenant", "new", "--no-input"]) == 2  # --no-input needs --answers


def test_an_answer_missing_without_input_is_an_error(tmp_path, capsys) -> None:
    data = yaml.safe_load(ANSWERS.read_text())
    del data["llm"]["model"]
    path = tmp_path / "answers.yaml"
    path.write_text(yaml.safe_dump(data))
    assert tenant.cmd_new(str(path), str(tmp_path / "out"), True) == 2
    assert "llm.model: an answer is required" in capsys.readouterr().out


def test_the_questions_asked_one_by_one(tmp_path) -> None:
    replies = iter(
        [
            "Bad Id", "lab2", "", "", "",  # identity: a wrong id asked again
            "gitlab.example.org", "", "", "", "", "vulnops/k8s:homelab", "apps.int.intra", "traefik", "",
            "homelab-ca", "y", "y", "", "n", "n", "n", "", "",  # gitlab and the cluster
            "", "", "", "ana@example.org:admins",  # sign-in: the dev IdP
            "y", "http://llm.example.org:8000/v1", "qwen3-14b", "n", "n",  # LLM, no chat
            "", "", "", "soc@example.org", "", "", "n", "n", "n", "n", "none",  # watch, no auto-send, no mail
            "", "", "", "", "", "0",  # prioritisation, no rule
            "0",  # no collector
            "n", "n",  # no dispatch, no reporting
        ]
    )  # fmt: skip
    said: list[str] = []
    assert tenant.cmd_new(None, str(tmp_path), False, read=lambda q: next(replies), write=said.append) == 0
    assert any("lower-case letters, digits and dashes" in s for s in said)
    out = tmp_path / "lab2"
    assert load_profile(out / "project/client.yaml").name == "Lab2"
    script = (out / "variables.sh").read_text()
    assert "put NGVM_INTAKE_INGRESS_CONTROLLER traefik" in script and "NGVM_CHAT_HOST" not in script
    assert "put NGVM_DEV_IDP_HOST idp-lab2.apps.int.intra" in script and "NGVM_SMTP_HOST" not in script
    assert not (out / "project/collectors.yaml").exists()


# -- 2. the check -------------------------------------------------------------------------------------------
def test_the_check_names_what_is_missing(tmp_path, capsys) -> None:
    out = _generate(tmp_path)
    project = out / "project"
    keys = {line.split()[1] for line in (out / "variables.sh").read_text().splitlines()
            if re.match(r"^(put|secret|file_var|collector_token) ", line)}  # fmt: skip
    assert not [p for p in tenant.check(project, keys, "srv-fleet") if p.level == "ERROR"]
    missing = keys - {"NGVM_INTAKE_HOST", "NGVM_COLLECTOR_TOKEN_SRV_FLEET_CBW", "NGVM_DEV_IDP_USERS"}
    found = {p.text.split(" missing")[0] for p in tenant.check(project, missing | {"A2VM_X"}, "srv-fleet")}
    assert "NGVM_INTAKE_HOST" in found and "NGVM_COLLECTOR_TOKEN_SRV_FLEET_CBW" in found
    texts = " ".join(p.text for p in tenant.check(project, missing, "srv-fleet"))
    assert "no sign-in" in texts and "NGVM_DEV_IDP_USERS" in texts
    assert any("former name" in p.text for p in tenant.check(project, missing | {"A2VM_X"}, "srv-fleet"))
    wrong = [p.text for p in tenant.check_files(project, "other") if p.level == "ERROR"]
    assert any("deploy-k8s names the tenant after the project" in t for t in wrong)
    ci = project / ".gitlab-ci.yml"
    ci.write_text(ci.read_text().replace("NGVM_PROJECT: acme/ngvm/ngvm", "NGVM_PROJECT: vulnops/ngvm"))
    assert any("the job clones the code from NGVM_PROJECT" in p.text for p in tenant.check_files(project, "srv-fleet"))
    names = tmp_path / "vars.txt"
    names.write_text("KEY  PROTECTED  MASKED\nNGVM_K8S_CONTEXT  true  false\n")
    code = ngvm_main(
        ["tenant", "check", str(project), "--project", "acme/ngvm/clients/srv-fleet", "--variables", str(names)]
    )
    assert code == 1 and "ERROR NGVM_COLLECTOR_TOKEN_SRV_FLEET_CBW missing" in capsys.readouterr().out


def test_glab_reads_the_project_and_its_groups_names_only() -> None:
    calls = []

    def run(cmd, **kw):
        if cmd[1] == "api":  # v0.37.2: the API first; not read here, the table of glab then
            return SimpleNamespace(returncode=1, stdout="", stderr="")
        calls.append(cmd)
        if "--per-page" in cmd and cmd[4] == "acme":
            return SimpleNamespace(returncode=1, stdout="", stderr="unknown flag: --per-page")
        out = {
            "acme/ngvm/clients/lab": "KEY\tPROTECTED\nNGVM_K8S_CONTEXT\ttrue\n",
            "acme/ngvm/clients": "NGVM_LLM_MODEL\tfalse\n",
            "acme/ngvm": "",
            "acme": "GTI_API_KEY true\n",
        }
        return SimpleNamespace(returncode=0, stdout=out[cmd[4]], stderr="")

    keys, notes = tenant.glab_keys("acme/ngvm/clients/lab", "gitlab.example.org", run)
    assert keys == {"NGVM_K8S_CONTEXT", "NGVM_LLM_MODEL", "GTI_API_KEY"}
    assert [c[3:5] for c in calls if "--per-page" in c][:4] == [
        ["--repo", "acme/ngvm/clients/lab"],
        ["--group", "acme/ngvm/clients"],
        ["--group", "acme/ngvm"],
        ["--group", "acme"],
    ]
    assert ["glab", "variable", "list", "--group", "acme"] in calls  # retried without --per-page
    assert tenant.parse_keys("KEY VALUE\nNGVM_A secret-value-here\nlower x\n") == {"NGVM_A"}


# -- 3. several tenants on one collector VM ----------------------------------------------------------------
needs_bash = pytest.mark.skipif(shutil.which("bash") is None, reason="bash not installed")


@needs_bash
@pytest.mark.parametrize(
    ("args", "message"),
    [
        (["--instance", "Bad"], "--instance: lower-case letters"),
        (["--connectors", "/nonexistent/connectors.yaml"], "--connectors /nonexistent/connectors.yaml: missing"),
    ],
)
def test_the_installer_checks_instance_and_connectors(args, message) -> None:
    base = ["--tenant", "lab", "--collector", "lab-lan", "--service", "https://x", "--image", "r/ngvm/detect:v1"]
    result = subprocess.run(["bash", str(SCRIPT), *base, *args], capture_output=True, text=True, check=False)
    assert result.returncode == 2 and message in result.stderr


def test_an_instance_has_its_own_folders_and_units() -> None:
    text = SCRIPT.read_text()
    assert "C=/etc/ngvm/collector-$INSTANCE DATA=/var/lib/ngvm-$INSTANCE SSHD=/var/lib/ngvm-ssh-$INSTANCE" in text
    assert "UNIT=ngvm-collector-$INSTANCE RUN=/run/ngvm-collector-$INSTANCE" in text
    assert "C=/etc/ngvm/collector DATA=/var/lib/ngvm SSHD=/var/lib/ngvm-ssh UNIT=ngvm-collector" in text  # unchanged
    assert '"/etc/systemd/system/$UNIT@.service"' in text and 'systemctl list-timers "$UNIT@*"' in text
    assert "would be lost: put its line in a file given with --connectors" in text
    assert 'cp -p "$C/collector.yaml" "$C/collector.yaml.bak-' in text
    doc = (ROOT / "docs/collectors.md").read_text()
    assert "--instance" in doc and "--connectors" in doc
