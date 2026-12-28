# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""v0.37.2: corrections found while setting up a second tenant on a shared cluster and collector VM.

The collector installed with Podman alone, the LLM budget handed to the run in Kubernetes, a Cyberwatch
filter that matched nothing failing instead of pushing an empty detection, `groups: all`, the dev IdP's
tenant client kept up to date, the bootstrap's defaults and checks, and why an alert has its level and kind.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "deploy/collector/install-collector.sh"


# -- 1. the collector's container engine -------------------------------------------------------------------
def test_the_install_script_finds_docker_or_podman() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    assert "ExecStart=/usr/bin/docker" not in text  # the path of the engine found, not a fixed one
    assert "ENGINE_BIN=$(command -v podman) ENGINE_KIND=podman" in text
    assert 'RUN_FLAGS="--http-proxy=false "' in text  # as the units made by hand on a Podman VM
    assert "Wants=network-online.target$ENGINE_UNIT" in text  # no docker.service with Podman
    assert "neither docker nor podman found" in text


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not installed")
def test_the_units_call_podman_when_only_podman_is_there(tmp_path) -> None:
    """The unit() function of the script, run with a fake podman and no docker in PATH."""
    text = SCRIPT.read_text(encoding="utf-8")
    start = text.index("# v0.37.2: the container engine")
    detect = text[start : text.index('if [ "$ENGINE_KIND" = podman ]; then RUN_FLAGS')]
    detect += (
        'if [ "$ENGINE_KIND" = podman ]; then RUN_FLAGS="--http-proxy=false "; else ENGINE_UNIT=" docker.service"; fi\n'
    )
    unit = text[text.index("unit() {") : text.index('unit "NGVM collector${INSTANCE')]
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    (bin_ / "podman").write_text("#!/bin/sh\necho 'podman version 5.8.2'\n")
    (bin_ / "podman").chmod(0o755)
    script = (
        "set -eu\nfail() { echo \"$*\" >&2; exit 1; }\n" + detect +
        'GROUP_ADD="" ENV_FILE="" SOCKET_MOUNT="" C=/etc/c DATA=/var/d SSHD=/var/s RUN=/run/r IMAGE=reg/detect:v1\n'
        + unit + 'unit "NGVM collector" "ngvm-collector-%i" "detect agent run"\n'
    )  # fmt: skip
    for tool in ("cat",):  # the unit's heredoc; no docker in this PATH
        (bin_ / tool).symlink_to(shutil.which(tool))
    env = {"PATH": str(bin_)}
    done = subprocess.run([shutil.which("bash"), "-c", script], capture_output=True, text=True, env=env, check=False)
    assert done.returncode == 0, done.stderr
    assert f"ExecStart={bin_}/podman run --rm --http-proxy=false --name ngvm-collector-%i" in done.stdout
    assert "docker.service" not in done.stdout
    assert "container engine: podman" in done.stdout


# -- 2. the LLM budget reaches the run in Kubernetes ------------------------------------------------------
def test_the_llm_budget_is_handed_to_the_run() -> None:
    pipeline = (ROOT / "templates/client-pipeline.yml").read_text(encoding="utf-8")
    block = pipeline[pipeline.index('ENVF="$(mktemp)"') : pipeline.index('NGVM_SERVER_URL: "%s"')]
    assert "NGVM_LLM_MAX_CALLS" in block


# -- 3. Cyberwatch: a filter matching nothing, `groups: all` ----------------------------------------------
def _cyberwatch():
    sys.path.insert(0, str(ROOT / "detect/src"))
    from detect import cyberwatch

    return cyberwatch


class _Client:
    def __init__(self, groups: list[str]) -> None:
        self.groups = groups

    def assets(self):
        for i, g in enumerate(self.groups):
            yield {"id": i, "hostname": f"h{i}", "groups": [{"name": g}]}

    def asset(self, _id):
        return {"hostname": f"h{_id}", "groups": [{"name": self.groups[_id]}], "cve_announcements": []}


def _cfg(cw, groups):
    data = {"url": "https://cbw.example.org", "access_key_file": "/a", "secret_key_file": "/s"}
    if groups is not None:
        data["groups"] = groups
    return cw.CyberwatchConfig.from_dict(data)


def test_a_group_filter_matching_no_asset_fails_rather_than_pushing_nothing() -> None:
    cw = _cyberwatch()
    with pytest.raises(cw.CyberwatchError, match=r"none of the 3 assets is in the groups \['Old/All'\]"):
        cw.fetch(_cfg(cw, ["Old/All"]), "acme", client=_Client(["AWS", "Agent", "AWS"]), log=lambda _: None)
    logs: list[str] = []
    found = cw.fetch(_cfg(cw, ["AWS"]), "acme", client=_Client(["AWS", "Agent"]), log=logs.append)
    assert len(found.observations) == 1


def test_groups_all_takes_every_asset_without_the_warning() -> None:
    cw = _cyberwatch()
    cfg = _cfg(cw, "all")
    assert cfg.groups is None and cfg.all_groups is True
    logs: list[str] = []
    found = cw.fetch(cfg, "acme", client=_Client(["AWS", "Agent"]), log=logs.append)
    assert len(found.observations) == 2 and not any("WARN" in x for x in logs)
    logs.clear()
    cw.fetch(_cfg(cw, None), "acme", client=_Client(["AWS", "Agent"]), log=logs.append)
    assert any("no `groups` in the connector" in x for x in logs)  # unchanged without `all`
    with pytest.raises(ValueError, match="a list of group names, or `all`"):
        _cfg(cw, "AWS")


# -- 4. the dev IdP keeps the tenant's client up to date --------------------------------------------------
def test_the_accounts_job_sets_the_tenant_client_addresses_again() -> None:
    sys.path.insert(0, str(ROOT / "deploy/chat"))
    import dev_idp_values as d

    env = {"NGVM_DEV_IDP_HOST": "idp-acme.example.org", "NGVM_ALERTS_HOST": "alerts-acme.example.org",
           "NGVM_CHAT_HOST": "chat-acme.example.org", "NGVM_DEV_IDP_USERS": "ana@example.org:admins"}  # fmt: skip
    script = d.values("acme", env)[0]["devIdp"]["accounts"]
    assert "-q clientId=ngvm-acme" in script
    assert '"https://alerts-acme.example.org/oauth2/callback"' in script
    assert '"post.logout.redirect.uris": "https://chat-acme.example.org/*"' in script
    assert script.index("clientId=ngvm-acme") < script.index("rm -f $CFG")


# -- 5. the bootstrap: defaults, checks, renames, the project and the variables ---------------------------
def _tenant():
    sys.path.insert(0, str(ROOT / "ngvm/src"))
    from ngvm import tenant

    return tenant


def test_a_cidr_without_its_mask_is_refused() -> None:
    t = _tenant()
    assert "the mask is missing, e.g. 192.0.2.10/32" in t.are_cidrs(["192.0.2.10"])
    assert t.are_cidrs(["192.0.2.10/32", "198.51.100.0/24"]) == ""


def test_the_push_endpoint_defaults_to_intake() -> None:
    text = (ROOT / "ngvm/src/ngvm/tenant.py").read_text(encoding="utf-8")
    assert 'f"intake-{tid}.{domain}"' in text and 'f"detect-{tid}.{domain}"' not in text


def test_a_tls_secret_naming_the_exported_tenant_is_renamed() -> None:
    t = _tenant()
    a = {"extra_variables": {
        "NGVM_INTAKE_TLS_SECRET": {"value": "ngvm-lab-tls"},
        "NGVM_PORTAL_TLS_SECRET": {"value": "ngvm-portal-tls"},
        "NGVM_LABEL": {"value": "lab"},
        "NGVM_CHAT_TLS_SECRET": {"value": "ngvm-labs-tls"},
    }}  # fmt: skip
    done = t.retarget(a, "lab", "ghc-tdp")
    assert done == [("NGVM_INTAKE_TLS_SECRET", "ngvm-lab-tls", "ngvm-ghc-tdp-tls")]
    assert a["extra_variables"]["NGVM_LABEL"]["value"] == "lab"  # only the TLS Secrets
    assert a["extra_variables"]["NGVM_CHAT_TLS_SECRET"]["value"] == "ngvm-labs-tls"  # a whole word only


def test_the_project_is_created_through_the_api() -> None:
    t = _tenant()
    lines = t.create_project_commands("gitlab.example.org", "acme/ngvm/clients/zeta")
    assert 'glab api "namespaces/acme%2Fngvm%2Fclients"' in lines[0]
    assert "-f path=zeta" in lines[1] and 'namespace_id="$NSID"' in lines[1]


def test_check_reads_every_page_of_the_variables() -> None:
    t = _tenant()
    pages = "[" + ",".join(f'{{"key": "NGVM_V{i}"}}' for i in range(20)) + "]\n" + '[{"key": "NGVM_LAST"}]'
    calls = []

    def run(cmd, **kw):
        calls.append(cmd)
        if cmd[:3] == ["glab", "api", "--paginate"]:
            return SimpleNamespace(returncode=0, stdout=pages if "projects/" in cmd[3] else "[]", stderr="")
        raise AssertionError(cmd)

    keys, notes = t.glab_keys("acme/clients/zeta", "gitlab.example.org", run)
    assert len(keys) == 21 and "NGVM_LAST" in keys
    assert "acme/clients/zeta: 21 variables" in notes
    assert calls[0][3] == "projects/acme%2Fclients%2Fzeta/variables?per_page=100"
    assert calls[1][3] == "groups/acme%2Fclients/variables?per_page=100"


# -- 6. why an alert has its level and its kind -----------------------------------------------------------
def test_the_alert_says_why_its_level_and_its_kind() -> None:
    sys.path[:0] = [str(ROOT / "via/src"), str(ROOT / "ngvm/src")]
    from via.alert.kinds import explain

    entry = {"level": "urgent", "reasons": ["active exploitation (CISA KEV catalog)"],
             "kind": {"kind": "information", "triaged": False, "decision": "", "rule": {}}}  # fmt: skip
    said = explain(entry)
    assert said.startswith("level urgent: active exploitation (CISA KEV catalog)")
    assert "kind Information: no decision of the run on the client's assets" in said
    rule = {"kind": "alerte", "triaged": True, "decision": "ACT", "rule": {"when": {"decision": "ACT"}}}
    assert "kind Alerte: rule decision=ACT, decision of the run ACT" in explain({"level": "info", "kind": rule})


def test_release_recorded() -> None:
    assert "## v0.37.2 — " in (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    hld = (ROOT / "docs" / "hld" / "00-product-strategy.md").read_text(encoding="utf-8")
    assert re.search(r"^\| v0\.37\.2( \(current\))? \|", hld, re.M)
    chart = (ROOT / "deploy/charts/ngvm-tenant/Chart.yaml").read_text()
    assert re.search(r"^version: 0\.(3[7-9]\.\d+|[4-9]\d\.\d+)$", chart, re.M)
