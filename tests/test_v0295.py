# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""v0.29.5: corrections.

- The SSH connector in bounded memory: a host's Trivy output written to disk as it comes and read
  one vulnerability at a time (a CentOS 8 hypervisor at home: 6.4 GB, the collector killed every
  morning); the storage of containers and VMs skipped by a host's scan.
"""

from __future__ import annotations

import json
import subprocess
import tracemalloc

import pytest

from detect import scanners
from detect.collect import SKIP_DIRS, TRIVY_HOST, collect, load_targets
from detect.scanners import Target, parse_trivy, stream_trivy

from .conftest import FIXTURES

TRIVY = FIXTURES / "trivy"


# -- 1. the SSH connector's memory ------------------------------------------------------------------------
def _same(a, b) -> None:
    assert a.observations[0].os == b.observations[0].os

    def rows(d):
        return sorted(
            (f.cve_id, tuple(f.affected_versions), f.status, o.package, o.fixed_version, o.cvss_vector)
            for f in d.findings
            for o in f.observations
        )

    assert rows(a) == rows(b)


@pytest.mark.parametrize("chunk", [7, 4096, 1 << 20])
def test_a_host_s_trivy_output_read_as_a_stream_gives_the_same_detection(monkeypatch, chunk) -> None:
    monkeypatch.setattr(scanners, "_CHUNK", chunk)  # objects cut between chunks, keys too
    path = TRIVY / "node00.lab.example.json"
    target = Target(name="node00.lab.example", kind="host")
    streamed = stream_trivy(path, "lab", target, observed_at="2026-11-27T05:00:00+00:00")
    loaded = parse_trivy(json.loads(path.read_text()), "lab", target, observed_at="2026-11-27T05:00:00+00:00")
    assert streamed.findings and len(streamed.findings) == len(loaded.findings)
    _same(streamed, loaded)
    assert scanners.load_trivy_file(path, "lab", target).source == "trivy"


def _big(path, results: int = 4, vulns: int = 2500) -> None:
    item = {
        "PkgName": "openssl", "InstalledVersion": "1:1.1.1k-9.el8", "FixedVersion": "1:1.1.1k-12.el8",
        "Status": "fixed",
        "Severity": "HIGH", "Description": "x" * 1500, "References": ["https://example.org/" + "y" * 80] * 8,
        "CVSS": {"nvd": {"V3Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "V3Score": 9.8}},
    }  # fmt: skip
    with open(path, "w", encoding="utf-8") as out:
        out.write('{\n  "SchemaVersion": 2,\n  "CreatedAt": "2026-11-27T05:00:00Z",\n')
        out.write('  "Metadata": {"OS": {"Family": "centos", "Name": "8.5.2111", "EOSL": true}},\n  "Results": [\n')
        for r in range(results):
            out.write(f'    {{"Target": "rpmdb {r}", "Class": "os-pkgs", "Vulnerabilities": [\n')
            out.write(",\n".join(json.dumps({**item, "VulnerabilityID": f"CVE-2024-{i:05}"}) for i in range(vulns)))
            out.write("\n    ]}" + (",\n" if r < results - 1 else "\n"))
        out.write("  ]\n}\n")


def test_a_big_output_is_read_in_bounded_memory(tmp_path) -> None:
    path = tmp_path / "hyp03.json"
    _big(path)
    size = path.stat().st_size
    target = Target(name="hyp03.int.intra", kind="host")
    tracemalloc.start()
    detection = stream_trivy(path, "homelab", target)
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert len(detection.findings) == 2500 and detection.observations[0].os == "centos 8.5.2111 (end of support)"
    tracemalloc.start()
    parse_trivy(json.loads(path.read_text(encoding="utf-8")), "homelab", target)  # as before v0.29.5
    before = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert size > 25_000_000 and peak * 4 < before, (size, peak, before)  # what is kept: the findings


def test_the_output_goes_to_disk_as_it_comes(tmp_path) -> None:
    targets = tmp_path / "targets.yaml"
    targets.write_text(
        "client: homelab\nssh: {user: ngvm-scan}\ntargets:\n  - {host: hyp03.int.intra, method: trivy}\n"
    )
    seen = {}

    def runner(cmd, **kw):
        if cmd[-1] != TRIVY_HOST:
            return subprocess.CompletedProcess(cmd, 1, "", "not listed")
        seen.update(kw)
        assert "capture_output" not in kw and hasattr(kw["stdout"], "write")
        kw["stdout"].write((TRIVY / "node00.lab.example.json").read_text())  # as the ssh process does
        return subprocess.CompletedProcess(cmd, 0, None, "")

    detections, errors = collect(load_targets(targets), tmp_path / "raw", runner=runner, log=lambda line: None)
    assert not errors and detections[0].findings
    assert (tmp_path / "raw/homelab/trivy").is_dir() and seen["stderr"] == subprocess.PIPE


def test_a_host_s_scan_skips_the_storage_of_containers_and_vms() -> None:
    for d in ("/var/lib/containers", "/var/lib/docker", "/var/lib/libvirt", "/var/lib/kubelet"):
        assert d in SKIP_DIRS and f"--skip-dirs '{d}'" in TRIVY_HOST
    assert TRIVY_HOST.endswith(" /") and "--pkg-types os" in TRIVY_HOST


# -- 2. `ngvm tenant check` -------------------------------------------------------------------------------
def test_glab_s_lists_are_read_on_stderr_too() -> None:
    from types import SimpleNamespace

    from ngvm import tenant

    def run(cmd, **kw):  # glab writes its list to stderr
        if cmd[1] == "api":  # v0.37.2: the API first; not read here, the table of glab then
            return SimpleNamespace(returncode=1, stdout="", stderr="")
        if cmd[4] == "acme":
            return SimpleNamespace(
                returncode=1,
                stdout="",
                stderr="GET https://g/api/v4/groups/acme/variables: 403 {message: 403 Forbidden}",
            )
        return SimpleNamespace(
            returncode=0, stdout="", stderr="KEY\tPROTECTED\tMASKED\nNGVM_K8S_CONTEXT\tfalse\tfalse\n"
        )

    keys, notes = tenant.glab_keys("acme/ngvm/clients/lab", "g", run)
    assert keys == {"NGVM_K8S_CONTEXT"}
    assert "acme: not read, no rights on its variables (403)" in notes
    assert tenant.parse_keys("│ NGVM_A │ x │\nGET https://x 403\nERROR boom\n") == {"NGVM_A"}


def test_ngvm_project_as_a_ci_variable_is_not_an_error(tmp_path) -> None:
    from ngvm import tenant

    from .test_v0294 import _generate

    project = _generate(tmp_path) / "project"
    ci = project / ".gitlab-ci.yml"
    ci.write_text(ci.read_text().replace("  NGVM_PROJECT: acme/ngvm/ngvm\n", ""))
    levels = {p.level for p in tenant.check_files(project, "srv-fleet", {"NGVM_PROJECT"}) if "NGVM_PROJECT" in p.text}
    assert levels == {"WARN"}
    texts = [p.text for p in tenant.check_files(project, "srv-fleet", None) if "NGVM_PROJECT" in p.text]
    assert texts and "must be a CI/CD variable" in texts[0]
    ci.write_text(
        ci.read_text().replace("NGVM_RUN_MODE: kubernetes", "NGVM_RUN_MODE: kubernetes\n  NGVM_PROJECT: other/ngvm")
    )
    assert any(
        p.level == "ERROR" and "NGVM_PROJECT other/ngvm" in p.text for p in tenant.check_files(project, "srv-fleet")
    )


# -- 3. /decision: the CVE modified last first -------------------------------------------------------------
def test_decisions_sorted_by_the_cve_s_last_modification() -> None:
    from verdict.service.index import RunIndex
    from verdict.service.triagepages import DECISION_SORTS, decision_page

    def row(cve: str, updated: str, level: str = "ATTEND") -> dict:
        return {"cve_id": cve, "asset_id": "host:web01", "delivery_decision": level, "ssvc_decision": "Track*",
                "cve_updated": updated,
                "match": {"vendor": "acme", "product": "web"}, "description": f"{cve} flaw"}  # fmt: skip

    rows = [row("CVE-2026-1", "2026-11-20T10:00:00"), row("CVE-2026-2", ""), row("CVE-2026-3", "2026-11-26T08:00:00"),
            row("CVE-2026-4", "2026-11-26T08:00:00", "ACT")]  # fmt: skip
    index = RunIndex({"id": "r1", "generated_at": "2026-11-27T05:00:00Z"}, {"rows": rows, "assets": []})
    got = [i["cve"] for i in index.decisions({"sort": "updated", "limit": "10"})["items"]]
    assert got == ["CVE-2026-4", "CVE-2026-3", "CVE-2026-1", "CVE-2026-2"]  # same day: ACT first; undated last
    items = index.decisions({"sort": "updated", "limit": "10"})["items"]
    page = decision_page({"tenant": "lab", "query": {"cve": "CVE"}, "items": items, "total": 4})
    assert "<th>CVE modified</th>" in page and "<td>2026-11-26</td>" in page
    assert (
        "<option value='updated' selected>CVE modified last</option>" in page and list(DECISION_SORTS)[0] == "updated"
    )


# -- 4. the dev Keycloak keeps up with NGVM_DEV_IDP_USERS -------------------------------------------------
def _dev_idp():
    import importlib.util

    from .conftest import ROOT

    spec = importlib.util.spec_from_file_location("dev_idp_values_0295", ROOT / "deploy/chat/dev_idp_values.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_accounts_the_realm_lacks_are_created_the_others_left(tmp_path) -> None:
    import os
    import shutil

    if shutil.which("sh") is None:
        pytest.skip("no sh")
    m = _dev_idp()
    users = m.users_of("ana@example.org:admins,new.one@example.org:readers")
    script = m.sync_script(users)
    assert '--new-password "$NGVM_DEV_IDP_PW_1"' in script and '--password "$KC_BOOTSTRAP_ADMIN_PASSWORD"' in script
    assert script.count("--password") == 1 and script.count("--new-password") == 2  # every secret from the pod
    calls = tmp_path / "calls.log"
    fake = tmp_path / "kcadm.sh"
    fake.write_text(
        "#!/bin/sh\n"
        f'echo "$*" >> {calls}\n'
        'case "$*" in\n'
        '  "get users -r ngvm-dev --fields username"*) printf "ana@example.org\\nmade.in.console@example.org\\n" ;;\n'
        '  "get users -r ngvm-dev -q username="*) echo uid-1 ;;\n'
        '  "get groups"*) printf "gid-r,ngvm-readers\\ngid-v,ngvm-validators\\ngid-a,ngvm-admins\\n" ;;\n'
        "esac\n"
    )
    fake.chmod(0o755)
    run = script.replace("KC=/opt/keycloak/bin/kcadm.sh", f"KC={fake}").replace("CFG=/tmp/", f"CFG={tmp_path}/")
    env = {**os.environ, "KC_BOOTSTRAP_ADMIN_PASSWORD": "adminpw", "NGVM_DEV_IDP_PW_0": "p0", "NGVM_DEV_IDP_PW_1": "p1"}
    done = subprocess.run(["sh", "-s"], input=run, capture_output=True, text=True, env=env, check=True)
    log = calls.read_text()
    assert "create users -r ngvm-dev -s username=new.one@example.org" in log
    assert "set-password -r ngvm-dev --username new.one@example.org --new-password p1 --temporary" in log
    assert "update users/uid-1/groups/gid-r" in log and "username=ana@example.org" not in log  # ana left as she is
    assert "account new.one@example.org (readers) created" in done.stdout
    assert "account made.in.console@example.org kept" in done.stdout and "1 account(s) created" in done.stdout


def test_deploy_k8s_runs_the_sync_after_the_deployment(tmp_path, monkeypatch) -> None:
    from .conftest import ROOT

    m = _dev_idp()
    for k, v in {"NGVM_DEV_IDP_HOST": "idp.lab.example", "NGVM_ALERTS_HOST": "alerts.lab.example",
                 "NGVM_DEV_IDP_USERS": "ana@example.org:admins"}.items():  # fmt: skip
        monkeypatch.setenv(k, v)
    out = [str(tmp_path / n) for n in ("values.json", "oidc.env", "sync.sh")]
    assert m.main(["x", "lab", *out]) == 0 and "kcadm.sh" in (tmp_path / "sync.sh").read_text()
    assert m.main(["x", "lab", *out[:2]]) == 0  # without it, as before
    pipeline = (ROOT / "templates/client-pipeline.yml").read_text()
    assert "rollout status" not in pipeline and "exec -i" not in pipeline  # v0.35.1: a Job of the chart
    chart = (ROOT / "deploy/charts/ngvm-tenant/templates/dev-idp.yaml").read_text()
    assert "accounts.sh: {{ $d.accounts | quote }}" in chart
