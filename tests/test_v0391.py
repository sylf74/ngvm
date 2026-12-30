"""v0.39.1: the run page says when the next daily run starts; the image scan trusts a private registry's CA."""

import json
import subprocess
from pathlib import Path

import pytest
import yaml

from detect.agent import read_timers
from verdict.service import supervision

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize(
    ("at", "said"),
    [
        ("2026-12-31T08:15+01:00", "next daily run 2026-12-31 07:15 (08:15 for the tenant)"),
        ("2026-12-31T00:30+01:00", "next daily run 2026-12-30 23:30 (00:30 for the tenant)"),
        ("2026-12-31T08:15+00:00", "next daily run 2026-12-31 08:15"),
    ],
)
def test_the_next_daily_run_is_in_the_header(at: str, said: str) -> None:
    html = supervision.page({"tenant": "acme", "agents": {"next_daily_run": at}})
    assert f"{said} · times in UTC" in html
    assert html.lower().count("next daily run") == 1


@pytest.mark.parametrize("at", ["", None, "unknown"])
def test_without_a_schedule_nothing_is_said(at: str | None) -> None:
    assert "next daily run" not in supervision.page({"tenant": "acme", "agents": {"next_daily_run": at}}).lower()


def test_the_image_scan_trusts_the_registry_s_ca(tmp_path) -> None:
    """The script of the job, with a `trivy` that notes what it was given."""
    script = yaml.safe_load((ROOT / ".gitlab-ci.yml").read_text())["image-scan"]["script"][0]
    ca, seen = tmp_path / "NGVM_PUSH_CA", tmp_path / "seen"
    ca.write_text("PEM")
    trivy = tmp_path / "trivy"
    trivy.write_text(f'#!/bin/sh\ncat "$SSL_CERT_DIR/ca.crt" >> {seen}\n')
    trivy.chmod(0o755)
    env = {"PATH": f"{tmp_path}:/usr/bin:/bin", "CI_COMMIT_TAG": "v1.0.0", "NGVM_PUSH_REGISTRY": "harbor.example.org",
           "NGVM_PUSH_IMAGE": "harbor.example.org/ngvm", "NGVM_PUSH_USER": "u", "NGVM_PUSH_PASSWORD": "p"}  # fmt: skip
    script = script.replace("/tmp/registry-ca", str(tmp_path / "registry-ca"))
    run = subprocess.run(["sh", "-ec", script], env=env | {"NGVM_PUSH_CA": str(ca)}, cwd=tmp_path, check=False)
    assert run.returncode == 0 and seen.read_text() == "PEM" * 12  # 4 images, 3 calls each
    # a variable that is not of type File is refused in plain words
    bad = subprocess.run(["sh", "-ec", script], env=env | {"NGVM_PUSH_CA": "PEM"}, cwd=tmp_path, check=False,
                         capture_output=True, text=True)  # fmt: skip
    assert bad.returncode == 1 and "type File" in bad.stdout


def test_a_list_that_fails_after_the_deployment_is_a_warning(tmp_path) -> None:
    script = "\n".join(yaml.safe_load((ROOT / "templates/client-pipeline.yml").read_text())["deploy-k8s"]["script"])
    after = script[script.index("show() {") :]
    assert "kubectl" not in after.split("\n", 1)[1]  # nothing but lists once the release is deployed
    kubectl = tmp_path / "kubectl"
    kubectl.write_text("#!/bin/sh\necho 'context deadline exceeded' >&2; exit 1\n")
    kubectl.chmod(0o755)
    env = {"PATH": f"{tmp_path}:/usr/bin:/bin", "NS": "ngvm-acme", "CHAT": "x", "INTAKE": "", "VERDICT": "",
           "WATCH": "", "SIGNIN": "", "DATABASE": "x", "DISPATCH": "", "DEVIDP": "x"}  # fmt: skip
    run = subprocess.run(["sh", "-euc", after], env=env, check=False, capture_output=True, text=True)
    assert run.returncode == 0 and run.stdout.count("WARN the release is deployed") == 4


def test_the_timers_of_a_named_instance_are_reported(tmp_path) -> None:
    """One VM, several tenants (`--instance`): units ngvm-collector-<instance>@<connector>.timer."""
    timers = [{"unit": f"{u}.timer", "next": 0, "last": 0} for u in
              ("ngvm-collector@lan-ssh", "ngvm-collector-acme@cbw", "ngvm-collector-acme-poll", "x@y")]  # fmt: skip
    (tmp_path / "t.json").write_text(json.dumps(timers))
    assert [t["connector"] for t in read_timers(tmp_path / "t.json")] == ["lan-ssh", "cbw"]
