"""v0.39.1: the run page says when the next daily run starts; the image scan trusts a private registry's CA."""

import datetime as dt
import json
import shutil
import struct
import subprocess
from pathlib import Path

import pytest
import yaml

from detect.agent import read_timers
from ngvm import theme
from ngvm.cli import main as ngvm_cli
from verdict.service import supervision

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize(
    ("zone", "said"),
    [("Europe/Paris", "2026-12-31 08:15"), ("UTC", "2026-12-31 07:15"), ("Asia/Kolkata", "2026-12-31 12:45")],
)
def test_the_next_daily_run_is_in_the_header(zone: str, said: str) -> None:
    theme.use_zone(zone)
    html = supervision.page({"tenant": "acme", "agents": {"next_daily_run": "2026-12-31T08:15+01:00"}})
    assert f"next daily run {said} · times in {theme.zone_label()}" in html
    assert html.lower().count("next daily run") == 1


def test_times_on_the_tenant_s_clock() -> None:
    winter, summer = dt.datetime(2026, 12, 30, tzinfo=dt.UTC), dt.datetime(2026, 7, 1, tzinfo=dt.UTC)
    assert theme.zone_label() == "UTC" and theme.local("2026-12-30T07:36:49+00:00") == "2026-12-30 07:36"
    theme.use_zone("Europe/Paris")
    assert theme.zone_label(winter) == "Europe/Paris (UTC+1)" and theme.zone_label(summer) == "Europe/Paris (UTC+2)"
    # each moment with the offset of its own date; without an offset it is UTC; a day stays a day
    assert theme.local("2026-12-30T23:36:49+00:00") == "2026-12-31 00:36"
    assert theme.local("2026-07-01T07:36:49Z") == "2026-07-01 09:36" == theme.local("2026-07-01T07:36:49")
    assert theme.local("2026-12-30") == "2026-12-30" and theme.local(None) == ""
    assert theme.local("not a moment") == "not a moment"
    theme.use_zone("Asia/Kolkata")
    assert theme.zone_label(winter) == "Asia/Kolkata (UTC+5:30)"
    theme.use_zone("Nowhere/City")
    assert theme.zone_label() == "UTC"


def _png(width: int = 80, height: int = 40, size: int = 200) -> bytes:
    head = b"\x89PNG\r\n\x1a\n" + struct.pack(">I", 13) + b"IHDR" + struct.pack(">II", width, height)
    return head.ljust(size, b"\0")


def test_the_client_s_logo(tmp_path, capsys) -> None:
    logo = tmp_path / "logo.png"
    for bad, why in ((b"<svg onload=alert(1)>" * 5, "not a PNG"), (_png(size=200_000), "100 kB at most"),
                     (_png(width=9000), "2000 x 2000 at most")):  # fmt: skip
        logo.write_bytes(bad)
        with pytest.raises(ValueError, match=why):
            theme.read_logo(logo)
    shutil.copy(ROOT / "examples/example-client/client.yaml", tmp_path / "client.yaml")
    assert ngvm_cli(["validate", str(tmp_path / "client.yaml"), "--ci", ""]) != 0
    assert "2000 x 2000 at most" in capsys.readouterr().err
    logo.write_bytes(_png())
    assert ngvm_cli(["validate", str(tmp_path / "client.yaml"), "--ci", ""]) == 0
    address = theme.logo_address(theme.read_logo(logo))
    assert address.startswith("/logo.png?v=") and address != theme.logo_address(_png(width=81))
    with_logo = theme.bar(theme.Frame(tenant="acme", logo=address))
    assert f"<img src='{address}' alt=''>" in with_logo and "<b>acme</b>" in with_logo and "Tenant" not in with_logo
    assert "Tenant <b>acme</b>" in theme.bar(theme.Frame(tenant="acme")) and "<img" not in theme.bar(theme.Frame())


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
