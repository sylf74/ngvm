# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""v0.39.1: deploy-k8s sets up the sign-in to the portal's Grafana (deploy/k8s/portal-signin.sh), with a
`kubectl` and a `helm` that keep their state in files."""

import base64
import json
import subprocess
from pathlib import Path

import pytest
import yaml

from .conftest import ROOT

KUBECTL = """#!/usr/bin/env python3
import base64, json, pathlib, sys
state, args = pathlib.Path(__file__).parent, sys.argv[1:]
with open(state / "calls", "a") as f: f.write("kubectl " + " ".join(args) + "\\n")
secret = state / "secret.json"
if "--dry-run=client" in args:
    data = dict(a.split("=", 1)[1].split("=", 1) for a in args if a.startswith("--from-file="))
    print(json.dumps({"data": {k: base64.b64encode(open(v, "rb").read()).decode() for k, v in data.items()}}))
elif "get" in args:
    if not secret.exists(): sys.exit(1)
    print(secret.read_text())
elif "-f" in args:
    if (state / "forbidden").exists(): sys.exit(1)
    secret.write_text(open(args[args.index("-f") + 1]).read())
"""
HELM = """#!/usr/bin/env python3
import json, pathlib, sys
state, args = pathlib.Path(__file__).parent, sys.argv[1:]
with open(state / "calls", "a") as f: f.write("helm " + " ".join(args) + "\\n")
if "list" in args: print((state / "releases.json").read_text())
elif "get" in args: print((state / "values.json").read_text())
elif "upgrade" in args:
    now = json.loads((state / "values.json").read_text())
    now.update(json.load(open(args[args.index("-f") + 1])))
    (state / "values.json").write_text(json.dumps(now))
"""


@pytest.fixture
def cluster(tmp_path):
    for name, text in (("kubectl", KUBECTL), ("helm", HELM)):
        (tmp_path / name).write_text(text)
        (tmp_path / name).chmod(0o755)
    (tmp_path / "releases.json").write_text('[{"name": "portal", "chart": "ngvm-portal-0.37.1"}]')
    (tmp_path / "values.json").write_text('{"tenants": ["*"]}')
    (tmp_path / "client-secret").write_text("not-to-be-seen")
    (tmp_path / "ca").write_text("CA")
    return tmp_path


def _run(cluster: Path, **env: str) -> str:
    done = subprocess.run(["sh", str(ROOT / "deploy/k8s/portal-signin.sh")], capture_output=True, text=True,
                          check=False, env={
        "PATH": f"{cluster}:/usr/local/bin:/usr/bin:/bin", "ISSUER": "https://idp.example.org/realms/ngvm-dev",
        "SECRET_FILE": str(cluster / "client-secret"), "CA_FILE": str(cluster / "ca"),
        "READERS": "ngvm-readers",
        "VALIDATORS": "ngvm-validators", "ADMINS": "ngvm-admins", "CHART": str(ROOT / "deploy/charts/ngvm-portal"),
        **env,
    })  # fmt: skip
    assert done.returncode == 0, done.stderr  # never the tenant's failure
    assert "not-to-be-seen" not in done.stdout + done.stderr + (cluster / "calls").read_text()
    return done.stdout


def _calls(cluster: Path) -> list[str]:
    calls = (cluster / "calls").read_text().splitlines()
    (cluster / "calls").unlink()
    return [c for c in calls if any(w in c for w in ("upgrade", "restart", "create -f", "replace -f"))]


def test_the_portal_is_set_up_once(cluster) -> None:
    assert "0.37.1 -> " in _run(cluster)
    values = json.loads((cluster / "values.json").read_text())
    assert values["tenants"] == ["*"] and values["grafana"]["oidc"] == {
        "enabled": True, "issuerUrl": "https://idp.example.org/realms/ngvm-dev", "clientId": "ngvm-portal",
        "inCluster": True, "caSecret": "portal-portal-oidc", "viewers": ["ngvm-readers", "ngvm-validators"],
        "admins": ["ngvm-admins"],
    }  # fmt: skip
    known = yaml.safe_load((ROOT / "deploy/charts/ngvm-portal/values.yaml").read_text())["grafana"]["oidc"]
    assert set(values["grafana"]["oidc"]) <= set(known)  # the chart's own names
    data = json.loads((cluster / "secret.json").read_text())["data"]
    assert (
        base64.b64decode(data["oidc-client-secret"]) == b"not-to-be-seen" and base64.b64decode(data["ca.crt"]) == b"CA"
    )
    calls = _calls(cluster)
    assert len(calls) == 2 and "create -f" in calls[0] and "--reset-then-reuse-values" in calls[1]
    assert "already set" in _run(cluster) and _calls(cluster) == []  # nothing changed, nothing done
    (cluster / "ca").write_text("renewed")
    _run(cluster)
    calls = _calls(cluster)
    assert "replace -f" in calls[0] and calls[1].endswith("rollout restart deployment/portal-portal-grafana")


@pytest.mark.parametrize(("releases", "said"), [
    ("[]", "no release portal in ngvm-portal"),
    ('[{"chart": "ngvm-portal-9.0.0"}]', "newer than this deployment"),
])  # fmt: skip
def test_a_portal_that_cannot_be_set_up_is_a_warning(cluster, releases, said) -> None:
    (cluster / "releases.json").write_text(releases)
    out = _run(cluster)
    assert out.startswith("WARN portal's sign-in:") and said in out and _calls(cluster) == []


def test_without_the_rights_nothing_is_half_done(cluster) -> None:
    (cluster / "forbidden").write_text("")
    assert "WARN" in _run(cluster) and not any("upgrade" in c for c in _calls(cluster))


def test_the_job_calls_it_after_the_release() -> None:
    job = yaml.safe_load((ROOT / "templates/client-pipeline.yml").read_text())["deploy-k8s"]
    script = "\n".join(job["script"])
    order = ("helm upgrade --install ngvm", "portal-signin.sh", 'rm -rf "$I" "$V"')
    assert sorted(order, key=script.index) == list(order)
