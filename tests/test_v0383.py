# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""v0.38.3: the security checks out of a merge request's pipeline (one pipeline per push)."""

from __future__ import annotations

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def test_no_job_runs_in_a_merge_request_pipeline() -> None:
    class Loader(yaml.SafeLoader):
        pass

    Loader.add_multi_constructor("!", lambda loader, suffix, node: None)
    ci = yaml.load((ROOT / ".gitlab-ci.yml").read_text(encoding="utf-8"), Loader=Loader)  # noqa: S506
    for name, job in ci.items():
        if not isinstance(job, dict) or name.startswith(".") or "rules" not in job:
            continue
        for rule in job["rules"]:
            cond = rule.get("if", "")
            # a rule that could match in a merge request's pipeline adds a second pipeline per push
            assert ("CI_COMMIT_TAG" in cond or "CI_PIPELINE_SOURCE ==" in cond
                    or '$CI_PIPELINE_SOURCE != "merge_request_event"' in cond), (name, cond)  # fmt: skip


def test_pip_is_upgraded_and_each_vulnerability_said_once(tmp_path) -> None:
    import json
    import subprocess
    import sys

    assert "pip install --quiet --upgrade pip" in (ROOT / "images/Dockerfile").read_text()
    assert "python -m pip install --quiet --upgrade pip" in (ROOT / ".gitlab-ci.yml").read_text()
    report = tmp_path / "audit.json"
    vuln = {"id": "PYSEC-2026-1", "fix_versions": ["26.1"]}
    report.write_text(json.dumps({"dependencies": [{"name": "pip", "version": "25.0.1", "vulns": [vuln, vuln]}]}))
    done = subprocess.run([sys.executable, str(ROOT / "scripts/security/pip_audit_gate.py"), str(report)],
                          capture_output=True, text=True)  # fmt: skip
    assert done.returncode == 1 and done.stdout.count("PYSEC-2026-1") == 1


def test_release_recorded() -> None:
    assert "## v0.38.3 — " in (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    hld = (ROOT / "docs" / "hld" / "00-product-strategy.md").read_text(encoding="utf-8")
    assert re.search(r"^\| v0\.38\.3( \(current\))? \|", hld, re.M)
