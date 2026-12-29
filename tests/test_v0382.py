# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""v0.38.2: the security checks of the code pipeline, each on or off and blocking or reporting; the
feeds parsed without entity expansion; the SBOMs of a release fetched from GitLab by the connector."""

from __future__ import annotations

import io
import json
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import httpx
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]


def _ci() -> dict:
    class Loader(yaml.SafeLoader):
        pass

    Loader.add_multi_constructor("!", lambda loader, suffix, node: None)
    return yaml.load((ROOT / ".gitlab-ci.yml").read_text(encoding="utf-8"), Loader=Loader)  # noqa: S506


CHECKS = {"secrets": "SECRETS", "sast": "SAST", "deps": "DEPS", "config": "CONFIG", "checkmarx": "CHECKMARX",
          "image-scan": "IMAGES"}  # fmt: skip


def test_each_check_is_a_job_switched_by_its_variable() -> None:
    ci = _ci()
    v = ci["variables"]
    for job, var in CHECKS.items():
        assert v[f"NGVM_SCAN_{var}"] in ("true", "false") and v[f"NGVM_SCAN_{var}_MODE"] in ("block", "report")
        rules = ci[job]["rules"]
        assert any(f'$NGVM_SCAN_{var} == "true"' in r["if"] for r in rules), job
    assert v["NGVM_SCAN_CHECKMARX"] == "false"  # needs its credentials: off until they are given
    assert [v[f"NGVM_SCAN_{x}_MODE"] for x in ("SECRETS", "DEPS", "IMAGES")] == ["block"] * 3
    assert [v[f"NGVM_SCAN_{x}_MODE"] for x in ("SAST", "CONFIG")] == ["report"] * 2
    assert ci[".security"]["allow_failure"] == {"exit_codes": [3]} and ci["image-scan"]["allow_failure"][
        "exit_codes"
    ] == [3]
    assert ci["stages"] == ["lint", "test", "examples", "security", "release", "release-security"]
    for key in ("NGVM_GITLEAKS_IMAGE", "NGVM_TRIVY_IMAGE", "NGVM_CHECKMARX_IMAGE"):
        assert re.search(r":v?\d+\.\d+\.\d+$", v[key]), key  # pinned, never latest
    assert not re.search(r"trivy:0\.69\.[4-6]$", v["NGVM_TRIVY_IMAGE"])  # the versions of March 2026
    assert ci["image-scan"]["needs"] == ["images"] and ci["image-scan"]["artifacts"]["paths"] == ["sbom/"]


@pytest.mark.skipif(shutil.which("sh") is None, reason="no sh")
def test_the_gate_blocks_or_reports() -> None:
    gate = str(ROOT / "scripts/security/gate.sh")
    run = lambda *a: subprocess.run(["sh", gate, *a], capture_output=True, text=True).returncode  # noqa: E731
    assert run("block", "true") == 0 and run("report", "true") == 0
    assert run("block", "false") == 1
    assert run("report", "false") == 3  # the allowed failure: orange


def test_the_dependencies_block_only_with_a_fix(tmp_path) -> None:
    report = tmp_path / "audit.json"
    report.write_text(json.dumps({"dependencies": [
        {"name": "pillow", "version": "13.0.0", "vulns": [{"id": "CVE-2026-0001", "fix_versions": []}]},
    ]}))  # fmt: skip
    gate = [sys.executable, str(ROOT / "scripts/security/pip_audit_gate.py"), str(report)]
    done = subprocess.run(gate, capture_output=True, text=True)
    assert done.returncode == 0 and "no fix    pillow 13.0.0: CVE-2026-0001" in done.stdout
    report.write_text(json.dumps({"dependencies": [
        {"name": "jinja2", "version": "3.1.2", "vulns": [{"id": "GHSA-x", "aliases": ["CVE-2026-0002"],
                                                          "fix_versions": ["3.1.6"]}]},
    ]}))  # fmt: skip
    done = subprocess.run(gate, capture_output=True, text=True)
    assert done.returncode == 1 and "BLOCKING  jinja2 3.1.2: GHSA-x fix 3.1.6" in done.stdout


def test_the_feeds_refuse_entity_expansion() -> None:
    from via.alert.feeds import parse_generic_feed

    bomb = ('<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;">]>'
            "<rss><channel><item><title>&b;</title></item></channel></rss>")  # fmt: skip
    with pytest.raises(ValueError):  # defusedxml: EntitiesForbidden, a ValueError the watch already catches
        parse_generic_feed(bomb, None)
    text = (ROOT / "via/src/via/alert/feeds.py").read_text() + (ROOT / "via/src/via/alert/certfr.py").read_text()
    assert "ET.fromstring(" not in text.replace("SafeET.fromstring(", "")


def test_the_sast_configuration_says_why_it_skips() -> None:
    py = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert "[tool.bandit]" in py and '"B602"' not in py.split("[tool.bandit]")[1]  # shell=True stays checked
    for test_id in ("B104", "B101", "B105"):
        assert test_id in py.split("[tool.bandit]")[0].split("v0.38.2: the SAST")[1]  # each with its reason


# -- the SBOMs of a release from GitLab ----------------------------------------------------------------
def _zip(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, body in files.items():
            z.writestr(name, body)
    return buf.getvalue()


def _cdx(image: str) -> str:
    return json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {"component": {"name": image}},
                       "components": [{"type": "library", "name": "jinja2", "version": "3.1.2",
                                       "purl": "pkg:pypi/jinja2@3.1.2"}]})  # fmt: skip


def test_the_sbom_connector_fetches_the_last_release(tmp_path) -> None:
    from detect.sbom import SbomConfig, fetch_gitlab, read

    token = tmp_path / "token"
    token.write_text("glpat-test")
    asked = []

    def answer(request: httpx.Request) -> httpx.Response:
        asked.append(request)
        assert request.headers["PRIVATE-TOKEN"] == "glpat-test"
        path = request.url.path
        if path.endswith("/repository/tags"):
            return httpx.Response(200, json=[{"name": "v0.38.10"}, {"name": "v0.38.9"}, {"name": "vnext"}])
        if path.endswith("/pipelines"):  # v0.38.4: the job of the tag's pipeline, then its artifacts
            return httpx.Response(200, json=[{"id": int(request.url.params["ref"].split(".")[-1])}])
        if path.endswith("/jobs"):
            pid = int(path.split("/pipelines/")[1].split("/")[0])
            return httpx.Response(200, json=[{"id": 7000 + pid, "name": "image-scan", "status": "success",
                                              "artifacts_file": {"filename": "artifacts.zip"}}])  # fmt: skip
        tag = f"v0.38.{int(path.split('/jobs/')[1].split('/')[0]) - 7000}"
        return httpx.Response(200, content=_zip({
            f"sbom/ngvm-detect-{tag}.cdx.json": _cdx(f"registry.example.org/ngvm/detect:{tag}"),
            f"sbom/ngvm-detect-{tag}.trivy.json": "{}",
            "../../escape.cdx.json": _cdx("x"),
        }))  # fmt: skip

    cfg = SbomConfig.from_dict({"directory": str(tmp_path / "sbom"), "gitlab": {
        "url": "https://gitlab.example.org", "project": "voc/ngvm/ngvm", "token_file": str(token)}})  # fmt: skip
    written = fetch_gitlab(cfg, httpx.MockTransport(answer), log=lambda _m: None)
    assert written == ["ngvm-detect-v0.38.10.cdx.json", "escape.cdx.json"]
    assert asked[1].url.params["ref"] == "v0.38.10"
    assert "/projects/voc%2Fngvm%2Fngvm/jobs/7010/artifacts" in str(asked[3].url)
    assert not (tmp_path / "escape.cdx.json").exists()  # never out of the directory
    found = read(cfg, "lab", log=lambda _m: None)
    assert "registry.example.org/ngvm/detect:v0.38.10" in {o.name for o in found.observations}
    cfg.gitlab["ref"] = "v0.38.9"  # the next release replaces the files of the previous one
    fetch_gitlab(cfg, httpx.MockTransport(answer), log=lambda _m: None)
    names = sorted(p.name for p in (tmp_path / "sbom").glob("*.cdx.json"))
    assert names == ["escape.cdx.json", "ngvm-detect-v0.38.9.cdx.json"]


def test_the_sbom_gitlab_settings() -> None:
    from detect.sbom import SbomConfig

    with pytest.raises(ValueError, match="url, project and token_file"):
        SbomConfig.from_dict({"directory": "/d", "gitlab": {"url": "https://g.example.org"}})
    with pytest.raises(ValueError, match="https"):
        SbomConfig.from_dict({"directory": "/d", "gitlab": {"url": "http://g", "project": "p", "token_file": "/t"}})


def test_release_recorded() -> None:
    assert "## v0.38.2 — " in (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    hld = (ROOT / "docs" / "hld" / "00-product-strategy.md").read_text(encoding="utf-8")
    assert re.search(r"^\| v0\.38\.2( \(current\))? \|", hld, re.M)
    assert (ROOT / "docs/security.md").exists()
