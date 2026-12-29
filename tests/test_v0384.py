# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""v0.38.4: setuptools upgraded in the images; the SBOMs of a tag whose image-scan failed are fetched."""

from __future__ import annotations

import io
import json
import re
import zipfile
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]


def test_setuptools_is_upgraded_in_the_images() -> None:
    assert "pip install --quiet --upgrade pip setuptools" in (ROOT / "images/Dockerfile").read_text()


def _archive(tag: str) -> bytes:
    sbom = {"bomFormat": "CycloneDX", "specVersion": "1.6",
            "metadata": {"component": {"name": f"registry.example.org/ngvm/verdict:{tag}"}},
            "components": [{"type": "library", "name": "setuptools", "version": "70.3.0",
                            "purl": "pkg:pypi/setuptools@70.3.0"}]}  # fmt: skip
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(f"sbom/ngvm-verdict-{tag}.cdx.json", json.dumps(sbom))
    return buf.getvalue()


def test_the_sbom_of_a_failed_scan_is_fetched(tmp_path) -> None:
    from detect.sbom import SbomConfig, fetch_gitlab

    token = tmp_path / "token"
    token.write_text("glpat-test")
    asked, said = [], []

    def answer(request: httpx.Request) -> httpx.Response:
        asked.append(request.url.path)
        path = request.url.path
        if path.endswith("/pipelines"):
            assert request.url.params["ref"] == "v0.38.3"
            return httpx.Response(200, json=[{"id": 2737}])
        if path.endswith("/pipelines/2737/jobs"):
            return httpx.Response(200, json=[
                {"id": 7700, "name": "images", "status": "success", "artifacts": []},
                {"id": 7759, "name": "image-scan", "status": "failed",
                 "artifacts": [{"file_type": "archive"}, {"file_type": "trace"}]},
                {"id": 7760, "name": "image-scan", "status": "failed", "artifacts": [{"file_type": "archive"}]},
                {"id": 7761, "name": "image-scan", "status": "running", "artifacts": []},
            ])  # fmt: skip
        assert path.endswith("/jobs/7760/artifacts"), path
        return httpx.Response(200, content=_archive("v0.38.3"))

    cfg = SbomConfig.from_dict({"directory": str(tmp_path / "sbom"), "gitlab": {
        "url": "https://gitlab.example.org", "project": "vulnops/ngvm", "token_file": str(token),
        "ref": "v0.38.3"}})  # fmt: skip
    written = fetch_gitlab(cfg, httpx.MockTransport(answer), log=said.append)
    assert written == ["ngvm-verdict-v0.38.3.cdx.json"]
    assert "job image-scan 7760, the job failed" in said[0]
    assert not any("/jobs/artifacts/" in p for p in asked)  # the endpoint that needs a green pipeline


def test_no_finished_job_is_said(tmp_path) -> None:
    import pytest

    from detect.sbom import SbomConfig, fetch_gitlab

    token = tmp_path / "token"
    token.write_text("glpat-test")

    def answer(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/pipelines"):
            return httpx.Response(200, json=[{"id": 1}])
        return httpx.Response(200, json=[{"id": 2, "name": "image-scan", "status": "running", "artifacts": []}])

    cfg = SbomConfig.from_dict({"directory": str(tmp_path / "sbom"), "gitlab": {
        "url": "https://gitlab.example.org", "project": "vulnops/ngvm", "token_file": str(token),
        "ref": "v0.38.4"}})  # fmt: skip
    with pytest.raises(ValueError, match="no artifacts of the job image-scan for v0.38.4"):
        fetch_gitlab(cfg, httpx.MockTransport(answer), log=lambda _m: None)


def test_release_recorded() -> None:
    assert "## v0.38.4 — " in (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    hld = (ROOT / "docs" / "hld" / "00-product-strategy.md").read_text(encoding="utf-8")
    assert re.search(r"^\| v0\.38\.4( \(current\))? \|", hld, re.M)
