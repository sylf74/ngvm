# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""v0.38.5: the images' accepted findings scoped to a package and dated (pip's vendored setuptools)."""

from __future__ import annotations

import datetime as dt
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def test_image_scan_reads_the_scoped_ignore_file() -> None:
    ci = (ROOT / ".gitlab-ci.yml").read_text(encoding="utf-8")
    assert "--ignore-unfixed --ignorefile security/trivyignore-images.yaml --exit-code 1" in ci
    assert "--ignorefile security/trivyignore deploy/" in ci  # config keeps its own file


def test_each_accepted_image_finding_is_scoped_dated_and_said() -> None:
    data = yaml.safe_load((ROOT / "security/trivyignore-images.yaml").read_text(encoding="utf-8"))
    entries = data["vulnerabilities"]
    assert entries
    for e in entries:
        assert re.match(r"^(CVE-\d{4}-\d+|GHSA-[\w-]+)$", e["id"])
        assert e["purls"] and all(p.startswith("pkg:") and "@" in p for p in e["purls"])  # never every version
        assert e["statement"].strip()
        until = e["expired_at"] if isinstance(e["expired_at"], dt.date) else dt.date.fromisoformat(e["expired_at"])
        assert until <= dt.date(2026, 12, 29) + dt.timedelta(days=200)  # looked at again within months
    assert {"id": "CVE-2025-47273", "purls": ["pkg:pypi/setuptools@70.3.0"]}.items() <= {
        "id": entries[0]["id"], "purls": entries[0]["purls"]}.items()  # fmt: skip


def test_release_recorded() -> None:
    assert "## v0.38.5 — " in (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    hld = (ROOT / "docs" / "hld" / "00-product-strategy.md").read_text(encoding="utf-8")
    assert re.search(r"^\| v0\.38\.5( \(current\))? \|", hld, re.M)
