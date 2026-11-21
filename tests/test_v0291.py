# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""v0.29.1: which kinds of alert are mailed to the analysts.

`alerts.mail_kinds` lists the kinds mailed (every kind without it); `alerts.information_mail` keeps
mailing the Information alerts on a product of the watchlist or of its list. An alert not mailed is
drafted all the same: on the review page, in the chat, in the journal.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys

import yaml

from .conftest import FIXTURES, ROOT
from .test_v0162 import PROFILE, WATCH_ALONE


def _watch(tmp_path, alerts: dict) -> tuple[dict, str]:
    data = yaml.safe_load(PROFILE.read_text(encoding="utf-8"))
    data.setdefault("alerts", {}).update(alerts)
    tmp_path.mkdir(parents=True, exist_ok=True)
    profile = tmp_path / "client.yaml"
    profile.write_text(yaml.safe_dump(data, allow_unicode=True), encoding="utf-8")
    env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path), "NGVM_ANALYST_TO": "analyst@example.org"}
    run = subprocess.run(
        [sys.executable, "-c", WATCH_ALONE, str(profile), str(ROOT / "config" / "settings.yaml"), str(FIXTURES),
         str(tmp_path)],
        capture_output=True, text=True, env=env, timeout=120,
    )  # fmt: skip
    assert run.returncode == 0, run.stderr[-2000:]
    index = json.loads(run.stdout.strip().splitlines()[-1])
    return {a["id"]: a for a in index}, run.stdout


def test_every_kind_is_mailed_without_the_setting(tmp_path) -> None:
    index, _ = _watch(tmp_path, {})
    assert index and all(a["mail"] for a in index.values())


def test_only_the_kinds_listed_are_mailed(tmp_path) -> None:
    index, log = _watch(tmp_path, {"level": "all", "mail_kinds": ["alerte", "hot_topic"]})
    pan = index["example-client-CERTFR-2024-ALE-006"]
    info = [a for a in index.values() if a["kind"]["kind"] == "information"]
    assert pan["mail"] is True and info and all(a["mail"] is False for a in info)
    assert f"analysts: {info[0]['id']} not mailed (kind information not in alerts.mail_kinds)" in log
    outbox = list((tmp_path / "alerts" / "outbox").glob("*.eml"))
    assert len(outbox) == 1 and pan["id"] in outbox[0].read_text(encoding="utf-8")


def test_an_information_on_a_product_of_interest_is_mailed(tmp_path) -> None:
    index, _ = _watch(tmp_path, {"level": "all", "mail_kinds": ["alerte"]})
    info = next(a for a in index.values() if a["kind"]["kind"] == "information")
    md = (tmp_path / "alerts" / f"{info['id']}.md").read_text(encoding="utf-8")
    product = re.search(r"## Affected product\n\n- ([^:\n]+)", md).group(1).strip()
    index, _ = _watch(tmp_path / "again", {"level": "all", "mail_kinds": ["alerte"],
                                           "information_mail": {"products": [product]}})  # fmt: skip
    again = index[info["id"]]
    assert again["mail"] is True and again["mail_why"] == f"information on {product}"


def test_the_profile_accepts_the_settings() -> None:
    from ngvm.profile import validate_profile_data

    base = {"schema_version": 2, "client": {"id": "x", "name": "X", "updated": "2026-11-21"}}
    good = {"mail_kinds": ["alerte", "hot_topic"], "information_mail": {"watchlist": True, "products": ["VyOS"]}}
    assert validate_profile_data({**base, "alerts": good}) == []
    assert validate_profile_data({**base, "alerts": {"mail_kinds": ["urgent"]}}) != []
    assert "mail_kinds" in (ROOT / "docs/alerts.md").read_text(encoding="utf-8")


# -- iTop: a text cut below its limit -----------------------------------------------------------------
def test_a_ticket_text_longer_than_itop_takes_is_cut_on_a_row() -> None:
    import httpx

    from dispatch.connectors.itop import MAX_TEXT, ItopConnector, fit
    from dispatch.rules import Rules

    from .test_v0200 import RULES

    rows = "".join(f"<tr><td>host{i:05}</td><td>CVE-2099-{i:05}</td></tr>" for i in range(20000))
    text = f"<p>Findings</p><table>{rows}</table>"
    assert len(text) > 700_000
    cut = fit(text, MAX_TEXT, "See the page.")
    assert len(cut) <= MAX_TEXT and cut.count("<table") == cut.count("</table>")
    assert "<b>Cut to fit iTop: " in cut and " more rows not shown. See the page.</b>" in cut
    kept = cut.count("</tr>")
    assert f"{20000 - kept} more rows" in cut
    assert fit("<p>short</p>") == "<p>short</p>"

    sent = []

    def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(dict(httpx.QueryParams(request.content.decode()))["json_data"])
        sent.append(payload)
        obj = {"code": 0, "key": "7", "fields": {"id": "7", "status": "new", "ref": "R-7"}}
        return httpx.Response(200, json={"code": 0, "objects": {"UserRequest::7": obj}})

    rules = Rules.from_dict({**RULES, "targets": {"itsm": {**RULES["targets"]["itsm"], "max_text": 5000}}})
    connector = ItopConnector(rules.targets["itsm"], "secret", transport=httpx.MockTransport(handler))
    assert connector.max_text == 5000
    connector.comment(type("E", (), {"ref": "UserRequest::7"})(), text)
    assert len(sent[-1]["fields"]["public_log"]) <= 5000


def test_release_recorded() -> None:
    assert "## v0.29.1 — " in (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    chart = (ROOT / "deploy/charts/ngvm-tenant/Chart.yaml").read_text()
    assert re.search(r"^version: 0\.(29\.([1-9]|\d\d+)|[3-9]\d\.\d+)$", chart, re.M)
