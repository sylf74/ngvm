# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""v0.34.0: NGVM in Teams through Copilot Studio — Entra ID tokens, the connector, the Copilot port."""

from __future__ import annotations

import json
import threading
import time

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from ngvm.service import Problem
from ngvm.service import serve as http_serve
from verdict.service.cli import main as service_main
from verdict.service.copilot import EntraAuth, EntraConfig, copilot_operations, make_handler, swagger

from .test_v0150 import tools  # noqa: F401 - fixture
from .test_verdict_service import triage  # noqa: F401 - fixture

TID = "11111111-2222-3333-4444-555555555555"
GROUP = "aaaaaaaa-0000-0000-0000-000000000001"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _jwks(*pairs):
    keys = []
    for kid, key in pairs:
        jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
        keys.append({**jwk, "kid": kid, "use": "sig", "alg": "RS256"})
    return {"keys": keys}


def _token(key=KEY, kid="k1", **claims):
    now = int(time.time())
    body = {"iss": f"https://login.microsoftonline.com/{TID}/v2.0", "aud": "api://ngvm", "tid": TID,
            "iat": now, "nbf": now, "exp": now + 3600, "scp": "NGVM.Read", "oid": "o-1",
            "preferred_username": "alice@example.org", "groups": [GROUP]}  # fmt: skip
    body.update(claims)
    body = {k: v for k, v in body.items() if v is not None}
    return jwt.encode(body, key, algorithm="RS256", headers={"kid": kid})


def _auth(fetched=None, **config):
    calls = fetched if fetched is not None else []

    def fetch(url):
        calls.append(url)
        return _jwks(("k1", KEY))

    cfg = {"directory": TID, "audiences": ("api://ngvm",), "groups": frozenset({GROUP}), **config}
    return EntraAuth(EntraConfig(**cfg), fetch=fetch)


def test_a_user_s_token_of_an_allowed_group_is_accepted() -> None:
    who = _auth().verify(_token())
    assert who.name == "alice@example.org" and who.allowed_by == f"group {GROUP}"
    v1 = _token(iss=f"https://sts.windows.net/{TID}/", groups=None, roles=["NGVM.Reader.lab"],
                preferred_username=None, upn="bob@example.org")  # fmt: skip
    with pytest.raises(Problem, match="bob@example.org is not allowed"):  # a role, but not one this tenant names
        _auth().verify(v1)
    roles = _auth(roles=frozenset({"NGVM.Reader.lab"}))
    token = _token(groups=None, roles=["NGVM.Reader.lab"], preferred_username=None, upn="bob@example.org")
    assert roles.verify(token).allowed_by == "role NGVM.Reader.lab"


@pytest.mark.parametrize(
    "claims, status, message",
    [
        ({"aud": "api://other"}, 401, "not issued for NGVM"),
        ({"exp": int(time.time()) - 600}, 401, "expired"),
        ({"iss": "https://login.microsoftonline.com/99999999-2222-3333-4444-555555555555/v2.0"}, 401, "another"),
        ({"tid": "99999999-2222-3333-4444-555555555555"}, 401, "another"),
        ({"scp": None, "roles": ["Something"]}, 403, "scope"),
        ({"groups": ["someone-else"]}, 403, "not allowed"),
        ({"groups": None, "_claim_names": {"groups": "src1"}}, 403, "app role"),
    ],
)
def test_tokens_that_are_refused(claims, status, message) -> None:
    with pytest.raises(Problem) as e:
        _auth().verify(_token(**claims))
    assert int(e.value.status) == status and message in e.value.detail


def test_forged_or_foreign_signatures_are_refused() -> None:
    auth = _auth()
    with pytest.raises(Problem, match="unknown key"):
        auth.verify(_token(key=OTHER, kid="k9"))
    with pytest.raises(Problem, match="Signature|refused"):
        auth.verify(_token(key=OTHER, kid="k1"))
    hs = jwt.encode({"aud": "api://ngvm"}, "secret-secret-secret-secret-secret!", algorithm="HS256")
    with pytest.raises(Problem, match="RS256"):
        auth.verify(hs)
    with pytest.raises(Problem, match="needed"):
        auth.verify(None)


def test_the_keys_are_kept_and_read_again_for_a_new_one() -> None:
    fetched: list[str] = []
    now = [1000.0]
    auth = _auth(fetched)
    auth.clock = lambda: now[0]
    auth.verify(_token())
    auth.verify(_token())
    assert fetched == [f"https://login.microsoftonline.com/{TID}/discovery/v2.0/keys"]
    with pytest.raises(Problem):
        auth.verify(_token(key=OTHER, kid="k2"))  # not read again within 5 minutes
    assert len(fetched) == 1
    now[0] += 301
    with pytest.raises(Problem):
        auth.verify(_token(key=OTHER, kid="k2"))
    assert len(fetched) == 2


def test_the_settings_are_checked() -> None:
    with pytest.raises(ValueError, match="GUID"):
        EntraConfig("not-a-guid", ("api://ngvm",), groups=frozenset({GROUP}))
    with pytest.raises(ValueError, match="groups or the app roles"):
        EntraConfig(TID, ("api://ngvm",))


def test_the_connector_definition_lists_the_reading_tools(tmp_path, capsys) -> None:
    spec = swagger("ngvm-copilot.example.org", ["via", "lab"], TID, "api://ngvm")
    assert spec["swagger"] == "2.0" and spec["host"] == "ngvm-copilot.example.org"
    ops = {o["get"]["operationId"] for o in spec["paths"].values()}
    assert "search_decisions" in ops and "request_connector_run" not in ops and "export_decisions" not in ops
    assert len(ops) == len(copilot_operations())
    first = spec["paths"]["/t/{tenant}/decisions"]["get"]
    assert first["parameters"][0]["enum"] == ["lab", "via"] and len(first["summary"]) <= 80
    assert all("schema" not in p for o in spec["paths"].values() for p in o["get"]["parameters"])
    scope = spec["securityDefinitions"]["entra"]["scopes"]
    assert list(scope) == ["api://ngvm/NGVM.Read"]
    out = tmp_path / "ngvm.swagger.json"
    assert service_main(["copilot", "spec", "--host", "h.example.org", "--tenants", "lab", "--entra-tenant-id", TID,
                         "--tools", "core", "--out", str(out)]) == 0  # fmt: skip
    assert len(json.loads(out.read_text())["paths"]) <= 12


def test_copilot_reads_the_tenant_s_run_with_the_analyst_s_name(tools) -> None:  # noqa: F811
    run, t = tools
    httpd = http_serve(make_handler(t, _auth()), "127.0.0.1", 0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    try:
        ok = httpx.get(f"{base}/t/{run.client.id}/summary", headers={"Authorization": f"Bearer {_token()}"})
        assert ok.status_code == 200 and "today" in ok.json()
        assert httpx.get(f"{base}/t/{run.client.id}/summary").status_code == 401
        other = httpx.get(f"{base}/t/someone-else/summary", headers={"Authorization": f"Bearer {_token()}"})
        assert other.status_code == 404
        export = httpx.get(f"{base}/t/{run.client.id}/exports", headers={"Authorization": f"Bearer {_token()}"})
        assert export.status_code == 404
        post = httpx.post(f"{base}/t/{run.client.id}/actions", headers={"Authorization": f"Bearer {_token()}"})
        assert post.status_code == 405
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_the_check_command_says_whether_a_token_passes(tmp_path, capsys, monkeypatch) -> None:
    (tmp_path / "t").write_text(_token())
    monkeypatch.setattr(EntraAuth, "_get", lambda self, url: _jwks(("k1", KEY)))
    args = ["copilot", "check", "--token-file", str(tmp_path / "t"), "--entra-tenant-id", TID,
            "--entra-audience", "api://ngvm", "--entra-groups", GROUP]  # fmt: skip
    assert service_main(args) == 0 and "accepted: alice@example.org" in capsys.readouterr().out
    (tmp_path / "t").write_text(_token(groups=["nobody"]))
    assert service_main(args) == 1 and "refused (403)" in capsys.readouterr().out
