# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""v0.41.0: a visit starts on Today, after NGVM's logo; the address of the pages is `ngvm-<tenant>`, the
one before redirects to it."""

from __future__ import annotations

import re
import sys
import threading
from pathlib import Path

import httpx
import pytest

from verdict.service import pages, splash
from verdict.service.tools import serve

from .test_v0160 import service  # noqa: F401 - the fixture of `page`
from .test_v0170 import OIDC, _call, _render, page  # noqa: F401 - the fixture
from .test_v0350 import Demo, tools

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "deploy" / "chat"))
import sign_in_values  # noqa: E402

VISIT = {"Cookie": f"other=1; {splash.COOKIE}=1"}


@pytest.fixture
def web():
    httpd = serve(tools(Demo()), "127.0.0.1", 0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    with httpx.Client(base_url=f"http://127.0.0.1:{httpd.server_address[1]}") as c:
        yield c
    httpd.shutdown()
    httpd.server_close()


def test_the_logo_is_shown_once_then_today(web) -> None:
    first = web.get("/home?lang=fr")
    assert "url=/home?lang=fr" in first.text and "<svg" in first.text and "class='bar'" not in first.text
    cookie = first.headers["set-cookie"]
    # a cookie of the browser's session, that holds nothing about the person
    assert cookie.startswith("__Host-ngvm_visit=1;") and "Secure" in cookie and "HttpOnly" in cookie
    assert "Max-Age" not in cookie and "Expires" not in cookie
    assert first.headers["content-security-policy"] == pages.CSP and "<script" not in first.text
    then = web.get("/home?lang=fr", headers=VISIT)
    assert "class='bar'" in then.text and "url=/home" not in then.text and "set-cookie" not in then.headers


def test_a_link_to_another_page_opens_it_at_once(web) -> None:
    run = web.get("/run")
    assert "class='bar'" in run.text and splash.COOKIE in run.headers["set-cookie"]  # no logo later in the visit


def test_the_address_asked_cannot_leave_the_page(web) -> None:
    text = web.get("/home", params={"lang": '"><script>alert(1)</script>', "u": "//x.example.org"}).text
    assert "<script" not in text and re.search(r'content="1;url=/home\?[^"<>]*"', text)


def test_no_movement_for_who_asked_for_none() -> None:
    assert "prefers-reduced-motion:reduce" in splash.STYLE


def test_the_host_alone_leads_to_today_and_the_alerts_have_their_address(page) -> None:  # noqa: F811
    review, base = page[:2]
    assert _call(base, "/")[0] == 200  # without the tool server's pages, the alerts as before
    review.pages = True
    status, _, headers = _call(base, "/")
    assert status == 302 and headers["Location"] == "/home"
    status, text, _ = _call(base, "/alerts")
    assert status == 200 and "/alerts?status=all" in text and "href='/alerts'" in text
    assert _call(base, "/?status=all")[0] == 200  # a bookmark of before


def test_the_links_of_the_pages_name_the_host(tmp_path) -> None:
    review = {"enabled": True, "host": "ngvm-lab.apps.example.org"}
    docs = _render(tmp_path, {"oidc": OIDC, "watch": {"review": review}})
    args = [a for d in docs if d["kind"] == "Deployment"
            for c in d["spec"]["template"]["spec"]["containers"] for a in c.get("args") or []]  # fmt: skip
    assert args.count("--review-url=https://ngvm-lab.apps.example.org") == 2  # the tool server's was empty
    assert not any("nil" in a for a in args)
    assert not any("former" in d["metadata"]["name"] for d in docs)


@pytest.mark.parametrize("controller", ["traefik", "nginx"])
def test_the_former_address_redirects_before_the_sign_in(tmp_path, controller) -> None:
    review = {"enabled": True, "host": "ngvm-lab.apps.example.org", "formerHost": "alerts-lab.apps.example.org",
              "ingress": {"controller": controller, "clusterIssuer": "ca"}}  # fmt: skip
    docs = _render(tmp_path, {"oidc": OIDC, "watch": {"review": review}})
    by = {(d["kind"], d["metadata"]["name"]): d for d in docs}
    ing = by[("Ingress", "ngvm-lab-review-former")]
    assert ing["spec"]["rules"][0]["host"] == "alerts-lab.apps.example.org"
    assert ing["spec"]["tls"] == [
        {"hosts": ["alerts-lab.apps.example.org"], "secretName": "ngvm-lab-review-former-tls"}
    ]
    assert by[("Ingress", "ngvm-lab-review")]["spec"]["rules"][0]["host"] == "ngvm-lab.apps.example.org"
    notes = ing["metadata"]["annotations"]
    if controller == "traefik":
        rule = by[("Middleware", "ngvm-lab-review-former")]["spec"]["redirectRegex"]
        new = re.sub(rule["regex"], rule["replacement"].replace("${1}", r"\1"),
                     "https://alerts-lab.apps.example.org/alerts/a-1?x=2")  # fmt: skip
        assert new == "https://ngvm-lab.apps.example.org/alerts/a-1?x=2"
        assert notes["traefik.ingress.kubernetes.io/router.middlewares"].endswith(
            "-ngvm-lab-review-former@kubernetescrd"
        )
    else:
        assert notes["nginx.ingress.kubernetes.io/temporal-redirect"] == "https://ngvm-lab.apps.example.org/"


def test_the_former_address_comes_from_a_variable() -> None:
    env = {"NGVM_OIDC_ISSUER": "https://id.example.org/r", "NGVM_OIDC_CLIENT_ID": "c",
           "NGVM_OIDC_CLIENT_SECRET": "s", "NGVM_OIDC_IN_CLUSTER": "true",
           "NGVM_OIDC_READERS": "r", "NGVM_OIDC_VALIDATORS": "v",
           "NGVM_ALERTS_HOST": "ngvm-lab.example.org"}  # fmt: skip
    of = lambda **more: sign_in_values.values({**env, **more}, "kubernetes")["watch"]["review"]  # noqa: E731
    assert "formerHost" not in of()
    assert of(NGVM_ALERTS_FORMER_HOST="alerts-lab.example.org")["formerHost"] == "alerts-lab.example.org"
    assert "formerHost" not in of(NGVM_ALERTS_FORMER_HOST="ngvm-lab.example.org")


def test_a_new_tenant_never_takes_the_former_address_of_the_one_it_is_like() -> None:
    from ngvm.tenant import OWN_ANSWERS, _drop

    extra = {"NGVM_ALERTS_FORMER_HOST": {"value": "alerts-lab.example.org"}, "NGVM_WATCH_MEMORY": {"value": "3Gi"}}
    data = {"extra_variables": extra}
    for path in OWN_ANSWERS:
        _drop(data, path)
    assert data["extra_variables"] == {"NGVM_WATCH_MEMORY": {"value": "3Gi"}}
