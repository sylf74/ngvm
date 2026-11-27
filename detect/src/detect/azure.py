# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""Microsoft Entra ID for the connectors of Microsoft's services (v0.30.0): an application's token
(OAuth 2.0 client credentials), read only.

The Sentinel connector (`sentinel`) and the Defender Vulnerability Management connector (`defender`)
both sign in as an Entra application with its secret: `POST <login>/<tenant>/oauth2/v2.0/token`,
`grant_type=client_credentials`, one scope per API (`<api>/.default`). The secret is read from a file
of the collector, never from the configuration. A token is kept until five minutes before it expires.

The tenant is the one that holds the application's rights on the data:

  sentinel  the workspace's tenant, or the operator's own tenant when the workspace is delegated to
            it by Azure Lighthouse (role Log Analytics Reader, or Microsoft Sentinel Reader)
  defender  the client's tenant: the Defender API takes no Lighthouse delegation, the application
            (the operator's, multi-tenant) is consented in the client's tenant

The only request that is not a GET or a query is the one that asks for the token.
"""

from __future__ import annotations

import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

LOGIN = "https://login.microsoftonline.com"
GUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
DOMAIN = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9][A-Za-z0-9-]{0,62}\.)+[A-Za-z]{2,63}$")
MARGIN = 300  # seconds before expiry when a token is asked again


class AzureError(RuntimeError):
    pass


@dataclass
class EntraApp:
    """The application a connector signs in as."""

    tenant_id: str
    client_id: str
    client_secret_file: str
    login_url: str = LOGIN

    @classmethod
    def from_dict(cls, data: dict[str, Any], where: str) -> EntraApp:
        for key in ("tenant_id", "client_id", "client_secret_file"):
            if not data.get(key):
                raise ValueError(f"{where}: `{key}` is required")
        tenant = str(data["tenant_id"])
        if not (GUID.match(tenant) or DOMAIN.match(tenant)):
            raise ValueError(f"{where}: `tenant_id` is the tenant's id (a GUID) or its domain")
        if not GUID.match(str(data["client_id"])):
            raise ValueError(f"{where}: `client_id` is the application's id, a GUID")
        login = str(data.get("login_url") or LOGIN).rstrip("/")
        if not login.startswith("https://"):
            raise ValueError(f"{where}: `login_url` must be an https URL")
        return cls(tenant, str(data["client_id"]), str(data["client_secret_file"]), login)

    def secret(self) -> str:
        try:
            value = Path(self.client_secret_file).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise AzureError(f"client_secret_file {self.client_secret_file}: {exc}") from exc
        if not value:
            raise AzureError(f"client_secret_file {self.client_secret_file} is empty")
        return value


APP_KEYS = {"tenant_id", "client_id", "client_secret_file", "login_url"}


class Tokens:
    """The tokens of one application, by scope."""

    def __init__(self, app: EntraApp, http: httpx.Client, clock: Callable[[], float] = time.time):
        self.app, self.http, self.clock = app, http, clock
        self._tokens: dict[str, tuple[str, float]] = {}

    def token(self, scope: str) -> str:
        held = self._tokens.get(scope)
        if held and held[1] - MARGIN > self.clock():
            return held[0]
        url = f"{self.app.login_url}/{self.app.tenant_id}/oauth2/v2.0/token"
        form = {
            "grant_type": "client_credentials",
            "client_id": self.app.client_id,
            "client_secret": self.app.secret(),
            "scope": scope,
        }
        try:
            r = self.http.post(url, data=form)
        except httpx.HTTPError as exc:
            raise AzureError(f"Entra ID not reached: {exc}") from exc
        if r.status_code >= 400:
            raise AzureError(f"Entra ID refused the application {self.app.client_id} ({r.status_code}): {_reason(r)}")
        try:
            data = r.json()
        except ValueError as exc:
            raise AzureError("Entra ID answered something else than JSON") from exc
        token = str(data.get("access_token") or "")
        if not token:
            raise AzureError("Entra ID: no access_token in the answer")
        self._tokens[scope] = (token, self.clock() + float(data.get("expires_in") or 3600))
        return token

    def forget(self, scope: str) -> None:
        self._tokens.pop(scope, None)


def _reason(r: httpx.Response) -> str:
    """The error code of an Entra answer (AADSTS…), never the secret nor the full body."""
    try:
        data = r.json()
    except ValueError:
        return "no detail"
    code = str(data.get("error") or "")
    text = str(data.get("error_description") or "")
    found = re.search(r"AADSTS\d+", text)
    hints = {
        "AADSTS7000215": "wrong secret",
        "AADSTS7000222": "secret expired",
        "AADSTS700016": "application not found in this tenant (not consented?)",
        "AADSTS90002": "tenant not found",
    }
    aadsts = found.group(0) if found else ""
    return ", ".join(x for x in (code, aadsts, hints.get(aadsts, "")) if x) or "no detail"


def retry_after(r: httpx.Response, attempt: int) -> float:
    """How long to wait after a 429 or 503: its Retry-After, else 2, 4, 6 s; at most 60 s."""
    wait = r.headers.get("Retry-After", "")
    return min(float(wait), 60.0) if wait.isdigit() else 2.0 * (attempt + 1)
