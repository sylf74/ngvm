# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""ServiceNow (LLD dispatch §5.3, v0.31.0): remediation tickets in a table of the tenant's choice
(`incident` by default), over the Table API.

An account of its own (not the CMDB reader of pillar 2), allowed to create and update records of
that table (role `itil`), basic authentication or OAuth 2.0 client credentials. A ticket is linked
to its configuration item (`cmdb_ci`) when the asset came from ServiceNow's CMDB, given to an
assignment group, and carries NGVM's key in `correlation_id`: a ticket created but not recorded
(a run cut short) is found again instead of created twice.

  create   POST /api/now/table/<table>: short_description, description (plain text, cut to
           `max_text`), caller_id, assignment_group, cmdb_ci, impact and urgency (from the priority
           of the client's SLA when `priorities` maps it, else from the level), correlation_id,
           correlation_display "NGVM", and NGVM's due date in `due_field` when set
  comment  PATCH: `journal` (work_notes by default, or comments: visible to the caller)
  resolve  PATCH: state `resolve.state` (6, Resolved), close_code `resolve.close_code`, close_notes
  reopen   PATCH: state `reopen_state` (2, In Progress), and the comment
  status   GET: state; 6 (Resolved), 7 (Closed), 8 (Canceled) are closed for NGVM; 404: gone
  declared GET: resolved_at, the day the team says it fixed, verified by a scan before it counts

Nothing is ever deleted. The reference fields take names (sysparm_input_display_value): the group
by its name, the caller by its user name or e-mail.
"""

from __future__ import annotations

import contextlib
import html
import re
from typing import Any
from urllib.parse import quote

import httpx

from ngvm import tls

from ..rules import Target
from ..tickets import Ticket
from . import CLOSED, GONE, WORKING, ConnectorError, External

PRIORITY = {"ACT": ("1", "1"), "ATTEND": ("2", "2"), "TRACK": ("3", "3")}  # (impact, urgency): 1 high .. 3 low
CLOSED_STATES = {"6", "7", "8"}
MAX_TEXT = 4000  # incident.description is a string of 4 000 characters
MAX_TITLE = 160
_BLOCK = re.compile(r"</(p|tr|li|h[1-6]|div|table|ul|ol)>|<br\s*/?>", re.I)
_CELL = re.compile(r"</t[dh]>", re.I)
_TAG = re.compile(r"<[^>]+>")


def plain(text: str) -> str:
    """NGVM's HTML text as plain text: a line per paragraph, row or item, cells split by ' | '."""
    out = _CELL.sub(" | ", text)
    out = _BLOCK.sub("\n", out)
    out = re.sub(r"<li[^>]*>", "- ", out, flags=re.I)
    out = html.unescape(_TAG.sub("", out))
    lines = [re.sub(r"[ \t]+", " ", line).strip(" |") for line in out.splitlines()]
    return "\n".join(line for line in lines if line).strip()


def fit_plain(text: str, limit: int, more: str = "") -> str:
    if len(text) <= limit:
        return text
    note = f"\n[Cut to fit ServiceNow: {len(text) - limit + 200} more characters not shown. {more}]".rstrip()
    head = text[: max(0, limit - len(note) - 10)]
    cut = head.rfind("\n")
    return (head[:cut] if cut > limit // 2 else head) + note


class ServiceNowConnector:
    def __init__(self, target: Target, secret: str, ca_file: str | None = None,
                 transport: httpx.BaseTransport | None = None):  # fmt: skip
        s = target.settings
        self.url = str(s["url"]).rstrip("/")
        self.user = str(s.get("user") or "")
        self.client_id = str(s.get("client_id") or "")
        self.table = str(s.get("table") or "incident")
        self.caller = str(s.get("caller") or "")
        self.group = str(s.get("assignment_group") or "")
        self.category = str(s.get("category") or "")
        self.journal = str(s.get("journal") or "work_notes")
        self.due_field = str(s.get("due_field") or "")
        self.max_text = int(s.get("max_text") or MAX_TEXT)
        resolve = s.get("resolve") or {}
        self.resolve_state = str(resolve.get("state") or "6")
        self.close_code = str(resolve.get("close_code") or "Solution provided")
        self.reopen_state = str(s.get("reopen_state") or "2")
        self.priorities = {
            str(k): (str(v["impact"]), str(v["urgency"])) for k, v in (s.get("priorities") or {}).items()
        }
        self._secret = secret
        self._token = ""
        self.http = httpx.Client(
            timeout=httpx.Timeout(float(s.get("timeout_seconds", 60)), connect=10.0),
            verify=tls.verify(ca_file),
            transport=transport,
        )

    def close(self) -> None:
        self.http.close()

    # -- HTTP -------------------------------------------------------------------------------------
    def _auth(self) -> dict[str, Any]:
        if self.user:
            return {"auth": (self.user, self._secret)}
        if not self._token:
            try:
                form = {"grant_type": "client_credentials", "client_id": self.client_id, "client_secret": self._secret}
                r = self.http.post(f"{self.url}/oauth_token.do", data=form)
            except httpx.HTTPError as exc:
                raise ConnectorError(f"ServiceNow not reached: {exc}") from exc
            if r.status_code >= 400:
                raise ConnectorError(f"ServiceNow refused the OAuth client ({r.status_code})", retry=False)
            self._token = str((r.json() or {}).get("access_token") or "")
        return {"headers": {"Authorization": f"Bearer {self._token}"}}

    def _call(self, method: str, path: str, body: dict[str, Any] | None = None, params: dict | None = None,
              gone_ok: bool = False) -> dict[str, Any] | None:  # fmt: skip
        if method not in ("GET", "POST", "PATCH"):  # nothing is ever deleted
            raise ConnectorError(f"refused: {method}", retry=False)
        auth = self._auth()
        headers = {"Accept": "application/json", "Content-Type": "application/json", **auth.pop("headers", {})}
        query = {"sysparm_input_display_value": "true", "sysparm_exclude_reference_link": "true", **(params or {})}
        try:
            r = self.http.request(method, f"{self.url}/api/now/table/{path}", json=body, params=query, headers=headers,
                                  **auth)  # fmt: skip
        except httpx.HTTPError as exc:
            raise ConnectorError(f"ServiceNow not reached: {exc}") from exc
        if r.status_code == 404 and gone_ok:
            return None
        if r.status_code in (401, 403):
            raise ConnectorError(
                f"ServiceNow refused the account ({r.status_code}): role itil on {self.table}", retry=False
            )
        if r.status_code == 429 or r.status_code >= 500:
            raise ConnectorError(f"ServiceNow answered {r.status_code}", retry=True)
        if r.status_code >= 400:
            detail = ""
            with contextlib.suppress(ValueError, AttributeError):
                detail = str((r.json().get("error") or {}).get("message") or "")
            raise ConnectorError(f"ServiceNow refused ({r.status_code}): {detail or 'no detail'}", retry=False)
        try:
            return r.json().get("result")
        except (ValueError, AttributeError) as exc:
            raise ConnectorError(
                "ServiceNow answered something else than JSON (URL, sign-in page)", retry=False
            ) from exc

    def _external(self, record: dict[str, Any]) -> External:
        sys_id = str(record.get("sys_id") or "")
        number = str(record.get("number") or "")
        return External(
            ref=f"{self.table}::{sys_id}",
            url=f"{self.url}/nav_to.do?uri={quote(f'{self.table}.do?sys_id={sys_id}', safe='')}",
            status=f"{record.get('state') or 'new'} {number}".strip(),
        )

    @staticmethod
    def _key(external: External) -> str:
        return external.ref.split("::", 1)[-1]

    # -- connector ---------------------------------------------------------------------------------
    def create(self, ticket: Ticket, text: str, title: str) -> External:
        found = self._call("GET", self.table, params={
            "sysparm_query": f"correlation_id=ngvm:{ticket.key}", "sysparm_fields": "sys_id,number,state",
            "sysparm_limit": 1})  # fmt: skip
        if found:  # created by a run that did not record it
            return self._external(found[0])
        impact, urgency = self.priorities.get(ticket.priority) or PRIORITY.get(ticket.level, PRIORITY["TRACK"])
        fields: dict[str, Any] = {
            "short_description": title[:MAX_TITLE],
            "description": fit_plain(
                plain(text), self.max_text, "The whole list is on the page of the requests for remediation."
            ),
            "impact": impact,
            "urgency": urgency,
            "correlation_id": f"ngvm:{ticket.key}",
            "correlation_display": "NGVM",
        }
        if self.caller:
            fields["caller_id"] = self.caller
        if self.group:
            fields["assignment_group"] = self.group
        if self.category:
            fields["category"] = self.category
        if str(ticket.cmdb.get("class", "")).startswith("cmdb_ci") and ticket.cmdb.get("key"):
            fields["cmdb_ci"] = str(ticket.cmdb["key"])
        if self.due_field and ticket.due:
            fields[self.due_field] = ticket.due.replace("T", " ")[:19]
        record = self._call("POST", self.table, fields, {"sysparm_fields": "sys_id,number,state"}) or {}
        return self._external(record)

    def check(self) -> str:
        """What stops the tickets before any is sent: the caller and the group must exist, once."""
        problems = []
        if self.caller:
            q = f"user_name={self.caller}^ORemail={self.caller}"
            n = len(
                self._call(
                    "GET", "sys_user", params={"sysparm_query": q, "sysparm_fields": "sys_id", "sysparm_limit": 2}
                )
                or []
            )
            if n != 1:
                problems.append(f"{'no' if n == 0 else 'several'} user {self.caller!r} (dispatch.yaml `caller`)")
        if self.group:
            q = f"name={self.group}"
            n = len(
                self._call(
                    "GET", "sys_user_group", params={"sysparm_query": q, "sysparm_fields": "sys_id", "sysparm_limit": 2}
                )
                or []
            )
            if n != 1:
                problems.append(
                    f"{'no' if n == 0 else 'several'} group {self.group!r} (dispatch.yaml `assignment_group`)"
                )
        return "ServiceNow: " + "; ".join(problems) if problems else ""

    def _patch(self, external: External, fields: dict[str, Any]) -> None:
        if (
            self._call(
                "PATCH", f"{self.table}/{self._key(external)}", fields, {"sysparm_fields": "sys_id"}, gone_ok=True
            )
            is None
        ):
            raise ConnectorError(f"ServiceNow: {external.ref} no longer exists", retry=False)

    def comment(self, external: External, text: str) -> None:
        self._patch(external, {self.journal: fit_plain(plain(text), 32000)})

    def set_due(self, external: External, due: str) -> bool:
        if not self.due_field:
            return False
        self._patch(external, {self.due_field: due.replace("T", " ")[:19]})
        return True

    def declared_fix(self, external: External) -> str:
        record = self._call("GET", f"{self.table}/{self._key(external)}", params={"sysparm_fields": "resolved_at",
                            "sysparm_display_value": "false"}, gone_ok=True)  # fmt: skip
        value = str((record or {}).get("resolved_at") or "")
        return value.replace(" ", "T") if value else ""

    def resolve(self, external: External, text: str) -> None:
        self._patch(external, {"state": self.resolve_state, "close_code": self.close_code,
                               "close_notes": fit_plain(plain(text), self.max_text)})  # fmt: skip

    def reopen(self, external: External, text: str) -> None:
        self._patch(external, {"state": self.reopen_state})
        self.comment(external, text)

    def status(self, external: External) -> tuple[str, str]:
        record = self._call("GET", f"{self.table}/{self._key(external)}", params={"sysparm_fields": "state,number",
                            "sysparm_display_value": "false"}, gone_ok=True)  # fmt: skip
        if record is None:
            return "", GONE
        state = str(record.get("state") or "")
        return state, CLOSED if state in CLOSED_STATES else WORKING
