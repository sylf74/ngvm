# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""HTTP API of the watch service (contract: ngvm/schemas/openapi/via.v1.yaml).

Plain HTTP inside the cluster, one service per tenant namespace; every call names the tenant and
the service refuses another one. Roles:
  run    the tenant's own jobs: the daily run (inventory), the watch (state, runs), the sender
         (alerts, their files and corrected sheets, events)
  read   the analysts' tools: the alerts and their sheets, never the files to send nor the state
The applications of each inventory go into the tenant's applications table (v0.23.3): the watch
reads it and sends the LLM's proposals, a validator decides on the review page.
Nothing is sent from here: the service keeps, the jobs act. The analysts' review page is served on a
port of its own (`review.py`), behind oauth2-proxy.
"""

from __future__ import annotations

import base64
import binascii
import datetime as dt
import json
import logging
import re
import zlib
from http import HTTPStatus
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit

from ngvm import __version__
from ngvm import applications as apps
from ngvm.io import ExchangeError, validate_assets, validate_findings, validate_watch_findings
from ngvm.service import JsonHandler, Problem, TokenSet, moment, release_memory, unexpected
from ngvm.service import serve as _serve

from . import runs
from .store import ALERT_ID, FILE_NAME, INVENTORY_FILES, PASSAGE, STATUSES, WATCH_FINDINGS_FILE, WatchStore

log = logging.getLogger("via.serve")
ROLES = {"run", "read"}
ROUTE = re.compile(r"^/v1/tenants/(?P<tenant>[a-z0-9][a-z0-9-]{0,62})/(?P<rest>.*)$")
CLIENT = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")
EVENTS = {"drafted", "analysts", "sent", "send-failed"}
SHEET_MAX = 20000  # characters of a sheet given to a reader
# The files a passage may stage in batches, in all (v0.27.4), as a multiple of the largest body: a
# passage is not refused for its size any more, but a broken watch cannot fill the volume either.
STAGED_BODIES = 20


def _run_key(when: Any) -> str:
    """A moment as the start of a passage's id (`20261107T081200Z`): ids sort by time."""
    return when.strftime("%Y%m%dT%H%M%SZ")


def drafted_at(run: str) -> str:
    """When the passage that drafted an alert ran, from its id, ISO 8601 UTC (v0.23.2)."""
    m = re.match(r"^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z", run or "")
    return f"{m[1]}-{m[2]}-{m[3]}T{m[4]}:{m[5]}:{m[6]}+00:00" if m else ""


class WatchService:
    """The service's logic, free of HTTP (tested directly)."""

    def __init__(self, tenant: str, tokens: TokenSet, store: WatchStore, max_bytes: int = 50 * 1024 * 1024):
        self.tenant = tenant
        self.tokens = tokens
        self.store = store
        self.max_bytes = max_bytes

    def _check(self, tenant: str, token: str | None, roles: tuple[str, ...]) -> str:
        if tenant != self.tenant:
            raise Problem(HTTPStatus.NOT_FOUND, "unknown tenant")
        role = self.tokens.role_of(token)
        if role not in roles:
            raise Problem(HTTPStatus.UNAUTHORIZED, f"missing or unknown {' or '.join(roles)} token")
        return role

    def _json(self, body: bytes, gzipped: bool) -> Any:
        if gzipped:
            try:
                d = zlib.decompressobj(wbits=31)
                body = d.decompress(body, self.max_bytes + 1)
            except zlib.error as exc:
                raise Problem(HTTPStatus.BAD_REQUEST, f"invalid gzip body: {exc}") from exc
            if len(body) <= self.max_bytes and (d.unused_data or not d.eof):
                raise Problem(HTTPStatus.BAD_REQUEST, "invalid gzip body: one complete gzip stream expected")
        if len(body) > self.max_bytes:
            raise Problem(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, f"body larger than {self.max_bytes} bytes")
        try:
            return json.loads(body)
        except ValueError as exc:
            raise Problem(HTTPStatus.BAD_REQUEST, "body is not JSON") from exc

    @staticmethod
    def _events(events: Any) -> list[dict]:
        if not isinstance(events, list) or not all(isinstance(e, dict) for e in events):
            raise Problem(HTTPStatus.UNPROCESSABLE_ENTITY, "events: a list of journal entries")
        for e in events:
            if e.get("event") not in EVENTS or not ALERT_ID.match(str(e.get("alert", ""))):
                raise Problem(HTTPStatus.UNPROCESSABLE_ENTITY, f"events: event one of {sorted(EVENTS)} and an alert id")
        return events

    # -- the runs asked from the pages (v0.39.2) --------------------------------------------------
    def poll_run(self, tenant: str, token: str | None, body: bytes, gzipped: bool) -> dict[str, Any]:
        """The launcher: the run it sees, how the last request went; the request to carry out."""
        self._check(tenant, token, ("run",))
        report = self._json(body, gzipped)
        if not isinstance(report, dict):
            raise Problem(HTTPStatus.UNPROCESSABLE_ENTITY, "expected {running, result}")
        return {"request": self.store.update_run_requests(tenant, lambda doc: runs.poll(doc, report))}

    # -- the tenant's jobs ---------------------------------------------------------------------
    def put_inventory(self, tenant: str, token: str | None, body: bytes, gzipped: bool) -> dict[str, Any]:
        try:
            return self._put_inventory(tenant, token, body, gzipped)
        finally:
            release_memory()  # v0.23.18: the parsed inventory goes back to the system

    def _put_inventory(self, tenant: str, token: str | None, body: bytes, gzipped: bool) -> dict[str, Any]:
        self._check(tenant, token, ("run",))
        doc = self._json(body, gzipped)
        # v0.23.19: the findings compact (`watch_findings`, ngvm.watch_findings/1) or as before
        # (`findings`, vulnops.findings/2); one of them.
        kind = "watch_findings" if isinstance(doc, dict) and "watch_findings" in doc else "findings"
        if (
            not isinstance(doc, dict)
            or "assets" not in doc
            or kind not in doc
            or {"findings", "watch_findings"} <= set(doc)
        ):
            raise Problem(HTTPStatus.UNPROCESSABLE_ENTITY, "expected {assets, watch_findings} or {assets, findings}")
        try:
            validate_assets(doc["assets"], "assets")
            (validate_watch_findings if kind == "watch_findings" else validate_findings)(doc[kind], kind)
        except ExchangeError as exc:
            raise Problem(HTTPStatus.UNPROCESSABLE_ENTITY, str(exc)[:500]) from exc
        client = doc["assets"].get("client_id", "")
        if client != tenant or doc[kind].get("client_id") != tenant:
            raise Problem(HTTPStatus.UNPROCESSABLE_ENTITY, "client id differs from the tenant")
        name = WATCH_FINDINGS_FILE if kind == "watch_findings" else "findings.json"
        count = sum(map(len, doc[kind]["assets"].values())) if kind == "watch_findings" else len(doc[kind]["findings"])
        # The previous inventory is replaced whole: no findings.json of an older version left beside it.
        meta = self.store.put_inventory(
            tenant,
            client,
            {"assets.json": json.dumps(doc["assets"]).encode(), name: json.dumps(doc[kind]).encode()},
            {"assets": len(doc["assets"].get("assets", [])), "findings": count},
        )
        found = apps.candidates(doc["assets"].get("assets", []))
        at = dt.datetime.now(dt.UTC).isoformat(timespec="seconds")

        def merge(table: dict[str, apps.Row]) -> tuple[int, int]:
            return len(table), apps.merge(table, found, at)[1]

        rows, added = self.store.update_applications(tenant, merge)
        meta = {**meta, "applications": {"seen": len(found), "rows": rows + added, "new": added}}
        log.info(
            "inventory tenant=%s assets=%d findings=%d applications=%d new=%d",
            tenant,
            meta["assets"],
            count,
            len(found),
            added,
        )
        return meta

    # -- the applications table (v0.23.3) --------------------------------------------------------
    def get_applications(self, tenant: str, token: str | None, query: dict[str, str]) -> dict[str, Any]:
        """The table, every state or one (`state`), with the count of each state."""
        self._check(tenant, token, ("run", "read"))
        state = query.get("state", "")
        if state and state not in apps.STATES:
            raise Problem(HTTPStatus.BAD_REQUEST, f"state is one of {', '.join(apps.STATES)}")
        table = self.store.applications(tenant)
        counts = {s: sum(r.state == s for r in table.values()) for s in apps.STATES}
        text = query.get("q", "").lower()
        rows = [
            table[k].to_dict()
            for k in sorted(table, key=lambda k: (-table[k].hosts, k))
            if (not state or table[k].state == state) and (not text or text in k or text in table[k].name.lower())
        ]
        out: dict[str, Any] = {"schema": "ngvm.applications/1", "counts": counts, "total": len(rows)}
        if "limit" in query or "offset" in query:  # a page (the chat's list_applications, v0.23.4)
            try:
                limit, offset = int(query.get("limit", 25)), int(query.get("offset", 0))
            except ValueError as exc:
                raise Problem(HTTPStatus.BAD_REQUEST, "limit and offset: integers") from exc
            if offset + limit < len(rows):
                out["next_offset"] = offset + limit
            rows = rows[offset : offset + limit]
        out["applications"] = rows
        return out

    def get_status(self, tenant: str, token: str | None) -> dict[str, Any]:
        """The watch of the tenant (v0.23.4, the chat's get_watch_status): its last passage, the
        sources failing in a row, the alerts of the last 24 hours."""
        self._check(tenant, token, ("run", "read"))
        meta = self.store.inventory_meta(tenant, tenant)
        inventory = (
            {k: meta[k] for k in ("received_at", "assets", "findings") if k in meta}
            if meta
            else "none: the watch knows the declared assets only"
        )  # v0.23.19: what the watch names in its alerts
        raw = self.store.state(tenant)
        if raw is None:
            return {
                "tenant": tenant,
                "version": __version__,
                "state": "the watch has not run yet",
                "inventory": inventory,
            }
        state = json.loads(raw)
        failing = {k: v for k, v in (state.get("failures") or {}).items() if v}
        day = (dt.datetime.now(dt.UTC) - dt.timedelta(hours=24)).strftime("%Y%m%dT%H%M")
        recent = [a for a in self.store.alerts(tenant) if a.get("run", "")[:13] >= day[:13]]
        return {
            "tenant": tenant,
            "version": __version__,  # v0.23.9
            "last_passage": state.get("saved_at", ""),
            "cve_delta_since": state.get("delta_since", ""),
            "failing_sources": [{"source": k, "failed_passages_in_a_row": v} for k, v in sorted(failing.items())],
            "alerts_last_24h": len(recent),
            "inventory": inventory,
            **({"gti": _gti_today(state.get("gti") or {})} if state.get("gti") else {}),
            **({"last": state["last"]} if state.get("last") else {}),  # v0.29.3: done or skipped, and why
            "note": "last_passage is empty before v0.23.4; a source fails once without a warning, the "
            "profile's threshold decides when it is reported",
        }

    def put_proposals(self, tenant: str, token: str | None, body: bytes, gzipped: bool) -> dict[str, Any]:
        """The LLM's proposals of the watch, for the rows still new."""
        self._check(tenant, token, ("run",))
        doc = self._json(body, gzipped)
        proposals = doc.get("proposals") if isinstance(doc, dict) else None
        if not isinstance(proposals, list) or not all(isinstance(p, dict) for p in proposals):
            raise Problem(HTTPStatus.UNPROCESSABLE_ENTITY, "expected {proposals: [{key, cpe, justification, by}]}")
        at = dt.datetime.now(dt.UTC).isoformat(timespec="seconds")
        count = self.store.update_applications(tenant, lambda t: apps.apply_proposals(t, proposals, at))
        log.info("applications tenant=%s proposals=%d kept=%d", tenant, len(proposals), count)
        return {"proposed": count}

    def get_inventory(self, tenant: str, token: str | None, name: str) -> bytes:
        self._check(tenant, token, ("run",))
        if name not in INVENTORY_FILES:
            raise Problem(HTTPStatus.NOT_FOUND, "no such inventory file")
        data = self.store.inventory(tenant, tenant, name)
        if data is None:
            raise Problem(HTTPStatus.NOT_FOUND, "no inventory received yet")
        return data

    def get_state(self, tenant: str, token: str | None) -> bytes:
        self._check(tenant, token, ("run",))
        data = self.store.state(tenant)
        if data is None:
            raise Problem(HTTPStatus.NOT_FOUND, "no state yet: the next watch records the baseline")
        return data

    @staticmethod
    def _files(raw: Any) -> dict[str, bytes]:
        if not isinstance(raw, dict):
            raise Problem(HTTPStatus.UNPROCESSABLE_ENTITY, "files: an object of file names and base64")
        files: dict[str, bytes] = {}
        for name, b64 in raw.items():
            if not FILE_NAME.match(name) or name == "meta.json":
                raise Problem(HTTPStatus.UNPROCESSABLE_ENTITY, f"files: {name!r} is not a file name")
            try:
                files[name] = base64.b64decode(b64, validate=True)
            except (binascii.Error, TypeError) as exc:
                raise Problem(HTTPStatus.UNPROCESSABLE_ENTITY, f"files: {name} is not base64") from exc
        return files

    @staticmethod
    def _passage(value: Any) -> str:
        if not isinstance(value, str) or not PASSAGE.match(value):
            raise Problem(HTTPStatus.UNPROCESSABLE_ENTITY, "passage: 8 to 64 letters, digits and dashes")
        return value

    def stage_files(self, tenant: str, token: str | None, passage: str, body: bytes, gzipped: bool) -> dict:
        """A batch of the files of a passage not recorded yet (v0.27.4): kept until the passage is."""
        self._check(tenant, token, ("run",))
        passage = self._passage(passage)
        if self.store.passage(tenant, passage) is not None:
            return {"passage": passage, "recorded": True, "staged": 0}  # sent again after it was recorded
        doc = self._json(body, gzipped)
        files = self._files(doc.get("files") if isinstance(doc, dict) else None)
        held = self.store.staged(tenant, passage)
        total = sum(v for k, v in held.items() if k not in files) + sum(len(v) for v in files.values())
        if total > STAGED_BODIES * self.max_bytes:
            raise Problem(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                f"passage {passage}: more than {STAGED_BODIES} times {self.max_bytes} bytes of files",
            )
        self.store.stage_files(tenant, passage, files)
        log.info("watch tenant=%s passage=%s staged=%d files", tenant, passage, len(files))
        return {"passage": passage, "staged": len(set(held) | set(files))}

    def put_run(self, tenant: str, token: str | None, body: bytes, gzipped: bool) -> dict[str, Any]:
        self._check(tenant, token, ("run",))
        doc = self._json(body, gzipped)
        if not isinstance(doc, dict) or not isinstance(doc.get("state"), dict):
            raise Problem(HTTPStatus.UNPROCESSABLE_ENTITY, "expected {state, events, files}")
        passage = self._passage(doc["passage"]) if doc.get("passage") is not None else None
        if passage is not None:  # a passage sent twice (a retry after a timeout) is recorded once
            done = self.store.passage(tenant, passage)
            if done is not None:
                log.info("watch tenant=%s passage=%s already recorded", tenant, passage)
                return {**done, "replayed": True}
        events = self._events(doc.get("events", []))
        files = self._files(doc.get("files") or {})
        staged = self.store.staged(tenant, passage) if passage else {}
        names = set(files) | set(staged)
        if names:
            raw_index = files.get("index.json")
            if raw_index is None and "index.json" in staged and passage:
                raw_index = self.store.staged_file(tenant, passage, "index.json")
            try:
                index = json.loads(raw_index or b"[]")
            except ValueError as exc:
                raise Problem(HTTPStatus.UNPROCESSABLE_ENTITY, "files: index.json is not JSON") from exc
            if not isinstance(index, list) or not all(
                isinstance(a, dict) and ALERT_ID.match(str(a.get("id", ""))) for a in index
            ):
                raise Problem(HTTPStatus.UNPROCESSABLE_ENTITY, "files: index.json, a list of alerts with their id")
            missing = [n for a in index for n in WatchStore.files_of(a) if n not in names]
            if missing:
                raise Problem(HTTPStatus.UNPROCESSABLE_ENTITY, f"files: missing {', '.join(missing[:5])}")
        out = self.store.put_run(tenant, json.dumps(doc["state"]).encode(), events, files, passage=passage)
        log.info(
            "watch tenant=%s run=%s alerts=%d events=%d staged=%d",
            tenant, out["run"], out["alerts"], out["events"], len(staged),
        )  # fmt: skip
        return out

    def add_events(self, tenant: str, token: str | None, body: bytes, gzipped: bool) -> dict[str, Any]:
        self._check(tenant, token, ("run",))
        doc = self._json(body, gzipped)
        events = self._events((doc or {}).get("events") if isinstance(doc, dict) else None)
        n = self.store.add_events(tenant, events)
        log.info("events tenant=%s events=%d", tenant, n)
        return {"events": n}

    def get_file(self, tenant: str, token: str | None, alert_id: str, name: str) -> bytes:
        self._check(tenant, token, ("run",))
        alert = self.store.alert(tenant, alert_id)
        if alert is None or name not in WatchStore.files_of(alert):
            raise Problem(HTTPStatus.NOT_FOUND, "no such file of this alert")
        data = self.store.file(tenant, alert["run"], name)
        if data is None:
            raise Problem(HTTPStatus.NOT_FOUND, "no such file of this alert")
        return data

    def get_translation(self, tenant: str, token: str | None, alert_id: str, lang: str) -> bytes:
        """A translation of the reference, for the sender (as validated on the review page)."""
        self._check(tenant, token, ("run",))
        if self.store.alert(tenant, alert_id) is None:
            raise Problem(HTTPStatus.NOT_FOUND, "no such alert kept")
        text, _ = self.store.translation(tenant, alert_id, lang)
        if text is None:
            raise Problem(HTTPStatus.NOT_FOUND, "no translation in this language")
        return text.encode("utf-8")

    def put_translation(self, tenant: str, token: str | None, alert_id: str, body: bytes, gzipped: bool) -> dict:
        """The sender's translation of the reference (or why it failed), for the analysts to validate."""
        from via.alert import journal

        self._check(tenant, token, ("run",))
        alert = self.store.alert(tenant, alert_id)
        if alert is None:
            raise Problem(HTTPStatus.NOT_FOUND, "no such alert kept")
        doc = self._json(body, gzipped)
        lang = str((doc or {}).get("language", "")) if isinstance(doc, dict) else ""
        if not re.match(r"^[a-z]{2}$", lang) or lang == "en":
            raise Problem(HTTPStatus.UNPROCESSABLE_ENTITY, "language: ISO 639-1, other than en")
        text, error = doc.get("text"), doc.get("error")
        if (text is None) == (error is None) or not isinstance(text or error, str):
            raise Problem(HTTPStatus.UNPROCESSABLE_ENTITY, "text or error, one of them")
        if text is not None and len(text) > 100_000:
            raise Problem(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "translation longer than 100,000 characters")
        meta = {
            "source": str(doc.get("source", ""))[:200],
            "source_hash": str(doc.get("source_hash", ""))[:64],
            "at": journal.event("x", alert)["at"],
        }
        if error is not None:
            meta["error"] = error[:500]
        kind = "translation-failed" if error is not None else "translated"
        event = journal.event(kind, alert, language=lang, source=meta["source"], error=meta.get("error"))
        event.pop("pipeline", None)
        self.store.put_translation(tenant, alert_id, lang, text, meta, event)
        log.info("translation tenant=%s alert=%s language=%s %s", tenant, alert_id, lang, kind)
        return {"language": lang, "state": kind}

    def get_edit(self, tenant: str, token: str | None, alert_id: str) -> bytes:
        """The sheet as a validator corrected it on the review page, for the sender."""
        self._check(tenant, token, ("run",))
        if self.store.alert(tenant, alert_id) is None:
            raise Problem(HTTPStatus.NOT_FOUND, "no such alert kept")
        text = self.store.edit(tenant, alert_id)
        if text is None:
            raise Problem(HTTPStatus.NOT_FOUND, "the sheet was not corrected")
        return text.encode("utf-8")

    # -- readers -------------------------------------------------------------------------------
    def list_alerts(self, tenant: str, token: str | None, query: dict[str, str]) -> dict[str, Any]:
        self._check(tenant, token, ("read", "run"))
        status = query.get("status", "all")
        if status != "all" and status not in STATUSES:
            raise Problem(HTTPStatus.BAD_REQUEST, f"status: all or one of {', '.join(STATUSES)}")
        try:
            limit, offset = int(query.get("limit", 25)), int(query.get("offset", 0))
        except ValueError as exc:
            raise Problem(HTTPStatus.BAD_REQUEST, "limit and offset: integers") from exc
        if not 1 <= limit <= 200 or offset < 0:
            raise Problem(HTTPStatus.BAD_REQUEST, "limit: 1 to 200; offset: 0 or more")
        items = self.store.alerts(tenant)
        if status != "all":
            items = [a for a in items if a["status"] == status]
        if "cve" in query:
            items = [a for a in items if query["cve"].upper() in [c.upper() for c in a.get("cves") or []]]
        if "level" in query:
            items = [a for a in items if a.get("level", "").lower() == query["level"].lower()]
        # since, until (v0.23.2): a day, or a date and time; the moment of an alert is its passage's
        if "since" in query:
            key = _run_key(moment(query["since"], "since"))
            items = [a for a in items if a["run"][:16] >= key]
        if "until" in query:
            key = _run_key(moment(query["until"], "until", end=True))
            items = [a for a in items if a["run"][:16] <= key]
        page = [
            {**{k: a[k] for k in ("id", "level", "title", "cves", "status", "run", "prose") if k in a},
             "drafted_at": drafted_at(a["run"])}
            for a in items[offset : offset + limit]
        ]  # fmt: skip
        out: dict[str, Any] = {"total": len(items), "offset": offset, "limit": limit, "items": page}
        if offset + limit < len(items):
            out["next_offset"] = offset + limit
        return out

    def get_alert(self, tenant: str, token: str | None, alert_id: str) -> dict[str, Any]:
        self._check(tenant, token, ("read", "run"))
        alert = self.store.alert(tenant, alert_id)
        if alert is None:
            raise Problem(HTTPStatus.NOT_FOUND, "no such alert kept")
        sheet = self.store.reference(tenant, alert)
        out = {**self.store.detail(tenant, alert), "sheet": sheet[:SHEET_MAX]}
        if alert.get("prose"):  # v0.29.3: who wrote the sheet's prose, for the analysts only
            out["written_by"] = alert["prose"]
            out["written_by_note"] = (
                "who wrote the title, impact and description of the draft: llm (<model>) or template (<why>); "
                "for the analysts, never in the bulletin sent to the client"
            )
        return out


def make_handler(service: WatchService) -> type[JsonHandler]:
    class Handler(JsonHandler):
        server_version = "ngvm-via"
        logger = log

        def _route(self) -> tuple[str, str, dict[str, str]]:
            url = urlsplit(self.path)
            m = ROUTE.match(url.path)
            if not m:
                raise Problem(HTTPStatus.NOT_FOUND, "no such route")
            return m["tenant"], m["rest"], dict(parse_qsl(url.query))

        def _bytes(self, data: bytes, ctype: str) -> None:
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:  # noqa: N802 - http.server API
            path = urlsplit(self.path).path
            if path in ("/healthz", "/readyz"):
                ready = path == "/healthz" or service.store.ready()
                self.send_json(HTTPStatus.OK if ready else HTTPStatus.SERVICE_UNAVAILABLE, {"ready": ready})
                return
            try:
                tenant, rest, query = self._route()
                token = self.bearer()
                parts = rest.split("/")
                if rest == "watch/state":
                    self._bytes(service.get_state(tenant, token), "application/json")
                elif len(parts) == 2 and parts[0] == "inventory":
                    self._bytes(service.get_inventory(tenant, token, parts[1]), "application/json")
                elif rest == "alerts":
                    self.send_json(HTTPStatus.OK, service.list_alerts(tenant, token, query))
                elif rest == "applications":
                    self.send_json(HTTPStatus.OK, service.get_applications(tenant, token, query))
                elif rest == "status":
                    self.send_json(HTTPStatus.OK, service.get_status(tenant, token))
                elif len(parts) == 2 and parts[0] == "alerts":
                    self.send_json(HTTPStatus.OK, service.get_alert(tenant, token, unquote(parts[1])))
                elif len(parts) == 4 and parts[0] == "alerts" and parts[2] == "translations":
                    text = service.get_translation(tenant, token, unquote(parts[1]), unquote(parts[3]))
                    self._bytes(text, "text/markdown; charset=utf-8")
                elif len(parts) == 3 and parts[0] == "alerts" and parts[2] == "edit":
                    self._bytes(service.get_edit(tenant, token, unquote(parts[1])), "text/markdown; charset=utf-8")
                elif len(parts) == 4 and parts[0] == "alerts" and parts[2] == "files":
                    self._bytes(
                        service.get_file(tenant, token, unquote(parts[1]), unquote(parts[3])),
                        "application/octet-stream",
                    )
                else:
                    raise Problem(HTTPStatus.NOT_FOUND, "no such route")
            except Problem as p:
                self.send_problem(p)
            except Exception as exc:  # noqa: BLE001 - answer rather than drop the connection
                log.exception("GET %s failed", path)
                self.send_problem(unexpected(exc))

        def do_POST(self) -> None:  # noqa: N802 - http.server API
            try:
                tenant, rest, _ = self._route()
                body = self.read_body(service.max_bytes)
                gz = self.headers.get("Content-Encoding", "").lower() == "gzip"
                token = self.bearer()
                if rest == "inventory":
                    out = service.put_inventory(tenant, token, body, gz)
                elif rest == "watch/runs":
                    out = service.put_run(tenant, token, body, gz)
                elif rest.startswith("watch/runs/") and rest.endswith("/files") and rest.count("/") == 3:
                    out = service.stage_files(tenant, token, unquote(rest.split("/")[2]), body, gz)
                elif rest == "events":
                    out = service.add_events(tenant, token, body, gz)
                elif rest == "run-requests/poll":
                    out = service.poll_run(tenant, token, body, gz)
                elif rest == "applications/proposals":
                    out = service.put_proposals(tenant, token, body, gz)
                elif rest.startswith("alerts/") and rest.endswith("/translations") and rest.count("/") == 2:
                    out = service.put_translation(tenant, token, unquote(rest.split("/")[1]), body, gz)
                else:
                    raise Problem(HTTPStatus.NOT_FOUND, "no such route")
                self.send_json(HTTPStatus.ACCEPTED, out)
            except Problem as p:
                log.warning("POST refused status=%d: %s", int(p.status), p.detail)
                self.send_problem(p)
            except Exception as exc:  # noqa: BLE001
                log.exception("POST %s failed", urlsplit(self.path).path)
                self.send_problem(unexpected(exc))

    return Handler


def serve(service: WatchService, host: str = "0.0.0.0", port: int = 8080):  # noqa: S104, ANN201 - in a pod
    return _serve(make_handler(service), host, port)


def _gti_today(gti: dict[str, Any]) -> dict[str, Any]:
    """v0.29.3: the GTI calls the watch made today (UTC day), its cap and when its searches are due."""
    today = dt.datetime.now(dt.UTC).date().isoformat()
    calls = int(gti.get("calls") or 0) if gti.get("day") == today else 0
    return {
        "day": today,
        "calls_today": calls,
        "daily_cap": int(gti.get("daily") or 0),
        "last_passage_calls": int(gti.get("last_passage_calls") or 0) if gti.get("day") == today else 0,
        "next": gti.get("next") or {},
        "note": "calls made by this tenant's watch (the radar's GTI search when NGVM_GTI_SCOPE=radar), "
        "counted per UTC day across passages; a daily_cap of 0 means no cap",
    }
