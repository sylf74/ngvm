# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""What the watch service keeps, in the tenant's PostgreSQL (v0.18.0, LLD vulnerability-intelligence
§3.7): the same interface as the files of `WatchStore`.

  via.state          what the watch has already seen (opaque to the service)
  via.inventory      the last daily inventory of each client (assets.json, findings.json)
  via.runs           the passages of the watch that drafted alerts
  via.files          their files: index.json and the alert sheets (Markdown, HTML, Word, contexts)
  via.events         the journal of the alerts, in order
  via.edits          the English reference as a validator enriched it
  via.translations   a translation of the reference and its metadata
  via.applications   the applications table (v0.23.3): one row per application and the CPE it is
  via.staged         the files of a passage sent in batches, until it is recorded (v0.27.4)
  via.passages       the passages recorded and what was kept: a passage sent twice is answered

A passage of the watch (state, journal events, files) is written in one transaction, so several
replicas of the service never see half of one.
"""

from __future__ import annotations

import datetime as dt
import json
import secrets
from collections.abc import Callable
from typing import Any

from ngvm import applications as apps
from ngvm.db import Database, Migration, rls
from via.alert import journal

from .store import (
    ALERT_ID,
    FILE_NAME,
    INVENTORY_FILES,
    LANG,
    PASSAGE,
    PASSAGE_DAYS,
    RUN_ID,
    STAGING_HOURS,
    T,
    WatchStore,
    _now,
)

MIGRATIONS = [
    Migration(
        1,
        """
CREATE SCHEMA IF NOT EXISTS via;
CREATE TABLE via.state (tenant text PRIMARY KEY, data bytea NOT NULL, at timestamptz NOT NULL);
CREATE TABLE via.inventory (
    tenant text NOT NULL,
    client text NOT NULL,
    name text NOT NULL,
    data bytea NOT NULL,
    PRIMARY KEY (tenant, client, name)
);
CREATE TABLE via.inventory_meta (
    tenant text NOT NULL,
    client text NOT NULL,
    meta jsonb NOT NULL,
    PRIMARY KEY (tenant, client)
);
CREATE TABLE via.runs (
    tenant text NOT NULL,
    id text NOT NULL,
    at timestamptz NOT NULL,
    alerts integer NOT NULL,
    PRIMARY KEY (tenant, id)
);
CREATE TABLE via.files (
    tenant text NOT NULL,
    run text NOT NULL,
    name text NOT NULL,
    data bytea NOT NULL,
    PRIMARY KEY (tenant, run, name),
    FOREIGN KEY (tenant, run) REFERENCES via.runs (tenant, id) ON DELETE CASCADE
);
CREATE TABLE via.events (
    tenant text NOT NULL,
    seq bigserial,
    event jsonb NOT NULL,
    PRIMARY KEY (tenant, seq)
);
CREATE TABLE via.edits (
    tenant text NOT NULL,
    alert text NOT NULL,
    text text NOT NULL,
    PRIMARY KEY (tenant, alert)
);
CREATE TABLE via.translations (
    tenant text NOT NULL,
    alert text NOT NULL,
    lang text NOT NULL,
    text text,
    meta jsonb NOT NULL,
    PRIMARY KEY (tenant, alert, lang)
);
"""
        + "".join(
            rls(f"via.{t}")
            for t in ("state", "inventory", "inventory_meta", "runs", "files", "events", "edits", "translations")
        ),
    ),
    Migration(
        2,
        """
CREATE TABLE via.applications (
    tenant text NOT NULL,
    key text NOT NULL,
    state text NOT NULL,
    doc jsonb NOT NULL,
    PRIMARY KEY (tenant, key)
);
"""
        + rls("via.applications"),
    ),
    Migration(
        3,
        """
CREATE TABLE via.staged (
    tenant text NOT NULL,
    passage text NOT NULL,
    name text NOT NULL,
    data bytea NOT NULL,
    at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant, passage, name)
);
CREATE TABLE via.passages (
    tenant text NOT NULL,
    passage text NOT NULL,
    result jsonb NOT NULL,
    at timestamptz NOT NULL,
    PRIMARY KEY (tenant, passage)
);
"""
        + rls("via.staged")
        + rls("via.passages"),
    ),
    Migration(
        4,  # v0.39.2: the runs asked from the pages
        """
CREATE TABLE via.run_requests (tenant text PRIMARY KEY, doc jsonb NOT NULL);
"""
        + rls("via.run_requests"),
    ),
]


class PgWatchStore(WatchStore):
    """`WatchStore` in PostgreSQL: the reads built on `file`, `events` and `translation` are shared."""

    def __init__(self, db: Database, keep_days: int = 30):  # noqa: D107 - no root: no files
        self.db = db
        self.keep_days = keep_days

    def describe(self) -> str:
        return self.db.describe()

    def ready(self) -> bool:
        return self.db.ready()

    # -- state -----------------------------------------------------------------------------------
    def state(self, tenant: str) -> bytes | None:
        with self.db.tx(tenant) as conn:
            row = conn.execute("SELECT data FROM via.state WHERE tenant = %s", (tenant,)).fetchone()
        return bytes(row[0]) if row else None

    # -- inventory -------------------------------------------------------------------------------
    def put_inventory(
        self, tenant: str, client: str, docs: dict[str, bytes], extra: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        """The inventory replaced whole: the files of an earlier one not in `docs` go (v0.23.19)."""
        meta = {"client": client, "received_at": _now().isoformat(), "files": sorted(docs), **(extra or {})}
        with self.db.tx(tenant) as conn:
            conn.execute(
                "DELETE FROM via.inventory WHERE tenant = %s AND client = %s AND NOT (name = ANY(%s))",
                (tenant, client, sorted(docs)),
            )
            for name, data in docs.items():
                conn.execute(
                    "INSERT INTO via.inventory (tenant, client, name, data) VALUES (%s, %s, %s, %s) "
                    "ON CONFLICT (tenant, client, name) DO UPDATE SET data = EXCLUDED.data",
                    (tenant, client, name, data),
                )
            conn.execute(
                "INSERT INTO via.inventory_meta (tenant, client, meta) VALUES (%s, %s, %s) "
                "ON CONFLICT (tenant, client) DO UPDATE SET meta = EXCLUDED.meta",
                (tenant, client, json.dumps(meta)),
            )
        return meta

    def inventory(self, tenant: str, client: str, name: str) -> bytes | None:
        if name not in INVENTORY_FILES:
            return None
        with self.db.tx(tenant) as conn:
            row = conn.execute(
                "SELECT data FROM via.inventory WHERE tenant = %s AND client = %s AND name = %s", (tenant, client, name)
            ).fetchone()
        return bytes(row[0]) if row else None

    def inventory_meta(self, tenant: str, client: str) -> dict[str, Any] | None:
        with self.db.tx(tenant) as conn:
            row = conn.execute(
                "SELECT meta FROM via.inventory_meta WHERE tenant = %s AND client = %s", (tenant, client)
            ).fetchone()
        return row[0] if row else None

    # -- the applications table (v0.23.3) ----------------------------------------------------------
    @staticmethod
    def _rows(conn) -> dict[str, apps.Row]:  # noqa: ANN001 - a psycopg connection
        return apps.load_table([r[0] for r in conn.execute("SELECT doc FROM via.applications ORDER BY key")])

    def applications(self, tenant: str) -> dict[str, apps.Row]:
        with self.db.tx(tenant) as conn:
            return self._rows(conn)

    def update_applications(self, tenant: str, change: Callable[[dict[str, apps.Row]], T]) -> T:
        """One transaction, the table locked for the tenant (several replicas)."""
        with self.db.tx(tenant) as conn:
            conn.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (f"via.applications:{tenant}",))
            table = self._rows(conn)
            before = {k: json.dumps(r.to_dict(), sort_keys=True) for k, r in table.items()}
            out = change(table)
            changed = [r for k, r in table.items() if before.get(k) != json.dumps(r.to_dict(), sort_keys=True)]
            with conn.cursor() as cur:
                cur.executemany(
                    "INSERT INTO via.applications (tenant, key, state, doc) VALUES (%s, %s, %s, %s) "
                    "ON CONFLICT (tenant, key) DO UPDATE SET state = EXCLUDED.state, doc = EXCLUDED.doc",
                    [(tenant, r.key, r.state, json.dumps(r.to_dict(), ensure_ascii=False)) for r in changed],
                )
        return out

    # -- the runs asked from the pages (v0.39.2) -----------------------------------------------------
    def run_requests(self, tenant: str) -> dict[str, Any]:
        with self.db.tx(tenant) as conn:
            row = conn.execute("SELECT doc FROM via.run_requests WHERE tenant = %s", (tenant,)).fetchone()
        return row[0] if row else {}

    def update_run_requests(self, tenant: str, change: Callable[[dict[str, Any]], T]) -> T:
        with self.db.tx(tenant) as conn:
            conn.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (f"via.run_requests:{tenant}",))
            row = conn.execute("SELECT doc FROM via.run_requests WHERE tenant = %s", (tenant,)).fetchone()
            doc = row[0] if row else {}
            out = change(doc)
            conn.execute(
                "INSERT INTO via.run_requests (tenant, doc) VALUES (%s, %s) "
                "ON CONFLICT (tenant) DO UPDATE SET doc = EXCLUDED.doc",
                (tenant, json.dumps(doc, ensure_ascii=False)),
            )
        return out

    # -- watch runs ------------------------------------------------------------------------------
    @staticmethod
    def _append(conn, tenant: str, events: list[dict]) -> None:
        if not events:
            return
        with conn.cursor() as cur:
            cur.executemany(
                "INSERT INTO via.events (tenant, event) VALUES (%s, %s)",
                [(tenant, json.dumps(e, ensure_ascii=False)) for e in events],
            )
        conn.execute(
            "DELETE FROM via.events WHERE tenant = %s AND seq < (SELECT min(seq) FROM (SELECT seq FROM via.events "
            "WHERE tenant = %s ORDER BY seq DESC LIMIT %s) last)",
            (tenant, tenant, journal.MAX_LINES),
        )

    def put_run(
        self,
        tenant: str,
        state: bytes,
        events: list[dict],
        files: dict[str, bytes],
        now: dt.datetime | None = None,
        passage: str | None = None,
    ) -> dict[str, Any]:
        now = now or _now()
        rid = f"{now.strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(4)}"
        with self.db.tx(tenant) as conn:
            index_bytes = files.get("index.json")
            if index_bytes is None and passage:
                row = conn.execute(
                    "SELECT data FROM via.staged WHERE tenant = %s AND passage = %s AND name = 'index.json'",
                    (tenant, passage),
                ).fetchone()
                index_bytes = bytes(row[0]) if row else None
            index = json.loads(index_bytes) if index_bytes else []
            if index:
                conn.execute(
                    "INSERT INTO via.runs (tenant, id, at, alerts) VALUES (%s, %s, %s, %s)",
                    (tenant, rid, now, len(index)),
                )
                if passage:  # the staged files go to the run in the database, never through memory
                    conn.execute(
                        "INSERT INTO via.files (tenant, run, name, data) SELECT tenant, %s, name, data "
                        "FROM via.staged WHERE tenant = %s AND passage = %s AND NOT (name = ANY(%s))",
                        (rid, tenant, passage, list(files)),
                    )
                with conn.cursor() as cur:
                    cur.executemany(
                        "INSERT INTO via.files (tenant, run, name, data) VALUES (%s, %s, %s, %s)",
                        [(tenant, rid, name, data) for name, data in files.items()],
                    )
            conn.execute(
                "INSERT INTO via.state (tenant, data, at) VALUES (%s, %s, %s) "
                "ON CONFLICT (tenant) DO UPDATE SET data = EXCLUDED.data, at = EXCLUDED.at",
                (tenant, state, now),
            )
            self._append(conn, tenant, events)
            conn.execute(
                "DELETE FROM via.runs WHERE tenant = %s AND at < %s", (tenant, now - dt.timedelta(days=self.keep_days))
            )
            out: dict[str, Any] = {"run": rid if index else None, "alerts": len(index), "events": len(events)}
            if passage:
                out["passage"] = passage
                conn.execute("DELETE FROM via.staged WHERE tenant = %s AND passage = %s", (tenant, passage))
                conn.execute(
                    "INSERT INTO via.passages (tenant, passage, result, at) VALUES (%s, %s, %s, %s) "
                    "ON CONFLICT (tenant, passage) DO NOTHING",
                    (tenant, passage, json.dumps(out), now),
                )
            conn.execute(
                "DELETE FROM via.staged WHERE tenant = %s AND at < %s",
                (tenant, now - dt.timedelta(hours=STAGING_HOURS)),
            )
            conn.execute(
                "DELETE FROM via.passages WHERE tenant = %s AND at < %s",
                (tenant, now - dt.timedelta(days=PASSAGE_DAYS)),
            )
        return out

    # -- a passage in batches (v0.27.4) ------------------------------------------------------------
    def passage(self, tenant: str, passage: str) -> dict[str, Any] | None:
        with self.db.tx(tenant) as conn:
            row = conn.execute(
                "SELECT result FROM via.passages WHERE tenant = %s AND passage = %s", (tenant, passage)
            ).fetchone()
        return row[0] if row else None

    def stage_files(self, tenant: str, passage: str, files: dict[str, bytes]) -> None:
        if not PASSAGE.match(passage):
            raise ValueError("passage: 8 to 64 letters, digits and dashes")
        with self.db.tx(tenant) as conn, conn.cursor() as cur:
            cur.executemany(
                "INSERT INTO via.staged (tenant, passage, name, data) VALUES (%s, %s, %s, %s) "
                "ON CONFLICT (tenant, passage, name) DO UPDATE SET data = EXCLUDED.data, at = now()",
                [(tenant, passage, name, data) for name, data in files.items()],
            )

    def staged(self, tenant: str, passage: str) -> dict[str, int]:
        with self.db.tx(tenant) as conn:
            rows = conn.execute(
                "SELECT name, octet_length(data) FROM via.staged WHERE tenant = %s AND passage = %s",
                (tenant, passage),
            ).fetchall()
        return {r[0]: int(r[1]) for r in rows}

    def staged_file(self, tenant: str, passage: str, name: str) -> bytes | None:
        with self.db.tx(tenant) as conn:
            row = conn.execute(
                "SELECT data FROM via.staged WHERE tenant = %s AND passage = %s AND name = %s",
                (tenant, passage, name),
            ).fetchone()
        return bytes(row[0]) if row else None

    def add_events(self, tenant: str, events: list[dict]) -> int:
        with self.db.tx(tenant) as conn:
            self._append(conn, tenant, events)
        return len(events)

    def runs(self, tenant: str) -> list[str]:
        with self.db.tx(tenant) as conn:
            rows = conn.execute("SELECT id FROM via.runs WHERE tenant = %s ORDER BY id DESC", (tenant,)).fetchall()
        return [r[0] for r in rows]

    # -- alerts ----------------------------------------------------------------------------------
    def events(self, tenant: str) -> list[dict]:
        with self.db.tx(tenant) as conn:
            rows = conn.execute("SELECT event FROM via.events WHERE tenant = %s ORDER BY seq", (tenant,)).fetchall()
        return [r[0] for r in rows]

    def edit(self, tenant: str, alert_id: str) -> str | None:
        if not ALERT_ID.match(alert_id):
            return None
        with self.db.tx(tenant) as conn:
            row = conn.execute(
                "SELECT text FROM via.edits WHERE tenant = %s AND alert = %s", (tenant, alert_id)
            ).fetchone()
        return row[0] if row else None

    def put_edit(self, tenant: str, alert_id: str, text: str, event: dict) -> None:
        if not ALERT_ID.match(alert_id):
            raise ValueError("invalid alert id")
        with self.db.tx(tenant) as conn:
            conn.execute(
                "INSERT INTO via.edits (tenant, alert, text) VALUES (%s, %s, %s) "
                "ON CONFLICT (tenant, alert) DO UPDATE SET text = EXCLUDED.text",
                (tenant, alert_id, text),
            )
            self._append(conn, tenant, [event])

    def translation(self, tenant: str, alert_id: str, lang: str) -> tuple[str | None, dict[str, Any] | None]:
        if not ALERT_ID.match(alert_id) or not LANG.match(lang):
            return None, None
        with self.db.tx(tenant) as conn:
            row = conn.execute(
                "SELECT text, meta FROM via.translations WHERE tenant = %s AND alert = %s AND lang = %s",
                (tenant, alert_id, lang),
            ).fetchone()
        return (row[0], row[1]) if row else (None, None)

    def put_translation(
        self, tenant: str, alert_id: str, lang: str, text: str | None, meta: dict[str, Any], event: dict
    ) -> None:
        if not ALERT_ID.match(alert_id) or not LANG.match(lang):
            raise ValueError("invalid alert id or language")
        with self.db.tx(tenant) as conn:
            conn.execute(
                "INSERT INTO via.translations (tenant, alert, lang, text, meta) VALUES (%s, %s, %s, %s, %s) "
                "ON CONFLICT (tenant, alert, lang) DO UPDATE SET "
                "text = COALESCE(EXCLUDED.text, via.translations.text), meta = EXCLUDED.meta",
                (tenant, alert_id, lang, text, json.dumps(meta, ensure_ascii=False)),
            )
            self._append(conn, tenant, [event])

    def file(self, tenant: str, run: str, name: str) -> bytes | None:
        if not RUN_ID.match(run) or not FILE_NAME.match(name) or name == "meta.json":
            return None
        with self.db.tx(tenant) as conn:
            row = conn.execute(
                "SELECT data FROM via.files WHERE tenant = %s AND run = %s AND name = %s", (tenant, run, name)
            ).fetchone()
        return bytes(row[0]) if row else None
