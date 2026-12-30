# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""The reporting database: connection, schema, reading roles, and loading a reporting dataset.

Two kinds of access:

- the operator (database administrator, from a workstation) creates the schema and the reading
  roles: `verdict db init`, `verdict db grant`;
- the NGVM jobs write with the writer role, which owns the tables: `verdict publish`.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import tempfile
from importlib import resources
from pathlib import Path
from typing import Any

from ngvm.config import env
from ngvm.db import LOCK_KEY

SCHEMA_VERSION = 8
PEM = "-----BEGIN CERTIFICATE-----"


class DatabaseError(RuntimeError):
    """The reporting database could not be reached or refused the operation."""


def _ca_file(ca: str) -> str:
    """Path of the server's certificate: NGVM_REPORTING_CA is a File variable (a path), or the
    certificate pasted into a plain variable, written here to a private file."""
    if ca.lstrip().startswith(PEM):
        folder = tempfile.mkdtemp(prefix="ngvm-ca-")
        path = Path(folder) / "server.crt"
        path.write_text(ca.strip() + "\n", encoding="utf-8")
        return str(path)
    if not Path(ca).is_file():
        raise DatabaseError("NGVM_REPORTING_CA is neither a file nor a PEM certificate")
    return ca


TARGET_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,30}$")


def targets(environ=None, directory: str | None = None) -> list[tuple[str, str]]:
    """Every reporting database a run publishes to (v0.20.3): several portals, e.g. the operator's
    and one at the client, each with its own database. (name, connection string), the default first:

      default   NGVM_REPORTING_DSN, NGVM_REPORTING_CA
      <name>    NGVM_REPORTING_DSN_<NAME>, NGVM_REPORTING_CA_<NAME> (variables), or the files
                reporting-dsn-<name>, reporting-ca-<name> of NGVM_REPORTING_TARGETS_DIR (the
                tenant's Secret on Kubernetes)

    A target whose connection string is not valid raises DatabaseError (its name only)."""
    environ = os.environ if environ is None else environ
    found: dict[str, tuple[str, str]] = {}
    if env("REPORTING_DSN", "", environ=environ).strip():
        found["default"] = (env("REPORTING_DSN", "", environ=environ), env("REPORTING_CA", "", environ=environ))
    for key, value in environ.items():
        if key.startswith("NGVM_REPORTING_DSN_") and value.strip():
            name = key[len("NGVM_REPORTING_DSN_") :].lower()
            found[name] = (value, environ.get(f"NGVM_REPORTING_CA_{name.upper()}", ""))
    directory = directory or environ.get("NGVM_REPORTING_TARGETS_DIR", "")
    if directory and Path(directory).is_dir():
        for f in sorted(Path(directory).glob("reporting-dsn-*")):
            name = f.name[len("reporting-dsn-") :].lower()
            ca = Path(directory) / f"reporting-ca-{name}"
            if f.is_file() and f.stat().st_size and name not in found:
                found[name] = (str(f), str(ca) if ca.is_file() and ca.stat().st_size else "")
    out = []
    for name, (value, ca) in found.items():
        if not TARGET_NAME.match(name):
            raise DatabaseError(f"reporting target {name!r}: letters, digits, - and _ only")
        try:
            out.append((name, connection(value, ca)))
        except DatabaseError as exc:
            raise DatabaseError(f"reporting target {name}: {exc}") from None
    return sorted(out, key=lambda t: (t[0] != "default", t[0]))


def connection(value: str, ca: str = "") -> str:
    """A connection string from a value (libpq string, URI, or a file holding one) and the server's
    certificate (file or PEM text); see `dsn`."""
    from psycopg import conninfo

    value = value.strip()
    if value and "=" not in value and "://" not in value and Path(value).is_file():
        value = Path(value).read_text(encoding="utf-8").strip()
    if not value:
        raise DatabaseError("empty connection string")
    try:
        params = conninfo.conninfo_to_dict(value)
    except Exception:  # the message would quote the string, password included
        raise DatabaseError(
            "the reporting database connection string is not valid: key=value pairs "
            "(host=… dbname=… user=… password=…) or a URI (postgresql://user:password@host/dbname)"
        ) from None
    if ca and "sslrootcert" not in params:
        params["sslrootcert"] = _ca_file(ca)
        params.setdefault("sslmode", "verify-full")
    params.setdefault("sslmode", "require")
    return conninfo.make_conninfo(**params)


def dsn(given: str | None = None, environ=None) -> str:
    """Connection string: `given`, else NGVM_REPORTING_DSN, a libpq string (`host=… user=…`) or a
    URI (`postgresql://user:password@host/ngvm`, which GitLab can mask), or a file holding one.
    With NGVM_REPORTING_CA (the server's certificate, file or text), the server is verified
    (verify-full); without, the connection is encrypted (require). Never in clear text. Errors
    never quote the string: it holds a password."""
    environ = os.environ if environ is None else environ
    value = (given or env("REPORTING_DSN", "", environ=environ)).strip()
    if not value:
        raise DatabaseError("no reporting database: --dsn or the CI/CD variable NGVM_REPORTING_DSN")
    return connection(value, env("REPORTING_CA", "", environ=environ))


def connect(conninfo: str):
    import psycopg

    try:
        return psycopg.connect(conninfo, connect_timeout=15)
    except psycopg.Error as exc:
        raise DatabaseError(f"reporting database: {exc}".strip()) from exc


def _sql(name: str) -> str:
    return resources.files("verdict.restitution").joinpath("sql", name).read_text(encoding="utf-8")


def init(admin_dsn: str, writer: str = "ngvm_writer") -> str:
    """Create or update the schema, owned by `writer` (run as an administrator)."""
    import psycopg
    from psycopg import sql

    with connect(admin_dsn) as conn:
        try:
            conn.execute("SELECT pg_advisory_xact_lock(%s)", (LOCK_KEY,))  # two at once: one waits (v0.40.0)
            conn.execute(_sql("legacy.sql"))  # a database of A2VM (before v0.25.0), as the administrator
            conn.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(writer)))
            conn.execute(_sql("schema.sql"))
            conn.execute("RESET ROLE")
        except psycopg.Error as exc:
            raise DatabaseError(f"schema: {exc}") from exc
        version = conn.execute("SELECT max(version) FROM ngvm.schema_version").fetchone()[0]
    return f"schema ngvm version {version}, owned by {writer}"


def grant(
    admin_dsn: str,
    role: str,
    tenants: list[str],
    password: str | None = None,
    rotate: bool = False,
    statement_timeout: int = 30,
) -> str | None:
    """Create (or update) a reading role limited to `tenants` ('*' = all); returns the password
    when one was generated (new role, or `rotate`), to give once to the tool that reads. A given
    `password` (v0.20.3: the portal chart keeps it in a Secret) is set every time, nothing returned.
    v0.34.1: the role's statements stop after `statement_timeout` seconds (0 = no limit), so a
    dashboard query, or one a Grafana user sends himself, cannot hold the database."""
    if statement_timeout < 0:
        raise DatabaseError("statement_timeout: 0 (no limit) or a number of seconds")
    import psycopg
    from psycopg import sql

    generated = None
    with connect(admin_dsn) as conn:
        try:
            exists = conn.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (role,)).fetchone()
            if password:
                verb = "ALTER ROLE {} PASSWORD {}" if exists else "CREATE ROLE {} LOGIN PASSWORD {}"
                conn.execute(sql.SQL(verb).format(sql.Identifier(role), sql.Literal(password)))
            elif not exists or rotate:
                generated = secrets.token_urlsafe(24)
                verb = "ALTER ROLE {} PASSWORD {}" if exists else "CREATE ROLE {} LOGIN PASSWORD {}"
                conn.execute(sql.SQL(verb).format(sql.Identifier(role), sql.Literal(generated)))
            conn.execute(_sql("legacy.sql"))
            dbname = conn.info.dbname
            r = sql.Identifier(role)
            conn.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(sql.Identifier(dbname), r))
            conn.execute(sql.SQL("GRANT USAGE ON SCHEMA ngvm TO {}").format(r))
            conn.execute(sql.SQL("GRANT SELECT ON ALL TABLES IN SCHEMA ngvm TO {}").format(r))
            if statement_timeout:
                timeout = sql.Literal(f"{statement_timeout}s")
                conn.execute(sql.SQL("ALTER ROLE {} SET statement_timeout = {}").format(r, timeout))
            else:
                conn.execute(sql.SQL("ALTER ROLE {} RESET statement_timeout").format(r))
            conn.execute("DELETE FROM ngvm.tenant_roles WHERE role = %s", (role,))
            for t in tenants:
                conn.execute("INSERT INTO ngvm.tenant_roles (role, tenant) VALUES (%s, %s)", (role, t))
        except psycopg.Error as exc:
            raise DatabaseError(f"grant {role}: {exc}") from exc
    return generated


RUN_COLUMNS = (
    "tenant", "tenant_name", "generated_at", "ngvm_version", "policy_hash", "pipeline_id", "pipeline_url",
    "cve_count", "act", "attend", "track", "assets_act", "assets_attend", "assets_track", "needs_review",
    "assumed_inputs", "not_affected", "errors", "overdue", "due_soon", "exposure_gaps",
    "cmdb", "expected_assets", "covered_assets", "coverage_gaps", "sla_overdue", "sla_due_soon", "sla_unclassified",
    "risk_accepted", "downgrades",
)  # fmt: skip
COVERAGE_COLUMNS = (
    "asset", "name", "state", "cmdb_class", "cmdb_key", "cmdb_status", "criticality", "cmdb_type", "owner",
    "expected", "missing", "scans", "last_scan",
)  # fmt: skip
DECISION_COLUMNS = (
    "finding_id", "asset", "asset_name", "zone", "exposure", "exposure_source", "cve", "title", "level", "ssvc",
    "bod_timeline", "first_seen", "due_date", "kev", "epss", "needs_review", "rationale",
    "cvss_score", "cvss_version", "severity", "fix_available", "vendor", "product", "product_type", "sources",
    "seen_by", "priority", "priority_rank", "sla_rule", "sla_since", "sla_due", "sla_since_source",
    "risk_accepted", "risk_expires", "escalated_by",
)  # fmt: skip
JSON_COLUMNS = {"seen_by"}


def run_row(data: dict[str, Any]) -> dict[str, Any]:
    run, totals = data["run"], data["totals"]
    return {
        "tenant": run["tenant"]["id"],
        "tenant_name": run["tenant"]["name"],
        "generated_at": data["generated_at"],
        "ngvm_version": run["ngvm_version"],
        "policy_hash": run["policy_hash"],
        "pipeline_id": run.get("pipeline", {}).get("id") or None,
        "pipeline_url": run.get("pipeline", {}).get("url") or None,
        "cve_count": run["cve_count"],
        "act": totals["findings"]["ACT"],
        "attend": totals["findings"]["ATTEND"],
        "track": totals["findings"]["TRACK"],
        "assets_act": totals["assets"]["ACT"],
        "assets_attend": totals["assets"]["ATTEND"],
        "assets_track": totals["assets"]["TRACK"],
        "needs_review": totals["needs_review"],
        "assumed_inputs": totals["assumed_inputs"],
        "not_affected": totals["not_affected"],
        "errors": totals["errors"],
        "overdue": data["deadlines"]["overdue"],
        "due_soon": data["deadlines"]["due_soon"],
        "exposure_gaps": len(data.get("exposure_gaps", [])),
        "risk_accepted": totals.get("risk_accepted"),  # v0.33.0; NULL for a dataset made before
        "downgrades": totals.get("downgrades"),
        **_coverage_totals(data.get("coverage") or {}),
        **_sla_totals(data["deadlines"].get("sla")),
    }


def _sla_totals(sla: dict[str, Any] | None) -> dict[str, Any]:
    """The SLA counts on the run's row (v0.21.0); NULL for a client without an SLA."""
    if not sla:
        return dict.fromkeys(("sla_overdue", "sla_due_soon", "sla_unclassified"))
    return {k: sla.get(k.removeprefix("sla_"), 0) for k in ("sla_overdue", "sla_due_soon", "sla_unclassified")}


def _coverage_totals(coverage: dict[str, Any]) -> dict[str, Any]:
    """Totals of the scan coverage on the run's row (v0.19.0); NULL for a dataset without it."""
    if not coverage:
        return dict.fromkeys(("cmdb", "expected_assets", "covered_assets", "coverage_gaps"))
    counts = coverage.get("counts") or {}
    gaps = ("not-in-cmdb", "retired-but-alive", "not-scannable", "never-scanned", "stale", "partial")
    return {
        "cmdb": bool(coverage.get("cmdb")),
        "expected_assets": coverage.get("expected_assets", 0),
        "covered_assets": counts.get("covered", 0),
        "coverage_gaps": sum(counts.get(s, 0) for s in gaps),
    }


def publish(
    conninfo: str, data: dict[str, Any], declared: list[dict[str, Any]] | None = None
) -> tuple[int, dict[str, int]]:
    """Load one reporting dataset; a run already loaded (same tenant and time) is replaced, so a
    job run twice leaves one copy. `declared`: the fixes the team declared in the ITSM, read from the
    dispatch service (v0.22.2), the latest kept per finding. Returns the run id and the rows written
    per table."""
    import psycopg

    row = run_row(data)
    tenant = row["tenant"]
    counts: dict[str, int] = {}
    with connect(conninfo) as conn:
        try:
            version = conn.execute("SELECT max(version) FROM ngvm.schema_version").fetchone()[0]
        except psycopg.Error as exc:
            raise DatabaseError(f"publish {tenant}: no NGVM schema, run `verdict db init` ({exc})".strip()) from exc
        if (version or 0) < SCHEMA_VERSION:
            raise DatabaseError(
                f"publish {tenant}: the reporting database is at schema version {version}, this NGVM needs "
                f"{SCHEMA_VERSION}: an administrator runs `verdict db init` once (docs/reporting.md)"
            )
        try:
            with conn.transaction():
                conn.execute(
                    "DELETE FROM ngvm.runs WHERE tenant = %s AND generated_at = %s", (tenant, row["generated_at"])
                )
                cols = ", ".join(RUN_COLUMNS)
                marks = ", ".join(f"%({c})s" for c in RUN_COLUMNS)
                run_id = conn.execute(
                    f"INSERT INTO ngvm.runs ({cols}) VALUES ({marks}) RETURNING run_id",  # nosec B608
                    row,
                ).fetchone()[0]
                with conn.cursor() as cur:
                    from psycopg.types.json import Jsonb

                    decisions = [
                        (run_id, tenant, *[Jsonb(d.get(c) or {}) if c in JSON_COLUMNS else d.get(c)
                                           for c in DECISION_COLUMNS])
                        for d in data.get("decisions", [])
                    ]  # fmt: skip
                    cur.executemany(
                        f"INSERT INTO ngvm.decisions (run_id, tenant, {', '.join(DECISION_COLUMNS)}) "  # nosec B608
                        f"VALUES (%s, %s, {', '.join(['%s'] * len(DECISION_COLUMNS))})",
                        decisions,
                    )
                    counts["decisions"] = len(decisions)
                    assets = [
                        (run_id, tenant, a["id"], a.get("name"), a.get("zone"), a.get("exposure"), a.get("owner"),
                         a["counts"]["ACT"], a["counts"]["ATTEND"], a["counts"]["TRACK"], a.get("kind") or None,
                         Jsonb(a["scans"]) if "scans" in a else None, a.get("last_seen") or None,
                         a.get("cmdb_class") or None, a.get("cmdb_status") or None, a.get("criticality") or None,
                         a.get("coverage") or None)
                        for a in data.get("assets", [])
                    ]  # fmt: skip
                    cur.executemany(
                        "INSERT INTO ngvm.assets (run_id, tenant, asset, name, zone, exposure, owner, act, attend,"
                        " track, kind, scans, last_seen, cmdb_class, cmdb_status, criticality, coverage)"
                        f" VALUES ({', '.join(['%s'] * 17)})",  # nosec B608
                        assets,
                    )
                    counts["assets"] = len(assets)
                    gaps = [
                        (
                            run_id,
                            tenant,
                            g["kind"],
                            g["asset"],
                            g.get("name"),
                            g.get("declared") or None,
                            g.get("detail"),
                        )
                        for g in data.get("exposure_gaps", [])
                    ]
                    cur.executemany(
                        "INSERT INTO ngvm.exposure_gaps (run_id, tenant, kind, asset, name, declared, detail)"
                        " VALUES (%s, %s, %s, %s, %s, %s, %s)",
                        gaps,
                    )
                    counts["exposure_gaps"] = len(gaps)
                    coverage = [
                        (run_id, tenant, *[Jsonb(c.get(k) or {}) if k == "scans" else (c.get(k) or None)
                                           for k in COVERAGE_COLUMNS])
                        for c in (data.get("coverage") or {}).get("assets", [])
                    ]  # fmt: skip
                    cur.executemany(
                        f"INSERT INTO ngvm.coverage (run_id, tenant, {', '.join(COVERAGE_COLUMNS)})"  # nosec B608
                        f" VALUES ({', '.join(['%s'] * (len(COVERAGE_COLUMNS) + 2))})",
                        coverage,
                    )
                    counts["coverage"] = len(coverage)
                    sources = [
                        (run_id, tenant, s["name"], s["findings"], s.get("last_observation") or None)
                        for s in data["run"].get("sources", [])
                    ]
                    cur.executemany(
                        "INSERT INTO ngvm.sources (run_id, tenant, name, findings, last_observation)"
                        " VALUES (%s, %s, %s, %s, %s)",
                        sources,
                    )
                    counts["sources"] = len(sources)
                    fixes = [
                        (tenant, x["finding"], x["declared_at"], x.get("ref") or None)
                        for x in declared or []
                        if x.get("finding") and x.get("declared_at")
                    ]
                    cur.executemany(
                        "INSERT INTO ngvm.declared_fixes (tenant, finding_id, declared_at, ref) VALUES (%s, %s, %s, %s)"
                        " ON CONFLICT (tenant, finding_id) DO UPDATE SET declared_at = EXCLUDED.declared_at,"
                        " ref = EXCLUDED.ref, published_at = now()",
                        fixes,
                    )
                    if declared is not None:
                        counts["declared_fixes"] = len(fixes)
        except psycopg.Error as exc:
            raise DatabaseError(f"publish {tenant}: {exc}".strip()) from exc
    return run_id, counts


def load(path: str | Path) -> dict[str, Any]:
    """A reporting dataset, checked against its schema (ngvm.reporting/1)."""
    from ngvm.io import read_reporting

    data = read_reporting(path)
    json.dumps(data)  # plain JSON only
    return data
