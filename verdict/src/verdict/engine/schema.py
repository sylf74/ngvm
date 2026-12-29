# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""The tables of the database engine (docs/lld/scale.md §4), a migration of the schema `verdict`."""

from __future__ import annotations

from ngvm.db import rls

TABLES = (
    "engine_run",
    "engine_policy",
    "decision_rule",
    "cve_input",
    "asset_context",
    "finding_state",
    "finding_event",
    "batch",
)

SQL = """
CREATE TABLE verdict.engine_run (
    tenant text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    generated_at timestamptz NOT NULL,
    started_at timestamptz NOT NULL,
    ended_at timestamptz,
    state text NOT NULL,          -- running, done, partial (a batch failed), failed
    report jsonb NOT NULL DEFAULT '{}',
    PRIMARY KEY (tenant, id)
);
CREATE TABLE verdict.engine_policy (
    tenant text NOT NULL,
    id integer GENERATED ALWAYS AS IDENTITY,
    digest text NOT NULL,
    snapshot jsonb NOT NULL,
    PRIMARY KEY (tenant, id),
    UNIQUE (tenant, digest)
);
CREATE TABLE verdict.decision_rule (
    tenant text NOT NULL,
    policy integer NOT NULL,
    vec smallint NOT NULL,
    ctx smallint NOT NULL,
    level smallint NOT NULL,      -- 0 TRACK, 1 ATTEND, 2 ACT
    review boolean NOT NULL,
    bod smallint NOT NULL,        -- rank in ngvm.ssvc.BOD_TIMELINES
    PRIMARY KEY (tenant, policy, vec, ctx)
);
CREATE TABLE verdict.cve_input (
    tenant text NOT NULL,
    id integer GENERATED ALWAYS AS IDENTITY,
    cve text NOT NULL,
    vec smallint,                 -- NULL: never had a record
    PRIMARY KEY (tenant, id),
    UNIQUE (tenant, cve)
);
CREATE TABLE verdict.asset_context (
    tenant text NOT NULL,
    id integer GENERATED ALWAYS AS IDENTITY,
    asset text NOT NULL,
    ctx smallint NOT NULL,
    PRIMARY KEY (tenant, id),
    UNIQUE (tenant, asset)
);
CREATE TABLE verdict.finding_state (
    tenant text NOT NULL,
    asset integer NOT NULL,
    cve integer NOT NULL,
    policy integer NOT NULL,
    opened_run bigint NOT NULL,
    absent_run bigint,            -- the first run that no longer read it; NULL: read by the last one
    vec smallint NOT NULL,        -- what it was decided with
    ctx smallint NOT NULL,
    level smallint NOT NULL,
    doubt smallint NOT NULL,      -- why it asks for a review besides the table (verdict.engine.run)
    review boolean NOT NULL,
    PRIMARY KEY (tenant, asset, cve)
);
CREATE INDEX finding_state_cve ON verdict.finding_state (tenant, cve);
CREATE TABLE verdict.finding_event (
    tenant text NOT NULL,
    run bigint NOT NULL,
    asset integer NOT NULL,
    cve integer NOT NULL,
    level_from smallint NOT NULL,
    level_to smallint NOT NULL
);
CREATE INDEX finding_event_finding ON verdict.finding_event (tenant, asset, cve);
CREATE TABLE verdict.batch (
    tenant text NOT NULL,
    run bigint NOT NULL,
    id integer NOT NULL,
    findings integer NOT NULL,
    state text NOT NULL DEFAULT 'ready',  -- ready, decided, failed
    tries smallint NOT NULL DEFAULT 0,
    opened integer,
    changed integer,
    done_at timestamptz,
    PRIMARY KEY (tenant, run, id)
);
""" + "".join(rls(f"verdict.{t}") for t in TABLES)
