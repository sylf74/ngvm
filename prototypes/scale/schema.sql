-- SPDX-License-Identifier: LicenseRef-ngvm-proprietary
-- Prototype of docs/lld/scale.md §4: not the product's schema.
DROP SCHEMA IF EXISTS scale CASCADE;
CREATE SCHEMA scale;
CREATE TABLE scale.cve (tenant text NOT NULL, id int NOT NULL, name text NOT NULL, vec smallint NOT NULL,
    PRIMARY KEY (tenant, id));
CREATE TABLE scale.asset (tenant text NOT NULL, id int NOT NULL, name text NOT NULL, ctx smallint NOT NULL,
    open_paths smallint NOT NULL DEFAULT 0, batch int,
    act int NOT NULL DEFAULT 0, attend int NOT NULL DEFAULT 0, track int NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant, id));
CREATE INDEX asset_batch ON scale.asset (tenant, batch);
-- how an asset is reached from the internet; `control`: the WAF on this path, if any
CREATE TABLE scale.path (tenant text NOT NULL, asset int NOT NULL, path smallint NOT NULL, control int,
    PRIMARY KEY (tenant, asset, path));
-- the CVEs a control covers with a virtual patch
CREATE TABLE scale.control_cve (tenant text NOT NULL, control int NOT NULL, cve int NOT NULL,
    PRIMARY KEY (tenant, control, cve));
CREATE TABLE scale.decision (vec smallint, ctx smallint, level smallint NOT NULL, review boolean NOT NULL,
    bod text NOT NULL, PRIMARY KEY (vec, ctx));
CREATE TABLE scale.finding (tenant text NOT NULL, asset int NOT NULL, cve int NOT NULL,
    opened_run int NOT NULL, closed_run int, vec smallint NOT NULL, ctx smallint NOT NULL,
    level smallint NOT NULL, sources smallint NOT NULL, review boolean NOT NULL,
    PRIMARY KEY (tenant, asset, cve));
CREATE INDEX finding_cve ON scale.finding (tenant, cve);
CREATE INDEX finding_urgent ON scale.finding (tenant, level, cve) WHERE level > 0 AND closed_run IS NULL;
CREATE TABLE scale.event (tenant text NOT NULL, run int NOT NULL, asset int NOT NULL, cve int NOT NULL,
    level_from smallint, level_to smallint);
CREATE TABLE scale.gone (tenant text NOT NULL, run int NOT NULL, asset int NOT NULL, cve int NOT NULL);
CREATE TABLE scale.outbox (tenant text NOT NULL, run int NOT NULL, asset int NOT NULL, cve int NOT NULL,
    at timestamptz NOT NULL DEFAULT clock_timestamp());
CREATE TABLE scale.batch (tenant text NOT NULL, run int NOT NULL, id int NOT NULL, urgency int NOT NULL,
    state text NOT NULL DEFAULT 'ready', read int, opened int, changed int, gone int, act int,
    started_at timestamptz, done_at timestamptz, PRIMARY KEY (tenant, run, id));
CREATE INDEX batch_ready ON scale.batch (tenant, run, urgency) WHERE state = 'ready';
