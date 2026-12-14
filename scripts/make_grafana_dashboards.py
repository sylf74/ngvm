# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""Build the NGVM Grafana dashboards (verdict/src/verdict/restitution/grafana/*.json).

- overview.json: one client, its latest run and the trend (v0.11.5);
- assets.json: "which assets to fix first?" - findings (asset x CVE) of a snapshot;
- cves.json: "which CVEs to fix first?" - distinct CVEs of a snapshot, each decided by its most
  urgent finding;
- remediation.json: what was fixed and how fast, and the assets whose scans are missing (v0.18.1);
- coverage.json: the assets against the CMDB and their means of detection, the scan coverage (v0.19.0);
- sla.json: the client's priorities and SLA, the decisions past their SLA due date, the respect of the
  SLA compared with BOD 26-04 (v0.21.0, HLD D19).

Each has a French version (`<name>.fr.json`, own uid `<uid>-fr`), translated by code below (v0.17.3).
They read the reporting database only (PostgreSQL data source, chosen at import). A snapshot is,
for each client chosen, its latest run on or before a day (ngvm.snapshot_runs); the counters
compare it with an earlier snapshot. Filters are dashboard variables; every label they filter on
comes from the view ngvm.decision_facts, so the dashboards recompute no rule. Run again after
changing this script; the result is committed.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "verdict" / "src" / "verdict" / "restitution" / "grafana"
# A copy for the portal chart, which provisions them (Helm reads files of its own folder only).
PORTAL = Path(__file__).resolve().parents[1] / "deploy" / "charts" / "ngvm-portal" / "dashboards"
DS = {"type": "grafana-postgresql-datasource", "uid": "${DS_NGVM}"}
LEVELS = ("ACT", "ATTEND", "TRACK")
SEVERITIES = ("Critical", "High", "Medium", "Low", "Unknown")
LEVEL_COLORS = (("ACT", "red"), ("ATTEND", "orange"), ("TRACK", "blue"))
# Cells of the decision x severity matrix: steps by order of magnitude, the same for every column
# and every client size (a few findings in a homelab, tens of thousands in a large estate).
HEAT = [
    {"color": "transparent", "value": None},
    {"color": "#F6DDE2", "value": 1},
    {"color": "#E8A6B3", "value": 10},
    {"color": "#C9566E", "value": 100},
    {"color": "#A12843", "value": 1000},
    {"color": "#6E1428", "value": 10000},
]


# -- building blocks -----------------------------------------------------------------------------
def target(sql: str, fmt: str = "table", ref: str = "A") -> dict:
    return {"refId": ref, "datasource": DS, "rawQuery": True, "editorMode": "code", "format": fmt, "rawSql": sql}


def _color(name: str, color: str) -> dict:
    return {
        "matcher": {"id": "byName", "options": name},
        "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": color}}],
    }


class Board:
    def __init__(self) -> None:
        self.panels: list[dict] = []

    def add(self, panel: dict, x: int, y: int, w: int, h: int) -> dict:
        panel["gridPos"] = {"x": x, "y": y, "w": w, "h": h}
        if panel["type"] not in ("row", "text"):
            panel.setdefault("datasource", DS)
        panel["id"] = len(self.panels) + 1
        self.panels.append(panel)
        return panel


def text(content: str) -> dict:
    return {"type": "text", "title": "", "transparent": True, "options": {"mode": "markdown", "content": content}}


def kpi(title: str, sql: str, desc: str, unit: str = "none", up_is_bad: bool = True) -> dict:
    """A counter of the snapshot; the arrow is its change since the compared snapshot."""
    return {
        "type": "stat",
        "title": title,
        "description": desc + " Arrow: change since the compared snapshot.",
        "targets": [target(sql)],
        "options": {
            "reduceOptions": {"values": False, "calcs": ["lastNotNull"], "fields": ""},
            "orientation": "auto",
            "textMode": "value",
            "colorMode": "none",
            "graphMode": "none",
            "justifyMode": "center",
            "wideLayout": True,
            "showPercentChange": True,
            "percentChangeColorMode": "inverted" if up_is_bad else "standard",
        },
        "fieldConfig": {"defaults": {"unit": unit, "decimals": 1 if unit == "percent" else 0}, "overrides": []},
    }


def matrix(title: str, sql: str, desc: str) -> dict:
    return {
        "type": "table",
        "title": title,
        "description": desc,
        "targets": [target(sql)],
        "options": {"showHeader": True, "cellHeight": "lg", "footer": {"show": False}},
        "fieldConfig": {
            "defaults": {
                "custom": {"align": "center", "cellOptions": {"type": "color-background", "mode": "basic"}},
                "color": {"mode": "thresholds"},
                "thresholds": {"mode": "absolute", "steps": HEAT},
            },
            "overrides": [
                {
                    "matcher": {"id": "byName", "options": "SSVC decision"},
                    "properties": [
                        {"id": "custom.cellOptions", "value": {"type": "auto"}},
                        {"id": "custom.align", "value": "left"},
                        {"id": "custom.width", "value": 130},
                    ],
                }
            ],
        },
    }


def table(title: str, sql: str, desc: str, overrides: list[dict] | None = None) -> dict:
    return {
        "type": "table",
        "title": title,
        "description": desc,
        "targets": [target(sql)],
        "options": {"showHeader": True, "cellHeight": "sm", "footer": {"show": False}},
        "fieldConfig": {"defaults": {"custom": {"filterable": True}}, "overrides": overrides or []},
    }


def cell_color(name: str, steps: list[tuple[float | None, str]]) -> dict:
    return {
        "matcher": {"id": "byName", "options": name},
        "properties": [
            {"id": "custom.cellOptions", "value": {"type": "color-text"}},
            {"id": "color", "value": {"mode": "thresholds"}},
            {
                "id": "thresholds",
                "value": {"mode": "absolute", "steps": [{"color": c, "value": v} for v, c in steps]},
            },
        ],
    }


def level_text(name: str) -> dict:
    return {
        "matcher": {"id": "byName", "options": name},
        "properties": [
            {"id": "custom.cellOptions", "value": {"type": "color-text"}},
            {
                "id": "mappings",
                "value": [
                    {
                        "type": "value",
                        "options": {
                            "ACT": {"color": "red", "index": 0},
                            "ATTEND": {"color": "orange", "index": 1},
                            "TRACK": {"color": "blue", "index": 2},
                        },
                    }
                ],
            },
        ],
    }


def link(name: str, url: str, tooltip: str) -> dict:
    return {
        "matcher": {"id": "byName", "options": name},
        "properties": [{"id": "links", "value": [{"title": tooltip, "url": url, "targetBlank": True}]}],
    }


def trend(title: str, sql: str, desc: str) -> dict:
    return {
        "type": "timeseries",
        "title": title,
        "description": desc,
        "targets": [target(sql, "time_series")],
        "fieldConfig": {
            "defaults": {"custom": {"drawStyle": "line", "lineWidth": 2, "pointSize": 5, "showPoints": "always"}},
            "overrides": [_color(n, c) for n, c in LEVEL_COLORS],
        },
        "options": {"legend": {"displayMode": "list", "placement": "bottom"}, "tooltip": {"mode": "multi"}},
    }


# -- SQL shared by the per-asset and per-CVE dashboards -----------------------------------------
TENANTS = "ARRAY[${tenant:sqlstring}]::text[]"
FILTERS = (
    "x.sources && ARRAY[${scanner:sqlstring}]::text[] AND x.kev_label = ANY (ARRAY[${kev:sqlstring}]::text[]) "
    "AND x.severity = ANY (ARRAY[${severity:sqlstring}]::text[]) "
    "AND x.epss_band = ANY (ARRAY[${epss:sqlstring}]::text[]) "
    "AND x.product_type = ANY (ARRAY[${ptype:sqlstring}]::text[])"
)
NO_COMPARE = "NULLIF(${compare:sqlstring}, '') IS NULL"


def findings_cte(both: bool = True, level_filter: bool = True) -> str:
    """`snap` (ord 1 = compared snapshot, ord 2 = snapshot) and `f`, the filtered findings of each."""
    snaps = (
        "(1, NULLIF(${compare:sqlstring}, '')::date), (2, NULLIF(${snapshot:sqlstring}, '')::date)"
        if both
        else "(2, NULLIF(${snapshot:sqlstring}, '')::date)"
    )
    level = " AND x.level = ANY (ARRAY[${decision:sqlstring}]::text[])" if level_filter else ""
    return (
        f"WITH snap (ord, snap_day) AS (VALUES {snaps}),\n"
        "f AS (SELECT s.ord, s.snap_day, x.* FROM snap s\n"
        f"  CROSS JOIN LATERAL ngvm.snapshot_runs({TENANTS}, s.snap_day) r\n"
        "  JOIN ngvm.decision_facts x ON x.run_id = r.run_id\n"
        f"  WHERE {FILTERS}{level})\n"
    )


CVE_CTE = (
    ",\nc0 AS (SELECT f.ord, f.cve, min(f.level_rank) AS rank, bool_or(f.kev) AS kev, max(f.epss) AS epss,\n"
    "  max(f.cvss_score) AS cvss, min(f.severity_rank) AS sev_rank, bool_or(f.fix_available) AS fix,\n"
    "  count(DISTINCT f.asset) AS assets, count(*) AS exposures, min(f.title) AS title,\n"
    "  string_agg(DISTINCT nullif(concat_ws(' ', f.vendor, f.product), ''), ', ') AS products\n"
    "  FROM f GROUP BY f.ord, f.cve),\n"
    "c AS (SELECT c0.*, (ARRAY['ACT', 'ATTEND', 'TRACK'])[c0.rank] AS level,\n"
    "  (ARRAY['Critical', 'High', 'Medium', 'Low', 'Unknown'])[c0.sev_rank] AS severity\n"
    "  FROM c0 WHERE (ARRAY['ACT', 'ATTEND', 'TRACK'])[c0.rank] = ANY (ARRAY[${decision:sqlstring}]::text[]))\n"
)


def kpi_sql(cte: str, rows: str, expr: str) -> str:
    """One row per snapshot (compared first), so the stat panel shows the change between them."""
    return (
        cte + f"SELECT s.snap_day::timestamptz AS time, {expr} AS value\n"
        f"FROM snap s LEFT JOIN {rows} ON {rows}.ord = s.ord\n"
        "WHERE s.snap_day IS NOT NULL GROUP BY s.ord, s.snap_day ORDER BY s.ord"
    )


def matrix_sql(cte: str, rows: str, key: str, kev_only: bool) -> str:
    kev = f" AND {rows}.kev" if kev_only else ""
    cols = ",\n  ".join(
        f"count({rows}.{key}) FILTER (WHERE {rows}.severity = '{s}'{kev}) AS \"{s}\"" for s in SEVERITIES
    )
    return (
        cte + f'SELECT l.level AS "SSVC decision",\n  {cols}\n'
        "FROM (VALUES ('ACT', 1), ('ATTEND', 2), ('TRACK', 3)) l (level, o)\n"
        f"LEFT JOIN {rows} ON {rows}.level = l.level AND {rows}.ord = 2\n"
        "WHERE l.level = ANY (ARRAY[${decision:sqlstring}]::text[])\nGROUP BY l.level, l.o ORDER BY l.o"
    )


def day_runs() -> str:
    """For each client chosen and each day, its latest run that day (within the time range)."""
    return (
        "(SELECT DISTINCT ON (tenant, generated_at::date) run_id FROM ngvm.runs\n"
        f"  WHERE tenant = ANY ({TENANTS}) AND $__timeFilter(generated_at)\n"
        "  ORDER BY tenant, generated_at::date, generated_at DESC) r"
    )


# -- variables ------------------------------------------------------------------------------------
def query_var(name: str, label: str, sql: str, multi: bool = True, all_: bool = True, desc: str = "") -> dict:
    return {
        "name": name,
        "label": label,
        "description": desc,
        "type": "query",
        "datasource": DS,
        "query": sql,
        "definition": sql,
        "refresh": 1,
        "sort": 0,
        "multi": multi,
        "includeAll": all_,
        "current": {},
    }


def custom_var(name: str, label: str, values: tuple[str, ...], desc: str = "") -> dict:
    return {
        "name": name,
        "label": label,
        "description": desc,
        "type": "custom",
        "query": ",".join(values),
        "multi": True,
        "includeAll": True,
        "current": {"selected": True, "text": ["All"], "value": ["$__all"]},
        "options": [],
    }


SNAPSHOT_DAYS = (
    "SELECT to_char(d, 'DD Mon YYYY') || ' · W' || to_char(d, 'IW') AS __text, d::text AS __value FROM "
    "(SELECT DISTINCT generated_at::date AS d FROM ngvm.runs WHERE tenant = ANY (" + TENANTS + ")) s "
)
SNAPSHOT_VARS = [
    query_var(
        "tenant",
        "Client",
        "SELECT tenant AS __value, tenant_name AS __text FROM ngvm.latest_runs ORDER BY tenant_name",
    ),
    query_var(
        "snapshot",
        "Snapshot",
        SNAPSHOT_DAYS + "ORDER BY d DESC",
        multi=False,
        all_=False,
        desc="Each client's latest run on or before this day",
    ),
    query_var(
        "compare",
        "Compared with",
        "SELECT __text, __value FROM (" + SNAPSHOT_DAYS + "WHERE d < NULLIF(${snapshot:sqlstring}, '')::date "
        "UNION ALL SELECT 'none', '') v ORDER BY __value = '', __value DESC",
        multi=False,
        all_=False,
        desc="Earlier snapshot the counters are compared with",
    ),
]
FILTER_VARS = [
    query_var(
        "scanner",
        "Scanner",
        "SELECT DISTINCT unnest(sources) FROM ngvm.decision_facts WHERE tenant = ANY (" + TENANTS + ") ORDER BY 1",
        desc="Detection sources that observed the finding",
    ),
    custom_var("kev", "Known exploited (KEV)", ("Yes", "No")),
    custom_var("decision", "SSVC decision", LEVELS),
    custom_var("severity", "Severity (CVSS)", SEVERITIES),
    custom_var("epss", "EPSS band", ("EPSS >= 50%", "EPSS 10-50%", "EPSS < 10%", "N/A")),
    query_var(
        "ptype",
        "Product type",
        "SELECT DISTINCT product_type FROM ngvm.decision_facts WHERE tenant = ANY (" + TENANTS + ") ORDER BY 1",
        desc="CPE part of the vulnerable product: application, os, hardware",
    ),
]


def dashboard(title: str, uid: str, panels: list[dict], variables: list[dict], kinds: list[str]) -> dict:
    return {
        "__inputs": [
            {
                "name": "DS_NGVM",
                "label": "NGVM reporting database",
                "description": "PostgreSQL data source of the reporting database",
                "type": "datasource",
                "pluginId": "grafana-postgresql-datasource",
                "pluginName": "PostgreSQL",
            }
        ],
        "__requires": [
            {"type": "grafana", "id": "grafana", "name": "Grafana", "version": "11.0.0"},
            {"type": "datasource", "id": "grafana-postgresql-datasource", "name": "PostgreSQL", "version": "1.0.0"},
            *({"type": "panel", "id": k, "name": k, "version": ""} for k in kinds),
        ],
        "title": title,
        "uid": uid,
        "tags": ["ngvm"],
        "timezone": "browser",
        "schemaVersion": 39,
        "version": 1,
        "editable": True,
        "graphTooltip": 1,
        "time": {"from": "now-90d", "to": "now"},
        "refresh": "",
        "links": [
            {
                "type": "dashboards",
                "tags": ["ngvm"],
                "asDropdown": False,
                "includeVars": True,
                "keepTime": True,
                "title": "NGVM",
            }
        ],
        "templating": {"list": variables},
        "panels": panels,
    }


HEADER = (
    "## {question}\n"
    "Snapshot **${{snapshot:text}}**, compared with **${{compare:text}}** — clients: ${{tenant:text}}. "
    "{unit}"
)


# -- per asset ------------------------------------------------------------------------------------
def assets_dashboard() -> dict:
    b = Board()
    cte = findings_cte()
    b.add(
        text(
            HEADER.format(
                question="Threats: which assets to fix first?",
                unit="Counted in **exposures**: one vulnerability (CVE) on one asset.",
            )
        ),
        0, 0, 24, 3,
    )  # fmt: skip
    cards = [
        ("Exposures", "count(f.finding_id)", "Findings (asset × CVE) of the snapshot.", "none", True),
        ("Assets concerned", "count(DISTINCT f.asset)", "Assets with at least one finding.", "none", True),
        ("KEV exposures", "count(f.finding_id) FILTER (WHERE f.kev)", "Findings of a CVE in CISA KEV.", "none", True),
        ("ACT exposures", "count(f.finding_id) FILTER (WHERE f.level = 'ACT')", "Findings to fix now.", "none", True),
        (
            "Assets with ACT",
            "count(DISTINCT f.asset) FILTER (WHERE f.level = 'ACT')",
            "Assets carrying a finding to fix now.",
            "none",
            True,
        ),
        (
            "Overdue",
            "count(f.finding_id) FILTER (WHERE f.level IN ('ACT', 'ATTEND') AND f.due_date < s.snap_day)",
            "ACT and ATTEND findings past their BOD 26-04 due date on the snapshot day.",
            "none",
            True,
        ),
        (
            "Fix available",
            "round(100.0 * count(f.finding_id) FILTER (WHERE f.fix_available) / NULLIF(count(f.finding_id), 0), 1)",
            "Share of findings for which a fixed version or a patch is known.",
            "percent",
            False,
        ),
        (
            "EPSS ≥ 10 %",
            "count(f.finding_id) FILTER (WHERE f.epss >= 0.1)",
            "Findings of a CVE with an exploitation probability of 10 % or more (EPSS, 30 days).",
            "none",
            True,
        ),
    ]
    for i, (title, expr, desc, unit, bad) in enumerate(cards):
        b.add(kpi(title, kpi_sql(cte, "f", expr), desc, unit, bad), 3 * i, 3, 3, 4)
    one = findings_cte(both=False)
    b.add(
        matrix(
            "SSVC decision × severity — exposures",
            matrix_sql(one, "f", "finding_id", False),
            "Findings of the snapshot per decision and CVSS rating.",
        ),
        0, 7, 12, 6,
    )  # fmt: skip
    b.add(
        matrix(
            "… of which known exploited (KEV)",
            matrix_sql(one, "f", "finding_id", True),
            "The same findings, limited to CVEs listed in CISA KEV.",
        ),
        12, 7, 12, 6,
    )  # fmt: skip
    ranked = (
        cte + ",\ncur AS (SELECT f.asset, min(f.asset_name) AS name, min(f.tenant_name) AS client,\n"
        "  min(f.zone) AS zone, min(f.exposure) AS exposure,\n"
        "  count(*) FILTER (WHERE f.level = 'ACT') AS act, count(*) FILTER (WHERE f.level = 'ATTEND') AS attend,\n"
        "  count(*) FILTER (WHERE f.level = 'TRACK') AS track, count(*) FILTER (WHERE f.kev) AS kev,\n"
        "  count(*) FILTER (WHERE f.level IN ('ACT', 'ATTEND') AND f.due_date < f.snap_day) AS overdue,\n"
        "  count(*) FILTER (WHERE f.severity = 'Critical') AS critical, max(f.epss) AS epss,\n"
        "  count(*) FILTER (WHERE f.fix_available) AS fixable\n"
        "  FROM f WHERE f.ord = 2 GROUP BY f.asset),\n"
        "prev AS (SELECT f.asset, count(*) FILTER (WHERE f.level = 'ACT') AS act FROM f WHERE f.ord = 1 "
        "GROUP BY f.asset)\n"
        'SELECT cur.name AS "Asset", cur.client AS "Client", cur.zone AS "Zone", cur.exposure AS "Exposure",\n'
        '  cur.act AS "ACT", cur.attend AS "ATTEND", cur.track AS "TRACK", cur.kev AS "KEV",\n'
        '  cur.overdue AS "Overdue", cur.critical AS "Critical", round(cur.epss::numeric, 3) AS "Max EPSS",\n'
        '  cur.fixable AS "With a fix",\n'
        f'  CASE WHEN {NO_COMPARE} THEN NULL ELSE cur.act - coalesce(prev.act, 0) END AS "ACT change"\n'
        "FROM cur LEFT JOIN prev USING (asset)\n"
        "ORDER BY cur.act DESC, cur.kev DESC, cur.overdue DESC, cur.critical DESC, cur.attend DESC, cur.name\n"
        "LIMIT 500"
    )
    b.add(
        table(
            "Assets to fix first",
            ranked,
            "Assets of the snapshot, most urgent first: findings to fix now, known exploited, overdue. "
            "ACT change: since the compared snapshot.",
            [
                cell_color("ACT", [(None, "text"), (1, "red")]),
                cell_color("KEV", [(None, "text"), (1, "dark-red")]),
                cell_color("Overdue", [(None, "text"), (1, "dark-orange")]),
                cell_color("ACT change", [(None, "green"), (0, "text"), (1, "red")]),
            ],
        ),
        0, 13, 24, 11,
    )  # fmt: skip
    levels = ", ".join(f"count(*) FILTER (WHERE x.level = '{lv}') AS \"{lv}\"" for lv in LEVELS)
    b.add(
        trend(
            "Exposures per decision, day after day",
            f"SELECT x.day::timestamptz AS time, {levels}\nFROM {day_runs()}\n"
            "JOIN ngvm.decision_facts x ON x.run_id = r.run_id\n"
            f"WHERE {FILTERS} AND x.level = ANY (ARRAY[${{decision:sqlstring}}]::text[])\nGROUP BY x.day ORDER BY 1",
            "Each day: the findings of each client's latest run that day (dashboard time range).",
        ),
        0, 24, 12, 8,
    )  # fmt: skip
    per_zone = (
        one
        + "SELECT coalesce(nullif(f.zone, ''), 'no zone') || ' · ' || coalesce(f.exposure, '?')"
        + ' AS "Zone · exposure",\n'
        + ", ".join(f"count(*) FILTER (WHERE f.level = '{lv}') AS \"{lv}\"" for lv in LEVELS)
        + "\nFROM f GROUP BY 1 ORDER BY count(*) FILTER (WHERE f.level = 'ACT') DESC, count(*) DESC LIMIT 20"
    )
    b.add(
        {
            "type": "barchart",
            "title": "Exposures per zone and exposure",
            "description": "Findings of the snapshot per zone (client label) and SSVC system exposure.",
            "targets": [target(per_zone)],
            "options": {
                "stacking": "normal",
                "orientation": "horizontal",
                "xField": "Zone · exposure",
                "legend": {"displayMode": "list", "placement": "bottom", "showLegend": True},
            },
            "fieldConfig": {"defaults": {}, "overrides": [_color(n, c) for n, c in LEVEL_COLORS]},
        },
        12, 24, 12, 8,
    )  # fmt: skip
    return dashboard(
        "NGVM — which assets to fix first",
        "ngvm-assets",
        b.panels,
        SNAPSHOT_VARS + FILTER_VARS,
        ["text", "stat", "table", "timeseries", "barchart"],
    )


# -- per CVE --------------------------------------------------------------------------------------
def cves_dashboard() -> dict:
    b = Board()
    cte = findings_cte(level_filter=False) + CVE_CTE
    b.add(
        text(
            HEADER.format(
                question="Threats: which CVEs to fix first?",
                unit="Counted in **distinct CVEs**; a CVE takes the most urgent decision among its findings.",
            )
        ),
        0, 0, 24, 3,
    )  # fmt: skip
    cards = [
        ("Distinct CVEs", "count(c.cve)", "Distinct vulnerabilities of the snapshot.", "none", True),
        ("KEV CVEs", "count(c.cve) FILTER (WHERE c.kev)", "CVEs listed in CISA KEV.", "none", True),
        (
            "KEV exposures",
            "coalesce(sum(c.exposures) FILTER (WHERE c.kev), 0)",
            "Findings (asset × CVE) of the KEV CVEs.",
            "none",
            True,
        ),
        ("CVEs decided ACT", "count(c.cve) FILTER (WHERE c.level = 'ACT')", "CVEs to fix now somewhere.", "none", True),
        (
            "Fix available",
            "round(100.0 * count(c.cve) FILTER (WHERE c.fix) / NULLIF(count(c.cve), 0), 1)",
            "Share of CVEs for which a fixed version or a patch is known.",
            "percent",
            False,
        ),
        (
            "EPSS ≥ 10 %",
            "count(c.cve) FILTER (WHERE c.epss >= 0.1)",
            "CVEs with an exploitation probability of 10 % or more (EPSS, 30 days).",
            "none",
            True,
        ),
    ]
    for i, (title, expr, desc, unit, bad) in enumerate(cards):
        b.add(kpi(title, kpi_sql(cte, "c", expr), desc, unit, bad), 4 * i, 3, 4, 4)
    one = findings_cte(both=False, level_filter=False) + CVE_CTE
    b.add(
        matrix(
            "SSVC decision × severity — CVEs",
            matrix_sql(one, "c", "cve", False),
            "Distinct CVEs of the snapshot per decision (most urgent finding) and CVSS rating.",
        ),
        0, 7, 12, 6,
    )  # fmt: skip
    b.add(
        matrix(
            "… of which known exploited (KEV)",
            matrix_sql(one, "c", "cve", True),
            "The same CVEs, limited to those listed in CISA KEV.",
        ),
        12, 7, 12, 6,
    )  # fmt: skip
    ranked = (
        cte + 'SELECT cur.cve AS "CVE", cur.level AS "Decision", cur.severity AS "Severity",\n'
        '  round(cur.cvss::numeric, 1) AS "CVSS", round(cur.epss::numeric, 3) AS "EPSS",\n'
        "  CASE WHEN cur.kev THEN 'yes' ELSE '' END AS \"KEV\", CASE WHEN cur.fix THEN 'yes' ELSE '' END AS \"Fix\",\n"
        '  cur.assets AS "Assets", cur.exposures AS "Exposures",\n'
        f"  CASE WHEN {NO_COMPARE} THEN NULL WHEN prev.cve IS NULL THEN 'new' "
        "WHEN prev.level <> cur.level THEN 'was ' || prev.level ELSE '' END AS \"Since\",\n"
        '  cur.products AS "Product", cur.title AS "Vulnerability"\n'
        "FROM c cur LEFT JOIN c prev ON prev.cve = cur.cve AND prev.ord = 1\n"
        "WHERE cur.ord = 2\n"
        "ORDER BY cur.rank, cur.kev DESC, cur.epss DESC NULLS LAST, cur.cvss DESC NULLS LAST,\n"
        "  cur.assets DESC, cur.cve\n"
        "LIMIT 500"
    )
    b.add(
        table(
            "CVEs to fix first",
            ranked,
            "Distinct CVEs of the snapshot, most urgent first: decision, known exploitation, EPSS, CVSS. "
            "Since: new since the compared snapshot, or the decision it had then.",
            [
                level_text("Decision"),
                cell_color("KEV", [(None, "dark-red")]),
                link("CVE", "https://www.cve.org/CVERecord?id=${__value.text}", "CVE record"),
                {
                    "matcher": {"id": "byName", "options": "Vulnerability"},
                    "properties": [{"id": "custom.width", "value": 420}],
                },
            ],
        ),
        0, 13, 24, 11,
    )  # fmt: skip
    levels = ", ".join(f"count(DISTINCT x.cve) FILTER (WHERE x.cve_level = '{lv}') AS \"{lv}\"" for lv in LEVELS)
    b.add(
        trend(
            "Distinct CVEs per decision, day after day",
            "SELECT day::timestamptz AS time, " + levels + "\n"
            "FROM (SELECT x.day, x.cve, (ARRAY['ACT', 'ATTEND', 'TRACK'])[min(x.level_rank)] AS cve_level\n"
            f"  FROM {day_runs()}\n"
            "  JOIN ngvm.decision_facts x ON x.run_id = r.run_id\n"
            f"  WHERE {FILTERS} GROUP BY x.day, x.cve) x\n"
            "WHERE x.cve_level = ANY (ARRAY[${decision:sqlstring}]::text[])\nGROUP BY day ORDER BY 1",
            "Each day: the CVEs of each client's latest run that day (dashboard time range).",
        ),
        0, 24, 12, 8,
    )  # fmt: skip
    per_product = (
        one
        + "SELECT coalesce(c.products, 'unknown product') AS \"Product\",\n"
        + ", ".join(f"count(*) FILTER (WHERE c.level = '{lv}') AS \"{lv}\"" for lv in LEVELS)
        + "\nFROM c WHERE c.ord = 2 GROUP BY 1\n"
        "ORDER BY count(*) FILTER (WHERE c.level = 'ACT') DESC, count(*) DESC LIMIT 15"
    )
    b.add(
        {
            "type": "barchart",
            "title": "Products with the most CVEs",
            "description": "Distinct CVEs of the snapshot per vulnerable product, most urgent first.",
            "targets": [target(per_product)],
            "options": {
                "stacking": "normal",
                "orientation": "horizontal",
                "xField": "Product",
                "legend": {"displayMode": "list", "placement": "bottom", "showLegend": True},
            },
            "fieldConfig": {"defaults": {}, "overrides": [_color(n, c) for n, c in LEVEL_COLORS]},
        },
        12, 24, 12, 8,
    )  # fmt: skip
    return dashboard(
        "NGVM — which CVEs to fix first",
        "ngvm-cves",
        b.panels,
        SNAPSHOT_VARS + FILTER_VARS,
        ["text", "stat", "table", "timeseries", "barchart"],
    )


# -- overview (v0.11.5): one client, its latest run ----------------------------------------------
def overview_dashboard() -> dict:
    t = "${tenant:sqlstring}"
    b = Board()

    def stat(title: str, column: str, x: int, color: str, unit: str = "none", desc: str = "") -> None:
        b.add(
            {
                "type": "stat",
                "title": title,
                "description": desc,
                "targets": [target(f"SELECT {column} AS value FROM ngvm.latest_runs WHERE tenant = {t}")],
                "options": {
                    "colorMode": "background",
                    "graphMode": "none",
                    "reduceOptions": {"calcs": ["lastNotNull"]},
                },
                "fieldConfig": {
                    "defaults": {"unit": unit, "color": {"mode": "fixed", "fixedColor": color}},
                    "overrides": [],
                },
            },
            x, 0, 3, 4,
        )  # fmt: skip

    stat("ACT", "act", 0, "red", desc="Findings to fix now (latest run)")
    stat("ATTEND", "attend", 3, "orange", desc="Findings to fix soon")
    stat("TRACK", "track", 6, "blue", desc="Findings to follow")
    stat("Overdue", "overdue", 9, "dark-red", desc="ACT and ATTEND past their BOD 26-04 due date")
    stat("Due within 7 days", "due_soon", 12, "yellow")
    stat("To review", "needs_review", 15, "purple", desc="Decisions resting on an input to confirm")
    stat("Exposure gaps", "exposure_gaps", 18, "dark-orange", desc="Exposures the client profile does not describe")
    stat("Last run", "generated_at", 21, "text", unit="dateTimeFromNow")
    b.add(
        trend(
            "Findings per level, run after run",
            'SELECT generated_at AS time, act AS "ACT", attend AS "ATTEND", track AS "TRACK" '
            f"FROM ngvm.runs WHERE tenant = {t} AND $__timeFilter(generated_at) ORDER BY 1",
            "",
        ),
        0, 4, 14, 8,
    )  # fmt: skip
    b.add(
        {
            "type": "barchart",
            "title": "Findings per exposure (latest run)",
            "targets": [
                target(
                    "SELECT coalesce(exposure, 'unknown') AS exposure, "
                    "count(*) FILTER (WHERE level = 'ACT') AS \"ACT\", "
                    "count(*) FILTER (WHERE level = 'ATTEND') AS \"ATTEND\", "
                    "count(*) FILTER (WHERE level = 'TRACK') AS \"TRACK\" "
                    f"FROM ngvm.latest_decisions WHERE tenant = {t} GROUP BY 1 ORDER BY 1"
                )
            ],
            "options": {"stacking": "normal", "orientation": "horizontal", "xField": "exposure"},
            "fieldConfig": {"defaults": {}, "overrides": [_color(n, c) for n, c in LEVEL_COLORS]},
        },
        14, 4, 10, 8,
    )  # fmt: skip
    b.add(
        table(
            "Exposure gaps",
            'SELECT name AS "Asset", kind AS "Gap", declared AS "Declared", detail AS "Detail" '
            f"FROM ngvm.latest_exposure_gaps WHERE tenant = {t} ORDER BY kind, name",
            "Hosts the external scan reaches that the client profile does not describe",
        ),
        0, 12, 24, 5,
    )  # fmt: skip
    b.add(
        table(
            "Decisions to act on (ACT, ATTEND)",
            'SELECT level AS "Level", cve AS "CVE", asset_name AS "Asset", zone AS "Zone", exposure AS "Exposure", '
            'bod_timeline AS "BOD 26-04", due_date AS "Due", kev AS "KEV", round(epss::numeric, 3) AS "EPSS", '
            'needs_review AS "Review", title AS "Vulnerability" '
            f"FROM ngvm.latest_decisions WHERE tenant = {t} AND level IN ('ACT', 'ATTEND') "
            "ORDER BY CASE level WHEN 'ACT' THEN 0 ELSE 1 END, due_date NULLS LAST, cve",
            "",
            [level_text("Level")],
        ),
        0, 17, 24, 10,
    )  # fmt: skip
    b.add(
        table(
            "Assets",
            'SELECT name AS "Asset", zone AS "Zone", exposure AS "Exposure", owner AS "Owner", act AS "ACT", '
            f'attend AS "ATTEND", track AS "TRACK" FROM ngvm.latest_assets WHERE tenant = {t} '
            "ORDER BY act DESC, attend DESC, name",
            "",
        ),
        0, 27, 14, 8,
    )  # fmt: skip
    b.add(
        table(
            "Detection sources (latest run)",
            'SELECT s.name AS "Source", s.findings AS "Findings", s.last_observation AS "Last observation" '
            f"FROM ngvm.sources s JOIN ngvm.latest_runs r USING (run_id) WHERE r.tenant = {t} ORDER BY 1",
            "",
        ),
        14, 27, 10, 8,
    )  # fmt: skip
    board = dashboard(
        "NGVM — overview of a client",
        "ngvm-decisions",
        b.panels,
        [
            query_var(
                "tenant",
                "Client",
                "SELECT tenant AS __value, tenant_name AS __text FROM ngvm.latest_runs ORDER BY tenant_name",
                multi=False,
                all_=False,
            )
        ],
        ["stat", "table", "timeseries", "barchart"],
    )
    board["time"] = {"from": "now-30d", "to": "now"}
    return board


# -- remediation (v0.18.1) ------------------------------------------------------------------------
CLOSURES = "ngvm.finding_closures"
IN_RANGE = f"tenant = ANY ({TENANTS}) AND $__timeFilter(closed_at)"


def in_range(alias: str) -> str:
    """IN_RANGE on the columns of `alias`."""
    return f"{alias}.tenant = ANY ({TENANTS}) AND $__timeFilter({alias}.closed_at)"


def remediation_dashboard() -> dict:
    """What was fixed and how fast: findings gone from a run while their asset was scanned again by
    the source that had seen them (ngvm.finding_closures), and the assets whose scans are missing."""
    b = Board()

    def stat(title: str, sql: str, x: int, color: str, unit: str = "none", desc: str = "") -> None:
        b.add(
            {
                "type": "stat",
                "title": title,
                "description": desc,
                "targets": [target(sql)],
                "options": {
                    "colorMode": "background",
                    "graphMode": "none",
                    "reduceOptions": {"calcs": ["lastNotNull"]},
                },
                "fieldConfig": {
                    "defaults": {"unit": unit, "decimals": 0 if unit == "none" else 1,
                                 "color": {"mode": "fixed", "fixedColor": color}},
                    "overrides": [],
                },
            },
            x, 0, 4, 4,
        )  # fmt: skip

    stat(
        "Fixed findings",
        f"SELECT count(*) AS value FROM {CLOSURES} WHERE {IN_RANGE} AND outcome = 'fixed'",
        0, "green",
        desc="Findings gone from a run while their asset was scanned again by the source that had seen them "
        "(dashboard time range).",
    )  # fmt: skip
    stat(
        "Mean days to fix an ACT",
        f"SELECT avg(days_open) AS value FROM {CLOSURES} WHERE {IN_RANGE} AND outcome = 'fixed' AND level = 'ACT'",
        4, "blue", unit="d",
        desc="From the first observation of the finding to the run that saw it fixed.",
    )  # fmt: skip
    stat(
        "Fixed within the BOD 26-04 due date",
        f"SELECT 100.0 * avg(CASE WHEN within_due THEN 1 ELSE 0 END) AS value FROM {CLOSURES} "
        f"WHERE {IN_RANGE} AND outcome = 'fixed' AND level IN ('ACT', 'ATTEND') AND within_due IS NOT NULL",
        8, "purple", unit="percent",
        desc="Share of the ACT and ATTEND findings fixed on or before their due date.",
    )  # fmt: skip
    stat(
        "Gone without a new scan",
        f"SELECT count(*) AS value FROM {CLOSURES} WHERE {IN_RANGE} AND outcome = 'unverified'",
        12, "orange",
        desc="Findings gone from a run while their asset was not scanned again by the source that had seen "
        "them: not known to be fixed.",
    )  # fmt: skip
    stat(
        "Assets not scanned for 7 days",
        f"SELECT count(*) AS value FROM ngvm.latest_asset_scans WHERE tenant = ANY ({TENANTS}) "
        "AND (last_scan IS NULL OR last_scan < generated_at - interval '7 days')",
        16, "dark-orange",
        desc="Assets of the latest run whose last scan is older than 7 days, or unknown.",
    )  # fmt: skip
    stat(
        "Reopened findings",
        f"SELECT count(*) AS value FROM {CLOSURES} c WHERE {in_range('c')} "
        "AND c.outcome = 'fixed' AND EXISTS (SELECT 1 FROM ngvm.decisions d JOIN ngvm.runs r USING (run_id) "
        "WHERE d.tenant = c.tenant AND d.finding_id = c.finding_id AND r.generated_at > c.closed_at)",
        20, "red",
        desc="Findings fixed in the time range and seen again in a later run.",
    )  # fmt: skip
    b.add(
        trend(
            "Fixed findings per day",
            "SELECT day::timestamptz AS time, "
            + ", ".join(f"count(*) FILTER (WHERE level = '{lv}') AS \"{lv}\"" for lv in LEVELS)
            + f" FROM {CLOSURES} WHERE {IN_RANGE} AND outcome = 'fixed' GROUP BY day ORDER BY day",
            "Findings fixed each day, per level.",
        ),
        0, 4, 14, 8,
    )  # fmt: skip
    b.add(
        table(
            "Time to fix per level",
            "SELECT l.level AS \"Level\", count(c.finding_id) AS \"Fixed\", "
            "round(avg(c.days_open), 1) AS \"Mean days\", "
            "percentile_cont(0.5) WITHIN GROUP (ORDER BY c.days_open) AS \"Median days\", "
            "round(100.0 * avg(CASE WHEN c.within_due THEN 1 WHEN c.within_due IS NOT NULL THEN 0 END), 1) "
            "AS \"Within due date (%)\"\n"
            "FROM (VALUES ('ACT', 1), ('ATTEND', 2), ('TRACK', 3)) l (level, o)\n"
            f"LEFT JOIN {CLOSURES} c ON c.level = l.level AND c.outcome = 'fixed' "
            f"AND {in_range('c')}\n"
            "GROUP BY l.level, l.o ORDER BY l.o",
            "Per level: findings fixed, mean and median days from first observation to fix, share fixed on "
            "time (no due date for TRACK).",
            [level_text("Level")],
        ),
        14, 4, 10, 8,
    )  # fmt: skip
    b.add(
        table(
            "Recently fixed",
            f"SELECT asset_name AS \"Asset\", cve AS \"CVE\", level AS \"Level\", first_seen AS \"First seen\", "
            f"day AS \"Fixed on\", days_open AS \"Days open\", within_due AS \"On time\", "
            f"priority AS \"Priority\", sla_due AS \"SLA due\", within_sla AS \"Within SLA\" FROM {CLOSURES} "
            f"WHERE {IN_RANGE} AND outcome = 'fixed' ORDER BY closed_at DESC, level_rank, cve LIMIT 500",
            "The findings fixed in the time range, most recent first.",
            [level_text("Level")],
        ),
        0, 12, 12, 10,
    )  # fmt: skip
    b.add(
        table(
            "Assets by last scan",
            "SELECT asset_name AS \"Asset\", last_scan AS \"Last scan\", "
            "(SELECT string_agg(k, ', ' ORDER BY k) FROM jsonb_object_keys(coalesce(scans, '{}'::jsonb)) k) "
            "AS \"Sources\", act AS \"ACT\", attend AS \"ATTEND\", track AS \"TRACK\" "
            f"FROM ngvm.latest_asset_scans WHERE tenant = ANY ({TENANTS}) ORDER BY last_scan NULLS FIRST, asset_name",
            "Every asset of the latest run, the least recently scanned first; an asset scanned clean shows "
            "no finding.",
        ),
        12, 12, 12, 10,
    )  # fmt: skip
    b.add(
        table(
            "Findings gone without a new scan",
            f"SELECT asset_name AS \"Asset\", cve AS \"CVE\", level AS \"Level\", day AS \"Gone on\" "
            f"FROM {CLOSURES} WHERE {IN_RANGE} AND outcome = 'unverified' "
            "ORDER BY closed_at DESC, level_rank LIMIT 500",
            "Findings gone while their asset was not scanned again: check the scans of these assets.",
            [level_text("Level")],
        ),
        0, 22, 24, 8,
    )  # fmt: skip
    board = dashboard(
        "NGVM — remediation",
        "ngvm-remediation",
        b.panels,
        [SNAPSHOT_VARS[0]],
        ["stat", "table", "timeseries"],
    )
    board["time"] = {"from": "now-30d", "to": "now"}
    return board


# -- priorities and SLA of the client (v0.21.0, HLD D19) ------------------------------------------
LATEST_FACTS = (
    "ngvm.decision_facts f WHERE f.run_id IN (SELECT run_id FROM ngvm.latest_runs WHERE tenant = ANY (" + TENANTS + "))"
)


def sla_dashboard() -> dict:
    """The client's priorities and SLA: the open decisions per priority of each client's latest run, those
    past their SLA due date, and the findings fixed within it, the BOD 26-04 due date beside it."""
    b = Board()

    def stat(title: str, sql: str, x: int, color: str, unit: str = "none", desc: str = "") -> None:
        b.add(
            {
                "type": "stat",
                "title": title,
                "description": desc,
                "targets": [target(sql)],
                "options": {
                    "colorMode": "background",
                    "graphMode": "none",
                    "reduceOptions": {"calcs": ["lastNotNull"]},
                },
                "fieldConfig": {
                    "defaults": {"unit": unit, "decimals": 0 if unit == "none" else 1,
                                 "color": {"mode": "fixed", "fixedColor": color}},
                    "overrides": [],
                },
            },
            x, 0, 4, 4,
        )  # fmt: skip

    stat(
        "Open with a priority",
        f"SELECT count(*) AS value FROM {LATEST_FACTS} AND f.priority IS NOT NULL",
        0, "blue",
        desc="Decisions of the latest run in a priority of the client's SLA.",
    )  # fmt: skip
    stat(
        "Past their SLA due date",
        f"SELECT count(*) AS value FROM {LATEST_FACTS} AND f.sla_status = 'overdue'",
        4, "red",
        desc="Decisions of the latest run past the due date of their priority.",
    )  # fmt: skip
    stat(
        "SLA due within 7 days",
        f"SELECT count(*) AS value FROM {LATEST_FACTS} AND f.sla_due BETWEEN f.day AND f.day + 7",
        8, "orange",
        desc="Decisions of the latest run whose SLA due date is within the next 7 days.",
    )  # fmt: skip
    stat(
        "Fixed within the SLA",
        f"SELECT 100.0 * avg(CASE WHEN within_sla THEN 1 ELSE 0 END) AS value FROM {CLOSURES} "
        f"WHERE {IN_RANGE} AND outcome = 'fixed' AND within_sla IS NOT NULL",
        12, "green", unit="percent",
        desc="Share of the findings with a priority fixed on or before their SLA due date (dashboard time range).",
    )  # fmt: skip
    stat(
        "Same findings within BOD 26-04",
        f"SELECT 100.0 * avg(CASE WHEN within_due THEN 1 ELSE 0 END) AS value FROM {CLOSURES} "
        f"WHERE {IN_RANGE} AND outcome = 'fixed' AND within_sla IS NOT NULL AND within_due IS NOT NULL",
        16, "purple", unit="percent",
        desc="The same findings against their BOD 26-04 due date, for comparison.",
    )  # fmt: skip
    stat(
        "ACT and ATTEND in no priority",
        f"SELECT count(*) AS value FROM {LATEST_FACTS} AND f.priority IS NULL AND f.level IN ('ACT', 'ATTEND') "
        "AND EXISTS (SELECT 1 FROM ngvm.runs x WHERE x.run_id = f.run_id AND x.sla_overdue IS NOT NULL)",
        20, "dark-orange",
        desc="Decisions to remediate that no rule of the client's SLA sorts: their BOD 26-04 due date applies.",
    )  # fmt: skip
    b.add(
        table(
            "By priority",
            "WITH o AS (SELECT f.priority, min(f.priority_rank) AS rk, count(*) AS n, "
            "count(*) FILTER (WHERE f.sla_status = 'overdue') AS late, "
            "count(*) FILTER (WHERE f.sla_due BETWEEN f.day AND f.day + 7) AS soon "
            f"FROM {LATEST_FACTS} AND f.priority IS NOT NULL GROUP BY f.priority),\n"
            "c AS (SELECT priority, min(priority_rank) AS rk, count(*) AS n, "
            "round(100.0 * avg(CASE WHEN within_sla THEN 1 ELSE 0 END), 1) AS pct, round(avg(days_open), 1) AS d "
            f"FROM {CLOSURES} WHERE {IN_RANGE} AND outcome = 'fixed' AND priority IS NOT NULL GROUP BY priority)\n"
            "SELECT priority AS \"Priority\", coalesce(o.n, 0) AS \"Open\", coalesce(o.late, 0) AS \"Overdue\", "
            "coalesce(o.soon, 0) AS \"Due within 7 days\", coalesce(c.n, 0) AS \"Fixed\", "
            "c.pct AS \"Fixed within the SLA (%)\", c.d AS \"Mean days\"\n"
            "FROM o FULL JOIN c USING (priority) ORDER BY coalesce(o.rk, c.rk), priority",
            "Per priority: open decisions of the latest run, past their SLA due date, due within 7 days; findings "
            "fixed in the time range, the share fixed on time and the mean days from the first observation.",
        ),
        0, 4, 12, 8,
    )  # fmt: skip
    b.add(
        {
            "type": "timeseries",
            "title": "Past their SLA due date per day",
            "description": "Each day's latest run: decisions past their SLA due date and due within 7 days.",
            "targets": [
                target(
                    "SELECT x.generated_at::date::timestamptz AS time, sum(x.sla_overdue) AS \"Overdue\", "
                    "sum(x.sla_due_soon) AS \"Due within 7 days\" FROM " + day_runs() + " JOIN ngvm.runs x "
                    "USING (run_id) WHERE x.sla_overdue IS NOT NULL GROUP BY 1 ORDER BY 1",
                    "time_series",
                )
            ],
            "fieldConfig": {
                "defaults": {"custom": {"drawStyle": "line", "lineWidth": 2, "pointSize": 5, "showPoints": "always"}},
                "overrides": [_color("Overdue", "red"), _color("Due within 7 days", "orange")],
            },
            "options": {"legend": {"displayMode": "list", "placement": "bottom"}, "tooltip": {"mode": "multi"}},
        },
        12, 4, 12, 8,
    )  # fmt: skip
    b.add(
        table(
            "Overdue decisions",
            "SELECT f.asset_name AS \"Asset\", f.cve AS \"CVE\", f.level AS \"Level\", f.priority AS \"Priority\", "
            "f.sla_due AS \"SLA due\", (f.day - f.sla_due) AS \"Days late\", f.sla_since AS \"In priority since\", "
            "f.due_date AS \"BOD 26-04 due\", f.kev_label AS \"KEV\", f.title AS \"Description\" "
            f"FROM {LATEST_FACTS} AND f.sla_status = 'overdue' "
            "ORDER BY f.sla_due, f.priority_rank, f.level_rank, f.cve LIMIT 1000",
            "Decisions of the latest run past their SLA due date, the oldest due date first.",
            [level_text("Level")],
        ),
        0, 12, 24, 10,
    )  # fmt: skip
    b.add(
        table(
            "Due within 7 days",
            "SELECT f.asset_name AS \"Asset\", f.cve AS \"CVE\", f.level AS \"Level\", f.priority AS \"Priority\", "
            "f.sla_due AS \"SLA due\", f.due_date AS \"BOD 26-04 due\", f.kev_label AS \"KEV\", "
            "f.title AS \"Description\" "
            f"FROM {LATEST_FACTS} AND f.sla_due BETWEEN f.day AND f.day + 7 "
            "ORDER BY f.sla_due, f.priority_rank, f.level_rank, f.cve LIMIT 1000",
            "Decisions of the latest run whose SLA due date is within the next 7 days.",
            [level_text("Level")],
        ),
        0, 22, 24, 8,
    )  # fmt: skip
    # v0.22.2: when the fix happened, not when a run saw it (finding_closures.fix_status).
    b.add(
        table(
            "Fixes against the SLA, when they happened",
            "SELECT fix_status AS \"Status\", count(*) AS \"Findings\" "
            f"FROM {CLOSURES} WHERE {IN_RANGE} AND outcome = 'fixed' AND fix_status IS NOT NULL "
            "GROUP BY fix_status ORDER BY CASE fix_status WHEN 'met (observed)' THEN 1 "
            "WHEN 'met (declared, verified)' THEN 2 WHEN 'to verify' THEN 3 ELSE 4 END",
            "Findings fixed in the time range, against their deadline (SLA due date, else BOD 26-04), by when the "
            "fix happened: between the last scan that still saw the flaw and the first that did not. Met "
            "(observed): that scan is on time; missed: the flaw was still seen after the deadline; met "
            "(declared, verified): the date the team declared in the ITSM lies in that interval and on time (after "
            "it: missed); to verify: none of these.",
        ),
        0, 30, 8, 8,
    )  # fmt: skip
    b.add(
        table(
            "Fixes missed or to verify",
            "SELECT asset_name AS \"Asset\", cve AS \"CVE\", priority AS \"Priority\", fix_status AS \"Status\", "
            "deadline AS \"Deadline\", last_vulnerable AS \"Last seen vulnerable\", "
            "first_clean AS \"First clean scan\", declared_at AS \"Declared in the ITSM\" "
            f"FROM {CLOSURES} WHERE {IN_RANGE} AND outcome = 'fixed' AND fix_status IN ('missed', 'to verify') "
            "ORDER BY deadline, asset_name, cve LIMIT 1000",
            "The fixes of the time range that missed their deadline, or whose interval straddles it without a "
            "declared date to place them: the scans before and after, and the date declared in the ITSM.",
        ),
        8, 30, 16, 8,
    )  # fmt: skip
    board = dashboard(
        "NGVM — priorities and SLA",
        "ngvm-sla",
        b.panels,
        [SNAPSHOT_VARS[0]],
        ["stat", "table", "timeseries"],
    )
    board["time"] = {"from": "now-30d", "to": "now"}
    return board


# -- assets and scan coverage (v0.19.0) -----------------------------------------------------------
COVERAGE = "ngvm.latest_coverage"
IN_TENANT = f"tenant = ANY ({TENANTS})"
# Means of detection shown as columns, with the last date each saw the asset; any other source is
# listed in "Other means" (an EDR, a new scanner) until it gets its own column.
MEANS = (("openvas", "OpenVAS"), ("trivy", "Trivy"), ("dnf-updateinfo", "dnf"), ("external-scan", "External scan"))
STATE_COLORS = (
    ("not-in-cmdb", "purple"),
    ("retired-but-alive", "dark-red"),
    ("never-scanned", "red"),
    ("stale", "orange"),
    ("partial", "yellow"),
    ("not-scannable", "blue"),
    ("not-expected", "text"),
    ("covered", "green"),
)


def state_text(name: str) -> dict:
    """Colour the text of a coverage state column."""
    return {
        "matcher": {"id": "byName", "options": name},
        "properties": [
            {"id": "custom.cellOptions", "value": {"type": "color-text"}},
            {
                "id": "mappings",
                "value": [
                    {"type": "value", "options": {state: {"color": color, "index": i}}}
                    for i, (state, color) in enumerate(STATE_COLORS)
                ],
            },
        ],
    }


def coverage_dashboard() -> dict:
    """What exists (the CMDB), what was scanned, by which means and when (ngvm.latest_coverage)."""
    b = Board()

    def stat(title: str, sql: str, x: int, color: str, desc: str, unit: str = "none") -> None:
        b.add(
            {
                "type": "stat",
                "title": title,
                "description": desc,
                "targets": [target(sql)],
                "options": {
                    "colorMode": "background",
                    "graphMode": "none",
                    "reduceOptions": {"calcs": ["lastNotNull"]},
                },
                "fieldConfig": {
                    "defaults": {"unit": unit, "decimals": 0, "color": {"mode": "fixed", "fixedColor": color}},
                    "overrides": [],
                },
            },
            x, 0, 3, 4,
        )  # fmt: skip

    def count(state: str) -> str:
        return f"SELECT count(*) AS value FROM {COVERAGE} WHERE {IN_TENANT} AND state = '{state}'"

    stat(
        "Covered",
        f"SELECT 100.0 * count(*) FILTER (WHERE state = 'covered') / nullif(count(*) FILTER (WHERE in_production), 0)"
        f" AS value FROM {COVERAGE} WHERE {IN_TENANT}",
        0, "green",
        "Share of the assets in production in the CMDB that every expected means of detection saw within the "
        "tenant's stale_days (latest run).",
        unit="percent",
    )  # fmt: skip
    stat(
        "In production",
        f"SELECT count(*) AS value FROM {COVERAGE} WHERE {IN_TENANT} AND in_production",
        3, "blue",
        "Assets the CMDB expects to be scanned (in production), or every host when the run has no CMDB.",
    )  # fmt: skip
    stat("Never scanned", count("never-scanned"), 6, "red", "In production, never seen by a scan.")
    stat("Stale", count("stale"), 9, "orange", "In production, last scan older than the tenant's stale_days.")
    stat(
        "Partial", count("partial"), 12, "yellow",
        "In production, scanned lately, but a means of detection its class expects is missing.",
    )  # fmt: skip
    stat("Not in the CMDB", count("not-in-cmdb"), 15, "purple", "Scanned, but no configuration item of the CMDB.")
    stat(
        "Retired but alive", count("retired-but-alive"), 18, "dark-red",
        "Obsolete or in stock in the CMDB, but still seen by a scan.",
    )  # fmt: skip
    stat("Not scannable", count("not-scannable"), 21, "text", "In production, with no address nor host name.")
    means = ", ".join(f"(scans ->> '{code}')::timestamptz AS \"{label}\"" for code, label in MEANS)
    known = ", ".join(f"'{code}'" for code, _ in MEANS)
    b.add(
        table(
            "Assets and their means of detection",
            f"SELECT asset_name AS \"Asset\", cmdb_class AS \"Class\", cmdb_status AS \"CMDB status\", "
            f"criticality AS \"Criticality\", state AS \"Coverage\", "
            "array_to_string(missing, ', ') AS \"Missing\", "
            f"{means}, "
            "(SELECT string_agg(k, ', ' ORDER BY k) FROM jsonb_object_keys(coalesce(scans, '{}'::jsonb)) k "
            f"WHERE k NOT IN ({known})) AS \"Other means\", "
            "days_since_scan AS \"Days since scan\", owner AS \"Owner\" "
            f"FROM {COVERAGE} WHERE {IN_TENANT} AND state = ANY (ARRAY[${{state:sqlstring}}]::text[]) "
            "ORDER BY state_rank, criticality, asset_name",
            "Every host of the latest run: its configuration item, its coverage, the means missing, and for "
            "each means of detection the date it last saw the asset.",
            [state_text("Coverage")],
        ),
        0, 4, 24, 12,
    )  # fmt: skip
    b.add(
        table(
            "Coverage per class",
            "SELECT cmdb_class AS \"Class\", count(*) AS \"Assets\", "
            + ", ".join(f"count(*) FILTER (WHERE state = '{st}') AS \"{st}\"" for st, _ in STATE_COLORS)
            + f" FROM {COVERAGE} WHERE {IN_TENANT} GROUP BY cmdb_class ORDER BY count(*) DESC, cmdb_class",
            "Per CMDB class, the assets in each coverage state.",
        ),
        0, 16, 14, 8,
    )  # fmt: skip
    b.add(
        trend(
            "Covered share, run after run",
            "SELECT generated_at AS time, 100.0 * covered_assets / nullif(expected_assets, 0) AS \"Covered\" "
            f"FROM ngvm.runs WHERE {IN_TENANT} AND expected_assets IS NOT NULL AND $__timeFilter(generated_at) "
            "ORDER BY generated_at",
            "Share of the assets in production that are covered, at each run (dashboard time range).",
        ),
        14, 16, 10, 8,
    )  # fmt: skip
    board = dashboard(
        "NGVM — assets and scan coverage",
        "ngvm-coverage",
        b.panels,
        [
            SNAPSHOT_VARS[0],
            custom_var(
                "state",
                "Coverage",
                tuple(st for st, _ in STATE_COLORS),
                desc="States of the coverage shown in the table",
            ),
        ],
        ["stat", "table", "timeseries"],
    )
    board["time"] = {"from": "now-30d", "to": "now"}
    return board


# -- French version (v0.17.3, HLD D16) ------------------------------------------------------------
# The dashboards are built in English, then translated here by code: titles, descriptions, labels,
# column names (SQL aliases) and the overrides that match them. Codes (ACT, CVE, EPSS, KEV…) and the
# values the queries compare stay as they are. A string with no translation fails the build.
FR_TEXT = {
    "": "",
    # priorities and SLA (v0.21.0)
    "NGVM — priorities and SLA": "NGVM — priorités et SLA",
    "ACT and ATTEND in no priority": "ACT et ATTEND sans priorité",
    "By priority": "Par priorité",
    "Decisions of the latest run in a priority of the client's SLA.": "Décisions du dernier run dans une priorité du "
    "SLA du client.",
    "Decisions of the latest run past the due date of their priority.": "Décisions du dernier run dont l'échéance de "
    "leur priorité est dépassée.",
    "Decisions of the latest run past their SLA due date, the oldest due date first.": "Décisions du dernier run dont "
    "l'échéance SLA est dépassée, la plus ancienne échéance d'abord.",
    "Decisions of the latest run whose SLA due date is within the next 7 days.": "Décisions du dernier run dont "
    "l'échéance SLA tombe dans les 7 prochains jours.",
    "Decisions to remediate that no rule of the client's SLA sorts: their BOD 26-04 "
    "due date applies.": "Décisions à corriger qu'aucune règle du SLA du client ne classe : leur échéance BOD 26-04 "
    "s'applique.",
    "Each day's latest run: decisions past their SLA due date and due within 7 days.": "Dernier run de chaque jour : "
    "décisions dont l'échéance SLA est dépassée, et échéance sous 7 jours.",
    "Fixed within the SLA": "Corrigés dans le SLA",
    "Fixes against the SLA, when they happened": "Corrections face au SLA, à leur date réelle",
    "Fixes missed or to verify": "Corrections hors délai ou à vérifier",
    "Findings fixed in the time range, against their deadline (SLA due date, else BOD 26-04), by when the "
    "fix happened: between the last scan that still saw the flaw and the first that did not. Met "
    "(observed): that scan is on time; missed: the flaw was still seen after the deadline; met "
    "(declared, verified): the date the team declared in the ITSM lies in that interval and on time (after "
    "it: missed); to verify: none of these.": "Constats corrigés "
    "dans la période, face à leur échéance (SLA, sinon BOD 26-04), selon la date réelle "
    "de la correction : entre le dernier scan qui voyait encore la faille et le premier qui ne la voyait "
    "plus. Met (observed) : ce scan est dans les temps ; missed : la faille était encore vue après "
    "l'échéance ; met (declared, verified) : la date déclarée dans l'ITSM tombe dans cet intervalle et "
    "dans les temps (après : missed) ; to verify : aucun de ces cas.",
    "The fixes of the time range that missed their deadline, or whose interval straddles it without a "
    "declared date to place them: the scans before and after, and the date declared in the ITSM.": "Les "
    "corrections de la période hors délai, ou dont l'intervalle chevauche l'échéance sans date déclarée pour "
    "les situer : les scans avant et après, et la date déclarée dans l'ITSM.",
    "Open with a priority": "Ouvertes avec une priorité",
    "Overdue decisions": "Décisions en retard",
    "Past their SLA due date": "Échéance SLA dépassée",
    "Past their SLA due date per day": "Échéance SLA dépassée par jour",
    "Per priority: open decisions of the latest run, past their SLA due date, due "
    "within 7 days; findings fixed in the time range, the share fixed on time and the"
    " mean days from the first observation.": "Par priorité : décisions ouvertes du dernier run, échéance SLA "
    "dépassée, échéance sous 7 jours ; constats corrigés dans la période, la part corrigée à temps et le "
    "nombre moyen de jours depuis la première observation.",
    "SLA due within 7 days": "Échéance SLA sous 7 jours",
    "Same findings within BOD 26-04": "Mêmes constats dans la BOD 26-04",
    "Share of the findings with a priority fixed on or before their SLA due date "
    "(dashboard time range).": "Part des constats avec une priorité corrigés au plus tard à leur échéance SLA (période"
    " du tableau de bord).",
    "The same findings against their BOD 26-04 due date, for comparison.": "Les mêmes constats rapportés à leur "
    "échéance BOD 26-04, pour comparaison.",
    "NGVM": "NGVM",
    "NGVM — overview of a client": "NGVM — vue d'ensemble d'un client",
    "NGVM — which CVEs to fix first": "NGVM — quelles CVE corriger d'abord",
    "NGVM — which assets to fix first": "NGVM — quels actifs corriger d'abord",
    "NGVM reporting database": "Base de restitution NGVM",
    "ACT": "ACT",
    "ATTEND": "ATTEND",
    "TRACK": "TRACK",
    "ACT exposures": "Expositions ACT",
    "ACT and ATTEND findings past their BOD 26-04 due date on the snapshot day. Arrow: change since the "
    "compared snapshot.": "Constats ACT et ATTEND dont l'échéance BOD 26-04 est dépassée le jour de l'instantané. "
    "Flèche : évolution depuis l'instantané comparé.",
    "ACT and ATTEND past their BOD 26-04 due date": "ACT et ATTEND dont l'échéance BOD 26-04 est dépassée",
    "All": "Tous",
    "Assets": "Actifs",
    "Assets concerned": "Actifs concernés",
    "Assets to fix first": "Actifs à corriger d'abord",
    "Assets of the snapshot, most urgent first: findings to fix now, known exploited, overdue. ACT change: since "
    "the compared snapshot.": "Actifs de l'instantané, les plus urgents d'abord : constats à corriger maintenant, "
    "exploités, en retard. Évolution ACT : depuis l'instantané comparé.",
    "Distinct CVEs of the snapshot, most urgent first: decision, known exploitation, EPSS, CVSS. Since: new since "
    "the compared snapshot, or the decision it had then.": "CVE distinctes de l'instantané, les plus urgentes "
    "d'abord : décision, exploitation connue, EPSS, CVSS. Depuis : nouvelle depuis l'instantané comparé, ou la "
    "décision qu'elle avait alors.",
    "Assets with ACT": "Actifs avec un ACT",
    "Assets carrying a finding to fix now. Arrow: change since the compared snapshot.": "Actifs portant un "
    "constat à corriger maintenant. Flèche : évolution depuis l'instantané comparé.",
    "Assets with at least one finding. Arrow: change since the compared snapshot.": "Actifs avec au moins un "
    "constat. Flèche : évolution depuis l'instantané comparé.",
    "CPE part of the vulnerable product: application, os, hardware": "Partie CPE du produit vulnérable : "
    "application, système, matériel",
    "CVE record": "Fiche CVE",
    "CVEs decided ACT": "CVE décidées ACT",
    "CVEs listed in CISA KEV. Arrow: change since the compared snapshot.": "CVE inscrites au catalogue CISA KEV. "
    "Flèche : évolution depuis l'instantané comparé.",
    "CVEs to fix first": "CVE à corriger d'abord",
    "CVEs to fix now somewhere. Arrow: change since the compared snapshot.": "CVE à corriger maintenant sur au "
    "moins un actif. Flèche : évolution depuis l'instantané comparé.",
    "CVEs with an exploitation probability of 10 % or more (EPSS, 30 days). Arrow: change since the compared "
    "snapshot.": "CVE dont la probabilité d'exploitation est de 10 % ou plus (EPSS, 30 jours). Flèche : évolution "
    "depuis l'instantané comparé.",
    "Client": "Client",
    "Compared with": "Comparé à",
    "Decisions resting on an input to confirm": "Décisions reposant sur une donnée à confirmer",
    "Decisions to act on (ACT, ATTEND)": "Décisions à traiter (ACT, ATTEND)",
    "Detection sources (latest run)": "Sources de détection (dernier run)",
    "Detection sources that observed the finding": "Sources de détection qui ont observé le constat",
    "Distinct CVEs": "CVE distinctes",
    "Distinct CVEs per decision, day after day": "CVE distinctes par décision, jour après jour",
    "Distinct CVEs of the snapshot per decision (most urgent finding) and CVSS rating.": "CVE distinctes de "
    "l'instantané par décision (constat le plus urgent) et sévérité CVSS.",
    "Distinct CVEs of the snapshot per vulnerable product, most urgent first.": "CVE distinctes de l'instantané "
    "par produit vulnérable, les plus urgentes d'abord.",
    "Distinct vulnerabilities of the snapshot. Arrow: change since the compared snapshot.": "Vulnérabilités "
    "distinctes de l'instantané. Flèche : évolution depuis l'instantané comparé.",
    "Due within 7 days": "Échéance sous 7 jours",
    "EPSS band": "Tranche EPSS",
    "EPSS ≥ 10 %": "EPSS ≥ 10 %",
    "Each client's latest run on or before this day": "Dernier run de chaque client à cette date ou avant",
    "Each day: the CVEs of each client's latest run that day (dashboard time range).": "Chaque jour : les CVE du "
    "dernier run de chaque client ce jour-là (période du tableau de bord).",
    "Each day: the findings of each client's latest run that day (dashboard time range).": "Chaque jour : les "
    "constats du dernier run de chaque client ce jour-là (période du tableau de bord).",
    "Earlier snapshot the counters are compared with": "Instantané antérieur auquel les compteurs sont comparés",
    "Exposure gaps": "Écarts d'exposition",
    "Exposures": "Expositions",
    "Exposures per decision, day after day": "Expositions par décision, jour après jour",
    "Exposures per zone and exposure": "Expositions par zone et exposition",
    "Exposures the client profile does not describe": "Expositions que le profil client ne décrit pas",
    "Findings (asset × CVE) of the KEV CVEs. Arrow: change since the compared snapshot.": "Constats (actif × CVE) "
    "des CVE KEV. Flèche : évolution depuis l'instantané comparé.",
    "Findings (asset × CVE) of the snapshot. Arrow: change since the compared snapshot.": "Constats (actif × CVE) "
    "de l'instantané. Flèche : évolution depuis l'instantané comparé.",
    "Findings of a CVE in CISA KEV. Arrow: change since the compared snapshot.": "Constats d'une CVE inscrite au "
    "catalogue CISA KEV. Flèche : évolution depuis l'instantané comparé.",
    "Findings of a CVE with an exploitation probability of 10 % or more (EPSS, 30 days). Arrow: change since the "
    "compared snapshot.": "Constats d'une CVE dont la probabilité d'exploitation est de 10 % ou plus (EPSS, "
    "30 jours). Flèche : évolution depuis l'instantané comparé.",
    "Findings of the snapshot per decision and CVSS rating.": "Constats de l'instantané par décision et sévérité CVSS.",
    "Findings of the snapshot per zone (client label) and SSVC system exposure.": "Constats de l'instantané par "
    "zone (libellé du client) et exposition du système (SSVC).",
    "Findings per exposure (latest run)": "Constats par exposition (dernier run)",
    "Findings per level, run after run": "Constats par niveau, run après run",
    "Findings to fix now (latest run)": "Constats à corriger maintenant (dernier run)",
    "Findings to fix now. Arrow: change since the compared snapshot.": "Constats à corriger maintenant. Flèche : "
    "évolution depuis l'instantané comparé.",
    "Findings to fix soon": "Constats à corriger bientôt",
    "Findings to follow": "Constats à suivre",
    "Fix available": "Correctif disponible",
    "Hosts the external scan reaches that the client profile does not describe": "Hôtes atteints par le scan "
    "externe que le profil client ne décrit pas",
    "KEV CVEs": "CVE KEV",
    "KEV exposures": "Expositions KEV",
    "Known exploited (KEV)": "Exploitée (KEV)",
    "Last run": "Dernier run",
    "Overdue": "En retard",
    "PostgreSQL data source of the reporting database": "Source de données PostgreSQL de la base de restitution",
    "Product type": "Type de produit",
    "Products with the most CVEs": "Produits avec le plus de CVE",
    "SSVC decision": "Décision SSVC",
    "SSVC decision × severity — CVEs": "Décision SSVC × sévérité — CVE",
    "SSVC decision × severity — exposures": "Décision SSVC × sévérité — expositions",
    "Scanner": "Scanner",
    "Severity (CVSS)": "Sévérité (CVSS)",
    "Share of CVEs for which a fixed version or a patch is known. Arrow: change since the compared snapshot.": "Part "
    "des CVE pour lesquelles une version corrigée ou un correctif est connu. Flèche : évolution depuis "
    "l'instantané comparé.",
    "Share of findings for which a fixed version or a patch is known. Arrow: change since the compared "
    "snapshot.": "Part des constats pour lesquels une version corrigée ou un correctif est connu. Flèche : "
    "évolution depuis l'instantané comparé.",
    "Snapshot": "Instantané",
    "The same CVEs, limited to those listed in CISA KEV.": "Les mêmes CVE, limitées à celles du catalogue CISA KEV.",
    "The same findings, limited to CVEs listed in CISA KEV.": "Les mêmes constats, limités aux CVE du catalogue "
    "CISA KEV.",
    "To review": "À revoir",
    "NGVM — remediation": "NGVM — remédiation",
    "Fixed findings": "Constats corrigés",
    "Findings gone from a run while their asset was scanned again by the source that had seen them "
    "(dashboard time range).": "Constats disparus d'un run alors que leur actif a été scanné à nouveau par la "
    "source qui les avait vus (période du tableau de bord).",
    "Mean days to fix an ACT": "Délai moyen de correction d'un ACT",
    "From the first observation of the finding to the run that saw it fixed.": "De la première observation du "
    "constat au run qui l'a vu corrigé.",
    "Fixed within the BOD 26-04 due date": "Corrigés dans l'échéance BOD 26-04",
    "Share of the ACT and ATTEND findings fixed on or before their due date.": "Part des constats ACT et ATTEND "
    "corrigés au plus tard à leur échéance.",
    "Gone without a new scan": "Disparus sans nouveau scan",
    "Findings gone without a new scan": "Constats disparus sans nouveau scan",
    "Findings gone from a run while their asset was not scanned again by the source that had seen them: not "
    "known to be fixed.": "Constats disparus d'un run alors que leur actif n'a pas été scanné à nouveau par la "
    "source qui les avait vus : correction non établie.",
    "Assets not scanned for 7 days": "Actifs non scannés depuis 7 jours",
    "Assets of the latest run whose last scan is older than 7 days, or unknown.": "Actifs du dernier run dont le "
    "dernier scan date de plus de 7 jours, ou est inconnu.",
    "Reopened findings": "Constats réouverts",
    "Findings fixed in the time range and seen again in a later run.": "Constats corrigés sur la période et revus "
    "dans un run ultérieur.",
    "Fixed findings per day": "Constats corrigés par jour",
    "Findings fixed each day, per level.": "Constats corrigés chaque jour, par niveau.",
    "Time to fix per level": "Délai de correction par niveau",
    "Per level: findings fixed, mean and median days from first observation to fix, share fixed on time (no due "
    "date for TRACK).": "Par niveau : constats corrigés, délais moyen et médian de la première observation à la "
    "correction, part corrigée dans l'échéance (pas d'échéance pour TRACK).",
    "Recently fixed": "Corrigés récemment",
    "The findings fixed in the time range, most recent first.": "Les constats corrigés sur la période, les plus "
    "récents d'abord.",
    "Assets by last scan": "Actifs par dernier scan",
    "Every asset of the latest run, the least recently scanned first; an asset scanned clean shows no "
    "finding.": "Tous les actifs du dernier run, les moins récemment scannés d'abord ; un actif scanné sans "
    "constat n'en montre aucun.",
    "Findings gone while their asset was not scanned again: check the scans of these assets.": "Constats "
    "disparus sans nouveau scan de leur actif : vérifier les scans de ces actifs.",
    "… of which known exploited (KEV)": "… dont exploitées (KEV)",
    "NGVM — assets and scan coverage": "NGVM — actifs et couverture des scans",
    "Covered": "Couverts",
    "Share of the assets in production in the CMDB that every expected means of detection saw within the "
    "tenant's stale_days (latest run).": "Part des actifs en production dans la CMDB que chaque moyen de "
    "détection attendu a vus dans le délai stale_days du client (dernier run).",
    "In production": "En production",
    "Assets the CMDB expects to be scanned (in production), or every host when the run has no CMDB.": "Actifs "
    "que la CMDB attend au scan (en production), ou tous les hôtes quand le run n'a pas de CMDB.",
    "Never scanned": "Jamais scannés",
    "In production, never seen by a scan.": "En production, jamais vus par un scan.",
    "Stale": "Scan trop ancien",
    "In production, last scan older than the tenant's stale_days.": "En production, dernier scan plus ancien que "
    "le délai stale_days du client.",
    "Partial": "Partiels",
    "In production, scanned lately, but a means of detection its class expects is missing.": "En production, "
    "scannés récemment, mais un moyen de détection attendu pour leur classe manque.",
    "Not in the CMDB": "Hors CMDB",
    "Scanned, but no configuration item of the CMDB.": "Scannés, mais sans élément de configuration dans la CMDB.",
    "Retired but alive": "Retirés mais vivants",
    "Obsolete or in stock in the CMDB, but still seen by a scan.": "Obsolètes ou en stock dans la CMDB, mais "
    "encore vus par un scan.",
    "Not scannable": "Non scannables",
    "In production, with no address nor host name.": "En production, sans adresse ni nom d'hôte.",
    "Assets and their means of detection": "Actifs et moyens de détection",
    "Every host of the latest run: its configuration item, its coverage, the means missing, and for each means "
    "of detection the date it last saw the asset.": "Chaque hôte du dernier run : son élément de configuration, "
    "sa couverture, les moyens manquants, et pour chaque moyen de détection la date à laquelle il a vu l'actif "
    "pour la dernière fois.",
    "Coverage per class": "Couverture par classe",
    "Per CMDB class, the assets in each coverage state.": "Par classe de la CMDB, les actifs dans chaque état de "
    "couverture.",
    "Covered share, run after run": "Part couverte, run après run",
    "Share of the assets in production that are covered, at each run (dashboard time range).": "Part des actifs "
    "en production couverts, à chaque run (période du tableau de bord).",
    "Coverage": "Couverture",
    "States of the coverage shown in the table": "États de couverture affichés dans le tableau",
}
FR_COLUMN = {
    # when the fix happened (v0.22.2)
    "Status": "Statut",
    "Deadline": "Échéance retenue",
    "Last seen vulnerable": "Vu vulnérable pour la dernière fois",
    "First clean scan": "Premier scan sans la faille",
    "Declared in the ITSM": "Déclaré dans l'ITSM",
    # priorities and SLA (v0.21.0)
    "BOD 26-04 due": "Échéance BOD 26-04",
    "Days late": "Jours de retard",
    "Description": "Description",
    "Due within 7 days": "Échéance sous 7 jours",
    "Fixed within the SLA (%)": "Corrigés dans le SLA (%)",
    "In priority since": "Dans la priorité depuis",
    "Open": "Ouvertes",
    "Priority": "Priorité",
    "SLA due": "Échéance SLA",
    "Within SLA": "Dans le SLA",
    "ACT": "ACT",
    "ATTEND": "ATTEND",
    "TRACK": "TRACK",
    "CVE": "CVE",
    "CVSS": "CVSS",
    "EPSS": "EPSS",
    "KEV": "KEV",
    "BOD 26-04": "BOD 26-04",
    "ACT change": "Évolution ACT",
    "Asset": "Actif",
    "Assets": "Actifs",
    "Client": "Client",
    "Critical": "Critique",
    "High": "Élevée",
    "Medium": "Moyenne",
    "Low": "Faible",
    "Unknown": "Inconnue",
    "Decision": "Décision",
    "Declared": "Déclarée",
    "Detail": "Détail",
    "Due": "Échéance",
    "Exposure": "Exposition",
    "Exposures": "Expositions",
    "Findings": "Constats",
    "Fix": "Correctif",
    "Gap": "Écart",
    "Last observation": "Dernière observation",
    "Level": "Niveau",
    "Max EPSS": "EPSS max.",
    "Overdue": "En retard",
    "Owner": "Responsable",
    "Product": "Produit",
    "Review": "À revoir",
    "SSVC decision": "Décision SSVC",
    "Severity": "Sévérité",
    "Since": "Depuis",
    "Source": "Source",
    "Vulnerability": "Vulnérabilité",
    "With a fix": "Avec correctif",
    "Zone": "Zone",
    "Zone · exposure": "Zone · exposition",
    "Fixed": "Corrigés",
    "Mean days": "Jours (moyenne)",
    "Median days": "Jours (médiane)",
    "Within due date (%)": "Dans l'échéance (%)",
    "First seen": "Première observation",
    "Fixed on": "Corrigé le",
    "Days open": "Jours ouvert",
    "On time": "Dans l'échéance",
    "Last scan": "Dernier scan",
    "Sources": "Sources",
    "Gone on": "Disparu le",
    "Class": "Classe",
    "CMDB status": "Statut CMDB",
    "Criticality": "Criticité",
    "Coverage": "Couverture",
    "Missing": "Manquants",
    "OpenVAS": "OpenVAS",
    "Trivy": "Trivy",
    "dnf": "dnf",
    "External scan": "Scan externe",
    "Other means": "Autres moyens",
    "Days since scan": "Jours depuis le scan",
    "Covered": "Couverts",
    "not-in-cmdb": "not-in-cmdb",
    "retired-but-alive": "retired-but-alive",
    "never-scanned": "never-scanned",
    "stale": "stale",
    "partial": "partial",
    "not-scannable": "not-scannable",
    "not-expected": "not-expected",
    "covered": "covered",
}
FR_CONTENT = (
    ("## Threats: which assets to fix first?", "## Menaces : quels actifs corriger d'abord ?"),
    ("## Threats: which CVEs to fix first?", "## Menaces : quelles CVE corriger d'abord ?"),
    ("Snapshot **", "Instantané **"),
    ("**, compared with **", "**, comparé à **"),
    ("** — clients: ", "** — clients : "),
    ("Counted in **exposures**: one vulnerability (CVE) on one asset.",
     "Compté en **expositions** : une vulnérabilité (CVE) sur un actif."),
    ("Counted in **distinct CVEs**; a CVE takes the most urgent decision among its findings.",
     "Compté en **CVE distinctes** ; une CVE prend la décision la plus urgente de ses constats."),
)  # fmt: skip
TEXT_KEYS = {"title", "description", "label", "text"}


def _fr_sql(sql: str) -> str:
    def alias(m: re.Match) -> str:
        return f'{m.group(1)}"{FR_COLUMN[m.group(2)]}"'

    return re.sub(r'(\b[Aa][Ss]\s+)"([^"]+)"', alias, sql)


def french(board: dict) -> dict:
    """The French version of an English dashboard: its own uid, translated texts and columns."""

    def walk(o, key: str | None = None):
        if isinstance(o, dict):
            if o.get("id") == "byName" and isinstance(o.get("options"), str):
                return {**o, "options": FR_COLUMN[o["options"]]}
            return {k: walk(v, k) for k, v in o.items()}
        if isinstance(o, list):
            return [walk(v, key) for v in o]
        if isinstance(o, str):
            if key == "rawSql":
                return _fr_sql(o)
            if key == "xField":
                return FR_COLUMN.get(o, o)  # a quoted alias is translated, a plain column is not
            if key == "content":
                for en, fr in FR_CONTENT:
                    o = o.replace(en, fr)
                return o
            if key in TEXT_KEYS:
                return FR_TEXT[o]
        return o

    out = walk(board)
    out["uid"] = board["uid"] + "-fr"
    out["tags"] = [*board.get("tags", []), "fr"]
    return out


# -- RSSI versions (D18, v0.20.0) -----------------------------------------------------------------
# The same dashboard with links "Remediate" to the page of the requests of pillar 4: a dashboard
# shows, NGVM acts. The address of the page is a constant asked at import (dispatch_url). Imported in
# a folder for the persons who may ask for remediation; the reading version stays as it is.
RSSI = {
    "remediation": ("Assets by last scan",),
    "coverage": ("Assets and their means of detection",),
    "sla": ("Overdue decisions", "Due within 7 days"),
}
RSSI_TEXT = {
    "en": {
        "suffix": " (requests for remediation)",
        "label": "Address of the page of the requests for remediation",
        "asset": "Ask for the remediation of this asset",
        "act": "Ask for the remediation of every ACT",
        "column": "Asset",
    },
    "fr": {
        "suffix": " (demandes de remédiation)",
        "label": "Adresse de la page des demandes de remédiation",
        "asset": "Demander la remédiation de cet actif",
        "act": "Demander la remédiation de tous les ACT",
        "column": "Actif",
    },
}


def rssi(board: dict, name: str, language: str) -> dict:
    """The RSSI version of a dashboard: links to the page of the requests, its own uid."""
    t = RSSI_TEXT[language]
    out = json.loads(json.dumps(board))
    out["uid"] = board["uid"] + "-rssi"
    out["title"] = board["title"] + t["suffix"]
    out["tags"] = [*board.get("tags", []), "rssi"]
    out["__inputs"].append(
        {
            "name": "VAR_DISPATCH_URL",
            "type": "constant",
            "label": t["label"],
            "value": "https://dispatch.example.org",
            "description": "https://<host of NGVM_DISPATCH_HOST>",
        }  # fmt: skip
    )
    out["templating"]["list"].append(
        {
            "name": "dispatch_url",
            "type": "constant",
            "hide": 2,
            "query": "${VAR_DISPATCH_URL}",
            "current": {"text": "${VAR_DISPATCH_URL}", "value": "${VAR_DISPATCH_URL}"},
            "options": [],
        }  # fmt: skip
    )
    out["links"].append(
        {
            "type": "link",
            "title": t["act"],
            "url": "${dispatch_url}/remediate?level=ACT",
            "targetBlank": True,
            "icon": "external link",
            "tooltip": t["act"],
            "asDropdown": False,
            "includeVars": False,
            "keepTime": False,
        }  # fmt: skip
    )
    titles = {FR_TEXT.get(x, x) if language == "fr" else x for x in RSSI[name]}
    for panel in out["panels"]:
        if panel.get("type") == "table" and panel.get("title") in titles:
            panel["fieldConfig"]["overrides"].append(
                link(t["column"], "${dispatch_url}/remediate?asset=${__value.raw:percentencode}", t["asset"])
            )
    return out


BUILDERS = {
    "overview": overview_dashboard,
    "assets": assets_dashboard,
    "cves": cves_dashboard,
    "remediation": remediation_dashboard,
    "coverage": coverage_dashboard,
    "sla": sla_dashboard,
}


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    for name, build in BUILDERS.items():
        board = build()
        versions = [("", board), (".fr", french(board))]
        if name in RSSI:
            versions += [(".rssi", rssi(board, name, "en")), (".rssi.fr", rssi(french(board), name, "fr"))]
        for suffix, data in versions:
            text = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
            for folder in (OUT, PORTAL):
                folder.mkdir(parents=True, exist_ok=True)
                path = folder / f"{name}{suffix}.json"
                path.write_text(text, encoding="utf-8")
                print(path)


if __name__ == "__main__":
    main()
