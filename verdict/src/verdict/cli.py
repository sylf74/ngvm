# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""`verdict`: pillar 3 commands.

verdict assets build …   consolidate the detection files of each client into its asset inventory
verdict run …            decide on the findings of each client, from the records and the asset inventory
verdict publish …        load reporting datasets into the reporting database (restitution)
verdict db …             administer the reporting database: `verdict db -h`
verdict grafana …        Grafana dashboards reading the reporting database: `verdict grafana -h`
verdict serve …          the decision service of one tenant: read API on its latest runs
verdict push …           push a run's triage to the decision service
verdict sla-state …      read the SLA state of the tenant's findings before a run (v0.21.0)
verdict tools …          tool server of the conversational search, on the decision service
verdict chat-retention … delete the analysts' chats older than the tenant's retention
"""

from __future__ import annotations

import argparse
import copy
import datetime as dt
import json
import os
import sys
import time
from pathlib import Path

from ngvm.config import describe_llm, load_settings
from ngvm.io import ExchangeError, read_assets, read_findings, read_records
from ngvm.llm import LlmClient
from ngvm.profile import ProfileError, load_profile

from . import downgrades, exceptions, priority
from .assets.coverage import read_coverage
from .assets.gaps import read_gaps, read_network
from .report import write_all
from .triage import Triage

UNDECIDED_WARN = 0.10  # v0.28.2: a share of findings without a record worth a WARN line

RESTITUTION = {"publish", "db", "grafana"}
ENGINES = ("files", "both")  # docs/lld/scale.md §10; `database` alone comes with the pages that read it
SERVICE = {"serve", "push", "sla-state", "tools", "chat-retention", "copilot"}


def main(argv: list[str] | None = None) -> int:
    args_in = list(sys.argv[1:] if argv is None else argv)
    if args_in[:1] in (["--version"], ["-V"]):  # v0.34.1
        from ngvm import __version__

        print(f"verdict {__version__}")
        return 0
    if args_in[:1] == ["assets"]:
        from .assets.cli import main as assets_main

        return assets_main(args_in[1:])
    if args_in[:1] and args_in[0] in RESTITUTION:
        from .restitution.cli import main as restitution_main

        return restitution_main(args_in)
    if args_in[:1] == ["exceptions"]:
        return _exceptions(args_in[1:])
    if args_in[:1] and args_in[0] in SERVICE:
        from .service.cli import main as service_main

        return service_main(args_in)
    parser = argparse.ArgumentParser(
        prog="verdict", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("assets", help="asset inventory: `verdict assets build -h`", add_help=False)
    sub.add_parser("exceptions", help="check the tenant's accepted risks: `verdict exceptions -h`", add_help=False)
    for name, text in (
        ("publish", "load reporting datasets into the reporting database"),
        ("db", "administer the reporting database"),
        ("grafana", "Grafana dashboards"),
        ("serve", "the decision service of one tenant"),
        ("push", "push a run's triage to the decision service"),
        ("sla-state", "read the SLA state of the tenant's findings before a run"),
        ("tools", "tool server of the conversational search"),
        ("chat-retention", "delete the analysts' chats older than the tenant's retention"),
    ):
        sub.add_parser(name, help=f"{text}: `verdict {name} -h`", add_help=False)  # fmt: skip
    r = sub.add_parser("run", help="triage the findings of one or more clients")
    r.add_argument("profiles", nargs="+", help="client profile YAML files")
    r.add_argument("--settings", default="config/settings.yaml")
    r.add_argument("--records", default="work/records.json", help="records file (via collect)")
    r.add_argument(
        "--assets",
        default="work/assets",
        help="asset inventory (verdict assets build): <client>/assets.json, findings.json",
    )
    r.add_argument("--out", default="output")
    r.add_argument("--no-llm", action="store_true", help="deterministic run, template rationales")
    r.add_argument(
        "--sla-state",
        help="state of the tenant's database before this run (`verdict sla-state`, v0.21.0): when each "
        "decision entered its priority; absent or unreadable, the SLA delays start at the first observation",
    )
    r.add_argument(
        "--run-started",
        default="",
        help="when the daily run started (v0.23.18): epoch seconds or ISO 8601; the run's duration up to the "
        "decisions goes into triage.json (`timing`). Empty or unreadable: the triage's own duration only",
    )
    r.add_argument(
        "--exceptions",
        default="",
        help="the tenant's accepted risks (exceptions.yaml, v0.33.0); absent: none. A file that does not read "
        "accepts nothing (the findings stay in the lists) and the run says why",
    )
    r.add_argument(
        "--previous",
        default="",
        help="the previous run's triage.json, for the downgrades (v0.33.0); default: the newest under --out",
    )
    r.add_argument(
        "--engine",
        default=os.environ.get("NGVM_ENGINE") or "files",
        choices=ENGINES,
        help="files: as before. both (v0.39.0): the same run is decided by the tenant's database too and compared; "
        "its decisions are read by nothing, and its failure is a warning",
    )
    args = parser.parse_args(args_in)
    if args.engine not in ENGINES:  # argparse does not check a default, here NGVM_ENGINE
        print(f"NGVM_ENGINE={args.engine}: one of {', '.join(ENGINES)}", file=sys.stderr)
        return 2

    started, clock = dt.datetime.now(dt.UTC).isoformat(timespec="seconds"), time.monotonic()  # v0.23.19
    settings = load_settings(args.settings)
    if args.no_llm:
        settings.llm.enabled = False
    print(describe_llm(settings))
    try:
        profiles = [load_profile(p) for p in args.profiles]
        requested, records, errors = read_records(args.records)
    except (ProfileError, ExchangeError, OSError) as exc:
        print(exc, file=sys.stderr)
        return 2

    try:
        accepted = exceptions.load(args.exceptions)
    except exceptions.ExceptionsError as exc:
        print(f"WARN {exc}: no risk accepted in this run", file=sys.stderr)
        accepted = []

    llm = LlmClient(settings.llm) if settings.llm.enabled else None
    try:
        triage = Triage(settings, llm)
        for profile in profiles:
            base = Path(args.assets) / profile.id
            try:
                a_client, assets = read_assets(base / "assets.json")
                f_client, findings, not_affected = read_findings(base / "findings.json")
            except (ExchangeError, OSError) as exc:
                print(f"{profile.id}: {exc}", file=sys.stderr)
                return 2
            if {a_client, f_client} != {profile.id}:
                print(f"{base}: files of {a_client!r}/{f_client!r}, expected {profile.id!r}", file=sys.stderr)
                return 2
            previous = args.previous or _newest_triage(Path(args.out) / profile.id)
            previous_doc = downgrades.read_previous(previous, profile.id)
            triage.epss_held = downgrades.epss_held(previous_doc)  # v0.34.1: the EPSS range
            triage.previous_act = downgrades.acts(previous_doc)  # v0.40.0: kept when a record is missing
            run = triage.run(profile, records, assets, findings, not_affected, len(requested), errors)
            priority.apply(run, _sla_state(args.sla_state, profile) if profile.sla else None)
            try:
                run.exposure_gaps = read_gaps(base / "exposure_gaps.json", profile.id)
                run.network = read_network(base / "network.json", profile.id)
                run.coverage = read_coverage(base / "coverage.json", profile.id)
            except (ValueError, OSError) as exc:
                print(f"{profile.id}: {exc}", file=sys.stderr)
                return 2
            # v0.23.19: the whole step, from reading the records to the decisions; the decision alone
            # (v0.23.18) stays as decide_seconds.
            run.timing["decide_seconds"] = run.timing["seconds"]
            run.timing.update(
                started_at=started,
                ended_at=dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
                seconds=round(time.monotonic() - clock, 1),
            )
            run_started(run, args.run_started)
            exceptions.apply(run, [copy.deepcopy(a) for a in accepted])  # v0.33.0
            downgrades.apply(run, previous_doc)
            previous_doc = None  # not needed any more, and the writing needs the room (v0.39.1)
            target = write_all(run, Path(args.out), settings.policy)
            both = args.engine == "both"
            compared = _database_engine(triage, run, records, assets, findings, target) if both else []
            counts = {d: sum(r.delivery_decision == d for r in run.rows) for d in ("ACT", "ATTEND", "TRACK")}
            llm_failures = [r for r in run.rows if r.rationale_source.startswith("template (LLM")]
            print(
                f"{profile.id}: ACT={counts['ACT']} ATTEND={counts['ATTEND']} TRACK={counts['TRACK']} "
                f"review={sum(r.needs_review for r in run.rows)} errors={len(run.errors)} ignored={len(run.ignored)} "
                f"llm_calls={triage.llm_calls} llm_fallbacks={len(llm_failures)} -> {target}"
            )
            for line in compared:
                print(line)
            if run.sla:
                by = priority.counts(run.rows, run.sla["today"])
                print(
                    "  SLA: "
                    + (" ".join(f"{p}={c['open']}/{c['overdue']} overdue" for p, c in by.items()) or "no priority")
                    + ("" if run.sla["history"] else " (no history: delays from the first observation)")
                )
            if run.llm_usage:
                u = run.llm_usage
                print(
                    f"  LLM: {u['questions']} questions, {u['from_cache']} from the cache, "
                    f"{u['prompt_tokens']}+{u['completion_tokens']} tokens, {u['seconds']} s, "
                    f"{u['family']}, reasoning {u['reasoning']}"
                )
                if u.get("failed"):  # v0.28.0: what the questions without an answer cost
                    print(
                        f"  LLM: {u['failed']} question(s) without an answer ({u.get('timeouts', 0)} not answered "
                        f"in time), {u.get('failed_seconds', 0)} s spent waiting for them"
                    )
            t = run.timing
            print(
                f"  timing: {t['findings']} findings read, {t['decided']} decided, {t['without_record']} without a "
                f"record, in {t['seconds']} s (deciding {t['decide_seconds']} s)"
                + (f"; {t['run_seconds'] / 60:.0f} min since the start of the run" if "run_seconds" in t else "")
            )
            if t["findings"] and t["without_record"] / t["findings"] >= UNDECIDED_WARN:
                # v0.28.2: a run short of records says so; its undecided findings stay open.
                # Q12 (v0.40.0): they still get a conservative ATTEND row (not silently closed or
                # dropped), kept open, and are retried automatically on the next run.
                print(
                    f"WARN {t['without_record']} of {t['findings']} findings without a vulnerability record "
                    f"({100 * t['without_record'] / t['findings']:.0f} %): records missing (the via step's log "
                    "says why); these findings get a conservative ATTEND decision (or keep their ACT) "
                    "and are kept open, not closed"
                )
            phases = t.get("phases") or {}
            if phases:  # v0.28.0: where the decision time went, and the findings that cost most
                print(
                    f"  time: decisions {phases.get('decisions', 0)} s, rationales {phases.get('rationales', 0)} s; "
                    "per finding in triage.csv (inputs_ms, decide_ms, llm_ms, llm)"
                )
                for s in (t.get("slowest") or [])[:5]:
                    print(
                        f"  slow: {s['cve']} {s['asset']} {s['ms']:.0f} ms "
                        f"(inputs {s.get('inputs_ms', 0):.0f}, decision {s.get('decide_ms', 0):.0f}, "
                        f"rationale {s.get('llm_ms', 0):.0f}, {s.get('llm', '')})"
                    )
            if run.exceptions:  # v0.33.0
                by = exceptions.counts(run)
                print(
                    f"  accepted risks: {sum(1 for r in run.rows if r.risk_accepted)} findings, "
                    + ", ".join(f"{n} {state}" for state, n in sorted(by.items()))
                )
                for e in run.exceptions:
                    if e["state"] in ("expiring", "expired"):
                        print(f"WARN accepted risk {e['id']} {e['state']} on {e['expires']} ({e['approver']})")
            for d in run.downgrades[:20]:  # v0.33.0: a security event each
                print(f"WARN downgrade {d['kind']} {d['name']}{' ' + d['cve'] if d.get('cve') else ''}: "
                      f"{d['from']} -> {d['to']} ({'; '.join(d['why'])})")  # fmt: skip
            if len(run.downgrades) > 20:
                print(f"WARN ... and {len(run.downgrades) - 20} more downgrades (triage.json)")
            if triage.llm_stopped:
                print(f"  LLM not used for the rest of the run: {triage.llm_stopped}", file=sys.stderr)
            for row in llm_failures[:20]:
                print(f"  {row.cve_id} {row.asset_id}: {row.rationale_source}", file=sys.stderr)
            if len(llm_failures) > 20:
                print(f"  ... and {len(llm_failures) - 20} more (see triage.csv)", file=sys.stderr)
    finally:
        if llm:
            llm.close()
    return 0


def _database_engine(triage, run, records, assets, findings, target) -> list[str]:  # noqa: ANN001
    """The same run decided by the tenant's database (v0.39.0), its report beside triage.json; the lines of
    the log. Whatever happens here, the run is the file engine's: every error is a warning."""
    try:
        from ngvm.db import open_database

        from .engine import run as engine
        from .service.pgstore import MIGRATIONS

        db = open_database("verdict", MIGRATIONS)
        if db is None:
            return ["WARN database engine: no database (NGVM_DB_DSN_FILE), the run is not compared"]
        try:
            report = engine.decide(db, triage, run, records, assets, findings)
        finally:
            db.close()
        (Path(target) / "engine.json").write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")
        return engine.lines(report)
    except Exception as exc:  # noqa: BLE001 - never the run's failure
        said = (str(exc).splitlines() or [""])[0]
        return [f"WARN database engine: {type(exc).__name__}: {said}: the run is not compared"]


def _newest_triage(folder: Path) -> str:
    """The newest triage.json of a tenant's output folder, "" without one (v0.33.0)."""
    found = sorted(folder.glob("*/triage.json"))
    return str(found[-1]) if found else ""


def _exceptions(argv: list[str]) -> int:
    """`verdict exceptions exceptions.yaml`: check the file, list each acceptance and its state today."""
    p = argparse.ArgumentParser(prog="verdict exceptions", description="check the accepted risks (v0.33.0)")
    p.add_argument("file")
    p.add_argument("--today", default="", help="the day of the states (default: today, UTC)")
    a = p.parse_args(argv)
    try:
        accepted = exceptions.load(a.file)
    except exceptions.ExceptionsError as exc:
        print(exc, file=sys.stderr)
        return 2
    if not Path(a.file).exists():
        print(f"{a.file}: missing", file=sys.stderr)
        return 2
    today = a.today or dt.datetime.now(dt.UTC).date().isoformat()
    for e in accepted:
        print(f"{e.id}: {e.state(today)}, until {e.expires}, {len(e.cves)} CVE(s) on {', '.join(e.assets)} "
              f"({e.approver})")  # fmt: skip
    print(f"{a.file}: {len(accepted)} accepted risk(s), valid")
    return 0


def _sla_state(path: str | None, profile) -> dict | None:  # noqa: ANN001 - a ClientProfile
    """The state of the tenant's database for the SLA, None when not given or not readable (a warning)."""
    if not path:
        return None
    if not Path(path).is_file():
        print(f"WARN {path}: no SLA state, the delays start at the first observation", file=sys.stderr)
        return None
    try:
        return priority.read_state(path, profile.id, profile.sla.timezone)
    except (ValueError, KeyError, OSError) as exc:
        print(f"WARN {exc}: the delays start at the first observation", file=sys.stderr)
        return None


if __name__ == "__main__":
    sys.exit(main())


def run_started(run, value: str) -> None:
    """The start of the daily run (epoch seconds, as the CronJob writes it, or ISO 8601, as GitLab's
    CI_PIPELINE_CREATED_AT) into the run's timing, with the seconds up to the end of the triage."""
    value = (value or "").strip()
    if not value or not run.timing:
        return
    try:
        if value.isdigit():
            start = dt.datetime.fromtimestamp(int(value), dt.UTC)
        else:
            start = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
            if start.tzinfo is None:
                start = start.replace(tzinfo=dt.UTC)
        end = dt.datetime.fromisoformat(run.timing["ended_at"].replace("Z", "+00:00"))
    except (ValueError, OverflowError, OSError):
        return
    if start > end:
        return
    run.timing["run_started_at"] = start.astimezone(dt.UTC).isoformat(timespec="seconds")
    run.timing["run_seconds"] = round((end - start).total_seconds())
