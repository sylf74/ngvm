# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""detect: produce detection files (asset observations + findings), one per client and source.

  plan       check a targets file and list the scans it would run (no connection)
  collect    run read-only scanners over SSH on the targets of a client, and the OpenVAS network scan
             when the targets file has an `openvas` section, then import their output
  import     import scanner output files produced elsewhere (Trivy JSON, dnf updateinfo text,
             OpenVAS XML report)
  inventory  match a records file against the assets declared in client profiles
  external   bring the latest detection of the client's external project (NGVM_EXTERNAL_PROJECT)
             into this run, as source external-scan
  serve      the detection service: receives the collectors' pushes, serves the latest detections
  agent      the collector: runs its connectors near a network and pushes to the detection service
  fetch      the daily run's first step in the cluster: the latest detections from the service
  collectors check the tenant's declaration of its collectors (collectors.yaml)
  cmdb       the tenant's CMDB: read it as a detection (fetch), or list the hosts scanned but not
             in it, as a CSV a person imports into the CMDB (export); NGVM never writes to it
  wazuh      Wazuh's software inventory, read as a detection of source wazuh (fetch, v0.23.1)
  sentinelone  SentinelOne's application inventory, as a detection of source sentinelone (fetch, v0.23.3)
  cyberwatch   Cyberwatch's assets and open CVEs, as a detection of source cyberwatch (fetch, v0.23.5)
  snmp         appliances and network devices by SNMP, their exact firmware (fetch, v0.23.6)
  tenable      Tenable's assets and open vulnerabilities (fetch, properties, v0.31.0)
  servicenow   ServiceNow's CMDB (fetch, v0.31.0)
  easm         what an EASM sees from the internet (fetch, v0.32.0)
  cspm         the resources a CSPM says open to the internet (fetch, v0.32.0)
  paths        attack paths: a file, Tenable One APA, BloodHound CE (fetch, v0.32.0)
  sentinel     Microsoft Sentinel's machines, software and internet traffic (fetch, tables, v0.30.0)
  defender     Defender Vulnerability Management's devices and open CVEs (fetch, v0.30.0)
  orca         Orca Security's cloud machines and open CVEs (fetch, v0.38.1)

Output: <out>/<client>/<source>.json (default work/detect).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from ngvm import __version__ as ngvm_version
from ngvm import products
from ngvm.config import describe_llm, load_settings
from ngvm.io import Detection, legacy_schema, read_detection, read_records, write_detection
from ngvm.llm import LlmClient
from ngvm.profile import ProfileError, load_profile

from .collect import collect, load_targets, plan
from .external import pull as pull_external
from .inventory import InventoryScanner
from .openvas import load_openvas_file
from .scanners import load_dnf_file, load_trivy_file, merge


def _write(out: str, d: Detection) -> None:
    path = write_detection(Path(out) / d.client_id / f"{d.source}.json", d)
    skipped = ", ".join(f"{k}: {v}" for k, v in sorted(d.skipped.items())) or "none"
    print(
        f"{d.client_id} [{d.source}]: {len(d.observations)} assets observed, {len(d.findings)} findings, "
        f"{len(d.not_affected)} not affected, skipped: {skipped} -> {path}"
    )


def cmd_inventory(args: argparse.Namespace) -> int:
    settings = load_settings(args.settings)
    if args.no_llm:
        settings.llm.enabled = False
    print(describe_llm(settings))
    try:
        profiles = [load_profile(p) for p in args.profiles]
    except ProfileError as exc:
        print(exc, file=sys.stderr)
        return 2
    requested, records, errors = read_records(args.records)
    ordered = [records[c] for c in requested if c in records]
    llm = LlmClient(settings.llm) if settings.llm.enabled else None
    try:
        scanner = InventoryScanner(settings, llm)
        for profile in profiles:
            _write(args.out, scanner.scan(profile, ordered))
            # v0.41.1: the software installed beside the distribution's packages (GitLab, Jenkins, Docker)
            folder = Path(args.out) / profile.id
            held = [read_detection(p) for p in sorted(folder.glob("*.json"))] if folder.is_dir() else []
            found, notes = products.scan(profile.id, held, ordered, products.unread(errors))
            for note in notes:
                print(note)
            _write(args.out, found)
    finally:
        if llm:
            llm.close()
    return 0


def cmd_collect(args: argparse.Namespace) -> int:
    """Exit 0 when every scan succeeded, 3 when some failed (partial collection), 1 when none did."""
    status = 0
    for path in args.targets:
        tf = load_targets(path)
        ssh_note = "" if not args.no_ssh else " (SSH targets skipped: no key)"
        openvas = f", openvas scan of {', '.join(tf.openvas.hosts)}" if tf.openvas else ""
        print(f"{tf.client}: {len(tf.targets)} SSH targets{ssh_note}{openvas}")
        detections, errors = collect(tf, args.raw, ssh=not args.no_ssh)
        for e in errors:
            print(f"  ERROR {e}", file=sys.stderr)
        for d in detections:
            _write(args.out, d)
        if not detections:
            status = 1
        elif errors and status == 0:
            status = 3
    return status


def cmd_external(args: argparse.Namespace) -> int:
    """Exit 0 when the external detection was added, 3 when it was left out (warning), 2 on configuration error."""
    try:
        profile = load_profile(args.profile)
    except ProfileError as exc:
        print(exc, file=sys.stderr)
        return 2
    if profile.external is None:
        print(f"{profile.id}: no `external` section in {args.profile}: external scan not used", file=sys.stderr)
        return 3
    print(
        f"{profile.id}: external detection of {profile.external.client} from {args.project} ({args.job} on {args.ref})",
        flush=True,
    )
    result = pull_external(profile, args.project, ref=args.ref, job=args.job)
    for note in result.notes:
        print(f"  {note}")
    for problem in result.problems:
        print(f"  WARN  {problem}", file=sys.stderr)
    if result.detection is None:
        print(f"{profile.id}: run goes on without the external scan", file=sys.stderr)
        return 3
    _write(args.out, result.detection)
    return 3 if result.problems else 0


def _read_secret(path: str) -> str:
    try:
        value = Path(path).read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise SystemExit(f"{path}: {exc}") from exc
    if not value:
        raise SystemExit(f"{path} is empty")
    return value


def cmd_serve(args: argparse.Namespace) -> int:
    import logging

    from .intake.registry import RegistryError, load_registry
    from .intake.server import Service, serve
    from .intake.store import FileStore

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    try:
        registry = load_registry(args.tenant, args.collectors, args.digests)
    except (RegistryError, OSError) as exc:
        print(exc, file=sys.stderr)
        return 2
    from ngvm.db import DatabaseError, open_database

    from .intake.pgstore import MIGRATIONS, PgStore

    try:
        db = open_database("detect", MIGRATIONS)
        if db is None:
            Path(args.store).mkdir(parents=True, exist_ok=True)  # a new volume: /readyz waits for it
    except (OSError, DatabaseError) as exc:
        print(f"store: {exc}", file=sys.stderr)
        return 2
    store = PgStore(db, args.keep) if db else FileStore(args.store, args.keep)
    readers = "set" if "read" in registry.tokens else "MISSING"
    print(
        f"{registry.tenant}: {len(registry.collectors)} collector(s) declared "
        f"({', '.join(registry.collectors) or 'none'}), read token {readers}, store {store.describe()}",
        flush=True,
    )
    from ngvm.actions import open_actions
    from ngvm.audit import open_audit

    try:
        audit = open_audit("detect", None if db else args.store)
        actions = open_actions() if db else None
    except DatabaseError as exc:
        print(f"journal: {exc}", file=sys.stderr)
        return 2
    service = Service(registry, store, args.max_mb * 1024 * 1024, audit=audit, actions=actions)
    httpd = serve(service, args.host, args.port)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0


def cmd_agent(args: argparse.Namespace) -> int:
    from .agent import AgentError, load_config, run

    try:
        cfg = load_config(args.config)
        prefix = f"{cfg.tenant} [{cfg.collector}]"
        report = run(cfg, args.connector, log=lambda line: print(f"{prefix} {line}", flush=True))
    except AgentError as exc:
        print(exc, file=sys.stderr)
        return 2
    for line in report.pushed:
        print(f"{cfg.tenant} [{cfg.collector}]: pushed {line}")
    for line in report.spooled:
        print(f"  WARN  kept for the next run: {line}", file=sys.stderr)
    for line in report.errors:
        print(f"  ERROR {line}", file=sys.stderr)
    return report.status


def cmd_agent_poll(args: argparse.Namespace) -> int:
    from .agent import AgentError, load_config, poll

    try:
        cfg = load_config(args.config)
        prefix = f"{cfg.tenant} [{cfg.collector}]"
        report = poll(cfg, args.timers, log=lambda line: print(f"{prefix} {line}", flush=True))
    except AgentError as exc:
        print(exc, file=sys.stderr)
        return 2
    for line in report.pushed:
        print(f"{cfg.tenant} [{cfg.collector}]: pushed {line}")
    for line in report.errors:
        print(f"  ERROR {line}", file=sys.stderr)
    return 1 if report.errors and not report.pushed else 0


def cmd_osv(args: argparse.Namespace) -> int:
    """The libraries of the detections against OSV (v0.23.11; modes v0.23.12): 0 done, 3 a warning
    (OSV or the shared service unreachable: the index kept is used, or nothing for that ecosystem)."""
    import json
    import os
    import tempfile

    from ngvm.config import env

    from .osv import MODES, IndexSource, Osv, OsvError, ecosystems_of, match, match_offline

    mode = (args.mode or os.environ.get("NGVM_OSV_MODE", "") or "offline").strip().lower()
    if os.environ.get("NGVM_OSV_ENABLED", "true").strip().lower() in ("false", "0", "no", "off"):
        mode = "off"
    if mode not in MODES:
        print(f"osv: mode {mode!r}: {', '.join(MODES)}", file=sys.stderr)
        return 2
    if mode == "off":
        print("osv: off (NGVM_OSV_MODE)")
        return 0
    tenants = []
    for tenant_dir in sorted(p for p in Path(args.detect).iterdir() if p.is_dir()):
        docs = []
        for f in sorted(tenant_dir.glob("*.json")):
            if f.name == "osv.json":
                continue
            try:
                docs.append(json.loads(f.read_text(encoding="utf-8")))
            except (OSError, ValueError) as exc:
                print(f"osv: {f} unreadable: {exc}", file=sys.stderr)
        tenants.append((tenant_dir.name, docs))
        (Path(args.out or args.detect) / tenant_dir.name / "osv.json").unlink(missing_ok=True)  # not yesterday's
    status = 0
    cache = args.cache or tempfile.mkdtemp(prefix="osv-")
    if mode == "api":
        print("osv: mode api, the libraries are sent to api.osv.dev")
        osv = Osv(cache)
        try:
            for tenant, docs in tenants:
                try:
                    d = match(docs, tenant, osv)
                except OsvError as exc:
                    print(f"osv [{tenant}]: {exc}", file=sys.stderr)
                    status = 3
                    continue
                if d.observations or d.findings:
                    _write(args.out or args.detect, d)
        finally:
            osv.close()
        return status
    intel_url = os.environ.get("NGVM_INTEL_URL", "").strip()
    token = ""
    if intel_url:
        token_file = os.environ.get("NGVM_INTEL_TOKEN_FILE", "")
        try:
            token = Path(token_file).read_text(encoding="utf-8").strip() if token_file else env("INTEL_TOKEN").strip()
        except OSError as exc:
            print(f"osv: token of the shared service: {exc}", file=sys.stderr)
    source = IndexSource(cache, intel_url, token)
    try:
        wanted = sorted({e for _, docs in tenants for e in ecosystems_of(docs)})
        indexes = {}
        for eco in wanted:
            index = source.get(eco)
            if index is not None:
                indexes[eco] = index
                print(f"osv: {eco} index of {index.get('built') or 'unknown date'}, {index.get('kept', 0)} records")
        print(f"osv: mode offline, indexes from {source.where()}: {', '.join(indexes) or 'none'}")
        for w in source.warnings:
            print(f"osv: WARN {w}", file=sys.stderr)
            status = 3
        for tenant, docs in tenants:
            d = match_offline(docs, tenant, indexes)
            if d.observations or d.findings:
                _write(args.out or args.detect, d)
    finally:
        source.close()
    return status


def cmd_sbom(args: argparse.Namespace) -> int:
    import yaml

    from .sbom import SbomConfig, read

    try:
        data = yaml.safe_load(Path(args.config).read_text(encoding="utf-8")) or {}
        _write(args.out, read(SbomConfig.from_dict(data, args.config), args.tenant))
    except (OSError, ValueError, yaml.YAMLError) as exc:
        print(exc, file=sys.stderr)
        return 2
    return 0


def cmd_collectors(args: argparse.Namespace) -> int:
    from .intake.registry import RegistryError, load_collectors

    try:
        collectors = load_collectors(args.tenant, args.collectors)
    except (RegistryError, OSError) as exc:
        print(exc, file=sys.stderr)
        return 2
    if not collectors:
        print(f"{args.collectors}: no collector declared", file=sys.stderr)
        return 2
    if args.profile:
        try:
            client = load_profile(args.profile).id
        except ProfileError as exc:
            print(exc, file=sys.stderr)
            return 2
        if client != args.tenant:
            # The push names the tenant in its path and the client in its body: both must agree.
            print(f"{args.profile}: client {client!r} is not the tenant {args.tenant!r}", file=sys.stderr)
            return 2
    for c in collectors.values():
        variable = "NGVM_COLLECTOR_TOKEN_" + c.id.upper().replace("-", "_")
        print(f"{args.tenant}: collector {c.id} ({', '.join(c.sources)}, max {c.max_age_hours:g} h), token {variable}")
    return 0


def cmd_fetch(args: argparse.Namespace) -> int:
    """Exit 0 when every expected source was written, 3 when some were left out (warning), 1 when none
    was (the run stops rather than report an estate without its scanners)."""
    from .intake.client import IntakeError, fetch
    from .intake.registry import RegistryError, load_collectors

    sources: list[str] = list(args.source)
    max_age: float | dict[str, float] = args.max_age_hours
    if args.collectors:
        try:
            collectors = load_collectors(args.tenant, args.collectors)
        except (RegistryError, OSError) as exc:
            print(exc, file=sys.stderr)
            return 2
        ages: dict[str, float] = {}
        for c in collectors.values():
            for s in c.sources:
                ages[s] = max(ages.get(s, 0.0), c.max_age_hours)
        sources = sources or sorted(ages)
        max_age = ages
    token = _read_secret(args.token_file)
    try:
        result = fetch(
            args.url, args.tenant, token, args.out, sources, max_age, args.ca_file, timeout=args.timeout_seconds
        )
    except IntakeError as exc:
        print(f"{args.tenant}: {exc}", file=sys.stderr)
        return 1
    for path in result.written:
        print(f"{args.tenant}: {path.stem} from the detection service -> {path}")
    for problem in result.problems:
        print(f"  WARN  {problem}", file=sys.stderr)
    if not result.written:
        print(f"{args.tenant}: no detection received from the collectors", file=sys.stderr)
        return 1
    return 3 if result.problems else 0


def cmd_plan(args: argparse.Namespace) -> int:
    try:
        tf = load_targets(args.targets)
        client = load_profile(args.profile).id if args.profile else None
    except (ValueError, ProfileError, TypeError) as exc:
        print(f"{args.targets}: {exc}", file=sys.stderr)
        return 2
    if client and client != tf.client:
        print(f"{args.targets}: client {tf.client!r} does not match profile {client!r}", file=sys.stderr)
        return 2
    jobs = plan(tf)
    print(f"{tf.client}: {len(tf.targets)} targets, {len(jobs)} scans, ssh user {tf.user or '(default)'}")
    for t, method, _remote, target in jobs:
        print(f"  {t.host:<32} {method:<15} {target.kind}:{target.ref}")
    if tf.openvas:
        o = tf.openvas
        excl = f", except {', '.join(o.exclude)}" if o.exclude else ""
        limits = f"QoD >= {o.min_qod}, max {o.timeout_minutes} min, reuse < {o.reuse_hours:g} h"
        print(f"  openvas via {o.gmp}: {', '.join(o.hosts)}{excl} ({limits})")
    return 0


def cmd_import(args: argparse.Namespace) -> int:
    if args.source == "openvas":
        _write(args.out, merge([load_openvas_file(f, args.client, args.min_qod, args.zone) for f in args.files]))
        return 0
    loader = load_trivy_file if args.source == "trivy" else load_dnf_file
    _write(args.out, merge([loader(f, args.client) for f in args.files]))
    return 0


def cmd_wazuh(args: argparse.Namespace) -> int:
    import yaml

    from .wazuh import WazuhConfig, WazuhError, fetch

    try:
        data = yaml.safe_load(Path(args.config).read_text(encoding="utf-8")) or {}
        cfg = WazuhConfig.from_dict(data, args.config)
        _write(args.out, fetch(cfg, args.tenant))
    except (OSError, ValueError, yaml.YAMLError, WazuhError) as exc:
        print(exc, file=sys.stderr)
        return 2
    return 0


def cmd_sentinelone(args: argparse.Namespace) -> int:
    import yaml

    from .sentinelone import SentinelOneConfig, SentinelOneError, fetch

    try:
        data = yaml.safe_load(Path(args.config).read_text(encoding="utf-8")) or {}
        cfg = SentinelOneConfig.from_dict(data, args.config)
        _write(args.out, fetch(cfg, args.tenant))
    except (OSError, ValueError, yaml.YAMLError, SentinelOneError) as exc:
        print(exc, file=sys.stderr)
        return 2
    return 0


def cmd_cyberwatch(args: argparse.Namespace) -> int:
    import yaml

    from .cyberwatch import CyberwatchConfig, CyberwatchError, fetch

    try:
        data = yaml.safe_load(Path(args.config).read_text(encoding="utf-8")) or {}
        cfg = CyberwatchConfig.from_dict(data, args.config)
        _write(args.out, fetch(cfg, args.tenant))
    except (OSError, ValueError, yaml.YAMLError, CyberwatchError) as exc:
        print(exc, file=sys.stderr)
        return 2
    return 0


def cmd_tenable(args: argparse.Namespace) -> int:
    import yaml

    from .tenable import TenableClient, TenableConfig, TenableError, fetch

    try:
        data = yaml.safe_load(Path(args.config).read_text(encoding="utf-8")) or {}
        cfg = TenableConfig.from_dict(data, args.config)
        if args.tenable_command == "properties":
            client = TenableClient(cfg)
            try:
                for kind in ("assets", "findings"):
                    for p in client.one_properties(kind):
                        key = p.get("key") or p.get("name") or ""
                        print(f"{kind:<9} {key}  {p.get('readable_name') or p.get('label') or ''}")
            finally:
                client.close()
            return 0
        _write(args.out, fetch(cfg, args.tenant))
    except (OSError, ValueError, yaml.YAMLError, TenableError) as exc:
        print(exc, file=sys.stderr)
        return 2
    return 0


def cmd_servicenow(args: argparse.Namespace) -> int:
    import yaml

    from .servicenow import ServiceNowConfig, ServiceNowError, fetch

    try:
        data = yaml.safe_load(Path(args.config).read_text(encoding="utf-8")) or {}
        _write(args.out, fetch(ServiceNowConfig.from_dict(data, args.config), args.tenant))
    except (OSError, ValueError, yaml.YAMLError, ServiceNowError) as exc:
        print(exc, file=sys.stderr)
        return 2
    return 0


def cmd_export(args: argparse.Namespace) -> int:
    """v0.32.0: easm, cspm, paths fetch."""
    import yaml

    from .cspm import CspmConfig, CspmError
    from .cspm import fetch as cspm
    from .easm import EasmConfig, EasmError
    from .easm import fetch as easm
    from .paths import PathsConfig, PathsError
    from .paths import fetch as paths

    kinds = {"easm": (EasmConfig, easm), "cspm": (CspmConfig, cspm), "paths": (PathsConfig, paths)}
    config, fetch = kinds[args.command]
    try:
        data = yaml.safe_load(Path(args.config).read_text(encoding="utf-8")) or {}
        _write(args.out, fetch(config.from_dict(data, args.config), args.tenant))
    except (OSError, ValueError, yaml.YAMLError, EasmError, CspmError, PathsError) as exc:
        print(exc, file=sys.stderr)
        return 2
    return 0


def cmd_sentinel(args: argparse.Namespace) -> int:
    import yaml

    from .azure import AzureError
    from .sentinel import USED, SentinelConfig, SentinelError, fetch, tables

    try:
        data = yaml.safe_load(Path(args.config).read_text(encoding="utf-8")) or {}
        cfg = SentinelConfig.from_dict(data, args.config)
        if args.sentinel_command == "tables":
            rows = tables(cfg, days=args.days)
            for r in rows:
                name = str(r.get("DataType") or "")
                use = USED.get(name, "")
                print(f"{name:<45} {r.get('MB') or 0:>10} MB  {str(r.get('Last') or '')[:16]}  {use}")
            missing = [t for t in USED if t not in {str(r.get("DataType")) for r in rows}]
            if missing:
                print("not in the workspace: " + ", ".join(missing))
            return 0
        _write(args.out, fetch(cfg, args.tenant))
    except (OSError, ValueError, yaml.YAMLError, SentinelError, AzureError) as exc:
        print(exc, file=sys.stderr)
        return 2
    return 0


def cmd_probe(args: argparse.Namespace) -> int:
    """v0.33.0: the probe of a connector (detect/probe.py); 0 when the instance answered without error."""
    import json

    from .probe import probe, summary

    try:
        report = probe(args.kind, args.config, max_requests=None if args.full else args.max_requests)
    except (OSError, ValueError) as exc:
        print(exc, file=sys.stderr)
        return 2
    print("\n".join(summary(report)))
    if args.out:
        Path(args.out).write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"report: {args.out}")
    failed = report["outcome"] == "failed" or any(r["status"] >= 400 for r in report["requests"])
    return 1 if failed else 0


def cmd_defender(args: argparse.Namespace) -> int:
    import yaml

    from .azure import AzureError
    from .defender import DefenderConfig, DefenderError, fetch

    try:
        data = yaml.safe_load(Path(args.config).read_text(encoding="utf-8")) or {}
        cfg = DefenderConfig.from_dict(data, args.config)
        _write(args.out, fetch(cfg, args.tenant))
    except (OSError, ValueError, yaml.YAMLError, DefenderError, AzureError) as exc:
        print(exc, file=sys.stderr)
        return 2
    return 0


def cmd_orca(args: argparse.Namespace) -> int:
    import yaml

    from .orca import OrcaConfig, OrcaError, fetch

    try:
        data = yaml.safe_load(Path(args.config).read_text(encoding="utf-8")) or {}
        cfg = OrcaConfig.from_dict(data, args.config)
        _write(args.out, fetch(cfg, args.tenant))
    except (OSError, ValueError, yaml.YAMLError, OrcaError) as exc:
        print(exc, file=sys.stderr)
        return 2
    return 0


def cmd_snmp(args: argparse.Namespace) -> int:
    import yaml

    from .snmp import SnmpConfig, SnmpError, fetch

    try:
        data = yaml.safe_load(Path(args.config).read_text(encoding="utf-8")) or {}
        cfg = SnmpConfig.from_dict(data, args.config)
        _write(args.out, fetch(cfg, args.tenant))
    except (OSError, ValueError, yaml.YAMLError, SnmpError) as exc:
        print(exc, file=sys.stderr)
        return 2
    return 0


def cmd_cmdb(args: argparse.Namespace) -> int:
    import csv
    import json

    import yaml

    from .cmdb import EXPORT_COLUMNS, CmdbError, ItopConfig, export_candidates, fetch

    if args.cmdb_command == "fetch":
        try:
            data = yaml.safe_load(Path(args.config).read_text(encoding="utf-8")) or {}
            cfg = ItopConfig.from_dict(data, args.config)
            _write(args.out, fetch(cfg, args.tenant))
        except (OSError, ValueError, yaml.YAMLError, CmdbError) as exc:
            print(exc, file=sys.stderr)
            return 2
        return 0
    try:
        triage = legacy_schema(json.loads(Path(args.triage).read_text(encoding="utf-8")))
    except (OSError, ValueError) as exc:
        print(f"{args.triage}: {exc}", file=sys.stderr)
        return 2
    if triage.get("schema") != "ngvm.triage/1":
        print(f"{args.triage}: not a triage document (ngvm.triage/1)", file=sys.stderr)
        return 2
    rows = export_candidates(triage, args.organization)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=EXPORT_COLUMNS, delimiter=";")
        writer.writeheader()
        writer.writerows(rows)
    print(f"{len(rows)} hosts not in the CMDB -> {out} (iTop: Data administration > CSV import, separator ;)")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="detect", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--version", action="version", version=f"detect {ngvm_version}")  # v0.34.1
    sub = parser.add_subparsers(dest="command", required=True)

    i = sub.add_parser("inventory", help="match a records file against declared client inventories")
    i.add_argument("profiles", nargs="+", help="client profile YAML files")
    i.add_argument("--settings", default="config/settings.yaml")
    i.add_argument("--records", default="work/records.json")
    i.add_argument("--out", default="work/detect")
    i.add_argument("--no-llm", action="store_true", help="no LLM adjudication of fuzzy product matches")
    i.set_defaults(func=cmd_inventory)

    pl = sub.add_parser("plan", help="check a targets file and list the scans (no connection)")
    pl.add_argument("targets", help="targets YAML file")
    pl.add_argument("--profile", help="client profile: check that both name the same client")
    pl.set_defaults(func=cmd_plan)

    c = sub.add_parser("collect", help="run read-only scans over SSH (targets file per client)")
    c.add_argument("targets", nargs="+", help="targets YAML files, e.g. examples/lab/targets.yaml")
    c.add_argument("--raw", default="work/scans", help="where raw scanner outputs are kept")
    c.add_argument("--out", default="work/detect")
    c.add_argument("--no-ssh", action="store_true", help="skip the SSH targets (OpenVAS only)")
    c.set_defaults(func=cmd_collect)

    e = sub.add_parser("external", help="add the latest detection of the client's external project")
    e.add_argument("profile", help="client.yaml (its `external` section names the external client)")
    e.add_argument("--project", required=True, help="external GitLab project, path or id (NGVM_EXTERNAL_PROJECT)")
    e.add_argument("--ref", default="main")
    e.add_argument("--job", default="collect", help="job of the external project that keeps work/detect/")
    e.add_argument("--out", default="work/detect")
    e.set_defaults(func=cmd_external)
    m = sub.add_parser("import", help="import scanner output files (one file per host or image)")
    m.add_argument("--client", required=True)
    m.add_argument("--source", required=True, choices=["trivy", "dnf-updateinfo", "openvas"])
    m.add_argument(
        "files",
        nargs="+",
        help="<host>.json (Trivy) or <host>.txt (dnf): the file name is the host; OpenVAS XML report",
    )
    m.add_argument("--min-qod", type=int, default=70, help="OpenVAS: minimum quality of detection (default 70)")
    m.add_argument("--zone", default="", help="OpenVAS: the zone the scanner observes from (v0.24.0)")
    m.add_argument("--out", default="work/detect")
    m.set_defaults(func=cmd_import)

    sv = sub.add_parser("serve", help="the detection service (one tenant)")
    sv.add_argument("--tenant", required=True)
    sv.add_argument("--collectors", required=True, help="the tenant's collectors.yaml")
    sv.add_argument("--digests", required=True, help="`<collector id|read> <sha256>` per line")
    sv.add_argument("--store", default="/data/detections")
    sv.add_argument("--keep", type=int, default=14, help="detections kept per source")
    sv.add_argument("--max-mb", type=int, default=200, help="largest detection accepted, uncompressed")
    sv.add_argument("--host", default="0.0.0.0")  # noqa: S104 - in a pod
    sv.add_argument("--port", type=int, default=8080)
    sv.set_defaults(func=cmd_serve)

    ag = sub.add_parser("agent", help="the collector: run connectors and push to the detection service")
    ag_sub = ag.add_subparsers(dest="agent_command", required=True)
    ar = ag_sub.add_parser("run", help="run the connectors (or one) and push their detections")
    ar.add_argument("--config", default="/etc/ngvm/collector/collector.yaml")
    ar.add_argument("--connector", help="only this connector")
    ar.set_defaults(func=cmd_agent)
    ap = ag_sub.add_parser("poll", help="report the timers, run the requests confirmed for this collector (v0.23.10)")
    ap.add_argument("--config", default="/etc/ngvm/collector/collector.yaml")
    ap.add_argument("--timers", default="", help="systemctl list-timers 'ngvm-collector@*' --all -o json, as a file")
    ap.set_defaults(func=cmd_agent_poll)

    f = sub.add_parser("fetch", help="the latest detections of the tenant from the detection service")
    f.add_argument("--url", required=True, help="detection service, e.g. http://ngvm-homelab-detect:8080")
    f.add_argument("--tenant", required=True)
    f.add_argument("--token-file", required=True, help="the daily run's read token")
    f.add_argument("--source", action="append", default=[], help="expected source (repeat); default: all")
    f.add_argument("--max-age-hours", type=float, default=30, help="without --collectors")
    f.add_argument("--collectors", help="the tenant's collectors.yaml: expected sources and their max age")
    f.add_argument("--ca-file")
    f.add_argument("--timeout-seconds", type=float, default=600, help="wait for the service's answer")
    f.add_argument("--out", default="work/detect")
    f.set_defaults(func=cmd_fetch)

    cl = sub.add_parser("collectors", help="check the tenant's declaration of its collectors")
    cl.add_argument("collectors", help="collectors.yaml")
    cl.add_argument("--tenant", required=True, help="tenant id (the deploy job uses the project name)")
    cl.add_argument("--profile", help="client.yaml: its client id must be the tenant id")
    cl.set_defaults(func=cmd_collectors)

    cm = sub.add_parser("cmdb", help="the tenant's CMDB: read it (fetch), seed it (export)")
    cm_sub = cm.add_subparsers(dest="cmdb_command", required=True)
    cf = cm_sub.add_parser("fetch", help="read the CMDB into a detection of source cmdb")
    cf.add_argument("--config", required=True, help="YAML with the settings of an itop connector")
    cf.add_argument("--tenant", required=True)
    cf.add_argument("--out", default="work/detect")
    cf.set_defaults(func=cmd_cmdb)
    ce = cm_sub.add_parser("export", help="hosts scanned but not in the CMDB, as a CSV to import")
    ce.add_argument("triage", help="triage.json of a run (v0.19.0: its coverage section)")
    ce.add_argument("--organization", required=True, help="organisation of the CIs to create")
    ce.add_argument("--out", default="cmdb-candidates.csv")
    ce.set_defaults(func=cmd_cmdb)

    wz = sub.add_parser("wazuh", help="Wazuh's software inventory: read it (fetch)")
    wz_sub = wz.add_subparsers(dest="wazuh_command", required=True)
    wf = wz_sub.add_parser("fetch", help="read the inventory into a detection of source wazuh")
    wf.add_argument("--config", required=True, help="YAML with the settings of a wazuh connector")
    wf.add_argument("--tenant", required=True)
    wf.add_argument("--out", default="work/detect")
    wf.set_defaults(func=cmd_wazuh)

    s1 = sub.add_parser("sentinelone", help="SentinelOne's application inventory: read it (fetch)")
    s1_sub = s1.add_subparsers(dest="sentinelone_command", required=True)
    sf = s1_sub.add_parser("fetch", help="read the inventory into a detection of source sentinelone")
    sf.add_argument("--config", required=True, help="YAML with the settings of a sentinelone connector")
    sf.add_argument("--tenant", required=True)
    sf.add_argument("--out", default="work/detect")
    sf.set_defaults(func=cmd_sentinelone)

    cw = sub.add_parser("cyberwatch", help="Cyberwatch's assets and open CVEs: read them (fetch)")
    cw_sub = cw.add_subparsers(dest="cyberwatch_command", required=True)
    cf = cw_sub.add_parser("fetch", help="read them into a detection of source cyberwatch")
    cf.add_argument("--config", required=True, help="YAML with the settings of a cyberwatch connector")
    cf.add_argument("--tenant", required=True)
    cf.add_argument("--out", default="work/detect")
    cf.set_defaults(func=cmd_cyberwatch)

    ov = sub.add_parser("osv", help="the libraries of the detections against OSV, findings of source osv (v0.23.11)")
    ov.add_argument("--detect", required=True, help="directory of the detections, <dir>/<tenant>/<source>.json")
    ov.add_argument("--out", default="", help="where to write osv.json (default: the same directory)")
    ov.add_argument("--cache", default="", help="directory keeping the indexes of OSV (offline) or its details (api)")
    ov.add_argument("--mode", default="", help="offline (default), api or off; else NGVM_OSV_MODE (v0.23.12)")
    ov.set_defaults(func=cmd_osv)

    sb = sub.add_parser("sbom", help="SBOM files (CycloneDX, SPDX) as libraries of assets (read, v0.23.11)")
    sb_sub = sb.add_subparsers(dest="sbom_command", required=True)
    sr = sb_sub.add_parser("read", help="read the SBOMs of a directory into a detection of source sbom")
    sr.add_argument("--config", required=True, help="YAML with the settings of an sbom connector")
    sr.add_argument("--tenant", required=True)
    sr.add_argument("--out", default="work/detect")
    sr.set_defaults(func=cmd_sbom)

    sn = sub.add_parser("snmp", help="appliances and network devices by SNMP: read their firmware (fetch)")
    sn_sub = sn.add_subparsers(dest="snmp_command", required=True)
    nf = sn_sub.add_parser("fetch", help="read the devices into a detection of source snmp")
    nf.add_argument("--config", required=True, help="YAML with the settings of an snmp connector")
    nf.add_argument("--tenant", required=True)
    nf.add_argument("--out", default="work/detect")
    nf.set_defaults(func=cmd_snmp)

    tn = sub.add_parser("tenable", help="Tenable: read its assets and vulnerabilities (fetch), its properties (one)")
    tn_sub = tn.add_subparsers(dest="tenable_command", required=True)
    tf = tn_sub.add_parser("fetch", help="read them into a detection of source tenable")
    tf.add_argument("--config", required=True, help="YAML with the settings of a tenable connector")
    tf.add_argument("--tenant", required=True)
    tf.add_argument("--out", default="work/detect")
    tf.set_defaults(func=cmd_tenable)
    tp = tn_sub.add_parser("properties", help="Tenable One: the property names of the inventory exports")
    tp.add_argument("--config", required=True)
    tp.set_defaults(func=cmd_tenable)

    sn = sub.add_parser("servicenow", help="ServiceNow's CMDB: read it (fetch)")
    sn_sub = sn.add_subparsers(dest="servicenow_command", required=True)
    snf = sn_sub.add_parser("fetch", help="read the CIs into a detection of source cmdb")
    snf.add_argument("--config", required=True, help="YAML with the settings of a servicenow connector")
    snf.add_argument("--tenant", required=True)
    snf.add_argument("--out", default="work/detect")
    snf.set_defaults(func=cmd_servicenow)

    for kind, what in (("easm", "what an EASM sees from the internet"),
                       ("cspm", "the resources a CSPM says open to the internet"),
                       ("paths", "attack paths: a file, Tenable One APA, BloodHound CE")):  # fmt: skip
        ex = sub.add_parser(kind, help=f"{what} (fetch, v0.32.0)")
        ex_sub = ex.add_subparsers(dest=f"{kind}_command", required=True)
        exf = ex_sub.add_parser("fetch", help=f"read it into a detection of source {kind}")
        exf.add_argument("--config", required=True, help=f"YAML with the settings of a {kind} connector")
        exf.add_argument("--tenant", required=True)
        exf.add_argument("--out", default="work/detect")
        exf.set_defaults(func=cmd_export)

    se = sub.add_parser("sentinel", help="Microsoft Sentinel: list the workspace's tables, or read it (fetch)")
    se_sub = se.add_subparsers(dest="sentinel_command", required=True)
    st = se_sub.add_parser("tables", help="the tables of the workspace with data, and what the connector reads")
    st.add_argument("--config", required=True, help="YAML with the settings of a sentinel connector")
    st.add_argument("--days", type=int, default=7)
    st.set_defaults(func=cmd_sentinel)
    sef = se_sub.add_parser("fetch", help="read it into a detection of source sentinel")
    sef.add_argument("--config", required=True, help="YAML with the settings of a sentinel connector")
    sef.add_argument("--tenant", required=True)
    sef.add_argument("--out", default="work/detect")
    sef.set_defaults(func=cmd_sentinel)

    de = sub.add_parser("defender", help="Defender Vulnerability Management's devices and open CVEs (fetch)")
    de_sub = de.add_subparsers(dest="defender_command", required=True)
    df = de_sub.add_parser("fetch", help="read them into a detection of source defender")
    df.add_argument("--config", required=True, help="YAML with the settings of a defender connector")
    df.add_argument("--tenant", required=True)
    df.add_argument("--out", default="work/detect")
    df.set_defaults(func=cmd_defender)

    oc = sub.add_parser("orca", help="Orca Security's cloud machines and open CVEs (fetch, v0.38.1)")
    oc_sub = oc.add_subparsers(dest="orca_command", required=True)
    of = oc_sub.add_parser("fetch", help="read them into a detection of source orca")
    of.add_argument("--config", required=True, help="YAML with the settings of an orca connector")
    of.add_argument("--tenant", required=True)
    of.add_argument("--out", default="work/detect")
    of.set_defaults(func=cmd_orca)

    from .probe import KINDS

    pr = sub.add_parser("probe", help="a first reading of a real instance, to qualify a connector (v0.33.0)")
    pr.add_argument("kind", choices=KINDS)
    pr.add_argument("--config", required=True, help="YAML with the settings of the connector, as for fetch")
    pr.add_argument("--max-requests", type=int, default=30, help="answers read before stopping (default 30)")
    pr.add_argument("--full", action="store_true", help="read to the end, as fetch does")
    pr.add_argument("--out", default="", help="the report as JSON (field names only, no value)")
    pr.set_defaults(func=cmd_probe)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
