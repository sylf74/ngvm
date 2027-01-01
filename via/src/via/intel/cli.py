# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""`via collect`: fetch and normalise vulnerability records into a records file.
`via intel-serve`: the shared intelligence service of every tenant (D17, v0.22.0)."""

from __future__ import annotations

import argparse
import datetime as dt
import sys
from pathlib import Path

from ngvm.config import describe_gti, describe_intel, describe_relay, gti_lookups, load_settings
from ngvm.io import detection_files, read_detection, write_records
from ngvm.products import watched
from ngvm.profile import load_profile

from .collect import collect, product_cve_ids, select_cve_ids
from .sources import SourceError, Sources


def parse_since(value: str) -> dt.datetime:
    if value.endswith("h") and value[:-1].isdigit():
        return dt.datetime.now(dt.UTC) - dt.timedelta(hours=int(value[:-1]))
    if value.endswith("d") and value[:-1].isdigit():
        return dt.datetime.now(dt.UTC) - dt.timedelta(days=int(value[:-1]))
    parsed = dt.datetime.fromisoformat(value)
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=dt.UTC)


def read_cve_file(path: str) -> list[str]:
    text = Path(path).read_text(encoding="utf-8")
    return [line.split("#")[0].strip() for line in text.splitlines() if line.split("#")[0].strip()]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="via", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    c = sub.add_parser("collect", help="build a records file for a set of CVEs")
    c.add_argument("--settings", default="config/settings.yaml")
    c.add_argument("--cve", action="append", help="CVE id (repeatable)")
    c.add_argument("--cve-file", help="file with one CVE id per line (e.g. the daily watch export)")
    c.add_argument("--since", help="CVEs published since: ISO date/time, or 24h / 2d (+ KEV additions)")
    c.add_argument("--include-updated", action="store_true", help="with --since, also updated CVE records")
    c.add_argument(
        "--detect",
        help="detect stage output directory: also collect every CVE found by scanners (work/detect)",
    )
    c.add_argument(
        "--profile", help="client profile: also every CVE of the products it declares with their versions (v0.41.1)"
    )
    c.add_argument("--fixtures", help="read sources from a local fixtures directory (no network)")
    c.add_argument("--out", default="work/records.json")
    s = sub.add_parser("intel-serve", help="the shared intelligence service of every tenant (D17)")
    s.add_argument("--settings", default="config/settings.yaml")
    s.add_argument("--digests", required=True, help="token digests: `read <sha256>` per tenant, `radar <sha256>`")
    s.add_argument("--store", default="/data/intel", help="technologies and feed (a volume)")
    s.add_argument("--host", default="0.0.0.0")  # noqa: S104 - in a pod
    s.add_argument("--port", type=int, default=8080)
    s.add_argument(
        "--gti-every-hours", type=float, default=6, help="GTI enabled: search the technologies watched this often"
    )
    s.add_argument(
        "--osv-every-hours", type=float, default=6,
        help="rebuild the copy of OSV the tenants read this often (v0.23.12); 0: never",
    )  # fmt: skip
    args = parser.parse_args(argv)
    if args.command == "intel-serve":
        return serve(args)

    settings = load_settings(args.settings)
    print(describe_gti(settings))
    print(describe_intel(settings))
    print(describe_relay(settings))
    sources = Sources(settings.sources, fixtures_dir=args.fixtures)
    try:
        # v0.27.7: every source of this tenant goes through its relay; a relay that cannot be
        # reached (stopped out of its hours, its address changed) is said once, and the run stops
        # rather than triage CVEs it knows nothing of.
        if sources.relay and not sources.fixtures and not settings.sources.intel_url:
            problem = sources.relay.problem(sources._client)
            if problem:
                print(
                    f"ERROR the relay of the sources {sources.relay.url} cannot be reached ({problem}): "
                    "no source can be read, the run stops. A relay stopped out of its hours? "
                    "Run the daily run within them (NGVM_K8S_SCHEDULE, docs/kubernetes.md)",
                    file=sys.stderr,
                )
                return 1
        unread: list[dict[str, str]] = []
        explicit = list(args.cve or []) + (read_cve_file(args.cve_file) if args.cve_file else [])
        if args.detect:
            found = sorted({f.cve_id for p in detection_files(args.detect) for f in read_detection(p).findings})
            print(f"{len(found)} CVE found by scanners in {args.detect}")
            explicit += found
        if args.detect or args.profile:  # v0.41.1: the past CVEs of the products, not only those of the day
            profile = load_profile(args.profile) if args.profile else None
            held = [read_detection(p) for p in detection_files(args.detect)] if args.detect else []
            past, notes, unread = product_cve_ids(sources, watched(profile, held))
            for note in notes:
                print(note)
            explicit += past
        since = parse_since(args.since) if args.since else None
        warnings: list[str] = []
        cve_ids = select_cve_ids(sources, explicit, since, args.include_updated, warnings)
        for warning in warnings:
            print(f"WARN {warning}: going on with the other CVEs")
        if not cve_ids:
            print("no CVE selected (use --cve, --cve-file or --since)", file=sys.stderr)
            return 2
        result = collect(sources, cve_ids)
    except SourceError as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return 1
    finally:
        sources.close()
    for note in result.notes:
        print(note)
    path = write_records(args.out, result.records, result.requested, result.errors + unread)
    print(
        f"{len(result.requested)} CVE requested, {len(result.records)} records, {len(result.errors)} errors -> {path}"
    )
    return 0


def _relay_skipped(lines: list[str]) -> bool:
    """v0.34.1: the pass was skipped because the relay is off: tried again sooner than its period."""
    return len(lines) == 1 and lines[0].startswith("relay ") and " skipped, " in lines[0]


def serve(args: argparse.Namespace) -> int:
    import logging
    import threading

    from ngvm.service import TokenSet

    from .service import RELAY_RETRY, ROLES, IntelService, IntelStore
    from .service import serve as http_serve

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    # One line per CVE record fetched would drown the service's own lines.
    logging.getLogger("httpx").setLevel(logging.WARNING)
    settings = load_settings(args.settings)
    settings.sources.intel_url = ""
    try:
        tokens = TokenSet.load(args.digests, ROLES)
        store = IntelStore(args.store)
    except (ValueError, OSError) as exc:
        print(exc, file=sys.stderr)
        return 2
    service = IntelService(tokens, store, settings)
    roles = ", ".join(f"{r} {len(tokens.digests.get(r, []))}" for r in sorted(ROLES))
    print(f"intel: tokens {roles}; {describe_gti(settings)}; {len(store.technologies())} technologies, "
          f"{len(store.feed())} items in the feed", flush=True)  # fmt: skip

    def search_loop() -> None:
        wait, stop = 5.0, threading.Event()
        while not stop.wait(wait):
            lines = service.search_technologies()
            for line in lines:
                print(f"intel: {line}", flush=True)
            wait = RELAY_RETRY if _relay_skipped(lines) else args.gti_every_hours * 3600

    if gti_lookups(settings.sources):  # v0.29.2: not with NGVM_GTI_SCOPE=radar
        threading.Thread(target=search_loop, daemon=True).start()

    def osv_loop() -> None:  # v0.23.12: the copy of OSV the tenants match their libraries against
        wait, stop = 10.0, threading.Event()
        while not stop.wait(wait):
            lines = service.sync_osv()
            for line in lines:
                print(f"intel: {line}", flush=True)
            wait = RELAY_RETRY if _relay_skipped(lines) else args.osv_every_hours * 3600

    if args.osv_every_hours > 0:
        threading.Thread(target=osv_loop, daemon=True).start()

    def cache_loop() -> None:  # v0.26.0: the cache does not grow for ever, the log says its size
        wait, stop = 15.0, threading.Event()
        while not stop.wait(wait):
            print(f"intel: {service.purge()}", flush=True)
            wait = 3600

    threading.Thread(target=cache_loop, daemon=True).start()
    httpd = http_serve(service, args.host, args.port)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
