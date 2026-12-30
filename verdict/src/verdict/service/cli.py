# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""`verdict serve` (the decision service of one tenant), `verdict push` (the daily run's push) and
`verdict tools` (the tool server of the conversational search)."""

from __future__ import annotations

import argparse
import logging
import sys
import threading
from pathlib import Path


def _read_secret(path: str) -> str:
    try:
        value = Path(path).read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise SystemExit(f"{path}: {exc}") from exc
    if not value:
        raise SystemExit(f"{path} is empty")
    return value


def cmd_serve(args: argparse.Namespace) -> int:
    from ngvm.service import TokenSet

    from .server import ROLES, Service, serve
    from .store import RunStore

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    from ngvm.db import DatabaseError, open_database

    from .pgstore import MIGRATIONS, PgRunStore

    try:
        tokens = TokenSet.load(args.digests, ROLES)
        db = open_database("verdict", MIGRATIONS)
        if db is None:
            Path(args.store).mkdir(parents=True, exist_ok=True)
    except (ValueError, OSError, DatabaseError) as exc:
        print(exc, file=sys.stderr)
        return 2
    store = PgRunStore(db, args.keep) if db else RunStore(args.store, args.keep)
    latest = store.latest(args.tenant)
    roles = ", ".join(f"{r} {'set' if r in tokens.digests else 'MISSING'}" for r in sorted(ROLES))
    print(
        f"{args.tenant}: tokens {roles}; store {store.describe()}; latest run "
        f"{latest.id + ' of ' + latest.generated_at if latest else 'none yet'}",
        flush=True,
    )
    httpd = serve(Service(args.tenant, tokens, store, args.max_mb * 1024 * 1024), args.host, args.port)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0


def cmd_push(args: argparse.Namespace) -> int:
    """0 pushed (or already there); 3 the service unreachable or busy (a warning, the run goes on);
    1 refused."""
    from .client import PushError, push

    token = _read_secret(args.token_file)
    try:
        receipt = push(args.url, args.tenant, token, args.triage, args.ca_file, timeout=args.timeout_seconds)
    except PushError as exc:
        print(f"{args.tenant}: {exc}", file=sys.stderr)
        return 3 if exc.retry else 1
    except OSError as exc:
        print(f"{args.triage}: {exc}", file=sys.stderr)
        return 1
    counts = receipt.get("counts", {})
    print(
        f"{args.tenant}: run {receipt['id']} of {receipt['generated_at']} "
        f"{'already received' if receipt.get('duplicate') else 'pushed'} to the decision service "
        f"({receipt['rows']} decisions: ACT={counts.get('ACT', 0)} ATTEND={counts.get('ATTEND', 0)} "
        f"TRACK={counts.get('TRACK', 0)})"
    )
    return 0


def cmd_sla_state(args: argparse.Namespace) -> int:
    """0 written; 3 the service unreachable, busy or without the tenant's database (a warning: the run
    starts the SLA delays at the first observation); 1 refused. The file is written only when complete."""
    import json

    from .client import PushError, sla_state

    token = _read_secret(args.token_file)
    try:
        data = sla_state(args.url, args.tenant, token, args.ca_file, timeout=args.timeout_seconds)
    except PushError as exc:
        print(f"{args.tenant}: {exc}", file=sys.stderr)
        return 3 if exc.retry else 1
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_name(f".{out.name}.tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    tmp.replace(out)
    known = sum(1 for f in data["findings"] if f.get("sla") is not None)
    print(f"{args.tenant}: SLA state of {len(data['findings'])} open findings ({known} with a priority) -> {out}")
    return 0


LINK_NOTES = {
    "Chat": "ask the decisions of the run in words",
    "Grafana": "the dashboards of the portal, on the reporting database",
}


def _links(values: list[str]) -> list[dict[str, str]]:
    """`name=https://…` pairs of --link (v0.28.0); one that is not an https address is left out."""
    out = []
    for value in values:
        name, _, url = value.partition("=")
        if name.strip() and url.startswith("https://") and url[8:].strip("/"):
            out.append({"name": name.strip(), "url": url, "note": LINK_NOTES.get(name.strip(), "")})
        else:
            print(f"--link {value!r}: name=https://… expected, left out", file=sys.stderr)
    return out


def cmd_tools(args: argparse.Namespace) -> int:
    from ngvm.service import TokenSet

    from .tools import ROLES, Tools, serve

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    try:
        tokens = TokenSet.load(args.digests, ROLES)
    except (ValueError, OSError) as exc:
        print(exc, file=sys.stderr)
        return 2
    read_token = _read_secret(args.read_token_file)
    from ngvm.actions import open_actions
    from ngvm.audit import open_audit
    from ngvm.db import DatabaseError

    try:  # the journal and the actions (v0.23.10): the tenant's database, else the log only
        audit = open_audit("tools")
        actions = open_actions() if audit.db is not None else None
    except DatabaseError as exc:
        print(f"journal: {exc}", file=sys.stderr)
        return 2
    print(f"{args.tenant}: journal {'in the database' if audit.db else 'in the log only'}, "
          f"actions {'on' if actions else 'off (no database)'}", flush=True)  # fmt: skip
    from .tools import offered as offered_tools

    try:
        offered = offered_tools(args.tools)
    except ValueError as exc:
        print(f"--tools: {exc}", file=sys.stderr)
        return 2
    logo = b""
    if args.logo:  # v0.39.1: decoration, never a reason not to start
        from ngvm.theme import read_logo

        try:
            logo = read_logo(args.logo)
        except (OSError, ValueError) as exc:
            print(f"WARN the pages go without the client's logo: {exc}", file=sys.stderr)
    reports = None
    if args.profile:  # v0.39.1: the buttons of the Reports page
        from ngvm.profile import ProfileError, load_profile

        try:
            reports = load_profile(args.profile).reports
        except (OSError, ProfileError) as exc:
            print(f"WARN `reports` of {args.profile} not read, Grafana alone is offered: {exc}", file=sys.stderr)
    tools = Tools(
        args.tenant,
        tokens,
        args.verdict_url,
        read_token,
        args.max_chars,
        public_url=args.public_url,
        export_ttl=args.export_minutes * 60,
        via_url=args.via_url,
        via_token=_read_secret(args.via_token_file) if args.via_token_file else "",
        dispatch_url=args.dispatch_url,
        dispatch_token=_read_secret(args.dispatch_token_file) if args.dispatch_token_file else "",
        intel_url=args.intel_url,
        intel_token=_read_secret(args.intel_token_file) if args.intel_token_file else "",
        detect_url=args.detect_url,
        detect_token=_read_secret(args.detect_token_file) if args.detect_token_file else "",
        audit=audit,
        actions=actions,
        review_url=args.review_url,
        launcher=args.launcher,
        daily_schedule=args.daily_schedule,
        daily_timezone=args.daily_timezone,
        timezone=args.timezone,
        tools=offered,
        links=_links(args.link),
        logo=logo,
        reports=reports,
        remediation_url=args.remediation_url if args.remediation_url.startswith("https://") else "",
    )
    print(
        f"{args.tenant}: tool server on {args.verdict_url}, "
        f"chat token {'set' if 'chat' in tokens.digests else 'MISSING'}, "
        f"answers up to {args.max_chars} characters, "
        f"{len(tools.spec['paths'])} tool(s) offered",
        flush=True,
    )
    copilot = None
    if args.entra_tenant_id:  # v0.34.0: Copilot Studio, on a port of its own
        from ngvm.service import serve as http_serve

        from .copilot import EntraAuth, make_handler

        try:
            auth = EntraAuth(_entra(args))
            only = offered_tools(args.copilot_tools) if args.copilot_tools else None
        except ValueError as exc:
            print(f"copilot: {exc}", file=sys.stderr)
            return 2
        copilot = http_serve(make_handler(tools, auth, only), args.host, args.copilot_port)
        threading.Thread(target=copilot.serve_forever, daemon=True, name="copilot").start()
        print(f"{args.tenant}: Copilot on port {args.copilot_port}, Entra tenant {args.entra_tenant_id}, "
              f"{len(auth.config.groups)} group(s), {len(auth.config.roles)} role(s) allowed", flush=True)  # fmt: skip
    httpd = serve(tools, args.host, args.port)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
        if copilot is not None:
            copilot.shutdown()
            copilot.server_close()
        tools.close()
    return 0


def _split(value: str) -> list[str]:
    return [v.strip() for v in (value or "").replace(";", ",").split(",") if v.strip()]


def _entra(args: argparse.Namespace):  # noqa: ANN202 - EntraConfig, imported late
    from .copilot import EntraConfig

    return EntraConfig(
        directory=args.entra_tenant_id,
        audiences=tuple(_split(args.entra_audience)),
        scope=args.entra_scope,
        groups=frozenset(_split(args.entra_groups)),
        roles=frozenset(_split(args.entra_roles)),
        proxy=args.entra_proxy,
    )


def _entra_options(p: argparse.ArgumentParser) -> None:
    p.add_argument("--entra-tenant-id", default="", help="v0.34.0: the Entra tenant (GUID); set, Copilot is served")
    p.add_argument("--entra-audience", default="", help="NGVM's API: api://… and/or its client id, comma-separated")
    p.add_argument("--entra-scope", default="NGVM.Read", help="the delegated scope a token must carry")
    p.add_argument("--entra-groups", default="", help="object ids of the Entra groups allowed for this tenant")
    p.add_argument("--entra-roles", default="", help="or the app roles allowed for this tenant (NGVM.Reader.lab)")
    p.add_argument("--entra-proxy", default="", help="the proxy towards login.microsoftonline.com, for its keys only")


def cmd_copilot(args: argparse.Namespace) -> int:
    """`verdict copilot spec`: the connector's definition; `verdict copilot check`: a token, as the
    tool server would take it (v0.34.0, docs/copilot.md)."""
    import json

    from ngvm.service import Problem

    from .copilot import EntraAuth, swagger
    from .tools import offered as offered_tools

    if args.action == "spec":
        try:
            only = offered_tools(args.tools) if args.tools else None
        except ValueError as exc:
            print(f"--tools: {exc}", file=sys.stderr)
            return 2
        spec = swagger(args.host, _split(args.tenants), args.entra_tenant_id, args.api_uri, args.entra_scope, only)
        text = json.dumps(spec, indent=2, ensure_ascii=False) + "\n"
        if args.out:
            Path(args.out).write_text(text, encoding="utf-8")
            print(f"{args.out}: {len(spec['paths'])} tools for {', '.join(_split(args.tenants))}")
        else:
            print(text, end="")
        return 0
    try:
        auth = EntraAuth(_entra(args))
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    token = (sys.stdin.read() if args.token_file == "-" else Path(args.token_file).read_text()).strip()
    try:
        who = auth.verify(token)
    except Problem as p:
        print(f"refused ({int(p.status)}): {p.detail}")
        return 1
    print(f"accepted: {who.name} ({who.oid}), allowed by {who.allowed_by}")
    return 0


def main(argv: list[str]) -> int:
    if argv[:1] == ["chat-retention"]:
        from .retention import main as retention

        return retention(argv[1:])
    parser = argparse.ArgumentParser(prog="verdict")
    sub = parser.add_subparsers(dest="command", required=True)
    s = sub.add_parser("serve", help="the decision service of one tenant (read API on its latest runs)")
    s.add_argument("--tenant", required=True)
    s.add_argument("--digests", required=True, help="`<publish|read> <sha256>` per line")
    s.add_argument("--store", default="/data/runs")
    s.add_argument("--keep", type=int, default=7, help="runs kept")
    s.add_argument("--max-mb", type=int, default=1024, help="largest triage accepted, uncompressed (v0.38.6: 1024)")
    s.add_argument("--host", default="0.0.0.0")  # noqa: S104 - in a pod
    s.add_argument("--port", type=int, default=8080)
    s.set_defaults(func=cmd_serve)
    p = sub.add_parser("push", help="push a run's triage.json to the decision service")
    p.add_argument("triage", help="triage.json written by verdict run")
    p.add_argument("--url", required=True, help="decision service, e.g. http://ngvm-lab-verdict:8080")
    p.add_argument("--tenant", required=True)
    p.add_argument("--token-file", required=True, help="the publish token")
    p.add_argument("--ca-file")
    p.add_argument("--timeout-seconds", type=float, default=600)
    p.set_defaults(func=cmd_push)
    st = sub.add_parser("sla-state", help="read the SLA state of the tenant's findings before a run (v0.21.0)")
    st.add_argument("--url", required=True, help="decision service, e.g. http://ngvm-lab-verdict:8080")
    st.add_argument("--tenant", required=True)
    st.add_argument("--token-file", required=True, help="the publish token")
    st.add_argument("--out", required=True, help="the file `verdict run --sla-state` reads")
    st.add_argument("--ca-file")
    st.add_argument("--timeout-seconds", type=float, default=120)
    st.set_defaults(func=cmd_sla_state)
    t = sub.add_parser("tools", help="tool server of the conversational search, on the decision service")
    t.add_argument("--tenant", required=True)
    t.add_argument("--verdict-url", required=True, help="decision service, e.g. http://ngvm-lab-verdict:8080")
    t.add_argument("--read-token-file", required=True, help="read token of the decision service")
    t.add_argument("--digests", required=True, help="`chat <sha256>`: the chat interface's token")
    t.add_argument("--max-chars", type=int, default=8000, help="longest answer, in characters of JSON")
    t.add_argument("--public-url", default="", help="address of the chat, for download links (https://chat-lab...)")
    t.add_argument("--export-minutes", type=int, default=60, help="how long a download link stays valid")
    t.add_argument("--via-url", default="", help="watch service, for the alerts (watch on Kubernetes)")
    t.add_argument("--via-token-file", default="", help="read token of the watch service")
    t.add_argument("--dispatch-url", default="", help="dispatch service, for the tickets (v0.22.2)")
    t.add_argument("--dispatch-token-file", default="", help="read token of the dispatch service")
    t.add_argument("--intel-url", default="", help="shared intelligence service, for the radar (v0.23.2)")
    t.add_argument("--intel-token-file", default="", help="the tenant's read token of the shared service")
    t.add_argument("--detect-url", default="", help="detection service, for the collectors (v0.23.9)")
    t.add_argument("--launcher", action="store_true", help="a run can be asked from the pages (v0.39.2)")
    t.add_argument("--review-url", default="", help="review page, where a validator confirms the actions (v0.23.10)")
    t.add_argument("--remediation-url", default="", help="page that sends the tickets, for the guided review (v0.35.0)")
    t.add_argument("--profile", default="", help="client.yaml, for its section `reports` (v0.39.1)")
    t.add_argument("--logo", default="", help="the client's logo, a PNG file, shown in the bar (v0.39.1)")
    t.add_argument("--daily-schedule", default="", help="the daily run's cron schedule (v0.23.10)")
    t.add_argument("--daily-timezone", default="UTC", help="its time zone")
    t.add_argument("--detect-token-file", default="", help="read token of the detection service")
    t.add_argument("--timezone", default="Europe/Paris", help="time zone of the days and times the chat asks")
    t.add_argument("--tools", default="", help="tools offered: all (default), core, or names comma-separated (v0.27.4)")
    t.add_argument(
        "--link", action="append", default=[], help="`name=https://…`: a dashboard of the central page (v0.28.0)"
    )
    t.add_argument("--host", default="0.0.0.0")  # noqa: S104 - in a pod
    t.add_argument("--port", type=int, default=8080)
    _entra_options(t)
    t.add_argument("--copilot-port", type=int, default=8081, help="the port Copilot is served on (v0.34.0)")
    t.add_argument("--copilot-tools", default="", help="the tools offered to Copilot: all reading ones, core or names")
    t.set_defaults(func=cmd_tools)
    c = sub.add_parser("copilot", help="NGVM in Teams through Copilot Studio (v0.34.0): `spec`, `check`")
    c.add_argument("action", choices=("spec", "check"))
    c.add_argument("--host", default="", help="spec: the host Copilot reaches (ngvm-copilot.example.org)")
    c.add_argument("--tenants", default="", help="spec: the NGVM tenants, comma-separated")
    c.add_argument("--api-uri", default="api://ngvm", help="spec: the application id URI of NGVM's API")
    c.add_argument("--tools", default="", help="spec: core or names; default every reading tool")
    c.add_argument("--out", default="", help="spec: the file (default: printed)")
    c.add_argument("--token-file", default="-", help="check: the access token (default: read on stdin)")
    _entra_options(c)
    c.set_defaults(func=cmd_copilot)
    args = parser.parse_args(argv)
    return args.func(args)
