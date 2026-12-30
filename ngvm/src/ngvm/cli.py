# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""`ngvm validate client.yaml ...`: check client profiles against their schema, and the client
project's pipeline file: the template included and the code fetched must be the same version.
`ngvm db check` / `ngvm db repair` (v0.27.3): the tenant isolation of the tenant's database, read
from NGVM_DB_DSN_FILE or NGVM_DB_DSN as the services read it (docs/kubernetes.md §5.1).
`ngvm tenant new` / `ngvm tenant check` (v0.29.4): create a tenant with a questionnaire, audit one
(docs/tenants.md)."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

import yaml

from ngvm import __version__ as ngvm_version

from .config import env
from .profile import ProfileError, load_profile
from .theme import read_logo


class _CiLoader(yaml.SafeLoader):
    """Reads .gitlab-ci.yml whatever GitLab tags it uses (!reference …)."""


_CiLoader.add_multi_constructor("!", lambda loader, suffix, node: None)


def check_ci(path: str | Path, environ=None) -> list[str]:
    """Problems of the pipeline file: the include `ref:` of the NGVM project must equal NGVM_REF."""
    environ = os.environ if environ is None else environ
    # _CiLoader is a SafeLoader (GitLab's tags read as nothing).
    data = yaml.load(Path(path).read_text(encoding="utf-8"), Loader=_CiLoader) or {}  # nosec B506
    project = env("PROJECT", "vulnops/ngvm", environ=environ)
    includes = data.get("include") or []
    includes = [includes] if isinstance(includes, dict) else includes
    refs = [i.get("ref") for i in includes if isinstance(i, dict) and i.get("project") == project]
    if not refs:
        return []  # not a client project of this NGVM (or the template included otherwise)
    variables = data.get("variables") or {}
    declared = variables.get("NGVM_REF") or variables.get("A2VM_REF")
    if isinstance(declared, dict):
        declared = declared.get("value")
    running = env("REF", "", environ=environ) or declared
    problems = []
    for ref in refs:
        if ref is None:
            problems.append(f"{path}: include of {project} without `ref:` (the default branch moves under you)")
        elif running and str(ref) != str(running):
            problems.append(
                f"{path}: include ref {ref} but NGVM_REF {running}: the pipeline template and the code "
                "would come from two versions; set both to the same tag"
            )
    return problems


def db_command(action: str, print_sql: bool = False) -> int:
    """`ngvm db check|repair`: the isolation of every NGVM schema present in the database."""
    from .db import SCHEMAS, Database, DatabaseError, dsn_from_env, isolation_problems, repair_sql

    if action == "repair" and print_sql:
        print(repair_sql(), end="")
        return 0
    try:
        dsn = dsn_from_env()
        if not dsn:
            print("no database: set NGVM_DB_DSN_FILE (or NGVM_DB_DSN), as for the services", file=sys.stderr)
            return 2
        db = Database(dsn, "ngvm-db", [], size=1)
        if action == "repair":
            changes = db.repair_isolation()
            for line in changes:
                print(f"FIXED {line}")
            if not changes:
                print("OK    nothing to repair")
        failed = 0
        with db.tx("") as conn:
            present = [s for s in SCHEMAS if conn.execute("SELECT to_regnamespace(%s)", (s,)).fetchone()[0]]
            for schema in present:
                problems = isolation_problems(conn, schema)
                failed += len(problems)
                for p in problems:
                    print(f"FAIL  {p}", file=sys.stderr)
                if not problems:
                    print(f"OK    {schema}: every table kept to one tenant ({db.describe()})")
        db.close()
    except DatabaseError as exc:
        print(exc, file=sys.stderr)
        return 2
    if not present:
        print("OK    no NGVM schema in this database yet")
    return 1 if failed else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ngvm", description=__doc__)
    parser.add_argument("--version", action="version", version=f"ngvm {ngvm_version}")  # v0.34.1
    sub = parser.add_subparsers(dest="command", required=True)
    v = sub.add_parser("validate", help="validate client profiles against the schema")
    v.add_argument("profiles", nargs="+")
    v.add_argument("--ci", default=".gitlab-ci.yml", help="client project pipeline file, checked when present")
    d = sub.add_parser("db", help="the tenant isolation of the tenant's database (check, or repair it)")
    d.add_argument("action", choices=["check", "repair"])
    d.add_argument("--sql", action="store_true", help="repair: print the SQL instead of running it (psql)")
    t = sub.add_parser("tenant", help="create a tenant with a questionnaire, or check one (v0.29.4)")
    tsub = t.add_subparsers(dest="action", required=True)
    tn = tsub.add_parser("new", help="ask the questions and write the tenant's project, variables and setup")
    tn.add_argument("--answers", help="answers of an earlier run (tenant-answers.yaml): the defaults")
    tn.add_argument("--out", default=".", help="folder where <tenant id>/ is written (default: here)")
    tn.add_argument("--clients", default=os.environ.get("NGVM_CLIENTS_DIR", ""), help="folder of the tenants' clones: "
                    "the project goes there, as <tenant id>/ (v0.39.1; default: NGVM_CLIENTS_DIR)")  # fmt: skip
    tn.add_argument("--no-input", action="store_true", help="ask nothing: write from --answers (or --from) alone")
    tn.add_argument("--from", dest="from_file", default="", help="review an export's answers (ngvm tenant export): "
                    "only what is missing is asked, then a summary by block (v0.36.0)")  # fmt: skip
    tn.add_argument("--rebuild", action="store_true", help="with --from: the exported tenant itself, its id, hosts "
                    "and files kept")  # fmt: skip
    tn.add_argument("--like", default="", help="copy an existing tenant: its visible CI/CD variables answer the "
                    "questions they can, only the new tenant's own are asked (v0.34.1)")  # fmt: skip
    tn.add_argument("--host", default="", help="the GitLab host, for glab (GITLAB_HOST), with --like")
    tn.add_argument(
        "--no-kubectl", action="store_true", help="do not read the ingress classes and issuers of the cluster"
    )
    te = tsub.add_parser("export", help="the bootstrap of an existing tenant: answers, variables, secrets (v0.36.0)")
    te.add_argument("project", help="the tenant's GitLab path, e.g. acme/ngvm/clients/lab")
    te.add_argument("--out", default=".", help="folder where <tenant>-export/ is written (default: here)")
    te.add_argument("--host", default="", help="the GitLab host, for glab (GITLAB_HOST)")
    te.add_argument("--with-secrets", action="store_true", help="also the secrets' values, in files of mode 0600 "
                    "(hidden ones from the Kubernetes Secret ngvm-tenant); never printed")  # fmt: skip
    te.add_argument("--dir", default="", help="a clone of the tenant project, instead of reading its files in GitLab")
    te.add_argument("--ref", default="", help="the branch read (default: the project's default branch)")
    te.add_argument("--context", default="", help="the kubectl context of the tenant's cluster")
    te.add_argument("--no-kubectl", action="store_true", help="read neither the cluster nor the Helm releases")
    tr = tsub.add_parser("rename-variables", help="copy the A2VM_* CI/CD variables to NGVM_* (v0.34.1)")
    tr.add_argument("project", help="the tenant's GitLab path, e.g. acme/ngvm/clients/lab")
    tr.add_argument("--host", default="", help="the GitLab host, for glab (GITLAB_HOST)")
    tr.add_argument("--groups", action="store_true", help="also the variables of its parent groups")
    tr.add_argument("--apply", action="store_true", help="copy them (without it: the plan only)")
    tr.add_argument("--delete", action="store_true", help="with --apply: remove each A2VM_* whose NGVM_* exists")
    tc = tsub.add_parser("check", help="audit a tenant project: its files and its CI/CD variables (names only)")
    tc.add_argument("project", help="the tenant project's folder")
    tc.add_argument("--project", dest="project_path", default="", help="its GitLab path, e.g. acme/ngvm/clients/lab")
    tc.add_argument("--host", default="", help="the GitLab host, for glab (GITLAB_HOST)")
    tc.add_argument("--glab", action="store_true", help="read the variable names of the project and its groups")
    tc.add_argument("--variables", action="append", default=[], help="a file of variable names (glab variable list)")
    args = parser.parse_args(argv)
    if args.command == "db":
        return db_command(args.action, args.sql)
    if args.command == "tenant":
        from . import tenant

        if args.action == "new":
            if args.no_input and not (args.answers or args.from_file):
                print("--no-input needs --answers or --from", file=sys.stderr)
                return 2
            if args.rebuild and not args.from_file:
                print("--rebuild needs --from", file=sys.stderr)
                return 2
            return tenant.cmd_new(
                args.answers,
                args.out,
                args.no_input,
                like=args.like,
                host=args.host,
                discover=not args.no_kubectl,
                from_file=args.from_file,
                rebuild=args.rebuild,
                clients=args.clients,
            )
        if args.action == "export":
            from .tenant_export import cmd_export

            return cmd_export(args.project, args.out, args.host, args.with_secrets, args.dir, args.ref,
                              not args.no_kubectl, args.context)  # fmt: skip
        if args.action == "rename-variables":
            return tenant.rename_variables(args.project, args.host, args.groups, args.apply, args.delete)
        return tenant.cmd_check(args.project, args.project_path, args.host, args.glab, args.variables)

    failed = 0
    if args.ci and Path(args.ci).exists():
        try:
            problems = check_ci(args.ci)
        except yaml.YAMLError as exc:
            problems = [f"{args.ci}: not readable YAML: {exc}"]
        for p in problems:
            failed += 1
            print(f"FAIL  {p}", file=sys.stderr)
        if not problems:
            print(f"OK    {args.ci} (NGVM include ref and NGVM_REF agree)")
    for path in args.profiles:
        try:
            profile = load_profile(path)
            print(f"OK    {path} ({profile.id}, {len(profile.assets)} assets)")
            if profile.external:
                print(
                    f"      external scan: {profile.external.client} (max {profile.external.max_age_days} days), "
                    f"{len(profile.published)} published endpoint(s)"
                )
            for warning in profile.warnings:
                print(f"WARN  {path}: {warning}")
            logo = Path(path).with_name("logo.png")  # v0.39.1: beside the profile, in the bar of the pages
            if logo.exists():
                try:
                    print(f"OK    {logo} ({len(read_logo(logo)) // 1000} kB)")
                except ValueError as exc:
                    failed += 1
                    print(f"FAIL  {exc}", file=sys.stderr)
        except (ProfileError, OSError) as exc:
            failed += 1
            print(f"FAIL  {exc}", file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
