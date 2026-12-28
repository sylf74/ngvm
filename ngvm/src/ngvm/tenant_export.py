# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""`ngvm tenant export`: the bootstrap of an existing tenant (v0.36.0).

Reads what makes a tenant — the files of its GitLab project, the CI/CD variables of the project and
of its parent groups (each with where it is set), the Helm releases of its namespace and of the
portal — and writes, in `<out>/<tenant>-export/`:

- `tenant-answers.yaml`: the answers of `ngvm tenant new`, each with its origin in a comment, for
  `ngvm tenant new --from` (a new tenant like this one) or `--from … --rebuild` (this one again);
- `project/`: the project's files as they are (what `--rebuild` writes back);
- `environment.yaml` and `groups.sh`: the parent groups' variables and the releases, to rebuild the
  NGVM environment of the tenant;
- `SECRETS.md`: every secret, where it is set, whether it was exported, and where to find it again;
- with `--with-secrets` only: `tenant-secrets.env` and `group-secrets.env`, mode 0600, read by
  `variables.sh` and `groups.sh`. A value is never printed; a hidden variable (GitLab never gives it
  back) is taken from the tenant's Kubernetes Secret `ngvm-tenant` when kubectl reaches it.
"""

from __future__ import annotations

import base64
import contextlib
import datetime as dt
import json
import os
import re
import shlex
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote

import yaml

from .tenant import CONNECTORS, _dump, _set

Run = Callable[..., Any]

# The files of a tenant project that answer questions; the others are copied as they are.
PROJECT_FILES = (".gitlab-ci.yml", "client.yaml", "contacts.yaml", "collectors.yaml", "dispatch.yaml")

# The tenant's secret variables, and the key of the Kubernetes Secret ngvm-tenant the pipeline copies
# each into (templates/client-pipeline.yml, "The tenant's secrets"). NGVM_DISPATCH_<T>_PASSWORD and
# _CA, NGVM_REPORTING_DSN_<X> and _CA_<X> follow a pattern: see `secret_key_of`.
SECRET_KEYS: dict[str, str] = {
    "NGVM_SSH_KEY": "ssh-key",
    "LLM_API_KEY": "llm-api-key",
    "NGVM_LLM_CLIENT_CERT": "llm-client-cert",
    "NGVM_LLM_CLIENT_KEY": "llm-client-key",
    "NGVM_LLM_CA": "llm-ca",
    "GTI_API_KEY": "gti-api-key",
    "NGVM_GVM_USER": "gvm-user",
    "NGVM_GVM_PASSWORD": "gvm-password",
    "NGVM_REPORTING_DSN": "reporting-dsn",
    "NGVM_REPORTING_CA": "reporting-ca",
    "NGVM_GITLAB_TOKEN": "gitlab-token",
    "NGVM_SMTP_PASSWORD": "smtp-password",
    "NGVM_GRAPH_CLIENT_SECRET": "graph-client-secret",
    "NGVM_INTEL_TOKEN": "intel-token",
    "NGVM_TEAMS_WEBHOOK": "teams-webhook",
    "NGVM_TEAMS_CLIENT_WEBHOOK": "teams-client-webhook",
    "NGVM_RELAY_TOKEN": "relay-token",
    "NGVM_OIDC_CLIENT_SECRET": "oidc-client-secret",
    "NGVM_OIDC_CA": "oidc-ca",
}
# Secrets the pipeline does not copy as such into ngvm-tenant (no way back from the cluster).
OTHER_SECRETS = ("NGVM_REGISTRY_PASSWORD", "NGVM_PROXY_CA")

# Where to find a secret again, when it was not exported (never its value).
HELP: dict[str, str] = {
    "LLM_API_KEY": "the LLM server's API key: on vLLM, VLLM_API_KEY of its compose or --api-key; on a cloud "
    "endpoint, its portal (Azure: the resource > Keys and Endpoint)",
    "NGVM_REGISTRY_PASSWORD": "the secret of the robot that pulls the images: Harbor > project > Robot Accounts "
    "(Refresh secret if lost: then update every tenant that uses it); GitLab: a deploy token read_registry",
    "NGVM_RELAY_TOKEN": "on the relay VM: /opt/ngvm-relay/secrets/relay-token (docs/relay.md)",
    "NGVM_INTEL_TOKEN": "a read token of the shared intelligence service: NGVM_INTEL_TOKEN of a tenant that "
    "reads it, or the tenant that serves it (NGVM_INTEL_SERVE, its Secret ngvm-intel)",
    "NGVM_OIDC_CLIENT_SECRET": "the identity provider: Keycloak > realm > Clients > <client> > Credentials",
    "NGVM_OIDC_CA": "the CA (PEM) of the provider's certificate, or of the cluster's certificates for the dev "
    "Keycloak: kubectl get secret of the ClusterIssuer's CA, key ca.crt",
    "NGVM_SMTP_PASSWORD": "the password of the SMTP account (NGVM_SMTP_USER)",
    "NGVM_GRAPH_CLIENT_SECRET": "Entra > App registrations > <application> > Certificates & secrets: a new "
    "secret (its value shows once)",
    "NGVM_TEAMS_WEBHOOK": "Teams > the channel > Workflows > the workflow that posts: its HTTP URL",
    "NGVM_TEAMS_CLIENT_WEBHOOK": "the client's Teams channel > Workflows: the URL the client gave",
    "GTI_API_KEY": "Google Threat Intelligence (VirusTotal) > your profile > API key",
    "NGVM_GITLAB_TOKEN": "GitLab > the project or group > Settings > Access tokens: a new token if lost",
    "NGVM_GVM_USER": "the gvmd account on the OpenVAS VM (docs/scanning.md)",
    "NGVM_GVM_PASSWORD": "the gvmd account's password on the OpenVAS VM",
    "NGVM_SSH_KEY": "the private key of the scan account (pipeline mode): where it was generated, or a new pair "
    "whose public key goes to the targets",
    "NGVM_PROXY_CA": "the CA (PEM) of the corporate proxy's TLS inspection: the network team",
    "NGVM_REPORTING_DSN": "the writer role of the portal's database: kubectl -n ngvm-portal get secret "
    "portal-portal-db-app -o jsonpath='{.data.uri}' | base64 -d (docs/reporting.md)",
    "NGVM_REPORTING_CA": "kubectl -n ngvm-portal get secret portal-portal-db-ca -o jsonpath='{.data.ca\\.crt}' "
    "| base64 -d",
    "NGVM_LLM_CA": "the CA (PEM) of the LLM endpoint's certificate",
    "NGVM_LLM_CLIENT_CERT": "the client certificate (PEM) the LLM endpoint asks for",
    "NGVM_LLM_CLIENT_KEY": "the key of that client certificate",
}
PATTERN_HELP = (
    (re.compile(r"^NGVM_COLLECTOR_TOKEN_"), "on the collector's VM: sudo cat /etc/ngvm/collector[-<tenant>]/token "
     "(variables.sh reads it there by itself)"),
    (re.compile(r"^NGVM_DISPATCH_.*_PASSWORD$"), "the password of the ITSM account that writes the tickets"),
    (re.compile(r"^NGVM_DISPATCH_.*_CA$"), "the CA (PEM) of the ITSM's certificate"),
    (re.compile(r"^NGVM_REPORTING_(DSN|CA)_"), "as NGVM_REPORTING_DSN / NGVM_REPORTING_CA, for that portal"),
)  # fmt: skip
SENSITIVE = re.compile(r"(password|secret|token|key|dsn|webhook|credential)", re.I)


def help_for(key: str) -> str:
    key = canonical(key)
    if key in HELP:
        return HELP[key]
    for pattern, text in PATTERN_HELP:
        if pattern.match(key):
            return text
    return "where it was created (the guide of its feature in docs/); ask whoever set it"


def secret_key_of(key: str) -> str:
    """The key of the Secret ngvm-tenant a variable is copied into, or ""."""
    if key in SECRET_KEYS:
        return SECRET_KEYS[key]
    m = re.match(r"^NGVM_DISPATCH_([A-Z0-9_]+?)_(PASSWORD|CA)$", key)
    if m:
        name = m.group(1).lower().replace("_", "-")
        return f"dispatch-{name}" + ("-ca" if m.group(2) == "CA" else "")
    m = re.match(r"^NGVM_REPORTING_(DSN|CA)_([A-Z0-9_]+)$", key)
    if m:
        return f"reporting-{m.group(1).lower()}-{m.group(2).lower().replace('_', '-')}"
    return ""


def is_secret(key: str, info: Variable | None = None) -> bool:
    if info is not None and (info.masked or info.hidden or info.file):
        return True
    key = canonical(key)
    return bool(secret_key_of(key)) or key in OTHER_SECRETS or key.startswith("NGVM_COLLECTOR_TOKEN_")


@dataclass
class Variable:
    key: str
    value: str | None  # None: hidden in GitLab, or not read
    scope: str  # "project" or the path of the group that sets it
    masked: bool = False
    hidden: bool = False
    protected: bool = False
    file: bool = False
    raw: bool = False
    environment: str = "*"
    description: str = ""
    recovered: str = ""  # where a hidden value was found again (the Kubernetes Secret)
    legacy: str = ""  # v0.37.1: the A2VM_ name it is set under, read as `key` (its NGVM_ name)


# v0.37.1: the pipeline reads A2VM_<X> as NGVM_<X> when NGVM_<X> is not set (templates/client-pipeline.yml,
# legacy_variables), except the variables the template defines itself.
NOT_LEGACY = ("NGVM_REF", "NGVM_PROJECT", "NGVM_PROFILE", "NGVM_TARGETS")


def canonical(key: str) -> str:
    """The NGVM_ name the pipeline reads a variable as."""
    if key.startswith("A2VM_") and "NGVM_" + key[5:] not in NOT_LEGACY:
        return "NGVM_" + key[5:]
    return key


def fold_legacy(effective: dict[str, Variable]) -> list[str]:
    """The A2VM_ variables read under their NGVM_ name, as the pipeline does; an A2VM_ variable whose NGVM_
    name is set as well is left out (the pipeline ignores it). Returns the notes."""
    moved, ignored = [], []
    for key in sorted(k for k in effective if canonical(k) != k):
        v = effective.pop(key)
        new = canonical(key)
        if new in effective:
            ignored.append(key)
            continue
        v.key, v.legacy = new, key
        effective[new] = v
        moved.append(key)
    notes = []
    if moved:
        notes.append(f"{len(moved)} variables of the former name read as NGVM_* (the pipeline does the same; a new "
                     f"tenant gets the NGVM_ names): {', '.join(moved)}")  # fmt: skip
    if ignored:
        notes.append(f"left out, their NGVM_ name being set as well (the pipeline ignores them): {', '.join(ignored)}")
    return notes


# -- reading GitLab ---------------------------------------------------------------------------------------
class Glab:
    """`glab api` calls; a body is never sent, nothing is printed."""

    def __init__(self, host: str = "", run: Run = subprocess.run) -> None:
        self.env = {**os.environ, **({"GITLAB_HOST": host} if host else {})}
        self.run = run

    def call(self, path: str) -> tuple[int, str]:
        try:
            done = self.run(["glab", "api", path], capture_output=True, text=True, env=self.env, timeout=60,
                            check=False)  # fmt: skip
        except (OSError, subprocess.TimeoutExpired) as exc:
            return 1, str(exc)
        return done.returncode, done.stdout if done.returncode == 0 else (done.stderr or done.stdout or "")

    def json(self, path: str) -> tuple[int, Any]:
        code, text = self.call(path)
        if code:
            return code, {"message": text.strip()[-300:]}
        try:
            return 0, json.loads(text or "null")
        except ValueError:
            return 1, {"message": "not JSON"}

    def variables(self, kind: str, path: str) -> tuple[list[dict[str, Any]], str]:
        out: list[dict[str, Any]] = []
        for page in range(1, 51):
            code, data = self.json(f"{kind}/{quote(path, safe='')}/variables?per_page=100&page={page}")
            if code or not isinstance(data, list):
                why = data.get("message", "") if isinstance(data, dict) else ""
                return out, ("no rights on its variables (403)" if "403" in why else (why or "not read"))
            out += data
            if len(data) < 100:
                break
        return out, ""

    def file(self, project: str, name: str, ref: str) -> str | None:
        code, text = self.call(
            f"projects/{quote(project, safe='')}/repository/files/{quote(name, safe='')}/raw?ref={quote(ref)}"
        )
        return text if code == 0 else None


def scopes_of(project: str) -> list[tuple[str, str]]:
    """The project, then its parent groups, nearest first."""
    parts = project.split("/")
    return [("projects", project)] + [("groups", "/".join(parts[:i])) for i in range(len(parts) - 1, 0, -1)]


def read_variables(glab: Glab, project: str) -> tuple[dict[str, Variable], list[Variable], list[str]]:
    """(the variables the tenant sees — the nearest scope wins —, every group variable, notes)."""
    effective: dict[str, Variable] = {}
    groups: list[Variable] = []
    notes: list[str] = []
    for kind, path in scopes_of(project):
        items, why = glab.variables(kind, path)
        if why:
            notes.append(f"{path}: {why}")
        else:
            notes.append(f"{path}: {len(items)} variables")
        for item in items:
            v = Variable(
                key=str(item.get("key")),
                value=item.get("value"),
                scope="project" if kind == "projects" else path,
                masked=bool(item.get("masked")),
                hidden=bool(item.get("hidden")),
                protected=bool(item.get("protected")),
                file=item.get("variable_type") == "file",
                raw=bool(item.get("raw")),
                environment=str(item.get("environment_scope") or "*"),
                description=str(item.get("description") or ""),
            )
            if v.hidden:
                v.value = None
            if kind == "groups":
                groups.append(v)
            if v.environment not in ("*", "production") and v.key in effective:
                continue
            if v.key not in effective:  # a group's own copy: the tenant's view is renamed, groups.sh is not
                effective[v.key] = Variable(**v.__dict__) if kind == "groups" else v
    notes += fold_legacy(effective)
    return effective, groups, notes


# -- reading the cluster ----------------------------------------------------------------------------------
def _cmd(run: Run, args: list[str], timeout: int = 30) -> tuple[int, str]:
    try:
        done = run(args, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, str(exc)
    return done.returncode, done.stdout if done.returncode == 0 else (done.stderr or "")


def kube_secret(run: Run, namespace: str, name: str, context: str = "") -> dict[str, str] | None:
    """The decoded keys of a Secret, or None when kubectl does not reach it."""
    ctx = ["--context", context] if context else []
    code, text = _cmd(run, ["kubectl", *ctx, "-n", namespace, "get", "secret", name, "-o", "json"])
    if code:
        return None
    try:
        data = (json.loads(text) or {}).get("data") or {}
        return {k: base64.b64decode(v).decode("utf-8", "replace") for k, v in data.items()}
    except (ValueError, TypeError):
        return None


def registry_password(run: Run, namespace: str, context: str = "") -> str:
    """The password of the pull Secret ngvm-registry (a dockerconfigjson), or ""."""
    data = kube_secret(run, namespace, "ngvm-registry", context) or {}
    try:
        auths = json.loads(data.get(".dockerconfigjson", "{}")).get("auths") or {}
    except ValueError:
        return ""
    for entry in auths.values():
        if entry.get("password"):
            return str(entry["password"])
        if entry.get("auth"):
            return base64.b64decode(entry["auth"]).decode("utf-8", "replace").partition(":")[2]
    return ""


def helm_releases(run: Run, namespace: str, context: str = "") -> list[dict[str, Any]]:
    """The releases of a namespace with their values, secret-looking values masked (the file is readable)."""
    ctx = ["--kube-context", context] if context else []
    code, text = _cmd(run, ["helm", *ctx, "list", "-n", namespace, "-o", "json"])
    if code:
        return []
    try:
        releases = json.loads(text or "[]")
    except ValueError:
        return []
    out = []
    for r in releases:
        name = r.get("name", "")
        code, values = _cmd(run, ["helm", *ctx, "get", "values", name, "-n", namespace, "-o", "json"])
        try:
            parsed = json.loads(values or "{}") if not code else {}
        except ValueError:
            parsed = {}
        out.append({
            "release": name, "namespace": namespace, "chart": r.get("chart", ""),
            "app_version": r.get("app_version", ""), "status": r.get("status", ""),
            "values": redact(parsed),
        })  # fmt: skip
    return out


def portal_namespaces(run: Run, context: str = "") -> list[str]:
    ctx = ["--kube-context", context] if context else []
    code, text = _cmd(run, ["helm", *ctx, "list", "-A", "-o", "json"])
    if code:
        return []
    try:
        releases = json.loads(text or "[]")
        return sorted({r["namespace"] for r in releases if str(r.get("chart", "")).startswith("ngvm-portal")})
    except (ValueError, KeyError, TypeError):
        return []


def redact(data: Any, key: str = "") -> Any:
    if isinstance(data, dict):
        return {k: redact(v, k) for k, v in data.items()}
    if isinstance(data, list):
        return [redact(v, key) for v in data]
    if isinstance(data, str) and data and SENSITIVE.search(key) and not data.startswith(("/", "http")):
        return "<not exported>"
    return data


# -- variables and files -> answers ---------------------------------------------------------------------
def _list(value: str | None) -> list[str]:
    return [x.strip() for x in (value or "").split(",") if x.strip()]


def _host_suffix(host: str) -> str:
    return host.split(".", 1)[1] if "." in host else ""


def _yaml(text: str | None) -> Any:
    if not text:
        return None
    try:
        return yaml.safe_load(re.sub(r"!\w+", "", text))
    except yaml.YAMLError:
        return None


CONSUMED_EXTRA = ("NGVM_REF", "NGVM_RUN_MODE", "NGVM_PROJECT", "NGVM_K8S_NAMESPACE")


def answers_from(
    tid: str,
    project: str,
    host: str,
    variables: dict[str, Variable],
    files: dict[str, str | None],
) -> tuple[dict[str, Any], dict[str, str], list[str]]:
    """The answers of `ngvm tenant new` that this tenant's variables and files give, where each comes
    from, and what could not be told (asked by `--from`)."""
    a: dict[str, Any] = {}
    origin: dict[str, str] = {}
    used: set[str] = set()
    notes: list[str] = []

    def var(key: str) -> Variable | None:
        v = variables.get(key) or variables.get("A2VM_" + key[5:] if key.startswith("NGVM_") else "")
        if v is not None:
            used.add(v.key)
        return v

    def put(path: str, value: Any, source: str) -> None:
        if value is None:
            return
        _set(a, path, value)
        origin[path] = source

    def from_var(path: str, key: str, convert: Callable[[str], Any] = str) -> Any:
        v = var(key)
        if v is None or v.value is None:
            return None
        value = convert(v.value)
        where = "project" if v.scope == "project" else "group " + v.scope
        put(path, value, f"{v.key} ({where}{', set as ' + v.legacy if v.legacy else ''})")
        return value

    def present(key: str) -> bool:
        return var(key) is not None

    # 1. identity, from client.yaml
    client = _yaml(files.get("client.yaml")) or {}
    c = client.get("client") or {}
    put("tenant.id", c.get("id") or tid, "client.yaml" if c.get("id") else "the project's name")
    put("tenant.name", c.get("name"), "client.yaml")
    put("tenant.language", c.get("language"), "client.yaml")
    put("tenant.timezone", (client.get("sla") or {}).get("timezone"), "client.yaml (sla)")

    # 2. GitLab and the cluster
    put("gitlab.host", host or None, "--host")
    put("gitlab.tenants_group", project.rsplit("/", 1)[0] if "/" in project else None, "the project's path")
    put("gitlab.project", project, "the project's path")
    ci = _yaml(files.get(".gitlab-ci.yml")) or {}
    include = ci.get("include") or []
    include = include[0] if isinstance(include, list) and include else include
    if isinstance(include, dict):
        put("gitlab.code_project", include.get("project"), ".gitlab-ci.yml (include)")
        put("gitlab.ref", include.get("ref"), ".gitlab-ci.yml (include)")
    from_var("gitlab.agent", "NGVM_K8S_CONTEXT")
    alerts_host = from_var("hosts.alerts", "NGVM_ALERTS_HOST")
    intake_host = from_var("hosts.intake", "NGVM_INTAKE_HOST")
    suffix = _host_suffix(alerts_host or intake_host or "")
    put("cluster.domain", suffix or None, "the host names (NGVM_ALERTS_HOST)")
    if not from_var("cluster.ingress_controller", "NGVM_INTAKE_INGRESS_CONTROLLER"):
        put("cluster.ingress_controller", "nginx", "no NGVM_INTAKE_INGRESS_CONTROLLER: the default")
    if not from_var("cluster.ingress_class", "NGVM_INTAKE_INGRESS_CLASS"):
        put("cluster.ingress_class", "", "not set: the cluster's default class")
    if not from_var("cluster.cluster_issuer", "NGVM_INTAKE_CLUSTER_ISSUER"):
        put("cluster.cluster_issuer", "", "not set: certificates given")
    put("cluster.database", (from_var("cluster.database", "NGVM_DATABASE", lambda s: s.lower() == "true") or False),
        "NGVM_DATABASE")  # fmt: skip
    if not from_var("cluster.storage_class", "NGVM_DATABASE_STORAGE_CLASS"):
        put("cluster.storage_class", "", "not set: the cluster's default")
    if from_var("cluster.image_registry", "NGVM_IMAGE_REGISTRY"):
        put("cluster.other_registry", True, "NGVM_IMAGE_REGISTRY set")
        from_var("cluster.registry_user", "NGVM_REGISTRY_USER")
        var("NGVM_REGISTRY")
    else:
        put("cluster.other_registry", False, "no NGVM_IMAGE_REGISTRY")
    var("NGVM_REGISTRY_PASSWORD")
    if from_var("cluster.https_proxy", "NGVM_HTTPS_PROXY"):
        put("cluster.proxy", True, "NGVM_HTTPS_PROXY set")
        if not from_var("cluster.no_proxy", "NGVM_NO_PROXY", _list):
            put("cluster.no_proxy", [], "no NGVM_NO_PROXY")
        put("cluster.proxy_tls_inspection", present("NGVM_PROXY_CA"), "NGVM_PROXY_CA set or not")
    else:
        put("cluster.proxy", False, "no NGVM_HTTPS_PROXY")
    if not from_var("intel.url", "NGVM_INTEL_URL"):
        put("intel.url", "", "no NGVM_INTEL_URL")
    var("NGVM_INTEL_TOKEN")
    if from_var("cluster.relay_url", "NGVM_RELAY_URL"):
        put("cluster.relay", True, "NGVM_RELAY_URL set")
        from_var("cluster.relay_hosts", "NGVM_RELAY_HOSTS", _list)
        var("NGVM_RELAY_TOKEN")
    else:
        put("cluster.relay", False, "no NGVM_RELAY_URL")
    from_var("cluster.watch_schedule", "NGVM_WATCH_SCHEDULE")
    if not from_var("cluster.daily_schedule", "NGVM_K8S_SCHEDULE"):
        put("cluster.daily_schedule", "45 5 * * *", "no NGVM_K8S_SCHEDULE: the default")

    # 3. sign-in
    if from_var("hosts.idp", "NGVM_DEV_IDP_HOST"):
        put("signin.mode", "dev", "NGVM_DEV_IDP_HOST set")
        from_var("signin.dev_users", "NGVM_DEV_IDP_USERS", _list)
        put("cluster.private_ca", present("NGVM_OIDC_CA"), "NGVM_OIDC_CA set or not")
        var("NGVM_DEV_IDP_PORTAL")
    elif from_var("signin.issuer", "NGVM_OIDC_ISSUER"):
        put("signin.mode", "oidc", "NGVM_OIDC_ISSUER set")
        from_var("signin.client_id", "NGVM_OIDC_CLIENT_ID")
        from_var("signin.readers", "NGVM_OIDC_READERS", _list)
        from_var("signin.validators", "NGVM_OIDC_VALIDATORS", _list)
        if not from_var("signin.admins", "NGVM_OIDC_ADMINS", _list):
            put("signin.admins", [], "no NGVM_OIDC_ADMINS")
        put("signin.private_ca", present("NGVM_OIDC_CA"), "NGVM_OIDC_CA set or not")
        var("NGVM_OIDC_CLIENT_SECRET")
    var("NGVM_OIDC_CA")

    # 4. LLM
    enabled = from_var("llm.enabled", "NGVM_LLM_ENABLED", lambda s: s.lower() == "true")
    if enabled or (enabled is None and present("NGVM_LLM_BASE_URL")):
        put("llm.enabled", True, origin.get("llm.enabled", "NGVM_LLM_BASE_URL set"))
        from_var("llm.base_url", "NGVM_LLM_BASE_URL")
        from_var("llm.model", "NGVM_LLM_MODEL")
        put("llm.api_key", present("LLM_API_KEY"), "LLM_API_KEY set or not")
        chat = from_var("hosts.chat", "NGVM_CHAT_HOST")
        put("llm.chat", bool(chat), "NGVM_CHAT_HOST set or not")
    elif enabled is None:
        put("llm.enabled", False, "no NGVM_LLM_*")

    # 5. watch, from client.yaml and the variables
    al = client.get("alerts") or {}
    put("watch.level", al.get("level"), "client.yaml (alerts)")
    put("watch.mail_kinds", al.get("mail_kinds"), "client.yaml (alerts)")
    put("watch.max_mails", al.get("max_mails_per_passage"), "client.yaml (alerts)")
    from_var("watch.analysts", "NGVM_ANALYST_TO", _list)
    recipients = al.get("recipients")
    if not recipients:
        contacts = (_yaml(files.get("contacts.yaml")) or {}).get("contacts") or []
        recipients = [x["email"] for x in contacts if x.get("email") and x.get("active", True)]
    put("watch.recipients", list(recipients or []), "client.yaml or contacts.yaml")
    put("watch.watchlist", list(al.get("watchlist") or []), "client.yaml (alerts)")
    put("watch.share_technologies", bool(al.get("share_technologies")), "client.yaml (alerts)")
    put("watch.teams", present("NGVM_TEAMS_WEBHOOK"), "NGVM_TEAMS_WEBHOOK set or not")
    auto = al.get("auto_send") or {}
    put("watch.auto_send", bool(auto), "client.yaml (alerts.auto_send)")
    if auto:
        put("watch.auto_kinds", list(auto.get("kinds") or []), "client.yaml (alerts.auto_send)")
        windows = auto.get("windows") or []
        week = next((w for w in windows if w.get("days") == "mon-fri"), {})
        put("watch.auto_from", week.get("from"), "client.yaml (alerts.auto_send)")
        put("watch.auto_to", week.get("to"), "client.yaml (alerts.auto_send)")
        put("watch.auto_weekend", any(w.get("days") == "sat-sun" for w in windows), "client.yaml (alerts.auto_send)")
        put("watch.teams_client", bool(auto.get("teams")), "client.yaml (alerts.auto_send)")
    var("NGVM_TEAMS_CLIENT_WEBHOOK")
    put("watch.gti", bool(from_var("watch.gti", "NGVM_GTI_ENABLED", lambda s: s.lower() == "true")),
        origin.get("watch.gti", "no NGVM_GTI_ENABLED"))  # fmt: skip
    var("GTI_API_KEY")
    if from_var("mail.smtp_host", "NGVM_SMTP_HOST"):
        put("mail.transport", "smtp", "NGVM_SMTP_HOST set")
        from_var("mail.smtp_port", "NGVM_SMTP_PORT", int)
        from_var("mail.smtp_tls", "NGVM_SMTP_TLS")
        if not from_var("mail.smtp_user", "NGVM_SMTP_USER"):
            put("mail.smtp_user", "", "no NGVM_SMTP_USER")
        var("NGVM_SMTP_PASSWORD")
    elif (var("NGVM_MAIL_TRANSPORT") or Variable("", "", "")).value == "graph":
        put("mail.transport", "graph", "NGVM_MAIL_TRANSPORT")
        from_var("mail.graph_tenant_id", "NGVM_GRAPH_TENANT_ID")
        from_var("mail.graph_client_id", "NGVM_GRAPH_CLIENT_ID")
        from_var("mail.graph_sender", "NGVM_GRAPH_SENDER")
        var("NGVM_GRAPH_CLIENT_SECRET")
    else:
        put("mail.transport", "none", "no mail variable")
    from_var("mail.from", "NGVM_MAIL_FROM")

    # 6. prioritisation, from client.yaml
    put("priority.sla", "client" if client.get("sla") else "bod", "client.yaml (sla present or not)")
    sla = {k: v for k, v in (client.get("sla") or {}).items() if k != "timezone"}
    if sla.get("rules"):  # v0.37.1: the tenant's own delays, not the questionnaire's four
        put("priority.sla_policy", sla, "client.yaml (sla)")
    for rule in ((client.get("alerts") or {}).get("kinds") or {}).get("untriaged") or []:
        when = rule.get("when") or {}
        if rule.get("kind") == "hot_topic" and "epss_min" in when:
            put("priority.hot_topic_epss", float(when["epss_min"]), "client.yaml (alerts.kinds)")
    d = client.get("defaults") or {}
    put("priority.default_exposure", d.get("exposure"), "client.yaml (defaults)")
    put("priority.default_mission", d.get("mission_prevalence"), "client.yaml (defaults)")
    put("priority.default_owner", d.get("owner"), "client.yaml (defaults)")
    rules = []
    for r in client.get("rules") or []:
        on = "tag" if "tag" in r else "hostname" if "hostname" in r else ""
        exposure = (r.get("set") or {}).get("exposure")
        if not on or not exposure:
            what = r.get("description", r)
            notes.append(f"client.yaml: a rule the questionnaire cannot hold (kept by --rebuild): {what}")
            continue
        entry = {"match_on": on, "match": r[on], "exposure": exposure, "description": r.get("description") or ""}
        also = {k: v for k, v in (r.get("set") or {}).items() if k != "exposure"}
        if also:  # v0.37.1: what the rule sets besides the exposure (mission, owner...)
            entry["also"] = also
        rules.append(entry)
    put("priority.rules", rules, "client.yaml (rules)")

    # 7. collectors, from collectors.yaml (the connectors' details are on their VMs)
    reverse: dict[str, str] = {}
    for kind, spec in CONNECTORS.items():
        for s in spec["sources"]:
            reverse.setdefault(s, kind)
    reverse.update({"trivy": "ssh", "dnf-updateinfo": "ssh"})
    collectors = []
    for item in (_yaml(files.get("collectors.yaml")) or {}).get("collectors") or []:
        cid = str(item.get("id") or "")
        name = cid[len(tid) + 1 :] if cid.startswith(tid + "-") else cid
        m = re.search(r"\(([^)]+)\)\s*$", str(item.get("description") or ""))
        kinds = list(dict.fromkeys(reverse.get(s, s) for s in item.get("sources") or []))
        entry: dict[str, Any] = {"name": name, "connectors": [k for k in kinds if k in CONNECTORS]}
        if m:
            entry["vm"] = m.group(1)
        collectors.append(entry)
        notes.append(f"collector {cid}: its connectors' settings are on {entry.get('vm', 'its VM')} "
                     f"(/etc/ngvm/collector*/connectors.yaml): check them")  # fmt: skip
    put("collectors", collectors, "collectors.yaml")
    if collectors:
        from_var("intake.allow", "NGVM_INTAKE_ALLOW", _list)
    for key in variables:
        if key.startswith("NGVM_COLLECTOR_TOKEN_"):
            used.add(key)

    # 8. dispatch, from dispatch.yaml
    disp = _yaml(files.get("dispatch.yaml")) or {}
    target = ((disp.get("targets") or {}).get("itsm")) or {}
    if target:
        put("dispatch.enabled", True, "dispatch.yaml")
        put("dispatch.tool", target.get("type", "itop"), "dispatch.yaml")
        put("dispatch.url", target.get("url"), "dispatch.yaml")
        put("dispatch.user", target.get("user"), "dispatch.yaml")
        put("dispatch.caller", target.get("caller"), "dispatch.yaml")
        if target.get("type") == "servicenow":
            put("dispatch.assignment_group", target.get("assignment_group"), "dispatch.yaml")
        else:
            put("dispatch.organization", target.get("organization"), "dispatch.yaml")
        put("dispatch.automatic", (disp.get("tickets") or {}).get("automatic"), "dispatch.yaml")
        put("dispatch.private_ca", present("NGVM_DISPATCH_ITSM_CA"), "NGVM_DISPATCH_ITSM_CA set or not")
        if from_var("hosts.dispatch", "NGVM_DISPATCH_HOST"):
            put("dispatch.page", True, "NGVM_DISPATCH_HOST set")
            from_var("dispatch.remediators", "NGVM_OIDC_REMEDIATORS", _list)
        else:
            put("dispatch.page", False, "no NGVM_DISPATCH_HOST")
    else:
        put("dispatch.enabled", False, "no dispatch.yaml")
    for key in variables:
        if key.startswith("NGVM_DISPATCH_"):
            used.add(key)

    # 9. reporting
    if present("NGVM_REPORTING_DSN"):
        put("reporting.enabled", True, "NGVM_REPORTING_DSN set")
        if not from_var("reporting.grafana_url", "NGVM_GRAFANA_URL"):
            put("reporting.grafana_url", "", "no NGVM_GRAFANA_URL")
        var("NGVM_REPORTING_CA")
    else:
        put("reporting.enabled", False, "no NGVM_REPORTING_DSN")

    # What the questionnaire does not hold: the project's own variables, replayed by variables.sh;
    # the group's, inherited (set by groups.sh, not by the tenant).
    extra: dict[str, Any] = {}
    inherited: dict[str, str] = {}
    for key, v in sorted(variables.items()):
        if v.scope != "project":
            inherited[key] = v.scope
            continue
        if key in used or key in CONSUMED_EXTRA:
            continue
        flags = {k: True for k in ("masked", "hidden", "protected", "raw") if getattr(v, k)}
        if v.file:
            flags["file"] = True
        entry = {"secret": True, **flags} if is_secret(key, v) else {"value": v.value, **flags}
        extra[key] = entry
    if extra:
        a["extra_variables"] = extra
        origin["extra_variables"] = "the project's variables the questionnaire does not ask"
    if inherited:
        a["inherited"] = inherited
        origin["inherited"] = "variables of the parent groups: kept there"
    return a, origin, notes


# -- the secrets file -------------------------------------------------------------------------------------
def env_line(key: str, value: str) -> str:
    """KEY=value, or KEY=base64:… when the value holds a new line, a quote or spaces at its ends."""
    if re.search(r"[\n\r'\"\\]", value) or value != value.strip():
        return f"{key}=base64:" + base64.b64encode(value.encode()).decode()
    return f"{key}={value}"


def read_env(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        if value.startswith("base64:"):
            value = base64.b64decode(value[7:]).decode()
        out[key] = value
    return out


def write_private(path: Path, text: str) -> None:
    """A file only its owner reads, created so (never readable by others, not even for a moment)."""
    with contextlib.suppress(FileNotFoundError):
        path.unlink()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)


# -- the command ------------------------------------------------------------------------------------------
GROUPS_HEAD = """#!/bin/bash
# The CI/CD variables of the parent groups of {project}, as exported by `ngvm tenant export` on {day}.
# To rebuild the NGVM environment of a tenant: visible variables carry their value; a secret is read from
# group-secrets.env when given (bash groups.sh group-secrets.env), else asked with read -rs, never shown.
# A variable that exists is updated. Requires glab logged in to {host}.
set -u
export GITLAB_HOST={host}
SECRETS="${{1:-}}"

put() {{
  scope=$1; key=$2; value=$3; shift 3
  if printf '%s' "$value" | glab variable set "$key" "$@" --group "$scope" > /dev/null 2>&1 \\
    || printf '%s' "$value" | glab variable update "$key" "$@" --group "$scope" > /dev/null 2>&1; then
    echo "set     $scope $key"
  else
    echo "FAILED  $scope $key (glab variable set $key --group $scope)" >&2
  fi
}}
lookup() {{
  [ -n "$SECRETS" ] && [ -f "$SECRETS" ] || return 1
  line="$(grep -m1 "^$1=" "$SECRETS")" || return 1
  v="${{line#*=}}"
  case "$v" in base64:*) v="$(printf '%s' "${{v#base64:}}" | base64 --decode)";; esac
  printf '%s' "$v"
}}
secret() {{
  scope=$1; key=$2; shift 2
  if v="$(lookup "$scope/$key")"; then put "$scope" "$key" "$v" "$@"; unset v; return; fi
  printf '%s %s (empty: skip): ' "$scope" "$key"
  IFS= read -rs v; echo
  if [ -z "$v" ]; then echo "skipped $scope $key"; return; fi
  put "$scope" "$key" "$v" "$@"
  unset v
}}

"""


def _flags(v: Variable) -> str:
    out = []
    if v.masked or v.hidden:
        out.append("--masked")
    if v.protected:
        out.append("--protected")
    if v.raw:
        out.append("--raw")
    if v.file:
        out += ["--type", "file"]
    if v.environment not in ("*", ""):
        out += ["--scope", shlex.quote(v.environment)]
    return " ".join(out)


def cmd_export(
    project: str, out: str = ".", host: str = "", with_secrets: bool = False, local_dir: str = "",
    ref: str = "", kube: bool = True, context: str = "", run: Run = subprocess.run,
    write: Callable[[str], None] = print,
) -> int:  # fmt: skip
    glab = Glab(host, run)
    tid = project.rsplit("/", 1)[-1].lower().replace("_", "-")

    # the project's files: a clone given, else GitLab
    files: dict[str, str | None] = {}
    if local_dir:
        for name in PROJECT_FILES:
            p = Path(local_dir) / name
            files[name] = p.read_text(encoding="utf-8") if p.is_file() else None
        where = local_dir
    else:
        code, info = glab.json(f"projects/{quote(project, safe='')}")
        if code or not isinstance(info, dict):
            why = info.get("message", "") if isinstance(info, dict) else ""
            write(f"ERROR {project}: not read with glab ({why or 'glab auth login --hostname <host>?'})")
            return 2
        branch = ref or info.get("default_branch") or "main"
        for name in PROJECT_FILES:
            files[name] = glab.file(project, name, branch)
        where = f"{project}@{branch}"
    if not files.get("client.yaml"):
        write(f"ERROR {where}: no client.yaml: is it a tenant project?")
        return 2

    variables, groups, notes = read_variables(glab, project)
    namespace = (variables.get("NGVM_K8S_NAMESPACE") or Variable("", f"ngvm-{tid}", "")).value or f"ngvm-{tid}"

    # hidden values found again in the cluster (with the switch only)
    secret_data: dict[str, str] | None = None
    if with_secrets and kube:
        secret_data = kube_secret(run, namespace, "ngvm-tenant", context)
        if secret_data is None:
            notes.append(f"Kubernetes: the Secret ngvm-tenant of {namespace} not read (kubectl, context?)")
        for v in list(variables.values()) + groups:
            if v.value is not None:
                continue
            skey = secret_key_of(canonical(v.key))
            if secret_data and skey and secret_data.get(skey):
                v.value, v.recovered = secret_data[skey], f"Secret ngvm-tenant of {namespace}"
            elif canonical(v.key) == "NGVM_REGISTRY_PASSWORD":
                pw = registry_password(run, namespace, context)
                if pw:
                    v.value, v.recovered = pw, f"Secret ngvm-registry of {namespace}"
        for v in groups:  # a group's hidden value is the one the tenant sees, when it is the same variable
            seen = variables.get(canonical(v.key))
            same = seen is not None and seen.scope == v.scope and (seen.legacy or seen.key) == v.key
            if v.value is None and same and seen.value is not None:
                v.value, v.recovered = seen.value, seen.recovered

    answers, origin, more = answers_from(tid, project, host, variables, files)
    notes += more

    target = Path(out) / f"{tid}-export"
    (target / "project").mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        if text is not None:
            (target / "project" / name).write_text(text, encoding="utf-8")
    answers["source_files"] = str((target / "project").resolve())
    origin["source_files"] = "the project's files as they are: what --rebuild writes back"

    day = dt.date.today().isoformat()
    lines = [
        f"# Bootstrap of the tenant {tid}, exported by `ngvm tenant export {project}` on {day} from {where}.",
        "# ngvm tenant new --from <this file>: a new tenant like this one (its own id, hosts and collectors asked);",
        "# ngvm tenant new --from <this file> --rebuild: this tenant again. No secret is in this file.",
        _dump(answers).rstrip(),
        "",
        "# Where each answer comes from:",
    ]
    lines += [f"#   {path}: {source}" for path, source in origin.items()]
    if notes:
        lines += ["#", "# To check:"] + [f"#   {n}" for n in notes]
    (target / "tenant-answers.yaml").write_text("\n".join(lines) + "\n", encoding="utf-8")

    # secrets: the tenant's own (project) and the groups'
    tenant_secrets = {k: v for k, v in variables.items() if v.scope == "project" and is_secret(k, v)}
    group_secrets = [v for v in groups if is_secret(v.key, v)]
    exported = 0
    if with_secrets:
        head = (f"# Secrets of {project}, exported on {day}. Mode 0600; never commit it, never send it in clear.\n"
                "# bash variables.sh <this file> sets them without asking.\n")  # fmt: skip
        body = [env_line(k, v.value) for k, v in sorted(tenant_secrets.items()) if v.value is not None]
        write_private(target / "tenant-secrets.env", head + "\n".join(body) + "\n")
        gbody = [env_line(f"{v.scope}/{v.key}", v.value) for v in group_secrets if v.value is not None]
        write_private(target / "group-secrets.env",
                      head.replace("variables.sh", "groups.sh") + "\n".join(gbody) + "\n")  # fmt: skip
        exported = len(body) + len(gbody)
        (target / ".gitignore").write_text("tenant-secrets.env\ngroup-secrets.env\n", encoding="utf-8")

    # SECRETS.md: names, scopes and where to find them; never a value
    rows = ["| Variable | Set in | Exported | Where to find it again |", "| --- | --- | --- | --- |"]
    for v in [*sorted(tenant_secrets.values(), key=lambda x: x.key), *group_secrets]:
        scope = "the project" if v.scope == "project" else f"group `{v.scope}`"
        if not with_secrets:
            state = "no (without --with-secrets)"
        elif v.value is None:
            state = "**no**: hidden in GitLab" + ("" if v.hidden else ", not read")
        else:
            state = f"yes ({v.recovered})" if v.recovered else "yes (GitLab)"
        flags = ", ".join(k for k in ("masked", "hidden", "protected", "file") if getattr(v, k)) or "-"
        name = f"`{v.key}`" + (f" (set as `{v.legacy}`)" if v.legacy else "")
        rows.append(f"| {name} ({flags}) | {scope} | {state} | {help_for(v.key)} |")
    secrets_md = [
        f"# Secrets of the tenant `{tid}` (export of {day})",
        "",
        "No value is in this file. With `--with-secrets`, the values exported are in `tenant-secrets.env` (the",
        "project's) and `group-secrets.env` (the parent groups'), mode 0600: `bash variables.sh …/tenant-secrets.env`",
        "and `bash groups.sh …/group-secrets.env` set them without asking. A secret not exported is asked by",
        "the script, or set by hand where this table says it is found.",
        "",
        *rows,
        "",
    ]
    (target / "SECRETS.md").write_text("\n".join(secrets_md), encoding="utf-8")

    # the environment: the groups' variables and the releases
    env: dict[str, Any] = {"exported": day, "project": project, "namespace": namespace, "groups": {}}
    for v in groups:
        entry = {"masked": v.masked, "hidden": v.hidden, "protected": v.protected, "file": v.file}
        if not is_secret(v.key, v):
            entry["value"] = v.value
        env["groups"].setdefault(v.scope, {})[v.key] = entry
    if kube:
        env["releases"] = helm_releases(run, namespace, context)
        for ns in portal_namespaces(run, context):
            env["releases"] += helm_releases(run, ns, context)
    (target / "environment.yaml").write_text(
        f"# The NGVM environment of {project} (export of {day}): the parent groups' variables and the Helm\n"
        "# releases of the tenant and of the portal. groups.sh sets the variables again.\n" + _dump(env),
        encoding="utf-8",
    )
    script = [GROUPS_HEAD.format(project=project, day=day, host=host or "gitlab.example.org")]
    for v in groups:
        if is_secret(v.key, v):
            script.append(f"secret {shlex.quote(v.scope)} {v.key} {_flags(v)}".rstrip())
        else:
            script.append(f"put {shlex.quote(v.scope)} {v.key} {shlex.quote(v.value or '')} {_flags(v)}".rstrip())
    (target / "groups.sh").write_text("\n".join(script) + "\n", encoding="utf-8")
    (target / "groups.sh").chmod(0o755)

    write(f"Exported {project} into {target}:")
    for n in notes:
        write(f"  {n}")
    answered = sum(1 for _ in origin) - sum(1 for k in ("extra_variables", "inherited", "source_files") if k in origin)
    write(f"  {answered} answers, {len(answers.get('extra_variables') or {})} other variables of the project, "
          f"{len(groups)} variables of its groups")  # fmt: skip
    if with_secrets:
        missing = [v.key for v in [*tenant_secrets.values(), *group_secrets] if v.value is None]
        write(f"  {exported} secrets exported (mode 0600)" + (f"; not found: {', '.join(missing)} (SECRETS.md)"
                                                                 if missing else ""))  # fmt: skip
    else:
        write(f"  {len(tenant_secrets) + len(group_secrets)} secrets listed in SECRETS.md, not exported "
              "(--with-secrets)")  # fmt: skip
    write(f"Next: ngvm tenant new --from {target / 'tenant-answers.yaml'} --out <folder>  (add --rebuild for "
          f"{tid} itself)")  # fmt: skip
    return 0
