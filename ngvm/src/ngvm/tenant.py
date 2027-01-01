# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""Create a tenant with a questionnaire, and check one (v0.29.4).

`ngvm tenant new` asks, block by block, what a tenant needs — identity, cluster, sign-in, LLM, watch,
prioritisation, collectors, dispatch, reporting — with defaults, and writes the whole tenant project,
ready to push: `client.yaml`, `contacts.yaml`, `collectors.yaml`, `dispatch.yaml`, `.gitlab-ci.yml`;
for each collector its `collector.yaml`, its connectors and the install command; `variables.sh`,
which sets the GitLab CI/CD variables with glab (a secret is read with `read -rs` and piped, never
shown nor written); the line of the agent's `ci_access`; and `SETUP.md`, the steps in order.

The questionnaire never asks the value of a secret: only that there is one, and the scripts read
it when they run. The answers are kept in `tenant-answers.yaml`: `ngvm tenant new --answers` asks
again with them as defaults (to change a tenant), `--no-input` writes from them alone (to clone one).

v0.36.0: `ngvm tenant new --from <answers>` reviews instead of asking: the answers given are taken,
the defaults fill what they lack, only what is missing or refused is asked, then a summary by block
where you name the blocks to change (or open the answers in $EDITOR). A new tenant like the one
exported (`ngvm tenant export`, tenant_export.py) has its own id, hosts, collectors and recipients
asked; `--rebuild` keeps them all and writes the exported project's files back as they are.
`variables.sh <secrets file>` sets the secrets of that file without asking.

`ngvm tenant check <project folder>` audits a tenant project: its files, and its CI/CD variables
(names only) read with glab for the project and its parent groups, or from lists given.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import ipaddress
import json
import os
import re
import shlex
import shutil
import subprocess
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .profile import ProfileError, load_profile

ID = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
KEY = re.compile(r"^[A-Z][A-Z0-9_]{1,254}$")
EMAIL = re.compile(r"^[^@\s]+@[^@\s]+$")
ANSWERS = "tenant-answers.yaml"
PARTIAL = "tenant-answers.partial.yaml"  # v0.34.1: the answers so far, written as they come
BLOCKS = 9
SCHEMAS = Path(__file__).parent / "schemas"

# The sources each kind of connector pushes (collectors.yaml) and the files of its secrets on the
# collector (written by the SETUP's commands, owner 10001, mode 0600).
CONNECTORS: dict[str, dict[str, Any]] = {
    "ssh": {"sources": ["trivy", "dnf-updateinfo"], "secrets": {}},
    "openvas": {"sources": ["openvas"], "secrets": {}},
    "cyberwatch": {
        "sources": ["cyberwatch"],
        "secrets": {"access_key_file": "cyberwatch-access-key", "secret_key_file": "cyberwatch-secret-key"},
    },
    "sentinelone": {"sources": ["sentinelone"], "secrets": {"token_file": "sentinelone-token"}},
    "wazuh": {"sources": ["wazuh"], "secrets": {"password_file": "wazuh-password"}},
    "itop": {"sources": ["cmdb"], "secrets": {"password_file": "itop-password"}},
    # v0.31.0
    "servicenow": {"sources": ["cmdb"], "secrets": {"secret_file": "servicenow-password"}},
    # v0.32.0: exports dropped in a folder of the collector
    "easm": {"sources": ["easm"], "secrets": {}},
    "cspm": {"sources": ["cspm"], "secrets": {}},
    "tenable": {
        "sources": ["tenable"],
        "secrets": {"access_key_file": "tenable-access-key", "secret_key_file": "tenable-secret-key"},
    },
    # v0.30.0: Microsoft's, one Entra application (and its secret) for both
    "sentinel": {"sources": ["sentinel"], "secrets": {"client_secret_file": "azure-client-secret"}},
    "defender": {"sources": ["defender"], "secrets": {"client_secret_file": "azure-client-secret"}},
    "orca": {"sources": ["orca"], "secrets": {"token_file": "orca-token"}},  # v0.38.1
}
GUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


class TenantError(ValueError):
    pass


# -- the questionnaire ---------------------------------------------------------------------------------
def _get(data: Any, path: str) -> Any:
    for part in path.split("."):
        if isinstance(data, list):
            try:
                data = data[int(part)]
            except (ValueError, IndexError):
                return None
        elif isinstance(data, dict):
            data = data.get(part)
        else:
            return None
    return data


def _set(data: dict[str, Any], path: str, value: Any) -> None:
    parts = path.split(".")
    node: Any = data
    for i, part in enumerate(parts[:-1]):
        nxt = parts[i + 1]
        if isinstance(node, list):
            idx = int(part)
            while len(node) <= idx:
                node.append({} if not nxt.isdigit() else [])
            node = node[idx]
        else:
            if part not in node or node[part] is None:
                node[part] = [] if nxt.isdigit() else {}
            node = node[part]
    last = parts[-1]
    if isinstance(node, list):
        idx = int(last)
        while len(node) <= idx:
            node.append(None)
        node[idx] = value
    else:
        node[last] = value


@dataclass
class Prompter:
    """Asks a question, or answers it from the answers given (`interactive=False`). Every answer
    goes into `out`, at the path of its question.

    v0.34.1: the blocks and the questions are counted and shown; every answer is saved as it comes
    (`partial`), so that Ctrl-C loses nothing; a hint can go with a question; with `accept_known`
    (copying an existing tenant) a question already answered by `given` is not asked again, unless
    its path starts with one of `always_ask`."""

    given: dict[str, Any] = field(default_factory=dict)
    interactive: bool = True
    read: Callable[[str], str] = input
    write: Callable[[str], None] = print
    out: dict[str, Any] = field(default_factory=dict)
    partial: Path | None = None
    accept_known: bool = False
    always_ask: tuple[str, ...] = ()
    origin: str = ""
    # v0.34.1: what was found on the cluster (kubectl): ingress classes, issuers, cert-manager
    facts: dict[str, Any] = field(default_factory=dict)
    blocks: int = BLOCKS
    block: int = 0
    asked: int = 0
    # v0.36.0: review mode (`--from`): the answers given and the defaults are taken without a word,
    # only what is missing or refused is asked; `ask_blocks` are asked whole (the blocks to change)
    review: bool = False
    ask_blocks: set[int] | None = None
    titles: dict[int, str] = field(default_factory=dict)
    log: list[tuple[int, str, str, Any, str]] = field(default_factory=list)  # block, path, question, value, how
    # v0.37.1: in review mode, the paths of a new tenant (`OWN_ANSWERS` of a copy): asked even with a default
    own: tuple[str, ...] = ()

    def _own(self, path: str) -> bool:
        return any(path == o or path.startswith(o + ".") for o in self.own)

    def keep(self, path: str, label: str, shown: str = "") -> Any:
        """v0.37.1: an answer the questionnaire does not ask (the tenant's own SLA, what a rule sets besides
        the exposure), kept as given and shown in the summary."""
        known = _get(self.given, path)
        if known in (None, "", [], {}):
            return None
        _set(self.out, path, known)
        self.log.append((self.block, path, label, shown or str(known), "given"))
        return known

    def _reviewing(self) -> bool:
        return self.review and (self.ask_blocks is None or self.block not in self.ask_blocks)

    def section(self, title: str, note: str = "") -> None:
        self.block += 1
        self.titles[self.block] = title
        if self.interactive and not self._reviewing():
            where = f"block {self.block}/{self.blocks}, {self.asked} answered so far"
            self.write(f"\n== {title} ({where})" + (f" — {note}" if note else ""))

    def say(self, text: str) -> None:
        if self.interactive and not self._reviewing():
            self.write(f"   {text}")

    def ask(
        self,
        path: str,
        question: str,
        default: Any = None,
        kind: str = "text",
        choices: Iterable[str] | None = None,
        required: bool = True,
        check: Callable[[Any], str] | None = None,
        store: bool = True,
        hint: str = "",
        force: bool = False,
    ) -> Any:
        known = _get(self.given, path)
        default = known if known is not None else default
        options = list(choices or [])
        quick = self.accept_known and known is not None and not path.startswith(self.always_ask)
        how = "given" if known is not None else "default"
        if (
            self._reviewing()
            and not force
            and (known is not None or not _problem(default, kind, options, required, check))
            and not (known is None and self._own(path))
        ):
            quick = True  # v0.36.0: taken as it is; refused, it is asked below
        while True:
            if self.interactive and not quick:
                if hint:
                    self.write(f"   ({hint})")
                shown = _show(default, kind)
                hint_opts = f" [{'/'.join(options)}]" if options else ""
                raw = self.read(f"{question}{hint_opts}{f' ({shown})' if shown else ''}: ").strip()
                value = _parse(raw, kind) if raw else default
            else:
                value = default
            problem = _problem(value, kind, options, required, check)
            if not problem:
                break
            if not self.interactive or quick:
                if quick and self.interactive:  # a value copied that does not pass: asked after all
                    quick = False
                    if value not in (None, "", []):
                        self.write(f"   {question}: {problem} (the value given is not kept)")
                    default = None
                    how = "asked"
                    continue
                raise TenantError(f"{path}: {problem}")
            self.write(f"   {problem}")
        if not quick and self.interactive:
            how = "asked"
        if quick and self.interactive and not self.review:
            self.write(f"   {question}: {_show(value, kind) or '-'} (from {self.origin or 'the answers given'})")
        if store:
            self.log.append((self.block, path, question, value, how))
        if value is not None and store:
            _set(self.out, path, value)
            self.asked += 1
            self._save()
        return value

    def _save(self) -> None:
        if self.partial is None:
            return
        try:
            self.partial.parent.mkdir(parents=True, exist_ok=True)
            self.partial.write_text(_dump(self.out), encoding="utf-8")
        except OSError:
            self.partial = None  # saving is a convenience: never the reason to stop

    def count(self, path: str, question: str) -> int:
        known = _get(self.given, path)
        n = len(known) if isinstance(known, list) else 0
        if self.interactive and not (self._reviewing() and isinstance(known, list)):
            n = self.ask(path + "_count", question, n, "int", store=False, force=True)
        return int(n or 0)


def _show(value: Any, kind: str) -> str:
    if value is None or value == "":
        return ""
    if kind == "bool":
        return "y" if value else "n"
    if kind == "list":
        return ", ".join(map(str, value))
    return str(value)


def _parse(raw: str, kind: str) -> Any:
    if raw == "-":  # an empty answer, where a default would be taken
        return [] if kind == "list" else None
    if kind == "bool":
        return raw.lower() in ("y", "yes", "o", "oui", "true", "1")
    if kind == "int":
        try:
            return int(raw)
        except ValueError:
            return raw
    if kind == "float":
        try:
            return float(raw.replace(",", "."))
        except ValueError:
            return raw
    if kind == "list":
        return [x.strip() for x in raw.split(",") if x.strip()]
    return raw


def _problem(value: Any, kind: str, options: list[str], required: bool, check: Any) -> str:
    if value is None or value == "" or value == []:
        return "an answer is required" if required else ""
    if kind == "int" and not isinstance(value, int):
        return "a whole number is expected"
    if kind == "float" and not isinstance(value, (int, float)):
        return "a number is expected"
    if kind == "bool" and not isinstance(value, bool):
        return "y or n"
    if options and value not in options:
        return f"one of {', '.join(options)}"
    return check(value) if check else ""


def is_id(value: Any) -> str:
    return "" if ID.match(str(value)) else "lower-case letters, digits and dashes"


def is_url(value: Any) -> str:
    return "" if str(value).startswith(("https://", "http://")) else "an http(s) URL"


def is_https(value: Any) -> str:
    return "" if str(value).startswith("https://") else "an https URL"


def is_guid(value: Any) -> str:
    return "" if GUID.match(str(value)) else "a GUID (00000000-0000-0000-0000-000000000000)"


def is_host(value: Any) -> str:
    return "" if re.match(r"^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$", str(value)) else "a host name, without https://"


def are_emails(value: Any) -> str:
    bad = [v for v in value if not EMAIL.match(str(v))]
    return f"not an e-mail address: {', '.join(bad)}" if bad else ""


def are_cidrs(value: Any) -> str:
    for v in value:
        try:
            net = ipaddress.ip_network(str(v), strict=False)
        except ValueError:
            return f"not an address or network: {v}"
        if "/" not in str(v):  # v0.37.2: the mask forgotten went through unnoticed
            return f"{v}: the mask is missing, e.g. {net.network_address}/{net.max_prefixlen} for this address alone"
    return ""


def are_dev_users(value: Any) -> str:
    for v in value:
        mail, _, group = str(v).partition(":")
        if not EMAIL.match(mail) or group not in ("readers", "validators", "admins"):
            return f"{v}: expected e-mail:readers|validators|admins"
    return ""


def questionnaire(p: Prompter) -> dict[str, Any]:
    """Every question, in order; the answers in `p.out`."""
    p.section("1. Identity", "the tenant's id is the name of its GitLab project, in lower case")
    tid = p.ask("tenant.id", "Tenant id (= GitLab project name)", None, check=is_id)
    p.ask("tenant.name", "Name shown (client or perimeter)", tid.replace("-", " ").title())
    p.ask("tenant.language", "Language of the client's deliverables", "fr", choices=["fr", "en"])
    p.ask("tenant.timezone", "Time zone", "Europe/Paris")

    p.section("2. GitLab and the cluster")
    p.ask("gitlab.host", "GitLab host", "gitlab.example.org", check=is_host)
    p.ask("gitlab.code_project", "Path of the NGVM code project", "vulnops/ngvm")
    group = p.ask("gitlab.tenants_group", "Group of the tenant projects", "vulnops/clients")
    p.ask("gitlab.project", "Path of this tenant's project", f"{group}/{tid}")
    p.ask("gitlab.ref", "NGVM version (tag)", "v" + _version())
    p.ask("gitlab.agent", "Kubernetes agent (<agent project>:<agent name>)", None,
          hint="the value of NGVM_K8S_CONTEXT of an existing tenant, e.g. acme/ngvm/k8s:ngvm; "
               "--like <tenant project> proposes it")  # fmt: skip
    p.ask("cluster.domain", "Suffix of the tenant's host names", "apps.example.org", check=is_host,
          hint="not a domain to own: the end of ngvm-<tenant>.<suffix>, intake-<tenant>.<suffix>…, resolved by "
               "the cluster's DNS or /etc/hosts; that of an existing tenant's NGVM_INTAKE_HOST")  # fmt: skip
    classes = p.facts.get("ingress_classes") or []
    found = f"found on the cluster: {', '.join(classes)}" if classes else "kubectl get ingressclass lists them"
    p.ask("cluster.ingress_controller", "Ingress controller", "nginx", choices=["nginx", "traefik", "other"],
          hint=f"the controller that serves the ingress class; {found}")  # fmt: skip
    p.ask("cluster.ingress_class", "Ingress class (empty: the default)", "", required=False,
          hint="empty takes the class marked default; " + found)  # fmt: skip
    if p.facts.get("cert_manager") is False:  # v0.34.1: no ClusterIssuer resource on the cluster
        p.say("no cert-manager on the cluster: each host's certificate is a TLS Secret given (NGVM_*_TLS_SECRET)")
        _set(p.out, "cluster.cluster_issuer", "")
    else:
        issuers = p.facts.get("issuers") or []
        p.ask("cluster.cluster_issuer", "cert-manager ClusterIssuer (empty: certificates given)", "", required=False,
              hint=(f"found: {', '.join(issuers)}; " if issuers else "kubectl get clusterissuer lists them; ")
              + "empty: you give each host's certificate as a TLS Secret (NGVM_*_TLS_SECRET), made and "
              "renewed by you")  # fmt: skip
    p.ask("cluster.private_ca", "Are the certificates of the cluster from a private CA?", True, "bool")
    p.ask("cluster.database", "A PostgreSQL of the tenant (CloudNativePG)?", True, "bool")
    p.ask("cluster.storage_class", "Storage class (empty: the cluster's default)", "", required=False)
    if p.ask("cluster.other_registry", "Images from another registry than GitLab's (Harbor)?", False, "bool"):
        p.ask("cluster.image_registry", "Images path, e.g. harbor.example.org/ngvm", None)
        p.ask("cluster.registry_user", "Robot account allowed to pull", None,
              hint="Harbor: project > Robot Accounts, a project robot is named robot$<project>+<name>; "
                   "a public Harbor project needs none (any name)")  # fmt: skip
    if p.ask("cluster.proxy", "A corporate proxy for the pods?", False, "bool"):
        p.ask("cluster.https_proxy", "Proxy URL", None, check=is_url)
        p.ask("cluster.no_proxy", "Hosts reached directly (comma-separated)", [], "list", required=False,
              hint="the internal suffixes (e.g. .lan, .corp.example) and the LLM's host; the cluster's own "
                   "services are added already")  # fmt: skip
        p.ask("cluster.proxy_tls_inspection", "Does the proxy inspect TLS (its CA to add)?", False, "bool")
    # v0.34.1: the shared service first: a tenant that reads it never talks to the relay itself
    intel = p.ask("intel.url", "Shared intelligence service URL (empty: none)", "", required=False,
                  hint="NGVM_INTEL_URL of the tenants' group when a shared service exists")  # fmt: skip
    if intel:
        p.say("with a shared intelligence service the tenant never reaches the relay: only the shared service does")
        _set(p.out, "cluster.relay", False)
    elif p.ask("cluster.relay", "Public sources through a relay?", False, "bool"):
        p.ask("cluster.relay_url", "Relay URL", None, check=is_https)
        p.ask("cluster.relay_hosts", "Hosts behind the relay (comma-separated)", None, "list")
        p.ask("cluster.watch_schedule", "Watch schedule while the relay is up", "*/10 7-18 * * 1-5",
              hint="the relay's hours: no passage while it is down (docs/relay.md)")  # fmt: skip
    p.ask("cluster.daily_schedule", "Daily run (cron, Europe/Paris)", "45 5 * * *")

    p.section("3. Analysts' sign-in")
    domain = p.out["cluster"]["domain"]
    p.ask("hosts.alerts", "Host of the analysts' pages", f"ngvm-{tid}.{domain}", check=is_host)
    mode = p.ask("signin.mode", "Identity provider", "dev", choices=["dev", "oidc"])
    if mode == "dev":
        p.ask("hosts.idp", "Host of the dev Keycloak", f"idp-{tid}.{domain}", check=is_host)
        p.ask("signin.dev_users", "Accounts, e-mail:readers|validators|admins", None, "list", check=are_dev_users)
    else:
        p.ask("signin.issuer", "Issuer (realm URL)", None, check=is_https)
        p.ask("signin.client_id", "Client id", f"ngvm-{tid}")
        p.ask("signin.readers", "Readers' groups", ["NGVM-Analysts"], "list")
        p.ask("signin.validators", "Validators' groups", ["NGVM-Validators"], "list")
        p.ask("signin.admins", "Chat admins' groups (empty: the local admin)", [], "list", required=False)
        p.ask("signin.private_ca", "Is the provider's certificate from a private CA?", False, "bool")

    p.section("4. LLM")
    if p.ask("llm.enabled", "An LLM (prose, triage help, chat)?", True, "bool"):
        p.ask("llm.base_url", "Endpoint(s), comma-separated", None, check=is_url)
        p.ask("llm.model", "Model, as the server names it", None)
        p.ask("llm.api_key", "Does the server need an API key?", False, "bool")
        if p.ask("llm.chat", "The analysts' chat?", True, "bool"):
            p.ask("hosts.chat", "Host of the chat", f"chat-{tid}.{domain}", check=is_host)

    p.section("5. Watch")
    p.ask("watch.level", "Alerts drafted", "all", choices=["urgent", "all"])
    p.ask(
        "watch.mail_kinds", "Kinds mailed to the analysts", ["alerte", "hot_topic"], "list",
        check=lambda v: "" if set(v) <= {"alerte", "hot_topic", "information"} else "alerte, hot_topic, information",
    )  # fmt: skip
    p.ask("watch.max_mails", "Mails per passage at most (0: no cap)", 20, "int")
    p.ask("watch.analysts", "Analysts who validate (e-mails)", None, "list", check=are_emails)
    p.ask("watch.recipients", "Client recipients (e-mails, empty: contacts.yaml only)", [], "list", required=False)
    p.ask("watch.watchlist", "Products watched without being assets ('vendor product')", [], "list", required=False)
    p.ask("watch.share_technologies", "Share the declared technologies with the shared service?", False, "bool")
    p.ask("watch.teams", "Post the alerts to a Teams channel?", False, "bool")
    if p.ask("watch.auto_send", "Send some kinds to the client without an analyst, out of hours?", False, "bool"):
        kinds = {"alerte", "hot_topic", "information"}
        p.ask("watch.auto_kinds", "Kinds sent by themselves", ["alerte", "hot_topic"], "list",
              check=lambda v: "" if v and set(v) <= kinds else "alerte, hot_topic, information")  # fmt: skip
        p.ask("watch.auto_from", "Weekdays: from (HH:MM)", "18:30")
        p.ask("watch.auto_to", "Weekdays: to (HH:MM, the next morning)", "08:00")
        p.ask("watch.auto_weekend", "And the whole weekend?", True, "bool")
        p.ask("watch.teams_client", "Also to the client's Teams channel (its webhook)?", False, "bool")
    p.ask("watch.gti", "GTI for this tenant?", False, "bool")
    transport = p.ask("mail.transport", "Mail transport", "smtp", choices=["smtp", "graph", "none"])
    if transport == "smtp":
        p.ask("mail.smtp_host", "SMTP host", None, check=is_host)
        p.ask("mail.smtp_port", "SMTP port", 587, "int")
        p.ask("mail.smtp_tls", "SMTP TLS", "starttls", choices=["starttls", "ssl", "none"])
        p.ask("mail.smtp_user", "SMTP user (empty: none)", "", required=False)
    elif transport == "graph":
        p.ask("mail.graph_tenant_id", "Entra tenant id", None)
        p.ask("mail.graph_client_id", "Application (client) id", None)
        p.ask("mail.graph_sender", "Mailbox that sends", None, check=lambda v: are_emails([v]))
    if transport != "none":
        p.ask("mail.from", "Sender shown", "Veille vulnérabilités <noreply@example.org>")

    p.section("6. Prioritisation")
    if p.ask("priority.sla", "Delays", "bod", choices=["bod", "client"]) == "client":
        policy = _get(p.given, "priority.sla_policy")
        n = len(policy.get("rules") or []) if isinstance(policy, dict) else 0
        p.keep("priority.sla_policy", "The tenant's own delays", f"{n} rules (client.yaml of the tenant exported)")
    p.ask("priority.hot_topic_epss", "EPSS from which an untriaged alert is a Hot Topic", 0.8, "float")
    p.ask("priority.default_exposure", "Exposure of an asset nothing describes", "controlled",
          choices=["open", "controlled", "small"])  # fmt: skip
    p.ask("priority.default_mission", "Mission prevalence by default", "support",
          choices=["minimal", "support", "essential"])  # fmt: skip
    p.ask("priority.default_owner", "Owner by default", f"{tid}-admin")
    rules = p.count("priority.rules", "How many attribute rules (hostname or tag)?")
    for i in range(rules):
        base = f"priority.rules.{i}"
        on = p.ask(f"{base}.match_on", f"Rule {i + 1}: matched on", "hostname", choices=["hostname", "tag"])
        p.ask(f"{base}.match", f"Rule {i + 1}: {on} glob (e.g. 'web*' or 'cyberwatch:Exposés Internet')", None)
        p.ask(f"{base}.exposure", f"Rule {i + 1}: exposure", "controlled", choices=["open", "controlled", "small"])
        p.ask(f"{base}.description", f"Rule {i + 1}: description", f"rule {i + 1}")
        given_also = _get(p.given, f"{base}.also")
        shown = ", ".join(f"{k}: {v}" for k, v in given_also.items()) if isinstance(given_also, dict) else ""
        also = p.keep(f"{base}.also", f"Rule {i + 1}: sets as well", shown)
        if also is not None and not isinstance(also, dict):
            raise TenantError(f"{base}.also: a mapping of attributes")

    p.section("7. Collectors", "one per network or VM; a VM may serve several tenants (--instance)")
    n = p.count("collectors", "How many collectors?")
    if n:
        p.ask("hosts.intake", "Host of the push endpoint", f"intake-{tid}.{domain}", check=is_host)
        p.ask("intake.allow", "Addresses of the collectors (CIDR, comma-separated)", None, "list", check=are_cidrs)
    for i in range(n):
        base = f"collectors.{i}"
        name = p.ask(f"{base}.name", f"Collector {i + 1}: short name", "lan" if i == 0 else f"net{i + 1}", check=is_id)
        vm = p.ask(f"{base}.vm", f"Collector {i + 1}: its VM (ssh host)", None,
                   hint="its full name (vm01.example.org); user@vm01.example.org when ~/.ssh/config does not "
                   "set the user")  # fmt: skip
        shared = vm in (p.facts.get("tenant_vms") or {})  # v0.37.1: a VM that already serves another tenant
        hint = f"{vm} already serves {p.facts['tenant_vms'][vm]}: an instance keeps both apart" if shared else ""
        p.ask(f"{base}.instance", f"Collector {i + 1}: several tenants on this VM (an instance per tenant)?",
              shared, "bool", hint=hint)  # fmt: skip
        p.ask(f"{base}.schedule", f"Collector {i + 1}: daily time", "*-*-* 07:30:00")
        kinds = p.ask(
            f"{base}.connectors", f"Collector {i + 1} ({name}): connectors", ["ssh"], "list",
            check=lambda v: "" if set(v) <= set(CONNECTORS) else "among " + ", ".join(CONNECTORS),
        )  # fmt: skip
        if "openvas" in kinds:
            p.ask(f"{base}.openvas.hosts", "OpenVAS: networks scanned (CIDR)", None, "list", check=are_cidrs)
            p.ask(f"{base}.openvas.socket_volume", "OpenVAS: volume of gvmd's socket",
                  "greenbone-community-edition_gvmd_socket_vol")  # fmt: skip
        if "cyberwatch" in kinds:
            p.ask(f"{base}.cyberwatch.url", "Cyberwatch: URL of the master", None, check=is_https)
            p.ask(f"{base}.cyberwatch.groups", "Cyberwatch: groups read (empty: all)", [], "list", required=False)
            p.ask(f"{base}.cyberwatch.private_ca", "Cyberwatch: certificate from a private CA?", True, "bool")
        if "sentinelone" in kinds:
            p.ask(f"{base}.sentinelone.url", "SentinelOne: console URL", None, check=is_https)
            p.ask(f"{base}.sentinelone.site_ids", "SentinelOne: site ids (empty: the token's scope)", [], "list",
                  required=False)  # fmt: skip
            p.ask(f"{base}.sentinelone.hosts", "SentinelOne: hosts kept, * as wildcard (empty: all)", [], "list",
                  required=False)  # fmt: skip
        if "orca" in kinds:  # v0.38.1
            p.ask(f"{base}.orca.url", "Orca: API URL of the region", "https://api.orcasecurity.io", check=is_https)
            p.ask(f"{base}.orca.hosts", "Orca: hosts kept, * as wildcard (empty: all)", [], "list", required=False)
        if "wazuh" in kinds:
            p.ask(f"{base}.wazuh.url", "Wazuh: URL (indexer :9200 or manager :55000)", None, check=is_https)
            p.ask(f"{base}.wazuh.api", "Wazuh: API", "indexer", choices=["indexer", "manager"])
            p.ask(f"{base}.wazuh.user", "Wazuh: read-only user", "ngvm-read")
        if "sentinel" in kinds or "defender" in kinds:
            p.ask(f"{base}.azure.client_id", "Entra: application (client) id", None, check=is_guid)
        if "sentinel" in kinds:
            p.ask(f"{base}.sentinel.tenant_id", "Sentinel: tenant of the workspace (yours under Lighthouse)", None,
                  check=is_guid)  # fmt: skip
            p.ask(f"{base}.sentinel.workspace_id", "Sentinel: workspace id", None, check=is_guid)
            p.ask(f"{base}.sentinel.exposure", "Sentinel: firewall tables read for the exposure",
                  ["CommonSecurityLog", "AZFWNatRule"], "list", required=False)  # fmt: skip
            p.ask(f"{base}.sentinel.resource_graph", "Sentinel: also the Azure tags and patches (role Reader)?",
                  False, "bool")  # fmt: skip
        if "defender" in kinds:
            p.ask(f"{base}.defender.tenant_id", "Defender: the client's tenant id", None, check=is_guid)
            p.ask(f"{base}.defender.url", "Defender: API URL", "https://api.securitycenter.microsoft.com",
                  check=is_https)  # fmt: skip
        if "itop" in kinds:
            p.ask(f"{base}.itop.url", "iTop: URL", None, check=is_https)
            p.ask(f"{base}.itop.user", "iTop: read-only user", "ngvm-cmdb")
            p.ask(f"{base}.itop.organization", "iTop: organisation (empty: all)", "", required=False)
        if "servicenow" in kinds:  # v0.31.0
            p.ask(f"{base}.servicenow.url", "ServiceNow: URL of the instance", None, check=is_https)
            p.ask(f"{base}.servicenow.user", "ServiceNow: read-only user (cmdb_read)", "ngvm-cmdb")
            p.ask(f"{base}.servicenow.query", "ServiceNow: encoded query of the CIs (empty: all)", "", required=False)
        for kind, label in (("easm", "EASM (Tenable ASM, ShadowMap…)"), ("cspm", "CSPM (Tenable Cloud Security…)")):
            if kind in kinds:  # v0.32.0
                p.ask(f"{base}.{kind}.observer", f"{label}: its name, as the provenance says it", label.split(" (")[0])
        if "tenable" in kinds:  # v0.31.0
            p.ask(f"{base}.tenable.url", "Tenable: URL", "https://cloud.tenable.com", check=is_https)
            p.ask(f"{base}.tenable.api", "Tenable: API", "vm", choices=["vm", "one"])

    p.section("8. Dispatch")
    if p.ask("dispatch.enabled", "Remediation tickets in an ITSM (iTop, ServiceNow)?", False, "bool"):
        tool = p.ask("dispatch.tool", "Which ITSM", "itop", choices=["itop", "servicenow"])
        if tool == "servicenow":  # v0.31.0
            p.ask("dispatch.url", "ServiceNow URL (https://<instance>.service-now.com)", None, check=is_https)
            p.ask("dispatch.user", "ServiceNow user that writes tickets (role itil)", "ngvm-itsm")
            p.ask("dispatch.assignment_group", "Assignment group of the tickets", None, required=False)
            p.ask("dispatch.caller", "Caller of the tickets (user name or e-mail)", "ngvm-itsm")
        else:
            p.ask("dispatch.url", "iTop URL", None, check=is_https)
            p.ask("dispatch.user", "iTop user that writes tickets", "ngvm-itsm")
            p.ask("dispatch.organization", "iTop organisation", p.out["tenant"]["name"])
            p.ask("dispatch.caller", "iTop Person the tickets come from (name or e-mail)", "NGVM")
        p.ask("dispatch.automatic", "Tickets sent by themselves", "none", choices=["none", "act", "act-attend"])
        p.ask("dispatch.private_ca", "iTop certificate from a private CA?", False, "bool")
        if p.ask("dispatch.page", "Requests for remediation from the dashboards (a page)?", False, "bool"):
            p.ask("hosts.dispatch", "Host of that page", f"dispatch-{tid}.{domain}", check=is_host)
            p.ask("dispatch.remediators", "Groups that may ask", ["NGVM-Remediation"], "list")

    p.section("9. Reporting")
    if p.ask("reporting.enabled", "Publish to a reporting portal (Grafana)?", False, "bool"):
        p.ask("reporting.grafana_url", "Grafana URL (a card of /home, empty: none)", "", required=False)
    return p.out


def _version() -> str:
    from . import __version__

    return __version__


# -- what is written ----------------------------------------------------------------------------------
def _dump(data: Any) -> str:
    return yaml.safe_dump(data, sort_keys=False, allow_unicode=True, width=110)


def collector_id(a: dict[str, Any], c: dict[str, Any]) -> str:
    return f"{a['tenant']['id']}-{c['name']}"


def collector_dir(a: dict[str, Any], c: dict[str, Any]) -> str:
    return f"/etc/ngvm/collector-{a['tenant']['id']}" if c.get("instance") else "/etc/ngvm/collector"


def token_variable(cid: str) -> str:
    return "NGVM_COLLECTOR_TOKEN_" + cid.upper().replace("-", "_")


def rule_rank(rule: dict[str, Any]) -> int:
    """v0.37.1: the order of the rules written: tag rules, then the others, those matching every host last."""
    if "tag" in rule:
        return 0
    globs = [str(rule[k]) for k in ("hostname", "fqdn", "image") if k in rule]
    return 2 if globs and all(g.strip("*") == "" for g in globs) else 1


def client_yaml(a: dict[str, Any]) -> str:
    t, w, pr = a["tenant"], a["watch"], a["priority"]
    alerts: dict[str, Any] = {
        "level": w["level"],
        "mail_kinds": list(w["mail_kinds"]),
        "max_mails_per_passage": int(w["max_mails"]),
        "kinds": {
            "triaged": [
                {"kind": "alerte", "when": {"decision": "ACT"}},
                {"kind": "hot_topic", "when": {"decision": "ATTEND", "kev": True}},
                {"kind": "hot_topic", "when": {"decision": "ATTEND", "epss_min": 0.1}},
            ],
            "untriaged": [
                {"kind": "alerte", "when": {"kev": True}},
                {"kind": "hot_topic", "when": {"kev": False, "epss_min": float(pr["hot_topic_epss"])}},
            ],
        },
    }
    if w.get("recipients"):
        alerts["recipients"] = list(w["recipients"])
    if w.get("watchlist"):
        alerts["watchlist"] = list(w["watchlist"])
    if w.get("share_technologies"):
        alerts["share_technologies"] = True
    if w.get("auto_send"):  # v0.30.1
        windows: list[dict[str, str]] = [{"days": "mon-fri", "from": str(w["auto_from"]), "to": str(w["auto_to"])}]
        if w.get("auto_weekend"):
            windows.append({"days": "sat-sun"})
        alerts["auto_send"] = {"kinds": list(w["auto_kinds"]), "windows": windows, "teams": bool(w.get("teams_client"))}
    doc: dict[str, Any] = {
        "schema_version": 2,
        "client": {"id": t["id"], "name": t["name"], "updated": dt.date.today().isoformat(), "language": t["language"]},
        "defaults": {
            "exposure": pr["default_exposure"],
            "mission_prevalence": pr["default_mission"],
            "public_wellbeing_impact": "minimal",
            "owner": pr["default_owner"],
        },
        "alerts": alerts,
    }
    rules = []
    for r in pr.get("rules") or []:
        also = {k: v for k, v in (r.get("also") or {}).items() if k != "exposure"}  # v0.37.1
        rule = {"description": r["description"], r["match_on"]: r["match"], "set": {"exposure": r["exposure"], **also}}
        rules.append(rule)
    rules.sort(key=rule_rank)  # the first match wins: a tag rule first, a rule that matches every host last
    if rules:
        doc["rules"] = rules
    if pr["sla"] == "client" and isinstance(pr.get("sla_policy"), dict) and pr["sla_policy"].get("rules"):
        doc["sla"] = {**pr["sla_policy"], "timezone": t["timezone"]}  # v0.37.1: the tenant's own delays
    elif pr["sla"] == "client":
        doc["sla"] = {
            "calendar": "business",
            "holidays": "FR",
            "timezone": t["timezone"],
            "rules": [
                {"priority": "P0", "days": 2, "calendar": "calendar", "when": {"kev": True}},
                {"priority": "P1", "days": 5, "when": {"level": "ACT", "exposure": "open"}},
                {"priority": "P2", "days": 15, "when": {"level": "ACT"}},
                {"priority": "P3", "days": 90, "when": {"level": "ATTEND"}},
            ],
        }
    head = (
        f"# Profile of the tenant {t['id']} ({t['name']}), written by `ngvm tenant new` on "
        f"{dt.date.today().isoformat()}.\n# Rules, assets and SLA: docs/lld/triage-prioritization.md, docs/sla.md.\n"
    )
    return head + _dump(doc)


def contacts_yaml(a: dict[str, Any]) -> str:
    lang = a["tenant"]["language"]
    contacts = [{"email": e, "language": lang} for e in a["watch"].get("recipients") or []]
    if not contacts:
        contacts = [{"name": "To fill in", "email": f"security@{a['tenant']['id']}.example", "active": False}]
    return "# Who receives the alerts once validated (docs/alerts.md).\n" + _dump(
        {"schema_version": 1, "contacts": contacts}
    )


def collectors_yaml(a: dict[str, Any]) -> str:
    out = []
    for c in a.get("collectors") or []:
        sources: list[str] = []
        for kind in c["connectors"]:
            sources += [s for s in CONNECTORS[kind]["sources"] if s not in sources]
        out.append(
            {
                "id": collector_id(a, c),
                "description": f"{c['name']} collector ({c['vm']})",
                "sources": sources,
                "max_age_hours": 30,
            }
        )
    return "# The collectors that push to this tenant (docs/collectors.md §1).\n" + _dump({"collectors": out})


def dispatch_yaml(a: dict[str, Any]) -> str:
    d = a["dispatch"]
    if d.get("tool") == "servicenow":  # v0.31.0
        target: dict[str, Any] = {"type": "servicenow", "url": d["url"], "user": d["user"], "table": "incident",
                                  "caller": d["caller"], "due_field": "due_date"}  # fmt: skip
        if d.get("assignment_group"):
            target["assignment_group"] = d["assignment_group"]
    else:
        target = {"type": "itop", "url": d["url"], "user": d["user"], "organization": d["organization"],
                  "caller": d["caller"]}  # fmt: skip
    doc: dict[str, Any] = {
        "schema_version": 1,
        "mode": "dry-run",
        "targets": {"itsm": target},
        "tickets": {
            "target": "itsm",
            "automatic": d["automatic"],
            "resolve_when_fixed": True,
            "reopen_when_still_seen": True,
        },
    }
    if d.get("page"):
        doc["requests"] = {"targets": ["itsm"], "levels": ["ACT", "ATTEND", "TRACK"], "max_tickets": 50}
    return (
        "# Where the decisions go (docs/dispatch.md). dry-run first: the tickets are proposed and logged;\n"
        "# set mode: live once they look right. The password: NGVM_DISPATCH_ITSM_PASSWORD.\n" + _dump(doc)
    )


def gitlab_ci(a: dict[str, Any]) -> str:
    g = a["gitlab"]
    lines = [
        f"# Tenant {a['tenant']['id']}: everything comes from the NGVM code project, at a fixed version.",
        "include:",
        f"  - project: {g['code_project']}",
        f"    ref: {g['ref']}",
        "    file: templates/client-pipeline.yml",
        "",
        "variables:",
        f"  NGVM_REF: {g['ref']}  # keep equal to the include ref",
        "  NGVM_RUN_MODE: kubernetes",
    ]
    if g["code_project"] != "vulnops/ngvm":
        lines.append(f"  NGVM_PROJECT: {g['code_project']}")
    return "\n".join(lines) + "\n"


def targets_yaml(a: dict[str, Any], c: dict[str, Any]) -> str:
    doc: dict[str, Any] = {"client": a["tenant"]["id"]}
    if "ssh" in c["connectors"]:
        doc["ssh"] = {"user": "ngvm-scan", "identity_file": f"{collector_dir(a, c)}/ssh/scan_key"}
        doc["targets"] = [{"host": "server01.example.org", "methods": ["trivy"]}]
    return (
        "# The hosts this collector scans over SSH (docs/scanning.md). Replace the example target;\n"
        "# install-collector.sh adds the openvas section from --openvas-hosts.\n" + _dump(doc)
    )


def connectors_yaml(a: dict[str, Any], c: dict[str, Any]) -> str:
    """The connectors other than SSH and OpenVAS (which install-collector.sh writes itself)."""
    d = collector_dir(a, c)
    items: list[dict[str, Any]] = []
    for kind in c["connectors"]:
        if kind in ("ssh", "openvas"):
            continue
        conf = dict(c.get(kind) or {})
        entry: dict[str, Any] = {"name": f"{c['name']}-{kind}", "type": kind}
        if kind in ("easm", "cspm"):  # v0.32.0: the newest export of a folder of the collector
            entry["folder"] = f"/var/lib/ngvm/import/{kind}"
            if conf.get("observer"):
                entry["observer"] = conf["observer"]
        elif kind != "sentinel":
            entry["url"] = conf.get("url")
        if kind in ("sentinel", "defender"):
            entry.update(tenant_id=conf.get("tenant_id"), client_id=(c.get("azure") or {}).get("client_id"))
        if kind == "cyberwatch":
            if conf.get("groups"):
                entry["groups"] = list(conf["groups"])
            if conf.get("private_ca"):
                entry["ca_file"] = f"{d}/cyberwatch-ca.pem"
        elif kind == "sentinelone":
            if conf.get("site_ids"):
                entry["site_ids"] = list(conf["site_ids"])
            if conf.get("hosts"):
                entry["hosts"] = list(conf["hosts"])
        elif kind == "orca" and conf.get("hosts"):
            entry["hosts"] = list(conf["hosts"])
        elif kind == "wazuh":
            entry.update(api=conf.get("api", "indexer"), user=conf.get("user"))
        elif kind == "sentinel":
            entry["workspace_id"] = conf.get("workspace_id")
            if conf.get("exposure") is not None:
                entry["exposure"] = list(conf["exposure"])
            if conf.get("resource_graph"):
                entry["resource_graph"] = True
        elif kind == "itop":
            entry["user"] = conf.get("user")
            if conf.get("organization"):
                entry["organization"] = conf["organization"]
        elif kind == "servicenow":
            entry["user"] = conf.get("user")
            if conf.get("query"):
                entry["query"] = conf["query"]
        elif kind == "tenable":
            entry["api"] = conf.get("api") or "vm"
        for key, name in CONNECTORS[kind]["secrets"].items():
            entry[key] = f"{d}/{name}"
        items.append(entry)
    if not items:
        return ""
    return "# Connectors of this collector besides SSH and OpenVAS (install-collector.sh --connectors).\n" + "".join(
        "  - " + json.dumps(i, ensure_ascii=False) + "\n" for i in items
    )


def install_command(a: dict[str, Any], c: dict[str, Any]) -> str:
    image = f"{_image_registry(a)}/detect:{a['gitlab']['ref']}"
    parts = [
        "sudo bash install-collector.sh",
        f"--tenant {a['tenant']['id']}",
        f"--collector {collector_id(a, c)}",
        f"--service https://{a['hosts']['intake']}",
        f"--image {image}",
        f"--schedule {shlex.quote(c['schedule'])}",
    ]
    if c.get("instance"):
        parts.append(f"--instance {a['tenant']['id']}")
    if connectors_yaml(a, c):
        parts.append("--connectors connectors.yaml")
    if "openvas" in c["connectors"]:
        o = c["openvas"]
        parts += [f"--openvas-hosts {shlex.quote(', '.join(o['hosts']))}", f"--gvm-socket-volume {o['socket_volume']}"]
    return " ".join(parts)


def _image_registry(a: dict[str, Any]) -> str:
    cl = a["cluster"]
    if cl.get("other_registry"):
        return cl["image_registry"]
    return f"{a['gitlab']['host']}:5050/{a['gitlab']['code_project']}"


@dataclass(frozen=True)
class Var:
    key: str
    value: str | None  # None: a secret, read when the script runs
    kind: str = "visible"  # visible | secret | file
    note: str = ""
    masked: bool = True  # a secret: masked when GitLab accepts its characters


def variables(a: dict[str, Any]) -> list[Var]:
    """The CI/CD variables of the tenant project, visible ones with their value, secrets without."""
    g, cl, h = a["gitlab"], a["cluster"], a.get("hosts") or {}
    out = [Var("NGVM_K8S_CONTEXT", g["agent"])]
    if cl["daily_schedule"] != "45 5 * * *":
        out.append(Var("NGVM_K8S_SCHEDULE", cl["daily_schedule"]))
    if cl.get("watch_schedule"):
        out.append(Var("NGVM_WATCH_SCHEDULE", cl["watch_schedule"]))
    if cl.get("database"):
        out.append(Var("NGVM_DATABASE", "true"))
        if cl.get("storage_class"):
            out.append(Var("NGVM_DATABASE_STORAGE_CLASS", cl["storage_class"]))
    if cl.get("other_registry"):
        registry = cl["image_registry"].split("/", 1)[0]
        out += [
            Var("NGVM_IMAGE_REGISTRY", cl["image_registry"]),
            Var("NGVM_REGISTRY", registry),
            Var("NGVM_REGISTRY_USER", cl["registry_user"]),
            Var("NGVM_REGISTRY_PASSWORD", None, "secret", "the robot account's secret", masked=False),
        ]
    if cl.get("proxy"):
        out.append(Var("NGVM_HTTPS_PROXY", cl["https_proxy"]))
        if cl.get("no_proxy"):
            out.append(Var("NGVM_NO_PROXY", ",".join(cl["no_proxy"])))
        if cl.get("proxy_tls_inspection"):
            out.append(Var("NGVM_PROXY_CA", None, "file", "the CA of the proxy's TLS inspection (PEM)"))
    if cl.get("relay"):
        out += [
            Var("NGVM_RELAY_URL", cl["relay_url"]),
            Var("NGVM_RELAY_HOSTS", ",".join(cl["relay_hosts"])),
            Var("NGVM_RELAY_TOKEN", None, "secret", "the relay's token"),
        ]
    if a.get("intel", {}).get("url"):
        out += [
            Var("NGVM_INTEL_URL", a["intel"]["url"]),
            Var("NGVM_INTEL_TOKEN", None, "secret", "the shared service's token (from its tenant's variables)"),
        ]
    ingress = [Var("NGVM_INTAKE_INGRESS_CONTROLLER", cl["ingress_controller"])]
    if cl.get("ingress_class"):
        ingress.append(Var("NGVM_INTAKE_INGRESS_CLASS", cl["ingress_class"]))
    if cl.get("cluster_issuer"):
        ingress.append(Var("NGVM_INTAKE_CLUSTER_ISSUER", cl["cluster_issuer"]))
    out += ingress
    out.append(Var("NGVM_ALERTS_HOST", h["alerts"]))
    s = a["signin"]
    if s["mode"] == "dev":
        out += [Var("NGVM_DEV_IDP_HOST", h["idp"]), Var("NGVM_DEV_IDP_USERS", ",".join(s["dev_users"]))]
        if cl.get("private_ca"):
            out.append(Var("NGVM_OIDC_CA", None, "file", "the CA of the cluster's certificates (PEM)"))
    else:
        out += [
            Var("NGVM_OIDC_ISSUER", s["issuer"]),
            Var("NGVM_OIDC_CLIENT_ID", s["client_id"]),
            Var("NGVM_OIDC_CLIENT_SECRET", None, "secret", "the OIDC client's secret"),
            Var("NGVM_OIDC_READERS", ",".join(s["readers"])),
            Var("NGVM_OIDC_VALIDATORS", ",".join(s["validators"])),
        ]
        if s.get("admins"):
            out.append(Var("NGVM_OIDC_ADMINS", ",".join(s["admins"])))
        if s.get("private_ca"):
            out.append(Var("NGVM_OIDC_CA", None, "file", "the CA of the provider's certificate (PEM)"))
    llm = a["llm"]
    if llm.get("enabled"):
        out += [
            Var("NGVM_LLM_ENABLED", "true"),
            Var("NGVM_LLM_BASE_URL", llm["base_url"]),
            Var("NGVM_LLM_MODEL", llm["model"]),
        ]
        if llm.get("api_key"):
            out.append(Var("LLM_API_KEY", None, "secret", "the LLM's API key"))
        if llm.get("chat"):
            out.append(Var("NGVM_CHAT_HOST", h["chat"]))
    w, m = a["watch"], a["mail"]
    out.append(Var("NGVM_ANALYST_TO", ",".join(w["analysts"])))
    if m["transport"] == "smtp":
        out += [
            Var("NGVM_SMTP_HOST", m["smtp_host"]),
            Var("NGVM_SMTP_PORT", str(m["smtp_port"])),
            Var("NGVM_SMTP_TLS", m["smtp_tls"]),
        ]
        if m.get("smtp_user"):
            out += [Var("NGVM_SMTP_USER", m["smtp_user"]), Var("NGVM_SMTP_PASSWORD", None, "secret", "SMTP password")]
    elif m["transport"] == "graph":
        out += [
            Var("NGVM_MAIL_TRANSPORT", "graph"),
            Var("NGVM_GRAPH_TENANT_ID", m["graph_tenant_id"]),
            Var("NGVM_GRAPH_CLIENT_ID", m["graph_client_id"]),
            Var("NGVM_GRAPH_SENDER", m["graph_sender"]),
            Var("NGVM_GRAPH_CLIENT_SECRET", None, "secret", "the application's client secret"),
        ]
    if m.get("from"):
        out.append(Var("NGVM_MAIL_FROM", m["from"]))
    if w.get("teams"):
        out.append(Var("NGVM_TEAMS_WEBHOOK", None, "secret", "the Teams Workflows webhook URL", masked=False))
    if w.get("teams_client"):
        out.append(Var("NGVM_TEAMS_CLIENT_WEBHOOK", None, "secret", "the client's Teams Workflows webhook URL",
                       masked=False))  # fmt: skip
    if w.get("gti"):
        out += [Var("NGVM_GTI_ENABLED", "true"), Var("GTI_API_KEY", None, "secret", "the GTI API key")]
    if a.get("collectors"):
        out += [Var("NGVM_INTAKE_HOST", h["intake"]), Var("NGVM_INTAKE_ALLOW", ",".join(a["intake"]["allow"]))]
        for c in a["collectors"]:
            out.append(Var(token_variable(collector_id(a, c)), None, "collector", f"token of {collector_id(a, c)}"))
    d = a.get("dispatch") or {}
    if d.get("enabled"):
        out.append(Var("NGVM_DISPATCH_ITSM_PASSWORD", None, "secret", "password of the iTop account"))
        if d.get("private_ca"):
            out.append(Var("NGVM_DISPATCH_ITSM_CA", None, "file", "the CA of iTop's certificate (PEM)"))
        if d.get("page"):
            out += [Var("NGVM_DISPATCH_HOST", h["dispatch"]), Var("NGVM_OIDC_REMEDIATORS", ",".join(d["remediators"]))]
    r = a.get("reporting") or {}
    if r.get("enabled"):
        out += [
            Var("NGVM_REPORTING_DSN", None, "secret", "the portal database's DSN, writer role"),
            Var("NGVM_REPORTING_CA", None, "file", "the CA of the portal database (PEM)"),
        ]
        if r.get("grafana_url"):
            out.append(Var("NGVM_GRAFANA_URL", r["grafana_url"]))
    # v0.36.0: the project's other variables, as exported (`ngvm tenant export`)
    known = {v.key for v in out}
    for key, e in sorted((a.get("extra_variables") or {}).items()):
        if key in known or not KEY.match(key):
            continue
        if e.get("secret"):
            out.append(Var(key, None, "file" if e.get("file") else "secret", "a variable of the tenant exported",
                           masked=bool(e.get("masked") or e.get("hidden"))))  # fmt: skip
        else:
            out.append(Var(key, str(e.get("value") if e.get("value") is not None else "")))
    return out


SCRIPT_HEAD = """#!/bin/bash
# The CI/CD variables of the tenant {tid}, set with glab (written by `ngvm tenant new`).
# Visible variables carry their value here; a secret is read with read -rs and piped to glab, never
# shown nor written; a File variable is read from the path you give. Run it again: each variable is
# set or updated. Requires glab logged in to {host} (glab auth login --hostname {host}).
# v0.36.0: bash variables.sh <tenant-secrets.env> takes the secrets of that file (ngvm tenant export
# --with-secrets) without asking; those of OWN are the exported tenant's own, asked all the same.
set -u
export GITLAB_HOST={host}
REPO={repo}
SECRETS="${{1:-}}"
OWN="{own}"

put() {{
  key=$1; value=$2; shift 2
  if printf '%s' "$value" | glab variable set "$key" "$@" --repo "$REPO" > /dev/null 2>&1 \\
    || printf '%s' "$value" | glab variable update "$key" "$@" --repo "$REPO" > /dev/null 2>&1; then
    echo "set     $key"
  else
    echo "FAILED  $key (glab variable set $key --repo $REPO)" >&2
  fi
}}
lookup() {{
  [ -n "$SECRETS" ] && [ -f "$SECRETS" ] || return 1
  case " $OWN " in *" $1 "*) return 1;; esac
  line="$(grep -m1 "^$1=" "$SECRETS")" || return 1
  v="${{line#*=}}"
  case "$v" in base64:*) v="$(printf '%s' "${{v#base64:}}" | base64 --decode)";; esac
  [ -n "$v" ] && printf '%s' "$v"
}}
secret() {{
  key=$1; what=$2; shift 2
  if v="$(lookup "$key")"; then put "$key" "$v" "$@"; unset v; return; fi
  printf '%s, %s (empty: skip): ' "$key" "$what"
  IFS= read -rs v; echo
  if [ -z "$v" ]; then echo "skipped $key"; return; fi
  put "$key" "$v" "$@"
  unset v
}}
file_var() {{
  key=$1; what=$2; shift 2
  if v="$(lookup "$key")"; then put "$key" "$v" --type file "$@"; unset v; return; fi
  printf '%s, path of the file of %s (empty: skip): ' "$key" "$what"
  IFS= read -r path
  if [ -z "$path" ]; then echo "skipped $key"; return; fi
  if [ ! -s "$path" ]; then echo "FAILED  $key: $path is empty or missing" >&2; return; fi
  put "$key" "$(cat "$path")" --type file "$@"
}}
collector_token() {{
  key=$1; vm=$2; dir=$3
  if ssh "$vm" "sudo test -s $dir/token"; then
    ssh "$vm" "sudo cat $dir/token" | {{ IFS= read -r v; put "$key" "$v" --masked --protected; unset v; }}
  else
    echo "WAIT    $key: no $dir/token on $vm yet (SETUP.md, the collector)" >&2
  fi
}}

"""


# The secrets that belong to one tenant: never taken from another tenant's export (v0.36.0).
OWN_SECRETS = ("NGVM_OIDC_CLIENT_SECRET", "NGVM_TEAMS_CLIENT_WEBHOOK")


def variables_sh(a: dict[str, Any]) -> str:
    own = "" if a.get("rebuild") else " ".join(OWN_SECRETS)
    lines = [SCRIPT_HEAD.format(tid=a["tenant"]["id"], host=a["gitlab"]["host"], repo=a["gitlab"]["project"],
                                own=own)]  # fmt: skip
    collectors = {token_variable(collector_id(a, c)): c for c in a.get("collectors") or []}
    inherited = a.get("inherited") or {}
    for v in variables(a):
        if v.key in inherited:  # v0.36.0: set on a parent group, kept there
            lines.append(f"# {v.key}: inherited from the group {inherited[v.key]} (groups.sh of the export)")
            continue
        if v.kind == "visible":
            raw = " --raw" if "$" in (v.value or "") else ""  # a robot$name is not a variable to expand
            lines.append(f"put {v.key} {shlex.quote(v.value or '')}{raw}")
        elif v.kind == "secret":
            flags = "--masked --protected" if v.masked else "--protected"
            lines.append(f"secret {v.key} {shlex.quote(v.note)} {flags}")
        elif v.kind == "file":
            lines.append(f"file_var {v.key} {shlex.quote(v.note)} --protected")
        elif v.kind == "collector":
            c = collectors[v.key]
            lines.append(f"collector_token {v.key} {shlex.quote(c['vm'])} {collector_dir(a, c)}")
    return "\n".join(lines) + "\n"


def agent_snippet(a: dict[str, Any]) -> str:
    agent = a["gitlab"]["agent"]
    project, _, name = agent.partition(":")
    return (
        f"# In the agent's project {project}, file .gitlab/agents/{name}/config.yaml: the tenant's project\n"
        "# may deploy with the agent (merge with the ci_access already there).\n"
        + _dump({"ci_access": {"projects": [{"id": a["gitlab"]["project"]}]}})
    )


def collector_files_commands(a: dict[str, Any], c: dict[str, Any]) -> list[str]:
    """The commands that put the collector's token and secrets in place, from the workstation."""
    d, vm = collector_dir(a, c), c["vm"]
    owner = "sudo chown 10001:10001"
    cmds = [
        f'ssh {vm} "sudo install -d -m 0750 -o 10001 -g 10001 {d} && sudo test -s {d}/token || '
        f'(openssl rand -hex 32 | sudo tee {d}/token > /dev/null && {owner} {d}/token && sudo chmod 0600 {d}/token)"',
    ]
    names = list(dict.fromkeys(n for kind in c["connectors"] for n in CONNECTORS[kind]["secrets"].values()))
    for name in names:  # one Entra secret for Sentinel and Defender (v0.30.0): asked once
        cmds.append(
            f"printf '{name}: ' && IFS= read -rs v && echo && printf '%s' \"$v\" | ssh {vm} "
            f'"sudo tee {d}/{name} > /dev/null && {owner} {d}/{name} && sudo chmod 0600 {d}/{name}" && unset v'
        )
    return cmds


def create_project_commands(host: str, project: str) -> list[str]:
    """The project created through the API (v0.37.2): `glab repo create` with a nested path (a group of
    a group) answered 404 Group Not Found; the API takes the parent group's id."""
    parent, _, name = project.rpartition("/")
    group = parent.replace("/", "%2F")
    nsid = (f'NSID="$(GITLAB_HOST={host} glab api "namespaces/{group}" | '
            "python3 -c 'import json,sys; print(json.load(sys.stdin)[\"id\"])')\"")  # fmt: skip
    return [
        nsid,
        f'GITLAB_HOST={host} glab api -X POST projects -f name={name} -f path={name} -f namespace_id="$NSID" '
        "-f visibility=private -f default_branch=main > /dev/null && echo OK",
    ]


def setup_md(a: dict[str, Any]) -> str:
    t, g = a["tenant"], a["gitlab"]
    tid, host = t["id"], g["host"]
    ns = f"ngvm-{tid}"
    lines = [
        f"# Tenant `{tid}` — setup",
        "",
        f"Written by `ngvm tenant new` on {dt.date.today().isoformat()} for NGVM {g['ref']}. The steps in order;",
        "each command is ready to copy. No secret is in these files: the scripts read them when they run.",
        "",
        "## 1. The GitLab project",
        "",
        "```bash",
        *create_project_commands(host, g["project"]),
        "```",
        "",
        f"Then the agent: in `{g['agent'].partition(':')[0]}`, merge `agent-ci-access.yaml` into the agent's",
        "`config.yaml` (its `ci_access`), and push it.",
        "",
    ]
    collectors = a.get("collectors") or []
    if collectors:
        lines += ["## 2. Each collector's token and secrets (from this workstation)", ""]
        for c in collectors:
            lines += [f"Collector `{collector_id(a, c)}` on `{c['vm']}`:", "", "```bash"]
            lines += collector_files_commands(a, c)
            lines += ["```", ""]
            if any(c.get(k, {}).get("private_ca") for k in ("cyberwatch",)):
                lines += [
                    f"Copy the CA of the Cyberwatch master to `{collector_dir(a, c)}/cyberwatch-ca.pem` on the VM.",
                    "",
                ]
    lines += [
        f"## {3 if collectors else 2}. The CI/CD variables",
        "",
        "```bash",
        "bash variables.sh",
        "```",
        "",
        "With an export's secrets (`ngvm tenant export --with-secrets`): `bash variables.sh <tenant-secrets.env>`",
        "sets them without asking.",
        "",
        "It asks each secret (empty: skipped, run it again later) and each file's path, and reads the",
        "collectors' tokens from their VMs. Check what is set:",
        "",
        "```bash",
        f"ngvm tenant check project --project {g['project']} --host {host} --glab",
        "```",
        "",
        f"## {4 if collectors else 3}. The project's files",
        "",
        "```bash",
        "cd project",
        "git init -b main",
        "git add -A",
        f'git commit -m "Tenant {tid}: profile and pipeline (ngvm tenant new)"',
        f"git remote add origin https://{host}/{g['project']}.git",
        "git push -u origin main",
        "```",
        "",
        f"The pipeline runs `validate` then `deploy-k8s` into the namespace `{ns}`. Then:",
        "",
        "```bash",
        f"kubectl -n {ns} get pods",
        "```",
        "",
    ]
    if collectors:
        lines += ["## 5. Install each collector", ""]
        for c in collectors:
            files = ["install-collector.sh (from the code project, deploy/collector)"]
            if "ssh" in c["connectors"] or "openvas" in c["connectors"]:
                files.append("targets.yaml")
            if connectors_yaml(a, c):
                files.append("connectors.yaml")
            if "ssh" in c["connectors"]:
                files.append("scan_key (the scan account's private key)")
            lines += [
                f"On `{c['vm']}`, in a folder holding {', '.join(files)} — the files of",
                f"`collectors/{c['name']}/` — and the CA of the push endpoint in `{collector_dir(a, c)}/ca.pem`:",
                "",
                "```bash",
                install_command(a, c),
                "```",
                "",
            ]
    lines += [
        "## Checks",
        "",
        f"- The review page: https://{a['hosts']['alerts']} (sign-in, then the banner of the last passage).",
        "- The run page: `/run` on the same host, after the first daily run.",
        "- `ngvm tenant check` again after any change of variables.",
        "",
    ]
    return "\n".join(lines)


def place_project(out: Path, tid: str, clients: str) -> None:
    """The tenant's project among the clones of the others (v0.39.1): the folder `<clients>/<tenant>`, and
    `<out>/project`, which the setup names, a link to it. A project written there before is moved; a
    folder of that name that is not this tenant's is never touched."""
    home, link = Path(clients).expanduser().resolve() / tid, out / "project"
    if link.is_symlink():
        if link.resolve() != home:
            raise TenantError(f"{link} is a link to {link.resolve()}, not to {home}")
        home.mkdir(parents=True, exist_ok=True)
        return
    if home.exists() and (not home.is_dir() or any(home.iterdir())):
        raise TenantError(f"{home} exists already and is not empty: nothing written")
    home.parent.mkdir(parents=True, exist_ok=True)
    if link.is_dir():
        if home.exists():
            home.rmdir()
        shutil.move(link, home)
    home.mkdir(exist_ok=True)
    link.symlink_to(home, target_is_directory=True)


def generate(a: dict[str, Any], out: Path, clients: str = "") -> list[Path]:
    """Write the tenant's files under `out`; the project's files are checked before. v0.36.0: with
    `rebuild`, the exported project's files (`source_files`) are written back as they are. `clients`: the
    folder of the tenants' clones, where the project goes (v0.39.1)."""
    a = dict(a)
    rebuild = bool(a.pop("rebuild", False))
    source = Path(a["source_files"]) if rebuild and a.get("source_files") else None
    if not rebuild:
        a.pop("source_files", None)
    out.mkdir(parents=True, exist_ok=True)
    project = out / "project"
    if clients:
        place_project(out, a["tenant"]["id"], clients)
    project.mkdir(exist_ok=True)
    files: dict[Path, str | bytes] = {
        project / ".gitlab-ci.yml": gitlab_ci(a),
        project / "client.yaml": client_yaml(a),
        project / "contacts.yaml": contacts_yaml(a),
        out / "variables.sh": variables_sh({**a, "rebuild": rebuild}),
        out / "agent-ci-access.yaml": agent_snippet(a),
        out / "SETUP.md": setup_md(a),
        out / ANSWERS: "# The answers of `ngvm tenant new` (no secret): --from to review them, --no-input to clone.\n"
        + _dump(a),
    }
    if a.get("collectors"):
        files[project / "collectors.yaml"] = collectors_yaml(a)
        for c in a["collectors"]:
            base = out / "collectors" / c["name"]
            base.mkdir(parents=True, exist_ok=True)
            if "ssh" in c["connectors"] or "openvas" in c["connectors"]:
                files[base / "targets.yaml"] = targets_yaml(a, c)
            extra = connectors_yaml(a, c)
            if extra:
                files[base / "connectors.yaml"] = extra
            files[base / "install.txt"] = install_command(a, c) + "\n"
    if (a.get("dispatch") or {}).get("enabled"):
        files[project / "dispatch.yaml"] = dispatch_yaml(a)
    if source is not None:  # v0.36.0: the tenant's own files, its rules, assets and SLA included
        for name in (".gitlab-ci.yml", "client.yaml", "contacts.yaml", "collectors.yaml", "dispatch.yaml"):
            if (source / name).is_file():
                files[project / name] = (source / name).read_text(encoding="utf-8")
        for f in sorted(source.iterdir()) if source.is_dir() else []:
            if f.is_file() and project / f.name not in files:
                files[project / f.name] = f.read_bytes()  # a logo.png is not text
    for path, content in files.items():
        path.write_bytes(content if isinstance(content, bytes) else content.encode("utf-8"))
    (out / "variables.sh").chmod(0o755)
    problems = check_files(project, a["tenant"]["id"])
    errors = [p for p in problems if p.level == "ERROR"]
    if errors:
        raise TenantError("; ".join(p.text for p in errors))
    return sorted(files)


# -- the check ----------------------------------------------------------------------------------------
@dataclass(frozen=True)
class Problem:
    level: str  # ERROR | WARN | OK
    text: str


def _schema_errors(doc: Any, schema_name: str) -> list[str]:
    import jsonschema

    schema = json.loads((SCHEMAS / schema_name).read_text(encoding="utf-8"))
    validator = jsonschema.Draft202012Validator(schema)
    return [f"{'/'.join(map(str, e.path)) or '(root)'}: {e.message}" for e in validator.iter_errors(doc)][:5]


def check_files(project: Path, name: str = "", keys: set[str] | None = None) -> list[Problem]:
    """The tenant project's files: present, valid, consistent with each other."""
    from .cli import check_ci

    out: list[Problem] = []
    name = (name or project.resolve().name).lower()
    client = project / "client.yaml"
    tid = ""
    if not client.exists():
        out.append(Problem("ERROR", "client.yaml missing"))
    else:
        try:
            profile = load_profile(client)
            tid = profile.id
            out.append(Problem("OK", f"client.yaml valid (tenant {tid})"))
            if tid != name:
                out.append(Problem("ERROR", f"client.yaml: id {tid!r} but the project is {name!r}: deploy-k8s "
                                            "names the tenant after the project"))  # fmt: skip
        except ProfileError as exc:
            out.append(Problem("ERROR", f"client.yaml: {exc}"))
    ci = project / ".gitlab-ci.yml"
    if not ci.exists():
        out.append(Problem("ERROR", ".gitlab-ci.yml missing"))
    else:
        text = ci.read_text(encoding="utf-8")
        data = yaml.safe_load(re.sub(r"!\w+", "", text)) or {}
        include = data.get("include") or []
        include = [include] if isinstance(include, dict) else include
        in_file = (data.get("variables") or {}).get("NGVM_PROJECT")
        project_var = in_file or "vulnops/ngvm"
        projects = [i.get("project") for i in include if isinstance(i, dict) and i.get("project")]
        if not projects:
            out.append(Problem("ERROR", ".gitlab-ci.yml: no include of the NGVM code project"))
        for p in projects:
            for problem in check_ci(ci, {"NGVM_PROJECT": p}):
                out.append(Problem("ERROR", problem))
            if p == project_var:
                continue
            if not in_file and keys is not None and "NGVM_PROJECT" in keys:
                # v0.29.5: set as a CI/CD variable (a group's, often): its value is not read here
                out.append(Problem("WARN", f".gitlab-ci.yml: include of {p}; NGVM_PROJECT is a CI/CD variable, "
                                           f"check that its value is {p}"))  # fmt: skip
            elif not in_file and keys is None:
                out.append(Problem("WARN", f".gitlab-ci.yml: include of {p} and no NGVM_PROJECT in the file: it "
                                           f"must be a CI/CD variable worth {p} (give --glab to see it)"))  # fmt: skip
            else:
                out.append(Problem("ERROR", f".gitlab-ci.yml: include of {p} but NGVM_PROJECT {project_var}: the "
                                            "job clones the code from NGVM_PROJECT"))  # fmt: skip
        mode = (data.get("variables") or {}).get("NGVM_RUN_MODE", "gitlab")
        out.append(Problem("OK", f".gitlab-ci.yml: NGVM_RUN_MODE {mode}"))
    contacts = project / "contacts.yaml"
    if contacts.exists():
        errors = _schema_errors(yaml.safe_load(contacts.read_text(encoding="utf-8")), "contacts.schema.json")
        out += [Problem("ERROR", f"contacts.yaml: {e}") for e in errors] or [Problem("OK", "contacts.yaml valid")]
    else:
        out.append(Problem("WARN", "contacts.yaml missing: the alerts go to alerts.recipients only"))
    dispatch = project / "dispatch.yaml"
    if dispatch.exists():
        errors = _schema_errors(yaml.safe_load(dispatch.read_text(encoding="utf-8")), "dispatch.schema.json")
        out += [Problem("ERROR", f"dispatch.yaml: {e}") for e in errors] or [Problem("OK", "dispatch.yaml valid")]
    accepted = project / "exceptions.yaml"  # v0.33.0
    if accepted.exists():
        errors = _schema_errors(yaml.safe_load(accepted.read_text(encoding="utf-8")) or {}, "exceptions.schema.json")
        out += [Problem("ERROR", f"exceptions.yaml: {e}") for e in errors] or [
            Problem("OK", "exceptions.yaml valid (`verdict exceptions` checks the dates)")
        ]
    collectors = project / "collectors.yaml"
    if collectors.exists():
        data = yaml.safe_load(collectors.read_text(encoding="utf-8")) or {}
        ids = [str(c.get("id", "")) for c in data.get("collectors") or [] if isinstance(c, dict)]
        bad = [i for i in ids if not ID.match(i)]
        if bad or not ids:
            out.append(Problem("ERROR", f"collectors.yaml: invalid or no collector ids {bad}"))
        else:
            out.append(Problem("OK", f"collectors.yaml: {', '.join(ids)}"))
    return out


def project_files_need(project: Path) -> dict[str, list[str]]:
    """What the files of the project ask of the variables: collector tokens, dispatch passwords."""
    need: dict[str, list[str]] = {"collectors": [], "targets": []}
    collectors = project / "collectors.yaml"
    if collectors.exists():
        data = yaml.safe_load(collectors.read_text(encoding="utf-8")) or {}
        need["collectors"] = [str(c.get("id")) for c in data.get("collectors") or [] if isinstance(c, dict)]
    dispatch = project / "dispatch.yaml"
    if dispatch.exists():
        data = yaml.safe_load(dispatch.read_text(encoding="utf-8")) or {}
        need["targets"] = list((data.get("targets") or {}).keys())
    return need


def check_variables(keys: set[str], project: Path, mode: str = "kubernetes") -> list[Problem]:
    """The CI/CD variables (their names only) against what the tenant needs."""
    out: list[Problem] = []
    need = project_files_need(project)

    def require(cond: bool, wanted: Iterable[str], why: str, level: str = "ERROR") -> None:
        if not cond:
            return
        missing = [k for k in wanted if k not in keys]
        if missing:
            out.append(Problem(level, f"{', '.join(missing)} missing: {why}"))

    require(mode == "kubernetes", ["NGVM_K8S_CONTEXT"], "deploy-k8s needs the agent's context")
    for cid in need["collectors"]:
        require(True, [token_variable(cid)], f"the collector {cid} cannot push without its token")
    require(bool(need["collectors"]), ["NGVM_INTAKE_HOST"], "no push endpoint for the collectors")
    require(bool(need["collectors"]), ["NGVM_INTAKE_ALLOW"], "every address may reach the push endpoint", "WARN")
    for target in need["targets"]:
        require(True, [f"NGVM_DISPATCH_{target.upper().replace('-', '_')}_PASSWORD"], f"dispatch target {target}")
    pages = {"NGVM_ALERTS_HOST", "NGVM_CHAT_HOST", "NGVM_DISPATCH_HOST"} & keys
    if pages:
        oidc = ["NGVM_OIDC_ISSUER", "NGVM_OIDC_CLIENT_ID", "NGVM_OIDC_CLIENT_SECRET", "NGVM_OIDC_READERS",
                "NGVM_OIDC_VALIDATORS"]  # fmt: skip
        dev = ["NGVM_DEV_IDP_HOST", "NGVM_DEV_IDP_USERS"]
        if "NGVM_OIDC_ISSUER" in keys:
            require(True, oidc, "the analysts' sign-in (docs/sign-in.md)")
        elif not all(k in keys for k in dev):
            missing = [k for k in dev if k not in keys]
            out.append(Problem("ERROR", f"{', '.join(sorted(pages))} set but no sign-in: NGVM_OIDC_* or "
                                        f"{', '.join(missing)} (docs/dev-idp.md)"))  # fmt: skip
    require(
        "NGVM_CHAT_HOST" in keys, ["NGVM_LLM_ENABLED", "NGVM_LLM_BASE_URL", "NGVM_LLM_MODEL"], "the chat needs an LLM"
    )
    require("NGVM_LLM_ENABLED" in keys, ["NGVM_LLM_BASE_URL", "NGVM_LLM_MODEL"], "the LLM's endpoint and model")
    require("NGVM_GTI_ENABLED" in keys, ["GTI_API_KEY"], "GTI enabled without its key")
    require("NGVM_RELAY_URL" in keys, ["NGVM_RELAY_TOKEN", "NGVM_RELAY_HOSTS"], "the relay of the sources")
    require("NGVM_INTEL_URL" in keys, ["NGVM_INTEL_TOKEN"], "the shared intelligence service")
    require("NGVM_SMTP_USER" in keys, ["NGVM_SMTP_PASSWORD"], "an SMTP user without its password")
    require("NGVM_MAIL_TRANSPORT" in keys, ["NGVM_GRAPH_TENANT_ID", "NGVM_GRAPH_CLIENT_ID", "NGVM_GRAPH_CLIENT_SECRET",
                                            "NGVM_GRAPH_SENDER"], "mail through Microsoft Graph")  # fmt: skip
    if "NGVM_ANALYST_TO" in keys and not ({"NGVM_SMTP_HOST", "NGVM_MAIL_TRANSPORT"} & keys):
        out.append(Problem("WARN", "NGVM_ANALYST_TO set but no NGVM_SMTP_HOST nor NGVM_MAIL_TRANSPORT: the mails "
                                   "are only written to the outbox"))  # fmt: skip
    require("NGVM_REPORTING_DSN" in keys, ["NGVM_REPORTING_CA"], "the portal database's CA", "WARN")
    require("NGVM_IMAGE_REGISTRY" in keys, ["NGVM_REGISTRY", "NGVM_REGISTRY_USER", "NGVM_REGISTRY_PASSWORD"],
            "images from another registry")  # fmt: skip
    old = sorted(k for k in keys if k.startswith("A2VM_"))
    if old:
        out.append(Problem("WARN", f"{len(old)} variables of the former name, read no more: {', '.join(old[:8])}"
                                   + (" …" if len(old) > 8 else "")))  # fmt: skip
    if not [p for p in out if p.level == "ERROR"]:
        out.append(Problem("OK", f"{len(keys)} variables, none missing for what the project declares"))
    return out


NOT_KEYS = {"KEY", "GET", "POST", "ERROR", "WARNING", "HTTP", "TRUE", "FALSE"}


def parse_keys(text: str) -> set[str]:
    """Variable names from `glab variable list` (its first column) or a plain list: never a value."""
    keys = set()
    for line in text.splitlines():
        cells = line.strip().strip("│|┃").split()  # a table drawn or not
        first = cells[0].strip("│|┃") if cells else ""
        if KEY.match(first) and first not in NOT_KEYS:
            keys.add(first)
    return keys


def api_variable_keys(run: Callable[..., Any], env: dict[str, str], endpoint: str) -> set[str] | None:
    """The variable names of a project or group, every page read (glab api --paginate); None: not read."""
    try:
        done = run(["glab", "api", "--paginate", f"{endpoint}?per_page=100"], capture_output=True, text=True,
                   env=env, timeout=60, check=False)  # fmt: skip
    except (OSError, subprocess.TimeoutExpired):
        return None
    if done.returncode != 0:
        return None
    text, keys, at = (done.stdout or "").strip(), set(), 0
    decoder = json.JSONDecoder()
    while at < len(text):  # the pages one after the other: [...][...]
        try:
            page, at = decoder.raw_decode(text, at)
        except ValueError:
            return None
        while at < len(text) and text[at].isspace():
            at += 1
        if not isinstance(page, list):
            return None
        keys |= {str(v.get("key")) for v in page if isinstance(v, dict) and v.get("key")}
    return keys


def glab_keys(project: str, host: str, run: Callable[..., Any] = subprocess.run) -> tuple[set[str], list[str]]:
    """The variable names of the project and of its parent groups, read with glab."""
    env = {"GITLAB_HOST": host} if host else {}
    keys: set[str] = set()
    notes: list[str] = []
    parts = project.split("/")
    scopes = [("--repo", project)] + [("--group", "/".join(parts[:i])) for i in range(len(parts) - 1, 0, -1)]
    for flag, path in scopes:
        # v0.37.2: through the API, every page: `glab variable list` stopped at 20 variables (no
        # --per-page in the glab of the workstations) and failed on the groups outside a git clone
        # (git: exit status 128). The table of glab stays the way when the API cannot be read.
        kind = "projects" if flag == "--repo" else "groups"
        listed = api_variable_keys(run, {**os.environ, **env}, f"{kind}/{path.replace('/', '%2F')}/variables")
        if listed is not None:
            keys |= listed
            notes.append(f"{path}: {len(listed)} variables")
            continue
        done = None
        for extra in (["--per-page", "100"], []):  # an older glab has no --per-page
            try:
                done = run(["glab", "variable", "list", flag, path, *extra], capture_output=True, text=True,
                           env={**os.environ, **env}, timeout=60, check=False)  # fmt: skip
            except (OSError, subprocess.TimeoutExpired) as exc:
                notes.append(f"glab for {path}: {exc}")
                done = None
                break
            if done.returncode == 0 or "per-page" not in (done.stderr or ""):
                break
        if done is None:
            continue
        # v0.29.5: glab writes its lists to stderr, not stdout: both are read
        found = parse_keys((done.stdout or "") + "\n" + (done.stderr or ""))
        if done.returncode != 0 and not found:
            last = ((done.stderr or "").strip().splitlines() or ["no access"])[-1]
            why = "no rights on its variables (403)" if "403" in last else last[:200]
            notes.append(f"{path}: not read, {why}")
            continue
        keys |= found
        notes.append(f"{path}: {len(found)} variables")
    return keys, notes


def check(project: Path, keys: set[str] | None, name: str = "") -> list[Problem]:
    out = check_files(project, name, keys)
    ci = project / ".gitlab-ci.yml"
    mode = "gitlab"
    if ci.exists():
        data = yaml.safe_load(re.sub(r"!\w+", "", ci.read_text(encoding="utf-8"))) or {}
        mode = str((data.get("variables") or {}).get("NGVM_RUN_MODE", "gitlab"))
    if keys is None:
        out.append(Problem("WARN", "variables not checked: give --glab, or --variables with their names"))
    else:
        out += check_variables(keys, project, mode)
    return out


# -- v0.34.1: proposals from the cluster and from an existing tenant -----------------------------------
# Visible CI/CD variables of an existing tenant, and the answer each proposes (never a secret: the
# keys are fixed here, and a masked variable is not read back by glab anyway).
LIKE_KEYS: dict[str, str] = {
    "NGVM_K8S_CONTEXT": "gitlab.agent",
    "NGVM_INTAKE_HOST": "cluster.domain",
    "NGVM_ALERTS_HOST": "cluster.domain",
    "NGVM_INTAKE_INGRESS_CONTROLLER": "cluster.ingress_controller",
    "NGVM_INTAKE_INGRESS_CLASS": "cluster.ingress_class",
    "NGVM_INTAKE_CLUSTER_ISSUER": "cluster.cluster_issuer",
    "NGVM_DATABASE": "cluster.database",
    "NGVM_IMAGE_REGISTRY": "cluster.image_registry",
    "NGVM_REGISTRY_USER": "cluster.registry_user",
    "NGVM_HTTPS_PROXY": "cluster.https_proxy",
    "NGVM_NO_PROXY": "cluster.no_proxy",
    "NGVM_INTEL_URL": "intel.url",
    "NGVM_LLM_BASE_URL": "llm.base_url",
    "NGVM_LLM_MODEL": "llm.model",
}
# Asked even when copying: what makes the new tenant itself.
ALWAYS_ASK = (
    "tenant.", "gitlab.project", "hosts.", "collectors", "intake.allow", "signin.dev_users", "watch.analysts",
    "watch.recipients", "dispatch.organization",
)  # fmt: skip
INGRESS_CONTROLLERS = {"k8s.io/ingress-nginx": "nginx", "traefik.io/ingress-controller": "traefik"}


def _glab_get(key: str, project: str, env: dict[str, str], run: Callable[..., Any]) -> str:
    """The value of a visible variable of the project, else of its nearest parent group, or ""."""
    parts = project.split("/")
    scopes = [("--repo", project)] + [("--group", "/".join(parts[:i])) for i in range(len(parts) - 1, 0, -1)]
    for flag, path in scopes:
        try:
            done = run(["glab", "variable", "get", key, flag, path], capture_output=True, text=True,
                       env={**os.environ, **env}, timeout=30, check=False)  # fmt: skip
        except (OSError, subprocess.TimeoutExpired):
            return ""
        value = (done.stdout or "").strip() if done.returncode == 0 else ""
        if value and "\n" not in value:
            return value
    return ""


def like_defaults(project: str, host: str = "", run: Callable[..., Any] = subprocess.run) -> tuple[dict, list[str]]:
    """Answers proposed by an existing tenant's visible variables (`--like`); the legacy A2VM_ names
    are read when the NGVM_ ones are absent (a tenant from before v0.25.0)."""
    env = {"GITLAB_HOST": host} if host else {}
    out: dict[str, Any] = {}
    notes: list[str] = []
    for key, path in LIKE_KEYS.items():
        value = _glab_get(key, project, env, run) or _glab_get("A2VM_" + key[5:], project, env, run)
        if not value or _get(out, path) is not None:
            continue
        if path == "cluster.domain":
            if "." not in value:
                continue
            value = value.split(".", 1)[1]
        if path == "cluster.database":
            value = value.lower() == "true"
        if path == "cluster.no_proxy":
            value = [x.strip() for x in value.split(",") if x.strip()]
        _set(out, path, value)
        notes.append(f"{path} from {key}")
    if _get(out, "cluster.image_registry"):
        _set(out, "cluster.other_registry", True)
    if _get(out, "cluster.https_proxy"):
        _set(out, "cluster.proxy", True)
    if _get(out, "llm.base_url"):
        _set(out, "llm.enabled", True)
    return out, notes


def discover_cluster(run: Callable[..., Any] = subprocess.run) -> tuple[dict, dict]:
    """(answers proposed, facts) from the cluster kubectl reaches: its ingress classes (the default
    one proposed, with its controller) and its cert-manager ClusterIssuers, or no cert-manager."""
    import shutil

    if shutil.which("kubectl") is None:
        return {}, {}
    proposals: dict[str, Any] = {}
    facts: dict[str, Any] = {}

    def get(kind: str) -> tuple[int, dict, str]:
        try:
            done = run(["kubectl", "get", kind, "-o", "json"], capture_output=True, text=True, timeout=15, check=False)
        except (OSError, subprocess.TimeoutExpired):
            return 1, {}, "kubectl did not answer"
        try:
            return done.returncode, json.loads(done.stdout or "{}"), done.stderr or ""
        except ValueError:
            return done.returncode, {}, done.stderr or ""

    code, data, _ = get("ingressclass")
    if code == 0:
        classes = []
        for item in data.get("items") or []:
            name = (item.get("metadata") or {}).get("name", "")
            notes = (item.get("metadata") or {}).get("annotations") or {}
            controller = INGRESS_CONTROLLERS.get((item.get("spec") or {}).get("controller", ""), "other")
            default = notes.get("ingressclass.kubernetes.io/is-default-class") == "true"
            classes.append(f"{name} ({controller}{', default' if default else ''})")
            if default:
                _set(proposals, "cluster.ingress_class", name)
                _set(proposals, "cluster.ingress_controller", controller)
        facts["ingress_classes"] = classes
    code, data, err = get("clusterissuers.cert-manager.io")
    if code == 0:
        facts["cert_manager"] = True
        facts["issuers"] = [(i.get("metadata") or {}).get("name", "") for i in data.get("items") or []]
    elif "doesn't have a resource type" in err or "the server could not find" in err.lower():
        facts["cert_manager"] = False
    return proposals, facts


def _merge(base: dict[str, Any], over: dict[str, Any]) -> dict[str, Any]:
    out = dict(base)
    for k, v in over.items():
        out[k] = _merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out


# -- the commands -------------------------------------------------------------------------------------
# v0.36.0: what makes a new tenant: never copied from the tenant exported, asked (--from without --rebuild)
OWN_ANSWERS = (
    "tenant.id", "tenant.name", "gitlab.project", "hosts", "collectors", "intake.allow", "signin.dev_users",
    "watch.recipients", "dispatch.organization", "source_files",
    "extra_variables.NGVM_ALERTS_FORMER_HOST",  # the address another tenant had: two would answer on it
)  # fmt: skip


def _drop(data: dict[str, Any], path: str) -> None:
    parts = path.split(".")
    node: Any = data
    for part in parts[:-1]:
        node = node.get(part) if isinstance(node, dict) else None
        if node is None:
            return
    if isinstance(node, dict):
        node.pop(parts[-1], None)


def summary(p: Prompter, extra: dict[str, Any] | None = None) -> list[str]:
    """The answers by block, as `--from` shows them before writing."""
    lines: list[str] = []
    for block in sorted(p.titles):
        lines.append(f"\n== {p.titles[block]}")
        for b, _path, question, value, how in p.log:
            if b != block:
                continue
            shown = _show(value, "list" if isinstance(value, list) else "bool" if isinstance(value, bool) else "")
            mark = {"default": "  (default)", "asked": "  (asked)"}.get(how, "")
            lines.append(f"   {question}: {shown or '-'}{mark}")
    if extra:
        lines.append(f"\n== {len(p.titles) + 1}. Other variables of the project (replayed by variables.sh)")
        for key, e in sorted(extra.items()):
            lines.append(f"   {key}: {'(secret)' if e.get('secret') else e.get('value')}")
    return lines


def _edit(answers: dict[str, Any], read: Callable[[str], str], write: Callable[[str], None]) -> dict[str, Any]:
    """The answers opened in $VISUAL / $EDITOR (vi), read back; unreadable YAML: edited again or left."""
    import shutil
    import tempfile

    editor = os.environ.get("VISUAL") or os.environ.get("EDITOR") or ("nano" if shutil.which("nano") else "vi")
    with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as f:
        f.write(_dump(answers))
        path = Path(f.name)
    try:
        while True:
            subprocess.run([*shlex.split(editor), str(path)], check=False)
            try:
                data = yaml.safe_load(path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    return data
                write("   the file is not a mapping of answers")
            except yaml.YAMLError as exc:
                write(f"   not readable YAML: {exc}")
            if (read("Edit again? [y/n] (y): ").strip() or "y")[:1] not in "yo":
                return answers
    finally:
        with contextlib.suppress(OSError):
            path.unlink()


def review(given: dict[str, Any], read: Callable[[str], str], write: Callable[[str], None],
           facts: dict[str, Any] | None = None, own: tuple[str, ...] = ()) -> dict[str, Any]:  # fmt: skip
    """`--from`: the answers taken, what is missing asked, then the summary until it is accepted. `own`: the
    answers of a new tenant, asked the first time even when they have a default (v0.37.1)."""
    ask_blocks: set[int] | None = None
    first = True
    while True:
        p = Prompter(given=given, read=read, write=write, review=True, ask_blocks=ask_blocks, facts=facts or {},
                     own=own if first else ())  # fmt: skip
        first = False
        a = questionnaire(p)
        for key in ("extra_variables", "inherited", "source_files", "rebuild"):
            if key in given:
                a[key] = given[key]
        for line in summary(p, a.get("extra_variables")):
            write(line)
        raw = read(f"\nBlocks to change (numbers 1-{len(p.titles)}, comma-separated), e to edit the answers in "
                   "your editor, Enter to write the tenant: ").strip().lower()  # fmt: skip
        if not raw:
            return a
        if raw[:1] == "e":
            given, ask_blocks = _edit(a, read, write), set()
            continue
        chosen = {int(x) for x in re.findall(r"\d+", raw) if 1 <= int(x) <= len(p.titles)}
        if not chosen:
            write("   no block named: numbers like 2,5")
        given, ask_blocks = a, chosen


def where_is(target: Path) -> str:
    """Where the project to push is, and how to have it beside the other clones."""
    project = target / "project"
    if project.is_symlink():
        return f"The project to push is {project.resolve()} ({project} is a link to it)."
    return (f"The project to push is {project}. To have it beside the other tenants' clones: "
            "--clients <their folder>, or NGVM_CLIENTS_DIR.")  # fmt: skip


def cmd_new(answers: str | None, out: str, no_input: bool, read: Callable[[str], str] = input,
            write: Callable[[str], None] = print, like: str = "", host: str = "",
            discover: bool = True, run: Callable[..., Any] = subprocess.run,
            from_file: str = "", rebuild: bool = False, clients: str = "") -> int:  # fmt: skip
    if from_file:
        return cmd_from(from_file, out, rebuild, no_input, read, write, discover, run, clients)
    given: dict[str, Any] = {}
    if answers:
        given = yaml.safe_load(Path(answers).read_text(encoding="utf-8")) or {}
    partial = Path(out) / PARTIAL
    interactive = not no_input
    if interactive:
        write("NGVM — a new tenant. Enter keeps the value in brackets; '-' empties it. No secret is asked.")
        write(f"About 60 to 80 questions in {BLOCKS} blocks; every answer is saved as it comes ({partial}).")
    if interactive and partial.is_file() and not answers:
        again = read(f"Answers of an unfinished run in {partial}: take them up again? [y/n] (y): ").strip() or "y"
        if again[:1] in "yo":
            given = yaml.safe_load(partial.read_text(encoding="utf-8")) or {}
    proposals: dict[str, Any] = {}
    facts: dict[str, Any] = {}
    if like:
        proposals, notes = like_defaults(like, host, run)
        write(f"Copying {like}: " + (", ".join(notes) if notes else "no variable read (glab, rights?)"))
    if discover and interactive:
        found, facts = discover_cluster(run)
        proposals = _merge(found, proposals)
    p = Prompter(
        given=_merge(proposals, given), interactive=interactive, read=read, write=write,
        partial=partial if interactive else None, accept_known=bool(like), always_ask=ALWAYS_ASK,
        origin=like, facts=facts,
    )  # fmt: skip
    try:
        a = questionnaire(p)
        target = Path(out) / a["tenant"]["id"]
        files = generate(a, target, clients)
    except TenantError as exc:
        write(f"ERROR {exc}")
        return 2
    except (KeyboardInterrupt, EOFError):  # v0.34.1: nothing lost, the answers so far are kept
        write(f"\nStopped. The answers so far are in {partial}: run `ngvm tenant new --out {out}` again to go on.")
        return 130
    with contextlib.suppress(OSError):
        partial.unlink()
    write(f"\nWritten in {target}:")
    for f in files:
        write(f"  {f.relative_to(target)}")
    write(where_is(target))
    write(f"Next: {target / 'SETUP.md'}")
    return 0


# v0.37.2: the exported variables whose value names the exported tenant: a TLS Secret ngvm-lab-tls copied
# into ghc-tdp pointed the new tenant's ingresses at a Secret of another namespace's name.
RETARGET = re.compile(r"_TLS_SECRET$")


def retarget(a: dict[str, Any], old: str, new: str) -> list[tuple[str, str, str]]:
    """The exported tenant's id replaced by the new one in the values of RETARGET's variables."""
    if not old or old == new or old == "?":
        return []
    word = re.compile(rf"(?<![a-z0-9]){re.escape(old)}(?![a-z0-9])")
    done = []
    for key, e in (a.get("extra_variables") or {}).items():
        value = e.get("value") if isinstance(e, dict) else None
        if RETARGET.search(key) and isinstance(value, str) and word.search(value):
            e["value"] = word.sub(new, value)
            done.append((key, value, e["value"]))
    return done


def cmd_from(from_file: str, out: str, rebuild: bool = False, no_input: bool = False,
             read: Callable[[str], str] = input, write: Callable[[str], None] = print, discover: bool = True,
             run: Callable[..., Any] = subprocess.run, clients: str = "") -> int:  # fmt: skip
    """`ngvm tenant new --from <answers> [--rebuild]` (v0.36.0)."""
    try:
        given = yaml.safe_load(Path(from_file).read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as exc:
        write(f"ERROR {from_file}: {exc}")
        return 2
    if not isinstance(given, dict):
        write(f"ERROR {from_file}: not a mapping of answers")
        return 2
    exported = given.get("tenant", {}).get("id", "?")
    if rebuild:
        given["rebuild"] = True
        write(f"NGVM — rebuilding the tenant {exported} from {from_file}: its answers taken, its project's files "
              "written back as they are.")  # fmt: skip
    facts: dict[str, Any] = {}
    own: tuple[str, ...] = ()
    if not rebuild:
        # v0.37.1: the VMs of the exported tenant's collectors, so that a collector of the new one on the same VM
        # gets its own instance (a second tenant in the default instance would take the first one's place)
        vms = {str(c.get("vm")): exported for c in given.get("collectors") or [] if isinstance(c, dict) and c.get("vm")}
        for path in OWN_ANSWERS:
            _drop(given, path)
        own = OWN_ANSWERS
        write(f"NGVM — a new tenant like {exported}: its answers taken; its own id, name, hosts, collectors and "
              "recipients asked.")  # fmt: skip
    if discover and not no_input:
        found, facts = discover_cluster(run)
        given = _merge(found, given)
    if not rebuild:
        facts = {**facts, "tenant_vms": vms}
    try:
        if no_input:
            p = Prompter(given=given, interactive=False)
            a = questionnaire(p)
            for key in ("extra_variables", "inherited", "source_files", "rebuild"):
                if key in given:
                    a[key] = given[key]
        else:
            write("Only what is missing is asked; then the answers by block, to change what must be.")
            a = review(given, read, write, facts, own)
        target = Path(out) / a["tenant"]["id"]
        renamed = [] if rebuild else retarget(a, str(exported), a["tenant"]["id"])
        files = generate(a, target, clients)
    except TenantError as exc:
        write(f"ERROR {exc}")
        return 2
    except (KeyboardInterrupt, EOFError):
        write("\nStopped: nothing written.")
        return 130
    for key, before, after in renamed:
        write(f"{key}: {before} -> {after} (the name of {exported} in it, the new tenant's put instead)")
    write(f"\nWritten in {target}:")
    for f in files:
        write(f"  {f.relative_to(target)}")
    write(where_is(target))
    secrets = Path(from_file).with_name("tenant-secrets.env")
    if secrets.is_file():
        write(f"Secrets: bash {target / 'variables.sh'} {secrets}  (those of the exported tenant, its own asked)"
              if not rebuild else f"Secrets: bash {target / 'variables.sh'} {secrets}")  # fmt: skip
    if a.get("collectors"):
        write("Collectors: their connectors' settings are rebuilt from the answers: compare with "
              "/etc/ngvm/collector*/ on each VM before installing.")  # fmt: skip
    write(f"Next: {target / 'SETUP.md'}")
    return 0


# -- v0.34.1: the legacy A2VM_* variables renamed NGVM_* -----------------------------------------------
VARIABLE_FIELDS = ("variable_type", "protected", "masked", "raw", "environment_scope", "description")


def _api(run: Callable[..., Any], env: dict[str, str], args: list[str], body: dict | None = None) -> tuple[int, Any]:
    """`glab api …`: (exit code, parsed JSON). A body goes on stdin, never on the command line."""
    cmd = ["glab", "api", *args] + (["--input", "-", "-H", "Content-Type: application/json"] if body else [])
    try:
        done = run(cmd, input=json.dumps(body) if body else None, capture_output=True, text=True,
                   env={**os.environ, **env}, timeout=60, check=False)  # fmt: skip
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, {"message": str(exc)}
    try:
        return done.returncode, json.loads(done.stdout or "null")
    except ValueError:
        return done.returncode, {"message": (done.stderr or done.stdout or "").strip()[-200:]}


def rename_variables(
    project: str, host: str = "", groups: bool = False, apply: bool = False, delete: bool = False,
    run: Callable[..., Any] = subprocess.run, write: Callable[[str], None] = print,
) -> int:  # fmt: skip
    """Copy every A2VM_<x> CI/CD variable of the project (and of its groups with `groups`) to
    NGVM_<x>, same value, type and flags, never printing a value; with `delete`, remove the A2VM_
    ones whose NGVM_ twin exists. Without `apply`, only the plan is printed."""
    from urllib.parse import quote

    env = {"GITLAB_HOST": host} if host else {}
    parts = project.split("/")
    scopes = [("projects", project)] + ([("groups", "/".join(parts[:i])) for i in range(len(parts) - 1, 0, -1)]
                                        if groups else [])  # fmt: skip
    problems = 0
    for kind, path in scopes:
        base = f"{kind}/{quote(path, safe='')}/variables"
        code, got = _api(run, env, ["--paginate", base])
        if code != 0 or not isinstance(got, list):
            why = got.get("message", "no access") if isinstance(got, dict) else "no access"
            write(f"WARN  {path}: variables not read ({why})")
            problems += 1
            continue
        have = {(v.get("key"), v.get("environment_scope", "*")): v for v in got if isinstance(v, dict)}
        legacy = [v for v in got if isinstance(v, dict) and str(v.get("key", "")).startswith("A2VM_")]
        if not legacy:
            write(f"OK    {path}: no A2VM_* variable")
            continue
        for v in sorted(legacy, key=lambda x: (x["key"], x.get("environment_scope", "*"))):
            scope = v.get("environment_scope", "*")
            new_key = "NGVM_" + v["key"][5:]
            where = f"{path}: {v['key']} -> {new_key}" + (f" (scope {scope})" if scope != "*" else "")
            twin = have.get((new_key, scope))
            if twin is not None:
                same = twin.get("value") == v.get("value")
                note = "" if same else ", with another value: kept"
                write(f"{'OK   ' if same else 'WARN '} {where}: exists already{note}")
            elif not apply:
                write(f"PLAN  {where}")
            else:
                body = {"key": new_key, "value": v.get("value", ""), **{k: v[k] for k in VARIABLE_FIELDS if k in v}}
                code, answer = _api(run, env, ["-X", "POST", base], body)
                if code == 0:
                    write(f"DONE  {where}")
                    twin = answer
                else:
                    why = answer.get("message", "refused") if isinstance(answer, dict) else "refused"
                    write(f"ERROR {where}: {why}")
                    problems += 1
            if delete and twin is not None and apply:
                target = f"{base}/{quote(v['key'], safe='')}" + (
                    f"?filter[environment_scope]={quote(scope)}" if scope != "*" else ""
                )
                code, _ = _api(run, env, ["-X", "DELETE", target])
                write(
                    f"{'DONE ' if code == 0 else 'ERROR'} {path}: {v['key']} deleted"
                    + ("" if code == 0 else " (refused)")
                )
                problems += code != 0
    if not apply:
        write("Nothing changed: --apply copies them; --apply --delete also removes the A2VM_* ones (after a "
              "pipeline passed on the NGVM_* names).")  # fmt: skip
    return 1 if problems else 0


def cmd_check(project: str, project_path: str, host: str, use_glab: bool, lists: list[str],
              write: Callable[[str], None] = print) -> int:  # fmt: skip
    keys: set[str] | None = None
    if lists or use_glab:
        keys = set()
        for path in lists:
            keys |= parse_keys(Path(path).read_text(encoding="utf-8"))
        if use_glab:
            if not project_path:
                write("ERROR --glab needs --project <group/…/project>")
                return 2
            found, notes = glab_keys(project_path, host)
            keys |= found
            for n in notes:
                write(f"      {n}")
    name = project_path.rsplit("/", 1)[-1] if project_path else ""
    problems = check(Path(project), keys, name)
    for p in problems:
        write(f"{p.level:<5} {p.text}")
    return 1 if any(p.level == "ERROR" for p in problems) else 0
