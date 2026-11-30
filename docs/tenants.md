# Create a tenant, check a tenant (v0.29.4)

A tenant needs files in its GitLab project (`client.yaml`, `contacts.yaml`, `collectors.yaml`,
`dispatch.yaml`, `.gitlab-ci.yml`), CI/CD variables (thirty or so, a third of them secrets), a line
in the Kubernetes agent's configuration and, for each collector, a configuration on its VM. They
were documented in eight guides. `ngvm tenant new` asks for them in order and writes them all;
`ngvm tenant check` audits a tenant that exists.

## 1. `ngvm tenant new`

From a workstation with the code project checked out (the package `ngvm` installed) and glab:

```bash
ngvm tenant new --out ~/tenants
```

The questions, by block, each with a default (Enter keeps it, `-` empties it):

| Block | What is asked |
| --- | --- |
| 1. Identity | Tenant id (the GitLab project's name, lower case), name, language, time zone |
| 2. GitLab and the cluster | GitLab host, code project, tenant project, version, agent; hosts' domain, ingress controller and class, ClusterIssuer, private CA, PostgreSQL, storage class; another registry (Harbor), a proxy (TLS inspection), a relay of the sources and its hours, the daily schedule, the shared intelligence service |
| 3. Sign-in | Review page host; the dev Keycloak and its accounts, or an OIDC provider (issuer, client, groups) |
| 4. LLM | Endpoint(s), model, an API key, the chat and its host |
| 5. Watch | Alerts drafted, kinds mailed, cap per passage, analysts, client recipients, watchlist, sharing of technologies, Teams, GTI; mail by SMTP, Microsoft Graph or none |
| 6. Prioritisation | Delays (BOD 26-04 or a client SLA to adapt), Hot Topic's EPSS, defaults of the assets, rules on a host name or a source's tag |
| 7. Collectors | Per collector: short name, VM, an instance (several tenants on the VM), daily time, connectors (ssh, openvas, cyberwatch, sentinelone, wazuh, itop, servicenow, tenable, sentinel, defender) and their settings; for `sentinel` and `defender` (v0.30.0), the Entra application, the tenants, the workspace, one secret asked once for both; the collectors' addresses |
| 8. Dispatch | Tickets in an iTop or, since v0.31.0, a ServiceNow (URL, account, organisation or assignment group, caller, what goes by itself), the page of the requests for remediation |
| 9. Reporting | The portal (its database's DSN and CA are secrets), Grafana's URL |

**No secret is asked.** The questionnaire asks only whether there is one; the scripts it writes
read it when they run (`read -rs`, piped to glab or to the collector's VM, never shown nor written).

It writes `~/tenants/<tenant>/`:

| File | What |
| --- | --- |
| `project/` | `.gitlab-ci.yml`, `client.yaml`, `contacts.yaml`, `collectors.yaml`, `dispatch.yaml`: the project to push, checked as the `validate` job does |
| `variables.sh` | Sets the CI/CD variables with glab: visible ones with their value, secrets read with `read -rs` (masked and protected; the Teams webhook and a robot's password protected only, GitLab refusing to mask their characters), File variables from the path given, each collector's token read from its VM. Run again: each variable is set or updated; an empty answer skips it |
| `agent-ci-access.yaml` | The line to merge into the agent's `ci_access` |
| `collectors/<name>/` | `targets.yaml` (SSH, OpenVAS), `connectors.yaml` (the others), `install.txt` (the exact `install-collector.sh` command) |
| `SETUP.md` | The steps in order: the project, the collectors' tokens and secrets, the variables, the push, the collectors, the checks |
| `tenant-answers.yaml` | The answers, without any secret |

`ngvm tenant new --answers ~/tenants/<tenant>/tenant-answers.yaml` asks again with those answers as
defaults (to change a tenant); `--no-input` writes from them alone (to clone a tenant: change the id
and the hosts in a copy of the file). A missing answer then stops with its path
(`llm.model: an answer is required`).

## 2. `ngvm tenant check`

```bash
ngvm tenant check ~/clients/lab --project acme/ngvm/clients/lab --host prod.gitlab.example.org --glab
```

It reads the project's files and, with `--glab`, the names of the CI/CD variables of the project
and of each of its parent groups (never a value; `--variables <file>` reads names from a file
instead, e.g. the output of `glab variable list > vars.txt 2>&1`: glab writes its lists to stderr,
which `--glab` reads since v0.29.5). A group whose variables you may not read (403) is a note.
`NGVM_PROJECT` set as a CI/CD variable rather than in `.gitlab-ci.yml` (a group's, often) is a
warning to check its value, not an error. Then, one line each, `OK`, `WARN` or `ERROR`:

- `client.yaml` valid and its id the project's name (`deploy-k8s` names the tenant after the project);
- `.gitlab-ci.yml`: the include and `NGVM_REF` at the same tag, the include's project and
  `NGVM_PROJECT` the same, the run mode;
- `contacts.yaml`, `dispatch.yaml`, `collectors.yaml` valid;
- a token for each collector declared, the push endpoint's host and its allow-list; a password
  for each dispatch target;
- the agent's context in the Kubernetes mode; a sign-in (OIDC or the dev Keycloak) for the review
  page, the chat and the dispatch page; an LLM for the chat; GTI's key, the relay's token and hosts,
  the shared service's token, the SMTP password, the Graph settings, the portal's CA, the registry's
  robot, when what needs them is set;
- the variables of the former product name (`A2VM_*`), read no more.

It exits 1 on an error.
