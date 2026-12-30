# Create a tenant, check a tenant (v0.29.4)

A tenant needs files in its GitLab project (`client.yaml`, `contacts.yaml`, `collectors.yaml`,
`dispatch.yaml`, `.gitlab-ci.yml`), CI/CD variables (thirty or so, a third of them secrets), a line
in the Kubernetes agent's configuration and, for each collector, a configuration on its VM. They
were documented in eight guides. `ngvm tenant new` asks for them in order and writes them all;
`ngvm tenant check` audits a tenant that exists.

## 0. On a workstation (v0.34.1)

The commands of this page run from a workstation (a Mac, or WSL on Windows) with `git`, `glab`
logged in to your GitLab (`glab auth login`; on WSL export `GITLAB_HOST=<your GitLab host>` in
`~/.bashrc`, else glab goes to gitlab.com), and `kubectl` if you want the cluster's ingress classes
and issuers proposed. Install the package `ngvm` once in its own environment, from the code project:

```bash
git -C ~/dev/ngvm pull --ff-only
python3 -m venv ~/.venvs/ngvm
~/.venvs/ngvm/bin/pip install ~/dev/ngvm/ngvm
~/.venvs/ngvm/bin/ngvm --version
```

`~/tenants` (or any folder given to `--out`) is created by the questionnaire: it does not exist
before the first run. `glab variable list` shows names only, `glab variable get KEY -R <project>`
a value; glab writes its lists to stderr: `glab variable list -R <project> 2>&1 | grep NGVM_`.

## 1. From an existing tenant: `ngvm tenant export` (v0.36.0)

The quickest way: export a tenant that works, then review its answers for the new one.

```bash
~/.venvs/ngvm/bin/ngvm tenant export acme/ngvm/clients/lab --host gitlab.example.org --out ~/tenants --with-secrets
```

It writes `~/tenants/lab-export/`:

| File | What |
| --- | --- |
| `tenant-answers.yaml` | the answers of `ngvm tenant new`, from the project's files and the variables of the project and its parent groups; each answer's origin in a comment at the end, and what to check |
| `project/` | the project's files as they are (`--rebuild` writes them back) |
| `environment.yaml`, `groups.sh` | the parent groups' variables and the Helm releases (tenant, portal): `bash groups.sh group-secrets.env` sets the groups' variables again |
| `SECRETS.md` | every secret: where it is set, whether it was exported, where to find it again. Never a value |
| `tenant-secrets.env`, `group-secrets.env` | with `--with-secrets` only: the values, mode 0600, in `.gitignore`. A hidden variable (GitLab never gives it back) comes from the Secret `ngvm-tenant` of the tenant's namespace when kubectl reaches it (`--context` to name the cluster) |

A tenant whose variables still carry the former names (`A2VM_*`) is exported under the `NGVM_` names
the pipeline reads them as (v0.37.1): the answers, `tenant-secrets.env` and the variables inherited
from a group carry `NGVM_<x>` (an `A2VM_<x>` whose `NGVM_<x>` is set too is left out, as the pipeline
does); `SECRETS.md` says under which name each was set. `groups.sh` keeps the groups' names as they are.
A collector's token is never among the variables a new tenant replays.

Keep the secrets files out of any repository and of any mail; delete them once the tenant is made.
`--dir <clone>` reads the files of a clone instead of GitLab; `--no-kubectl` reads neither the cluster
nor the releases.

**A new tenant like it:**

```bash
~/.venvs/ngvm/bin/ngvm tenant new --from ~/tenants/lab-export/tenant-answers.yaml --out ~/tenants
```

Nothing is asked that the export answers: only the new tenant's own (its id, its name, its hosts, its
accounts, its collectors: asked even where they have a default, v0.37.1), what is missing and what is
refused. A collector on a VM that already serves the exported tenant gets its own instance by default
(`--instance <tenant>`: a second tenant in the default instance would take the first one's place). The
exported tenant's delays (its `sla:`) and what its rules set besides the exposure (mission, owner…)
are kept; a rule matching every host (`hostname: "*"`) is written after the others, since the first
rule that matches sets an attribute. Then the answers are shown by block: type the
numbers of the blocks to change (they are asked again, with the current answers as defaults), `e`
to edit them all in your editor (`$EDITOR`), Enter to write the tenant. Then:

```bash
cd ~/tenants/<new tenant> && bash variables.sh ~/tenants/lab-export/tenant-secrets.env
```

The shared secrets (registry robot, LLM key, shared service, SMTP…) are set from the file without a
question; the exported tenant's own (`NGVM_OIDC_CLIENT_SECRET`, `NGVM_TEAMS_CLIENT_WEBHOOK`) are asked.
A variable set on a parent group stays there: `variables.sh` does not copy it onto the project.

**The same tenant again** (a cluster rebuilt, a project lost): `--rebuild` keeps its id, hosts and
collectors, and writes its project's files back as they were.

```bash
~/.venvs/ngvm/bin/ngvm tenant new --from ~/tenants/lab-export/tenant-answers.yaml --rebuild --out ~/tenants
```

The collectors' connectors are configured on their VMs, which an export does not read: their URLs are
asked, and the files of `collectors/<name>/` are to compare with `/etc/ngvm/collector*/` on the VM.

## 1b. `ngvm tenant new`

From that workstation:

```bash
~/.venvs/ngvm/bin/ngvm tenant new --out ~/tenants
```

**Like an existing tenant (v0.34.1).** `--like <its GitLab path>` reads that tenant's visible CI/CD
variables (agent, host suffix, ingress, issuer, registry and its robot, proxy, shared service, LLM;
the old `A2VM_*` names too; never a secret) and does not ask again what they answer: only the new
tenant's own questions remain (its id, hosts, collectors, analysts…). Each copied answer is shown
with where it comes from:

```bash
~/.venvs/ngvm/bin/ngvm tenant new --out ~/tenants --like acme/ngvm/clients/lab --host gitlab.example.org
```

Without `--like`, the questions show hints where an answer is not obvious (the agent is the
`NGVM_K8S_CONTEXT` of an existing tenant; the "domain" is only the suffix of the host names, e.g.
`detect-<tenant>.<suffix>`; the robot account is in Harbor, project > Robot Accounts; the hosts
reached without the proxy are the internal suffixes and the LLM's host). When `kubectl` reaches the
cluster, its default ingress class is proposed with its controller, its ClusterIssuers are listed,
and without cert-manager the issuer question is not asked (`--no-kubectl` to skip this). With a
shared intelligence service the relay questions are not asked: the tenant never talks to the relay,
only the shared service does.

**Progress and interruptions (v0.34.1).** About 60 to 80 questions for a simple tenant, in nine
blocks; each block says where you are ("block 2/9, 12 answered so far"). Every answer is saved as
it comes in `<out>/tenant-answers.partial.yaml`: after Ctrl-C (or a closed terminal) the next
`ngvm tenant new --out <same folder>` offers to take them up again. The file is removed once the
tenant is written.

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

**Beside the other clones (v0.39.1).** `--clients <folder>` (or `NGVM_CLIENTS_DIR`, once for all in the shell's
profile) puts the project to push in `<folder>/<tenant>/`, with the clones of the other tenants;
`~/tenants/<tenant>/project` is then a link to it. A project written before without it is moved there by the
same command; a folder of that name that is not empty is never touched. What serves the setup only
(`SETUP.md`, `variables.sh`, the answers) stays in `~/tenants`.

```bash
~/.venvs/ngvm/bin/ngvm tenant new --out ~/tenants --clients ~/dev/clients
```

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

## 3. `ngvm tenant rename-variables` (v0.34.1)

A tenant made before v0.25.0 still carries `A2VM_*` CI/CD variables, read under their new names by
the pipeline's first line. To rename them for good:

```bash
~/.venvs/ngvm/bin/ngvm tenant rename-variables acme/ngvm/clients/lab --host gitlab.example.org
~/.venvs/ngvm/bin/ngvm tenant rename-variables acme/ngvm/clients/lab --host gitlab.example.org --apply
```

The first command prints the plan (names only); `--apply` copies each `A2VM_<x>` to `NGVM_<x>`
with the same value, type (File or not) and flags (masked, protected, raw, environment scope),
through `glab api` with the value on stdin, never on a command line nor on the screen. An
`NGVM_<x>` that exists already is kept (a warning when its value differs). `--groups` does the same
for the parent groups. Once a pipeline passed on the new names, `--apply --delete` removes the
`A2VM_*` ones that have their twin.

## 4. A run by hand (v0.34.1)

On Kubernetes, the daily run is a CronJob; a run now, from a workstation that reaches the cluster:

```bash
J=ngvm-<tenant>-daily-manual-$(date +%Y%m%d-%H%M%S)
kubectl -n ngvm-<tenant> create job --from=cronjob/ngvm-<tenant>-daily "$J"
kubectl -n ngvm-<tenant> logs -l job-name="$J" -c collect -f
```

Its steps are the containers of the pod (`-c collect`, `via`, `detect`, `assets`, `triage`,
`inventory`, `publish`, `dispatch`); the run page (`/run`) follows it, and since v0.34.1 shows why
a step failed (its WARN lines and its last line).
