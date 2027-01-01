# Release notes

One entry per release tag, newest first. Each entry says what changed for an operator or an
analyst and, under **Upgrade**, what a tenant must do when it moves to that tag (`ref` and
`NGVM_REF` in its `.gitlab-ci.yml`; `A2VM_REF` before v0.25.0). Design and reasons: the HLD roadmap (`docs/hld/00-product-strategy.md`
§11) and the LLDs. A release adds its entry here in the same merge request (CLAUDE.md, Releasing).

## v0.41.1 — 2027-01-01

- **The software installed beside the distribution's packages is checked.** A GitLab several critical releases late was on a
  scanned host and in no finding: it comes from its publisher's repository, no advisory of the distribution names it, and a run
  compared the declared products with the CVEs of the day only. GitLab, GitLab Runner, Jenkins, Docker, containerd,
  Elasticsearch and Kibana are now recognised in the list of packages, without declaring anything. Their whole history of
  CVEs is asked of the NVD, as is that of each product the profile declares with its versions; the version ranges of the CVE
  records decide. A history that cannot be read closes no finding. Not seen: a flaw of a library shipped inside the product,
  when the CVE record names the library alone (ExifTool or Git in GitLab).
- **Today names the machines open to the internet that nobody scans**, instead of saying only that nothing waits.
- **A client certificate in front of an asset is drawn on the way to it.** `guard: client-certificate` (or `vpn`, `sso`) on a
  `published` entry: the assets of its `behind` are controlled, not open, and the path shows what stops a visitor.
- **An alert says what it is about when its source gives the CVE's id alone**: the title of the CVE record, which NGVM did not keep,
  else the first sentence of its description. A product named like its vendor (SQLite, Linux) was wrongly taken as already in the
  title, so it was not added. The list of the alerts shows the products and their versions. The commits the
  kernel's CNA gives beside its versions are no longer shown as versions.
- **The zones no way from the internet leads to** have their own boxes under the map of the exposure, not a line of text.
- **A flaw of the kernel is named "Linux kernel"** on Today, not "Bpftool", the first of its packages by the alphabet.
- **A new tenant like another** no longer takes its former address (`NGVM_ALERTS_FORMER_HOST`).

**Upgrade**: the shared service of pillar 1 first, when there is one. Behind a relay of the sources, add `services.nvd.nist.gov` to
the relay's `hosts` and to `NGVM_RELAY_HOSTS`; until then the run warns and goes on. The products are compared by a whole run,
not by "Recompute". The first run takes a few minutes more, the time to read the past CVE records once.

## v0.41.0 — 2026-12-31

- **The Teams card says how bad an alert is, and whether it is new.** CVE-2024-36971, exploited as a zero-day and in KEV,
  read "INFO, none of the urgent reasons (KEV...)", published today, for a CVE of 2024 whose references had been revised. The
  card starts with coloured tags: NEW or UPDATED, ZERO-DAY, EXPLOITED; it says the exploitation and since when, GTI's risk
  and priority with its last change, what is new, the day of the CVE apart from the source's.
- **An exploited vulnerability that is news is urgent.** KEV or Google Threat Intelligence alone gave 6 points of the 7 asked;
  GTI's zero-day tag was not read. The revision of an old CVE by one source stays an information.
- **A decision starts with what the vulnerability is and what to do.** The page gave the CVE's id, then how it was decided; the
  description was at the bottom and the fix to be looked for elsewhere. Two blocks come first: a few lines on the
  vulnerability (CISA's words when it is in KEV, the CVE record's otherwise), then the versions to install, the command
  when the packages say which, the restart a kernel needs, the vendor's solution and workaround, its advisories. NGVM
  kept neither the solution nor the workaround of the CVE records. Nothing there is written by NGVM or by the LLM.
  The software concerned on the machine, its version and who saw it are said there too.
- **A kernel that no longer runs is no longer counted.** Rocky, RHEL, Debian and Ubuntu keep the previous kernels installed;
  Trivy reads the packages, so a host updated and restarted kept every flaw of the old one, ACT included. The collection
  asks which kernel runs. The other way round, a host updated with dnf but not restarted looked fixed: its CVEs stay
  open until the restart, and the collector's journal says "restart needed".
- **The decision service needs about five times less memory on a large run.** It held the whole text of a run while reading
  it, and was stopped at 4Gi (`OOMKilled`) on 187,000 findings. It reads the run piece by piece: about 520 MB at the peak instead of
  2,460 MB on a generated run of 186,000 findings (640 MB of JSON).
- **"The run" says why figures are missing.** Reading a large run took longer than the page waits (8 s): the block Triage showed
  "nothing to show yet". The service now reads the latest run ahead, after a push and at its start, and a block without
  figures gives the reason.
- **CVEs published in 24 h are counted apart from those only updated**: about 3,000 "new CVEs" a day were mostly old records changed.
- **One deployment of a client at a time.** Two pushes close together deployed side by side; the older one could end last and put
  its version back.
- **A visit starts on Today**, after NGVM's logo drawn for a second (once per browser session, no script, no movement for
  who asked the system for none). The host alone led to the list of the alerts, which is now at `/alerts`. The link of a
  mail or of a Teams card still opens its page at once.
- **The address of the pages is `ngvm-<tenant>.<domain>`** by convention, not `alerts…`: `NGVM_ALERTS_HOST` still sets it, and
  `NGVM_ALERTS_FORMER_HOST` redirects the address before to it.
- **The link to the vulnerability intelligence from the pages of the run, the decisions and Today** named no host.

**Upgrade:** `ref` and `NGVM_REF` to `v0.41.0`, the tenant that deploys the shared intelligence service first (the vendor's
solution and workaround come from it). Update the collectors too: they ask which kernel runs; until then the kernels are
counted as before. A host updated and restarted loses the findings of its previous kernel at the next run; one updated with
dnf and not restarted gets those of the kernel still running back. `NGVM_VERDICT_MEMORY`, if it was raised for a large run,
can be lowered once a run was published. The new address is optional: a DNS name for `ngvm-<tenant>.<domain>`, then
`NGVM_ALERTS_HOST` to it and `NGVM_ALERTS_FORMER_HOST` to the one before. The development Keycloak accepts the new address
by itself; for a company's identity provider, add `https://<new host>/oauth2/callback` to the client's redirect URIs first.

## v0.40.0 — 2026-12-30

- **A CVE a scanner found but without a vulnerability record is no longer left out** (DAT gap analysis, Q12). When its
  record could not be read (a source unreachable, a CVE too recent), the finding was only counted: no decision, on no
  page. It now gets a conservative `ATTEND`, flagged `missing_record`, with its reason. One that was ACT in the previous
  run (a KEV, say) stays ACT. A CVE withdrawn by the CVE program gets no decision, as before.
- **The findings of a machine retired in the CMDB leave the levels to act on** (Q13): `obsolete` or `stock` in the CMDB,
  they are `TRACK`, flagged `closed_reason: asset_decommissioned`, with no review asked. While a scan still sees the
  machine (`coverage.stale_days`, state `retired-but-alive`) they are decided as any other's. The findings and their
  tickets stay open: closing them is not in this version. A vulnerability without a CVE id is left out, as before.
- **An alert names its vendor, product and versions.** A source may title its publication with the CVE's id alone (Google
  Threat Intelligence does): the title of the sheet, the mail and the Teams card then said nothing else. They come from
  the CVE record, in front of such a title; the card has a line **Product** in every case, the versions included.
- **From the internet, zone by zone**: a zone behind a published machine that no source saw (a reverse proxy) was drawn
  one hop from the internet. It is entered from the zones its flows say.
  The columns say **Reached directly**, **After 1 pivot**: they are not routers.
- **The reporting schema** created by two jobs at the same moment: one waits for the other, none fails.
- **The questions still open between the first VERDICT design and NGVM** are in `docs/hld/proposals/` while they are
  settled: the present state of each, and the opinions of the workshop. Temporary, and in French.

**Upgrade:** `ref` and `NGVM_REF` to `v0.40.0`; the next daily run applies the two rules. Look at its line `WARN … findings
without a vulnerability record`: a run that misses many records, the shared intelligence service being away, raises as
many TRACK to ATTEND until the next one. The alerts drafted before keep their title.

## v0.39.2 — 2026-12-30

- **A run started from the pages.** From **The run**, a validator starts the whole run (**Run now**) or only its
  decisions on the last collection (**Recompute**, for a change of `client.yaml` already deployed). The run says who
  asked for it and, for a recompute, of when its collection is. Refused while a run is going on.
- The pages hold no right on the cluster: they keep the request, and a pod of its own, the launcher, that nothing
  reaches, makes the job from the daily run's CronJob (`docs/kubernetes.md`, The launcher of the runs).
- **A killed run no longer holds the next ones for 6 hours.** A run says it is alive every 30 s: the lock of one that
  no longer does is taken over after 15 minutes, or after one for a run asked from the page.
- The page of an asset's exposure says the date of its run, and fits a phone.

**Upgrade:** `ref` and `NGVM_REF` to `v0.39.2`. The job `deploy-k8s` adds the launcher when it may create a role in the
namespace, and says so otherwise (`WARN no right to create a role`); `NGVM_RUN_BUTTONS: "false"` leaves it out. The
first **Recompute** needs one whole run made with this version.

## v0.39.1 — 2026-12-30

- **The step `triage` of a large tenant no longer exhausts its node.** On 184,000 findings it reached 9.7 GB while it
  wrote its files, and Linux stopped it: the text of each file was built in memory before it was written, beside
  the whole previous run. The files are written item by item, identical to before, and only what this run compares
  with is read of the previous one (`previous.json`, beside `triage.json`). Measured on an invented run of that size,
  with both engines: 2.2 GB. The step `inventory` reads the decisions only.
- A run stopped in the step `triage` no longer makes the next one lose its reference: the downgrades and the state of
  the EPSS range are kept.
- **The client's logo in the bar of the pages**, beside the tenant's name: a file `logo.png` in the tenant project, next
  to `client.yaml` (a PNG, transparent or not, 100 kB at most; checked by the job `validate`).
- **A page Reports** (`/reports`), in English and French: the findings per level run after run, the delays (the
  client's SLA, else BOD 26-04), what is scanned, what was fixed in 30 days and the tickets open. The figures of this
  tenant only, drawn by NGVM without a script; two buttons go further, to METRICS and to the portal's Grafana on the
  tenant, each active or greyed by `reports` in `client.yaml` (Grafana on by default, METRICS off, with its address). The
  entry `Reports` of the bar leads to the page instead of Grafana.
- **The pages show their times in the tenant's time zone**, said in their header with its offset, e.g. `Europe/Paris
  (UTC+1)`: `NGVM_TIMEZONE`, `Europe/Paris` by default as before for the schedules. The documents exported keep UTC.
- **The run page says when the next daily run starts**, in its header. It was at the bottom of the page, in the
  tenant's time under a header announcing UTC.
- **Grafana's sign-in set up by the job**: with `NGVM_DEV_IDP_PORTAL=true` in one tenant, `deploy-k8s` copies the
  client's secret and the CA into the portal's namespace and turns the sign-in on in its release; both were done by
  hand. A portal that cannot be set up is a warning (`docs/dev-idp.md` §5).
- **An exposure set by a rule, the CMDB or the profile now has its path.** The value was kept without the way to the
  asset, so a tenant that describes its machines by rules had almost no exposure path, and the page said "assumed".
  The value never changes; the way that agrees with it is drawn from what was seen or declared (`published`, open
  zones, `flows`), and each step says which of the two. Without one, the page says what is missing, often the zone.
- **From the internet, zone by zone**: at the top of the page Exposure, a Sankey of how far the flows lead, a column per
  hop. A band is as thick as the findings of the zone it enters and of those behind it (not the traffic), full when a
  scan saw the passage, dashed when the client only declared it. The shortest way to each zone; a click lists its assets.
- **`published` looks at the port.** On one public address, what the external scan finds on 443 goes to the asset of
  the entry `…:443`, on another port to the entry of that port, or to the entry without a port; else it is a host on
  the internet nobody published (gap `unlisted`). Before, the first entry of the address took everything.
- **A database away for a moment** (its primary moved, a restart): the services replace the connections cut and wait 3
  seconds; beyond, a page says so in words and asks again by itself, never raw JSON in a browser. The APIs answer 503.
- `ngvm tenant new --clients <folder>` (or `NGVM_CLIENTS_DIR`) puts the project beside the other tenants' clones.
- **`image-scan` with a registry of a private CA** (Harbor): the CI/CD variable `NGVM_PUSH_CA` (type File) of the code
  project holds that CA (`docs/security.md` §3).
- **A pipeline no longer fails on one refused download** (`502 Bad Gateway` of a proxy): the packages of the jobs are
  asked for up to five times more, and only those needed. NGVM's own: the tests on four workers, beside the lint and
  the security checks instead of after them.
- **`deploy-k8s` no longer ends failed after a successful deployment** because the cluster did not answer one of the
  lists it prints at the end: a `WARN` line instead.
- **The next scans of a collector installed with `--instance`** are reported (its list of timers was always empty).

**Upgrade:** `ref` and `NGVM_REF` to `v0.39.1`. A host no source gives an address of (Trivy alone, say) has no zone, so no
path: a rule that sets its `zone` places it. A tenant whose `published` names a port: look at the exposure gaps of the
next run, an open port no entry names shows there. The tenant with `NGVM_DEV_IDP_PORTAL=true` brings the portal to v0.39.1. A collector
installed with `--instance`: its image to `v0.39.1` too (`docs/collectors.md` §4).

## v0.39.0 — 2026-12-29

- **A second engine, in the database, compared with the present one** (`docs/lld/scale.md`, first step towards a tenant
  of 50 million findings). With `NGVM_ENGINE=both`, the tenant's PostgreSQL decides each daily run too: the decision
  is a table computed by the same SSVC rules and policy, joined to the findings by batches of whole assets, and only
  what changed is written. The step `triage` says whether both engines agree, and names the findings where they do
  not. Nothing reads these decisions yet: the run, the pages and the tickets are those of the present engine, and an
  error of the new one is a warning. Off by default.
- **EPSS: two machines alike get the same decision.** Inside the range of the policy (0.10 to 0.20 by default), a raise
  to ATTEND was kept finding by finding: a machine found while the score was in between stayed TRACK beside identical
  ones at ATTEND. The state is now the CVE's. Some more ATTEND, only for CVEs raised before and now inside the range;
  no effect on ACT.
- The design for large tenants and its measured prototype: `docs/lld/scale.md`, `prototypes/scale/`.

**Upgrade:** `ref` and `NGVM_REF` to `v0.39.0`. The decision service adds its tables by itself. To compare the engines on
a tenant with `NGVM_DATABASE=true`: `NGVM_ENGINE=both` in its variables, deploy, then read the log of the step `triage`
of the next runs (`docs/kubernetes.md` §5.2).

## v0.38.6 — 2026-12-29

- **A large tenant's run reaches its decision service.** The runs of a tenant of 184,000 findings were refused
  by its decision service (larger than 400 MB), and its pages stayed empty while the step `publish` said done.
  - The decision service reads a run with its repeated values held once: the rows of a CVE repeat its
    description, CVSS, inputs and rationale on every asset, now shared (about 600 MB of memory for 180,000
    decisions, 1.3 GB before, the document unchanged).
  - `verdict push` sends a `triage.json` above 20 MB without its indentation, about a fifth smaller; the
    idempotency key stays the digest of the file as written.
  - The largest run accepted is 1024 MB (400 before), set by `NGVM_VERDICT_MAX_MB`.
  - A push the service refuses (too large, invalid) ends the step `publish` failed, with
    `ERROR the decision service refused the run`; unreachable or busy stays a warning, as before.
- **`NGVM_K8S_DEADLINE`**: the seconds a daily run may take before Kubernetes stops it (default 21600).

**Upgrade:** `ref` and `NGVM_REF` to `v0.38.6`. A tenant of about 200,000 findings: `NGVM_VERDICT_MEMORY=4Gi`
in its project, then a run (the next daily one, or by hand) to fill its pages.

## v0.38.5 — 2026-12-29

- **The tag's `image-scan` green again.** Trivy still found setuptools 70.3.0 in the images after v0.38.4
  upgraded it: not an installed copy but the `pkg_resources` that pip 26 vendors from it, declared in pip's
  own SBOM (`pip/_vendor/bom.cdx.json`). CVE-2025-47273 lies in `package_index`, which pip does not vendor:
  accepted, for that package only (`pkg:pypi/setuptools@70.3.0`) and until 30 June 2027.
- **The images' accepted findings in `security/trivyignore-images.yaml`**, each with the packages it covers,
  why, and a date after which it blocks again; `config` keeps `security/trivyignore`.

**Upgrade:** `ref` and `NGVM_REF` to `v0.38.5`. The `sbom` connector brings the same entry into NGVM, which
decides on it like on any other finding: accept it there too.

## v0.38.4 — 2026-12-29

- **setuptools upgraded in the images**, beside `pip`: the copy of the base image (70.3.0) carries
  CVE-2025-47273 (fixed in 78.1.1), which blocked `image-scan` on the tag v0.38.3. The images of v0.38.3
  run all the same (NGVM does not use `PackageIndex`, where the flaw lies); v0.38.4 makes the tag green.
- **The `sbom` connector fetches the SBOMs of a tag whose `image-scan` failed.** GitLab serves "the
  artifacts of a tag" only for a pipeline that succeeded; the connector now takes the last finished
  `image-scan` job of the tag's pipelines, failed or not, and says so in its log. The SBOMs describe the
  images pushed: a check that found something is when they matter most.

**Upgrade:** `ref` and `NGVM_REF` to `v0.38.4`. A collector with an `sbom` connector reading GitLab takes
the image `detect:v0.38.4`; its token (`read_api`) lists pipelines and jobs already.

## v0.38.3 — 2026-12-29

- **One pipeline per push again.** The jobs of `security` (v0.38.2) had `rules`, which made GitLab create a
  merge request's pipeline beside the branch's, with the checks only, run twice. They no longer run in a
  merge request's pipeline: the branch's pipeline, then `main`'s, run them, like the other jobs.
- **`pip` itself upgraded**, in the job `deps` and in the images: the `pip` of the base image (25.0.1) carries
  CVEs with a fix, which blocked `deps` on its first run. Each vulnerability is said once (pip-audit lists
  it once per database).

## v0.38.2 — 2026-12-29

**NGVM's own security in its pipeline** ([`docs/security.md`](docs/security.md)). A stage `security`, one
job per check, each switched on or off (`NGVM_SCAN_<CHECK>: "true" | "false"`) and blocking or reporting
(`NGVM_SCAN_<CHECK>_MODE: block | report`; report is an allowed failure, orange):

- `secrets`, Gitleaks over the whole history (block); `sast`, Bandit (report); `deps`, pip-audit, blocking
  only on a CVE with a fixed version (block); `config`, Trivy on the charts and OpenTofu (report);
  `checkmarx`, the Checkmarx One CLI with the company's credentials (off by default, report);
- on a tag, `image-scan` after `images`: Trivy on the four images (a HIGH or CRITICAL CVE with a fix
  blocks) and each one's **SBOM** (CycloneDX), kept a year.

The tools' images are pinned and overridable (Harbor at work); Trivy's databases can be mirrored
(`TRIVY_DB_REPOSITORY`…). The accepted findings are written down with why: `.gitleaksignore`,
`# nosec` with its reason, `security/accepted.yaml` (with an `until`), `security/trivyignore`.

- **The watch's feeds parsed with `defusedxml`** (RSS, Atom, CERT-FR): an entity expansion from a remote
  feed no longer reaches the parser. The first finding of the SAST.
- **The `sbom` connector fetches NGVM's own SBOMs** from GitLab (`gitlab: {url, project, token_file}`): those
  of the last release, in place of the previous ones; NGVM then decides on its own images like on any
  other asset.

**Upgrade**: nothing to change in a tenant. In the code project, the checks run from the next push;
Checkmarx once `NGVM_SCAN_CHECKMARX` and its `CX_*` variables are set.

## v0.38.1 — 2026-12-29

- **Orca Security as a scanner** (`type: orca`, [`docs/orca.md`](docs/orca.md)): the cloud machines Orca
  scans without an agent and the CVEs open on each, read with a token of a Viewer role from the Serving
  Layer (`POST /api/serving-layer/query`, one request a second): host name, private addresses, OS, tags;
  per CVE the package and its version, the patch, the CVSS severity and a known exploit. A scan: a CVE no
  longer listed is gone. Orca's API documentation is behind its sign-in: the field names come from public
  pages of integrators, and `detect probe orca` reports what a real instance answers (names only) before
  the first run; `query_file` takes a query of Orca's Discovery. A connector whose vulnerabilities name no
  machine it can read fails rather than closing every CVE. In the bootstrap (`ngvm tenant new`).
- **Only some hosts of a source.** `hosts: ["vm0*", "web-??"]` keeps the machines whose host name or full
  name matches, case ignored, for SentinelOne (before their applications are read) and Orca; SentinelOne
  also takes `group_ids`, the console's groups. The journal counts the machines left out; a list that
  matches none of the machines fails the connector and names a few of the names seen.

**Upgrade**: nothing to change. The collector's image must be v0.38.1 for `orca` and `hosts`
(`install-collector.sh --image …/detect:v0.38.1`).

## v0.38.0 — 2026-12-28

**The decision explained.** A decision is the CISA Coordinator tree through the tenant's policy; the pages
said which rule had raised a decision and nothing of the others, and the policy read as a black box.

- **Each rule with its state.** The decision mapping, BOD 26-04 3 days → ACT, BOD 26-04 14 days → at least
  ATTEND, EPSS → ATTEND, in their order, each *raised*, *applied*, *not met* (the delay is “60 days”, not 3;
  EPSS below the range...), *nothing to raise* (met, but the decision was already as high) or *off* in the
  tenant's policy. The BOD delay shows its own four inputs (in KEV, exposure, automatable, technical impact),
  each with where it comes from and whether it is an estimate.
- **What would change it.** Every change of one input that gives another decision, computed again with the
  same tables and policy: an input of the CVE (exploitation, KEV, EPSS) changes with the world, one of the
  asset (exposure, mission) with what is known or done about it — a filtering device on the way in, declared,
  makes an exposure `controlled` —, an estimate (automatable, technical impact) with an analyst's correction.
- **How the asset is reached**, its exposure path, beside the decision, with the way to its paths.
- **The run keeps its policy** (`policy` in `triage.json`): its decisions are explained with the rules of
  that day. A run before v0.38.0 is explained with the default policy, and says so.
- On `/decision` ("Why this decision, step by step", "How the asset is reached", "What would change it"),
  in the guided review's third step (the rules and the first changes up and down, English and French), in
  `GET decisions/{id}` (`explained`, `reach`) and in the chat's `get_decision`.

**Upgrade**: nothing to change. The explanation of the runs made before the upgrade uses the default policy
(said on the page); the next run keeps its own.

## v0.37.2 — 2026-12-28

Corrections found while setting up a second tenant (`ghc-tdp`) next to `lab` on the same cluster and the
same collector VM.

- **The collector with Podman alone.** `install-collector.sh` stopped at the pull (`docker: command not
  found`) on a VM with Podman and no `docker` alias. It finds the engine, says which, and the units call it
  by its full path; with Podman they run with `--http-proxy=false` (the host's proxy variables kept out of
  the agent) and wait for no `docker.service`.
- **A Cyberwatch group filter that matches nothing fails.** When `groups` matches none of the assets the
  API key sees (a group renamed, emptied or moved in Cyberwatch), the connector fails and names the groups
  it saw, instead of pushing an empty detection: on a tenant, Cyberwatch had pushed 0 assets every day for
  two weeks with `0 errors`. `groups: all` takes every asset the key sees on purpose (a key bound to a
  Cyberwatch project already narrows it), without the warning about the groups seen.
- **The LLM budget in Kubernetes.** `NGVM_LLM_MAX_CALLS` is handed to the run like the other LLM settings
  (it was read only in GitLab mode).
- **The development Keycloak**: the accounts job sets the tenant client's redirect URIs, web origins and
  post-logout address again at each deployment. The realm is imported once: a host changed later (a new
  domain) kept the old addresses, and the sign-in failed with `Invalid parameter: redirect_uri`.
- **`ngvm tenant new`**: an address without its mask is refused (`192.0.2.10` → give `192.0.2.10/32`); the
  push endpoint defaults to `intake-<tenant>.<domain>`; a collector's VM is asked by its full name
  (`user@host` when `~/.ssh/config` does not set the user); with `--from`, a `*_TLS_SECRET` variable that
  names the exported tenant gets the new tenant's name, and says so; `SETUP.md` creates the project
  through the API (`glab repo create` answered 404 on a nested group).
- **`ngvm tenant check`** reads the variables through the API, every page (`glab variable list` stopped at
  20 and failed on the groups outside a git clone with `git: exit status 128`).
- **Why an alert has its level and its kind**: the review page and the Teams card say it in a line — the
  reasons of the level (KEV, active exploitation, an urgent source, a PoC, an open asset) and the rule of
  `alerts.kinds` that gave the kind. An alert at level urgent mailed as an Information puzzled its readers.

**Upgrade**: nothing to change for a tenant. On a collector VM with Podman whose units were adapted by hand,
`install-collector.sh` can be run again: it writes the same units. A Cyberwatch connector with `groups` that
now fails names the groups that exist: set `groups` again, or `groups: all`.

## v0.37.1 — 2026-12-28

Corrections of the bootstrap of a tenant (v0.36.0), found by running it on a tenant made by hand before
v0.25.0, ahead of its first real use.

- **The former variable names.** `ngvm tenant export` reads an `A2VM_<x>` variable as `NGVM_<x>`, as the
  pipeline does (except the variables the template defines): the answers, `tenant-secrets.env` and the
  variables inherited from a group carry the `NGVM_` names, so `variables.sh <secrets file>` finds them
  (it asked them all again); a hidden `A2VM_` value is found again in the Secret `ngvm-tenant`; an
  `A2VM_<x>` whose `NGVM_<x>` is set as well is left out, and said. `SECRETS.md` gives the name each was
  set under; `groups.sh` keeps the groups' names as they are.
- **A collector's token** of the exported tenant never goes to the variables a new tenant replays (an
  `A2VM_COLLECTOR_TOKEN_*` did, with its value in the secrets file).
- **`ngvm tenant new --from`, a new tenant**: its own answers — name, hosts, collectors (short name,
  instance, time, connectors) — are asked even where they have a default (they were taken without a
  word: a collector on the exported tenant's VM went to the default instance, the other tenant's, with
  the `ssh` connector). A collector on a VM of the exported tenant gets its own instance by default, and
  the question says why.
- **The tenant's own delays and rules**: the export keeps its `sla:` (`priority.sla_policy`) and what its
  rules set besides the exposure (`also`); a new tenant gets them instead of the questionnaire's four
  delays and an exposure alone.
- **The order of the rules**: the first rule that matches sets an attribute. `ngvm tenant new` writes a
  rule matching every host (`hostname: "*"`) after the others, and `ngvm validate` (the `validate` job)
  warns of a rule that a catch-all rule before it hides.

**Upgrade**: nothing to change for a tenant. Run `ngvm validate client.yaml` on each tenant's profile: a
`WARN … is never used for …` names a rule that never applied — put the catch-all rule last.

## v0.37.0 — 2026-12-28

The paths, drawn: how an asset is reached and where an attacker goes from it, as pictures rather than lists.

- **`/paths`**, a new page of the guided interface (EN/FR, link **Paths** in the bar): the map of the run's
  attack paths, from the internet to the targets, the chokepoints ringed in orange with the paths they cut;
  **Where to cut first**; the targets. **`/paths?asset=`**: how the asset is reached (each crossing with what was
  crossed, who saw it and when), the chain from the internet to what matters through it, and each attack path
  it is on. **`/paths?target=`**: the paths to one target. Each drawing downloads as an SVG file
  (`&download=`), for a report or a deck.
- The drawings are SVG written by the server (`pathdraw.py`): no script, the pages keep their CSP; a path too
  long goes on to a second row; on the map a link over several columns is routed clear of the boxes, a cycle
  is cut where it closes, a full column counts what it leaves out.
- **The guided review**, at "where it touches you", shows how each asset is reached in a line of steps, the
  attack paths it is on and whether it is a chokepoint, with **See the paths**. The "one move" of Today leads to
  `/paths` instead of the exposure page.
- **`GET /v1/tenants/<t>/attack-paths`** (decision service): the paths rebuilt step by step, computed (with the
  zones crossed) or from a tool (with its unseen steps: an identity, a right), each step with its decision, the
  entry's exposure path, the targets and the chokepoints; `asset` and `target` filter. `assets/<id>/exposure`
  gives the decision that speaks for the asset (`top`).
- The chart routes `/paths` through oauth2-proxy (`review.yaml`); visits and downloads go to the audit journal.

**Upgrade**: redeploy the tenants (the chart adds the route); nothing to change in their files. The paths appear
when the run has some ([`attack-paths.md`](docs/attack-paths.md)): with none, the page says how to get them.

## v0.36.0 — 2026-12-28

The bootstrap of a tenant: a new tenant, or the same one rebuilt, without the sixty to eighty questions.

- **`ngvm tenant export <project>`** writes `<out>/<tenant>-export/`: `tenant-answers.yaml`, the answers of
  `ngvm tenant new` read from the tenant's files (`client.yaml`, `contacts.yaml`, `collectors.yaml`,
  `dispatch.yaml`, `.gitlab-ci.yml`) and from the CI/CD variables of its project and parent groups, each with
  where it comes from in a comment; `project/`, the files as they are; `environment.yaml` and `groups.sh`, the
  groups' variables and the Helm releases of the tenant and of the portal (secret-looking values masked);
  `SECRETS.md`, every secret, where it is set, whether it was exported and where to find it again.
- **`--with-secrets`** (off by default): `tenant-secrets.env` (the project's) and `group-secrets.env` (the
  groups'), created with mode 0600 and listed in a `.gitignore`. A masked variable is read from GitLab; a hidden
  one, which GitLab never gives back, from the tenant's Secret `ngvm-tenant` (or `ngvm-registry`) when kubectl
  reaches it. No value is ever printed nor written to another file.
- **`ngvm tenant new --from <answers>`** reviews instead of asking: the answers given and the defaults are taken
  silently, only what is missing or refused is asked, then the answers by block; name the blocks to change
  (asked again whole), `e` to edit them in `$EDITOR`, Enter to write. A new tenant like the exported one has its
  id, name, hosts, collectors, accounts and recipients asked; **`--rebuild`** keeps them, and writes the exported
  project's files back as they are (rules, assets and SLA included).
- **`variables.sh <secrets file>`** sets the secrets of that file without asking, never showing them; a new
  tenant does not take the exported one's own (`NGVM_OIDC_CLIENT_SECRET`, `NGVM_TEAMS_CLIENT_WEBHOOK`). A
  variable inherited from a parent group is no longer set again on the project (it would hide the group's).
  The project's other variables (those the questionnaire does not ask) are replayed.
- The collectors' connectors' settings live on their VMs: an export knows their name, VM and connectors; the
  URLs are asked, and the files written are to compare with `/etc/ngvm/collector*/` before installing.

**Upgrade**: nothing to change in the tenants; the package `ngvm` on the workstation
(`pip install ~/dev/ngvm/ngvm`).

## v0.35.1 — 2026-12-17

Corrective release, after the deployment of v0.35.0.

- **A source that misses one answer no longer costs the run.** A request without a connection, or answered
  500, 502, 503 or 504, is asked again after 2 then 8 seconds (CVE records, KEV, EPSS, deltaLog, advisories;
  not GTI, counted in its budget). A host that fails every try gets a single one until it answers. On
  2026-12-17 one 502 of EPSS, among 130 questions, had stopped the daily run at the step `via`.
- **EPSS down**: the run goes on. The CVEs not read keep their last known score, 30 days old at most and with
  its day; `WARN EPSS not read for N CVEs` says how many, and how many have none. Nothing else falls back: the
  KEV not read still stops the run, since it decides of ACT.
- **`deploy-k8s` no longer waits for the development Keycloak.** The job followed its start, then ran the
  accounts' script in its pod, both through the GitLab agent: it stood there for six minutes and more, the
  release installed. A Job of the chart (`<release>-idp-dev-accounts-<revision>`) now does it in the cluster.
- **Corrections of the development Keycloak**: an account added to `NGVM_DEV_IDP_USERS` after the first start
  was said to be created and was not (Keycloak refuses the last name `(dev)` through its API); an account of the
  first start stopped at its first sign-in on "Update Account Information", for the same reason. The last name
  is now `dev`; an account that cannot be created is a `WARN` and a failed Job.
- **Sign-in to the portal's Grafana**: `grafana.oidc.caSecret`, for a provider whose certificate comes from a
  private CA; `NGVM_DEV_IDP_PORTAL=true` in **one** tenant project makes the client `ngvm-portal` in its
  development Keycloak (`docs/dev-idp.md` §5). The admin's password of Grafana still works.
- "Exposure at a glance": a count of five figures or more went out of its tile.

**Upgrade**: `ref` and `NGVM_REF` to `v0.35.1`. No change of a database; no variable to change. A development
Keycloak restarts once (its realm's file changes; the accounts are kept). The portal only for the sign-in.

## v0.35.0 — 2026-12-16

- **The guided interface** (`docs/guided-interface.md`). `/home` becomes **Today**: how many decisions need a
  hand, the path of the day in four arrows, the next actions by due date with their reason in one line, the
  exposure at a glance, the fix that cuts the most attack paths, how the run went. **The guided review**
  (`/review`) tells one CVE at a time in four steps: what happened, where it touches you, why this decision,
  what to do. In English or French, after the client's language.
- A decision to take is one CVE, not one finding; the accepted risks and the CVEs whose every finding is in an
  open ticket leave the list.
- **One look for every page** (red, orange, purple), the run, decisions, exposure, alerts and remediation pages
  included, with the same bar; no script, the typefaces served by NGVM.
- The watch and the radar are named **Vulnerability intelligence** on the pages, the Teams cards and the mails.
  On a card, "Watch level" becomes "Level". The technical names do not change.
- **Correction**: `exceptions.yaml` with its dates written as in the guide (`approved: 2026-11-30`, without
  quotes) was refused since v0.33.0, and no risk was accepted in the run; only quoted dates were read.
- Decision service: `GET review-queue`, `GET review-queue/{cve}`. Dispatch: `GET tickets?with=findings`.
  `verdict tools --remediation-url`; `via serve --pages --reports-url --chat-url`.

**Upgrade**: `ref` and `NGVM_REF` to `v0.35.0`. No change of a database or of a variable. The review page's
proxy gets two more addresses (`/review`, `/fonts/`): the chart sets them.

## v0.34.1 — 2026-12-14

Corrective release, after the validation of v0.34.0.

- **Security review.** The collector checks the targets' host names, users and SSH options (an
  allow-list of `-o` options; `ProxyCommand`, `LocalCommand`, `Include`, `-F`, forwardings refused)
  and the OpenVAS hosts, and puts `--` before the host. The Grafana dashboards quote their variables
  (`${var:sqlstring}`) and the readers' roles get a statement timeout (`verdict db grant
  --statement-timeout`, 30 s by default). The Word file names are checked before LibreOffice is
  called. The pages send HSTS (`hsts:` of the chart, Traefik). The settings are checked at start:
  public sources and the LLM in https unless internal (`NGVM_HTTP_ALLOWED_HOSTS`), closed choices,
  bounds, paths, the relay's hosts; an error names the variable, never its value. The tests' secrets
  say they are fake.
- **The policy only raises, and says so.** Each decision carries `escalations` (the rule —
  mapping, BOD 3 or 14 days, EPSS — and, for EPSS, the value and the range): a banner on the decision
  page, a mark in the report, `escalated_by` in the reporting database (schema 8), the chat, a
  "Policy" column in the decision graph. A `decision_mapping` that would lower a decision is refused.
- **EPSS as a range**: `policy.escalations.epss_attend_range: [0.10, 0.20]`. At or above the high
  bound a TRACK is raised to ATTEND; inside the range a decision raised keeps it; below the low bound
  the raise is withdrawn, said in the downgrades. One number is a threshold, `null` disables it.
- **Watch**: a CVE already alerted comes again only on a material change (a new asset, a new fix,
  KEV), as `[Update]`; 14 days no longer free it.
- **Run page**: "never received" when a source never pushed; a failed step shows its cause (its
  warnings and last line); the Detection card says whose figures it shows when collect failed.
- `--version` on `ngvm`, `via`, `verdict`, `detect`, `dispatch`.
- **Tenants**: `ngvm tenant new` keeps partial answers and resumes, `--like <project>` takes the
  answers of a tenant, reads the cluster (`kubectl`, unless `--no-kubectl`), says where it is and
  what each answer is for; `ngvm tenant rename-variables` moves `A2VM_` variables to `NGVM_`;
  `docs/tenants.md` for a workstation (WSL) and a run by hand.
- **Hosts the collector cannot reach**: `deploy/collector/blob/` — the hosts push their Trivy scan
  to an Azure Blob container, the collector fetches it before its file-import connector
  (`docs/collectors.md` §7).
- **Relay hours**: the shared intelligence service skips its refreshes in one line while the relay
  is off and tries again every 30 minutes; the new CVEs answer 503 with the reason
  (`deploy/relay/README.md`).

**Upgrade**: `ref` and `NGVM_REF` to `v0.34.1`, the collectors' image to `detect:v0.34.1`
(`systemctl daemon-reload`, no restart). The portal first: `verdict db init` (schema 8), then the
tenants. Before moving a tenant, check `NGVM_LLM_BASE_URL`, `NGVM_INTEL_URL` and `NGVM_RELAY_URL`
against the new checks (an internal address over http: its suffix in `NGVM_HTTP_ALLOWED_HOSTS`).

## v0.34.0 — 2026-11-30

- **NGVM in Teams through Copilot Studio** (`docs/copilot.md`): the analysts ask NGVM in Teams or
  Microsoft 365 Copilot. The chat's tool server answers, on a port of its own (8081), the reading
  tools of the chat to an agent of Copilot Studio, through a custom connector and the on-premises
  data gateway, at `https://<copilot host>/t/<tenant>/` (one host and one connector for every
  tenant). Each call carries the analyst's Entra ID token, checked by NGVM: signature against the
  Entra tenant's keys, audience, issuer, expiry, the delegated scope `NGVM.Read`, an app role
  (`NGVM.Reader.<tenant>`) or a group of the tenant; journaled with his name (`copilot:<tool>`).
  Nothing that changes something, no document to download.
- `verdict copilot spec` writes the connector's definition (OpenAPI 2.0, the tenants as a
  parameter, OAuth 2 on Entra ID); `verdict copilot check` says whether a token passes, before
  Copilot is open.
- deploy-k8s: `NGVM_COPILOT_HOST`, `NGVM_ENTRA_TENANT_ID`, `NGVM_COPILOT_AUDIENCE`,
  `NGVM_COPILOT_ROLES` or `_GROUPS`, `NGVM_COPILOT_PROXY`, `_ALLOW`, `_EGRESS`, `_TOOLS`. verdict
  depends on `PyJWT[crypto]`.

**Upgrade**: `ref` and `NGVM_REF` to `v0.34.0`, the collectors' image to `detect:v0.34.0`
(`systemctl daemon-reload`, no restart). Nothing changes without `NGVM_COPILOT_HOST`. Copilot is
for the tenants whose contract allows the questions and the answers to go through Microsoft's cloud.

## v0.33.0 — 2026-11-30

- **Accepted risks** (`docs/accepted-risks.md`): `exceptions.yaml` in the tenant project — CVEs,
  assets (name, id or pattern), justification, approver, approved, expires (at most 365 days),
  reference —, checked by `verdict exceptions` (the job `validate`) and `ngvm tenant check`. An
  accepted finding keeps its decision and carries `risk_accepted`; it leaves the report's ACT and
  ATTEND tables (counted apart, a section Accepted risks), the tickets and the deadlines until the
  expiry, then comes back by itself; `expiring` 14 days before, said in the run's log. A file that
  does not read accepts nothing. The decision service filters on `accepted`.
- **Downgrades**: each run against the previous one — a finding ACT before, still detected, no longer
  ACT, with the facts that moved; an asset whose exposure or mission went down while it carries an
  exploited vulnerability, with where the new value comes from. A security event each, in
  `triage.json`, the report, the run's log and the reporting database.
- **Probe of a connector** (`docs/probe.md`): `detect probe <kind> --config <settings>` makes the
  connector's reading of a real instance (30 answers, or `--full`) and reports each request, its
  status and the names of the fields answered — never a value —, with the fields the connector reads
  that no answer carried. To qualify Sentinel, Defender, Tenable, ServiceNow, Tenable ASM, Tenable
  One APA and BloodHound.
- Reporting database schema 7: `risk_accepted`, `risk_expires` of the decisions; `risk_accepted`,
  `downgrades` of the runs.

**Upgrade**: the portal first (its schema job brings the reporting database to schema 7; without
it `publish` stops with "schema version 6 … run `verdict db init`"), then `ref` and `NGVM_REF` to
`v0.33.0`, the collectors' image to `detect:v0.33.0` (`systemctl daemon-reload`, no restart). The
downgrades start with the second run of v0.33.0. To accept risks: `exceptions.yaml` at the root of
the tenant project, and a `CODEOWNERS` for the client's approver.

## v0.32.1 — 2026-11-30

- **Chokepoints of the attack paths** (`docs/attack-paths.md` §4): an asset (the entry or a pivot)
  or a flow (a zone hop of a computed path) on two attack paths or more
  (`attack_paths.chokepoint_min_paths`), or on every path to a target that several paths reach. On
  the asset (`chokepoint`, in the triage document and the asset's card), in the graph of the run
  (`chokepoints`, assets and flows), and in the review reason ("…, chokepoint of 3 paths, on every
  path to db01: to check").
- **Tickets by chokepoint** (`docs/dispatch.md`): a ticket whose asset is a chokepoint says so and
  that fixing it cuts the paths. With `tickets.chokepoints: {group: true}` in `dispatch.yaml`, the
  decisions of a chokepoint asset at `levels` (default ACT, ATTEND, even beyond `automatic`) go to one
  ticket `<asset> / attack paths`, every fix listed; a decision already in an open ticket stays there.

**Upgrade**: `ref` and `NGVM_REF` to `v0.32.1`, the collectors' image to `detect:v0.32.1`
(`systemctl daemon-reload`, no restart). Nothing changes in the tickets until
`tickets.chokepoints.group` is set; the chokepoints appear with the next run.

## v0.32.0 — 2026-11-30

- **External observers** (`type: easm`, source `easm`, `docs/exposure-sources.md`): what an attack
  surface management tool sees of the client from the internet — Tenable ASM's API, or the newest
  export of any EASM dropped in a folder (ShadowMap's: it has no read API) —, ranked as NGVM's
  external scan: the asset is `open` ("seen from the internet by ShadowMap at …"), and a public name
  or address no internal source knows is the gap `unlisted`.
- **Exposure asserted by a configuration** (`type: cspm`, source `cspm`): a CSPM's export (Tenable
  Cloud Security's, any's) of the resources it says open to the internet; the asset is `open`,
  source `configuration`, the rule in its provenance and its exposure path ("5432/tcp open to the
  internet by configuration: sg-0a1b allows 0.0.0.0/0"), above the profile's rules, raise only; a
  declaration it contradicts is a gap.
- **Attack paths** (`docs/attack-paths.md`): NGVM computes the network pivots from each `open`
  asset, zone to zone along the declared and observed flows, to the essential assets (the 3 shortest
  per target); and reads the paths of Tenable One APA, BloodHound CE (a read-only Cypher query) or a
  file (`type: paths`). Each asset carries the paths it is on (entry, pivot, target). A finding with
  an exploit on an entry or a pivot is always reviewed; `attack_paths: {raise_mission: true}` makes
  them essential. Never the Exposure decision point. Not yet: tickets by chokepoint of a path.
- Exports read alike (CSV with any delimiter, JSON, JSON lines), the columns by their usual names or
  named in the settings.

**Upgrade**: `ref` and `NGVM_REF` to `v0.32.0`, the collectors' image to `detect:v0.32.0`
(`systemctl daemon-reload`, no restart). With zones and flows in a profile, the computed attack
paths appear by themselves, with their review reasons (`attack_paths: {computed: false}` turns them
off). To use the new connectors: the folders (`/var/lib/ngvm/import/easm`, `…/cspm`), the keys, the
sources `easm`, `cspm`, `paths` in `collectors.yaml`.

## v0.31.0 — 2026-11-30

- **Tenable** (`type: tenable`, source `tenable`, `docs/tenable.md`), a scan: the assets and their
  open vulnerabilities from Tenable Vulnerability Management's exports (`api: vm`), or from Tenable
  One's inventory export (`api: one`, which also carries CrowdStrike's findings and those of the
  other sources Tenable One ingests; its endpoints are beta: `detect tenable properties` lists the
  tenant's property names, `one_fields` adapts them). Read only: GET, and the POSTs that start an
  export. Tags as `tenable:<category>:<value>` for the profile's rules; the version found and the
  fixed version read in the plugin's output; the CVSS v3 vector; risks accepted in Tenable left out.
- **ACR → mission prevalence**: the profile's new `acr: {essential: 8, support: 5}` turns Tenable's
  Asset Criticality Rating into the mission prevalence when no declaration, CMDB or rule gives one;
  the provenance says whether the client set it (a fact) or Tenable calculated it (an assumption).
- **Exploits**: exploited by malware raises the Exploitation to `active`; an exploit framework, an
  exploit code maturity High or Functional, an exploit available or a proof of concept to `poc`.
  Never lowered. The VPR is shown on each finding (`source_score`), and a VPR of 9 or more against a
  decision TRACK is sent to review.
- **ServiceNow's CMDB** (`type: servicenow`, source `cmdb`, `docs/servicenow.md`): the CIs of the
  classes named (servers, computers, network gear, VMs by default) over the Table API, read only,
  with their FQDN, addresses, MAC address, serial number, business criticality (the mission
  prevalence) and owner (the assignment group), ranked as iTop's.
- **ServiceNow as a target of dispatch** (`type: servicenow` in `dispatch.yaml`): one ticket per
  asset and fix in `incident` (or a table of the tenant's), linked to its CI, assigned to a group,
  with NGVM's due date; `correlation_id` against duplicates; work notes, resolved (state and close
  code configurable) once a scan confirms the fix, reopened when seen again. The caller and the
  group are checked before any ticket. Basic authentication or OAuth client credentials.
- `ngvm tenant new` asks for Tenable, ServiceNow's CMDB and a ServiceNow target.

**Upgrade**: `ref` and `NGVM_REF` to `v0.31.0`, the collectors' image to `detect:v0.31.0`
(`systemctl daemon-reload`, no restart). Nothing else without these connectors. To use them: the
keys or accounts (`docs/tenable.md` §1, `docs/servicenow.md` §1), the connectors in
`collector.yaml`, the source `tenable` (and `cmdb`) in `collectors.yaml`; for the tickets, the target
in `dispatch.yaml` and its secret.

## v0.30.1 — 2026-11-27

- **Alerts sent without an analyst, in windows** (`alerts.auto_send`, `docs/alerts.md`): the kinds
  listed (e.g. Alerte and Hot Topic) go to the client by themselves when a window of the profile is
  open (`{days: mon-fri, from: "18:30", to: "08:00"}`, `{days: sat-sun}`, in the client's time
  zone), at most `max_per_passage` (5) a passage; outside the windows, nothing changes. By mail to
  the recipients of the level, as `send-alerts` would (Word file, PDF), each contact in its language
  (the LLM's translation, unchecked, else the English reference), and on the client's Teams channel
  (`NGVM_TEAMS_CLIENT_WEBHOOK`, Kubernetes key `teams-client-webhook`). The bulletin never says how it
  was written nor that nobody validated it; the analysts get a copy `[Sent automatically]`, their
  Teams card says it, the review page marks it to re-read, the journal records `by: automatic
  sending`. A failure leaves the alert to an analyst. `send-alerts` does not send it again.
- `ngvm tenant new` asks for it (kinds, weekday hours, the weekend, the client's Teams).

**Upgrade**: `ref` and `NGVM_REF` to `v0.30.1`; collectors' image `detect:v0.30.1` optional (no
change in the collector). Nothing else: without `alerts.auto_send`, every alert still waits for an
analyst. To use it: the section in `client.yaml`, and for Teams the masked variable
`NGVM_TEAMS_CLIENT_WEBHOOK` of the tenant project.

## v0.30.0 — 2026-11-27

The Microsoft connectors, for a client without a vulnerability scanner whose Sentinel is operated
(`docs/sentinel.md`, `docs/defender.md`).

- **Microsoft Sentinel** (`type: sentinel`, source `sentinel`): the workspace read with fixed KQL
  queries, read only, as an Entra application (role Log Analytics Reader, in the workspace's tenant
  or the operator's under Azure Lighthouse). The machines of `Heartbeat` and of Defender's
  `DeviceInfo`; their software from `ConfigurationData` (Change Tracking and Inventory), matched like
  Wazuh's and SentinelOne's; their missing updates; with `resource_graph`, their Azure tags
  (`azure:<key>:<value>`, the owner from `owner_tag`) and the patches of Azure Update Manager. A
  table the workspace lacks is left out, the others are read; a result the API cut is an error.
  `detect sentinel tables` lists what the workspace has.
- **The internet reaching a port, observed**: the firewall logs (`CommonSecurityLog`, `AZFWNatRule`,
  or a query of your own) give the private addresses receiving connections from the internet; the
  asset is `open`, source `traffic`, with its proof (connections, distinct sources, dates) on
  `/decision` and in its exposure path. It wins over the profile (gap `declared-not-open`); an
  address no table knows becomes a host of its own.
- **Defender Vulnerability Management** (`type: defender`, source `defender`), a scan: the onboarded
  devices and the CVEs open on each, with the version found and the security update; the software
  inventory. Defender's exploitability (public, verified, in a kit) raises the Exploitation of the
  CVE to `poc`, never lowers it (a kit is marked for review); the device value, tags and groups are
  tags for the profile's rules (`defender:value:High`). The application is consented in the client's
  tenant: the API takes no Lighthouse delegation.
- `ngvm tenant new` asks for both (one Entra application, its secret asked once).

**Upgrade**: in each tenant project, the `ref` of the include and `NGVM_REF` go to `v0.30.0`; the
collectors' image to `detect:v0.30.0` (`systemctl daemon-reload`, no restart). Nothing else for a
tenant without these connectors. For one with them: the Entra application and its rights
(`docs/sentinel.md` §2, `docs/defender.md` §2), the connectors in `collector.yaml`, the sources
`sentinel` and `defender` in `collectors.yaml`.

## v0.29.5 — 2026-11-27

Corrections found while deploying v0.29.4 at home and at work.

- **The SSH connector in bounded memory**: at home the SSH run was killed by the system every morning
  since at least 22 November (`detect` at 6.4 GB on a 7.8 GB VM), losing the whole run: a host's
  Trivy output was held in memory whole, several times over. It now goes to the collector's disk as
  it comes and is read one vulnerability at a time (a test: a quarter of the former memory at most
  on a 26 MB output). A host's `trivy rootfs` skips the storage of containers and VMs
  (`/var/lib/containers`, `/var/lib/docker`, `/var/lib/libvirt`, `/var/lib/kubelet`…), the images
  being scanned on their own.
- **`ngvm tenant check`**: `--glab` read glab's stdout only, glab writes its lists to stderr — "0
  variables" and errors that were not; both are read. `NGVM_PROJECT` set as a CI/CD variable is a
  warning to check its value, not an error; a group whose variables may not be read is a note.
- **`/decision` sorted by the CVE's last modification**, newest first, the date in a column, the
  other orders in the form (`decisions` takes `sort=updated`).
- **The dev Keycloak keeps up with `NGVM_DEV_IDP_USERS`**: an account added after the realm's first
  start was never created. After each deployment `deploy-k8s` creates in the realm the accounts of
  the variable it lacks (temporary password, groups) and lists those it does not name; every
  existing account is left as it is. `docs/dev-idp.md`: one Keycloak per tenant, the console's user
  `admin`, a copy of the base.

**Upgrade**: in each tenant project, the `ref` of the include and `NGVM_REF` go to `v0.29.5`; the
collectors' image to `detect:v0.29.5` (the SSH connector), with `systemctl daemon-reload` only. A
host taken out of the targets because of the memory (home: `hyp03`) may go back in.

## v0.29.4 — 2026-11-25

- **Create a tenant with a questionnaire**: `ngvm tenant new` asks, block by block and with defaults,
  what a tenant needs — identity, GitLab and the cluster, sign-in, LLM, watch and mail,
  prioritisation, collectors and their connectors, dispatch, reporting — and writes the project to
  push (`.gitlab-ci.yml`, `client.yaml`, `contacts.yaml`, `collectors.yaml`, `dispatch.yaml`,
  checked as `validate` does), `variables.sh` (the CI/CD variables with glab; each secret read with
  `read -rs` and piped, never shown nor written; each collector's token read from its VM), the
  agent's `ci_access` line, each collector's files and install command, and `SETUP.md`, the steps
  in order. The answers (`tenant-answers.yaml`, no secret) change a tenant (`--answers`) or clone
  one (`--no-input`). `docs/tenants.md`.
- **Check a tenant**: `ngvm tenant check <folder> --project <path> --glab` reads the project's files
  and the names of its CI/CD variables and of its groups' (never a value), and says what is
  missing: a collector's token, a sign-in for the review page, the LLM of the chat, GTI's key, the
  relay's token…, a client id other than the project's name, an include and `NGVM_PROJECT` that
  differ, the variables of the former name.
- **Several tenants on one collector VM**: `install-collector.sh --instance <tenant>` gives each
  tenant its own configuration, data and units (`ngvm-collector-<tenant>@…`); `--connectors`
  installs the Cyberwatch, SentinelOne, Wazuh and iTop connectors, kept for the next run, and a
  collector with these only needs no targets file. Running the script again no longer drops a
  connector added by hand: it stops and names it.

**Upgrade**: in each tenant project, the `ref` of the include and `NGVM_REF` go to `v0.29.4`. A
collector installed with connectors added by hand to `collector.yaml`: before running the script
again, put their lines in a connectors file given with `--connectors`.

## v0.29.3 — 2026-11-25

The improvements of v0.29 found while testing it at home and at work, and those planned for v0.30.0
(which keeps the Tenable One and ServiceNow connectors).

- **The radar's GTI calls counted over the day**: with `NGVM_GTI_SCOPE=radar`, the calls are made by
  the watch job of `via`, whose cache does not outlive a passage: `NGVM_GTI_DAILY_CALLS` capped
  nothing and the status said 0. The day's count is kept in the watch's state; each passage logs
  `GTI: n calls this passage, m today of 20; gti-radar next at …`, the watch's status gives it
  (`gti`) and the run page shows "GTI calls today".
- **An alert names the CVEs on the assets**: a CERT-FR advisory on Synology also listed an NGINX CVE
  found on a host, and the sheet said Synology. When a publication's CVEs mix, each CVE says "on your
  assets" or "on none of your assets" (greyed, last); the title ("NGINX, through CERT-FR's
  publication …"), the reasons and the kind follow the CVEs on the assets; a CVE already alerted says
  when; nothing new on the assets, no new alert.
- **Who wrote the prose, for the analysts only**: the review page and the chat's `get_alert`
  (`written_by`) say whether the LLM (and which model) or the template wrote the draft; never the
  bulletin — mail, text part, Word sheet, translations — which a test checks.
- **The Teams card**: no `[ALERT]` prefix in the title; the kind as a fact and as the header's colour
  (Alert red, Hot Topic orange, Information blue: Teams' named colours, its theme sets the shade);
  the watch level kept as a fact; when the source was published; the first four sources with their
  links; when the card was posted, in the client's time zone.
- **When the figures of the run page were taken**: each pillar's card says it — the window of the
  new CVEs and the last passage, the run's start and the collectors' pushes (a late source with its
  age, the pushes after the run for the next one), when the triage and the dispatch ended.
- **Tags of the sources and `tag:` rules**: Cyberwatch's groups, SentinelOne's site and group,
  Wazuh's groups reach the assets as tags (`cyberwatch:Exposés Internet`); a rule of the profile may
  match `tag:` (a glob), e.g. `{tag: "cyberwatch:Exposés Internet", set: {exposure: open, zone: dmz}}`,
  before a `hostname: "*"` rule.
- **`/decision` says where each attribute of the asset came from**: declared, a rule by its
  description, the CMDB, its host, a source, the client's default or the worst case, and what Mission
  & well-being is made of.
- **A cap of mails per passage**: `alerts.max_mails_per_passage` (20 by default, 0: none); beyond
  it the Hot Topics, then the Information alerts, go in one digest mail and one Teams card; an Alerte
  always goes alone.
- **The last passage on the review page; a relay down**: the list of alerts opens on the last
  passage (when, items read, alerts drafted, or skipped and why; yellow when the watch has not passed
  for an hour). When the relay of the sources cannot be reached, the passage is skipped, said once,
  the job succeeds and the sources' failures are not counted.

**Upgrade**: in each tenant project, the `ref` of the include and `NGVM_REF` go to `v0.29.3`; the
collectors' image to `detect:v0.29.3` for the tags. Nothing else is required: the cap of 20 mails per
passage applies by default (`alerts.max_mails_per_passage: 0` keeps one mail per alert). A tag rule
goes in `rules:` of `client.yaml`, before any `hostname: "*"` rule.

## v0.29.2 — 2026-11-23

- **GTI for the radar only, twice a day**: `NGVM_GTI_SCOPE=radar` on the project `via` keeps GTI for
  the radar's search alone — the shared service no longer asks GTI about the CVEs of the tenants'
  records nor searches their technologies every 6 hours. A GTI source of the catalogue may space its
  searches (`every_hours`) and read several pages (`pages`, GTI's cursor followed, one call each);
  `gti-radar` is read every 12 hours on the last 24 hours at least, up to three pages of 40: two to six
  calls a day for the vulnerabilities exploited, zero-day or critical. What goes beyond the 40 new
  items of a passage is no longer marked seen: the next search gives it.

**Upgrade**: in each tenant project, the `ref` of the include and `NGVM_REF` go to `v0.29.2`. For GTI on
the radar only, set on `via`: `NGVM_GTI_ENABLED=true`, `GTI_API_KEY`, `NGVM_GTI_SCOPE=radar` and
`NGVM_GTI_DAILY_CALLS=20`.

## v0.29.1 — 2026-11-21

- **Which kinds are mailed**: `alerts.mail_kinds` in the profile lists the kinds of alert mailed to
  the analysts (Alerte, Hot Topic, Information; every kind without it), and `alerts.information_mail`
  keeps mailing an Information alert on a product of the watchlist (`watchlist: true`) or naming a
  product of its list (`products`). An alert not mailed is drafted all the same — review page, chat,
  journal — and the passage says so (`not mailed (…)`); the Teams channel follows the same choice.
  With `level: all`, every alert is drafted and only the kinds chosen are mailed: the Hot Topics that
  `level: urgent` never drafted, without the floods of information alerts.
- **iTop: a ticket text cut below the field's limit**: a ticket grouping thousands of findings had a
  description of 770 834 characters, refused by iTop (65 535 at most, `String too long`). The
  description, the public log and the solution are cut at a row's end below `max_text` of the target
  (60 000 by default) with a line saying how many rows were left out.

**Upgrade**: in each tenant project, the `ref` of the include and `NGVM_REF` go to `v0.29.1`. To
receive the Alertes and Hot Topics and some Information alerts, set in `client.yaml`:
`alerts: {level: all, mail_kinds: [alerte, hot_topic], information_mail: {watchlist: true}}`, and
`NGVM_ANALYST_TO`.

## v0.29.0 — 2026-11-21

The corrections found on 20 and 21 November, before any Tenable work (moved to v0.30.0).

- **GTI capped by the day**: the budget `NGVM_GTI_MAX_CALLS` was counted per request of the shared
  service, so a run asked in 29 batches was not capped at all, and a CVE unknown to GTI (404, most of
  them) was asked again at every request. The calls of a UTC day are now counted on the cache volume
  for every request and tenant (`NGVM_GTI_DAILY_CALLS`, 1000 by default; a spent budget is said once,
  cached answers are still read), a 404 is remembered for `NGVM_GTI_MISSING_HOURS` (72 h), and
  `NGVM_GTI_CACHE_HOURS` sets how long an answer is kept. The shared service's status gives the day's
  count. The list of new CVEs filtered by KEV or CVSS asked GTI about every CVE of the period: it asks
  nothing now. The tenant pipeline hands these variables to the pods.
- **The chat's new CVEs as an overview**: "which new vulnerabilities since yesterday" came back as
  the first page of the deltaLog, nine WordPress plugins of one CNA burst, and with no period the
  counts were the whole 30 days. `list_new_cves` now answers one entry per subject (WordPress, Linux
  kernel, else the vendor), ranked by KEV, tenant alert, highest CVSS, then count, five CVE ids each;
  `subject=` lists the CVEs of one subject; without a period, the last 24 hours, said in the answer.
  Each record carries its CNA (`assigner`); within one fetch of the deltaLog the newest change comes
  first.
- **The alert mail**: a kind — **Alerte** (red tag), **Hot Topic** (orange), **Information** (blue) —
  set by rules of the profile (`alerts.kinds`) on the last run's decisions, which the step `inventory`
  now sends to the watch: by default ACT is an Alerte, ATTEND with KEV or EPSS ≥ 0.10 a Hot Topic; not
  triaged yet, KEV is an Alerte, EPSS ≥ 0.80 a Hot Topic; anything else Information. The sheet opens
  on the CVE and its sources: who published it and exactly when (the CNA, CERT-FR, the vendor, KEV,
  the radar, GTI's first exploitation), with the reference links, in the client's time zone and UTC.
  The HTML is laid out (tables, inline styles, a header tinted by the kind, the CVE block in slate
  blue) from the Markdown, so edited and translated sheets keep it; the mail names no product. The
  recommended delay says its source: the client's SLA rule when one holds, else CISA BOD 26-04 with
  its inputs. Subjects: `[Alert] <title>` (`[Alerte]` in French); the analysts' mail starts with
  `[To validate][<client>]`.
- **Dispatch**: when `caller` is already an e-mail that two iTop Persons share, the message no longer
  advises to give an e-mail; and the daily job's final error says it comes from the step `publish`,
  not from the dispatch.
- **The address check**: a host `<svc>.<ns>` whose `<ns>` has a dash and is no namespace of the
  cluster stops the deployment (a reporting DSN to the portal's former namespace refused six runs in
  a row, the check taking it for a host outside the cluster).
- **The collector's installer**: with Podman, the registry login goes to the persistent
  `/root/.config/containers/auth.json` and a stale login of the session is removed (an old robot
  account made the pull of v0.28.2 fail); `docs/collectors.md` §4 gives the upgrade of a collector's
  image.
- A test of v0.24.0 that failed seven days after its fixed date reads the clock.

**Upgrade**: in each tenant project, the `ref` of the include and `NGVM_REF` go to `v0.29.0`. At work,
set `NGVM_GTI_DAILY_CALLS` (and keep `NGVM_GTI_MAX_CALLS` per request) on the tenant serving the shared
service before enabling GTI again. A reporting DSN naming a namespace that no longer exists now stops
`deploy-k8s`: correct it (`kubectl get namespaces`). The kinds of the alert mails need nothing: the
defaults apply until a profile sets `alerts.kinds`; the run's decisions reach the watch from the next
daily run. A collector moves to the new image by running its install script again with `--image`
(or by hand, `docs/collectors.md` §4).

## v0.28.2 — 2026-11-20

The corrections found while validating v0.28.1 on a tenant of 236 assets and 65 000 findings.

- **The watch read its applications table again**: an application written without a publisher
  (Cyberwatch gives none) was stored without the field and could not be read back; the whole table
  failed, and with it every passage of the watch, three days long on the tenant. Each row keeps its
  fields; a row that cannot be read is left out with a warning, the table and the passage go on.
- **A batch of the shared service that fails loses only itself**: the via step stopped at the first
  batch in error and kept the records of the batches before it (5 of 29, 1 986 records of 11 521).
  Every batch is now asked (two failures in a row: the service is down, the rest is not asked), and
  the CVEs of the batches lost are read from the sources directly (`intel_fallback`), said by a WARN
  line.
- **A finding still detected is never closed for want of a decision**: a finding without a record in
  a run got no decision, was absent from the run, and was closed as fixed when its asset had been
  scanned again — 58 397 findings closed. The run lists its undecided findings (`undecided`); the
  history leaves them as they were. The triage says by a WARN line when 10 % or more of the findings
  have no record.
- **The deployment of the tenant that serves the shared service**: the address check refused the
  Service of the shared service the job was about to create (`NGVM_INTEL_SERVE`); it is accepted in the
  job's own namespace.
- **A refused fetch says what to do**: when every address answers 403, the job says to add the project
  (or its group) to the job token permissions of the NGVM project.
- **The watch says when it reads no shared feed** (`NGVM_INTEL_URL` not set), instead of skipping it
  silently.
- **The chat knows today's date**: every answer of the tools gives `today` (a model took a CVE of 2026
  for "a future CVE"); `get_cve` tells a CVE not published yet (`not_published`) from sources out of
  reach (`source_unavailable`, ask again later).
- **A burst is one alert**: from five information alerts on the same product and the same assets, only
  possibly concerned, in one passage (the CNA of the Linux kernel: 150 mails in three hours), the watch
  makes one alert with every CVE; the products of a sheet are listed once, twenty lines at most.
- **The central page and the run page answer before the proxy**: their numbers are asked in parallel,
  each waited for 8 s at most (eleven calls in a row took 84 s, the proxy gave up at 30 s); a slow
  service shows as such on the page; a page's own reading of the decision service stops at 25 s with a
  message. The shared service answers the new CVEs of a period from memory for ten minutes and no
  longer waits behind a collection (the last answer, said stale, or 503 at once).
- **Cyberwatch's libraries go through OSV**: the gems, Python, npm, Maven (with their group), NuGet,
  Composer, Cargo and Go packages Cyberwatch lists are libraries with their purl, no longer
  applications waiting for a CPE.

**Upgrade**: in each tenant project, the `ref` of the include and `NGVM_REF` go to `v0.28.2`. A tenant
whose watch stopped on `GET /applications refused (500)` passes again with this version; the rows of
Cyberwatch written before it are read as they are. Findings closed by a run short of records (a run of
v0.28.1 whose via step says `batch … failed`) are reopened by the next run that decides them, counted
as reopened.

## v0.28.1 — 2026-11-18

The pages of a large tenant.

- **The pages read the decision service whole**: the pages of the tool server read it through the
  helper of the chat, which fits an answer to a chat message — every list cut to ten items, a text
  (`… 15 more`) in place of the rest. The run page of a tenant of ten thousand decisions failed on
  that text (`Internal Server Error`), and the exposure page drew ten nodes of its graph at most. The
  pages (`/run`, `/decision`, `/home`, `/exposure`) now read it whole; the chat's answers keep their
  size. A list cut short is never drawn.
- **One dashboard address**: one portal holds the reporting database and its Grafana
  (`deploy/charts/ngvm-portal`): `NGVM_GRAFANA_URL` alone gives the card of the central page;
  `NGVM_PORTAL_URL`, added by v0.28.0, is gone.

**Upgrade**: in each tenant project, the `ref` of the include and `NGVM_REF` go to `v0.28.1`; a
`NGVM_PORTAL_URL` set for v0.28.0 can be deleted. `NGVM_GRAFANA_URL`, the same for every tenant of a
portal, belongs on the group of the tenants.

## v0.28.0 — 2026-11-18

The triage measured, decision by decision, and pages to read it.

- **What each decision cost**: every decision of the triage carries its times — `inputs_ms` (the
  CVE's SSVC inputs, paid by its first decision), `decide_ms` (the decision on the asset), `llm_ms`
  (the rationale of the CVE and decision) and `llm` (answered, from the cache, not in time, rejected,
  budget reached, left aside, not asked, off). They are in `triage.csv`, in the decisions the decision
  service keeps, and in the step's log: `time:` (decisions, rationales) and the five `slow:` decisions.
- **An LLM question not answered in time is not asked again**: asked again it waited as long each
  time, 180 s three times, nine minutes for one rationale, and the triage waited by batches of four
  for the slowest. A daily run of 27,000 findings spent an hour there while its log said 182 s of LLM:
  the time of the questions without an answer was counted nowhere. Now each is asked once, their
  number and the time spent waiting for them are counted (`LLM: … without an answer …`), three
  questions not answered in time, consecutive or not, leave the LLM aside for the run
  (`llm.tasks.max_timeouts`; an answer from the cache between two of them no longer hid them), and the
  rationales go through a window: a free place goes to the next one at once.
- **The SSVC tree walked by the run** (`GET /v1/tenants/<t>/triage-graph`, read token): per decision
  point the values taken and their decisions, the flows from one point to the next, the paths taken
  most, and where the triage time went. Drawn on the run page, in SVG, with no script: one column per
  point, a band as wide as the decisions that went that way, then the paths and the time, and the ten
  decisions that cost most.
- **The page of a decision** (`/decision`): its path drawn over the run's tree, each input with the
  source of its value, the SSVC outcome and the delivery decision, why it is for review, its rationale
  and what it cost; a search by CVE, asset, text or decision (the pages' CSP now lets a form go to
  the page itself, `form-action 'self'`).
- **The central page** (`/home`): one card for the run, the decisions, the exposure paths and the
  alerts, with their numbers, and the dashboards: the chat, the reports' portal (`NGVM_PORTAL_URL`),
  Grafana (`NGVM_GRAFANA_URL`). The pages link to one another.
- The LLM numbers of the run page's triage card read the keys the triage writes (they were empty).

**Upgrade**: in each tenant project, the `ref` of the include and `NGVM_REF` go to `v0.28.0`;
optionally `NGVM_PORTAL_URL` and `NGVM_GRAFANA_URL`. The new pages are behind the review page's
sign-in, at `/home` and `/decision` of its host. The first run made in v0.28.0 carries the times; the
runs before it are drawn without.

## v0.27.7 — 2026-11-18

A relay of the sources that keeps office hours.

- **A relay that cannot be reached is said once**: a relay stopped out of office hours, or by a cloud
  incident, made the step `via` of the daily run end on a trace (`deltaLog.json: timed out`). The step
  now checks the relay before reading any source and, if no connection can be made, stops with one
  line naming it, rather than triage CVEs it knows nothing of. Any HTTP answer, an error included,
  says the relay is there. Not checked with the shared intelligence service, which gives the records.
- **A list of new CVEs that cannot be read no longer stops the step**: the deltaLog of CVE.org and the
  KEV only add CVEs to those the scanners found. Either missing is a `WARN` line, and the scanners'
  CVEs are triaged all the same; the newly published ones come with the next run. Any other source
  error ends the step on one `ERROR` line, without a trace.
- **The watch's own schedule** (`NGVM_WATCH_SCHEDULE`, default every 10 minutes): a watch running at
  night against a stopped relay only counted failures. With the daily run's `NGVM_K8S_SCHEDULE`, both
  can keep the relay's hours (`deploy/relay/README.md`, "A relay that keeps hours").

**Upgrade**: in each tenant project, the `ref` of the include and `NGVM_REF` go to `v0.27.7`. With a
relay that keeps hours: `NGVM_K8S_SCHEDULE` and `NGVM_WATCH_SCHEDULE` within them.

## v0.27.6 — 2026-11-18

The address of GitLab a runner really uses, read where the runner wrote it.

- **The remote `origin` of the job's checkout first**: v0.27.5 took the runner's address from
  `CI_REPOSITORY_URL`, but that variable keeps GitLab's advertised address whatever the runner's
  `clone_url` (a known limit of GitLab). A runner outside the LAN, with `clone_url` set to the public
  address and without `NGVM_SERVER_URL`, then tried the internal address twice
  (`Could not resolve host`) and stopped: v0.27.5 did not, as its notes said, make the variable
  useless there. The jobs now read the address on the remote `origin` of the checkout the runner
  has just made (its `clone_url` when it has one), then `CI_REPOSITORY_URL` (a job without checkout),
  `NGVM_SERVER_URL`, GitLab's own address. The GitLab API in a job follows the same order, after
  `NGVM_SERVER_URL` when set.

**Upgrade**: in each tenant project, the `ref` of the include and `NGVM_REF` go to `v0.27.6`. A runner
outside the LAN with a `clone_url` no longer needs `NGVM_SERVER_URL` in its environment (it may stay;
keep it until the first green pipeline). On v0.27.5, keep it.

## v0.27.5 — 2026-11-18

Every job fetches the code of NGVM by the address its runner already reaches.

- **The address of GitLab taken from `CI_REPOSITORY_URL`**: each job cloned the code of NGVM at
  `NGVM_SERVER_URL`, else at the address GitLab advertises. A runner outside the LAN needed the
  variable in its environment, and a `NGVM_SERVER_URL` set on a group for it sent the runners of the
  LAN to an address they could not reach (403, the job token refused by the reverse proxy). The jobs
  now try, in this order and the first that answers wins: the address the runner fetched the project
  from (`CI_REPOSITORY_URL`, without its token, a GitLab under a path kept), `NGVM_SERVER_URL` when
  set, GitLab's own address. Each try is bounded (60 s), says on a `WARN` line why it failed without
  the token, and the job says where the code came from (`NGVM v0.27.5 fetched from …`). One block
  for the three ways a job fetched it (the jobs in Python, `deploy-k8s`, `send-alerts-k8s`).
- **The GitLab API in a job by the same address**: the artifacts of another project (the external
  detection, the last inventory) are read at `NGVM_SERVER_URL/api/v4` when it is set (the pods, which
  the deployment gives it), else at the address of `CI_REPOSITORY_URL`, else at `CI_API_V4_URL`.

**Upgrade**: in each tenant project, the `ref` of the include and `NGVM_REF` go to `v0.27.5`. A runner
outside the LAN no longer needs `NGVM_SERVER_URL` in its environment (it may stay); a group variable
`NGVM_SERVER_URL` is no longer needed and should be removed, the pods getting GitLab's address from
the deployment.

## v0.27.4 — 2026-11-18

The chat never concludes without knowing, and a passage of the watch is never too big.

- **`get_cve` says why a CVE is in no decision**: asked about a CVE published at 05:50, after the run
  of 05:45, the chat answered that it did not concern the tenant. The decision service's 404 said
  « no asset is concerned » and the tool's description told the model so; it only meant that the run
  did not carry the CVE. The tool now asks the shared intelligence service and answers a `state`:
  `newer_than_run` (the run could not see it: the watch's alerts say more, the next run decides),
  `not_detected_at_run` (known then, on no asset the scanners and the declared inventory see),
  `unknown_to_ngvm` (no record: not published, withheld or not collected) or `rejected`, with `why`
  and the run it compares with. `concerned` stays null unless it is known; the service's 404 no longer
  says « not concerned ».
- **The tools a tenant offers its chat** (`NGVM_CHAT_TOOLS`): Open WebUI sends every tool's definition
  with every question, about 10,000 tokens for the 29 of them, and two answers then went over a
  context of 16k (`maximum context length is 16384 tokens`). `core` offers the dozen of the daily
  questions (about 4,300 tokens); names can be added (`core,list_chokepoints`). A tool left out
  answers that it is not offered; an unknown name stops the tool server at start. `export_decisions`
  now refers to the filters of `search_decisions` instead of repeating them. Sizing: `docs/chat.md`
  §9a; a model's context: `docs/llm.md` §2.
- **A passage of the watch in batches**: a passage that drafted many alerts was refused whole (413)
  and, its state never saved, seen again at every passage. The passage is now named; when its files
  do not fit in one body they go first in batches of 8 MB (`POST watch/runs/{passage}/files`), staged
  on the volume or in the tenant's database, and are moved to the run when the passage comes, in its
  transaction. A passage sent again once recorded (a retry after a timeout) is answered with what was
  kept and not recorded twice. Staged files never claimed go after a day; a passage may stage at most
  20 times the largest body (`NGVM_WATCH_MAX_MB`). The contract `via.v1` gains a field and a route; a
  watch of this version facing an older service sends the passage whole, as before.
- **Backlog**: the portal's sign-in with any Keycloak set up by the platform, as decided (HLD §11).

**Upgrade**: in each tenant project, the `ref` of the include and `NGVM_REF` go to `v0.27.4`. With the
tenant's database, the watch service adds two tables at start (`via.staged`, `via.passages`, under
row-level security). With a model of a 16k context, set `NGVM_CHAT_TOOLS=core` and
`NGVM_CHAT_MAX_CHARS=4000` on the project.

## v0.27.3 — 2026-11-18

Refuse rather than stay silent: the reliability lot of the first days of the platform.

- **A service refuses a database whose isolation does not hold**: at start, after its schema, each
  service checks that every table of its schema with a `tenant` column has row-level security
  enabled and forced, and only policies testing `ngvm.tenant`. A database restored from an A2VM dump
  keeps policies testing `a2vm.tenant`, and every service then saw an empty tenant and said so calmly
  (`0 alert(s) kept`, `latest run none yet`). It now stops on a message naming each table and
  policy, and exits 2.
- **The repair is the operator's act**, never made at start: `ngvm/src/ngvm/data/repair-policies.sql`
  drops the policies that test another setting, enables and forces row-level security, and creates
  `<table>_tenant` where none is left, each change said; run twice, it changes nothing. Run it with
  `psql` in the CloudNativePG pod while the services refuse to start, or `ngvm db repair` where their
  connection is at hand; `ngvm db check` lists what breaks the isolation (`docs/kubernetes.md` §5.1).
- **An address to a missing Service stops the deployment**: before it changes anything, `deploy-k8s`
  checks `NGVM_INTEL_URL`, `NGVM_RELAY_URL`, each `NGVM_LLM_BASE_URL` and the host of each
  `NGVM_REPORTING_DSN*`; one that names a Service of the cluster must name one that exists
  (`deploy/k8s/check-addresses.sh`). An intel URL to a missing Service had deployed fine and failed in
  every passage. Hosts outside the cluster are left alone; a check the agent may not make is a
  warning; only names are printed, never a value.
- **The watch keeps its LLM answers**: the passages could not write their cache (their root is
  read-only and `/data` is the daily run's) and asked the LLM everything again each time. They now
  keep it on a claim of their own, `ngvm-<tenant>-watch-llm-cache` (1Gi, `watch.llmCache`); the send
  Job and the sender keep theirs in the pod.
- **The supervision page**: the last push of each collector is read from the field the detection
  contract names (`last_received_at`; the column was always empty), and « Decision service » is the
  version of the running service, with « Last run made by » beside it (it showed the version that had
  made the last run). The decision service's `GET /v1/tenants/<t>/status` is now in its contract.
- **The drawing of the paths folds onto the columns it uses**: a neighbourhood of two columns is
  drawn two columns wide, not on four with half the picture blank.
- **Documentation**: the portal in the cluster needs the images' registry (the `registry` block
  beside `portal` with OpenTofu, `image.registry` and `image.pullSecret` with Helm), else its schema
  job cannot pull the `verdict` image and the post-install times out (`docs/reporting.md`); the
  rationale is written in English (`config/settings.yaml` and the README said French).

**Upgrade**: in each tenant project, the `ref` of the include and `NGVM_REF` go to `v0.27.3`. A tenant
whose database was restored from an A2VM dump: its services now refuse to start until the policies
are repaired once (`docs/kubernetes.md` §5.1). A deployment whose `NGVM_INTEL_URL`, relay, LLM or
reporting address names a missing Service now stops: correct the variable. The first passages create
the claim of the LLM cache (1Gi of the default storage class); `NGVM_WATCH_LLM_CACHE=false` on the
project keeps the cache in the pod instead.

## v0.27.2 — 2026-11-16

Reading the graph of a client nobody can draw whole.

- **Navigation by vertex** on the exposure page: every box of every drawing is a link to the
  neighbourhood of that node — what is within two hops of it either way, drawn, and the assets whose
  path goes through it, named and counted at the level being read. The label of each chokepoint in
  the ranking is the same link, so the reading starts from the heaviest node rather than from
  looking for a box. `?depth=1` or `?depth=3` for a tighter or a wider view.
- **Why**: at a few hundred assets the whole graph is cut down to its heaviest sixty nodes, and an
  unreadable drawing does not become readable by zooming into it. A neighbourhood of one node is
  drawn whole and says how much of the graph it left out.
- **No script**: the pivot is a link and the page is rendered by the server, so the
  Content-Security-Policy of the review page (no script, no image, no request to another host) is
  unchanged.
- **A link that no longer resolves is explained**: a node is named by the run that saw it, so a link
  kept from an earlier run can name a node this one does not observe. The page says so instead of
  drawing an empty graph (`focus_unknown`).
- **The route**: `GET /v1/tenants/<t>/exposure-graph?node=<id>&depth=<1..3>` (read token) answers
  the node as `focus`, its neighbourhood as `nodes`/`edges` with the hops as `distance`, and the
  assets behind it as `behind`.

**Upgrade**: in each tenant project, the `ref` of the include and `NGVM_REF` go to `v0.27.2`. The
page needs a decision service of this version to pivot; an older one answers the whole graph as
before, and the page says what it could not read.

## v0.27.1 — 2026-11-16

A fix of v0.27.0, seen on the first real page.

- **The graph was black on black**: the boxes of the drawing took their colours from a stylesheet
  rule that was never written, and an SVG rectangle with no fill is black. The drawing now carries
  its own colours as attributes, so a missing rule cannot hide it again, and a test checks that
  every box and every label says its own fill.

**Upgrade**: in each tenant project, the `ref` of the include and `NGVM_REF` go to `v0.27.1`.

## v0.27.0 — 2026-11-16

Where to act first, from the paths the run already kept.

- **The chokepoints of a run**: the nodes the paths to the assets carrying an ACT decision go
  through — a zone, a published endpoint, a port that answers — ranked by the findings behind each,
  with the assets it leads to. A zone that carries the way in to twelve assets is one ticket, not
  twelve. Computed in memory from the run the decision service already holds
  (`GET /v1/tenants/<t>/exposure-graph`, read token): no graph database, nothing more pushed.
- **The graph drawn** at the top of the exposure page: four columns (the way in, the zones, what
  answers, the assets), each link as thick as the findings behind it and naming what was crossed,
  what saw it and when; an asset leads to its own path. `?level=ATTEND` reads the level below.
- **In the chat**, `list_chokepoints` answers « par quoi commencer ? » with the same ranking.
- **Fix of v0.26.3**: on an asset's path, the link between two steps now carries what was crossed to
  enter the step that follows, with the source and the date of that crossing. The labels were shifted
  by one step, so a path read `listens` where the run had observed `reaches`.

What it does not claim: a chokepoint is a node the observed paths go through, counted — not a
minimum cut. Closing it cuts the paths listed, not every path that may exist, and the assets whose
exposure is assumed have no path at all: they are counted apart, never drawn.

**Upgrade**: in each tenant project, the `ref` of the include and `NGVM_REF` go to `v0.27.0`. The
page and the tool read the latest run: a tenant that has not run since v0.24.0 has no path to show.

## v0.26.3 — 2026-11-16

The exposure of an asset, drawn.

- **The exposure page**, at `/exposure` of the review page's host, beside the run page and behind the
  same sign-in: the assets of the latest run, most ACT first, and for one of them the path its
  exposure rests on — the internet or a zone, the flow, the service, the asset — each step with the
  source that saw it and the day. Beside the path: the ports the collection saw on the asset, and
  the exposure gaps that concern it. An exposure with no path says plainly that nothing proves it.
- **One look for the analysts' pages**: the run page and the exposure page are built from the same
  shell (`pages.py`), style and text only, no script and no image.

**Upgrade**: in each tenant project, the `ref` of the include and `NGVM_REF` go to `v0.26.3`. A
tenant with the review page and the chat gets the page at `/exposure` of its review host, with
nothing to set; it shows what the latest run computed, so a tenant that has not run since v0.24.0
has no path to show.

## v0.26.2 — 2026-11-16

Where a run is, without a terminal.

- **The supervision page of the run**, at `/run` of the review page's host (the same sign-in and the
  same analyst groups as the alerts): the chain of the daily run in the order it runs, with the
  state of each step (running, done, partial, failed), its duration, what it wrote and the pod to
  read its log in; then the numbers worth watching for each of the four pillars — new CVEs over 24
  hours and those in KEV, alerts to review, assets and coverage, collectors late, decisions per
  level and what the LLM cost, tickets by state; then the services that run beside the chain, with
  the shared volume's filling. It refreshes itself every 30 seconds and keeps no state of its own.
- **Each step says where it is** when it starts and when it ends, on the working volume
  (`/data/progress`) and to the decision service, which keeps the last five runs and serves them
  (`GET /v1/tenants/<t>/progress`, read token; the steps push with the publish token they already
  hold). A step is never stopped by this: a push refused prints a `WARN  progress:` line and the
  step goes on. `daily.progress: false` switches the records off.
- **In the chat**, `get_run_progress` answers « où en est le run ? », « quelle étape a échoué ? »,
  « le run de ce matin est-il fini ? » with the same chain and the same numbers.

**Upgrade**: in each tenant project, the `ref` of the include and `NGVM_REF` go to `v0.26.2`. A
tenant with the review page and the chat gets the page at `/run` of its review host, with nothing
to set; the page is empty until the first daily run of this version reports its steps.

## v0.26.1 — 2026-11-15

A fix of v0.26.0, which did not close the case it was for.

- **A mail is recorded as it is sent**, in the journal and in the shared service, where a passage
  kept its journal in the same call as its state, at the very end. A passage killed after its mails
  pushed neither: the next one saw nothing and mailed the same alerts again. A service that refuses
  the journal leaves a `WARN` and the passage goes on.

**Upgrade**: in each tenant project, the `ref` of the include and `NGVM_REF` go to `v0.26.1`.

## v0.26.0 — 2026-11-15

The watch and the shared intelligence service made to hold, after the incident of 13 to 15
November: the watch of every tenant failed for two days, then sent the analysts the same alerts
again and again.

- **The cache of the sources** is written whole or not at all (a temporary file, then a rename). A
  full volume had left the KEV's cache file truncated, and it was read as fresh for ever: every
  `POST /v1/records` answered 500 after eleven minutes. A file that cannot be read is now fetched
  again (`WARN cache unreadable, fetched again`), and a full volume is said in clear instead of a
  trace — the answer is still used, only not kept.
- **The cache does not grow for ever**: every hour the service removes the files nothing reads any
  more (31 589 files had piled up) and logs the size of the cache and the room left on its volume.
  That room is also in `/v1/status` and in the chat's `get_platform_status`, with a warning above
  85 % used. Its volume is 5Gi by default (`NGVM_INTEL_SIZE`), where 1Gi was not enough.
- **An alert is mailed to the analysts at most once**: a passage killed after its mails and before
  it kept its state made the next one mail the same alerts again. The service's journal now says
  what was already mailed, and such an alert is left on the review page instead.
- **Records in batches that answer**: 400 CVE ids per request instead of 2 000, and 180 s instead
  of 120. A batch now answers within the timeout, the batches that answered are kept, and one that
  fails loses only itself instead of sending the watch back to reading every source.
- **A passage says what it cost**: its log ends with the duration of each phase (discover, match,
  sheets) and the memory it needed. Its defaults are 2Gi and 1800 s (`NGVM_WATCH_MEMORY`,
  `NGVM_WATCH_DEADLINE`), where 1Gi and 900 s killed it on 26 000 findings.

**Still to do** (next version): the crossing done by batches rather than held whole in memory, and
a service that stops the work of a client that has left.

**Upgrade**: in each tenant project, the `ref` of the include and `NGVM_REF` go to `v0.26.0`. The
volume of the shared service grows at its next deployment if its storage class allows it
(`ceph-block` does); a volume patched by hand keeps its size.

## v0.25.10 — 2026-11-15

The storage of a cluster made by OpenTofu, found on the first tenant deployed on one.

- **CSI drivers**: the addons step installs the chart `ceph-csi-drivers` between Rook's operator
  and the cluster. Since Rook 1.20 the operator chart only installs the ceph-csi-operator, which
  deploys nothing until a `Driver` and an `OperatorConfig` name what to run: the Ceph cluster was
  healthy, `ceph-block` was the default class, and every PVC of every tenant stayed Pending for
  ever. The drivers keep the names the storage class expects and tolerate the nodes' taints;
  `csi_chart_repo` and `csi_drivers_version` set where they come from.
- **The storage is checked**: the step ends only once `rook-ceph.rbd.csi.ceph.com` is registered,
  with at least one pod of the driver running, and stops otherwise.

**Upgrade**: a cluster made with v0.25.1 to v0.25.9 has no CSI driver: apply again (`revision`
bumped) to install the chart, or install it by hand
(`helm install ceph-csi-drivers -n rook-ceph ceph-csi-operator/ceph-csi-drivers` with Rook's
recommended values). On a node whose CPU has no AVX2, pin an older cephcsi image
(`csi.cephcsi.tag` of the operator chart): the default image of Rook 1.21 needs x86-64-v3.

## v0.25.9 — 2026-11-15

A fix of the GitLab agent installed by the platform.

- **GitLab's CA**: given to the agent's chart as `config.kasCaCert`. The chart dropped `caCert` in
  its 2.0.0 without an alias, and Helm ignores a value a chart does not know: the agent trusted no
  private CA, looped on `certificate signed by unknown authority`, and every `deploy-k8s` of a
  tenant failed on `finding tunnel timed out` — while the apply reported success.
- **The CA is checked** against `kas_address` before the install; one that does not validate it
  stops the step and says what to give instead.

**Upgrade**: a cluster whose agent was installed by v0.25.1 to v0.25.8 with a `ca_file`: apply
again (`revision` bumped) so the agent is reinstalled with the CA, or
`helm -n gitlab-agent-<name> upgrade <name> gitlab/gitlab-agent -f <its values> --set-file
config.kasCaCert=<ca>` to fix it in place.

## v0.25.8 — 2026-11-15

Two fixes found while deploying the tenants on a cluster made by OpenTofu.

- **Deployment of a tenant**: no step runs `kubectl apply` any more. A client-side apply reads the
  cluster's OpenAPI schema, which the GitLab agent server refuses to serve (JSON, YAML and the
  Kubernetes protobuf only): `deploy-k8s` stopped on the namespace with `failed to download
  openapi`, and `send-alerts-k8s` would have stopped the same way. The namespace is created when
  it is missing, a send job's manifest is created, and the rest goes through Helm.
- **Ceph that warns**: the addons step waits for a cluster that is Ready and steady for a minute,
  says the warning with its reasons, and stops only on `HEALTH_ERR`. Ceph 20 stays in
  `HEALTH_WARN` on a kernel older than Linux 7.0 (the CSI keys keep the `aes` type), so the step
  waited 30 minutes for nothing. `ceph health mute AUTH_INSECURE_CLIENT_KEY_TYPE --sticky` is the
  operator's call, not the platform's.

**Upgrade**: in each tenant project, the `ref` of the include and `NGVM_REF` go to `v0.25.8`.

## v0.25.7 — 2026-11-15

Fixes of the addons of the cluster, found on the first cluster made from end to end.

- **Rook-Ceph on Rocky**: the Ceph pods run privileged for their folder on the node
  (`hostpathRequiresPrivileged`). SELinux refused it otherwise, and the mons, the manager and the
  OSDs of the Rocky nodes never started.
- **The ingress on its address**: a LoadBalancer Service of the platform,
  `kube-system/ngvm-ingress-lb`, in front of RKE2's ingress pods. The HelmChartConfig of v0.25.1
  made RKE2's chart fail, and the ingress was not installed at all; the step removes it.
- **A step that checks**: the addons step waits for a Ceph cluster that is Ready with every pod
  started, and for the ingress to get its address; it stops otherwise, where it used to end.

**Upgrade**: nothing for a tenant. A cluster made with v0.25.1 to v0.25.6: apply again; the DNS of
`*.apps` keeps the same address.

## v0.25.6 — 2026-11-15

A fix of RKE2 on Rocky Linux 10.

- **Kernel modules**: the RKE2 step installs `kernel-modules-extra` for the running kernel before
  the service starts, and loads `br_netfilter` now and at every boot. The cloud image of Rocky
  Linux 10 leaves there the netfilter modules (`xt_conntrack`, `xt_comment`, `br_netfilter`)
  kube-proxy and the CNI need: kube-proxy set no rule, the CNI could not reach the API by its
  service address, flannel stopped, and the node never got Ready. When the repositories no longer
  have the package for that kernel, the step stops and says what to do.

**Upgrade**: nothing for a tenant. A node whose RKE2 started without the modules: remove RKE2 from
it (`rke2-uninstall.sh`) before the next apply, or make its VM again.

## v0.25.5 — 2026-11-15

A fix of the VMs on KVM hosts.

- **A VM whose making failed** (it never answered on its SSH port) is kept for a look at it, then
  removed with its disks and made again by the next apply. Before, it stayed as it was: OpenTofu
  does not run the removal of a step that failed, and the next apply went on without the VM.

**Upgrade**: nothing for a tenant. A VM that failed with v0.25.4 or before has no mark: make it
again once with `tofu apply -replace='terraform_data.vm["<name>"]'`.

## v0.25.4 — 2026-11-15

A fix of the Rocky VMs on KVM hosts.

- **Default route of a VM**: written `0.0.0.0/0` (`::/0` for an IPv6 gateway) in cloud-init's
  network-config. The cloud-init of Rocky 10 failed on `to: default` and then applied nothing: the
  VM kept a DHCP address, had no hostname and no administrator. This was the cause of the Rocky
  VMs without network; the fixed MAC address of v0.25.3 stays, but did not fix it.

**Upgrade**: nothing for a tenant. A VM whose step failed is made again by the next apply.

## v0.25.3 — 2026-11-15

A fix of the VMs on KVM hosts.

- **Network of a VM**: each VM gets a fixed MAC address made from its name, and cloud-init's
  network-config matches the interface by it. A match by a pattern of names, as before, is ignored
  by NetworkManager: a Rocky VM booted without its address.
- **VM step**: it waits up to 10 minutes for the VM's SSH port and stops on a VM that does not
  answer, rather than leaving the next step to retry SSH.
- **A VM made again** runs every step of the platform again (RKE2 and the rest are installed on it).

**Upgrade**: nothing for a tenant. The VMs made by `deploy/tofu/libvirt` before v0.25.3 have no
fixed MAC address: the next apply makes them again, with their disks.

## v0.25.2 — 2026-11-15

A fix of the cluster's start with OpenTofu.

- **First server**: the cluster starts on a server without a `NoSchedule` or `NoExecute` taint,
  and the tainted servers join last. RKE2's helm-install jobs, the network among them, do not
  tolerate the operator's taints: a tainted first server never got Ready. A check warns when
  every server is tainted.

**Upgrade**: nothing for a tenant. A cluster whose first start failed on a tainted server: remove
RKE2 from that server (`rke2-uninstall.sh`) before the next apply.

## v0.25.1 — 2026-11-15

The cluster rebuilt by OpenTofu on VMs of several KVM hosts, with Rook-Ceph and MetalLB.

- **VMs on KVM hosts over SSH** (`deploy/tofu/libvirt`, no libvirt provider any more): several
  hosts in one apply, Open vSwitch (`ovs:<bridge>`), Linux bridges or libvirt networks, a pool
  folder per host; virt-install from a cloud image with cloud-init (administrator, static address,
  DNS, search domains); extra disks for Rook-Ceph (a qcow2, or a block device of the host); vCPUs
  pinned to host CPUs. Each VM's hypervisor is its `physical_host`, so two servers never share a
  KVM host. A VM is made once; removed from `machines`, it is removed with the disks NGVM made; a
  domain NGVM did not make is never touched.
- **Rook-Ceph** (`addons.storage = "rook-ceph"`): the operator and a Ceph cluster on the nodes'
  extra disks, up to 3 mons and 3 replicas, StorageClass `ceph-block` by default, the nodes' taints
  tolerated; with `rook_failure_domain = "chassis"` one replica per KVM host.
- **MetalLB** (`addons.metallb`): an L2 address pool and RKE2's ingress as a LoadBalancer on one
  address (`ingress_ip`), for a wildcard DNS such as `*.apps`.
- **Nodes**: `taints` and `labels` per host (RKE2 `node-taint`, `node-label`); every step waits for
  the cloud-init of a new VM.

**Upgrade**: nothing for a tenant. `deploy/tofu/libvirt` takes `hypervisors` and
`machines[*].hypervisor` in place of `libvirt_uri` and `bridge`; a state made with v0.25.0's
libvirt root is not carried over (its VMs were the provider's).

## v0.25.0 — 2026-11-14

The platform deployed with OpenTofu (HLD D22), and the product renamed **NGVM** (Next-Generation
Vulnerability Management; A2VM until v0.24.0).

- **The platform with OpenTofu** (`deploy/tofu`, `docs/platform.md`): from Ubuntu or Rocky Linux
  machines and an SSH key, one `tofu apply` installs
  - an RKE2 cluster: 1 or 3 servers, never two on the same physical machine, and agents; SELinux
    kept on Rocky Linux; ingress-nginx or Traefik; the CIS profile as an option;
  - in the cluster: Helm, a default StorageClass (local-path), cert-manager and a ClusterIssuer
    (the platform's CA or ACME), the CloudNativePG operator, the GitLab agent, the portal;
  - the collectors with Podman: their `collector.yaml` and files, one timer per connector with its
    own schedule, the poll; the units of an A2VM collector removed;
  - as an option, Keycloak on a VM (Podman, PostgreSQL, Caddy for HTTPS) or in the cluster (its
    operator, a CloudNativePG database), with the realm, the `groups` claim, the groups and the
    clients of the portal and the chats; the organisation's identity provider otherwise.
  Behind a proxy, with the company's CAs and registry mirrors. The tenants stay deployed by
  `deploy-k8s`.
- **Machines created first**, in the same apply: `deploy/tofu/scaleway`, `azure` (a private
  network for the cluster, SSH and the API open to the operator's addresses) and `libvirt` (a bare
  KVM host, static addresses by cloud-init).
- **No secret in the state**: a secret is a file on the operator's machine, copied at apply time
  through a folder of mode 700 and removed; Keycloak's passwords are made on its machine; the
  secrets of its clients come back as files of mode 600. The state is in GitLab (HTTP backend).
- **OpenTofu, not Terraform** in the docs and the CI (MPL 2.0; Terraform is under the BSL); the
  files run with Terraform 1.6 and later too. CI job `tofu`: `deploy/tofu/check.sh` (format,
  shellcheck, every root valid, the example planned).
- **Renamed NGVM**: the package and command `ngvm`, the charts `ngvm-tenant` and `ngvm-portal`,
  the CI/CD and environment variables `NGVM_*`, the exchange files `ngvm.<name>/<n>`, the schemas
  `ngvm` (reporting database) and `ngvm_meta` (tenant's database), the labels `ngvm.io/*`, the
  namespaces `ngvm-<tenant>`, the units `ngvm-collector@` and `/etc/ngvm`, the dashboards' data
  source, the docs. Kept: these release notes and the version history of the HLD as written, and
  the iTop extension `a2vm-iot-device` (iTop keeps its objects under that name).
- **Until v0.26.0**: an `A2VM_<name>` variable is read when `NGVM_<name>` is not set, with a
  warning (in the jobs and in every process of the pillars); a file `a2vm.<name>/<n>` is read as
  `ngvm.<name>/<n>`; a database of A2VM is renamed in place by `verdict db init` and by the
  services' init. `VULNOPS_*` variables are no longer read. The labels and the schemas change at
  once: every tenant of a cluster moves together.

**Upgrade** (a new installation: the data of A2VM are not carried over):

1. Optional, before anything else, a backup of each tenant's database and of the portal's while
   A2VM still runs (the primary of each CloudNativePG cluster):
   `kubectl -n a2vm-<tenant> exec a2vm-<tenant>-db-1 -c postgres -- pg_dump -Fc -d app > <tenant>.dump`,
   and for the portal `kubectl -n a2vm-portal exec portal-portal-db-1 -c postgres -- pg_dump -Fc -d a2vm > portal.dump`.
   A dump restored with `pg_restore --no-owner` into the new database is renamed by the next init.
2. Rename the projects: `vulnops/a2vm` → `vulnops/ngvm` (its registry follows: images
   `…/vulnops/ngvm/<pillar>`), the GitHub mirror, the local clones.
3. The platform: `docs/platform.md`, or the cluster as it is (the CloudNativePG operator and the
   GitLab agent unchanged).
4. Each tenant: CI/CD variables renamed `NGVM_*` (`docs/deployment.md`), include
   `project: vulnops/ngvm`, `ref` and `NGVM_REF` at `v0.25.0`, then `deploy-k8s`: the namespace
   `ngvm-<tenant>` starts empty, the next runs fill it. The shared service's tenant (`via`) first.
5. Collectors: `docs/platform.md` §6 (OpenTofu, Podman), or `install-collector.sh` again with the
   new image; the old units `a2vm-collector@` stopped.
6. Once the new tenants run: `kubectl delete namespace a2vm-<tenant> a2vm-via a2vm-portal`.

## v0.24.0 — 2026-11-14

The exposure computed from a path, not assumed (HLD D21). A run of the homelab assumed 27
exposures of 45 assets; the exposure drives the BOD timeline and the client's SLA.

- **Zones and flows** in `client.yaml`: `zones` (id, `networks`, `open` for a widely accessible
  network such as a guest Wi-Fi or a VPN pool), `flows` (`from` internet, a zone or `*`, `to`,
  `ports`) and `off_premises_days` (7). An intention: what the scanners observe comes first.
  An address in the networks of a zone places a host in it (zone source `networks`).
- **Services observed**: OpenVAS keeps the ports it found open, seen from the `zone` of its section
  (`--zone` of `detect import`, `zone` of a `file-import` connector), and observes a host with open
  ports and no finding. The SSH collection lists the sockets listening (`ss -ltnu`, read-only,
  without root). The external scan's ports are seen from the internet.
- **The asset graph** (`asset_graph.json`, `a2vm.asset_graph/1`): the internet, the zones, the
  assets, their services and the published endpoints, each edge declared or observed, with its
  source and date. Each exposure is computed from it, with its path (`exposure_path`):
  - `open`: the external scan reached it (as before), a machine seen off the premises (none of its
    addresses in a declared network) within `off_premises_days`, a zone declared `open`, or a flow
    from the internet to its zone on a port it serves;
  - `small`: only on proof, a host listening on its loopback only that no scanner reached;
  - `controlled`: reached from a zone, listening on the network or reached by a declared flow, and
    not seen by a recent external scan;
  - the default otherwise; **the worst case, `open`, when the tenant has an external scan but none
    recent came in the run**.
  A declared exposure stands over what the graph derives from declarations; off the premises and
  the external scan raise it whatever was declared.
- **Gaps**: `declared-small-but-reachable`, `undeclared-flow` (a flow observed that no declared flow
  allows, when the profile declares flows) and `no-external-scan` (once per run).
- **Proposed flows**: `flows_proposed.yaml` and `verdict assets flows work/assets/<client>` give the
  flows observed between zones as a `flows:` section to review.
- **The path in the chat**: the triage lists each asset's services and path, the decision service
  answers `assets/{asset}/exposure`, the chat's tool `get_exposure_path` answers « Comment srv01
  est-il joignable depuis Internet ? ».
- **Scale**: 70,000 assets in 50 zones in about 7 s and 600 MB for the assets stage. No graph
  database: the graph is a file of the run.

**Upgrade**:

1. Move `ref` and `A2VM_REF` of the tenants to `v0.24.0`, then deploy (`deploy-k8s`), the shared
   service's tenant (`via`) included. The daily job and the pipeline pass `--previous` themselves.
2. Exposures may change without any change of the profile: hosts reached by OpenVAS or listening
   over SSH become `controlled` (source `graph`) when a recent external scan is in the run; a
   tenant with an `external` section whose scan is stale now assumes `open`. Compare the counts of
   the first run (`exposure from …` line of the step `assets`) with the run before.
3. Optional, per tenant: declare `zones` with their `networks`, then `flows`; set `zone` in the
   `openvas` section of the collector's targets file (read at its next run). Start from
   `flows_proposed.yaml` of a first run.
4. Collectors: update the image (the SSH collection lists the listening sockets, OpenVAS keeps the
   ports); an older collector still works, without services.

## v0.23.19 — 2026-11-13

What the homelab and the integration found after v0.23.18.

- **Watch inventory, compact**: 26,000 findings were still 75 MB once slimmed, refused (413), and the
  watch service had no inventory at all while the step said it kept the previous one: its alerts named
  the declared assets only. The step now sends the findings as `a2vm.watch_findings/1` (per asset:
  CVE, status, versions, and what each source saw), a few MB. The service replaces the inventory
  whole, its `status` says the inventory the watch uses (also in the chat's `get_watch_status`), and
  a refused inventory says what the watch keeps. `vulnops.findings/2` is still accepted.
- **Timing**: v0.23.18 timed the decisions alone (3.5 s for a step of minutes). `timing.seconds` now
  covers the whole `verdict run`; `decide_seconds` keeps the decisions alone. The job log and the
  chat say both.
- **deploy-k8s**: one failed discovery through the GitLab agent's tunnel stopped it with "the
  CloudNativePG operator is not installed". Three tries now, `kubectl`'s error shown, and "not
  installed" only when the API answered without the operator.
- **Dispatch**: the step says what failed, grouped by message (`61 x iTop refused: ...`), and checks
  once per run that the iTop `caller` is one Person of its organisation: the homelab sent no ticket for
  two days because two Persons carried that name.

**Upgrade**:

1. Move `ref` and `A2VM_REF` of the tenants to `v0.23.19`, then deploy (`deploy-k8s`), the shared
   service's tenant (`via`) included.
2. After the next daily run, the step `inventory` says `inventory pushed to the watch service (...;
   <a> MB of assets and <f> MB of findings ...)`, and the service `inventory tenant=... findings=...`.
3. Collectors: no change needed.

## v0.23.18 — 2026-11-13

What the homelab and the integration found after v0.23.17: a tenant pipeline GitLab refused, a run
too large for the decision service and for the watch, and a question of the chat.

- **Tenant pipeline**: `publish` needed `triage`, which is excluded on Kubernetes: a tenant on
  Kubernetes with `A2VM_REPORTING_DSN` could not use "Run pipeline" (`'publish' job needs 'triage'
  job`), and its schedules failed the same way. `publish` now follows the run's rules. `deploy-k8s`
  also runs for a pipeline made through the API on the default branch (`glab ci run -b main`).
- **Decision service**: a run of 28,000 decisions never reached it (`Server disconnected without
  sending a response` at the step `publish`, most likely the 1Gi memory limit). A push no longer
  sits on top of the runs already read and gives its memory back; the limit is 2Gi,
  `A2VM_VERDICT_MEMORY` to change it; the liveness probe gives a long push 3 minutes. The step
  `publish` says when the service closed the connection, with the size it sent.
- **Watch inventory**: refused over 50 MB (413), the watch kept an older inventory. The step
  `inventory` sends what the watch reads only (no `not_affected`, review reasons, CVSS of each
  source, scan dates) and says the size of each part; `A2VM_WATCH_MAX_MB` raises the limit; the
  watch service's memory limit is 512Mi.
- **Chat**: "Combien de temps verdict a-t-il tourné, et sur combien de findings ?" The run records
  its `timing` (triage start, end, seconds, findings read and decided, the run's duration up to the
  decisions); `get_platform_status` gives it in words. The job log has a line `timing: …`.

**Upgrade**:

1. Move `ref` and `A2VM_REF` of the tenants to `v0.23.18`, then deploy (`deploy-k8s`).
2. After the next daily run, its step `publish` says `pushed to the decision service`, and the
   step `inventory` says `inventory pushed to the watch service (…; <a> MB of assets and <f> MB of
   findings…)`. Still too large: `A2VM_VERDICT_MEMORY` (e.g. `3Gi`) or `A2VM_WATCH_MAX_MB` (e.g.
   `100`, with `watch.resources` above 5 times it).
3. Collectors: no change needed (`detect:v0.23.17` still works); move them to `detect:v0.23.18`
   with the rest when convenient.

## v0.23.17 — 2026-11-12

A Cyberwatch master behind a reverse proxy that asks for a client certificate; the TLS of every
HTTP client of A2VM in one place. Brought by the integration, tested there on a real master.

- **Client certificate**: the `cyberwatch` connector takes `cert_file` and `key_file` (both or
  none), presented to the reverse proxy in front of the master. Without them, a 403 now names this
  case too. `docs/cyberwatch.md` §1 shows how to recognise it (`openssl s_client`, « Acceptable
  client certificate CA names »).
- **The bug behind it**: httpx 0.28 does not send `cert=(cert, key)` when `verify` is a path: the
  certificate never left with a private CA, and the proxy answered 403 to everything; the tests
  through a mock transport could not see it. `a2vm.tls.verify(ca_file, cert_file, key_file)` now
  builds the SSL context of every HTTP client (Cyberwatch, CMDB, Wazuh, SentinelOne, the detection
  and decision services' clients, iTop, GitLab); `ca_file` still trusts that CA alone. A test against
  a real TLS server that requires a certificate, and a test that keeps `cert=` and paths in
  `verify` out of the code.
- **A master shared between perimeters**: `groups` is required, said in `docs/cyberwatch.md` §2;
  without it, the journal warns when the assets are in more than one Cyberwatch group. A push over
  the 200 MiB of the detection service (a master read whole: 123 MB for 442 assets on a real one)
  is refused with its size, its counts and `groups` named.

**Upgrade**:

1. Move `ref` and `A2VM_REF` of the tenants to `v0.23.17`.
2. The collectors to `detect:v0.23.17`. A master behind a reverse proxy that asks for a client
   certificate: `cert_file` and `key_file` in the connector, the files owned by 10001, the key in
   0600 (`docs/cyberwatch.md` §1). A master shared with other perimeters: `groups`.

## v0.23.16 — 2026-11-12

Fix: `deploy-k8s` failed on the Secret `a2vm-tenant` of a tenant with a proxy CA once v0.23.14 and
v0.23.15 added their keys (`metadata.annotations: Too long: must have at most 262144 bytes`).

- A client-side `kubectl apply` copies the whole object into the annotation
  `kubectl.kubernetes.io/last-applied-configuration`, limited to 256 KiB. With `A2VM_PROXY_CA`, the
  key `ca-bundle` holds the system's CAs and the proxy's (about 180 KB, 241 KB in base64 in the
  annotation); the certificates of an LLM behind mutual TLS and the keys of the development
  identity provider went over the limit.
- `deploy-k8s` now creates or replaces its Secrets (`upsert`: the manifest in a file of mode 600,
  `kubectl create` the first time, `kubectl replace` after), never applies them. The keys are the
  same: the job already rewrote all of them, keeping those it makes once. The first `replace` drops
  the annotation of earlier deployments. Every Secret of the job (`a2vm-tenant`, `a2vm-intake`,
  `a2vm-verdict`, `a2vm-chat`, `a2vm-via`, `a2vm-dispatch`, `a2vm-intel`, `a2vm-registry`) and the
  alerts' template go the same way; a test keeps `apply` away from them.
- Found, fixed and tested on Kubernetes 1.31 by the integration of v0.23.15. Later: the Secret could
  keep the proxy's CA only, each pod assembling the system's at start as the chat does.

**Upgrade**: move `ref` and `A2VM_REF` of the tenants to `v0.23.16`. Nothing to set; a tenant whose
`deploy-k8s` failed in v0.23.14 or v0.23.15 goes through at the next one.

## v0.23.15 — 2026-11-12

A development identity provider, for a platform whose company gives A2VM no OIDC client: the chat,
the review page and the confirmation of the actions work there too. Off unless asked.

- **`A2VM_DEV_IDP_HOST`**: `deploy-k8s` runs a Keycloak in the tenant's namespace, published by the
  chat's ingress, with the realm `a2vm-dev` imported at its first start: the client
  `a2vm-<tenant>` (redirect URIs of the chat, the review page and the remediation page, PKCE, a
  `groups` claim), the groups `a2vm-readers`, `a2vm-validators`, `a2vm-admins`, and the accounts
  of **`A2VM_DEV_IDP_USERS`** (`e-mail:group`), each with a temporary password to change at the
  first sign-in.
- The sign-in is derived from it (`A2VM_OIDC_*`), as with the company's provider. Its admin's
  password, its client's secret and the first passwords are made once and kept in the Secret
  `a2vm-tenant`, never printed.
- **Never for production**: local accounts, a sign-in page that says DEVELOPMENT, a warning at each
  deployment, the admin console unpublished. With `A2VM_OIDC_ISSUER` set it is ignored: the
  company's provider wins.
- The realm was imported into Keycloak 26.4 while writing this version: the client's secret from
  the environment, PKCE, the groups claim, verified e-mails, temporary passwords.
- `docs/dev-idp.md`.

**Upgrade**:

1. Move `ref` and `A2VM_REF` of the tenants to `v0.23.15`. Nothing changes without
   `A2VM_DEV_IDP_HOST`.
2. A tenant on a development platform without a company client: `A2VM_DEV_IDP_HOST`, a host the
   ingress controller serves, and `A2VM_DEV_IDP_USERS`; `A2VM_ALERTS_HOST` for the review page;
   `A2VM_OIDC_CA` when the ingress certificates come from a private CA; then `deploy-k8s`, and each
   account's first password from the Secret (`docs/dev-idp.md` §3).

## v0.23.14 — 2026-11-12

A2VM reaches an LLM behind mutual TLS: a reverse proxy in front of a shared model that asks each
client for a certificate (`400 No required SSL certificate was sent`).

- **The triage** presents the tenant's client certificate and checks the endpoint's against the
  CA given: `A2VM_LLM_CLIENT_CERT_FILE`, `A2VM_LLM_CLIENT_KEY_FILE`, `A2VM_LLM_CA_FILE`, set by the
  chart to the keys `llm-client-cert`, `llm-client-key` and `llm-ca` of the tenant's Secret. A key
  absent: no certificate, as before.
- **The chat**: Open WebUI cannot present a certificate. With `chat.llm.clientCert` it calls the
  LLM gateway of the namespace (nginx), which presents it, checks the endpoint's certificate and
  passes the API key on. One `https` endpoint.
- `deploy-k8s` copies the CI/CD variables `A2VM_LLM_CLIENT_CERT`, `A2VM_LLM_CLIENT_KEY`,
  `A2VM_LLM_CA` (type File) into the Secret and sets `chat.llm.clientCert` when the first is there.
- Tested against a server that requires a certificate of a test CA: the triage's client and the
  gateway's nginx directives present it, a wrong CA is refused before any key is sent.
- `docs/llm.md` §5, LLD triage §16.5.

**Upgrade**:

1. Move `ref` and `A2VM_REF` of the tenants to `v0.23.14`. Nothing changes without the variables.
2. A tenant whose LLM asks for a client certificate: a service certificate (`clientAuth`) from a CA
   the reverse proxy accepts, never a person's. CI/CD variables of type File
   `A2VM_LLM_CLIENT_CERT` (certificate and its intermediate CAs), `A2VM_LLM_CLIENT_KEY` (protected),
   `A2VM_LLM_CA` (the CA of the endpoint's server certificate); the endpoint's host in
   `A2VM_NO_PROXY` when it is inside the company; then `deploy-k8s`.

## v0.23.13 — 2026-11-12

An image lives in the exposure of its host: its decisions no longer rest on the worst case.

- **Inherited from the host**: an image scanned on a host (`images:` of a `method: trivy` target,
  or the `host` of an SBOM, v0.23.11) takes from that host each of owner, exposure, mission and
  well-being that nothing says of the image itself, and its zone, when the host's comes from its
  CMDB entry or a rule. Source `host`, shown « héritée de l'hôte ». Until now an image without its
  own rule or CMDB entry was `open`, owner unknown: the worst case raised its decisions to ACT.
- **Rules on images**: `rules: [{image: "vllm/*", set: {owner: ml-platform}}]` in `client.yaml`,
  a glob on the image reference, alone. It comes before what the host gives.
- **Where each attribute comes from**: every asset of the triage carries `origins` (`cmdb (CI-42)`,
  `rule (…)`, `host (gpu01, cmdb)`, `default (worst case)`) and an image `runs_on`, its host; the
  chat's `list_assets` and `get_asset` give both (« d'où vient l'exposition de l'image … ? »).
- LLD triage §5.2.

**Upgrade**:

1. Move `ref` and `A2VM_REF` of the tenants to `v0.23.13`.
2. The collectors to `detect:v0.23.13`: an image says its host from its next scan. Until then, its
   decisions stay as they were.
3. Expect fewer ACT on the images of hosts the CMDB or a rule describes, from the first daily run
   after both.

## v0.23.12 — 2026-11-12

No library of a tenant leaves it for OSV any more: the libraries are matched at home, against a copy
of OSV.

- **`A2VM_OSV_MODE=offline`, the default**: the daily run matches the libraries (images, SBOMs)
  against an index of OSV per language ecosystem (PyPI, npm, Maven, Go, crates.io, RubyGems, NuGet,
  Packagist): the records with a CVE, the versions affected and the ranges (`a2vm.osvdb`). In
  v0.23.11 every `purl@version` went to api.osv.dev: the inventory of the tenant, at Google.
- **The shared intelligence service builds the indexes** from OSV's public archives every 6 hours
  (`intel.serve.osvEveryHours`), only when an archive changed, and serves them to every tenant
  (`GET /v1/osv/<ecosystem>`, 304 when unchanged). It learns nothing of the tenants' libraries: all
  read every index. A tenant without the shared service reads the archives itself
  (osv-vulnerabilities.storage.googleapis.com). Yesterday's index serves when the source cannot be
  reached (a warning, exit 3).
- `A2VM_OSV_MODE=api` keeps the behaviour of v0.23.11, for a test or a tenant that accepts it in
  writing; the pages of an answer are now followed (a package with many vulnerabilities lost some).
  `off`, or `A2VM_OSV_ENABLED=false`: nothing.
- The relay of the sources lists `osv-vulnerabilities.storage.googleapis.com` (`deploy/relay`).
- Not checked against the real archives from here (no access): the shared service's log gives, at
  its first build, one line per ecosystem, `osv <ecosystem>: <n> records, <m> with a CVE`.

**Upgrade**:

1. The watch team's release (tenant via) first, to `v0.23.12`: the shared service builds the
   indexes ten seconds after it starts (a few minutes: npm's archive is the largest). Its volume
   (`intel.serve.storage.size`, 1Gi) holds the archive being read: 2Gi if the log says no space
   left. With a relay: add `osv-vulnerabilities.storage.googleapis.com` to `A2VM_RELAY_HOSTS` and
   to the relay's `hosts`, then `terraform apply`.
2. The other tenants to `v0.23.12`. Nothing to set: `offline` is the default. A tenant that had
   `A2VM_OSV_ENABLED=false` for confidentiality can remove it.

## v0.23.11 — 2026-11-12

The libraries of the images and of the SBOMs are checked every day against OSV; a library updated
on disk but still in memory says a restart is needed; the tenant chooses whether the chat forwards
the user.

- **Images**: Trivy lists every library it finds in an image (`--list-all-pkgs`); the image's
  observation keeps them (`type: library`, with their `purl`) and the image's digest.
- **SBOMs**: a connector `sbom` of the collector reads the CycloneDX and SPDX files (JSON) of a
  directory, one asset per file (`docs/collectors.md`); by hand `detect sbom read --config`.
- **OSV**: `detect osv`, every daily run after the collection, asks OSV (api.osv.dev, through the
  proxy) which vulnerabilities concern each library; those with a CVE become findings of source
  `osv`, decided like any finding. The hosts are not touched again. OSV unreachable: a warning, the
  run goes on. `A2VM_OSV_ENABLED=false` skips it (LLD detection §3.10).
- **In memory**: after the packages of a host, the collector reads `/proc/<pid>/maps` over SSH; a
  shared library deleted on disk and still mapped by a process is a component `in-memory` with its
  processes (`812 nginx`). The log says `WARN <host> [loaded]: … restart needed`. Without root, only
  the processes of the SSH user are read.
- **Forwarded user**: `chat.forwardUserInfo` (`A2VM_CHAT_FORWARD_USER_INFO`, default `true`) sets
  `ENABLE_FORWARD_USER_INFO_HEADERS`. These headers go to the LLM endpoints too: `false` for a SaaS
  LLM; the journal then reads « chat (user not forwarded) » (`docs/llm.md` §4).
- Roadmap: the image's scan skipped when its digest is unchanged, every loaded library tied to its
  package, and the levels of proof of the libraries move to « Later (D20) ».

**Upgrade**:

1. Move `ref` and `A2VM_REF` of the tenants to `v0.23.11`. The daily run reaches api.osv.dev
   (HTTPS, through the proxy): else set `A2VM_OSV_ENABLED=false`.
2. A tenant whose LLM is a SaaS: `A2VM_CHAT_FORWARD_USER_INFO=false`, then `deploy-k8s`.
3. The collectors to `detect:v0.23.11`: the images' libraries and the libraries in memory appear
   from their next run. An `sbom` connector, if wanted: `collector.yaml` and `sbom` in the
   collector's `sources` (`collectors.yaml`).

## v0.23.10 — 2026-11-11

The chat acts, with a person's confirmation; it knows the next scans; and every action is in an
audit journal imputable to an author.

- **Actions**: « lance une synchro CMDB », « relance le scan OpenVAS » (`request_connector_run`).
  The chat prepares a request, never runs it: a validator confirms or cancels it on the review page
  (new page « Actions », signed in by OIDC); the collector takes it at its next poll, within five
  minutes, runs the connector and says how it went (`list_actions`: proposed, confirmed, taken,
  done, failed, cancelled, expired). A request not confirmed within the hour expires. One action
  for now, `run-connector`. Actions need the tenant's database (LLD triage §16.10).
- **The poll of the collectors**: `detect agent poll`, every 5 minutes by its own timer
  (`a2vm-collector-poll.timer`), reports the connectors' timers and carries out the confirmed
  requests. It only connects out (`POST /v1/tenants/<tenant>/poll`, published by the intake's
  ingress beside the push). The install script writes its units; by hand: `docs/collectors.md`.
- **The next scans**: `list_collectors` gives each connector's next and last run; « quand les
  décisions seront-elles mises à jour ? »: `get_platform_status` gives the daily run's next start
  (from its CronJob schedule).
- **Audit journal** (`get_audit`): every tool call of the chat with who asked (Open WebUI forwards
  the user: `ENABLE_FORWARD_USER_INFO_HEADERS`), every step of an action, every validation on the
  review page (alerts edited, recipients chosen, validated or dismissed; applications), every push
  of a collector. In the tenant's database (`audit.entries`, kept 365 days), else a file per
  service, and always a log line.
- The tool server reaches the tenant's database and the detection service (network policies); the
  latter was missing in v0.23.9: `list_collectors` could not reach the service.
- 11 questions added to `tests/chat-questions.yaml` and to `docs/chat-questions.md`.
- Roadmap: the libraries in memory and the SBOMs move to v0.23.11.

**Upgrade**:

1. Move `ref` and `A2VM_REF` of the tenants to `v0.23.10` (`deploy-k8s`: the tool server gets the
   database, the review page its « Actions »).
2. Each collector: the image `detect:v0.23.10`, then the poll units (`docs/collectors.md`, *The
   poll*), or the install script again.
3. In Open WebUI, ask « Lance une synchro CMDB », confirm on the review page, then « Ma synchro CMDB
   est-elle terminée ? » and « Qui a lancé la synchro CMDB ? ».

## v0.23.9 — 2026-11-11

The chat knows the platform.

- **`get_platform_status`**: the version of each service of the tenant (decision, watch, detection,
  the tool server), the version that made the latest daily run, when it ended, its LLM and what it
  cost (`llm_usage`), the collectors late or refused. « Quelle version d'A2VM tourne ? », « le run
  de ce matin est-il fini ? », « tout est-il à jour ? ».
- **`list_collectors`**: each collector and source, its last push, the age of its data, late or
  refused, the connector that pushed and the agent's version. « Quels collecteurs ? », « quand
  OpenVAS a-t-il remonté ? », « quelle version sur le collecteur ? ».
- The agent sends its version and the connector's name with each push (`X-A2VM-Agent`,
  `X-A2VM-Connector`); the detection service keeps the last ones in memory and answers them on
  `collectors` and the new `status`. The decision service has a `status` too; the watch's `status`
  names its version; the run records `a2vm_version`.
- The tool server reads the detection service when `intake.enabled` (the token `detect-read-token`
  of the tenant's secret, already there for the daily run).
- 7 questions added to `tests/chat-questions.yaml`, and **`docs/chat-questions.md`**: the questions
  the analysts can ask, by theme, with the tool that answers each, generated from that file
  (`python scripts/make_chat_guide.py --write`; the tests check it is up to date).
- Roadmap: the libraries in memory and the SBOMs move to v0.23.10.

**Upgrade**:

1. Move `ref` and `A2VM_REF` of the tenants to `v0.23.9`.
2. The collectors to `detect:v0.23.9`: the agent's version and the connector appear from their next
   push (until then, the collector's pushes are listed without them).

## v0.23.8 — 2026-11-11

The tenant chooses its LLM. A client may refuse a model of some origin: each family takes the
level of reasoning its own way, and A2VM now sends it that way.

- **`llm.family`** (`A2VM_LLM_FAMILY`): qwen3, gemma, gpt-oss, mistral or generic; empty, it is
  found from the model's name (`openai/gpt-oss-20b` -> gpt-oss).
- **`llm.reasoning`** (`A2VM_LLM_REASONING`): off, low, medium or high, sent as
  `chat_template_kwargs.enable_thinking` for Qwen3 and Gemma 4, `reasoning_effort` for gpt-oss
  (low at least) and Mistral Small 4 (none or high), nothing for the others. `A2VM_LLM_THINKING`
  (v0.23.7) still works alone; `A2VM_LLM_REASONING` wins when both are set.
- **`docs/llm.md`**: the settings, the models known to work (gpt-oss-20b on a 16 GiB GPU,
  gpt-oss-120b, Mistral Small 4 and Gemma 4 on a DGX Spark), their vLLM flags for the chat's tools,
  and how to change the model and check the result.
- The job log and the run's `llm_usage` name the family and the level.
- Roadmap: the libraries in memory and the SBOMs move to v0.23.9.

**Upgrade**:

1. Move `ref` and `A2VM_REF` of the tenants to `v0.23.8`.
2. To change the model: `A2VM_LLM_MODEL` (and `A2VM_LLM_BASE_URL`), `A2VM_LLM_REASONING=off` on
   the group or the tenant project, then push the tenant project (`docs/llm.md` §3).

## v0.23.7 — 2026-11-11

A lighter triage. In the lab the daily triage kept the GPU busy for about 3 hours, for decisions
mostly TRACK and 15 000 rows asking for a review.

- **Thinking off** (`llm.thinking`, CI/CD variable `A2VM_LLM_THINKING`): `off` asks vLLM to answer
  without the reasoning a model such as Qwen3 writes before its JSON; `on` asks for it; empty sends
  nothing, as before (other servers may refuse the field).
- **Answers kept from one run to the next** (`llm.cache_file`, on Kubernetes `/data/llm-cache.json`
  on the working volume, on by default): a question asked yesterday (same model, prompts, schema) is
  not asked again; an answer not used for 30 days is forgotten. The EPSS of the rationale facts is
  rounded to 2 decimals, so that its daily drift does not make a new question.
- **Review where it matters** (policy `review: decisive`, the default): a row asks an analyst only
  when the values its uncertain inputs could take (estimated automatable or technical impact,
  exploitation without assessment, assumed exposure or mission) give another decision. The reasons
  stay in the row as notes. `review: all` keeps the earlier rule.
- **What the LLM cost**: `llm_usage` in the run (questions, answers from the cache, tokens, seconds,
  thinking), in the chat's run summary and in the job log
  (`LLM: <n> questions, <m> from the cache, …`). `docs/operations.md` §2 says how to read it.
- Roadmap: the libraries in memory and the SBOMs move to v0.23.8.

**Upgrade**:

1. Move `ref` and `A2VM_REF` of the tenants to `v0.23.7`.
2. A reasoning model served by vLLM (Qwen3): set `A2VM_LLM_THINKING` to `off` on the group (or the
   tenant project), then push the tenant project so that `deploy-k8s` passes it to the cluster.
3. The first run fills the cache; from the second, `from_cache` should be close to `questions`.
   The number of rows to review drops: those left are the ones whose doubt changes the decision.

## v0.23.6 — 2026-11-10

D20: the appliances and network devices, by their firmware.

- **Connector `snmp` of the collector** (`docs/appliances.md`, LLD detection §3.9), read only: SNMPv3
  `authPriv` by default (SHA-2, AES), SNMPv2c for old devices; GET of sysDescr, sysObjectID, sysName
  and, for Fortinet, Palo Alto Networks and MikroTik, their version object. Targets: addresses, names
  or networks (4096 addresses at most), less `exclude`. One host per device that answers (address,
  name from sysName, OS `<vendor> <product> <version>`), its firmware as a component of type
  `firmware` with the CPE of its family: Cisco IOS, IOS XE, NX-OS and ASA, FortiOS, PAN-OS, Junos OS,
  RouterOS, VyOS, ArubaOS-CX. Another family keeps its vendor and product and goes through the
  applications table. Not a scan, no finding. A test: `detect snmp fetch`. New dependency `pysnmp`
  (extra `snmp` of the detect package, in the image).
- **The CMDB's NetworkDevice** gives its firmware too (brand, model, IOS version), the CPE only when
  the family is certain.
- **Level of proof embedded** (embarqué) in the watch: a firmware matched by its CPE, or by the
  vendor and the product as the records write them (`Cisco IOS XE Software`), in an affected range;
  possible while the record does not decide the version. A vendor that lists its affected versions
  one by one (Cisco) says which are not. In the alert sheet: the firmware, the fixed version, the
  source `firmware reported (snmp, <date>)`.
- **The vendors' CSAF advisories**: their product status (versions known affected, exact or `vers:`
  ranges; versions fixed) replaces the record's CNA block for the same product when the watch reads
  the advisory. `cisco-csaf` stays disabled in the catalogue: enable it for Cisco's versions.
- Schemas: a component may carry `cpe` (detection, assets, triage).
- Not verified on real devices: the sysDescr of each family and the vendors' version objects; the
  first reading prints `snmp: <n> targets, <m> devices, firmware known on <k>`.
- CI: the test PostgreSQL asks for a password on the loopback too (`POSTGRES_INITDB_ARGS`), as the
  work instance does.

**Upgrade**:

1. Move `ref` and `A2VM_REF` of the tenants to `v0.23.6`, and the watch to `via:v0.23.6`
   (`helm upgrade` of the tenant chart) for the level embedded.
2. A collector that reads SNMP: its image to `detect:v0.23.6`, then `systemctl daemon-reload`.
3. SNMP: the read-only user on the devices and its passwords in files (`docs/appliances.md` §2), the
   connector (§3), the source `snmp` in the tenant's `collectors.yaml`. The CMDB needs nothing.

## v0.23.5 — 2026-11-10

D20: Cyberwatch, read as a scanner.

- **Connector `cyberwatch` of the collector** (`docs/cyberwatch.md`, LLD detection §3.8), read only:
  the API keys of a Cyberwatch user (HTTP basic, API v3), GET requests only. The assets by pages,
  then each asset's details. One host per asset (name, FQDN, addresses, OS, Cyberwatch groups); its
  packages, else the current versions of its updates, as components of source `cyberwatch` (rpm and
  deb against the distributions' advisories, the others through the applications table); one finding
  per CVE still open on the asset (active, not fixed, not ignored in Cyberwatch), with the package,
  the version found and the target version of the update, and Cyberwatch's level. It is a scan: the
  asset counts as scanned. Options: `groups` (only some Cyberwatch groups), `include_ignored`, and
  the API paths (`assets_path`, `asset_path`), which changed between versions of Cyberwatch. A test:
  `detect cyberwatch fetch`. Not verified on a real master: the first reading prints
  `cyberwatch: <n> assets, <m> open CVEs, components on <k>`.

**Upgrade**:

1. Move `ref` and `A2VM_REF` of the tenants to `v0.23.5`; nothing changes in the services.
2. A collector that reads Cyberwatch: its image to `detect:v0.23.5`, then `systemctl daemon-reload`.
3. Cyberwatch: the user and its API keys (`docs/cyberwatch.md` §1), the connector (§2), the source
   `cyberwatch` in the tenant's `collectors.yaml`.

## v0.23.4 — 2026-11-09

A corporate network and the chat. Everything here is optional: a tenant upgraded without a new
variable runs as before.

- **Relay of the public sources** (topology R, `docs/hld/proposals/intel-placement.md`, the brief now
  kept in the repository): with `A2VM_RELAY_URL`, `A2VM_RELAY_HOSTS`, `A2VM_RELAY_TOKEN`, every
  request to a host listed (records, deltaLog, KEV, EPSS, CERT-FR, the watch's feeds and the CSAF
  documents found in them, package advisories) goes to `<relay>/<host>/<path>`, redirects included;
  a request with credentials (GTI) never does. `deploy/relay/`: Terraform and cloud-init for a
  small Scaleway instance with Caddy, one route per allowed host after the checks (addresses, token,
  credentials refused, GET and HEAD only), no CONNECT. `via check-sources` shows the route of each
  source; the watch and `via collect` log the relay.
- **Outgoing proxy**: `A2VM_HTTPS_PROXY`, `A2VM_NO_PROXY`, `A2VM_PROXY_CA` (the proxy's certificate,
  added to the system CAs, key `ca-bundle`) into the daily run, the watch's jobs and the shared
  service (chart `proxy.*`, `relay.*`).
- **`A2VM_INTEL_FALLBACK=false`**: a tenant whose shared service does not answer fails rather than
  reading the sources itself.
- **Another image registry** (Harbor): the job `images` pushes to `A2VM_PUSH_REGISTRY` /
  `A2VM_PUSH_IMAGE` with a robot account (`A2VM_PUSH_USER`, `A2VM_PUSH_PASSWORD`), the base image
  optionally through a mirror (`A2VM_PYTHON_IMAGE`); the tenants pull with `A2VM_IMAGE_REGISTRY`
  and `A2VM_REGISTRY_*` as before (`docs/kubernetes.md`).
- **Chat**: `list_new_cves` (the CVEs published or updated in a period, with when CVE.org published
  each, CVSS, KEV, EPSS, and the tenant's alert about it, if any; the shared service's
  `GET /v1/records/new`), `get_watch_status` (the watch's last passage and failing sources; the via
  service's `GET status`), `list_applications` (the applications table, paged). The tools'
  description tells the model to say when no tool covers a question, never to answer that nothing
  exists; `list_radar_events` says it lists only what the team validated.
  `tests/chat-questions.yaml`: 28 questions with the tool of each, checked by a test.
- **Portal**: a portal without data shows "No data" instead of SQL errors (the filters are
  `= ANY (ARRAY[…])`, valid when a variable has no option).
- **Publication**: on Kubernetes, a reporting database that refuses 3 runs in a row
  (`daily.publishFailures`) makes the daily job end failed, after the dispatch; before, a warning
  only.
- **Roadmap**: Cyberwatch in v0.23.5, appliances in v0.23.6, libraries in memory and SBOMs in v0.23.7.

**Upgrade**:

1. Move `ref` and `A2VM_REF` to `v0.23.4`: the tenant `via` first (the shared service answers the
   new tool), then the others. No image of the collector, no schema.
2. Portal on Kubernetes: `helm upgrade` of the chart `a2vm-portal` with its values to load the
   dashboards; cloud02: `verdict grafana` as for any dashboard change (`docs/reporting.md`).
3. A corporate network: deploy the relay (`deploy/relay/README.md`), set the relay's and the
   proxy's variables, check with `via check-sources`.
4. Harbor: the push variables in the code project, the pull variables in the tenants.

## v0.23.3 — 2026-11-09

D20, third step: SentinelOne's applications, and the tenant's applications table that maps the
applications of the EDRs to the products of the CVE records. Dispatch: a fix for iTop callers
whose name two persons carry, and the requested tickets left proposed.

- **Connector `sentinelone` of the collector** (`docs/sentinelone.md`, LLD detection §3.7), read only:
  an API token of a Viewer service user, GET requests only. `api: agents` (default, every console)
  reads the applications agent by agent; `api: installed-applications` by pages of the Application
  Risk inventory. One host per agent (name, FQDN when the domain is a DNS one, addresses, OS), every
  application as a component of source `sentinelone` with its publisher. Not a scan. A test:
  `detect sentinelone fetch`. Not verified on a real console yet: the first reading prints
  `sentinelone: <n> agents, applications listed on <m> (agents)`.
- **Wazuh**: the Windows and macOS packages keep their publisher (`vendor`), and are matched like
  SentinelOne's applications.
- **Applications table** (LLD intelligence §3.4): each inventory adds a row for each application the
  watch service does not know (`mozilla|mozilla firefox` for every version and language of
  Firefox); at each passage the tenant's LLM proposes the CPE of a few new rows (40,
  `A2VM_APPLICATIONS_PER_PASSAGE`); on the review page, **Applications**, a validator validates the
  proposal, types another CPE, marks the row as no product or resets it. The watch names a host
  **exposed** when a validated application is in an affected range of a new record (with the fixed
  version), **possible** when the record does not decide its version or the row is only proposed.
  The LLM never changes a decided row. GitLab mode: `applications.yaml` of the tenant project.
- **Watch service**: `GET applications`, `POST applications/proposals` (`via.v1.yaml`); with the
  tenant's database, the table `via.applications` (migration 2, at start). Library
  `a2vm.applications`, owned by pillar 3; `a2vm.packages` compares rpm and deb components only.
- **Dispatch**: the iTop `caller` is looked for in the tickets' organisation (`caller_organization`
  for another one), or by its e-mail when it holds an @: a name two persons carry is no longer
  refused ("caller_id: Several items found"). A ticket a person asked for and left `proposed`
  (asked in dry-run, or a failed sending) is sent again by the next live run, with the findings
  still open, or dropped when none is; the page shows the last error of a proposed ticket.

**Upgrade**:

1. Move `ref` and `A2VM_REF` of the client tenants to `v0.23.3` (the tenant `via` may follow:
   nothing of the shared service changes). The watch service creates its table at start.
2. A collector that reads SentinelOne or Wazuh: its image to `detect:v0.23.3`
   (`/etc/systemd/system/a2vm-collector@.service`), then `systemctl daemon-reload`.
3. SentinelOne: the service user and its token (`docs/sentinelone.md` §2), the connector (§3), the
   source `sentinelone` in the tenant's `collectors.yaml`.
4. After the next daily run, the review page lists the applications; with the tenant's LLM the
   proposals come within the next passages of the watch.
5. iTop refusing `caller_id: Several items found`: remove the duplicate Person, or give its e-mail
   as `caller`; the tickets left proposed go at the next daily run.

## v0.23.2 — 2026-11-07

The analysts' chat asks a period and the radar. SentinelOne moves to v0.23.3, the appliances to
v0.23.4, the libraries in memory and the SBOMs to v0.23.5.

- **A period in the chat** (`docs/chat.md` §8): `list_alerts` takes `since` and `until`, each a day
  or a date and time in the tenant's time zone (chart `chat.timezone`, Europe/Paris), sent to the
  services in UTC; a day alone covers all of it. Each alert says when it was drafted (`drafted_at`).
- **The radar in the chat**: `list_radar_events` gives the radar's events the watch team validated,
  from the shared intelligence service, between two moments, by level or CVE, newest first, counted
  by level by the tool server. GTI's items of the feed are left out (they name the technologies the
  tenants watch), the radar's candidates stay with the watch team.
- **Shared service**: `GET /v1/feed` also takes `until`, `kind`, `level`, `cve`, and `since` as a day
  or a date and time (`intel.v1.yaml`); a watch's mark works as before. Its network policy lets the
  tenants' tool servers in.
- **Watch service**: `GET alerts` takes `until` and a date and time for `since` (`via.v1.yaml`).

**Upgrade**:

1. Move `ref` and `A2VM_REF` of the tenant `via` to `v0.23.2` first (the feed's filters and the
   network policy of the shared service), then of the client tenants.
2. Nothing else: the tool server reads the key `intel-token` of the tenant's Secret, already there
   when `intel.url` is set (`A2VM_INTEL_URL`). A time zone other than Europe/Paris: `chat.timezone`.

## v0.23.1 — 2026-11-07

D20, second step: Wazuh's software inventory as a source of components, before the appliances
(the roadmap is reordered: SentinelOne v0.23.2, appliances v0.23.3, libraries in memory and SBOMs
v0.23.4).

- **Connector `wazuh` of the collector** (`docs/wazuh.md`, LLD detection §3.6), read only: the
  Wazuh indexer's inventory indices (`api: indexer`, recent versions) or the manager's API (`api:
  manager`, every 4.x version). One host per agent (name, address, OS), every package as a
  component of source `wazuh`, with the agent's distribution and the source package; a disconnected
  agent dated by its last keep-alive, one never connected left out. No finding: Wazuh's own
  vulnerability detection is not read. `detect wazuh fetch` for a test.
- **Pillar 3**: the components of Wazuh and of SSH side by side on the same host, each with its
  source and date; Wazuh is an inventory, not a scan of the host.
- **Watch**: a host known by Wazuh only is named like the others (`packages listed (wazuh, <date>)`).
  Windows and macOS software is kept, matched from v0.23.2.
- The packages listed over SSH and by Wazuh are built by the same code (`detect.collect.component`).

**Upgrade**:

1. Move `ref` and `A2VM_REF` of the tenants (`via` first, then the clients) to `v0.23.1` and push.
2. A read-only account in Wazuh (`docs/wazuh.md` §2), its password in a file of the collector.
3. The collector at `detect:v0.23.1`, a connector `wazuh` in its `collector.yaml` and its timer
   (`docs/wazuh.md` §3); the source `wazuh` in the tenant's `collectors.yaml`.

## v0.23.0 — 2026-11-07

First step of D20, the exposure from an inventory of components: the watch names the hosts whose
packages hold an affected version within minutes of a publication, without waiting for a scan.

- **Packages with their distribution** (pillar 2, `docs/scanning.md`): the SSH collection reads
  `/etc/os-release` and gives each package its distribution (`distro`, e.g. `rocky-9.4`) and its
  source package (`source_package`: `openssl` for `openssl-libs` or `libssl3`), in a `purl` with
  namespace and distro.
- **Components with their source and age** (pillar 3, LLD triage-prioritization §14.7): the asset
  keeps, for each source of components, its newest listing, each component with its `source` and the
  date it was seen (`seen`).
- **Package advisories in the records** (pillar 1): Red Hat's security data (RHEL and its rebuilds,
  Rocky Linux and AlmaLinux) and OSV (Debian, Ubuntu), read by CVE id only, become `packages` on each
  record (`vulnops.records/1`, a field added). Read only when asked: by the watch when the last
  inventory lists packages, by the shared intelligence service when a request carries `packages:
  true` (`intel.v1.yaml`). Settings `sources.packages_sources`, `redhat_url`, `osv_url`,
  `packages_cache_hours`.
- **Watch: hosts named with a level of proof** (`docs/alerts.md`): each new record is matched
  against the packages of the last daily inventory (`a2vm.packages`, rpm and dpkg version order).
  Each asset of the alert sheet carries a level in a new column (Proof / Preuve): `confirmed` (a scan
  saw the flaw), `exposed` (an affected version is installed, with the fix or "no fix yet" and the
  date of the listing, or a declared version is in the range), `possible` (the product is there, its
  version not decided: the distribution has not published or is investigating, a declared asset
  without version, a product named by the publication). A host exposed and open to the internet makes
  the alert urgent for a critical CVE. The level is evidence; the SSVC tables decide (D4).
- The neutral Word templates have the column Proof; a client's own template may add the field
  `{{ a.preuve }}` to its table of assets.
- HLD: D20 in progress, the roadmap split into v0.23.0 (this base), v0.23.1 (appliances and network
  devices, CSAF), v0.23.2 (libraries in memory, SBOMs), v0.23.3 (Wazuh, then SentinelOne) and later.

**Upgrade**:

1. The shared intelligence service first: move the tenant `via` to `v0.23.0` (`ref`, `A2VM_REF`) and
   push. It must reach `access.redhat.com` and `api.osv.dev` (HTTPS, through the proxy if any). An
   older service ignores the request for packages: the tenants' alerts then name only `possible`
   hosts.
2. Move `ref` and `A2VM_REF` of each client tenant to `v0.23.0` and push. No database schema change.
3. The collectors: run the install script again with `--image …/detect:v0.23.0`, or change the tag
   in the unit and pull the image (`docs/collectors.md` §2). Until then the packages have no
   distribution nor source package: they are compared on the host's OS and the binary name, so a
   library such as `openssl-libs` is not matched to `openssl`.
4. A client's own Word template may add the column `{{ a.preuve }}`.

## v0.22.2 — 2026-11-07

Consolidation: the respect of the SLA measured on when a fix happened, the radar's precision and
the LLM's proposals, three more questions for the chat, every package of each host.

- **SLA, when a fix happened** (D19, `docs/sla.md` §4): the reporting database (schema 6) places each
  fix between the last scan that still saw the flaw and the first that no longer did, and compares it
  with the deadline (the SLA due date, else BOD 26-04): `met (observed)`, `missed`, `met (declared,
  verified)` when the date the team declared in the ITSM lies in that interval on time, else `to
  verify`. Dispatch reads iTop's `resolution_date` when a ticket is resolved (`GET fixes`); the daily
  run's publication reads it with the dispatch read token. Dashboard `sla`: the fixes per status, and
  those missed or to verify.
- **Due date in iTop**: a target of `dispatch.yaml` may name a date field of the ticket (`due_field`,
  added by an iTop extension) that receives A2VM's due date on create and whenever it changes.
- **Radar** (`docs/radar.md`): each source weighs its own markers and the best counts; a publication
  that lists more than `bulk_cves` CVEs (10, a monthly vendor bulletin) never gathers by a shared CVE.
  With the tenant's LLM, the product of a publication that names none and the open event a new one
  may be the same news as are proposed and shown on the sheet to check; they decide nothing (D11).
- **Sharing the technologies** with the shared intelligence service is now optional per client,
  off by default (`alerts.share_technologies: true` in `client.yaml`); without it the client keeps
  the shared records and the radar's feed, and loses only GTI's search on its technologies.
- **Every package of each host** (first brick of D20): the SSH collection lists them (`rpm -qa`,
  else `dpkg-query`) after its method, the asset keeps them, the decision service answers `GET
  components`.
- **Analysts' chat**, each count computed by the services, never by the model:
  `list_closed_findings` takes `until` and several assets and answers counts by level and by asset;
  `list_tickets` gives the tickets sent to the ITSM between two days with their number (through the
  dispatch service); `find_component` the assets that carry a package, vulnerable or not.
- HLD: D20 (exposure from an inventory of components, planned v0.23.0, Wazuh then SentinelOne as the
  first EDR connectors); architecture, watch and tenants diagrams (`scripts/make_architecture_diagrams.py`).

**Upgrade**:

1. On each reporting database, `verdict db init` once before the first daily run of v0.22.2 (schema
   6, `docs/reporting.md`); a portal on Kubernetes does it at its upgrade. Import the dashboard `sla`
   again on a portal set up by hand.
2. Move `ref` and `A2VM_REF` to `v0.22.2` and push. The tools of the chat read the dispatch service
   when it runs (its read token is already in the Secret).
3. Watch: a client whose technologies should still feed GTI's search adds
   `alerts: {share_technologies: true}` to its `client.yaml`.
4. Optional: an iTop extension with a date field on `UserRequest`, named in `dispatch.yaml`
   (`due_field`).
5. The collectors list every package of their hosts once they run the v0.22.2 image: run the install
   script again with `--image …/detect:v0.22.2`, or change the tag in the unit and pull the image
   (`docs/collectors.md` §2). Until then the chat's `find_component` answers that the hosts are not
   listed.

## v0.22.1 — 2026-11-05

Fixes after the first deployment of v0.22.0. The consolidation planned as v0.22.1 becomes v0.22.2.

- **Chart**: the watch CronJob set `A2VM_CACHE_DIR` twice (shared environment, then its own). The
  next `helm upgrade` that changed its environment failed (`cannot patch "a2vm-<tenant>-watch" …
  $setElementOrder`), as v0.22.0 did. It is now set once; a test checks no container gives a name
  twice.
- **Pipeline**: `A2VM_K8S_SUSPEND` (`true`) keeps the daily CronJob suspended from one deployment to
  the next: the watch team's tenant has nothing to scan, and a `kubectl patch` was undone by the next
  deployment.
- **Shared intelligence service**: no log line per HTTP request it makes (one per CVE record).
- **Radar**: each passage logs the events it follows and how far the best are from the thresholds
  (`radar: N events in 14 days, alert at 4 (urgent 7); best: …`).
- **Operator's manual** (`docs/operations.md`) brought from v0.18.1 to this version: dispatch, the
  shared service and the radar, deploying again, the runner of the external scan, the failures met.

**Upgrade**: just before moving a tenant, delete its watch CronJob, which the deployment recreates
(the one of v0.22.0 still has the duplicate, and the upgrade would fail on it):
`kubectl -n a2vm-<tenant> delete cronjob a2vm-<tenant>-watch`. Then move `ref` and `A2VM_REF` to
`v0.22.1` and push. For the watch team's tenant, set the variable `A2VM_K8S_SUSPEND` to `true`
first. No database change.

## v0.22.0 — 2026-11-05

The shared intelligence service and the radar of the watch team (HLD D17).

- **Shared intelligence service** (`via intel-serve`, contract `intel.v1.yaml`, in the watch team's
  namespace `a2vm-via`): the records collected and enriched once for every tenant (CVE record, KEV,
  EPSS, GTI when enabled); `via collect` asks it for them when `A2VM_INTEL_URL` is set, and reads the
  sources itself when it cannot answer (said in the log). Each tenant's watch sends the technologies
  it watches (declared products and watchlist) at most twice a day; the service keeps them 48 hours
  without who sent them. One read token for the tenants (`A2VM_INTEL_TOKEN`, a group variable).
- **Radar of the watch team** (`alerts.mode: radar`, tenant `via`): the items of every source gathered
  into events (a shared CVE, titles sharing most of their words, a new CVE on the product of an event
  without one), zero-days before their CVE included; a deterministic magnitude (weight of the strongest
  source, markers in English and French: exploited in the wild, zero-day, without authentication,
  remote code execution, proof of concept; independent sources); alerts at 4 (info) and 7 (urgent),
  again when it rises and when its CVE appears. The sheet has the usual headings, the magnitude and
  every source. Research and news sources for the radar only (`radar_only`, disabled until checked).
- **To the clients**: a radar alert validated by the team is published to the shared service; every
  client's watch reads its feed (source `a2vm-intel`) and matches each event with its own assets,
  urgent when the radar said so. The radar never knows who has what.
- **GTI as discovery** (optional, off by default): the radar searches the vulnerabilities exploited,
  tagged zero-day or rated critical (source `gti-radar`); the shared service searches the
  technologies watched every 6 hours and puts the new ones in the feed with GTI's facts only.
- **Teams**: every alert drafted can also be posted to the analysts' Teams channel (an Adaptive
  Card with a button to the review page; the webhook's address in `A2VM_TEAMS_WEBHOOK`, never logged).
- Chart: `intel.url` (every tenant), `intel.serve.*` (the watch team), keys `intel-token`,
  `intel-radar-token`, `teams-webhook` of the tenant's secret; the deployment job makes them.
- Roadmap: the respect of the SLA measured on when a fix happened becomes a consolidation release (v0.22.2 since v0.22.1).

**Upgrade**: move `ref` and `A2VM_REF` to `v0.22.0` and push; nothing changes until the group has
`A2VM_INTEL_URL`. To use the radar and the shared service, follow `docs/radar.md`: the project `via`
(`A2VM_INTEL_SERVE=true`, its profile in radar mode, its review page), then the group variables
`A2VM_INTEL_TOKEN` and `A2VM_INTEL_URL`, then a deployment of every tenant. GTI and Teams are optional.

## v0.21.0 — 2026-11-04

Priorities and SLA per client, within the levels (HLD D19).

- BOD 26-04 stays the default SLA. A client may set its own priorities (free names: P0..Pn, Q0...) and
  their delays in its profile, section `sla` of `client.yaml`: rules of which the first that matches a
  decision applies, on its level, KEV, exposure, zone, EPSS, CVSS and the fields of its asset's CMDB
  item (criticality, class, status, organization, type); delays in calendar days (24/7) or business
  days (weekends, public holidays `FR` and the client's own days left out), in the client's time zone,
  for the client or per rule. ACT, ATTEND and TRACK do not change: a priority sorts a decision, it
  never changes it. The section is checked by the job `validate` (`docs/sla.md`).
- A delay starts on the day verdict puts the decision into its priority, kept in the tenant's
  database: a priority that goes up gets a new delay from the change, never beyond the due date
  already set; one that goes down keeps the due date announced. The daily run on Kubernetes reads that
  state before the triage (`verdict sla-state`, `GET sla-state` of `verdict.v1`, the publish token)
  and gives it to `verdict run --sla-state`; without it (GitLab pipeline mode, decision service not
  reached), the delays start at the first observation and the decisions and the report say so. The
  decisions open at the upgrade start from the day they got their level.
- Each decision records its priority, the rule applied, the start and its source, its SLA due date
  and the BOD 26-04 due date beside it (`sla` in `triage.json`; library `a2vm.sla`, owned by pillar
  3; deterministic, no LLM).
- Where it shows: `triage.csv` (`priority`, `sla_due`, `bod_due`); the daily report and the run page
  (section "Priorities and SLA", a column priority in the ACT and ATTEND tables); `verdict.v1`
  (`priority`, `priority_rank`, `sla_due` on each decision, filters `priority`, `sla_overdue`,
  `sla_due_before`, sorts `priority`, `sla_due`, `summary.sla`, `lifecycle.sla` and `priorities`); the
  chat (the same filters, the priorities in the summary, the CSV export, the explanation of the Word
  and PowerPoint documents); the reporting dataset and database, schema 5 (priority, SLA due date,
  `sla_status`, `deadline`, `within_sla`, SLA counts of each run); a new dashboard `sla` (priorities
  and SLA, its French and RSSI versions) and the priority of the findings fixed in `remediation`; the
  tickets (title `[A2VM ACT P1] …`, the SLA due date as the ticket's due date, the BOD one beside it,
  iTop impact and urgency per priority with `priorities` in the target of `dispatch.yaml`). The page
  of the requests accepts `priority` and `sla_overdue`.
- `tests/test_v0203.py`: the test of `db grant --password-file` is skipped without a disposable
  PostgreSQL, as the other database tests.

**Upgrade**: move `ref` and `A2VM_REF` to `v0.21.0` and push. Run `verdict db init` once on each
reporting database (schema 5, `docs/reporting.md`; a portal on Kubernetes does it at its upgrade),
then import the dashboard `sla` on a portal set up by hand. The tenant's database takes its
migration at the start of the decision service. A client with an SLA: add the section `sla` to its
`client.yaml` (`docs/sla.md`); without it, nothing changes.

## v0.20.3 — 2026-11-04

Several portals, and a portal on Kubernetes (D13 revised).

- A run publishes into several reporting databases: `A2VM_REPORTING_DSN` and each
  `A2VM_REPORTING_DSN_<NAME>` (with `A2VM_REPORTING_CA_<NAME>`), e.g. the operator's portal and one at
  the client; one that fails does not stop the others (exit 3, a warning). On Kubernetes
  `deploy-k8s` copies them into the tenant's Secret (`reporting-dsn-<name>`).
- Chart `deploy/charts/a2vm-portal`: the reporting database (CloudNativePG, writer `a2vm_writer`) and
  Grafana on Kubernetes; the data source and the dashboards of the version provisioned (the RSSI
  versions with the page's address when `dashboards.dispatchUrl` is set), no import by hand; a job
  runs `verdict db init` and gives Grafana its reading role after each install and upgrade; sign-in
  with the identity provider (`viewers`, `admins`); NetworkPolicies; an optional LoadBalancer for
  publishers outside the cluster.
- `verdict db grant --password-file`: a password kept elsewhere (a Secret) instead of a new one.
- HLD D13 revised: portals wherever their readers want them, several possible.

**Upgrade**: move `ref` and `A2VM_REF` to `v0.20.3` and push; nothing else changes for a tenant.
For a portal on Kubernetes or another portal: `docs/reporting.md`.

## v0.20.2 — 2026-11-03

The page of the requests for remediation answers on large selections.

- A selection of thousands of decisions (an asset with many findings, every ACT) was read 200 at a
  time from the decision service and outlasted oauth2-proxy's 30 seconds: the page answered 502.
  `GET decisions` accepts pages of up to 2000 (`verdict.v1`, added only; 200 elsewhere), which the
  dispatch service reads, and the proxy of the page waits up to 120 seconds
  (`dispatch.page.proxy.timeoutSeconds`). A client gone before the answer is one line in the log.

**Upgrade**: move `ref` and `A2VM_REF` to `v0.20.2` and push; no database change, no dashboard to
import again.

## v0.20.1 — 2026-11-03

Fixes of v0.20.0.

- The dispatch service reaches the tenant's database: its pods were missing from the
  NetworkPolicy of the CloudNativePG cluster, so the service stopped at start (connection timeout)
  and the page of the requests answered 502.
- `A2VM_CHAT_MAX_CHARS`: the longest answer of a tool of the chat, per tenant (default 8000
  characters, about 2,000 tokens; 4000 for a model with a 16k context, which a long conversation
  fills with the tools' answers).
- `docs/dispatch.md`: the address of the page asked at the import of the RSSI dashboards, and how to
  change it afterwards (the constant `dispatch_url`).

**Upgrade**: move `ref` and `A2VM_REF` to `v0.20.1` and push; no database change.

## v0.20.0 — 2026-11-03

Pillar 4 starts: remediation tickets in the ITSM, sent by the tenant's rules or asked for from a
dashboard, and followed until a scan confirms the fix.

- New package and command `dispatch` (pillar 4), image `dispatch`, LLD dispatch-capitalization,
  operating guide `docs/dispatch.md`. The placeholder `remediate/` is removed.
- Tickets: one per asset and fix (`<package> <fixed version>` reported by the scanners), each
  decision in one ticket; the decisions without a known fix of an asset make one ticket. Text from
  templates (no LLM): asset, fix, level, BOD 26-04 due date, the CVEs; linked to the CMDB item of the
  asset (v0.19.0).
- The tenant's rules in `dispatch.yaml` (`dispatch.schema.json`, checked by `validate`): the
  targets (iTop first), what leaves by itself after each run (`automatic`: none, act, act-attend),
  zones left out, what a person may ask; `mode: dry-run` (default) proposes and records, `live`
  sends. No credential in it: `A2VM_DISPATCH_<TARGET>_PASSWORD` (and `_CA`).
- Dispatch service `dispatch serve` (API `dispatch.v1`: process a run, tickets, requests), the
  tickets in the tenant's PostgreSQL (schema `dispatch`) or on its volume; the daily run ends with a
  step `dispatch`. Follow-up: the fixes a scan confirmed are written into the ticket, a ticket with
  none left is resolved, a ticket closed while a scan still sees a vulnerability is reopened; A2VM
  never takes the tool's word for a fix.
- iTop connector: `UserRequest` from a Person (`caller`), optionally to a Team, impact and urgency
  from the level, linked to the CMDB item; comments in the public log; resolve and reopen.
- Requests for remediation (D18): the RSSI versions of the dashboards `remediation` and
  `coverage` (`verdict grafana dashboard NAME --rssi`) link each asset, and every ACT, to a page of
  the dispatch service behind oauth2-proxy, for the groups `A2VM_OIDC_REMEDIATORS`: it shows the
  tickets of the selection, sends them on confirmation (anti-forgery token, same origin), never a
  duplicate, and records who asked.
- Decision service: the decision items carry their `fixes` (`verdict.v1`, added only).
- HLD: D12 names pillar 4; chapter 40 and §6 (contracts `dispatch.v1.yaml`, `dispatch.schema.json`).

**Upgrade**: nothing changes for a tenant without `dispatch.yaml`; move `ref` and `A2VM_REF` to
`v0.20.0`. To use it (`docs/dispatch.md`): in iTop a Person `A2VM` and an account for A2VM; in the
tenant project `dispatch.yaml` in `mode: dry-run`, `A2VM_DISPATCH_<TARGET>_PASSWORD`, and for the
page `A2VM_DISPATCH_HOST`, `A2VM_OIDC_REMEDIATORS` and its redirect URI in Keycloak; import the RSSI
dashboards. No change of the reporting database.

## v0.19.1 — 2026-11-03

The cloud scanner keeps its disk free; two decisions recorded.

- Cloud scanner (`deploy/scanner`): the volume is 90 GB by default (60 GB filled up with the CI
  jobs' images). Each night after the feed update, `cleanup.sh` removes the jobs' stopped
  containers, the images no container has used for 3 days, the runner's cache volumes no container
  uses, the system journal above 200 MB and the package cache; Greenbone's containers, images and
  volumes are never touched. `status.sh` shows the free space and warns under 15 %.
- A changed cloud-init template no longer touches a running scanner (`ignore_changes` on its user
  data): `update-scripts.py` writes the new scripts on it, its secrets and `scanner.env` kept.
- HLD: D17, the vulnerability knowledge shared by every tenant and the watch kept per tenant
  (v0.21.0); D18, the dashboards link to the platform, which acts (requests for remediation in
  v0.20.0). Roadmap updated.

**Upgrade**: nothing for the tenants (they may move `ref` and `A2VM_REF` to `v0.19.1`; no
database change). On a running cloud scanner: `python3 deploy/scanner/update-scripts.py | ssh
root@<scanner> bash`; `terraform plan` then shows no replacement.

## v0.19.0 — 2026-11-02

The tenant's CMDB (iTop) read by A2VM, and the scan coverage of every host against it.

- CMDB as a detection source (`cmdb`, pillar 2): a connector `type: itop` of the collector reads
  every physical and virtual device of iTop (`PhysicalDevice`, `VirtualDevice` and their
  subclasses) over the REST API, `core/get` only: A2VM never writes to the CMDB. Each item with a
  name becomes a host observation with its addresses (management IP, interfaces) and its item
  (class, key, status, criticality, organisation, type). `detect cmdb fetch` for a test.
- Asset context (pillar 3): the CMDB comes after a declaration of the profile and before its
  rules. Business criticality high, medium, low → Mission Prevalence essential, support, minimal;
  owner from the item's first contact, else its organisation. The CMDB is not a scan: it is never
  one of an asset's `scans`.
- Scan coverage of each host (`coverage.json`, `triage.json` `coverage`): `not-in-cmdb`,
  `retired-but-alive`, `not-expected`, `not-scannable`, `never-scanned`, `stale`, `partial`,
  `covered`, against the means of detection its CMDB class expects (profile `coverage:`; defaults:
  servers, virtual machines, hypervisors `openvas` and `trivy|dnf-updateinfo`, PCs `edr`, every
  other class `openvas`; `stale_days` 7). Without a CMDB, every host is judged as in production.
- Decision service: `GET …/coverage` (filters `state`, `gaps`, `class`, `q`), the coverage in the
  summary, the item and coverage state on each asset (`verdict.v1`, added only). Chat tool
  `list_coverage`.
- Reporting database, schema version 4: table `coverage`, views `coverage_facts` and
  `latest_coverage`, coverage totals per run, the item of each asset. Grafana dashboard `coverage`
  (and its French version): one row per host with its class, status, criticality, coverage, the
  means missing and the last date each means saw it.
- `detect cmdb export triage.json --organization <org>`: the hosts scanned but not in the CMDB as
  a CSV for the CSV import of iTop, checked and imported by a person.
- iTop extension `deploy/itop/a2vm-iot-device` (1.0.1): class `IoTDevice` for the connected
  objects with an address (cameras, TVs, media players, energy meters, sensors).
- `docs/cmdb.md` (new), `docs/collectors.md`, `docs/reporting.md`, `docs/operations.md`; LLD
  detection §3.5, triage §5.2, §13, §14.3, §14.6, §15.4, §16.1; HLD chapters 20, 30, roadmap
  (v0.20.0: the dispatch channels, after the CMDB).

**Upgrade**: run `verdict db init` once on the reporting database (schema version 4,
`docs/reporting.md`), then move `ref` and `A2VM_REF` to `v0.19.0` and push; pull the new `detect`
image on the collectors. For the CMDB (`docs/cmdb.md`): a read-only account in iTop, a connector
`itop` on the collector and its timer, the source `cmdb` in `collectors.yaml`. Import the
dashboard `verdict grafana dashboard coverage` (and `--language fr`). Without a CMDB nothing else
changes: the coverage judges every host as in production.

## v0.18.3 — 2026-11-02

Fixes of the cloud scanner found at its first deployment.

- `deploy/scanner`: `status.sh` showed the runner's authentication token. It filtered the token out
  of the runner's own listing, but colour codes around `Token=` defeated the filter. The scripts no
  longer call that listing: they read the registration in `config.toml` and show only its name and
  URL.
- `status.sh` waits 20 s at most for each gvmd query (gvmd holds its lock while it loads the feeds,
  and the script seemed stuck); `gvm-users.sh` prints gvmd's messages only when it fails;
  `register-runner.sh` removes locally a registration already deleted in GitLab (a revoked token).
- `deploy/scanner/README.md`: reading the token without echo (zsh and bash), what to do when a
  token was shown, `ca.pem` not needed with a public certificate on the reverse proxy.

**Upgrade**: move `ref` and `A2VM_REF` to `v0.18.3` and push (nothing changes in the pipelines).
On a scanner built with v0.18.2, rebuild it, or copy the four scripts of `cloud-init.yaml.tftpl`
(`lib.sh`, `gvm-users.sh`, `register-runner.sh`, `status.sh`) to `/opt/a2vm-scanner`. If its
token was shown, delete the runner in GitLab and register a new one (README, "Operate").

## v0.18.2 — 2026-11-02

The cloud scanner deployed by Terraform; OpenVAS collections that survive a silent gvmd; a journal
line per target.

- `deploy/scanner`: Terraform (Scaleway) and cloud-init of the cloud scanner of the external
  projects: Ubuntu 24.04, Greenbone Community Edition in containers with a daily feed update
  (systemd timer), GitLab Runner with the Docker executor and the gvmd socket mounted in its jobs.
  SSH is the only port open inbound. The GMP account `vulnops` (role User) and the web admin's
  password are generated on the instance; the runner gives the GMP account to the jobs, so the
  external project needs no `A2VM_GVM_*` variable. The runner's token is sent over SSH to
  `register-runner.sh` on its standard input, never through Terraform or its state.
  `status.sh` shows the containers, the feeds, the accounts and the runner.
- OpenVAS: `gmp_timeout_seconds` (300) and `gmp_reconnects` (3) in the `openvas` section of
  `targets.yaml`. When gvmd does not answer a read or an idempotent command in time (feed loading,
  large report), the collection opens a new, signed-in connection and makes the same call, up to
  `gmp_reconnects` times for the whole scan. A scan start without an answer is never sent twice,
  and a refusal of gvmd is not retried. Before, one silent answer of 300 s failed the collection
  ("timed out") while gvmd went on scanning.
- Collector agent and `collect` job: one line per target as it ends (`ok` with its findings, or
  `FAIL` with the reason, and the time taken), and a line when each connector starts and ends.
- `docs/openvas.md` §4 and §5, `docs/collectors.md` §3, `docs/operations.md` (known failures),
  LLD detection §3.2, §6, §8.1; HLD roadmap and building blocks.

**Upgrade**: move `ref` and `A2VM_REF` to `v0.18.2` and push; on a collector, pull the new `detect`
image (`docs/operations.md` §5). Nothing else is needed: the new keys of `openvas` have defaults.
For a cloud scanner installed by hand, `deploy/scanner/README.md` ("Moving from a scanner
installed by hand").

## v0.18.1 — 2026-10-31

An asset patched clean stays known; a fix is told from a scan that did not run; remediation KPIs.

- Assets stage: each asset carries `scans`, the latest observation of each source, a scan with no
  finding included (`vulnops.assets/1`, added). `triage.json` lists every asset of the run, a finding
  or not (`a2vm.triage/1`, `assets`, added).
- Decision service and chat: `GET …/assets` and `GET …/assets/{asset}` show every asset of the run;
  an asset with no finding has zero counts and its scans (an asset patched clean was "not in the
  perimeter" before). The summary counts all assets and `assets_with_findings`.
- With the tenant's database: a finding absent from the newest run is closed (fixed) only when its
  asset was scanned again by a source that had seen it, after the finding's last observation;
  otherwise it is `unverified` (scan failed, host off) and opens again with the next run that sees
  it. `GET …/findings/unverified`, `state` and `unverified_since` in `lifecycle` (`verdict.v1`,
  added); chat tool `list_unverified_findings`.
- Reporting database, schema version 3: every asset of a run with its scans, the last observation
  of each finding per source, views `run_pairs`, `finding_closures` (fixed or unverified, days open,
  on time) and `latest_asset_scans`. Grafana dashboard `remediation` (and its French version): fixed
  findings, mean days to fix an ACT, share fixed within the BOD 26-04 due date, gone without a new
  scan, assets not scanned for 7 days, reopened, per day and per level.
- Fix: the French versions of the per-asset and per-CVE dashboards named the English column of
  their bar chart (`xField`): the chart showed no bar.
- Chat: the instructions tell an asset scanned clean from one not scanned, and keep the whole
  answer in the language of the question (a model mixed in another script).
- `docs/operations.md`: operator's manual (where each part runs, usual actions, checks, known
  failures and remedies, upgrades, stopping the cluster).
- HLD roadmap: v0.18.2 (automated cloud scanner, to confirm); v0.19.0 renamed "dispatch channels:
  mail, ITSM, SIRP": remediation tickets in the ITSM (iTop first, then ServiceNow) and, on a
  suspected compromise only, alerts in TheHive (a SIRP, not an ITSM), two flows side by side;
  v0.20.0 the iTop CMDB connector. HLD chapter 40.
- LLD triage §12, §13, §14.4, §15; `docs/reporting.md`.

**Upgrade**: run `verdict db init` once on the reporting database (schema version 3,
`docs/reporting.md`), then move `ref` and `A2VM_REF` to `v0.18.1` and push. Import the dashboard
`verdict grafana dashboard remediation` (and `--language fr`), and import again the French
`assets` and `cves` dashboards.

## v0.18.0 — 2026-10-31

The tenant's PostgreSQL behind the watch, detection and decision services (HLD D15).

- `A2VM_DATABASE=true` on a tenant project: `deploy-k8s` gives the tenant a CloudNativePG cluster in
  its namespace (`a2vm-<tenant>-db`: database and role `app`, no superuser) and `via serve`,
  `detect serve` and `verdict serve` keep their data there instead of their volumes. The operator is
  installed once per Kubernetes cluster (`deploy/cnpg/README.md`); without it the job stops and says
  so. Without the variable nothing changes.
- `a2vm.db`: connection from a file (`A2VM_DB_DSN_FILE`, the cluster's secret) verified against the
  cluster's CA (`A2VM_DB_CA`, `verify-full`), a schema per pillar (`via`, `detect`, `verdict`) created
  at start under an advisory lock, row-level security per tenant on every table (owner included).
- Services on the database: no volume, rolling update, `database.serviceReplicas` replicas; their
  NetworkPolicies open the database (5432) and the DNS only; the database's lets in the three
  services and the operator.
- Decision service: the life of each finding across runs (opened, last seen, closed, reopened, levels).
  `GET …/findings/closed` (findings fixed or no longer detected since a day) and `lifecycle` in
  `GET …/decisions/{id}` (contract `verdict.v1`, added only); chat tool `list_closed_findings`.
- Tests: the tests of the three services run on their files and on PostgreSQL.
- LLD triage §15.8, detection §8.7, intelligence §3.7; HLD roadmap and D15 step 3;
  `docs/kubernetes.md` §5.

**Upgrade**: move `ref` and `A2VM_REF` to `v0.18.0` and push: the services stay on their volumes.
For the database: install the operator once (`deploy/cnpg/README.md`), set `A2VM_DATABASE=true` on
the project and push. The services start empty (what the volumes held is not moved); delete the old
claims (`a2vm-<tenant>-watch`, `-detections`, `-runs`) by hand once satisfied.

## v0.17.3 — 2026-10-31

The rest of A2VM in English (HLD D16), with French labels for the tenants that want them.

- Decisions: the rationale (template and LLM prompt), the reasons of the policy, the review reasons
  (exploitation source, GTI, CVSS heuristic, LLM, fuzzy product match, generic OpenVAS test) and the
  assumptions are written in English. Runs made before keep their texts.
- Client profile: `client.language` (`en` by default, `fr`). The daily report (`report.md`), the HTML
  dashboard and the chat's Word, PowerPoint and CSV documents take their labels from the catalogue
  `verdict.i18n` in that language; the texts of the decisions stay in English, as validated.
- `triage.json` (`a2vm.triage/1`) carries `client.language`; the decision service gives it in the
  `run` of its answers (`verdict.v1`, `RunRef.language`). Fields added only.
- Grafana: a French version of each dashboard (`<name>.fr.json`, uid `<uid>-fr`), built by code from
  the English one; `verdict grafana dashboard NAME --language fr`.
- Watch sources named in English (e.g. `CERT-FR — alerts`); the count of consecutive failures of a
  renamed source starts again from zero.
- LLD triage §2.5, §13.3, §15.2, §16.6; HLD D16, chapter 30 and roadmap; `docs/reporting.md`.

**Upgrade**: move `ref` and `A2VM_REF` to `v0.17.3` and push. For French deliverables, add
`language: fr` under `client:` in `client.yaml`. For French Grafana dashboards, import
`verdict grafana dashboard NAME --language fr` once per dashboard (they sit next to the English ones).

## v0.17.2 — 2026-10-31

Fix of the chat with the analysts' sign-in.

- Chat: `BYPASS_MODEL_ACCESS_CONTROL=true`. An analyst signed in through the provider (role `user`)
  saw no model since v0.17.0: Open WebUI shows a user only the models granted to them; the tenant's
  model is the only one configured. Meant for v0.17.1, tagged without it.

**Upgrade**: move `ref` and `A2VM_REF` to `v0.17.2` and push.

## v0.17.1 — 2026-10-30

English reference and translations of the alerts (HLD D16).

- The watch writes the alert sheet in English: headings and labels from a catalogue per language
  (`via.alert.i18n`: English, French), the title, main impact and description by the LLM in English;
  the analysts' mail and the review page are in English.
- `contacts.yaml`: `language` per contact (ISO 639-1, default `en`).
- Review page: a validator enriches the English reference, chooses the recipients (with their
  language), checks and corrects the translation made for each language, then validates. Enriching
  the reference outdates its translations. Status `translating`; events `translation-requested`,
  `translated`, `translation-failed`, `translation-edited`.
- The sender translates with the tenant's LLM (`via.alert.translate`): same structure, every CVE id
  and URL kept, no version, score or CVE id added, headings and table header from the catalogue;
  refused otherwise, with the reason, and a validator can write the translation. It mails each
  language its validated version, with its Word file in that language: templates
  `templates/alert.<lang>.docx` (else the client's `templates/alert.docx`, else the neutral template
  of the language: `alert.en.docx`, `alert.fr.docx`).
- `a2vm.ssvc.remediation_delay` in English by default (`lang="fr"` for French).
- Contract `via.v1`: the translations' calls, the new status and events (added only).
- LLD intelligence §3.5 and §3.9, HLD D16 and chapter 10, `docs/alerts.md`, `docs/alert-word.md`,
  `docs/sign-in.md`.

**Upgrade**: move `ref` and `A2VM_REF` to `v0.17.1`. The sheets are now in English: give
`language: fr` to the contacts who read French, and, for a French Word layout, name the client's
template `templates/alert.fr.docx` (a `templates/alert.docx` serves every language). Sending through
GitLab (`send-alerts`) sends the English reference to everyone.

## v0.17.0 — 2026-10-30

The analysts sign in with the tenant's identity provider; the alerts are validated on a page, no
longer in GitLab.

- Sign-in (OIDC; Keycloak described in `docs/sign-in.md`, any provider with discovery): the chat
  (Open WebUI: role from the groups claim, members of the readers' and validators' groups only,
  optional admins' group, no account joined by e-mail, PKCE) and the review page.
- Review page of the alerts on `via serve` (port 8081), behind oauth2-proxy v7.15.5 (allowed
  groups, PKCE, cookie key made by `deploy-k8s`); reached from the proxy only. Readers read; a
  validator corrects the sheet (no CVE the alert does not concern), validates it or dismisses it.
  Forms signed per analyst and alert, same origin only, no script on the page. Journal events
  `edited`, `validated`, `dismissed` with `by`; statuses `validated` and `dismissed`.
- Sender (`via service send --validated --every 30`, one replica): mails the validated alerts with
  their corrected sheet, once; a failure waits for a new validation. `via serve` and the page hold
  no mail secret and no Kubernetes right.
- The analysts' mail links to the alert on the page (`A2VM_REVIEW_URL`); without the page, to the
  prefilled pipeline as in v0.16.0.
- Contract `via.v1`: `GET …/alerts/{alert}/edit`, the new statuses and events (fields added).
- Chat: `get_alert` gives the corrected sheet, `list_alerts` the new statuses.
- `deploy-k8s`: `A2VM_OIDC_*` and `A2VM_ALERTS_HOST` (`deploy/chat/sign_in_values.py`), keys
  `oidc-client-secret`, `oidc-ca`, `oidc-cookie-secret`, `review-key` in the Secret.
- `docs/sign-in.md`; LLD intelligence §3.8, LLD triage §16.4 (the Open WebUI settings of the
  sign-in), HLD chapter 10 and D15, `docs/kubernetes.md`, `docs/chat.md`, `docs/alerts.md`.

**Upgrade**: move `ref` and `A2VM_REF` to `v0.17.0`; nothing changes without `A2VM_OIDC_ISSUER`.
To sign in with the provider: create the client (`docs/sign-in.md` §1), set the `A2VM_OIDC_*`
variables and, with `A2VM_RUN_MODE: kubernetes`, `A2VM_ALERTS_HOST`, then push.

## v0.16.2 — 2026-10-30

The watch runs with via and a2vm only; the interfaces between pillars are documented and checked.

- The matching of declared assets (`detect inventory`'s code) is `a2vm.declared`, with
  `a2vm.matching` and `a2vm.versions`; the CISA SSVC tables and the BOD 26-04 delay are
  `a2vm.ssvc` (data files in `a2vm/src/a2vm/data/`). Owned by pillars 2 and 3, run by the watch
  too. The extension points `a2vm.extensions` (`a2vm.asset_matcher`, `a2vm.remediation_timeline`)
  are removed, and each image holds one pillar again: the via image no longer carries detect and
  verdict.
- The watch's recommended delay takes Automatable and Technical Impact from the CISA ADP, else the
  CVSS vector, else `policy.unknown_inputs` (no LLM estimate in the watch; the triage still makes
  one).
- A test runs the watch with detect and verdict absent, as in its image.
- Each LLD has a §1.1 *Interfaces with the other pillars* (provided, consumed, contract, access,
  behaviour when the other side is missing) and HLD §6 a table of every interface;
  `tests/test_interfaces.py` checks that every JSON Schema and OpenAPI file is in both. Schema ids
  named as written (`vulnops.records/1`, `vulnops.detection/1`). D12 reworded.
- Roadmap: sign-in through the tenant's identity provider (OIDC) with the review page of the
  alerts in v0.17.0, PostgreSQL in v0.18.0.

**Upgrade**: move `ref` and `A2VM_REF` to `v0.16.2` and push; nothing else.

## v0.16.1 — 2026-10-30

Fix of the watch on Kubernetes.

- The via image now also holds detect and verdict. The watch matches the alerts to the client's
  assets with detect (`a2vm.asset_matcher`) and dates their remediation with verdict
  (`a2vm.remediation_timeline`); without them, every passage after the baseline stopped with
  `no installed pillar offers a2vm.asset_matcher (install detect)`. The image build checks both
  are there.
- LLD intelligence §3.7.

**Upgrade**: move `ref` and `A2VM_REF` to `v0.16.1` and push. A tenant in `A2VM_RUN_MODE:
kubernetes` loses no alert: the failed passages kept the state, the first passage with v0.16.1
sees every item since the baseline.

## v0.16.0 — 2026-10-29

The watch on Kubernetes: a tenant no longer needs GitLab to run, only to deploy and validate.

- `A2VM_RUN_MODE` in the tenant's `.gitlab-ci.yml`: `gitlab` (default, as before) or `kubernetes`,
  where the scheduled pipelines no longer run the daily jobs nor the watch, and `deploy-k8s`
  deploys the watch beside the daily run.
- `via serve`: the watch service of the tenant (contract `via.v1`), the only writer of the watch's
  state, the last daily inventory, the alerts with their sheets and their journal; roles `run`
  (the tenant's jobs) and `read` (the chat's tools); sends nothing.
- The watch as a CronJob every 10 minutes (`via service watch`): state and inventory from the
  service, the same `via watch`, alerts, events and new state back. The daily run pushes its
  inventory at a new step `inventory` (`via service push-inventory`).
- Validation: the analysts' mail links to a prefilled *Run pipeline* (`A2VM_JOB=send`,
  `A2VM_SEND_ONLY=<alert id>`); the job `send-alerts-k8s` starts a send Job in the namespace
  (`via service send`, the same `via send`, the edits of the branch), which journals what it sent;
  an alert is never sent twice by mistake.
- Chat: `list_alerts` and `get_alert` read the watch service.
- `deploy-k8s`: run and read tokens of the watch service (Secret keys `via-run-token`,
  `via-read-token`, digests in `a2vm-via`), `contacts.yaml`, `watch-sources.yaml`, the Word
  template (ConfigMap `a2vm-alert-template`), the mail settings (`smtp-password`,
  `graph-client-secret` in the Secret, the others as settings).
- LLD intelligence §3.7, HLD chapter 10 and D15 migration, `docs/kubernetes.md` §4,
  `docs/alerts.md`, `docs/chat.md`.

**Upgrade**: nothing changes with `A2VM_RUN_MODE: gitlab`. To move a tenant: set
`A2VM_RUN_MODE: kubernetes` in its `.gitlab-ci.yml` and push; its first watch passage records the
baseline. A profile with `alerts.attach: [pdf]` keeps the GitLab mode (no LibreOffice in the via image).

## v0.15.2 — 2026-10-28

The analysts' daily questions in the chat.

- What changed: `GET changes` on the decision service and the tool `what_changed`: decisions new,
  gone or at another level since the run before (or a given run), each with why, from the facts of
  both runs (first detected by a source, CVE published or updated, added to KEV, EPSS, exposure,
  SSVC inputs).
- Dates: the records keep `updated` (`dateUpdated`) and `epss_date`; every decision carries
  `cve_published`, `cve_updated`, `kev_date_added`, `kev_due_date`, `epss_date` (fields added to
  `a2vm.vulnerability_records/1` and `a2vm.triage/1`); lists show `first_seen` and `cve_updated`.
- Fix plan: `GET assets/{asset}/fixes` and the tool `get_fix_plan`: the decisions of an asset
  grouped by the fix that clears them, the one that clears most ACT first.
- Due dates: filters `due_before` and `overdue` on the decisions (and the documents).
- Concerned or not: `cves/{cve}` says `concerned`, lists the assets that have the product outside
  the vulnerable range (`not_affected`), and a 404 says no asset is concerned.
- Instructions of the model: when no tool answers, say so, never guess causes, dates or figures.
- Contract `verdict.v1` (two calls, two filters), LLD triage §15 and §16.1, LLD intelligence §2.3,
  HLD §6, `docs/chat.md` §8.

**Upgrade**: move the tenant to v0.15.2 and push. The dates appear with the next daily run;
`what_changed` answers once the decision service holds two runs.

## v0.15.1 — 2026-10-28

The analysts' chat, after its first use on a tenant.

- Assets found as people name them: by id (`host:web01.example.org`), host name
  (`web01.example.org`) or short name (`web01`), any case, in the decision service's filter `asset`
  and in `assets/{asset}`. The tool server decodes the path parameters the chat encodes (an asset id
  with `:` or `/` was refused).
- Documents: `export_decisions` builds a Word (A4 landscape), PowerPoint (16:9) or CSV document from
  the data (run, filters, counts, table, explanation of the most urgent decisions); the chat answers
  a download link on its own address, valid one hour (`/a2vm/exports/…`, routed to the tool server,
  token never logged). verdict depends on `python-docx` and `python-pptx`.
- Retention: a second container of the chat's pod (`verdict chat-retention`) deletes every hour the
  chats unchanged for `A2VM_CHAT_RETENTION_DAYS` days (default 30, 0 keeps them), as Open WebUI
  deletes a chat.
- Instructions of the model: look an asset up with `list_assets` before saying it has nothing; the
  only link allowed is a document's; every answer ends with `Source : run <id> du <date>`.
- LLD triage §15.4 and §16 (16.6 documents, 16.7 retention), `docs/chat.md` §7.

**Upgrade**: move the tenant to v0.15.1 and push; nothing else (`A2VM_CHAT_RETENTION_DAYS` to keep
chats longer than 30 days). Chats older than 30 days are deleted within the hour after the upgrade.

## v0.15.0 — 2026-10-28

Conversational search for analysts (HLD §8), all in the tenant's namespace; the model stays on the
tenant's approved LLM endpoints outside the cluster.

- `verdict tools`: read-only OpenAPI tool server on the decision service for the model of the
  chat: run summary, decisions with filters, one decision explained, one CVE, assets, runs. Answers
  of about 2,000 tokens at most that name their run; vendor links and images removed. It holds the
  decision service's read token; the chat has a token of its own (LLD triage §16).
- Chart: `chat.enabled` deploys Open WebUI (v0.12.4) and the tool server, configured from the
  values only: the tenant's model and endpoints only, no web search, no code execution, no file
  upload, offline, Content-Security-Policy, sign-up closed (first admin from the Secret),
  NetworkPolicies to the tool server, the LLM endpoints and the DNS only.
- `deploy-k8s`: with `A2VM_CHAT_HOST`, makes the chat's secrets once (Secret keys
  `chat-secret-key`, `chat-admin-password`, `chat-tools-token`; digest in the Secret `a2vm-chat`)
  and its values (`deploy/chat/chat_values.py`: endpoints resolved for the NetworkPolicy).
- Several LLM endpoints per tenant: `A2VM_LLM_BASE_URL` (or `llm.base_url`) takes a comma-separated
  list. The daily run moves to the next endpoint when one is down and stays there; the chat goes
  through an LLM gateway in the namespace (nginx: round robin, a failed endpoint left out and the
  request sent to the next), since Open WebUI uses one endpoint per model.
- Decision service (v0.14.0 follow-ups): successful probes no longer logged (also `detect serve`),
  memory request and limit by default (256 Mi, 1 Gi), the read command of `docs/kubernetes.md`
  mounts the token instead of passing it on the command line.
- `docs/chat.md`: deployment, first sign-in, checks, several endpoints, what is closed, limits.

**Upgrade**: for the chat, serve the model with tool calling (vLLM: `--enable-auto-tool-choice
--tool-call-parser hermes`), set `A2VM_CHAT_HOST` (and `A2VM_CHAT_ALLOW`) on the tenant project
and push; then sign in as the first admin and create the analysts' accounts (`docs/chat.md` §3).
Without `A2VM_CHAT_HOST`, nothing changes.

## v0.14.0 — 2026-10-28

D15 step 3, read side first: the decision service of each tenant.

- `verdict serve`: the latest runs of the tenant (decisions with their rationale and SSVC inputs,
  assets, CVEs) behind a read API, contract `a2vm/schemas/openapi/verdict.v1.yaml`: summary,
  decisions filtered and paged, one decision in full, one CVE, assets. Runs kept as files on the
  service's volume (the last 7 by default) until PostgreSQL.
- `verdict push`: the daily run pushes its triage (`a2vm.triage/1`, new identifier of
  `triage.json`) to the service at the `publish` step, before the reporting database.
- Chart: `verdict.enabled` deploys the service (Deployment, Service, volume, NetworkPolicy: from the
  tenant's daily run and pods labelled `a2vm.io/verdict-reader=true` only, no egress); no ingress
  (read inside the cluster). A failed push is a warning: the next run pushes again.
- `deploy-k8s`: makes the publish and read tokens of the service once and keeps them (Secret keys
  `verdict-publish-token`, `verdict-read-token`), their digests in the Secret `a2vm-verdict`.
- Release notes in `CHANGELOG.md`, from v0.4.0; LLD triage §15, `docs/kubernetes.md`.

**Upgrade**: nothing to do; the service is deployed with the tenant (`A2VM_VERDICT_SERVICE=false`
to leave it out). The first daily run after the upgrade fills it.

## v0.13.3 — 2026-10-28

- Large detections (100 MB and more): a retry is answered from its idempotency key before any
  decompression or validation; the gzip body is stored as received; the agent and `detect fetch`
  wait 10 minutes (`timeout_seconds`, `--timeout-seconds`); each push logs its size and time.
- One daily run at a time on a tenant's volume: `collect` takes a lock, released at the end or
  when a step fails; a run started by hand next to another one stops.
- HLD: conversational search for analysts (§8) and the reordered roadmap.

**Upgrade**: change the image tag of the collectors' systemd unit to the new release.

## v0.13.2 — 2026-10-27

- `deploy/collector/install-collector.sh`: installs a collector on its VM (scan key, targets,
  GMP account on the scanner host, `collector.yaml`, image, systemd units), can be run again.

## v0.13.1 — 2026-10-26

- Push endpoint behind Traefik: allow-list as an `ipAllowList` Middleware
  (`A2VM_INTAKE_INGRESS_CONTROLLER=traefik`); certificate from a cert-manager issuer
  (`A2VM_INTAKE_CLUSTER_ISSUER`).
- Collector guide: OpenVAS on the collector, the two CAs, end-to-end check.

**Upgrade**: behind a LoadBalancer Service, the ingress controller needs
`externalTrafficPolicy: Local` for the allow-list to see the collectors' addresses.

## v0.13.0 — 2026-10-24

D15 step 2: collectors near the networks push to the detection service of the tenant.

- `detect serve` (API `detect.v1`), `detect agent` (connectors `targets`, `file-import`, spool),
  `detect fetch`; `detect collectors` checks `collectors.yaml` in `validate`.
- Chart: detection service, push endpoint published to the collectors' addresses only;
  `collect.mode: intake` makes the daily run read the service.
- `deploy-k8s`: token digests from `A2VM_COLLECTOR_TOKEN_<ID>`, read token of the daily run.

**Upgrade**: optional. A tenant without `collectors.yaml` is unchanged; with one, declare the
collectors, set their tokens and install them (`docs/collectors.md`).

## v0.12.1 — 2026-10-24

- Pillar images built with Buildah on a dedicated, protected build runner (shell executor,
  rootless); the tenants' runner stays unprivileged.

## v0.12.0 — 2026-10-24

D15 step 1: the daily run of a tenant on Kubernetes.

- One container image per pillar, built at every tag (`images`).
- Chart `a2vm-tenant`: the daily run as a CronJob, one container per step; deployed from the
  tenant project by `deploy-k8s` through the GitLab agent (`docs/kubernetes.md`).

## v0.11.7 — 2026-10-23

- Decision chain and the CISA Coordinator and BOD 26-04 trees drawn in the triage LLD from the
  SSVC tables; documentation published to a product project on every tag; code project path and
  runner tags as group variables; fictitious tenant `examples/demo-industrie`; `CLAUDE.md`.

## v0.11.6 — 2026-10-22

- Restitution in pillar 3 (`verdict publish`, `verdict db`, `verdict grafana`); dashboards "which
  assets to fix first" and "which CVEs to fix first"; each decision carries its CVSS rating, fix
  availability, product type and detection sources; LLDs of pillars 1 and 2.

**Upgrade**: reporting database schema version 2: `verdict db init` once (`docs/reporting.md`).

## v0.11.5 — 2026-10-22

- Reporting database (PostgreSQL) filled by a `publish` job from each run's dataset, with history
  and a reading role per tenant; Grafana dashboard; portal deployed as code (Terraform,
  cloud-init). In production GitLab holds and deploys code and configuration only (D3).

**Upgrade**: to publish, create the database (`verdict db init`) and set `A2VM_REPORTING_DSN`.

## v0.11.4 — 2026-10-21

- Exposure gaps in the report and the dataset; alert sheet as a Word file from a template per
  client, sent as Word or as a PDF; analysts edit a sheet in the client project before sending.

## v0.11.3 — 2026-10-21

- Reporting dataset (`reporting.json`); analysts choose which alerts are sent (`A2VM_SEND_ONLY`);
  alert journal and trace of the mails sent; mail test job; `validate` checks the include ref
  against `A2VM_REF`; a watch source fails only after several runs in a row; CISA advisories as
  CSAF; external detection read with a project access token.

## v0.11.2 — 2026-10-21

- External detection pulled by the tenant project and joined through `published` endpoints;
  the watch reads the last daily inventory and the alert sheet lists the assets concerned; fuzzy
  product match by the LLM is a proposal only.

## v0.11.1 — 2026-10-20

- CI/CD variables renamed `VULNOPS_*` → `A2VM_*`; client alert mails titled `[CERT Alert]`.

**Upgrade**: rename the variables; the old names are still read, with a warning.

## v0.11.0 — 2026-10-20

- Project renamed A2VM: GitLab project `vulnops/a2vm`, contract package and command `a2vm`; the
  group, CI/CD variables, exchange-file identifiers and scan accounts unchanged.

**Upgrade**: include `templates/client-pipeline.yml` from `vulnops/a2vm`.

## v0.10.0 — 2026-10-20

- Repository organised by pillar: common contract, `via`, `detect`, `verdict`, each with its own
  command; no functional change.

## v0.9.0 — 2026-10-20

- Exposure model: SSVC System Exposure values, with their source and zone.
- HLD and LLD in the repository: product strategy, one chapter per pillar, verdict LLD.
- Licence: AGPL withdrawn, all rights reserved pending a licensing decision.

## v0.8.6 — 2026-10-18

- OpenVAS: generic multi-CVE tests flagged for review, CVSS v2 fallback, rejected CVE ids ignored.

## v0.8.5 — 2026-10-18

- OpenVAS: a recent finished scan is collected instead of starting a new one.

## v0.8.4 — 2026-10-17

- Pipeline template: collection on a dedicated runner; GitLab behind a client-certificate proxy.

## v0.8.3 — 2026-10-17

- Pipeline template: the runner's CA file trusted when GitLab uses a private CA.

## v0.8.2 — 2026-10-17

- CI: the `openvas` extra installed so that the OpenVAS tests find lxml.

## v0.8.1 — 2026-10-17

- OpenVAS connector: network scans over GMP and import of reports.

## v0.8.0 — 2026-10-12

- Google Threat Intelligence connector.

## v0.7.0 — 2026-10-12

- Catalogue of watch sources: institutional, vendors, research (RSS, CSAF, CNA).

## v0.6.2 — 2026-10-12

- Client contacts with roles and alert levels (`contacts.yaml`).

## v0.6.1 — 2026-10-12

- Alert mail per client, also through Microsoft Graph.

## v0.6.0 — 2026-10-12

- Watch mode (CERT-FR, KEV, critical CVEs → alerts validated before they reach the client) and
  HTML dashboard.

## v0.5.0 — 2026-10-11

- Triage at scan scale: CVSS from the scanners, report by CVE, one LLM rationale per CVE.

## v0.4.2 — 2026-10-11

- Real scan volumes: smaller artifacts, LLM budget, intelligence collected in parallel.

## v0.4.1 — 2026-10-11

- Client pipeline: scan key normalised and checked, incomplete collection flagged.

## v0.4.0 — 2026-10-11

- Multi-tenant layout: one GitLab project per client; detection connectors, asset inventory stage
  and findings v2.
