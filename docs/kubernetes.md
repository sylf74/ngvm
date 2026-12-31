# Tenants on Kubernetes (v0.12.0, HLD D15 steps 1 and 2)

The daily run of a tenant (collect → intelligence → detection → assets → triage → publish) can
run in a Kubernetes cluster instead of GitLab: a CronJob, one container per step in the image of
its pillar, on a working volume of its own. The code and the commands are the ones of the
pipeline; only the launcher changes. GitLab still holds the code, builds the images, keeps the
tenant's configuration and deploys it through the GitLab agent.

```
code project ── tag vX.Y.Z ──▶ images via, detect, verdict ──▶ GitLab registry
tenant project ── push ──▶ deploy-k8s ──(GitLab agent)──▶ namespace ngvm-<tenant>
                                                          ├── CronJob ngvm-<tenant>-daily
                                                          ├── ConfigMap (client.yaml, targets.yaml, settings.yaml)
                                                          ├── Secret ngvm-tenant (from the CI/CD variables)
                                                          ├── volume ngvm-<tenant>-data (work/, output/, cache)
                                                          └── with collectors.yaml (v0.13.0): Deployment,
                                                              Service, Ingress, NetworkPolicy ngvm-<tenant>-detect,
                                                              volume ngvm-<tenant>-detections, Secret ngvm-intake
collectors near the networks ── HTTPS push ──▶ ingress ──▶ ngvm-<tenant>-detect ◀── detect fetch (daily run)
```

Since v0.13.0, a tenant project with a `collectors.yaml` also gets its **detection service**: the
collectors near its networks push their detections there, and the daily run reads them instead
of collecting from the cluster (`collect.mode: intake`). Declaration, tokens, installation of a
collector and checks: [`collectors.md`](collectors.md).

What stays in GitLab in this step: the watch and the analysts' validation (`watch`,
`send-alerts`), which read the inventory of the daily **pipeline**. A tenant that uses the watch
keeps its daily schedule in GitLab until a later step moves the watch.

Host names below are examples.

## 1. Once per instance

1. **Container registry** on GitLab: the code project shows *Deploy > Container registry*. On an
   Omnibus instance, set `registry_external_url 'https://registry.example.org'` in
   `/etc/gitlab/gitlab.rb` and run `gitlab-ctl reconfigure`. Without a registry, the `images` job
   does not run.
2. **Images**: the tag `v0.12.1` (and every later tag) runs the `images` job of the code project:
   `<registry>/vulnops/ngvm/via`, `…/detect`, `…/verdict`, tagged like the release, built with
   Buildah on the build runner below.
3. **Pulling the images**: a group deploy token (group `vulnops` > *Settings > Repository >
   Deploy tokens*, scope `read_registry`), stored as group variables `NGVM_REGISTRY_USER`
   (visible) and `NGVM_REGISTRY_PASSWORD` (masked). The job turns them into a pull secret.
4. **Registry behind a private CA**: every node must trust it. On RKE2, on each node:

```bash
sudo cp registry-ca.crt /etc/rancher/rke2/registry-ca.crt
sudo tee /etc/rancher/rke2/registries.yaml >/dev/null <<'EOF'
configs:
  "registry.example.org":
    tls:
      ca_file: /etc/rancher/rke2/registry-ca.crt
EOF
sudo systemctl restart rke2-server
```

   (`rke2-agent` on a worker node.)
5. **Access to the cluster**: the GitLab agent's configuration (`.gitlab/agents/<agent>/config.yaml`
   in its project) lists the group of the tenants under `ci_access: groups`. If GitLab itself is
   behind a private CA, its CA as the group variable `NGVM_K8S_CA` (File): `kubectl` in the job
   reaches the cluster through GitLab.

### Build runner

The images are built on a runner of their own, never on the runner of the tenants' pipelines: an
image build needs more rights than a pipeline job, and the tenants' runner holds their scan keys.

- A small VM without client data (2 vCPU, 4 GB, 40 GB), with `git`, `buildah` and `gitlab-runner`;
  the CA of GitLab and of its registry in the system trust store (`update-ca-trust` on Rocky).
- A **project runner** of the code project only (*Settings > CI/CD > Runners > New project
  runner*), tag `build`, "Run untagged jobs" unchecked, **Protected** checked: only tags and
  protected branches use it, so only the code's maintainers run jobs there.
- **Shell executor**: Buildah runs rootless as the `gitlab-runner` user; no Docker daemon, no
  privileged container. The runner's package creates `gitlab-runner` as a system user, without
  the `/etc/subuid` and `/etc/subgid` ranges rootless Buildah needs: add them (a free range of
  65536 ids), otherwise the build stops on `potentially insufficient UIDs or GIDs`.

```bash
sudo dnf install -y git buildah
curl -L https://packages.gitlab.com/install/repositories/runner/gitlab-runner/script.rpm.sh | sudo bash
sudo dnf install -y gitlab-runner
sudo usermod --add-subuids 200000-265535 --add-subgids 200000-265535 gitlab-runner
sudo loginctl enable-linger gitlab-runner
grep gitlab-runner /etc/subuid /etc/subgid
sudo gitlab-runner register --non-interactive --url https://gitlab.example.org \
  --token "$(cat runner-token.txt)" --executor shell --description ngvm-build
```

The token (`glrt-…`) shown when the runner is created is read from a file, not typed; it is a
secret (`gitlab-runner list` prints it, `gitlab-runner verify` does not). A first
check: *Run pipeline* on `main`, then ▶ on `images` builds the images tagged with the commit.

### Another registry (Harbor, v0.23.4)

Without a GitLab registry, or to keep the images in the company's Harbor, the same job pushes there.
In Harbor: a project (`ngvm`), a robot account allowed to push to it, another allowed to pull. CI/CD
variables of the code project, masked and protected:

| Variable | Value |
| --- | --- |
| `NGVM_PUSH_REGISTRY` | `harbor.example.org` |
| `NGVM_PUSH_IMAGE` | `harbor.example.org/ngvm` |
| `NGVM_PUSH_USER`, `NGVM_PUSH_PASSWORD` | the push robot account |
| `NGVM_PYTHON_IMAGE` | optional: the base image through Harbor's proxy cache, e.g. `harbor.example.org/dockerhub/library/python:3.12-slim` |

The tenants then pull from Harbor: `NGVM_IMAGE_REGISTRY`, `NGVM_REGISTRY` and the pull robot account
(§2). A Harbor project that refuses images above a vulnerability threshold may refuse a release:
check that setting before the first deployment.

## 2. Per tenant

Since v0.29.4, `ngvm tenant new` asks for what follows and writes it, and `ngvm tenant check` says
what is missing (`docs/tenants.md`). CI/CD variables of the tenant project (or of a subgroup):

| Key | Value | Options |
| --- | --- | --- |
| `NGVM_K8S_CONTEXT` | The agent context, `<agent project path>:<agent name>`, e.g. `vulnops/k8s:homelab` | Visible |
| `NGVM_K8S_NAMESPACE` | Optional, default `ngvm-<project name>` | Visible |
| `NGVM_TIMEZONE` | Optional (v0.39.1), the tenant's time zone, e.g. `America/Montreal`; default `Europe/Paris`. Its schedules (`NGVM_K8S_SCHEDULE`, `NGVM_WATCH_SCHEDULE`) and the times its pages show, with the offset in their header | Visible |
| `NGVM_K8S_SCHEDULE` | Optional, cron in the tenant's time zone (`NGVM_TIMEZONE`), default `45 5 * * *`. With a relay of the sources that keeps hours, within them (`deploy/relay/README.md`, v0.27.7) | Visible |
| `NGVM_GRAFANA_URL` | Optional (v0.28.0), `https://…` of the portal's Grafana (`deploy/charts/ngvm-portal`, its `grafana.host`), "Reports" in the bar of the pages; one portal serves every tenant, so the group of the tenants is the place | Visible |
| `NGVM_WATCH_SCHEDULE` | Optional (v0.27.7), cron of the watch in Europe/Paris, default `*/10 * * * *`; e.g. `*/10 8-18 * * 1-5` while a relay of the sources is up only then | Visible |
| `NGVM_K8S_SUSPEND` | Optional, `true` keeps the daily CronJob suspended from one deployment to the next (the radar tenant, `docs/radar.md`), default `false` | Visible |
| `NGVM_IMAGE_REGISTRY` | Optional, default `<registry>/<code project path>`; another registry (Harbor, v0.23.4): `harbor.example.org/ngvm`, with `NGVM_REGISTRY`, `NGVM_REGISTRY_USER`, `NGVM_REGISTRY_PASSWORD` (a robot account allowed to pull) | Visible |
| `NGVM_VERDICT_SERVICE` | Optional, `false` to deploy no decision service (default `true`, v0.14.0) | Visible |
| `NGVM_WATCH_MAX_MB` | Optional, largest body the watch service accepts, in MB (default `50`, v0.23.18): the inventory, and each body of a passage. The step `inventory` of the daily run says the size of what it sends (assets, findings) and, on a refusal (413), to raise it; the service's memory limit (`watch.resources`, 512Mi) holds about 5 times this. Since v0.27.4 a passage's alert files go in batches of 8 MB: a passage is no longer refused for drafting many alerts (at most 20 times this in all) | Visible |
| `NGVM_VERDICT_MEMORY` | Optional, memory limit of the decision service, e.g. `3Gi` (default `2Gi`, v0.23.18). Since v0.41.0 a run is read piece by piece: about 0.5 GB for 186,000 findings (2.5 GB before), so the default is enough and a higher value set for a large run can be removed; when the daily run's step `publish` says the service closed the connection and the service shows a restart `OOMKilled`, raise it | Visible |
| `NGVM_K8S_DEADLINE` | Optional, seconds a daily run may take before Kubernetes stops it (default `21600`, 6 hours; v0.38.6). A run stopped there shows its job `Failed` with `DeadlineExceeded` and its page the step it was at | Visible |
| `NGVM_VERDICT_MAX_MB` | Optional, largest run the decision service accepts, uncompressed, in MB (default `1024`, v0.38.6; 400 before). A `triage.json` above 20 MB is sent without its indentation, about a fifth smaller; a run refused as too large ends the step `publish` failed (`ERROR the decision service refused the run`). For about 200,000 findings: `NGVM_VERDICT_MEMORY=4Gi` | Visible |
| `NGVM_ENGINE` | Optional (v0.39.0), `both`: the tenant's database decides each daily run beside the present engine and the differences are listed in the log of the step `triage`, in `engine.json` and in `verdict.engine_run` (§5.2). `files` (default): as before. Needs `NGVM_DATABASE=true` | Visible |
| `NGVM_WATCH_MEMORY`, `NGVM_WATCH_DEADLINE` | Optional (v0.26.0): memory limit and seconds of a watch passage (defaults `2Gi` and `1800`). A passage crosses the records of the day and their package advisories with every finding: it was killed at `1Gi` on 26 000 findings. Its log ends with the duration of each phase and the memory it needed | Visible |
| `NGVM_WATCH_LLM_CACHE` | Optional (v0.27.3), `false`: the passages keep the LLM's answers in the pod rather than on their claim `ngvm-<tenant>-watch-llm-cache` (default `true`, §4) | Visible |
| `NGVM_INTEL_SIZE` | Optional (v0.26.0), the volume of the shared intelligence service's cache (default `5Gi`, `1Gi` before). The offline archives of OSV alone approach a gigabyte, and a full volume left a cache file truncated, which stopped the watch of every tenant for two days | Visible |
| `NGVM_RUN_MODE` | In the tenant's `.gitlab-ci.yml`: `gitlab` (default) or `kubernetes`, the daily run and the watch in the namespace only (§4) | — |
| `NGVM_CHAT_HOST` | Optional: the analysts' chat on the decision service, at this host (v0.15.0, `chat.md`) | Visible |
| `NGVM_DATABASE` | Optional, `true`: the tenant's PostgreSQL (CloudNativePG) for the watch, detection and decision services instead of their volumes (v0.18.0, §5) | Visible |
| `NGVM_DISPATCH_HOST`, `NGVM_DISPATCH_<TARGET>_PASSWORD`, … | Optional: with `dispatch.yaml` in the project, the dispatch service of pillar 4, remediation tickets in the ITSM, and its page of the requests for remediation at this host (v0.20.0, `dispatch.md`) | — |
| `NGVM_DATABASE_SIZE`, `NGVM_DATABASE_STORAGE_CLASS`, `NGVM_DATABASE_INSTANCES` | Optional: the database's volume (default `5Gi`, the cluster's default class) and its instances (default `1`, `3` for a standby) | Visible |
| `NGVM_HTTPS_PROXY`, `NGVM_NO_PROXY` | Optional (v0.23.4): the corporate proxy for every pod that goes out (`HTTPS_PROXY`), and the hosts reached directly besides the cluster's services (the LLM, the ITSM), comma-separated | Visible |
| `NGVM_LLM_CLIENT_CERT`, `NGVM_LLM_CLIENT_KEY`, `NGVM_LLM_CA` | Optional (v0.23.14), type File: an LLM behind mutual TLS, the client certificate, its key and the CA of the endpoint; copied into the Secret (`llm-client-cert`, `llm-client-key`, `llm-ca`), the chat goes through the LLM gateway (`docs/llm.md` §5) | Protected (the key) |
| `NGVM_DEV_IDP_PORTAL` | Optional (v0.35.1), `true` in one tenant: its development Keycloak also signs in to the portal's Grafana (`dev-idp.md` §5) | Visible |
| `NGVM_DEV_IDP_HOST`, `NGVM_DEV_IDP_USERS` | Optional (v0.23.15): a development identity provider, a Keycloak in the namespace when the company gives no OIDC client; never for production; ignored with `NGVM_OIDC_ISSUER` (`docs/dev-idp.md`) | Visible |
| `NGVM_PROXY_CA` | Optional (v0.23.4): the certificate of the proxy's TLS inspection (File): the job adds it to the system CAs, key `ca-bundle` | Visible |
| `NGVM_RELAY_URL`, `NGVM_RELAY_HOSTS`, `NGVM_RELAY_TOKEN` | Optional (v0.23.4): the relay of the public sources (`deploy/relay/README.md`), its hosts comma-separated, its token | Token masked |
| `NGVM_OSV_MODE` | Optional (v0.23.12): `offline` (default: the libraries matched against a copy of OSV, from the shared service or OSV's archives, none sent out), `api` (each library sent to api.osv.dev), `off` | With a relay: `osv-vulnerabilities.storage.googleapis.com` in its hosts |
| `NGVM_INTEL_FALLBACK` | Optional (v0.23.4), `false`: the shared service unreachable fails the run instead of reading the sources | Visible |

The other variables are the pipeline's (`docs/deployment.md`): the job copies the secret ones
(`NGVM_SSH_KEY`, `LLM_API_KEY`, `GTI_API_KEY`, `NGVM_GVM_USER`, `NGVM_GVM_PASSWORD`,
`NGVM_REPORTING_DSN`, `NGVM_REPORTING_CA`, `NGVM_GITLAB_TOKEN`) into the Secret `ngvm-tenant` of the
namespace, never into the job log, and hands the others (`NGVM_LLM_*`, `NGVM_GTI_ENABLED`,
`NGVM_EXTERNAL_PROJECT`) to the CronJob. External detection uses the GitLab API with
`NGVM_GITLAB_TOKEN`, since a pod has no job token.

Then move the tenant's `.gitlab-ci.yml` to `v0.16.0` (both `ref` and `NGVM_REF`) and push: the
pipeline runs `validate`, then `deploy-k8s`, which ends with the CronJob and its volume. Each
later push to the default branch redeploys (new profile, new targets, new version).

The Secrets (`ngvm-tenant`, `ngvm-intake`, `ngvm-verdict`, `ngvm-chat`, `ngvm-via`,
`ngvm-dispatch`, `ngvm-intel`, `ngvm-registry`) and the alerts' template are created, then replaced
Before it changes anything, `deploy-k8s` checks the addresses the pods will be given (v0.27.3,
`deploy/k8s/check-addresses.sh`): `NGVM_INTEL_URL`, `NGVM_RELAY_URL`, each `NGVM_LLM_BASE_URL` and
the host of `NGVM_REPORTING_DSN` and of each `NGVM_REPORTING_DSN_<NAME>`. A host that names a
Service of the cluster (`<svc>.<ns>.svc[.cluster.local]`, or `<svc>.<ns>` when `<ns>` is a
namespace of the cluster) must name one that exists, else the job stops on
`ERROR NGVM_INTEL_URL points at the service … which does not exist`. Since v0.29.0 a host
`<svc>.<ns>` whose `<ns>` has a dash and is no namespace of the cluster stops it too (no top-level
domain has a dash): `NGVM_REPORTING_DSN_K8S` of a tenant still named the portal's namespace of the
former product name, the portal had moved to `ngvm-portal`, and the step `publish` refused six runs in a row (`failed to resolve host`). An intel URL to a missing
Service once deployed fine and failed in every passage. Other hosts are outside the cluster and
left alone; a check the agent may not make (forbidden) is a warning. Only variable names, Services
and namespaces are printed, never a value. The tenant that serves the shared service
(`NGVM_INTEL_SERVE: "true"`) creates its `<release>-intel` Service in this very job: an
`NGVM_INTEL_URL` that names it in the job's namespace is accepted before it exists (v0.28.2; its
first deployment was refused for the Service it was about to create).

No step of the pipeline runs `kubectl apply` (v0.25.8). A client-side apply reads the cluster's
OpenAPI schema, and the GitLab agent server refuses to serve it (it accepts JSON, YAML and the
Kubernetes protobuf only; the job then stops on `failed to download openapi`). The namespace is
created when it is missing, the manifests of a run are created, and the rest goes through Helm.

Secrets and generated ConfigMaps are created or replaced
at each deployment, never `kubectl apply`d (v0.23.16): a client-side apply copies the whole object
into the annotation `kubectl.kubernetes.io/last-applied-configuration`, limited to 256 KiB, and
`ngvm-tenant` with the proxy's CA bundle and the certificates of an LLM behind mutual TLS went over
it (`metadata.annotations: Too long: must have at most 262144 bytes`). The first `replace` also
drops the annotation of earlier deployments.

### HSTS on the pages (v0.34.1)

The pages a browser opens (the review page, the analysts' pages and chat, the page of the requests
for remediation, the development identity provider) send `Strict-Transport-Security` from their
Ingress, where TLS ends. ingress-nginx adds it by default on a TLS host. With Traefik
(`*_INGRESS_CONTROLLER=traefik`) the chart adds a `headers` Middleware per page (`<release>-<page>-hsts`,
one year), listed in the Ingress beside the page's allow-list. Values `hsts.enabled` (default true),
`hsts.maxAgeSeconds` and `hsts.includeSubDomains` (default false: turn it on only when every host
under the domain is served over HTTPS). The services' JSON APIs, called by programs, do not need it.

## 3. Run, follow, compare

From a workstation with access to the cluster:

```bash
NS=ngvm-homelab
kubectl -n $NS create job --from=cronjob/ngvm-homelab-daily run-$(date +%H%M)
kubectl -n $NS get pods -w
kubectl -n $NS logs job/run-<HHMM> --all-containers --prefix -f
```

The steps run one after the other (`collect`, `via`, `detect`, `assets`, `triage`, then
`publish`, which pushes the run to the decision service, then to the reporting database); a failed step stops the run and shows as `Init:Error`. One run at a time: the CronJob forbids
overlaps, and since v0.13.3 a run started by hand while another holds the volume stops at `collect`. Exit code 3 (partial
collection, reporting database unreachable) is a warning, as in the pipeline.

The report and the reporting dataset are on the tenant's volume, in `output/<client>/`. To read
them, a short-lived pod mounts the volume while no run is going on:

```bash
kubectl -n $NS run reader --rm -i --restart=Never --image=busybox:1.37 \
  --overrides='{"spec":{"securityContext":{"runAsUser":10001,"fsGroup":10001},"volumes":[{"name":"d","persistentVolumeClaim":{"claimName":"ngvm-homelab-data"}}],"containers":[{"name":"reader","image":"busybox:1.37","command":["sh","-c","ls -R /data/output | head -50"],"volumeMounts":[{"name":"d","mountPath":"/data"}]}]}}'
```

Side by side with the pipeline, both runs publish to the reporting database (when
`NGVM_REPORTING_DSN` is set): one more run per day, the dashboards show the latest. Compare the
totals per level of the two runs of the same day (`runs` table, or the `overview` dashboard).
When they agree, switch off the tenant's daily schedule in GitLab (*Build > Pipeline schedules*),
except for a tenant that uses the watch (see above).

### Decision service (v0.14.0)

`deploy-k8s` deploys `verdict serve` next to the CronJob (Deployment, Service and volume
`ngvm-<tenant>-verdict`, `ngvm-<tenant>-runs`), unless `NGVM_VERDICT_SERVICE=false`. It makes two
tokens once and keeps them in the Secret `ngvm-tenant` (`verdict-publish-token`,
`verdict-read-token`), their digests in the Secret `ngvm-verdict`; none appears in the job log. The
`publish` step of each run pushes `triage.json`; the service keeps the last 7 runs (LLD triage
§15). Since v0.21.0 the `triage` step first reads from it the state of the tenant's findings
(`verdict sla-state`, the publish token): when each decision entered its priority of the client's
SLA (`docs/sla.md`); when the service cannot answer, a warning, and the delays of that run start at
the first observation. Only the daily run and pods labelled `ngvm.io/verdict-reader=true` reach it.

Memory (v0.23.18): a push parses the whole run, about 5 times its `triage.json` (a run of 28,000
decisions stopped the service at the 1Gi of v0.23.17, most likely its memory: `decision service unreachable: Server
disconnected without sending a response`). The limit is 2Gi, `NGVM_VERDICT_MEMORY` to change it.
Since v0.41.0 the run is read piece by piece, the decompressed text never held: on a generated run of
186,000 findings (640 MB of JSON) the peak went from about 2,460 MB to about 520 MB.
The step `publish` now says when the service closed the connection, with the size it sent; the
service's log has a line `push tenant=… receiving=…` before it reads the run, and gives the memory
back after. To see whether the service was stopped, and why:

```bash
kubectl -n ngvm-homelab get pods -l app.kubernetes.io/component=verdict -o jsonpath='{range .items[*]}{.metadata.name}{" restarts="}{.status.containerStatuses[0].restartCount}{" last="}{.status.containerStatuses[0].lastState.terminated.reason}{"\n"}{end}'
```

To read it
from a workstation (the token is mounted in the pod, never in its spec or a command line):

```bash
NS=ngvm-homelab
kubectl -n $NS logs deploy/ngvm-homelab-verdict --tail=5
kubectl -n $NS run verdict-reader --rm -i --restart=Never --image=curlimages/curl:8.11.1 \
  --labels=ngvm.io/verdict-reader=true \
  --overrides='{"spec":{"securityContext":{"runAsUser":10001},"volumes":[{"name":"t","secret":{"secretName":"ngvm-tenant","items":[{"key":"verdict-read-token","path":"token"}]}}],"containers":[{"name":"verdict-reader","image":"curlimages/curl:8.11.1","command":["sh","-c","curl -sf -H \"Authorization: Bearer $(cat /t/token)\" \"http://ngvm-homelab-verdict:8080/v1/tenants/homelab/decisions?level=ACT&limit=5\""],"volumeMounts":[{"name":"t","mountPath":"/t","readOnly":true}]}]}}'
```

### Analysts' chat (v0.15.0)

With `NGVM_CHAT_HOST`, `deploy-k8s` also deploys Open WebUI and the tool server `verdict tools` in
the namespace, on the tenant's LLM endpoints: `chat.md`. With `NGVM_OIDC_ISSUER` (v0.17.0) the
analysts sign in with the tenant's identity provider: `sign-in.md`.

## 4. The watch on Kubernetes (v0.16.0)

Set `NGVM_RUN_MODE: kubernetes` in the `variables:` of the tenant's `.gitlab-ci.yml` and push:
`deploy-k8s` then also deploys the watch service `via serve` and the watch CronJob, and the
scheduled pipelines of the project no longer run the daily jobs nor the watch (they can be switched
off). The watch's mail settings come from the same CI/CD variables as in GitLab (`NGVM_MAIL_FROM`,
`NGVM_SMTP_*` or `NGVM_GRAPH_*`, `NGVM_ANALYST_TO`); `contacts.yaml`, `watch-sources.yaml` and
`templates/alert*.docx` from the project. The first passage records the baseline (no alert), as a
first watch in GitLab.

The passages keep the LLM's answers on a claim of their own, `ngvm-<tenant>-watch-llm-cache`
(1Gi, `watch.llmCache`, v0.27.3): their root is read-only and `/data` belongs to the daily run, so
up to v0.27.2 they could not write the cache and asked the LLM everything again at each passage.
One passage runs at a time (the CronJob forbids overlaps), so the claim is ReadWriteOnce; the send
Job and the sender keep theirs in the pod. The claim is a cache: deleting it costs one passage of
questions. `NGVM_WATCH_LLM_CACHE=false` on the project keeps it in the pod instead (no claim).

```bash
NS=ngvm-homelab
kubectl -n $NS get deploy,cronjob -l 'app.kubernetes.io/component in (via,watch)'
kubectl -n $NS logs job/$(kubectl -n $NS get jobs -l app.kubernetes.io/component=watch --sort-by=.metadata.creationTimestamp -o name | tail -1 | cut -d/ -f2)
kubectl -n $NS logs deploy/ngvm-homelab-via --tail=20
```

Validation: the analysts' mail links to *Run pipeline* of the project with `NGVM_JOB=send` and the
alert's id filled in; running it is the validation. The job `send-alerts-k8s` starts a send Job in
the namespace and shows its log. Edited sheets: commit `edits/<alert id>.md` (or `.docx`) first,
as in GitLab. A PDF attachment needs the GitLab mode (LibreOffice is not in the via image).

With the analysts' sign-in and `NGVM_ALERTS_HOST` (v0.17.0, `docs/sign-in.md`), the mail links to
the review page instead: a validator corrects, validates or dismisses there, and the sender
(`ngvm-<tenant>-sender`) mails the validated alerts; GitLab then only deploys.

The shared intelligence service (v0.22.0, `docs/radar.md`): with the group variables
`NGVM_INTEL_URL` and `NGVM_INTEL_TOKEN`, the daily run takes its records from it and the watch reads
its feed; the watch team's project runs it (`NGVM_INTEL_SERVE=true`, namespace `ngvm-via`).

Back to GitLab: `NGVM_RUN_MODE: gitlab` and push; the watch's state stays in the service's volume
(`ngvm-<tenant>-watch`), the GitLab watch starts from its own cache.

## 5. The tenant's database (v0.18.0)

With `NGVM_DATABASE=true`, `deploy-k8s` gives the tenant a PostgreSQL cluster of its own in its
namespace, made and run by the CloudNativePG operator (`Cluster ngvm-<tenant>-db`), and the watch
service, the detection service and the decision service keep their data there instead of their
volumes. Each pillar creates its schema (`via`, `detect`, `verdict`) at start; every row carries the
tenant and row-level security keeps each transaction to its tenant. With their data in the database
the services have no volume of their own: they restart without a pause (rolling update) and can run
several replicas (`database.serviceReplicas`). The decision service also keeps the life of each
finding across runs (opened, closed, reopened, levels): `GET …/findings/closed` and the
`lifecycle` of a decision (LLD triage §15.8), and the chat's tool `list_closed_findings`.

```
namespace ngvm-<tenant>
  Cluster ngvm-<tenant>-db (CloudNativePG) ── database app, role app (no superuser)
    Secret ngvm-<tenant>-db-app  key uri ──▶ file /var/run/ngvm-db/uri   (NGVM_DB_DSN_FILE)
    Secret ngvm-<tenant>-db-ca   key ca.crt ─▶ file /var/run/ngvm-db-ca/ca.crt (NGVM_DB_CA, verify-full)
  via serve, detect serve, verdict serve ── 5432 ──▶ ngvm-<tenant>-db-rw   (NetworkPolicy both ways)
```

**Once per Kubernetes cluster**, install the operator (`deploy/cnpg/README.md`):

```bash
kubectl apply --server-side -f https://raw.githubusercontent.com/cloudnative-pg/cloudnative-pg/release-1.29/releases/cnpg-1.29.3.yaml
kubectl rollout status deployment -n cnpg-system cnpg-controller-manager
```

**Per tenant**: set `NGVM_DATABASE=true` on the project and push. `deploy-k8s` checks that the
operator is there (the API group `postgresql.cnpg.io`), else it stops and says so. Then:

```bash
NS=ngvm-lab
kubectl -n $NS get cluster,pods -l cnpg.io/cluster=ngvm-lab-db
kubectl -n $NS logs deploy/ngvm-lab-verdict --tail=5
```

The services' first line says `store postgresql ngvm-lab-db-rw.ngvm-lab/app (TLS verified)`. The data
start empty: what the volumes held is not moved (the next daily run, watch passage and pushes of
the collectors fill the database). With collectors (`collect.mode: intake`), a daily run before
their next push stops at `collect` ("no detection received from the collectors"): run each
connector once on its collector (`sudo systemctl start ngvm-collector@<connector>.service`,
`docs/collectors.md` §2), then the daily run. The watch's first passage records a new baseline. The old claims (`ngvm-<tenant>-watch`, `-detections`, `-runs`)
are kept by Helm; delete them by hand once the services run on the database. The cluster and its
volumes are kept by an uninstall too (resource policy `keep`).

Backups are the operator's (a `ScheduledBackup` to an object store, `deploy/cnpg/README.md`); NGVM
sets none in this version. Without `NGVM_DATABASE`, nothing changes: the volumes, one replica each.

### 5.1 A database whose isolation does not hold (v0.27.3)

Each service checks at start, after its schema, that every table of its schema with a `tenant`
column has row-level security enabled and forced, and only policies testing `ngvm.tenant`. When
it does not hold, the service refuses to start and its log names each table and policy:

```
… the tables of verdict are not isolated by tenant (verdict.runs: policy runs_tenant tests
<older>.tenant, not ngvm.tenant; …). Every query would see no row, or the rows of every tenant:
refusing to start. Repair once with `ngvm db repair` (docs/kubernetes.md §5.1).
```

The usual cause is a database restored from a dump made before v0.25.0: its policies test the
setting of the product's older name, and up to v0.27.2 every service then saw an empty tenant and said so calmly
(`0 alert(s) kept`, `latest run none yet`). Starting from an empty database avoids it; when the data
must be kept, restore, then repair once. The repair is never made at start: it is the operator's
act, and it is `ngvm/src/ngvm/data/repair-policies.sql`, which drops every policy that tests another
setting, enables and forces row-level security, and creates the policy `<table>_tenant` where none
is left; each change is a NOTICE, and a second run changes nothing.

While the services refuse to start, run it as the database's superuser in the CloudNativePG pod,
from a clone of the release, then restart the services:

```bash
NS=ngvm-lab
kubectl -n $NS exec -i ngvm-lab-db-1 -c postgres -- psql -d app -v ON_ERROR_STOP=1 < ngvm/src/ngvm/data/repair-policies.sql
kubectl -n $NS rollout restart deploy -l ngvm/tenant=lab
```

Where the services' connection is at hand (`NGVM_DB_DSN_FILE` or `NGVM_DB_DSN`, as for the
services), `ngvm db check` lists what breaks the isolation of every NGVM schema (exit 1), `ngvm db
repair` runs the same file and checks again, and `ngvm db repair --sql` prints it.

### 5.2 The database engine, compared (v0.39.0)

`NGVM_ENGINE=both` prepares the tenants the file engine cannot hold (`docs/lld/scale.md`). Each daily run is decided
as before; the step `triage` then has the tenant's database decide it again and compares. The run, its pages and its
tickets stay the file engine's; an error of the database engine is a `WARN` line, never a failed run.

```text
  database engine: 184025 findings decided in 0.6 s (4 batches, 3.1 s in all), 210 opened, 1843 changed, 95 absent
  database engine: same decisions as the file engine
```

`WARN database engine: differs from the file engine on ...` is a defect to report, with the examples of the lines that
follow. The last reports (30 runs kept):

```sql
SELECT id, generated_at, state, report->'decided' AS decided, report->'seconds' AS seconds,
       report->'differences' - 'examples' AS differences
FROM verdict.engine_run WHERE tenant = '<tenant>' ORDER BY id DESC LIMIT 10;
```

Only the container `triage` of the daily run gets the database's secret and CA, and only with this setting. To stop:
`NGVM_ENGINE=files`; the tables stay and disturb nothing.

## 6. Limits of this step

- With `NGVM_RUN_MODE=gitlab` (default) the watch and its validation stay in GitLab pipelines; with
  `kubernetes` the validation is started from a GitLab pipeline, or, with the analysts' sign-in
  and `NGVM_ALERTS_HOST` (v0.17.0), from the review page (`docs/sign-in.md`).
- The run's report is read from the volume, the dashboards or the decision service; there are no job artifacts.
- Without the tenant's database (§5), the decision service keeps the last runs as files, one
  replica; it is read with a token until service accounts and answers reads only (D15 step 3, read
  side).
- Without `collectors.yaml`, collection runs where the CronJob runs: the cluster must reach the
  targets (SSH, OpenVAS). With it (v0.13.0), collectors near the networks push and the cluster
  connects to no client machine (`collectors.md`).
- Without the tenant's database (§5), the detection service keeps its detections on a volume, one
  replica; its read calls use a token of the daily run until service accounts.
- One namespace per tenant in a shared cluster; a client that requires a physical separation
  gets a cluster of its own, with the same chart (HLD D15, Tenant isolation).

## The launcher of the runs (v0.39.2)

A validator starts a run from the pages (`/start-run`). No service of NGVM had a right on the cluster, and the pages
still have none:

1. the review page keeps the request in the tenant's database: which of the two runs, who, when;
2. the **launcher** (`ngvm-<tenant>-launcher`) asks the watch service every 10 s, and creates the Job from the CronJob
   `ngvm-<tenant>-daily` as deployed, with three variables at most added to its steps.

Its role, in the tenant's namespace only: `get` that CronJob, `list` the pods, `create` jobs. Kubernetes cannot narrow
`create jobs` to one job, and whoever creates a job in a namespace can mount its secrets. Hence a pod apart, that no
network flow reaches, that mounts one token, and that understands two words. To do without: `NGVM_RUN_BUTTONS: "false"`.

`deploy-k8s` adds it when the review page is there and when it may create a service account, a role and its binding in
the namespace (`kubectl auth can-i`); otherwise it warns and deploys the rest. Its NetworkPolicy lets it out to the watch
service, the DNS, and ports 443 and 6443 (the Kubernetes API; `launcher.apiCidrs` narrows the addresses).

"The launcher of the runs does not answer" on the page:

```bash
kubectl -n ngvm-lab logs deploy/ngvm-lab-launcher --tail=20
kubectl -n ngvm-lab auth can-i create jobs --as=system:serviceaccount:ngvm-lab:ngvm-lab-launcher
```
