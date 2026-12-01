# Conversational search (analysts' chat)

Since v0.15.0 the analysts of a tenant ask in plain language for a CVE, an asset or the decisions
of a level, and get the answer from the tenant's latest run (HLD §8, LLD triage-prioritization
§16). Everything runs in the tenant's namespace except the model, which stays on the tenant's
approved LLM endpoints (one VM or several). The questions the analysts can ask, by theme:
[`chat-questions.md`](chat-questions.md). The same tools in Teams, through Copilot Studio (v0.34.0):
[`copilot.md`](copilot.md).

```mermaid
flowchart LR
  analyst["Analyst<br/>browser"] -- "HTTPS<br/>ingress" --> chat["Open WebUI<br/>ngvm-&lt;tenant&gt;-chat"]
  chat -- "tool calls<br/>chat token" --> tools["Tool server<br/>verdict tools"]
  tools -- "read token" --> verdict["Decision service<br/>verdict serve"]
  chat -- "chat completions" --> gw["LLM gateway<br/>several endpoints only"]
  gw --> llm["LLM endpoints<br/>VMs outside the cluster"]
  daily["Daily run"] -- "publish step" --> verdict
```

Open WebUI never sees the decision service's token, and reaches nothing but the tool server, the
LLM endpoints and the DNS. The tool server reads only, for its tenant only, and answers short
pages (about 2,000 tokens at most) for the model's context.

## 1. Before deploying

- The decision service of the tenant runs and has a run (v0.14.0, `docs/kubernetes.md`).
- The model is served with tool calling. With vLLM and Qwen3, add to its command line:

  ```bash
  --enable-auto-tool-choice --tool-call-parser hermes
  ```

  Without these options the chat answers without its tools, from the model's memory: wrong.
- A host name for the chat behind the cluster's ingress (e.g. `chat-lab.apps.example.org`); with
  cert-manager, the ClusterIssuer of the push endpoint signs its certificate too.

## 2. Variables of the tenant project

| Key | Value | Options |
| --- | --- | --- |
| `NGVM_CHAT_HOST` | Host of the chat; set, `deploy-k8s` deploys it | Visible |
| `NGVM_CHAT_ALLOW` | Optional: the analysts' networks, CIDR, comma-separated; empty: every source | Visible |
| `NGVM_CHAT_ADMIN_EMAIL` | Optional: login of the first admin (default `admin@example.org`) | Visible |
| `NGVM_CHAT_RETENTION_DAYS` | Optional: chats unchanged for longer are deleted (default 30; 0 keeps them) | Visible |
| `NGVM_CHAT_MAX_CHARS` | Optional: longest answer of a tool, in characters of JSON (default 8000, about 2,000 tokens). With a model of a 16k context, 4000: a long conversation fills the context with the tools' answers (v0.20.1) | Visible |
| `NGVM_CHAT_TOOLS` | Optional (v0.27.4): the tools offered to the chat, `core` (the dozen of the daily questions) or tool names comma-separated, `core` included; empty or `all`: every tool. An unknown name stops the tool server at start, its log names it (§9a) | Visible |
| `NGVM_CHAT_LLM_EGRESS` | Optional: `cidr:port,...` of the LLM endpoints, when the job cannot resolve their names | Visible |
| `NGVM_CHAT_INGRESS_CONTROLLER`, `NGVM_CHAT_INGRESS_CLASS`, `NGVM_CHAT_TLS_SECRET`, `NGVM_CHAT_CLUSTER_ISSUER` | Optional; default to the `NGVM_INTAKE_*` ones | Visible |

The model and its endpoints are the tenant's: `NGVM_LLM_MODEL` and `NGVM_LLM_BASE_URL` (usually on
the group, `docs/deployment.md` §3). The job resolves the endpoints' names to their addresses for
the NetworkPolicy and prints them. Nothing secret is typed: the job makes the session key of Open
WebUI, its first admin's password and the token between Open WebUI and the tool server once, and
keeps them in the Secret `ngvm-tenant` (`chat-secret-key`, `chat-admin-password`,
`chat-tools-token`).

## 3. First sign-in, analysts' accounts

With the tenant's identity provider (`NGVM_OIDC_ISSUER`, v0.17.0), the analysts sign in with their
directory account and their groups decide who gets in: `docs/sign-in.md`. The local admin below
stays for the first set-up, unless `NGVM_OIDC_ADMINS` names the admins' group.

After the deployment (`kubectl -n <namespace> get pods -l 'app.kubernetes.io/component in (chat,tools)'`:
both `Running`), read the first admin's password from its Secret and sign in at `https://<host>`:

```bash
NS=ngvm-lab
kubectl -n $NS get secret ngvm-tenant -o jsonpath='{.data.chat-admin-password}' | base64 -d | pbcopy
```

(`pbcopy` on macOS; elsewhere `xclip -selection clipboard`, or read it on screen.) Sign-up is
closed: the admin creates each analyst's account in *Admin Panel > Users* (role `user`). Change
the admin's password in *Settings > Account*; the Secret's value only serves the first start.

## 4. Check

In a new chat, the model is preselected and the tool **NGVM** is on (the wrench icon under the
input box). Ask for instance "Quels sont les ACT KEV du dernier run ?": the answer ends with the
run it rests on (its id and date, in the language of the answer), and the tool server's log shows the calls:

```bash
kubectl -n $NS logs deploy/ngvm-lab-tools --tail=20
kubectl -n $NS logs deploy/ngvm-lab-chat --tail=50
```

If the answer comes without tool calls, check the vLLM options (§1) and that **NGVM** is on in
the chat.

## 5. Several LLM endpoints

`NGVM_LLM_BASE_URL` takes several endpoints serving the same model, comma-separated
(`http://192.0.2.10:8000/v1,http://192.0.2.11:8000/v1`):

- **the chat** goes through an LLM gateway in the namespace (nginx, `ngvm-<tenant>-llm`): its calls
  spread over the endpoints; an endpoint that refuses, times out or answers 429 or 5xx is left out
  for 30 seconds and the request goes to the next one, so the analyst sees nothing. Open WebUI
  alone would use the first endpoint only. Which endpoint answered is in the gateway's log:

  ```bash
  kubectl -n $NS logs deploy/ngvm-lab-llm --tail=20
  ```

- **the daily run** calls the first endpoint and moves to the next one when it is down, then stays
  there for the rest of the run (`LLM calls move to …` in its log);
- with one endpoint, nothing changes: no gateway, the chat connects to it.

Every endpoint must serve the tenant's model under the same name, be approved for the tenant (HLD
§9), and, behind the gateway, be reached over http with the same path. Detail: LLD
triage-prioritization §7.1 and §16.5.

## 6. What is closed

| Item | Setting |
| --- | --- |
| Configuration | From the chart's values only (`ENABLE_PERSISTENT_CONFIG=false`): what an admin changes in the admin panel does not survive a restart |
| Models | The tenant's model on its endpoints only; no Ollama, no direct connection from a browser |
| Tools | The NGVM tool server only: no web search, no code execution, no image generation, no user tools or tool servers, no file upload |
| Network | Open WebUI offline (no model download, no update check, no telemetry); NetworkPolicy to the tool server, the LLM endpoint (or the gateway) and the DNS |
| Browser | Content-Security-Policy: no image, script or request to another host, so an answer cannot send data out through a URL; links and images in vendor text are removed by the tool server |
| Decisions | Read only: nothing in the chat changes a decision, a review flag or an exposure |

## 7. Documents and retention (v0.15.1)

Ask for a document in plain words ("fais-moi un Word des ACT exposés à Internet", "un PowerPoint des
KEV", "un CSV des décisions de web01"): the tool server builds it from the data, with the run, the
filters, the counts, the table and the explanation of the most urgent decisions, and the chat
answers with a download link. The link is valid one hour (`chat.exportMinutes`), on the chat's
own address, for whoever holds it: hand over the file, not the link. Detail: LLD
triage-prioritization §16.6.

Chats unchanged for 30 days are deleted, every hour, by a second container of the chat's pod
(`NGVM_CHAT_RETENTION_DAYS` on the tenant project: another number of days, 0 to keep them). Its
log says how many it deleted:

```bash
kubectl -n $NS logs deploy/ngvm-lab-chat -c retention --tail=5
```

## 8. Questions an analyst asks (v0.15.2)

| Question | Tool |
| --- | --- |
| "Qu'est-ce qui a changé depuis hier ?", "pourquoi je la vois seulement ce matin ?" | `what_changed`: new, gone, other level, each with why (first detected by a source, CVE published or updated, added to KEV, EPSS, exposure) |
| "Quand a-t-elle été mise à jour ?", "depuis quand au KEV ?" | `get_cve`, `get_decision`: published, updated, added to KEV, KEV due date, EPSS day, first seen |
| "Que dois-je appliquer sur web01, dans quel ordre ?" | `get_fix_plan`: the fix that clears most ACT first |
| "Qu'est-ce qui arrive à échéance cette semaine ?", "qu'est-ce qui est en retard ?" | `search_decisions` with `due_before`, `overdue` |
| "Quels P1 sont en retard sur le SLA ?", "qu'est-ce qui tombe cette semaine pour le client ?" (v0.21.0) | `search_decisions` with `priority`, `sla_overdue`, `sla_due_before`, sorted by `priority` or `sla_due`; `get_run_summary` lists the priorities of the client's SLA (`docs/sla.md`) |
| "Sommes-nous concernés par CVE-… ?" | `get_cve`: concerned assets, or the assets that have the product outside the vulnerable range, or none |
| "Quelles alertes cette semaine ?", "celle-ci a-t-elle été envoyée ?" | `list_alerts`, `get_alert` (watch on Kubernetes, v0.16.0): alerts of the watch, their status (pending, sent, failed) and their sheet |
| "Quelles alertes entre hier 18 h et ce matin 9 h ?" (v0.23.2) | `list_alerts` with `since` and `until`: a day, or a date and time in the tenant's time zone (`chat.timezone`, Europe/Paris); each alert says when it was drafted |
| "Qu'a trouvé le radar depuis lundi ?", "CVE-… est-elle sur le radar ?" (v0.23.2) | `list_radar_events`: the radar's events the watch team validated, from the shared intelligence service, newest first, counted by level; an event is public news, `list_alerts` says what concerns the tenant. Needs `intel.url` (the tenant's read token of the shared service). Only what the team validated: an empty answer is not "nothing was published" |
| "Quelles CVE ont été publiées depuis hier, avec leur heure de découverte ?", "nouvelles CVE critiques depuis lundi", "ajoutées au KEV cette semaine" (v0.23.4) | `list_new_cves`: the CVEs published or updated in the period (about 30 days back), newest first, each with when CVE.org published it, CVSS, KEV, EPSS, products, its CNA, and the alert the watch drafted for the tenant about it, if any. Needs `intel.url` |
| "Quelles nouvelles vulnérabilités depuis hier ?", "lesquelles concernent WordPress ?" (v0.29.0) | `list_new_cves` gives an overview by default: one entry per subject (WordPress, Linux kernel, else the vendor), ranked by KEV, tenant alert, highest CVSS, then count, with five CVE ids each; the model answers one bullet per subject, then `subject=WordPress` lists that subject's CVEs. Without a period, the last 24 hours, said in the answer. Before v0.29.0 the first page of the deltaLog came back: one CNA burst (nine WordPress plugins on 2026-11-21) hid everything else, and with no `since` the counts were the whole 30 days |
| "La veille tourne-t-elle ?", "quelles sources sont en erreur ?" (v0.23.4) | `get_watch_status`: the watch's last passage, the sources failing in a row, the alerts of the last 24 hours (watch on Kubernetes) |
| "Quelles applications n'ont pas encore de CPE validé ?" (v0.23.4) | `list_applications`: the applications table (`docs/sentinelone.md` §4) by state, with the hosts of each |
| "Quelle version d'NGVM tourne ?", "le run de ce matin est-il fini, avec quel LLM ?" (v0.23.9) | `get_platform_status`: the version of each service and of the latest run, its LLM and what it cost, the collectors late or refused |
| "Combien de temps verdict a-t-il tourné, et sur combien de findings ?" (v0.23.18) | `get_platform_status`: the decision step's duration and the run's up to the decisions, the findings read and decided (`timing_note`) |
| "Quels collecteurs ?", "quand OpenVAS a-t-il remonté ?", "quelle version sur le collecteur ?" (v0.23.9) | `list_collectors`: each collector and source, its last push, the age of its data, late or refused, the connector and the agent's version (needs `intake.enabled`); since v0.23.10 the next and last run of each connector |
| "Lance une synchro CMDB" (v0.23.10) | `request_connector_run`: a request a validator confirms on the review page (« Actions »), run by the collector at its next poll; `list_actions` tells when it is done (needs the tenant's database, LLD triage §16.10) |
| "Qui a lancé la synchro ?", "qui a validé l'alerte 42 ?" (v0.23.10) | `get_audit`: the audit journal, with who did what, when, through which service |
| "Par quoi commencer ?", "quel proxy porte le plus d'exposition ?" (v0.27.0) | `list_chokepoints`: the nodes the paths to the assets that matter go through, ranked by the findings behind them; drawn on the `/exposure` page (`docs/operations.md` §2) |
| "Où en est le run ?", "quelle étape a échoué ?", "le run de ce matin est-il fini ?" (v0.26.2) | `get_run_progress`: each step of the daily chain with its state, its duration and the pod to read its log in, then the numbers of the four pillars. The same thing to look at, as a page: `/run` of the review page (`docs/operations.md` §2) |

The questions the chat must answer, with the tool of each, are in `tests/chat-questions.yaml` (v0.23.4):
a test checks them against the tools' description; replay them in Open WebUI after an upgrade. When
no tool covers a question, the description of the tools tells the model to say so rather than answer
that nothing exists.

`what_changed` needs two runs in the decision service: the day after the first daily run with
v0.14.0 or later. The dates appear for the runs made with v0.15.2 or later.

## 9a. A model of a small context (v0.27.4)

Open WebUI sends the definition of every tool with every question. The 29 tools take about
10,000 tokens, each tool answer up to `NGVM_CHAT_MAX_CHARS` characters (8000, about 2,300 tokens),
and the conversation the rest. With a context of 16k tokens (Qwen3-14B on a 16 GB card) two answers
of the period's CVEs were enough to go over (`maximum context length is 16384 tokens`).

| Context of the model | `NGVM_CHAT_TOOLS` | `NGVM_CHAT_MAX_CHARS` |
| --- | --- | --- |
| 16k | `core` (about 4,300 tokens of definitions) | `4000` |
| 32k | empty (every tool) or `core` | `4000` to `8000` |
| 64k and more | empty | `8000` |

`core` is `get_run_summary`, `search_decisions`, `get_decision`, `get_cve`, `list_assets`,
`get_asset`, `get_fix_plan`, `what_changed`, `list_alerts`, `list_new_cves`, `get_watch_status` and
`get_run_progress`; add others by name (`core,list_chokepoints`). A tool left out answers that it is
not offered to this tenant's chat. Raising the model's context is the other way: vLLM's
`--max-model-len`, with `--kv-cache-dtype fp8` when the card is short of memory (`docs/llm.md`).

`get_cve` on a CVE that is in no decision of the run (v0.27.4) asks the shared intelligence service
and answers why: `newer_than_run` (the run could not see it: the watch's alerts say more),
`not_detected_at_run`, `unknown_to_ngvm` or `rejected`; `concerned` is null unless the answer is
known. Before, the chat read the decision service's 404 as « not concerned », for a CVE published
after the run. Since v0.28.2 a CVE the CVE list does not hold is `not_published` (reserved or not
published yet), and sources the shared service could not read are `source_unavailable` (ask again
later): neither says anything about the tenant. Every answer of the tools gives `today` (UTC), and the
description of the tools tells the model to compare dates with it: a model took a CVE of 2026 for « a
future CVE » against its own training date.

## 9. Limits

- Without `NGVM_OIDC_ISSUER`, local accounts made by the admin; with it, the provider's accounts
  (`docs/sign-in.md`).
- Documents in a neutral layout; the tenant's own Word and PowerPoint templates later.
- One replica on a volume (SQLite); PostgreSQL with the decision service (v0.18.0).
