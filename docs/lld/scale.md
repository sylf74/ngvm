# A run of 50 million findings — low-level design

| Item | Value |
| --- | --- |
| Status | Step 1 built in v0.39.0 (§10): the engine beside the present one, compared. The rest is proposed; a prototype is measured (§2) |
| Changes | Pillar 3 first (`verdict`), then the push of pillar 2 (`detect`) and the reading of pillar 4 (`dispatch`) |
| Read with | [`triage-prioritization.md`](triage-prioritization.md) §4 (decision), §5 (exposure), §15.8 (history) |
| Prototype | [`prototypes/scale/`](../../prototypes/scale/README.md) |

## 1. Need

One tenant with about 50 million findings from several scanners. The present design stops at about
300,000 decisions, for one reason: each step holds the whole run in memory and hands it to the next
as one JSON document (634 MB for 180,000 rows; about 170 GB for 50 million).

Goals, in order:

1. the same decisions as today, proved row by row, not "close to" them;
2. a context per finding: production or development, the paths that reach it, a virtual patch that covers
   this CVE on this path;
3. bounded memory, a run that resumes where it stopped;
4. an ACT reaches the tickets, the pages and the alerts without waiting for the end of the run;
5. what has not changed costs nothing to write.

Out of scope: the watch (pillar 1), whose work depends on the number of CVEs, not of findings.

## 2. What was measured

Prototype on PostgreSQL 16, **2 vCPU and 7 GB of memory in all** (database, workers and the rest), a local
disk of 3 GB/s, tables under row-level security read by an ordinary role. 114,155 assets, 60,000 CVEs. The
data is invented, except the mix of the SSVC inputs of the CVEs, taken from CISA's Vulnrichment.

| Step | First run | Next day |
| --- | --- | --- |
| Findings read (57.9 million collected rows, two tools overlapping) | 51.8 million | 51.9 million |
| Load of the collected rows (binary `COPY`), index, statistics, planning | 26 s | 28 s |
| Context, decision, comparison, writing, by 2 workers | **4 min 44 s** (182,000/s) | **2 min 41 s** (322,000/s) |
| Closing of the absent findings | — | 24 s (459,777 closed) |
| Findings written | 51.8 million | 1.85 million: 560,614 opened, 830,755 changed, 459,777 closed |
| Write-ahead log | 13.6 GB | 2.2 GB |
| First batch committed after | 1.0 s | 1.2 s |
| Share of the new ACT out after 10 %, 25 %, 50 % of the time | 46 %, 72 %, 82 % | 13 %, 71 %, 90 % |
| Difference with an independent recomputation of the whole | 0 | 0, one worker killed in the middle of the run |

Memory: 48 MB per worker, 3.3 GB used on the machine at the peak, database cache included. Table of the
findings: 3.5 GB, its indexes 2.3 GB. Disk used at the peak: 22 GB.

| Read, median | |
| --- | --- |
| Counts of the tenant per level, from the counters of the assets | 12 ms |
| The same counted on the findings | 3.9 s |
| ACT grouped by CVE, the 50 on most assets | 15 ms |
| The findings of an asset | 0.6 ms |
| A CVE present on most assets, the 100 highest | 71 ms |
| A CVE enters the KEV between two runs: its 18,124 findings decided again | 1.0 s |

The decision table gives the same level, BOD delay and request for a review as `Triage.run` on the 6,912
combinations a record and an asset can have (`check_table.py`).

**What the prototype does not measure**: Parquet or API downloads; what a scanner says of each finding
(package, installed and fixed versions), which will about double the storage; readers at work during the
run; replicated or network storage; the distribution of the real tenant; EPSS (5 % of the CVEs assumed
above the range).

## 3. What the measures change

The first ideas of 29 December were checked before being kept.

| Idea | Measure | Decision |
| --- | --- | --- |
| Most findings are TRACK from their CVE alone (a bound per CVE) | Of 247,662 CVEs, **38.6 %**; 22.8 % at Microsoft, 73.1 % for the Linux kernel. Only one combination of inputs has this bound: no exploitation, not automatable, partial impact, no KEV, EPSS below its range | Not the base of the design. The bound is kept to order work that is expensive (LLM), not to skip the decision |
| Deciding costs about 14 hours for 50 million (1,000 findings/s, `ghc-tdp`) | `Triage.run` without LLM decides about 40,000 findings/s in one process here. The 2 min 51 s of `ghc-tdp` also held the reading and writing of the documents and the LLM's rationales | The decision is not the bottleneck: the documents, the memory and the LLM are |
| Batches of 50,000 findings, whole assets | 0.5 s a batch on average, 1.3 s at most | Kept |
| The batches with ACT candidates first | Nearly every asset has one candidate at least: batches of whole assets cannot be sorted by CVE. Sorted by the asset's context (open first, then by mission), 72 % of the new ACT are out after a quarter of the time | Order by the asset's context |
| The next steps do not wait for the end | A batch and the tickets it asks for are one transaction | Kept |
| PostgreSQL alone, no message queue | `FOR UPDATE SKIP LOCKED`, a killed worker loses its batch only | Kept |
| A dedicated database server of 64 GB or more | 7 GB were enough for the prototype | Size it after a run on the target storage (§11) |

Two results matter more than the speed:

- **The context is what makes the result usable.** With every asset in the worst case (open, high mission, the
  built-in defaults), the same 50 million findings give 2.9 million ACT and 29.6 million ATTEND, instead of
  0.29 and 8.0 million with contexts known. Nobody can work through the first list.
- **Even with contexts known, 289,000 ACT remain**, on 3,310 CVEs and 68,600 assets. One ticket per asset and
  fix (`dispatch` today) cannot be the unit at this scale (§8).

These counts rest on an invented mix of assets. They give the order of magnitude, not a forecast.

## 4. Data model

The database is the reference; a run is a set of differences. Schema `verdict`, new tables, every one with
`tenant` and `ngvm.db.rls`. Assets, CVEs and packages have an integer key inside the tenant: a finding takes
about 70 bytes, against about 3 KB in `triage.json`.

| Table | One row per | Content |
| --- | --- | --- |
| `cve_input` | CVE | `vec`: its SSVC inputs as one small integer (§5); the sources and notes of each; EPSS and its raised state |
| `asset_context` | asset | `ctx`: exposure, mission & well-being, what is assumed; environment, zone, owner; counters per level |
| `asset_path` | asset and path from the internet | Service and port, zones crossed, the control in front (reverse proxy, WAF), sources and dates |
| `host_control` | asset and CVE | The virtual patch on the machine itself (Trend): rule, mode (`prevent`, `detect`), agent state, source, date |
| `control_cover` | control and CVE | The virtual patch on a path (WAF, network IPS): rule, mode, source, valid until |
| `firewall_rule` | firewall and rule | Local or edge: from, to, port, action, source, date. Says what a path lets through, never a CVE |
| `decision_rule` | policy, `vec`, `ctx` | Level, review, BOD delay: 13,824 rows per policy |
| `finding_state` | finding | `vec`, `ctx`, level, sources, review, opened and closed runs, policy |
| `finding_detail` | finding and source | Package, installed and fixed versions, first and last change, as references to shared rows |
| `finding_event` | change of a finding | Run, from, to. Append only; replaces the `levels` list of `verdict.findings` |
| `asset_scan` | asset and source | Last scan. "Last seen" of a finding is read from here |
| `batch` | run and batch | State, counts, times, worker |
| `outbox` | new ACT (or ATTEND) | What dispatch has to read |

Rules that make the volume bearable:

- **Nothing is written for a finding that has not changed.** Today every run updates `last_seen_at` on every
  finding: 50 million updates a day. The date belongs to the scan of the asset by a source (`asset_scan`).
- The finding keeps the `vec` and `ctx` **it was decided with**: its explanation stays true after the CVE or the
  asset has changed.
- `COPY FROM` is refused by PostgreSQL on a table under row-level security. The collected rows go to an
  unlogged stage table made for one tenant and one run, owned by the loading role, readable by no other, and
  dropped at the end of the run. `ngvm db check` must know these tables.

## 5. The decision as a table

A decision depends on a few discrete values, so every case is computed once, by the present code
(`ngvm.ssvc`, `verdict.policy.escalate`), when the policy changes:

- `vec`, 384 values: exploitation (3) × automatable (2) × technical impact (2) × KEV (2) × raised by EPSS (2)
  × what is uncertain (automatable or impact estimated, exploitation without assessment, GTI unconfirmed: 8);
- `ctx`, 36 values: exposure (3) × mission & well-being (3) × what is assumed (exposure, mission: 4).

The SQL never holds a rule: it joins. The LLM still decides nothing.

Not in the table, and added to `review` per finding: a version not confirmed, a scanner's score far above
a TRACK, an attack path (§4.5 and §5.6 of the triage LLD). An accepted risk leaves the level as it is and
takes the finding out of the lists.

**One behaviour changed, in both engines: the EPSS range (agreed on 29 December, v0.39.0).** Inside the range, the
raise of the previous run is kept. This state was the finding's: a CVE inside the range could be ATTEND on a machine
seen before and TRACK on an identical machine seen since. It is the CVE's now: both are ATTEND.

**Explanation.** v0.38.0's page is computed from `vec`, `ctx`, the policy and the sources of the CVE and of
the asset. It is no longer stored: 0.2 ms to read the values. The template rationale is written on demand;
the LLM's per CVE and level, for ACT and ATTEND only, after the decision and outside the run.

## 6. The context of a finding

Three layers, each computed again only when what it rests on changes:

1. **Asset**: exposure, mission, environment, zone, by the rules of today (§5 and §14.3 of the triage LLD).
   Production or development acts through the mission: a rule on a tag or a name, or the CMDB, sets a
   development machine to `support` or `minimal`. No new decision point.
2. **Path**: how the internet reaches the asset, and through which control. Several paths are kept: one path
   without protection is enough to be open.
3. **Finding**: an open asset is `controlled` **for this CVE** when a virtual patch on the machine covers it, or
   when every path from the internet has a control that covers it. When the scanner gives the port, only the
   paths to that service count, and a firewall that closes the port cuts them; without it, all count.

Layer 3 costs little: it concerns open assets only (5 % here, 220,628 findings mitigated), and 97.8 % of
the findings are settled by the CVE and the asset.

**Effect of a virtual patch on the level.** SSVC's `controlled` covers it: "protected by measures that
reliably interrupt an attack". With the present policy, unchanged, exposure acts through the BOD 26-04 table:

| CVE | Mission & well-being | Open | With a virtual patch on every path |
| --- | --- | --- | --- |
| Not exploited (none or poc), automatable, total | low | ACT | TRACK |
| Not exploited, automatable, total | high | ACT | ATTEND |
| Exploited, in the KEV, not automatable, total | low, medium | ACT | ATTEND |
| Exploited, automatable, total, in the KEV | any | ACT | ACT |
| Exploited, total or automatable | high | ACT | ACT |

In the prototype 94 % of the ACT it touches are avoided (11,553 of 12,241). The rest stays ACT because the CVE
is exploited: a WAF rule can be bypassed, and the internal network still reaches the machine. For these, exposure is not enough: a rule of its own is needed (below).

**What breaks a path, and what proves it.** NGVM never deduces a cut from silence: a path nobody has seen is not
a path that does not exist. It reads what the tools say.

| Source | What it says | What it cuts |
| --- | --- | --- |
| Trend Server & Workload Protection | The intrusion prevention rules of each machine, each rule with its CVEs and its mode (detect or prevent) | The attack **on the machine**, whatever the network path, the internal ones included |
| Trend network IPS, WAF | A rule covers a CVE on what crosses the control | The paths through it only |
| Local firewall (nftables, firewalld, ufw, Windows) | The ports the machine accepts, and from where | The path to a port, for every CVE of the service behind it |
| Edge firewall | The flows allowed between zones and from the internet | The same, for a whole zone; replaces the declared `flows` by the real ones |

A firewall is not a virtual patch: it knows ports, not CVEs. It needs the port of the finding.

**An exploited CVE (proposed; the principle is agreed, the proof to confirm).** A policy rule
`mitigated_act_to_attend`, off by default, the first that lowers a level (since v0.34.1 the policy only raises).
It lowers ACT to ATTEND, never to TRACK: the fix stays due. It needs one of:

- a virtual patch on the machine: rule covering the CVE, in `prevent`, engine inline, agent seen within a day;
- a control on the path, tested: the attack replayed and blocked, no other path known, the test recent.

It never applies to a CVE exploited locally (CVSS `AV:L` or `AV:P`): these controls read the network. A rule read
but not tested on a path, or declared, leaves the ACT with the mention "protection to prove". The context gets one
more value, `mitigated`: 27,648 rows in the table instead of 13,824.

Limits to show with the decision: an encrypted flow the engine cannot read is not covered; a rule covers a known way
to exploit, not every one.

Guards: only a control that blocks counts; a cover has a source and an end date; when it ends or its rule
goes back to detection, the findings are decided again the same day, and the change is a downgrade or a
raise shown as such (§5.8 of the triage LLD).

## 7. A run

```text
collected files ─► stage (COPY) ─► batches planned ─► workers ─► closing ─► indicators, report
                                                       │ one transaction per batch
                                                       ├─ finding_state, finding_event
                                                       ├─ counters of the assets
                                                       ├─ outbox ─► dispatch, alerts
                                                       └─ absent findings noted, not closed
```

| State of a batch | Meaning |
| --- | --- |
| `ready` | Planned: whole assets, about 50,000 findings, the open and critical assets first |
| `decided` | Committed: the pages, the chat and dispatch see it |
| `failed` | Three tries failed: the others go on, the run ends partial (exit 3) and closes nothing |

Publication and dispatch are not states of the batch: a committed batch is published, and dispatch has its
own position in the outbox. One consumer that is late never holds a run back.

**A worker** takes the first `ready` batch (`FOR UPDATE SKIP LOCKED`), and in one statement joins the stage, the
context, the CVEs and the table, compares with `finding_state`, writes the differences, notes the absent. Killed,
its transaction is rolled back and the batch is `ready` again. Two workers per run at first.

**Closing, at the end of the run only.** A finding is closed when it is absent, its asset was scanned again by a
source that had seen it, and that source's collection ended complete. Else it is `unverified`, as today
(v0.18.1). A new guard: above a share of the open findings of a source (`verdict.close_max_share`, 10 %
proposed), nothing is closed and an analyst confirms. On 20 November a run short of records closed 58,397
findings by mistake.

**Rapid7 is a case of its own.** Its [documentation](https://docs.rapid7.com/insightvm/bulk-export-api/) gives no
scan date in the asset export, so "scanned again" cannot be read there. The remediation export has one row per
finding with `lastRemoved`, over 31 days at most: for this source a finding is closed when Rapid7 says it was
removed. A finding absent from the full export and from the remediations is `unverified`.

**Between two runs**, a change of a CVE (KEV, EPSS crossing its range, CISA's assessment), of a context or of a
virtual patch decides again the findings it touches, without a collection. A new KEV no longer waits for the
next morning.

**Two runs at once**: one run per tenant, an advisory lock; a change between two runs takes the lock per CVE.

## 8. The other pillars

| Who | Today | At this scale |
| --- | --- | --- |
| `detect` | Pushes a detection file, read whole (200 MiB at most) | Files in parts, loaded as they come. Rapid7 InsightVM through its Bulk Export API (Parquet: the vulnerabilities in full, with their port, once a day; the remediations by dates); Orca and SentinelOne: a bulk or a delta export to ask of the vendors |
| Decision service, pages, chat | The last run held in memory (`RunIndex`) | Queries on the tables; lists by page with a key, never an offset; the contract `verdict.v1` unchanged where it can be |
| `dispatch` | Reads the run, one ticket per asset and fix | Reads the outbox; **one ticket per fix and owner**, its assets as a list that follows the remediation |
| Reporting (Grafana) | Every decision of every run | Aggregates per run (level, owner, zone, priority, CVE) and the ACT in detail |
| SLA (D19) | Computed on every row | Compiled to a priority from facts of the CVE and of the asset; stored for the findings that have one |
| `triage.json`, `triage.csv` | Whole run | Kept for the file engine; an export on request (ACT and ATTEND) for the other |

The file engine (GitLab mode, small tenants) stays. Both share the same rules; a test runs the same
findings through both.

## 9. Failure modes

| Failure | Effect |
| --- | --- |
| A worker or the pod dies | Its batch is done again; the committed ones stay. The run resumes, it does not start over |
| The database restarts | Same; the stage table is unlogged and empty after a crash of PostgreSQL: it is loaded again, the batches already decided are not |
| A source's export is cut short | Its findings are not closed; the run is partial and says which source |
| The policy changes | A new table, then every finding decided again: a run without a collection |
| A CVE has no record | Findings kept as they were, counted as undecided (v0.28.2) |
| Dispatch or the ITSM is down | The outbox grows; the run is not affected |

## 10. Steps

Each step is a version that can be deployed, and small tenants see no change until the last.

| Step | Content | Accepted when |
| --- | --- | --- |
| 1 | The tables, the stage, the table of the decisions, the workers; `NGVM_ENGINE=files\|both\|database`. With `both`, the database engine runs beside the present one and the differences are listed | No difference over several runs of the largest tenant (184,000 findings) |
| 2 | The pages, the chat and the contract `verdict.v1` read the tables | `ghc-tdp` on `database`, its memory back under 1 GB |
| 3 | Outbox, dispatch per fix and owner, closing with its guard, decisions between two runs | A KEV of the day gives its tickets without a run |
| 4 | Virtual patches on the machine (Trend), then local and edge firewalls, then paths and WAF | A finding covered by a Trend rule in `prevent` changes level, one in `detect` does not, and the page says why |
| 5 | Rapid7's bulk export, then the other sources | A first real load of the large tenant |

**Step 1 as built (v0.39.0)**, `verdict/src/verdict/engine/`: `codes.py` (the table), `schema.py` (migration 5 of the
schema `verdict`), `run.py`; called by `verdict run --engine both` (`NGVM_ENGINE`) once the file engine has written
its files. Tables: `engine_run`, `engine_policy`, `decision_rule`, `cve_input`, `asset_context`, `finding_state`,
`finding_event`, `batch`. The inputs are the run's, in memory; each finding is staged with the file engine's level,
review and BOD delay, read by the comparison only. What it leaves for later: `NGVM_ENGINE=database` (refused: no
page reads the tables), closing (a finding no longer read is marked `absent_run`, in one statement at the end rather
than batch by batch), sources and details of a finding, paths, controls, outbox. A run killed is done again whole; what
it had committed is found unchanged. One run per tenant at a time, by an advisory lock.

## 11. Infrastructure

The prototype says that 50 million findings do not need an exceptional server; it does not say that a
shared node with replicated storage will do. A first run writes 13.6 GB of log, a daily one 2.2 GB, doubled by
each replica. Before choosing: the prototype run on the target storage (`local-path` and `longhorn-retain`
at work). Starting proposal to confirm by that run: a database of its own, 4 to 8 vCPU, 32 GB, 200 GB of
local SSD. The working nodes of 16 GB also carry the other tenants.

## 12. To settle

Agreed on 29 December: production or development comes from the CMDB and from the tools (tags of the scanners, the
cloud and the EDR, zones of the firewalls); the state of the EPSS range is the CVE's. Put off, because the answer
changes from one client to the next: which Trend modules, which edge firewalls. The connectors of §6 are therefore
options per tenant, and a client with none of them keeps the decisions of today.

| Question | Why it matters | Proposal |
| --- | --- | --- |
| Which proof lowers an ACT on an exploited CVE? | The first rule that lowers a level | A Trend rule in `prevent` on the machine, or a tested control on the path (§6) |
| Which Trend modules, and does the API give the mitigation state per machine and CVE? | One call per machine, or one export | Server & Workload Protection first: its rules carry the CVEs |
| Which edge firewalls, and who gives their rules? | One connector per vendor or per manager | The manager's read-only API, or an export of the rules |
| Unit of the tickets | 289,000 ACT here | One per fix and owner |
| Real mix of the large tenant: assets, distinct CVEs, share exposed, changes a day | The volumes of §3 are invented | An export of counts, without names |
| Does `lastRemoved` also cover an asset deleted from Rapid7? | Its findings would stay `unverified` for ever | To check on a first export |
