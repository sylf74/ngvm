# The guided interface (v0.35.0)

Two screens for whoever has a decision to take, in words rather than in tables. They are on the host of
the alerts, behind the same sign-in; the detailed pages stay where they were, one click away.

## 1. Today (`/home`)

It takes the place of the central page of v0.28.0.

| Part | What it says | Where it comes from |
| --- | --- | --- |
| The sentence of the day | How many decisions need a hand. One decision is **one CVE**, whatever the number of assets | The CVEs decided ACT in the last run, without those whose risk is accepted nor those whose every finding is in an open ticket |
| The path of the day | Vulnerability intelligence (new CVEs of 24 h, alerts), detect (sources fresh or late), decide, act (tickets open, due today, overdue) | The shared intelligence service, the watch, detection and dispatch services |
| Your next actions | The first five, the soonest due first: why in one line, the assets, KEV, EPSS ↑ when it raised the decision, whether a fix is reported | The run. The due date is the client's SLA, else BOD 26-04, as for the tickets |
| Exposure at a glance | The findings (one CVE on one asset) per level, over the runs kept (7 by default), and what the policy raised | The runs of the decision service |
| One move, biggest gain | The asset on the most attack paths | The chokepoints (`attack-paths.md`); absent when the run computed none |
| How the run went | Each step with its time; a partial or failed one with the lines of its log | The steps of the run |

A figure no service gives is said missing; a service that does not answer leaves the rest of the page. When
the run stopped before publishing its decisions, the page says that those shown are of the run before.

## 2. The guided review (`/review`)

One CVE at a time, in four steps: **what happened** (the CVE record, when it was listed as exploited, the
fix), **where it touches you** (each asset, how it is reached, its owner, its own decision), **why this
decision** (the four questions of the SSVC tree with the source of each answer, then what the policy did),
**what to do** (the fixes the scanners reported, on which assets, by when). No workaround is proposed when
no source gave one.

At the last step:

- **Create the ticket** opens the page of the requests for remediation on this CVE, where a member of the
  group of remediators confirms (`dispatch.page` of the chart). Without that page, the step says how the
  tickets leave.
- **Accept the risk…** shows the entry to complete for `exceptions.yaml`. The page writes nothing: the
  client's approver accepts by the merge request ([`accepted-risks.md`](accepted-risks.md)).

The list is read again every few seconds: a CVE leaves it when the dispatch service has sent its tickets.

## 3. Language, look, names

- The two screens are in the language of the client (`client.yaml`), English or French; `EN · FR` in the bar
  changes it, and the choice follows from screen to screen. The detailed pages are in English.
- Every page of NGVM has the same bar and colours (`ngvm/src/ngvm/theme.py`), the page of the requests for
  remediation included. No script, nothing fetched from outside: the two typefaces (Space Grotesk and Inter,
  SIL Open Font License) are served at `/fonts/`.
- A reader sees **Vulnerability intelligence** (in French "Veille et intelligence des vulnérabilités") where the pages, the
  Teams cards and the mails said the watch or the radar. The technical names do not change: `via`,
  `NGVM_WATCH_*`, the CronJob, the files, the API.
- The bar names one tenant, the one of the host. There is no list of tenants to choose from: each has its
  own sign-in, and the page of a client must not name another.

## 4. Looking at it without a cluster

`python -m tests.guided_demo <folder>` writes the pages of an invented tenant as files.
