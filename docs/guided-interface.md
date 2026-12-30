# The guided interface (v0.35.0, paths v0.37.0)

Three screens for whoever has a decision to take, in words rather than in tables. They are on the host of
the alerts, behind the same sign-in; the detailed pages stay where they were, one click away.

## 1. Today (`/home`)

It takes the place of the central page of v0.28.0.

| Part | What it says | Where it comes from |
| --- | --- | --- |
| The sentence of the day | How many decisions need a hand. One decision is **one CVE**, whatever the number of assets | The CVEs decided ACT in the last run, without those whose risk is accepted nor those whose every finding is in an open ticket |
| The path of the day | Vulnerability intelligence (new CVEs of 24 h, alerts), detect (sources fresh or late), decide, act (tickets open, due today, overdue) | The shared intelligence service, the watch, detection and dispatch services |
| Your next actions | The first five, the soonest due first: why in one line, the assets, KEV, EPSS ↑ when it raised the decision, whether a fix is reported | The run. The due date is the client's SLA, else BOD 26-04, as for the tickets |
| Exposure at a glance | The findings (one CVE on one asset) per level, over the runs kept (7 by default), and what the policy raised | The runs of the decision service |
| One move, biggest gain | The asset on the most attack paths, with a link to its paths (`/paths`) | The chokepoints (`attack-paths.md`); absent when the run computed none |
| How the run went | Each step with its time; a partial or failed one with the lines of its log | The steps of the run |

A figure no service gives is said missing; a service that does not answer leaves the rest of the page. When
the run stopped before publishing its decisions, the page says that those shown are of the run before.

## 2. The guided review (`/review`)

One CVE at a time, in four steps: **what happened** (the CVE record, when it was listed as exploited, the
fix), **where it touches you** (each asset, how it is reached, its owner, its own decision), **why this
decision** (the four questions of the SSVC tree with the source of each answer, then each rule of the policy
with what it did or why it did not, and what would change the decision; v0.38.0),
**what to do** (the fixes the scanners reported, on which assets, by when). No workaround is proposed when
no source gave one.

At the last step:

- **Create the ticket** opens the page of the requests for remediation on this CVE, where a member of the
  group of remediators confirms (`dispatch.page` of the chart). Without that page, the step says how the
  tickets leave.
- **Accept the risk…** shows the entry to complete for `exceptions.yaml`. The page writes nothing: the
  client's approver accepts by the merge request ([`accepted-risks.md`](accepted-risks.md)).

The list is read again every few seconds: a CVE leaves it when the dispatch service has sent its tickets.

At **where it touches you**, each asset shows how it is reached as a line of steps (the internet, what was
crossed, the asset; "no known path" when nothing seen or declared shows it), how many attack paths it is on, whether
it is a chokepoint, and **See the paths** (`/paths?asset=`).

## 3. The paths (`/paths`, v0.37.0)

The exposure path of an asset and the attack paths of the run, drawn. The drawings are SVG written by the
tools server (`verdict/src/verdict/service/pathdraw.py`): no script, nothing fetched, the page keeps its
Content-Security-Policy. Each box links to the paths of its asset; each drawing has **Download (SVG)**, a file
that opens on its own (white background, same colours) for a report or a deck.

| Address | What it shows |
| --- | --- |
| `/paths` | The map: every attack path of the run in one drawing, the internet on the left, the targets on the right, a column per step, links as thick as the paths they carry; the chokepoints ringed in orange with the number of paths they cut; **Where to cut first** (the chokepoints, most paths first, with the decision that speaks for each); the targets |
| `/paths?asset=<id or name>` | **How it is reached**: the exposure path, a box per step, each crossing with what was crossed, the source that saw it and when (an assumed exposure says so instead of a drawing). **From the internet to what matters**: for each attack path that starts at this asset, its exposure path followed by the path. **The attack paths it is on**: each one, the asset outlined in red |
| `/paths?target=<name>` | The paths to one target, drawn together, then one by one |

What the boxes say: the role on the path (entry, pivot, target), the exposure and the zone, and under the box
the ACT or ATTEND decision that speaks for the asset (red or orange pill). A zone NGVM crossed is a box of its
own; on a path a tool found (Tenable One, BloodHound), a step that is not a host of the run (an identity, a
group, a right) is a dashed box, "unseen step". The map draws the first 40 paths, a column holds ten boxes; the
others are counted under it. The data come from `GET /v1/tenants/<t>/attack-paths` (the decision service, in
the contract `verdict.v1.yaml`) and from `assets/<id>/exposure`, which gives since v0.37.0 the decision that
speaks for the asset (`top`). How the paths are computed or collected: [`attack-paths.md`](attack-paths.md).

The page is routed by oauth2-proxy like the others (`review.yaml`); each visit and each download is written to
the audit journal (`page:paths`).

## 4. Language, look, names

- The guided screens (Today, the review, the paths) are in the language of the client (`client.yaml`), English or French; `EN · FR` in the bar
  changes it, and the choice follows from screen to screen. The detailed pages are in English.
- Every page of NGVM has the same bar and colours (`ngvm/src/ngvm/theme.py`), the page of the requests for
  remediation included. No script, nothing fetched from outside: the two typefaces (Space Grotesk and Inter,
  SIL Open Font License) are served at `/fonts/`.
- The client's logo (v0.39.1): `logo.png` in the tenant project, beside `client.yaml`, shown on a white ground before the
  tenant's name. A real PNG, 100 kB and 2000 x 2000 pixels at most (`ngvm validate` says why it refuses one); a width of
  400 pixels is plenty. It is served at `/logo.png` by the tool server, the only image the pages accept.
- **Reports** (`/reports`, v0.39.1): the findings run after run (the last run of each day, of the 30 kept), the delays, the
  coverage, what was fixed in 30 days (with the tenant's database), the tickets. This tenant's figures only. Two buttons go
  further, each on or off in `client.yaml`; off, or without an address, a button is greyed. Turning Grafana off greys its
  button, the portal stays as it is.

  ```yaml
  reports:
    grafana: on            # the default; its address is NGVM_GRAFANA_URL. Its readers see every tenant they are given
    metrics:               # METRICS, the reference reporting platform: off without this section
      enabled: on
      url: https://metrics.example.org/clients/{tenant}   # https only; {tenant}: the client's id
  ```
- The detailed pages say their times in the tenant's time zone (`NGVM_TIMEZONE`, v0.39.1) with its offset in the header.
- A reader sees **Vulnerability intelligence** (in French "Veille et intelligence des vulnérabilités") where the pages, the
  Teams cards and the mails said the watch or the radar. The technical names do not change: `via`,
  `NGVM_WATCH_*`, the CronJob, the files, the API.
- The bar names one tenant, the one of the host. There is no list of tenants to choose from: each has its
  own sign-in, and the page of a client must not name another.

## 5. Looking at it without a cluster

`python -m tests.guided_demo <folder>` writes the pages of an invented tenant as files, the paths pages
and one drawing as an SVG file included.
