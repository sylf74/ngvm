# Watch mode: alerts before the morning press review

Every 10 minutes, each client project checks what is new and drafts an alert when it concerns the
client. An analyst validates it with one click; only then is it mailed to the client.

```
every 10 min   the sources of config/watch-sources.yaml, in three categories:
                 institutional  CERT-FR (alerts, advisories), CISA (KEV, advisories), CERT-EU, ...
                 vendor         Microsoft, Cisco, Fortinet, Palo Alto, HPE (RSS), Siemens (CSAF),
                                and vendors without a feed (Dell, Lenovo, Supermicro, AMI, VMware,
                                Ivanti...) through their CVE records as CNAs
                 research       Zero Day Initiative
      |
      v        does it concern this client?
               - a CVE matches a declared asset (vendor / product / CPE / versions), or
               - the publication (or the CVE record) names a declared product or a watchlist entry
               - the client's last daily inventory found the CVE on one of its hosts
               - a CVE already alerted comes back only as an update, on a material change
                 (new CVE, new asset, new fix, KEV; v0.34.1)
               - five information alerts or more on one product and the same assets, only possibly
                 concerned, in one passage are one alert with every CVE (v0.28.2: a burst of the
                 Linux kernel's CNA made 150 mails in three hours)
      v
               alert sheet (English reference, team layout): the CVE and its sources (who published it,
               exactly when, the reference link), why now, table of the assets concerned, product,
               type, CVSS, main impact, exploitation status, fixes, description, delay and its source,
               links; its kind: Alerte, Hot Topic or Information (v0.29.0)
      v
               mail to the analysts (NGVM_ANALYST_TO), naming the recipients, with a link
      v
               analyst runs the manual job "send-alerts"  ->  mail to the client's contacts
```

Sources (`config/watch-sources.yaml`, or `watch-sources.yaml` in a client project to replace it):

| kind | reads | notes |
| --- | --- | --- |
| `certfr` | CERT-FR RSS, then the JSON view of each publication | affected systems, risks, vendor advisories |
| `kev` | CISA KEV | always urgent |
| `cvelist` | new CVE records (cvelistV5 delta log) | matched against assets and watchlist |
| `rss` | RSS 2.0, Atom, RDF | CVE ids and product names taken from title and summary |
| `csaf` | CSAF provider metadata, then `changes.csv` or ROLIE | products, fixes and severity in the sheet |
| `cna` | nothing by itself | labels the CVE records of a vendor without a feed |
| `intel` | the feed of the shared intelligence service (v0.22.0) | the radar's validated events and GTI's vulnerabilities on the technologies watched, matched like any publication (`docs/radar.md`); nothing without `NGVM_INTEL_URL` |
| `gti` | a GTI search (v0.22.0, licensed) | the radar of the watch team only |

A source is read for the first time only to record its current state (no flood of old news).
Sources marked `enabled: false` have URLs still to be checked from the runner:

```bash
via check-sources --sources config/watch-sources.yaml
```

Levels:

| Level | When | Sent for |
| --- | --- | --- |
| `urgent` | KEV, CERT-FR alert, exploitation or proof of concept reported by CISA, or a critical CVE on an Internet-exposed asset | every client |
| `info` | CERT-FR advisory on a product of the client, without the above | clients with `alerts.level: all` |

## Assets concerned and the daily inventory (v0.11.2)

The watch reads the client's last daily inventory: `work/assets/<client>/assets.json` and
`findings.json`, which the daily `triage` job leaves in the runner cache (key `inventory`, since
v0.11.3). Without that copy (first run, cache cleared, another runner), the watch asks GitLab for
the artifacts of the last `triage` job; GitLab only serves the latest successful pipeline of the
branch, which is nearly always a watch, unless `NGVM_GITLAB_TOKEN` is set. With several runners,
give them a shared cache (S3, MinIO) so that the watch finds the copy. An alert then also covers a CVE the daily
pipeline found on a host, even when no declared asset or watchlist entry names the product, and a
critical CVE on a host the external scan reaches is urgent.

The sheet lists the assets concerned in a table:

| Column | From |
| --- | --- |
| Actif | Asset name (detected), description (declared), product (watchlist) |
| Zone | Declared asset or profile rule |
| Exposition | Exposure and its source (external scan, declared, rule, assumed) |
| Version installée / corrigée | Package and versions observed by the scanners |
| Responsable | Owner, when declared or set by a rule |
| Source | Detected (package scan, dnf updates, network scan, external scan), packages listed (source, date; v0.23.0), declared, watchlist, product cited by the publication |
| Preuve (v0.23.0) | Level of proof: confirmed (a scan saw the flaw), exposed (an affected version is installed or declared), embedded (the firmware of an appliance is in the affected range, v0.23.6, `docs/appliances.md`), possible (the product is there, its version not decided) |

Under the table: "Inventaire du JJ/MM/AAAA", the date of the inventory used. The job log says
which inventory was read; older than 8 days it is flagged `WARN`, and without one (no daily run
yet, artifacts expired after 30 days) the watch goes on with the declared assets only.
`via watch --inventory none` disables it, `--inventory <dir>` reads a local copy.

Since v0.23.0 (HLD D20) a CVE published since the last daily run is also matched against the
packages listed on each host by that run: the watch reads the package advisories of the
distributions for the CVE (Red Hat for RHEL, Rocky Linux and AlmaLinux; OSV for Debian and Ubuntu;
only the CVE id leaves) and names the hosts that hold an affected version, level `exposed`, with the
fixed version or "no fix yet". Before the distribution has published (a new CVE often comes first),
a host with a package named like the product is `possible`. The job log says on how many hosts the
packages are listed (`packages listed on N hosts`); a v0.22.2 collector does not give the source
package of the libraries (`openssl-libs` of `openssl`): move the collectors to v0.23.0.

## The mail: its kind and its layout (v0.29.0)

Every alert mail has a kind, the first thing the client sees: the tag of its header and the start of
its subject (`[Alert] …`, in French `[Alerte] …`).

| Kind | Tag | Default rule (first that matches) |
| --- | --- | --- |
| Alerte | red `#b42318` | triaged: the last run's decision is ACT; not triaged: the CVE is in KEV |
| Hot Topic | orange `#c2410c` | triaged: ATTEND with KEV, or ATTEND with EPSS ≥ 0.10; not triaged: not in KEV, EPSS ≥ 0.80 |
| Information | blue `#1d5fa8` | no rule matched |

"Triaged" means the last daily run decided a CVE of the alert on an asset of the tenant: the step
`inventory` sends the run's decisions to the watch with the assets (`decisions` of
`ngvm.watch_findings/1`); a CVE newer than the run is not triaged. With several assets the strongest
decision counts. The rules are the profile's, `alerts.kinds`, each list replacing its default; the
thresholds are values of the profile:

```yaml
alerts:
  kinds:
    triaged:
      - {kind: alerte, when: {decision: ACT}}
      - {kind: hot_topic, when: {decision: ATTEND, kev: true}}
      - {kind: hot_topic, when: {decision: ATTEND, epss_min: 0.10}}
    untriaged:
      - {kind: alerte, when: {kev: true}}
      - {kind: hot_topic, when: {kev: false, epss_min: 0.80}}
```

A rule may test `decision` (one or a list), `kev`, `epss_min` (0 to 1) and `cvss_min`. The line
under the title says which rule gave the kind ("Classed Alert: CVE in the KEV catalog, not yet
assessed by the triage"); the journal keeps it (`kind` of the alert). The watch's `level` (urgent,
info) still decides whether an alert is drafted at all.

The sheet opens on **CVE and sources**: each CVE with its CVSS, KEV and EPSS, then who published
what and when, oldest first, in the client's time zone and in UTC (the time zone of its `sla`, else
Europe/Paris for a French client, else UTC): the CNA of the record (`assignerShortName`, its vendor
advisory or the record on cve.org), the watch's publication (CERT-FR, a vendor, a research source),
the vendor advisories it cites, the addition to KEV, the radar's sources, GTI's first exploitation (a
date, never its prose). The **recommended delay** says where it comes from: the client's SLA when one
of its rules holds on what the watch knows (KEV, exposure, EPSS, CVSS, the run's decision), with the
BOD 26-04 delay of the same case on the next line; else CISA BOD 26-04 with its inputs (KEV, exposure,
automatable, technical impact), and, when the SLA's rules need the triage's decision, that the
contractual delay is set by the next daily run.

The HTML is laid out from the sheet's Markdown (`via.alert.mailhtml`), so a sheet an analyst edits
or translates keeps the layout: a centred table of 680 px with inline styles (what mail clients and
Outlook keep), a header band tinted by the kind, the CVE block in slate blue with white text, the
assets as a table, product, type, CVSS and impact in one table, the exploitation status in four
tiles, the delay in a box, the vendor and CERT-FR advisories as buttons. Outlook for Windows draws
square corners. The mail names no product: the sender is `NGVM_MAIL_FROM`, the footer gives the
alert's reference and when it was issued. The text part of the mail is the Markdown. The analysts'
mail carries the validation note above the sheet; it is never in the client's mail.

### Which kinds are mailed (v0.29.1)

Every drafted alert is mailed to the analysts (`NGVM_ANALYST_TO`) unless the profile chooses:

```yaml
alerts:
  level: all
  mail_kinds: [alerte, hot_topic]
  information_mail:
    watchlist: true
    products: ["Microsoft Exchange Server", "VyOS"]
```

`mail_kinds` lists the kinds mailed (every kind without it). `information_mail` keeps mailing an
Information alert on a product of the watchlist (`watchlist: true`) or naming a product of
`products` (the publication, the records' affected products). An alert not mailed is drafted all the
same: it is on the review page, in the chat (`list_alerts`) and in the journal, and the log of the
passage says `analysts: <id> not mailed (kind information not in alerts.mail_kinds)`; the Teams
channel follows the same choice. With `level: urgent` (the default) a Hot Topic that is not urgent for
the watch (no KEV, no proof of concept, not a critical CVE on an exposed asset) is not drafted at
all: `level: all` with `mail_kinds` drafts every alert and mails only the kinds chosen. The index of
the passage keeps the choice (`mail`, `mail_why`).

## Validation and sending (v0.11.3)

The analysts' mail gives the alert's number in its pipeline ("Alerte n° 2 sur 3") and its id. In
the pipeline the mail links to, ▶ on `send-alerts` sends every alert of that pipeline. To send only
some of them, open the job's form (the arrow next to ▶) and set the variable `NGVM_SEND_ONLY` to
their numbers or ids, e.g. `1 3`. An unknown number or id sends nothing: the job fails and says
which; correct it and run the job again.

What happened is kept in three places:

| File | Where | Content |
| --- | --- | --- |
| `alerts/index.json`, `*.md`, `*.html` | `watch` job artifacts (14 days) | The alerts of that run |
| `alerts/sent.json` | `send-alerts` job artifacts (90 days) | The mails sent to the client by that job: alert, recipients, result |
| `alerts-log.jsonl` | Runner cache `.watch/`, copied into the artifacts of every `watch` and `send-alerts` job | Journal of every alert: drafted, mailed to the analysts (or failed), sent to the client (or failed); the last 5,000 events |

To find an alert or a mail, open the artifacts of the latest `watch` job and read
`alerts/alerts-log.jsonl` (one JSON line per event, with the pipeline link).

**Editing a sheet before sending (v0.11.4):** put the corrected text in `edits/<alert id>.md`
(and, for the Word file, `edits/<alert id>.docx`) of the client project, on the default branch,
then ▶ on `send-alerts`. The links in the analysts' mail lead to the text and the Word file to
start from. An edited sheet that cites a CVE the alert does not is refused. See
`docs/alert-word.md`.

**Word and PDF (v0.11.4):** with `alerts.attach` in `client.yaml`, every alert also comes as a
Word file, filled from the client's template (`templates/alert.<lang>.docx`, `templates/alert.docx`)
or the neutral one of the language. The
analysts receive the Word file; the client receives it (`docx`), or a PDF made from it at sending
time (`pdf`), or both (`docs/alert-word.md`).

**Checking the mail settings:** run a pipeline (Build > Pipelines > New pipeline, or ▶ on a
schedule), then ▶ on the manual job `test-mail`. It sends one message to `NGVM_ANALYST_TO`, or to
the addresses set as `NGVM_TEST_TO` in its form, and prints the sender and the transport.

**Source failures:** a source that fails once (a vendor site down for a few minutes) is a `WARN`
line in the log; it becomes an error, and the job a warning (orange), after 3 failed runs in a row
(`NGVM_SOURCE_FAILURES`). One successful run resets the count.

**CISA advisories:** read as CSAF from CISA's repository on GitHub (`cisagov/CSAF`, ICS and IT
advisories, products and fixes included), since the RSS feed of cisa.gov answers 403 to the
runners (v0.11.3).

Facts in the sheet (identifiers, scores, versions, dates, links, assets) are written by code from
the sources. The local LLM only writes "impact principal" and "description" from those facts and
the source texts, behind the same guard as the triage rationales; on rejection the sheet uses the
CERT-FR summary or the vendor's description.

## Set-up

1. Group `vulnops` > Settings > CI/CD > Variables (shared by all clients):

   | Key | Example | Options |
   | --- | --- | --- |
   | `NGVM_SMTP_HOST` | `smtp.example.com` | Visible |
   | `NGVM_SMTP_PORT` | `587` | Visible |
   | `NGVM_SMTP_TLS` | `starttls` (or `ssl`, `none`) | Visible |
   | `NGVM_SMTP_USER` | `alerts@example.com` | Visible |
   | `NGVM_SMTP_PASSWORD` | | Masked and hidden, protected |
   | `NGVM_MAIL_FROM` | `Veille vulnérabilités <alerts@example.com>` | Visible |
   | `NGVM_ANALYST_TO` | `analyst1@example.com, analyst2@example.com` | Visible |

   Without `NGVM_SMTP_HOST`, nothing is sent: messages are written to `alerts/outbox/*.eml`
   (job artifacts), which is a convenient dry run.

   **Per client:** a variable set on a client project overrides the group's one. A client whose
   alerts must leave from its own Microsoft 365 tenant (or another relay) gets its own mail
   variables in its project; the others use the group's.

   **Microsoft 365 (Exchange Online):** SMTP with a password (Basic auth) is being switched off by
   Microsoft; use Microsoft Graph instead (`NGVM_MAIL_TRANSPORT=graph`):

   | Key | Value |
   | --- | --- |
   | `NGVM_MAIL_TRANSPORT` | `graph` |
   | `NGVM_GRAPH_TENANT_ID` | directory (tenant) id |
   | `NGVM_GRAPH_CLIENT_ID` | application (client) id |
   | `NGVM_GRAPH_CLIENT_SECRET` | client secret — masked and hidden, protected |
   | `NGVM_GRAPH_SENDER` | mailbox that sends, e.g. `veille@example.com` |

   In Entra ID: App registrations > New registration; Certificates & secrets > New client secret;
   API permissions > Microsoft Graph > Application permissions > `Mail.Send`, then grant admin
   consent. Restrict the application to the sending mailbox only (Exchange Online RBAC for
   Applications, or an application access policy): without it, `Mail.Send` allows sending as any
   mailbox of the tenant.

2. In `client.yaml` of the client project:

   ```yaml
   alerts:
     recipients: [rssi@client.example]
     level: urgent                  # or: all (CERT-FR advisories on the client's products too)
     watchlist: ["Fortinet FortiOS", "Microsoft Exchange Server"]   # products not declared as assets
   ```

   Contacts with their role go in `contacts.yaml` of the client project (optional; checked by the
   `validate` job; `via contacts client.yaml` lists who receives what):

   ```yaml
   schema_version: 1
   contacts:
     - {name: Jeanne Martin, role: RSSI, email: rssi@client.example}
     - {name: CERT, role: CERT, email: cert@client.example}
     - {name: Paul Durand, role: DSI, email: dsi@client.example, receive: [urgent]}
     - {role: chef du SOC, email: soc@client.example, active: false, notes: "absent until 3 Nov"}
   ```

   `receive` filters by alert level (default: both), `active: false` keeps a contact on file without
   sending. The analysts' mail names who will receive the alert (name and role) before validation.

3. Client project > Build > Pipeline schedules > New schedule: `*/10 * * * *`, branch `main`,
   variable `NGVM_JOB` = `watch`. Keep the daily triage schedule as it is.

The first run records what already exists and alerts on nothing. The state lives in the GitLab
cache (`.watch/state.json`); if the cache is cleared, the next run records a new baseline.

## On Kubernetes (v0.16.0)

With `NGVM_RUN_MODE: kubernetes` in the tenant's `.gitlab-ci.yml`, the watch runs every 10 minutes
in the tenant's namespace and its journal, its alerts and its state are kept by the watch service
`via serve`: nothing is lost when a runner cache is cleared. The analysts' mail links to a
prefilled *Run pipeline* (`NGVM_JOB=send`, `NGVM_SEND_ONLY=<alert id>`) instead of the watch's
pipeline; the rest (edits, recipients, Word file) is unchanged. `docs/kubernetes.md` §4.

## Review page (v0.17.0)

With the analysts' sign-in and `NGVM_ALERTS_HOST` (`docs/sign-in.md`), the analysts' mail links to
the alert on the review page: a validator enriches the English reference, chooses the recipients,
checks the translation made for each of their languages (v0.17.1), then *Validate and send*; the
sender mails each language its version within a minute. *Dismiss* closes an alert that does not
concern the client. Readers see the alerts, their reference and translations only. Every step is in
the alert's history, with who did it. No pipeline, no commit of `edits/`.

## Languages (v0.17.1)

NGVM writes the sheet in English. A contact gets another language with `language` in
`contacts.yaml`:

```yaml
schema_version: 1
contacts:
  - {name: CERT client, role: CERT, email: cert@client.example}                # English
  - {name: Jeanne Martin, role: RSSI, email: rssi@client.example, language: fr} # French
```

On the review page, the translation into French is made by the tenant's LLM when the recipients are
chosen, checked by code (no fact lost or added, the structure kept, the headings from the
catalogue), then read and corrected by the validator; only then can the alert be validated. The
Word file of a French contact is filled in French (`templates/alert.fr.docx`, else the client's
`templates/alert.docx`, else the neutral French template). English and French have their labels in
NGVM; another language gets the translated text and an English Word file. Through GitLab
(`send-alerts`), every recipient gets the English reference. Detail: LLD intelligence §3.9.

## Teams (v0.22.0)

Every alert drafted can also be posted to the analysts' Teams channel, beside their mail: the
webhook's address as the masked variable `NGVM_TEAMS_WEBHOOK` (Kubernetes: the key `teams-webhook`
of the tenant's secret, put there by the deployment). An Adaptive Card: level, title, CVE ids,
tenant, a button to the review page or the pipeline (`docs/radar.md` §5).

Since v0.41.0 the card starts with coloured tags: **NEW** (green) or **UPDATED** (amber), then **ZERO-DAY** and
**EXPLOITED** (red). An alert is an update when an alert on its CVEs was sent before, or when its CVEs are more
than 30 days old: "What is new" then says what changed, an entry in KEV for instance. "Exploitation" says since
when, "GTI" the ratings of Google Threat Intelligence and its last change (never in the client's channel).

Since v0.29.3 the card's header says the kind in its colour — Alert red (`Attention`), Hot Topic
orange (`Warning`), Information blue (`Accent`): Adaptive Cards take named colours only, and Teams'
theme sets the shade — and the title no longer carries the kind's prefix (an Information read
"[ALERT] …"). Its facts: the kind, the level, the tenant, the CVEs, when the source was
published (in the client's time zone); then the first four sources of the sheet's chronology with
their links, and the moment the card was posted ("Posted 2026-11-25 08:20 (07:20 UTC)"), Teams'
own time being hard to see on a card.

## Sent without an analyst, in windows (v0.30.1)

By default nothing reaches the client before an analyst validates it. `alerts.auto_send` lets the
watch of a tenant send some kinds by itself at some hours only, typically the nights and the
weekends when nobody validates (the radar never does: its events are validated by a person):

```yaml
alerts:
  auto_send:
    kinds: [alerte, hot_topic]
    windows:
      - {days: mon-fri, from: "18:30", to: "08:00"}
      - {days: sat-sun}
    timezone: Europe/Paris       # default: sla.timezone, else UTC
    languages: translated        # or reference: English to every contact
    max_per_passage: 5           # beyond, the others wait for an analyst
    teams: true                  # also the client's Teams channel, when its webhook is set
```

- **A window** is a time of day on the days it names: `from: "18:30", to: "08:00"` on `mon-fri` is,
  Monday to Friday, from 18:30 to midnight and from midnight to 08:00; without `from` and `to`, the
  whole day. Quote the hours in YAML. Outside every window, nothing changes: every alert waits for
  an analyst, and the log says `auto-send: outside its windows`.
- **In a window**, each alert of a kind listed goes at once to the recipients of its level
  (`contacts.yaml`, `alerts.recipients`), as `send-alerts` would send it, with its Word file or PDF.
  The facts of the sheet are the code's, its prose the LLM's behind its guard (the source's text when
  the guard refuses it). A contact of another language gets the LLM's translation, unchecked; the
  English reference when the translation is refused, or with `languages: reference`.
- **The bulletin says nothing of it**: neither how it was written nor that nobody validated it.
- **The analysts get a copy**, subject `[Sent automatically][<tenant>]`, saying when, in which window
  and to whom; their Teams card says `sent automatically`. The review page marks the alert sent, with
  `Sent automatically (alerts.auto_send): to re-read`; to correct it, send a new alert. The journal
  records `sent`, by `automatic sending (<window>, <time zone>)`.
- **The client's Teams channel** (`teams: true`): the webhook of a channel of the client, the masked
  variable `NGVM_TEAMS_CLIENT_WEBHOOK` (Kubernetes: the key `teams-client-webhook` of the tenant's
  secret, put there by the deployment). Its card: the kind in its colour, the title, the client, the
  CVEs, when it was published, the first sources with their links; no tenant, no level, no
  button to the review page. Without the variable, mail only.
- **A failure** (no recipient, a mail refused) leaves the alert to an analyst: the analysts' mail
  says `Automatic sending failed: …` above the usual note. So does the cap: beyond
  `max_per_passage` alerts in one passage, the others wait.
- `send-alerts` (GitLab mode) does not send again what went by itself (`already sent
  automatically`), unless the analyst names it in `NGVM_SEND_ONLY`.

## A cap of mails per passage (v0.29.3)

A burst that `gather_bursts` does not recognise (several products, assets that differ) still sends
one mail per alert. `alerts.max_mails_per_passage` (20 by default, 0: no cap) bounds the mails to
the analysts of one passage: an Alerte always goes alone; the Hot Topics, then the Information
alerts, go alone while the cap allows; the rest goes in one digest mail (a line each: kind, title,
CVEs, link to the review page) and one Teams card. Each alert of the digest is drafted, kept and
reviewed as usual, and recorded as mailed ("in a digest").

## Last passage on the review page; a relay down (v0.29.3)

The list of the review page opens on the last passage of the watch: when, the new items read, the
alerts drafted, the source errors; in yellow when the passage was skipped or when the watch has not
passed for an hour. When the sources are read through a relay (`NGVM_RELAY_URL`) that cannot be
reached (a TCP connection refused or timed out), the passage is skipped: one line in the log
(`relay … unreachable, passage skipped`), the job succeeds, the sources' failures are not counted,
the review page and the watch's status (`last`) say it.

## Which CVEs touch the assets (v0.29.3)

A publication may list CVEs of several products: on 23 November a CERT-FR advisory on Synology also
listed a CVE of NGINX found by Cyberwatch on a host, and the sheet put Synology's CVE — on no asset —
at the same level, under a Synology title. When the CVEs of a publication mix, each CVE line of the
sheet ends "on your assets" or "on none of your assets" (the latter last, greyed in the mail); the
title becomes "NGINX, through CERT-FR's publication “…”"; the reasons and the kind are those of the
CVEs on the assets (a KEV CVE of a product the client does not run does not make it urgent); a
line says which CVEs touch the assets and which none, and a CVE on the assets already alerted says
when ("already alerted on 2026-11-20 (Multiple vulnerabilities in F5 NGINX)"). When every CVE on the
assets was alerted before, no alert is drafted unless something changed for the client; the CVEs
on no asset are not taken as alerted, so a later alert about them is not held back.

**Updates (v0.34.1).** A vendor revises an advisory (a CSAF document re-read because its revision
is newer), or another source publishes a CVE already alerted: the watch compares with what the
last alert of each CVE said (assets named, fixes known, KEV) and drafts an alert only when
something is new for the client: a CVE never alerted, an asset not named before, a fix not known
before, a CVE now in KEV. Its subject is "[Update] [Information] …" ("[Mise à jour] …"), its
"why" names the change, and it is an information alert unless the CVE entered KEV. Without a
change, nothing is sent, however long ago the first alert was.

## Who wrote the prose: for the analysts only (v0.29.3)

The title, impact and description of a draft come from the LLM or from the template; the index
keeps which (`prose`). The review page shows it under the title ("Draft written by: the LLM
(qwen3-14b), for the analysts, not in the bulletin") and the chat's `get_alert` gives it
(`written_by`). It is never in the bulletin: not in the mail sent to the client, its text part, the
Word sheet or a translation (a test checks the mail, the subject and the Word context).

## Limits (to address with the PostgreSQL storage)

- An edited sheet is plain Markdown: tables and lists as the watch writes them; the mail
  renders headings, paragraphs, lists and tables only. On the review page, the text is corrected,
  not the Word file: the client gets the watch's Word file.
- In the GitLab mode the journal is a file in the runner cache: clearing the cache empties it (the
  artifacts of past jobs keep their copies until they expire). On Kubernetes it is kept by `via serve`.
- Without on-call duty, alerts found at night wait for the first analyst in the morning: the gain
  is that they are drafted, matched and one click away when the analyst arrives.
- The packages of the hosts are those of the last daily run: a package installed or updated since
  is seen at the next run. Other distributions than RHEL and its rebuilds, Debian and Ubuntu,
  libraries loaded in memory and images come with v0.23.11; the appliances and network devices by
  their firmware since v0.23.6 (`docs/appliances.md`); Cyberwatch's scans since v0.23.5 (`docs/cyberwatch.md`); Wazuh's
  inventory since v0.23.1 (`docs/wazuh.md`); SentinelOne and the Windows applications since
  v0.23.3, through the applications table a validator keeps on the review page
  (`docs/sentinelone.md` §4).
- The CERT-FR JSON view is read defensively: a missing field degrades the sheet (fewer details),
  it does not stop the watch.
