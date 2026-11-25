# Google Threat Intelligence (optional)

NGVM can ask Google Threat Intelligence (GTI, the VirusTotal API v3) what it knows about each
CVE: exploitation state, exploit availability, risk rating. It needs a GTI Enterprise or
Enterprise Plus licence; without one, leave it disabled (the default) and nothing changes.

## What is sent, what comes back

One request per CVE: `GET https://www.virustotal.com/api/v3/collections/vulnerability--cve-yyyy-nnnn`
with the `x-apikey` header. **Only the CVE id leaves the network**: nothing about the client
(assets, versions, exposure) is sent.

The answer is reduced to a small view stored in `records.json` (`gti` field of each record):

| Field | Used for |
| --- | --- |
| `exploitation_state` (no known, reported, suspected, confirmed, wide) | SSVC *Exploitation* |
| `exploit_availability` (none, known, publicly available, trivial) | SSVC *Exploitation* |
| `first_exploitation`, `exploit_release_date` | analyst note, alert sheet |
| `risk_rating` (or `predicted_risk_rating`, flagged) | analysts |
| `exploitation_consequence`, `exploitation_vectors`, `available_mitigation` | analysts |
| `executive_summary` | analysts only, see below |

## Effect on decisions

SSVC *Exploitation* takes the highest value given by any source; a source never lowers another:

| GTI | Exploitation |
| --- | --- |
| confirmed or wide | `active` |
| publicly available or trivial exploit | `poc` |
| no known, no exploit | `none` |
| reported or suspected, without a public exploit | no opinion; the row is flagged for review |

Ties are attributed to KEV first, then GTI, then CISA ADP. In watch mode, exploitation confirmed by
GTI makes an alert urgent, as a KEV entry does (GTI often sees exploitation before KEV lists it).

## Licensed content

GTI's prose (executive summary, analysis) belongs to Google. It is kept in `records.json` for the
analysts, never sent to the LLM and never copied into client deliverables. Client alert sheets only
state facts (exploitation confirmed by GTI, date of first exploitation, public exploit). Check that
your GTI contract allows these facts to be passed on to clients (MSSP use).

## Set-up

1. GTI web interface: **API key** (user menu). A service account's key is better than a person's.
2. Group `vulnops` (or one client project) > **Settings > CI/CD > Variables**:

| Key | Value | Options |
| --- | --- | --- |
| `GTI_API_KEY` | the key | Masked, protected |
| `NGVM_GTI_ENABLED` | `true` | Visible |
| `NGVM_GTI_MAX_CALLS` | `2000` (optional) | Visible |

3. The runner must reach `www.virustotal.com` (HTTPS; `HTTPS_PROXY` / `SSL_CERT_FILE` are honoured).

Each `intel` and `watch` job prints one line on start-up (`GTI: enabled, ... api key set`) and one
at the end (`GTI: n/m CVE known to GTI (k lookups, rest from cache)`). A refused key (HTTP 401 or
403) stops the lookups for the run after the first refusal; the pipeline goes on without GTI.

## Quota

Answers are cached 24 h (`gti_cache_hours`) in the job cache. `gti_max_calls` caps the network
lookups per request; CVEs not in KEV and with the highest CVSS and EPSS are looked up first, since
they are the ones GTI can move. HTTP 429 answers are retried (three times, honouring `Retry-After`).

Since v0.29.0 the calls of a day are capped as well, whatever the number of requests:

| Setting | Variable | Default | What |
| --- | --- | --- | --- |
| `gti_daily_calls` | `NGVM_GTI_DAILY_CALLS` | 1000 | Network calls (lookups and searches) of one UTC day, every request and tenant of the cache together; 0: no cap |
| `gti_cache_hours` | `NGVM_GTI_CACHE_HOURS` | 24 | How long an answer is read from the cache |
| `gti_missing_hours` | `NGVM_GTI_MISSING_HOURS` | 72 | How long a CVE that GTI does not know (HTTP 404) is not asked again |
| `gti_max_calls` | `NGVM_GTI_MAX_CALLS` | 2000 | Network lookups of one request |

The day's count is a file of the cache volume, `gti-budget.state`, updated under a lock: the shared
service answers its batches (`POST /v1/records`, one request each) from one budget.

**The radar's calls (v0.29.3).** With `NGVM_GTI_SCOPE=radar` the calls are made by the watch job of
`via`, whose cache is an `emptyDir`: the file began at 0 at every passage, so the daily cap capped
nothing and the shared service's status said 0. The day's count is now kept in the watch's state
(kept by `via serve`) and seeds the budget of each passage. Each passage logs one line, e.g.
`GTI: 2 calls this passage, 4 today of 20; gti-radar next at 2026-11-25 20:20 UTC (pages: 3)`; the
watch's status gives it (`gti`: `calls_today`, `daily_cap`, `next`) and the run page shows "GTI
calls today" in the watch's card. Before
v0.29.0 the cap was per request, so a run asked in 29 batches was not capped, and a 404 was asked
again at every request. A spent budget is said once per request
(`GTI: daily budget of N calls spent (YYYY-MM-DD UTC), k CVE not looked up today`); cached answers
are still read. The shared service's `GET /v1/status` gives `gti: {day, calls, daily}`.

`NGVM_GTI_SCOPE=radar` (v0.29.2) keeps GTI for the radar's search alone: no lookup of the CVEs of the
records, no search on the technologies (`docs/radar.md` §4).

The key goes to `www.virustotal.com` directly (or through the corporate proxy), never through the
relay of the public sources.

Test the key by hand from the runner:

```bash
curl -s -o /dev/null -w '%{http_code}\n' -H "x-apikey: $GTI_API_KEY" \
  https://www.virustotal.com/api/v3/collections/vulnerability--cve-2024-3400
```

`200`: key and licence fine. `401`: wrong key. `403`: key without vulnerability intelligence access.
