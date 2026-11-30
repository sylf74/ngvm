# Accepted risks and downgrades (v0.33.0)

Design: LLD triage §5.7 and §5.8.

## 1. Accepted risks (`exceptions.yaml`)

When the client accepts a risk — a compensating measure, a constraint, a date — the acceptance is
written in `exceptions.yaml`, at the root of the tenant project, next to `client.yaml`:

```yaml
schema_version: 1
exceptions:
  - id: RA-2026-001
    cves: [CVE-2026-1234]
    assets: [web01, "srv-legacy-*"]
    justification: WAF rule 9001 blocks the vulnerable path until the migration in Q1
    approver: CISO ACME
    approved: 2026-11-30
    expires: 2027-02-28
    reference: CHG0012345
```

| Field | Rule |
| --- | --- |
| `id` | A reference of the acceptance, unique in the file |
| `cves` | One CVE or more |
| `assets` | A name (`web01`), an id (`host:web01.corp.example.org`) or a pattern (`srv-legacy-*`), case ignored; `["*"]`: every asset of the tenant, to be written on purpose |
| `justification`, `approver` | Why, and who accepts on the client's side (by name or role) |
| `approved`, `expires` | The acceptance is in force from `approved` to `expires`, at most 365 days |
| `reference` | Optional: the change, the ticket or the record of the decision |

What it does, each run:

- **The decision stays**: an ACT stays ACT, the risk is known, not reduced. The finding carries
  `risk_accepted` (in `triage.json`, the decision service, the reporting database).
- **It leaves the lists to handle**: the ACT and ATTEND tables of the report, the tickets (the
  dispatch sends none for it; an open ticket is followed as before), the deadlines (overdue, due
  within 7 days, the SLA's). The report counts it apart and lists every acceptance with its state.
- **It comes back by itself**: the day after `expires`, the finding is in the lists again. From 14
  days before, the acceptance is `expiring` and the run's log says `WARN accepted risk … expiring`.
- **Fail safe**: an acceptance not yet approved accepts nothing; a file that does not read accepts
  nothing and the run says why (`WARN exceptions.yaml: …: no risk accepted in this run`).

**Who approves.** The file is changed by merge request; to make the client's risk approver the one
who approves, a `CODEOWNERS` in the tenant project (`exceptions.yaml @<approver group>`) and the
branch protection "Code owner approval". The pipeline's job `validate` checks the file (`verdict
exceptions exceptions.yaml`) and the deployment mounts it (`files.exceptions`).

```bash
verdict exceptions exceptions.yaml
```

prints each acceptance and its state today (`future`, `active`, `expiring`, `expired`).

The decision service takes `accepted=true|false` on `decisions` and its exports; the chat's
`list_decisions` too. The summary of a run gives `risk_accepted`, the `exceptions` and the
`downgrades`.

## 2. Downgrades

Each run compares itself with the previous one (on Kubernetes the daily job keeps the previous
`triage.json` as `/data/work/previous-triage.json`; `verdict run --previous` otherwise) and lists
what went down without a fix, each a security event to look at, never a correction:

| Kind | When | Why given |
| --- | --- | --- |
| `decision` | A finding ACT in the previous run, still detected, no longer ACT | The facts that moved (KEV, EPSS, exposure, exploitation, SSVC, the CVE record), else "policy or rule changed" |
| `exposure`, `mission` | An asset whose exposure (open > controlled > small) or mission prevalence (essential > support > minimal) went down while it carries an exploited vulnerability (KEV, or exploitation active) | The new value and where it comes from (rule, CMDB, declaration…), the exploited CVEs |

A fix is not a downgrade (the finding is gone, not lower), nor is an accepted risk (its decision
stays). They are in `triage.json` (`downgrades`), at the top of the report (section Downgrades),
in the run's log (`WARN downgrade …`, the first 20) and counted in the reporting database
(`runs.downgrades`). In GitLab mode (no Kubernetes) the previous run is not kept between pipelines:
no comparison.
