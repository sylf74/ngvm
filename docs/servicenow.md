# ServiceNow: the CMDB and the tickets (v0.31.0)

ServiceNow plays the two roles iTop already plays:

- **the CMDB** (pillar 2, the collector): NGVM reads the configuration items, their business
  criticality and their owner, and compares them with what the scanners see;
- **the ITSM** (pillar 4, dispatch): NGVM writes the remediation tickets, follows them, and resolves
  them once a scan confirms the fix.

Two accounts, never one: the CMDB is only read, the tickets are written. Design: LLD detection
§3.5.1, LLD dispatch §5.2.

## 1. The accounts

| Role | Account | ServiceNow roles |
| --- | --- | --- |
| CMDB reader | `ngvm-cmdb` | `cmdb_read` (or the read ACLs of the CI tables) |
| Ticket writer | `ngvm-itsm` | `itil` (create and update incidents), read on `sys_user` and `sys_user_group` |

Basic authentication (`user` and its password) or OAuth 2.0 client credentials (an Application
Registry entry, `client_id` and its secret; the grant must be enabled on the instance). An instance
on the premises behind a private CA: its CA in `ca_file` (CMDB) or in the secret
`dispatch-<target>-ca` (tickets); the TLS verification is never turned off.

## 2. The CMDB on the collector

The password goes to the collector without being shown:

```bash
printf 'ServiceNow password: ' && IFS= read -rs v && echo && printf '%s' "$v" | ssh collector04.example.org "sudo tee /etc/ngvm/collector/servicenow-password > /dev/null && sudo chown 10001:10001 /etc/ngvm/collector/servicenow-password && sudo chmod 0600 /etc/ngvm/collector/servicenow-password" && unset v
```

```yaml
connectors:
  - name: cloud-servicenow
    type: servicenow
    url: https://acme.service-now.com
    user: ngvm-cmdb                       # or client_id: <OAuth client>
    secret_file: /etc/ngvm/collector/servicenow-password
    # classes: [cmdb_ci_server, cmdb_ci_computer, cmdb_ci_netgear, cmdb_ci_vm_instance]
    # query: company.name=ACME            # an encoded query, the CIs of one company
    # adapters: false                     # also the addresses of the network adapters
    # include_retired: false
    # criticality: {"1 - most critical": essential, "2 - somewhat critical": essential,
    #               "3 - less critical": support, "4 - not critical": minimal}
```

Declare the source `cmdb` in `collectors.yaml`, enable the timer, and test:

```bash
detect servicenow fetch --config sn.yaml --tenant acme --out work/detect
```

**What it gives.** One host per CI (its FQDN, else its name with its DNS domain; its addresses, MAC
address, serial number, OS), the mission prevalence from the business criticality, the owner from the
assignment group (else the support group, `managed_by`, `assigned_to`). As iTop's, they rank after a
declaration of the profile and before its rules. The CMDB is not a scan: coverage shows the CIs no
scanner saw, and the hosts scanned that are not in the CMDB.

## 3. The tickets (dispatch)

The secret `dispatch-<target>` of the tenant (the variable `NGVM_DISPATCH_ITSM_PASSWORD` for the
target `itsm`) holds the password of `ngvm-itsm`, or the OAuth client's secret. In `dispatch.yaml`:

```yaml
schema_version: 1
mode: dry-run
targets:
  itsm:
    type: servicenow
    url: https://acme.service-now.com
    user: ngvm-itsm                       # or client_id: <OAuth client>
    table: incident
    caller: ngvm-itsm                     # a user name or an e-mail
    assignment_group: Linux Ops
    due_field: due_date                   # NGVM's due date (the client's SLA, else BOD 26-04)
    # journal: work_notes                 # or comments: seen by the caller
    # resolve: {state: 6, close_code: "Solution provided"}
    # reopen_state: 2
    # priorities: {P1: {impact: 1, urgency: 1}}
tickets:
  target: itsm
  automatic: none
```

- **One ticket per asset and fix**, linked to the CI (`cmdb_ci`) when the asset came from
  ServiceNow's CMDB, with its CVEs, levels and due date. The description is plain text, cut at 4 000
  characters with a line saying how much is left (`max_text`); the whole list stays on the page of
  the requests for remediation.
- **No duplicate**: NGVM's key is in `correlation_id`; a ticket created by a run cut short is found
  again at the next one.
- **Followed**: a comment when a finding is still seen, resolved (state 6, `close_code`) when a scan
  confirms the fix, reopened (state 2) when it is seen again. A closed or cancelled incident is
  closed for NGVM; one deleted is gone.
- **`close_code`**: the codes differ between releases and instances ("Solution provided", "Resolved
  by change", "Solved (Permanently)"…): give the one the instance accepts.
- **Checked first**: before any ticket, `dispatch` checks that the caller and the group exist, once
  each; the page and the log say what is wrong.

Start in `dry-run`, read the proposed tickets, then `mode: live`.

## 4. Failures

| Message | Cause, what to do |
| --- | --- |
| `ServiceNow refused the account (401/403)` | Wrong password, or a missing role (`cmdb_read`, `itil`) |
| `no table … on this instance` | A class of `classes` that does not exist (a plugin not installed) |
| `ServiceNow: no user 'x'` / `no group 'y'` | `caller` or `assignment_group` of `dispatch.yaml` |
| `ServiceNow refused (400): …` on resolve | A `close_code` or a mandatory field of the instance: set `resolve` |

Not verified on a real instance: the tables and fields are those of a standard instance; a
customised one may add mandatory fields, which ServiceNow then names in its refusal.
