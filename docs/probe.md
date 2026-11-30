# Probe of a connector (v0.33.0)

Before the first real reading of a tool NGVM has never met (Sentinel, Defender, Tenable, ServiceNow,
Tenable ASM, Tenable One APA, BloodHound), the probe makes the connector's own reading and reports
what the instance answered — without keeping any of the client's data.

```bash
detect probe servicenow --config servicenow.yaml --out probe-servicenow.json
```

| Option | Effect |
| --- | --- |
| `kind` | `sentinel`, `defender`, `tenable`, `servicenow`, `easm` (input `tenable-asm`), `paths` (input `tenable-apa` or `bloodhound`) |
| `--config` | The settings of the connector, the file `fetch` takes (its secrets by file, as for `fetch`) |
| `--max-requests` | Answers read before stopping (default 30): a probe, not a full reading |
| `--full` | Read to the end, as `fetch` does, and say what it made (observations, findings, skipped) |
| `--out` | The report as JSON |

The report gives, for each request: method, host and path, the **names** of the query parameters,
status, duration, size, and the **names** of the fields of the JSON answer (dotted, `[]` for a list;
for Log Analytics, the names of the columns) — never a value, a host name or an address. An error
keeps the instance's own message (300 characters), which says what refused (an AADSTS code, a
missing role, an ACL). Then the fields the connector reads that no answer carried: a renamed field,
a permission that hides it, or a part of the reading the probe did not reach (`not reached?`).

Exit code: 0 when the instance answered without error, 1 when an answer was 400 or more or the
reading failed, 2 when the settings do not read. The report can be sent as it is to whoever
qualifies the connector.

The probe sends the requests `fetch` sends, read only as it is: for Tenable, that starts an export
(it is how Tenable is read).
