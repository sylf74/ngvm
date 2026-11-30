# Exposure seen from outside: EASM and CSPM (v0.32.0)

Until v0.32.0, the only proof that an asset is reachable from the internet came from NGVM's own
external scan (`docs/scanning.md`), from Sentinel's firewall logs (`docs/sentinel.md`) or from the
profile. Two more kinds of tools now bring theirs:

| Source | What it is | What NGVM makes of it |
| --- | --- | --- |
| `easm` | An attack surface management tool (Tenable ASM, ShadowMap, any other): what it **sees** of the client from the internet, names, addresses, open ports | An observation, ranked as the external scan: the asset is `open` (source `external-scan`, "seen from the internet by ShadowMap at …"); a host it sees that no internal source knows is a gap (`unlisted`) |
| `cspm` | A cloud security posture tool (Tenable Cloud Security, Wiz, Prisma Cloud, Defender for Cloud…): what a **configuration** opens to the internet | A deduction with its proof, above the profile's rules: the asset is `open` (source `configuration`, "5432/tcp open to the internet by configuration: sg-0a1b allows 0.0.0.0/0") |

Both only raise the exposure, never lower it. A declaration or a rule they contradict stays visible
as a gap (`declared-not-open`). Neither is a scan: they carry no finding. Design: LLD detection
§3.14 and §3.15, LLD triage §5.3.

## 1. EASM

**From an export** (any EASM, ShadowMap's included: it has no read API). Drop the export (CSV,
JSON, JSON lines) in a folder of the collector; the newest file is read at each run, so an export is
a whole snapshot:

```yaml
connectors:
  - name: surface
    type: easm
    folder: /var/lib/ngvm/import/easm
    observer: ShadowMap                  # the name the provenance gives
    # columns: {host: "Asset", ip: "IP", ports: "Open ports", seen: "Last seen"}
```

The columns are found by their usual names (host name, domain, FQDN; IP address; ports; last
seen); `columns` names them when the export says it differently.

**From Tenable ASM's API**: an API key (Tenable ASM > Settings > API Key) in a file of the
collector:

```bash
printf 'Tenable ASM API key: ' && IFS= read -rs v && echo && printf '%s' "$v" | ssh collector04.example.org "sudo tee /etc/ngvm/collector/tenable-asm-key > /dev/null && sudo chown 10001:10001 /etc/ngvm/collector/tenable-asm-key && sudo chmod 0600 /etc/ngvm/collector/tenable-asm-key" && unset v
```

```yaml
  - name: surface
    type: easm
    input: tenable-asm
    api_key_file: /etc/ngvm/collector/tenable-asm-key
    # url: https://asm.cloud.tenable.com/api/1.0
```

**What it gives.** A public name joins the internal asset when the profile publishes it
(`published: [{endpoint: portal.acme.example, asset: web01}]`) or when an internal source knows the
same FQDN; the asset is then `open`, and its exposure path starts at the observer. A public name or
address nobody published is the gap `unlisted`: an asset on the internet that is in no inventory,
the shadow IT of the internet side. Its first label never joins an internal host of that name.

## 2. CSPM

Drop the export of the posture tool's findings (CSV, JSON) in a folder of the collector, one row
per finding:

```yaml
connectors:
  - name: posture
    type: cspm
    folder: /var/lib/ngvm/import/cspm
    observer: Tenable Cloud Security
    # match: [public, internet, "0.0.0.0/0", exposed]   # the findings kept: a word of their title
    # columns: {resource: "Resource", ip: "Public IP", ports: "Port", evidence: "Rule"}
```

| Column | Found as | What it is for |
| --- | --- | --- |
| `resource` | resource name, asset, entity, hostname | Joins the asset by its name |
| `ip` | IP, public IP, addresses | Joins the asset by its addresses |
| `cloud_id` | resource id, ARN, entity id | Kept on the asset |
| `ports` | port, ports, port range | The services opened; none: "every port" |
| `evidence` | rule, security group, policy, reason | The proof shown |
| `title` | finding, title, type | Which findings are kept (`match`) |
| `account` | account, subscription, project | In the proof |

Only the findings of a public exposure are kept (a word of `match` in their title or their
evidence); the others (encryption, logging…) are counted and left out. A port range is kept as its
first port, the range in the proof.

## 3. Failures

| Message | Cause, what to do |
| --- | --- |
| `easm: no export in …` / `cspm: no export in …` | Not an error: nothing was dropped yet |
| `… not JSON` | The file is not the export it says it is |
| `Tenable ASM refused the API key` | A wrong or revoked key |

Not verified on real exports: the column names are the usual ones; give `columns` when a tool
names them otherwise. Tenable ASM's API fields (`bd.original_hostname`, `bd.ip_address`,
`ports.ports`) come from its client library and may change: `asm_columns` overrides them.
