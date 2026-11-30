# Tenable as a scanner (v0.31.0)

NGVM reads what Tenable already knows of a client (`tenable`): its assets, their tags and
criticality, and the vulnerabilities open on each, with what Tenable knows of their exploits. Tenable
is a scan for NGVM: an asset it assessed counts as scanned, a CVE it no longer lists is gone at the
next run. NGVM never launches a scan nor changes anything in Tenable. Design: LLD detection §3.13.

Two APIs, one connector (`api`):

| `api` | Product | What it reads |
| --- | --- | --- |
| `vm` (default) | Tenable Vulnerability Management (cloud.tenable.com) | The asset and vulnerability exports: documented and stable |
| `one` | Tenable One (Exposure Management) | The unified inventory export, which also carries the findings of the third-party sources Tenable One ingests (CrowdStrike…). Tenable calls these endpoints beta |

## 1. The API key

In Tenable, a user for NGVM with the role **Basic** (or more) and access to the client's assets
(access groups, or the permissions of the new model), then its API keys (Settings > My Account > API
Keys > Generate). The two keys go to the collector without being shown:

```bash
printf 'Access key: ' && IFS= read -rs v && echo && printf '%s' "$v" | ssh collector04.example.org "sudo tee /etc/ngvm/collector/tenable-access-key > /dev/null && sudo chown 10001:10001 /etc/ngvm/collector/tenable-access-key && sudo chmod 0600 /etc/ngvm/collector/tenable-access-key" && unset v
```

```bash
printf 'Secret key: ' && IFS= read -rs v && echo && printf '%s' "$v" | ssh collector04.example.org "sudo tee /etc/ngvm/collector/tenable-secret-key > /dev/null && sudo chown 10001:10001 /etc/ngvm/collector/tenable-secret-key && sudo chmod 0600 /etc/ngvm/collector/tenable-secret-key" && unset v
```

The collector needs HTTPS to `cloud.tenable.com` (through the company's proxy when there is one).

## 2. Connector on the collector

```yaml
connectors:
  - name: cloud-tenable
    type: tenable
    access_key_file: /etc/ngvm/collector/tenable-access-key
    secret_key_file: /etc/ngvm/collector/tenable-secret-key
    # api: vm                      # or one (Tenable One)
    # url: https://cloud.tenable.com
    # severities: [low, medium, high, critical]   # info is never read
    # since_days: 0                # 0: every open vulnerability
    # include_accepted: false      # the risks accepted in Tenable
    # poll_seconds: 10
    # max_wait_seconds: 3600       # an export not ready by then is an error
    # one_fields: {}               # Tenable One: the property names, when they differ (§4)
```

Declare the source in `collectors.yaml` (`sources: [tenable]`) and enable the timer
(`sudo systemctl enable --now ngvm-collector@cloud-tenable.timer`). The journal shows
`tenable (vm): <n> assets, <m> open CVEs (<k> with a known exploit)`. A test without the collector:

```bash
detect tenable fetch --config tenable.yaml --tenant acme --out work/detect
```

## 3. What it gives

**Assets.** One host per asset: FQDN, host name (or NetBIOS name), addresses, MAC addresses, OS.
The same machine seen by the CMDB, Sentinel or SSH is one asset.

**Tags.** As `tenable:<category>:<value>`, for the profile's rules:

```yaml
rules:
  - {description: DMZ in Tenable, tag: "tenable:Zone:DMZ", set: {zone: dmz, exposure: open}}
  - {description: web team, tag: "tenable:Owner:web-team", set: {owner: web-team}}
```

**ACR.** The Asset Criticality Rating (1 to 10) becomes the mission prevalence through the
profile's thresholds, when no declaration, CMDB or rule gives one:

```yaml
acr: {essential: 8, support: 5}
```

An ACR of 8 or more is essential, 5 to 7 support, below 5 minimal. The provenance says where it
comes from: `ACR 9 (set by the client) >= 8` when the client set it in Tenable (a fact), `ACR 7
(calculated by Tenable) >= 5` when Tenable calculated it (an assumption: worth confirming with the
client). Without `acr:`, the ACR is shown and not used.

**Findings.** One per asset and CVE, with the plugin, the version found and the fixed version
(read in the plugin's output), Tenable's severity, its CVSS v3 vector and the VPR. A plugin without
a CVE is left out (counted); a risk accepted in Tenable too, unless `include_accepted`.

**Exploits.** What Tenable knows raises the SSVC Exploitation, never lowers it:

| Tenable | Exploitation |
| --- | --- |
| Exploited by malware | `active` (exploitation in the wild) |
| An exploit framework (Metasploit, Canvas, Core…), or the exploit code maturity High or Functional | `poc` |
| An exploit available, or a proof of concept | `poc` |

**VPR and AES.** Shown, never decisive: the SSVC decision keeps its own tables. A VPR of 9 or more
when NGVM decides TRACK is sent to review, so an analyst looks at the disagreement.

## 4. Tenable One

With `api: one`, the connector reads the inventory export of Tenable One: the assets (with their
ACR, AES, tags and the sources that saw them) and the findings of every source, CrowdStrike's
included. The property names of this export are beta: list those of the tenant first, then give the
ones that differ in `one_fields`:

```bash
detect tenable properties --config tenable.yaml
```

```yaml
    api: one
    one_fields: {ips: ipv4, cves: cve_ids, vpr: vpr.score}
```

The keys of `one_fields` are NGVM's (`asset_id`, `asset_name`, `fqdns`, `ips`, `os`, `tags`, `acr`,
`acr_calculated`, `aes`, `sources`, `last_seen`, `finding_asset`, `cves`, `severity`, `state`,
`product`, `vpr`, `exploit_maturity`, `malware`, `finding_source`, `finding_seen`); a dotted value
reads inside an object (`vpr.score`).

## 5. Failures

| Message | Cause, what to do |
| --- | --- |
| `Tenable refused the keys (401/403)` | Wrong or revoked keys, a user without access to the assets, or no API in the licence |
| `the export ended ERROR` / `not ready after 3600 s` | Run again later; a very large container: raise `max_wait_seconds` |
| `refused: POST …, NGVM only starts exports` | Never seen in normal use: NGVM only starts exports |
| `Tenable answered 429` after the retries | The API's rate limit: the next run will do |

Not verified on a real container: the fields come from Tenable's documentation. Check the first
reading (`detect tenable fetch`) against what you see in Tenable.
