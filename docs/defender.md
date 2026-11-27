# Defender Vulnerability Management as a scanner (v0.30.0)

Defender for Endpoint assesses the software of every onboarded device and lists the CVEs open on
each. NGVM reads that assessment as a scan (`defender`): one host per device, one finding per CVE
open on it, with the version found, the security update that fixes it, and what Defender knows of
its exploit. With Sentinel ([`sentinel.md`](sentinel.md)) it gives a client without a scanner of its
own the CVEs of its machines and the ports the internet reaches. NGVM never changes anything in
Defender. Design: LLD detection §3.12, LLD triage §6.

## 1. The licence

The CVEs by device need Defender for Endpoint Plan 2 (or Defender for Business, or Defender for
Servers Plan 2 for servers); the add-on Defender Vulnerability Management is not needed for them. A
client with Plan 1 only has no assessment: Sentinel alone then (`sentinel.md`), its software matched
by the watch.

## 2. The application

The application of `sentinel.md` §2 (one for both), with the application permissions of the API
**WindowsDefenderATP** (Entra admin centre > App registrations > the application > API permissions >
Add > APIs my organization uses > WindowsDefenderATP > Application permissions):

- `Machine.Read.All`
- `Vulnerability.Read.All`
- `Software.Read.All` (the software inventory, `inventory: true`)

The Defender API takes no Lighthouse delegation: the application is consented in the **client's**
tenant, by one of its Global or Privileged Role administrators, at this address (the client's
tenant id and the application's id):

```text
https://login.microsoftonline.com/<client tenant id>/adminconsent?client_id=<application id>
```

`tenant_id` of the connector is then the client's, whatever the Sentinel connector's is. The
secret is the same file as Sentinel's.

## 3. Connector on the collector

HTTPS to `login.microsoftonline.com` and `api.securitycenter.microsoft.com` (or the regional address
your tenant uses: `api-eu.securitycenter.microsoft.com`, `api.security.microsoft.com`). In
`/etc/ngvm/collector/collector.yaml`:

```yaml
connectors:
  - name: cloud-defender
    type: defender
    tenant_id: 11111111-2222-3333-4444-555555555555     # the client's tenant
    client_id: aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee
    client_secret_file: /etc/ngvm/collector/azure-client-secret
    # url: https://api.securitycenter.microsoft.com
    # inventory: true               # the software of each device (Software.Read.All)
    # include_inactive: false       # devices Defender says inactive
    # page_size: 50000
    # timeout_seconds: 300
```

Declare the source in `collectors.yaml` (`sources: [sentinel, defender]`) and enable its timer
(`sudo systemctl enable --now ngvm-collector@cloud-defender.timer`). The journal shows `defender: <n>
devices, <m> open CVEs (<k> with a known exploit), software on <s>`. A test:

```bash
detect defender fetch --config mdvm.yaml --tenant acme --out work/detect
```

## 4. What it gives

**Devices.** One host per onboarded device, active (`include_inactive` for the others): name,
private addresses, OS, last seen. A device is a scan: it counts as scanned by `defender`, and a CVE
Defender no longer lists is gone at the next run. The same machine seen by Sentinel is one asset.

**Findings.** One per device and CVE (Defender's weaknesses without a CVE, `TVM-…`, are counted and
left out), with each vulnerable software, its version, Defender's severity, and the fix: the
security update (`KB5041585`) or its name.

**The exploit.** Defender's `exploitabilityLevel` (public exploit, exploit verified, exploit in a
kit) raises the SSVC Exploitation of the CVE to `poc`, source `defender`, when nothing says more
(the KEV, GTI or CISA give `active`; Defender never lowers them). An exploit in a kit is marked for
review: exploitation in the wild is likely, to check against the KEV and GTI.

**Device value, tags, groups.** As tags for the profile's rules, so that the client's choices stay
in its profile:

```yaml
rules:
  - {description: high-value devices, tag: "defender:value:High", set: {mission_prevalence: essential}}
  - {description: finance devices, tag: "defender:group:Finance", set: {owner: finance-it}}
  - {description: tagged DMZ in Defender, tag: "defender:tag:DMZ", set: {zone: dmz}}
```

Defender's `exposureLevel` is its own risk score of the device, not its exposure to the internet:
it is not read as such. The internet's reach comes from Sentinel's firewall logs, the external scan
or the profile.

## 5. Failures

| Message | Cause, what to do |
| --- | --- |
| `Defender refused the application (403): it needs Machine.Read.All, …` | A permission of §2 is missing, or not consented in the client's tenant |
| `AADSTS700016, application not found in this tenant` | Not consented in the client's tenant (§2), or `tenant_id` is not the client's |
| `refused: a link out of the API` | The API's next page points elsewhere: the token is not sent there; tell us |
| `Defender answered 429` after the retries | The API's rate limit (a few calls a minute on the exports): run it again later |

Not verified on a real tenant: the field names of the exports come from Microsoft's documentation.
Beyond about 100,000 devices, Microsoft advises its file exports, which this connector does not read.
