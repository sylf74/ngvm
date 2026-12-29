# Orca Security as a scanner of cloud machines (v0.38.1)

Orca scans the cloud workloads without an agent and lists the CVEs of each machine. NGVM reads that
assessment as a scan (`orca`): one host per machine, one finding per CVE open on it, with the
package, its version, whether a patch exists, the CVSS severity Orca gives and whether an exploit is
known (which can only raise the Exploitation of the CVE to `poc`). NGVM never changes anything in
Orca: the only request it sends is a query of the Serving Layer.

## 1. The token

In Orca (Settings > Users & Permissions > API > Create API Token): a token of the role **Viewer**,
over the scope of the machines to read. Save it at once, Orca does not show it again. On the
collector, in the folder of the connector's secrets (`/etc/ngvm/collector/orca-token`, mode 0600,
owner root, read by the agent's user as the other secrets), the token alone on one line.

The API's address depends on the region of the Orca account: `https://api.orcasecurity.io` (US,
the default), `https://app.eu.orcasecurity.io` (Europe), `https://app.au.orcasecurity.io`,
`https://app.in.orcasecurity.io`... — the address of the console with `/api` (NGVM adds the path).

## 2. Connector on the collector

HTTPS to the API's address. In `/etc/ngvm/collector/collector.yaml` (`docs/collectors.md` §2):

```yaml
connectors:
  - name: lab-orca
    type: orca
    url: https://app.eu.orcasecurity.io
    token_file: /etc/ngvm/collector/orca-token
    hosts: ["vm-az-*"]                            # optional: these host names only, * and ? as wildcards
    # models: [AzureComputeVm, AwsEc2Instance, GcpVmInstance, OciComputeVmInstance]
    # query_file: /etc/ngvm/collector/orca-vulnerabilities.json   # a query of Orca's Discovery
    # page_size: 1000                             # records per request, 1 to 10000
    # pause_seconds: 1                            # the Serving Layer answers one request a second
    # ca_file: /etc/ngvm/collector/ca.pem         # a proxy with its own CA
```

In the tenant project, `collectors.yaml` declares the source: `sources: [..., orca]`. The journal
shows `orca: <n> machines, <m> open CVEs (<k> with a known exploit), <j> outside \`hosts\``, then
`ok   orca [<url>]: <n> machines, <m> findings`. A test without the collector:
`detect orca fetch --config orca.yaml --tenant lab --out work/detect`.

`hosts` keeps the machines whose host name (or name in Orca) matches one of the patterns, case
ignored. A list that matches none of the machines fails the connector and names a few of the names
seen, rather than pushing an empty detection.

## 3. What is read

| Request (`POST /api/serving-layer/query`) | What NGVM keeps |
| --- | --- |
| `models`: the machines | host name, full name, private addresses (identifiers), public addresses (an attribute: a fact, not a proof of exposure), OS, tags (`orca:tag:<key>=<value>` for the profile's `tag:` rules) |
| `VulnerabilityV2`: one record per machine x CVE | CVE (`CVE.data.Id`), severity (`CvssSeverity`), patch (`PatchAvailable`), exploit (`CVE.data.HasExploit`), package and version |

Pages of `page_size` records (`start_at_index`, `limit`) until `total_items`, one request a second.
A vulnerability is tied to its machine by the machine's `asset_unique_id`; when no vulnerability
names a machine NGVM knows, the connector fails rather than closing every CVE of these machines.

## 4. The first contact: the probe

Orca's API documentation is behind its sign-in: the field names above come from the public pages
of integrators. Before the first run, the probe reads the instance as the connector does and
reports the names of the fields it answered, never a value:

```text
detect probe orca orca.yaml --out orca-probe.json
```

The report can be sent as it is. When the vulnerabilities do not come out as expected (another
model, another link to the machines), a query built in Orca's **Discovery** (its "API" view gives
the JSON body) can be given in `query_file`: NGVM keeps its `query` and adds the paging.

## 5. When the connector fails

| Journal | Cause | Remedy |
| --- | --- | --- |
| `Orca's API not reached` | Address, DNS, firewall, certificate | The API's address of the region; `ca_file` |
| `Orca refused the token (401 \| 403)` | Token expired, revoked, of another region, or a role that does not read | A Viewer token of the region, in the file |
| `Orca answered 4xx to the query: …` | A model unknown to the account, a query of `query_file` refused | `models`; the query from Discovery |
| `` `hosts` [...] matched none of the n machines seen `` | The patterns match no machine | The names shown |
| `… vulnerabilities name no machine NGVM knows how to read` | The link from a vulnerability to its machine is in another field | The probe's report; `query_file` |
| `token_file … is empty` | The file is missing or empty | Its path in `collector.yaml` |
