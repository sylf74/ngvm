# Microsoft Sentinel as a source (v0.30.0)

For a client with no vulnerability scanner whose Microsoft Sentinel is operated, NGVM reads what the
workspace already holds (`sentinel`):

- **its machines** (`Heartbeat`, and `DeviceInfo` when Defender for Endpoint streams to it);
- **their software** (`ConfigurationData`, from Change Tracking and Inventory), matched against the
  CVE records like Wazuh's and SentinelOne's;
- **the ports the internet reaches** (`CommonSecurityLog`, `AZFWNatRule`), with their proof;
- **their missing updates**, and optionally their Azure tags (Resource Graph).

Sentinel holds no vulnerability of its own: the CVEs of each device come from Defender
Vulnerability Management, its own connector ([`defender.md`](defender.md)), when the client has
the licence. NGVM never changes anything in the workspace. Design: LLD detection §3.11, LLD triage
§5.5.

## 1. What the workspace has

The connector reads a table only when the workspace has it. Before anything else, list them
(§3 gives the settings file):

```bash
detect sentinel tables --config siem.yaml
```

It prints each table with data in the last 7 days, its volume, its last row, and what the connector
does with it; then the tables it reads that the workspace does not have.

| Table | Comes from | Gives |
| --- | --- | --- |
| `Heartbeat` | The Azure Monitor agent (AMA) | The machines: name, OS, private addresses |
| `DeviceInfo`, `DeviceNetworkInfo` | The Microsoft Defender XDR data connector, device tables | Defender's devices, their addresses, their device group |
| `ConfigurationData` | Change Tracking and Inventory (AMA, data collection rule) | The software: Windows applications, Linux packages |
| `CommonSecurityLog` | Firewalls in CEF (Palo Alto, Fortinet, Check Point…) | The internet traffic reaching a private address |
| `AZFWNatRule` | Azure Firewall, resource-specific logs | The DNAT rules applied: the internet reaching a private address |
| `Update` | The former Update Management | The missing updates (Azure Update Manager: Resource Graph, §4) |

Without `ConfigurationData`, the machines have no software, and nothing can be matched: Change
Tracking and Inventory is the first thing to ask the client for (one data collection rule).

## 2. The Entra application

One application for the Sentinel connector and the Defender connector. In the tenant that will
hold its rights (below), as an administrator:

```bash
APP=$(az ad app create --display-name ngvm-reader --sign-in-audience AzureADMultipleOrgs --query appId -o tsv)
```

```bash
az ad sp create --id "$APP"
```

```bash
echo "$APP"
```

The secret goes from Entra to the collector without being shown (a year here, as your policy
allows):

```bash
az ad app credential reset --id "$APP" --display-name ngvm-collector --years 1 --query password -o tsv | ssh collector04.example.org "sudo tee /etc/ngvm/collector/azure-client-secret > /dev/null && sudo chown 10001:10001 /etc/ngvm/collector/azure-client-secret && sudo chmod 0600 /etc/ngvm/collector/azure-client-secret"
```

**Its rights on the workspace**, role **Log Analytics Reader** (or Microsoft Sentinel Reader):

- the workspace is in the client's tenant and you work in it: the application is in that tenant,
  and

```bash
az role assignment create --assignee "$APP" --role "Log Analytics Reader" --scope "/subscriptions/<subscription>/resourceGroups/<group>/providers/Microsoft.OperationalInsights/workspaces/<workspace>"
```

- the workspace is delegated to your tenant by **Azure Lighthouse** (the usual case of an operated
  Sentinel): the application lives in your tenant, and the delegation of the client must give its
  service principal the role (an authorization of the Lighthouse offer: `principalId` the object id
  of the service principal, `roleDefinitionId` Log Analytics Reader). `tenant_id` is then yours.

For `resource_graph` (§4), the role **Reader** on the client's subscriptions too, by the same way.

## 3. Connector on the collector

The collector needs no access to the client's network: HTTPS to `login.microsoftonline.com`,
`api.loganalytics.io` and, for §4, `management.azure.com`. In
`/etc/ngvm/collector/collector.yaml` (`docs/collectors.md` §2):

```yaml
connectors:
  - name: cloud-sentinel
    type: sentinel
    tenant_id: 11111111-2222-3333-4444-555555555555     # the tenant of the application's rights
    client_id: aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee     # the application
    client_secret_file: /etc/ngvm/collector/azure-client-secret
    workspace_id: 99999999-8888-7777-6666-555555555555  # the workspace's id (Overview of the workspace)
    # days: 7                       # Heartbeat, devices, traffic: the last days read
    # inventory_days: 2             # ConfigurationData: its latest inventory
    # partitions: 1                 # the inventory split in N queries (a large fleet: §5)
    # assets: true                  # Heartbeat
    # defender_tables: true         # DeviceInfo, DeviceNetworkInfo
    # software: true                # ConfigurationData
    # updates: true                 # Update
    # exposure: [CommonSecurityLog, AZFWNatRule]
    # min_connections: 3            # a port reached fewer times is left out
    # max_exposed: 2000             # the busiest ports kept
    # exposure_queries:             # your own firewall's table, same columns (§4)
    #   - name: NSG flows
    #     query: "..."
    # resource_graph: false         # §4
    # subscriptions: []             # the subscriptions of the Resource Graph (empty: those it may read)
    # owner_tag: owner              # the Azure tag whose value is the owner
    # timeout_seconds: 300
```

Its timer runs before the daily run (`sudo systemctl enable --now ngvm-collector@cloud-sentinel.timer`).
In the tenant project, `collectors.yaml` declares the source: `sources: [sentinel]` (with
`defender` when the collector has both). The journal shows `sentinel: <n> machines, software on
<m>, <k> reached from the internet (Heartbeat <rows>; …)`, then `ok   sentinel [workspace …]`. A
test without the collector:

```bash
detect sentinel fetch --config siem.yaml --tenant acme --out work/detect
```

## 4. What each part gives

**Machines.** One host per `Computer` of `Heartbeat` (its private addresses only: `ComputerIP` is
often the public address the agent is seen from) and one per onboarded device of `DeviceInfo`; the
assets stage joins them with the others by name or address. A Sentinel machine is not a scan: it
counts in the coverage as listed, not as scanned.

**Software.** Windows applications keep their publisher and go through the tenant's applications
table, as SentinelOne's (`docs/sentinelone.md` §4: the LLM proposes their CPE, a validator decides);
Linux packages go with the distribution of the machine (`ubuntu-22.04`, `rhel-9.4`) to the
advisories of the distributions. The KBs are left out: they are not products. The watch then names
the hosts **exposed** or **possible** for each new CVE.

**The internet reaching a port.** A private address (after the firewall's translation when the log
gives it) receiving connections from public addresses, not denied, at least `min_connections` times,
is reached from the internet: the asset is **open**, source `traffic`, with its proof on `/decision`
and in its exposure path, e.g. `443/tcp reached from the internet: 1284 connections from 412
internet addresses, 2026-11-20 to 2026-11-26 (CommonSecurityLog)`. It wins over the profile: an asset
a rule says `controlled` is open anyway, and the gap `declared-not-open` says so. An address no table
knows becomes a host `ip:<address>` of its own: something the internet reaches that nobody listed.
Another firewall's table: `exposure_queries`, a KQL query giving the columns `Target, Port, Protocol,
Connections, Sources, First, Last` (`{days}` is replaced by `days`).

**Missing updates.** The attribute `missing_updates` of the machine: `5 (security 3, critical 1):
KB5048667, KB5046617`. From `Update` (the former Update Management) or, with `resource_graph`, from
Azure Update Manager. The CVEs behind the KBs are Defender's (`defender.md`).

**Azure tags** (`resource_graph: true`). The tags of the virtual machines and Arc machines as
`azure:<key>:<value>`, for the profile's rules:

```yaml
rules:
  - {description: production, tag: "azure:env:prod", set: {mission_prevalence: essential}}
  - {description: DMZ, tag: "azure:zone:dmz", set: {zone: dmz}}
```

and the owner from the tag `owner_tag` (attribute `owner`, below the profile's rules).

## 5. Failures

| Message | Cause, what to do |
| --- | --- |
| `Entra ID refused the application … AADSTS7000215, wrong secret` / `AADSTS7000222, secret expired` | Make a new secret (§2), replace the file |
| `AADSTS700016, application not found in this tenant` | `tenant_id` is not the tenant of the application's rights (Lighthouse: yours) |
| `Log Analytics refused the application (403): it needs the role …` | The role of §2 is missing, or the Lighthouse delegation does not give it |
| `not found (404): the workspace id, or the tenant of its delegation` | `workspace_id` is the workspace's id (a GUID), not its name |
| `no table <name> in the workspace, left out` | Not an error: the other tables are read. §1 |
| `Log Analytics cut the result … raise partitions` | The software inventory passed the API's limits (500,000 rows, 64 MB): `partitions: 4`, then more |

Not verified on a real workspace: the columns are taken from Microsoft's table references, and the
firewall vendors fill `DeviceAction` and the translated addresses their own way. Check the first
reading (`detect sentinel fetch`) against what you know of the client's network.
