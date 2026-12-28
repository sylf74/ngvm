# Attack paths (v0.32.0)

The **exposure path** of an asset answers "how is this vulnerable asset reached" — inbound, on the
network, and it decides the SSVC Exposure. An **attack path** answers another question: "once this
asset is taken, where does the attacker go next" — several steps, through networks, identities and
rights. NGVM uses attack paths as a signal, never as a decision point: the SSVC tables stay those of
CERT/CC. Design: LLD triage §5.5, LLD detection §3.16.

## 1. Computed by NGVM: the network pivots

For every client with zones and flows in its profile, NGVM computes the paths from each `open` asset
to each essential asset, zone to zone along the flows the client declared and those the run
observed:

```text
web01 (dmz, open) -> app (8080/tcp) -> lan (5432/tcp) -> db01 (essential)
```

- The entries are the assets whose exposure is `open`; the targets are the essential assets the
  client said so of (declaration, CMDB, rule, a source such as Tenable's ACR), not those essential
  by the worst-case default.
- A path follows the declared flows and the observed ones; the internet is the way in, never a step;
  an entry and a target in the same zone make a path of one zone.
- For each target, the `max_per_target` shortest paths are kept (3 by default), at most 1 000 a run.
- Each path is on both ends' `attack_paths` (role `entry`, `target`) and in the graph of the run
  (`attack_paths`: name, entry, target, zones, the flows between them).

```yaml
attack_paths:
  computed: true          # default
  raise_mission: false    # an entry or a pivot of a path to an essential asset counts as essential
  max_per_target: 3
```

## 2. Read from a tool

The paths a tool already found, through identities and rights as much as networks, with a
connector `type: paths` on the collector:

| `input` | Tool | What it reads |
| --- | --- | --- |
| `files` | Any | The newest JSON file of a folder, NGVM's format below |
| `tenable-apa` | Tenable One Attack Path Analysis (licence Tenable One Advanced) | The top attack paths to the critical assets: `POST /api/v1/t1/apa/top-attack-paths/search`, the Tenable API keys |
| `bloodhound` | BloodHound CE (Active Directory, Entra ID) | A read-only Cypher query, by default the shortest paths from a computer to the Tier Zero; the computers on each path are its hosts |

NGVM's format, the nodes in order from the way in to the target (names, FQDNs or addresses):

```json
{"paths": [{"name": "Kerberoast to Domain Admins", "score": 9.1,
            "nodes": ["pc01.corp.example.org", "10.0.3.30", "dc01"]}]}
```

```yaml
connectors:
  - name: ad-paths
    type: paths
    input: bloodhound
    url: https://bloodhound.example.org
    user: ngvm
    secret_file: /etc/ngvm/collector/bloodhound-secret
    # query: "MATCH p=shortestPath(...) RETURN p"   # read-only: CREATE, MERGE, SET, DELETE refused
```

```yaml
  - name: t1-paths
    type: paths
    input: tenable-apa
    access_key_file: /etc/ngvm/collector/tenable-access-key
    secret_key_file: /etc/ngvm/collector/tenable-secret-key
```

Each host on a path gets it with its role: `entry` (the first), `pivot` (in between), `target` (the
last). A node that is not a host (a user, a group, a domain) is counted and left out, but it stays
the path's named target. Paths read from a tool are taken as leading to a critical asset: Tier Zero
for BloodHound, a critical asset for Tenable One.

## 3. What it changes

- **Review**: a finding on the entry or a pivot of an attack path whose CVE has an exploit (`poc` or
  `active`) is always sent to review, with the path named: "entry of the attack path web01 to db01
  (ngvm), exploit active: to check".
- **Mission** (`raise_mission: true`): the entry and the pivots of a path count as essential (source
  `attack-path`, the path in the provenance); a declaration stands; an essential assumed by the
  worst case gets its reason.
- **Never the Exposure**: an attack path does not make an asset `open`.
- **Shown**: `attack_paths` on each asset of the triage document, the paths in the graph of the run.

## 4. Chokepoints (v0.32.1)

A chokepoint is where cutting breaks the most paths: an asset (the entry or a pivot) or a flow (a
zone hop of a computed path) on two attack paths or more (`attack_paths.chokepoint_min_paths`), or
on every path to a target reached by two paths or more ("on every path to db01").

- **On the asset**: `chokepoint` (`paths`, `targets`, `must_pass`, `sources`) in the triage document
  and on the asset's card of the decision service; the review reason says it ("…, exploit active,
  chokepoint of 3 paths, on every path to db01: to check").
- **In the graph of the run**: `chokepoints`, assets and flows, the most paths first (200 at most). A
  flow chokepoint is a network change to propose (filter `dmz -> app (8080/tcp)`), not a ticket.
- **On the tickets** (`docs/dispatch.md`): a ticket of a chokepoint asset says so ("this asset is on
  3 attack paths to db01, dc01; on every path to db01. Fixing it cuts them."). With
  `tickets.chokepoints.group: true` in `dispatch.yaml`, the decisions of a chokepoint asset at the
  levels of `tickets.chokepoints.levels` (default ACT and ATTEND, even beyond `automatic`) go to one
  ticket `<asset> / attack paths`, every fix in it; a decision already in an open ticket stays there.

```yaml
attack_paths:
  chokepoint_min_paths: 2
```

Not verified on a real tool: Tenable One APA's answer and BloodHound CE's are read tolerantly (the
usual keys); check the first reading (`detect paths fetch`).

## 5. Seeing them (v0.37.0)

`/paths` on the host of the alerts draws them: the map of the run's paths with the chokepoints, each
asset's exposure path followed by the paths that start from it, the paths to a target; a step a tool
found that is not a host of the run is dashed. The decision service gives them step by step at
`GET /v1/tenants/<t>/attack-paths` ([`guided-interface.md`](guided-interface.md) §3).
