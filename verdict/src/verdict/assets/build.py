# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""Consolidate the asset observations of one client into an inventory, and re-key its findings.

Reconciliation (minimal first scope): two host observations are the same asset when they share an
FQDN, a short host name or an address; image observations merge on the image reference; declared
assets stay as declared (they may describe a product family rather than a machine).

External scan (source external-scan): an external host whose name or address is the endpoint of a
`published` entry joins the internal asset that entry names; the asset, and those it lists in
`behind`, get exposure `open` from source external-scan, which comes before every other source but
only ever raises the exposure. An external host that no entry names stays an asset of its own.

Attributes (exposure, mission_prevalence, public_wellbeing_impact, owner), first source wins:
  0. external-scan  exposure only: the external scan reached the asset (or an endpoint in front of it)
  1. declared   the client profile declares it for this asset
  2. cmdb       the tenant's CMDB (v0.19.0): mission prevalence from the business criticality, owner
  3. rule       a profile rule matches the host name, FQDN or address
  4. <scanner>  a source reported it (e.g. a scanner tag)
  5. default    the client's default assumption, or the built-in worst case — flagged in reports

The CMDB (source cmdb) is an inventory, not a scan: it joins assets like any host observation and
gives them their configuration item (`identifiers.cmdb`), but it is not one of their `scans`.
Wazuh (source wazuh, v0.23.1) likewise: the software inventory of its agents joins the hosts and
gives them their components, beside those listed over SSH; it is not a scan either. SentinelOne
(source sentinelone, v0.23.3) the same, with its applications; Sentinel (source sentinel, v0.30.0)
the same, with the ports its firewall logs saw reached from the internet. Defender (source defender,
v0.30.0) is a scan: its findings are the CVEs it assessed on the device.

Exposure uses the SSVC values (open, controlled, small); a former value from a source is read in the
new form. The optional zone label comes from a declaration or a rule only, and never defaults.
"""

from __future__ import annotations

import datetime as dt
import fnmatch
import ipaddress
import json
from dataclasses import dataclass, field
from typing import Any

from ngvm.io import Detection
from ngvm.models import (
    ATTRIBUTES,
    Asset,
    AssetObservation,
    Attribute,
    AttributeRule,
    ClientProfile,
    Finding,
    NotAffected,
    PublishedEndpoint,
    exposure_value,
)

from .graph import (
    AssetFacts,
    AssetGraph,
    Zones,
    build_graph,
    consolidate_services,
    inherit_paths,
    off_premises_sighting,
    zone_from_networks,
)
from .published import EASM, EXTERNAL, EXTERNAL_OBSERVERS, endpoint_of, split_by_port

CSPM, PATHS = "cspm", "paths"  # v0.32.0
CMDB = "cmdb"
WAZUH = "wazuh"  # the software inventory of an EDR (v0.23.1): components, no finding
SENTINELONE = "sentinelone"  # the application inventory of an EDR (v0.23.3): components, no finding
SENTINEL = "sentinel"  # a SIEM (v0.30.0): machines, software, traffic from the internet, no finding
SNMP = "snmp"  # appliances and network devices (v0.23.6): their firmware, no finding
SBOM, OSV = "sbom", "osv"  # v0.23.11: SBOMs list libraries; OSV matches them, it scans nothing
# The sources that list assets without scanning them
NOT_SCANS = {CMDB, WAZUH, SENTINELONE, SENTINEL, SNMP, SBOM, OSV, EASM, CSPM, PATHS}

WORST_CASE = {
    "exposure": "open",
    "mission_prevalence": "essential",
    "public_wellbeing_impact": "minimal",
    "owner": "inconnu",
}


@dataclass
class Inventory:
    client_id: str
    assets: list[Asset] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    not_affected: list[NotAffected] = field(default_factory=list)
    exposure_gaps: list[dict[str, str]] = field(default_factory=list)  # see exposure_gap()
    graph: AssetGraph | None = None  # how the assets are reached (v0.24.0)


class _UnionFind:
    def __init__(self, n: int):
        self.parent = list(range(n))

    def find(self, i: int) -> int:
        while self.parent[i] != i:
            self.parent[i] = self.parent[self.parent[i]]
            i = self.parent[i]
        return i

    def union(self, a: int, b: int) -> None:
        self.parent[self.find(a)] = self.find(b)


def _names(o: AssetObservation) -> set[str]:
    """The names a `published` entry may use for this observation: declared id, host names, FQDNs."""
    ids = o.identifiers
    names = {o.ref.lower()} if o.kind == "declared" else set()
    for key in ("fqdn", "hostname"):
        if ids.get(key):
            names.add(str(ids[key]).lower())
            if key == "fqdn":
                names.add(str(ids[key]).lower().split(".")[0])
    return names


def _keys(o: AssetObservation, published: list[PublishedEndpoint] | None = None) -> list[tuple[str, str]]:
    published = published or []
    entry = endpoint_of(o, published)
    if entry is not None:  # the public face of an internal asset: joins it, not the public address
        return [("published", entry.asset.lower())]
    targets = {p.asset.lower() for p in published}
    extra = [("published", n) for n in sorted(_names(o) & targets)]
    return extra + _base_keys(o)


def _base_keys(o: AssetObservation) -> list[tuple[str, str]]:
    ids = o.identifiers
    if o.kind == "declared":
        return [("declared", o.ref)]
    if o.kind == "image":
        return [("image", str(ids.get("image") or o.ref))]
    keys = []
    if ids.get("fqdn"):
        keys.append(("fqdn", str(ids["fqdn"]).lower()))
    if ids.get("hostname"):
        keys.append(("hostname", str(ids["hostname"]).lower()))
    keys += [("ip", ip) for ip in ids.get("ips", [])]
    return keys or [("ref", o.ref)]


def _rule_matches(rule: AttributeRule, ids: dict) -> bool:
    checks = []
    if rule.hostname:
        checks.append(any(fnmatch.fnmatch(h, rule.hostname.lower()) for h in ids.get("hostnames", [])))
    if rule.fqdn:
        checks.append(any(fnmatch.fnmatch(f, rule.fqdn.lower()) for f in ids.get("fqdns", [])))
    if rule.ip:
        net = ipaddress.ip_network(rule.ip, strict=False)
        checks.append(any(ipaddress.ip_address(ip) in net for ip in ids.get("ips", [])))
    if rule.image:  # v0.23.13
        checks.append(any(fnmatch.fnmatch(i.lower(), rule.image.lower()) for i in ids.get("images", [])))
    if rule.tag:  # v0.29.3: a label of a source (a Cyberwatch group, a Tenable tag)
        checks.append(any(fnmatch.fnmatch(str(t).lower(), rule.tag.lower()) for t in ids.get("tags", [])))
    return bool(checks) and all(checks)


def rule_where(rule: AttributeRule) -> str:
    """What a rule matches on, when it has no description (shown as the attribute's origin)."""
    return rule.hostname or rule.fqdn or rule.ip or rule.image or (f"tag {rule.tag}" if rule.tag else "")


def _host_lookup(assets: list[Asset]) -> dict[str, Asset]:
    """The host assets by every name they answer to: FQDN, short name, host name, address."""
    out: dict[str, Asset] = {}
    for a in assets:
        if a.kind != "host":
            continue
        ids = a.identifiers
        for n in [*ids.get("fqdns", []), *ids.get("hostnames", []), *ids.get("ips", []), a.name]:
            n = str(n).lower()
            out.setdefault(n, a)
            if not n.replace(".", "").isdigit():  # not the first byte of an address
                out.setdefault(n.split(".")[0], a)
    return out


def inherit_from_host(image: Asset, group: list[AssetObservation], hosts: dict[str, Asset]) -> None:
    """An image takes from the host it runs on (v0.23.13) what nothing says of the image itself: an
    attribute assumed by default, a zone. A container lives in the exposure of its machine: the
    host's owner, exposure, mission and zone, from its CMDB entry or a rule, with the host named as
    the origin (`host`, note `poc-llm01, cmdb`). What the image's own rule, CMDB entry or the external
    scan says comes first."""
    runs_on = next((str(o.attributes["runs_on"]).lower() for o in group if o.attributes.get("runs_on")), "")
    host = (hosts.get(runs_on) or hosts.get(runs_on.split(".")[0])) if runs_on else None
    if host is None:
        return
    image.identifiers["runs_on"] = host.id
    for name in ATTRIBUTES:
        mine, theirs = image.attributes.get(name), host.attributes.get(name)
        if theirs is None or theirs.source == "default" or (mine is not None and mine.source != "default"):
            continue
        image.attributes[name] = Attribute(theirs.value, "host", f"{host.name}, {theirs.source}")
    zone = host.attributes.get("zone")
    if zone is not None and "zone" not in image.attributes:
        image.attributes["zone"] = Attribute(zone.value, "host", f"{host.name}, {zone.source}")


def _merge_identifiers(group: list[AssetObservation]) -> dict:
    fqdns = sorted({str(o.identifiers["fqdn"]).lower() for o in group if o.identifiers.get("fqdn")})
    hostnames = sorted({str(o.identifiers["hostname"]).lower() for o in group if o.identifiers.get("hostname")})
    ips = sorted({ip for o in group for ip in o.identifiers.get("ips", [])})
    images = sorted({str(o.identifiers["image"]) for o in group if o.identifiers.get("image")})
    tags = sorted({str(t) for o in group for t in o.identifiers.get("tags") or [] if t})  # v0.29.3
    items = sorted(
        (dict(o.identifiers["cmdb"]) for o in group if isinstance(o.identifiers.get("cmdb"), dict)),
        key=lambda c: (c.get("class", ""), c.get("key", "")),
    )
    out: dict = {}
    if fqdns:
        out["fqdns"] = fqdns
    if hostnames:
        out["hostnames"] = hostnames
    if ips:
        out["ips"] = ips
    if images:
        out["images"] = images
    if tags:
        out["tags"] = tags
    if items:
        out["cmdb"] = items  # the configuration items of this asset (usually one)
    return out


def _asset_id(kind: str, group: list[AssetObservation], ids: dict) -> str:
    if kind == "declared":
        return f"declared:{group[0].ref}"
    if kind == "image":
        return f"image:{ids.get('images', [group[0].ref])[0]}"
    key = (ids.get("fqdns") or ids.get("hostnames") or ids.get("ips") or [group[0].ref])[0]
    return f"host:{key}"


# v0.41.1: what stands in front of an asset published with a `guard`, in words
GUARDS = {"client-certificate": "client certificate", "vpn": "VPN", "sso": "single sign-on"}


def guarded(profile: ClientProfile, names: set[str]) -> PublishedEndpoint | None:
    """The `published` entry that lets these names be reached only past its guard; none when another
    entry publishes them without one."""
    behind = [p for p in profile.published if {b.lower() for b in p.behind} & names]
    direct = any(not p.guard for p in behind) or any(p.asset.lower() in names for p in profile.published)
    return None if direct or not behind else behind[0]


def _attributes(
    profile: ClientProfile,
    group: list[AssetObservation],
    ids: dict,
    kind: str,
    reached: str | None = None,
    published_zone: str | None = None,
    zones: Zones | None = None,
) -> dict[str, Attribute]:
    out: dict[str, Attribute] = {}
    names = {n for o in group for n in _names(o)}
    defaults = {**WORST_CASE, **profile.defaults}
    for name in ATTRIBUTES:
        declared = next((o for o in group if o.kind == "declared" and name in o.attributes), None)
        if declared:
            out[name] = Attribute(declared.attributes[name], "declared")
            continue
        rule = None
        if kind != "declared":
            rule = next((r for r in profile.rules if name in r.set and _rule_matches(r, ids)), None)
        cmdb = next((o for o in group if o.source == CMDB and name in o.attributes), None)
        if cmdb:
            out[name] = Attribute(cmdb.attributes[name], CMDB, cmdb.ref)
            continue
        if rule:
            out[name] = Attribute(rule.set[name], "rule", rule.description or rule_where(rule))
            continue
        seen = next((o for o in group if name in o.attributes), None)
        if seen:
            out[name] = Attribute(seen.attributes[name], seen.source)
            continue
        acr = _acr(profile, group) if name == "mission_prevalence" else None
        if acr:  # v0.31.0: Tenable's ACR through the profile's thresholds
            out[name] = acr
            continue
        if name == "exposure" and (entry := guarded(profile, names)):  # v0.41.1
            out[name] = Attribute("controlled", "published", f"behind {entry.endpoint}, {GUARDS[entry.guard]}")
            continue
        origin = "client default" if name in profile.defaults else "worst case"
        out[name] = Attribute(defaults[name], "default", origin)
    out["exposure"].value = exposure_value(out["exposure"].value)
    if reached:  # the external scan comes first, and only ever raises the exposure to open
        out["_before"] = out["exposure"]
        out["exposure"] = Attribute("open", EXTERNAL, reached)
    zone = _zone(profile, group, ids, kind)
    if zone is None and published_zone:
        zone = Attribute(published_zone, "published")
    if zone is None and kind == "host":  # v0.24.0: an address in the networks of a zone
        zone = zone_from_networks(zones or Zones(profile), ids)
    if zone:
        out["zone"] = zone
    return out


def _attack_paths(group: list[AssetObservation]) -> list[dict[str, Any]]:
    """The attack paths a source put on the observations of the asset (v0.32.0, source `paths`)."""
    out: dict[tuple, dict[str, Any]] = {}
    for o in group:
        try:
            entries = json.loads(o.attributes.get("attack_paths") or "[]")
        except ValueError:
            continue
        for e in entries if isinstance(entries, list) else []:
            if isinstance(e, dict) and e.get("name") and e.get("role") in ("entry", "pivot", "target"):
                out.setdefault((e["name"], e["role"], e.get("position")), e)
    return list(out.values())


def _acr(profile: ClientProfile, group: list[AssetObservation]) -> Attribute | None:
    """The mission prevalence of a Tenable ACR (`<n> (set by the client)` or `(calculated by Tenable)`)
    through the profile's `acr:` thresholds (v0.31.0); None without thresholds or ACR."""
    if not profile.acr:
        return None
    obs = next((o for o in group if o.attributes.get("acr")), None)
    if obs is None:
        return None
    text = obs.attributes["acr"]
    try:
        score = float(text.split()[0])
    except (ValueError, IndexError):
        return None
    essential, support = profile.acr.get("essential"), profile.acr.get("support")
    if essential is not None and score >= essential:
        return Attribute("essential", obs.source, f"ACR {text} >= {essential:g}")
    if support is None:  # only `essential` set: below it, the other sources or the default
        return None
    if score >= support:
        return Attribute("support", obs.source, f"ACR {text} >= {support:g}")
    return Attribute("minimal", obs.source, f"ACR {text} < {support:g}")


def _zone(profile: ClientProfile, group: list[AssetObservation], ids: dict, kind: str) -> Attribute | None:
    declared = next((o for o in group if o.kind == "declared" and o.attributes.get("zone")), None)
    if declared:
        return Attribute(declared.attributes["zone"], "declared")
    if kind != "declared":
        rule = next((r for r in profile.rules if "zone" in r.set and _rule_matches(r, ids)), None)
        if rule:
            return Attribute(rule.set["zone"], "rule", rule.description or rule_where(rule))
    return None


def exposure_gap(
    asset: Asset,
    before: Attribute | None,
    internal: list[AssetObservation],
    external: list[AssetObservation],
    profile: ClientProfile,
) -> dict[str, str] | None:
    """An exposure the client did not describe (LLD triage §5.4):

    - `unlisted`: a host the external scan reached that no `published` entry names;
    - `declared-not-open`: an asset declared (or set by a rule) `controlled` or `small` that the
      external scan reaches, directly or behind a published endpoint.
    """
    if external and not internal and not any(endpoint_of(o, profile.published) for o in external):
        where = ", ".join(sorted({ip for o in external for ip in o.identifiers.get("ips", [])})) or asset.name
        return {
            "kind": "unlisted",
            "asset": asset.id,
            "name": asset.name,
            "detail": f"reached from the internet at {where}, named by no `published` entry",
        }
    if before is not None and before.source in ("declared", "rule") and before.value in ("controlled", "small"):
        return {
            "kind": "declared-not-open",
            "asset": asset.id,
            "name": asset.name,
            "declared": before.value,
            "detail": f"{before.source} {before.value}, but {asset.attributes['exposure'].note}",
        }
    return None


def consolidate_components(group: list[AssetObservation]) -> tuple[list[dict[str, str]], str]:
    """The components of one asset (D20, v0.23.0), and when they were last listed: for each source of
    components (ssh, later an EDR or an SBOM), its newest listing; every source kept, each component
    with its source and the date it was seen. The same package seen by two sources stays twice: each
    says what it saw and when."""
    newest: dict[str, AssetObservation] = {}
    for o in group:
        for source in {c.get("source") or "ssh" for c in o.components}:
            if source not in newest or o.observed_at > newest[source].observed_at:
                newest[source] = o
    out: dict[tuple[str, str, str, str], dict[str, str]] = {}
    for source, o in sorted(newest.items()):
        for c in o.components:
            if (c.get("source") or "ssh") != source:
                continue
            item = {**c, "source": source, "seen": o.observed_at}
            out[(source, item["name"], item["version"], item.get("arch", ""))] = item
    seen = max((o.observed_at for o in newest.values()), default="")
    return [out[k] for k in sorted(out, key=lambda k: (k[1], k[2], k[3], k[0]))], seen


def build_inventory(
    profile: ClientProfile,
    detections: list[Detection],
    previous: AssetGraph | None = None,
    now: dt.datetime | None = None,
) -> Inventory:
    """The inventory of the client from the detections of the run. `previous`: the graph of the run
    before, whose sightings off the premises still count within `off_premises_days` (v0.24.0)."""
    detections = split_by_port(detections, profile)  # one public address, several machines (v0.39.1)
    observations: list[AssetObservation] = []
    for d in detections:
        if d.client_id != profile.id:
            raise ValueError(f"detection of {d.client_id!r} given for client {profile.id!r}")
        observations.extend(d.observations)

    uf = _UnionFind(len(observations))
    first_by_key: dict[tuple[str, str], int] = {}
    for i, o in enumerate(observations):
        for key in _keys(o, profile.published):
            if key in first_by_key:
                uf.union(i, first_by_key[key])
            else:
                first_by_key[key] = i
    groups: dict[int, list[int]] = {}
    for i in range(len(observations)):
        groups.setdefault(uf.find(i), []).append(i)

    # Which groups the external scan reached: directly (an external host, or the asset a `published`
    # endpoint names) or through an endpoint in front of them (`behind`).
    group_names = {root: set().union(*(_names(observations[i]) for i in members)) for root, members in groups.items()}
    reached: dict[int, str] = {}
    published_zone: dict[int, str] = {}
    via: dict[int, tuple[str, int | None, bool]] = {}  # root -> (endpoint, root in front, published) (v0.24.0)
    for root, members in groups.items():
        for i in members:
            o = observations[i]
            if o.source not in EXTERNAL_OBSERVERS:
                continue
            entry = endpoint_of(o, profile.published)
            ips = ", ".join(o.identifiers.get("ips", []))
            where = entry.endpoint if entry else ips or o.identifiers.get("fqdn") or o.ref
            by = f" by {o.attributes.get('observer') or o.source}" if o.source != EXTERNAL else ""
            reached.setdefault(root, f"seen from the internet{by} at {where}")
            via.setdefault(root, (where, None, entry is not None))
            if entry is None:
                continue
            if entry.zone:
                published_zone.setdefault(root, entry.zone)
            behind = set() if entry.guard else {b.lower() for b in entry.behind}
            for other, names in group_names.items():
                if other != root and names & behind:
                    reached.setdefault(other, f"behind {entry.endpoint}, seen from the internet")
                    via.setdefault(other, (entry.endpoint, root, True))
                    if entry.zone:
                        published_zone.setdefault(other, entry.zone)

    inv = Inventory(profile.id)
    asset_of: dict[tuple[str, str], Asset] = {}  # (source, observation ref) -> asset
    images: list[tuple[Asset, list[AssetObservation]]] = []
    zones = Zones(profile)
    facts: list[AssetFacts] = []
    asset_of_root: dict[int, Asset] = {}
    for root, members in groups.items():
        group = [observations[i] for i in members]
        # The internal observations name the asset; an external one only adds reachability.
        group.sort(key=lambda o: (o.source in EXTERNAL_OBSERVERS, o.kind != "declared"))
        kind = group[0].kind
        internal = [o for o in group if o.source not in EXTERNAL_OBSERVERS]
        external = [o for o in group if o.source in EXTERNAL_OBSERVERS]
        # Public names and addresses describe how the asset is reached, not the asset itself: they
        # never name it nor feed the rules, and are kept apart.
        ids = _merge_identifiers(internal or external)
        if internal and external:
            public = _merge_identifiers(external)
            ids["public"] = sorted({*public.get("fqdns", []), *public.get("hostnames", []), *public.get("ips", [])})
        seen = sorted(o.observed_at for o in group)
        # A host is named by its host name; without one, by its configuration item, else by its first sighting.
        item = next((o.name for o in group if o.source == CMDB), None)
        name = group[0].name if kind == "declared" else (ids.get("hostnames") or [item or group[0].name])[0]
        if not internal:
            entry = next((e for e in (endpoint_of(o, profile.published) for o in external) if e), None)
            if entry is not None:
                name = entry.asset
        os_name = next((o.os for o in group if o.os), None)
        description = next((o.description for o in group if o.description), "")
        if not description:
            description = f"{name} ({os_name})" if os_name else name
        asset = Asset(
            id=_asset_id(kind, group, ids),
            client_id=profile.id,
            kind=kind,
            name=name,
            description=description,
            identifiers=ids,
            attributes=_attributes(profile, group, ids, kind, reached.get(root), published_zone.get(root), zones),
            sources=sorted({o.source for o in group}),
            first_seen=seen[0],
            last_seen=seen[-1],
            os=os_name,
            scans={
                src: max(o.observed_at for o in group if o.source == src)
                for src in {o.source for o in group} - NOT_SCANS
            },
        )
        asset.components, asset.components_seen = consolidate_components(group)
        asset.services = consolidate_services(group)
        asset.attack_paths = _attack_paths(group)
        asset_of_root[root] = asset
        facts.append(AssetFacts(asset, group, off_premises=off_premises_sighting(zones, group)))
        before = asset.attributes.pop("_before", None)
        gap = exposure_gap(asset, before, internal, external, profile)
        if gap:
            inv.exposure_gaps.append(gap)
        inv.assets.append(asset)
        if kind == "image":
            images.append((asset, group))
        for o in group:
            asset_of[(o.source, o.ref)] = asset
    for f, root in zip(facts, asset_of_root, strict=True):
        if root in via:
            endpoint, front, published = via[root]
            f.endpoint, f.published = endpoint, published
            f.front = asset_of_root[front].id if front is not None else ""
    inv.graph, gaps = build_graph(profile, facts, max((o.observed_at for o in observations), default=""), previous, now)
    known = {(g["kind"], g["asset"]) for g in inv.exposure_gaps}
    inv.exposure_gaps += [g for g in gaps if (g["kind"], g["asset"]) not in known]
    hosts = _host_lookup(inv.assets)
    for image, group in images:
        inherit_from_host(image, group, hosts)
    inherit_paths(inv.assets)
    inv.assets.sort(key=lambda a: a.id)

    merged: dict[tuple[str, str], Finding] = {}
    for d in detections:
        for f in d.findings:
            asset = asset_of.get((d.source, f.asset_ref))
            if asset is None:
                raise ValueError(f"{d.source}: finding {f.id} refers to an unknown asset {f.asset_ref!r}")
            key = (asset.id, f.cve_id)
            if key not in merged:
                merged[key] = Finding(
                    id=Finding.make_id(profile.id, asset.id, f.cve_id),
                    client_id=profile.id,
                    asset_ref=asset.id,
                    cve_id=f.cve_id,
                    status=f.status,
                    affected_versions=list(f.affected_versions),
                    observations=list(f.observations),
                    review_reasons=list(f.review_reasons),
                )
                continue
            m = merged[key]
            m.observations.extend(f.observations)
            m.affected_versions += [v for v in f.affected_versions if v not in m.affected_versions]
            m.review_reasons += [r for r in f.review_reasons if r not in m.review_reasons]
            if f.status == "affected":
                m.status = "affected"
        for n in d.not_affected:
            asset = asset_of.get((d.source, n.asset_id))
            inv.not_affected.append(
                NotAffected(n.client_id, n.cve_id, asset.name if asset else n.asset_id, n.deployed_versions, n.source)
            )
    inv.findings = list(merged.values())
    return inv
