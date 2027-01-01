# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""The common data model shared by every pillar.

  VulnRecord        everything known about one vulnerability (intel)
  AssetObservation  one sighting of an asset by one source (detect connectors)
  Asset             one consolidated asset of a client's inventory (assets)
  Finding           one asset affected by one vulnerability (detect, then re-keyed by assets)
  TriageRow         the decision on one finding (verdict)

Records, observations, assets and findings travel between stages as JSON files (ngvm.io); the
`to_dict` / `from_dict` helpers are the only (de)serialisation code, so a field added here
is added everywhere.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class AffectedEntry:
    """One `affected` block of a CVE JSON 5 record (CNA or ADP container)."""

    vendor: str
    product: str
    versions: list[dict[str, Any]]
    default_status: str
    cpes: list[str]
    source: str  # "cna" or "adp"


@dataclass
class CvssMetric:
    version: str
    vector: str
    score: float | None
    severity: str | None
    source: str  # "cna" or the ADP short name


@dataclass
class VulnRecord:
    """Normalised view of one vulnerability, merged from all intelligence sources."""

    cve_id: str
    state: str
    published: str | None
    description: str
    cwes: list[str]
    cvss: list[CvssMetric]
    affected: list[AffectedEntry]
    adp_ssvc: dict[str, str] | None  # exploitation / automatable / technical_impact / timestamp
    adp_kev: dict[str, Any] | None
    references: list[dict[str, Any]]
    kev: dict[str, Any] | None = None  # entry of the CISA KEV catalogue, when listed
    epss: float | None = None
    epss_percentile: float | None = None
    gti: dict[str, Any] | None = None  # Google Threat Intelligence vulnerability view (intel.gti)
    cwe_names: dict[str, str] = field(default_factory=dict)  # CWE id -> name, from the record
    updated: str | None = None  # last update of the CVE record (dateUpdated, since v0.15.2)
    epss_date: str | None = None  # day of the EPSS score (since v0.15.2)
    # Package advisories of the distributions (D20, since v0.23.0, via.intel.packages): {distro,
    # name (source package), introduced, fixed, last_affected, state, advisory, url, source}.
    packages: list[dict[str, str]] = field(default_factory=list)
    # The CNA that published the record: cveMetadata.assignerShortName (since v0.29.0), e.g. WPScan.
    assigner: str | None = None
    # The vendor's own words in the CVE record: `solutions` and `workarounds` (since v0.41.0), "" without.
    solution: str = ""
    workaround: str = ""
    title: str = ""  # the title the CNA gave the record (since v0.41.1), "" without

    @property
    def in_kev(self) -> bool:
        return self.kev is not None or self.adp_kev is not None

    def best_cvss(self) -> CvssMetric | None:
        """CNA metric first, newest CVSS version first."""
        if not self.cvss:
            return None
        order = {"4.0": 0, "3.1": 1, "3.0": 2}
        return sorted(self.cvss, key=lambda m: (m.source != "cna", order.get(m.version, 9)))[0]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> VulnRecord:
        # A field a newer version adds is left out rather than refused (fields are only added).
        d = {k: v for k, v in d.items() if k in cls.__dataclass_fields__}
        d["cvss"] = [CvssMetric(**m) for m in d.get("cvss", [])]
        d["affected"] = [AffectedEntry(**a) for a in d.get("affected", [])]
        return cls(**d)


# Error text of a CVE id that the CVE program rejected (a scanner may still cite it): verdict lists
# such ids as ignored, not as errors.
REJECTED = "CVE rejected"

# Kept for readability in the record parser: a record built from a single CVE JSON 5 document.
CveFacts = VulnRecord


@dataclass
class DeclaredAsset:
    """An asset (or a product family) declared in a client profile.

    Exposure, criticality and owner are optional: what is not declared comes from the client's
    rules and default assumptions when the assets stage consolidates the inventory.
    """

    id: str
    description: str
    vendor: str
    product: str
    exposure: str | None = None  # open | controlled | small (SSVC System Exposure)
    mission_prevalence: str | None = None  # minimal | support | essential
    public_wellbeing_impact: str | None = None  # minimal | material | irreversible
    owner: str | None = None
    vendor_aliases: list[str] = field(default_factory=list)
    product_aliases: list[str] = field(default_factory=list)
    cpe: str | None = None
    versions: list[str] = field(default_factory=list)
    zone: str | None = None  # dmz, lan, ot...; a zone of `zones` places the asset in the graph (v0.24.0)


@dataclass
class AttributeRule:
    """Set asset attributes for hosts matching a hostname/FQDN glob or an address range, or for
    images matching an image glob (v0.23.13), or for assets a source tags (v0.29.3)."""

    set: dict[str, str]
    hostname: str | None = None
    fqdn: str | None = None
    ip: str | None = None  # CIDR
    image: str | None = None  # glob on the image reference, e.g. 'vllm/*' (v0.23.13)
    description: str = ""
    tag: str | None = None  # glob on the sources' tags, '<source>:<label>' (v0.29.3)


@dataclass
class ExternalScan:
    """The client's external scan (collection-only project) whose detection joins the internal run."""

    client: str  # client id written by the external collection
    max_age_days: int = 8


# Means of detection expected per CMDB class (v0.19.0), each entry "a|b": one of these sources.
DEFAULT_EXPECTED: dict[str, list[str]] = {
    "Server": ["openvas", "trivy|dnf-updateinfo"],
    "VirtualMachine": ["openvas", "trivy|dnf-updateinfo"],
    "Hypervisor": ["openvas", "trivy|dnf-updateinfo"],
    "PC": ["edr"],
    "default": ["openvas"],
}


@dataclass
class CoveragePolicy:
    """`coverage:` of the client profile: when a scan is stale, which means each class expects."""

    stale_days: int = 7
    expected: dict[str, list[str]] = field(default_factory=lambda: dict(DEFAULT_EXPECTED))

    def expected_for(self, cmdb_class: str | None) -> list[list[str]]:
        entries = self.expected.get(cmdb_class or "", self.expected.get("default", DEFAULT_EXPECTED["default"]))
        return [[s.strip() for s in entry.split("|") if s.strip()] for entry in entries]


# Zones and flows (v0.24.0): where assets sit, and which zone may reach which. A declaration is an
# intention: what the scanners observe comes first, and a gap says where the two differ.
INTERNET = "internet"  # the source of every path from the internet
OFF_PREMISES = "off-premises"  # implicit zone, open: a machine seen outside every declared network
RESERVED_ZONES = (INTERNET, OFF_PREMISES, "*")


@dataclass
class Zone:
    """A network zone of the client (profile section `zones`)."""

    id: str
    networks: list[str] = field(default_factory=list)  # CIDR: an address in one places the asset here
    open: bool = False  # a widely accessible network (guest Wi-Fi, VPN pool, partners): SSVC open
    description: str = ""


@dataclass
class Flow:
    """A flow the client allows (profile section `flows`): `source` reaches `target` on `ports`."""

    source: str  # internet, a zone id, or * (every zone)
    target: str  # a zone id, or *
    ports: list[str] = field(default_factory=list)  # "443/tcp", "53/udp"; empty: every port
    description: str = ""

    def allows(self, source: str, target: str, port: str | None) -> bool:
        if self.source not in ("*", source) or self.target not in ("*", target):
            return False
        return not self.ports or port is None or port in self.ports


def port_label(value: int | str) -> str:
    """A port as written in flows and services: `443/tcp`; a bare number is TCP."""
    text = str(value).strip().lower()
    return text if "/" in text else f"{text}/tcp"


@dataclass
class PublishedEndpoint:
    """A public endpoint and the internal assets that answer behind it (profile section `published`)."""

    endpoint: str  # host or address, optional :port
    asset: str  # declared asset id, or host name / FQDN of a scanned host
    behind: list[str] = field(default_factory=list)
    zone: str | None = None
    description: str = ""
    guard: str = ""  # v0.41.1: what the endpoint asks for before it lets anyone to the assets behind it

    @property
    def host(self) -> str:
        host = self.endpoint.strip().lower()
        if host.startswith("["):  # [IPv6]:port
            return host[1:].split("]", 1)[0]
        if host.count(":") == 1:
            return host.split(":", 1)[0]
        return host

    @property
    def port(self) -> int | None:
        tail = self.endpoint.strip().rsplit(":", 1)
        if len(tail) == 2 and tail[1].isdigit() and (self.endpoint.count(":") == 1 or "]" in self.endpoint):
            return int(tail[1])
        return None


@dataclass
class ClientProfile:
    id: str
    name: str
    updated: str
    assets: list[DeclaredAsset]
    rules: list[AttributeRule] = field(default_factory=list)
    defaults: dict[str, str] = field(default_factory=dict)  # default assumptions per attribute
    source_path: str = ""
    alerts: dict[str, Any] = field(default_factory=dict)  # recipients, level, watchlist (watch mode)
    warnings: list[str] = field(default_factory=list)  # e.g. deprecated values read in a newer form
    external: ExternalScan | None = None
    published: list[PublishedEndpoint] = field(default_factory=list)
    language: str = "en"  # language of the client's deliverables (v0.17.3): en, fr
    coverage: CoveragePolicy = field(default_factory=CoveragePolicy)  # scan coverage (v0.19.0)
    sla: Any = None  # ngvm.sla.SlaPolicy, the client's priorities and SLA (v0.21.0); None: BOD 26-04 only
    zones: list[Zone] = field(default_factory=list)  # v0.24.0
    flows: list[Flow] = field(default_factory=list)  # v0.24.0
    off_premises_days: int = 7  # v0.24.0: seen off the premises within these days -> open
    # v0.31.0: Tenable's ACR (1-10) -> mission prevalence: {essential: 8, support: 5}, the lowest score of each
    acr: dict[str, float] = field(default_factory=dict)
    # v0.32.0: the attack paths: {computed: true, raise_mission: false, max_per_target: 3}
    attack_paths: dict[str, Any] = field(default_factory=dict)
    # v0.39.1: the dashboards of the Reports page: {grafana: true, metrics: "https://…" or ""}
    reports: dict[str, Any] = field(default_factory=lambda: {"grafana": True, "metrics": ""})

    def declared(self, asset_id: str) -> DeclaredAsset:
        for a in self.assets:
            if a.id == asset_id:
                return a
        raise KeyError(f"{self.id}: unknown declared asset {asset_id!r}")


# -- asset inventory ---------------------------------------------------------------------------
ATTRIBUTES = ("exposure", "mission_prevalence", "public_wellbeing_impact", "owner")

# Exposure takes the values of the SSVC decision point System Exposure; `open` is "publicly exposed"
# for CISA BOD 26-04. Profiles written before v0.9.0 used internet / internal / isolated.
EXPOSURES = ("open", "controlled", "small")
LEGACY_EXPOSURE = {"internet": "open", "internal": "controlled", "isolated": "small"}


def exposure_value(value: str) -> str:
    """The SSVC value of an exposure, the former values included."""
    return LEGACY_EXPOSURE.get(value, value)


def exposure_source(attribute: Attribute) -> str:
    """Where an asset's exposure comes from, as shown in reports: assumed when it is a default."""
    return "assumed" if attribute.source == "default" else attribute.source


def attribute_origin(attribute: Attribute) -> str:
    """Where an attribute comes from, in a few words (v0.23.13): `cmdb (CI-42)`, `host
    (poc-llm01, cmdb)`, `default (worst case)`."""
    return f"{attribute.source} ({attribute.note})" if attribute.note else attribute.source


@dataclass
class AssetObservation:
    """One sighting of an asset by one source (detection connectors -> assets stage)."""

    ref: str  # source-local reference: declared asset id, hostname, image name
    kind: str  # declared | host | image
    source: str  # inventory | trivy | dnf-updateinfo | ...
    observed_at: str
    name: str
    description: str = ""
    identifiers: dict[str, Any] = field(default_factory=dict)  # fqdn, hostname, ips[], image
    attributes: dict[str, str] = field(default_factory=dict)  # attributes seen by this source
    os: str | None = None
    # Every package installed on the host (v0.22.2), vulnerable or not: {name, version, arch, type, purl},
    # since v0.23.0 with source_package, distro and source (where it was seen: ssh).
    components: list[dict[str, str]] = field(default_factory=list)
    # The network services of the asset (v0.24.0): {port: "443/tcp", view, from_zone, bind}. view
    # `network`: a scanner reached the port from `from_zone` (internet for the external scan, "" when
    # the connector names no zone); view `local`: the host listed it as listening, on `bind` (any,
    # loopback or an address). None: the source does not list services; []: it listed none.
    services: list[dict[str, str]] | None = None


@dataclass
class Attribute:
    value: str
    source: str  # declared | rule | <scanner> | default
    note: str = ""

    @property
    def assumed(self) -> bool:
        return self.source == "default"


@dataclass
class Asset:
    """A consolidated asset of the client's inventory (produced by the assets stage)."""

    id: str  # stable: declared:<id> | host:<fqdn or hostname> | image:<ref>
    client_id: str
    kind: str
    name: str
    description: str
    identifiers: dict[str, Any]
    attributes: dict[str, Attribute]
    sources: list[str]
    first_seen: str
    last_seen: str
    os: str | None = None
    # When each source last observed the asset (v0.18.1): a scan that found nothing still says the
    # asset was looked at, so a finding gone from it was fixed rather than left unchecked.
    scans: dict[str, str] = field(default_factory=dict)
    # The components of the asset (D20): every package installed (v0.22.2). Since v0.23.0 each
    # component carries its source and when that source last listed it (`seen`): the newest listing
    # of each source, every source kept. `components_seen` is the newest of them.
    components: list[dict[str, str]] = field(default_factory=list)
    components_seen: str = ""
    # v0.24.0: the services seen on the asset ({port, view, from_zone, bind, source, seen}) and the path
    # its exposure rests on, step by step ({node, kind, label, via, source, seen}), first the internet.
    services: list[dict[str, str]] = field(default_factory=list)
    exposure_path: list[dict[str, str]] = field(default_factory=list)
    # v0.32.0: the attack paths the asset is on ({name, role: entry|pivot|target, position, length,
    # entry, target, score, source}), computed by NGVM from the flows or read from a tool
    attack_paths: list[dict[str, Any]] = field(default_factory=list)
    # v0.32.1: the asset is a chokepoint of attack paths ({paths, targets, must_pass, sources}): on
    # several paths, or on every path to a target; fixing it cuts them. {} otherwise.
    chokepoint: dict[str, Any] = field(default_factory=dict)

    def attr(self, name: str) -> Attribute:
        return self.attributes[name]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Asset:
        d = dict(d)
        d["attributes"] = {k: Attribute(**v) for k, v in d["attributes"].items()}
        return cls(**d)


@dataclass
class Assessed:
    """A decision-point value together with where it came from."""

    value: str
    source: str  # kev | gti | cisa-adp | references | cvss-heuristic | llm | default | asset-profile
    #  | (mission & well-being, v0.34.1) assumed | rule | cmdb | <source> | <source>+<source>
    note: str = ""


@dataclass
class Match:
    method: str  # exact | cpe | alias | fuzzy | llm
    vendor: str
    product: str
    score: float
    note: str = ""


@dataclass
class FindingObservation:
    """What one source said about one asset x vulnerability."""

    source: str
    observed_at: str
    match: Match
    package: str = ""
    installed_version: str = ""
    fixed_version: str = ""
    source_status: str = ""  # e.g. Trivy: fixed | affected | will_not_fix | end_of_life
    source_severity: str = ""
    cvss_vector: str = ""  # from the source (Trivy: NVD, then vendor), for CVE records without CVSS
    cvss_source: str = ""  # e.g. trivy:nvd
    # What the source knows of an exploit of the CVE (v0.30.0, Defender): public | verified | kit, and
    # malware (v0.31.0, Tenable: exploited by malware). It can only raise the Exploitation.
    exploit: str = ""
    # The source's own score of the vulnerability, as it says it (v0.31.0): e.g. "VPR 9.4". Shown; a
    # high one against a low NGVM decision is a reason to review.
    source_score: str = ""


@dataclass
class Finding:
    """One asset affected (or possibly affected) by one vulnerability.

    In a detection file `asset_ref` is the source-local reference of an observation; after the
    assets stage it is the id of a consolidated asset. `status` uses VEX wording.
    """

    id: str
    client_id: str
    asset_ref: str
    cve_id: str
    status: str  # affected | under_investigation
    affected_versions: list[str]
    observations: list[FindingObservation]
    review_reasons: list[str] = field(default_factory=list)

    @staticmethod
    def make_id(client_id: str, asset_ref: str, cve_id: str) -> str:
        return f"{client_id}:{asset_ref}:{cve_id}"

    @property
    def sources(self) -> list[str]:
        return sorted({o.source for o in self.observations})

    @property
    def match(self) -> Match:
        return self.observations[0].match

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Finding:
        d = dict(d)
        d["observations"] = [FindingObservation(**{**o, "match": Match(**o["match"])}) for o in d["observations"]]
        return cls(**d)


@dataclass
class NotAffected:
    client_id: str
    cve_id: str
    asset_id: str
    deployed_versions: list[str]
    source: str = "inventory"


@dataclass
class TriageRow:
    client_id: str
    cve_id: str
    asset_id: str
    asset_description: str
    owner: str
    match: Match
    version_status: str  # affected | unknown
    affected_versions: list[str]
    exploitation: Assessed
    automatable: Assessed
    technical_impact: Assessed
    mission_wellbeing: Assessed
    publicly_exposed: bool
    in_kev: bool
    epss: float | None
    epss_percentile: float | None
    cvss: CvssMetric | None
    cwes: list[str]
    ssvc_decision: str  # track | track* | attend | act
    bod_timeline: str
    delivery_decision: str  # ACT | ATTEND | TRACK
    reasons: list[str]
    needs_review: bool
    review_reasons: list[str]
    description: str
    finding_id: str = ""
    finding_source: str = "inventory"
    asset_id_full: str = ""
    assumptions: list[str] = field(default_factory=list)
    fixes: list[str] = field(default_factory=list)  # "<package> <fixed version>" reported by scanners
    rationale: str = ""
    rationale_source: str = "template"
    exposure: str = ""  # open | controlled | small
    exposure_source: str = ""  # declared | rule | <scanner> | assumed (external-scan from v0.11.2)
    zone: str = ""
    first_seen: str = ""  # first observation of the finding, start of the BOD timeline
    seen_by: dict[str, str] = field(default_factory=dict)  # source -> latest observation
    product_type: str = ""  # application | os | hardware (CPE part of the product), "" when unknown (v0.11.6)
    fix_available: bool = False  # a fixed version or a patch is known (scanner, CVE record) (v0.11.6)
    # Dates of the facts the decision rests on (since v0.15.2): the CVE record, the KEV entry, EPSS.
    cve_published: str = ""
    cve_updated: str = ""
    kev_date_added: str = ""
    kev_due_date: str = ""
    epss_date: str = ""
    # Priority and SLA of the client (v0.21.0, D19): priority, rank, rule, days, calendar, since,
    # since_source, due, bod_due; {} when the client has no `sla` section.
    sla: dict[str, Any] = field(default_factory=dict)
    # What deciding this finding cost (v0.28.0): inputs_ms (the CVE's SSVC inputs, paid by its first
    # finding), decide_ms, llm_ms (its group's rationale), llm (off, not asked, cache, llm, timeout,
    # rejected, error, budget, stopped).
    timing: dict[str, Any] = field(default_factory=dict)
    # v0.33.0: the client accepted the risk (exceptions.yaml): {id, approver, expires, reference}; {}
    # otherwise. The decision stays; the finding leaves the lists to handle until the expiry.
    risk_accepted: dict[str, Any] = field(default_factory=dict)
    # v0.34.1: each policy rule that raised the level above the SSVC outcome, in order:
    # {rule: mapping | bod-3d | bod-14d | epss, from, to, ...}; epss adds value, range and held
    # (kept inside the range because the previous run had raised it). [] when nothing raised it.
    escalations: list[dict[str, Any]] = field(default_factory=list)
    # Q12 (DAT gap analysis, v0.40.0): true when the CVE had no intelligence record this run (no CVE,
    # EPSS or KEV data); the row is a conservative ATTEND default, not a decision computed from a
    # record. False for every ordinary decided row.
    missing_record: bool = False
    # Q13 (DAT gap analysis, §3.3/PF-04/PF-05): why the row is a closed, no-op decision rather than an
    # active one; "asset_decommissioned" when the asset's CMDB item is obsolete or in stock
    # (`verdict.assets.coverage.RETIRED`). "" for every ordinary row, including Q12's own. The row is
    # still produced and kept, never deleted, so the finding stays in the audit trail.
    closed_reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class TriageRun:
    client: ClientProfile
    generated_at: str
    cve_count: int
    rows: list[TriageRow] = field(default_factory=list)
    not_affected: list[NotAffected] = field(default_factory=list)
    errors: list[dict[str, str]] = field(default_factory=list)
    llm_model: str | None = None
    ignored: list[dict[str, str]] = field(default_factory=list)  # rejected CVE ids cited by a source
    exposure_gaps: list[dict[str, str]] = field(default_factory=list)  # from the assets stage (v0.11.4)
    network: list[dict[str, Any]] = field(default_factory=list)  # the passages between zones (v0.39.1)
    coverage: dict[str, Any] = field(default_factory=dict)  # scan coverage, from the assets stage (v0.19.0)
    # Every asset of the run, with or without a finding (v0.18.1): who scanned it and when.
    assets: list[dict[str, Any]] = field(default_factory=list)
    sla: dict[str, Any] = field(default_factory=dict)  # the client's SLA in force and its history (v0.21.0)
    # What the LLM cost in this run (v0.23.7): questions, answers from the cache, tokens, seconds.
    llm_usage: dict[str, Any] = field(default_factory=dict)
    # How long the triage took and on what (v0.23.18): started_at, ended_at, seconds; the run's start
    # and its seconds up to the decisions when known; findings read, decided, without a record.
    timing: dict[str, Any] = field(default_factory=dict)
    # v0.28.2: the ids of the findings read but not decided (no record): still detected, never closed.
    undecided: list[str] = field(default_factory=list)
    # v0.33.0: the client's accepted risks with their state on the day of the run and the findings
    # each accepts; the downgrades since the previous run (a security event each, never a correction)
    exceptions: list[dict[str, Any]] = field(default_factory=list)
    downgrades: list[dict[str, Any]] = field(default_factory=list)
    # v0.38.0: the policy the run applied (decision mapping, rules, EPSS range), so that its decisions
    # are explained later with the rules of that day ({} before v0.38.0).
    policy: dict[str, Any] = field(default_factory=dict)
    # v0.39.0: the CVEs whose EPSS raises a TRACK (above the range, or inside it and raised before)
    epss_raised: list[str] = field(default_factory=list)
    # v0.41.0: what the sources say of each CVE to act on and of its remedy, once per CVE (verdict.remedies)
    remedies: dict[str, dict[str, Any]] = field(default_factory=dict)
