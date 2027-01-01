# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""Software installed beside the distribution's own packages, matched against the CVE records (v0.41.1).

A scanner of packages compares them with the advisories of the distribution. GitLab, Jenkins or Docker
come from their publisher's repository: no advisory of Ubuntu or Rocky names them, and the scan of the
host says nothing of their flaws. The list of the packages installed does hold them, with their
version: GitLab 19.4.1, seven critical releases late, was in the inventory and in no finding.

So each such package is known here by its name, with the product the CVE records name. Its whole
history of CVEs is asked for (`via collect --detect --profile`), not only the CVEs of the day, and the
versions of the records decide. Only names no distribution uses are listed: a package the distribution
builds has its fixes backported, and its version alone would say it is flawed when it is not.

What this does not see: a flaw of a library the publisher ships inside its package, when the CVE record
names the library alone (ExifTool, Git or Ruby in GitLab).
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field

from .io import Detection
from .matching import AssetMatch, match_assets
from .models import (
    AffectedEntry,
    AssetObservation,
    ClientProfile,
    DeclaredAsset,
    Finding,
    FindingObservation,
    Match,
    VulnRecord,
)
from .versions import evaluate, evaluate_entry

SOURCE = "products"
VERSION = re.compile(r"\d+(?:\.\d+)+")


@dataclass(frozen=True)
class Product:
    vendor: str
    product: str
    cpe: str = ""
    vendor_aliases: tuple[str, ...] = field(default=())
    product_aliases: tuple[str, ...] = field(default=())

    def at(self, versions: list[str], name: str = "") -> DeclaredAsset:
        return DeclaredAsset(
            name or self.product, "", self.vendor, self.product, vendor_aliases=list(self.vendor_aliases),
            product_aliases=list(self.product_aliases), cpe=self.cpe or None, versions=versions,
        )  # fmt: skip


GITLAB = Product("GitLab", "GitLab", "cpe:2.3:a:gitlab:gitlab")
PACKAGES: dict[str, Product] = {
    "gitlab-ce": GITLAB,
    "gitlab-ee": GITLAB,
    "gitlab-runner": Product("GitLab", "GitLab Runner", "cpe:2.3:a:gitlab:runner", (), ("Runner",)),
    "jenkins": Product(
        "Jenkins Project", "Jenkins", "cpe:2.3:a:jenkins:jenkins", ("Jenkins", "Jenkins project"), ("Jenkins core",)
    ),
    "docker-ce": Product("moby", "moby", "cpe:2.3:a:docker:docker", ("Docker",), ("Docker", "Docker Engine")),
    "containerd.io": Product("containerd", "containerd", "cpe:2.3:a:linuxfoundation:containerd"),
    "elasticsearch": Product("Elastic", "Elasticsearch", "cpe:2.3:a:elastic:elasticsearch"),
    "kibana": Product("Elastic", "Kibana", "cpe:2.3:a:elastic:kibana"),
}


def of_package(name: str, version: str) -> tuple[Product, str] | None:
    """The product of a package and its version as the publisher writes it: `gitlab-ce` at
    `19.4.1-ce.0` is GitLab 19.4.1, `docker-ce` at `5:29.1.0-1~ubuntu.24.04` is 29.1.0."""
    product = PACKAGES.get(name.strip().lower())
    found = VERSION.match(version.rpartition(":")[2].strip())
    return (product, found.group(0)) if product and found else None


def installed(observation: AssetObservation) -> list[tuple[str, str, Product, str]]:
    """The products of a host: (package, its version, product, the product's version), without repeats."""
    out: dict[tuple[str, str], tuple[str, str, Product, str]] = {}
    for c in observation.components:
        if c.get("type") not in ("rpm", "deb"):
            continue
        name, version = str(c.get("name") or ""), str(c.get("version") or "")
        known = of_package(name, version)
        if known:
            out[(name, version)] = (name, version, *known)
    return [out[k] for k in sorted(out)]


def watched(profile: ClientProfile | None, detections: Iterable[Detection]) -> list[DeclaredAsset]:
    """The products whose whole history of CVEs the run needs, each with the versions in use: those found
    on the hosts, and those the profile declares with their versions. No host and no client is in them."""
    out: dict[tuple[str, str], DeclaredAsset] = {}

    def add(asset: DeclaredAsset) -> None:
        kept = out.setdefault((asset.vendor.lower(), asset.product.lower()), asset)
        kept.versions = sorted({*kept.versions, *asset.versions})

    for d in detections:
        for o in d.observations:
            for _, _, product, version in installed(o):
                add(product.at([version]))
    for a in profile.assets if profile else []:
        if a.versions and a.product:
            known = Product(a.vendor, a.product, a.cpe or "", tuple(a.vendor_aliases), tuple(a.product_aliases))
            add(known.at(list(a.versions)))
    return [out[k] for k in sorted(out)]


def verdicts(record: VulnRecord, asset: DeclaredAsset) -> list[tuple[str, str, AssetMatch]]:
    """(version, affected | unaffected | unknown, match) for each version of the product the record names.
    A name that only resembles it (GitLab, GitLab Runner) is another product."""
    return [
        (version, evaluate(version, am.entries), am)
        for am in match_assets(record, [asset])
        if am.match.method != "fuzzy"
        for version in asset.versions
    ]


def label(vendor: str, product: str) -> str:
    return product if vendor.lower() == product.lower() or not vendor else f"{vendor} {product}"


UNREAD = "product:"  # an error of the records file under this name: the product's past CVEs were not read


def unread(errors: Iterable[dict[str, str]]) -> set[str]:
    return {e["cve"].removeprefix(UNREAD) for e in errors if str(e.get("cve", "")).startswith(UNREAD)}


def fixed_in(version: str, entries: list[AffectedEntry]) -> str:
    """The first version without the flaw on the branch installed: the end of the range it is in."""
    for e in entries:
        for v in e.versions:
            if v.get("status") == "affected" and v.get("lessThan"):
                alone = AffectedEntry(e.vendor, e.product, [v], "unaffected", [], e.source)
                if evaluate_entry(version, alone) == "affected":
                    return str(v["lessThan"])
    return ""


def scan(
    client_id: str, detections: list[Detection], records: list[VulnRecord], missing: Iterable[str] = ()
) -> tuple[Detection, list[str]]:
    """One detection of source `products`: every host whose packages are known, with the CVEs of the
    products found on it. A host without any is observed too, so that a product removed or updated closes
    its findings; a host with a product whose past CVEs were not read (`missing`) is not, so that they stay."""
    hosts: dict[str, AssetObservation] = {}
    for d in detections:
        if d.source != SOURCE:
            for o in d.observations:
                if o.kind == "host" and any(c.get("type") in ("rpm", "deb") for c in o.components):
                    hosts.setdefault(o.ref, o)
    observations: list[AssetObservation] = []
    findings: dict[str, Finding] = {}
    notes: list[str] = []
    missing = set(missing)
    for ref, host in sorted(hosts.items()):
        found = installed(host)
        absent = sorted({label(p.vendor, p.product) for _, _, p, _ in found} & missing)
        if absent:
            notes.append(f"WARN products: {host.name}: {', '.join(absent)} not compared, its past CVEs were not read")
            continue
        observations.append(
            AssetObservation(
                ref=ref, kind="host", source=SOURCE, observed_at=host.observed_at, name=host.name, description="",
                identifiers=dict(host.identifiers), attributes={}, os=host.os, components=[],
            )
        )  # fmt: skip
        for package, package_version, product, version in found:
            asset, affected = product.at([version], package), 0
            for record in records:
                for _, status, am in verdicts(record, asset):
                    if status != "affected":
                        continue
                    affected += 1
                    fixed = fixed_in(version, am.entries)
                    seen = FindingObservation(
                        source=SOURCE, observed_at=host.observed_at,
                        match=Match(am.match.method, am.match.vendor, am.match.product, 1.0,
                                    f"{product.product} {version} is in a range the CVE record gives as affected"),
                        package=package, installed_version=package_version, fixed_version=fixed,
                        source_status="fixed" if fixed else "affected",
                    )  # fmt: skip
                    fid = Finding.make_id(client_id, ref, record.cve_id)
                    if fid in findings:
                        findings[fid].observations.append(seen)
                    else:
                        findings[fid] = Finding(fid, client_id, ref, record.cve_id, "affected", [version], [seen])
            notes.append(f"products: {host.name}: {label(product.vendor, product.product)} {version}: {affected} CVEs")
    return Detection(client_id, SOURCE, observations, [findings[k] for k in sorted(findings)]), notes
