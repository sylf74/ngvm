# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""Scanner connectors: turn scanner outputs into asset observations and findings.

  trivy           `trivy rootfs|image --format json` (Linux hosts, container images)
  dnf-updateinfo  `dnf -q updateinfo list --security --with-cve` (Rocky / RHEL hosts Trivy does not
                  cover, e.g. Rocky 10): only advisories with an update available are listed
  openvas         network scans by Greenbone OpenVAS (see openvas.py): one report, many hosts

One output file = one asset. The host name comes from the file name (`<host>.json`, `<host>.txt`)
unless given explicitly; addresses and FQDNs come from the collection targets when known.
Entries that are not CVEs (GHSA, vendor ids) are counted in `skipped`, not dropped silently.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ngvm.io import Detection, now
from ngvm.models import AssetObservation, Finding, FindingObservation, Match

from .kernel import Running

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


@dataclass
class Target:
    """What we know about the scanned asset, besides the scanner output."""

    name: str  # short host name or image reference
    kind: str = "host"  # host | image
    fqdn: str | None = None
    ips: list[str] = field(default_factory=list)
    image: str | None = None
    host: str | None = None  # an image: the host it was scanned on (v0.23.13, its attributes inherited)

    @property
    def ref(self) -> str:
        return self.image if self.kind == "image" and self.image else (self.fqdn or self.name)

    def identifiers(self) -> dict[str, Any]:
        ids: dict[str, Any] = {}
        if self.kind == "image":
            ids["image"] = self.image or self.name
        else:
            ids["hostname"] = self.name.split(".")[0].lower()
            if self.fqdn:
                ids["fqdn"] = self.fqdn.lower()
            elif "." in self.name:
                ids["fqdn"] = self.name.lower()
        if self.ips:
            ids["ips"] = list(self.ips)
        return ids


class _Builder:
    """Accumulates findings for one asset, one finding per CVE, one observation per package."""

    def __init__(self, client_id: str, source: str, target: Target, observed_at: str):
        self.client_id, self.source, self.target, self.observed_at = client_id, source, target, observed_at
        self.findings: dict[str, Finding] = {}
        self.skipped: Counter[str] = Counter()
        self.running: Running | None = None  # the host's kernel (v0.41.0), None when not read

    def add(
        self,
        vuln_id: str,
        package: str,
        installed: str,
        fixed: str,
        status: str,
        severity: str,
        cvss: tuple[str, str] = ("", ""),
        note: str = "",
    ) -> None:
        if not CVE_RE.match(vuln_id or ""):
            self.skipped[f"non-CVE id ({(vuln_id or '?').split('-')[0]})"] += 1
            return
        if self.running is not None and self.running.idle(package, installed):
            self.skipped["kernel installed, not running"] += 1
            return
        obs = FindingObservation(
            source=self.source,
            observed_at=self.observed_at,
            match=Match("scanner", "", package, 1.0, note or f"{self.source} package match"),
            package=package,
            installed_version=installed,
            fixed_version=fixed,
            source_status=status,
            source_severity=severity,
            cvss_vector=cvss[0],
            cvss_source=cvss[1],
        )
        ref = self.target.ref
        f = self.findings.get(vuln_id)
        if f is None:
            self.findings[vuln_id] = Finding(
                id=Finding.make_id(self.client_id, ref, vuln_id),
                client_id=self.client_id,
                asset_ref=ref,
                cve_id=vuln_id,
                status="affected",
                affected_versions=[installed] if installed else [],
                observations=[obs],
            )
        else:
            f.observations.append(obs)
            if installed and installed not in f.affected_versions:
                f.affected_versions.append(installed)

    def detection(self, os_name: str | None) -> Detection:
        t = self.target
        observation = AssetObservation(
            ref=t.ref,
            kind=t.kind,
            source=self.source,
            observed_at=self.observed_at,
            name=t.name.split(".")[0] if t.kind == "host" else t.name,
            description="",
            identifiers=t.identifiers(),
            attributes={"runs_on": t.host} if t.kind == "image" and t.host else {},
            os=os_name,
        )
        return Detection(
            self.client_id, self.source, [observation], list(self.findings.values()), [], dict(self.skipped)
        )


# -- Trivy ---------------------------------------------------------------------------------------
def trivy_cvss(v: dict[str, Any]) -> tuple[str, str]:
    """(vector, source) of the best CVSS vector Trivy reports: NVD first, then the vendors; v4, v3, then v2."""
    cvss = v.get("CVSS") or {}
    sources = (["nvd"] if "nvd" in cvss else []) + sorted(k for k in cvss if k != "nvd")
    for key in ("V40Vector", "V3Vector", "V2Vector"):
        for src in sources:
            vector = (cvss.get(src) or {}).get(key)
            if vector:
                return vector, f"trivy:{src}"
    return "", ""


def parse_trivy(data: dict[str, Any], client_id: str, target: Target, observed_at: str | None = None) -> Detection:
    if data.get("SchemaVersion") != 2:
        raise ValueError(f"unsupported Trivy JSON schema version {data.get('SchemaVersion')!r} (expected 2)")
    b = _Builder(client_id, "trivy", target, observed_at or data.get("CreatedAt") or now())
    os_info = (data.get("Metadata") or {}).get("OS") or {}
    os_name = " ".join(x for x in (os_info.get("Family"), os_info.get("Name")) if x) or None
    if os_name and os_info.get("EOSL"):
        os_name += " (end of support)"
    for result in data.get("Results") or []:
        for v in result.get("Vulnerabilities") or []:
            b.add(
                v.get("VulnerabilityID", ""),
                v.get("PkgName", ""),
                v.get("InstalledVersion", ""),
                v.get("FixedVersion", "") or "",
                v.get("Status", "") or "",
                v.get("Severity", "") or "",
                trivy_cvss(v),
            )
    d = b.detection(os_name)
    if target.kind == "image":  # v0.23.11: the libraries of the image (--list-all-pkgs) and its digest
        from .sbom import image_digest, trivy_libraries

        o = d.observations[0]
        o.components = trivy_libraries(data)
        digest = image_digest(data)
        if digest:
            o.attributes["digest"] = digest
    return d


# -- dnf updateinfo ------------------------------------------------------------------------------
# One advisory line: "<CVE-id> <Severity>/Sec. <package-epoch:version-release.arch>", e.g.
#   CVE-2024-6387 Important/Sec. openssh-8.7p1-38.el9_4.4.x86_64
_DNF_LINE = re.compile(r"^(?P<id>\S+)\s+(?P<type>\S+)\s+(?P<nevra>\S+)\s*$")
_NEVRA = re.compile(r"^(?P<name>.+)-(?P<version>[^-]+-[^-]+)\.(?P<arch>[^.]+)$")


def parse_dnf_updateinfo(
    text: str, client_id: str, target: Target, observed_at: str | None = None, running: Running | None = None
) -> Detection:
    b = _Builder(client_id, "dnf-updateinfo", target, observed_at or now())
    for cve, fixed in running.pending if running else ():  # v0.41.0: installed, but the host was not restarted
        b.add(cve, "kernel-core", running.version, fixed, "restart", "", note="fix installed, restart needed")
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.lower().startswith(("last metadata", "updating", "security:")):
            continue
        m = _DNF_LINE.match(line)
        if not m:
            b.skipped["unparsed line"] += 1
            continue
        severity = m.group("type").split("/")[0]
        n = _NEVRA.match(m.group("nevra"))
        package, fixed = (n.group("name"), n.group("version")) if n else (m.group("nevra"), "")
        # dnf lists the update that fixes the CVE: the installed version is older, not reported here.
        b.add(m.group("id"), package, "", fixed, "fixed", severity)
    return b.detection(None)


def target_from_path(path: str | Path, kind: str = "host") -> Target:
    return Target(name=Path(path).stem, kind=kind)


def load_trivy_file(
    path: str | Path, client_id: str, target: Target | None = None, running: Running | None = None
) -> Detection:
    target = target or target_from_path(path)
    if target.kind == "host":  # v0.29.5: a host's output read one vulnerability at a time
        return stream_trivy(path, client_id, target, running=running)
    data = json.loads(Path(path).read_text(encoding="utf-8"))  # an image: its libraries too
    return parse_trivy(data, client_id, target)


# -- Trivy, read as a stream (v0.29.5) -------------------------------------------------------------
# A host's Trivy output may be hundreds of MB (a CentOS 8 hypervisor at home): loaded at once by
# json.loads it took 6.4 GB and the collector was killed every morning. What a host's detection needs
# is the metadata (OS, date) and, of each vulnerability, seven fields: they are read one object at a
# time with the C decoder (raw_decode), the rest of the text is never kept.
_CHUNK = 1 << 20
_KEEP = ("VulnerabilityID", "PkgName", "InstalledVersion", "FixedVersion", "Status", "Severity", "CVSS")


class _Stream:
    """The text of a file, read by chunks, with the JSON objects decoded one by one."""

    def __init__(self, handle: Any, chunk: int = _CHUNK) -> None:
        self.handle, self.chunk = handle, chunk
        self.buf, self.pos, self.eof = "", 0, False
        self.decoder = json.JSONDecoder()

    def _more(self) -> bool:
        if self.eof:
            return False
        text = self.handle.read(self.chunk)
        if not text:
            self.eof = True
            return False
        self.buf = self.buf[self.pos :] + text  # what is consumed is dropped
        self.pos = 0
        return True

    def find(self, needle: str) -> bool:
        """Move past the next `needle`; False at the end of the file."""
        while True:
            at = self.buf.find(needle, self.pos)
            if at >= 0:
                self.pos = at + len(needle)
                return True
            self.pos = max(self.pos, len(self.buf) - len(needle))  # keep a needle cut between chunks
            if not self._more():
                return False

    def char(self) -> str:
        """The next character that is not a blank nor a comma, left in place; "" at the end."""
        while True:
            while self.pos < len(self.buf) and self.buf[self.pos] in " \t\r\n,:":
                self.pos += 1
            if self.pos < len(self.buf):
                return self.buf[self.pos]
            if not self._more():
                return ""

    def value(self) -> Any:
        """The JSON value starting here, decoded; more text read while it is cut."""
        self.char()
        while True:
            try:
                value, end = self.decoder.raw_decode(self.buf, self.pos)
                self.pos = end
                return value
            except json.JSONDecodeError:
                if not self._more():
                    raise


def stream_trivy(
    path: str | Path,
    client_id: str,
    target: Target,
    observed_at: str | None = None,
    running: Running | None = None,
) -> Detection:
    """parse_trivy for a host, in bounded memory: the header, then each vulnerability on its own."""
    head: dict[str, Any] = {}
    with open(path, encoding="utf-8") as handle:
        s = _Stream(handle)
        if s.char() != "{":
            raise ValueError("not a Trivy JSON document")
        s.pos += 1
        while True:  # the members before Results: SchemaVersion, CreatedAt, Metadata…
            c = s.char()
            if c in ("}", ""):
                break
            key = s.value()
            if key == "Results":
                break
            head[key] = s.value()
        if head.get("SchemaVersion") != 2:
            raise ValueError(f"unsupported Trivy JSON schema version {head.get('SchemaVersion')!r} (expected 2)")
        b = _Builder(client_id, "trivy", target, observed_at or head.get("CreatedAt") or now())
        b.running = running
        os_info = (head.get("Metadata") or {}).get("OS") or {}
        os_name = " ".join(x for x in (os_info.get("Family"), os_info.get("Name")) if x) or None
        if os_name and os_info.get("EOSL"):
            os_name += " (end of support)"
        while s.find('"Vulnerabilities"'):
            if s.char() != "[":
                continue
            s.pos += 1
            while s.char() not in ("]", ""):
                v = s.value()
                if not isinstance(v, dict):
                    continue
                b.add(
                    v.get("VulnerabilityID", ""),
                    v.get("PkgName", ""),
                    v.get("InstalledVersion", ""),
                    v.get("FixedVersion", "") or "",
                    v.get("Status", "") or "",
                    v.get("Severity", "") or "",
                    trivy_cvss({k: v[k] for k in _KEEP if k in v}),
                )
            s.pos += 1
    return b.detection(os_name)


def load_dnf_file(
    path: str | Path, client_id: str, target: Target | None = None, running: Running | None = None
) -> Detection:
    text = Path(path).read_text(encoding="utf-8")
    return parse_dnf_updateinfo(text, client_id, target or target_from_path(path), running=running)


def merge(detections: list[Detection]) -> Detection:
    """Several outputs of the same source and client -> one detection file."""
    if not detections:
        raise ValueError("nothing to merge")
    first = detections[0]
    skipped: Counter[str] = Counter()
    out = Detection(first.client_id, first.source, [], [])
    for d in detections:
        if (d.client_id, d.source) != (first.client_id, first.source):
            raise ValueError("cannot merge detections of different clients or sources")
        out.observations.extend(d.observations)
        out.findings.extend(d.findings)
        out.not_affected.extend(d.not_affected)
        skipped.update(d.skipped)
    out.skipped = dict(skipped)
    return out
