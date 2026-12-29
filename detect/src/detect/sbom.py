# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""Software bills of materials: the libraries of an image or an application (v0.23.11, HLD D20).

Two ways in, one model out: a component of type `library` with its `purl`
(`pkg:pypi/jinja2@3.1.2`), matched every day against OSV (`detect.osv`) without touching the
host again.

- Trivy, scanning an image, lists every package it found (`--list-all-pkgs`): the image's
  observation keeps them, with the image's digest.
- An SBOM a client or a build pipeline gives (CycloneDX or SPDX, JSON): the connector `sbom` of a
  collector reads the files of a directory, one asset per file.

The packages of a distribution (`pkg:rpm`, `pkg:deb`, `pkg:apk`) are left to the advisories of the
distributions (`ngvm.packages`): only the language ecosystems are kept here.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ngvm.io import Detection, now
from ngvm.models import AssetObservation

SOURCE = "sbom"
DISTRO_PURLS = ("rpm", "deb", "apk", "alpm")
MAX_LIBRARIES = 20000
PURL = re.compile(r"^pkg:(?P<type>[a-z0-9.+-]+)/(?P<rest>[^@?#]+)@(?P<version>[^?#]+)")
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,252}$")


def library(name: str, version: str, purl: str, source: str) -> dict[str, str] | None:
    """One library as a component, or None for a package of a distribution or without a usable purl."""
    m = PURL.match(purl or "")
    if not m or m["type"] in DISTRO_PURLS:
        return None
    return {"name": name or m["rest"].rsplit("/", 1)[-1], "version": version or m["version"], "type": "library",
            "purl": purl.split("#", 1)[0], "source": source}  # fmt: skip


def trivy_libraries(data: dict[str, Any]) -> list[dict[str, str]]:
    """The libraries Trivy listed in an image (`--list-all-pkgs`)."""
    out: dict[str, dict[str, str]] = {}
    for result in data.get("Results") or []:
        for p in result.get("Packages") or []:
            purl = ((p.get("Identifier") or {}).get("PURL")) or ""
            c = library(p.get("Name", ""), p.get("Version", ""), purl, "trivy")
            if c:
                out[c["purl"]] = c
    return [out[k] for k in sorted(out)][:MAX_LIBRARIES]


def image_digest(data: dict[str, Any]) -> str:
    meta = data.get("Metadata") or {}
    digests = meta.get("RepoDigests") or []
    return str(digests[0] if digests else meta.get("ImageID") or "")[:200]


# -- SBOM files ------------------------------------------------------------------------------------
def _cyclonedx(doc: dict[str, Any]) -> tuple[str, list[dict[str, str]]]:
    found: list[dict[str, str]] = []

    def walk(items: list[dict[str, Any]]) -> None:
        for c in items or []:
            lib = library(c.get("name", ""), c.get("version", ""), c.get("purl", ""), SOURCE)
            if lib:
                found.append(lib)
            walk(c.get("components") or [])

    walk(doc.get("components") or [])
    subject = ((doc.get("metadata") or {}).get("component") or {}).get("name", "")
    return str(subject), found


def _spdx(doc: dict[str, Any]) -> tuple[str, list[dict[str, str]]]:
    found = []
    for p in doc.get("packages") or []:
        purl = next((r.get("referenceLocator", "") for r in p.get("externalRefs") or []
                     if r.get("referenceType") == "purl"), "")  # fmt: skip
        lib = library(p.get("name", ""), p.get("versionInfo", ""), purl, SOURCE)
        if lib:
            found.append(lib)
    return str(doc.get("name", "")), found


def parse_sbom(doc: dict[str, Any]) -> tuple[str, str, list[dict[str, str]]]:
    """(format, subject's name, libraries) of a CycloneDX or SPDX JSON document."""
    if doc.get("bomFormat") == "CycloneDX":
        name, libs = _cyclonedx(doc)
        fmt = "cyclonedx"
    elif str(doc.get("spdxVersion", "")).startswith("SPDX-"):
        name, libs = _spdx(doc)
        fmt = "spdx"
    else:
        raise ValueError("neither CycloneDX nor SPDX (JSON)")
    unique = {c["purl"]: c for c in libs}
    return fmt, name, [unique[k] for k in sorted(unique)][:MAX_LIBRARIES]


@dataclass
class SbomConfig:
    """Settings of an `sbom` connector: the SBOM files of a directory, one asset per file.

    `assets` names the asset of a file (`{file: app.cdx.json, kind: image, name: registry/app:1.4}`
    or `{file: web.spdx.json, kind: host, name: web01}`; an image may name its `host`, v0.23.13, whose
    owner, exposure and zone it inherits); a file not named there takes the subject
    the SBOM gives (CycloneDX `metadata.component.name`, SPDX `name`), as an image (an artifact)."""

    directory: str
    assets: list[dict[str, str]] = field(default_factory=list)
    # v0.38.2: the SBOMs of a release fetched from GitLab first (artifacts of a pipeline's job), into
    # `directory`: {url, project, token_file, job: image-scan, ref: latest, ca_file}.
    gitlab: dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict[str, Any], where: str = "sbom") -> SbomConfig:
        unknown = set(data) - {"directory", "assets", "name", "type", "gitlab"}
        if unknown:
            raise ValueError(f"{where}: unknown keys {sorted(unknown)}")
        if not data.get("directory"):
            raise ValueError(f"{where}: `directory` is required")
        assets = []
        for a in data.get("assets") or []:
            if not isinstance(a, dict) or not a.get("file") or a.get("kind", "image") not in ("host", "image"):
                raise ValueError(f"{where}: each asset is {{file, kind: host|image, name}}")
            assets.append({k: str(v) for k, v in a.items()})
        gitlab = data.get("gitlab") or {}
        if gitlab:
            if not isinstance(gitlab, dict) or not all(gitlab.get(k) for k in ("url", "project", "token_file")):
                raise ValueError(f"{where}: `gitlab` needs url, project and token_file")
            if not str(gitlab["url"]).startswith("https://"):
                raise ValueError(f"{where}: `gitlab.url` must be https")
            unknown = set(gitlab) - {"url", "project", "token_file", "job", "ref", "ca_file"}
            if unknown:
                raise ValueError(f"{where}: `gitlab`: unknown keys {sorted(unknown)}")
            gitlab = {k: str(v) for k, v in gitlab.items()}
        return cls(str(data["directory"]), assets, gitlab)


TAG = re.compile(r"^v(\d+)\.(\d+)\.(\d+)$")
FETCHED = ".fetched-from-gitlab"  # the files the last fetch wrote, removed by the next one
MAX_ARCHIVE = 200 * 1024 * 1024


def fetch_gitlab(cfg: SbomConfig, transport: Any = None, log=print) -> list[str]:  # noqa: ANN001
    """The CycloneDX SBOMs of a release (the job `image-scan` of NGVM's tag pipeline, v0.38.2) into the
    directory, in place of those of the previous fetch. `ref: latest` is the highest tag vX.Y.Z."""
    import io
    import zipfile
    from urllib.parse import quote

    import httpx

    from ngvm import tls

    g = cfg.gitlab
    try:
        token = Path(g["token_file"]).read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise ValueError(f"sbom: gitlab.token_file {g['token_file']}: {exc}") from exc
    api = g["url"].rstrip("/") + "/api/v4/projects/" + quote(g["project"], safe="")
    headers = {"PRIVATE-TOKEN": token}
    with httpx.Client(timeout=120, verify=tls.verify(g.get("ca_file")), transport=transport) as http:
        ref = g.get("ref") or "latest"
        if ref == "latest":
            r = http.get(api + "/repository/tags", params={"per_page": 100, "search": "^v"}, headers=headers)
            if r.status_code >= 400:
                raise ValueError(f"sbom: GitLab answered {r.status_code} to the list of tags (token, project?)")
            tags = [t.get("name", "") for t in r.json() if TAG.match(str(t.get("name", "")))]
            if not tags:
                raise ValueError("sbom: no tag vX.Y.Z in the project")
            ref = max(tags, key=lambda t: tuple(int(x) for x in TAG.match(t).groups()))
        job = g.get("job") or "image-scan"
        found = _last_job(http, api, headers, ref, job)
        if found is None:
            raise ValueError(f"sbom: no artifacts of the job {job} for {ref} (the job ran? its artifacts expired?)")
        job_id, status = found
        r = http.get(f"{api}/jobs/{job_id}/artifacts", headers=headers)
        if r.status_code >= 400:
            raise ValueError(f"sbom: GitLab answered {r.status_code} to the artifacts of {ref} (job {job_id})")
        if len(r.content) > MAX_ARCHIVE:
            raise ValueError(f"sbom: the artifacts of {ref} are larger than {MAX_ARCHIVE // 1024 // 1024} MiB")
    directory = Path(cfg.directory)
    directory.mkdir(parents=True, exist_ok=True)
    written = []
    with zipfile.ZipFile(io.BytesIO(r.content)) as z:
        for info in z.infolist():
            base = Path(info.filename).name  # never a path out of the directory
            if not base.endswith(".cdx.json") or info.file_size > MAX_ARCHIVE or not NAME.match(base):
                continue
            (directory / base).write_bytes(z.read(info))
            written.append(base)
    if not written:
        raise ValueError(f"sbom: the artifacts of {ref} hold no .cdx.json")
    marker = directory / FETCHED
    before = marker.read_text(encoding="utf-8").split() if marker.exists() else []
    for old in set(before) - set(written):  # the images of the previous release: no longer the ones run
        (directory / old).unlink(missing_ok=True)
    marker.write_text("\n".join(sorted(written)) + "\n", encoding="utf-8")
    said = "" if status == "success" else f", the job {status}: its check found something, docs/security.md §3"
    log(f"sbom: {len(written)} SBOMs of {ref} fetched from {g['project']} (job {job} {job_id}{said})")
    return written


def _last_job(http: Any, api: str, headers: dict[str, str], ref: str, job: str) -> tuple[int, str] | None:
    """The last finished job `job` of the pipelines of `ref` that kept artifacts, whatever its status
    (v0.38.4): the SBOMs describe the images pushed, a check that failed leaves them as true. GitLab's
    `jobs/artifacts/<ref>/download` answers only for a pipeline that succeeded."""
    from urllib.parse import quote

    r = http.get(api + "/pipelines", params={"ref": ref, "order_by": "id", "sort": "desc", "per_page": 20},
                 headers=headers)  # fmt: skip
    if r.status_code >= 400:
        raise ValueError(f"sbom: GitLab answered {r.status_code} to the pipelines of {ref} (token, project?)")
    for pipeline in r.json():
        jobs = http.get(f"{api}/pipelines/{quote(str(pipeline.get('id')), safe='')}/jobs", params={"per_page": 100},
                        headers=headers)  # fmt: skip
        if jobs.status_code >= 400:
            continue
        done = [
            j
            for j in jobs.json()
            if j.get("name") == job
            and j.get("status") in ("success", "failed")
            and (j.get("artifacts_file") or any(a.get("file_type") == "archive" for a in j.get("artifacts") or []))
        ]
        if done:
            last = max(done, key=lambda j: int(j.get("id", 0)))
            return int(last["id"]), str(last["status"])
    return None


def read(cfg: SbomConfig, tenant: str, log=print) -> Detection:  # noqa: ANN001
    """Every SBOM of the directory as an observation with its libraries (no finding: OSV matches)."""
    named = {a["file"]: a for a in cfg.assets}
    observations, skipped = [], {}
    directory = Path(cfg.directory)
    files = sorted(p for p in directory.glob("*.json") if p.is_file()) if directory.is_dir() else []
    if not directory.is_dir():
        raise ValueError(f"sbom: {directory} is not a directory")
    observed_at = now()
    for path in files:
        try:
            fmt, subject, libs = parse_sbom(json.loads(path.read_text(encoding="utf-8")))
        except (OSError, ValueError) as exc:
            skipped[f"{path.name}: {exc}"[:120]] = 1
            continue
        entry = named.get(path.name, {})
        kind = entry.get("kind", "image")
        name = entry.get("name") or subject or path.stem
        if not NAME.match(name):
            skipped[f"{path.name}: no usable name"] = 1
            continue
        identifiers: dict[str, Any] = {}
        if kind == "host":
            identifiers["hostname"] = name.split(".")[0].lower()
        elif kind == "image":
            identifiers["image"] = name
        observations.append(AssetObservation(
            ref=f"{kind}:{name}", kind=kind,
            source=SOURCE, observed_at=observed_at, name=name, description=f"SBOM {fmt} ({path.name})",
            identifiers=identifiers, os=None,
            attributes={"sbom_file": path.name, "sbom_format": fmt,
                        **({"runs_on": str(entry["host"]).lower()} if kind == "image" and entry.get("host") else {})},
            components=libs,
        ))  # fmt: skip
    libraries = sum(len(o.components) for o in observations)
    log(f"sbom: {len(files)} files, {len(observations)} assets, {libraries} libraries")
    return Detection(tenant, SOURCE, observations, [], skipped=skipped)
