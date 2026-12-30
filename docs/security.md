# Security checks of the code pipeline (v0.38.2)

The code pipeline checks NGVM's own security at every push and merge request, and its published
images at every release. Each check is one job of the stage `security`, one dot of the pipeline's
graph. Each is switched on or off and made blocking or reporting by a CI/CD variable of the code
project (Settings > CI/CD > Variables), with these defaults:

| Job | Tool | Checks | On (`NGVM_SCAN_…`) | Mode (`NGVM_SCAN_…_MODE`) |
| --- | --- | --- | --- | --- |
| `secrets` | Gitleaks | secrets in the whole history (a key committed then removed is still in it) | `SECRETS: "true"` | `block` |
| `sast` | Bandit | the Python code: shell, deserialisation, unsafe XML or YAML, TLS turned off, SQL built from inputs | `SAST: "true"` | `report` |
| `deps` | pip-audit | CVEs of the Python dependencies; blocks only on a CVE with a fixed version | `DEPS: "true"` | `block` |
| `config` | Trivy config | the Helm charts and OpenTofu: root containers, privileges, missing limits | `CONFIG: "true"` | `report` |
| `checkmarx` | Checkmarx One CLI | SAST, SCA and IaC of Checkmarx, the company's | `CHECKMARX: "false"` | `report` |
| `image-scan` | Trivy image | on a tag, after `images`: the 4 images, OS and language packages; their SBOMs | `IMAGES: "true"` | `block` |

- **block**: a finding fails the job (red) and stops the merge, or the release on a tag.
- **report**: a finding makes the job an allowed failure (orange, exit 3): visible, not blocking.
  The checks start in report mode where a first batch is to be sorted (SAST, configuration), and
  move to block once it is.

Each job keeps its report as an artifact (30 days; the SBOMs a year). The checks run in the pipeline of
the branch and of `main`, not in a merge request's (v0.38.3: one pipeline per push).

## 1. The tools' images

Pinned by version, never `latest`: a tag can be replaced under the same name (Trivy's images
0.69.4 to 0.69.6 and `latest` were, in March 2026, by a compromised account). To change a version,
or to go through the registry's proxy at work (Harbor), override `NGVM_GITLEAKS_IMAGE`,
`NGVM_TRIVY_IMAGE`, `NGVM_CHECKMARX_IMAGE` (e.g. `harbor.example.org/dockerhub/aquasec/trivy:0.72.0`).

Trivy downloads its vulnerability database and its checks at each run (`mirror.gcr.io`); behind a
proxy that refuses them, give mirrors of the registry as variables of the code project:
`TRIVY_DB_REPOSITORY` (e.g. `harbor.example.org/ghcr/aquasecurity/trivy-db:2`),
`TRIVY_JAVA_DB_REPOSITORY`, `TRIVY_CHECKS_BUNDLE_REPOSITORY`. Bandit and pip-audit come from PyPI
like the other packages of the pipeline; pip-audit reads the vulnerability database of PyPI
(`pypi.org`) and OSV (`api.osv.dev`).

## 2. Accepting a finding

Never by switching a check off for good: each accepted finding is written down, with why, in the
repository, and reviewed at each release.

| Check | Where | How |
| --- | --- | --- |
| `secrets` | `.gitleaksignore` | the finding's fingerprint (`commit:file:rule:line`, in `gitleaks.json`) |
| `sast` | the line itself | `# nosec B608` at the end of the line, the reason in a comment just above (or in a `noqa` beside it); a whole rule in `[tool.bandit]` of `pyproject.toml`, with its reason |
| `deps` | `security/accepted.yaml` | `{id, why, until}`: blocks again once `until` has passed |
| `config` | `security/trivyignore` | the id (`AVD-…`, `CVE-…`), why in a comment above it |
| `image-scan` | `security/trivyignore-images.yaml` | `{id, purls, statement, expired_at}`: only the package named, blocks again after `expired_at` (v0.38.5) |

The first batch, v0.38.2: 6 Gitleaks findings, all test values and documentation commands that read a
password from a file (accepted); Bandit: the parsers of the watch's feeds (RSS, Atom, CERT-FR) moved
to `defusedxml` (an entity expansion from a remote feed), the SQL built from fixed column names with
bound values marked, the rest of its rules skipped with their reasons; pip-audit: one CVE without a
fix (reported).

v0.38.5: on the images, CVE-2025-47273 on `pkg:pypi/setuptools@70.3.0` — not an installed setuptools but
the `pkg_resources` pip vendors from it, declared in pip's own SBOM (`pip/_vendor/bom.cdx.json`), which Trivy
reads; the flaw is in `package_index`, not vendored. Accepted until 30 June 2027. The `sbom` connector
brings the same entry into NGVM, which decides on it like on any other: accept it there too.

## 3. On a tag

`image-scan` runs after `images`, with the same registry credentials: for each image, a CycloneDX
SBOM (`sbom/ngvm-<pillar>-<tag>.cdx.json`), Trivy's full report (`.trivy.json`) and the check: a
HIGH or CRITICAL CVE **with a fix** blocks the release in mode `block` (the images are pushed already:
the tag is to be followed by a release that fixes, or the CVE accepted with its reason). A blocking
check of the stage `security` that fails on a tag also stops `release` and `images`.

A registry whose certificate comes from a private CA (`x509: certificate signed by unknown authority`): the
CI/CD variable `NGVM_PUSH_CA`, type **File**, holds that CA in PEM (v0.39.1). It is read besides the public ones, so
Trivy still downloads its database; the check of the certificate is never turned off.

## 4. Checkmarx

`NGVM_SCAN_CHECKMARX: "true"` and the credentials of Checkmarx One, as masked and protected
variables of the code project:

- an API key: `CX_APIKEY` (it carries the tenant and the region), or
- an OAuth client: `CX_CLIENT_ID`, `CX_CLIENT_SECRET`, with `CX_BASE_URI`, `CX_BASE_AUTH_URI` and
  `CX_TENANT` (the addresses of the region, given by Checkmarx's administrators).

Optional: `CX_PROJECT_NAME` (default the GitLab path of the project), `CX_SCAN_TYPES` (default
`sast,sca,iac-security`), `CX_THRESHOLD` (default `sast-high=1;sca-high=1`: the job fails from one
high finding). The results stay in Checkmarx, where the AppSec reads them; the job keeps the
summary and the SARIF as artifacts. The job uses the Checkmarx One CLI (`cx`): a CxSAST on premises
(the former product) takes CxFlow instead, to be said.

## 5. The SBOMs into NGVM

The SBOMs of a release are artifacts of `image-scan`. The connector `sbom` of a collector fetches
those of the last release (the highest tag vX.Y.Z) before reading its directory, in place of those
of the previous release. It takes the tag's last finished `image-scan` job, failed or not (v0.38.4): the
SBOMs describe the images pushed even when the check blocked the release; the daily run matches their libraries against OSV, and NGVM decides on its
own images like on any other asset (kind `image`, named `<registry>/<pillar>:<tag>`):

```yaml
  - name: lab-sbom
    type: sbom
    directory: /var/lib/ngvm/sbom                 # written by the agent: under its data directory
    gitlab:
      url: https://gitlab.example.org
      project: vulnops/ngvm                        # NGVM's code project
      token_file: /etc/ngvm/collector/gitlab-sbom-token   # a project access token, read_api, Reporter
      # job: image-scan
      # ref: latest                                # or a tag: v0.38.2
      # ca_file: /etc/ngvm/collector/ca.pem
```

The SBOMs keep the language libraries (`pkg:pypi`…); the packages of the distribution of the base
image (`pkg:deb`) are left out by the connector (the advisories of the distributions are read for
hosts, not here): `image-scan`'s check covers them at each release.
