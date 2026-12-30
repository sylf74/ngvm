# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""The collector (`detect agent`): run connectors near a network and push their detections to the
detection service of the cluster (LLD vulnerability-detection §8.1).

collector.yaml, on the collector's machine (secrets in files readable by the agent only):

  collector: homelab-lan                  # as declared in the tenant's collectors.yaml
  tenant: homelab
  service: https://detect-homelab.apps.example.org
  token_file: /etc/ngvm/collector/token
  ca_file: /etc/ngvm/collector/ca.pem      # optional: CA of the service's certificate
  timeout_seconds: 600                     # optional: wait for the service's answer to a push
  work: /var/lib/ngvm/work
  spool: /var/lib/ngvm/spool
  connectors:
    - name: lan
      type: targets                        # SSH (trivy, dnf-updateinfo) and OpenVAS, from a targets file
      targets: /etc/ngvm/collector/targets.yaml
      ssh: true
      openvas: true
    - name: drop
      type: file-import                    # scanner exports dropped in a folder
      source: trivy                        # trivy, dnf-updateinfo or openvas
      folder: /var/lib/ngvm/import/trivy
    - name: cmdb
      type: itop                           # the tenant's CMDB, read only (source cmdb, v0.19.0)
      url: https://itop.example.org
      user: ngvm-cmdb
      password_file: /etc/ngvm/collector/itop-password
      ca_file: /etc/ngvm/collector/ca.pem
      organization: Lab                    # optional: the CIs of this organisation only
    - name: edr
      type: wazuh                          # Wazuh's software inventory, read only (source wazuh, v0.23.1)
      url: https://wazuh-indexer.example.org:9200
      api: indexer                         # or manager: https://wazuh.example.org:55000
      user: ngvm-inventory
      password_file: /etc/ngvm/collector/wazuh-password
      ca_file: /etc/ngvm/collector/ca.pem
    - name: s1
      type: sentinelone                    # SentinelOne's application inventory, read only (v0.23.3)
      url: https://console.example.org
      api: agents                          # or installed-applications (Application Risk)
      token_file: /etc/ngvm/collector/sentinelone-token
      site_ids: ["1234567890"]             # optional: the sites of the tenant only
    - name: cbw
      type: cyberwatch                     # Cyberwatch's assets and open CVEs, read only (v0.23.5)
      url: https://cyberwatch.example.org
      access_key_file: /etc/ngvm/collector/cyberwatch-access-key
      secret_key_file: /etc/ngvm/collector/cyberwatch-secret-key
    - name: cmdb-sn
      type: servicenow                     # ServiceNow's CMDB, read only (source cmdb, v0.31.0)
      url: https://acme.service-now.com
      user: ngvm-cmdb
      secret_file: /etc/ngvm/collector/servicenow-password
    - name: tvm
      type: tenable                        # Tenable's assets and vulnerabilities (exports, v0.31.0)
      access_key_file: /etc/ngvm/collector/tenable-access-key
      secret_key_file: /etc/ngvm/collector/tenable-secret-key
    - name: surface
      type: easm                           # what an EASM sees from the internet (exports or Tenable ASM, v0.32.0)
      folder: /var/lib/ngvm/import/easm
    - name: posture
      type: cspm                           # resources a CSPM says open to the internet (exports, v0.32.0)
      folder: /var/lib/ngvm/import/cspm
    - name: ad-paths
      type: paths                          # attack paths (a file, Tenable One APA, BloodHound CE, v0.32.0)
      input: bloodhound
      url: https://bloodhound.example.org
      user: ngvm
      secret_file: /etc/ngvm/collector/bloodhound-secret
    - name: siem
      type: sentinel                       # Microsoft Sentinel: machines, software, internet traffic (v0.30.0)
      tenant_id: 00000000-0000-0000-0000-000000000000
      client_id: 00000000-0000-0000-0000-000000000000
      client_secret_file: /etc/ngvm/collector/azure-client-secret
      workspace_id: 00000000-0000-0000-0000-000000000000
    - name: mdvm
      type: defender                       # Defender Vulnerability Management: devices and open CVEs (v0.30.0)
      # type: orca                         # Orca Security: cloud machines and open CVEs (v0.38.1)
      tenant_id: 00000000-0000-0000-0000-000000000000
      client_id: 00000000-0000-0000-0000-000000000000
      client_secret_file: /etc/ngvm/collector/azure-client-secret
    - name: network
      type: snmp                           # appliances and network devices: exact firmware, read only (v0.23.6)
      targets: [192.0.2.1, 192.0.2.64/28]  # addresses, names or networks
      user: ngvm-ro                        # SNMPv3 authPriv (version: 2c with community_file for old devices)
      auth_password_file: /etc/ngvm/collector/snmp-auth
      priv_password_file: /etc/ngvm/collector/snmp-priv

`detect agent run` runs the connectors (or one, `--connector`) and pushes each detection; a
system timer gives each connector its schedule (docs/collectors.md). A push that fails for a reason
worth retrying (service unreachable, 429, 5xx) is kept in the spool, one file per source (the newest
wins), and pushed again at the next run; a spooled detection the service refuses for good (too old,
source no longer declared) is set aside as `<source>.json.rejected`. The agent only connects out:
to its targets and scanners, and to the service.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

import yaml

from ngvm.io import Detection, write_detection

from .azure import AzureError
from .cmdb import CmdbError, ItopConfig
from .cmdb import fetch as fetch_cmdb
from .collect import collect, load_targets
from .cspm import CspmConfig, CspmError
from .cspm import fetch as fetch_cspm
from .cyberwatch import CyberwatchConfig, CyberwatchError
from .cyberwatch import fetch as fetch_cyberwatch
from .defender import DefenderConfig, DefenderError
from .defender import fetch as fetch_defender
from .easm import EasmConfig, EasmError
from .easm import fetch as fetch_easm
from .intake.client import IntakeError, push
from .intake.registry import ID
from .openvas import load_openvas_file
from .orca import OrcaConfig, OrcaError
from .orca import fetch as fetch_orca
from .paths import PathsConfig, PathsError
from .paths import fetch as fetch_paths
from .sbom import SbomConfig
from .sbom import fetch_gitlab as fetch_sbom_gitlab
from .sbom import read as read_sbom
from .scanners import load_dnf_file, load_trivy_file, merge
from .sentinel import SentinelConfig, SentinelError
from .sentinel import fetch as fetch_sentinel
from .sentinelone import SentinelOneConfig, SentinelOneError
from .sentinelone import fetch as fetch_sentinelone
from .servicenow import ServiceNowConfig, ServiceNowError
from .servicenow import fetch as fetch_servicenow
from .snmp import SnmpConfig, SnmpError
from .snmp import fetch as fetch_snmp
from .tenable import TenableConfig, TenableError
from .tenable import fetch as fetch_tenable
from .wazuh import WazuhConfig, WazuhError
from .wazuh import fetch as fetch_wazuh

SOURCES_BY_SUFFIX = {"trivy": ".json", "dnf-updateinfo": ".txt", "openvas": ".xml"}


class AgentError(ValueError):
    pass


class Connector(Protocol):
    name: str

    def run(self, tenant: str, work: Path, log: Callable[[str], None] = ...) -> tuple[list[Detection], list[str]]: ...


@dataclass
class TargetsConnector:
    """The present collection: read-only SSH scanners and the OpenVAS network scan (collect.py)."""

    name: str
    targets: Path
    ssh: bool = True
    openvas: bool = True

    def run(self, tenant: str, work: Path, log: Callable[[str], None] = print) -> tuple[list[Detection], list[str]]:
        tf = load_targets(self.targets)
        if tf.client != tenant:
            return [], [f"{self.name}: targets file of client {tf.client!r}, not {tenant!r}"]
        if not self.openvas:
            tf.openvas = None
        detections, errors = collect(tf, work / "raw" / self.name, ssh=self.ssh, log=log)
        return detections, [f"{self.name}: {e}" for e in errors]


@dataclass
class FileImportConnector:
    """Scanner exports dropped in a folder by another tool; each file is imported once."""

    name: str
    source: str
    folder: Path
    min_qod: int = 70
    zone: str = ""  # v0.24.0: the zone the scanner of an OpenVAS export observes from

    def run(self, tenant: str, work: Path, log: Callable[[str], None] = print) -> tuple[list[Detection], list[str]]:
        suffix = SOURCES_BY_SUFFIX[self.source]
        files = sorted(p for p in self.folder.glob(f"*{suffix}") if p.is_file())
        if not files:
            return [], []
        detections, errors = [], []
        for f in files:
            try:
                if self.source == "openvas":
                    detections.append(load_openvas_file(f, tenant, self.min_qod, self.zone))
                elif self.source == "trivy":
                    detections.append(load_trivy_file(f, tenant))
                else:
                    detections.append(load_dnf_file(f, tenant))
                f.rename(f.with_name(f.name + ".imported"))
                log(f"ok   {f.name}: {len(detections[-1].findings)} findings")
            except (OSError, ValueError, KeyError) as exc:
                errors.append(f"{self.name}: {f.name}: {exc}")
                log(f"FAIL {f.name}: {exc}")
        return ([merge(detections)] if detections else []), errors


@dataclass
class CmdbConnector:
    """The tenant's CMDB (iTop REST API, `core/get` only): one detection of source `cmdb`."""

    name: str
    config: ItopConfig

    def run(self, tenant: str, work: Path, log: Callable[[str], None] = print) -> tuple[list[Detection], list[str]]:
        started = time.monotonic()
        try:
            detection = fetch_cmdb(self.config, tenant, log=log)
        except CmdbError as exc:
            log(f"FAIL cmdb [{self.config.url}]: {exc} ({time.monotonic() - started:.0f} s)")
            return [], [f"{self.name}: {exc}"]
        log(f"ok   cmdb [{self.config.url}]: {len(detection.observations)} items ({time.monotonic() - started:.0f} s)")
        return [detection], []


@dataclass
class ServiceNowCmdbConnector:
    """ServiceNow's CMDB (Table API, GET only, v0.31.0): one detection of source `cmdb`."""

    name: str
    config: ServiceNowConfig

    def run(self, tenant: str, work: Path, log: Callable[[str], None] = print) -> tuple[list[Detection], list[str]]:
        started = time.monotonic()
        try:
            detection = fetch_servicenow(self.config, tenant, log=log)
        except ServiceNowError as exc:
            log(f"FAIL servicenow [{self.config.url}]: {exc} ({time.monotonic() - started:.0f} s)")
            return [], [f"{self.name}: {exc}"]
        log(f"ok   servicenow [{self.config.url}]: {len(detection.observations)} items "
            f"({time.monotonic() - started:.0f} s)")  # fmt: skip
        return [detection], []


@dataclass
class TenableConnector:
    """Tenable's assets and open vulnerabilities (exports, read only, v0.31.0): source `tenable`, a scan."""

    name: str
    config: TenableConfig

    def run(self, tenant: str, work: Path, log: Callable[[str], None] = print) -> tuple[list[Detection], list[str]]:
        started = time.monotonic()
        try:
            detection = fetch_tenable(self.config, tenant, log=log)
        except TenableError as exc:
            log(f"FAIL tenable [{self.config.url}]: {exc} ({time.monotonic() - started:.0f} s)")
            return [], [f"{self.name}: {exc}"]
        log(f"ok   tenable [{self.config.url}]: {len(detection.observations)} assets, {len(detection.findings)} "
            f"findings ({time.monotonic() - started:.0f} s)")  # fmt: skip
        return [detection], []


@dataclass
class ExportConnector:
    """v0.32.0: an EASM (`easm`), a CSPM (`cspm`) or attack paths (`paths`): one detection, no finding."""

    name: str
    kind: str
    config: Any

    def run(self, tenant: str, work: Path, log: Callable[[str], None] = print) -> tuple[list[Detection], list[str]]:
        started = time.monotonic()
        fetchers = {"easm": fetch_easm, "cspm": fetch_cspm, "paths": fetch_paths}
        try:
            detection = fetchers[self.kind](self.config, tenant, log=log)
        except (EasmError, CspmError, PathsError, OSError) as exc:
            log(f"FAIL {self.kind} [{self.name}]: {exc} ({time.monotonic() - started:.0f} s)")
            return [], [f"{self.name}: {exc}"]
        log(f"ok   {self.kind} [{self.name}]: {len(detection.observations)} hosts ({time.monotonic() - started:.0f} s)")
        return [detection], []


@dataclass
class WazuhConnector:
    """Wazuh's software inventory (indexer or manager API, read only): one detection of source `wazuh`."""

    name: str
    config: WazuhConfig

    def run(self, tenant: str, work: Path, log: Callable[[str], None] = print) -> tuple[list[Detection], list[str]]:
        started = time.monotonic()
        try:
            detection = fetch_wazuh(self.config, tenant, log=log)
        except WazuhError as exc:
            log(f"FAIL wazuh [{self.config.url}]: {exc} ({time.monotonic() - started:.0f} s)")
            return [], [f"{self.name}: {exc}"]
        log(
            f"ok   wazuh [{self.config.url}]: {len(detection.observations)} agents ({time.monotonic() - started:.0f} s)"
        )
        return [detection], []


@dataclass
class SentinelOneConnector:
    """SentinelOne's application inventory (read only): one detection of source `sentinelone`."""

    name: str
    config: SentinelOneConfig

    def run(self, tenant: str, work: Path, log: Callable[[str], None] = print) -> tuple[list[Detection], list[str]]:
        started = time.monotonic()
        try:
            detection = fetch_sentinelone(self.config, tenant, log=log)
        except SentinelOneError as exc:
            log(f"FAIL sentinelone [{self.config.url}]: {exc} ({time.monotonic() - started:.0f} s)")
            return [], [f"{self.name}: {exc}"]
        log(
            f"ok   sentinelone [{self.config.url}]: {len(detection.observations)} agents "
            f"({time.monotonic() - started:.0f} s)"
        )
        return [detection], []


@dataclass
class CyberwatchConnector:
    """Cyberwatch's assets and open CVEs (read only): one detection of source `cyberwatch`, a scan."""

    name: str
    config: CyberwatchConfig

    def run(self, tenant: str, work: Path, log: Callable[[str], None] = print) -> tuple[list[Detection], list[str]]:
        started = time.monotonic()
        try:
            detection = fetch_cyberwatch(self.config, tenant, log=log)
        except CyberwatchError as exc:
            log(f"FAIL cyberwatch [{self.config.url}]: {exc} ({time.monotonic() - started:.0f} s)")
            return [], [f"{self.name}: {exc}"]
        log(
            f"ok   cyberwatch [{self.config.url}]: {len(detection.observations)} assets, "
            f"{len(detection.findings)} findings ({time.monotonic() - started:.0f} s)"
        )
        return [detection], []


@dataclass
class SentinelConnector:
    """Microsoft Sentinel's machines, software and internet traffic (read only): source `sentinel`."""

    name: str
    config: SentinelConfig

    def run(self, tenant: str, work: Path, log: Callable[[str], None] = print) -> tuple[list[Detection], list[str]]:
        started = time.monotonic()
        where = f"workspace {self.config.workspace_id}"
        try:
            detection = fetch_sentinel(self.config, tenant, log=log)
        except (SentinelError, AzureError) as exc:
            log(f"FAIL sentinel [{where}]: {exc} ({time.monotonic() - started:.0f} s)")
            return [], [f"{self.name}: {exc}"]
        exposed = sum(1 for o in detection.observations if o.services)
        log(
            f"ok   sentinel [{where}]: {len(detection.observations)} machines, {exposed} reached from the internet "
            f"({time.monotonic() - started:.0f} s)"
        )
        return [detection], []


@dataclass
class DefenderConnector:
    """Defender Vulnerability Management's devices and open CVEs (read only): source `defender`, a scan."""

    name: str
    config: DefenderConfig

    def run(self, tenant: str, work: Path, log: Callable[[str], None] = print) -> tuple[list[Detection], list[str]]:
        started = time.monotonic()
        try:
            detection = fetch_defender(self.config, tenant, log=log)
        except (DefenderError, AzureError) as exc:
            log(f"FAIL defender [{self.config.url}]: {exc} ({time.monotonic() - started:.0f} s)")
            return [], [f"{self.name}: {exc}"]
        log(
            f"ok   defender [{self.config.url}]: {len(detection.observations)} devices, "
            f"{len(detection.findings)} findings ({time.monotonic() - started:.0f} s)"
        )
        return [detection], []


@dataclass
class OrcaConnector:
    """Orca Security's cloud machines and open CVEs (read only): source `orca`, a scan (v0.38.1)."""

    name: str
    config: OrcaConfig

    def run(self, tenant: str, work: Path, log: Callable[[str], None] = print) -> tuple[list[Detection], list[str]]:
        started = time.monotonic()
        try:
            detection = fetch_orca(self.config, tenant, log=log)
        except OrcaError as exc:
            log(f"FAIL orca [{self.config.url}]: {exc} ({time.monotonic() - started:.0f} s)")
            return [], [f"{self.name}: {exc}"]
        log(
            f"ok   orca [{self.config.url}]: {len(detection.observations)} machines, "
            f"{len(detection.findings)} findings ({time.monotonic() - started:.0f} s)"
        )
        return [detection], []


@dataclass
class SbomConnector:
    """SBOM files (CycloneDX, SPDX) of a directory: one detection of source `sbom`, libraries only."""

    name: str
    config: SbomConfig

    def run(self, tenant: str, work: Path, log: Callable[[str], None] = print) -> tuple[list[Detection], list[str]]:
        started = time.monotonic()
        try:
            if self.config.gitlab:  # v0.38.2: the SBOMs of NGVM's last release, fetched first
                fetch_sbom_gitlab(self.config, log=log)
            detection = read_sbom(self.config, tenant, log=log)
        except (OSError, ValueError) as exc:
            log(f"FAIL sbom [{self.name}]: {exc} ({time.monotonic() - started:.0f} s)")
            return [], [f"{self.name}: {exc}"]
        log(f"ok   sbom [{self.name}]: {len(detection.observations)} assets ({time.monotonic() - started:.0f} s)")
        return [detection], []


@dataclass
class SnmpConnector:
    """Appliances and network devices by SNMP (read only): one detection of source `snmp`, their firmware."""

    name: str
    config: SnmpConfig

    def run(self, tenant: str, work: Path, log: Callable[[str], None] = print) -> tuple[list[Detection], list[str]]:
        started = time.monotonic()
        try:
            detection = fetch_snmp(self.config, tenant, log=log)
        except SnmpError as exc:
            log(f"FAIL snmp [{self.name}]: {exc} ({time.monotonic() - started:.0f} s)")
            return [], [f"{self.name}: {exc}"]
        log(f"ok   snmp [{self.name}]: {len(detection.observations)} devices ({time.monotonic() - started:.0f} s)")
        return [detection], []


@dataclass
class AgentConfig:
    collector: str
    tenant: str
    service: str
    token_file: Path
    work: Path
    spool: Path
    connectors: list[Any] = field(default_factory=list)
    ca_file: str | None = None
    timeout_seconds: float = 600.0

    def token(self) -> str:
        try:
            token = self.token_file.read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise AgentError(f"token_file {self.token_file}: {exc}") from exc
        if not token:
            raise AgentError(f"token_file {self.token_file} is empty")
        return token


def load_config(path: str | Path) -> AgentConfig:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    for key in ("collector", "tenant", "service", "token_file"):
        if not data.get(key):
            raise AgentError(f"{path}: `{key}` is required")
    for key in ("collector", "tenant"):
        if not ID.match(str(data[key])):
            raise AgentError(f"{path}: `{key}` must be lower-case letters, digits and dashes")
    if not str(data["service"]).startswith(("https://", "http://")):
        raise AgentError(f"{path}: `service` must be an http(s) URL")
    connectors: list[Any] = []
    for i, c in enumerate(data.get("connectors") or []):
        where = f"{path}: connectors[{i}]"
        if not isinstance(c, dict):
            raise AgentError(f"{where}: expected a mapping")
        kind, name = c.get("type"), str(c.get("name") or f"connector{i}")
        if not ID.match(name):
            raise AgentError(f"{where}: name {name!r} must be lower-case letters, digits and dashes")
        if kind == "targets":
            if not c.get("targets"):
                raise AgentError(f"{where}: `targets` (a targets file) is required")
            connectors.append(
                TargetsConnector(name, Path(c["targets"]), bool(c.get("ssh", True)), bool(c.get("openvas", True)))
            )
        elif kind == "itop":
            try:
                connectors.append(CmdbConnector(name, ItopConfig.from_dict(c, where)))
            except ValueError as exc:
                raise AgentError(str(exc)) from exc
        elif kind in ("easm", "cspm", "paths"):  # v0.32.0
            configs = {"easm": EasmConfig, "cspm": CspmConfig, "paths": PathsConfig}
            try:
                connectors.append(ExportConnector(name, kind, configs[kind].from_dict(c, where)))
            except ValueError as exc:
                raise AgentError(str(exc)) from exc
        elif kind == "servicenow":
            try:
                connectors.append(ServiceNowCmdbConnector(name, ServiceNowConfig.from_dict(c, where)))
            except ValueError as exc:
                raise AgentError(str(exc)) from exc
        elif kind == "tenable":
            try:
                connectors.append(TenableConnector(name, TenableConfig.from_dict(c, where)))
            except ValueError as exc:
                raise AgentError(str(exc)) from exc
        elif kind == "wazuh":
            try:
                connectors.append(WazuhConnector(name, WazuhConfig.from_dict(c, where)))
            except ValueError as exc:
                raise AgentError(str(exc)) from exc
        elif kind == "cyberwatch":
            try:
                connectors.append(CyberwatchConnector(name, CyberwatchConfig.from_dict(c, where)))
            except ValueError as exc:
                raise AgentError(str(exc)) from exc
        elif kind == "sbom":
            try:
                connectors.append(SbomConnector(name, SbomConfig.from_dict(c, where)))
            except ValueError as exc:
                raise AgentError(str(exc)) from exc
        elif kind == "snmp":
            try:
                connectors.append(SnmpConnector(name, SnmpConfig.from_dict(c, where)))
            except ValueError as exc:
                raise AgentError(str(exc)) from exc
        elif kind == "sentinelone":
            try:
                connectors.append(SentinelOneConnector(name, SentinelOneConfig.from_dict(c, where)))
            except ValueError as exc:
                raise AgentError(str(exc)) from exc
        elif kind == "sentinel":
            try:
                connectors.append(SentinelConnector(name, SentinelConfig.from_dict(c, where)))
            except ValueError as exc:
                raise AgentError(str(exc)) from exc
        elif kind == "defender":
            try:
                connectors.append(DefenderConnector(name, DefenderConfig.from_dict(c, where)))
            except ValueError as exc:
                raise AgentError(str(exc)) from exc
        elif kind == "orca":
            try:
                connectors.append(OrcaConnector(name, OrcaConfig.from_dict(c, where)))
            except ValueError as exc:
                raise AgentError(str(exc)) from exc
        elif kind == "file-import":
            if c.get("source") not in SOURCES_BY_SUFFIX or not c.get("folder"):
                raise AgentError(f"{where}: `source` ({', '.join(SOURCES_BY_SUFFIX)}) and `folder` are required")
            connectors.append(
                FileImportConnector(
                    name, c["source"], Path(c["folder"]), int(c.get("min_qod", 70)), str(c.get("zone") or "")
                )
            )
        else:
            raise AgentError(
                f"{where}: unknown type {kind!r}"
                " (targets, file-import, itop, servicenow, wazuh, sentinelone, cyberwatch, tenable, sentinel,"
                " defender, orca, easm, cspm, paths, snmp, sbom)"
            )
    if not connectors:
        raise AgentError(f"{path}: at least one connector is required")
    try:
        timeout = float(data.get("timeout_seconds", 600))
    except (TypeError, ValueError) as exc:
        raise AgentError(f"{path}: timeout_seconds: {exc}") from exc
    if timeout <= 0:
        raise AgentError(f"{path}: timeout_seconds must be positive")
    if len({c.name for c in connectors}) != len(connectors):
        raise AgentError(f"{path}: connector names must be unique")
    return AgentConfig(
        collector=str(data["collector"]),
        tenant=str(data["tenant"]),
        service=str(data["service"]),
        token_file=Path(data["token_file"]),
        work=Path(data.get("work", "/var/lib/ngvm/work")),
        spool=Path(data.get("spool", "/var/lib/ngvm/spool")),
        connectors=connectors,
        ca_file=data.get("ca_file"),
        timeout_seconds=timeout,
    )


@dataclass
class RunReport:
    pushed: list[str] = field(default_factory=list)
    spooled: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def status(self) -> int:
        """0 all pushed; 3 partial (errors or something spooled); 1 nothing pushed and errors."""
        if self.errors or self.spooled:
            return 3 if self.pushed else 1
        return 0


def _push_or_spool(
    cfg: AgentConfig,
    token: str,
    document: dict[str, Any],
    report: RunReport,
    transport=None,
    spooled: bool = False,
    connector: str = "",
) -> None:
    source = document["source"]
    spool_file = cfg.spool / f"{source}.json"
    try:
        receipt = push(
            cfg.service, cfg.tenant, token, document, cfg.collector, cfg.ca_file, transport, cfg.timeout_seconds,
            connector=connector,
        )  # fmt: skip
        report.pushed.append(f"{source} -> {receipt['id']}{' (already received)' if receipt.get('duplicate') else ''}")
        spool_file.unlink(missing_ok=True)
    except IntakeError as exc:
        if getattr(exc, "retry", False):
            cfg.spool.mkdir(parents=True, exist_ok=True)
            tmp = cfg.spool / f".{source}.json.tmp"
            tmp.write_text(json.dumps(document, ensure_ascii=False), encoding="utf-8")
            os.replace(tmp, spool_file)
            report.spooled.append(f"{source}: {exc}")
        else:
            report.errors.append(f"{source}: {exc}")
            if spooled:  # refused for good: kept for a look, never pushed again
                os.replace(spool_file, spool_file.with_name(spool_file.name + ".rejected"))


def run(
    cfg: AgentConfig,
    only: str | None = None,
    transport=None,
    log: Callable[[str], None] = print,
    clock: Callable[[], float] = time.monotonic,
) -> RunReport:
    """Run the connectors and push. `log` gets a line when a connector starts, one per target as it
    ends (collect.py) and one when the connector ends; the pushes are in the report."""
    report = RunReport()
    token = cfg.token()
    # What earlier runs could not push first; a fresher detection of the same source replaces it below.
    for spooled in sorted(cfg.spool.glob("*.json")) if cfg.spool.exists() else []:
        try:
            document = json.loads(spooled.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            report.errors.append(f"spool {spooled.name}: {exc}")
            continue
        if not isinstance(document, dict) or spooled.stem != document.get("source"):
            report.errors.append(f"spool {spooled.name}: not a detection of that source, set aside")
            os.replace(spooled, spooled.with_name(spooled.name + ".rejected"))
            continue
        _push_or_spool(cfg, token, document, report, transport, spooled=True)
    selected = [c for c in cfg.connectors if only in (None, c.name)]
    if only and not selected:
        raise AgentError(f"no connector named {only!r}")
    for connector in selected:
        started = clock()
        log(f"connector {connector.name}: started")

        def target_log(line: str, name: str = connector.name) -> None:
            log(f"{name}: {line}")

        detections, errors = connector.run(cfg.tenant, cfg.work, log=target_log)
        log(
            f"connector {connector.name}: ended in {clock() - started:.0f} s, "
            f"{len(detections)} detections, {len(errors)} errors"
        )
        report.errors.extend(errors)
        for d in detections:
            if d.client_id != cfg.tenant:
                report.errors.append(f"{connector.name}: detection of client {d.client_id!r}, not pushed")
                continue
            path = write_detection(cfg.work / "detect" / cfg.tenant / f"{d.source}.json", d)
            document = json.loads(path.read_text(encoding="utf-8"))
            _push_or_spool(cfg, token, document, report, transport, connector=connector.name)
    return report


# -- the poll (v0.23.10) ---------------------------------------------------------------------------
TIMER_UNIT = re.compile(r"^ngvm-collector(?:-[A-Za-z0-9._-]{1,64})?@(?P<name>[A-Za-z0-9._-]{1,64})\.timer$")


def _usec(value: Any) -> str:
    """systemd's microseconds since the epoch (or a date it printed) as an ISO time, else ""."""
    if isinstance(value, (int, float)) and value > 0:
        return dt.datetime.fromtimestamp(value / 1_000_000, dt.UTC).isoformat(timespec="seconds")
    if isinstance(value, str) and value.strip() and value.strip().lower() not in ("n/a", "-"):
        return value.strip()[:40]
    return ""


def read_timers(path: str | Path | None) -> list[dict[str, str]]:
    """The connectors' timers from `systemctl list-timers 'ngvm-collector@*' --all -o json`, written
    on the host by the poll unit before the agent starts; [] when the file is missing or unreadable."""
    if not path:
        return []
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    out = []
    for t in data if isinstance(data, list) else []:
        m = TIMER_UNIT.match(str(t.get("unit", ""))) if isinstance(t, dict) else None
        if m:
            out.append({"connector": m["name"], "next_run": _usec(t.get("next")), "last_run": _usec(t.get("last"))})
    return out


def poll(
    cfg: AgentConfig,
    timers_file: str | Path | None = None,
    transport=None,
    log: Callable[[str], None] = print,
    rounds: int = 3,
) -> RunReport:
    """Report the timers, take the requests confirmed for this collector, run them, say how they
    went (`detect agent poll`, every few minutes by its own timer)."""
    from .intake.client import poll as ask

    report = RunReport()
    token = cfg.token()
    body: dict[str, Any] = {"timers": read_timers(timers_file)}
    for _ in range(rounds):
        try:
            answer = ask(cfg.service, cfg.tenant, token, body, cfg.ca_file, transport, min(cfg.timeout_seconds, 60))
        except IntakeError as exc:
            report.errors.append(str(exc))
            return report
        requests = [r for r in answer.get("actions") or [] if isinstance(r, dict)]
        if not requests:
            return report
        results = []
        for r in requests:
            name = str(r.get("connector", ""))
            if r.get("action") != "run-connector" or name not in {c.name for c in cfg.connectors}:
                results.append({"id": r.get("id"), "outcome": "failed",
                                "detail": f"no connector named {name!r} on this collector"})  # fmt: skip
                continue
            log(f"request {r.get('id')}: run the connector {name}")
            try:
                ran = run(cfg, name, transport=transport, log=log)
            except AgentError as exc:
                results.append({"id": r.get("id"), "outcome": "failed", "detail": str(exc)[:500]})
                continue
            report.pushed.extend(ran.pushed)
            report.spooled.extend(ran.spooled)
            report.errors.extend(ran.errors)
            ok = ran.status == 0
            detail = f"pushed {', '.join(ran.pushed) or 'nothing'}" + (
                f"; {'; '.join(ran.errors)[:400]}" if ran.errors else ""
            )
            results.append({"id": r.get("id"), "outcome": "done" if ok else "failed", "detail": detail[:900]})
        body = {"results": results}
    return report
